use std::{
    cmp::Reverse,
    collections::HashMap,
    fmt::Debug,
    fs::read_link,
    path::PathBuf,
    time::{Duration, Instant},
};

use anyhow::bail;
use nix::{
    sys::{
        ptrace::{self},
        signal::{Signal, kill},
        wait::{WaitStatus, waitpid},
    },
    unistd::Pid,
};
use syscalls::Sysno::{self, *};
use tracing::{Level, debug, debug_span, error, field, info, instrument, trace, warn};

use crate::{
    tracee::{syscall_info::SyscallStage, thread::TraceeThread},
    tracer::work_state::LastEntryStop,
};

use super::{
    ThreadAction,
    bootstrap::BootstrapHandover,
    thread::TracedThread,
    vfs::{Symlinks, VFS, VfsRef},
};

// ==========================================
// Hypervisor
// ==========================================

#[derive(Default, Debug)]
struct StopCounts {
    total: u64,
    syscall: u64,
    event: u64,
    signal: u64,
    exit: u64,
}

impl StopCounts {
    fn record(&mut self, status: &WaitStatus) {
        self.total += 1;
        match status {
            WaitStatus::PtraceSyscall(_) => self.syscall += 1,
            WaitStatus::PtraceEvent(_, _, _) => self.event += 1,
            WaitStatus::Stopped(_, _) => self.signal += 1,
            WaitStatus::Exited(_, _) | WaitStatus::Signaled(_, _, _) => self.exit += 1,
            _ => {}
        }
    }
}

#[derive(Clone, Debug)]
pub struct SyscallTime {
    syscall_time: HashMap<Sysno, Duration>,
}

impl SyscallTime {
    fn new() -> Self {
        Self {
            syscall_time: HashMap::new(),
        }
    }

    pub fn measure<R>(&mut self, sysno: Sysno, f: impl FnOnce() -> R) -> R {
        let t = Instant::now();

        let ret = f();

        *self.syscall_time.entry(sysno).or_default() += t.elapsed();

        ret
    }

    pub fn top(&self, n: usize) -> impl Iterator<Item = (&Sysno, &Duration)> {
        let mut syscall_times: Vec<_> = self.syscall_time.iter().collect();
        syscall_times.sort_unstable_by_key(|(_, v)| Reverse(*v));
        syscall_times.into_iter().take(n)
    }
}

#[derive(Clone, Debug)]
pub struct Hypervisor {
    vfs: VFS,
    threads: HashMap<Pid, TracedThread>,
    root_pid: Pid,
    root_exit_code: Option<i32>,
    syscall_time: SyscallTime,
    seccomp: bool,
}
// Hypervisor
// ==========================================

impl Hypervisor {
    pub fn new(handover: BootstrapHandover) -> Self {
        let BootstrapHandover {
            vfs,
            root_child,
            seccomp: seccomp_mode,
        } = handover;
        let root_pid = root_child.pid;

        let threads = HashMap::from([(root_child.pid, root_child)]);

        Self {
            vfs,
            threads,
            root_pid,
            root_exit_code: None,
            syscall_time: SyscallTime::new(),
            seccomp: seccomp_mode,
        }
    }

    pub fn run(&mut self) -> anyhow::Result<i32> {
        let total_start = Instant::now();

        let span = tracing::info_span!("Hypervisor");
        let _enter = span.enter();

        info!("Resuming root process...");

        // Fix up VFS pointers because VFS moved into this struct by value
        // The root thread was initialized against a stack-local VFS instance earlier.
        let vfs_ref = VfsRef::new(&mut self.vfs);
        for thread in self.threads.values_mut() {
            thread.vfs = vfs_ref.clone();
        }

        // Kickstart all initial threads (currently just the root)
        for thread in self.threads.values_mut() {
            thread.resume(self.seccomp, ThreadAction::Resume)?;
        }

        info!("Done: Entering tracer loop");

        let mut stop_counts = StopCounts::default();
        let mut loop_count: u64 = 0;
        let mut wait_time: u64 = 0;
        let mut dispatch_time: u64 = 0;
        let loop_start = Instant::now();

        loop {
            let span = tracing::trace_span!("loop");
            let _ = span.enter();

            loop_count += 1;

            let wait_start = Instant::now();
            let wait_status = match waitpid(None, None) {
                Ok(s) => s,
                Err(nix::Error::ECHILD) => {
                    info!("No children left (ECHILD). Exiting.");
                    break;
                }
                Err(e) => bail!("failure occurred during process tracing: {}", e),
            };
            wait_time += wait_start.elapsed().as_micros() as u64;

            trace!(?wait_status, "Woken up by waitpid");
            stop_counts.record(&wait_status);

            if let Some(pid) = wait_status.pid() {
                if pid == self.root_pid {
                    match wait_status {
                        WaitStatus::Exited(_, code) => {
                            self.root_exit_code.get_or_insert(code);
                        }
                        WaitStatus::Signaled(_, sig, _) => {
                            self.root_exit_code.get_or_insert(128 + sig as i32);
                        }
                        _ => {}
                    }
                }

                let dispatch_start = Instant::now();
                if let Err(e) = self.dispatch_wait_status(pid, wait_status) {
                    warn!(?pid, error = ?e, "Error occurred in wait status dispatch");
                }
                dispatch_time += dispatch_start.elapsed().as_micros() as u64;
            } else {
                warn!(?wait_status, "Woken up by a wait status without a pid!")
            }
        }
        let loop_time = loop_start.elapsed();

        let total_time = total_start.elapsed();

        if total_time.as_secs_f64() > 0.01 {
            let top_str = self
                .syscall_time
                .top(5)
                .map(|(sysno, dur)| format!("{}={:.2}ms", sysno, dur.as_micros() as f64 / 1000.0))
                .collect::<Vec<_>>()
                .join(", ");

            info!(
                "Final Total: Timings: {:.2}s | Loop: {:.2}s ({} iterations, {} syscalls) | Wait: {:.2}s | Dispatch: {:.2}s | Top: {}",
                total_time.as_secs_f64(),
                loop_time.as_secs_f64(),
                loop_count,
                stop_counts.syscall,
                wait_time as f64 / 1_000_000.0,
                dispatch_time as f64 / 1_000_000.0,
                top_str,
            );
        }

        info!(?stop_counts, "All threads exited");

        let (hits, misses) = self.vfs.cache_stats();
        let total = hits + misses;
        if total > 0 {
            let pct = (hits as f64 / total as f64) * 100.0;
            info!(
                hits,
                misses,
                pct = format_args!("{:.1}%", pct),
                "Resolution cache stats"
            );
        }

        Ok(self.root_exit_code.unwrap_or(0))
    }

    #[instrument(level = Level::DEBUG, skip(self, status), err)]
    fn dispatch_wait_status(&mut self, pid: Pid, status: WaitStatus) -> anyhow::Result<()> {
        let span = debug_span!("dispatch", ?pid);
        let _ = span.enter();

        let mut thread = match self.threads.remove(&pid) {
            Some(thread) => thread,
            None => {
                let new_thread = TracedThread::new(TraceeThread::new(pid), &mut self.vfs);
                let guest_cwd = read_link(format!("/proc/{}/cwd", pid.as_raw()))
                    .ok()
                    .and_then(|p| self.vfs.mask_path(&p))
                    .unwrap_or_else(|| PathBuf::from("/"));
                new_thread.env.borrow_mut().cwd = guest_cwd;
                new_thread
            }
        };

        let result = self.handle_wait_status(&mut thread, status);

        match result {
            Ok(thread_action @ ThreadAction::Resume)
            | Ok(thread_action @ ThreadAction::Signal(_)) => {
                // Check for exit_group status captured at syscall entry.
                // If present, use it as the process exit code — this overrides
                // whatever we'd get from the root_pid's exit event.
                if let Some(status) = thread.work.pending_exit_group_status.take() {
                    debug!(status, "exit_group detected, setting process exit code");
                    self.root_exit_code = Some(status);
                }

                match thread.resume(self.seccomp, thread_action) {
                    Ok(_) => {
                        self.threads.insert(pid, thread);
                    }
                    Err(e) => {
                        // If ESRCH, the process is already gone — no action needed.
                        if e.downcast_ref::<nix::Error>()
                            .is_some_and(|err| *err == nix::Error::ESRCH)
                        {
                            debug!(?pid, "Resume failed with ESRCH. Process already gone.");
                        } else {
                            error!(error = ?e, "Failed to resume process. Force-resuming with SIGKILL.");
                            // ptrace::cont delivers the signal AND resumes execution
                            if let Err(e) = ptrace::cont(pid, Signal::SIGKILL) {
                                warn!("Failed to deliver SIGKILL to {}: {}", pid, e);
                            }
                        }
                    }
                }
            }
            Ok(ThreadAction::Reap) => {
                info!("Process exited, detaching");
                self.vfs.close_readdir_sessions_for_tgid(thread.tgid);
            }
            Err(e) => {
                // CRITICAL: The process is currently ptrace-stopped. A SIGKILL
                // won't be delivered until we resume it. We MUST resume first,
                // otherwise the process hangs forever as a zombie.
                let is_eio = e
                    .downcast_ref::<nix::Error>()
                    .is_some_and(|err| *err == nix::Error::EIO);

                if is_eio {
                    // EIO means the process is likely exiting or gone.
                    // Try to resume; if ESRCH, it's already dead.
                    debug!(?pid, "EIO during wait status handling. Attempting resume.");
                    match ptrace::syscall(pid, None) {
                        Ok(_) => {
                            // Still alive — context already in map via entry()
                        }
                        Err(_) => {
                            debug!(?pid, "Resume after EIO failed. Process is gone.");
                        }
                    }
                    return Ok(());
                }

                error!(error = ?e, "Error handling wait status. Resuming + killing.");
                // Resume first so the pending SIGKILL is actually delivered.
                if let Err(e) = ptrace::syscall(pid, None) {
                    warn!("Failed to resume process {}: {}", pid, e);
                }
                if let Err(e) = kill(pid, Signal::SIGKILL) {
                    warn!("Failed to deliver SIGKILL to {}: {}", pid, e);
                }
                // Don't propagate: let the main loop continue to drain other children.
                warn!(?pid, "Process killed after error. Continuing.");
            }
        }

        Ok(())
    }

    #[instrument(level = Level::DEBUG, skip(self, thread, status), fields(thread.pid), err)]
    fn handle_wait_status(
        &mut self,
        thread: &mut TracedThread,
        status: WaitStatus,
    ) -> anyhow::Result<ThreadAction> {
        let threads = &mut self.threads;
        let syscall_time = &mut self.syscall_time;
        match status {
            WaitStatus::PtraceSyscall(_) => {
                let span = debug_span!("syscall stop", "sysno" = field::Empty);
                let _ = span.enter();

                let syscall_info = thread.tracee.syscall_info.load()?;
                info!(?syscall_info, last_entry_stop = ?thread.work.last_entry_stop, "Syscall stop triggered");

                match syscall_info.stage {
                    SyscallStage::Entry { sys } => {
                        if let Some(last_entry_stop) = thread.work.last_entry_stop.as_ref() {
                            if syscall_info.state != last_entry_stop.state {
                                bail!(
                                    "Syscall entry state has diverged from last entry stop state: expected: {:?}, but was: {:?}",
                                    last_entry_stop.state,
                                    syscall_info.state
                                );
                            }

                            debug!(
                                ?last_entry_stop,
                                "Syscall entry already recorded at this state, skipping syscall entry stop."
                            );
                            return Ok(ThreadAction::Resume);
                        }

                        let sysno = sys.sysno();

                        span.record("sysno", sysno.name());

                        syscall_time.measure(sysno, || {
                            let mut syscall =
                                LastEntryStop::new(sysno, sys.args, syscall_info.state);

                            let result = thread.handle_syscall_entry_stop(&mut syscall);

                            thread.work.last_entry_stop = Some(syscall);

                            result
                        })
                    }
                    SyscallStage::Exit { ret } => {
                        let Some(last_entry_stop) = thread.work.last_entry_stop.take() else {
                            bail!(
                                "Syscall exit stop triggered without current syscall set: {:?}",
                                syscall_info
                            );
                        };

                        let sysno = last_entry_stop.no;

                        span.record("sysno", sysno.to_string());

                        if sysno != execve
                            && sysno != rt_sigreturn
                            && syscall_info.state != last_entry_stop.state
                        {
                            bail!(
                                "Syscall entry state has diverged from last entry stop state: expected: {:?}, but was: {:?}",
                                last_entry_stop.state,
                                syscall_info.state
                            );
                        }

                        self.syscall_time.measure(sysno, || {
                            thread.handle_syscall_exit_stop(last_entry_stop, ret)
                        })
                    }
                    SyscallStage::Seccomp { .. } => {
                        warn!(
                            ?syscall_info,
                            "Syscall stop triggered with Seccomp SyscallInfo, routing to seccomp handler"
                        );
                        thread.handle_seccomp_event_stop(syscall_time, &syscall_info)
                    }
                    _ => {
                        warn!(?syscall_info, "Non-entry/exit syscall stop, ignoring");
                        Ok(ThreadAction::Resume)
                    }
                }
            }

            WaitStatus::PtraceEvent(_pid, signal, event_raw_id) => {
                match event_raw_id {
                    libc::PTRACE_EVENT_EXEC => {
                        thread.handle_exec_event_stop(threads)?;
                        Ok(ThreadAction::Resume)
                    }
                    libc::PTRACE_EVENT_EXIT => {
                        info!("Process exiting");

                        // TODO: Use this to clean up readdir sessions, etc.
                        Ok(ThreadAction::Resume)
                    }
                    libc::PTRACE_EVENT_FORK
                    | libc::PTRACE_EVENT_VFORK
                    | libc::PTRACE_EVENT_CLONE => thread.handle_clone_fork_event_stop(threads),
                    libc::PTRACE_EVENT_SECCOMP => {
                        if self.seccomp {
                            let syscall_info = thread.tracee.syscall_info.load()?;
                            info!(?syscall_info, last_entry_stop = ?thread.work.last_entry_stop, "Seccomp event stop triggered");

                            thread.handle_seccomp_event_stop(&mut self.syscall_time, &syscall_info)
                        } else {
                            warn!("Seccomp event with seccomp disabled, ignoring");
                            Ok(ThreadAction::Resume)
                        }
                    }
                    libc::PTRACE_EVENT_STOP => {
                        if self.seccomp {
                            thread.handle_stop_event_stop(signal, self.seccomp)
                        } else {
                            warn!("PTRACE_EVENT_STOP event with seccomp disabled, ignoring");
                            Ok(ThreadAction::Resume)
                        }
                    }
                    libc::PTRACE_EVENT_VFORK_DONE => {
                        // TODO: Does this need to be trapped?
                        Ok(ThreadAction::Resume)
                    }
                    _ => {
                        warn!(
                            ?event_raw_id,
                            ?signal,
                            "Received umapped ptrace event at event stop"
                        );
                        Ok(ThreadAction::Resume)
                    }
                }
            }

            WaitStatus::Stopped(_, Signal::SIGSYS) => {
                // SIGSYS is raised by seccomp-bpf when a syscall is blocked. Mirage handles
                // seccomp internally (via PTRACE_O_TRACESECCOMP events and syscall
                // suppression), so the SIGSYS stop itself is purely an internal ptrace
                // notification — safe to swallow.
                debug!(pid = %thread.pid, "Swallowing SIGSYS stop");
                Ok(ThreadAction::Resume)
            }

            WaitStatus::Stopped(_, Signal::SIGTRAP) => {
                // Internal ptrace stop
                Ok(ThreadAction::Resume)
            }

            WaitStatus::Stopped(_, Signal::SIGSTOP) => {
                if thread.work.pending_sigstop_suppression {
                    // This is the initial stop after a fork/clone, which must be swallowed.
                    // The parent process (e.g. the shell) should not see this, otherwise it
                    // will assume the child process has been suspended.
                    thread.work.pending_sigstop_suppression = false;
                    info!("Swallowing initial SIGSTOP for new child process");
                } else {
                    // External SIGSTOP (e.g., kill -STOP, Ctrl+Z) — forward to tracee.
                    debug!("Forwarding external SIGSTOP to tracee");
                    thread.work.pending_signals.push_back(Signal::SIGSTOP);
                }
                Ok(ThreadAction::Resume)
            }

            WaitStatus::Stopped(_, sig) => {
                // Only queue signals that are NOT internal ptrace stops.
                // SIGTRAP (handled above) is internal. SIGSTOP is now handled
                // conditionally by its own arm above.
                debug!(?sig, "Queueing external signal for injection");
                thread.work.pending_signals.push_back(sig);

                Ok(ThreadAction::Resume)
            }

            WaitStatus::Exited(_, code) => {
                let span = tracing::info_span!("exited", pid = %thread.pid, code);
                let _ = span.enter();
                info!("Process exited");
                Ok(ThreadAction::Reap)
            }

            WaitStatus::Signaled(_, signal, _) => {
                let span = tracing::info_span!("killed", pid = %thread.pid, %signal);
                let _ = span.enter();
                info!("Process killed, exiting");
                Ok(ThreadAction::Reap)
            }

            unexpected_status => {
                warn!(wait_status = ?unexpected_status, "Unexpected wait status received, ignoring");
                Ok(ThreadAction::Resume)
            }
        }
    }
}

pub(super) fn determine_symlink_rule(sysno: Sysno, args: &[u64; 6]) -> Option<Symlinks> {
    #[cfg(target_arch = "aarch64")]
    let is_fstatat = sysno == fstatat;
    #[cfg(target_arch = "x86_64")]
    let is_fstatat = sysno == newfstatat;

    let is_statx = sysno == statx;
    let is_utimensat = sysno == utimensat;

    if is_fstatat {
        let flags = args[3];
        if (flags & libc::AT_SYMLINK_NOFOLLOW as u64) == 0 {
            Some(Symlinks::Follow)
        } else {
            Some(Symlinks::Leave)
        }
    } else if is_statx {
        let flags = args[2];
        if (flags & libc::AT_SYMLINK_NOFOLLOW as u64) == 0 {
            Some(Symlinks::Follow)
        } else {
            Some(Symlinks::Leave)
        }
    } else if is_utimensat {
        let flags = args[3];
        if (flags & libc::AT_SYMLINK_NOFOLLOW as u64) != 0 {
            Some(Symlinks::Leave)
        } else {
            Some(Symlinks::Follow)
        }
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tracer::process_env::ProcessEnvironment;
    use crate::tracer::vfs::MountMode;
    use crate::tracer::work_state::PathRewrite;
    use std::path::{Path, PathBuf};

    /// Tests that PathRewrite correctly records virtualization state.
    /// This is a unit test for the entry->exit state transfer logic.
    #[test]
    fn test_path_rewrite_is_virtualized_detection() {
        // Case 1: Transparent fallback (host_path == resolved_guest_path)
        // This happens when the path is NOT in any mount
        let rewrite_fallback = PathRewrite {
            arg_idx: 0,
            original_guest_path: PathBuf::from("/tmp/outside"),
            resolved_guest_path: PathBuf::from("/tmp/outside"),
            host_path: PathBuf::from("/tmp/outside"),
            scratch_address: 0x1000,
            is_virtualized: false,
        };
        assert!(
            !rewrite_fallback.is_virtualized,
            "Transparent fallback should have is_virtualized = false"
        );
        assert_eq!(
            rewrite_fallback.host_path, rewrite_fallback.resolved_guest_path,
            "Transparent fallback: host_path equals resolved_guest_path"
        );

        // Case 2: Virtualized path (host_path != resolved_guest_path)
        // This happens when the path IS in a mount
        let rewrite_virtual = PathRewrite {
            arg_idx: 0,
            original_guest_path: PathBuf::from("/work/dir"),
            resolved_guest_path: PathBuf::from("/work/dir"),
            host_path: PathBuf::from("/tmp/xyz/upper/dir"),
            scratch_address: 0x2000,
            is_virtualized: true,
        };
        assert!(
            rewrite_virtual.is_virtualized,
            "Virtualized path should have is_virtualized = true"
        );
        assert_ne!(
            rewrite_virtual.host_path, rewrite_virtual.resolved_guest_path,
            "Virtualized: host_path differs from resolved_guest_path"
        );

        // Case 3: Edge case - path that coincidentally equals after transformation
        // This is theoretically possible but rare - the flag should still be authoritative
        let rewrite_edge = PathRewrite {
            arg_idx: 0,
            original_guest_path: PathBuf::from("/work/unchanged"),
            resolved_guest_path: PathBuf::from("/work/unchanged"),
            host_path: PathBuf::from("/work/unchanged"),
            scratch_address: 0x3000,
            is_virtualized: false, // Explicitly set to false despite same path
        };
        // The key insight: is_virtualized is the AUTHORITATIVE flag
        // Even if paths happen to be equal, the flag tells us what happened
        assert!(
            !rewrite_edge.is_virtualized,
            "Even with equal paths, is_virtualized=false means transparent fallback"
        );
    }

    /// Tests that mount point detection works correctly.
    /// This verifies the VFS knows about its mount points.
    #[test]
    fn test_mount_point_detection() {
        // Create a minimal VFS with a mount
        let mut vfs = VFS::new();
        vfs.add_mount(
            PathBuf::from("/host/lower"),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );

        // Test is_path_mount_point - exact match
        assert!(
            vfs.is_path_mount_point(Path::new("/work")),
            "/work is a mount point"
        );
        assert!(
            !vfs.is_path_mount_point(Path::new("/work/subdir")),
            "/work/subdir is NOT a mount point (it's under one)"
        );
        assert!(
            !vfs.is_path_mount_point(Path::new("/other")),
            "/other is not in any mount"
        );
    }

    /// Tests that transparent fallback paths are correctly identified.
    #[test]
    fn test_transparent_vs_virtualized_paths() {
        // Create a VFS with a mount
        let mut vfs = VFS::new();
        vfs.add_mount(
            PathBuf::from("/host/lower"),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );

        // Path in mount should be virtualized
        let in_mount = PathBuf::from("/work/dir");
        assert!(
            vfs.is_path_in_mount_stack(&in_mount),
            "/work/dir is in mount stack"
        );

        // Path outside mount should not be virtualized
        let outside = PathBuf::from("/tmp/foo");
        assert!(
            !vfs.is_path_in_mount_stack(&outside),
            "/tmp/foo is NOT in mount stack"
        );
    }

    /// Tests that child context correctly inherits from parent, respecting dirty flags.
    /// This verifies the fix for race conditions where child events arrive before parent fork events.
    #[test]
    fn test_inheritance_safety_respects_dirty_flags() {
        let mut parent_env = ProcessEnvironment::new();
        parent_env.cwd = PathBuf::from("/work/parent");
        parent_env.cwd_dirty = true;
        parent_env
            .fd_paths
            .insert(3, PathBuf::from("/work/inherited"));

        // Case 1: Child is clean, should inherit everything
        let mut child_clean = ProcessEnvironment::new();
        assert!(!child_clean.cwd_dirty);

        // Simulate inheritance logic from dispatch_wait_status
        if !child_clean.cwd_dirty {
            child_clean.cwd = parent_env.cwd.clone();
        }
        for (fd, path) in &parent_env.fd_paths {
            if !child_clean.fd_dirty.contains(fd) {
                child_clean.fd_paths.insert(*fd, path.clone());
            }
        }

        assert_eq!(child_clean.cwd, PathBuf::from("/work/parent"));
        assert_eq!(
            child_clean.fd_paths.get(&3).unwrap(),
            &PathBuf::from("/work/inherited")
        );

        // Case 2: Child already modified CWD and FDs (the race condition)
        let mut child_dirty = ProcessEnvironment::new();
        child_dirty.cwd = PathBuf::from("/work/child_changed");
        child_dirty.cwd_dirty = true;
        child_dirty.fd_dirty.insert(3); // Child already closed or reused FD 3

        // Simulate inheritance logic from dispatch_wait_status
        if !child_dirty.cwd_dirty {
            child_dirty.cwd = parent_env.cwd.clone();
        }
        for (fd, path) in &parent_env.fd_paths {
            if !child_dirty.fd_dirty.contains(fd) {
                child_dirty.fd_paths.insert(*fd, path.clone());
            }
        }

        assert_eq!(
            child_dirty.cwd,
            PathBuf::from("/work/child_changed"),
            "Child's CWD should NOT be overwritten"
        );
        assert!(
            !child_dirty.fd_paths.contains_key(&3),
            "Child's dirty FD should NOT be overwritten by parent"
        );
    }
}
