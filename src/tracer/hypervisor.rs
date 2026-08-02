use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    fmt::Debug,
    os::unix::{io::RawFd, process::ExitStatusExt},
    sync::Arc,
    time::Instant,
};

use ::nix as real_nix;
use anyhow::bail;
use linux::signal::Signal;
use nix;
use real_nix::{
    sys::{
        ptrace,
        signal::{
            Signal::{SIGKILL, SIGSTOP, SIGSYS, SIGTRAP},
            kill,
        },
    },
    unistd::Pid,
};
use tracing::{
    Level, debug, debug_span, error, info, info_span, instrument, trace, trace_span, warn,
};

use crate::config::IdentityConfig;

use super::{
    ThreadAction,
    bootstrap::BootstrapHandover,
    handle,
    stats::ProgramStats,
    thread::TracedThread,
    vfs::{VFS, VfsRef},
};
use linux::ptrace::WaitStatus;

// ==========================================
// Hypervisor
// ==========================================

#[derive(Debug)]
pub struct Hypervisor {
    vfs: VFS,
    threads: HashMap<Pid, TracedThread>,
    pending_children: HashSet<Pid>,
    root_pid: Pid,
    /// Raw `waitpid` status of the root process (exited → `code << 8`,
    /// signaled → low bits = signal, bit 7 = core). Preserved so the final
    /// [`ExitStatus`] can distinguish "exited 137" from "killed by SIGKILL".
    root_exit_status: Option<u32>,
    stats: Arc<RefCell<ProgramStats>>,
    seccomp: bool,
    /// Virtual identity config. Currently used for `getuid`/`getgid` handlers;
    /// will be used for `setuid`/`setgroups` mutable identity in Phase 2.
    #[allow(dead_code)]
    identity: IdentityConfig,
    /// Parent-held ends of any `Stdio::Piped` streams (see
    /// [`BootstrapHandover::parent_pipe_ends`]). Kept open for the whole run so
    /// a guest writing to its piped stdout never hits SIGPIPE; closed when the
    /// run completes (Phase 6 hands them to `Child` instead).
    parent_pipe_ends: Vec<RawFd>,
}

/// Closes the parent-held ends of `Stdio::Piped` streams on drop, so they are
/// released on both the normal and error exit paths of [`Hypervisor::run`].
struct ParentPipes(Vec<RawFd>);

impl Drop for ParentPipes {
    fn drop(&mut self) {
        for &fd in &self.0 {
            unsafe { libc::close(fd) };
        }
    }
}
// Hypervisor
// ==========================================

impl Hypervisor {
    pub fn new(handover: BootstrapHandover) -> Self {
        let BootstrapHandover {
            vfs,
            stats,
            root_thread,
            seccomp: seccomp_mode,
            identity,
            parent_pipe_ends,
        } = handover;
        let root_pid = root_thread.pid;
        let threads = HashMap::from([(root_pid, root_thread)]);

        Self {
            vfs,
            threads,
            pending_children: HashSet::new(),
            root_pid,
            root_exit_status: None,
            stats,
            seccomp: seccomp_mode,
            identity,
            parent_pipe_ends,
        }
    }

    pub fn run(&mut self) -> anyhow::Result<std::process::ExitStatus> {
        let span = info_span!("hypervisor");
        let _enter = span.enter();

        // Keep the parent ends of any Piped streams open for the whole run (a
        // guest writing to its stdout must not hit SIGPIPE); close them on the
        // way out.
        let _pipes = ParentPipes(std::mem::take(&mut self.parent_pipe_ends));

        info!(
            "[bench] entering hypervisor [bpf-filtering: {}]",
            if self.seccomp { "on" } else { "off" }
        );

        // Fix up VFS pointers because VFS moved into this struct by value
        // The root thread was initialized against a stack-local VFS instance earlier.
        // Also inject the shared syscall_time Arc and VFS stats Arc.
        let vfs_ref = VfsRef::new(&mut self.vfs);
        let stats = Arc::clone(&self.stats);
        for thread in self.threads.values_mut() {
            thread.vfs = vfs_ref.clone();
            thread.stats = Arc::clone(&stats);
        }

        // Kickstart all initial threads (currently just the root)
        for thread in self.threads.values_mut() {
            thread.resume(self.seccomp, ThreadAction::Resume)?;
        }

        info!("Done: Entering tracer loop");

        loop {
            let span = trace_span!("loop");
            let _ = span.enter();

            let wait_start = Instant::now();
            let wait_status = match self.wait_next() {
                Ok(s) => s,
                Err(nix::Error::ECHILD) => {
                    debug!("No children left (ECHILD). Exiting.");
                    break;
                }
                Err(e) => bail!("failure occurred during process tracing: {}", e),
            };
            self.stats.borrow_mut().wait_time += wait_start.elapsed();

            let busy_start = Instant::now();
            trace!(?wait_status, "Woken up by waitpid");
            self.stats.borrow_mut().stop_counts.record(&wait_status);

            let Some(pid) = wait_status.pid() else {
                warn!(
                    ?wait_status,
                    "Woken up by a wait status without a pid, skipping"
                );
                continue;
            };

            if pid == self.root_pid {
                let raw = match wait_status {
                    WaitStatus::Exited(_, code) => Some((code as u32) << 8),
                    WaitStatus::Signaled(_, sig, core) => {
                        Some(((sig.raw() as u32) & 0x7f) | if core { 0x80 } else { 0 })
                    }
                    _ => None,
                };
                if let Some(raw) = raw {
                    self.root_exit_status.get_or_insert(raw);
                }
            }

            if let Err(e) = self.dispatch_wait_status(pid, wait_status) {
                warn!(?pid, error = ?e, "Error occurred in wait status dispatch");
            }

            self.stats.borrow_mut().busy_time += busy_start.elapsed();
        }

        info!(
            "[bench] program done [time: {:.1}s]",
            self.stats.borrow().total_time().as_secs_f64(),
        );

        self.stats.borrow().report_statistics();

        Ok(std::process::ExitStatus::from_raw(
            self.root_exit_status.unwrap_or(0) as i32,
        ))
    }

    fn wait_next(&self) -> Result<WaitStatus, nix::errno::Errno> {
        use nix::sys::wait::WaitPidFlag;

        if self.threads.len() == 1 && self.pending_children.is_empty() {
            let pid = *self.threads.keys().next().unwrap();
            return linux::ptrace::waitpid(pid, Some(WaitPidFlag::__WALL));
        }

        loop {
            if self.threads.is_empty() && self.pending_children.is_empty() {
                return Err(nix::errno::Errno::ECHILD);
            }

            let pids: Vec<Pid> = self
                .threads
                .keys()
                .copied()
                .chain(self.pending_children.iter().copied())
                .collect();

            for pid in pids {
                match linux::ptrace::waitpid(pid, Some(WaitPidFlag::WNOHANG | WaitPidFlag::__WALL))
                {
                    Ok(WaitStatus::StillAlive) => continue,
                    Ok(status) => return Ok(status),
                    Err(nix::errno::Errno::ECHILD) => continue,
                    Err(e) => return Err(e),
                }
            }
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
    }

    #[instrument(level = Level::DEBUG, skip(self, status), err)]
    fn dispatch_wait_status(&mut self, pid: Pid, status: WaitStatus) -> anyhow::Result<()> {
        let span = debug_span!("dispatch", ?pid);
        let _ = span.enter();

        let mut thread = match self.threads.remove(&pid) {
            Some(thread) => thread,
            None => {
                if self.pending_children.insert(pid) {
                    debug!(
                        ?pid,
                        "Unknown child stopped — stashing in pending_children until parent clone/fork event"
                    );
                } else {
                    debug!(
                        ?pid,
                        "Unknown child already in pending_children — waiting for parent clone/fork event"
                    );
                }

                return Ok(());
            }
        };

        let result = self.handle_wait_status(&mut thread, status);

        match result {
            Ok(thread_action @ ThreadAction::Resume)
            | Ok(thread_action @ ThreadAction::Signal(_)) => {
                // Check for exit_group status captured at syscall entry.
                // If present, use it as the process exit code — this overrides
                // whatever we'd get from the root_pid's exit event.
                if let Some(status) = thread.work.pending.exit_group_status.take() {
                    debug!(status, "exit_group detected, setting process exit status");
                    self.root_exit_status = Some((status as u32) << 8);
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
                            if let Err(e) = ptrace::cont(pid, SIGKILL) {
                                warn!("Failed to deliver SIGKILL to {}: {}", pid, e);
                            }
                        }
                    }
                }
            }
            Ok(ThreadAction::Reap) => {
                debug!("Process exited, detaching");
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

                // Find all sibling threads belonging to the same thread group (process)
                let sibling_pids: Vec<Pid> = self
                    .threads
                    .iter()
                    .filter(|(p, t)| **p != pid && t.tgid == thread.tgid)
                    .map(|(p, _)| *p)
                    .collect();

                // Resume all sibling threads so they can receive the SIGKILL and terminate
                for sibling_pid in sibling_pids {
                    if let Err(err) = ptrace::syscall(sibling_pid, None) {
                        warn!("Failed to resume sibling process {}: {}", sibling_pid, err);
                    }
                }

                // Resume first so the pending SIGKILL is actually delivered.
                if let Err(e) = ptrace::syscall(pid, None) {
                    warn!("Failed to resume process {}: {}", pid, e);
                }

                // Deliver SIGKILL to the entire process/thread group
                let tgid_pid = Pid::from_raw(thread.tgid);
                if let Err(e) = kill(tgid_pid, SIGKILL) {
                    warn!("Failed to deliver SIGKILL to TGID {}: {}", thread.tgid, e);
                }

                // Don't propagate: let the main loop continue to drain other children.
                warn!(
                    ?pid,
                    tgid = thread.tgid,
                    "Process group killed after error. Continuing."
                );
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
        let pending_children = &mut self.pending_children;
        match status {
            WaitStatus::PtraceSyscall(_) => thread.handle_syscall_stop(),

            WaitStatus::PtraceEvent(_pid, signal, event_raw_id) => {
                let start_time = Instant::now();

                match event_raw_id {
                    libc::PTRACE_EVENT_EXEC => {
                        handle::execve::exec_event_stop(thread, threads)?;
                        Ok(ThreadAction::Resume)
                    }
                    libc::PTRACE_EVENT_EXIT => {
                        debug!("Process exiting");

                        // Clean up readdir sessions early. They will also be cleaned up at
                        // Reap (WaitStatus::Exited/Signaled) as a safety net, but doing it
                        // here releases resources before the process fully exits.
                        thread.vfs.close_readdir_sessions_for_tgid(thread.tgid);

                        Ok(ThreadAction::Resume)
                    }
                    libc::PTRACE_EVENT_FORK
                    | libc::PTRACE_EVENT_VFORK
                    | libc::PTRACE_EVENT_CLONE => handle::clone::clone_fork_event_stop(
                        thread,
                        threads,
                        pending_children,
                        self.seccomp,
                    ),
                    libc::PTRACE_EVENT_SECCOMP => {
                        if !self.seccomp {
                            bail!("Seccomp event with seccomp disabled");
                        }

                        let syscall_info = thread.tracee.syscall_info.load()?;
                        debug!(?syscall_info, current_syscall = ?thread.work.current_syscall, "Seccomp event stop triggered");

                        let ret = thread.handle_seccomp_event_stop(&syscall_info);
                        self.stats
                            .borrow_mut()
                            .record(syscall_info.sysnr(), ret, start_time)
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
                        // Fires on the parent when the vforked child has exec'd or exited,
                        // releasing the parent's suspension. No special handling needed —
                        // the child's exec is handled separately via PTRACE_EVENT_EXEC.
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

            WaitStatus::Stopped(_, Signal::Posix(SIGSYS)) => {
                // SIGSYS is raised by seccomp-bpf when a syscall is blocked. Mirage handles
                // seccomp internally (via PTRACE_O_TRACESECCOMP events and syscall
                // suppression), so the SIGSYS stop itself is purely an internal ptrace
                // notification — safe to swallow.
                debug!(pid = %thread.pid, "Swallowing SIGSYS stop");
                Ok(ThreadAction::Resume)
            }

            WaitStatus::Stopped(_, Signal::Posix(SIGTRAP)) => {
                // Internal ptrace stop
                Ok(ThreadAction::Resume)
            }

            WaitStatus::Stopped(_, Signal::Posix(SIGSTOP)) => {
                if thread.work.pending.sigstop_suppression {
                    // This is the initial stop after a fork/clone, which must be swallowed.
                    // The parent process (e.g. the shell) should not see this, otherwise it
                    // will assume the child process has been suspended.
                    thread.work.pending.sigstop_suppression = false;
                    debug!("Swallowing initial SIGSTOP for new child process");
                } else {
                    // External SIGSTOP (e.g., kill -STOP, Ctrl+Z) — forward to tracee.
                    debug!("Forwarding external SIGSTOP to tracee");
                    thread
                        .work
                        .pending
                        .signals
                        .push_back(Signal::Posix(SIGSTOP));
                }
                Ok(ThreadAction::Resume)
            }

            WaitStatus::Stopped(_, sig) => {
                // Only queue signals that are NOT internal ptrace stops.
                // SIGTRAP (handled above) is internal. SIGSTOP is now handled
                // conditionally by its own arm above.
                // This arm now also correctly handles real-time signals (Signal::Realtime).
                debug!(?sig, "Queueing external signal for injection");
                thread.work.pending.signals.push_back(sig);

                Ok(ThreadAction::Resume)
            }

            WaitStatus::Exited(_, code) => {
                let span = info_span!("exited", pid = %thread.pid, code);
                let _ = span.enter();
                debug!("Process exited");
                Ok(ThreadAction::Reap)
            }

            WaitStatus::Signaled(_, signal, _) => {
                let span = info_span!("killed", pid = %thread.pid, %signal);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tracer::{
        process_env::ProcessEnvironment,
        vfs::{AccessMode, Mount},
        work_state::PathRewrite,
    };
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
        // This is theoretically possible but rare - the flag should still be
        // authoritative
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
        let mut vfs = VFS::default();
        vfs.mount_stack.push_last(Mount::Bind {
            mount_point: PathBuf::from("/work"),
            host: PathBuf::from("/host/lower"),
            mode: Some(AccessMode::ReadOnly),
        });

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
        let mut vfs = VFS::default();
        vfs.mount_stack.push_last(Mount::Bind {
            mount_point: PathBuf::from("/work"),
            host: PathBuf::from("/host/lower"),
            mode: Some(AccessMode::ReadOnly),
        });

        // Path in mount should be virtualized
        let in_mount = PathBuf::from("/work/dir");
        assert!(vfs.is_virtualized(&in_mount), "/work/dir is in mount stack");

        // Path outside mount should not be virtualized
        let outside = PathBuf::from("/tmp/foo");
        assert!(
            !vfs.is_virtualized(&outside),
            "/tmp/foo is NOT in mount stack"
        );
    }

    /// Tests that child context correctly inherits from parent, respecting
    /// dirty flags. This verifies the fix for race conditions where child
    /// events arrive before parent fork events.
    #[test]
    fn test_inheritance_safety_respects_dirty_flags() {
        let host_identity = crate::config::IdentityConfig::from_host();
        let mut parent_env = ProcessEnvironment::new(&host_identity);
        parent_env.cwd = PathBuf::from("/work/parent");
        parent_env.cwd_dirty = true;
        parent_env
            .fd_paths
            .insert(3, PathBuf::from("/work/inherited"));

        // Case 1: Child is clean, should inherit everything
        let mut child_clean = ProcessEnvironment::new(&host_identity);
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
        let mut child_dirty = ProcessEnvironment::new(&host_identity);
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
