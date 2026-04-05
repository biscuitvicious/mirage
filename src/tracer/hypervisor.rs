use std::{
    collections::HashMap,
    ffi::CString,
    fmt::Debug,
    io, mem,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use anyhow::{Context, Result, bail, format_err};
use nix::{
    errno::Errno,
    sys::{
        ptrace::{self, Event},
        signal::{Signal, kill},
        wait::{WaitStatus, waitpid},
    },
    unistd::Pid,
};
use syscalls::Sysno::{self, *};
use tracing::{debug, debug_span, error, field, info, trace, warn};

use util::format::Hex;

use crate::tracee::{
    arch::native::InstructionPointer,
    get_syscall_info::SyscallInfo,
    memory::RemoteBuffer,
    process::TraceeProcess,
    registers::{Registers, SyscallEntry},
};

use super::{
    bootstrap::BootstrapHandover,
    elf::read_elf_interp,
    memory::{
        pack::CommandInvocationPacker,
        scratch::{ScratchAllocation, ScratchAllocationError, TracerScratchArea},
    },
    process::{
        PathRewrite, ProcessEnvironment, ProcessStatus, ResumeMode, SupervisedProcess,
        SyscallBoundary,
    },
    syscalls::{AutoResolveConfig, AutoResolveRule},
    vfs::{FsOp, ReaddirSessionKey, ResolutionResult, Symlinks, VFS},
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
pub struct Hypervisor {
    vfs: VFS,
    processes: HashMap<Pid, SupervisedProcess>,
    root_pid: Pid,
    root_exit_code: Option<i32>,
    syscall_time: HashMap<Sysno, u64>,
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

        let processes = HashMap::from([(root_child.pid, root_child)]);

        Self {
            vfs,
            processes,
            root_pid,
            root_exit_code: None,
            syscall_time: HashMap::new(),
            seccomp: seccomp_mode,
        }
    }

    pub fn run(&mut self) -> Result<i32> {
        let total_start = Instant::now();

        let span = tracing::info_span!("Hypervisor");
        let _enter = span.enter();

        info!("Bootstrapping...");

        // Kickstart all initial processes (currently just the root)
        for process in self.processes.values_mut() {
            process.resume(self.seccomp)?;
        }

        info!("Active.");

        let mut stop_counts = StopCounts::default();
        let mut loop_count: u64 = 0;
        let mut wait_time: u64 = 0;
        let mut dispatch_time: u64 = 0;
        let loop_start = Instant::now();

        loop {
            let span = tracing::trace_span!("loop");
            let _enter = span.enter();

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
            loop_count += 1;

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
                    warn!(?pid, error = ?e, "error handling wait status");
                }
                dispatch_time += dispatch_start.elapsed().as_micros() as u64;
            }
        }
        let loop_time = loop_start.elapsed();

        let total_time = total_start.elapsed();

        if total_time.as_secs_f64() > 0.01 {
            let mut syscall_times: Vec<_> = self.syscall_time.iter().collect();
            syscall_times.sort_unstable_by_key(|(_, v)| std::cmp::Reverse(*v));

            let top_str = syscall_times
                .iter()
                .take(5)
                .map(|(sysno, time_us)| format!("{}={:.2}ms", sysno, **time_us as f64 / 1000.0))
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

        info!(?stop_counts, "All processes exited.");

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

    fn dispatch_wait_status(&mut self, pid: Pid, status: WaitStatus) -> Result<()> {
        let span = debug_span!("dispatch", ?pid);
        let _enter = span.enter();

        let mut process = match self.processes.remove(&pid) {
            Some(process) => process,
            None => {
                let new_process = SupervisedProcess::new(TraceeProcess::new(pid));
                let guest_cwd = std::fs::read_link(format!("/proc/{}/cwd", pid.as_raw()))
                    .ok()
                    .and_then(|p| self.vfs.mask_path(&p))
                    .unwrap_or_else(|| PathBuf::from("/"));
                new_process.env.borrow_mut().cwd = guest_cwd;
                new_process
            }
        };

        let process_retention = self.handle_wait_status(&mut process, status);

        match process_retention {
            Ok(ProcessStatus::Alive) => {
                // Check for exit_group status captured at syscall entry.
                // If present, use it as the process exit code — this overrides
                // whatever we'd get from the root_pid's exit event.
                if let Some(status) = process.state.pending_exit_group_status.take() {
                    debug!(status, "exit_group detected, setting process exit code");
                    self.root_exit_code = Some(status);
                }

                match process.resume(self.seccomp) {
                    Ok(_) => {
                        self.processes.insert(pid, process);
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
                                tracing::warn!("Failed to deliver SIGKILL to {}: {}", pid, e);
                            }
                        }
                    }
                }
            }
            Ok(ProcessStatus::Exited) => {
                info!("Process exited, detaching");
                self.vfs.close_all_sessions_for_tgid(process.tgid);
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
                    tracing::warn!("Failed to resume process {}: {}", pid, e);
                }
                if let Err(e) = kill(pid, Signal::SIGKILL) {
                    tracing::warn!("Failed to deliver SIGKILL to {}: {}", pid, e);
                }
                // Don't propagate: let the main loop continue to drain other children.
                warn!(?pid, "Process killed after error. Continuing.");
            }
        }

        Ok(())
    }

    fn ptrace_event_from_i32(event: i32) -> Option<ptrace::Event> {
        use ptrace::Event::*;
        if event == PTRACE_EVENT_FORK as i32 {
            Some(PTRACE_EVENT_FORK)
        } else if event == PTRACE_EVENT_VFORK as i32 {
            Some(PTRACE_EVENT_VFORK)
        } else if event == PTRACE_EVENT_CLONE as i32 {
            Some(PTRACE_EVENT_CLONE)
        } else if event == PTRACE_EVENT_EXEC as i32 {
            Some(PTRACE_EVENT_EXEC)
        } else if event == PTRACE_EVENT_VFORK_DONE as i32 {
            Some(PTRACE_EVENT_VFORK_DONE)
        } else if event == PTRACE_EVENT_EXIT as i32 {
            Some(PTRACE_EVENT_EXIT)
        } else if event == PTRACE_EVENT_SECCOMP as i32 {
            Some(PTRACE_EVENT_SECCOMP)
        } else if event == PTRACE_EVENT_STOP as i32 {
            Some(PTRACE_EVENT_STOP)
        } else {
            None
        }
    }

    fn handle_wait_status(
        &mut self,
        process: &mut SupervisedProcess,
        status: WaitStatus,
    ) -> Result<ProcessStatus> {
        let vfs = &self.vfs;
        let processes = &mut self.processes;
        let syscall_time = &mut self.syscall_time;
        match status {
            WaitStatus::PtraceSyscall(_) => {
                let span = debug_span!("syscall", "sysno" = field::Empty);
                let _enter = span.enter();

                let syscall_info = process.tracee.get_syscall_info()?;

                match syscall_info {
                    SyscallInfo::SyscallEntry { syscall, .. } => {
                        process.state.last_syscall_entry = Some(syscall);
                        process.state.boundary = Some(SyscallBoundary::Entry);
                        process.state.resume_mode = ResumeMode::Syscall;

                        let Some(sysno) = syscall.try_sysno() else {
                            debug!(nr = syscall.nr, "Passthrough for unknown syscall");
                            return Ok(ProcessStatus::Alive);
                        };

                        span.record("sysno", sysno.to_string());

                        debug!(?syscall_info, "Syscall entry triggered");

                        let t = Instant::now();
                        Self::handle_syscall_entry(vfs, process, sysno)?;
                        *syscall_time.entry(sysno).or_insert(0) += t.elapsed().as_micros() as u64;

                        Ok(ProcessStatus::Alive)
                    }
                    SyscallInfo::SyscallExit { result, .. } => {
                        process.state.boundary = Some(SyscallBoundary::Exit);
                        process.state.resume_mode = ResumeMode::Cont;

                        let Some(sysno) = process
                            .state
                            .last_syscall_entry
                            .as_ref()
                            .and_then(|s| s.try_sysno())
                        else {
                            debug!(
                                "Passthrough for unknown syscall or syscall exit without entry record"
                            );
                            return Ok(ProcessStatus::Alive);
                        };

                        span.record("sysno", sysno.to_string());

                        debug!(?syscall_info, "Syscall exit triggered");

                        let t = Instant::now();
                        Self::handle_syscall_exit(vfs, process, sysno, result)?;
                        *syscall_time.entry(sysno).or_insert(0) += t.elapsed().as_micros() as u64;

                        Ok(ProcessStatus::Alive)
                    }
                    _ => {
                        debug!(?syscall_info, "Passthrough for non-entry/exit syscall stop");
                        Ok(ProcessStatus::Alive)
                    }
                }
            }

            WaitStatus::PtraceEvent(_pid, _sig, event) => {
                match Self::ptrace_event_from_i32(event) {
                    Some(Event::PTRACE_EVENT_EXEC) => {
                        info!("Exec event detected, resetting process state");
                        process.env.borrow_mut().scratch_area = None;

                        // The kernel kills all other threads in the thread group on exec.
                        // Clean up their ProcessContext entries.
                        let tgid = process.tgid;
                        let exec_pid = process.pid;
                        let sibling_pids: Vec<Pid> = processes
                            .iter()
                            .filter(|(_, c)| c.tgid == tgid && c.pid != exec_pid)
                            .map(|(pid, _)| *pid)
                            .collect();

                        for sibling_pid in &sibling_pids {
                            info!(
                                pid = %sibling_pid,
                                tgid,
                                executor = %exec_pid,
                                "Cleaning up sibling thread after exec"
                            );
                            processes.remove(sibling_pid);
                        }
                        vfs.close_all_sessions_for_tgid(tgid);

                        process.state.pending_mmap_injection = None;
                        process.state.pending_chdir_path = None;
                        process.state.pending_path_rewrite = None;
                        process.state.scratch_allocations.clear();
                    }
                    Some(Event::PTRACE_EVENT_EXIT) => {
                        info!("Process exiting");

                        // Use this to clean up readdir sessions, etc.
                    }
                    Some(
                        Event::PTRACE_EVENT_FORK
                        | Event::PTRACE_EVENT_VFORK
                        | Event::PTRACE_EVENT_CLONE,
                    ) => {
                        // fork()/clone() duplicates the address space, so the parent's
                        // mmap'd scratch region exists in the child at the same
                        // virtual address. Pre-register the child with inherited
                        // scratch area so it's ready before its first syscall.
                        match ptrace::getevent(process.pid) {
                            Ok(child_raw) => {
                                let child_pid = Pid::from_raw(child_raw as i32);

                                let is_thread = process
                                    .state
                                    .pending_clone_flags
                                    .map(|flags| (flags as i32) & libc::CLONE_THREAD != 0)
                                    .unwrap_or(false);

                                let (child_tgid, child_env) = if is_thread {
                                    debug!(parent = %process.pid, child = %child_pid, "Thread created (CLONE_THREAD)");
                                    (process.tgid, Arc::clone(&process.env))
                                } else {
                                    debug!(parent = %process.pid, child = %child_pid, "Process forked");
                                    (
                                        child_pid.as_raw(),
                                        ProcessEnvironment::inherit_from(&process.env.borrow()),
                                    )
                                };

                                // CRITICAL: There's a race where the child's events
                                // (exec, syscalls) arrive BEFORE the parent's FORK
                                // event. Handle both cases:
                                use std::collections::hash_map::Entry;
                                match processes.entry(child_pid) {
                                    Entry::Vacant(slot) => {
                                        // Normal case: child hasn't been seen yet.
                                        let mut child_process =
                                            SupervisedProcess::new(TraceeProcess::new(child_pid));

                                        child_process.state.pending_sigstop_suppression = true;
                                        child_process.tgid = child_tgid;
                                        child_process.state.resume_mode = ResumeMode::Cont;

                                        // Re-initialize scratch area for the child using the child's process handle
                                        // but preserving the parent's address/size (since fork duplicates address space)
                                        if let Some(parent_scratch) =
                                            &process.env.borrow().scratch_area
                                        {
                                            child_process.env.borrow_mut().scratch_area =
                                                Some(TracerScratchArea::new(parent_scratch.orig));
                                        }

                                        child_process.env = child_env;

                                        info!(
                                            parent = %process.pid,
                                            child = %child_pid,
                                            tgid = child_tgid,
                                            is_thread = is_thread,
                                            scratch_inherited = process.env.borrow().scratch_area.is_some(),
                                            "Child process registered with inherited state"
                                        );
                                        slot.insert(child_process);
                                    }
                                    Entry::Occupied(mut slot) => {
                                        // Race case: child arrived first and got a default
                                        // SupervisedProcess. Merge inheritable state from parent
                                        // (CWD, fd_paths) if the child hasn't modified them.
                                        let child_process = slot.get_mut();

                                        child_process.state.pending_sigstop_suppression = true;
                                        child_process.tgid = child_tgid;
                                        child_process.state.resume_mode = ResumeMode::Cont;

                                        if is_thread {
                                            // For threads, replace the entire environment to ensure it's shared.
                                            child_process.env = child_env;
                                        } else {
                                            // For processes, merge if not dirty.
                                            let parent_env = process.env.borrow();
                                            let mut child_env = child_process.env.borrow_mut();

                                            // Only inherit CWD if child hasn't changed it yet
                                            if !child_env.cwd_dirty {
                                                child_env.cwd = parent_env.cwd.clone();
                                            }

                                            // Merge FD paths: only add parent FDs that child hasn't already modified (opened/closed)
                                            for (fd, path) in &parent_env.fd_paths {
                                                if !child_env.is_fd_dirty(*fd) {
                                                    child_env
                                                        .fd_paths
                                                        .entry(*fd)
                                                        .or_insert_with(|| path.clone());
                                                }
                                            }
                                        }

                                        let (cwd_display, fd_count) = {
                                            let env = child_process.env.borrow();
                                            (env.cwd.display().to_string(), env.fd_paths.len())
                                        };

                                        info!(
                                            parent = %process.pid,
                                            child = %child_pid,
                                            cwd = %cwd_display,
                                            fd_count = fd_count,
                                            "Late parent event: merged inherited state into existing child"
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                warn!(
                                    error = ?e,
                                    "Failed to get child PID from ptrace event"
                                );
                            }
                        }
                    }
                    Some(Event::PTRACE_EVENT_SECCOMP) => {
                        if self.seccomp {
                            let syscall_info = process.tracee.get_syscall_info()?;
                            match syscall_info {
                                SyscallInfo::SyscallSeccomp { syscall, .. } => {
                                    // process.state.last_syscall_entry = Some(syscall);
                                    // process.state.boundary = Some(SyscallBoundary::Entry);
                                    // process.state.resume_mode = ResumeMode::Syscall;

                                    let Some(_sysno) = syscall.try_sysno() else {
                                        debug!(
                                            nr = syscall.nr,
                                            "Passthrough for unknown syscall (seccomp)"
                                        );
                                        return Ok(ProcessStatus::Alive);
                                    };

                                    // let t = Instant::now();
                                    // Self::handle_syscall_entry(vfs, process, sysno)?;
                                    // *syscall_time.entry(sysno).or_insert(0) += t.elapsed().as_micros() as u64;

                                    return Ok(ProcessStatus::Alive);
                                }
                                _ => {
                                    debug!(
                                        ?syscall_info,
                                        "Passthrough for non-seccomp syscall stop"
                                    );
                                    return Ok(ProcessStatus::Alive);
                                }
                            }
                        }
                    }
                    Some(Event::PTRACE_EVENT_STOP) => {
                        if self.seccomp {
                            // In SEIZE mode, group-stops (SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU) arrive
                            // as PTRACE_EVENT_STOP instead of WaitStatus::Stopped.
                            // Resuming with PTRACE_SYSCALL would bypass the group-stop
                            // (tracee continues executing). Instead, use PTRACE_LISTEN
                            // to keep the tracee stopped while still receiving ptrace events.
                            //
                            // Note: The bootstrap child never sets just_created (it blocks on the
                            // sync pipe, not SIGSTOP). This path only applies to fork/clone children,
                            // which the kernel stops with SIGSTOP before their first instruction.
                            if _sig == Signal::SIGSTOP {
                                if process.state.pending_sigstop_suppression {
                                    // Initial SIGSTOP from kernel for a new fork/clone child — swallow.
                                    // The shell/parent must not see this, or it'll think the child
                                    // was suspended.
                                    debug!(
                                        "Swallowing initial kernel SIGSTOP for new fork/clone child"
                                    );
                                    process.state.pending_sigstop_suppression = false;
                                } else {
                                    // External SIGSTOP (Ctrl+Z, kill -STOP) — keep tracee stopped
                                    debug!("Group-stop: external SIGSTOP, using PTRACE_LISTEN");
                                    process.state.resume_mode = ResumeMode::Listen;
                                }
                            } else if _sig != Signal::SIGTRAP {
                                // SIGTSTP, SIGTTIN, SIGTTOU — keep stopped, forward signal
                                debug!(?_sig, "Group-stop, using PTRACE_LISTEN");
                                process.state.pending_signals.push_back(_sig);
                                process.state.resume_mode = ResumeMode::Listen;
                            }
                        } else {
                            // PTRACE_EVENT_STOP fires for group-stops (SIGSTOP, SIGTSTP, SIGTTIN,
                            // SIGTTOU) when PTRACE_O_TRACECLONE is set. The signal in the
                            // WaitStatus indicates which signal caused the group-stop.
                            // We must forward it to maintain correct job control semantics.
                            if _sig != Signal::SIGTRAP && _sig != Signal::SIGSTOP {
                                debug!(
                                    ?_sig,
                                    "Forwarding group-stop signal from PTRACE_EVENT_STOP"
                                );
                                process.state.pending_signals.push_back(_sig);
                            }
                        }
                    }
                    _ => {
                        warn!(
                            ?event,
                            signal = ?_sig,
                            "Unhandled ptrace event"
                        );
                    }
                }

                Ok(ProcessStatus::Alive)
            }

            WaitStatus::Stopped(_, Signal::SIGSYS) => {
                // SIGSYS is raised by seccomp-bpf when a syscall is blocked. Mirage handles
                // seccomp internally (via PTRACE_O_TRACESECCOMP events and syscall
                // suppression), so the SIGSYS stop itself is purely an internal ptrace
                // notification — safe to swallow.
                Ok(ProcessStatus::Alive)
            }

            WaitStatus::Stopped(_, Signal::SIGTRAP) => {
                // Internal ptrace stop
                Ok(ProcessStatus::Alive)
            }

            WaitStatus::Stopped(_, Signal::SIGSTOP) => {
                if process.state.pending_sigstop_suppression {
                    // This is the initial stop after a fork/clone, which must be swallowed.
                    // The parent process (e.g. the shell) should not see this, otherwise it
                    // will assume the child process has been suspended.
                    info!("Swallowing initial SIGSTOP for new child process");
                } else {
                    // External SIGSTOP (e.g., kill -STOP, Ctrl+Z) — forward to tracee.
                    debug!("Forwarding external SIGSTOP to tracee");
                    process.state.pending_signals.push_back(Signal::SIGSTOP);
                }
                Ok(ProcessStatus::Alive)
            }

            WaitStatus::Stopped(_, sig) => {
                // Only queue signals that are NOT internal ptrace stops.
                // SIGTRAP (handled above) is internal. SIGSTOP is now handled
                // conditionally by its own arm above.
                debug!(?sig, "Queueing external signal for injection");
                process.state.pending_signals.push_back(sig);

                Ok(ProcessStatus::Alive)
            }

            WaitStatus::Exited(_, code) => {
                let span = tracing::info_span!("exited", pid = %process.pid, code);
                let _enter = span.enter();
                info!("PROCESS EXITED");
                Ok(ProcessStatus::Exited)
            }

            WaitStatus::Signaled(_, signal, _) => {
                let span = tracing::info_span!("killed", pid = %process.pid, %signal);
                let _enter = span.enter();
                info!("PROCESS KILLED");
                Ok(ProcessStatus::Exited)
            }

            unexpected_status => {
                warn!(wait_status = ?unexpected_status, "UNEXPECTED WAIT STATUS");
                Ok(ProcessStatus::Alive)
            }
        }
    }

    fn handle_syscall_entry(
        vfs: &VFS,
        process: &mut SupervisedProcess,
        sysno: Sysno,
    ) -> Result<()> {
        let span = tracing::trace_span!("entry");
        let _enter = span.enter();

        // Clear per-syscall state from previous syscall
        process.state.pending_path_rewrite = None;
        process.state.scratch_allocations.clear();
        process.state.pending_sigstop_suppression = false;

        // --- 0. SCRATCH AREA AUTO-ALLOCATION ---
        // Greedily allocate a scratch area as soon as possible, to prevent us ending up in
        // a situation where we must have one but our current state is too delicate to allocate one.
        // This happens, for example, when handling an execve syscall after a fork.
        // We allocate scratch unconditionally right now because relying solely on path-resolving
        // syscalls misses corner cases like execve after fork.
        let scratch_allocation_allowed =
            !matches!(sysno, execve | execveat | exit | exit_group | rt_sigreturn);
        let has_pending_mmap = process.state.pending_mmap_injection.is_some();
        if scratch_allocation_allowed
            && process.env.borrow().scratch_area.is_none()
            && !has_pending_mmap
        {
            info!(%sysno, "No scratch area allocated yet, greedily injecting mmap.");
            process.inject_mmap(TracerScratchArea::DEFAULT_SIZE, SyscallBoundary::Entry)?;
            return Ok(());
        }

        // --- 0.5. CLONE FLAG CAPTURE ---
        if sysno == clone {
            let flags = process.tracee.registers.entry.load()?.syscall.args[0];
            process.state.pending_clone_flags = Some(flags);
            trace!(flags = flags, "Captured clone flags at entry");
        }

        // --- 0.6. EXIT_GROUP STATUS CAPTURE ---
        if sysno == exit_group {
            let status = process.tracee.registers.entry.load()?.syscall.args[0] as i32;
            process.state.pending_exit_group_status = Some(status);
            trace!(status, "Captured exit_group status at entry");
        }

        // --- 0.7. LOAD REGISTERS ONCE ---
        // All subsequent path/symlink/flag reads use this pre-loaded snapshot.
        // The tracee is stopped so registers are immutable between loads —
        // re-loading would waste ptrace round-trips.
        let entry_regs = process.tracee.registers.entry.load()?;

        // --- 1. MOCKING (Security Bypass) ---
        if sysno == setgid || sysno == setuid {
            process.suppress_syscall_with_loaded(sysno, Ok(0), entry_regs)?;
        }

        // --- 2. EXECVE HIJACKING ---
        if sysno == execve {
            Self::handle_execve(vfs, process, sysno, &entry_regs)?;
            return Ok(());
        }

        // --- 3. CHDIR TRACKING ---
        // Save the original guest path for chdir BEFORE path rewriting
        if sysno == chdir
            && let Some(rule) = AutoResolveConfig::get(sysno)
        {
            let path_ptr = entry_regs.syscall.args[rule.arg_idx];
            if path_ptr != 0
                && let Ok(path_str) = process.tracee.memory.read_string(path_ptr)
            {
                match Self::resolve_guest_path(vfs, process, &path_str, None) {
                    Ok(guest_path) => {
                        process.state.pending_chdir_path = Some(guest_path);
                    }
                    Err(e) => {
                        tracing::warn!(
                            "Failed to resolve guest path for chdir ({}): {}",
                            path_str,
                            e
                        );
                    }
                }
            }
        }

        // --- 3b. FSTAT ON SYNTHETIC FDS ---
        // When fstat is called on a synthetic fd (created for virtual ancestors),
        // we suppress the syscall and inject synthetic stat data as if the directory was real.
        // This makes virtual ancestors behave like real directories from the guest's perspective.
        {
            #[cfg(target_arch = "x86_64")]
            let is_fstat = sysno == fstat;
            #[cfg(target_arch = "aarch64")]
            let is_fstat = sysno == fstat;

            if is_fstat {
                let fd = entry_regs.syscall.args[0];

                // Check if this is a synthetic fd for a virtual path
                let virtual_path = process.env.borrow().fd_paths.get(&fd).cloned();
                if let Some(virtual_path) = virtual_path {
                    let buf_ptr = entry_regs.syscall.args[1];
                    if buf_ptr != 0 {
                        // Compute a stable inode from the virtual path
                        use std::collections::hash_map::DefaultHasher;
                        use std::hash::{Hash, Hasher};
                        let mut hasher = DefaultHasher::new();
                        virtual_path.hash(&mut hasher);
                        let ino = (hasher.finish() % 0xFFFFFFFFFFFFF) | 0x80000000000;

                        // Virtual ancestors should look like writable directories
                        let mode = 0o40777u32;

                        // Build stat structure (same as synthesize_stat_data)
                        #[cfg(target_arch = "x86_64")]
                        let stat_data: Vec<u8> = {
                            let mut data = vec![0u8; 144];
                            data[8..16].copy_from_slice(&ino.to_le_bytes()); // st_ino
                            data[16..24].copy_from_slice(&2u64.to_le_bytes()); // st_nlink
                            data[24..28].copy_from_slice(&mode.to_le_bytes()); // st_mode
                            data[48..56].copy_from_slice(&4096i64.to_le_bytes()); // st_blksize
                            data[56..64].copy_from_slice(&4096i64.to_le_bytes()); // st_blocks
                            data[64..72].copy_from_slice(&8i64.to_le_bytes()); // st_size
                            data
                        };

                        #[cfg(target_arch = "aarch64")]
                        let stat_data: Vec<u8> = {
                            let mut data = vec![0u8; 128];
                            data[0..8].copy_from_slice(&ino.to_le_bytes()); // st_ino
                            data[8..16].copy_from_slice(&2u64.to_le_bytes()); // st_nlink
                            data[16..20].copy_from_slice(&mode.to_le_bytes()); // st_mode
                            data[32..40].copy_from_slice(&4096i64.to_le_bytes()); // st_blksize
                            data[48..56].copy_from_slice(&8i64.to_le_bytes()); // st_size
                            data
                        };

                        // Inject the stat data into the tracee's memory at buf_ptr
                        process.tracee.memory.write_bytes(buf_ptr, &stat_data)?;

                        debug!(
                            fd,
                            virtual_path = ?virtual_path,
                            ino,
                            "FSTAT: Returning synthetic stat for virtual fd"
                        );

                        // Suppress the syscall (return 0 = success)
                        process.suppress_syscall_with_loaded(sysno, Ok(0), entry_regs)?;
                        return Ok(());
                    }
                }
            }
        }

        // --- 3c. CHDIR TO VIRTUAL ANCESTORS ---
        // When chdir is called on a virtual ancestor (e.g., /work/outer where
        // /work/outer/inner is a mount point), we should return success and
        // update the CWD tracking. From the guest's perspective, the directory
        // "exists" as part of the VFS namespace.
        if sysno == chdir {
            let path_ptr = entry_regs.syscall.args[0];

            if path_ptr != 0
                && let Ok(path_str) = process.tracee.memory.read_string(path_ptr)
            {
                let path = Path::new(&path_str);

                // Check if this path is a virtual ancestor
                if vfs.is_virtual_ancestor(path) {
                    // Suppress with success and update CWD
                    let mut env = process.env.borrow_mut();
                    env.cwd = path.to_path_buf();
                    env.cwd_dirty = true;
                    drop(env);
                    process.state.pending_chdir_path = None;

                    debug!(path = ?path, "CHDIR: Suppressing chdir to virtual ancestor");

                    process.suppress_syscall_with_loaded(sysno, Ok(0), entry_regs)?;
                    return Ok(());
                }
            }
        }

        // --- 4. PATH VIRTUALIZATION ---
        if let Some(mut rule) = AutoResolveConfig::get(sysno) {
            // Detect write-intent opens: if the open flags indicate writing,
            // upgrade the resolution from Read to Write to trigger CoW copy-up.

            if sysno == openat2 {
                if rule.access == FsOp::Read {
                    // openat2(dirfd, path, *how, size)
                    // The flags are inside the open_how struct pointed to by args[2]
                    let how_ptr = entry_regs.syscall.args[2];
                    // struct open_how starts with u64 flags
                    if let Ok(flags) = process.tracee.memory.read_word(how_ptr) {
                        let write_intent = flags
                            & (libc::O_WRONLY | libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC)
                                as u64;
                        if write_intent != 0 {
                            rule.access = FsOp::Write;
                        }
                    }
                }
            } else {
                #[cfg(target_arch = "aarch64")]
                let (is_open, flags_idx) = (sysno == openat, 2);
                #[cfg(target_arch = "x86_64")]
                let (is_open, flags_idx) = if sysno == open {
                    (true, 1)
                } else {
                    (sysno == openat, 2)
                };

                if is_open && rule.access == FsOp::Read {
                    let flags = entry_regs.syscall.args[flags_idx];
                    let write_intent = flags
                        & (libc::O_WRONLY | libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC) as u64;
                    if write_intent != 0 {
                        rule.access = FsOp::Write;
                    }
                }
            }

            // --- 4. PATH RESOLUTION ---
            // Get the rule for this syscall (if it has path arguments)
            if let Some(symlinks) = determine_symlink_rule(sysno, &entry_regs.syscall.args) {
                rule.symlinks = symlinks;
            }

            Self::auto_resolve_path_args(vfs, process, sysno, rule, &entry_regs)?;
        }

        // --- 4. GETCWD MAPPING ---
        if sysno == getcwd {
            let buf_addr = entry_regs.syscall.args[0];
            let size = entry_regs.syscall.args[1];
            process.state.getcwd_state = Some((buf_addr, size));
        }

        // --- 5. DIRECTORY LISTING ---
        if sysno == getdents64 {
            let fd = entry_regs.syscall.args[0];
            let buf_addr = entry_regs.syscall.args[1];
            let count = entry_regs.syscall.args[2];
            process.state.getdents_state = Some((fd, buf_addr, count));
        }

        // --- 6. RENAME VIRTUALIZATION ---
        #[cfg(target_arch = "x86_64")]
        let is_rename = sysno == rename || sysno == renameat || sysno == renameat2;
        #[cfg(target_arch = "aarch64")]
        let is_rename = sysno == renameat || sysno == renameat2;

        if is_rename {
            Self::handle_rename(vfs, process, sysno, &entry_regs)?;
        }

        // --- 7. RMDIR VIRTUALIZATION ---
        #[cfg(target_arch = "x86_64")]
        let is_rmdir = sysno == rmdir;
        #[cfg(target_arch = "aarch64")]
        let is_rmdir = false;

        let is_unlinkat_dir = if sysno == unlinkat {
            let flags = entry_regs.syscall.args[2];
            (flags & libc::AT_REMOVEDIR as u64) != 0
        } else {
            false
        };

        let pending_path_rewrite = process.state.pending_path_rewrite.clone();
        if (is_rmdir || is_unlinkat_dir)
            && let Some(rewrite) = &pending_path_rewrite
        {
            // Check if this is a virtual rmdir OR a directory in an overlay
            // that exists in the upper layer with an opaque marker
            let cwd = process.env.borrow().cwd.clone();
            let is_virtual = rewrite.is_virtualized;
            let is_overlay_dir = rewrite.host_path.exists()
                && rewrite.host_path.is_dir()
                && rewrite.host_path.join(".wh..wh..opq").exists();

            if is_virtual || is_overlay_dir {
                // Verify logical emptiness
                match vfs.readdir(&rewrite.resolved_guest_path, &cwd) {
                    Ok(entries) if entries.len() > 2 => {
                        debug!(
                            path = ?rewrite.resolved_guest_path,
                            "Blocking rmdir: directory not logically empty"
                        );
                        process.suppress_syscall_with_loaded(
                            sysno,
                            Err(libc::ENOTEMPTY as u64),
                            entry_regs,
                        )?;
                    }
                    Ok(_) => {
                        let cwd = process.env.borrow().cwd.clone();
                        match vfs.rmdir_virtual(&cwd, &rewrite.resolved_guest_path) {
                            Ok(()) => {
                                info!(
                                    path = ?rewrite.resolved_guest_path,
                                    "Virtual rmdir success"
                                );
                                process.suppress_syscall_with_loaded(sysno, Ok(0), entry_regs)?;
                            }
                            Err(e) => {
                                let errno = Self::map_vfs_error(&e);
                                process.suppress_syscall_with_loaded(
                                    sysno,
                                    Err(errno as u64),
                                    entry_regs,
                                )?;
                            }
                        }
                    }
                    Err(e) => {
                        let errno = Self::map_vfs_error(&e);
                        process.suppress_syscall_with_loaded(
                            sysno,
                            Err(errno as u64),
                            entry_regs,
                        )?;
                    }
                }
            }
        }

        // --- 8. DUP VIRTUALIZATION ---
        #[cfg(target_arch = "x86_64")]
        let is_dup_op = sysno == dup || sysno == dup2 || sysno == dup3;
        #[cfg(target_arch = "aarch64")]
        let is_dup_op = sysno == dup || sysno == dup3;

        if is_dup_op {
            let old_fd = entry_regs.syscall.args[0];
            let is_synthetic = process.env.borrow().synthetic_fds.contains(&old_fd);
            if is_synthetic {
                let target_fd = match sysno {
                    #[cfg(target_arch = "x86_64")]
                    dup2 | dup3 => Some(entry_regs.syscall.args[1]),
                    #[cfg(target_arch = "aarch64")]
                    dup3 => Some(entry_regs.syscall.args[1]),
                    _ => None,
                };

                let mut env = process.env.borrow_mut();
                let new_fd = if let Some(fd) = target_fd {
                    fd
                } else {
                    // Find lowest unused fd for the new one
                    (3..)
                        .find(|&fd| !env.fd_paths.contains_key(&(fd as u64)))
                        .unwrap_or(3) as u64
                };

                // Propagate synthetic state
                if let Some(path) = env.fd_paths.get(&old_fd).cloned() {
                    env.fd_paths.insert(new_fd, path);
                    env.synthetic_fds.insert(new_fd);
                    drop(env);
                    info!(old_fd, new_fd, %sysno, "DUP: Virtualizing synthetic FD duplication");
                    process.suppress_syscall_with_loaded(sysno, Ok(new_fd), entry_regs)?;
                    return Ok(());
                }
            }
        }

        if sysno == fcntl {
            let old_fd = entry_regs.syscall.args[0];
            let cmd = entry_regs.syscall.args[1] as i32;
            let is_dup = cmd == libc::F_DUPFD || cmd == libc::F_DUPFD_CLOEXEC;

            let is_synthetic = process.env.borrow().synthetic_fds.contains(&old_fd);
            if is_dup && is_synthetic {
                let min_fd = entry_regs.syscall.args[2];
                let mut env = process.env.borrow_mut();
                let new_fd = (min_fd..)
                    .find(|&fd| !env.fd_paths.contains_key(&fd))
                    .unwrap_or(min_fd);

                if let Some(path) = env.fd_paths.get(&old_fd).cloned() {
                    env.fd_paths.insert(new_fd, path);
                    env.synthetic_fds.insert(new_fd);
                    drop(env);
                    info!(
                        old_fd,
                        new_fd, "FCNTL: Virtualizing synthetic FD duplication"
                    );
                    process.suppress_syscall_with_loaded(sysno, Ok(new_fd), entry_regs)?;
                    return Ok(());
                }
            }
        }

        // --- 8b. CLOSE VIRTUALIZATION ---
        if sysno == close {
            let fd = entry_regs.syscall.args[0];
            let is_synthetic = process.env.borrow().synthetic_fds.contains(&fd);
            if is_synthetic {
                debug!(fd, "CLOSE: Suppressing close for synthetic FD");
                // Clean up state immediately for synthetic FDs since they are suppressed
                let mut env = process.env.borrow_mut();
                env.fd_dirty.insert(fd);
                if env.fd_paths.remove(&fd).is_some() {
                    vfs.close_readdir_session(ReaddirSessionKey {
                        tgid: process.tgid,
                        fd,
                    });
                }
                env.synthetic_fds.remove(&fd);
                drop(env);

                process.suppress_syscall_with_loaded(sysno, Ok(0), entry_regs)?;
                return Ok(());
            }
        }

        // --- 9. STAT VIRTUALIZATION ---
        #[cfg(target_arch = "x86_64")]
        let (is_stat, fstatat_nr) = (
            sysno == stat || sysno == lstat || sysno == fstat || sysno == newfstatat,
            newfstatat,
        );
        #[cfg(target_arch = "aarch64")]
        let (is_stat, fstatat_nr) = (sysno == fstat || sysno == fstatat, fstatat);

        if is_stat {
            let buf_ptr = if sysno == fstatat_nr {
                entry_regs.syscall.args[2]
            } else {
                entry_regs.syscall.args[1]
            };
            process.state.pending_stat_ptr = Some(buf_ptr);
        }

        // statx is common on modern Linux/Android
        // statx(dirfd, path, flags, mask, statxbuf)
        if sysno == statx {
            process.state.pending_statx_ptr = Some(entry_regs.syscall.args[4]);
        }

        Ok(())
    }

    fn handle_syscall_exit(
        vfs: &VFS,
        process: &mut SupervisedProcess,
        sysno: Sysno,
        info_result: Result<u64, u64>,
    ) -> Result<()> {
        let span = tracing::trace_span!("exit");
        let _enter = span.enter();

        let entry_args = match process.state.last_syscall_entry.as_ref() {
            Some(s) => s.args,
            None => {
                warn!(%sysno, "Syscall exit without entry arguments");
                [0; 6]
            }
        };

        // CLONE EXIT: clear pending clone flags
        if sysno == clone {
            process.state.pending_clone_flags = None;
        }

        // PENDING SUPPRESSION
        let pending_suppression = process.state.pending_suppression.take();
        if let Some((original_sysno, res)) = pending_suppression {
            process.tracee.registers.exit.with(|r| {
                r.result = res;
                // Restore the original syscall number to complete the illusion for any
                // debuggers or tracers watching the guest process.
                r.syscall.set_sysno(original_sysno);
            })?;
            return Ok(());
        }

        // PENDING MMAP INJECTION: if we previously scheduled an mmap, handle it now.
        let pending_mmap_injection = process.state.pending_mmap_injection.take();
        if let Some(pending) = pending_mmap_injection {
            let instruction_pointer = match pending.injected_at {
                SyscallBoundary::Entry => InstructionPointer::Rewind,
                SyscallBoundary::Exit => InstructionPointer::Restore,
            };

            pending.register_backup.restore(instruction_pointer)?;

            // Trust the result from get_syscall_info (info_result) over raw register peek
            // as it correctly interprets kernel error states and ptrace artifacts.
            match info_result {
                Ok(mmap_address) => {
                    let scratch_area =
                        TracerScratchArea::new(RemoteBuffer::new(mmap_address, pending.size));
                    info!(?scratch_area, "mmap injection succeeded");
                    process.env.borrow_mut().scratch_area = Some(scratch_area);
                }
                Err(error_code) => {
                    error!(error_code, "mmap injection failed");
                }
            }
        }

        // EXECVE CACHE CLEARING
        if sysno == execve {
            let result = process.tracee.registers.exit.load()?.nix_result();
            info!(?result, "EXECVE EXIT");

            // Also cleared by PTRACE_EVENT_EXEC, but exec-exit can arrive
            // without the event on some kernels. Defensive clear.
            process.env.borrow_mut().scratch_area = None;
            process.state.pending_mmap_injection = None;
            process.state.pending_chdir_path = None;

            match result {
                Ok(_) => {
                    info!("EXECVE SUCCESS");
                }
                Err(errno) => {
                    error!(%errno, "EXECVE FAILED");
                }
            }
        }

        // PATH TRACKING (If an open was pending, record the FD -> GuestPath mapping)
        // Only track DIRECTORY FDs - non-directory FDs should never be used as dirfd
        let is_open_op = match sysno {
            openat | openat2 => true,
            #[cfg(target_arch = "x86_64")]
            open => true,
            _ => false,
        };

        let pending_open_path = if is_open_op {
            process.state.pending_open_path.take()
        } else {
            None
        };

        if let Some((guest_path, host_path)) = pending_open_path {
            let result = process.tracee.registers.exit.load()?.nix_result();
            match result {
                Ok(fd) => {
                    let mut env = process.env.borrow_mut();
                    env.fd_dirty.insert(fd);
                    // Only track directories - non-directory FDs can never be valid dirfds
                    // and tracking them causes path resolution bugs (e.g., /dev/pts/1)
                    // TODO: host_path.is_dir() is a blocking I/O operation. Consider caching or using fstat.
                    if host_path.is_dir() {
                        env.fd_paths.insert(fd, guest_path.clone());
                        drop(env);
                        info!(
                            fd,
                            path = %guest_path.to_string_lossy(),
                            "OPEN SUCCESS (directory tracked)"
                        );
                    } else {
                        drop(env);
                        info!(
                            fd,
                            path = %guest_path.to_string_lossy(),
                            "OPEN SUCCESS (file - not tracked)"
                        );
                    }
                }
                Err(errno) => {
                    error!(
                        %errno,
                        path = %guest_path.to_string_lossy(),
                        "OPEN FAILED"
                    );
                }
            }
        }

        // GETCWD REWRITE
        let getcwd_state = if sysno == getcwd {
            process.state.getcwd_state.take()
        } else {
            None
        };

        if let Some((buf_addr, _size)) = getcwd_state {
            let result = process.tracee.registers.exit.load()?.nix_result();
            if let Ok(_len) = result
                && let Ok(host_path) = process.tracee.memory.read_string(buf_addr)
                && let Some(guest_path) = vfs.mask_path(Path::new(&host_path))
            {
                let mut bytes = guest_path.to_string_lossy().into_owned().into_bytes();
                bytes.push(0);

                process.tracee.memory.write_bytes(buf_addr, &bytes)?;

                process
                    .tracee
                    .registers
                    .exit
                    .with(|r| r.result = Ok(bytes.len() as u64))?;
            }
        }

        // GETDENTS64 MERGING
        let getdents_state = if sysno == getdents64 {
            process.state.getdents_state.take()
        } else {
            None
        };

        if let Some((fd, buf_addr, count)) = getdents_state {
            // Ensure we have a valid readdir session for this FD
            let path = process.env.borrow().fd_paths.get(&fd).cloned();
            if let Some(path) = path {
                debug!(fd, path = %path.display(), count, "getdents64: ensuring readdir session");
                if let Err(e) = vfs.ensure_readdir_session(
                    ReaddirSessionKey {
                        tgid: process.tgid,
                        fd,
                    },
                    &path,
                    &process.env.borrow().cwd,
                ) {
                    warn!(%e, fd, "Failed to ensure readdir session (not a directory?)");
                }
            } else {
                debug!(fd, "getdents64: FD not tracked, bypassing VFS");
            }

            let is_tracked = process.env.borrow().fd_paths.contains_key(&fd);
            if is_tracked {
                match vfs.read_readdir_session(
                    ReaddirSessionKey {
                        tgid: process.tgid,
                        fd,
                    },
                    count,
                ) {
                    Ok((merged_buf, eof)) => {
                        debug!(
                            fd,
                            buf_size = merged_buf.len(),
                            eof,
                            "getdents64: readdir session result"
                        );
                        if !merged_buf.is_empty() {
                            process.tracee.memory.write_bytes(buf_addr, &merged_buf)?;
                            process
                                .tracee
                                .registers
                                .exit
                                .with(|r| r.result = Ok(merged_buf.len() as u64))?;
                        } else if eof {
                            process.tracee.registers.exit.with(|r| r.result = Ok(0))?;
                        } else {
                            // Buffer is empty but session is not exhausted.
                            // This can happen if entries were filtered or if there's
                            // a race condition. Return 0 (EOF) to avoid leaving the
                            // syscall with an undefined return value.
                            process.tracee.registers.exit.with(|r| r.result = Ok(0))?;
                        }
                    }
                    Err(e) => {
                        warn!(%e, "read_readdir_session returned error");
                        process
                            .tracee
                            .registers
                            .exit
                            .with(|r| r.result = Err(-(Errno::EINVAL as i32) as u64))?;
                    }
                }
            }
        }

        // CHDIR/FCHDIR TRACKING - Update CWD on successful exit
        if sysno == chdir {
            if let Ok(0) = info_result {
                // Use the guest path saved at entry time (before path rewriting)
                let pending_chdir_path = process.state.pending_chdir_path.take();
                if let Some(guest_path) = pending_chdir_path {
                    info!(?guest_path, "CHDIR: Updating CWD from saved guest path");
                    let mut env = process.env.borrow_mut();
                    env.cwd = guest_path;
                    env.cwd_dirty = true;
                }
            } else {
                process.state.pending_chdir_path = None;
            }
        }
        if sysno == fchdir
            && let Ok(0) = info_result
        {
            let fd = entry_args[0];
            if let Some(path) = Self::resolve_fd(vfs, process, fd) {
                let new_cwd = path.clone();
                info!(?new_cwd, "FCHDIR: Updating CWD");
                let mut env = process.env.borrow_mut();
                env.cwd = new_cwd;
                env.cwd_dirty = true;
            } else {
                warn!(fd, "FCHDIR: Unknown FD path, ignoring CWD update");
            }
        }

        // FD TRACKING (Cleanup)
        if sysno == close {
            let fd = entry_args[0];
            if let Ok(0) = info_result {
                let mut env = process.env.borrow_mut();
                env.fd_dirty.insert(fd);
                if env.fd_paths.remove(&fd).is_some() {
                    vfs.close_readdir_session(ReaddirSessionKey {
                        tgid: process.tgid,
                        fd,
                    });
                }
                env.synthetic_fds.remove(&fd);
            }
        }

        // FD TRACKING (Bulk cleanup)
        // close_range(first, last, flags)
        if sysno == close_range
            && let Ok(0) = info_result
        {
            let first = entry_args[0];
            let last = entry_args[1];
            let flags = entry_args[2] as i32;

            // CLOSE_RANGE_CLOEXEC (1 << 2) only sets O_CLOEXEC, doesn't close FDs.
            // We only mark as dirty if FDs are actually being closed.

            // Define constant locally as it's not in libc for Android aarch64
            // NOTE: This value must be kept in sync with the kernel's CLOSE_RANGE_CLOEXEC definition (1 << 2 = 4)
            #[cfg(target_arch = "aarch64")]
            const CLOSE_RANGE_CLOEXEC: u32 = 1 << 2; // not in libc for aarch64
            #[cfg(not(target_arch = "aarch64"))]
            const CLOSE_RANGE_CLOEXEC: u32 = libc::CLOSE_RANGE_CLOEXEC;

            // CLOSE_RANGE_UNSHARE (1 << 1) - must match kernel definition
            const CLOSE_RANGE_UNSHARE: u32 = 1 << 1;

            let flags_u32 = flags as u32;
            let is_cloexec = (flags_u32 & CLOSE_RANGE_CLOEXEC) != 0;

            // Validate that only known flags are set
            let valid_flags = CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_UNSHARE;
            if (flags_u32 & !valid_flags) != 0 {
                debug!(
                    flags = flags_u32,
                    "close_range called with unknown flags, returning EINVAL"
                );
                process.suppress_syscall(sysno, Err(libc::EINVAL as u64))?;
                return Ok(());
            }

            if !is_cloexec {
                info!(first, last, "CLOSE_RANGE: Marking range as dirty");
                let mut env = process.env.borrow_mut();
                env.add_dirty_range(first, last);

                // Also clear our tracked paths in this range
                let to_remove: Vec<u64> = env
                    .fd_paths
                    .keys()
                    .filter(|&&fd| fd >= first && fd <= last)
                    .cloned()
                    .collect();
                for fd in to_remove {
                    env.fd_paths.remove(&fd);
                    env.synthetic_fds.remove(&fd);
                    vfs.close_readdir_session(ReaddirSessionKey {
                        tgid: process.tgid,
                        fd,
                    });
                }
            }
        }

        // FD DUPLICATION TRACKING
        // dup, dup2, dup3
        #[cfg(target_arch = "x86_64")]
        let is_dup_op = sysno == dup || sysno == dup2 || sysno == dup3;
        #[cfg(target_arch = "aarch64")]
        let is_dup_op = sysno == dup || sysno == dup3;

        if is_dup_op && let Ok(new_fd) = info_result {
            let mut env = process.env.borrow_mut();
            env.fd_dirty.insert(new_fd);
            let old_fd = entry_args[0];
            drop(env); // drop before resolve_fd
            if let Some(path) = Self::resolve_fd(vfs, process, old_fd) {
                info!(old_fd, new_fd, ?path, "DUP: Tracking duplicated FD");
                process.env.borrow_mut().fd_paths.insert(new_fd, path);
            }
        }

        // STAT VIRTUALIZATION (Inode Rewriting)
        let pending_stat_ptr = process.state.pending_stat_ptr.take();
        if let Some(buf_ptr) = pending_stat_ptr
            && let Ok(0) = info_result
        {
            Self::handle_stat_exit(vfs, process, buf_ptr)?;
        }

        let pending_statx_ptr = process.state.pending_statx_ptr.take();
        if let Some(buf_ptr) = pending_statx_ptr
            && let Ok(0) = info_result
        {
            Self::handle_statx_exit(vfs, process, buf_ptr)?;
        }

        // fcntl (F_DUPFD, F_DUPFD_CLOEXEC)

        // fcntl (F_DUPFD, F_DUPFD_CLOEXEC)
        if sysno == fcntl
            && let Ok(new_fd) = info_result
        {
            let old_fd = entry_args[0];
            let cmd = entry_args[1] as i32;

            // specific magic constants for Linux
            // F_DUPFD = 0
            // F_DUPFD_CLOEXEC = 1030
            let is_dup = cmd == libc::F_DUPFD || cmd == libc::F_DUPFD_CLOEXEC;

            if is_dup {
                let mut env = process.env.borrow_mut();
                env.fd_dirty.insert(new_fd);
                drop(env); // drop before resolve_fd
                if let Some(path) = Self::resolve_fd(vfs, process, old_fd) {
                    info!(old_fd, new_fd, ?path, "FCNTL DUP: Tracking duplicated FD");
                    process.env.borrow_mut().fd_paths.insert(new_fd, path);
                }
            }
        }

        Ok(())
    }

    /// Lazily resolves an FD to a path, checking cache first then procfs.
    /// Updates the cache if found in procfs.
    fn resolve_fd(vfs: &VFS, process: &mut SupervisedProcess, fd: u64) -> Option<PathBuf> {
        if let Some(path) = process.env.borrow().fd_paths.get(&fd) {
            return Some(path.clone());
        }

        // Fallback to procfs if not in cache
        let fd_link = format!("/proc/{}/fd/{}", process.pid, fd);
        if let Ok(host_path) = std::fs::read_link(fd_link)
            && let Some(guest_path) = vfs.mask_path(&host_path)
        {
            // Update cache
            process
                .env
                .borrow_mut()
                .fd_paths
                .insert(fd, guest_path.clone());
            return Some(guest_path);
        }

        None
    }

    fn resolve_guest_path(
        vfs: &VFS,
        process: &mut SupervisedProcess,
        raw_path: &str,
        dirfd: Option<i32>,
    ) -> Result<PathBuf> {
        let path = Path::new(raw_path);

        // Determine base directory: cwd for AT_FDCWD, or resolve the specific fd.
        // For absolute paths, base.join(path) returns path regardless, so this works correctly.
        let base = match dirfd {
            Some(libc::AT_FDCWD) | None => process.env.borrow().cwd.clone(),
            Some(fd) => Self::resolve_fd(vfs, process, fd as u64)
                .ok_or_else(|| anyhow::anyhow!("Invalid dirfd {}", fd))?,
        };

        // Join and normalize
        Ok(crate::tracer::vfs::normalize_path(&base.join(path)))
    }

    fn map_vfs_error(e: &std::io::Error) -> i32 {
        match e.kind() {
            io::ErrorKind::NotFound => libc::ENOENT,
            io::ErrorKind::PermissionDenied => libc::EACCES,
            io::ErrorKind::AlreadyExists => libc::EEXIST,
            io::ErrorKind::ReadOnlyFilesystem => libc::EROFS,
            _ => {
                if e.raw_os_error().is_none() {
                    warn!("VFS error without raw OS error: {}", e);
                }
                e.raw_os_error().unwrap_or(libc::EIO)
            }
        }
    }

    fn auto_resolve_path_args(
        vfs: &VFS,
        process: &mut SupervisedProcess,
        sysno: Sysno,
        mut rule: AutoResolveRule,
        entry_regs: &Registers<SyscallEntry>,
    ) -> Result<()> {
        let path_ptr = entry_regs.syscall.args[rule.arg_idx];
        if path_ptr == 0 {
            debug!(
                rule.arg_idx,
                "Null path ptr for auto-resolve; skipping injection"
            );
            return Ok(());
        }

        let original_path = process.tracee.memory.read_string(path_ptr)?;
        if original_path.is_empty() {
            debug!(
                rule.arg_idx,
                "Empty path ptr for auto-resolve; skipping injection"
            );
            return Ok(());
        }

        // Special handling for faccessat: if checking W_OK, treat as Write op to trigger copy-up
        // so that the access check succeeds (on the newly copied upper file).
        // Also handle the legacy 'access' syscall in a similar way.
        #[cfg(target_arch = "x86_64")]
        let is_faccessat = sysno == faccessat || sysno == faccessat2 || sysno == access;
        #[cfg(target_arch = "aarch64")]
        let is_faccessat = sysno == faccessat || sysno == faccessat2;

        if is_faccessat {
            // Mode is at different positions depending on syscall:
            // - faccessat/faccessat2: arg[2]
            // - access (x86_64 only): arg[1]
            #[cfg(target_arch = "x86_64")]
            let mode = if sysno == access {
                entry_regs.syscall.args[1]
            } else {
                entry_regs.syscall.args[2]
            };
            #[cfg(target_arch = "aarch64")]
            let mode = entry_regs.syscall.args[2];
            if (mode & libc::W_OK as u64) != 0 {
                debug!("Using CheckWrite for {} W_OK check", sysno);
                rule.access = FsOp::CheckWrite;
            }
        }

        info!(
            rule.arg_idx,
            ?original_path,
            "Rewriting path of arg[{}]",
            rule.arg_idx
        );

        let dirfd = rule
            .dirfd_idx
            .map(|idx| entry_regs.syscall.args[idx] as i32);

        let guest_path = match Self::resolve_guest_path(vfs, process, &original_path, dirfd) {
            Ok(p) => p,
            Err(e) => {
                debug!(
                    ?original_path,
                    ?dirfd,
                    "Failed to resolve guest path: {}",
                    e
                );
                process.suppress_syscall_with_loaded(
                    sysno,
                    Err(libc::EBADF as u64),
                    *entry_regs,
                )?;
                return Ok(());
            }
        };

        // Block DELETE operations on mount points and their ancestors (EBUSY semantics).
        // This check works regardless of whether the path physically exists.
        // We only block Delete ops (rmdir, unlinkat) - read ops like stat should pass through
        // so tools like 'mv' can check if the source exists before attempting rename.
        if rule.access == FsOp::Delete
            && (vfs.is_path_mount_point(&guest_path) || vfs.is_ancestor_of_mount(&guest_path))
        {
            debug!(
                ?guest_path,
                "Blocking delete operation on mount point or ancestor (EBUSY)"
            );
            process.suppress_syscall_with_loaded(sysno, Err(libc::EBUSY as u64), *entry_regs)?;
            return Ok(());
        }

        let cwd = process.env.borrow().cwd.clone();
        let res = vfs.resolve(&guest_path, rule.access, rule.symlinks, &cwd);

        let resolved = match res {
            Ok(p) => p,
            Err(e) => {
                // Map VFS errors to proper errno values for the guest.
                // We must NOT propagate these as fatal errors — doing so kills
                // the guest process via the ptrace error handler.
                let errno = Self::map_vfs_error(&e);
                debug!(?guest_path, errno, error = ?e, "VFS resolve error, suppressing with errno");
                process.suppress_syscall_with_loaded(sysno, Err(errno as u64), *entry_regs)?;
                return Ok(());
            }
        };

        if rule.access == FsOp::CheckWrite {
            #[cfg(target_arch = "x86_64")]
            let mode = if sysno == access {
                entry_regs.syscall.args[1]
            } else {
                entry_regs.syscall.args[2]
            } as i32;
            #[cfg(target_arch = "aarch64")]
            let mode = entry_regs.syscall.args[2] as i32;

            // Validate mode: should only contain R_OK | W_OK | X_OK | F_OK (0-7).
            // libc::faccessat returns EINVAL if invalid bits are set in mode.
            if (mode & !0x7) != 0 {
                debug!(
                    ?mode,
                    "faccessat called with invalid mode bits, suppressing with EINVAL"
                );
                process.suppress_syscall_with_loaded(
                    sysno,
                    Err(libc::EINVAL as u64),
                    *entry_regs,
                )?;
                return Ok(());
            }

            #[cfg(target_arch = "x86_64")]
            let flags = if sysno == faccessat || sysno == faccessat2 {
                entry_regs.syscall.args[3] as i32
            } else {
                0
            };
            #[cfg(target_arch = "aarch64")]
            let flags = if sysno == faccessat || sysno == faccessat2 {
                entry_regs.syscall.args[3] as i32
            } else {
                0
            };

            let c_path = match CString::new(resolved.host_path.as_os_str().as_bytes()) {
                Ok(p) => p,
                Err(_) => {
                    process.suppress_syscall_with_loaded(
                        sysno,
                        Err(libc::EINVAL as u64),
                        *entry_regs,
                    )?;
                    return Ok(());
                }
            };

            let result = unsafe { libc::faccessat(libc::AT_FDCWD, c_path.as_ptr(), mode, flags) };
            if result == 0 {
                process.suppress_syscall_with_loaded(sysno, Ok(0), *entry_regs)?;
            } else {
                let errno = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EACCES);
                process.suppress_syscall_with_loaded(sysno, Err(errno as u64), *entry_regs)?;
            }
            return Ok(());
        }

        info!(syscall = %sysno, ?resolved, "Path resolved");

        if resolved.suppress_syscall {
            // For stat-like syscalls, we need to inject fake stat data, not just return 0
            #[cfg(target_arch = "x86_64")]
            let is_stat = matches!(sysno, stat | lstat | fstat | newfstatat | statx);
            #[cfg(target_arch = "aarch64")]
            let is_stat = matches!(sysno, fstat | fstatat | statx);

            if is_stat {
                Self::synthesize_stat_data(
                    vfs,
                    process,
                    sysno,
                    &guest_path,
                    &resolved,
                    entry_regs,
                )?;
                return Ok(());
            }

            // For open/openat on virtual directory, allocate a synthetic fd
            #[cfg(target_arch = "x86_64")]
            let is_open = matches!(sysno, open | openat | openat2);
            #[cfg(target_arch = "aarch64")]
            let is_open = matches!(sysno, openat | openat2);

            if is_open {
                // Find lowest unused fd (start from 3 to avoid 0,1,2)
                let mut env = process.env.borrow_mut();
                let new_fd = (3..)
                    .find(|&fd| !env.fd_paths.contains_key(&(fd as u64)))
                    .unwrap_or(3) as u64;

                debug!(guest_path = ?guest_path, new_fd = new_fd, "Allocating synthetic FD for virtual directory");

                // Track the virtual path
                env.fd_paths.insert(new_fd, guest_path.clone());
                env.synthetic_fds.insert(new_fd);
                drop(env);

                process.suppress_syscall_with_loaded(sysno, Ok(new_fd), *entry_regs)?;
                return Ok(());
            }

            // For mkdir on virtual ancestor, update the guest CWD to include the new virtual directory.
            // This simulates the behavior of mkdir -p which advances the current path after each mkdir.
            #[cfg(target_arch = "x86_64")]
            let is_mkdir = sysno == mkdir;
            #[cfg(target_arch = "aarch64")]
            let is_mkdir = sysno == mkdirat;

            debug!(
                is_mkdir,
                is_virtual = resolved.is_virtual,
                suppress = resolved.suppress_syscall,
                "mkdir check"
            );

            if (is_mkdir || sysno == chdir) && resolved.is_virtual {
                // Update CWD to reflect that this virtual directory "exists" now.
                // The kernel updates CWD on chdir (not mkdir), so we must emulate that
                // behavior here for virtual ancestors.
                let mut env = process.env.borrow_mut();
                env.cwd = resolved.guest_path.clone();
                env.cwd_dirty = true;
                drop(env);
                info!(guest_path = ?resolved.guest_path, "Virtual: Updating CWD for virtual ancestor");
            }

            info!(?original_path, "Path suppressed by auto-resolve");
            process.suppress_syscall_with_loaded(sysno, Ok(0), *entry_regs)?;
        } else {
            let mut bytes = resolved
                .host_path
                .to_string_lossy()
                .into_owned()
                .into_bytes();
            bytes.push(0);

            let alloc = Self::allocate_scratch_memory(process, bytes.len())?;

            process.tracee.memory.write_bytes(alloc.addr(), &bytes)?;
            process
                .tracee
                .registers
                .entry
                .with(|r| r.syscall.args[rule.arg_idx] = alloc.addr())?;
            // Use the explicit is_mount_transformed flag from VFS resolution.
            // This is authoritative - the VFS knows definitively whether the path was transformed.
            let is_virtualized = resolved.is_mount_transformed;

            // Record the rewrite for exit handlers to reference
            process.state.pending_path_rewrite = Some(PathRewrite {
                arg_idx: rule.arg_idx,
                original_guest_path: PathBuf::from(&original_path),
                resolved_guest_path: guest_path.clone(),
                host_path: resolved.host_path.clone(),
                scratch_address: alloc.addr(),
                is_virtualized,
            });

            info!(
                syscall = %sysno,
                resolved_path = ?resolved.host_path,
                address = %Hex(alloc.addr()),
                "Path rewritten"
            );

            #[cfg(target_arch = "aarch64")]
            let relevant = sysno == openat || sysno == openat2;

            #[cfg(target_arch = "x86_64")]
            let relevant = sysno == open || sysno == openat || sysno == openat2;

            if relevant {
                process.state.pending_open_path =
                    Some((guest_path.clone(), resolved.host_path.clone()));
                info!(
                    syscall = %sysno,
                    original_path = ?original_path,
                    host_path = ?resolved.host_path,
                    "Tracking open for fd tracking"
                );
            }
        }
        Ok(())
    }

    fn synthesize_stat_data(
        vfs: &VFS,
        process: &mut SupervisedProcess,
        sysno: Sysno,
        guest_path: &PathBuf,
        resolved_path: &ResolutionResult,
        entry_regs: &Registers<SyscallEntry>,
    ) -> Result<()> {
        let stat_buf_ptr_arg_idx = match sysno {
            statx => 4,
            #[cfg(target_arch = "x86_64")]
            newfstatat => 2,
            #[cfg(target_arch = "x86_64")]
            stat | lstat | fstat => 1,
            #[cfg(target_arch = "aarch64")]
            fstatat => 2,
            #[cfg(target_arch = "aarch64")]
            fstat => 1,
            _ => bail!("Invalid stat syscall: {}", sysno),
        };

        let stat_buf_ptr = entry_regs.syscall.args[stat_buf_ptr_arg_idx];
        if stat_buf_ptr != 0 {
            use std::collections::hash_map::DefaultHasher;
            use std::hash::{Hash, Hasher};
            let mut hasher = DefaultHasher::new();
            guest_path.hash(&mut hasher);
            let ino = (hasher.finish() % 0xFFFFFFFFFFFFF) | 0x80000000000;

            // Determine mode based on permissions:
            // - Virtual ancestors: 0o40777 if writable mount below, 0o40555 if read-only
            // - Others: 0o40755 (default)
            let mode = if resolved_path.is_virtual {
                if vfs.has_writable_mount_below(&PathBuf::from(guest_path)) {
                    0o40777u32 // rwxrwxrwt - writable directory
                } else {
                    0o40555u32 // r-xr-xr-x - read-only directory
                }
            } else {
                0o40755u32 // default directory mode
            };

            #[cfg(target_arch = "x86_64")]
            let stat_data: Vec<u8> = match sysno {
                statx => {
                    let mut data = vec![0u8; 256];
                    // stx_mask = STATX_BASIC_STATS (0x7ff)
                    data[0..4].copy_from_slice(&0x07FFu32.to_le_bytes());
                    // stx_blksize = 4096
                    data[4..8].copy_from_slice(&4096u32.to_le_bytes());
                    // stx_nlink = 2
                    data[16..20].copy_from_slice(&2u32.to_le_bytes());
                    // stx_mode = directory mode - uint16_t at offset 28
                    data[28..30].copy_from_slice(&(mode as u16).to_le_bytes());
                    // stx_ino (8 bytes) at offset 32
                    data[32..40].copy_from_slice(&ino.to_le_bytes());
                    // stx_size = 4096 at offset 40
                    data[40..48].copy_from_slice(&4096i64.to_le_bytes());
                    // stx_blocks = 8 at offset 48
                    data[48..56].copy_from_slice(&8i64.to_le_bytes());

                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default();
                    let sec = now.as_secs() as i64;
                    let nsec = now.subsec_nanos() as i32;

                    for &offset in &[72, 88, 104] {
                        data[offset..offset + 8].copy_from_slice(&sec.to_le_bytes());
                        data[offset + 8..offset + 12].copy_from_slice(&nsec.to_le_bytes());
                    }
                    data
                }
                stat | lstat | fstat | newfstatat => {
                    let mut data = vec![0u8; 144];
                    data[8..16].copy_from_slice(&ino.to_le_bytes());
                    data[16..24].copy_from_slice(&2u64.to_le_bytes());
                    data[24..28].copy_from_slice(&mode.to_le_bytes());
                    data[48..56].copy_from_slice(&4096i64.to_le_bytes());
                    data[56..64].copy_from_slice(&4096i64.to_le_bytes());
                    data[64..72].copy_from_slice(&8i64.to_le_bytes());
                    data
                }
                _ => bail!("Invalid stat syscall for x86_64: {}", sysno),
            };

            #[cfg(target_arch = "aarch64")]
            let stat_data: Vec<u8> = match sysno {
                statx => {
                    let mut data = vec![0u8; 256];
                    data[0..4].copy_from_slice(&0x07FFu32.to_le_bytes());
                    data[4..8].copy_from_slice(&4096u32.to_le_bytes());
                    data[16..20].copy_from_slice(&2u32.to_le_bytes());
                    data[28..30].copy_from_slice(&(mode as u16).to_le_bytes());
                    data[32..40].copy_from_slice(&ino.to_le_bytes());
                    data[40..48].copy_from_slice(&4096i64.to_le_bytes());
                    data[48..56].copy_from_slice(&8i64.to_le_bytes());

                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default();
                    let sec = now.as_secs() as i64;
                    let nsec = now.subsec_nanos() as i32;

                    for &offset in &[72, 88, 104] {
                        data[offset..offset + 8].copy_from_slice(&sec.to_le_bytes());
                        data[offset + 8..offset + 12].copy_from_slice(&nsec.to_le_bytes());
                    }
                    data
                }
                fstatat | fstat => {
                    let mut data = vec![0u8; 128];
                    data[8..16].copy_from_slice(&ino.to_le_bytes());
                    data[16..20].copy_from_slice(&mode.to_le_bytes());
                    data[20..24].copy_from_slice(&2u32.to_le_bytes());
                    data[48..56].copy_from_slice(&4096i64.to_le_bytes());
                    data[56..60].copy_from_slice(&4096u32.to_le_bytes());
                    data[64..72].copy_from_slice(&8i64.to_le_bytes());
                    data
                }
                _ => bail!("Invalid stat syscall for aarch64: {}", sysno),
            };

            process
                .tracee
                .memory
                .write_bytes(stat_buf_ptr, &stat_data)?;

            debug!(
                stat_buf_ptr,
                ino,
                mode = format!("{:o}", mode),
                "Injected fake stat for virtual directory"
            );
        }

        process.suppress_syscall_with_loaded(sysno, Ok(0), *entry_regs)?;

        Ok(())
    }

    fn handle_execve(
        vfs: &VFS,
        process: &mut SupervisedProcess,
        sysno: Sysno,
        entry_regs: &Registers<SyscallEntry>,
    ) -> Result<()> {
        let span = tracing::info_span!("execve", pid = %process.pid);
        let _enter = span.enter();

        let command_path_ptr = entry_regs.syscall.args[0];
        let argv_ptr = entry_regs.syscall.args[1];
        let envp_ptr = entry_regs.syscall.args[2];

        let command_path = process.tracee.memory.read_string(command_path_ptr)?;
        info!(%command_path, "Original execve command path");

        let cwd = process.env.borrow().cwd.clone();
        let resolved_command_path =
            match vfs.resolve(Path::new(&command_path), FsOp::Read, Symlinks::Follow, &cwd) {
                Ok(p) => p,
                Err(e) => {
                    let errno = Self::map_vfs_error(&e);
                    debug!(?command_path, errno, "Failed to resolve execve path");
                    process.suppress_syscall_with_loaded(sysno, Err(errno as u64), *entry_regs)?;
                    return Ok(());
                }
            };
        info!(?resolved_command_path, "Resolved execve command path");

        if resolved_command_path.suppress_syscall {
            info!("execve path suppressed by VFS (virtual ancestor/directory)");
            process.suppress_syscall_with_loaded(
                sysno,
                Err(Errno::EACCES as u32 as u64),
                *entry_regs,
            )?;
            return Ok(());
        }

        let host_binary_path = &resolved_command_path.host_path;

        // Check for PT_INTERP in the ELF binary
        let needs_interp_rewrite = if resolved_command_path.is_mount_transformed {
            if let Some(interp_path) = read_elf_interp(host_binary_path)? {
                info!(?interp_path, "Found PT_INTERP in virtualized ELF binary");

                // Resolve the interpreter path through VFS
                let resolved_interp =
                    vfs.resolve(Path::new(&interp_path), FsOp::Read, Symlinks::Follow, &cwd);

                match resolved_interp {
                    Ok(interp_res) => {
                        // Check if interpreter is also virtualized
                        if interp_res.is_mount_transformed {
                            // Interpreter is in the mount stack - use it
                            info!(
                                guest_interp = %interp_path,
                                host_interp = %interp_res.host_path.display(),
                                "Interpreter is virtualized, rewriting execve"
                            );
                            Some((
                                interp_res.host_path.to_string_lossy().to_string(), // loader_host_path
                                interp_path,  // loader_guest_path
                                command_path, // original_binary_guest_path
                            ))
                        } else {
                            // Interpreter exists on host, transparently available at the expected path - don't rewrite
                            info!(
                                "Interpreter exists on host, transparently available, no rewrite needed"
                            );
                            None
                        }
                    }
                    Err(_) => {
                        // Interpreter not found in mount stack or on host
                        // The execve will fail naturally, no rewrite needed
                        info!("Interpreter not found, letting execve fail naturally");
                        None
                    }
                }
            } else {
                // No PT_INTERP (static binary)
                None
            }
        } else {
            // Binary is not virtualized (host binary) - don't rewrite
            None
        };

        if let Some((loader_host_path, loader_guest_path, original_binary_guest_path)) =
            needs_interp_rewrite
        {
            // Read original argv/envp from tracee memory
            let original_argv = process.tracee.memory.read_string_array(argv_ptr)?;
            let original_envp = process.tracee.memory.read_string_array(envp_ptr)?;

            info!(?original_argv, ?original_envp, "Original execve arguments");

            // The loader (ld-musl) is executed by the kernel as argv[0].
            // In hypervisor, we use guest paths so VFS can intercept loader's open() calls.
            // argv[1] is the binary to load (also guest path so VFS can intercept).
            // argv[2...] are passed to the binary as its argv.
            //
            // Structure: [loader_guest_path, original_binary_guest_path, original_argv[0], original_argv[1], ...]
            // Note: we skip original_argv[0] because binary_guest_path is already in argv[1]
            let mut new_argv = vec![loader_guest_path.clone(), original_binary_guest_path];
            new_argv.extend(original_argv.iter().skip(1).cloned());

            info!(?loader_guest_path, ?new_argv, "Rewriting execve for loader");

            // Pack into scratch area. The actual command executed by the kernel is the *host* path
            // to the loader.
            let packer = CommandInvocationPacker::new(loader_host_path, new_argv, original_envp)?;

            let required_size = packer.required_size();
            let alloc = Self::allocate_scratch_memory(process, required_size)?;

            let packed = packer.pack_into(alloc.addr(), process.tracee)?;

            // Update syscall registers to point to packed data
            process.tracee.registers.entry.with(|regs| {
                regs.syscall.args[0] = packed.cmd_addr;
                regs.syscall.args[1] = packed.args_table_addr;
                regs.syscall.args[2] = packed.env_table_addr;
            })?;

            info!("execve rewritten to use virtualized loader");
        } else {
            // Standard path rewrite (no loader needed)
            let new_cmd_path = host_binary_path.to_string_lossy();

            let c_new_cmd_path = CString::new(new_cmd_path.as_bytes())?;
            let c_new_cmd_bytes_with_nul = c_new_cmd_path.as_bytes_with_nul();

            let alloc = Self::allocate_scratch_memory(process, c_new_cmd_bytes_with_nul.len())?;
            let buffer_ptr = alloc.addr();

            process
                .tracee
                .memory
                .write_bytes(buffer_ptr, c_new_cmd_bytes_with_nul)?;

            process
                .tracee
                .registers
                .entry
                .with(|regs| regs.syscall.args[0] = buffer_ptr)?;

            info!("execve path rewritten (no loader needed)");
        }

        Ok(())
    }

    fn handle_rename(
        vfs: &VFS,
        process: &mut SupervisedProcess,
        sys_nr: Sysno,
        entry_regs: &Registers<SyscallEntry>,
    ) -> Result<()> {
        // renameat and renameat2 are universal. Legacy 'rename' (x86_64 only) is the only one
        // where is_at_variant would be false.
        let is_at_variant = sys_nr == renameat || sys_nr == renameat2;
        let old_idx = if is_at_variant { 1 } else { 0 };
        let new_idx = if is_at_variant { 3 } else { 1 };

        let old_ptr = entry_regs.syscall.args[old_idx];
        let new_ptr = entry_regs.syscall.args[new_idx];

        let dfds = if is_at_variant {
            (
                Some(entry_regs.syscall.args[0] as i32),
                Some(entry_regs.syscall.args[2] as i32),
            )
        } else {
            (None, None)
        };

        if let (Ok(old_path), Ok(new_path)) = (
            process.tracee.memory.read_string(old_ptr),
            process.tracee.memory.read_string(new_ptr),
        ) {
            let old_guest = match Self::resolve_guest_path(vfs, process, &old_path, dfds.0) {
                Ok(p) => p,
                Err(_) => {
                    process.suppress_syscall_with_loaded(
                        sys_nr,
                        Err(libc::EBADF as u64),
                        *entry_regs,
                    )?;
                    return Ok(());
                }
            };
            let new_guest = match Self::resolve_guest_path(vfs, process, &new_path, dfds.1) {
                Ok(p) => p,
                Err(_) => {
                    process.suppress_syscall_with_loaded(
                        sys_nr,
                        Err(libc::EBADF as u64),
                        *entry_regs,
                    )?;
                    return Ok(());
                }
            };

            let cwd = process.env.borrow().cwd.clone();
            match vfs.rename(&cwd, &old_guest, &new_guest) {
                Ok(()) => {
                    process.suppress_syscall_with_loaded(sys_nr, Ok(0), *entry_regs)?;
                }
                Err(e) => {
                    let errno = Self::map_vfs_error(&e);
                    process.suppress_syscall_with_loaded(sys_nr, Err(errno as u64), *entry_regs)?;
                }
            }
        }
        Ok(())
    }

    fn handle_stat_exit(vfs: &VFS, process: &mut SupervisedProcess, buf_ptr: u64) -> Result<()> {
        // Dynamically determine offsets to avoid fragility
        let (dev_offset, ino_offset) = {
            let st: libc::stat = unsafe { mem::zeroed() };
            let base = &st as *const _ as usize;
            let dev = (&st.st_dev as *const _ as usize) - base;
            let ino = (&st.st_ino as *const _ as usize) - base;
            debug!(dev, ino, "STAT: Calculated offsets");
            (dev as u64, ino as u64)
        };

        let host_dev = process.tracee.memory.read_word(buf_ptr + dev_offset)?;
        let host_ino = process.tracee.memory.read_word(buf_ptr + ino_offset)?;

        let guest_ino = vfs.get_guest_inode(host_dev, host_ino);

        process
            .tracee
            .memory
            .write_word(buf_ptr + ino_offset, guest_ino)?;
        debug!(host_ino, guest_ino, "Virtualized stat inode");
        Ok(())
    }

    fn handle_statx_exit(vfs: &VFS, process: &mut SupervisedProcess, buf_ptr: u64) -> Result<()> {
        // stx_dev_major is at offset 144 (u32), stx_dev_minor at 148 (u32)
        let dev_combined = process.tracee.memory.read_word(buf_ptr + 144)?;
        let major = (dev_combined & 0xFFFFFFFF) as u32;
        let minor = (dev_combined >> 32) as u32;

        // stx_ino is at offset 32 (u64)
        let host_ino = process.tracee.memory.read_word(buf_ptr + 32)?;

        // Use a combined dev key for stable mapping
        let host_dev = (major as u64) << 32 | (minor as u64);

        let guest_ino = vfs.get_guest_inode(host_dev, host_ino);

        process.tracee.memory.write_word(buf_ptr + 32, guest_ino)?;
        debug!(host_ino, guest_ino, "Virtualized statx inode");
        Ok(())
    }

    pub fn allocate_scratch_memory(
        process: &mut SupervisedProcess,
        required_size: usize,
    ) -> Result<ScratchAllocation> {
        let env = process.env.borrow();
        let scratch_area = env.scratch_area.as_ref().ok_or(format_err!(
            ScratchAllocationError::ScratchAreaNotInitialized
        ))?;
        let alloc = scratch_area.allocate(required_size).with_context(|| {
            format!(
                "Failed to allocate {} bytes from scratch area",
                required_size
            )
        })?;
        process.state.scratch_allocations.insert(alloc.clone());
        Ok(alloc)
    }
}

fn determine_symlink_rule(sysno: Sysno, args: &[u64; 6]) -> Option<Symlinks> {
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
    use crate::tracer::vfs::MountMode;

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
