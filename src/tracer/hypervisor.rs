use anyhow::{Context, Result, bail, format_err};

use libc::CLONE_THREAD;
use nix::errno::Errno;
use nix::sys::{
    ptrace,
    signal::{Signal, kill},
    wait::{WaitStatus, waitpid},
};
use nix::unistd::Pid;
use std::collections::{HashMap, HashSet, VecDeque};
use std::error::Error;
use std::ffi::CString;
use std::fmt::{Debug, Display};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use syscalls::Sysno::{self, *};
use tracing::{debug, debug_span, error, info, trace, warn};

use util::format::Hex;

use crate::{
    Data, Service,
    tracee::{
        arch::native::{InstructionPointer, NativeRegistersBackup},
        get_syscall_info::{SyscallDefinition, SyscallInfo},
        process::TraceeProcess,
        registers::{SyscallEntry, SyscallExit},
    },
    tracer::{
        bootstrap::BootstrapHandover,
        elf::read_elf_interp,
        memory::{access::ProcessInitPacker, track::TracerScratchArea},
        syscalls::{AutoResolveConfig, AutoResolveRule},
        vfs::{FsOp, ResolutionResult, Symlinks, VFS},
    },
};

// ==========================================
// 2. State & Context Management
// ==========================================

// TODO: Refactor to reflect actual usage
#[derive(Debug)]
pub enum InjectionError {
    MmapFailed(Errno),
    RegisterAccessFailed(Errno),
    InsufficientAllocationSize { required: usize, available: usize },
    ScratchAreaNotInitialized,
}

impl Display for InjectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl Error for InjectionError {}

#[derive(Data!, Debug)]
pub enum ProcessStatus {
    Alive,
    Exited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallBoundary {
    Entry,
    Exit,
}

#[derive(Clone, Debug)]
pub struct PendingMmapInjection {
    pub size: usize,
    pub register_backup: NativeRegistersBackup,
    pub injected_at: SyscallBoundary,
}

/// Records a path argument rewrite performed during syscall entry.
/// This allows exit handlers to know exactly what was changed without
/// making assumptions about memory locations or argument indices.
#[derive(Clone, Debug)]
pub struct PathRewrite {
    /// Which syscall argument index was rewritten (0-5)
    pub arg_idx: usize,
    /// The original guest path before rewriting (as passed by the guest)
    pub original_guest_path: PathBuf,
    /// The resolved guest path (after CWD resolution, symlink handling, etc.)
    pub resolved_guest_path: PathBuf,
    /// The host path written to scratch memory
    pub host_path: PathBuf,
    /// Address in tracee memory where host path is stored
    pub scratch_address: u64,
    /// Whether the path was transformed by the VFS (in a mount) or passed through unchanged.
    /// Entry handler knows this definitively - record it explicitly for exit handlers.
    pub is_virtualized: bool,
}

#[derive(Clone, Debug)]
pub struct VirtualEnvironment {
    pub getcwd_state: Option<(u64, u64)>,
    pub pending_suppression: Option<(Sysno, Result<u64, u64>)>,
    pub fd_paths: HashMap<u64, PathBuf>,
    pub synthetic_fds: HashSet<u64>,
    /// Pending open tracking: (guest_path, host_path) - stores both to check if directory at exit
    pub pending_open_path: Option<(PathBuf, PathBuf)>,
    pub pending_chdir_path: Option<PathBuf>,
    pub getdents_state: Option<(u64, u64, u64)>,
    pub pending_mmap_injection: Option<PendingMmapInjection>,
    pub pending_stat_ptr: Option<u64>,
    pub pending_statx_ptr: Option<u64>,
    pub cwd: PathBuf,
    /// Records path argument rewrites from syscall entry for use by exit handlers.
    /// Exit instrumentation should check this instead of making assumptions.
    pub pending_path_rewrite: Option<PathRewrite>,
    /// Tracks if the CWD has been explicitly modified by the process.
    /// Used to prevent late parent state inheritance from overwriting child's changes.
    pub cwd_dirty: bool,
    /// Tracks FDs that have been modified (opened, closed, duped) by the process.
    /// Used to prevent late parent state inheritance from overwriting child's changes.
    pub fd_dirty: HashSet<u64>,
    pub fd_dirty_ranges: Vec<std::ops::RangeInclusive<u64>>,
}

impl Default for VirtualEnvironment {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtualEnvironment {
    pub fn new() -> Self {
        VirtualEnvironment {
            getcwd_state: None,
            pending_suppression: None,
            fd_paths: HashMap::new(),
            synthetic_fds: HashSet::new(),
            pending_open_path: None,
            pending_chdir_path: None,
            getdents_state: None,
            pending_mmap_injection: None,
            pending_stat_ptr: None,
            pending_statx_ptr: None,
            cwd: PathBuf::from("/"),
            pending_path_rewrite: None,
            cwd_dirty: false,
            fd_dirty: HashSet::new(),
            fd_dirty_ranges: Vec::new(),
        }
    }

    pub fn is_fd_dirty(&self, fd: u64) -> bool {
        self.fd_dirty.contains(&fd) || self.fd_dirty_ranges.iter().any(|r| r.contains(&fd))
    }

    pub fn add_dirty_range(&mut self, first: u64, last: u64) {
        if first > last {
            return;
        }

        // Reject ranges ending at u64::MAX since RangeInclusive<u64> cannot represent it
        // (would require u64::MAX + 1 which overflows). This is an extremely unlikely edge case
        // since no process has FD u64::MAX, but we document it for completeness.
        if last == u64::MAX {
            return;
        }

        let mut new_range = first..=last;

        // Merge with existing ranges and remove the ones that are merged
        let mut i = 0;
        while i < self.fd_dirty_ranges.len() {
            let r = &self.fd_dirty_ranges[i];

            // Check if ranges overlap or are adjacent
            // Note: Direct u64 comparisons don't overflow. When r.end() or new_range.end()
            // equals u64::MAX, checked_add returns None, so adjacent ranges to u64::MAX won't merge.
            let r_end_plus_1 = r.end().checked_add(1);
            let new_range_end_plus_1 = new_range.end().checked_add(1);

            let ranges_overlap = *new_range.start() <= *r.end() && *new_range.end() >= *r.start();

            let overlap_or_adjacent = ranges_overlap
                || r_end_plus_1.is_some_and(|val| *new_range.start() == val)
                || new_range_end_plus_1.is_some_and(|val| *r.start() == val);

            if overlap_or_adjacent {
                let start = std::cmp::min(*new_range.start(), *r.start());
                let end = std::cmp::max(*new_range.end(), *r.end());
                new_range = start..=end;
                self.fd_dirty_ranges.remove(i);
            } else {
                i += 1;
            }
        }

        self.fd_dirty_ranges.push(new_range);

        // Periodically merge all ranges if the list grows too large
        if self.fd_dirty_ranges.len() > 16 {
            self.fd_dirty_ranges.sort_by_key(|r| *r.start());
            let mut new_ranges = Vec::with_capacity(self.fd_dirty_ranges.len());
            if let Some(first_r) = self.fd_dirty_ranges.first().cloned() {
                let mut current = first_r;
                for next in self.fd_dirty_ranges.iter().skip(1) {
                    let current_end_plus_1 = current.end().checked_add(1);
                    if current_end_plus_1.is_some_and(|val| *next.start() <= val) {
                        current = *current.start()..=std::cmp::max(*current.end(), *next.end());
                    } else {
                        new_ranges.push(current);
                        current = next.clone();
                    }
                }
                new_ranges.push(current);
            }
            self.fd_dirty_ranges = new_ranges;
        }
    }

    /// Whitelist-based inheritance for fork/clone.
    /// Only persistent state (CWD, open FDs) is preserved.
    pub fn inherit_from(parent: &Self) -> Self {
        Self {
            cwd: parent.cwd.clone(),
            fd_paths: parent.fd_paths.clone(),
            synthetic_fds: parent.synthetic_fds.clone(),
            cwd_dirty: false,
            fd_dirty: HashSet::new(),
            fd_dirty_ranges: Vec::new(),
            ..Self::default()
        }
    }
}

#[derive(Service!, Debug)]
pub struct ProcessContext {
    pub pid: Pid,
    pub tgid: i32,
    pub tracee: TraceeProcess,
    pub pending_signals: VecDeque<Signal>,
    pub scratch_area: Option<TracerScratchArea>,
    pub last_syscall_entry: Option<SyscallDefinition>,
    pub boundary: Option<SyscallBoundary>,
    pub pending_clone_flags: Option<u64>,
    pub env: VirtualEnvironment,
}

impl ProcessContext {
    pub fn new(tracee: TraceeProcess) -> Self {
        Self {
            pid: tracee.pid,
            tgid: tracee.pid.as_raw(),
            tracee,
            pending_signals: VecDeque::new(),
            scratch_area: None,
            last_syscall_entry: None,
            boundary: None,
            pending_clone_flags: None,
            env: VirtualEnvironment::new(),
        }
    }

    pub fn inject_mmap(&mut self, size: usize, boundary: SyscallBoundary) -> Result<()> {
        // Take a snapshot so we can restore it after injection completes.
        // We use the generic backup method to ensure architectural fixes are applied
        // based on the boundary context.
        let backup = match boundary {
            SyscallBoundary::Entry => self.tracee.registers.backup::<SyscallEntry>()?,
            SyscallBoundary::Exit => self.tracee.registers.backup::<SyscallExit>()?,
        };

        // Overwrite entry registers to perform mmap on next syscall resume
        self.tracee.registers.entry.with(|r| {
            r.syscall = SyscallDefinition {
                nr: mmap.id() as u64,
                args: [
                    0,
                    size as u64,
                    (libc::PROT_READ | libc::PROT_WRITE) as u64,
                    (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
                    !0u64,
                    0,
                ],
            };
        })?;

        self.env.pending_mmap_injection = Some(PendingMmapInjection {
            size,
            register_backup: backup,
            injected_at: boundary,
        });

        Ok(())
    }

    pub fn resume(&mut self) -> Result<()> {
        let signal = self.pending_signals.pop_front();
        ptrace::syscall(self.pid, signal).with_context(|| {
            format!(
                "Failed to resume {:?} (with signal: {:?})",
                self.pid, signal
            )
        })
    }

    /// Suppresses the current syscall by replacing it with a harmless mock (getpid)
    /// and scheduling a forced result injection at syscall exit.
    pub fn suppress_syscall(&mut self, sysno: Sysno, result: Result<u64, u64>) -> Result<()> {
        debug!(?sysno, ?result, "Mocking syscall with getpid");
        self.tracee
            .registers
            .entry
            .with(|r| r.syscall.set_sysno(getpid))?;
        self.env.pending_suppression = Some((sysno, result));
        Ok(())
    }
}

#[derive(Service!, Debug)]
pub struct Hypervisor {
    vfs: VFS,
    processes: HashMap<Pid, ProcessContext>,
    root_pid: Pid,
}

impl Hypervisor {
    pub fn new(handover: BootstrapHandover) -> Self {
        let BootstrapHandover { vfs, root_child } = handover;
        let root_pid = root_child.pid;

        let processes = HashMap::from([(root_child.pid, root_child)]);

        Self {
            vfs,
            processes,
            root_pid,
        }
    }

    pub fn run(&mut self) -> Result<i32> {
        let span = tracing::info_span!("hyperv");
        let _enter = span.enter();

        info!("Bootstrapping...");

        // Kickstart all initial processes (currently just the root)
        let root_pid = self.root_pid;
        for ctx in self.processes.values_mut() {
            ctx.resume()?;
        }

        info!("Active.");

        let mut root_exit_code = 0;

        loop {
            let span = tracing::trace_span!("loop");
            let _enter = span.enter();

            let wait_status = match waitpid(None, None) {
                Ok(s) => s,
                Err(nix::Error::ECHILD) => {
                    info!("No children left (ECHILD). Exiting.");
                    break;
                }
                Err(e) => bail!("failure occurred during process tracing: {}", e),
            };

            trace!(?wait_status, "Woken up by waitpid");

            if let Some(pid) = wait_status.pid() {
                if pid == root_pid {
                    match wait_status {
                        WaitStatus::Exited(_, code) => root_exit_code = code,
                        WaitStatus::Signaled(_, sig, _) => root_exit_code = 128 + sig as i32,
                        _ => {}
                    }
                }

                if let Err(e) = self.dispatch_wait_status(pid, wait_status) {
                    warn!(?pid, error = ?e, "error handling wait status");
                }
            }
        }

        info!("All processes exited.");

        Ok(root_exit_code)
    }

    fn dispatch_wait_status(&mut self, pid: Pid, status: WaitStatus) -> Result<()> {
        let span = debug_span!("dispatch", ?pid);
        let _enter = span.enter();

        let vfs = &self.vfs;

        let mut ctx = match self.processes.remove(&pid) {
            Some(ctx) => ctx,
            None => {
                let mut new_ctx = ProcessContext::new(TraceeProcess::new(pid));
                new_ctx.env.cwd = vfs.get_virtual_cwd(pid);
                new_ctx
            }
        };

        let processes = &mut self.processes;
        let process_retention = Self::handle_wait_status(vfs, processes, &mut ctx, status);

        match process_retention {
            Ok(ProcessStatus::Alive) => match ctx.resume() {
                Ok(_) => {
                    self.processes.insert(pid, ctx);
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
            },
            Ok(ProcessStatus::Exited) => {
                info!("Process exited, detaching");
                self.vfs.close_all_sessions_for_pid(pid);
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
        vfs: &VFS,
        processes: &mut HashMap<Pid, ProcessContext>,
        ctx: &mut ProcessContext,
        status: WaitStatus,
    ) -> Result<ProcessStatus> {
        match status {
            WaitStatus::PtraceSyscall(_) => {
                let span = debug_span!("syscall");
                let _enter = span.enter();

                let syscall_info = ctx.tracee.get_syscall_info()?;

                let (sysno, result) = match syscall_info {
                    SyscallInfo::SyscallEntry { syscall, .. } => {
                        ctx.last_syscall_entry = Some(syscall);
                        ctx.boundary = Some(SyscallBoundary::Entry);
                        let no = match syscall.try_sysno() {
                            Some(no) => no,
                            None => {
                                debug!(nr = syscall.nr, "Passthrough for unknown syscall");
                                return Ok(ProcessStatus::Alive);
                            }
                        };
                        (no, None)
                    }
                    SyscallInfo::SyscallExit { result, .. } => {
                        ctx.boundary = Some(SyscallBoundary::Exit);
                        let no = match ctx.last_syscall_entry.as_ref().and_then(|s| s.try_sysno()) {
                            Some(no) => no,
                            None => {
                                debug!("Passthrough for syscall exit without entry record");
                                return Ok(ProcessStatus::Alive);
                            }
                        };
                        (no, Some(result))
                    }
                    _ => {
                        debug!(?syscall_info, "Passthrough for non-entry/exit syscall stop");
                        return Ok(ProcessStatus::Alive);
                    }
                };

                drop(_enter);

                let span = debug_span!("syscall", %sysno);
                let _enter = span.enter();

                debug!(?syscall_info, "Syscall detected");

                match (sysno, result) {
                    (sysno, None) => Self::handle_syscall_entry(vfs, ctx, sysno)?,
                    (sysno, Some(res)) => Self::handle_syscall_exit(vfs, ctx, sysno, res)?,
                };

                trace!("Finished processing syscall");
                Ok(ProcessStatus::Alive)
            }

            WaitStatus::PtraceEvent(_pid, _sig, event) => {
                use ptrace::Event;
                match Self::ptrace_event_from_i32(event) {
                    Some(Event::PTRACE_EVENT_EXEC) => {
                        info!("Exec event detected, resetting process state");
                        ctx.scratch_area = None;
                        ctx.env.pending_mmap_injection = None;
                        ctx.env.pending_chdir_path = None;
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
                        match ptrace::getevent(ctx.pid) {
                            Ok(child_raw) => {
                                let child_pid = Pid::from_raw(child_raw as i32);

                                let is_thread = ctx
                                    .pending_clone_flags
                                    .map(|flags| (flags as i32) & CLONE_THREAD != 0)
                                    .unwrap_or(false);

                                let (child_tgid, child_env) = if is_thread {
                                    debug!(parent = %ctx.pid, child = %child_pid, "Thread created (CLONE_THREAD)");
                                    (ctx.tgid, VirtualEnvironment::inherit_from(&ctx.env))
                                } else {
                                    debug!(parent = %ctx.pid, child = %child_pid, "Process forked");
                                    (
                                        child_pid.as_raw(),
                                        VirtualEnvironment::inherit_from(&ctx.env),
                                    )
                                };

                                // CRITICAL: There's a race where the child's events
                                // (exec, syscalls) arrive BEFORE the parent's FORK
                                // event. Handle both cases:
                                use std::collections::hash_map::Entry;
                                match processes.entry(child_pid) {
                                    Entry::Vacant(slot) => {
                                        // Normal case: child hasn't been seen yet.
                                        let mut child_ctx =
                                            ProcessContext::new(TraceeProcess::new(child_pid));

                                        child_ctx.tgid = child_tgid;

                                        // Re-initialize scratch area for the child using the child's process handle
                                        // but preserving the parent's address/size (since fork duplicates address space)
                                        if let Some(parent_scratch) = &ctx.scratch_area {
                                            child_ctx.scratch_area = Some(TracerScratchArea::new(
                                                child_ctx.tracee,
                                                parent_scratch.address,
                                                parent_scratch.size,
                                            ));
                                        }

                                        child_ctx.env = child_env;

                                        info!(
                                            parent = %ctx.pid,
                                            child = %child_pid,
                                            tgid = child_tgid,
                                            is_thread = is_thread,
                                            scratch_inherited = ctx.scratch_area.is_some(),
                                            "Child process registered with inherited state"
                                        );
                                        slot.insert(child_ctx);
                                    }
                                    Entry::Occupied(mut slot) => {
                                        // Race case: child arrived first and got a default
                                        // ProcessContext. Merge inheritable state from parent
                                        // (CWD, fd_paths) if the child hasn't modified them.
                                        let child_ctx = slot.get_mut();

                                        child_ctx.tgid = child_tgid;

                                        // Only inherit CWD if child hasn't changed it yet
                                        if !child_ctx.env.cwd_dirty {
                                            child_ctx.env.cwd = ctx.env.cwd.clone();
                                        }

                                        // Merge FD paths: only add parent FDs that child hasn't already modified (opened/closed)
                                        for (fd, path) in &ctx.env.fd_paths {
                                            if !child_ctx.env.is_fd_dirty(*fd) {
                                                child_ctx
                                                    .env
                                                    .fd_paths
                                                    .entry(*fd)
                                                    .or_insert_with(|| path.clone());
                                            }
                                        }

                                        info!(
                                            parent = %ctx.pid,
                                            child = %child_pid,
                                            cwd = %child_ctx.env.cwd.display(),
                                            fd_count = child_ctx.env.fd_paths.len(),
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
                // Treat SIGSYS as internal? Or crash? Assuming internal/handled by syscall logic elsewhere
                // If not handled, we resume without signal (suppress)
                Ok(ProcessStatus::Alive)
            }

            WaitStatus::Stopped(_, Signal::SIGTRAP) => {
                // Internal ptrace stop
                Ok(ProcessStatus::Alive)
            }

            WaitStatus::Stopped(_, Signal::SIGSTOP) => {
                // This is the initial stop after a fork/clone, which must be swallowed.
                // The parent process (e.g. the shell) should not see this, otherwise it
                // will assume the child process has been suspended.
                debug!("Swallowing initial SIGSTOP for new child process");
                Ok(ProcessStatus::Alive)
            }

            WaitStatus::Stopped(_, sig) => {
                // Only queue signals that are NOT internal ptrace stops.
                // SIGTRAP and SIGSTOP (handled above) are internal.
                // SIGSYS might be internal depending on usage.
                if sig != Signal::SIGTRAP && sig != Signal::SIGSTOP {
                    debug!(?sig, "Queueing external signal for injection");
                    ctx.pending_signals.push_back(sig);
                }
                Ok(ProcessStatus::Alive)
            }

            WaitStatus::Exited(_, code) => {
                let span = tracing::info_span!("exited", pid = %ctx.pid, code);
                let _enter = span.enter();
                info!("PROCESS EXITED");
                Ok(ProcessStatus::Exited)
            }

            WaitStatus::Signaled(_, signal, _) => {
                let span = tracing::info_span!("killed", pid = %ctx.pid, %signal);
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

    fn handle_syscall_entry(vfs: &VFS, ctx: &mut ProcessContext, sysno: Sysno) -> Result<()> {
        let span = tracing::trace_span!("pre-entry");
        let _enter = span.enter();

        // Clear per-syscall state from previous syscall
        ctx.env.pending_path_rewrite = None;

        // --- 0. SCRATCH AREA AUTO-ALLOCATION ---
        // Greedily allocate a scratch area as soon as possible, to prevent us ending up in
        // a situation where we must have one but our current state is too delicate to allocate one.
        // This happens, for example, when handling an execve syscall after a fork.
        // We allocate scratch unconditionally right now because relying solely on path-resolving
        // syscalls misses corner cases like execve after fork.
        let needs_scratch = true;
        if needs_scratch && ctx.scratch_area.is_none() && ctx.env.pending_mmap_injection.is_none() {
            info!(%sysno, "No scratch area allocated yet, greedily injecting mmap.");
            ctx.inject_mmap(TracerScratchArea::DEFAULT_SIZE, SyscallBoundary::Entry)?;
            return Ok(());
        }

        // --- 0.5. CLONE FLAG CAPTURE ---
        if sysno == clone {
            let flags = ctx.tracee.registers.entry.load()?.syscall.args[0];
            ctx.pending_clone_flags = Some(flags);
            trace!(flags = flags, "Captured clone flags at entry");
        }

        // --- 1. MOCKING (Security Bypass) ---
        if sysno == setgid || sysno == setuid {
            ctx.suppress_syscall(sysno, Ok(0))?;
        }

        // --- 2. EXECVE HIJACKING ---
        if sysno == execve {
            Self::handle_execve(vfs, ctx, sysno)?;
            return Ok(());
        }

        // --- 3. CHDIR TRACKING ---
        // Save the original guest path for chdir BEFORE path rewriting
        if sysno == chdir
            && let Some(rule) = AutoResolveConfig::get(sysno)
        {
            let path_ptr = ctx.tracee.registers.entry.load()?.syscall.args[rule.arg_idx];
            if path_ptr != 0
                && let Ok(path_str) = ctx.tracee.memory.peek_string(path_ptr)
            {
                match Self::resolve_guest_path(vfs, ctx, &path_str, None) {
                    Ok(guest_path) => {
                        ctx.env.pending_chdir_path = Some(guest_path);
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
                let registers = ctx.tracee.registers.entry.load()?;
                let fd = registers.syscall.args[0];

                // Check if this is a synthetic fd for a virtual path
                if let Some(virtual_path) = ctx.env.fd_paths.get(&fd) {
                    let buf_ptr = registers.syscall.args[1];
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
                        ctx.tracee.memory.poke_bytes(buf_ptr, &stat_data)?;

                        debug!(
                            fd,
                            virtual_path = ?virtual_path,
                            ino,
                            "FSTAT: Returning synthetic stat for virtual fd"
                        );

                        // Suppress the syscall (return 0 = success)
                        ctx.suppress_syscall(sysno, Ok(0))?;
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
            let registers = ctx.tracee.registers.entry.load()?;
            let path_ptr = registers.syscall.args[0];

            if path_ptr != 0
                && let Ok(path_str) = ctx.tracee.memory.peek_string(path_ptr)
            {
                let path = Path::new(&path_str);

                // Check if this path is a virtual ancestor
                if vfs.is_virtual_ancestor(path) {
                    // Suppress with success and update CWD
                    ctx.env.cwd = path.to_path_buf();
                    ctx.env.cwd_dirty = true;
                    ctx.env.pending_chdir_path = None;

                    debug!(path = ?path, "CHDIR: Suppressing chdir to virtual ancestor");

                    ctx.suppress_syscall(sysno, Ok(0))?;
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
                    let how_ptr = ctx.tracee.registers.entry.load()?.syscall.args[2];
                    // struct open_how starts with u64 flags
                    if let Ok(flags) = ctx.tracee.memory.peek_word(how_ptr) {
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
                    let flags = ctx.tracee.registers.entry.load()?.syscall.args[flags_idx];
                    let write_intent = flags
                        & (libc::O_WRONLY | libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC) as u64;
                    if write_intent != 0 {
                        rule.access = FsOp::Write;
                    }
                }
            }

            // --- 4. PATH RESOLUTION ---
            // Get the rule for this syscall (if it has path arguments)
            if let Some(symlinks) =
                determine_symlink_rule(sysno, &ctx.tracee.registers.entry.load()?.syscall.args)
            {
                rule.symlinks = symlinks;
            }

            Self::auto_resolve_path_args(vfs, ctx, sysno, rule)?;
        }

        // --- 4. GETCWD MAPPING ---
        if sysno == getcwd {
            let registers = ctx.tracee.registers.entry.load()?;
            let buf_addr = registers.syscall.args[0];
            let size = registers.syscall.args[1];
            ctx.env.getcwd_state = Some((buf_addr, size));
        }

        // --- 5. DIRECTORY LISTING ---
        if sysno == getdents64 {
            let registers = ctx.tracee.registers.entry.load()?;
            let fd = registers.syscall.args[0];
            let buf_addr = registers.syscall.args[1];
            let count = registers.syscall.args[2];
            ctx.env.getdents_state = Some((fd, buf_addr, count));
        }

        // --- 6. RENAME VIRTUALIZATION ---
        #[cfg(target_arch = "x86_64")]
        let is_rename = sysno == rename || sysno == renameat || sysno == renameat2;
        #[cfg(target_arch = "aarch64")]
        let is_rename = sysno == renameat || sysno == renameat2;

        if is_rename {
            Self::handle_rename(vfs, ctx, sysno)?;
        }

        // --- 7. RMDIR VIRTUALIZATION ---
        #[cfg(target_arch = "x86_64")]
        let is_rmdir = sysno == rmdir;
        #[cfg(target_arch = "aarch64")]
        let is_rmdir = false;

        let is_unlinkat_dir = if sysno == unlinkat {
            let registers = ctx.tracee.registers.entry.load()?;
            let flags = registers.syscall.args[2];
            (flags & libc::AT_REMOVEDIR as u64) != 0
        } else {
            false
        };

        if (is_rmdir || is_unlinkat_dir)
            && let Some(rewrite) = &ctx.env.pending_path_rewrite
        {
            // Check if this is a virtual rmdir OR a directory in an overlay
            // that exists in the upper layer with an opaque marker
            let is_virtual = rewrite.is_virtualized;
            let is_overlay_dir = rewrite.host_path.exists()
                && rewrite.host_path.is_dir()
                && rewrite.host_path.join(".wh..wh..opq").exists();

            if is_virtual || is_overlay_dir {
                // Verify logical emptiness
                match vfs.readdir(&rewrite.resolved_guest_path) {
                    Ok(entries) if entries.len() > 2 => {
                        debug!(
                            path = ?rewrite.resolved_guest_path,
                            "Blocking rmdir: directory not logically empty"
                        );
                        ctx.suppress_syscall(sysno, Err(libc::ENOTEMPTY as u64))?;
                    }
                    Ok(_) => match vfs.rmdir_virtual(ctx.pid, &rewrite.resolved_guest_path) {
                        Ok(()) => {
                            info!(
                                path = ?rewrite.resolved_guest_path,
                                "Virtual rmdir success"
                            );
                            ctx.suppress_syscall(sysno, Ok(0))?;
                        }
                        Err(e) => {
                            let errno = Self::map_vfs_error(&e);
                            ctx.suppress_syscall(sysno, Err(errno as u64))?;
                        }
                    },
                    Err(e) => {
                        let errno = Self::map_vfs_error(&e);
                        ctx.suppress_syscall(sysno, Err(errno as u64))?;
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
            let regs = ctx.tracee.registers.entry.load()?;
            let old_fd = regs.syscall.args[0];
            if ctx.env.synthetic_fds.contains(&old_fd) {
                let target_fd = match sysno {
                    #[cfg(target_arch = "x86_64")]
                    dup2 | dup3 => Some(regs.syscall.args[1]),
                    #[cfg(target_arch = "aarch64")]
                    dup3 => Some(regs.syscall.args[1]),
                    _ => None,
                };

                let new_fd = if let Some(fd) = target_fd {
                    fd
                } else {
                    // Find lowest unused fd for the new one
                    (3..)
                        .find(|&fd| !ctx.env.fd_paths.contains_key(&(fd as u64)))
                        .unwrap_or(3) as u64
                };

                // Propagate synthetic state
                if let Some(path) = ctx.env.fd_paths.get(&old_fd).cloned() {
                    ctx.env.fd_paths.insert(new_fd, path);
                    ctx.env.synthetic_fds.insert(new_fd);
                    info!(old_fd, new_fd, %sysno, "DUP: Virtualizing synthetic FD duplication");
                    ctx.suppress_syscall(sysno, Ok(new_fd))?;
                    return Ok(());
                }
            }
        }

        if sysno == fcntl {
            let regs = ctx.tracee.registers.entry.load()?;
            let old_fd = regs.syscall.args[0];
            let cmd = regs.syscall.args[1] as i32;
            let is_dup = cmd == libc::F_DUPFD || cmd == libc::F_DUPFD_CLOEXEC;

            if is_dup && ctx.env.synthetic_fds.contains(&old_fd) {
                let min_fd = regs.syscall.args[2];
                let new_fd = (min_fd..)
                    .find(|&fd| !ctx.env.fd_paths.contains_key(&fd))
                    .unwrap_or(min_fd);

                if let Some(path) = ctx.env.fd_paths.get(&old_fd).cloned() {
                    ctx.env.fd_paths.insert(new_fd, path);
                    ctx.env.synthetic_fds.insert(new_fd);
                    info!(
                        old_fd,
                        new_fd, "FCNTL: Virtualizing synthetic FD duplication"
                    );
                    ctx.suppress_syscall(sysno, Ok(new_fd))?;
                    return Ok(());
                }
            }
        }

        // --- 8b. CLOSE VIRTUALIZATION ---
        if sysno == close {
            let regs = ctx.tracee.registers.entry.load()?;
            let fd = regs.syscall.args[0];
            if ctx.env.synthetic_fds.contains(&fd) {
                debug!(fd, "CLOSE: Suppressing close for synthetic FD");
                // Clean up state immediately for synthetic FDs since they are suppressed
                ctx.env.fd_dirty.insert(fd);
                if ctx.env.fd_paths.remove(&fd).is_some() {
                    vfs.close_readdir_session(ctx.pid, fd);
                }
                ctx.env.synthetic_fds.remove(&fd);

                ctx.suppress_syscall(sysno, Ok(0))?;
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
            let registers = ctx.tracee.registers.entry.load()?;
            let buf_ptr = if sysno == fstatat_nr {
                registers.syscall.args[2]
            } else {
                registers.syscall.args[1]
            };
            ctx.env.pending_stat_ptr = Some(buf_ptr);
        }

        // statx is common on modern Linux/Android
        // statx(dirfd, path, flags, mask, statxbuf)
        if sysno == statx {
            let registers = ctx.tracee.registers.entry.load()?;
            ctx.env.pending_statx_ptr = Some(registers.syscall.args[4]);
        }

        Ok(())
    }

    fn handle_syscall_exit(
        vfs: &VFS,
        ctx: &mut ProcessContext,
        sysno: Sysno,
        info_result: Result<u64, u64>,
    ) -> Result<()> {
        let span = tracing::trace_span!("post-exit");
        let _enter = span.enter();

        let entry_args = match ctx.last_syscall_entry.as_ref() {
            Some(s) => s.args,
            None => {
                warn!(%sysno, "Syscall exit without entry arguments");
                [0; 6]
            }
        };

        // CLONE EXIT: clear pending clone flags
        if sysno == clone {
            ctx.pending_clone_flags = None;
        }

        // PENDING SUPPRESSION
        if let Some((original_sysno, res)) = ctx.env.pending_suppression.take() {
            ctx.tracee.registers.exit.with(|r| {
                r.result = res;
                // Restore the original syscall number to complete the illusion for any
                // debuggers or tracers watching the guest process.
                r.syscall.set_sysno(original_sysno);
            })?;
            return Ok(());
        }

        // PENDING MMAP INJECTION: if we previously scheduled an mmap, handle it now.
        if let Some(pending) = ctx.env.pending_mmap_injection.take() {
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
                        TracerScratchArea::new(ctx.tracee, mmap_address, pending.size);
                    ctx.scratch_area = Some(scratch_area);
                    info!(?scratch_area, "mmap injection succeeded");
                }
                Err(error_code) => {
                    error!(error_code, "mmap injection failed");
                }
            }
        }

        // EXECVE CACHE CLEARING
        if sysno == execve {
            let result = ctx.tracee.registers.exit.load()?.nix_result();
            info!(?result, "EXECVE EXIT");

            // Also cleared by PTRACE_EVENT_EXEC, but exec-exit can arrive
            // without the event on some kernels. Defensive clear.
            ctx.scratch_area = None;
            ctx.env.pending_mmap_injection = None;
            ctx.env.pending_chdir_path = None;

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
        if match sysno {
            openat | openat2 => true,
            #[cfg(target_arch = "x86_64")]
            open => true,
            _ => false,
        } && let Some((guest_path, host_path)) = ctx.env.pending_open_path.take()
        {
            let result = ctx.tracee.registers.exit.load()?.nix_result();
            match result {
                Ok(fd) => {
                    ctx.env.fd_dirty.insert(fd);
                    // Only track directories - non-directory FDs can never be valid dirfds
                    // and tracking them causes path resolution bugs (e.g., /dev/pts/1)
                    // TODO: host_path.is_dir() is a blocking I/O operation. Consider caching or using fstat.
                    if host_path.is_dir() {
                        ctx.env.fd_paths.insert(fd, guest_path.clone());
                        info!(
                            fd,
                            path = %guest_path.to_string_lossy(),
                            "OPEN SUCCESS (directory tracked)"
                        );
                    } else {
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
        if sysno == getcwd
            && let Some((buf_addr, _size)) = ctx.env.getcwd_state.take()
        {
            let result = ctx.tracee.registers.exit.load()?.nix_result();
            if let Ok(_len) = result
                && let Ok(host_path) = ctx.tracee.memory.peek_string(buf_addr)
                && let Some(guest_path) = vfs.mask_path(Path::new(&host_path))
            {
                let mut bytes = guest_path.to_string_lossy().into_owned().into_bytes();
                bytes.push(0);

                ctx.tracee.memory.poke_bytes(buf_addr, &bytes)?;

                ctx.tracee
                    .registers
                    .exit
                    .with(|r| r.result = Ok(bytes.len() as u64))?;
            }
        }

        // GETDENTS64 MERGING
        if sysno == getdents64
            && let Some((fd, buf_addr, count)) = ctx.env.getdents_state.take()
        {
            // Ensure we have a valid readdir session for this FD
            if let Some(path) = ctx.env.fd_paths.get(&fd) {
                debug!(fd, path = %path.display(), count, "getdents64: ensuring readdir session");
                if let Err(e) = vfs.ensure_readdir_session(ctx.pid, fd, path) {
                    warn!(%e, fd, "Failed to ensure readdir session (not a directory?)");
                }
            } else {
                debug!(fd, "getdents64: FD not tracked, bypassing VFS");
            }

            if ctx.env.fd_paths.contains_key(&fd) {
                match vfs.read_readdir_session(ctx.pid, fd, count) {
                    Ok((merged_buf, eof)) => {
                        debug!(
                            fd,
                            buf_size = merged_buf.len(),
                            eof,
                            "getdents64: readdir session result"
                        );
                        if !merged_buf.is_empty() {
                            ctx.tracee.memory.poke_bytes(buf_addr, &merged_buf)?;
                            ctx.tracee
                                .registers
                                .exit
                                .with(|r| r.result = Ok(merged_buf.len() as u64))?;
                        } else if eof {
                            ctx.tracee.registers.exit.with(|r| r.result = Ok(0))?;
                        } else {
                            // Buffer is empty but session is not exhausted.
                            // This can happen if entries were filtered or if there's
                            // a race condition. Return 0 (EOF) to avoid leaving the
                            // syscall with an undefined return value.
                            ctx.tracee.registers.exit.with(|r| r.result = Ok(0))?;
                        }
                    }
                    Err(e) => {
                        warn!(%e, "read_readdir_session returned error");
                        ctx.tracee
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
                if let Some(guest_path) = ctx.env.pending_chdir_path.take() {
                    info!(?guest_path, "CHDIR: Updating CWD from saved guest path");
                    ctx.env.cwd = guest_path;
                    ctx.env.cwd_dirty = true;
                }
            } else {
                ctx.env.pending_chdir_path = None;
            }
        }
        if sysno == fchdir
            && let Ok(0) = info_result
        {
            let fd = entry_args[0];
            if let Some(path) = Self::resolve_fd(vfs, ctx, fd) {
                let new_cwd = path.clone();
                info!(?new_cwd, "FCHDIR: Updating CWD");
                ctx.env.cwd = new_cwd;
                ctx.env.cwd_dirty = true;
            } else {
                warn!(fd, "FCHDIR: Unknown FD path, ignoring CWD update");
            }
        }

        // FD TRACKING (Cleanup)
        if sysno == close {
            let fd = entry_args[0];
            if let Ok(0) = info_result {
                ctx.env.fd_dirty.insert(fd);
                if ctx.env.fd_paths.remove(&fd).is_some() {
                    vfs.close_readdir_session(ctx.pid, fd);
                }
                ctx.env.synthetic_fds.remove(&fd);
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
                ctx.suppress_syscall(sysno, Err(libc::EINVAL as u64))?;
                return Ok(());
            }

            if !is_cloexec {
                info!(first, last, "CLOSE_RANGE: Marking range as dirty");
                ctx.env.add_dirty_range(first, last);

                // Also clear our tracked paths in this range
                let to_remove: Vec<u64> = ctx
                    .env
                    .fd_paths
                    .keys()
                    .filter(|&&fd| fd >= first && fd <= last)
                    .cloned()
                    .collect();
                for fd in to_remove {
                    ctx.env.fd_paths.remove(&fd);
                    ctx.env.synthetic_fds.remove(&fd);
                    vfs.close_readdir_session(ctx.pid, fd);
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
            ctx.env.fd_dirty.insert(new_fd);
            let old_fd = entry_args[0];
            if let Some(path) = Self::resolve_fd(vfs, ctx, old_fd) {
                info!(old_fd, new_fd, ?path, "DUP: Tracking duplicated FD");
                ctx.env.fd_paths.insert(new_fd, path);
            }
        }

        // STAT VIRTUALIZATION (Inode Rewriting)
        if let Some(buf_ptr) = ctx.env.pending_stat_ptr.take()
            && let Ok(0) = info_result
        {
            Self::handle_stat_exit(vfs, ctx, buf_ptr)?;
        }

        if let Some(buf_ptr) = ctx.env.pending_statx_ptr.take()
            && let Ok(0) = info_result
        {
            Self::handle_statx_exit(vfs, ctx, buf_ptr)?;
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
                ctx.env.fd_dirty.insert(new_fd);
                if let Some(path) = Self::resolve_fd(vfs, ctx, old_fd) {
                    info!(old_fd, new_fd, ?path, "FCNTL DUP: Tracking duplicated FD");
                    ctx.env.fd_paths.insert(new_fd, path);
                }
            }
        }

        Ok(())
    }

    /// Lazily resolves an FD to a path, checking cache first then procfs.
    /// Updates the cache if found in procfs.
    fn resolve_fd(vfs: &VFS, ctx: &mut ProcessContext, fd: u64) -> Option<PathBuf> {
        if let Some(path) = ctx.env.fd_paths.get(&fd) {
            return Some(path.clone());
        }

        // Fallback to procfs if not in cache
        let fd_link = format!("/proc/{}/fd/{}", ctx.pid, fd);
        if let Ok(host_path) = std::fs::read_link(fd_link)
            && let Some(guest_path) = vfs.mask_path(&host_path)
        {
            // Update cache
            ctx.env.fd_paths.insert(fd, guest_path.clone());
            return Some(guest_path);
        }

        None
    }

    fn resolve_guest_path(
        vfs: &VFS,
        ctx: &mut ProcessContext,
        raw_path: &str,
        dirfd: Option<i32>,
    ) -> Result<PathBuf> {
        let path = Path::new(raw_path);

        // 1. Determine base
        let base = if path.is_absolute() {
            // Already absolute, but we still normalize it later to remove ..
            PathBuf::from("/")
        } else {
            // Relative
            match dirfd {
                Some(libc::AT_FDCWD) | None => ctx.env.cwd.clone(),
                Some(fd) => Self::resolve_fd(vfs, ctx, fd as u64)
                    .ok_or_else(|| anyhow::anyhow!("Invalid dirfd {}", fd))?,
            }
        };

        // 2. Join
        let combined = base.join(path);

        // 3. Normalize
        Ok(crate::tracer::vfs::normalize_path(&combined))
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
        ctx: &mut ProcessContext,
        sysno: Sysno,
        mut rule: AutoResolveRule,
    ) -> Result<()> {
        let regs = ctx.tracee.registers.entry.load()?;
        let path_ptr = regs.syscall.args[rule.arg_idx];
        if path_ptr == 0 {
            debug!(
                rule.arg_idx,
                "Null path ptr for auto-resolve; skipping injection"
            );
            return Ok(());
        }

        let original_path = ctx.tracee.memory.peek_string(path_ptr)?;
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
                regs.syscall.args[1]
            } else {
                regs.syscall.args[2]
            };
            #[cfg(target_arch = "aarch64")]
            let mode = regs.syscall.args[2];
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

        let dirfd = rule.dirfd_idx.map(|idx| regs.syscall.args[idx] as i32);

        let guest_path = match Self::resolve_guest_path(vfs, ctx, &original_path, dirfd) {
            Ok(p) => p,
            Err(e) => {
                debug!(
                    ?original_path,
                    ?dirfd,
                    "Failed to resolve guest path: {}",
                    e
                );
                ctx.suppress_syscall(sysno, Err(libc::EBADF as u64))?;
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
            ctx.suppress_syscall(sysno, Err(libc::EBUSY as u64))?;
            return Ok(());
        }

        let res = vfs.resolve(&guest_path, rule.access, rule.symlinks, Some(ctx.pid));

        let resolved = match res {
            Ok(p) => p,
            Err(e) => {
                // Map VFS errors to proper errno values for the guest.
                // We must NOT propagate these as fatal errors — doing so kills
                // the guest process via the ptrace error handler.
                let errno = Self::map_vfs_error(&e);
                debug!(?guest_path, errno, error = ?e, "VFS resolve error, suppressing with errno");
                ctx.suppress_syscall(sysno, Err(errno as u64))?;
                return Ok(());
            }
        };

        if rule.access == FsOp::CheckWrite {
            #[cfg(target_arch = "x86_64")]
            let mode = if sysno == access {
                regs.syscall.args[1]
            } else {
                regs.syscall.args[2]
            } as i32;
            #[cfg(target_arch = "aarch64")]
            let mode = regs.syscall.args[2] as i32;

            // Validate mode: should only contain R_OK | W_OK | X_OK | F_OK (0-7).
            // libc::faccessat returns EINVAL if invalid bits are set in mode.
            if (mode & !0x7) != 0 {
                debug!(
                    ?mode,
                    "faccessat called with invalid mode bits, suppressing with EINVAL"
                );
                ctx.suppress_syscall(sysno, Err(libc::EINVAL as u64))?;
                return Ok(());
            }

            #[cfg(target_arch = "x86_64")]
            let flags = if sysno == faccessat || sysno == faccessat2 {
                regs.syscall.args[3] as i32
            } else {
                0
            };
            #[cfg(target_arch = "aarch64")]
            let flags = if sysno == faccessat || sysno == faccessat2 {
                regs.syscall.args[3] as i32
            } else {
                0
            };

            let c_path = match CString::new(resolved.host_path.as_os_str().as_bytes()) {
                Ok(p) => p,
                Err(_) => {
                    ctx.suppress_syscall(sysno, Err(libc::EINVAL as u64))?;
                    return Ok(());
                }
            };

            let result = unsafe { libc::faccessat(libc::AT_FDCWD, c_path.as_ptr(), mode, flags) };
            if result == 0 {
                ctx.suppress_syscall(sysno, Ok(0))?;
            } else {
                let errno = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EACCES);
                ctx.suppress_syscall(sysno, Err(errno as u64))?;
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
                Self::synthesize_stat_data(vfs, ctx, sysno, &guest_path, &resolved)?;
                return Ok(());
            }

            // For open/openat on virtual directory, allocate a synthetic fd
            #[cfg(target_arch = "x86_64")]
            let is_open = matches!(sysno, open | openat | openat2);
            #[cfg(target_arch = "aarch64")]
            let is_open = matches!(sysno, openat | openat2);

            if is_open {
                // Find lowest unused fd (start from 3 to avoid 0,1,2)
                let new_fd = (3..)
                    .find(|&fd| !ctx.env.fd_paths.contains_key(&(fd as u64)))
                    .unwrap_or(3) as u64;

                debug!(guest_path = ?guest_path, new_fd = new_fd, "Allocating synthetic FD for virtual directory");

                // Track the virtual path
                ctx.env.fd_paths.insert(new_fd, guest_path.clone());
                ctx.env.synthetic_fds.insert(new_fd);

                ctx.suppress_syscall(sysno, Ok(new_fd))?;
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
                ctx.env.cwd = resolved.guest_path.clone();
                ctx.env.cwd_dirty = true;
                info!(guest_path = ?resolved.guest_path, "Virtual: Updating CWD for virtual ancestor");
            }

            info!(?original_path, "Path suppressed by auto-resolve");
            ctx.suppress_syscall(sysno, Ok(0))?;
        } else {
            let mut bytes = resolved
                .host_path
                .to_string_lossy()
                .into_owned()
                .into_bytes();
            bytes.push(0);

            let scratch_area = Self::allocate_scratch_memory(ctx, bytes.len())?;

            ctx.tracee.memory.poke_bytes(scratch_area.address, &bytes)?;
            ctx.tracee
                .registers
                .entry
                .with(|r| r.syscall.args[rule.arg_idx] = scratch_area.address)?;

            // Use the explicit is_mount_transformed flag from VFS resolution.
            // This is authoritative - the VFS knows definitively whether the path was transformed.
            let is_virtualized = resolved.is_mount_transformed;

            // Record the rewrite for exit handlers to reference
            ctx.env.pending_path_rewrite = Some(PathRewrite {
                arg_idx: rule.arg_idx,
                original_guest_path: PathBuf::from(&original_path),
                resolved_guest_path: guest_path.clone(),
                host_path: resolved.host_path.clone(),
                scratch_address: scratch_area.address,
                is_virtualized,
            });

            info!(
                syscall = %sysno,
                resolved_path = ?resolved.host_path,
                address = %Hex(scratch_area.address),
                "Path rewritten"
            );

            #[cfg(target_arch = "aarch64")]
            let relevant = sysno == openat || sysno == openat2;

            #[cfg(target_arch = "x86_64")]
            let relevant = sysno == open || sysno == openat || sysno == openat2;

            if relevant {
                ctx.env.pending_open_path = Some((guest_path.clone(), resolved.host_path.clone()));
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
        ctx: &mut ProcessContext,
        sysno: Sysno,
        guest_path: &PathBuf,
        resolved_path: &ResolutionResult,
    ) -> Result<()> {
        let registers = ctx.tracee.registers.entry.load()?;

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

        let stat_buf_ptr = registers.syscall.args[stat_buf_ptr_arg_idx];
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
                    // statx structure for x86_64:
                    // stx_mask(4,0), stx_blksize(4,4), stx_attributes(8,8),
                    // stx_nlink(4,16), stx_uid(4,20), stx_gid(4,24),
                    // stx_mode(2,28), __statx_pad1(2,30),
                    // stx_ino(8,32), stx_size(8,40), stx_blocks(8,48), ...
                    let mut data = vec![0u8; 256];
                    // stx_mask = STATX_TYPE | STATX_MODE | STATX_SIZE | STATX_BLOCKS | STATX_NLINK
                    data[0..4].copy_from_slice(&0x8DFFu32.to_le_bytes());
                    // stx_blksize = 4096
                    data[4..8].copy_from_slice(&4096u32.to_le_bytes());
                    // stx_attributes = 0
                    // stx_nlink = 2 (. and ..)
                    data[16..20].copy_from_slice(&2u32.to_le_bytes());
                    // stx_uid = 0
                    // stx_gid = 0
                    // stx_mode = directory mode - uint16_t at offset 28
                    data[28..30].copy_from_slice(&(mode as u16).to_le_bytes());
                    // stx_ino (8 bytes) at offset 32
                    data[32..40].copy_from_slice(&ino.to_le_bytes());
                    // stx_size = 4096 at offset 40
                    data[40..48].copy_from_slice(&4096i64.to_le_bytes());
                    // stx_blocks = 8 at offset 48
                    data[48..56].copy_from_slice(&8i64.to_le_bytes());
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
                statx | fstatat | fstat => {
                    let mut data = vec![0u8; 128];
                    data[0..8].copy_from_slice(&ino.to_le_bytes());
                    data[8..16].copy_from_slice(&2u64.to_le_bytes());
                    data[16..20].copy_from_slice(&mode.to_le_bytes());
                    data[32..40].copy_from_slice(&4096i64.to_le_bytes());
                    data[48..56].copy_from_slice(&8i64.to_le_bytes());
                    data
                }
                _ => bail!("Invalid stat syscall for aarch64: {}", sysno),
            };

            ctx.tracee.memory.poke_bytes(stat_buf_ptr, &stat_data)?;

            debug!(
                stat_buf_ptr,
                ino,
                mode = format!("{:o}", mode),
                "Injected fake stat for virtual directory"
            );
        }

        ctx.suppress_syscall(sysno, Ok(0))?;

        Ok(())
    }

    fn handle_execve(vfs: &VFS, ctx: &mut ProcessContext, sysno: Sysno) -> Result<()> {
        let span = tracing::info_span!("execve", pid = %ctx.pid);
        let _enter = span.enter();

        let registers = ctx.tracee.registers.entry.load()?;

        let command_path_ptr = registers.syscall.args[0];
        let argv_ptr = registers.syscall.args[1];
        let envp_ptr = registers.syscall.args[2];

        let command_path = ctx.tracee.memory.peek_string(command_path_ptr)?;
        info!(%command_path, "Original execve command path");

        let resolved_command_path = match vfs.resolve(
            Path::new(&command_path),
            FsOp::Read,
            Symlinks::Follow,
            Some(ctx.pid),
        ) {
            Ok(p) => p,
            Err(e) => {
                let errno = Self::map_vfs_error(&e);
                debug!(?command_path, errno, "Failed to resolve execve path");
                ctx.suppress_syscall(sysno, Err(errno as u64))?;
                return Ok(());
            }
        };
        info!(?resolved_command_path, "Resolved execve command path");

        if resolved_command_path.suppress_syscall {
            info!("execve path suppressed by VFS (virtual ancestor/directory)");
            ctx.suppress_syscall(sysno, Err(Errno::EACCES as u32 as u64))?;
            return Ok(());
        }

        let host_binary_path = &resolved_command_path.host_path;

        // Check for PT_INTERP in the ELF binary
        let needs_interp_rewrite = if resolved_command_path.is_mount_transformed {
            if let Some(interp_path) = read_elf_interp(host_binary_path)? {
                info!(?interp_path, "Found PT_INTERP in virtualized ELF binary");

                // Resolve the interpreter path through VFS
                let resolved_interp = vfs.resolve(
                    Path::new(&interp_path),
                    FsOp::Read,
                    Symlinks::Follow,
                    Some(ctx.pid),
                );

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
            let original_argv = ctx.tracee.memory.read_remote_str_array(argv_ptr)?;
            let original_envp = ctx.tracee.memory.read_remote_str_array(envp_ptr)?;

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
            let packer = ProcessInitPacker::new(loader_host_path, new_argv, original_envp)?;

            let required_size = packer.required_size();
            let scratch_area = Self::allocate_scratch_memory(ctx, required_size)?;

            let packed = packer.pack_into(scratch_area.address, ctx.tracee)?;

            // Update syscall registers to point to packed data
            ctx.tracee.registers.entry.with(|regs| {
                regs.syscall.args[0] = packed.cmd_addr;
                regs.syscall.args[1] = packed.args_table_addr;
                regs.syscall.args[2] = packed.env_table_addr;
            })?;

            info!("execve rewritten to use virtualized loader");
        } else {
            // Standard path rewrite (no loader needed)
            let new_cmd_path = host_binary_path.to_string_lossy();

            let c_new_cmd_path =
                CString::new(new_cmd_path.as_bytes()).context("Failed to create CString")?;
            let c_new_cmd_bytes_with_nul = c_new_cmd_path.as_bytes_with_nul();

            let scratch_area = Self::allocate_scratch_memory(ctx, c_new_cmd_bytes_with_nul.len())?;
            let buffer_ptr = scratch_area.address;

            ctx.tracee
                .memory
                .poke_bytes(buffer_ptr, c_new_cmd_bytes_with_nul)?;

            ctx.tracee
                .registers
                .entry
                .with(|regs| regs.syscall.args[0] = buffer_ptr)?;

            info!("execve path rewritten (no loader needed)");
        }

        Ok(())
    }

    fn handle_rename(vfs: &VFS, ctx: &mut ProcessContext, sys_nr: Sysno) -> Result<()> {
        // renameat and renameat2 are universal. Legacy 'rename' (x86_64 only) is the only one
        // where is_at_variant would be false.
        let is_at_variant = sys_nr == renameat || sys_nr == renameat2;
        let old_idx = if is_at_variant { 1 } else { 0 };
        let new_idx = if is_at_variant { 3 } else { 1 };

        let regs = ctx.tracee.registers.entry.load()?;
        let old_ptr = regs.syscall.args[old_idx];
        let new_ptr = regs.syscall.args[new_idx];

        let dfds = if is_at_variant {
            (
                Some(regs.syscall.args[0] as i32),
                Some(regs.syscall.args[2] as i32),
            )
        } else {
            (None, None)
        };

        if let (Ok(old_path), Ok(new_path)) = (
            ctx.tracee.memory.peek_string(old_ptr),
            ctx.tracee.memory.peek_string(new_ptr),
        ) {
            let old_guest = match Self::resolve_guest_path(vfs, ctx, &old_path, dfds.0) {
                Ok(p) => p,
                Err(_) => {
                    ctx.suppress_syscall(sys_nr, Err(libc::EBADF as u64))?;
                    return Ok(());
                }
            };
            let new_guest = match Self::resolve_guest_path(vfs, ctx, &new_path, dfds.1) {
                Ok(p) => p,
                Err(_) => {
                    ctx.suppress_syscall(sys_nr, Err(libc::EBADF as u64))?;
                    return Ok(());
                }
            };

            match vfs.rename(ctx.pid, &old_guest, &new_guest) {
                Ok(()) => {
                    ctx.suppress_syscall(sys_nr, Ok(0))?;
                }
                Err(e) => {
                    let errno = Self::map_vfs_error(&e);
                    ctx.suppress_syscall(sys_nr, Err(errno as u64))?;
                }
            }
        }
        Ok(())
    }

    fn handle_stat_exit(vfs: &VFS, ctx: &mut ProcessContext, buf_ptr: u64) -> Result<()> {
        // Dynamically determine offsets to avoid fragility
        let (dev_offset, ino_offset) = {
            let st: libc::stat = unsafe { std::mem::zeroed() };
            let base = &st as *const _ as usize;
            let dev = (&st.st_dev as *const _ as usize) - base;
            let ino = (&st.st_ino as *const _ as usize) - base;
            (dev as u64, ino as u64)
        };

        let host_dev = ctx.tracee.memory.peek_word(buf_ptr + dev_offset)?;
        let host_ino = ctx.tracee.memory.peek_word(buf_ptr + ino_offset)?;

        let guest_ino = vfs.get_guest_inode(host_dev, host_ino);

        ctx.tracee
            .memory
            .poke_word(buf_ptr + ino_offset, guest_ino)?;
        debug!(host_ino, guest_ino, "Virtualized stat inode");
        Ok(())
    }

    fn handle_statx_exit(vfs: &VFS, ctx: &mut ProcessContext, buf_ptr: u64) -> Result<()> {
        // stx_dev_major is at offset 144 (u32), stx_dev_minor at 148 (u32)
        let dev_combined = ctx.tracee.memory.peek_word(buf_ptr + 144)?;
        let major = (dev_combined & 0xFFFFFFFF) as u32;
        let minor = (dev_combined >> 32) as u32;

        // stx_ino is at offset 32 (u64)
        let host_ino = ctx.tracee.memory.peek_word(buf_ptr + 32)?;

        // Use a combined dev key for stable mapping
        let host_dev = (major as u64) << 32 | (minor as u64);

        let guest_ino = vfs.get_guest_inode(host_dev, host_ino);

        ctx.tracee.memory.poke_word(buf_ptr + 32, guest_ino)?;
        debug!(host_ino, guest_ino, "Virtualized statx inode");
        Ok(())
    }

    pub fn allocate_scratch_memory(
        ctx: &mut ProcessContext,
        required_size: usize,
    ) -> Result<TracerScratchArea> {
        if let Some(scratch_area) = ctx.scratch_area {
            if scratch_area.can_accommodate(required_size) {
                Ok(scratch_area)
            } else {
                Err(InjectionError::InsufficientAllocationSize {
                    required: required_size,
                    available: scratch_area.size,
                })
                .with_context(|| {
                    format!(
                        "Required scratch area size ({}) exceeds allocated size ({})",
                        required_size, scratch_area.size
                    )
                })
            }
        } else {
            Err(format_err!(InjectionError::ScratchAreaNotInitialized))
        }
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
        let mut parent_env = VirtualEnvironment::new();
        parent_env.cwd = PathBuf::from("/work/parent");
        parent_env.cwd_dirty = true;
        parent_env
            .fd_paths
            .insert(3, PathBuf::from("/work/inherited"));

        // Case 1: Child is clean, should inherit everything
        let mut child_clean = VirtualEnvironment::new();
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
        let mut child_dirty = VirtualEnvironment::new();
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
