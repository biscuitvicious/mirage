use std::{
    cell::RefCell,
    collections::HashMap,
    fmt::Debug,
    fs::read_link,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use anyhow::{Context, Result, anyhow, bail, format_err};
use nix::{
    sys::{ptrace, signal::Signal},
    unistd::Pid,
};
use syscalls::Sysno::{self, *};
use tracing::{Level, debug, debug_span, error, field::Empty, info, instrument, trace, warn};

use crate::tracee::{
    SyscallResult,
    native::NativeRegistersBackup,
    syscall_info::{SyscallInfo, SyscallStage, name},
    thread::TraceeThread,
};

use super::{
    ThreadAction,
    memory::scratch::{ScratchAllocation, ScratchAllocationError, TracerScratchArea},
    process_env::ProcessEnvironment,
    ptrace_ext,
    stats::ProgramStats,
    vfs::{VFS, VfsRef},
    work_state::{LastEntryStop, WorkState},
};

// ==========================================
// State & Context Management
// ==========================================

/// A thread being supervised by the hypervisor.
///
/// Each entry in the hypervisor's `threads` HashMap is one `TracedThread`.
///
/// - **`env: Arc<ProcessEnvironment>`** — Shared, persistent state (CWD, FDs, scratch area).
///   Cloned via `Arc::clone()` for threads, deep-copied for forks.
/// - **`work: WorkState`** — Per-thread working state (pending syscall data, signal queues).
///   Never shared. Fresh `Default` for threads.
#[derive(Clone, Debug)]
pub struct TracedThread {
    /// Process ID as seen by ptrace.
    pub pid: Pid,
    /// Thread group ID. For the initial thread, `tgid == pid`. For threads created with
    /// `CLONE_THREAD`, the child inherits the parent's tgid.
    pub tgid: i32,
    /// Low-level ptrace interface for register and memory access.
    pub tracee: TraceeThread,
    /// Shared process environment (CWD, FDs, scratch area).
    /// Shared across threads via `Arc::clone()` for `CLONE_THREAD` clones.
    pub env: Arc<RefCell<ProcessEnvironment>>,
    /// Per-thread working state (pending syscall data, signals).
    /// Never shared — each thread has its own copy.
    pub work: WorkState,
    /// Direct mutable reference to the shared VFS mount stack.
    /// Safe because the tracer is single-threaded and the hypervisor owns the `VFS`.
    pub vfs: VfsRef,
    /// Shared syscall timing accumulator. One instance shared across all threads.
    pub stats: Arc<RefCell<ProgramStats>>,
}

impl TracedThread {
    /// Creates a new `TracedThread` for the given tracee.
    ///
    /// # Safety Note
    ///
    /// The `env` field uses `Arc<RefCell<ProcessEnvironment>>`. This is not `Send + Sync`
    /// because `RefCell` is not thread-safe. This is intentional: the **tracer** runs
    /// single-threaded, so `RefCell` is sufficient. The `Arc` enables shared ownership
    /// between parent and child threads of the *tracee* (via `CLONE_THREAD`), not across
    /// tracer threads.
    #[allow(clippy::arc_with_non_send_sync)]
    pub fn new(
        tracee: TraceeThread,
        vfs: &mut VFS,
        syscall_time: Arc<RefCell<ProgramStats>>,
    ) -> Self {
        Self {
            pid: tracee.pid,
            tgid: tracee.pid.as_raw(),
            tracee,
            env: Arc::new(RefCell::new(ProcessEnvironment::new())),
            work: WorkState::default(),
            vfs: VfsRef::new(vfs),
            stats: syscall_time,
        }
    }

    /// Immediately mutates the given exact Native registers to execute an mmap syscall.
    /// The PC is implicitly rewound so the kernel re-runs the `syscall` instruction.
    pub fn execute_mmap_injection(
        &mut self,
        backup: NativeRegistersBackup,
        size: usize,
    ) -> Result<()> {
        let mut native = backup.snapshot;

        let args = [
            0,
            size as u64,
            (libc::PROT_READ | libc::PROT_WRITE) as u64,
            (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
            !0u64,
            0,
        ];

        #[cfg(target_arch = "x86_64")]
        {
            native.rax = mmap as u64; // instruction evaluates this
            native.orig_rax = mmap as u64;
            [
                native.rdi, native.rsi, native.rdx, native.r10, native.r8, native.r9,
            ] = args;
        }

        #[cfg(target_arch = "aarch64")]
        {
            native.regs[8] = mmap as u64;
            native.regs[0..6].copy_from_slice(&args);
            native.orig_x0 = 0;
        }

        self.tracee.registers.native.save(native)?;

        Ok(())
    }

    /// Resumes the tracee, delivering the first of any pending signals (FIFO order).
    ///
    /// Resume strategy priority:
    /// 1. `in_syscall_tracing` → `PTRACE_SYSCALL` (kernel demands it, overrides everything)
    /// 2. No pending signals && `in_group_stop` → `PTRACE_LISTEN` (enter group-stop)
    /// 3. Otherwise → `PTRACE_CONT` (deliver signal if pending, or continue normally)
    pub fn resume(&mut self, seccomp_mode: bool, action: ThreadAction) -> Result<()> {
        if let ThreadAction::Signal(new_signal) = action {
            self.work.pending_signals.push_back(new_signal);
        }

        let pending_signal = self.work.pending_signals.pop_front();

        if !seccomp_mode {
            return ptrace::syscall(self.pid, pending_signal).with_context(|| {
                format!(
                    "Failed to resume {:?} with PTRACE_SYSCALL (signal delivery: {:?})",
                    self.pid, pending_signal
                )
            });
        }

        if self.work.last_entry_stop.is_some() || self.work.pending_mmap_injection.is_some() {
            return ptrace::syscall(self.pid, pending_signal).with_context(|| {
                format!(
                    "Failed to resume {:?} with PTRACE_SYSCALL (signal delivery: {:?})",
                    self.pid, pending_signal
                )
            });
        }

        if pending_signal.is_none() && self.work.in_group_stop {
            return ptrace_ext::listen(self.pid, None)
                .with_context(|| format!("Failed to PTRACE_LISTEN {:?}", self.pid));
        }

        ptrace::cont(self.pid, pending_signal).with_context(|| {
            format!(
                "Failed to resume {:?} with PTRACE_CONT (signal delivery: {:?})",
                self.pid, pending_signal
            )
        })
    }

    pub fn handle_clone_fork_event_stop(
        &mut self,
        threads: &mut HashMap<Pid, TracedThread>,
    ) -> anyhow::Result<ThreadAction> {
        match ptrace::getevent(self.pid) {
            Ok(child_raw_pid) => {
                let child_pid = Pid::from_raw(child_raw_pid as i32);

                let is_thread = self
                    .work
                    .pending_clone_flags
                    .map(|flags| (flags as i32) & libc::CLONE_THREAD != 0)
                    .unwrap_or(false);

                let (child_tgid, child_env) = if is_thread {
                    debug!(parent = %self.pid, child = %child_pid, "Thread created (CLONE_THREAD)");
                    (self.tgid, Arc::clone(&self.env))
                } else {
                    debug!(parent = %self.pid, child = %child_pid, "Process forked");
                    (
                        child_pid.as_raw(),
                        ProcessEnvironment::inherit_from(&self.env.borrow()),
                    )
                };

                use std::collections::hash_map::Entry;
                match threads.entry(child_pid) {
                    Entry::Vacant(slot) => {
                        let mut child_thread = TracedThread::new(
                            TraceeThread::new(child_pid),
                            &mut self.vfs,
                            Arc::clone(&self.stats),
                        );

                        child_thread.work.pending_sigstop_suppression = true;
                        child_thread.tgid = child_tgid;

                        if let Some(parent_scratch) = &self.env.borrow().scratch_area {
                            child_thread.env.borrow_mut().scratch_area =
                                Some(TracerScratchArea::new(parent_scratch.orig));
                        }

                        child_thread.env = child_env;

                        info!(
                            parent = %self.pid,
                            child = %child_pid,
                            tgid = child_tgid,
                            is_thread = is_thread,
                            scratch_inherited = self.env.borrow().scratch_area.is_some(),
                            "Child process registered with inherited state"
                        );
                        slot.insert(child_thread);
                    }
                    Entry::Occupied(mut slot) => {
                        let child_thread = slot.get_mut();

                        child_thread.work.pending_sigstop_suppression = true;
                        child_thread.tgid = child_tgid;

                        if is_thread {
                            let parent_env = self.env.borrow();
                            let mut child_env = child_thread.env.borrow_mut();

                            if !child_env.cwd_dirty {
                                child_env.cwd = parent_env.cwd.clone();
                            }

                            for (fd, path) in &parent_env.fd_paths {
                                if !child_env.is_fd_dirty(*fd) {
                                    child_env
                                        .fd_paths
                                        .entry(*fd)
                                        .or_insert_with(|| path.clone());
                                }
                            }
                        } else {
                            let parent_env = self.env.borrow();
                            let mut child_env = child_thread.env.borrow_mut();

                            if !child_env.cwd_dirty {
                                child_env.cwd = parent_env.cwd.clone();
                            }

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
                            let env = child_thread.env.borrow();
                            (env.cwd.display().to_string(), env.fd_paths.len())
                        };

                        info!(
                            parent = %self.pid,
                            child = %child_pid,
                            cwd = %cwd_display,
                            fd_count = fd_count,
                            "Late parent event: merged inherited state into existing child"
                        );
                    }
                }
            }
            Err(e) => {
                error!(
                    error = ?e,
                    "Failed to get child PID from ptrace event!"
                );
            }
        }

        Ok(ThreadAction::Resume)
    }

    #[instrument(level = Level::DEBUG, skip(self), fields(%self.pid), err)]
    pub fn handle_syscall_stop(&mut self) -> anyhow::Result<ThreadAction> {
        let span = debug_span!("syscall stop", sysno = Empty);
        let _ = span.enter();

        let start_time = Instant::now();

        let syscall_info = self.tracee.syscall_info.load()?;
        debug!(?syscall_info, last_entry_stop = ?self.work.last_entry_stop, "Syscall stop triggered");
        span.record("sysno", name(&syscall_info.try_sysno()));

        let mut sysno: Option<Sysno> = syscall_info.try_sysno();

        let ret = match syscall_info.stage {
            SyscallStage::Entry { sys } => {
                if let Some(last_entry_stop) = self.work.last_entry_stop.as_ref() {
                    if syscall_info.state != last_entry_stop.state {
                        Err(anyhow!(
                            "Syscall entry state has diverged from last entry stop state: expected: {:?}, but was: {:?}",
                            last_entry_stop.state,
                            syscall_info.state
                        ))
                    } else {
                        debug!(
                            ?last_entry_stop,
                            "Syscall entry already recorded at this state, skipping syscall entry stop."
                        );

                        Ok(ThreadAction::Resume)
                    }
                } else {
                    let mut syscall = LastEntryStop::new(sys.sysno(), sys.args, syscall_info.state);
                    self.handle_syscall_entry_stop(&mut syscall)?;
                    self.work.last_entry_stop = Some(syscall);

                    Ok(ThreadAction::Resume)
                }
            }
            SyscallStage::Exit { ret } => match self.work.last_entry_stop.take() {
                Some(last_entry_stop) => {
                    sysno = Some(last_entry_stop.no);

                    let sysno = last_entry_stop.no;

                    if sysno != execve
                        && sysno != execveat
                        && sysno != rt_sigreturn
                        && syscall_info.state != last_entry_stop.state
                    {
                        Err(anyhow!(
                            "Syscall entry state has diverged from last entry stop state: expected: {:?}, but was: {:?}",
                            last_entry_stop.state,
                            syscall_info.state
                        ))
                    } else {
                        self.handle_syscall_exit_stop(last_entry_stop, ret)
                            .map(|_| ThreadAction::Resume)
                    }
                }
                None => Err(anyhow!(
                    "Syscall exit stop triggered without last entry stop set: {:?}",
                    syscall_info
                )),
            },
            SyscallStage::Seccomp { .. } => {
                debug!(
                    ?syscall_info,
                    "Syscall stop triggered with Seccomp SyscallInfo, routing to seccomp handler"
                );

                self.handle_seccomp_event_stop(&syscall_info)
            }
            _ => {
                warn!(?syscall_info, "Non-entry/exit syscall stop, ignoring");
                Ok(ThreadAction::Resume)
            }
        };

        self.stats.borrow_mut().record(sysno, ret, start_time)
    }

    #[instrument(level = Level::DEBUG, skip(self), fields(%self.pid), err)]
    pub fn handle_seccomp_event_stop(
        &mut self,
        syscall_info: &SyscallInfo,
    ) -> anyhow::Result<ThreadAction> {
        let span = debug_span!(
            "seccomp event stop",
            sysno = name(&syscall_info.try_sysno())
        );
        let _ = span.enter();

        if let Some(last_entry_stop) = &self.work.last_entry_stop {
            if syscall_info.state != last_entry_stop.state {
                bail!(
                    "Seccomp event state has diverged from last entry stop state: expected: {:?}, but was: {:?}",
                    last_entry_stop.state,
                    syscall_info.state
                );
            }

            debug!(
                ?last_entry_stop,
                "Syscall entry already recorded at this program state, skipping seccomp event stop handler",
            );
            return Ok(ThreadAction::Resume);
        }

        let SyscallInfo {
            stage: SyscallStage::Seccomp { sys, .. },
            ..
        } = syscall_info
        else {
            bail!(
                "Non-seccomp syscall info received in seccomp event stop handler: {:?}",
                syscall_info
            );
        };

        let mut syscall = LastEntryStop::new(sys.sysno(), sys.args, syscall_info.state);
        self.handle_syscall_entry_stop(&mut syscall)?;
        self.work.last_entry_stop = Some(syscall);

        Ok(ThreadAction::Resume)
    }

    #[instrument(level = Level::DEBUG, skip(self, syscall), fields(%self.pid, %syscall.no), err)]
    pub fn handle_syscall_entry_stop(&mut self, syscall: &mut LastEntryStop) -> anyhow::Result<()> {
        super::handle::syscall_entry_stop(self, syscall)
    }

    #[instrument(level = Level::DEBUG, skip(self), fields(%self.pid), err)]
    pub fn handle_syscall_exit_stop(
        &mut self,
        syscall: LastEntryStop,
        ret: SyscallResult,
    ) -> anyhow::Result<()> {
        super::handle::syscall_exit_stop(self, syscall, ret)
    }

    pub fn resolve_fd(&self, fd: u64) -> Option<PathBuf> {
        if let Some(path) = self.env.borrow().fd_paths.get(&fd) {
            return Some(path.clone());
        }

        let fd_link = format!("/proc/{}/fd/{}", self.pid, fd);
        if let Ok(host_path) = read_link(fd_link)
            && let Some(guest_path) = self.vfs.mask_path(&host_path)
        {
            self.env
                .borrow_mut()
                .fd_paths
                .insert(fd, guest_path.clone());
            return Some(guest_path);
        }

        None
    }

    pub fn resolve_guest_path(
        &self,
        path: impl AsRef<Path>,
        dirfd: Option<i32>,
    ) -> anyhow::Result<PathBuf> {
        let base = match dirfd {
            Some(libc::AT_FDCWD) | None => self.env.borrow().cwd.clone(),
            Some(fd) => self
                .resolve_fd(fd as u64)
                .ok_or_else(|| anyhow::anyhow!("Invalid dirfd {}", fd))?,
        };

        Ok(crate::tracer::vfs::normalize_path(base.join(path)))
    }

    pub fn allocate_scratch_memory(
        &self,
        syscall: &mut LastEntryStop,
        required_size: usize,
    ) -> anyhow::Result<ScratchAllocation> {
        let env = self.env.borrow();

        let scratch_area = env.scratch_area.as_ref().ok_or(format_err!(
            ScratchAllocationError::ScratchAreaNotInitialized
        ))?;

        let allocation = scratch_area.allocate(required_size).with_context(|| {
            format!(
                "Failed to allocate {} bytes from scratch area",
                required_size
            )
        })?;

        syscall.scratch_allocations.insert(allocation.clone());

        Ok(allocation)
    }

    #[instrument(level = Level::TRACE, skip(self, seccomp_mode), fields(%self.pid), err)]
    pub fn handle_stop_event_stop(
        &mut self,
        signal: Signal,
        seccomp_mode: bool,
    ) -> Result<ThreadAction> {
        if signal == Signal::SIGTRAP {
            trace!("Swallowing ptrace-internal SIGTRAP");
            return Ok(ThreadAction::Resume);
        }

        if signal == Signal::SIGCONT {
            self.work.in_group_stop = false;
            debug!("Tracee received SIGCONT, leaving group-stop");
            return Ok(ThreadAction::Signal(signal));
        }

        if signal == Signal::SIGSTOP && self.work.pending_sigstop_suppression {
            debug!("Suppressing initial kernel SIGSTOP for new fork/clone child");
            self.work.pending_sigstop_suppression = false;
            return Ok(ThreadAction::Resume);
        }

        let process_retention = if signal == Signal::SIGSTOP {
            ThreadAction::Resume
        } else {
            ThreadAction::Signal(signal)
        };

        if seccomp_mode {
            self.work.in_group_stop = true;
            debug!(?signal, "Group-stop signal, resuming with PTRACE_LISTEN");
            Ok(process_retention)
        } else {
            debug!(?signal, "Group-stop signal received in PTRACE_EVENT_STOP");
            Ok(process_retention)
        }
    }
}
