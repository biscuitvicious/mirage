use std::{
    cell::RefCell,
    collections::{HashMap, HashSet, hash_map::DefaultHasher},
    fmt::Debug,
    fs::read_link,
    hash::{Hash, Hasher},
    io, mem,
    ops::ControlFlow,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use anyhow::{Context, Result, anyhow, bail, format_err};
use nix::{
    errno::Errno,
    sys::{ptrace, signal::Signal},
    unistd::Pid,
};
use syscalls::Sysno::{self, *};
use tracing::{
    Level, debug, debug_span, error, field::Empty, info, info_span, instrument, trace, trace_span,
    warn,
};

use util::{
    ffi::{CStringResultExt, TryToCString},
    mem::word_align,
};

use crate::tracee::{
    SyscallResult,
    memory::RemoteBuffer,
    native::{InstructionPointer, NativeRegistersBackup},
    registers::{EntryStop, ExitStop, Registers},
    syscall_info::{SyscallInfo, SyscallStage, name},
    thread::TraceeThread,
};

use super::{
    ThreadAction,
    auto_resolve::{AutoResolveFd, AutoResolvePath},
    elf::read_elf_interp,
    memory::{
        pack::CommandInvocationPacker,
        scratch::{ScratchAllocation, ScratchAllocationError, TracerScratchArea},
    },
    process_env::ProcessEnvironment,
    ptrace_ext,
    seccomp::is_seccomp_traced_syscall,
    stats::ProgramStats,
    vfs::{FsOp, ReaddirSessionKey, ResolutionResult, Symlinks, VFS, VfsRef, map_to_nix_errno},
    work_state::{LastEntryStop, MmapInjection, PathRewrite, SyscallSuppression, WorkState},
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
        let span = trace_span!("entry stop", sysno = syscall.no.name());
        let _ = span.enter();

        if self.try_scratch_alloc(syscall)?.is_break() {
            return Ok(());
        }

        // Early exit for syscalls not in seccomp filter (after mmap injection)
        if !is_seccomp_traced_syscall(syscall.no) {
            return Ok(());
        }

        if syscall.no == clone {
            self.work.pending_clone_flags = Some(syscall.args[0]);
            trace!(flags = syscall.args[0], "Captured clone flags at entry");
        }

        if syscall.no == exit_group {
            self.work.pending_exit_group_status = Some(syscall.args[0] as i32);
            trace!(
                status = syscall.args[0],
                "Captured exit_group status at entry"
            );
        }

        if syscall.no == setgid || syscall.no == setuid {
            let regs = self.tracee.registers.load::<EntryStop>()?;
            syscall.suppress(Ok(0), &regs)?;
            return Ok(());
        }

        if syscall.no == execve || syscall.no == execveat {
            let regs = self.tracee.registers.load::<EntryStop>()?;
            return self.handle_execve_entry_stop(syscall, &regs);
        }

        self.try_chdir_tracking(syscall);

        if self.try_fstat_synthetic(syscall)?.is_break() {
            return Ok(());
        }

        if self.try_chdir_virtual_ancestor(syscall)?.is_break() {
            return Ok(());
        }

        if self.try_mknod_device_guard(syscall)?.is_break() {
            return Ok(());
        }

        if self.try_path_virtualization(syscall)?.is_break() {
            return Ok(());
        }

        if self.try_fd_virtualization(syscall)?.is_break() {
            return Ok(());
        }

        if self.try_rename(syscall)?.is_break() {
            return Ok(());
        }

        if self.try_link(syscall)?.is_break() {
            return Ok(());
        }

        if self.try_rmdir(syscall)?.is_break() {
            return Ok(());
        }

        if self.try_dup_virtualization(syscall)?.is_break() {
            return Ok(());
        }

        if self.try_fcntl_dup(syscall)?.is_break() {
            return Ok(());
        }

        if self.try_close_synthetic(syscall)?.is_break() {
            return Ok(());
        }

        Ok(())
    }

    fn try_scratch_alloc(
        &mut self,
        syscall: &mut LastEntryStop,
    ) -> anyhow::Result<ControlFlow<()>> {
        const INJECT_MMAP_SYSCALL_BLACKLIST: &[Sysno] =
            &[/* execve, execveat, */ exit, exit_group, rt_sigreturn];

        if INJECT_MMAP_SYSCALL_BLACKLIST.contains(&syscall.no) {
            return Ok(ControlFlow::Continue(()));
        }

        let pending_mmap_injection = self
            .work
            .pending_mmap_injection
            .filter(|&pending| pending != MmapInjection::Required);

        let env = self.env.borrow();
        if env.scratch_area.is_some()
            || env.pending_scratch_area.is_some()
            || pending_mmap_injection.is_some()
        {
            return Ok(ControlFlow::Continue(()));
        }
        drop(env);

        let regs = self.tracee.registers.load::<EntryStop>()?;

        info!(%syscall.no, "No scratch area allocated yet, scheduling mmap injection for exit stop");

        self.work.pending_mmap_injection = Some(MmapInjection::PendingAtExit {
            size: TracerScratchArea::DEFAULT_SIZE,
            original_registers: regs.backup(InstructionPointer::Rewind),
        });

        self.env.borrow_mut().pending_scratch_area = Some(self.pid);

        syscall.suppress(Ok(0), &regs)?;
        Ok(ControlFlow::Break(()))
    }

    fn try_chdir_tracking(&self, syscall: &mut LastEntryStop) {
        if syscall.no != chdir {
            return;
        }

        let Some(auto_resolve) = AutoResolvePath::of(chdir) else {
            return;
        };

        let path_ptr = syscall.args[auto_resolve.path];
        if path_ptr != 0
            && let Ok(path_str) = self.tracee.memory.read_string(path_ptr)
        {
            match self.resolve_guest_path(&path_str, None) {
                Ok(guest_path) => {
                    syscall.pending_chdir_path = Some(guest_path);
                }
                Err(e) => {
                    warn!(
                        "Failed to resolve guest path for chdir ({}): {}",
                        path_str, e
                    );
                }
            }
        }
    }

    fn try_fstat_synthetic(
        &mut self,
        syscall: &mut LastEntryStop,
    ) -> anyhow::Result<ControlFlow<()>> {
        if syscall.no != fstat {
            return Ok(ControlFlow::Continue(()));
        }

        let fd = syscall.args[0];
        if !self.env.borrow().synthetic_fds.contains(&fd) {
            return Ok(ControlFlow::Continue(()));
        }

        let Some(virtual_path) = self.env.borrow().fd_paths.get(&fd).cloned() else {
            return Ok(ControlFlow::Continue(()));
        };

        let buf_ptr = syscall.args[1];
        if buf_ptr == 0 {
            return Ok(ControlFlow::Continue(()));
        }

        let mut hasher = DefaultHasher::new();
        virtual_path.hash(&mut hasher);
        let ino = (hasher.finish() % 0xFFFFFFFFFFFFF) | 0x80000000000;

        let mode = 0o40777u32;

        #[cfg(target_arch = "x86_64")]
        let stat_data: Vec<u8> = {
            let mut data = vec![0u8; 144];
            data[8..16].copy_from_slice(&ino.to_le_bytes());
            data[16..24].copy_from_slice(&2u64.to_le_bytes());
            data[24..28].copy_from_slice(&mode.to_le_bytes());
            data[48..56].copy_from_slice(&4096i64.to_le_bytes());
            data[56..64].copy_from_slice(&4096i64.to_le_bytes());
            data[64..72].copy_from_slice(&8i64.to_le_bytes());
            data
        };

        #[cfg(target_arch = "aarch64")]
        let stat_data: Vec<u8> = {
            let mut data = vec![0u8; 128];
            data[0..8].copy_from_slice(&ino.to_le_bytes());
            data[8..16].copy_from_slice(&2u64.to_le_bytes());
            data[16..20].copy_from_slice(&mode.to_le_bytes());
            data[32..40].copy_from_slice(&4096i64.to_le_bytes());
            data[48..56].copy_from_slice(&8i64.to_le_bytes());
            data
        };

        self.tracee.memory.write_bytes(buf_ptr, &stat_data)?;

        debug!(
            fd,
            virtual_path = ?virtual_path,
            ino,
            stat_hex = %stat_data.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "FSTAT: Returning synthetic stat for virtual fd"
        );

        let regs = self.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(Ok(0), &regs)?;
        Ok(ControlFlow::Break(()))
    }

    fn try_chdir_virtual_ancestor(
        &mut self,
        syscall: &mut LastEntryStop,
    ) -> anyhow::Result<ControlFlow<()>> {
        if syscall.no != chdir {
            return Ok(ControlFlow::Continue(()));
        }

        let path_ptr = syscall.args[0];
        if path_ptr == 0 {
            return Ok(ControlFlow::Continue(()));
        }

        let Ok(path_str) = self.tracee.memory.read_string(path_ptr) else {
            return Ok(ControlFlow::Continue(()));
        };

        let path = Path::new(&path_str);
        if !self.vfs.is_virtual_ancestor(path) {
            return Ok(ControlFlow::Continue(()));
        }

        let mut env = self.env.borrow_mut();
        env.cwd = path.to_path_buf();
        env.cwd_dirty = true;
        drop(env);
        syscall.pending_chdir_path = None;

        debug!(path = ?path, "CHDIR: Suppressing chdir to virtual ancestor");

        let regs = self.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(Ok(0), &regs)?;
        Ok(ControlFlow::Break(()))
    }

    fn try_path_virtualization(
        &mut self,
        syscall: &mut LastEntryStop,
    ) -> anyhow::Result<ControlFlow<()>> {
        let Some(mut auto_resolve) = AutoResolvePath::of(syscall.no) else {
            return Ok(ControlFlow::Continue(()));
        };

        if let Some(intent) = self.get_intent_override(syscall, &auto_resolve)? {
            auto_resolve.intent = intent;
        }

        if let Some(symlinks) = Self::get_links_override(syscall) {
            auto_resolve.links = symlinks;
        }

        let regs = self.tracee.registers.load::<EntryStop>()?;
        self.auto_resolve_path_arg(syscall, auto_resolve, &regs)?;
        Ok(ControlFlow::Continue(()))
    }

    fn get_intent_override(
        &self,
        syscall: &LastEntryStop,
        auto_resolve: &AutoResolvePath,
    ) -> nix::Result<Option<FsOp>> {
        if auto_resolve.intent != FsOp::Read {
            return Ok(None);
        }

        let flags = if syscall.no == openat2 {
            let how_ptr = syscall.args[2];
            Some(self.tracee.memory.read_word(how_ptr)?)
        } else {
            let flags_arg_at = match syscall.no {
                openat => Some(2),
                #[cfg(target_arch = "x86_64")]
                open => Some(1),
                _ => None,
            };

            flags_arg_at.map(|i| syscall.args[i])
        };

        Ok(flags.and_then(|f| {
            let write_intent =
                f & (libc::O_WRONLY | libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC) as u64;
            if write_intent != 0 {
                Some(FsOp::Write)
            } else {
                None
            }
        }))
    }

    pub fn get_links_override(syscall: &LastEntryStop) -> Option<Symlinks> {
        let flags_arg_at = match syscall.no {
            #[cfg(target_arch = "aarch64")]
            fstatat => Some(3),
            #[cfg(target_arch = "x86_64")]
            newfstatat => Some(3),
            statx => Some(2),
            utimensat => Some(3),
            _ => None,
        };

        flags_arg_at.map(|i| {
            if (syscall.args[i] & libc::AT_SYMLINK_NOFOLLOW as u64) == 0 {
                Symlinks::Follow
            } else {
                Symlinks::Leave
            }
        })
    }

    fn try_fd_virtualization(
        &mut self,
        syscall: &mut LastEntryStop,
    ) -> anyhow::Result<ControlFlow<()>> {
        let Some(auto_resolve) = AutoResolveFd::of(syscall.no) else {
            return Ok(ControlFlow::Continue(()));
        };

        let regs = self.tracee.registers.load::<EntryStop>()?;
        self.auto_resolve_fd_arg(syscall, auto_resolve, &regs)
    }

    fn try_rename(&mut self, syscall: &mut LastEntryStop) -> anyhow::Result<ControlFlow<()>> {
        #[cfg(target_arch = "x86_64")]
        let is_rename = syscall.no == rename || syscall.no == renameat || syscall.no == renameat2;
        #[cfg(target_arch = "aarch64")]
        let is_rename = syscall.no == renameat || syscall.no == renameat2;

        if !is_rename {
            return Ok(ControlFlow::Continue(()));
        }

        let regs = self.tracee.registers.load::<EntryStop>()?;
        self.handle_rename(syscall, &regs)?;
        Ok(ControlFlow::Continue(()))
    }

    fn try_link(&mut self, syscall: &mut LastEntryStop) -> anyhow::Result<ControlFlow<()>> {
        #[cfg(target_arch = "x86_64")]
        let is_link = syscall.no == link || syscall.no == linkat;
        #[cfg(target_arch = "aarch64")]
        let is_link = syscall.no == linkat;

        if !is_link {
            return Ok(ControlFlow::Continue(()));
        }

        let regs = self.tracee.registers.load::<EntryStop>()?;
        self.handle_link(syscall, &regs)?;
        Ok(ControlFlow::Continue(()))
    }

    fn try_mknod_device_guard(
        &mut self,
        syscall: &mut LastEntryStop,
    ) -> anyhow::Result<ControlFlow<()>> {
        #[cfg(target_arch = "x86_64")]
        let is_mknod = syscall.no == mknod || syscall.no == mknodat;
        #[cfg(target_arch = "aarch64")]
        let is_mknod = syscall.no == mknodat;

        if !is_mknod {
            return Ok(ControlFlow::Continue(()));
        }

        let mode_arg_idx = if syscall.no == mknodat { 2 } else { 1 };
        let mode = syscall.args[mode_arg_idx] as u32;
        let file_type = mode & libc::S_IFMT;

        if file_type == libc::S_IFCHR || file_type == libc::S_IFBLK {
            let regs = self.tracee.registers.load::<EntryStop>()?;
            info!(
                syscall = %syscall.no,
                mode = format!("{:#o}", mode),
                "mknod device creation blocked (EPERM)"
            );
            syscall.suppress(Err(Errno::EPERM), &regs)?;
            return Ok(ControlFlow::Break(()));
        }

        Ok(ControlFlow::Continue(()))
    }

    fn try_rmdir(&mut self, syscall: &mut LastEntryStop) -> anyhow::Result<ControlFlow<()>> {
        #[cfg(target_arch = "x86_64")]
        let is_rmdir = syscall.no == rmdir;
        #[cfg(target_arch = "aarch64")]
        let is_rmdir = false;

        let is_unlinkat_dir = if syscall.no == unlinkat {
            (syscall.args[2] & libc::AT_REMOVEDIR as u64) != 0
        } else {
            false
        };

        if !is_rmdir && !is_unlinkat_dir {
            return Ok(ControlFlow::Continue(()));
        }

        let Some(rewrite) = &syscall.pending_path_rewrite else {
            return Ok(ControlFlow::Continue(()));
        };

        let cwd = self.env.borrow().cwd.clone();
        let is_virtual = rewrite.is_virtualized;
        let is_overlay_dir = rewrite.host_path.exists()
            && rewrite.host_path.is_dir()
            && rewrite.host_path.join(".wh..wh..opq").exists();

        if !is_virtual && !is_overlay_dir {
            return Ok(ControlFlow::Continue(()));
        }

        let regs = self.tracee.registers.load::<EntryStop>()?;

        match self.vfs.readdir(&rewrite.resolved_guest_path, &cwd) {
            Ok(entries) if entries.len() > 2 => {
                debug!(
                    path = ?rewrite.resolved_guest_path,
                    "Blocking rmdir: directory not logically empty"
                );
                syscall.suppress(Err(Errno::ENOTEMPTY), &regs)?;
            }
            Ok(_) => {
                let cwd = self.env.borrow().cwd.clone();
                match self.vfs.rmdir_virtual(&cwd, &rewrite.resolved_guest_path) {
                    Ok(()) => {
                        info!(
                            path = ?rewrite.resolved_guest_path,
                            "Virtual rmdir success"
                        );
                        syscall.suppress(Ok(0), &regs)?;
                    }
                    Err(e) => {
                        syscall.suppress(Err(map_to_nix_errno(&e)), &regs)?;
                    }
                }
            }
            Err(e) => {
                syscall.suppress(Err(map_to_nix_errno(&e)), &regs)?;
            }
        }

        Ok(ControlFlow::Continue(()))
    }

    fn try_dup_virtualization(
        &mut self,
        syscall: &mut LastEntryStop,
    ) -> anyhow::Result<ControlFlow<()>> {
        #[cfg(target_arch = "x86_64")]
        let is_dup_op = syscall.no == dup || syscall.no == dup2 || syscall.no == dup3;
        #[cfg(target_arch = "aarch64")]
        let is_dup_op = syscall.no == dup || syscall.no == dup3;

        if !is_dup_op {
            return Ok(ControlFlow::Continue(()));
        }

        let old_fd = syscall.args[0];
        if !self.env.borrow().synthetic_fds.contains(&old_fd) {
            return Ok(ControlFlow::Continue(()));
        }

        let target_fd = match syscall.no {
            #[cfg(target_arch = "x86_64")]
            dup2 | dup3 => Some(syscall.args[1]),
            #[cfg(target_arch = "aarch64")]
            dup3 => Some(syscall.args[1]),
            _ => None,
        };

        let mut env = self.env.borrow_mut();
        let new_fd = if let Some(fd) = target_fd {
            fd
        } else {
            (3..)
                .find(|&fd| !env.fd_paths.contains_key(&(fd as u64)))
                .unwrap_or(3) as u64
        };

        if let Some(path) = env.fd_paths.get(&old_fd).cloned() {
            env.fd_paths.insert(new_fd, path);
            env.synthetic_fds.insert(new_fd);
            drop(env);
            info!(old_fd, new_fd, %syscall.no, "DUP: Virtualizing synthetic FD duplication");
            let regs = self.tracee.registers.load::<EntryStop>()?;
            syscall.suppress(Ok(new_fd), &regs)?;
            return Ok(ControlFlow::Break(()));
        }

        Ok(ControlFlow::Continue(()))
    }

    fn try_fcntl_dup(&mut self, syscall: &mut LastEntryStop) -> anyhow::Result<ControlFlow<()>> {
        if syscall.no != fcntl {
            return Ok(ControlFlow::Continue(()));
        }

        let old_fd = syscall.args[0];
        let cmd = syscall.args[1] as i32;
        let is_dup = cmd == libc::F_DUPFD || cmd == libc::F_DUPFD_CLOEXEC;

        if !is_dup || !self.env.borrow().synthetic_fds.contains(&old_fd) {
            return Ok(ControlFlow::Continue(()));
        }

        let min_fd = syscall.args[2];
        let mut env = self.env.borrow_mut();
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
            let regs = self.tracee.registers.load::<EntryStop>()?;
            syscall.suppress(Ok(new_fd), &regs)?;
            return Ok(ControlFlow::Break(()));
        }

        Ok(ControlFlow::Continue(()))
    }

    fn try_close_synthetic(
        &mut self,
        syscall: &mut LastEntryStop,
    ) -> anyhow::Result<ControlFlow<()>> {
        if syscall.no != close {
            return Ok(ControlFlow::Continue(()));
        }

        let fd = syscall.args[0];
        if !self.env.borrow().synthetic_fds.contains(&fd) {
            return Ok(ControlFlow::Continue(()));
        }

        debug!(fd, "CLOSE: Suppressing close for synthetic FD");
        let mut env = self.env.borrow_mut();
        env.fd_dirty.insert(fd);
        if env.fd_paths.remove(&fd).is_some() {
            self.vfs.close_readdir_session(ReaddirSessionKey {
                tgid: self.tgid,
                fd,
            });
        }
        env.synthetic_fds.remove(&fd);
        drop(env);

        let regs = self.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(Ok(0), &regs)?;
        Ok(ControlFlow::Break(()))
    }

    #[instrument(level = Level::DEBUG, skip(self), fields(%self.pid), err)]
    pub fn handle_syscall_exit_stop(
        &mut self,
        mut syscall: LastEntryStop,
        ret: SyscallResult,
    ) -> anyhow::Result<()> {
        let span = trace_span!("exit stop", sysno = syscall.no.name());
        let _ = span.enter();

        if self.try_mmap_injection(&mut syscall, ret)?.is_break() {
            return Ok(());
        }

        if self.try_suppression_injection(&mut syscall)?.is_break() {
            return Ok(());
        }

        if syscall.no == execve || syscall.no == execveat {
            return Ok(());
        }

        if syscall.no == clone {
            self.work.pending_clone_flags = None;
        }

        self.try_open_path_tracking(&mut syscall, ret);

        if self.try_getcwd_rewrite(&syscall, ret)?.is_break() {
            return Ok(());
        }

        if self.try_getdents64_merge(&syscall)?.is_break() {
            return Ok(());
        }

        self.try_chdir_exit(&mut syscall, ret);
        self.try_close_cleanup(&syscall, ret);
        self.try_close_range_cleanup(&mut syscall, ret)?;
        self.try_dup_tracking(&syscall, ret);
        self.try_stat_inode_rewrite(&syscall, ret);
        self.try_fcntl_dup_tracking(&syscall, ret);
        self.try_uname_nodename_rewrite(&syscall, ret)?;

        Ok(())
    }

    fn try_mmap_injection(
        &mut self,
        _syscall: &mut LastEntryStop,
        ret: SyscallResult,
    ) -> anyhow::Result<ControlFlow<()>> {
        let mmap_injection = self.work.pending_mmap_injection.take();

        if let Some(MmapInjection::PendingAtExit {
            size,
            original_registers,
        }) = mmap_injection
        {
            let pending_scratch_area = self.env.borrow().pending_scratch_area;
            if pending_scratch_area != Some(self.pid) {
                bail!(
                    "MMAP injection is active in thread work state ({:?}) but pending_scratch_area ({:?}) is not set to this thread's PID in shared environment ({:?})",
                    self.work.pending_mmap_injection,
                    pending_scratch_area,
                    self.pid
                )
            }

            self.execute_mmap_injection(original_registers, size)?;

            self.work.pending_mmap_injection = Some(MmapInjection::WaitingForResult {
                size,
                original_registers,
            });

            return Ok(ControlFlow::Break(()));
        }

        if let Some(MmapInjection::WaitingForResult {
            size,
            original_registers,
        }) = mmap_injection
        {
            let pending_scratch_area = self.env.borrow().pending_scratch_area;
            if pending_scratch_area != Some(self.pid) {
                bail!(
                    "MMAP injection is active in thread work state ({:?}) but pending_scratch_area ({:?}) is not set to this thread's PID in shared environment ({:?})",
                    self.work.pending_mmap_injection,
                    pending_scratch_area,
                    self.pid
                )
            }

            original_registers.restore(InstructionPointer::Retain)?;

            match ret {
                Ok(mmap_address) => {
                    let scratch_area =
                        TracerScratchArea::new(RemoteBuffer::new(mmap_address, size));

                    info!(
                        ?scratch_area,
                        "mmap injection succeeded, rescheduling original syscall"
                    );

                    let mut env = self.env.borrow_mut();
                    env.scratch_area = Some(scratch_area);
                    env.pending_scratch_area = None;
                    return Ok(ControlFlow::Break(()));
                }
                Err(error_code) => {
                    bail!("mmap injection failed: {:?}", error_code);
                }
            }
        }

        Ok(ControlFlow::Continue(()))
    }

    fn try_suppression_injection(
        &mut self,
        syscall: &mut LastEntryStop,
    ) -> anyhow::Result<ControlFlow<()>> {
        let Some(SyscallSuppression { injected_result }) = syscall.pending_suppression.take()
        else {
            return Ok(ControlFlow::Continue(()));
        };

        let regs = self.tracee.registers.load::<ExitStop>()?;
        regs.with(|r| {
            r.result = injected_result;
            r.syscall.set_sysno(syscall.no);
        })?;

        Ok(ControlFlow::Break(()))
    }

    fn try_open_path_tracking(&mut self, syscall: &mut LastEntryStop, ret: SyscallResult) {
        let is_open_op = match syscall.no {
            openat | openat2 => true,
            #[cfg(target_arch = "x86_64")]
            open => true,
            _ => false,
        };

        let pending_open_path = if is_open_op {
            syscall.pending_open_path.take()
        } else {
            None
        };

        let Some(guest_path) = pending_open_path else {
            return;
        };

        match ret {
            Ok(fd) => {
                let mut env = self.env.borrow_mut();
                env.fd_dirty.insert(fd);
                env.fd_paths.insert(fd, guest_path.clone());
                debug!(
                    fd,
                    guest_path = %guest_path.to_string_lossy(),
                    "open success (fd tracked)"
                );
            }
            Err(errno) => {
                error!(
                    %errno,
                    guest_path = %guest_path.to_string_lossy(),
                    "open failed"
                );
            }
        }
    }

    fn try_getcwd_rewrite(
        &mut self,
        syscall: &LastEntryStop,
        ret: SyscallResult,
    ) -> anyhow::Result<ControlFlow<()>> {
        if syscall.no != getcwd {
            return Ok(ControlFlow::Continue(()));
        }

        let Ok(_) = ret else {
            return Ok(ControlFlow::Continue(()));
        };

        let buf_addr = syscall.args[0];

        let host_path = match self.tracee.memory.read_string(buf_addr) {
            Ok(p) => p,
            Err(e) => {
                error!(?e, "GETCWD: Failed to read path from tracee memory");
                let regs = self.tracee.registers.load::<ExitStop>()?;
                regs.with(|r| r.result = Err(Errno::EPROTO))?;
                return Ok(ControlFlow::Break(()));
            }
        };

        let guest_path = self
            .vfs
            .mask_path(Path::new(&host_path))
            .unwrap_or_else(|| PathBuf::from(&host_path));

        let cstr = guest_path.try_to_c_string().nix()?;
        self.tracee.memory.write_cstring(buf_addr, &cstr)?;

        let regs = self.tracee.registers.load::<ExitStop>()?;
        regs.with(|r| r.result = Ok((cstr.count_bytes() + 1) as u64))?;
        Ok(ControlFlow::Break(()))
    }

    fn try_getdents64_merge(&mut self, syscall: &LastEntryStop) -> anyhow::Result<ControlFlow<()>> {
        if syscall.no != getdents64 {
            return Ok(ControlFlow::Continue(()));
        }

        let regs = self.tracee.registers.load::<ExitStop>()?;
        let fd = regs.syscall.args[0];
        let buf_addr = regs.syscall.args[1];
        let count = regs.syscall.args[2];

        if let Some(path) = self.env.borrow().fd_paths.get(&fd).cloned() {
            debug!(fd, path = %path.display(), count, "getdents64: ensuring readdir session");
            if let Err(e) = self.vfs.ensure_readdir_session(
                ReaddirSessionKey {
                    tgid: self.tgid,
                    fd,
                },
                &path,
                &self.env.borrow().cwd,
            ) {
                error!(%e, fd, "Failed to ensure readdir session (not a directory?), returning error");
                regs.with(|r| r.result = Err(map_to_nix_errno(&e as &io::Error)))?;
                return Ok(ControlFlow::Break(()));
            }

            match self.vfs.read_readdir_session(
                ReaddirSessionKey {
                    tgid: self.tgid,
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
                        self.tracee.memory.write_bytes(buf_addr, &merged_buf)?;
                        regs.with(|r| r.result = Ok(merged_buf.len() as u64))?;
                    } else if eof {
                        regs.with(|r| r.result = Ok(0))?;
                    } else {
                        regs.with(|r| r.result = Ok(0))?;
                    }
                }
                Err(e) => {
                    warn!(?e, "read_readdir_session returned error, returning error");
                    regs.with(|r| r.result = Err(map_to_nix_errno(&e as &io::Error)))?;
                }
            }
        } else {
            debug!(fd, "getdents64: FD not tracked, bypassing VFS");
        }

        Ok(ControlFlow::Break(()))
    }

    fn try_chdir_exit(&mut self, syscall: &mut LastEntryStop, ret: SyscallResult) {
        if syscall.no == chdir
            && let Some(guest_path) = syscall.pending_chdir_path.take()
            && let Ok(0) = ret
        {
            info!(?guest_path, "CHDIR: Updating CWD from saved guest path");
            let mut env = self.env.borrow_mut();
            env.cwd = guest_path;
            env.cwd_dirty = true;
        }

        if syscall.no == fchdir
            && let Ok(0) = ret
        {
            let fd = syscall.args[0];
            if let Some(path) = self.resolve_fd(fd) {
                let new_cwd = path.clone();
                info!(?new_cwd, "FCHDIR: Updating CWD");
                let mut env = self.env.borrow_mut();
                env.cwd = new_cwd;
                env.cwd_dirty = true;
            } else {
                warn!(fd, "FCHDIR: Unknown FD path, ignoring CWD update");
            }
        }
    }

    const UTSNAME_NODENAME_OFFSET: usize = 65;
    const VIRTUAL_HOSTNAME: &str = "localhost";

    fn try_uname_nodename_rewrite(
        &mut self,
        syscall: &LastEntryStop,
        ret: SyscallResult,
    ) -> anyhow::Result<()> {
        if syscall.no != uname {
            return Ok(());
        }

        let Ok(_) = ret else {
            return Ok(());
        };

        let buf_addr = syscall.args[0];
        if buf_addr == 0 {
            let regs = self.tracee.registers.load::<ExitStop>()?;
            regs.with(|r| r.result = Err(Errno::EINVAL))?;
            return Ok(());
        }

        let nodename_addr = buf_addr + Self::UTSNAME_NODENAME_OFFSET as u64;

        self.tracee
            .memory
            .write_string(nodename_addr, Self::VIRTUAL_HOSTNAME)
            .with_context(|| format!("UNAME: Failed to write nodename at {:#x}", nodename_addr))?;

        Ok(())
    }

    fn try_close_cleanup(&mut self, syscall: &LastEntryStop, ret: SyscallResult) {
        if syscall.no != close {
            return;
        }

        let fd = syscall.args[0];
        if let Ok(0) = ret {
            let mut env = self.env.borrow_mut();
            env.fd_dirty.insert(fd);
            if env.fd_paths.remove(&fd).is_some() {
                self.vfs.close_readdir_session(ReaddirSessionKey {
                    tgid: self.tgid,
                    fd,
                });
            }
            env.synthetic_fds.remove(&fd);
        }
    }

    fn try_close_range_cleanup(
        &mut self,
        syscall: &mut LastEntryStop,
        ret: SyscallResult,
    ) -> anyhow::Result<()> {
        if syscall.no != close_range || !matches!(ret, Ok(0)) {
            return Ok(());
        }

        let first = syscall.args[0];
        let last = syscall.args[1];
        let flags = syscall.args[2] as u32;

        #[cfg(target_arch = "aarch64")]
        const CLOSE_RANGE_CLOEXEC: u32 = 1 << 2;
        #[cfg(not(target_arch = "aarch64"))]
        const CLOSE_RANGE_CLOEXEC: u32 = libc::CLOSE_RANGE_CLOEXEC;

        const CLOSE_RANGE_UNSHARE: u32 = 1 << 1;

        let is_cloexec = (flags & CLOSE_RANGE_CLOEXEC) != 0;

        let valid_flags = CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_UNSHARE;
        if (flags & !valid_flags) != 0 {
            debug!(
                flags = flags,
                "close_range called with unknown flags, returning EINVAL"
            );
            let regs = self.tracee.registers.load::<ExitStop>()?;
            regs.with(|r| r.result = Err(Errno::EINVAL))?;
            return Ok(());
        }

        if !is_cloexec {
            info!(first, last, "CLOSE_RANGE: Marking range as dirty");
            let mut env = self.env.borrow_mut();
            env.add_dirty_range(first, last);

            let to_remove: Vec<u64> = env
                .fd_paths
                .keys()
                .filter(|&&fd| fd >= first && fd <= last)
                .cloned()
                .collect();
            for fd in to_remove {
                env.fd_paths.remove(&fd);
                env.synthetic_fds.remove(&fd);
                self.vfs.close_readdir_session(ReaddirSessionKey {
                    tgid: self.tgid,
                    fd,
                });
            }
        }

        Ok(())
    }

    fn try_dup_tracking(&mut self, syscall: &LastEntryStop, ret: SyscallResult) {
        #[cfg(target_arch = "x86_64")]
        let is_dup_op = syscall.no == dup || syscall.no == dup2 || syscall.no == dup3;
        #[cfg(target_arch = "aarch64")]
        let is_dup_op = syscall.no == dup || syscall.no == dup3;

        if !is_dup_op {
            return;
        }

        let Ok(new_fd) = ret else {
            return;
        };

        let mut env = self.env.borrow_mut();
        env.fd_dirty.insert(new_fd);
        let old_fd = syscall.args[0];
        drop(env);
        if let Some(path) = self.resolve_fd(old_fd) {
            info!(old_fd, new_fd, ?path, "DUP: Tracking duplicated FD");
            self.env.borrow_mut().fd_paths.insert(new_fd, path);
        }
    }

    fn try_stat_inode_rewrite(&mut self, syscall: &LastEntryStop, ret: SyscallResult) {
        #[cfg(target_arch = "x86_64")]
        let (is_stat, fstatat_nr) = (
            syscall.no == stat
                || syscall.no == lstat
                || syscall.no == fstat
                || syscall.no == newfstatat,
            newfstatat,
        );
        #[cfg(target_arch = "aarch64")]
        let (is_stat, fstatat_nr) = (syscall.no == fstat || syscall.no == fstatat, fstatat);

        if is_stat && let Ok(0) = ret {
            let buf_ptr = if syscall.no == fstatat_nr {
                syscall.args[2]
            } else {
                syscall.args[1]
            };
            if let Err(e) = self.handle_stat_exit(buf_ptr) {
                warn!(?e, "stat inode rewrite failed");
            }
        }

        if syscall.no == statx
            && let Ok(0) = ret
        {
            let buf_ptr = syscall.args[4];
            if let Err(e) = self.handle_statx_exit(buf_ptr) {
                warn!(?e, "statx inode rewrite failed");
            }
        }
    }

    fn try_fcntl_dup_tracking(&mut self, syscall: &LastEntryStop, ret: SyscallResult) {
        if syscall.no != fcntl {
            return;
        }

        let Ok(new_fd) = ret else {
            return;
        };

        let old_fd = syscall.args[0];
        let cmd = syscall.args[1] as i32;
        let is_dup = cmd == libc::F_DUPFD || cmd == libc::F_DUPFD_CLOEXEC;

        if is_dup {
            let mut env = self.env.borrow_mut();
            env.fd_dirty.insert(new_fd);
            drop(env);
            if let Some(path) = self.resolve_fd(old_fd) {
                info!(old_fd, new_fd, ?path, "FCNTL DUP: Tracking duplicated FD");
                self.env.borrow_mut().fd_paths.insert(new_fd, path);
            }
        }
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

    #[instrument(level = Level::DEBUG, skip(self, syscall, regs))]
    pub fn auto_resolve_path_arg(
        &self,
        syscall: &mut LastEntryStop,
        mut auto_resolve: AutoResolvePath,
        regs: &Registers<EntryStop>,
    ) -> anyhow::Result<()> {
        let path_ptr = regs.syscall.args[auto_resolve.path];
        if path_ptr == 0 {
            debug!(
                auto_resolve.path,
                "Null path ptr for auto-resolve; skipping injection"
            );

            return Ok(());
        }

        // Empty path: Pass through to the kernel, which will reject it with ENOENT
        let original_path = self.tracee.memory.read_string(path_ptr)?;
        if original_path.is_empty() {
            debug!(
                auto_resolve.path,
                "Empty path ptr for auto-resolve; skipping injection"
            );

            return Ok(());
        }

        #[cfg(target_arch = "x86_64")]
        let is_faccessat =
            syscall.no == faccessat || syscall.no == faccessat2 || syscall.no == access;
        #[cfg(target_arch = "aarch64")]
        let is_faccessat = syscall.no == faccessat || syscall.no == faccessat2;

        if is_faccessat {
            #[cfg(target_arch = "x86_64")]
            let mode = if syscall.no == access {
                regs.syscall.args[1]
            } else {
                regs.syscall.args[2]
            };
            #[cfg(target_arch = "aarch64")]
            let mode = regs.syscall.args[2];
            if (mode & libc::W_OK as u64) != 0 {
                debug!("Using CheckWrite for {} W_OK check", syscall.no);
                auto_resolve.intent = FsOp::CheckWrite;
            }
        }

        info!(
            ?original_path,
            "Rewriting path of arg[{}]", auto_resolve.path
        );

        let dirfd = auto_resolve.dirfd.map(|idx| regs.syscall.args[idx] as i32);

        let guest_path = match self.resolve_guest_path(&original_path, dirfd) {
            Ok(p) => p,
            Err(e) => {
                debug!(
                    ?original_path,
                    ?dirfd,
                    "Failed to resolve guest path: {}",
                    e
                );
                syscall.suppress(Err(Errno::EBADF), regs)?;
                return Ok(());
            }
        };

        if auto_resolve.intent == FsOp::Delete
            && (self.vfs.is_path_mount_point(&guest_path)
                || self.vfs.is_ancestor_of_mount(&guest_path))
        {
            debug!(
                ?guest_path,
                "Blocking delete operation on mount point or ancestor (EBUSY)"
            );
            syscall.suppress(Err(Errno::EBUSY), regs)?;
            return Ok(());
        }

        let resolved = self.vfs.resolve(
            &guest_path,
            auto_resolve.intent,
            auto_resolve.links,
            &self.env.borrow().cwd,
        );

        let resolved = match resolved {
            Ok(r) => r,
            Err(e) => {
                let errno = map_to_nix_errno(&e);
                debug!(?guest_path, ?errno, error = ?e, "VFS resolve error, suppressing with errno");
                syscall.suppress(Err(errno), regs)?;
                return Ok(());
            }
        };

        if auto_resolve.intent == FsOp::CheckWrite {
            #[cfg(target_arch = "x86_64")]
            let mode = if syscall.no == access {
                regs.syscall.args[1]
            } else {
                regs.syscall.args[2]
            } as i32;
            #[cfg(target_arch = "aarch64")]
            let mode = regs.syscall.args[2] as i32;

            if (mode & !0x7) != 0 {
                debug!(
                    ?mode,
                    "faccessat called with invalid mode bits, suppressing with EINVAL"
                );
                syscall.suppress(Err(Errno::EINVAL), regs)?;
                return Ok(());
            }

            #[cfg(target_arch = "x86_64")]
            let flags = if syscall.no == faccessat || syscall.no == faccessat2 {
                regs.syscall.args[3] as i32
            } else {
                0
            };
            #[cfg(target_arch = "aarch64")]
            let flags = if syscall.no == faccessat || syscall.no == faccessat2 {
                regs.syscall.args[3] as i32
            } else {
                0
            };

            let c_path = resolved.host_path.try_to_c_string().nix()?;

            let result = unsafe { libc::faccessat(libc::AT_FDCWD, c_path.as_ptr(), mode, flags) };
            if result == 0 {
                syscall.suppress(Ok(0), regs)?;
            } else {
                syscall.suppress(Err(Errno::last()), regs)?;
            }
            return Ok(());
        }

        info!(syscall = %syscall.no, ?resolved, "Path resolved");

        if resolved.suppress_syscall {
            #[cfg(target_arch = "x86_64")]
            let is_stat = matches!(syscall.no, stat | lstat | fstat | newfstatat | statx);
            #[cfg(target_arch = "aarch64")]
            let is_stat = matches!(syscall.no, fstat | fstatat | statx);

            if is_stat {
                self.synthesize_stat_data(syscall, &guest_path, &resolved, regs)?;
                return Ok(());
            }

            #[cfg(target_arch = "x86_64")]
            let is_open = matches!(syscall.no, open | openat | openat2);
            #[cfg(target_arch = "aarch64")]
            let is_open = matches!(syscall.no, openat | openat2);

            if is_open {
                let mut env = self.env.borrow_mut();
                let new_fd = (3..)
                    .find(|&fd| !env.fd_paths.contains_key(&(fd as u64)))
                    .unwrap_or(3) as u64;

                debug!(guest_path = ?guest_path, new_fd = new_fd, "Allocating synthetic FD for virtual directory");

                env.fd_paths.insert(new_fd, guest_path.clone());
                env.synthetic_fds.insert(new_fd);
                drop(env);

                syscall.suppress(Ok(new_fd), regs)?;
                return Ok(());
            }

            #[cfg(target_arch = "x86_64")]
            let is_mkdir = syscall.no == mkdir;
            #[cfg(target_arch = "aarch64")]
            let is_mkdir = syscall.no == mkdirat;

            debug!(
                is_mkdir,
                is_virtual = resolved.is_virtual,
                suppress = resolved.suppress_syscall,
                "mkdir check"
            );

            if (is_mkdir || syscall.no == chdir) && resolved.is_virtual {
                let mut env = self.env.borrow_mut();
                env.cwd = resolved.guest_path.clone();
                env.cwd_dirty = true;
                drop(env);
                info!(guest_path = ?resolved.guest_path, "Virtual: Updating CWD for virtual ancestor");
            }

            info!(?original_path, "Path suppressed by auto-resolve");
            syscall.suppress(Ok(0), regs)?;
        } else {
            let is_virtualized = resolved.is_mount_transformed;

            // OPTIMIZATION: Only rewrite the path if it was actually transformed by the VFS
            // (e.g. into an overlay layer) or if it differs from the original guest path.
            // This avoids massive scratch area churn for unvirtualized host paths.
            if is_virtualized || resolved.host_path != original_path {
                let cstr = resolved.host_path.try_to_c_string().nix()?;

                let allocation = self.allocate_scratch_memory(syscall, cstr.count_bytes() + 1)?;

                self.tracee.memory.write_cstring(&allocation, &cstr)?;
                regs.with(|r| r.syscall.args[auto_resolve.path] = *allocation)?;

                syscall.pending_path_rewrite = Some(PathRewrite {
                    arg_idx: auto_resolve.path,
                    original_guest_path: PathBuf::from(&original_path),
                    resolved_guest_path: guest_path.clone(),
                    host_path: resolved.host_path.clone(),
                    scratch_address: *allocation,
                    is_virtualized,
                });

                debug!(
                    syscall = %syscall.no,
                    resolved_path = ?resolved.host_path,
                    address = %util::fmt::Hex(*allocation),
                    "Path at args[{}] auto-rewritten",
                    auto_resolve.path
                );
            } else {
                trace!(
                    syscall = %syscall.no,
                    path = ?resolved.host_path,
                    "Path at args[{}] unchanged, skipping rewrite",
                    auto_resolve.path
                );
            }

            #[cfg(target_arch = "aarch64")]
            let relevant = syscall.no == openat || syscall.no == openat2;

            #[cfg(target_arch = "x86_64")]
            let relevant = syscall.no == open || syscall.no == openat || syscall.no == openat2;

            if relevant {
                syscall.pending_open_path = Some(guest_path.clone());
                info!(
                    syscall = %syscall.no,
                    original_path = ?original_path,
                    host_path = ?resolved.host_path,
                    "Tracking open for fd tracking"
                );
            }
        }
        Ok(())
    }

    #[instrument(level = Level::DEBUG, skip(self, syscall, regs))]
    pub fn auto_resolve_fd_arg(
        &mut self,
        syscall: &mut LastEntryStop,
        auto_resolve: AutoResolveFd,
        regs: &Registers<EntryStop>,
    ) -> anyhow::Result<ControlFlow<()>> {
        let fd = regs.syscall.args[auto_resolve.fd];

        let env = self.env.borrow();
        let guest_path = env.fd_paths.get(&fd).cloned();
        let is_synthetic = env.synthetic_fds.contains(&fd);
        drop(env);

        if is_synthetic {
            debug!(
                syscall = %syscall.no,
                fd,
                virtual_path = ?guest_path,
                intent = ?auto_resolve.intent,
                "Synthetic FD: suppressing with EBUSY (virtual mount point)"
            );

            syscall.suppress(Err(Errno::EBUSY), regs)?;
            return Ok(ControlFlow::Break(()));
        }

        if let Some(ref path) = guest_path
            && self.vfs.is_path_mount_point(path)
        {
            debug!(
                syscall = %syscall.no,
                fd,
                ?path,
                "Real FD on mount point: suppressing with EBUSY"
            );

            syscall.suppress(Err(Errno::EBUSY), regs)?;
            return Ok(ControlFlow::Break(()));
        }

        if auto_resolve.intent.is_write()
            && let Some(ref path) = guest_path
            && self.vfs.is_mount_stack_read_only(path)
        {
            debug!(
                syscall = %syscall.no,
                fd,
                ?path,
                intent = ?auto_resolve.intent,
                "Real FD on read-only mount with write intent: suppressing with EROFS"
            );

            syscall.suppress(Err(Errno::EROFS), regs)?;
            return Ok(ControlFlow::Break(()));
        }

        debug!(
            syscall = %syscall.no,
            fd,
            "FD is real and not on mount point, allowing syscall to pass through to kernel"
        );
        Ok(ControlFlow::Continue(()))
    }

    pub fn synthesize_stat_data(
        &self,
        syscall: &mut LastEntryStop,
        guest_path: &PathBuf,
        resolved_path: &ResolutionResult,
        entry_regs: &Registers<EntryStop>,
    ) -> anyhow::Result<()> {
        let stat_buf_ptr_arg_idx = match syscall.no {
            statx => 4,
            #[cfg(target_arch = "x86_64")]
            newfstatat => 2,
            #[cfg(target_arch = "x86_64")]
            stat | lstat | fstat => 1,
            #[cfg(target_arch = "aarch64")]
            fstatat => 2,
            #[cfg(target_arch = "aarch64")]
            fstat => 1,
            _ => bail!("Invalid stat syscall: {}", syscall.no),
        };

        let stat_buf_ptr = entry_regs.syscall.args[stat_buf_ptr_arg_idx];
        if stat_buf_ptr != 0 {
            let mut hasher = DefaultHasher::new();
            guest_path.hash(&mut hasher);
            let ino = (hasher.finish() % 0xFFFFFFFFFFFFF) | 0x80000000000;

            let mode = if resolved_path.is_virtual {
                if self
                    .vfs
                    .has_writable_mount_below(&PathBuf::from(guest_path))
                {
                    0o40777u32
                } else {
                    0o40555u32
                }
            } else {
                0o40755u32
            };

            #[cfg(target_arch = "x86_64")]
            let stat_data: Vec<u8> = match syscall.no {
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
                _ => bail!("Invalid stat syscall for x86_64: {}", syscall.no),
            };

            #[cfg(target_arch = "aarch64")]
            let stat_data: Vec<u8> = match syscall.no {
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
                _ => bail!("Invalid stat syscall for aarch64: {}", syscall.no),
            };

            self.tracee.memory.write_bytes(stat_buf_ptr, &stat_data)?;

            debug!(
                stat_buf_ptr = %util::fmt::Hex(stat_buf_ptr),
                ino,
                mode = format!("{:o}", mode),
                "Injected fake stat for virtual directory"
            );
        }

        syscall.suppress(Ok(0), entry_regs)?;

        Ok(())
    }

    #[instrument(level = Level::INFO, skip(self, entry_regs), fields(%self.pid), err)]
    pub fn handle_execve_entry_stop(
        &self,
        syscall: &mut LastEntryStop,
        entry_regs: &Registers<EntryStop>,
    ) -> anyhow::Result<()> {
        let span = info_span!("execve entry stop", pid = %self.pid);
        let _enter = span.enter();

        let is_execveat = syscall.no == execveat;
        let path_idx = if is_execveat { 1 } else { 0 };
        let argv_idx = if is_execveat { 2 } else { 1 };
        let envp_idx = if is_execveat { 3 } else { 2 };

        let command_path_ptr = entry_regs.syscall.args[path_idx];
        let argv_ptr = entry_regs.syscall.args[argv_idx];
        let envp_ptr = entry_regs.syscall.args[envp_idx];

        let command_path = self.tracee.memory.read_string(command_path_ptr)?;
        info!(%command_path, is_execveat, "Original execve/execveat command path");

        if is_execveat && command_path.is_empty() {
            let flags = entry_regs.syscall.args[4] as u32;
            // AT_EMPTY_PATH requires CAP_DAC_READ_SEARCH — untestable as non-root.
            if flags & libc::AT_EMPTY_PATH as u32 != 0 {
                info!("execveat with AT_EMPTY_PATH — passthrough (fd-based exec)");
                return Ok(());
            }
        }

        let cwd = self.env.borrow().cwd.clone();
        let resolved_command_path =
            match self
                .vfs
                .resolve(Path::new(&command_path), FsOp::Read, Symlinks::Follow, &cwd)
            {
                Ok(p) => p,
                Err(e) => {
                    let errno = map_to_nix_errno(&e);
                    debug!(
                        ?command_path,
                        ?errno,
                        "Failed to resolve execve/execveat path"
                    );
                    syscall.suppress(Err(errno), entry_regs)?;
                    return Ok(());
                }
            };
        info!(
            ?resolved_command_path,
            "Resolved execve/execveat command path"
        );

        if resolved_command_path.suppress_syscall {
            info!("execve/execveat path suppressed by VFS (virtual ancestor/directory)");
            syscall.suppress(Err(Errno::EACCES), entry_regs)?;
            return Ok(());
        }

        let host_binary_path = &resolved_command_path.host_path;

        let needs_interp_rewrite = if resolved_command_path.is_mount_transformed {
            if let Some(interp_path) = read_elf_interp(host_binary_path)? {
                info!(?interp_path, "Found PT_INTERP in virtualized ELF binary");

                let resolved_interp =
                    self.vfs
                        .resolve(Path::new(&interp_path), FsOp::Read, Symlinks::Follow, &cwd);

                match resolved_interp {
                    Ok(interp_res) => {
                        if interp_res.is_mount_transformed {
                            info!(
                                guest_interp = %interp_path,
                                host_interp = %interp_res.host_path.display(),
                                "Interpreter is virtualized, rewriting execve/execveat"
                            );
                            Some((
                                interp_res.host_path.to_string_lossy().to_string(),
                                interp_path,
                                command_path,
                            ))
                        } else {
                            info!(
                                "Interpreter exists on host, transparently available, no rewrite needed"
                            );
                            None
                        }
                    }
                    Err(_) => {
                        info!("Interpreter not found, letting execve/execveat fail naturally");
                        None
                    }
                }
            } else {
                None
            }
        } else {
            None
        };

        if let Some((loader_host_path, loader_guest_path, original_binary_guest_path)) =
            needs_interp_rewrite
        {
            let original_argv = self.tracee.memory.read_string_array(argv_ptr)?;
            let original_envp = self.tracee.memory.read_string_array(envp_ptr)?;

            info!(
                ?original_argv,
                ?original_envp,
                "Original execve/execveat arguments"
            );

            let mut new_argv = vec![loader_guest_path.clone(), original_binary_guest_path];
            new_argv.extend(original_argv.iter().skip(1).cloned());

            info!(
                ?loader_guest_path,
                ?new_argv,
                "Rewriting execve/execveat for loader"
            );

            let packer = CommandInvocationPacker::new(loader_host_path, new_argv, original_envp)?;

            let required_size = packer.required_size();
            let alloc = self.allocate_scratch_memory(syscall, required_size)?;

            let packed = packer.pack_into(alloc.addr(), self.tracee.memory)?;

            entry_regs.with(|regs| {
                if is_execveat {
                    regs.syscall.args[0] = libc::AT_FDCWD as u64;
                    regs.syscall.args[1] = packed.cmd_addr;
                    regs.syscall.args[2] = packed.args_table_addr;
                    regs.syscall.args[3] = packed.env_table_addr;
                    regs.syscall.args[4] = 0;
                } else {
                    regs.syscall.args[0] = packed.cmd_addr;
                    regs.syscall.args[1] = packed.args_table_addr;
                    regs.syscall.args[2] = packed.env_table_addr;
                }
            })?;

            info!("execve/execveat rewritten to use virtualized loader");
        } else {
            let cstr = host_binary_path.try_to_c_string().nix()?;

            let alloc = self.allocate_scratch_memory(syscall, cstr.count_bytes() + 1)?;

            self.tracee.memory.write_cstring(&alloc, &cstr)?;

            if is_execveat {
                entry_regs.with(|regs| {
                    regs.syscall.args[0] = libc::AT_FDCWD as u64;
                    regs.syscall.args[1] = *alloc;
                })?;
            } else {
                entry_regs.with(|regs| regs.syscall.args[0] = *alloc)?;
            }

            info!("execve/execveat path rewritten (no loader needed)");
        }

        Ok(())
    }

    pub fn handle_rename(
        &mut self,
        syscall: &mut LastEntryStop,
        regs: &Registers<EntryStop>,
    ) -> anyhow::Result<()> {
        let is_at_variant = syscall.no == renameat || syscall.no == renameat2;
        let old_idx = if is_at_variant { 1 } else { 0 };
        let new_idx = if is_at_variant { 3 } else { 1 };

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
            self.tracee.memory.read_string(old_ptr),
            self.tracee.memory.read_string(new_ptr),
        ) {
            let old_guest = match self.resolve_guest_path(&old_path, dfds.0) {
                Ok(p) => p,
                Err(e) => {
                    warn!(?old_path, dirfd = ?dfds.0, error = %e, "Failed to resolve old path for rename");
                    syscall.suppress(Err(Errno::EBADF), regs)?;
                    return Ok(());
                }
            };
            let new_guest = match self.resolve_guest_path(&new_path, dfds.1) {
                Ok(p) => p,
                Err(e) => {
                    warn!(?new_path, dirfd = ?dfds.1, error = %e, "Failed to resolve new path for rename");
                    syscall.suppress(Err(Errno::EBADF), regs)?;
                    return Ok(());
                }
            };

            let cwd = self.env.borrow().cwd.clone();
            match self.vfs.rename(&cwd, &old_guest, &new_guest) {
                Ok(()) => {
                    syscall.suppress(Ok(0), regs)?;
                }
                Err(e) => {
                    syscall.suppress(Err(map_to_nix_errno(&e)), regs)?;
                }
            }
        }
        Ok(())
    }

    pub fn handle_link(
        &mut self,
        syscall: &mut LastEntryStop,
        regs: &Registers<EntryStop>,
    ) -> anyhow::Result<()> {
        let is_at_variant = syscall.no == linkat;
        let src_idx = if is_at_variant { 1 } else { 0 };
        let link_idx = if is_at_variant { 3 } else { 1 };

        let src_ptr = regs.syscall.args[src_idx];
        let link_ptr = regs.syscall.args[link_idx];

        let (src_dirfd, link_dirfd, flags) = if is_at_variant {
            (
                Some(regs.syscall.args[0] as i32),
                Some(regs.syscall.args[2] as i32),
                regs.syscall.args[4] as u32,
            )
        } else {
            (None, None, 0)
        };

        if let (Ok(src_path), Ok(link_path)) = (
            self.tracee.memory.read_string(src_ptr),
            self.tracee.memory.read_string(link_ptr),
        ) {
            // AT_EMPTY_PATH requires CAP_DAC_READ_SEARCH — untestable as non-root.
            if is_at_variant && src_path.is_empty() && (flags & libc::AT_EMPTY_PATH as u32) != 0 {
                let src_fd = regs.syscall.args[0];
                let env = self.env.borrow();
                if env.synthetic_fds.contains(&src_fd) {
                    debug!(
                        src_fd,
                        "linkat AT_EMPTY_PATH on synthetic fd — suppressing with EBUSY"
                    );
                    drop(env);
                    syscall.suppress(Err(Errno::EBUSY), regs)?;
                    return Ok(());
                }
                if let Some(path) = env.fd_paths.get(&src_fd)
                    && self.vfs.is_path_mount_point(path)
                {
                    debug!(
                        src_fd,
                        ?path,
                        "linkat AT_EMPTY_PATH on mount point fd — suppressing with EBUSY"
                    );
                    drop(env);
                    syscall.suppress(Err(Errno::EBUSY), regs)?;
                    return Ok(());
                }
                drop(env);

                let link_guest = match self.resolve_guest_path(&link_path, link_dirfd) {
                    Ok(p) => p,
                    Err(e) => {
                        warn!(?link_path, ?link_dirfd, error = %e, "Failed to resolve link path for link (AT_EMPTY_PATH)");
                        syscall.suppress(Err(Errno::EBADF), regs)?;
                        return Ok(());
                    }
                };

                let cwd = self.env.borrow().cwd.clone();
                let link_resolved =
                    match self
                        .vfs
                        .resolve(&link_guest, FsOp::Write, Symlinks::Leave, &cwd)
                    {
                        Ok(r) => r,
                        Err(e) => {
                            syscall.suppress(Err(map_to_nix_errno(&e)), regs)?;
                            return Ok(());
                        }
                    };

                if self.vfs.is_mount_stack_read_only(&link_guest) {
                    debug!(?link_guest, "Link target on read-only mount (EROFS)");
                    syscall.suppress(Err(Errno::EROFS), regs)?;
                    return Ok(());
                }

                let link_cstr = link_resolved.host_path.try_to_c_string().nix()?;
                let alloc = self.allocate_scratch_memory(syscall, link_cstr.count_bytes() + 1)?;
                self.tracee.memory.write_cstring(&alloc, &link_cstr)?;
                regs.with(|r| r.syscall.args[link_idx] = *alloc)?;

                info!(link_guest = ?link_guest, link_host = ?link_resolved.host_path, "linkat AT_EMPTY_PATH — link path rewritten");
                return Ok(());
            }

            let src_guest = match self.resolve_guest_path(&src_path, src_dirfd) {
                Ok(p) => p,
                Err(e) => {
                    warn!(?src_path, ?src_dirfd, error = %e, "Failed to resolve source path for link");
                    syscall.suppress(Err(Errno::EBADF), regs)?;
                    return Ok(());
                }
            };
            let link_guest = match self.resolve_guest_path(&link_path, link_dirfd) {
                Ok(p) => p,
                Err(e) => {
                    warn!(?link_path, ?link_dirfd, error = %e, "Failed to resolve link path for link");
                    syscall.suppress(Err(Errno::EBADF), regs)?;
                    return Ok(());
                }
            };

            let cwd = self.env.borrow().cwd.clone();

            let src_links = if (flags & libc::AT_SYMLINK_FOLLOW as u32) != 0 {
                Symlinks::Follow
            } else {
                Symlinks::Leave
            };

            let src_resolved = match self.vfs.resolve(&src_guest, FsOp::Read, src_links, &cwd) {
                Ok(r) => r,
                Err(e) => {
                    syscall.suppress(Err(map_to_nix_errno(&e)), regs)?;
                    return Ok(());
                }
            };
            let link_resolved =
                match self
                    .vfs
                    .resolve(&link_guest, FsOp::Write, Symlinks::Leave, &cwd)
                {
                    Ok(r) => r,
                    Err(e) => {
                        syscall.suppress(Err(map_to_nix_errno(&e)), regs)?;
                        return Ok(());
                    }
                };

            if self.vfs.is_mount_stack_read_only(&link_guest) {
                debug!(?link_guest, "Link target on read-only mount (EROFS)");
                syscall.suppress(Err(Errno::EROFS), regs)?;
                return Ok(());
            }

            let src_cstr = src_resolved.host_path.try_to_c_string().nix()?;
            let link_cstr = link_resolved.host_path.try_to_c_string().nix()?;

            let src_aligned = word_align(src_cstr.count_bytes() + 1);
            let combined_size = src_aligned + word_align(link_cstr.count_bytes() + 1);
            let alloc = self.allocate_scratch_memory(syscall, combined_size)?;

            self.tracee.memory.write_cstring(&alloc, &src_cstr)?;
            let link_addr = *alloc + src_aligned as u64;
            self.tracee.memory.write_cstring(link_addr, &link_cstr)?;

            regs.with(|r| {
                r.syscall.args[src_idx] = *alloc;
                r.syscall.args[link_idx] = link_addr;
            })?;

            info!(
                syscall = %syscall.no,
                src_guest = ?src_guest,
                link_guest = ?link_guest,
                src_host = ?src_resolved.host_path,
                link_host = ?link_resolved.host_path,
                "Link paths rewritten"
            );
        }
        Ok(())
    }

    pub fn handle_stat_exit(&mut self, buf_ptr: u64) -> nix::Result<()> {
        let (dev_offset, ino_offset) = {
            let st: libc::stat = unsafe { mem::zeroed() };
            let base = &st as *const _ as usize;
            let dev = (&st.st_dev as *const _ as usize) - base;
            let ino = (&st.st_ino as *const _ as usize) - base;
            debug!(dev, ino, "STAT: Calculated offsets");
            (dev as u64, ino as u64)
        };

        let host_dev = self.tracee.memory.read_word(buf_ptr + dev_offset)?;
        let host_ino = self.tracee.memory.read_word(buf_ptr + ino_offset)?;

        let guest_ino = self.vfs.get_guest_inode(host_dev, host_ino);

        self.tracee
            .memory
            .write_word(buf_ptr + ino_offset, guest_ino)?;
        debug!(host_ino, guest_ino, "Virtualized stat inode");

        Ok(())
    }

    pub fn handle_statx_exit(&mut self, buf_ptr: u64) -> nix::Result<()> {
        let dev_combined = self.tracee.memory.read_word(buf_ptr + 144)?;
        let major = (dev_combined & 0xFFFFFFFF) as u32;
        let minor = (dev_combined >> 32) as u32;

        let host_ino = self.tracee.memory.read_word(buf_ptr + 32)?;

        let host_dev = (major as u64) << 32 | (minor as u64);

        let guest_ino = self.vfs.get_guest_inode(host_dev, host_ino);

        self.tracee.memory.write_word(buf_ptr + 32, guest_ino)?;
        debug!(host_ino, guest_ino, "Virtualized statx inode");

        Ok(())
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

    #[instrument(level = Level::INFO, skip(self, threads), fields(%self.pid), err)]
    pub fn handle_exec_event_stop(
        &mut self,
        threads: &mut HashMap<Pid, TracedThread>,
    ) -> anyhow::Result<ThreadAction> {
        info!("Exec event stop triggered, resetting process state");

        let mut env = self.env.borrow_mut();
        env.scratch_area = None;
        env.pending_scratch_area = None;

        if self.work.pending_mmap_injection.is_some() {
            warn!(
                "Exec event stop triggered, but pending_mmap_injection is still set: {:?}",
                self.work.pending_mmap_injection
            );
        }

        self.work.pending_mmap_injection = Some(MmapInjection::Required);

        let syscall = self.work.last_entry_stop.as_mut().ok_or_else(|| {
            anyhow!("PTRACE_EVENT_EXEC triggered without a preceding execve() entry stop")
        })?;

        if syscall.no != execve && syscall.no != execveat {
            bail!(
                "PTRACE_EVENT_EXEC triggered, but last recorded syscall was {:?}",
                syscall.no
            );
        }

        syscall.reset();

        let sibling_pids: HashSet<Pid> = threads
            .iter()
            .filter(|(_, c)| c.tgid == self.tgid && c.pid != self.pid)
            .map(|(pid, _)| *pid)
            .collect();

        info!(
            tgid = ?self.tgid,
            pid = ?self.pid,
            ?sibling_pids,
            "Removing now defunkt sibling threads at exec event stop"
        );

        threads.retain(|pid, _| !sibling_pids.contains(pid));

        self.vfs.close_readdir_sessions_for_tgid(self.tgid);

        Ok(ThreadAction::Resume)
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
