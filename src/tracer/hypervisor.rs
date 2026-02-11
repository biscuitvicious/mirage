use anyhow::{Context, Result, bail, format_err};
use libc;
use nix::errno::Errno;
use nix::sys::ptrace;
use nix::sys::signal::Signal;
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::Pid;
use std::collections::{HashMap, VecDeque};
use std::error::Error;
use std::ffi::CString;
use std::fmt::Debug;
use std::fmt::Display;
use std::path::{Path, PathBuf};
use syscalls::Sysno;
use syscalls::Sysno::*;
use tracing::{debug, error, info, trace, warn};

use crate::Data;
use crate::{
    Service,
    tracee::{
        arch::native::InstructionPointer::Rewind,
        get_syscall_info::{
            SyscallInfo::{Entry, Exit},
            SyscallInvocation,
        },
        process::{self, Registers, TraceeProcess},
    },
    tracer::{
        bootstrap::Handover,
        memory::track::TraceeMemoryArea,
        syscalls::{AutoResolveConfig, AutoResolveRule},
        vfs::{FsOp, Symlinks, VFS},
    },
};

// ==========================================
// 2. State & Context Management
// ==========================================

#[derive(Debug)]
pub enum InjectionError {
    MmapFailed(#[allow(dead_code)] i64),
    InsufficientAllocationSize(#[allow(dead_code)] usize),
    RegisterAccessFailed,
    #[allow(dead_code)]
    SingleStepFailed,
    #[allow(dead_code)]
    ArchitectureNotSupported,
}

impl Display for InjectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl Error for InjectionError {}

impl From<nix::Error> for InjectionError {
    fn from(_: nix::Error) -> Self {
        InjectionError::RegisterAccessFailed
    }
}

#[derive(Service!, Debug)]
pub struct ProcessContext {
    pub pid: Pid,
    pub tracee: TraceeProcess,
    pub pending_mock: bool,
    pub getcwd_state: Option<(u64, u64)>,
    pub pending_suppression: Option<i64>,
    pub fd_paths: HashMap<u64, PathBuf>,
    pub pending_open_path: Option<PathBuf>,
    pub getdents_state: Option<(u64, u64, u64)>,
    pub scratch_area: Option<TraceeMemoryArea>,
    pub pending_signals: VecDeque<Signal>,
}

#[derive(Data!, Debug)]
pub enum ProcessRetention {
    Alive,
    Exited,
}

impl ProcessContext {
    pub fn new(process: TraceeProcess) -> Self {
        Self {
            pid: process.pid,
            tracee: process,
            pending_mock: false,
            getcwd_state: None,
            pending_suppression: None,
            fd_paths: HashMap::new(),
            pending_open_path: None,
            getdents_state: None,
            scratch_area: None,
            pending_signals: VecDeque::new(),
        }
    }

    pub fn resume(&mut self) -> Result<()> {
        let signal = self.pending_signals.pop_front();
        ptrace::syscall(self.pid, signal)
            .with_context(|| format!("Failed to resume {:?} (with signal: {:?}", self.pid, signal))
    }
}

#[derive(Service!, Debug)]
pub struct Hypervisor {
    vfs: VFS,
    processes: HashMap<Pid, ProcessContext>,
}

impl Hypervisor {
    pub fn new(handover: Handover) -> Self {
        let Handover {
            vfs,
            tracee,
            buffered_signals,
        } = handover;

        let mut processes = HashMap::new();

        let mut root_ctx = ProcessContext::new(tracee);
        root_ctx.pending_signals = buffered_signals.into();

        processes.insert(root_ctx.pid, root_ctx);

        Self { vfs, processes }
    }

    pub fn run(&mut self) -> Result<()> {
        let span = tracing::info_span!("hyperv");
        let _enter = span.enter();

        info!("Bootstrapping...");

        // Kickstart all initial processes (currently just the root)
        for ctx in self.processes.values_mut() {
            let options = ptrace::Options::PTRACE_O_EXITKILL
                | ptrace::Options::PTRACE_O_TRACESYSGOOD
                | ptrace::Options::PTRACE_O_TRACEEXEC
                | ptrace::Options::PTRACE_O_TRACEFORK
                | ptrace::Options::PTRACE_O_TRACEVFORK
                | ptrace::Options::PTRACE_O_TRACECLONE
                | ptrace::Options::PTRACE_O_TRACEEXIT;

            ptrace::setoptions(ctx.pid, options)
                .with_context(|| format!("Failed to set ptrace options for {:?}", ctx.pid))?;

            ctx.resume()?;
        }

        info!("Active.");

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
                if let Err(e) = self.dispatch_wait_status(pid, wait_status) {
                    warn!(?pid, error = ?e, "error handling wait status");
                }
            }
        }

        info!("All processes exited.");

        Ok(())
    }

    fn dispatch_wait_status(&mut self, pid: Pid, status: WaitStatus) -> Result<()> {
        let span = tracing::debug_span!("dispatch", ?status);
        let _enter = span.enter();

        let mut ctx = self
            .processes
            .remove(&pid)
            .unwrap_or_else(|| ProcessContext::new(TraceeProcess::new(pid)));

        let process_retention = self.handle_wait_status(&mut ctx, status);

        match process_retention {
            Ok(ProcessRetention::Alive) => match ctx.resume() {
                Ok(_) => {
                    self.processes.insert(pid, ctx);
                }
                Err(e) => {
                    error!(?pid, error = ?e, "Failed to resume process. Killing and detaching.");
                    let _ = nix::sys::signal::kill(pid, Signal::SIGKILL);
                }
            },
            Ok(ProcessRetention::Exited) => {
                // Process exited
            }
            Err(e) => {
                error!(?pid, error = ?e, "Error handling wait status. Killing process.");
                let _ = nix::sys::signal::kill(pid, Signal::SIGKILL);
                return Err(e);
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
        ctx: &mut ProcessContext,
        status: WaitStatus,
    ) -> Result<ProcessRetention> {
        match status {
            WaitStatus::PtraceSyscall(_) => {
                let span = tracing::debug_span!("syscall");
                let _enter = span.enter();

                let syscall_info = ctx.tracee.get_syscall_info()?;

                let sysno =
                    match syscall_info {
                        Entry { syscall, .. } => {
                            syscall.try_sysno().ok_or(Errno::EINVAL).with_context(|| {
                                format!("Unrecognized syscall number: {}", syscall.nr)
                            })?
                        }
                        Exit { .. } => {
                            let regs = ctx.tracee.registers.load::<process::Exit>().with_context(
                                || format!("Failed to load registers for {:?}", ctx.pid),
                            )?;
                            regs.syscall
                                .try_sysno()
                                .ok_or(Errno::EINVAL)
                                .with_context(|| {
                                    format!("Unrecognized syscall number: {}", regs.syscall.nr)
                                })?
                        }
                        _ => {
                            bail!("Unexpected syscall info: {:?}", syscall_info);
                        }
                    };

                debug!(
                    syscall = %sysno,
                    info = ?syscall_info,
                    "Syscall detected"
                );

                match syscall_info {
                    Entry { .. } => self.handle_syscall_entry(ctx, sysno)?,
                    Exit { .. } => self.handle_syscall_exit(ctx, sysno)?,
                    _ => {
                        debug!(
                            syscall = %sysno,
                            state = ?syscall_info,
                            "Unexpected syscall info"
                        );
                    }
                };

                trace!("Triggering next syscall");
                Ok(ProcessRetention::Alive)
            }

            WaitStatus::PtraceEvent(_pid, _sig, event) => {
                use ptrace::Event;
                match Self::ptrace_event_from_i32(event) {
                    Some(Event::PTRACE_EVENT_EXEC) => {
                        info!("Exec successful");
                    }
                    Some(Event::PTRACE_EVENT_EXIT) => {
                        info!("Process exiting");

                        // Use this to clean up readdir sessions, etc.
                    }
                    _ => {
                        warn!(
                            ?event,
                            signal = ?_sig,
                            "Unhandled ptrace event"
                        );
                    }
                }

                Ok(ProcessRetention::Alive)
            }

            WaitStatus::Stopped(_, Signal::SIGSYS) => {
                // Treat SIGSYS as internal? Or crash? Assuming internal/handled by syscall logic elsewhere
                // If not handled, we resume without signal (suppress)
                Ok(ProcessRetention::Alive)
            }

            WaitStatus::Stopped(_, Signal::SIGTRAP) => {
                // Internal ptrace stop
                Ok(ProcessRetention::Alive)
            }

            WaitStatus::Stopped(_, sig) => {
                // Queue the signal instead of injecting immediately
                debug!(?sig, "Queueing signal for injection");
                ctx.pending_signals.push_back(sig);
                Ok(ProcessRetention::Alive)
            }

            WaitStatus::Exited(_, code) => {
                let span = tracing::info_span!("exited", pid = %ctx.pid, code);
                let _enter = span.enter();
                info!("PROCESS EXITED");
                Ok(ProcessRetention::Exited)
            }

            WaitStatus::Signaled(_, signal, _) => {
                let span = tracing::info_span!("killed", pid = %ctx.pid, %signal);
                let _enter = span.enter();
                info!("PROCESS KILLED");
                Ok(ProcessRetention::Exited)
            }

            unexpected_status => {
                warn!(wait_status = ?unexpected_status, "UNEXPECTED WAIT STATUS");
                Ok(ProcessRetention::Alive)
            }
        }
    }

    fn handle_syscall_entry(&mut self, ctx: &mut ProcessContext, sys_nr: Sysno) -> Result<()> {
        let span = tracing::trace_span!("syscall_entry", pid = %ctx.pid, syscall = %sys_nr);
        let _enter = span.enter();

        // --- 1. MOCKING (Security Bypass) ---
        if sys_nr == setgid || sys_nr == setuid {
            ctx.tracee
                .registers
                .with(|r: &mut Registers<process::Entry>| r.syscall.set_sysno(getpid))?;
            ctx.pending_mock = true;
        }

        // --- 2. EXECVE HIJACKING ---
        if sys_nr == execve {
            self.handle_execve(ctx)?;
        }

        // --- 3. PATH VIRTUALIZATION ---
        if let Some(rule) = AutoResolveConfig::get(sys_nr) {
            self.auto_resolve_path_args(ctx, sys_nr, rule)?;
        }

        // --- 4. GETCWD MAPPING ---
        if sys_nr == getcwd {
            let registers = ctx.tracee.registers.load::<process::Entry>()?;
            let buf_addr = registers.syscall.args[0];
            let size = registers.syscall.args[1];
            ctx.getcwd_state = Some((buf_addr, size));
        }

        // --- 5. DIRECTORY LISTING ---
        if sys_nr == getdents64 {
            let registers = ctx.tracee.registers.load::<process::Entry>()?;
            let fd = registers.syscall.args[0];
            let buf_addr = registers.syscall.args[1];
            let count = registers.syscall.args[2];
            ctx.getdents_state = Some((fd, buf_addr, count));
        }

        // --- 6. RENAME VIRTUALIZATION ---
        #[cfg(target_arch = "x86_64")]
        if sys_nr == rename {
            self.handle_rename(ctx, sys_nr)?;
        }

        if sys_nr == renameat {
            self.handle_rename(ctx, sys_nr)?;
        }

        // --- 7. FD TRACKING (Cleanup) ---
        if sys_nr == close {
            let fd = ctx.tracee.registers.load::<process::Entry>()?.syscall.args[0];
            if ctx.fd_paths.remove(&fd).is_some() {
                self.vfs.close_readdir_session(ctx.pid, fd);
            }
        }

        Ok(())
    }

    fn handle_syscall_exit(&mut self, ctx: &mut ProcessContext, sys_nr: Sysno) -> Result<()> {
        let span = tracing::trace_span!("syscall_exit", pid = %ctx.pid, syscall = %sys_nr);
        let _enter = span.enter();
        let pid = ctx.pid;

        // MOCK Return Success
        if ctx.pending_mock {
            ctx.pending_mock = false;
            ctx.tracee
                .registers
                .with(|r: &mut Registers<process::Exit>| r.return_value = 0)?;
        }

        // PENDING SUPPRESSION
        if let Some(ret_val) = ctx.pending_suppression.take() {
            ctx.tracee
                .registers
                .with(|r: &mut Registers<process::Exit>| r.return_value = ret_val as u64)?;
        }

        // EXECVE CACHE CLEARING
        if sys_nr == execve {
            let return_value = ctx.tracee.registers.load::<process::Exit>()?.return_value as i64;
            info!(return_value, "EXECVE EXIT");

            if (return_value) == 0 {
                info!("EXECVE SUCCESS: Successfully started");
            } else {
                let error_code = -(return_value as i32);
                let execve_errno = Errno::from_raw(error_code);
                error!(
                    execve_errno = %execve_errno,
                    "EXECVE FAILED with error code {}",
                    error_code,
                );
            }
        }

        // PATH TRACKING (If an open was pending, record the FD -> GuestPath mapping)

        if match sys_nr {
            openat | openat2 => true,
            #[cfg(target_arch = "x86_64")]
            open => true,
            _ => false,
        } {
            if let Some(path) = ctx.pending_open_path.take() {
                let fd = ctx.tracee.registers.load::<process::Exit>()?.return_value;
                if (fd as i64) >= 0 {
                    info!(
                        fd = fd,
                        path = %path.to_string_lossy(),
                        "OPEN SUCCESS"
                    );
                } else if (fd as i64) < 0 {
                    error!(
                        error_code = fd,
                        path = %path.to_string_lossy(),
                        "OPEN FAILED"
                    );
                }
            }
        }

        // GETCWD REWRITE
        if sys_nr == getcwd {
            if let Some((buf_addr, _size)) = ctx.getcwd_state.take() {
                let len = ctx.tracee.registers.load::<process::Exit>()?.return_value;
                if (len as i64) > 0 {
                    if let Ok(host_path) = ctx.tracee.memory.peek_string(buf_addr) {
                        if let Some(guest_path) = self.vfs.mask_path(Path::new(&host_path)) {
                            let mut bytes: Vec<u8> =
                                guest_path.to_string_lossy().into_owned().into_bytes();
                            bytes.push(0);
                            ctx.tracee.memory.poke_bytes(buf_addr, &bytes)?;
                            ctx.tracee
                                .registers
                                .with(|r: &mut Registers<process::Exit>| {
                                    r.return_value = bytes.len() as u64
                                })?;
                        }
                    }
                }
            }
        }

        // GETDENTS64 MERGING
        if sys_nr == getdents64 {
            if let Some((fd, buf_addr, count)) = ctx.getdents_state.take() {
                if ctx.fd_paths.contains_key(&fd) {
                    match self.vfs.read_readdir_session(pid, fd, count) {
                        Ok((merged_buf, eof)) => {
                            if !merged_buf.is_empty() {
                                ctx.tracee.memory.poke_bytes(buf_addr, &merged_buf)?;
                                ctx.tracee
                                    .registers
                                    .with(|r: &mut Registers<process::Exit>| {
                                        r.return_value = merged_buf.len() as u64
                                    })?;
                            } else if eof {
                                ctx.tracee
                                    .registers
                                    .with(|r: &mut Registers<process::Exit>| r.return_value = 0)?;
                            }
                        }
                        Err(_) => {
                            ctx.tracee
                                .registers
                                .with(|r: &mut Registers<process::Exit>| {
                                    r.return_value = -(Errno::EINVAL as i32) as u64
                                })?;
                        }
                    }
                }
            }
        }

        Ok(())
    }

    fn auto_resolve_path_args(
        &mut self,
        ctx: &mut ProcessContext,
        sys_nr: Sysno,
        rule: AutoResolveRule,
    ) -> Result<()> {
        let path_ptr = ctx.tracee.registers.load::<process::Entry>()?.syscall.args[rule.arg_idx];
        if path_ptr == 0 {
            debug!(
                arg_idx = rule.arg_idx,
                syscall = %sys_nr,
                "NULL path ptr for auto-resolving. Ignoring"
            );
            return Ok(());
        }

        let path_str = ctx.tracee.memory.peek_string(path_ptr)?;
        if path_str == "" {
            debug!(
                arg_idx = rule.arg_idx,
                syscall = %sys_nr,
                "EMPTY path ptr for auto-resolving. Skipping injection"
            );
            return Ok(());
        }

        info!(
            arg_idx = rule.arg_idx,
            syscall = %sys_nr,
            original_path = ?path_str,
            "Rewriting path of arg[{}]",
            rule.arg_idx
        );

        let resolved_path = self.vfs.resolve(
            Path::new(&path_str),
            rule.access,
            rule.symlinks,
            Some(ctx.pid),
        )?;

        info!(resolved_path = ?resolved_path, "PATH RESOLVED");

        if resolved_path.suppress_syscall {
            info!(
                original_path = ?path_str,
                syscall = %sys_nr,
                "PATH SUPPRESSES SYSCALL"
            );

            ctx.tracee
                .registers
                .with(|r: &mut Registers<process::Entry>| r.syscall.set_sysno(getpid))?;
            ctx.pending_suppression = Some(0);
        } else {
            let mut bytes = resolved_path
                .host_path
                .to_string_lossy()
                .into_owned()
                .into_bytes();
            bytes.push(0);

            let scratch_area = Self::allocate_scratch_memory(ctx, bytes.len())?;

            ctx.tracee.memory.poke_bytes(scratch_area.address, &bytes)?;
            ctx.tracee
                .registers
                .with(|r: &mut Registers<process::Entry>| {
                    r.syscall.args[rule.arg_idx] = scratch_area.address
                })?;

            info!(
                syscall = %sys_nr,
                resolved_path = ?resolved_path,
                address = ?scratch_area.address,
                "PATH REWRITTEN"
            );

            #[cfg(target_arch = "aarch64")]
            let relevant = sys_nr == openat || sys_nr == openat2;

            #[cfg(target_arch = "x86_64")]
            let relevant = sys_nr == open || sys_nr == openat || sys_nr == openat2;

            if relevant {
                ctx.pending_open_path = Some(PathBuf::from(path_str.clone()));
                info!(
                    syscall = %sys_nr,
                    original_path = ?path_str,
                    host_path = ?resolved_path.host_path,
                    "TRACKING OPEN for fd tracking"
                );
            }
        }
        Ok(())
    }

    fn handle_execve(&mut self, ctx: &mut ProcessContext) -> Result<()> {
        let span = tracing::info_span!("execve", pid = %ctx.pid);
        let _enter = span.enter();

        let registers = ctx.tracee.registers.load::<process::Entry>()?;

        let command_path_ptr = registers.syscall.args[0];

        let command_path = ctx.tracee.memory.peek_string(command_path_ptr)?;
        info!(
            original_command_path = %command_path,
            "Original execve command path: {:?}",
            command_path
        );

        let resolved_command_path = self.vfs.resolve(
            Path::new(&command_path),
            FsOp::Read,
            Symlinks::Follow,
            Some(ctx.pid),
        )?;
        info!(
            resolved_path = ?resolved_command_path,
            "execve command path resolved"
        );

        if resolved_command_path.suppress_syscall {
            warn!("⚠️  execve path suppressed by VFS!");
        }

        let new_cmd_path = resolved_command_path.host_path.to_string_lossy();

        let c_new_cmd_path = CString::new(new_cmd_path.as_bytes()).unwrap();
        let c_new_cmd_bytes_with_nul = c_new_cmd_path.as_bytes_with_nul();

        ctx.tracee
            .memory
            .poke_bytes(command_path_ptr, c_new_cmd_bytes_with_nul)?;

        /*
                ctx.tracee
                    .with_regs(&mut |regs| regs.syscall.args[0] = buffer_ptr)?;
        */

        Ok(())
    }

    fn handle_rename(&mut self, ctx: &mut ProcessContext, sys_nr: Sysno) -> Result<()> {
        let old_idx = if sys_nr == renameat { 1 } else { 0 };
        let new_idx = if sys_nr == renameat { 3 } else { 1 };

        let regs = ctx.tracee.registers.load::<process::Entry>()?;
        let old_ptr = regs.syscall.args[old_idx];
        let new_ptr = regs.syscall.args[new_idx];

        if let (Ok(old_path), Ok(new_path)) = (
            ctx.tracee.memory.peek_string(old_ptr),
            ctx.tracee.memory.peek_string(new_ptr),
        ) {
            if let Ok(()) = self.vfs.rename(Path::new(&old_path), Path::new(&new_path)) {
                ctx.tracee
                    .registers
                    .with(|r: &mut Registers<process::Entry>| r.syscall.set_sysno(getpid))?;
                ctx.pending_suppression = Some(0);
            }
        }
        Ok(())
    }

    pub fn allocate_scratch_memory(
        ctx: &mut ProcessContext,
        required_size: usize,
    ) -> Result<TraceeMemoryArea> {
        let new_scratch_area_size = TraceeMemoryArea::target_size_accommodating(required_size);
        if required_size > new_scratch_area_size {
            return Err(format_err!(InjectionError::InsufficientAllocationSize(
                required_size
            )))
            .with_context(|| {
                format!(
                    "Required scratch area size ({}) exceeds maximum allowed size ({})",
                    required_size, new_scratch_area_size
                )
            });
        }

        // ok, green light to go ahead, return stub that allows caller to control
        // when to activate the mmap syscall injection in terms of their own flow
        let new_scratch_area = Self::inject_and_execute_mmap(ctx, new_scratch_area_size)?;
        ctx.scratch_area.replace(new_scratch_area);
        Ok(new_scratch_area)
    }

    pub fn inject_and_execute_mmap(
        ctx: &mut ProcessContext,
        size: usize,
    ) -> Result<TraceeMemoryArea> {
        let span = tracing::debug_span!("inject_mmap", pid = %ctx.pid, size = size);
        let _enter = span.enter();

        let original_native_regs_backup = ctx.tracee.registers.native.backup()?;
        let original_regs: Registers<process::Entry> =
            original_native_regs_backup.snapshot.into_entry();
        info!(
            pc = ?original_regs.state.pc,
            syscall = %original_regs.syscall.name(),
            "Injection Start"
        );

        let mmap_regs = ctx
            .tracee
            .registers
            .with(|r: &mut Registers<process::Entry>| {
                r.syscall = SyscallInvocation {
                    nr: mmap.id() as u64,
                    args: [
                        0,
                        size as u64,
                        (libc::PROT_READ | libc::PROT_WRITE) as u64,
                        (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
                        !0u64,
                        0,
                    ],
                }
            });

        debug!(mmap_regs = ?mmap_regs, "Replaced syscall registers, starting injected mmap");
        ptrace::syscall(ctx.pid, None)
            .with_context(|| format!("Failed to resume {:?} to execute mmap injection", ctx.pid))?;

        let mmap_addr = match waitpid(ctx.pid, None)? {
            WaitStatus::PtraceSyscall(_) => {
                let syscall_info = ctx.tracee.get_syscall_info()?;

                debug!(
                    ?syscall_info,
                    "Injection complete, stopped at next syscall event"
                );

                match syscall_info {
                    Exit {
                        result: Ok(mmap_addr),
                        ..
                    } => {
                        debug!(
                            info = ?syscall_info,
                            address = ?mmap_addr,
                            "Injection success, returning mmap address"
                        );
                        mmap_addr
                    }
                    _ => {
                        debug!(info = ?syscall_info, "Bad injection state, aborting");
                        original_native_regs_backup.restore(Rewind)?;
                        return Err(format_err!(InjectionError::SingleStepFailed));
                    }
                }
            }
            other => {
                debug!(wait_status = ?other, "Injection failed: Unexpected wait status");
                original_native_regs_backup.restore(Rewind)?;
                return Err(format_err!(InjectionError::SingleStepFailed));
            }
        };

        if (mmap_addr as i64) < 0 && (mmap_addr as i64) > -4096 {
            debug!(error_code = mmap_addr as i64, "mmap failed with error code");
            original_native_regs_backup.restore(Rewind)?;
            return Err(format_err!(InjectionError::MmapFailed(mmap_addr as i64)));
        }

        let restored_regs = original_native_regs_backup.restore(Rewind)?.into_entry();

        info!(
            "Restored original syscall and wound back pc post mmap injection (returning mmap address {:#x}): {:?}",
            mmap_addr, restored_regs,
        );

        Ok(TraceeMemoryArea::new(ctx.tracee, mmap_addr, size))
    }
}
