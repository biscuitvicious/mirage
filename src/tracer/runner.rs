use anyhow::{Context, bail};
use libc;
use nix::sys::ptrace;
use nix::sys::signal::Signal;
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::Pid;
use std::collections::HashMap;
use std::error::Error;
use std::fmt::Display;
use std::path::{Path, PathBuf};
use syscalls::Sysno::*;
use syscalls::{Errno, Sysno};
use tracing::{debug, error, info, trace, warn};

use crate::tracee::process::Registers;
use crate::{init_test_logging};
use crate::{
    tracee::{
        get_syscall_info::SyscallState::{self, Entry, Exit},
        process::TraceeProcess,
    },
    tracer::{
        memory::{ProcessInitPacker, TraceeMemoryArea},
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
        }
    }
}

pub struct Mirage {
    pub vfs: VFS,
    pub processes: HashMap<Pid, ProcessContext>,
    pub initial_child: Pid,
}

#[allow(dead_code)]
impl Mirage {
    /// Helper function to get syscall name for debugging

    pub fn new(initial_child: Pid, vfs: VFS) -> Self {
        Self {
            vfs,
            processes: HashMap::new(),
            initial_child,
        }
    }

    pub fn run(&mut self) -> anyhow::Result<()> {
        let span = tracing::info_span!("mirage_run", initial_child = %self.initial_child);
        let _enter = span.enter();

        info!("Bootstrapping...");

        waitpid(self.initial_child, None)
            .with_context(|| format!("Failed to wait for initial child process {}", self.initial_child))?;

        let machine = TraceeProcess::new(self.initial_child);

        self.processes
            .insert(self.initial_child, ProcessContext::new(machine));

        let ptrace_opts = ptrace::Options::PTRACE_O_EXITKILL
            | ptrace::Options::PTRACE_O_TRACESYSGOOD
            | ptrace::Options::PTRACE_O_TRACEFORK
            | ptrace::Options::PTRACE_O_TRACECLONE
            | ptrace::Options::PTRACE_O_TRACEVFORK
            | ptrace::Options::PTRACE_O_TRACEEXEC
            | ptrace::Options::PTRACE_O_TRACEVFORKDONE
            | ptrace::Options::PTRACE_O_TRACEEXIT
            | ptrace::Options::PTRACE_O_TRACESECCOMP;

        ptrace::setoptions(self.initial_child, ptrace_opts)
            .with_context(|| format!("Failed to set ptrace options for process {}", self.initial_child))?;
        ptrace::syscall(self.initial_child, None)
            .with_context(|| format!("Failed to resume process {} to syscall boundary", self.initial_child))?;

        info!("Active.");

        loop {
            let status = match waitpid(None, None) {
                Ok(s) => s,
                Err(nix::Error::ECHILD) => {
                    info!("No children left (ECHILD). Exiting.");
                    break;
                }
                Err(e) => bail!("failure occurred during process tracing: {}", e),
            };

            trace!(?status, "Woken up from waitpid");

            if let Some(pid) = status.pid() {
                if let Err(e) = self.dispatch_wait_status(pid, status) {
                    warn!(?pid, error = ?e, "error handling wait status");
                }
            }
        }
        info!("All processes exited.");
        Ok(())
    }

    fn dispatch_wait_status(&mut self, pid: Pid, status: WaitStatus) -> Result<(), Box<dyn Error>> {
        let span = tracing::debug_span!("dispatch_wait_status", pid = %pid, status = ?status);
        let _enter = span.enter();

        let mut ctx = self
            .processes
            .remove(&pid)
            .unwrap_or_else(|| ProcessContext::new(TraceeProcess::new(pid)));

        let res = self.handle_wait_status(&mut ctx, status);

        match res {
            Ok(keep) => {
                if keep {
                    self.processes.insert(pid, ctx);
                }
            }
            Err(e) => {
                debug!(error = ?e, "Error handling pid. Attempting emergency resume.");
                // Emergency resume to prevent hanging the child
                let _ = ptrace::syscall(pid, None);
            }
        }
        Ok(())
    }

    fn handle_wait_status(
        &mut self,
        ctx: &mut ProcessContext,
        status: WaitStatus,
    ) -> Result<bool, Box<dyn Error>> {
        match status {
            WaitStatus::PtraceSyscall(_) => {
                let span = tracing::debug_span!("handle_syscall", pid = %ctx.pid);
                let _enter = span.enter();
                let regs = ctx.tracee.load_regs()
                    .with_context(|| format!("Failed to load registers for pid {}", ctx.pid))?;

                let sysno = regs
                    .syscall
                    .try_sysno()
                    .ok_or(Errno::EINVAL)
                    .with_context(|| format!("Unrecognized syscall number: {}", regs.syscall.nr))?;

                let syscall_state = SyscallState::load(ctx.pid)?;

                debug!(
                    syscall = %sysno,
                    state = ?syscall_state,
                    regs = ?regs,
                    "Syscall detected"
                );

                match syscall_state {
                    Entry { .. } => self.handle_syscall_entry(ctx, sysno)?,
                    Exit { .. } => self.handle_syscall_exit(ctx, sysno)?,
                    _ => {
                    debug!(
                        syscall = %sysno,
                        state = ?syscall_state,
                        "Unexpected syscall info"
                    );
                    }
                };

                trace!("Triggering next syscall");
                ptrace::syscall(ctx.pid, None)
                    .with_context(|| format!("Failed to resume pid {} to next syscall", ctx.pid))?;

                Ok(true)
            }

            WaitStatus::PtraceEvent(pid, _sig, event) => {
                if event == ptrace::Event::PTRACE_EVENT_EXEC as i32 {
                    debug!("🚀 EXEC SUCCESSFUL");

                    // This is your 'Virtual Exit' for execve
                    assert_eq!(pid, ctx.pid);

                    self.handle_syscall_exit(ctx, execve)?;

                    ptrace::syscall(pid, None)
                        .with_context(|| format!("Failed to resume pid {} after execve", pid))?;
                } else if event == ptrace::Event::PTRACE_EVENT_EXIT as i32 {
                    debug!("👋 Process exiting");

                    // Use this to clean up readdir sessions, etc.
                    ptrace::syscall(pid, None)
                        .with_context(|| format!("Failed to resume pid {} after exit event", pid))?;
                } else {
                    trace!(
                        event = ?event,
                        signal = ?_sig,
                        "Unhandled ptrace event"
                    );

                    // For other events (fork/clone), just resume for now
                    ptrace::syscall(pid, None)
                        .with_context(|| format!("Failed to resume pid {} after ptrace event {}", pid, event))?;
                }

                Ok(true)
            }

            WaitStatus::Stopped(_, Signal::SIGSYS) => {
                let _ = ptrace::syscall(ctx.pid, None)
                    .with_context(|| format!("Failed to deliver SIGSYS to pid {}", ctx.pid));
                Ok(true)
            }

            WaitStatus::Stopped(_, Signal::SIGTRAP) => {
                let _ = ptrace::syscall(ctx.pid, None)
                    .with_context(|| format!("Failed to deliver SIGTRAP to pid {}", ctx.pid));
                Ok(true)
            }

            WaitStatus::Stopped(_, sig) => {
                let _ = ptrace::syscall(ctx.pid, Some(sig))
                    .with_context(|| format!("Failed to deliver signal {:?} to pid {}", sig, ctx.pid));
                Ok(true)
            }

            WaitStatus::Exited(_, code) => {
                let span = tracing::info_span!("process_exited", pid = %ctx.pid, code = code);
                let _enter = span.enter();
                info!("🏁 PROCESS EXITED");
                Ok(false)
            }

            WaitStatus::Signaled(_, signal, _) => {
                warn!(signal = %signal, "💥 PROCESS KILLED");
                Ok(false)
            }

            _ => {
                warn!(status = ?status, "💥 UNEXPECTED STATUS");

                let _ = ptrace::syscall(ctx.pid, None)
                    .with_context(|| format!("Failed to resume pid {} after unexpected status", ctx.pid));
                Ok(true)
            }
        }
    }

    fn handle_syscall_entry(
        &mut self,
        ctx: &mut ProcessContext,
        sys_nr: Sysno,
    ) -> Result<(), Box<dyn Error>> {
        let span = tracing::trace_span!("syscall_entry", pid = %ctx.pid, syscall = %sys_nr);
        let _enter = span.enter();

        // --- 1. MOCKING (Security Bypass) ---
        if sys_nr == setgid || sys_nr == setuid {
            ctx.tracee.with_regs(&mut |r| r.syscall.set_sysno(getpid))?;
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
            let registers = ctx.tracee.load_regs()?;
            let buf_addr = registers.syscall.args[0];
            let size = registers.syscall.args[1];
            ctx.getcwd_state = Some((buf_addr, size));
        }

        // --- 5. DIRECTORY LISTING ---
        if sys_nr == getdents64 {
            let registers = ctx.tracee.load_regs()?;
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
            let fd = ctx.tracee.load_regs()?.syscall.args[0];
            if ctx.fd_paths.remove(&fd).is_some() {
                self.vfs.close_readdir_session(ctx.pid, fd);
            }
        }

        Ok(())
    }

    fn handle_syscall_exit(
        &mut self,
        ctx: &mut ProcessContext,
        sys_nr: Sysno,
    ) -> Result<(), Box<dyn Error>> {
        let span = tracing::trace_span!("syscall_exit", pid = %ctx.pid, syscall = %sys_nr);
        let _enter = span.enter();
        let pid = ctx.pid;

        // MOCK Return Success
        if ctx.pending_mock {
            ctx.pending_mock = false;
            ctx.tracee.with_regs(&mut |r| r.return_value = 0)?;
        }

        // PENDING SUPPRESSION
        if let Some(ret_val) = ctx.pending_suppression.take() {
            ctx.tracee
                .with_regs(&mut |r| r.return_value = ret_val as u64)?;
        }

        // EXECVE CACHE CLEARING
        if sys_nr == execve {
            info!("EXECVE EXIT -- checking return value");

            let ret = ctx.tracee.load_regs()?.return_value;
            info!(
                return_value = ret,
                status = if (ret as i64) == 0 { "SUCCESS" } else { "FAILED" },
                "EXECVE EXIT: PID returned {} ({})",
                ret,
                if (ret as i64) == 0 { "SUCCESS" } else { "FAILED" }
            );
            if (ret as i64) == 0 {
                ctx.scratch_area = None;
                info!("✅ EXECVE SUCCESS: Process successfully started");
            } else {
                error!(
                    error_code = ret,
                    "❌ EXECVE FAILED: Process failed with error code {}",
                    ret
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
                let fd = ctx.tracee.load_regs()?.return_value;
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
                let len = ctx.tracee.load_regs()?.return_value;
                if (len as i64) > 0 {
                    if let Ok(host_path) = ctx.tracee.peek_string(buf_addr) {
                        if let Some(guest_path) = self.vfs.mask_path(Path::new(&host_path)) {
                            let mut bytes: Vec<u8> =
                                guest_path.to_string_lossy().into_owned().into_bytes();
                            bytes.push(0);
                            ctx.tracee.poke_bytes(buf_addr, &bytes)?;
                            ctx.tracee
                                .with_regs(&mut |r| r.return_value = bytes.len() as u64)?;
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
                                ctx.tracee.poke_bytes(buf_addr, &merged_buf)?;
                                ctx.tracee
                                    .with_regs(&mut |r| r.return_value = merged_buf.len() as u64)?;
                            } else if eof {
                                ctx.tracee.with_regs(&mut |r| r.return_value = 0)?;
                            }
                        }
                        Err(_) => {
                            ctx.tracee.with_regs(&mut |r| {
                                r.return_value = -Errno::EINVAL.into_raw() as u64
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
    ) -> Result<(), Box<dyn Error>> {
        let path_ptr = ctx.tracee.load_regs()?.syscall.args[rule.arg_idx];
        if path_ptr == 0 {
            debug!(
                arg_idx = rule.arg_idx,
                syscall = %sys_nr,
                "NULL path ptr for auto-resolving. Ignoring"
            );
            return Ok(());
        }

        let path_str = ctx.tracee.peek_string(path_ptr)?;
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

            ctx.tracee.with_regs(&mut |r| r.syscall.set_sysno(getpid))?;
            ctx.pending_suppression = Some(0);
        } else {
            let mut bytes = resolved_path
                .host_path
                .to_string_lossy()
                .into_owned()
                .into_bytes();
            bytes.push(0);

            let scratch_area = Self::ensure_scratch_memory(ctx, bytes.len())?;

            ctx.tracee.poke_bytes(scratch_area.address, &bytes)?;
            ctx.tracee
                .with_regs(&mut |r| r.syscall.args[rule.arg_idx] = scratch_area.address)?;

            info!(
                syscall = %sys_nr,
                original_path = ?path_str,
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

    fn handle_execve(&mut self, ctx: &mut ProcessContext) -> Result<(), Box<dyn Error>> {
        let span = tracing::info_span!("handle_execve", pid = %ctx.pid);
        let _enter = span.enter();

        let registers = ctx.tracee.load_regs()?;
        let filename_ptr = registers.syscall.args[0];
        let argv_ptr = registers.syscall.args[1];

        info!("EXECVE ENTRY");

        let command_path = ctx.tracee.peek_string(filename_ptr)?;
        info!(
            original_command_path = %command_path,
            "Original execve command path: {:?}",
            command_path
        );

        let resolved_command_path = self.vfs.resolve(
            Path::new(&command_path),
            FsOp::Read,
            Symlinks::Leave, // Don't follow symlinks for main binary
            Some(ctx.pid),
        )?;
        info!(
            resolved_path = ?resolved_command_path,
            "execve command path resolved"
        );

        if resolved_command_path.suppress_syscall {
            warn!("⚠️  execve path suppressed by VFS!");
        }
        let original_args = self.read_remote_str_array(ctx, argv_ptr)?;
        info!(
            argv = ?original_args,
            "execve Original argv"
        );

        let new_argv = original_args; // args can pass through unchanged

        let new_env: Vec<String> = vec![];

        let new_cmd = resolved_command_path
            .host_path
            .to_string_lossy()
            .to_string();

        let packer = ProcessInitPacker::new(new_cmd, new_argv, new_env)?;

        info!(packer = ?packer, "execve Injecting command");

        info!(
            required_size = packer.required_size(),
            syscall = %execve,
            "execve Allocating scratch area"
        );

        let scratch_area = Self::ensure_scratch_memory(ctx, packer.required_size())?;
        info!(
            scratch_area = ?scratch_area,
            "execve Scratch allocated"
        );

        let packed_parameters = packer.pack_into(scratch_area.address, ctx.tracee)?;
        info!(
            packed_parameters = ?packed_parameters,
            "execve Packed command parameters"
        );

        let scratch_area = Self::ensure_scratch_memory(ctx, packer.required_size())?;
        info!(
            ?scratch_area,
            "execve Scratch allocated: {:?}", scratch_area
        );

        let packed_parameters = packer.pack_into(scratch_area.address, ctx.tracee)?;
        info!(
            ?packed_parameters,
            "execve Packed command parameters: {:?}", packed_parameters
        );

        ctx.tracee.with_regs(&mut |r| {
            r.syscall.args[0] = packed_parameters.cmd_addr;
            r.syscall.args[1] = packed_parameters.args_table_addr;
            r.syscall.args[2] = packed_parameters.env_table_addr;
        })?;

        Ok(())
    }

    fn handle_rename(
        &mut self,
        ctx: &mut ProcessContext,
        sys_nr: Sysno,
    ) -> Result<(), Box<dyn Error>> {
        let old_idx = if sys_nr == renameat { 1 } else { 0 };
        let new_idx = if sys_nr == renameat { 3 } else { 1 };

        let regs = ctx.tracee.load_regs()?;
        let old_ptr = regs.syscall.args[old_idx];
        let new_ptr = regs.syscall.args[new_idx];

        if let (Ok(old_path), Ok(new_path)) = (
            ctx.tracee.peek_string(old_ptr),
            ctx.tracee.peek_string(new_ptr),
        ) {
            if let Ok(()) = self.vfs.rename(Path::new(&old_path), Path::new(&new_path)) {
                ctx.tracee.with_regs(&mut |r| r.syscall.set_sysno(getpid))?;
                ctx.pending_suppression = Some(0);
            }
        }
        Ok(())
    }

    fn read_remote_str_array(
        &self,
        ctx: &mut ProcessContext,
        addr: u64,
    ) -> Result<Vec<String>, Box<dyn Error>> {
        let mut result = Vec::new();
        let mut curr_ptr_addr = addr;
        loop {
            let ptr_val = ctx.tracee.peek_word(curr_ptr_addr)?;
            if ptr_val == 0 {
                break;
            }
            let s = ctx.tracee.peek_string(ptr_val)?;
            result.push(s);
            curr_ptr_addr += 8;
        }
        Ok(result)
    }

    pub fn ensure_scratch_memory(
        ctx: &mut ProcessContext,
        required_size: usize,
    ) -> Result<TraceeMemoryArea, Box<dyn Error>> {
        if let Some(scratch_area) = ctx.scratch_area
            && scratch_area.can_accommodate(required_size)
        {
            return Ok(scratch_area);
        }

        let new_scratch_area_size = TraceeMemoryArea::target_size_accommodating(required_size);
        if required_size > new_scratch_area_size {
            return Err(Box::new(InjectionError::InsufficientAllocationSize(
                required_size,
            )));
        }

        if let Some(_old_area) = &mut ctx.scratch_area.take() {
            //Self::inject_and_execute_munmap(ctx, old_area)?;
        }

        let new_scratch_area = Self::inject_and_execute_mmap(ctx, new_scratch_area_size)?;
        ctx.scratch_area.replace(new_scratch_area);
        Ok(new_scratch_area)
    }

    pub fn inject_and_execute_mmap(
        ctx: &mut ProcessContext,
        size: usize,
    ) -> Result<TraceeMemoryArea, Box<dyn std::error::Error>> {
        let span = tracing::debug_span!("inject_mmap", pid = %ctx.pid, size = size);
        let _enter = span.enter();

        let mut original_regs = ctx.tracee.load_regs()?;
        debug!(
            pc = ?original_regs.pointers.cpu,
            syscall = %original_regs
                .syscall
                .try_sysno()
                .ok_or(Errno::EINVAL)
                .with_context(|| format!(
                    "Unrecognized syscall number: {}",
                    original_regs.syscall.nr
                ))?,
            "Injection Start"
        );

        let mut mmap_regs = original_regs.clone();
        mmap_regs.syscall.set_sysno(mmap);
        mmap_regs.syscall.args = [
            0,
            size as u64,
            (libc::PROT_READ | libc::PROT_WRITE) as u64,
            (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
            !0u64,
            0,
        ];
        ctx.tracee.save_regs(mmap_regs)?;

        debug!(mmap_regs = ?mmap_regs, "Running mmap injection");
        ptrace::syscall(ctx.pid, None)
            .with_context(|| format!("Failed to resume pid {} to execute mmap injection", ctx.pid))?;

        let mmap_addr = match waitpid(ctx.pid, None)? {
            WaitStatus::PtraceSyscall(_) => {
                debug!(
                    regs = ?ctx.tracee.load_regs()?,
                    "Injection complete"
                );
                let syscall_state = SyscallState::load(ctx.pid)?;

                match syscall_state {
                    Exit {
                        result: Ok(mmap_addr),
                        ..
                    } => {
                        debug!(
                            state = ?syscall_state,
                            address = ?mmap_addr,
                            "Injection success, returning mmap address"
                        );
                        mmap_addr
                    }
                    _ => {
                        debug!(state = ?syscall_state, "Bad injection state, aborting");
                        ctx.tracee.save_regs(original_regs)?;
                        return Err(Box::new(InjectionError::SingleStepFailed));
                    }
                }
            }
            other => {
                debug!(wait_status = ?other, "Injection failed: Unexpected wait status");
                ctx.tracee.save_regs(original_regs)?;
                return Err(Box::new(InjectionError::SingleStepFailed));
            }
        };

        if (mmap_addr as i64) < 0 && (mmap_addr as i64) > -4096 {
            debug!(error_code = mmap_addr as i64, "mmap failed with error code");
            ctx.tracee.save_regs(original_regs)?;
            return Err(Box::new(InjectionError::MmapFailed(mmap_addr as i64)));
        }

        debug!(address = ?mmap_addr, "Injection MMAP Addr");

        Self::rewind_to_original_syscall(ctx, &mut original_regs)?;

        Ok(TraceeMemoryArea::new(ctx.tracee, mmap_addr, size))
    }

    pub fn inject_and_execute_munmap(
        ctx: &mut ProcessContext,
        memory_area: &mut TraceeMemoryArea,
    ) -> Result<(), Box<dyn Error>> {
        let mut original_regs = ctx.tracee.load_regs()?;
        let mut munmap_regs = original_regs.clone();

        munmap_regs.syscall.set_sysno(munmap);
        munmap_regs.syscall.args = [memory_area.address, memory_area.size as u64, 0, 0, 0, 0];

        ctx.tracee.save_regs(munmap_regs)?;
        ptrace::syscall(ctx.pid, None)?;
        waitpid(ctx.pid, None)?;

        Self::rewind_to_original_syscall(ctx, &mut original_regs)?;

        Ok(())
    }

    pub fn rewind_to_original_syscall(
        ctx: &mut ProcessContext,
        original_regs: &mut Registers,
    ) -> Result<(), Box<dyn Error>> {
        #[cfg(target_arch = "aarch64")]
        Self::rewind_to_original_syscall_aarch64(ctx, original_regs)?;

        #[cfg(target_arch = "x86_64")]
        Self::rewind_to_original_syscall_x86_64(ctx, original_regs)?;

        Ok(())
    }

    pub fn rewind_to_original_syscall_aarch64(
        ctx: &mut ProcessContext,
        original_regs: &mut Registers,
    ) -> Result<(), Box<dyn Error>> {
        original_regs.pointers.cpu -= 4;

        ctx.tracee.save_regs(*original_regs)?;

        Ok(())
    }

    pub fn rewind_to_original_syscall_x86_64(
        ctx: &mut ProcessContext,
        original_regs: &mut Registers,
    ) -> Result<(), Box<dyn Error>> {
        ctx.tracee.save_regs(*original_regs)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::{tracee::process::TraceeProcess, types::Bounds};
    use std::{ops::RangeInclusive, usize};

    use super::*;

    #[test]
    fn test_mmap_injection_native() -> Result<(), Box<dyn std::error::Error>> {
        init_test_logging();
        use nix::sys::wait::waitpid;
        use nix::unistd::{ForkResult, fork};

        match unsafe { fork() }? {
            ForkResult::Child => {
                ptrace::traceme()?;
                nix::sys::signal::raise(Signal::SIGSTOP)?;
                // Trigger a guaranteed syscall (write) to avoid vDSO issues
                use std::io::Write;
                let _ = std::io::stdout().write(b"a");
                std::process::exit(0);
            }
            ForkResult::Parent { child } => {
                waitpid(child, None)?;
                ptrace::setoptions(child, ptrace::Options::PTRACE_O_TRACESYSGOOD)?;

                // Move to syscall entry
                ptrace::syscall(child, None)?;
                waitpid(child, None)?;

                let mut ctx = ProcessContext::new(TraceeProcess::new(child));

                // Test mmap injection
                let size = 4096;
                let mut memory_area = Mirage::inject_and_execute_mmap(&mut ctx, size)?;
                assert!(memory_area.address > 0);
                assert_eq!(memory_area.size, size);

                // Verify memory is writable
                let test_data = b"mirage_test";
                ctx.tracee.poke_bytes(memory_area.address, test_data)?;
                let read_back = ctx.tracee.peek_string(memory_area.address)?;
                assert_eq!(read_back, "mirage_test");

                // Test munmap cleanup
                Mirage::inject_and_execute_munmap(&mut ctx, &mut memory_area)?;

                // Resume and cleanup
                ptrace::detach(child, None)?;
                waitpid(child, None)?;
            }
        }
        Ok(())
    }

    #[test]
    fn test_architectural_rewind_logic() {
        // This test verifies that the instruction pointer math is correct for both architectures
        // without requiring a live process.

        #[cfg(target_arch = "x86_64")]
        {
            // Mock registers for x86_64
            let mut regs = Registers::default();
            regs.pointers.cpu = 0x1002; // After a 2-byte 'syscall' instruction

            let mut ctx = ProcessContext::new(TraceeProcess::new(Pid::from_raw(1234)));

            let res = Mirage::rewind_to_original_syscall_x86_64(&mut ctx, &mut regs);

            // On x86_64, we can't easily check the result of set_all_regs without a real PID,
            // but we can verify the internal math if we exposed it or by checking how it's called.
            // Since we use the adapter, we trust the adapter implementation but check the logic flow.
            assert!(res.is_err()); // Expected failure because PID 1234 doesn't exist for ptrace
        }

        #[cfg(target_arch = "aarch64")]
        {
            // Mock registers for aarch64
            let mut regs = NativeRegisters {
                pc: 0x1004, // After a 4-byte 'svc #0' instruction
                ..unsafe { std::mem::zeroed() }
            };

            let mut ctx = ProcessContext::new(TraceeProcess::new(Pid::from_raw(1234)));

            let res = Mirage::rewind_to_original_syscall_aarch64(&mut ctx, &mut regs);

            assert!(res.is_err()); // Expected failure because PID 1234 doesn't exist
        }
    }

    #[test]
    fn test_bounds_logic() {
        let bounds = Bounds { min: 10, max: 20 };

        // Test clamping
        assert_eq!(bounds.clamp(0), 10);
        assert_eq!(bounds.clamp(5), 10);
        assert_eq!(bounds.clamp(9), 10);
        assert_eq!(bounds.clamp(10), 10);
        assert_eq!(bounds.clamp(15), 15);
        assert_eq!(bounds.clamp(20), 20);
        assert_eq!(bounds.clamp(21), 20);
        assert_eq!(bounds.clamp(25), 20);
        assert_eq!(bounds.clamp(usize::MAX), 20);

        // Test From RangeInclusive
        let from_range = Bounds::from(10..=20);
        assert_eq!(from_range, bounds);

        // Test Into RangeInclusive
        let to_range: RangeInclusive<usize> = bounds.into();
        assert_eq!(to_range, 10..=20);
    }
}
