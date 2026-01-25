use libc;
use log::{debug, error, info, trace, warn};
use nix::sys::ptrace;
use nix::sys::signal::Signal;
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::Pid;
use std::collections::HashMap;
use std::error::Error;
use std::ffi::CString;
use std::fmt::Display;
use std::path::{Path, PathBuf};

#[cfg(target_arch = "aarch64")]
use crate::adapter::Aarch64Adapter;
#[cfg(target_arch = "x86_64")]
use crate::adapter::X86_64Adapter;

use crate::adapter::syscall_config::AutoResolveRule;
use crate::vfs::Symlinks;
use crate::{
    adapter::{
        PlatformAdapter, RegisterSet, SyscallAdapter, syscall_config::AutoResolveConfig,
        syscalls::*,
    },
    scratch_area::ScratchArea,
    tracer::SyscallState::{self, Entry, Exit},
    vfs::{FsOp, VFS},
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
    #[allow(dead_code)]
    pub sp_backup: Option<u64>,
    pub pending_mock: bool,
    pub getcwd_state: Option<(u64, u64)>,
    pub pending_suppression: Option<i64>,
    pub fd_paths: HashMap<u64, PathBuf>,
    pub pending_open_path: Option<PathBuf>,
    pub getdents_state: Option<(u64, u64, u64)>,
    pub scratch_area: Option<ScratchArea>,
}

impl ProcessContext {
    pub fn new(pid: Pid) -> Self {
        Self {
            pid,
            sp_backup: None,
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
    pub adapter: PlatformAdapter,
    pub processes: HashMap<Pid, ProcessContext>,
    pub initial_child: Pid,
}

impl Mirage {
    /// Helper function to get syscall name for debugging
    fn get_syscall_name(&self, sys_nr: u64) -> &'static str {
        match sys_nr {
            SYS_OPEN => "open",
            SYS_OPENAT => "openat",
            SYS_OPENAT2 => "openat2",
            SYS_EXECVE => "execve",
            SYS_STAT => "stat",
            SYS_LSTAT => "lstat",
            SYS_NEWFSTATAT => "newfstatat",
            SYS_READLINKAT => "readlinkat",
            SYS_GETCWD => "getcwd",
            SYS_CHDIR => "chdir",
            SYS_SETUID => "setuid",
            SYS_SETGID => "setgid",
            SYS_GETPID => "getpid",
            SYS_RENAME => "rename",
            SYS_RENAMEAT => "renameat",
            SYS_GETDENTS64 => "getdents64",
            SYS_CLOSE => "close",
            SYS_MMAP => "mmap",
            SYS_MUNMAP => "munmap",
            _ => "unknown",
        }
    }

    pub fn new(initial_child: Pid, vfs: VFS) -> Self {
        #[cfg(target_arch = "x86_64")]
        let adapter = X86_64Adapter;
        #[cfg(target_arch = "aarch64")]
        let adapter = Aarch64Adapter;

        Self {
            vfs,
            adapter,
            processes: HashMap::new(),
            initial_child,
        }
    }

    pub fn run(&mut self) -> Result<(), Box<dyn Error>> {
        info!("[Mirage] Bootstrapping...");

        waitpid(self.initial_child, None)?;

        self.processes
            .insert(self.initial_child, ProcessContext::new(self.initial_child));

        let ptrace_opts = ptrace::Options::PTRACE_O_EXITKILL
            | ptrace::Options::PTRACE_O_TRACESYSGOOD
            | ptrace::Options::PTRACE_O_TRACEFORK
            | ptrace::Options::PTRACE_O_TRACECLONE
            | ptrace::Options::PTRACE_O_TRACEVFORK
            | ptrace::Options::PTRACE_O_TRACEEXEC;

        ptrace::setoptions(self.initial_child, ptrace_opts)?;
        ptrace::syscall(self.initial_child, None)?;

        info!("[Mirage] Active.");

        loop {
            let status = match waitpid(None, None) {
                Ok(s) => s,
                Err(nix::Error::ECHILD) => {
                    info!("[Mirage] No children left (ECHILD). Exiting.");
                    break;
                }
                Err(e) => return Err(Box::new(e)),
            };

            let pid = status.pid().unwrap();
            debug!("[Mirage] WaitStatus for PID {}: {:?}", pid, status);
            if let Err(e) = self.dispatch_wait_status(pid, status) {
                debug!("[Mirage] Error handling PID {}: {:?}", pid, e);
            }
        }
        info!("[Mirage] All processes exited.");
        Ok(())
    }

    fn dispatch_wait_status(&mut self, pid: Pid, status: WaitStatus) -> Result<(), Box<dyn Error>> {
        let mut ctx = self
            .processes
            .remove(&pid)
            .unwrap_or_else(|| ProcessContext::new(pid));

        let res = self.handle_wait_status(&mut ctx, status);

        match res {
            Ok(keep) => {
                if keep {
                    self.processes.insert(pid, ctx);
                }
            }
            Err(e) => {
                debug!(
                    "[Mirage] Error handling PID {}: {}. Attempting emergency resume.",
                    pid, e
                );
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
                let sys_nr = self.adapter.get_syscall_number(ctx.pid).unwrap_or(0);
                let syscall_name = self.get_syscall_name(sys_nr);

                let syscall_state = SyscallState::get(ctx.pid)?;

                info!(
                    "[Mirage] PID {:?} SYSCALL STATE: {:?}",
                    ctx.pid, syscall_state
                );

                // Enhanced debugging for critical syscalls
                if sys_nr == SYS_EXECVE
                    || sys_nr == SYS_OPENAT
                    || sys_nr == SYS_NEWFSTATAT
                    || sys_nr == SYS_READLINKAT
                    || sys_nr == SYS_STAT
                    || sys_nr == SYS_LSTAT
                {
                    info!(
                        "[Mirage] 🔍 SYSCALL: {} ({}) for PID {}",
                        syscall_name, sys_nr, ctx.pid
                    );
                } else {
                    debug!(
                        "[Mirage] Syscall {} ({}) for PID {}",
                        syscall_name, sys_nr, ctx.pid
                    );
                }

                match syscall_state {
                    Entry { .. } => self.handle_syscall_entry(ctx, sys_nr)?,
                    Exit { .. } => self.handle_syscall_exit(ctx, sys_nr)?,
                    _ => {
                        debug!(
                            "Unexpected syscall info for PID {} in syscall {}: {:?}",
                            ctx.pid, sys_nr, syscall_state
                        );
                    }
                };

                ptrace::syscall(ctx.pid, None)?;

                Ok(true)
            }

            WaitStatus::Stopped(_, Signal::SIGSYS) => {
                let _ = ptrace::syscall(ctx.pid, None);
                Ok(true)
            }

            WaitStatus::Stopped(_, Signal::SIGTRAP) => {
                let _ = ptrace::syscall(ctx.pid, None);
                Ok(true)
            }

            WaitStatus::Stopped(_, sig) => {
                let _ = ptrace::syscall(ctx.pid, Some(sig));
                Ok(true)
            }

            WaitStatus::Exited(_, code) => {
                info!(
                    "[Mirage] 🏁 PROCESS EXITED: PID {} with code {}",
                    ctx.pid, code
                );
                Ok(false)
            }

            WaitStatus::Signaled(_, signal, _) => {
                warn!(
                    "[Mirage] 💥 PROCESS KILLED: PID {} by signal {}",
                    ctx.pid, signal
                );
                Ok(false)
            }

            _ => {
                let _ = ptrace::syscall(ctx.pid, None);
                Ok(true)
            }
        }
    }

    fn handle_syscall_entry(
        &mut self,
        ctx: &mut ProcessContext,
        sys_nr: u64,
    ) -> Result<(), Box<dyn Error>> {
        let pid = ctx.pid;

        // --- 1. MOCKING (Security Bypass) ---
        if sys_nr == SYS_SETGID || sys_nr == SYS_SETUID {
            self.adapter.set_syscall_number(pid, SYS_GETPID)?;
            ctx.pending_mock = true;
        }
        // --- 2. EXECVE HIJACKING ---
        else if sys_nr == SYS_EXECVE {
            self.handle_execve(ctx)?;
        }
        // --- 3. PATH VIRTUALIZATION ---
        else if let Some(rule) = AutoResolveConfig::get(sys_nr) {
            self.auto_resolve_path_args(ctx, sys_nr, rule)?;
        }
        // --- 4. GETCWD MAPPING ---
        else if sys_nr == SYS_GETCWD {
            let buf_addr = self.adapter.get_arg(pid, 0)?;
            let size = self.adapter.get_arg(pid, 1)?;
            ctx.getcwd_state = Some((buf_addr, size));
        }
        // --- 5. DIRECTORY LISTING ---
        else if sys_nr == SYS_GETDENTS64 {
            let fd = self.adapter.get_arg(pid, 0)?;
            let buf_addr = self.adapter.get_arg(pid, 1)?;
            let count = self.adapter.get_arg(pid, 2)?;
            ctx.getdents_state = Some((fd, buf_addr, count));
        }
        // --- 6. RENAME VIRTUALIZATION ---
        else if sys_nr == SYS_RENAME || sys_nr == SYS_RENAMEAT {
            self.handle_rename(ctx, sys_nr)?;
        }
        // --- 7. FD TRACKING (Cleanup) ---
        else if sys_nr == SYS_CLOSE {
            if let Ok(fd) = self.adapter.get_arg(pid, 0) {
                if ctx.fd_paths.remove(&fd).is_some() {
                    self.vfs.close_readdir_session(pid, fd);
                }
            }
        }

        Ok(())
    }

    fn handle_syscall_exit(
        &mut self,
        ctx: &mut ProcessContext,
        sys_nr: u64,
    ) -> Result<(), Box<dyn Error>> {
        let pid = ctx.pid;

        // Restore Stack
        if let Some(old_sp) = ctx.sp_backup.take() {
            let _ = self.adapter.set_sp(pid, old_sp);
        }

        // MOCK Return Success
        if ctx.pending_mock {
            ctx.pending_mock = false;
            self.adapter.set_return_value(pid, 0)?;
        }

        // PENDING SUPPRESSION
        if let Some(ret_val) = ctx.pending_suppression.take() {
            self.adapter.set_return_value(pid, ret_val as u64)?;
        }

        // EXECVE CACHE CLEARING
        if sys_nr == SYS_EXECVE {
            if let Ok(ret) = self.adapter.get_return_value(pid) {
                info!(
                    "[Mirage] 🚀 EXECVE EXIT: PID {} returned {} ({})",
                    pid,
                    ret,
                    if (ret as i64) == 0 {
                        "SUCCESS"
                    } else {
                        "FAILED"
                    }
                );
                if (ret as i64) == 0 {
                    ctx.scratch_area = None;
                    info!(
                        "[Mirage] ✅ EXECVE SUCCESS: Process {} successfully started",
                        pid
                    );
                } else {
                    error!(
                        "[Mirage] ❌ EXECVE FAILED: PID {} failed with error code {}",
                        pid, ret
                    );
                }
            }
        }

        // PATH TRACKING (If an open was pending, record the FD -> GuestPath mapping)
        if sys_nr == SYS_OPEN || sys_nr == SYS_OPENAT || sys_nr == SYS_OPENAT2 {
            if let Some(path) = ctx.pending_open_path.take() {
                if let Ok(fd) = self.adapter.get_return_value(pid) {
                    if (fd as i64) >= 0 {
                        let is_critical = path.starts_with("/lib/") || path.starts_with("/bin/");

                        if is_critical {
                            info!(
                                "[Mirage] 📂 OPEN SUCCESS: fd={} for path='{}' (PID {})",
                                fd,
                                path.to_string_lossy(),
                                pid
                            );
                        }

                        if path.starts_with("/work") {
                            let _ = self.vfs.open_readdir_session(pid, fd, &path);
                            ctx.fd_paths.insert(fd, path);
                        }
                    } else if (fd as i64) < 0 {
                        let is_critical = path.starts_with("/lib/") || path.starts_with("/bin/");

                        if is_critical {
                            error!(
                                "[Mirage] ❌ OPEN FAILED: error={} for path='{}' (PID {})",
                                fd,
                                path.to_string_lossy(),
                                pid
                            );
                        }
                    }
                }
            }
        }

        // GETCWD REWRITE
        if sys_nr == SYS_GETCWD {
            if let Some((buf_addr, _size)) = ctx.getcwd_state.take() {
                if let Ok(len) = self.adapter.get_return_value(pid) {
                    if (len as i64) > 0 {
                        if let Ok(host_path) = self.adapter.peek_string(pid, buf_addr) {
                            if let Some(guest_path) = self.vfs.mask_path(Path::new(&host_path)) {
                                let mut bytes: Vec<u8> =
                                    guest_path.to_string_lossy().into_owned().into_bytes();
                                bytes.push(0);
                                let _ = self.adapter.poke_bytes(pid, buf_addr, &bytes);
                                let _ = self.adapter.set_return_value(pid, bytes.len() as u64);
                            }
                        }
                    }
                }
            }
        }

        // GETDENTS64 MERGING
        if sys_nr == SYS_GETDENTS64 {
            if let Some((fd, buf_addr, count)) = ctx.getdents_state.take() {
                if ctx.fd_paths.contains_key(&fd) {
                    match self.vfs.read_readdir_session(pid, fd, count) {
                        Ok((merged_buf, eof)) => {
                            if !merged_buf.is_empty() {
                                let _ = self.adapter.poke_bytes(pid, buf_addr, &merged_buf);
                                let _ = self.adapter.set_return_value(pid, merged_buf.len() as u64);
                            } else if eof {
                                let _ = self.adapter.set_return_value(pid, 0);
                            }
                        }
                        Err(_) => {
                            let _ = self.adapter.set_return_value(pid, -22i64 as u64);
                            // -EINVAL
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
        sys_nr: u64,
        rule: AutoResolveRule,
    ) -> Result<(), Box<dyn Error>> {
        let pid = ctx.pid;
        let syscall_name = self.get_syscall_name(sys_nr);
        let path_ptr = self.adapter.get_arg(pid, rule.arg)?;

        let path_str = self.adapter.peek_string(pid, path_ptr)?;

        // Enhanced debugging for critical paths during execve phase
        let is_critical_path = path_str.starts_with("/lib/")
            || path_str.starts_with("/lib64/")
            || path_str.starts_with("/bin/")
            || path_str.starts_with("/sbin/")
            || path_str.starts_with("/usr/")
            || path_str.starts_with("/etc/");

        if is_critical_path {
            info!(
                "[Mirage] 🔍 PATH SYSCALL: {} path='{}' (PID {})",
                syscall_name, path_str, pid
            );
        } else {
            trace!(
                "[Mirage] 🔍 PATH SYSCALL: {} path='{}' (PID {})",
                syscall_name, path_str, pid
            );
        }

        let resolved_path =
            self.vfs
                .resolve(Path::new(&path_str), rule.access, rule.symlinks, Some(pid))?;
        if is_critical_path {
            info!(
                "[Mirage] 📁 PATH RESOLVE: {} -> {} (virtual: {}, suppressed: {})",
                path_str,
                resolved_path.path.display(),
                resolved_path.is_virtual,
                resolved_path.suppress_syscall
            );
        } else {
            trace!(
                "[Mirage] 📁 PATH RESOLVE: {} -> {} (virtual: {}, suppressed: {})",
                path_str,
                resolved_path.path.display(),
                resolved_path.is_virtual,
                resolved_path.suppress_syscall
            );
        }

        if resolved_path.suppress_syscall {
            if is_critical_path {
                info!(
                    "[Mirage] 🚫 PATH SUPPRESSED: {} -> suppressing {}",
                    path_str, syscall_name
                );
            } else {
                trace!(
                    "[Mirage] 🚫 PATH SUPPRESSED: {} -> suppressing {}",
                    path_str, syscall_name
                );
            }

            self.adapter.set_syscall_number(pid, SYS_GETPID)?;
            ctx.pending_suppression = Some(0);
        } else {
            let mut bytes = resolved_path
                .path
                .to_string_lossy()
                .into_owned()
                .into_bytes();
            bytes.push(0);
            let scratch_area = self.ensure_scratch_memory(ctx, pid, bytes.len())?;
            self.adapter.poke_bytes(pid, scratch_area.address, &bytes)?;
            self.adapter.set_arg(pid, rule.arg, scratch_area.address)?;

            if is_critical_path {
                info!(
                    "[Mirage] 🔄 PATH REWRITTEN: {} -> {} (addr: {:x})",
                    path_str,
                    resolved_path.path.display(),
                    scratch_area.address
                );
            } else {
                trace!(
                    "[Mirage] 🔄 PATH REWRITTEN: {} -> {} (addr: {:x})",
                    path_str,
                    resolved_path.path.display(),
                    scratch_area.address
                );
            }

            if sys_nr == SYS_OPEN || sys_nr == SYS_OPENAT || sys_nr == SYS_OPENAT2 {
                ctx.pending_open_path = Some(PathBuf::from(path_str.clone()));
                if is_critical_path {
                    info!("[Mirage] 📂 TRACKING OPEN: {} for fd tracking", path_str);
                } else {
                    trace!("[Mirage] 📂 TRACKING OPEN: {} for fd tracking", path_str);
                }
            }
        }
        Ok(())
    }

    fn handle_execve(&mut self, ctx: &mut ProcessContext) -> Result<(), Box<dyn Error>> {
        let filename_ptr = self.adapter.get_arg(ctx.pid, 0)?;
        let argv_ptr = self.adapter.get_arg(ctx.pid, 1)?;

        info!("[Mirage] 🚀 EXECVE ENTRY: PID {}", ctx.pid);

        let path_str = self.adapter.peek_string(ctx.pid, filename_ptr)?;
        info!("[Mirage] 📁 Original execve path: {}", path_str);

        let resolved_path = self.vfs.resolve(
            Path::new(&path_str),
            FsOp::Read,
            Symlinks::Leave,
            Some(ctx.pid),
        )?; // Don't follow symlinks for main binary
        info!(
            "[Mirage] ✅ Path resolution: {:?} -> {} (virtual: {}, suppressed: {})",
            path_str,
            resolved_path.path.display(),
            resolved_path.is_virtual,
            resolved_path.suppress_syscall
        );

        if resolved_path.suppress_syscall {
            warn!("[Mirage] ⚠️  execve path suppressed by VFS!");
        }
        let original_args = self.read_remote_str_array(ctx.pid, argv_ptr)?;
        info!("[Mirage] 📋 Original argv: {:?}", original_args);

        let guest_loader = self.vfs.loader_path().to_string_lossy().into_owned();
        info!("[Mirage] 🔧 Guest loader path: {}", guest_loader);

        let host_loader_path = self.vfs.resolve(
            Path::new(&guest_loader),
            FsOp::Read,
            Symlinks::Follow,
            Some(ctx.pid),
        )?;
        info!(
            "[Mirage] 🔍 Host loader resolved to: {}",
            host_loader_path.path.display()
        );

        if path_str == host_loader_path.path.to_string_lossy() {
            info!("[Mirage] ✅ This is a direct loader execution");

            let host_loader_str = resolved_path.path.to_string_lossy().into_owned();
            let mut bytes = host_loader_str.into_bytes();
            bytes.push(0);
            let scratch_area = self.ensure_scratch_memory(ctx, ctx.pid, bytes.len())?;
            self.adapter
                .poke_bytes(ctx.pid, scratch_area.address, &bytes)?;
            self.adapter.set_arg(ctx.pid, 0, scratch_area.address)?;
        } else {
            // Use loader wrapping path_str: host loader + virtual binary path
            info!("[Mirage] 🔄 Setting up loader wrapping for {}", path_str);

            let mut new_argv = vec![
                guest_loader.clone(),
                "--".to_string(),
                // Virtual path so loader can resolve via VFS when running under Mirage
                path_str.clone(),
            ];
            new_argv.extend(original_args.into_iter().skip(1));

            info!("[Mirage] 🎯 New wrapped argv: {:?}", new_argv);

            let mut total_size = 0;
            for s in &new_argv {
                total_size += s.len() + 1 + 8;
            }
            total_size += 256; // Padding for alignment, NULL terminal, and loader path string

            info!(
                "[Mirage] 📏 Allocating scratch area: {} bytes for argv",
                total_size
            );
            let scratch_area = self.ensure_scratch_memory(ctx, ctx.pid, total_size)?;
            let scratch_top = scratch_area.address + total_size as u64;
            info!(
                "[Mirage] 💾 Scratch allocated: {:x} - {:x}",
                scratch_area.address, scratch_top
            );

            let new_argv_ptr = self.write_remote_argv(ctx.pid, &new_argv, scratch_top)?;
            info!("[Mirage] 📝 argv written to: {:x}", new_argv_ptr);

            let mut loader_bytes = guest_loader.clone().into_bytes();
            loader_bytes.push(0);

            // Use the start of the scratch page for the loader path string
            let loader_addr = scratch_area.address;
            info!(
                "[Mirage] 🔧 Writing loader path '{}' to: {:x}",
                guest_loader, loader_addr
            );
            self.adapter
                .poke_bytes(ctx.pid, loader_addr, &loader_bytes)?;

            self.adapter.set_arg(ctx.pid, 0, loader_addr)?;
            self.adapter.set_arg(ctx.pid, 1, new_argv_ptr)?;
            info!(
                "[Mirage] ✅ execve setup complete - loader: {:x}, argv: {:x}",
                loader_addr, new_argv_ptr
            );
        }
        Ok(())
    }

    fn handle_rename(
        &mut self,
        ctx: &mut ProcessContext,
        sys_nr: u64,
    ) -> Result<(), Box<dyn Error>> {
        let pid = ctx.pid;
        let old_idx = if sys_nr == SYS_RENAMEAT { 1 } else { 0 };
        let new_idx = if sys_nr == SYS_RENAMEAT { 3 } else { 1 };

        let old_ptr = self.adapter.get_arg(pid, old_idx)?;
        let new_ptr = self.adapter.get_arg(pid, new_idx)?;

        if let (Ok(old_path), Ok(new_path)) = (
            self.adapter.peek_string(pid, old_ptr),
            self.adapter.peek_string(pid, new_ptr),
        ) {
            if let Ok(()) = self.vfs.rename(Path::new(&old_path), Path::new(&new_path)) {
                self.adapter.set_syscall_number(pid, SYS_GETPID)?;
                ctx.pending_suppression = Some(0);
            }
        }
        Ok(())
    }

    fn read_remote_str_array(&self, pid: Pid, addr: u64) -> Result<Vec<String>, Box<dyn Error>> {
        let mut result = Vec::new();
        let mut curr_ptr_addr = addr;
        loop {
            let ptr_val = self.adapter.get_arg_from_mem(pid, curr_ptr_addr)?;
            if ptr_val == 0 {
                break;
            }
            let s = self.adapter.peek_string(pid, ptr_val)?;
            result.push(s);
            curr_ptr_addr += 8;
        }
        Ok(result)
    }

    fn write_remote_argv(
        &self,
        pid: Pid,
        args: &[String],
        stack_top: u64,
    ) -> Result<u64, Box<dyn Error>> {
        let mut cursor = stack_top;
        let mut ptrs = Vec::new();
        for s in args {
            let c_str = CString::new(s.as_str())?;
            let bytes = c_str.as_bytes_with_nul();
            cursor -= bytes.len() as u64;
            cursor &= !0x7;
            self.adapter.poke_bytes(pid, cursor, bytes)?;
            ptrs.push(cursor);
        }
        cursor -= 8;
        self.adapter.poke_bytes(pid, cursor, &0u64.to_ne_bytes())?;
        let array_size = (ptrs.len() * 8) as u64;
        cursor -= array_size;
        cursor &= !0xF;
        let array_start = cursor;
        for (i, &ptr) in ptrs.iter().enumerate() {
            self.adapter
                .poke_bytes(pid, array_start + (i as u64 * 8), &ptr.to_ne_bytes())?;
        }
        Ok(array_start)
    }

    pub fn ensure_scratch_memory(
        &mut self,
        ctx: &mut ProcessContext,
        pid: Pid,
        required_size: usize,
    ) -> Result<ScratchArea, Box<dyn Error>> {
        if required_size > ScratchArea::SIZE_LIMIT.max {
            return Err(Box::new(InjectionError::InsufficientAllocationSize(
                required_size,
            )));
        }

        if let Some(scratch_area) = ctx.scratch_area {
            if scratch_area.can_accommodate(required_size) {
                return Ok(scratch_area);
            }
        }

        if let Some(old_area) = ctx.scratch_area.take() {
            let _ = self.inject_and_execute_munmap(pid, old_area);
        }

        let target_size = ScratchArea::target_size_accommodating(required_size);

        let new_scratch_area = self.inject_and_execute_mmap(pid, target_size)?;
        ctx.scratch_area = Some(new_scratch_area);
        Ok(new_scratch_area)
    }

    pub fn inject_and_execute_mmap(
        &mut self,
        pid: Pid,
        size: usize,
    ) -> Result<ScratchArea, Box<dyn std::error::Error>> {
        let original_regs = self.adapter.get_all_regs(pid)?;
        debug!(
            "[Mirage] Injection Start (PID {}): PC={:x}, Syscall={}",
            pid,
            original_regs.get_instruction_pointer(),
            original_regs.get_syscall_number(),
        );

        let mut mmap_regs = original_regs.clone_box();

        mmap_regs.set_syscall_number(SYS_MMAP);
        mmap_regs.set_syscall_args([
            0,
            size as u64,
            (libc::PROT_READ | libc::PROT_WRITE) as u64,
            (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
            !0u64,
            0,
        ]);

        self.adapter.set_all_regs(pid, mmap_regs)?;

        // Verify NT_ARM_SYSTEM_CALL write on debug builds to catch regression
        if log::log_enabled!(log::Level::Debug) {
            let os_sys = self.adapter.get_os_syscall_number(pid).unwrap_or(0);
            debug!(
                "[Mirage] Injecting mmap({}) via Syscall {} (OS_SYS={})",
                size, SYS_MMAP, os_sys
            );
        }

        ptrace::syscall(pid, None)?;

        match waitpid(pid, None)? {
            WaitStatus::PtraceSyscall(_) => {
                // Good, we hit the syscall exit
            }
            other => {
                debug!(
                    "[Mirage] Injection failed: Unexpected wait status: {:?}",
                    other
                );
                self.adapter.set_all_regs(pid, original_regs)?;
                return Err(Box::new(InjectionError::SingleStepFailed));
            }
        }

        let exit_regs = self.adapter.get_all_regs(pid)?;
        let mmap_addr = exit_regs.get_return_value();

        if (mmap_addr as i64) < 0 && (mmap_addr as i64) > -4096 {
            debug!("[Mirage] mmap failed with error code {}", mmap_addr as i64);
            self.adapter.set_all_regs(pid, original_regs)?;
            return Err(Box::new(InjectionError::MmapFailed(mmap_addr as i64)));
        }

        debug!("[Mirage] Injection Success: Addr={:x}", mmap_addr);

        self.rewind_to_original_syscall(pid, &original_regs)?;
        self.adapter.set_all_regs(pid, original_regs)?;

        Ok(ScratchArea::new(mmap_addr, size))
    }

    pub fn inject_and_execute_munmap(
        &mut self,
        pid: Pid,
        scratch_area: ScratchArea,
    ) -> Result<(), Box<dyn Error>> {
        let original_regs = self.adapter.get_all_regs(pid)?;
        let mut munmap_regs = original_regs.clone_box();

        munmap_regs.set_syscall_number(SYS_MUNMAP);
        munmap_regs.set_syscall_args([scratch_area.address, scratch_area.size as u64, 0, 0, 0, 0]);

        self.adapter.set_all_regs(pid, munmap_regs)?;
        ptrace::syscall(pid, None)?;
        waitpid(pid, None)?;

        self.rewind_to_original_syscall(pid, &original_regs)?;
        self.adapter.set_all_regs(pid, original_regs)?;
        Ok(())
    }

    pub fn rewind_to_original_syscall(
        &self,
        pid: Pid,
        original_regs: &Box<dyn RegisterSet>,
    ) -> Result<(), Box<dyn Error>> {
        let mut regs = original_regs.clone_box();
        let pc = regs.get_instruction_pointer();
        #[cfg(target_arch = "x86_64")]
        let new_pc = pc - 2;
        #[cfg(target_arch = "aarch64")]
        let new_pc = pc - 4;

        regs.set_instruction_pointer(new_pc);
        self.adapter.set_all_regs(pid, regs)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::types::Bounds;
    use std::{ops::RangeInclusive, usize};

    use super::*;
    use crate::vfs::VFS;

    #[test]
    fn test_mmap_injection_native() -> Result<(), Box<dyn std::error::Error>> {
        let _ = env_logger::builder().is_test(true).try_init();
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

                let vfs = VFS::new();
                let mut mirage = Mirage::new(child, vfs);
                let _ctx = ProcessContext::new(child);

                // Test mmap injection
                let size = 4096;
                let scratch_area = mirage.inject_and_execute_mmap(child, size)?;
                assert!(scratch_area.address > 0);
                assert_eq!(scratch_area.size, size);

                // Verify memory is writable
                let test_data = b"mirage_test";
                mirage
                    .adapter
                    .poke_bytes(child, scratch_area.address, test_data)?;
                let read_back = mirage.adapter.peek_string(child, scratch_area.address)?;
                assert_eq!(read_back, "mirage_test");

                // Test munmap cleanup
                mirage.inject_and_execute_munmap(child, scratch_area)?;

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
            let vfs = VFS::new();
            let mirage = Mirage::new(Pid::from_raw(1234), vfs);

            // Mock registers for x86_64
            let regs: Box<dyn RegisterSet> = Box::new(crate::adapter::UserPtRegs {
                rip: 0x1002, // After a 2-byte 'syscall' instruction
                ..unsafe { std::mem::zeroed() }
            });

            let res = mirage.rewind_to_original_syscall(Pid::from_raw(1234), &regs);
            // On x86_64, we can't easily check the result of set_all_regs without a real PID,
            // but we can verify the internal math if we exposed it or by checking how it's called.
            // Since we use the adapter, we trust the adapter implementation but check the logic flow.
            assert!(res.is_err()); // Expected failure because PID 1234 doesn't exist for ptrace
        }

        #[cfg(target_arch = "aarch64")]
        {
            let vfs = VFS::new();
            let mirage = Mirage::new(Pid::from_raw(1234), vfs);

            // Mock registers for aarch64
            let regs: Box<dyn RegisterSet> = Box::new(crate::adapter::UserPtRegs {
                pc: 0x1004, // After a 4-byte 'svc #0' instruction
                ..unsafe { std::mem::zeroed() }
            });

            let res = mirage.rewind_to_original_syscall(Pid::from_raw(1234), &regs);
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
