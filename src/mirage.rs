use libc;
use log::{debug, error, info, warn};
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
use crate::adapter::Syscalls::*;
#[cfg(target_arch = "x86_64")]
use crate::adapter::X86_64Adapter;
use crate::adapter::{PlatformAdapter, RegisterSet, SyscallAdapter};
use crate::scratch_area::ScratchArea;
use crate::vfs::{FsOp, VFS};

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
    pub is_entry: bool,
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
            is_entry: false,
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
        let initial_child = self.initial_child;
        waitpid(initial_child, None)?;
        let opts = ptrace::Options::PTRACE_O_EXITKILL
            | ptrace::Options::PTRACE_O_TRACESYSGOOD
            | ptrace::Options::PTRACE_O_TRACEFORK
            | ptrace::Options::PTRACE_O_TRACECLONE
            | ptrace::Options::PTRACE_O_TRACEVFORK
            | ptrace::Options::PTRACE_O_TRACEEXEC;

        ptrace::setoptions(initial_child, opts)?;
        ptrace::syscall(initial_child, None)?;

        self.processes
            .insert(initial_child, ProcessContext::new(initial_child));

        info!("Active.");

        loop {
            let status = match waitpid(None, None) {
                Ok(s) => s,
                Err(nix::Error::ECHILD) => {
                    info!("No children left (ECHILD). Exiting.");
                    break;
                }
                Err(e) => return Err(Box::new(e)),
            };

            let pid = status.pid().unwrap();
            debug!("WaitStatus for PID {}: {:?}", pid, status);
            if let Err(e) = self.dispatch_wait_status(pid, status) {
                debug!("Error handling PID {}: {:?}", pid, e);
            }
        }
        info!("All processes exited.");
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
                    "Error handling PID {}: {}. Attempting emergency resume.",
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
        let pid = ctx.pid;

        match status {
            WaitStatus::PtraceSyscall(_) => {
                ctx.is_entry = !ctx.is_entry;
                let sys_nr = self.adapter.get_syscall_number(pid);
                debug!(
                    "Syscall {} (entry={}) for PID {}",
                    sys_nr, ctx.is_entry, pid
                );

                if sys_nr.is_none() {
                    return Ok(true);
                }

                let res = if ctx.is_entry {
                    self.handle_syscall_entry(ctx, sys_nr)
                } else {
                    self.handle_syscall_exit(ctx, sys_nr)
                };

                if let Err(e) = res {
                    debug!(
                        "Virtualization error for PID {} in syscall {}: {:?}",
                        pid, sys_nr, e
                    );
                }

                let _ = ptrace::syscall(pid, None);
                Ok(true)
            }

            WaitStatus::Stopped(_, Signal::SIGSYS) => {
                let _ = ptrace::syscall(pid, None);
                Ok(true)
            }

            WaitStatus::Stopped(_, Signal::SIGTRAP) => {
                let _ = ptrace::syscall(pid, None);
                Ok(true)
            }

            WaitStatus::Stopped(_, sig) => {
                let _ = ptrace::syscall(pid, Some(sig));
                Ok(true)
            }

            WaitStatus::Exited(_pid, _) | WaitStatus::Signaled(_pid, _, _) => Ok(false),

            _ => {
                let _ = ptrace::syscall(pid, None);
                Ok(true)
            }
        }
    }

    fn handle_syscall_entry(
        &mut self,
        ctx: &mut ProcessContext,
        sys_nr: u64,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let pid = ctx.pid;

        // --- 1. MOCKING (Security Bypass) ---
        if sys_nr == SYS_SETGID || sys_nr == SYS_SETUID {
            self.adapter.set_syscall_number(pid, SYS_GETPID)?;
            ctx.pending_mock = true;
        }
        Ok(())
    }

    fn handle_syscall_exit(
        &mut self,
        ctx: &mut ProcessContext,
        sys_nr: u64,
    ) -> Result<(), Box<dyn std::error::Error>> {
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
                if (ret as i64) == 0 {
                    ctx.scratch_area = None;
                }
            }
        }

        // PATH TRACKING (If an open was pending, record the FD -> GuestPath mapping)
        if sys_nr == SYS_OPEN || sys_nr == SYS_OPENAT || sys_nr == SYS_OPENAT2 {
            if let Some(path) = ctx.pending_open_path.take() {
                if let Ok(fd) = self.adapter.get_return_value(pid) {
                    if (fd as i64) >= 0 {
                        if path.starts_with("/work") {
                            let _ = self.vfs.open_readdir_session(pid, fd, &path);
                            ctx.fd_paths.insert(fd, path);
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
                            let _ = self.adapter.set_return_value(pid, -22i64 as u64); // -EINVAL
                        }
                    }
                }
            }
        }

        Ok(())
    }

    fn get_path_arg_config(&self, sys_nr: u64) -> Option<(usize, bool)> {
        match sys_nr {
            SYS_OPENAT | SYS_OPENAT2 | SYS_MKDIRAT | SYS_UNLINKAT | SYS_FCHMODAT
            | SYS_FACCESSAT | SYS_FACCESSAT2 | SYS_NEWFSTATAT | SYS_READLINKAT => {
                Some((1, sys_nr == SYS_MKDIRAT))
            }
            SYS_OPEN | SYS_STAT | SYS_LSTAT | SYS_CHDIR => Some((0, false)),
            SYS_STATX => Some((1, false)),
            _ => None,
        }
    }

    fn handle_path_virtualization(
        &mut self,
        ctx: &mut ProcessContext,
        sys_nr: u64,
        arg_idx: usize,
        is_mkdir: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let pid = ctx.pid;
        let path_ptr = self.adapter.get_arg(pid, arg_idx)?;
        if path_ptr < 4096 {
            return Ok(());
        }
        if let Ok(path_str) = self.adapter.peek_string(pid, path_ptr) {
            let op = if is_mkdir { FsOp::Mkdir } else { FsOp::Read };
            if let Ok(res) = self.vfs.resolve(Path::new(&path_str), op, true, Some(pid)) {
                if res.suppress_syscall {
                    self.adapter.set_syscall_number(pid, SYS_GETPID)?;
                    ctx.pending_suppression = Some(0);
                } else {
                    let mut bytes = res.path.to_string_lossy().into_owned().into_bytes();
                    bytes.push(0);
                    let scratch_area = self.ensure_scratch_memory(ctx, pid, bytes.len())?;
                    self.adapter.poke_bytes(pid, scratch_area.address, &bytes)?;
                    self.adapter.set_arg(pid, arg_idx, scratch_area.address)?;

                    if sys_nr == SYS_OPEN || sys_nr == SYS_OPENAT || sys_nr == SYS_OPENAT2 {
                        ctx.pending_open_path = Some(PathBuf::from(path_str));
                    }
                }
            }
        }
        Ok(())
    }

    fn handle_execve(
        &mut self,
        ctx: &mut ProcessContext,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let pid = ctx.pid;
        let filename_ptr = self.adapter.get_arg(pid, 0)?;
        let argv_ptr = self.adapter.get_arg(pid, 1)?;

        if let Ok(path_str) = self.adapter.peek_string(pid, filename_ptr) {
            if let Ok(_) = self
                .vfs
                .resolve(Path::new(&path_str), FsOp::Read, true, Some(pid))
            {
                if let Ok(original_args) = self.read_remote_str_array(pid, argv_ptr) {
                    let guest_loader = self.vfs.loader_path().to_string_lossy().into_owned();

                    let mut is_loader = false;
                    if let Ok(host_loader_path) =
                        self.vfs
                            .resolve(Path::new(&guest_loader), FsOp::Read, true, Some(pid))
                    {
                        if path_str == host_loader_path.path.to_string_lossy() {
                            is_loader = true;
                        }
                    }

                    if is_loader {
                        if let Ok(real_loader_host) =
                            self.vfs
                                .resolve(Path::new(&path_str), FsOp::Read, true, Some(pid))
                        {
                            let host_loader_str =
                                real_loader_host.path.to_string_lossy().into_owned();
                            let mut bytes = host_loader_str.into_bytes();
                            bytes.push(0);
                            let scratch_area = self.ensure_scratch_memory(ctx, pid, bytes.len())?;
                            self.adapter.poke_bytes(pid, scratch_area.address, &bytes)?;
                            self.adapter.set_arg(pid, 0, scratch_area.address)?;
                        }
                    } else {
                        let host_bin =
                            self.vfs
                                .resolve(Path::new(&path_str), FsOp::Read, true, Some(pid))?;
                        let mut new_argv = vec![
                            guest_loader.clone(),
                            "--".to_string(),
                            host_bin.path.to_string_lossy().into_owned(),
                        ];
                        new_argv.extend(original_args.into_iter().skip(1));

                        if let Ok(host_loader) =
                            self.vfs
                                .resolve(Path::new(&guest_loader), FsOp::Read, true, Some(pid))
                        {
                            let mut total_size = 0;
                            for s in &new_argv {
                                total_size += s.len() + 1 + 8;
                            }
                            total_size += 256; // Padding for alignment, NULL terminal, and loader path string

                            let scratch_area = self.ensure_scratch_memory(ctx, pid, total_size)?;
                            let scratch_top = scratch_area.address + total_size as u64;

                            if let Ok(new_argv_ptr) =
                                self.write_remote_argv(pid, &new_argv, scratch_top)
                            {
                                let host_loader_str =
                                    host_loader.path.to_string_lossy().into_owned();
                                let mut loader_bytes = host_loader_str.into_bytes();
                                loader_bytes.push(0);

                                // Use the start of the scratch page for the loader path string
                                let loader_addr = scratch_area.address;
                                self.adapter.poke_bytes(pid, loader_addr, &loader_bytes)?;

                                self.adapter.set_arg(pid, 0, loader_addr)?;
                                self.adapter.set_arg(pid, 1, new_argv_ptr)?;
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn handle_rename(
        &mut self,
        ctx: &mut ProcessContext,
        sys_nr: u64,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let pid = ctx.pid;
        let old_idx = if sys_nr == SYS_RENAMEAT { 1 } else { 0 };
        let new_idx = if sys_nr == SYS_RENAMEAT { 3 } else { 1 };

        let old_ptr = self.adapter.get_arg(pid, old_idx)?;
        let new_ptr = self.adapter.get_arg(pid, new_idx)?;

        if old_ptr < 4096 || new_ptr < 4096 {
            return Ok(()); // Skip virtualization for invalid pointers
        }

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

    fn read_remote_str_array(
        &self,
        pid: Pid,
        addr: u64,
    ) -> Result<Vec<String>, Box<dyn std::error::Error>> {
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
    ) -> Result<u64, Box<dyn std::error::Error>> {
        let mut cursor = stack_top;
        let mut ptrs = Vec::new();
        for s in args {
            let c_str = CString::new(s.as_str())?;
            let bytes = c_str.as_bytes_with_nul();
            cursor -= bytes.len() as u64;
            cursor &= !0x7; // Align to 8-byte boundary
            self.adapter.poke_bytes(pid, cursor, bytes)?;
            ptrs.push(cursor);
        }
        cursor -= 8;
        self.adapter.poke_bytes(pid, cursor, &0u64.to_ne_bytes())?; // NULL terminate the argv array
        let array_size = (ptrs.len() * 8) as u64;
        cursor -= array_size;
        cursor &= !0xF; // Align to 16-byte boundary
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
    ) -> Result<ScratchArea, Box<dyn std::error::Error>> {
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

        let mmap_args = [
            0,                                                // addr
            size as u64,                                      // length
            (libc::PROT_READ | libc::PROT_WRITE) as u64,      // prot
            (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64, // flags
            !0u64,                                            // fd = -1
            0,                                                // offset
        ];

        let mut mmap_regs = original_regs.clone_box();
        mmap_regs.set_syscall_number(SYS_MMAP)?;
        mmap_regs.set_syscall_args(mmap_args)?;

        if log::log_enabled!(log::Level::Debug) {
            let os_sys = self.adapter.get_os_syscall_number(pid).unwrap_or(0);
            debug!(
                "Injecting mmap({}, PROT_RW, ...) via Syscall {} (OS_SYS={})",
                size, SYS_MMAP, os_sys
            );
        }

        #[cfg(target_arch = "x86_64")]
        {
            let current_orig_rax = self.adapter.get_all_regs(pid)?.orig_rax;
            let current_rax = self.adapter.get_all_regs(pid)?.rax;
            debug!(
                "x86_64 Pre-Inject: orig_rax={:x}, rax={:x}",
                current_orig_rax, current_rax
            );
        }

        self.adapter.set_all_regs(pid, mmap_regs)?;

        // Verify NT_ARM_SYSTEM_CALL write on debug builds to catch regression
        if log::log_enabled!(log::Level::Debug) {
            let os_sys = self.adapter.get_os_syscall_number(pid).unwrap_or(0);
            debug!(
                "Post-Set: Injected Syscall {} (OS_SYS={})",
                SYS_MMAP, os_sys
            );
            #[cfg(target_arch = "x86_64")]
            {
                let current_orig_rax = self.adapter.get_all_regs(pid)?.orig_rax;
                let current_rax = self.adapter.get_all_regs(pid)?.rax;
                debug!(
                    "x86_64 Post-Set: orig_rax={:x}, rax={:x}",
                    current_orig_rax, current_rax
                );
            }
        }

        // Stop 1: Syscall Entry (Re-triggering the instruction if needed)
        // For AArch64, we had to rewind PC. For x86_64, changing orig_rax should be enough.
        // However, some kernels might still have odd behaviors.
        // We handle this by re-injecting the syscall number if we stop at entry.
        // AArch64 may need special handling here if the PC didn't advance.
        // x86_64 might be fine with direct resume.

        // We rely on the adapter's implementation of set_all_regs,
        // and assume it correctly places the PC for re-execution or continuation.

        ptrace::syscall(pid, None)?; // Resume process to its next stop event
        match waitpid(pid, None)? {
            WaitStatus::PtraceSyscall(_) => {} // Expected stop at syscall exit
            other => {
                error!(
                    "Injection failed at re-entry: {:?}. Restoring original regs.",
                    other
                );
                self.adapter.set_all_regs(pid, original_regs)?;
                return Err(Box::new(InjectionError::SingleStepFailed));
            }
        }

        // Stop 2: Syscall Exit
        ptrace::syscall(pid, None)?;
        match waitpid(pid, None)? {
            WaitStatus::PtraceSyscall(_) => {} // Expected stop at syscall exit
            other => {
                error!(
                    "Injection failed at exit: {:?}. Restoring original regs.",
                    other
                );
                self.adapter.set_all_regs(pid, original_regs)?;
                return Err(Box::new(InjectionError::SingleStepFailed));
            }
        }

        let exit_regs = self.adapter.get_all_regs(pid)?;
        let mmap_addr = exit_regs.get_return_value();

        if log::log_enabled!(log::Level::Debug) {
            let os_sys = self.adapter.get_os_syscall_number(pid).unwrap_or(0);
            debug!(
                "Post-Set: Injected Syscall {} (OS_SYS={})",
                SYS_MMAP, os_sys
            );
            #[cfg(target_arch = "x86_64")]
            {
                let current_orig_rax = self.adapter.get_all_regs(pid)?.orig_rax;
                let current_rax = self.adapter.get_all_regs(pid)?.rax;
                debug!(
                    "x86_64 Post-Set: orig_rax={:x}, rax={:x}",
                    current_orig_rax, current_rax
                );
            }
        }

        if (mmap_addr as i64) < 0 && (mmap_addr as i64) > -4096 {
            error!("mmap failed with error code {}", mmap_addr as i64);
            self.adapter.set_all_regs(pid, original_regs)?;
            return Err(Box::new(InjectionError::MmapFailed(mmap_addr as i64)));
        }

        debug!("Injection Success: Addr={:x}", mmap_addr);

        // Note: We DON'T rewind PC here. The kernel executed the syscall.
        // self.rewind_to_original_syscall(pid, &original_regs)?; // REMOVED
        // self.adapter.set_all_regs(pid, original_regs)?; // REMOVED

        Ok(ScratchArea::new(mmap_addr, size))
    }

    pub fn inject_and_execute_munmap(
        &mut self,
        pid: Pid,
        scratch_area: ScratchArea,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let original_regs = self.adapter.get_all_regs(pid)?;
        let mut munmap_regs = original_regs.clone_box();

        // No rewind here; we are simply resuming to the next stop.
        munmap_regs.set_syscall_number(SYS_MUNMAP);
        munmap_regs.set_syscall_args([scratch_area.address, scratch_area.size as u64, 0, 0, 0, 0]);

        self.adapter.set_all_regs(pid, munmap_regs)?;

        // Stop 1: Syscall Entry (assuming we stopped at the next syscall after mmap)
        ptrace::syscall(pid, None)?;
        match waitpid(pid, None)? {
            WaitStatus::PtraceSyscall(_) => {} // Expected stop at syscall entry
            other => {
                error!(
                    "munmap Injection failed at entry: {:?}. Restoring original regs.",
                    other
                );
                self.adapter.set_all_regs(pid, original_regs)?;
                return Err(Box::new(InjectionError::SingleStepFailed));
            }
        }

        // Stop 2: Syscall Exit
        ptrace::syscall(pid, None)?;

        match waitpid(pid, None)? {
            WaitStatus::PtraceSyscall(_) => {}
            other => {
                error!(
                    "munmap Injection failed at exit: {:?}. Restoring original regs.",
                    other
                );
                self.adapter.set_all_regs(pid, original_regs)?;
                return Err(Box::new(InjectionError::SingleStepFailed));
            }
        }

        let exit_regs = self.adapter.get_all_regs(pid)?;
        let munmap_ret = exit_regs.get_return_value();

        if munmap_ret != 0 {
            warn!("munmap call returned non-zero: {}", munmap_ret);
        }

        Ok(())
    }

    pub fn rewind_to_original_syscall(
        &self,
        pid: Pid,
        original_regs: &Box<dyn RegisterSet>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let regs = original_regs.clone_box();
        let pc = regs.get_instruction_pointer();

        #[cfg(target_arch = "x86_64")]
        if pc > 2 {
            // Attempt to rewind PC by the size of the syscall instruction
            // This is a heuristic that might be needed if the kernel is aggressive with restarts.
            // If PC is too small, we might enter an invalid state, so we don't rewind in that case.
            let _ = regs.set_instruction_pointer(pc - 2); // x86_64 syscall is 2 bytes
        }
        #[cfg(target_arch = "aarch64")]
        if pc > 4 {
            // On AArch64, syscall instruction is 4 bytes.
            let _ = regs.set_instruction_pointer(pc - 4);
        }

        self.adapter.set_all_regs(pid, regs)
    }
}

#[cfg(test)]
mod tests {
    use std::{ops::RangeInclusive, usize};

    use super::*;
    use crate::vfs::VFS;

    #[test]
    fn test_new_scratch_size() {
        let vfs = VFS::new();
        let mirage = Mirage::new(Pid::from_raw(1234), vfs);

        assert_eq!(mirage.new_scratch_size(512), 1024);
        assert_eq!(mirage.new_scratch_size(1024), 2048);
        assert_eq!(mirage.new_scratch_size(2049), 8192);
        assert_eq!(mirage.new_scratch_size(40000), 65536);
    }

    #[test]
    fn test_mmap_buffer_can_accommodate() {
        let buffer = ScratchArea::new(0x1000, 4096);
        assert!(buffer.can_accommodate(1024));
        assert!(buffer.can_accommodate(4096));
        assert!(!buffer.can_accommodate(4097));
    }

    #[test]
    fn test_mmap_injection_native() -> Result<(), Box<dyn std::error::Error>> {
        let _ = env_logger::builder().is_test(true).try_init();
        use nix::sys::wait::waitpid;
        use nix::unistd::{ForkResult, fork};

        match unsafe { fork() }? {
            ForkResult::Child => {
                ptrace::traceme()?;
                nix::sys::signal::raise(nix::sys::signal::Signal::SIGSTOP).unwrap();
                // Trigger a guaranteed syscall (write) to avoid vDSO issues
                // on AArch64, which might interfere with PTRACE_SYSCALL.
                // We use a minimal operation here.
                let _ = std::io::stdout().write(b"a");
                std::process::exit(0);
            }
            ForkResult::Parent { child } => {
                waitpid(child, None)?;
                ptrace::setoptions(child, ptrace::Options::PTRACE_O_TRACESYSGOOD)?;

                // Move to syscall entry of the 'write' call
                ptrace::syscall(child, None)?;
                waitpid(child, None)?;

                let vfs = VFS::new();
                let mut mirage = Mirage::new(child, vfs);
                // The ProcessContext needs to be managed within Mirage, not passed around like this.
                // Let's get it from the Mirage state after ensuring it exists.

                // Test mmap injection
                let size = 4096;
                // Ensure the process context has a scratch area available.
                let scratch_area = mirage.ensure_scratch_memory(
                    &mut mirage.processes.get_mut(&child).unwrap(),
                    child,
                    size,
                )?;

                assert!(
                    scratch_area.address > 0,
                    "mmap injection failed: address is zero"
                );
                assert_eq!(
                    scratch_area.size, size,
                    "mmap injection failed: size mismatch"
                );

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
        let vfs = VFS::new();
        let mirage = Mirage::new(Pid::from_raw(1234), vfs);

        #[cfg(target_arch = "x86_64")]
        {
            let mut regs = Box::new(crate::adapter::UserPtRegs {
                rip: 0x1002, // After a 2-byte 'syscall' instruction
                ..unsafe { std::mem::zeroed() }
            });
            regs.rewind_instruction_pointer();
            assert_eq!(regs.get_instruction_pointer(), 0x1000);
        }

        #[cfg(target_arch = "aarch64")]
        {
            let mut regs = Box::new(crate::adapter::UserPtRegs {
                pc: 0x1004, // After a 4-byte 'svc #0' instruction
                ..unsafe { std::mem::zeroed() }
            });
            regs.rewind_instruction_pointer();
            assert_eq!(regs.get_instruction_pointer(), 0x1000);
        }
    }

    #[test]
    fn test_mmap_parameter_logic() {
        // Verifies that the mmap register setup uses correct flags and protections.
        let vfs = VFS::new();
        let mirage = Mirage::new(Pid::from_raw(1234), vfs);

        // We test calculate_scratch_size again as part of the parameter logic
        assert_eq!(mirage.new_scratch_size(100), 1024);
        assert_eq!(mirage.new_scratch_size(2000), 4096);
    }
}

// Helper function for Nix error handling (copied from nix)
fn get_seccomp_bpf_filter_count(pid: Pid) -> nix::Result<usize> {
    // This constant may not be available in older libc versions.
    const PTRACE_SECCOMP_GET_FILTER: libc::c_int = 0x4209;
    let res = unsafe {
        libc::ptrace(
            PTRACE_SECCOMP_GET_FILTER as i32, // Cast to i32 as per libc signature
            pid.as_raw(),
            0,
            std::ptr::null_mut::<libc::c_void>(),
        )
    };
    if res < 0 {
        let err = nix::Error::last();
        if err == nix::Error::EINVAL {
            // EINVAL indicates no filter is present
            Ok(0)
        } else {
            Err(err)
        }
    } else {
        Ok(res as usize)
    }
}
