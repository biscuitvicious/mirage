use nix::sys::ptrace;
use nix::sys::signal::Signal;
use nix::sys::wait::{waitpid, WaitStatus};
use nix::unistd::Pid;
use std::collections::HashMap;
use std::ffi::CString;
use std::path::{Path, PathBuf};
use log::{info, debug};

use crate::adapter::{SyscallAdapter, PlatformAdapter};
#[cfg(target_arch = "x86_64")]
use crate::adapter::X86_64Adapter;
#[cfg(target_arch = "aarch64")]
use crate::adapter::Aarch64Adapter;
use crate::adapter::syscalls::*;
use crate::vfs::{VFS, FsOp};

// ==========================================
// 2. State & Context Management
// ==========================================

pub struct ProcessContext {
    pub pid: Pid,
    pub is_entry: bool,
    pub sp_backup: Option<u64>,
    pub pending_mock: bool,
    pub getcwd_state: Option<(u64, u64)>,
    pub pending_suppression: Option<i64>,
    pub fd_paths: HashMap<u64, PathBuf>,
    pub pending_open_path: Option<PathBuf>,
    pub getdents_state: Option<(u64, u64, u64)>,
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
        }
    }
}

pub struct Mirage {
    pub manager: VFS,
    pub adapter: PlatformAdapter,
    pub processes: HashMap<Pid, ProcessContext>,
    pub initial_child: Pid,
}

impl Mirage {
    pub fn new(initial_child: Pid, manager: VFS) -> Self {
        #[cfg(target_arch = "x86_64")]
        let adapter = X86_64Adapter;
        #[cfg(target_arch = "aarch64")]
        let adapter = Aarch64Adapter;

        Self {
            manager,
            adapter,
            processes: HashMap::new(),
            initial_child,
        }
    }

    pub fn run(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let initial_child = self.initial_child;
        waitpid(initial_child, None)?;
        let opts = ptrace::Options::PTRACE_O_EXITKILL |
                   ptrace::Options::PTRACE_O_TRACESYSGOOD |
                   ptrace::Options::PTRACE_O_TRACEFORK |
                   ptrace::Options::PTRACE_O_TRACECLONE |
                   ptrace::Options::PTRACE_O_TRACEVFORK |
                   ptrace::Options::PTRACE_O_TRACEEXEC;
        
        ptrace::setoptions(initial_child, opts)?;
        ptrace::syscall(initial_child, None)?;
        
        self.processes.insert(initial_child, ProcessContext::new(initial_child));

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

    fn dispatch_wait_status(&mut self, pid: Pid, status: WaitStatus) -> Result<(), Box<dyn std::error::Error>> {
        let mut ctx = self.processes.remove(&pid).unwrap_or_else(|| ProcessContext::new(pid));
        let res = self.handle_wait_status(&mut ctx, status);
        
        match res {
            Ok(keep) => {
                if keep { self.processes.insert(pid, ctx); }
            }
            Err(e) => {
                debug!("[Mirage] Error handling PID {}: {}. Attempting emergency resume.", pid, e);
                // Emergency resume to prevent hanging the child
                let _ = ptrace::syscall(pid, None);
            }
        }
        Ok(())
    }

    fn handle_wait_status(&mut self, ctx: &mut ProcessContext, status: WaitStatus) -> Result<bool, Box<dyn std::error::Error>> {
        let pid = ctx.pid;

        match status {
            WaitStatus::PtraceSyscall(_) => {
                ctx.is_entry = !ctx.is_entry;
                let sys_nr = self.adapter.get_syscall_number(pid).unwrap_or(0);
                debug!("[Mirage] Syscall {} (entry={}) for PID {}", sys_nr, ctx.is_entry, pid);

                let res = if ctx.is_entry {
                    self.handle_syscall_entry(ctx, sys_nr)
                } else {
                    self.handle_syscall_exit(ctx, sys_nr)
                };

                if let Err(e) = res {
                    debug!("[Mirage] Virtualization error for PID {} in syscall {}: {:?}", pid, sys_nr, e);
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

            WaitStatus::Exited(_pid, _) | WaitStatus::Signaled(_pid, _, _) => {
                Ok(false)
            }

            _ => {
                let _ = ptrace::syscall(pid, None);
                Ok(true)
            }
        }
    }

    fn handle_syscall_entry(&mut self, ctx: &mut ProcessContext, sys_nr: u64) -> Result<(), Box<dyn std::error::Error>> {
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
        else if let Some((arg_idx, is_mkdir)) = self.get_path_arg_config(sys_nr) {
            self.handle_path_virtualization(ctx, sys_nr, arg_idx, is_mkdir)?;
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
                    self.manager.close_readdir_session(pid, fd);
                }
            }
        }

        Ok(())
    }

    fn handle_syscall_exit(&mut self, ctx: &mut ProcessContext, sys_nr: u64) -> Result<(), Box<dyn std::error::Error>> {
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

        // PATH TRACKING (If an open was pending, record the FD -> GuestPath mapping)
        if sys_nr == SYS_OPEN || sys_nr == SYS_OPENAT || sys_nr == SYS_OPENAT2 {
            if let Some(path) = ctx.pending_open_path.take() {
                if let Ok(fd) = self.adapter.get_return_value(pid) {
                    if (fd as i64) >= 0 {
                        if path.starts_with("/work") {
                            let _ = self.manager.open_readdir_session(pid, fd, &path);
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
                            if let Some(guest_path) = self.manager.mask_path(Path::new(&host_path)) {
                                let mut bytes: Vec<u8> = guest_path.to_string_lossy().into_owned().into_bytes();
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
                    match self.manager.read_readdir_session(pid, fd, count) {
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
            SYS_OPENAT | SYS_OPENAT2 | SYS_MKDIRAT | SYS_UNLINKAT | SYS_FCHMODAT | 
            SYS_FACCESSAT | SYS_FACCESSAT2 | SYS_NEWFSTATAT | SYS_READLINKAT => Some((1, sys_nr == SYS_MKDIRAT)),
            SYS_OPEN | SYS_STAT | SYS_LSTAT | SYS_CHDIR => Some((0, false)),
            SYS_STATX => Some((STATX_PATH_ARG_IDX, false)),
            _ => None
        }
    }

    fn handle_path_virtualization(&mut self, ctx: &mut ProcessContext, sys_nr: u64, arg_idx: usize, is_mkdir: bool) -> Result<(), Box<dyn std::error::Error>> {
        let pid = ctx.pid;
        let path_ptr = self.adapter.get_arg(pid, arg_idx)?;
        if let Ok(path_str) = self.adapter.peek_string(pid, path_ptr) {
            let op = if is_mkdir { FsOp::Mkdir } else { FsOp::Read };
            if let Ok(res) = self.manager.resolve(Path::new(&path_str), op, true, Some(pid)) {
                if res.suppress_syscall {
                    self.adapter.set_syscall_number(pid, SYS_GETPID)?;
                    ctx.pending_suppression = Some(0);
                } else {
                    let mut bytes = res.path.to_string_lossy().into_owned().into_bytes();
                    bytes.push(0);
                    if let Ok(sp) = self.adapter.get_stack_ptr(pid) {
                        let new_addr = sp - 1024;
                        ctx.sp_backup = Some(sp);
                        self.adapter.set_sp(pid, new_addr)?;
                        self.adapter.poke_bytes(pid, new_addr, &bytes)?;
                        self.adapter.set_arg(pid, arg_idx, new_addr)?;
                        
                        if sys_nr == SYS_OPEN || sys_nr == SYS_OPENAT || sys_nr == SYS_OPENAT2 {
                             ctx.pending_open_path = Some(PathBuf::from(path_str));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn handle_execve(&mut self, ctx: &mut ProcessContext) -> Result<(), Box<dyn std::error::Error>> {
        let pid = ctx.pid;
        let filename_ptr = self.adapter.get_arg(pid, 0)?;
        let argv_ptr = self.adapter.get_arg(pid, 1)?;
        
        if let Ok(path_str) = self.adapter.peek_string(pid, filename_ptr) {
            if let Ok(_) = self.manager.resolve(Path::new(&path_str), FsOp::Read, true, Some(pid)) {
                if let Ok(original_args) = self.read_remote_str_array(pid, argv_ptr) {
                    if let Ok(sp) = self.adapter.get_stack_ptr(pid) {
                        let stack_top = sp - 4096; 
                        let guest_loader = self.manager.loader_path().to_string_lossy().into_owned();
                        
                        let mut is_loader = false;
                        if let Ok(host_loader_path) = self.manager.resolve(Path::new(&guest_loader), FsOp::Read, true, Some(pid)) {
                            if path_str == host_loader_path.path.to_string_lossy() {
                                is_loader = true;
                            }
                        }

                        if is_loader {
                            if let Ok(real_loader_host) = self.manager.resolve(Path::new(&path_str), FsOp::Read, true, Some(pid)) {
                                let host_loader_str = real_loader_host.path.to_string_lossy().into_owned();
                                if let Ok(host_loader_ptr) = self.write_remote_argv(pid, &[host_loader_str], stack_top) {
                                     if let Ok(ptr) = self.adapter.get_arg_from_mem(pid, host_loader_ptr) { 
                                         self.adapter.set_arg(pid, 0, ptr)?;
                                     }
                                }
                            }
                        } else {
                            let host_bin = self.manager.resolve(Path::new(&path_str), FsOp::Read, true, Some(pid))?;
                            let mut new_argv = vec![guest_loader.clone(), "--".to_string(), host_bin.path.to_string_lossy().into_owned()];
                            new_argv.extend(original_args.into_iter().skip(1));
                            
                            if let Ok(host_loader) = self.manager.resolve(Path::new(&guest_loader), FsOp::Read, true, Some(pid)) {
                                if let Ok(new_argv_ptr) = self.write_remote_argv(pid, &new_argv, stack_top) {
                                    let host_loader_str = host_loader.path.to_string_lossy().into_owned();
                                    let c_loader = CString::new(host_loader_str)?;
                                    let loader_bytes = c_loader.as_bytes_with_nul();
                                    let loader_addr = new_argv_ptr - 256; 
                                    self.adapter.poke_bytes(pid, loader_addr, loader_bytes)?;
                                    self.adapter.set_arg(pid, 0, loader_addr)?;
                                    self.adapter.set_arg(pid, 1, new_argv_ptr)?;
                                    ctx.sp_backup = Some(sp);
                                    let _ = self.adapter.set_sp(pid, new_argv_ptr - 512);
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn handle_rename(&mut self, ctx: &mut ProcessContext, sys_nr: u64) -> Result<(), Box<dyn std::error::Error>> {
        let pid = ctx.pid;
        let old_idx = if sys_nr == SYS_RENAMEAT { 1 } else { 0 };
        let new_idx = if sys_nr == SYS_RENAMEAT { 3 } else { 1 };
        
        let old_ptr = self.adapter.get_arg(pid, old_idx)?;
        let new_ptr = self.adapter.get_arg(pid, new_idx)?;
        
        if let (Ok(old_path), Ok(new_path)) = (self.adapter.peek_string(pid, old_ptr), self.adapter.peek_string(pid, new_ptr)) {
            if let Ok(()) = self.manager.rename(Path::new(&old_path), Path::new(&new_path)) {
                self.adapter.set_syscall_number(pid, SYS_GETPID)?;
                ctx.pending_suppression = Some(0);
            }
        }
        Ok(())
    }

    fn read_remote_str_array(&self, pid: Pid, addr: u64) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let mut result = Vec::new();
        let mut curr_ptr_addr = addr;
        loop {
            let ptr_val = self.adapter.get_arg_from_mem(pid, curr_ptr_addr)?;
            if ptr_val == 0 { break; }
            let s = self.adapter.peek_string(pid, ptr_val)?;
            result.push(s);
            curr_ptr_addr += 8;
        }
        Ok(result)
    }

    fn write_remote_argv(&self, pid: Pid, args: &[String], stack_top: u64) -> Result<u64, Box<dyn std::error::Error>> {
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
            self.adapter.poke_bytes(pid, array_start + (i as u64 * 8), &ptr.to_ne_bytes())?;
        }
        Ok(array_start)
    }
}
