use nix::sys::ptrace;
use nix::unistd::Pid;
use std::mem;

// ==========================================
// 1. Architecture Adapters & Constants
// ==========================================

#[cfg(target_arch = "x86_64")]
pub mod syscalls {
    pub const SYS_GETCWD: u64 = 79;
    pub const SYS_MKDIRAT: u64 = 258;
    pub const SYS_UNLINKAT: u64 = 263;
    pub const SYS_FCHMODAT: u64 = 268;
    pub const SYS_FACCESSAT: u64 = 21;
    pub const SYS_FACCESSAT2: u64 = 439;
    pub const SYS_NEWFSTATAT: u64 = 262;
    pub const SYS_STAT: u64 = 4;
    pub const SYS_LSTAT: u64 = 6;
    pub const SYS_READLINKAT: u64 = 267;
    pub const SYS_STATX: u64 = 332;
    pub const SYS_OPENAT: u64 = 257;
    pub const SYS_OPEN: u64 = 2; // Legacy open for x86_64
    pub const SYS_OPENAT2: u64 = 437;
    pub const SYS_EXECVE: u64 = 59;
    pub const SYS_CHDIR: u64 = 80;
    pub const SYS_SETUID: u64 = 105;
    pub const SYS_SETGID: u64 = 106;
    pub const SYS_GETPID: u64 = 39;
    pub const SYS_RENAME: u64 = 82;
    pub const SYS_RENAMEAT: u64 = 264;
    pub const SYS_GETDENTS64: u64 = 217;
    pub const SYS_CLOSE: u64 = 3;
    pub const STATX_PATH_ARG_IDX: usize = 1;
}

#[cfg(target_arch = "aarch64")]
pub mod syscalls {
    pub const SYS_GETCWD: u64 = 17;
    pub const SYS_MKDIRAT: u64 = 34;
    pub const SYS_UNLINKAT: u64 = 35;
    pub const SYS_FCHMODAT: u64 = 53;
    pub const SYS_FACCESSAT: u64 = 48;
    pub const SYS_FACCESSAT2: u64 = 439;
    pub const SYS_NEWFSTATAT: u64 = 79;
    pub const SYS_STAT: u64 = 0xFFFD;
    pub const SYS_LSTAT: u64 = 0xFFFE;
    pub const SYS_READLINKAT: u64 = 78;
    pub const SYS_STATX: u64 = 291;
    pub const SYS_OPENAT: u64 = 56;
    pub const SYS_OPEN: u64 = 0xFFFF; // Not used on AArch64
    pub const SYS_OPENAT2: u64 = 437;
    pub const SYS_EXECVE: u64 = 221;
    pub const SYS_CHDIR: u64 = 49;
    pub const SYS_SETUID: u64 = 146;
    pub const SYS_SETGID: u64 = 144;
    pub const SYS_GETPID: u64 = 172;
    pub const SYS_RENAME: u64 = 0xFFFF; // Dummy for AArch64
    pub const SYS_RENAMEAT: u64 = 38;
    pub const SYS_GETDENTS64: u64 = 61;
    pub const SYS_CLOSE: u64 = 57;
    pub const STATX_PATH_ARG_IDX: usize = 1;
}

pub trait SyscallAdapter {
    fn get_syscall_number(&self, pid: Pid) -> nix::Result<u64>;
    fn get_arg(&self, pid: Pid, idx: usize) -> nix::Result<u64>;
    fn set_arg(&self, pid: Pid, idx: usize, val: u64) -> nix::Result<()>;
    fn get_stack_ptr(&self, pid: Pid) -> nix::Result<u64>;
    fn set_sp(&self, pid: Pid, val: u64) -> nix::Result<()>;
    fn peek_string(&self, pid: Pid, addr: u64) -> Result<String, Box<dyn std::error::Error>>;
    fn poke_bytes(&self, pid: Pid, addr: u64, bytes: &[u8]) -> nix::Result<()>;
    fn get_arg_from_mem(&self, pid: Pid, addr: u64) -> nix::Result<u64>;
    fn set_syscall_number(&self, pid: Pid, sys_nr: u64) -> nix::Result<()>;
    fn set_return_value(&self, pid: Pid, val: u64) -> nix::Result<()>;
    fn get_return_value(&self, pid: Pid) -> nix::Result<u64>;
}

// --- AArch64 Implementation ---
#[cfg(target_arch = "aarch64")]
pub struct Aarch64Adapter;

#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct UserPtRegs {
    regs: [u64; 31],
    sp: u64,
    pc: u64,
    pstate: u64,
}

#[cfg(target_arch = "aarch64")]
impl Aarch64Adapter {
    fn get_regs(pid: Pid) -> nix::Result<UserPtRegs> {
        let mut regs: UserPtRegs = unsafe { mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: &mut regs as *mut _ as *mut libc::c_void,
            iov_len: mem::size_of::<UserPtRegs>(),
        };
        unsafe {
            if libc::ptrace(libc::PTRACE_GETREGSET, pid.as_raw(), 1, &mut iov) != 0 {
                return Err(nix::Error::last());
            }
        }
        Ok(regs)
    }

    fn set_regs(pid: Pid, mut regs: UserPtRegs) -> nix::Result<()> {
        let mut iov = libc::iovec {
            iov_base: &mut regs as *mut _ as *mut libc::c_void,
            iov_len: mem::size_of::<UserPtRegs>(),
        };
        unsafe {
            if libc::ptrace(libc::PTRACE_SETREGSET, pid.as_raw(), 1, &mut iov) != 0 {
                return Err(nix::Error::last());
            }
        }
        Ok(())
    }
}

#[cfg(target_arch = "aarch64")]
impl SyscallAdapter for Aarch64Adapter {
    fn get_syscall_number(&self, pid: Pid) -> nix::Result<u64> { Ok(Self::get_regs(pid)?.regs[8]) }
    fn get_arg(&self, pid: Pid, idx: usize) -> nix::Result<u64> { Ok(Self::get_regs(pid)?.regs[idx]) }
    fn set_arg(&self, pid: Pid, idx: usize, val: u64) -> nix::Result<()> {
        let mut regs = Self::get_regs(pid)?;
        regs.regs[idx] = val;
        Self::set_regs(pid, regs)
    }
    fn get_stack_ptr(&self, pid: Pid) -> nix::Result<u64> { Ok(Self::get_regs(pid)?.sp) }
    fn set_sp(&self, pid: Pid, val: u64) -> nix::Result<()> {
        let mut regs = Self::get_regs(pid)?;
        regs.sp = val;
        Self::set_regs(pid, regs)
    }
    
    fn peek_string(&self, pid: Pid, addr: u64) -> Result<String, Box<dyn std::error::Error>> {
        let mut read_addr = addr;
        let mut buffer = Vec::new();
        loop {
            let word = ptrace::read(pid, read_addr as *mut _)?;
            let bytes = word.to_ne_bytes();
            for b in bytes {
                if b == 0 { return Ok(String::from_utf8_lossy(&buffer).into_owned()); }
                buffer.push(b);
            }
            read_addr += 8;
            if buffer.len() > 1024 { break; } 
        }
        Ok(String::from_utf8_lossy(&buffer).into_owned())
    }
    fn poke_bytes(&self, pid: Pid, addr: u64, bytes: &[u8]) -> nix::Result<()> {
         let mut write_addr = addr;
        for chunk in bytes.chunks(8) {
            let mut buf = [0u8; 8];
            buf[..chunk.len()].copy_from_slice(chunk);
            let word = u64::from_ne_bytes(buf);
            unsafe { ptrace::write(pid, write_addr as *mut _, word as *mut _)?; }
            write_addr += 8;
        }
        Ok(())
    }
    fn get_arg_from_mem(&self, pid: Pid, addr: u64) -> nix::Result<u64> {
         let word = ptrace::read(pid, addr as *mut _)?;
        Ok(word as u64)
    }
    fn set_syscall_number(&self, pid: Pid, sys_nr: u64) -> nix::Result<()> {
        let mut regs = Self::get_regs(pid)?;
        regs.regs[8] = sys_nr;
        Self::set_regs(pid, regs)
    }
    fn set_return_value(&self, pid: Pid, val: u64) -> nix::Result<()> {
        let mut regs = Self::get_regs(pid)?;
        regs.regs[0] = val;
        Self::set_regs(pid, regs)
    }
    fn get_return_value(&self, pid: Pid) -> nix::Result<u64> {
        let regs = Self::get_regs(pid)?;
        Ok(regs.regs[0])
    }
}

// --- x86_64 Implementation ---

#[cfg(target_arch = "x86_64")]
pub struct X86_64Adapter;

#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct UserPtRegs {
    r15: u64, r14: u64, r13: u64, r12: u64,
    rbp: u64, rbx: u64, r11: u64, r10: u64,
    r9: u64, r8: u64, rax: u64, rcx: u64,
    rdx: u64, rsi: u64, rdi: u64, orig_rax: u64,
    rip: u64, cs: u64, eflags: u64, rsp: u64,
    ss: u64, fs_base: u64, gs_base: u64,
    ds: u64, es: u64, fs: u64, gs: u64,
}

#[cfg(target_arch = "x86_64")]
impl X86_64Adapter {
    fn get_regs(pid: Pid) -> nix::Result<UserPtRegs> {
        let mut regs: UserPtRegs = unsafe { mem::zeroed() };
        unsafe {
            if libc::ptrace(libc::PTRACE_GETREGS, pid.as_raw(), 0, &mut regs) != 0 {
                return Err(nix::Error::last());
            }
        }
        Ok(regs)
    }
    
    fn set_regs(pid: Pid, mut regs: UserPtRegs) -> nix::Result<()> {
        unsafe {
            if libc::ptrace(libc::PTRACE_SETREGS, pid.as_raw(), 0, &mut regs) != 0 {
                return Err(nix::Error::last());
            }
        }
        Ok(())
    }
}

#[cfg(target_arch = "x86_64")]
impl SyscallAdapter for X86_64Adapter {
    fn get_syscall_number(&self, pid: Pid) -> nix::Result<u64> { Ok(Self::get_regs(pid)?.orig_rax) }
    
    fn get_arg(&self, pid: Pid, idx: usize) -> nix::Result<u64> { 
        let regs = Self::get_regs(pid)?;
        Ok(match idx {
            0 => regs.rdi,
            1 => regs.rsi,
            2 => regs.rdx,
            3 => regs.r10,
            4 => regs.r8,
            5 => regs.r9,
            _ => 0
        })
    }
    
    fn set_arg(&self, pid: Pid, idx: usize, val: u64) -> nix::Result<()> {
        let mut regs = Self::get_regs(pid)?;
        match idx {
            0 => regs.rdi = val,
            1 => regs.rsi = val,
            2 => regs.rdx = val,
            3 => regs.r10 = val,
            4 => regs.r8 = val,
            5 => regs.r9 = val,
            _ => {}
        }
        Self::set_regs(pid, regs)
    }
    
    fn get_stack_ptr(&self, pid: Pid) -> nix::Result<u64> { Ok(Self::get_regs(pid)?.rsp) }
    
    fn set_sp(&self, pid: Pid, val: u64) -> nix::Result<()> {
        let mut regs = Self::get_regs(pid)?;
        regs.rsp = val;
        Self::set_regs(pid, regs)
    }

    fn peek_string(&self, pid: Pid, addr: u64) -> Result<String, Box<dyn std::error::Error>> {
        let mut read_addr = addr;
        let mut buffer = Vec::new();
        loop {
            let word = ptrace::read(pid, read_addr as *mut _)?;
            let bytes = word.to_ne_bytes();
            for b in bytes {
                if b == 0 { return Ok(String::from_utf8_lossy(&buffer).into_owned()); }
                buffer.push(b);
            }
            read_addr += 8;
            if buffer.len() > 1024 { break; } 
        }
        Ok(String::from_utf8_lossy(&buffer).into_owned())
    }
    fn poke_bytes(&self, pid: Pid, addr: u64, bytes: &[u8]) -> nix::Result<()> {
        let mut write_addr = addr;
        for chunk in bytes.chunks(8) {
            let mut buf = [0u8; 8];
            buf[..chunk.len()].copy_from_slice(chunk);
            let word = u64::from_ne_bytes(buf);
            unsafe { ptrace::write(pid, write_addr as *mut _, word as *mut _)?; }
            write_addr += 8;
        }
        Ok(())
    }
    fn get_arg_from_mem(&self, pid: Pid, addr: u64) -> nix::Result<u64> {
         let word = ptrace::read(pid, addr as *mut _)?;
        Ok(word as u64)
    }
    fn set_syscall_number(&self, pid: Pid, sys_nr: u64) -> nix::Result<()> {
        let mut regs = Self::get_regs(pid)?;
        regs.orig_rax = sys_nr;
        Self::set_regs(pid, regs)
    }
    fn set_return_value(&self, pid: Pid, val: u64) -> nix::Result<()> {
        let mut regs = Self::get_regs(pid)?;
        regs.rax = val;
        Self::set_regs(pid, regs)
    }
    fn get_return_value(&self, pid: Pid) -> nix::Result<u64> {
        let regs = Self::get_regs(pid)?;
        Ok(regs.rax)
    }
}

#[cfg(target_arch = "aarch64")]
pub type PlatformAdapter = Aarch64Adapter;

#[cfg(target_arch = "x86_64")]
pub type PlatformAdapter = X86_64Adapter;
