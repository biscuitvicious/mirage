use nix::sys::ptrace;
use nix::unistd::Pid;
use std::any::Any;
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
    pub const SYS_MMAP: u64 = 9;
    pub const SYS_MUNMAP: u64 = 11;
    pub const SYS_ACCESS: u64 = 21;
    pub const SYS_READLINK: u64 = 89;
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
    pub const SYS_RENAME: u64 = 0xFFFF; // Not used on AArch64
    pub const SYS_RENAMEAT: u64 = 38;
    pub const SYS_GETDENTS64: u64 = 61;
    pub const SYS_CLOSE: u64 = 57;
    pub const SYS_MMAP: u64 = 222;
    pub const SYS_MUNMAP: u64 = 215;
    pub const SYS_ACCESS: u64 = 48;
    pub const SYS_READLINK: u64 = 0xFFFF; // Not used on AArch64
}

pub mod syscall_config {
    use super::syscalls::*;
    use crate::vfs::{FsOp, Symlinks};

    #[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
    pub struct AutoResolveRule {
        pub arg: usize,
        pub access: FsOp,
        pub symlinks: Symlinks,
    }

    impl AutoResolveRule {
        const fn assign_to(self, syscalls: &[u64]) -> AutoResolveAssignment<'_> {
            AutoResolveAssignment {
                rule: self,
                assignments: syscalls,
            }
        }
    }

    #[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
    pub struct AutoResolveAssignment<'a> {
        pub rule: AutoResolveRule,
        pub assignments: &'a [u64],
    }

    #[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
    pub struct AutoResolveConfig<'a>(pub &'a [AutoResolveAssignment<'a>]);

    impl<'a> AutoResolveConfig<'a> {
        pub fn get(syscall: u64) -> Option<AutoResolveRule> {
            AUTO_RESOLVE_RULES
                .0
                .iter()
                .find(|a| a.assignments.contains(&syscall))
                .map(|a| a.rule)
        }
    }

    const AUTO_RESOLVE_RULES: AutoResolveConfig<'static> = {
        let idx_0_read_only_follow_symlinks = AutoResolveRule {
            arg: 0,
            access: FsOp::Read,
            symlinks: Symlinks::Follow,
        };

        let idx_0_read_only_leave_symlinks = AutoResolveRule {
            arg: 0,
            access: FsOp::Read,
            symlinks: Symlinks::Leave,
        };

        let idx_1_read_only_follow_symlinks = AutoResolveRule {
            arg: 1,
            access: FsOp::Read,
            symlinks: Symlinks::Follow,
        };

        let idx_1_read_only_leave_symlinks = AutoResolveRule {
            arg: 1,
            access: FsOp::Read,
            symlinks: Symlinks::Leave,
        };

        let idx_1_mkdir_follow_symlinks = AutoResolveRule {
            arg: 1,
            access: FsOp::Mkdir,
            symlinks: Symlinks::Follow,
        };

        AutoResolveConfig(&[
            idx_0_read_only_follow_symlinks
                .assign_to(&[SYS_OPEN, SYS_STAT, SYS_LSTAT, SYS_CHDIR, SYS_ACCESS]),
            idx_0_read_only_leave_symlinks.assign_to(&[SYS_READLINK]),
            idx_1_read_only_follow_symlinks.assign_to(&[
                SYS_OPENAT,
                SYS_OPENAT2,
                SYS_UNLINKAT,
                SYS_FCHMODAT,
                SYS_FACCESSAT,
                SYS_FACCESSAT2,
                SYS_STATX,
            ]),
            idx_1_read_only_leave_symlinks.assign_to(&[SYS_NEWFSTATAT, SYS_READLINKAT]),
            idx_1_mkdir_follow_symlinks.assign_to(&[SYS_MKDIRAT]),
        ])
    };
}

pub trait RegisterSet {
    fn as_any(&self) -> &dyn Any;
    #[allow(dead_code)]
    fn as_any_mut(&mut self) -> &mut dyn Any;
    #[allow(dead_code)]
    fn get_syscall_number(&self) -> u64;
    fn set_syscall_number(&mut self, nr: u64);
    #[allow(dead_code)]
    fn get_syscall_args(&self) -> [u64; 6];
    fn set_syscall_args(&mut self, args: [u64; 6]);
    fn get_return_value(&self) -> u64;
    #[allow(dead_code)]
    fn set_return_value(&mut self, val: u64);
    fn get_instruction_pointer(&self) -> u64;
    fn set_instruction_pointer(&mut self, pc: u64);
    #[allow(dead_code)]
    fn get_stack_pointer(&self) -> u64;
    fn clone_box(&self) -> Box<dyn RegisterSet>;
}

pub trait SyscallAdapter {
    fn get_syscall_number(&self, pid: Pid) -> nix::Result<u64>;
    fn get_arg(&self, pid: Pid, idx: usize) -> nix::Result<u64>;
    fn set_arg(&self, pid: Pid, idx: usize, val: u64) -> nix::Result<()>;
    #[allow(dead_code)]
    fn get_stack_ptr(&self, pid: Pid) -> nix::Result<u64>;
    fn set_sp(&self, pid: Pid, val: u64) -> nix::Result<()>;
    fn peek_string(&self, pid: Pid, addr: u64) -> Result<String, Box<dyn std::error::Error>>;
    fn poke_bytes(&self, pid: Pid, addr: u64, bytes: &[u8]) -> nix::Result<()>;
    fn get_arg_from_mem(&self, pid: Pid, addr: u64) -> nix::Result<u64>;
    fn set_syscall_number(&self, pid: Pid, sys_nr: u64) -> nix::Result<()>;
    fn set_return_value(&self, pid: Pid, val: u64) -> nix::Result<()>;
    fn get_return_value(&self, pid: Pid) -> nix::Result<u64>;
    fn get_all_regs(&self, pid: Pid) -> nix::Result<Box<dyn RegisterSet>>;
    fn set_all_regs(&self, pid: Pid, regs: Box<dyn RegisterSet>) -> nix::Result<()>;
    fn get_os_syscall_number(&self, pid: Pid) -> nix::Result<u64>;
}

// --- AArch64 Implementation ---
#[cfg(target_arch = "aarch64")]
pub struct Aarch64Adapter;

#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct UserPtRegs {
    pub regs: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
}

#[cfg(target_arch = "aarch64")]
impl RegisterSet for UserPtRegs {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
    fn get_syscall_number(&self) -> u64 {
        self.regs[8]
    }
    fn set_syscall_number(&mut self, nr: u64) {
        self.regs[8] = nr;
    }
    fn get_syscall_args(&self) -> [u64; 6] {
        [
            self.regs[0],
            self.regs[1],
            self.regs[2],
            self.regs[3],
            self.regs[4],
            self.regs[5],
        ]
    }
    fn set_syscall_args(&mut self, args: [u64; 6]) {
        for i in 0..6 {
            self.regs[i] = args[i];
        }
    }
    fn get_return_value(&self) -> u64 {
        self.regs[0]
    }
    fn set_return_value(&mut self, val: u64) {
        self.regs[0] = val;
    }
    fn get_instruction_pointer(&self) -> u64 {
        self.pc
    }
    fn set_instruction_pointer(&mut self, pc: u64) {
        self.pc = pc;
    }
    fn get_stack_pointer(&self) -> u64 {
        self.sp
    }
    fn clone_box(&self) -> Box<dyn RegisterSet> {
        Box::new(*self)
    }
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

    fn get_system_call_reg(pid: Pid) -> nix::Result<u32> {
        let mut sys_nr: u32 = 0;
        let mut iov = libc::iovec {
            iov_base: &mut sys_nr as *mut _ as *mut libc::c_void,
            iov_len: mem::size_of::<u32>(),
        };
        unsafe {
            if libc::ptrace(libc::PTRACE_GETREGSET, pid.as_raw(), 0x404, &mut iov) != 0 {
                return Err(nix::Error::last());
            }
        }
        Ok(sys_nr)
    }

    fn set_regs(pid: Pid, mut regs: UserPtRegs) -> nix::Result<()> {
        let mut iov = libc::iovec {
            iov_base: &mut regs as *mut _ as *mut libc::c_void,
            iov_len: mem::size_of::<UserPtRegs>(),
        };
        unsafe {
            // Standard general purpose registers (NT_PRSTATUS = 1)
            if libc::ptrace(libc::PTRACE_SETREGSET, pid.as_raw(), 1, &mut iov) != 0 {
                return Err(nix::Error::last());
            }

            // On AArch64, the syscall number is technically in x8, but some kernels/configurations
            // use the NT_ARM_SYSTEM_CALL (0x404) regset to manage the "actual" dispatch number,
            // especially when stopped at syscall entry. We write to it explicitly to ensure
            // the kernel sees our override.
            let sys_nr = regs.regs[8] as u32;
            let mut sys_nr_iov = libc::iovec {
                iov_base: &sys_nr as *const _ as *mut libc::c_void,
                iov_len: mem::size_of::<u32>(),
            };
            // NT_ARM_SYSTEM_CALL = 0x404
            let _ = libc::ptrace(libc::PTRACE_SETREGSET, pid.as_raw(), 0x404, &mut sys_nr_iov);
        }
        Ok(())
    }
}

#[cfg(target_arch = "aarch64")]
impl SyscallAdapter for Aarch64Adapter {
    fn get_syscall_number(&self, pid: Pid) -> nix::Result<u64> {
        Ok(Self::get_regs(pid)?.regs[8])
    }
    fn get_arg(&self, pid: Pid, idx: usize) -> nix::Result<u64> {
        Ok(Self::get_regs(pid)?.regs[idx])
    }
    fn set_arg(&self, pid: Pid, idx: usize, val: u64) -> nix::Result<()> {
        let mut regs = Self::get_regs(pid)?;
        regs.regs[idx] = val;
        Self::set_regs(pid, regs)
    }
    fn get_stack_ptr(&self, pid: Pid) -> nix::Result<u64> {
        Ok(Self::get_regs(pid)?.sp)
    }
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
                if b == 0 {
                    return Ok(String::from_utf8_lossy(&buffer).into_owned());
                }
                buffer.push(b);
            }
            read_addr += 8;
            if buffer.len() > 1024 {
                break;
            }
        }
        Ok(String::from_utf8_lossy(&buffer).into_owned())
    }
    fn poke_bytes(&self, pid: Pid, addr: u64, bytes: &[u8]) -> nix::Result<()> {
        let mut write_addr = addr;
        for chunk in bytes.chunks(8) {
            let mut buf = [0u8; 8];
            buf[..chunk.len()].copy_from_slice(chunk);
            let word = u64::from_ne_bytes(buf);
            unsafe {
                ptrace::write(pid, write_addr as *mut _, word as *mut _)?;
            }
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
    fn get_all_regs(&self, pid: Pid) -> nix::Result<Box<dyn RegisterSet>> {
        Ok(Box::new(Self::get_regs(pid)?))
    }
    fn set_all_regs(&self, pid: Pid, regs: Box<dyn RegisterSet>) -> nix::Result<()> {
        if let Some(concrete) = regs.as_any().downcast_ref::<UserPtRegs>() {
            Self::set_regs(pid, *concrete)
        } else {
            Err(nix::Error::EINVAL)
        }
    }
    fn get_os_syscall_number(&self, pid: Pid) -> nix::Result<u64> {
        Ok(Self::get_system_call_reg(pid)? as u64)
    }
}

// --- x86_64 Implementation ---

#[cfg(target_arch = "x86_64")]
pub struct X86_64Adapter;

#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct UserPtRegs {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub orig_rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub eflags: u64,
    pub rsp: u64,
    pub ss: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub ds: u64,
    pub es: u64,
    pub fs: u64,
    pub gs: u64,
}

#[cfg(target_arch = "x86_64")]
impl RegisterSet for UserPtRegs {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
    fn get_syscall_number(&self) -> u64 {
        self.orig_rax
    }
    fn set_syscall_number(&mut self, nr: u64) {
        self.orig_rax = nr;
    }
    fn get_syscall_args(&self) -> [u64; 6] {
        [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9]
    }
    fn set_syscall_args(&mut self, args: [u64; 6]) {
        self.rdi = args[0];
        self.rsi = args[1];
        self.rdx = args[2];
        self.r10 = args[3];
        self.r8 = args[4];
        self.r9 = args[5];
    }
    fn get_return_value(&self) -> u64 {
        self.rax
    }
    fn set_return_value(&mut self, val: u64) {
        self.rax = val;
    }
    fn get_instruction_pointer(&self) -> u64 {
        self.rip
    }
    fn set_instruction_pointer(&mut self, pc: u64) {
        self.rip = pc;
    }
    fn get_stack_pointer(&self) -> u64 {
        self.rsp
    }
    fn clone_box(&self) -> Box<dyn RegisterSet> {
        Box::new(*self)
    }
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
    fn get_syscall_number(&self, pid: Pid) -> nix::Result<u64> {
        Ok(Self::get_regs(pid)?.orig_rax)
    }

    fn get_arg(&self, pid: Pid, idx: usize) -> nix::Result<u64> {
        let regs = Self::get_regs(pid)?;
        Ok(match idx {
            0 => regs.rdi,
            1 => regs.rsi,
            2 => regs.rdx,
            3 => regs.r10,
            4 => regs.r8,
            5 => regs.r9,
            _ => 0,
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

    fn get_stack_ptr(&self, pid: Pid) -> nix::Result<u64> {
        Ok(Self::get_regs(pid)?.rsp)
    }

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
                if b == 0 {
                    return Ok(String::from_utf8_lossy(&buffer).into_owned());
                }
                buffer.push(b);
            }
            read_addr += 8;
            if buffer.len() > 1024 {
                break;
            }
        }
        Ok(String::from_utf8_lossy(&buffer).into_owned())
    }
    fn poke_bytes(&self, pid: Pid, addr: u64, bytes: &[u8]) -> nix::Result<()> {
        let mut write_addr = addr;
        for chunk in bytes.chunks(8) {
            let mut buf = [0u8; 8];
            buf[..chunk.len()].copy_from_slice(chunk);
            let word = u64::from_ne_bytes(buf);
            ptrace::write(pid, write_addr as *mut _, word as _)?;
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
    fn get_all_regs(&self, pid: Pid) -> nix::Result<Box<dyn RegisterSet>> {
        Ok(Box::new(Self::get_regs(pid)?))
    }
    fn set_all_regs(&self, pid: Pid, regs: Box<dyn RegisterSet>) -> nix::Result<()> {
        if let Some(concrete) = regs.as_any().downcast_ref::<UserPtRegs>() {
            Self::set_regs(pid, *concrete)
        } else {
            Err(nix::Error::EINVAL)
        }
    }
    fn get_os_syscall_number(&self, pid: Pid) -> nix::Result<u64> {
        // On x86_64, orig_rax is the canonical source
        Ok(Self::get_regs(pid)?.orig_rax)
    }
}

#[cfg(target_arch = "aarch64")]
pub type PlatformAdapter = Aarch64Adapter;

#[cfg(target_arch = "x86_64")]
pub type PlatformAdapter = X86_64Adapter;

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_x86_64_register_set_logic() {
        let mut regs = UserPtRegs {
            orig_rax: 59,
            rip: 0x1000,
            rdi: 1,
            rsi: 2,
            rdx: 3,
            r10: 4,
            r8: 5,
            r9: 6,
            rax: 0,
            rsp: 0x2000,
            ..unsafe { std::mem::zeroed() }
        };

        assert_eq!(regs.get_syscall_number(), 59);
        regs.set_syscall_number(9);
        assert_eq!(regs.orig_rax, 9);

        assert_eq!(regs.get_instruction_pointer(), 0x1000);
        regs.set_instruction_pointer(0x2000);
        assert_eq!(regs.rip, 0x2000);

        assert_eq!(regs.get_syscall_args(), [1, 2, 3, 4, 5, 6]);
        regs.set_syscall_args([10, 20, 30, 40, 50, 60]);
        assert_eq!(regs.rdi, 10);
        assert_eq!(regs.r9, 60);

        regs.set_return_value(123);
        assert_eq!(regs.get_return_value(), 123);
        assert_eq!(regs.get_stack_pointer(), 0x2000);

        let cloned = regs.clone_box();
        assert_eq!(cloned.get_syscall_number(), 9);
        assert_eq!(cloned.get_return_value(), 123);
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn test_aarch64_register_set_logic() {
        let mut regs = UserPtRegs {
            regs: [0; 31],
            sp: 0x2000,
            pc: 0x1000,
            pstate: 0,
        };
        regs.regs[8] = 221;
        regs.regs[0] = 1;
        regs.regs[1] = 2;
        regs.regs[2] = 3;
        regs.regs[3] = 4;
        regs.regs[4] = 5;
        regs.regs[5] = 6;

        assert_eq!(regs.get_syscall_number(), 221);
        regs.set_syscall_number(222);
        assert_eq!(regs.regs[8], 222);

        assert_eq!(regs.get_instruction_pointer(), 0x1000);
        regs.set_instruction_pointer(0x3000);
        assert_eq!(regs.pc, 0x3000);

        assert_eq!(regs.get_syscall_args(), [1, 2, 3, 4, 5, 6]);
        regs.set_syscall_args([10, 20, 30, 40, 50, 60]);
        assert_eq!(regs.regs[0], 10);
        assert_eq!(regs.regs[5], 60);

        regs.set_return_value(123);
        assert_eq!(regs.get_return_value(), 123);
        assert_eq!(regs.get_stack_pointer(), 0x2000);

        let cloned = regs.clone_box();
        assert_eq!(cloned.get_syscall_number(), 222);
        assert_eq!(cloned.get_return_value(), 123);
    }
}
