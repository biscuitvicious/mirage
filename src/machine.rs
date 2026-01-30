use nix::sys::ptrace;
use nix::unistd::Pid;
use std::ffi::{CStr, CString};
use std::io::{Error, Write};
use std::sync::LazyLock;
use std::{iter, mem};

#[cfg(target_arch = "aarch64")]
use syscalls::aarch64::{Sysno, Sysno::*};

#[cfg(target_arch = "x86_64")]
use syscalls::x86_64::{Sysno, Sysno::*};

use crate::vfs::{FsOp, Symlinks};

//
// Register set contract
//

#[allow(dead_code)]
pub trait RegisterSet {
    fn get_syscall_nr(&self) -> u64;
    fn set_syscall_nr(&mut self, nr: u64);

    fn get_syscall_args(&self) -> [u64; 6];
    fn set_syscall_args(&mut self, args: [u64; 6]);

    fn get_return_val(&self) -> u64;
    fn set_return_val(&mut self, val: u64);

    fn get_instr_pointer(&self) -> u64;
    fn set_instr_pointer(&mut self, pc: u64);

    fn get_stack_pointer(&self) -> u64;
    fn set_stack_pointer(&mut self, sp: u64);
}

//
// Register set implementations
//

#[allow(dead_code)]
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Aarch64RegisterSet {
    pub regs: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
}

#[allow(dead_code)]
impl Aarch64RegisterSet {
    pub fn get_syscall(&self) -> syscalls::aarch64::Sysno {
        let sys_nr = self.get_syscall_nr();
        syscalls::aarch64::Sysno::from(sys_nr as i32)
    }

    pub fn set_syscall(&mut self, sysno: syscalls::aarch64::Sysno) {
        let sys_nr = sysno as u64;
        self.set_syscall_nr(sys_nr);
    }
}

impl RegisterSet for Aarch64RegisterSet {
    fn get_syscall_nr(&self) -> u64 {
        self.regs[8]
    }

    fn set_syscall_nr(&mut self, nr: u64) {
        self.regs[8] = nr;
    }

    fn get_syscall_args(&self) -> [u64; 6] {
        let mut result = [0; 6];
        result.copy_from_slice(&self.regs[0..6]);
        result
    }

    fn set_syscall_args(&mut self, args: [u64; 6]) {
        self.regs[0..6].copy_from_slice(&args);
    }

    fn get_return_val(&self) -> u64 {
        self.regs[0]
    }

    fn set_return_val(&mut self, val: u64) {
        self.regs[0] = val;
    }

    fn get_instr_pointer(&self) -> u64 {
        self.pc
    }

    fn set_instr_pointer(&mut self, pc: u64) {
        self.pc = pc;
    }

    fn get_stack_pointer(&self) -> u64 {
        self.sp
    }

    fn set_stack_pointer(&mut self, sp: u64) {
        self.sp = sp;
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct X86_64RegisterSet {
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

impl X86_64RegisterSet {
    pub fn get_syscall(&self) -> syscalls::x86_64::Sysno {
        let sys_nr = self.get_syscall_nr();
        syscalls::x86_64::Sysno::new(sys_nr as usize)
            .expect(&format!("couldn't examine syscall {}", sys_nr))
    }

    pub fn set_syscall(&mut self, sysno: syscalls::x86_64::Sysno) {
        self.set_syscall_nr(sysno.id() as u64);
    }
}

impl RegisterSet for X86_64RegisterSet {
    fn get_syscall_nr(&self) -> u64 {
        self.orig_rax
    }
    fn set_syscall_nr(&mut self, nr: u64) {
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

    fn get_return_val(&self) -> u64 {
        self.rax
    }
    fn set_return_val(&mut self, val: u64) {
        self.rax = val;
    }

    fn get_instr_pointer(&self) -> u64 {
        self.rip
    }
    fn set_instr_pointer(&mut self, pc: u64) {
        self.rip = pc;
    }

    fn get_stack_pointer(&self) -> u64 {
        self.rsp
    }
    fn set_stack_pointer(&mut self, sp: u64) {
        self.rsp = sp;
    }
}

#[cfg(target_arch = "aarch64")]
pub type PlatformRegisterSet = Aarch64RegisterSet;

#[cfg(target_arch = "x86_64")]
pub type PlatformRegisterSet = X86_64RegisterSet;

//
// Traced machine contract
//

#[allow(dead_code)]
pub trait TracedProcess {
    fn pid(&self) -> Pid;

    fn get_syscall_number(&self) -> nix::Result<u64>;

    fn set_syscall_number(&mut self, sys_nr: u64) -> nix::Result<()>;

    fn get_arg(&self, idx: usize) -> nix::Result<u64>;

    fn set_arg(&mut self, idx: usize, val: u64) -> nix::Result<()>;

    fn get_stack_pointer(&self) -> nix::Result<u64>;

    fn set_stack_pointer(&mut self, val: u64) -> nix::Result<()>;

    fn get_return_value(&self) -> nix::Result<u64>;

    fn set_return_value(&mut self, val: u64) -> nix::Result<()>;

    fn peek_word(&self, addr: u64) -> nix::Result<u64>;

    fn peek_string(&self, addr: u64) -> nix::Result<String>;

    fn poke_word(&mut self, addr: u64, val: u64) -> nix::Result<()>;

    fn poke_bytes(&mut self, addr: u64, bytes: &[u8]) -> nix::Result<()>;
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Aarch64TracedProcess {
    pid: Pid,
}

#[allow(dead_code)]
impl Aarch64TracedProcess {
    pub fn new(pid: Pid) -> Self {
        Self { pid }
    }

    pub fn get_regs(&self) -> nix::Result<Aarch64RegisterSet> {
        let mut regs: Aarch64RegisterSet = unsafe { mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: &mut regs as *mut _ as *mut libc::c_void,
            iov_len: mem::size_of::<Aarch64RegisterSet>(),
        };
        unsafe {
            if libc::ptrace(libc::PTRACE_GETREGSET, self.pid.as_raw(), 1, &mut iov) != 0 {
                return Err(nix::Error::last());
            }
        }
        Ok(regs)
    }

    pub fn set_regs(&mut self, regs: Aarch64RegisterSet) -> nix::Result<()> {
        let mut regs = regs;
        let mut regs_iov = libc::iovec {
            iov_base: &mut regs as *mut _ as *mut libc::c_void,
            iov_len: mem::size_of::<Aarch64RegisterSet>(),
        };
        unsafe {
            // Standard general purpose registers (NT_PRSTATUS = 1)
            if libc::ptrace(libc::PTRACE_SETREGSET, self.pid.as_raw(), 1, &mut regs_iov) != 0 {
                return Err(nix::Error::last());
            }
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
        unsafe {
            // NT_ARM_SYSTEM_CALL = 0x404
            if libc::ptrace(
                libc::PTRACE_SETREGSET,
                self.pid.as_raw(),
                0x404,
                &mut sys_nr_iov,
            ) != 0
            {
                return Err(nix::Error::last());
            };
        }
        Ok(())
    }

    pub fn with_regs(
        &mut self,
        mutator: &mut impl FnMut(&mut Aarch64RegisterSet),
    ) -> nix::Result<()> {
        let mut regs = self.get_regs()?;
        mutator(&mut regs);
        self.set_regs(regs)?;
        Ok(())
    }
}

impl TracedProcess for Aarch64TracedProcess {
    fn pid(&self) -> Pid {
        self.pid
    }

    fn get_syscall_number(&self) -> nix::Result<u64> {
        Ok(self.get_regs()?.get_syscall_nr())
    }

    fn set_syscall_number(&mut self, sys_nr: u64) -> nix::Result<()> {
        self.with_regs(&mut |r| r.set_syscall_nr(sys_nr))
    }

    fn get_arg(&self, idx: usize) -> nix::Result<u64> {
        if idx > 5 {
            return Err(nix::Error::EINVAL);
        }

        Ok(self.get_regs()?.get_syscall_args()[idx])
    }

    fn set_arg(&mut self, idx: usize, val: u64) -> nix::Result<()> {
        if idx > 5 {
            return Err(nix::Error::EINVAL);
        }

        self.with_regs(&mut |r| {
            let mut args = r.get_syscall_args();
            args[idx] = val;
            r.set_syscall_args(args);
        })
    }

    fn get_return_value(&self) -> nix::Result<u64> {
        Ok(self.get_regs()?.get_return_val())
    }

    fn set_return_value(&mut self, val: u64) -> nix::Result<()> {
        self.with_regs(&mut |r| r.set_return_val(val))
    }

    fn get_stack_pointer(&self) -> nix::Result<u64> {
        Ok(self.get_regs()?.get_stack_pointer())
    }

    fn set_stack_pointer(&mut self, val: u64) -> nix::Result<()> {
        self.with_regs(&mut |r| r.set_stack_pointer(val))
    }

    fn peek_word(&self, addr: u64) -> nix::Result<u64> {
        let word = ptrace::read(self.pid, addr as *mut _)?;
        Ok(word as u64)
    }

    fn peek_string(&self, addr: u64) -> nix::Result<String> {
        let mut read_addr = addr;
        let mut buffer = Vec::new();
        loop {
            let word = ptrace::read(self.pid, read_addr as *mut _)?;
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

    fn poke_word(&mut self, addr: u64, val: u64) -> nix::Result<()> {
        // ptrace on 64-bit Linux writes a 'word' (8 bytes) at a time
        nix::sys::ptrace::write(self.pid, addr as *mut _, val as i64)
    }

    fn poke_bytes(&mut self, addr: u64, bytes: &[u8]) -> nix::Result<()> {
        let mut write_addr = addr;
        for chunk in bytes.chunks(8) {
            let mut buf = [0u8; 8];
            buf[..chunk.len()].copy_from_slice(chunk);
            let word = u64::from_ne_bytes(buf);
            ptrace::write(self.pid, write_addr as *mut _, word as i64)?;
            write_addr += 8;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct X86_64TracedProcess {
    pid: Pid,
}

impl X86_64TracedProcess {
    pub fn new(pid: Pid) -> Self {
        Self { pid }
    }

    pub fn get_regs(&self) -> nix::Result<X86_64RegisterSet> {
        let mut regs: X86_64RegisterSet = unsafe { mem::zeroed() };
        let result = unsafe { libc::ptrace(libc::PTRACE_GETREGS, self.pid.as_raw(), 0, &mut regs) };
        if result != 0 {
            return Err(nix::Error::last());
        }
        Ok(regs)
    }

    pub fn set_regs(&mut self, regs: X86_64RegisterSet) -> nix::Result<()> {
        unsafe {
            if libc::ptrace(libc::PTRACE_SETREGS, self.pid.as_raw(), 0, &regs) != 0 {
                return Err(nix::Error::last());
            }
        }
        Ok(())
    }

    pub fn with_regs(
        &mut self,
        mutator: &mut impl FnMut(&mut X86_64RegisterSet),
    ) -> nix::Result<()> {
        let mut regs = self.get_regs()?;
        mutator(&mut regs);
        self.set_regs(regs)?;
        Ok(())
    }
}

impl TracedProcess for X86_64TracedProcess {
    fn pid(&self) -> Pid {
        self.pid
    }

    fn get_syscall_number(&self) -> nix::Result<u64> {
        Ok(self.get_regs()?.get_syscall_nr())
    }

    fn set_syscall_number(&mut self, sys_nr: u64) -> nix::Result<()> {
        self.with_regs(&mut |r| r.set_syscall_nr(sys_nr))
    }

    fn get_arg(&self, idx: usize) -> nix::Result<u64> {
        if idx > 5 {
            return Err(nix::Error::EINVAL);
        }

        Ok(self.get_regs()?.get_syscall_args()[idx])
    }

    fn set_arg(&mut self, idx: usize, val: u64) -> nix::Result<()> {
        if idx > 5 {
            return Err(nix::Error::EINVAL);
        }

        self.with_regs(&mut |r| {
            let mut args = r.get_syscall_args();
            args[idx] = val;
            r.set_syscall_args(args);
        })
    }

    fn get_return_value(&self) -> nix::Result<u64> {
        Ok(self.get_regs()?.get_return_val())
    }

    fn set_return_value(&mut self, val: u64) -> nix::Result<()> {
        self.with_regs(&mut |r| r.set_return_val(val))
    }

    fn get_stack_pointer(&self) -> nix::Result<u64> {
        Ok(self.get_regs()?.get_stack_pointer())
    }

    fn set_stack_pointer(&mut self, val: u64) -> nix::Result<()> {
        self.with_regs(&mut |r| r.set_stack_pointer(val))
    }

    fn peek_word(&self, addr: u64) -> nix::Result<u64> {
        let word = ptrace::read(self.pid, addr as *mut _)?;
        Ok(word as u64)
    }

    fn peek_string(&self, addr: u64) -> nix::Result<String> {
        let mut current_addr = addr;
        let mut buffer = Vec::new();
        loop {
            let word = ptrace::read(self.pid, current_addr as *mut _)?;
            let bytes = word.to_ne_bytes();
            for b in bytes {
                if b == 0 {
                    return Ok(String::from_utf8_lossy(&buffer).into_owned());
                }
                buffer.push(b);
            }
            current_addr += 8;
            if buffer.len() > 1024 {
                break;
            }
        }
        Ok(String::from_utf8_lossy(&buffer).into_owned())
    }

    fn poke_word(&mut self, addr: u64, val: u64) -> nix::Result<()> {
        // ptrace on 64-bit Linux writes a 'word' (8 bytes) at a time
        ptrace::write(self.pid, addr as *mut _, val as i64)
    }

    fn poke_bytes(&mut self, addr: u64, bytes: &[u8]) -> nix::Result<()> {
        let mut write_addr = addr;
        for chunk in bytes.chunks(8) {
            let mut buf = [0u8; 8];
            buf[..chunk.len()].copy_from_slice(chunk);
            let word = u64::from_ne_bytes(buf);
            ptrace::write(self.pid, write_addr as *mut _, word as i64)?;
            write_addr += 8;
        }
        Ok(())
    }
}

#[cfg(target_arch = "x86_64")]
pub type PlatformTracedProcess = X86_64TracedProcess;

#[cfg(target_arch = "aarch64")]
pub type PlatformTracedProcess = Aarch64TracedProcess;

//
// Machine memory management
//

#[derive(Default, Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub struct PackedProcessInit {
    pub cmd_addr: u64,
    pub args_table_addr: u64,
    pub env_table_addr: u64,
}

pub struct RemoteMemoryWriter {
    machine: PlatformTracedProcess,
    position: u64,
}

impl Write for RemoteMemoryWriter {
    fn write(&mut self, buf: &[u8]) -> Result<usize, Error> {
        self.machine.poke_bytes(self.position, buf)?;
        Ok(self.advance(buf.len()))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl RemoteMemoryWriter {
    pub fn new(address: u64, machine: PlatformTracedProcess) -> Self {
        Self {
            machine,
            position: address,
        }
    }

    pub fn write_word(&mut self, val: u64) -> Result<usize, Error> {
        self.machine.poke_word(self.position, val)?;

        Ok(self.advance(8))
    }

    pub fn write_str(&mut self, str: &CStr) -> Result<usize, Error> {
        self.write(str.to_bytes_with_nul())
    }

    fn pos_was(
        &mut self,
        mut write_op: impl FnMut(&mut Self) -> Result<usize, Error>,
    ) -> Result<u64, Error> {
        let previous_position = self.position;

        let written_count = write_op(self)?;

        // Assert that the position has advanced by the expected amount
        assert_eq!(self.position, previous_position + written_count as u64);

        Ok(previous_position)
    }

    fn advance(&mut self, val: usize) -> usize {
        self.position += val as u64;
        val
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct ProcessInitPacker {
    pub cmd: CString,
    pub args: Vec<CString>,
    pub env: Vec<CString>,
}

#[allow(dead_code)]
impl ProcessInitPacker {
    pub fn new(cmd: String, args: Vec<String>, env: Vec<String>) -> Result<Self, Error> {
        Ok(Self {
            cmd: CString::new(cmd)?,
            args: args
                .into_iter()
                .map(CString::new)
                .collect::<Result<Vec<_>, _>>()?,
            env: env
                .into_iter()
                .map(CString::new)
                .collect::<Result<Vec<_>, _>>()?,
        })
    }

    pub fn required_size(&self) -> usize {
        self.index_table_size() + self.string_area_size()
    }

    fn index_table_size(&self) -> usize {
        (self.args.len() + 1 + self.env.len() + 1) * 8
    }

    fn string_area_size(&self) -> usize {
        iter::once(&self.cmd)
            .chain(&self.args)
            .chain(&self.env)
            .map(|s| s.count_bytes() + 1)
            .sum::<usize>()
    }

    pub fn pack_into(
        &self,
        dest_addr: u64,
        machine: PlatformTracedProcess,
    ) -> Result<PackedProcessInit, Error> {
        let mut index_table_writer = RemoteMemoryWriter::new(dest_addr, machine.clone());
        let mut string_area_writer =
            RemoteMemoryWriter::new(dest_addr + self.index_table_size() as u64, machine.clone());

        let cmd_addr = string_area_writer.pos_was(|w| w.write_str(&self.cmd))?;

        let args_table_addr = index_table_writer.pos_was(|w| {
            self.args
                .iter()
                .map(|arg| {
                    let pos = string_area_writer.position;
                    string_area_writer.write_str(arg)?;
                    Ok::<u64, Error>(pos)
                })
                .chain(iter::once(Ok(0)))
                .map(|ptr| {
                    let ptr = ptr?;
                    w.write_word(ptr)
                })
                .sum::<Result<usize, Error>>()
        })?;

        let env_table_addr = index_table_writer.pos_was(|w| {
            let mut count = 0;
            for env in &self.env {
                count += w.write_word(string_area_writer.pos_was(|w| w.write_str(env))?)?;
            }
            count += w.write_word(0)?;
            Ok(count)
        })?;

        assert_eq!(index_table_writer.position, cmd_addr);

        Ok(PackedProcessInit {
            cmd_addr,
            args_table_addr,
            env_table_addr,
        })
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct AutoResolveRule {
    pub arg_idx: usize,
    pub access: FsOp,
    pub symlinks: Symlinks,
}

impl AutoResolveRule {
    const fn assign_to(self, syscalls: Vec<Sysno>) -> AutoResolveAssignment {
        AutoResolveAssignment {
            rule: self,
            assignments: syscalls,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AutoResolveAssignment {
    pub rule: AutoResolveRule,
    pub assignments: Vec<Sysno>,
}

#[derive(Debug, Clone)]
pub struct AutoResolveConfig {
    assigned_rules: Vec<AutoResolveAssignment>,
}

impl AutoResolveConfig {
    pub fn get(syscall: Sysno) -> Option<AutoResolveRule> {
        (*AUTO_RESOLVE_RULES)
            .assigned_rules
            .iter()
            .find(|a| a.assignments.contains(&syscall))
            .map(|a| a.rule)
    }
}

const AUTO_RESOLVE_RULES: LazyLock<AutoResolveConfig> = LazyLock::new(|| {
    let idx_0_read_only_follow_symlinks = AutoResolveRule {
        arg_idx: 0,
        access: FsOp::Read,
        symlinks: Symlinks::Follow,
    };

    let idx_0_read_only_leave_symlinks = AutoResolveRule {
        arg_idx: 0,
        access: FsOp::Read,
        symlinks: Symlinks::Leave,
    };

    let idx_1_read_only_follow_symlinks = AutoResolveRule {
        arg_idx: 1,
        access: FsOp::Read,
        symlinks: Symlinks::Follow,
    };

    let idx_1_read_only_leave_symlinks = AutoResolveRule {
        arg_idx: 1,
        access: FsOp::Read,
        symlinks: Symlinks::Leave,
    };

    let idx_1_mkdir_follow_symlinks = AutoResolveRule {
        arg_idx: 1,
        access: FsOp::Mkdir,
        symlinks: Symlinks::Follow,
    };

    #[cfg(target_arch = "aarch64")]
    let config = AutoResolveConfig {
        assigned_rules: vec![
            idx_0_read_only_follow_symlinks.assign_to(vec![chdir]),
            idx_0_read_only_leave_symlinks.assign_to(vec![]),
            idx_1_read_only_follow_symlinks.assign_to(vec![
                openat, openat2, unlinkat, fchmodat, faccessat, faccessat2, statx,
            ]),
            idx_1_read_only_leave_symlinks.assign_to(vec![readlinkat]),
            idx_1_mkdir_follow_symlinks.assign_to(vec![mkdirat]),
        ],
    };

    #[cfg(target_arch = "x86_64")]
    let config = AutoResolveConfig {
        assigned_rules: vec![
            idx_0_read_only_follow_symlinks.assign_to(vec![open, stat, chdir, access]),
            idx_0_read_only_leave_symlinks.assign_to(vec![lstat, readlink]),
            idx_1_read_only_follow_symlinks.assign_to(vec![
                openat, openat2, unlinkat, fchmodat, faccessat, faccessat2, statx,
            ]),
            idx_1_read_only_leave_symlinks.assign_to(vec![newfstatat, readlinkat]),
            idx_1_mkdir_follow_symlinks.assign_to(vec![mkdirat]),
        ],
    };

    config
});

//
// Architecture-specific tests
//
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_x86_64_register_set_logic() {
        let mut regs = X86_64RegisterSet {
            orig_rax: 59,
            rip: 0x1000,
            rdi: 1,
            rsi: 2,
            rdx: 3,
            r10: 4,
            r8: 5,
            r9: 6,
            rax: 17,
            rsp: 0x2000,
            ..unsafe { std::mem::zeroed() }
        };

        assert_eq!(regs.get_syscall_nr(), 59);
        regs.set_syscall_nr(9);
        assert_eq!(regs.get_syscall_nr(), 9);

        assert_eq!(regs.get_instr_pointer(), 0x1000);
        regs.set_instr_pointer(0x2000);
        assert_eq!(regs.get_instr_pointer(), 0x2000);

        assert_eq!(regs.get_syscall_args(), [1, 2, 3, 4, 5, 6]);
        regs.set_syscall_args([10, 20, 30, 40, 50, 60]);
        assert_eq!(regs.get_syscall_args(), [10, 20, 30, 40, 50, 60]);

        assert_eq!(regs.get_return_val(), 17);
        regs.set_return_val(123);
        assert_eq!(regs.get_return_val(), 123);

        assert_eq!(regs.get_stack_pointer(), 0x2000);
        regs.set_stack_pointer(0x3000);
        assert_eq!(regs.get_stack_pointer(), 0x3000);

        let cloned = regs.clone();
        assert_eq!(cloned.get_syscall_nr(), 9);
        assert_eq!(cloned.get_return_val(), 123);
    }

    #[test]
    fn test_aarch64_register_set_logic() {
        let mut regs = Aarch64RegisterSet {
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

        assert_eq!(regs.get_syscall_nr(), 221);
        regs.set_syscall_nr(222);
        assert_eq!(regs.get_syscall_nr(), 222);

        assert_eq!(regs.get_instr_pointer(), 0x1000);
        regs.set_instr_pointer(0x3000);
        assert_eq!(regs.get_instr_pointer(), 0x3000);

        assert_eq!(regs.get_syscall_args(), [1, 2, 3, 4, 5, 6]);
        regs.set_syscall_args([10, 20, 30, 40, 50, 60]);
        assert_eq!(regs.get_syscall_args(), [10, 20, 30, 40, 50, 60]);

        assert_eq!(regs.get_return_val(), 10);
        regs.set_return_val(123);
        assert_eq!(regs.get_return_val(), 123);

        assert_eq!(regs.get_stack_pointer(), 0x2000);
        regs.set_stack_pointer(0x3000);
        assert_eq!(regs.get_stack_pointer(), 0x3000);

        let cloned = regs.clone();
        assert_eq!(cloned.get_syscall_nr(), 222);
        assert_eq!(cloned.get_return_val(), 123);
    }
}
