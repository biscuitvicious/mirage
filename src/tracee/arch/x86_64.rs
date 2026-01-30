use std::mem;

use nix::unistd::Pid;

use crate::{
    Data,
    tracee::{
        get_syscall_info::{ProgramPointers, SyscallContext},
        process::Registers,
    },
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeBridge {
    pub pid: Pid,
}

impl NativeBridge {
    pub fn new(pid: Pid) -> Self {
        Self { pid }
    }

    pub fn load_native_regs(&self) -> nix::Result<NativeRegisters> {
        let mut regs: NativeRegisters = unsafe { mem::zeroed() };
        let result = unsafe { libc::ptrace(libc::PTRACE_GETREGS, self.pid.as_raw(), 0, &mut regs) };
        if result != 0 {
            return Err(nix::Error::last());
        }
        Ok(regs)
    }

    pub fn save_native_regs(&mut self, regs: NativeRegisters) -> nix::Result<NativeRegisters> {
        let result = unsafe { libc::ptrace(libc::PTRACE_SETREGS, self.pid.as_raw(), 0, &regs) };
        if result != 0 {
            return Err(nix::Error::last());
        }
        Ok(regs)
    }
}

#[repr(C)]
#[derive(Data!)]
pub struct NativeRegisters {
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

impl NativeRegisters {
    pub fn update_from(&mut self, regs: Registers) {
        self.orig_rax = regs.syscall.nr;
        self.rdi = regs.syscall.args[0];
        self.rsi = regs.syscall.args[1];
        self.rdx = regs.syscall.args[2];
        self.r10 = regs.syscall.args[3];
        self.r8 = regs.syscall.args[4];
        self.r9 = regs.syscall.args[5];
        self.rax = regs.return_value;
        self.rip = regs.pointers.cpu;
        self.rsp = regs.pointers.stack;
    }
}

impl From<NativeRegisters> for Registers {
    fn from(regs: NativeRegisters) -> Self {
        Registers {
            syscall: SyscallContext {
                nr: regs.orig_rax,
                args: [regs.rdi, regs.rsi, regs.rdx, regs.r10, regs.r8, regs.r9],
            },
            return_value: regs.rax,
            pointers: ProgramPointers {
                cpu: regs.rip,
                stack: regs.rsp,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_x86_64_register_set_logic() {
        let mut regs = NativeRegisters {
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

        assert_eq!(
            Registers {
                syscall: SyscallContext {
                    nr: 59,
                    args: [1, 2, 3, 4, 5, 6],
                },
                return_value: 17,
                pointers: ProgramPointers {
                    cpu: 0x1000,
                    stack: 0x2000,
                }
            },
            Registers::from(regs),
        );
    }
}
