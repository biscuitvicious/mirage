use nix::{errno::Errno, unistd::Pid};
use std::{marker::PhantomData, mem};

use crate::{
    Data, Serde,
    tracee::{
        get_syscall_info::{ProgramState, SyscallInvocation},
        process::{Entry, Exit, Registers},
    },
};

pub const SYSCALL_INSTRUCTION_WIDTH: usize = 2;

pub fn load_native_regs(pid: Pid) -> nix::Result<NativeRegisters> {
    let mut regs: NativeRegisters = unsafe { mem::zeroed() };

    Errno::result(unsafe { libc::ptrace(libc::PTRACE_GETREGS, pid.as_raw(), 0, &mut regs) })?;

    Ok(regs)
}

pub fn save_native_regs(pid: Pid, regs: NativeRegisters) -> nix::Result<NativeRegisters> {
    Errno::result(unsafe { libc::ptrace(libc::PTRACE_SETREGS, pid.as_raw(), 0, &regs) })?;

    Ok(regs)
}

#[repr(C)]
#[derive(Data!, Serde!, Default, Debug)]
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
    pub fn into_entry(self) -> Registers<Entry> {
        Registers {
            syscall: SyscallInvocation {
                nr: self.orig_rax, // Use orig_rax at entry for syscall number
                args: [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9],
            },
            // At entry, rax is often same as nr, but we map it just in case
            return_value: self.rax,
            state: ProgramState {
                pc: self.rip,
                sp: self.rsp,
            },
            native: self,
            _marker: PhantomData,
        }
    }

    pub fn into_exit(self) -> Registers<Exit> {
        Registers {
            syscall: SyscallInvocation {
                nr: self.orig_rax,
                args: [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9],
            },
            return_value: self.rax, // At exit, rax is the actual result
            state: ProgramState {
                pc: self.rip,
                sp: self.rsp,
            },
            native: self,
            _marker: PhantomData,
        }
    }

    pub fn sync_entry(&mut self, regs: Registers<Entry>) {
        self.orig_rax = regs.syscall.nr;
        self.rdi = regs.syscall.args[0];
        self.rsi = regs.syscall.args[1];
        self.rdx = regs.syscall.args[2];
        self.r10 = regs.syscall.args[3];
        self.r8 = regs.syscall.args[4];
        self.r9 = regs.syscall.args[5];

        // Note: we usually don't touch rax at entry unless
        // we are skipping the syscall (setting nr to -1)
        self.rax = regs.return_value;

        self.rip = regs.state.pc;
        self.rsp = regs.state.sp;
    }

    pub fn sync_exit(&mut self, regs: Registers<Exit>) {
        // At exit, we only care about the return value and potential PC/SP changes
        self.rax = regs.return_value;
        self.rip = regs.state.pc;
        self.rsp = regs.state.sp;
        // orig_rax, rdi, etc. should generally remain untouched at exit
    }
}
