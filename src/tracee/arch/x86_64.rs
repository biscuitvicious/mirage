use nix::{errno::Errno, unistd::Pid};
use std::{marker::PhantomData, mem};

use crate::{
    Data, Serde,
    tracee::{
        get_syscall_info::{ProgramState, SyscallDefinition},
        registers::{Registers, SyscallEntry, SyscallExit},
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
    pub fn into_entry(self) -> Registers<SyscallEntry> {
        Registers {
            syscall: SyscallDefinition {
                nr: self.orig_rax,
                args: [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9],
            },
            result: Ok(self.orig_rax),
            state: ProgramState {
                pc: self.rip,
                sp: self.rsp,
            },
            native: self,
            _marker: PhantomData,
        }
    }

    pub fn into_exit(self) -> Registers<SyscallExit> {
        Registers {
            syscall: SyscallDefinition {
                nr: self.orig_rax,
                args: [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9],
            },
            // At exit, rax is the actual result
            result: if self.rax as i64 >= 0 {
                Ok(self.rax)
            } else {
                Err(-(self.rax as i64) as u64)
            },
            state: ProgramState {
                pc: self.rip,
                sp: self.rsp,
            },
            native: self,
            _marker: PhantomData,
        }
    }

    pub fn sync_entry(&mut self, regs: Registers<SyscallEntry>) {
        self.orig_rax = regs.syscall.nr;
        self.rdi = regs.syscall.args[0];
        self.rsi = regs.syscall.args[1];
        self.rdx = regs.syscall.args[2];
        self.r10 = regs.syscall.args[3];
        self.r8 = regs.syscall.args[4];
        self.r9 = regs.syscall.args[5];

        // Note: we usually don't touch rax at entry unless
        // we are skipping the syscall (setting nr to -1)
        self.rax = regs.result.map_or_else(|e| -(e as i64) as u64, |v| v);

        self.rip = regs.state.pc;
        self.rsp = regs.state.sp;
    }

    pub fn sync_exit(&mut self, regs: Registers<SyscallExit>) {
        // At exit, we only care about the return value and potential PC/SP changes
        self.rax = regs.result.map_or_else(|e| -(e as i64) as u64, |v| v);
        self.orig_rax = regs.syscall.nr;

        self.rip = regs.state.pc;
        self.rsp = regs.state.sp;
        // rdi, etc. should generally remain untouched at exit
    }
}
