use nix::{errno::Errno, unistd::Pid};
use std::{marker::PhantomData, mem};

use crate::tracee::{
    into_raw_native, into_syscall_result,
    native::NativeRegistersLoader,
    registers::{EntryStop, ExitStop, Registers, SeccompStop},
    syscall_info::{ProgramState, SyscallDef},
};

pub const SYSCALL_INSTRUCTION_WIDTH: usize = 2;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Debug)]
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
    pub fn into_seccomp(self, loader: NativeRegistersLoader) -> Registers<SeccompStop> {
        Registers {
            syscall: SyscallDef {
                nr: crate::registry::generated::Sysnr::from_nr(self.orig_rax),
                args: [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9],
            },
            result: into_syscall_result(self.rax),
            state: ProgramState {
                pc: self.rip,
                sp: self.rsp,
            },
            native: self,
            loader,
            _marker: PhantomData,
        }
    }

    pub fn into_entry(self, loader: NativeRegistersLoader) -> Registers<EntryStop> {
        Registers {
            syscall: SyscallDef {
                nr: crate::registry::generated::Sysnr::from_nr(self.orig_rax),
                args: [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9],
            },
            result: into_syscall_result(self.rax),
            state: ProgramState {
                pc: self.rip,
                sp: self.rsp,
            },
            native: self,
            loader,
            _marker: PhantomData,
        }
    }

    pub fn into_exit(self, loader: NativeRegistersLoader) -> Registers<ExitStop> {
        Registers {
            syscall: SyscallDef {
                nr: crate::registry::generated::Sysnr::from_nr(self.orig_rax),
                args: [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9],
            },
            // At exit, rax is the actual result
            result: into_syscall_result(self.rax),
            state: ProgramState {
                pc: self.rip,
                sp: self.rsp,
            },
            native: self,
            loader,
            _marker: PhantomData,
        }
    }

    pub fn sync_seccomp(&mut self, regs: &Registers<SeccompStop>) {
        self.orig_rax = regs.syscall.nr.kernel_nr();
        self.rdi = regs.syscall.args[0];
        self.rsi = regs.syscall.args[1];
        self.rdx = regs.syscall.args[2];
        self.r10 = regs.syscall.args[3];
        self.r8 = regs.syscall.args[4];
        self.r9 = regs.syscall.args[5];

        // Only update rax if the result was explicitly modified by the handler
        let raw_result = into_raw_native(regs.result);
        if raw_result != self.orig_rax {
            self.rax = raw_result;
        }

        self.rip = regs.state.pc;
        self.rsp = regs.state.sp;
    }

    pub fn sync_entry(&mut self, regs: &Registers<EntryStop>) {
        self.orig_rax = regs.syscall.nr.kernel_nr();
        self.rdi = regs.syscall.args[0];
        self.rsi = regs.syscall.args[1];
        self.rdx = regs.syscall.args[2];
        self.r10 = regs.syscall.args[3];
        self.r8 = regs.syscall.args[4];
        self.r9 = regs.syscall.args[5];

        // Only update rax if the result was explicitly modified by the handler
        let raw_result = into_raw_native(regs.result);
        if raw_result != self.orig_rax {
            self.rax = raw_result;
        }

        self.rip = regs.state.pc;
        self.rsp = regs.state.sp;
    }

    pub fn sync_exit(&mut self, regs: &Registers<ExitStop>) {
        // At exit, we only care about the return value and potential PC/SP changes
        self.rax = into_raw_native(regs.result);
        self.orig_rax = regs.syscall.nr.kernel_nr();

        self.rip = regs.state.pc;
        self.rsp = regs.state.sp;
        // rdi, etc. should generally remain untouched at exit
    }

    pub fn rewind(&mut self) {
        self.rip -= SYSCALL_INSTRUCTION_WIDTH as u64;
    }
}

pub fn load_native_regs(pid: Pid) -> nix::Result<NativeRegisters> {
    let mut regs: NativeRegisters = unsafe { mem::zeroed() };

    Errno::result(unsafe { libc::ptrace(libc::PTRACE_GETREGS, pid.as_raw(), 0, &mut regs) })?;

    Ok(regs)
}

pub fn save_native_regs(pid: Pid, regs: NativeRegisters) -> nix::Result<NativeRegisters> {
    Errno::result(unsafe { libc::ptrace(libc::PTRACE_SETREGS, pid.as_raw(), 0, &regs) })?;

    Ok(regs)
}
