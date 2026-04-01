use nix::errno::Errno;
use nix::unistd::Pid;
use std::marker::PhantomData;
use std::mem;

use crate::{
    Data, Serde,
    tracee::{
        get_syscall_info::{ProgramState, SyscallDefinition},
        registers::{Registers, SyscallEntry, SyscallExit},
    },
};

pub const SYSCALL_INSTRUCTION_WIDTH: usize = 4;

pub fn load_native_regs(pid: Pid) -> nix::Result<NativeRegisters> {
    let mut regs: NativeRegisters = unsafe { mem::zeroed() };

    let mut iov = libc::iovec {
        iov_base: &mut regs as *mut _ as *mut libc::c_void,
        iov_len: 34 * 8, // 31 (regs) + sp + pc + pstate
    };
    Errno::result(unsafe { libc::ptrace(libc::PTRACE_GETREGSET, pid.as_raw(), 1, &mut iov) })?;

    let mut iov_x0 = libc::iovec {
        iov_base: &mut regs.orig_x0 as *mut _ as *mut libc::c_void,
        iov_len: 8,
    };
    Errno::result(unsafe {
        libc::ptrace(libc::PTRACE_GETREGSET, pid.as_raw(), 0x404, &mut iov_x0)
    })?;

    Ok(regs)
}

pub fn save_native_regs(pid: Pid, regs: NativeRegisters) -> nix::Result<NativeRegisters> {
    let mut regs_copy = regs;
    let mut iov_main = libc::iovec {
        iov_base: &mut regs_copy as *mut _ as *mut libc::c_void,
        iov_len: 34 * 8, // 31 regs + sp + pc + pstate
    };
    Errno::result(unsafe { libc::ptrace(libc::PTRACE_SETREGSET, pid.as_raw(), 1, &mut iov_main) })?;

    let mut iov_x0 = libc::iovec {
        iov_base: &regs.orig_x0 as *const _ as *mut libc::c_void,
        iov_len: 8,
    };
    Errno::result(unsafe {
        libc::ptrace(libc::PTRACE_SETREGSET, pid.as_raw(), 0x404, &mut iov_x0)
    })?;

    let sys_nr = regs.regs[8] as u32;
    let mut iov_sys = libc::iovec {
        iov_base: &sys_nr as *const _ as *mut libc::c_void,
        iov_len: 4,
    };
    Errno::result(unsafe {
        libc::ptrace(libc::PTRACE_SETREGSET, pid.as_raw(), 0x404, &mut iov_sys)
    })?;

    Ok(regs)
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Debug)]
pub struct NativeRegisters {
    pub regs: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
    pub orig_x0: u64, // Save arg0 at syscall post-exit
}

impl NativeRegisters {
    pub fn into_entry(self) -> Registers<SyscallEntry> {
        Registers {
            syscall: SyscallDefinition {
                nr: self.regs[8], // x8 is syscall number on ARM
                args: {
                    let mut args = [0u64; 6];
                    args.copy_from_slice(&self.regs[0..6]);
                    args
                },
            },
            result: Ok(self.regs[0]), // Identical to arg0 at entry
            state: ProgramState {
                pc: self.pc,
                sp: self.sp,
            },
            native: self,
            _marker: PhantomData,
        }
    }

    pub fn into_exit(self) -> Registers<SyscallExit> {
        Registers {
            syscall: SyscallDefinition {
                nr: self.regs[8],
                args: {
                    let mut args = [0u64; 6];
                    // At exit, x0 is return value. We restore arg0 from orig_x0.
                    args[0] = self.orig_x0;
                    args[1..6].copy_from_slice(&self.regs[1..6]);
                    args
                },
            },
            result: if (self.regs[0] as i64) >= 0 {
                Ok(self.regs[0])
            } else {
                Err(-(self.regs[0] as i64) as u64)
            },
            state: ProgramState {
                pc: self.pc,
                sp: self.sp,
            },
            native: self,
            _marker: PhantomData,
        }
    }

    pub fn sync_entry(&mut self, regs: Registers<SyscallEntry>) {
        self.regs[8] = regs.syscall.nr;
        self.regs[0..6].copy_from_slice(&regs.syscall.args);

        // IMPORTANT: Update orig_x0 so the kernel can restart the
        // syscall correctly if interrupted by a signal
        self.orig_x0 = regs.syscall.args[0];

        self.pc = regs.state.pc;
        self.sp = regs.state.sp;
    }

    pub fn sync_exit(&mut self, regs: Registers<SyscallExit>) {
        self.regs[0] = regs.result.unwrap_or_else(|e| -(e as i64) as u64);
        self.regs[8] = regs.syscall.nr;
        self.pc = regs.state.pc;
        self.sp = regs.state.sp;
    }
}
