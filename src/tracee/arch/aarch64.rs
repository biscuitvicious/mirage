use std::marker::PhantomData;

use crate::tracee::{
    into_raw_native, into_syscall_result,
    native::NativeRegistersLoader,
    registers::{EntryStop, ExitStop, Registers, SeccompStop},
    syscall_info::{ProgramState, Syscall},
};
use nix::{errno::Errno, unistd::Pid};

pub const SYSCALL_INSTRUCTION_WIDTH: usize = 4;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Debug)]
pub struct NativeRegisters {
    pub regs: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
    /// Saved value of x0 from before the kernel clobbered it with the return
    /// value.
    ///
    /// Read via `PTRACE_GETREGSET(NT_ARM_SYSTEM_CALL)` (regset 0x404), written
    /// back via `PTRACE_SETREGSET(0x404)` in `save_native_regs`. The kernel
    /// uses this to restart the syscall correctly if interrupted by a
    /// signal.
    ///
    /// At exit, `into_exit()` restores `args[0]` from `orig_x0` so that exit
    /// handlers can access the original first argument (e.g., the path pointer
    /// for `openat`) even though the kernel has overwritten x0 with the
    /// return value.
    pub orig_x0: u64,
}

impl NativeRegisters {
    pub fn into_seccomp(self, loader: NativeRegistersLoader) -> Registers<SeccompStop> {
        Registers {
            syscall: Syscall {
                nr: crate::registry::generated::Sysnr::from_nr(self.regs[8]), /* x8 is syscall
                                                                               * number on ARM */
                args: {
                    let mut args = [0u64; 6];
                    args.copy_from_slice(&self.regs[0..6]);
                    args
                },
            },
            result: into_syscall_result(self.regs[0]), // Identical to arg0 at entry
            state: ProgramState {
                pc: self.pc,
                sp: self.sp,
            },
            native: self,
            loader,
            _marker: PhantomData,
        }
    }

    pub fn into_entry(self, loader: NativeRegistersLoader) -> Registers<EntryStop> {
        Registers {
            syscall: Syscall {
                nr: crate::registry::generated::Sysnr::from_nr(self.regs[8]), /* x8 is syscall
                                                                               * number on ARM */
                args: {
                    let mut args = [0u64; 6];
                    args.copy_from_slice(&self.regs[0..6]);
                    args
                },
            },
            result: into_syscall_result(self.regs[0]), // Identical to arg0 at entry
            state: ProgramState {
                pc: self.pc,
                sp: self.sp,
            },
            native: self,
            loader,
            _marker: PhantomData,
        }
    }

    pub fn into_exit(self, loader: NativeRegistersLoader) -> Registers<ExitStop> {
        Registers {
            syscall: Syscall {
                nr: crate::registry::generated::Sysnr::from_nr(self.regs[8]),
                args: {
                    let mut args = [0u64; 6];
                    // At exit, x0 is return value. We restore arg0 from orig_x0.
                    args[0] = self.orig_x0;
                    args[1..6].copy_from_slice(&self.regs[1..6]);
                    args
                },
            },
            result: into_syscall_result(self.regs[0]),
            state: ProgramState {
                pc: self.pc,
                sp: self.sp,
            },
            native: self,
            loader,
            _marker: PhantomData,
        }
    }

    pub fn sync_seccomp(&mut self, regs: &Registers<SeccompStop>) {
        self.regs[8] = regs.syscall.nr.id();
        self.regs[0..6].copy_from_slice(&regs.syscall.args);

        // Update orig_x0 so the kernel can restart the syscall correctly
        // if interrupted by a signal. Written back via PTRACE_SETREGSET(0x404).
        self.orig_x0 = regs.syscall.args[0];

        self.pc = regs.state.pc;
        self.sp = regs.state.sp;
    }

    pub fn sync_entry(&mut self, regs: &Registers<EntryStop>) {
        self.regs[8] = regs.syscall.nr.id();
        self.regs[0..6].copy_from_slice(&regs.syscall.args);

        // Update orig_x0 so the kernel can restart the syscall correctly
        // if interrupted by a signal. Written back via PTRACE_SETREGSET(0x404).
        self.orig_x0 = regs.syscall.args[0];

        self.pc = regs.state.pc;
        self.sp = regs.state.sp;
    }

    pub fn sync_exit(&mut self, regs: &Registers<ExitStop>) {
        self.regs[0] = into_raw_native(regs.result);
        self.regs[8] = regs.syscall.nr.id();
        self.pc = regs.state.pc;
        self.sp = regs.state.sp;
    }

    pub fn rewind(&mut self) {
        self.pc -= SYSCALL_INSTRUCTION_WIDTH as u64;
    }
}

pub fn load_native_regs(pid: Pid) -> nix::Result<NativeRegisters> {
    let mut main_buf = [0u64; 34];
    let mut iov_main = libc::iovec {
        iov_base: main_buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: 34 * 8,
    };
    Errno::result(unsafe { libc::ptrace(libc::PTRACE_GETREGSET, pid.as_raw(), 1, &mut iov_main) })?;

    let mut syscall_buf = [0u8; 16];
    let mut iov_syscall = libc::iovec {
        iov_base: syscall_buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: syscall_buf.len(),
    };
    Errno::result(unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGSET,
            pid.as_raw(),
            0x404,
            &mut iov_syscall,
        )
    })?;

    let mut regs = [0u64; 31];
    regs.copy_from_slice(&main_buf[0..31]);

    Ok(NativeRegisters {
        regs,
        sp: main_buf[31],
        pc: main_buf[32],
        pstate: main_buf[33],
        orig_x0: u64::from_ne_bytes(syscall_buf[0..8].try_into().unwrap()),
    })
}

pub fn save_native_regs(pid: Pid, regs: NativeRegisters) -> nix::Result<NativeRegisters> {
    let mut main_buf = [0u64; 34];
    main_buf[0..31].copy_from_slice(&regs.regs);
    main_buf[31] = regs.sp;
    main_buf[32] = regs.pc;
    main_buf[33] = regs.pstate;

    let mut iov_main = libc::iovec {
        iov_base: main_buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: 34 * 8,
    };
    Errno::result(unsafe { libc::ptrace(libc::PTRACE_SETREGSET, pid.as_raw(), 1, &mut iov_main) })?;

    // On aarch64, we must explicitly set the syscall number in NT_ARM_SYSTEM_CALL
    // (0x404) regset. The kernel re-reads the syscall number from this regset
    // upon resuming from a syscall/seccomp stop.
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
