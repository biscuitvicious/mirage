use nix::unistd::Pid;
use std::mem;

use crate::Data;
use crate::tracee::{
    get_syscall_info::{ProgramPointers, SyscallContext},
    process::Registers,
};

#[derive(Data!)]
pub struct NativeBridge {
    pid: Pid,
}

impl NativeBridge {
    pub fn new(pid: Pid) -> Self {
        Self { pid }
    }

    pub fn load_native_regs(&self) -> nix::Result<NativeRegisters> {
        let mut regs: NativeRegisters = unsafe { mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: &mut regs as *mut _ as *mut libc::c_void,
            iov_len: mem::size_of::<NativeRegisters>(),
        };
        unsafe {
            if libc::ptrace(libc::PTRACE_GETREGSET, self.pid.as_raw(), 1, &mut iov) != 0 {
                return Err(nix::Error::last());
            }
        }
        Ok(regs)
    }

    pub fn save_native_regs(&mut self, regs: NativeRegisters) -> nix::Result<NativeRegisters> {
        let mut regs = regs;
        let mut regs_iov = libc::iovec {
            iov_base: &mut regs as *mut _ as *mut libc::c_void,
            iov_len: mem::size_of::<NativeRegisters>(),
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
        Ok(regs)
    }
}

#[repr(C)]
#[derive(Data!)]
pub struct NativeRegisters {
    pub regs: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
}

impl NativeRegisters {
    pub fn update_from(&mut self, regs: Registers) {
        self.regs[8] = regs.syscall.nr;
        self.regs.copy_from_slice(&regs.syscall.args);
        self.sp = regs.pointers.stack;
        self.pc = regs.pointers.cpu;
    }
}

impl From<NativeRegisters> for Registers {
    fn from(regs: NativeRegisters) -> Registers {
        Registers {
            syscall: SyscallContext {
                nr: regs.regs[8],
                args: {
                    let mut result = [0; 6];
                    result.copy_from_slice(&regs.regs[0..6]);
                    result
                },
            },
            return_value: regs.regs[0],
            pointers: ProgramPointers {
                cpu: regs.pc,
                stack: regs.sp,
            },
        }
    }
}

mod tests {
    #[test]
    fn test_aarch64_register_set_logic() {
        let mut regs = NativeRegisters {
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

        assert_eq!(
            Registers {
                syscall: SyscallContext {
                    nr: 221,
                    args: [1, 2, 3, 4, 5, 6],
                },
                return_value: 1,
                pointers: ProgramPointers {
                    cpu: 0x1000,
                    stack: 0x2000,
                }
            },
            Registers::from(regs),
        );
    }
}
