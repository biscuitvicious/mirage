use anyhow::format_err;
use log::error;
use nix::errno::Errno;
use nix::unistd::Pid;
use std::mem::MaybeUninit;

use crate::tracer::{ProgramPointers, SyscallContext, SyscallState};

#[cfg(target_arch = "aarch64")]
const PTRACE_GET_SYSCALL_INFO: i32 = 0x420e;

#[cfg(target_arch = "x86_64")]
const PTRACE_GET_SYSCALL_INFO: u32 = 0x420e;

// Operation constants
pub const PTRACE_SYSCALL_INFO_NONE: u8 = 0;
pub const PTRACE_SYSCALL_INFO_ENTRY: u8 = 1;
pub const PTRACE_SYSCALL_INFO_EXIT: u8 = 2;
pub const PTRACE_SYSCALL_INFO_SECCOMP: u8 = 3;

impl Into<ProgramPointers> for ptrace_syscall_info {
    fn into(self) -> ProgramPointers {
        ProgramPointers {
            cpu: self.instruction_pointer,
            stack: self.stack_pointer,
        }
    }
}

impl SyscallState {
    pub fn get(pid: Pid) -> anyhow::Result<SyscallState> {
        let syscall_info = Self::get_syscall_info(pid)?;

        match syscall_info.op {
            PTRACE_SYSCALL_INFO_ENTRY => {
                let syscall_info_entry = unsafe { syscall_info.u.entry }; // union is unsafe

                Ok(SyscallState::Entry {
                    syscall: SyscallContext {
                        nr: syscall_info_entry.nr,
                        args: syscall_info_entry.args,
                    },
                    pointers: syscall_info.into(),
                })
            }
            PTRACE_SYSCALL_INFO_EXIT => {
                let syscall_info_exit = unsafe { syscall_info.u.exit }; // union is unsafe

                Ok(SyscallState::Exit {
                    result: if syscall_info_exit.is_error == 0 {
                        Ok(syscall_info_exit.rval as u64)
                    } else {
                        Err(-syscall_info_exit.rval as u64) // error code is the negated value
                    },
                    pointers: syscall_info.into(),
                })
            }
            PTRACE_SYSCALL_INFO_SECCOMP => {
                let syscall_info_seccomp = unsafe { syscall_info.u.seccomp }; // union is unsafe

                Ok(SyscallState::Seccomp {
                    syscall: SyscallContext {
                        nr: syscall_info_seccomp.nr,
                        args: syscall_info_seccomp.args,
                    },
                    user_tag: syscall_info_seccomp.ret_data,
                    pointers: syscall_info.into(),
                })
            }
            PTRACE_SYSCALL_INFO_NONE => Ok(SyscallState::None {
                pointers: syscall_info.into(),
            }),
            _ => Err(format_err!(Errno::EINVAL)),
        }
    }

    fn get_syscall_info(pid: Pid) -> anyhow::Result<ptrace_syscall_info> {
        let mut info = MaybeUninit::<ptrace_syscall_info>::uninit();
        let size = std::mem::size_of::<ptrace_syscall_info>();

        let ret = unsafe {
            libc::ptrace(
                PTRACE_GET_SYSCALL_INFO,
                pid,
                size as *mut libc::c_void,
                info.as_mut_ptr() as *mut libc::c_void,
            )
        };

        if ret < 0 {
            error!(
                "failed to get syscall info for {:?}: error code: ({})",
                pid, -ret
            );
            Err(format_err!(Errno::EFAULT))
        } else {
            Ok(unsafe { info.assume_init() })
        }
    }
}

#[repr(C)]
#[allow(non_camel_case_types)]
#[derive(Copy, Clone)]
pub struct ptrace_syscall_info {
    pub op: u8,
    pub pad: [u8; 3],
    pub arch: u32,
    pub instruction_pointer: u64,
    pub stack_pointer: u64,
    pub u: ptrace_syscall_info_data,
}

#[repr(C)]
#[allow(non_camel_case_types)]
#[derive(Copy, Clone)]
pub union ptrace_syscall_info_data {
    pub entry: ptrace_syscall_info_entry,
    pub exit: ptrace_syscall_info_exit,
    pub seccomp: ptrace_syscall_info_seccomp,
}

#[repr(C)]
#[allow(non_camel_case_types)]
#[derive(Debug, Copy, Clone)]
pub struct ptrace_syscall_info_entry {
    pub nr: u64,
    pub args: [u64; 6],
}

#[repr(C)]
#[allow(non_camel_case_types)]
#[derive(Debug, Copy, Clone)]
pub struct ptrace_syscall_info_exit {
    pub rval: i64,
    pub is_error: u8,
}

#[repr(C)]
#[allow(non_camel_case_types)]
#[derive(Debug, Copy, Clone)]
pub struct ptrace_syscall_info_seccomp {
    pub nr: u64,
    pub args: [u64; 6],
    pub ret_data: u32,
}
