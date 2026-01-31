use anyhow::format_err;
use nix::errno::Errno;
use nix::unistd::Pid;
use std::fmt;
use std::fmt::Debug;
use std::fmt::Formatter;
use std::mem::MaybeUninit;
use tracing::error;

use crate::types::Hex;

#[cfg(target_arch = "aarch64")]
const PTRACE_GET_SYSCALL_INFO: i32 = 0x420e;

#[cfg(target_arch = "x86_64")]
const PTRACE_GET_SYSCALL_INFO: u32 = 0x420e;

// Operation constants
pub const PTRACE_SYSCALL_INFO_NONE: u8 = 0;
pub const PTRACE_SYSCALL_INFO_ENTRY: u8 = 1;
pub const PTRACE_SYSCALL_INFO_EXIT: u8 = 2;
pub const PTRACE_SYSCALL_INFO_SECCOMP: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ProgramPointers {
    pub cpu: u64,
    pub stack: u64,
}

impl Debug for ProgramPointers {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProgramPointers")
            .field("cpu", &Hex(self.cpu))
            .field("stack", &Hex(self.stack))
            .finish()
    }
}

impl Into<ProgramPointers> for ptrace_syscall_info {
    fn into(self) -> ProgramPointers {
        ProgramPointers {
            cpu: self.instruction_pointer,
            stack: self.stack_pointer,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SyscallContext {
    pub nr: u64,
    pub args: [u64; 6],
}

impl SyscallContext {
    pub fn try_sysno(&self) -> Option<syscalls::Sysno> {
        syscalls::Sysno::new(self.nr as usize)
    }

    pub fn set_sysno(&mut self, sysno: syscalls::Sysno) {
        self.nr = sysno as u64;
    }
}

impl Debug for SyscallContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SyscallContext")
            .field(&self.nr)
            .field(&self.args.map(Hex))
            .finish()
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub enum SyscallState {
    Entry {
        syscall: SyscallContext,
        pointers: ProgramPointers,
    },
    Exit {
        result: Result<u64, u64>,
        pointers: ProgramPointers,
    },
    Seccomp {
        syscall: SyscallContext,
        user_tag: u32,
        pointers: ProgramPointers,
    },
    None {
        pointers: ProgramPointers,
    },
}

impl Debug for SyscallState {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            SyscallState::Entry { syscall, pointers } => f
                .debug_tuple("Entry")
                .field(syscall)
                .field(pointers)
                .finish(),
            SyscallState::Exit { result, pointers } => {
                f.debug_tuple("Exit").field(result).field(pointers).finish()
            }
            SyscallState::Seccomp {
                syscall,
                user_tag,
                pointers,
            } => f
                .debug_tuple("Seccomp")
                .field(syscall)
                .field(&Hex(*user_tag as u64))
                .field(pointers)
                .finish(),
            SyscallState::None { pointers } => f.debug_tuple("None").field(pointers).finish(),
        }
    }
}

impl SyscallState {
    pub fn load(pid: Pid) -> anyhow::Result<SyscallState> {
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
