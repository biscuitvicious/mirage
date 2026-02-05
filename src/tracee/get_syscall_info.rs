use anyhow::format_err;
use nix::errno::Errno;
use nix::unistd::Pid;
use std::fmt;
use std::fmt::Debug;
use std::fmt::Formatter;
use std::mem::MaybeUninit;

use crate::Data;
use crate::Serde;
use crate::types::Hex;
use crate::types::Naked;

#[cfg(target_arch = "aarch64")]
const PTRACE_GET_SYSCALL_INFO: i32 = 0x420e;

#[cfg(target_arch = "x86_64")]
const PTRACE_GET_SYSCALL_INFO: u32 = 0x420e;

// Operation constants
pub const PTRACE_SYSCALL_INFO_NONE: u8 = 0;
pub const PTRACE_SYSCALL_INFO_ENTRY: u8 = 1;
pub const PTRACE_SYSCALL_INFO_EXIT: u8 = 2;
pub const PTRACE_SYSCALL_INFO_SECCOMP: u8 = 3;

#[derive(Data!, Serde!, Default)]
pub struct ProgramState {
    pub pc: u64,
    pub sp: u64,
}

impl Debug for ProgramState {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProgramState")
            .field("pc", &Hex(self.pc))
            .field("sp", &Hex(self.sp))
            .finish()
    }
}

impl Into<ProgramState> for ptrace_syscall_info {
    fn into(self) -> ProgramState {
        ProgramState {
            pc: self.instruction_pointer,
            sp: self.stack_pointer,
        }
    }
}

#[derive(Data!, Serde!, Default)]
pub struct SyscallInvocation {
    pub nr: u64,
    pub args: [u64; 6],
}

impl SyscallInvocation {
    pub fn name(&self) -> String {
        self.try_sysno()
            .map_or_else(|| format!("({})", self.nr), |no| no.name().to_string())
    }

    pub fn try_sysno(&self) -> Option<syscalls::Sysno> {
        syscalls::Sysno::new(self.nr as usize)
    }

    pub fn set_sysno(&mut self, sysno: syscalls::Sysno) {
        self.nr = sysno as u64;
    }
}

impl Debug for SyscallInvocation {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SyscallInvocation")
            .field(&Naked(self.name()))
            .field(&self.args.map(Hex))
            .finish()
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub enum SyscallInfo {
    Entry {
        syscall: SyscallInvocation,
        pointers: ProgramState,
    },
    Exit {
        result: Result<u64, u64>,
        pointers: ProgramState,
    },
    Seccomp {
        syscall: SyscallInvocation,
        user_tag: u32,
        pointers: ProgramState,
    },
    None {
        pointers: ProgramState,
    },
}

impl Debug for SyscallInfo {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            SyscallInfo::Entry { syscall, pointers } => f
                .debug_tuple("Entry")
                .field(syscall)
                .field(pointers)
                .finish(),
            SyscallInfo::Exit { result, pointers } => {
                f.debug_tuple("Exit").field(result).field(pointers).finish()
            }
            SyscallInfo::Seccomp {
                syscall,
                user_tag,
                pointers,
            } => f
                .debug_tuple("Seccomp")
                .field(syscall)
                .field(&Hex(*user_tag as u64))
                .field(pointers)
                .finish(),
            SyscallInfo::None { pointers } => f.debug_tuple("None").field(pointers).finish(),
        }
    }
}

impl From<ptrace_syscall_info> for SyscallInfo {
    fn from(sys_info: ptrace_syscall_info) -> Self {
        match sys_info.op {
            PTRACE_SYSCALL_INFO_ENTRY => {
                let syscall_info_entry = unsafe { sys_info.u.entry }; // union is unsafe

                SyscallInfo::Entry {
                    syscall: SyscallInvocation {
                        nr: syscall_info_entry.nr,
                        args: syscall_info_entry.args,
                    },
                    pointers: sys_info.into(),
                }
            }
            PTRACE_SYSCALL_INFO_EXIT => {
                let syscall_info_exit = unsafe { sys_info.u.exit }; // union is unsafe

                SyscallInfo::Exit {
                    result: if syscall_info_exit.is_error == 0 {
                        Ok(syscall_info_exit.rval as u64)
                    } else {
                        Err(-syscall_info_exit.rval as u64) // error code is the negated value
                    },
                    pointers: sys_info.into(),
                }
            }
            PTRACE_SYSCALL_INFO_SECCOMP => {
                let syscall_info_seccomp = unsafe { sys_info.u.seccomp }; // union is unsafe

                SyscallInfo::Seccomp {
                    syscall: SyscallInvocation {
                        nr: syscall_info_seccomp.nr,
                        args: syscall_info_seccomp.args,
                    },
                    user_tag: syscall_info_seccomp.ret_data,
                    pointers: sys_info.into(),
                }
            }
            PTRACE_SYSCALL_INFO_NONE => SyscallInfo::None {
                pointers: sys_info.into(),
            },
            unrecognized_op => panic!(
                "Illegal state: Unexpected syscall info op: {} (expected one of: {:?})",
                unrecognized_op,
                [
                    PTRACE_SYSCALL_INFO_NONE,
                    PTRACE_SYSCALL_INFO_ENTRY,
                    PTRACE_SYSCALL_INFO_EXIT,
                    PTRACE_SYSCALL_INFO_SECCOMP,
                ],
            ),
        }
    }
}

pub fn get_syscall_info(pid: Pid) -> anyhow::Result<ptrace_syscall_info> {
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
        Err(format_err!("{}", Errno::last()))
    } else {
        Ok(unsafe { info.assume_init() })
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
