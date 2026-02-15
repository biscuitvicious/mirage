use nix::errno::Errno;
use nix::unistd::Pid;
use std::fmt;
use std::fmt::Debug;
use std::fmt::Formatter;
use std::mem::MaybeUninit;

use crate::{
    Data, Serde,
    types::{Hex, Naked},
};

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
pub struct SyscallDefinition {
    pub nr: u64,
    pub args: [u64; 6],
}

impl SyscallDefinition {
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

impl Debug for SyscallDefinition {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SyscallDefinition")
            .field(&Naked(self.name()))
            .field(&self.args.map(Hex))
            .finish()
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub enum SyscallInfo {
    SyscallEntry {
        state: ProgramState,
        syscall: SyscallDefinition,
    },
    SyscallExit {
        state: ProgramState,
        result: Result<u64, u64>,
    },
    SyscallSeccomp {
        state: ProgramState,
        syscall: SyscallDefinition,
        user_tag: u32,
    },
    None {
        state: ProgramState,
    },
}

impl Debug for SyscallInfo {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            SyscallInfo::SyscallEntry { syscall, state } => f
                .debug_tuple("SyscallEntry")
                .field(syscall)
                .field(state)
                .finish(),
            SyscallInfo::SyscallExit { result, state } => f
                .debug_tuple("SyscallExit")
                .field(result)
                .field(state)
                .finish(),
            SyscallInfo::SyscallSeccomp {
                syscall,
                user_tag,
                state,
            } => f
                .debug_tuple("SyscallSeccomp")
                .field(syscall)
                .field(&Hex(*user_tag as u64))
                .field(state)
                .finish(),
            SyscallInfo::None { state } => f.debug_tuple("None").field(state).finish(),
        }
    }
}

impl From<ptrace_syscall_info> for SyscallInfo {
    fn from(sys_info: ptrace_syscall_info) -> Self {
        match sys_info.op {
            PTRACE_SYSCALL_INFO_ENTRY => {
                let syscall_info_entry = unsafe { sys_info.u.entry }; // union is unsafe

                SyscallInfo::SyscallEntry {
                    syscall: SyscallDefinition {
                        nr: syscall_info_entry.nr,
                        args: syscall_info_entry.args,
                    },
                    state: sys_info.into(),
                }
            }
            PTRACE_SYSCALL_INFO_EXIT => {
                let syscall_info_exit = unsafe { sys_info.u.exit }; // union is unsafe

                SyscallInfo::SyscallExit {
                    result: if syscall_info_exit.is_error == 0 {
                        Ok(syscall_info_exit.rval as u64)
                    } else {
                        Err(-syscall_info_exit.rval as u64) // error code is the negated value
                    },
                    state: sys_info.into(),
                }
            }
            PTRACE_SYSCALL_INFO_SECCOMP => {
                let syscall_info_seccomp = unsafe { sys_info.u.seccomp }; // union is unsafe

                SyscallInfo::SyscallSeccomp {
                    syscall: SyscallDefinition {
                        nr: syscall_info_seccomp.nr,
                        args: syscall_info_seccomp.args,
                    },
                    user_tag: syscall_info_seccomp.ret_data,
                    state: sys_info.into(),
                }
            }
            PTRACE_SYSCALL_INFO_NONE => SyscallInfo::None {
                state: sys_info.into(),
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

pub fn get_syscall_info(pid: Pid) -> nix::Result<ptrace_syscall_info> {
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
        // TODO: Is ret == -errno so we can use Errno:from_raw(-ret as i32) instead?
        Err(Errno::last())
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

#[cfg(test)]
mod tests {
    use super::*;

    // --- SyscallDefinition ---

    #[test]
    fn test_syscall_definition_name_known() {
        let def = SyscallDefinition {
            nr: syscalls::Sysno::openat as u64,
            args: [0; 6],
        };
        assert_eq!(def.name(), "openat");
    }

    #[test]
    fn test_syscall_definition_name_unknown() {
        let def = SyscallDefinition {
            nr: 99999,
            args: [0; 6],
        };
        // Unknown syscalls show their number in parens
        assert_eq!(def.name(), "(99999)");
    }

    #[test]
    fn test_syscall_definition_try_sysno() {
        let def = SyscallDefinition {
            nr: syscalls::Sysno::write as u64,
            args: [0; 6],
        };
        assert_eq!(def.try_sysno(), Some(syscalls::Sysno::write));
    }

    #[test]
    fn test_syscall_definition_try_sysno_invalid() {
        let def = SyscallDefinition {
            nr: u64::MAX,
            args: [0; 6],
        };
        assert_eq!(def.try_sysno(), None);
    }

    #[test]
    fn test_syscall_definition_set_sysno() {
        let mut def = SyscallDefinition {
            nr: syscalls::Sysno::read as u64,
            args: [0; 6],
        };
        def.set_sysno(syscalls::Sysno::getpid);
        assert_eq!(def.nr, syscalls::Sysno::getpid as u64);
        assert_eq!(def.name(), "getpid");
    }

    // --- SyscallInfo::From<ptrace_syscall_info> ---

    fn make_raw_info(op: u8) -> ptrace_syscall_info {
        unsafe { std::mem::zeroed::<ptrace_syscall_info>() }.apply(|i| i.op = op)
    }

    trait Apply: Sized {
        fn apply<F: FnOnce(&mut Self)>(mut self, f: F) -> Self {
            f(&mut self);
            self
        }
    }
    impl Apply for ptrace_syscall_info {}

    #[test]
    fn test_from_entry() {
        let mut raw = make_raw_info(PTRACE_SYSCALL_INFO_ENTRY);
        raw.instruction_pointer = 0x1234;
        raw.stack_pointer = 0x5678;
        unsafe {
            raw.u.entry.nr = syscalls::Sysno::openat as u64;
            raw.u.entry.args[0] = 42;
        }

        let info: SyscallInfo = raw.into();
        match info {
            SyscallInfo::SyscallEntry { state, syscall } => {
                assert_eq!(state.pc, 0x1234);
                assert_eq!(state.sp, 0x5678);
                assert_eq!(syscall.nr, syscalls::Sysno::openat as u64);
                assert_eq!(syscall.args[0], 42);
            }
            _ => panic!("Expected SyscallEntry"),
        }
    }

    #[test]
    #[allow(unused_unsafe)]
    fn test_from_exit_success() {
        let mut raw = make_raw_info(PTRACE_SYSCALL_INFO_EXIT);
        unsafe {
            raw.u.exit.rval = 42;
            raw.u.exit.is_error = 0;
        }

        let info: SyscallInfo = raw.into();
        match info {
            SyscallInfo::SyscallExit { result, .. } => {
                assert_eq!(result, Ok(42));
            }
            _ => panic!("Expected SyscallExit"),
        }
    }

    #[test]
    #[allow(unused_unsafe)]
    fn test_from_exit_error() {
        let mut raw = make_raw_info(PTRACE_SYSCALL_INFO_EXIT);
        unsafe {
            raw.u.exit.rval = -2; // ENOENT
            raw.u.exit.is_error = 1;
        }

        let info: SyscallInfo = raw.into();
        match info {
            SyscallInfo::SyscallExit { result, .. } => {
                assert_eq!(result, Err(2)); // negated
            }
            _ => panic!("Expected SyscallExit"),
        }
    }

    #[test]
    #[allow(unused_unsafe)]
    fn test_from_seccomp() {
        let mut raw = make_raw_info(PTRACE_SYSCALL_INFO_SECCOMP);
        unsafe {
            raw.u.seccomp.nr = syscalls::Sysno::write as u64;
            raw.u.seccomp.ret_data = 0xBEEF;
        }

        let info: SyscallInfo = raw.into();
        match info {
            SyscallInfo::SyscallSeccomp {
                syscall, user_tag, ..
            } => {
                assert_eq!(syscall.nr, syscalls::Sysno::write as u64);
                assert_eq!(user_tag, 0xBEEF);
            }
            _ => panic!("Expected SyscallSeccomp"),
        }
    }

    #[test]
    fn test_from_none() {
        let raw = make_raw_info(PTRACE_SYSCALL_INFO_NONE);
        let info: SyscallInfo = raw.into();
        match info {
            SyscallInfo::None { .. } => {}
            _ => panic!("Expected SyscallInfo::None"),
        }
    }

    #[test]
    #[should_panic(expected = "Illegal state: Unexpected syscall info op")]
    fn test_from_invalid_op_panics() {
        let raw = make_raw_info(255);
        let _: SyscallInfo = raw.into();
    }

    // --- ProgramState ---

    #[test]
    fn test_program_state_debug_uses_hex() {
        let state = ProgramState {
            pc: 0xDEAD,
            sp: 0xBEEF,
        };
        let dbg = format!("{:?}", state);
        assert!(dbg.contains("0xdead"), "Debug should use hex: {}", dbg);
        assert!(dbg.contains("0xbeef"), "Debug should use hex: {}", dbg);
    }
}
