use std::{
    fmt::{self, Debug, Formatter},
    mem::MaybeUninit,
};

use nix::{errno::Errno, unistd::Pid};

use crate::registry::generated::Sysnr;
use util::fmt::{Hex, Raw};

use crate::tracee::{SyscallResult, arch::SYSCALL_INSTRUCTION_WIDTH, into_syscall_result};

#[cfg(any(target_os = "android", target_env = "musl"))]
const PTRACE_GET_SYSCALL_INFO: i32 = 0x420e;

#[cfg(all(not(target_os = "android"), not(target_env = "musl")))]
const PTRACE_GET_SYSCALL_INFO: u32 = 0x420e;

pub const PTRACE_SYSCALL_INFO_NONE: u8 = 0;
pub const PTRACE_SYSCALL_INFO_ENTRY: u8 = 1;
pub const PTRACE_SYSCALL_INFO_EXIT: u8 = 2;
pub const PTRACE_SYSCALL_INFO_SECCOMP: u8 = 3;

pub fn get_syscall_info(pid: Pid) -> nix::Result<SyscallInfo> {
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

    if ret == -1 {
        Err(Errno::last())
    } else {
        Ok(unsafe { info.assume_init() }.into())
    }
}

#[derive(Copy, Clone, Eq, PartialEq)]
pub struct SyscallInfo {
    pub stage: SyscallStage,
    pub state: ProgramState,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum SyscallStage {
    Entry { sys: Syscall },
    Seccomp { sys: Syscall, tag: u32 },
    Exit { ret: SyscallResult },
    None,
}

impl Debug for SyscallInfo {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self.stage {
            SyscallStage::Entry { sys } => f
                .debug_struct("EntryStop")
                .field("sys", &sys)
                .field("pc", &Hex(self.state.pc))
                .field("sp", &Hex(self.state.sp))
                .finish(),
            SyscallStage::Seccomp { sys, tag } => f
                .debug_struct("SeccompStop")
                .field("sys", &sys)
                .field("tag", &Hex(tag as u64))
                .field("pc", &Hex(self.state.pc))
                .field("sp", &Hex(self.state.sp))
                .finish(),
            SyscallStage::Exit { ret } => {
                let ret_fmt: &dyn Debug = match ret {
                    Ok(x) => &Hex(x),
                    Err(e) => &Raw(format!("{:?}", e)),
                };

                f.debug_struct("ExitStop")
                    .field("ret", ret_fmt)
                    .field("pc", &Hex(self.state.pc))
                    .field("sp", &Hex(self.state.sp))
                    .finish()
            }
            SyscallStage::None => f
                .debug_struct("None")
                .field("pc", &Hex(self.state.pc))
                .field("sp", &Hex(self.state.sp))
                .finish(),
        }
    }
}

impl SyscallInfo {
    pub fn syscall(&self) -> Option<Syscall> {
        match self.stage {
            SyscallStage::Entry { sys } | SyscallStage::Seccomp { sys, .. } => Some(sys),
            SyscallStage::Exit { .. } | SyscallStage::None => None,
        }
    }

    pub fn sysnr(&self) -> Sysnr {
        self.syscall().map(|s| s.nr).unwrap_or(Sysnr::undefined)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Syscall {
    pub nr: Sysnr,
    pub args: [u64; 6],
}

impl Syscall {
    pub fn name(&self) -> String {
        format!("{}", self.nr)
    }
}

impl Debug for Syscall {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple(&self.name())
            .field(&Hex(self.args[0]))
            .field(&Hex(self.args[1]))
            .field(&Hex(self.args[2]))
            .field(&Hex(self.args[3]))
            .field(&Hex(self.args[4]))
            .field(&Hex(self.args[5]))
            .finish()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ProgramState {
    pub pc: u64,
    pub sp: u64,
}

impl ProgramState {
    pub fn rewind(&mut self) {
        self.pc -= SYSCALL_INSTRUCTION_WIDTH as u64;
    }
}

impl Debug for ProgramState {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entry(&Raw("pc".into()), &Hex(self.pc))
            .entry(&Raw("sp".into()), &Hex(self.sp))
            .finish()
    }
}

impl From<ptrace_syscall_info> for ProgramState {
    fn from(val: ptrace_syscall_info) -> Self {
        ProgramState {
            pc: val.instruction_pointer,
            sp: val.stack_pointer,
        }
    }
}

impl From<ptrace_syscall_info> for SyscallInfo {
    fn from(sys_info: ptrace_syscall_info) -> Self {
        match sys_info.op {
            PTRACE_SYSCALL_INFO_ENTRY => {
                let syscall_info_entry = unsafe { sys_info.u.entry };

                SyscallInfo {
                    stage: SyscallStage::Entry {
                        sys: Syscall {
                            nr: Sysnr::from_nr(syscall_info_entry.nr),
                            args: syscall_info_entry.args,
                        },
                    },
                    state: sys_info.into(),
                }
            }
            PTRACE_SYSCALL_INFO_EXIT => {
                let syscall_info_exit = unsafe { sys_info.u.exit };

                SyscallInfo {
                    stage: SyscallStage::Exit {
                        ret: if syscall_info_exit.is_error == 0 {
                            Ok(syscall_info_exit.rval as u64)
                        } else {
                            into_syscall_result(syscall_info_exit.rval as u64)
                        },
                    },
                    state: sys_info.into(),
                }
            }
            PTRACE_SYSCALL_INFO_SECCOMP => {
                let syscall_info_seccomp = unsafe { sys_info.u.seccomp };

                SyscallInfo {
                    stage: SyscallStage::Seccomp {
                        sys: Syscall {
                            nr: Sysnr::from_nr(syscall_info_seccomp.nr),
                            args: syscall_info_seccomp.args,
                        },
                        tag: syscall_info_seccomp.ret_data,
                    },
                    state: sys_info.into(),
                }
            }
            PTRACE_SYSCALL_INFO_NONE => SyscallInfo {
                stage: SyscallStage::None,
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

    #[test]
    fn test_syscall_name_known() {
        let syscall = Syscall {
            nr: Sysnr::openat,
            args: [0; 6],
        };
        assert_eq!(syscall.name(), "openat");
    }

    #[test]
    fn test_syscall_name_unknown() {
        let syscall = Syscall {
            nr: Sysnr::raw(99999),
            args: [0; 6],
        };
        assert_eq!(syscall.name(), "<raw[99999]>");
    }

    #[test]
    fn test_syscall_name_suppressed() {
        let syscall = Syscall {
            nr: Sysnr::suppressed,
            args: [0; 6],
        };
        assert_eq!(syscall.name(), "<suppressed>");
    }
    #[test]
    fn test_syscall_name_undefined() {
        let syscall = Syscall {
            nr: Sysnr::undefined,
            args: [0; 6],
        };
        assert_eq!(syscall.name(), "<undefined>");
    }

    #[test]
    fn test_from_entry() {
        let mut raw = unsafe { std::mem::zeroed::<ptrace_syscall_info>() };
        raw.op = PTRACE_SYSCALL_INFO_ENTRY;
        raw.instruction_pointer = 0x1234;
        raw.stack_pointer = 0x5678;
        unsafe {
            raw.u.entry.nr = Sysnr::openat.kernel_nr();
            raw.u.entry.args[0] = 42;
        }

        let info: SyscallInfo = raw.into();
        match info {
            SyscallInfo {
                stage: SyscallStage::Entry { sys },
                state,
            } => {
                assert_eq!(sys.nr, Sysnr::openat);
                assert_eq!(sys.args[0], 42);
                assert_eq!(state.pc, 0x1234);
                assert_eq!(state.sp, 0x5678);
            }
            _ => panic!("Expected SyscallEntry"),
        }
    }

    #[test]
    fn test_from_exit_success() {
        let mut raw = unsafe { std::mem::zeroed::<ptrace_syscall_info>() };
        raw.op = PTRACE_SYSCALL_INFO_EXIT;
        raw.u.exit.rval = 42;
        raw.u.exit.is_error = 0;

        let info: SyscallInfo = raw.into();
        match info {
            SyscallInfo {
                stage: SyscallStage::Exit { ret },
                ..
            } => {
                assert_eq!(ret, Ok(42));
            }
            _ => panic!("Expected SyscallExit"),
        }
    }

    #[test]
    fn test_from_exit_error() {
        let mut raw = unsafe { std::mem::zeroed::<ptrace_syscall_info>() };
        raw.op = PTRACE_SYSCALL_INFO_EXIT;
        raw.u.exit.rval = -2;
        raw.u.exit.is_error = 1;

        let info: SyscallInfo = raw.into();
        match info {
            SyscallInfo {
                stage: SyscallStage::Exit { ret },
                ..
            } => {
                assert_eq!(ret, Err(Errno::ENOENT));
            }
            _ => panic!("Expected SyscallExit"),
        }
    }

    #[test]
    fn test_from_seccomp() {
        let mut raw = unsafe { std::mem::zeroed::<ptrace_syscall_info>() };
        raw.op = PTRACE_SYSCALL_INFO_SECCOMP;
        raw.u.seccomp.nr = Sysnr::write.kernel_nr();
        raw.u.seccomp.ret_data = 0xBEEF;

        let info: SyscallInfo = raw.into();
        match info {
            SyscallInfo {
                stage: SyscallStage::Seccomp { sys, tag },
                ..
            } => {
                assert_eq!(sys.nr, Sysnr::write);
                assert_eq!(tag, 0xBEEF);
            }
            _ => panic!("Expected SyscallSeccomp"),
        }
    }

    #[test]
    fn test_from_none() {
        let raw = unsafe {
            let mut r = std::mem::zeroed::<ptrace_syscall_info>();
            r.op = PTRACE_SYSCALL_INFO_NONE;
            r
        };
        let info: SyscallInfo = raw.into();
        match info {
            SyscallInfo {
                stage: SyscallStage::None,
                ..
            } => {}
            _ => panic!("Expected None"),
        }
    }

    #[test]
    #[should_panic(expected = "Illegal state: Unexpected syscall info op")]
    fn test_from_invalid_op_panics() {
        let mut raw = unsafe { std::mem::zeroed::<ptrace_syscall_info>() };
        raw.op = 255;
        let _: SyscallInfo = raw.into();
    }

    #[test]
    fn test_program_state_debug_uses_hex() {
        let state = ProgramState {
            pc: 0xDEAD,
            sp: 0xBEEF,
        };
        let dbg = format!("{:?}", state);
        assert!(dbg.contains("0xDEAD"), "Debug should use hex: {}", dbg);
        assert!(dbg.contains("0xBEEF"), "Debug should use hex: {}", dbg);
    }

    #[test]
    fn test_syscall_debug() {
        let syscall = Syscall {
            nr: Sysnr::read,
            args: [9, 10, 20, 0, 0, 0],
        };
        let dbg = format!("{:?}", syscall);
        assert_eq!(dbg, "read(9, 0xA, 0x14, 0, 0, 0)");
    }

    #[test]
    fn test_syscall_info_entry_debug() {
        let info = SyscallInfo {
            stage: SyscallStage::Entry {
                sys: Syscall {
                    nr: Sysnr::read,
                    args: [0, 0, 0, 0, 0, 0],
                },
            },
            state: ProgramState {
                pc: 0x1000,
                sp: 0x2000,
            },
        };
        let dbg = format!("{:?}", info);
        assert_eq!(
            dbg,
            "EntryStop { sys: read(0, 0, 0, 0, 0, 0), pc: 0x1000, sp: 0x2000 }"
        );
    }

    #[test]
    fn test_syscall_info_seccomp_debug() {
        let info = SyscallInfo {
            stage: SyscallStage::Seccomp {
                sys: Syscall {
                    nr: Sysnr::write,
                    args: [0, 0, 0, 0, 0, 0],
                },
                tag: 0x123,
            },
            state: ProgramState {
                pc: 0x1000,
                sp: 0x2000,
            },
        };
        let dbg = format!("{:?}", info);
        assert!(dbg.contains("SeccompStop"));
        assert!(dbg.contains("sys: write(0, 0, 0, 0, 0, 0)"));
        assert!(dbg.contains("tag: 0x123"));
    }

    #[test]
    fn test_syscall_info_exit_ok_debug() {
        let info = SyscallInfo {
            stage: SyscallStage::Exit { ret: Ok(42) },
            state: ProgramState {
                pc: 0x1000,
                sp: 0x2000,
            },
        };
        let dbg = format!("{:?}", info);
        assert!(dbg.contains("ExitStop"));
        assert!(dbg.contains("ret: 0x2A"));
    }

    #[test]
    fn test_syscall_info_exit_err_debug() {
        let info = SyscallInfo {
            stage: SyscallStage::Exit {
                ret: Err(Errno::EACCES),
            },
            state: ProgramState {
                pc: 0x1000,
                sp: 0x2000,
            },
        };
        let dbg = format!("{:?}", info);
        assert!(dbg.contains("ExitStop"));
        assert!(dbg.contains("ret: EACCES"));
    }

    #[test]
    fn test_syscall_info_none_debug() {
        let info = SyscallInfo {
            stage: SyscallStage::None,
            state: ProgramState {
                pc: 0x1000,
                sp: 0x2000,
            },
        };
        let dbg = format!("{:?}", info);
        assert!(dbg.contains("None"));
        assert!(dbg.contains("pc: 0x1000"));
        assert!(dbg.contains("sp: 0x2000"));
    }
}
