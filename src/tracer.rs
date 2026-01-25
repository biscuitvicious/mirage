use libc::{PTRACE_SYSCALL_INFO_ENTRY, PTRACE_SYSCALL_INFO_EXIT, PTRACE_SYSCALL_INFO_SECCOMP};
use nix::{sys::ptrace, unistd::Pid};
use std::{error::Error, fmt};

#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct ProgramPointers {
    pub cpu: u64,
    pub stack: u64,
}

impl fmt::Debug for ProgramPointers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pointers")
            .field("cpu", &format!("{:#x}", self.cpu))
            .field("stack", &format!("{:#x}", self.stack))
            .finish()
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct SyscallInvocation {
    pub nr: u64,
    pub args: [u64; 6],
}

impl fmt::Debug for SyscallInvocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SyscallInvocation")
            .field(&self.nr)
            .field(&self.args.map(|a| format!("{:#x}", a)))
            .finish()
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub enum SyscallState {
    Entry {
        syscall: SyscallInvocation,
        pointers: ProgramPointers,
    },
    Exit {
        result: Result<u64, u64>,
        pointers: ProgramPointers,
    },
    Seccomp {
        pointers: ProgramPointers,
    },
    None {
        pointers: ProgramPointers,
    },
}

impl fmt::Debug for SyscallState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SyscallState::Entry { syscall, pointers } => f
                .debug_tuple("Entry")
                .field(syscall)
                .field(pointers)
                .finish(),
            SyscallState::Exit { result, pointers } => {
                f.debug_tuple("Exit").field(result).field(pointers).finish()
            }
            SyscallState::Seccomp { pointers } => f.debug_tuple("Seccomp").field(pointers).finish(),
            SyscallState::None { pointers } => f.debug_tuple("None").field(pointers).finish(),
        }
    }
}

impl SyscallState {
    pub fn get(pid: Pid) -> Result<SyscallState, Box<dyn Error>> {
        let syscall_info = ptrace::syscall_info(pid)?;

        match syscall_info.op {
            PTRACE_SYSCALL_INFO_ENTRY => {
                let syscall_info_entry = unsafe { syscall_info.u.entry }; // union is unsafe

                Ok(SyscallState::Entry {
                    syscall: SyscallInvocation {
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
                        Ok(syscall_info_exit.sval as u64)
                    } else {
                        Err(-syscall_info_exit.sval as u64) // error code is the negated value
                    },
                    pointers: syscall_info.into(),
                })
            }
            PTRACE_SYSCALL_INFO_SECCOMP => Ok(SyscallState::Seccomp {
                pointers: syscall_info.into(),
                // seccomp-specific union fields omitted due to not being relevant
            }),
            _ => Ok(SyscallState::None {
                pointers: syscall_info.into(),
            }),
        }
    }
}

impl Into<ProgramPointers> for libc::ptrace_syscall_info {
    fn into(self) -> ProgramPointers {
        ProgramPointers {
            cpu: self.instruction_pointer,
            stack: self.stack_pointer,
        }
    }
}
