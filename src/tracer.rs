use libc::{PTRACE_SYSCALL_INFO_ENTRY, PTRACE_SYSCALL_INFO_EXIT, PTRACE_SYSCALL_INFO_SECCOMP};
use nix::{sys::ptrace, unistd::Pid};
use std::error::Error;

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct ProcessorPointers {
    pub instruction: u64,
    pub stack: u64,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct SyscallInvocation {
    pub nr: u64,
    pub args: [u64; 6],
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum SyscallInfo {
    Entry {
        pointers: ProcessorPointers,
        syscall: SyscallInvocation,
    },
    Exit {
        pointers: ProcessorPointers,
        result: Result<u64, u64>,
    },
    Seccomp {
        pointers: ProcessorPointers,
    },
    None {
        pointers: ProcessorPointers,
    },
}

impl SyscallInfo {
    pub fn get(pid: Pid) -> Result<SyscallInfo, Box<dyn Error>> {
        let syscall_info = ptrace::syscall_info(pid)?;

        match syscall_info.op {
            PTRACE_SYSCALL_INFO_ENTRY => {
                let syscall_info_entry = unsafe { syscall_info.u.entry }; // union is unsafe

                Ok(SyscallInfo::Entry {
                    pointers: syscall_info.into(),
                    syscall: SyscallInvocation {
                        nr: syscall_info_entry.nr,
                        args: syscall_info_entry.args,
                    },
                })
            }
            PTRACE_SYSCALL_INFO_EXIT => {
                let syscall_info_exit = unsafe { syscall_info.u.exit }; // union is unsafe

                Ok(SyscallInfo::Exit {
                    pointers: syscall_info.into(),
                    result: if syscall_info_exit.is_error == 0 {
                        Ok(syscall_info_exit.sval as u64)
                    } else {
                        Err(-syscall_info_exit.sval as u64) // error code is the negated value
                    },
                })
            }
            PTRACE_SYSCALL_INFO_SECCOMP => Ok(SyscallInfo::Seccomp {
                pointers: syscall_info.into(),
                // seccomp-specific union fields omitted due to not being relevant
            }),
            _ => Ok(SyscallInfo::None {
                pointers: syscall_info.into(),
            }),
        }
    }
}

impl Into<ProcessorPointers> for libc::ptrace_syscall_info {
    fn into(self) -> ProcessorPointers {
        ProcessorPointers {
            instruction: self.instruction_pointer,
            stack: self.stack_pointer,
        }
    }
}
