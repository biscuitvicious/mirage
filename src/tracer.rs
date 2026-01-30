use core::result::Result;
use std::fmt::{self, Debug, Formatter};

use crate::types::Hex;

pub mod libc_impl;

#[derive(Copy, Clone, Eq, PartialEq, Hash)]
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

#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct SyscallContext {
    pub nr: u64,
    pub args: [u64; 6],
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
