use std::fmt::{self, Debug, Formatter};

use anyhow::Context;
use nix::unistd::Pid;

use crate::{
    Data,
    tracee::{
        arch::native::NativeRegistersLoader,
        get_syscall_info::{SyscallInfo, get_syscall_info},
        memory::TraceeMemory,
        registers::{ExitRegistersLoader, RegistersLoader, SyscallEntryRegistersLoader},
    },
};

#[derive(Data!)]
pub struct TraceeProcess {
    pub pid: Pid,
    pub registers: RegistersLoader,
    pub memory: TraceeMemory,
}

impl TraceeProcess {
    pub fn new(pid: Pid) -> Self {
        TraceeProcess {
            pid,
            registers: RegistersLoader {
                pid,
                native: NativeRegistersLoader { pid },
                entry: SyscallEntryRegistersLoader {
                    native: NativeRegistersLoader { pid },
                },
                exit: ExitRegistersLoader {
                    native: NativeRegistersLoader { pid },
                },
            },
            memory: TraceeMemory { pid },
        }
    }

    pub fn get_syscall_info(&self) -> anyhow::Result<SyscallInfo> {
        get_syscall_info(self.pid)
            .map(Into::into)
            .with_context(|| format!("Failed to call get_syscall_info for {:?}", self.pid))
    }
}

impl Debug for TraceeProcess {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TraceeProcess").field(&self.pid).finish()
    }
}
