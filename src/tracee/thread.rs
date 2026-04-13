use std::fmt::{self, Debug, Formatter};

use nix::unistd::Pid;

use crate::tracee::{
    memory::TraceeMemory,
    native::{NativeRegistersBackup, NativeRegistersLoader},
    registers::{Registers, StopKind},
    syscall_info::{SyscallInfo, get_syscall_info},
};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceeThread {
    pub pid: Pid,
    pub registers: TraceeRegisters,
    pub memory: TraceeMemory,
    pub syscall_info: TraceeSyscallInfo,
}

impl TraceeThread {
    pub fn new(pid: Pid) -> Self {
        TraceeThread {
            pid,
            registers: TraceeRegisters {
                pid,
                native: NativeRegistersLoader { pid },
            },
            memory: TraceeMemory { pid },
            syscall_info: TraceeSyscallInfo { pid },
        }
    }
}

impl Debug for TraceeThread {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TraceeThread").field(&self.pid).finish()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceeSyscallInfo {
    pid: Pid,
}

impl TraceeSyscallInfo {
    pub fn load(&self) -> nix::Result<SyscallInfo> {
        get_syscall_info(self.pid)
    }
}

impl Debug for TraceeSyscallInfo {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TraceeSyscallInfo").field(&self.pid).finish()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct TraceeRegisters {
    pub pid: Pid,
    pub native: NativeRegistersLoader,
}

impl TraceeRegisters {
    pub fn load<S: StopKind>(&self) -> nix::Result<Registers<S>> {
        let native = self.native.load::<S>()?;
        let registers = S::from_native(native, self.native);
        Ok(registers)
    }

    pub fn backup<S: StopKind>(&self) -> nix::Result<NativeRegistersBackup> {
        self.native.backup::<S>()
    }
}
