use std::fmt::{self, Debug, Formatter};

use nix::unistd::Pid;

use crate::tracee::{
    memory::TraceeMemory,
    native::{NativeRegistersBackup, NativeRegistersLoader},
    registers::{Registers, StopKind},
    syscall_info::{SyscallInfo, get_syscall_info},
};

/// Low-level ptrace handle bundling register, memory, and syscall-info access
/// for a single tracee thread.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceeThread {
    /// Tracee TID (as passed to `ptrace(2)`).
    pub pid: Pid,
    /// Accessor for loading, saving, and backing up tracee registers.
    pub registers: TraceeRegisters,
    /// Accessor for reading and writing tracee virtual memory.
    pub memory: TraceeMemory,
    /// Accessor for `PTRACE_GET_SYSCALL_INFO` metadata.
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

/// Lightweight handle for querying `PTRACE_GET_SYSCALL_INFO` on a tracee.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceeSyscallInfo {
    /// Tracee TID targeted by `PTRACE_GET_SYSCALL_INFO`.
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

/// Lightweight handle for loading and snapshotting registers of a tracee.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct TraceeRegisters {
    /// Tracee TID targeted by register access.
    pub pid: Pid,
    /// Architecture-specific raw register loader/saver.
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
