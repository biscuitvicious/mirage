use nix::unistd::Pid;
use serde::{Deserialize, Serialize};

use crate::tracee::{
    arch::{NativeRegisters, SYSCALL_INSTRUCTION_WIDTH, load_native_regs, save_native_regs},
    registers::SyscallBoundary,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InstructionPointer {
    Rewind,
    Restore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NativeRegistersLoader {
    pub pid: Pid,
}

impl NativeRegistersLoader {
    /// Load native registers with boundary-specific fixups applied.
    pub fn load<S: SyscallBoundary>(&self) -> nix::Result<NativeRegisters> {
        let mut regs = load_native_regs(self.pid)?;
        S::fixup_native(&mut regs);
        Ok(regs)
    }

    pub fn save(&self, regs: NativeRegisters) -> nix::Result<NativeRegisters> {
        save_native_regs(self.pid, regs)
    }

    /// Create a backup with boundary-specific fixups applied to the snapshot.
    pub fn backup<S: SyscallBoundary>(&self) -> nix::Result<NativeRegistersBackup> {
        Ok(NativeRegistersBackup {
            pid: self.pid,
            snapshot: self.load::<S>()?,
            native_registers: *self,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NativeRegistersBackup {
    pub pid: Pid,
    pub snapshot: NativeRegisters,
    pub native_registers: NativeRegistersLoader,
}

impl NativeRegistersBackup {
    pub fn restore(&self, pc: InstructionPointer) -> nix::Result<NativeRegisters> {
        let regs = self.prepare_restore(pc);

        self.native_registers.save(regs)
    }

    pub fn prepare_restore(&self, pc: InstructionPointer) -> NativeRegisters {
        let mut regs = self.snapshot;

        if pc == InstructionPointer::Rewind {
            #[cfg(target_arch = "aarch64")]
            {
                regs.pc -= SYSCALL_INSTRUCTION_WIDTH as u64;
            }

            #[cfg(target_arch = "x86_64")]
            {
                regs.rip -= SYSCALL_INSTRUCTION_WIDTH as u64;
            }
        }

        regs
    }
}
