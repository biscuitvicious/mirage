use nix::unistd::Pid;

use super::{
    arch::{NativeRegisters, load_native_regs, save_native_regs},
    registers::StopKind,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InstructionPointer {
    Rewind,
    Retain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NativeRegistersLoader {
    pub pid: Pid,
}

impl NativeRegistersLoader {
    /// Load native registers with boundary-specific fixups applied.
    pub fn load<S: StopKind>(&self) -> nix::Result<NativeRegisters> {
        let mut regs = load_native_regs(self.pid)?;
        S::post_load_hook(&mut regs);
        Ok(regs)
    }

    pub fn save(&self, regs: NativeRegisters) -> nix::Result<NativeRegisters> {
        save_native_regs(self.pid, regs)
    }

    /// Create a backup with boundary-specific fixups applied to the snapshot.
    pub fn backup<S: StopKind>(&self) -> nix::Result<NativeRegistersBackup> {
        Ok(self.load::<S>()?.to_backup(self))
    }
}

/// Point-in-time snapshot of a tracee's registers, taken at a ptrace stop.
///
/// Created by `NativeRegistersLoader::backup()`, which applies
/// boundary-specific fixups (e.g., `orig_rax → rax` on x86_64 entry) before
/// snapshotting.
///
/// `restore()` writes the entire snapshot back via PTRACE_SETREGS, including
/// the instruction pointer. This effectively "time-travels" the tracee back to
/// the exact register state at backup time — useful for re-executing a syscall
/// after hijacking it (e.g., mmap injection for scratch allocation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NativeRegistersBackup {
    pub snapshot: NativeRegisters,
    pub loader: NativeRegistersLoader,
}

impl NativeRegistersBackup {
    pub fn restore(&self, pc: InstructionPointer) -> nix::Result<NativeRegisters> {
        let regs = self.prepare_restore(pc);
        self.loader.save(regs)
    }

    pub fn prepare_restore(&self, pc: InstructionPointer) -> NativeRegisters {
        let mut regs = self.snapshot;

        if pc == InstructionPointer::Rewind {
            regs.rewind();
        }

        regs
    }
}
