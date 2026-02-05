use nix::unistd::Pid;

use crate::{
    Data, Serde,
    tracee::arch::{
        NativeRegisters, SYSCALL_INSTRUCTION_WIDTH, load_native_regs, save_native_regs,
    },
};

#[derive(Data!, Debug)]
pub struct NativeRegistersLoader {
    pub pid: Pid,
}

impl NativeRegistersLoader {
    pub fn load(&self) -> nix::Result<NativeRegisters> {
        load_native_regs(self.pid)
    }

    pub fn save(&self, regs: NativeRegisters) -> nix::Result<NativeRegisters> {
        save_native_regs(self.pid, regs)
    }

    pub fn backup(&self) -> nix::Result<NativeRegistersBackup> {
        Ok(NativeRegistersBackup {
            pid: self.pid,
            snapshot: self.load()?,
            native_registers: *self,
        })
    }
}

#[derive(Data!, Debug)]
pub struct NativeRegistersBackup {
    pub pid: Pid,
    pub snapshot: NativeRegisters,
    pub native_registers: NativeRegistersLoader,
}

#[derive(Data!, Serde!, Debug)]
pub enum InstructionPointer {
    Rewind,
    Restore,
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
                regs.rip -= SYSCALL_INSTRUCTION_WIDTH as u64
            }
        }

        regs
    }
}
