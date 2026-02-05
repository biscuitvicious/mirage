use std::marker::PhantomData;

use anyhow::Context;
use nix::unistd::Pid;

use crate::{
    Data, Serde,
    tracee::{
        arch::{NativeRegisters, native::NativeRegistersLoader},
        get_syscall_info::{ProgramState, SyscallInfo, SyscallInvocation, get_syscall_info},
        memory::TraceeMemory,
    },
};

#[derive(Data!, Serde!, Debug, Default)]
pub struct Entry;
#[derive(Data!, Serde!, Debug, Default)]
pub struct Exit;

pub trait RegisterState: Sized {
    // How to create the view from native regs
    fn from_native(native: NativeRegisters) -> Registers<Self>;

    // How to sync the view back to native regs
    fn sync_to_native(regs: Registers<Self>, native: &mut NativeRegisters);
}

impl RegisterState for Entry {
    fn from_native(native: NativeRegisters) -> Registers<Self> {
        native.into_entry()
    }

    fn sync_to_native(regs: Registers<Self>, native: &mut NativeRegisters) {
        native.sync_entry(regs);
    }
}

impl RegisterState for Exit {
    fn from_native(native: NativeRegisters) -> Registers<Self> {
        native.into_exit()
    }

    fn sync_to_native(regs: Registers<Self>, native: &mut NativeRegisters) {
        native.sync_exit(regs);
    }
}

#[derive(Data!, Serde!, Debug, Default)]
pub struct Registers<State> {
    pub syscall: SyscallInvocation,
    pub state: ProgramState,
    pub return_value: u64,
    pub native: NativeRegisters,
    pub _marker: PhantomData<State>, // Keeps track of Entry/Exit
}

#[derive(Data!, Debug)]
pub struct RegistersLoader {
    pub pid: Pid,
    pub native: NativeRegistersLoader,
}

impl RegistersLoader {
    pub fn load<S: RegisterState>(&self) -> nix::Result<Registers<S>> {
        Ok(S::from_native(self.native.load()?))
    }

    pub fn save<S: RegisterState>(&self, regs: Registers<S>) -> nix::Result<Registers<S>> {
        let mut native_regs = self.native.load()?;

        S::sync_to_native(regs, &mut native_regs);

        let saved_native = self.native.save(native_regs)?;
        Ok(S::from_native(saved_native))
    }

    pub fn with<S: RegisterState, F>(&self, mut mutate: F) -> nix::Result<Registers<S>>
    where
        F: FnMut(&mut Registers<S>),
    {
        let mut regs = self.load::<S>()?;
        mutate(&mut regs);

        self.save::<S>(regs)
    }
}

#[derive(Data!, Debug)]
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_values() {
        let entry_regs = Registers::<Entry>::default();
        assert_eq!(entry_regs.return_value, 0);

        let exit_regs = Registers::<Exit>::default();
        assert_eq!(exit_regs.return_value, 0);
    }

    #[cfg(target_arch = "x86_64")]
    mod x86_64_tests {
        use super::*;

        fn create_mock_native_regs() -> NativeRegisters {
            let mut native = NativeRegisters::default();
            native.orig_rax = 1; // write syscall
            native.rdi = 2; // fd
            native.rsi = 0x1000; // buf
            native.rdx = 10; // count
            native.r10 = 0;
            native.r8 = 0;
            native.r9 = 0;
            native.rax = 1; // return value (same as nr on entry usually)
            native.rip = 0x2000;
            native.rsp = 0x3000;
            native
        }

        #[test]
        fn test_entry_roundtrip() {
            let native = create_mock_native_regs();

            // From Native -> Entry
            let mut entry_regs = <Entry as RegisterState>::from_native(native);
            assert_eq!(entry_regs.syscall.nr, 1);
            assert_eq!(entry_regs.syscall.args[0], 2);
            assert_eq!(entry_regs.syscall.args[1], 0x1000);
            assert_eq!(entry_regs.state.pc, 0x2000);

            // Modify Entry
            entry_regs.syscall.nr = 2; // open
            entry_regs.syscall.args[0] = 0x4000; // path
            entry_regs.state.pc = 0x2002;

            // Sync back -> Native
            let mut synced_native = create_mock_native_regs();
            <Entry as RegisterState>::sync_to_native(entry_regs, &mut synced_native);

            assert_eq!(synced_native.orig_rax, 2);
            assert_eq!(synced_native.rdi, 0x4000);
            assert_eq!(synced_native.rip, 0x2002);
            // rsi should be preserved from entry_regs (which carried over 0x1000)
            assert_eq!(synced_native.rsi, 0x1000);
        }

        #[test]
        fn test_exit_roundtrip() {
            let mut native = create_mock_native_regs();
            native.rax = 50; // Return value

            // From Native -> Exit
            let mut exit_regs = <Exit as RegisterState>::from_native(native);
            assert_eq!(exit_regs.return_value, 50);

            // Modify Exit
            exit_regs.return_value = 0; // Success
            exit_regs.state.pc = 0x2005;

            // Sync back -> Native
            let mut synced_native = create_mock_native_regs();
            <Exit as RegisterState>::sync_to_native(exit_regs, &mut synced_native);

            assert_eq!(synced_native.rax, 0);
            assert_eq!(synced_native.rip, 0x2005);
        }
    }

    #[cfg(target_arch = "aarch64")]
    mod aarch64_tests {
        use super::*;

        fn create_mock_native_regs() -> NativeRegisters {
            let mut native = NativeRegisters::default();
            native.regs[8] = 64; // write syscall
            native.regs[0] = 2; // fd (arg0)
            native.regs[1] = 0x1000; // buf
            native.regs[2] = 10; // count
            native.pc = 0x2000;
            native.sp = 0x3000;
            native.orig_x0 = 2; // saved arg0
            native
        }

        #[test]
        fn test_entry_roundtrip() {
            let native = create_mock_native_regs();

            // From Native -> Entry
            let mut entry_regs = <Entry as RegisterState>::from_native(native);
            assert_eq!(entry_regs.syscall.nr, 64);
            assert_eq!(entry_regs.syscall.args[0], 2);
            assert_eq!(entry_regs.syscall.args[1], 0x1000);

            // Modify Entry
            entry_regs.syscall.nr = 56; // openat
            entry_regs.syscall.args[0] = 0; // dirfd
            entry_regs.state.pc = 0x2004;

            // Sync back -> Native
            let mut synced_native = create_mock_native_regs();
            <Entry as RegisterState>::sync_to_native(entry_regs, &mut synced_native);

            assert_eq!(synced_native.regs[8], 56);
            assert_eq!(synced_native.regs[0], 0);
            assert_eq!(synced_native.pc, 0x2004);
            // Check if orig_x0 was updated on entry sync
            assert_eq!(synced_native.orig_x0, 0);
        }

        #[test]
        fn test_exit_roundtrip() {
            let mut native = create_mock_native_regs();
            native.regs[0] = 50; // Return value in x0

            // From Native -> Exit
            let mut exit_regs = <Exit as RegisterState>::from_native(native);
            assert_eq!(exit_regs.return_value, 50);

            // In AArch64 implementation, args[0] is restored from orig_x0 in into_exit
            assert_eq!(exit_regs.syscall.args[0], native.orig_x0);

            // Modify Exit
            exit_regs.return_value = 0; // Success
            exit_regs.state.pc = 0x2005;

            // Sync back -> Native
            let mut synced_native = create_mock_native_regs();
            <Exit as RegisterState>::sync_to_native(exit_regs, &mut synced_native);

            assert_eq!(synced_native.regs[0], 0);
            assert_eq!(synced_native.pc, 0x2005);
        }
    }
}
