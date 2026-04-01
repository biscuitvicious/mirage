use std::marker::PhantomData;

use nix::{errno::Errno, unistd::Pid};

use crate::tracee::{
    arch::{
        NativeRegisters,
        native::{NativeRegistersBackup, NativeRegistersLoader},
    },
    get_syscall_info::{ProgramState, SyscallDefinition},
};

pub trait SyscallBoundary: Sized {
    // How to create the view from native regs
    fn from_native(native: NativeRegisters) -> Registers<Self>;

    // How to sync the view back to native regs
    fn sync_to_native(regs: Registers<Self>, native: &mut NativeRegisters);

    // Apply boundary-specific fixups to native registers (e.g. fix rax/orig_rax at entry on x86_64)
    fn fixup_native(native: &mut NativeRegisters);

    fn is_entry(&self) -> bool;

    fn is_exit(&self) -> bool;
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct SyscallEntry;
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct SyscallExit;

impl SyscallBoundary for SyscallEntry {
    fn from_native(native: NativeRegisters) -> Registers<Self> {
        native.into_entry()
    }

    fn sync_to_native(regs: Registers<Self>, native: &mut NativeRegisters) {
        native.sync_entry(regs);
    }

    fn fixup_native(#[allow(unused_variables)] native: &mut NativeRegisters) {
        #[cfg(target_arch = "x86_64")]
        {
            native.rax = native.orig_rax;
        }
    }

    fn is_entry(&self) -> bool {
        true
    }

    fn is_exit(&self) -> bool {
        false
    }
}

impl SyscallBoundary for SyscallExit {
    fn from_native(native: NativeRegisters) -> Registers<Self> {
        native.into_exit()
    }

    fn sync_to_native(regs: Registers<Self>, native: &mut NativeRegisters) {
        native.sync_exit(regs);
    }

    fn fixup_native(_native: &mut NativeRegisters) {
        // No fixup needed on exit
    }

    fn is_entry(&self) -> bool {
        false
    }

    fn is_exit(&self) -> bool {
        true
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Registers<S: SyscallBoundary> {
    pub syscall: SyscallDefinition,
    pub state: ProgramState,
    pub result: Result<u64, u64>,
    pub native: NativeRegisters,
    pub _marker: PhantomData<S>, // Keeps track of Entry/Exit
}

impl<S: SyscallBoundary> Registers<S> {
    pub fn nix_result(&self) -> nix::Result<u64> {
        self.result.map_err(|errno| Errno::from_raw(errno as i32))
    }
}

impl<S: SyscallBoundary> Default for Registers<S> {
    fn default() -> Self {
        Self {
            syscall: SyscallDefinition::default(),
            state: ProgramState::default(),
            result: Ok(0),
            native: NativeRegisters::default(),
            _marker: PhantomData,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct SyscallEntryRegistersLoader {
    pub native: NativeRegistersLoader,
}

impl SyscallEntryRegistersLoader {
    pub fn load(&self) -> nix::Result<Registers<SyscallEntry>> {
        Ok(self.native.load::<SyscallEntry>()?.into_entry())
    }

    pub fn save(&self, regs: Registers<SyscallEntry>) -> nix::Result<Registers<SyscallEntry>> {
        let mut native_regs = self.native.load::<SyscallEntry>()?;

        native_regs.sync_entry(regs);

        let saved_native = self.native.save(native_regs)?;

        Ok(saved_native.into_entry())
    }

    pub fn save_preloaded(
        &self,
        loaded: Registers<SyscallEntry>,
    ) -> nix::Result<Registers<SyscallEntry>> {
        let mut native_regs = loaded.native;

        native_regs.sync_entry(loaded);

        let saved_native = self.native.save(native_regs)?;

        Ok(saved_native.into_entry())
    }

    pub fn with<F>(&self, mut mutator: F) -> nix::Result<Registers<SyscallEntry>>
    where
        F: FnMut(&mut Registers<SyscallEntry>),
    {
        let mut regs = self.load()?;

        mutator(&mut regs);

        self.save(regs)
    }

    pub fn with_loaded<F>(
        &self,
        loaded: Registers<SyscallEntry>,
        mut mutator: F,
    ) -> nix::Result<Registers<SyscallEntry>>
    where
        F: FnMut(&mut Registers<SyscallEntry>),
    {
        let mut regs = loaded;
        mutator(&mut regs);
        self.save_preloaded(regs)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ExitRegistersLoader {
    pub native: NativeRegistersLoader,
}

impl ExitRegistersLoader {
    pub fn load(&self) -> nix::Result<Registers<SyscallExit>> {
        Ok(self.native.load::<SyscallExit>()?.into_exit())
    }

    pub fn save(&self, regs: Registers<SyscallExit>) -> nix::Result<Registers<SyscallExit>> {
        let mut native_regs = self.native.load::<SyscallExit>()?;

        native_regs.sync_exit(regs);

        let saved_native = self.native.save(native_regs)?;

        Ok(saved_native.into_exit())
    }

    pub fn save_preloaded(
        &self,
        loaded: Registers<SyscallExit>,
    ) -> nix::Result<Registers<SyscallExit>> {
        let mut native_regs = loaded.native;

        native_regs.sync_exit(loaded);

        let saved_native = self.native.save(native_regs)?;

        Ok(saved_native.into_exit())
    }

    pub fn with<F>(&self, mut mutator: F) -> nix::Result<Registers<SyscallExit>>
    where
        F: FnMut(&mut Registers<SyscallExit>),
    {
        let mut regs = self.load()?;

        mutator(&mut regs);

        self.save(regs)
    }

    pub fn with_loaded<F>(
        &self,
        loaded: Registers<SyscallExit>,
        mut mutator: F,
    ) -> nix::Result<Registers<SyscallExit>>
    where
        F: FnMut(&mut Registers<SyscallExit>),
    {
        let mut regs = loaded;
        mutator(&mut regs);
        self.save_preloaded(regs)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct RegistersLoader {
    pub pid: Pid,
    pub native: NativeRegistersLoader,
    pub entry: SyscallEntryRegistersLoader,
    pub exit: ExitRegistersLoader,
}

impl RegistersLoader {
    pub fn load<S: SyscallBoundary>(&self) -> nix::Result<Registers<S>> {
        Ok(S::from_native(self.native.load::<S>()?))
    }

    pub fn save<S: SyscallBoundary>(&self, regs: Registers<S>) -> nix::Result<Registers<S>> {
        let mut native_regs = self.native.load::<S>()?;

        S::sync_to_native(regs, &mut native_regs);

        let saved_native = self.native.save(native_regs)?;

        Ok(S::from_native(saved_native))
    }

    pub fn backup<S: SyscallBoundary>(&self) -> nix::Result<NativeRegistersBackup> {
        self.native.backup::<S>()
    }

    pub fn with<S: SyscallBoundary, F>(&self, mut mutator: F) -> nix::Result<Registers<S>>
    where
        F: FnMut(&mut Registers<S>),
    {
        let mut regs = self.load::<S>()?;

        mutator(&mut regs);

        self.save::<S>(regs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_values() {
        let entry_regs = Registers::<SyscallEntry>::default();
        assert_eq!(entry_regs.result, Ok(0));

        let exit_regs = Registers::<SyscallExit>::default();
        assert_eq!(exit_regs.result, Ok(0));
    }

    #[cfg(target_arch = "x86_64")]
    mod x86_64_tests {
        use super::*;

        fn create_mock_native_regs() -> NativeRegisters {
            NativeRegisters {
                orig_rax: 1, // write syscall
                rdi: 2,      // fd
                rsi: 0x1000, // buf
                rdx: 10,     // count
                r10: 0,
                r8: 0,
                r9: 0,
                rax: 1, // return value (same as nr on entry usually)
                rip: 0x2000,
                rsp: 0x3000,
                ..Default::default()
            }
        }

        #[test]
        fn test_entry_roundtrip() {
            let native = create_mock_native_regs();

            // From Native -> Entry
            let mut entry_regs = <SyscallEntry as SyscallBoundary>::from_native(native);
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
            <SyscallEntry as SyscallBoundary>::sync_to_native(entry_regs, &mut synced_native);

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
            let mut exit_regs = <SyscallExit as SyscallBoundary>::from_native(native);
            assert_eq!(exit_regs.result, Ok(50));

            // Modify Exit
            exit_regs.result = Ok(0); // Success
            exit_regs.state.pc = 0x2005;

            // Sync back -> Native
            let mut synced_native = create_mock_native_regs();
            <SyscallExit as SyscallBoundary>::sync_to_native(exit_regs, &mut synced_native);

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
            let mut entry_regs = <SyscallEntry as SyscallBoundary>::from_native(native);
            assert_eq!(entry_regs.syscall.nr, 64);
            assert_eq!(entry_regs.syscall.args[0], 2);
            assert_eq!(entry_regs.syscall.args[1], 0x1000);

            // Modify Entry
            entry_regs.syscall.nr = 56; // openat
            entry_regs.syscall.args[0] = 0; // dirfd
            entry_regs.state.pc = 0x2004;

            // Sync back -> Native
            let mut synced_native = create_mock_native_regs();
            <SyscallEntry as SyscallBoundary>::sync_to_native(entry_regs, &mut synced_native);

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
            let mut exit_regs = <SyscallExit as SyscallBoundary>::from_native(native);
            assert_eq!(exit_regs.result, Ok(50));

            // In AArch64 implementation, args[0] is restored from orig_x0 in into_exit
            assert_eq!(exit_regs.syscall.args[0], native.orig_x0);

            // Modify Exit
            exit_regs.result = Ok(0); // Success
            exit_regs.state.pc = 0x2005;

            // Sync back -> Native
            let mut synced_native = create_mock_native_regs();
            <SyscallExit as SyscallBoundary>::sync_to_native(exit_regs, &mut synced_native);

            assert_eq!(synced_native.regs[0], 0);
            assert_eq!(synced_native.pc, 0x2005);
        }
    }
}
