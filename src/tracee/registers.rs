use std::marker::PhantomData;

use crate::tracee::{
    SyscallResult,
    arch::NativeRegisters,
    native::{InstructionPointer, NativeRegistersBackup, NativeRegistersLoader},
    syscall_info::{ProgramState, Syscall},
};

/// Architecture-independent register view for a ptrace syscall stop.
///
/// Fields map to hardware registers via `SyscallBoundary::sync_to_native`:
/// - `syscall.nr`  → `orig_rax` (x86_64) / `regs[8]` (aarch64)
/// - `syscall.args`→ argument registers (`rdi,rsi,rdx,r10,r8,r9` / `x0..x5`)
/// - `state.pc`   → `rip` (x86_64) / `pc` (aarch64) — the instruction pointer
/// - `state.sp`   → `rsp` (x86_64) / `sp` (aarch64)
/// - `result`     → `rax` (x86_64) / `regs[0]` (aarch64)
///
/// **`result` semantics differ by boundary:**
/// - At **entry**: a placeholder (`Ok(orig_rax)` on x86_64, `Ok(x0)` on
///   aarch64). Writing to `result` before `sync_entry` sets `rax`/`x0` in the
///   tracee, which is how syscall suppression forces a return value (the kernel
///   re-reads these registers at entry-stop to decide what to execute).
/// - At **exit**: the actual kernel return value (Ok(..) = success, Err(..) =
///   errno).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registers<S: StopKind> {
    pub syscall: Syscall,
    pub state: ProgramState,
    pub result: SyscallResult,
    pub native: NativeRegisters,
    pub loader: NativeRegistersLoader,
    pub _marker: PhantomData<S>,
}

impl<S> Registers<S>
where
    S: StopKind,
{
    pub fn with(mut self, mut mutate: impl FnMut(&mut Registers<S>)) -> nix::Result<Registers<S>> {
        mutate(&mut self);

        self.save()
    }

    pub fn save(&self) -> nix::Result<Registers<S>> {
        let mut native = self.native;

        S::sync_to_native(self, &mut native);

        let saved_native = self.loader.save(native)?;

        let saved_regs = S::from_native(saved_native, self.loader);

        Ok(saved_regs)
    }

    pub fn backup(&self, instruction_pointer: InstructionPointer) -> NativeRegistersBackup {
        let mut backup = self.native.to_backup(&self.loader);

        match instruction_pointer {
            InstructionPointer::Rewind => backup.snapshot.rewind(),
            InstructionPointer::Retain => {}
        }

        backup
    }
}

pub trait StopKind: Sized {
    fn from_native(native: NativeRegisters, loader: NativeRegistersLoader) -> Registers<Self>;

    fn sync_to_native(regs: &Registers<Self>, native: &mut NativeRegisters);

    /// Architecture-specific fixes applied immediately after PTRACE_GETREGS.
    ///
    /// On x86_64, the kernel clobbers `rax` at syscall-entry stop (it holds the
    /// return value of the *previous* syscall), while `orig_rax` contains
    /// the current syscall number. This copies `orig_rax → rax` so the
    /// `Registers` view sees the correct number without an extra
    /// indirection.
    fn post_load_hook(_native: &mut NativeRegisters) {}
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct SeccompStop;

impl StopKind for SeccompStop {
    fn from_native(native: NativeRegisters, loader: NativeRegistersLoader) -> Registers<Self> {
        native.into_seccomp(loader)
    }

    fn post_load_hook(native: &mut NativeRegisters) {
        #[cfg(target_arch = "x86_64")]
        {
            native.rax = native.orig_rax;
        }

        // On aarch64, the kernel puts the syscall number in both x0
        // (NT_PRSTATUS.regs[0]) AND the first field of NT_ARM_SYSTEM_CALL
        // at SECCOMP_RET_TRACE event stops, so neither reflects the true
        // first argument.  The suppress+backup flow in scratch_alloc
        // handles this explicitly via PTRACE_GET_SYSCALL_INFO.  An empty
        // hook is correct here.
        let _ = native;
    }

    fn sync_to_native(regs: &Registers<Self>, native: &mut NativeRegisters) {
        native.sync_seccomp(regs);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct EntryStop;

impl StopKind for EntryStop {
    fn from_native(native: NativeRegisters, loader: NativeRegistersLoader) -> Registers<Self> {
        native.into_entry(loader)
    }

    fn post_load_hook(native: &mut NativeRegisters) {
        #[cfg(target_arch = "x86_64")]
        {
            native.rax = native.orig_rax;
        }

        // On aarch64, same rationale as SeccompStop: the kernel clobbers
        // both x0 and the NT_ARM_SYSTEM_CALL orig_x0 field at SECCOMP
        // event stops.  scratch_alloc handles it.
        let _ = native;
    }

    fn sync_to_native(regs: &Registers<Self>, native: &mut NativeRegisters) {
        native.sync_entry(regs);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct ExitStop;

impl StopKind for ExitStop {
    fn from_native(native: NativeRegisters, loader: NativeRegistersLoader) -> Registers<Self> {
        native.into_exit(loader)
    }

    fn sync_to_native(regs: &Registers<Self>, native: &mut NativeRegisters) {
        native.sync_exit(regs);
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "x86_64")]
    mod x86_64_tests {
        use nix::unistd::Pid;

        use crate::{
            registry::generated::Sysnr,
            tracee::{
                arch::NativeRegisters,
                native::NativeRegistersLoader,
                registers::{EntryStop, ExitStop, StopKind},
            },
        };

        fn create_mock_native_regs() -> NativeRegisters {
            NativeRegisters {
                orig_rax: 1,
                rdi: 2,
                rsi: 0x1000,
                rdx: 10,
                r10: 0,
                r8: 0,
                r9: 0,
                rax: 1,
                rip: 0x2000,
                rsp: 0x3000,
                ..Default::default()
            }
        }

        fn dummy_loader() -> NativeRegistersLoader {
            NativeRegistersLoader {
                pid: Pid::from_raw(1),
            }
        }

        #[test]
        fn test_from_native_entry() {
            let native = create_mock_native_regs();
            let entry_regs = native.into_entry(dummy_loader());

            assert_eq!(entry_regs.syscall.nr, Sysnr::raw(1));
            assert_eq!(entry_regs.syscall.args[0], 2);
            assert_eq!(entry_regs.syscall.args[1], 0x1000);
            assert_eq!(entry_regs.syscall.args[2], 10);
            assert_eq!(entry_regs.state.pc, 0x2000);
            assert_eq!(entry_regs.state.sp, 0x3000);
        }

        #[test]
        fn test_from_native_exit() {
            let mut native = create_mock_native_regs();
            native.rax = 50;

            let exit_regs = native.into_exit(dummy_loader());

            assert_eq!(exit_regs.result, Ok(50));
            assert_eq!(exit_regs.syscall.nr, Sysnr::raw(1));
            assert_eq!(exit_regs.state.pc, 0x2000);
        }

        #[test]
        fn test_entry_sync_roundtrip() {
            let native = create_mock_native_regs();
            let entry_regs = native.into_entry(dummy_loader());

            let mut modified = entry_regs;
            modified.syscall.nr = Sysnr::raw(2);
            modified.syscall.args[0] = 0x4000;
            modified.state.pc = 0x2002;

            let mut synced_native = create_mock_native_regs();
            EntryStop::sync_to_native(&modified, &mut synced_native);

            assert_eq!(synced_native.orig_rax, 2);
            assert_eq!(synced_native.rdi, 0x4000);
            assert_eq!(synced_native.rip, 0x2002);
            assert_eq!(synced_native.rsi, 0x1000);
        }

        #[test]
        fn test_exit_sync_roundtrip() {
            let mut native = create_mock_native_regs();
            native.rax = 50;

            let exit_regs = native.into_exit(dummy_loader());
            let mut modified = exit_regs;
            modified.result = Ok(0);
            modified.state.pc = 0x2005;

            let mut synced_native = create_mock_native_regs();
            ExitStop::sync_to_native(&modified, &mut synced_native);

            assert_eq!(synced_native.rax, 0);
            assert_eq!(synced_native.rip, 0x2005);
        }
    }

    #[cfg(target_arch = "aarch64")]
    mod aarch64_tests {
        use nix::unistd::Pid;

        use crate::{
            registry::generated::Sysnr,
            tracee::{
                arch::NativeRegisters,
                native::NativeRegistersLoader,
                registers::{EntryStop, ExitStop, StopKind},
            },
        };

        fn create_mock_native_regs() -> NativeRegisters {
            let mut native = NativeRegisters::default();
            native.regs[8] = 64;
            native.regs[0] = 2;
            native.regs[1] = 0x1000;
            native.regs[2] = 10;
            native.pc = 0x2000;
            native.sp = 0x3000;
            native.orig_x0 = 2;
            native
        }

        fn dummy_loader() -> NativeRegistersLoader {
            NativeRegistersLoader {
                pid: Pid::from_raw(1),
            }
        }

        #[test]
        fn test_from_native_entry() {
            let native = create_mock_native_regs();
            let entry_regs = native.into_entry(dummy_loader());

            assert_eq!(entry_regs.syscall.nr, Sysnr::raw(64));
            assert_eq!(entry_regs.syscall.args[0], 2);
            assert_eq!(entry_regs.syscall.args[1], 0x1000);
            assert_eq!(entry_regs.syscall.args[2], 10);
            assert_eq!(entry_regs.state.pc, 0x2000);
            assert_eq!(entry_regs.state.sp, 0x3000);
        }

        #[test]
        fn test_from_native_exit() {
            let mut native = create_mock_native_regs();
            native.regs[0] = 50;

            let exit_regs = native.into_exit(dummy_loader());

            assert_eq!(exit_regs.result, Ok(50));
            assert_eq!(exit_regs.syscall.args[0], native.orig_x0);
            assert_eq!(exit_regs.state.pc, 0x2000);
        }

        #[test]
        fn test_entry_sync_roundtrip() {
            let native = create_mock_native_regs();
            let entry_regs = native.into_entry(dummy_loader());

            let mut modified = entry_regs;
            modified.syscall.nr = Sysnr::raw(56);
            modified.syscall.args[0] = 0;
            modified.state.pc = 0x2004;

            let mut synced_native = create_mock_native_regs();
            EntryStop::sync_to_native(&modified, &mut synced_native);

            assert_eq!(synced_native.regs[8], 56);
            assert_eq!(synced_native.regs[0], 0);
            assert_eq!(synced_native.pc, 0x2004);
            assert_eq!(synced_native.orig_x0, 0);
        }

        #[test]
        fn test_exit_sync_roundtrip() {
            let mut native = create_mock_native_regs();
            native.regs[0] = 50;

            let exit_regs = native.into_exit(dummy_loader());
            let mut modified = exit_regs;
            modified.result = Ok(0);
            modified.state.pc = 0x2005;

            let mut synced_native = create_mock_native_regs();
            ExitStop::sync_to_native(&modified, &mut synced_native);

            assert_eq!(synced_native.regs[0], 0);
            assert_eq!(synced_native.pc, 0x2005);
        }
    }
}
