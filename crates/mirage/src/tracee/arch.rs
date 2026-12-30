use crate::tracee::native::{NativeRegistersBackup, NativeRegistersLoader};

#[cfg(target_arch = "x86_64")]
mod x86_64;
#[cfg(target_arch = "x86_64")]
pub use self::x86_64::*;

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "aarch64")]
pub use self::aarch64::*;

impl NativeRegisters {
    pub fn to_backup(&self, loader: &NativeRegistersLoader) -> NativeRegistersBackup {
        NativeRegistersBackup {
            snapshot: *self,
            loader: *loader,
        }
    }
}
