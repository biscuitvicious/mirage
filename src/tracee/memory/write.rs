use super::{
    TraceeMemory,
    uio::{RemoteIoVec, process_vm_writev},
};
use std::{ffi::CStr, io::IoSlice};
use unicat::ffi::{CStringResultExt, TryIntoCString};

impl TraceeMemory {
    /// Writes a string as a null-terminated C-string into the tracee's memory.
    ///
    /// ### Example
    /// ```ignore
    /// memory.write_string(sp - 128, "/bin/sh")?;
    /// ```
    ///
    /// ### Error Conditions
    /// The following are **examples** of conditions under which this method may
    /// fail.
    /// - `EINVAL`: The input string contains an internal nul byte, making it
    ///   invalid for conversion to a C-style string.
    /// - `EFAULT`: The write is partial or fails entirely. This ensures that
    ///   strings are written completely or not at all.
    ///
    /// Because this relies on `write_bytes`, consult the documentation for
    /// [`nix::sys::uio::process_vm_writev`]
    /// for other potential underlying errors.
    pub fn write_string(
        &self,
        address: impl Into<u64>,
        string: impl TryIntoCString,
    ) -> nix::Result<()> {
        let cstring = string.try_into_cstring().nix()?;
        self.write_cstring(address, cstring)
    }

    /// Writes a pre-constructed `CStr` into the tracee's memory.
    ///
    /// ### Error Conditions
    /// The following are **examples** of conditions under which this method may
    /// fail.
    /// - `EFAULT`: The write is partial or fails entirely. This ensures that
    ///   strings are written completely or not at all.
    ///
    /// Because this relies on `write_bytes`, consult the documentation for
    /// [`nix::sys::uio::process_vm_writev`]
    /// for other potential underlying errors.
    pub fn write_cstring(
        &self,
        address: impl Into<u64>,
        cstring: impl AsRef<CStr>,
    ) -> nix::Result<()> {
        let bytes = cstring.as_ref().to_bytes_with_nul();

        self.write_bytes(address, bytes)?;

        Ok(())
    }

    /// Writes a single 64-bit word into the tracee's memory.
    ///
    /// ### Example
    /// ```ignore
    /// memory.write_word(stack_ptr, 0x12345678)?;
    /// ```
    pub fn write_word(&self, address: impl Into<u64>, val: u64) -> nix::Result<()> {
        let bytes = val.to_ne_bytes();
        self.write_bytes(address, &bytes)
    }

    /// Writes a byte slice into the tracee's memory and ensures the full length
    /// is written.
    ///
    /// Uses `process_vm_writev` for efficient cross-process memory writing.
    ///
    /// ### Example
    /// ```ignore
    /// let payload = [0xDE, 0xAD, 0xBE, 0xEF];
    /// memory.write_bytes(target_addr, &payload)?;
    /// ```
    ///
    /// ### Error Conditions
    /// The following are **examples** of conditions under which this method may
    /// fail. For a comprehensive list of potential errors, consult the
    /// documentation for [`nix::sys::uio::process_vm_writev`].
    /// - `EFAULT`: Target address range is invalid or read-only in the tracee,
    ///   or the write is partial.
    /// - `ESRCH`: The tracee process no longer exists.
    /// - `EPERM`: Insufficient permissions to write to the tracee's memory.
    pub fn write_bytes(&self, address: impl Into<u64>, bytes: &[u8]) -> nix::Result<()> {
        let address = address.into();
        #[cfg(target_arch = "aarch64")]
        let address = address & 0x00FF_FFFF_FFFF_FFFF;

        let local_iov = [IoSlice::new(bytes)];

        let remote_iov = [RemoteIoVec {
            base: address as usize,
            len: bytes.len(),
        }];

        let written = process_vm_writev(self.pid, &local_iov, &remote_iov)?;
        if written != bytes.len() {
            return Err(nix::Error::EFAULT);
        }

        Ok(())
    }
}
