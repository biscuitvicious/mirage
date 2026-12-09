use super::{
    TraceeMemory,
    uio::{RemoteIoVec, process_vm_writev},
};
use std::{ffi::CStr, io::IoSlice};
use unicat::ByteRope;

impl TraceeMemory {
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

    /// Writes a [`ByteRope`] (or anything convertible into one: `&ByteRopeVec`,
    /// `&[&[u8]]`, `&[&[u8]; N]`, or `&[u8]`) into the tracee's memory,
    /// gathering its chunks into a single `process_vm_writev` call against one
    /// contiguous [`RemoteIoVec`].
    ///
    /// No intermediate contiguous buffer (and no `CString`) is allocated: up to
    /// 8 non-empty chunks (matching Linux's `UIO_FASTIOV`) are gathered into a
    /// stack-allocated `IoSlice` array with zero heap allocations, spilling to
    /// a `Vec` only for larger ropes.
    ///
    /// The rope's bytes are written verbatim — no terminating nul is appended.
    /// Callers writing a C-string should include the terminator as a chunk
    /// (e.g. `&[base.as_bytes(), b"/", name.as_bytes(), b"\0"]`), or use
    /// [`Self::write_cstring`] instead.
    ///
    /// ### Example
    /// ```ignore
    /// let parts: [&[u8]; 4] = [base.as_bytes(), b"/", name.as_bytes(), b"\0"];
    /// memory.write_rope(sp - 128, &parts)?;
    /// ```
    ///
    /// ### Error Conditions
    /// The following are **examples** of conditions under which this method may
    /// fail.
    /// - `EFAULT`: The target address range is invalid or read-only in the
    ///   tracee, or the write is partial.
    /// - `ESRCH`: The tracee process no longer exists.
    /// - `EPERM`: Insufficient permissions to write to the tracee's memory.
    pub fn write_rope<'a>(
        &self,
        address: impl Into<u64>,
        rope: impl Into<ByteRope<'a>>,
    ) -> nix::Result<()> {
        const STACK_IOV_CAP: usize = 8; // Matches Linux kernel UIO_FASTIOV

        let rope = rope.into();
        let base = sanitize_address(address.into()) as usize;

        let mut total_len = 0usize;
        let mut stack_iov = [IoSlice::new(&[]); STACK_IOV_CAP];
        let mut heap_iov: Vec<IoSlice<'_>>;

        let local_iov: &[IoSlice<'_>] = if rope.num_chunks() <= STACK_IOV_CAP {
            let mut n = 0;
            for chunk in rope.chunks() {
                if !chunk.is_empty() {
                    stack_iov[n] = IoSlice::new(chunk);
                    total_len += chunk.len();
                    n += 1;
                }
            }
            &stack_iov[..n]
        } else {
            heap_iov = Vec::with_capacity(rope.num_chunks());
            for chunk in rope.chunks() {
                if !chunk.is_empty() {
                    heap_iov.push(IoSlice::new(chunk));
                    total_len += chunk.len();
                }
            }
            &heap_iov
        };

        let remote_iov = [RemoteIoVec {
            base,
            len: total_len,
        }];

        self.write_scattered(total_len, local_iov, &remote_iov)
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
        let base = sanitize_address(address.into()) as usize;

        let local_iov = [IoSlice::new(bytes)];

        let remote_iov = [RemoteIoVec {
            base,
            len: bytes.len(),
        }];

        self.write_scattered(bytes.len(), &local_iov, &remote_iov)
    }

    /// Runs one `process_vm_writev` call over `local_iov`/`remote_iov` and
    /// requires all `expected` bytes to be written.
    fn write_scattered(
        &self,
        expected: usize,
        local_iov: &[IoSlice<'_>],
        remote_iov: &[RemoteIoVec],
    ) -> nix::Result<()> {
        if expected == 0 {
            return Ok(());
        }

        let written = process_vm_writev(self.pid, local_iov, remote_iov)?;
        if written != expected {
            return Err(nix::Error::EFAULT);
        }

        Ok(())
    }
}

/// Strips pointer tags (e.g. aarch64 TBI) from a tracee address.
#[inline]
fn sanitize_address(address: u64) -> u64 {
    #[cfg(target_arch = "aarch64")]
    let address = address & 0x00FF_FFFF_FFFF_FFFF;

    address
}
