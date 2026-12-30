use std::io::{self, Write};

use unicat::ByteRope;

use super::{RemoteBuffer, TraceeMemory};

/// A buffered writer for modifying a tracee's memory space.
///
/// `TraceeMemoryWriter` provides an idiomatic [`std::io::Write`] interface for
/// writing data to a specific memory range in a traced process. It buffers
/// writes locally (up to 4KB, capped at `remote_buffer.size()`) to minimize the
/// number of expensive `process_vm_writev` system calls.
///
/// It also strictly enforces a maximum write length via the provided
/// [`RemoteBuffer`] to prevent accidental memory corruption beyond the intended
/// target range in the tracee.
pub struct TraceeMemoryWriter {
    memory: TraceeMemory,
    pub remote_buffer: RemoteBuffer,
    buffer: Vec<u8>,
}

impl Write for TraceeMemoryWriter {
    /// Writes data into the internal buffer, or directly to the tracee if the
    /// write is large.
    ///
    /// This method will automatically call [`Self::flush`] if the internal
    /// buffer is full. It strictly adheres to the `remote_buffer` capacity;
    /// if a write would exceed this limit, it is truncated, and subsequent
    /// writes will return `Ok(0)`.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let remaining_total = self.remote_buffer.size();
        if remaining_total == 0 {
            return Ok(0);
        }

        let write_len = buf.len().min(remaining_total);
        let buf = &buf[..write_len];

        let remaining_capacity = self.buffer.capacity() - self.buffer.len();

        if buf.len() > remaining_capacity {
            self.flush()?;
        }

        if buf.len() >= self.buffer.capacity() {
            // Write directly
            self.memory.write_bytes(*self.remote_buffer, buf)?;
            self.remote_buffer += buf.len();
            return Ok(buf.len());
        }

        self.buffer.extend_from_slice(buf);
        self.remote_buffer += buf.len();
        Ok(buf.len())
    }

    /// Flushes the internal buffer by writing all buffered data to the tracee's
    /// memory.
    fn flush(&mut self) -> io::Result<()> {
        if !self.buffer.is_empty() {
            let write_addr = *self.remote_buffer - self.buffer.len() as u64;
            self.memory.write_bytes(write_addr, &self.buffer)?;
            self.buffer.clear();
        }
        Ok(())
    }
}

impl Drop for TraceeMemoryWriter {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

impl TraceeMemoryWriter {
    const ZERO_BLOCK: [u8; 16] = [0u8; 16];

    /// Creates a new `TraceeMemoryWriter` for the specified remote buffer.
    ///
    /// ### Arguments
    /// * `memory`: A handle to the tracee's memory.
    /// * `remote_buffer`: The remote memory region to write into.
    ///
    /// ### Example
    /// ```ignore
    /// let buffer = RemoteBuffer::new(0x400000, 1024);
    /// let writer = TraceeMemoryWriter::new(tracee.memory, buffer);
    /// ```
    pub fn new(memory: TraceeMemory, remote_buffer: RemoteBuffer) -> Self {
        let cap = remote_buffer.size().min(4096);
        Self {
            memory,
            remote_buffer,
            buffer: Vec::with_capacity(cap),
        }
    }

    /// Writes a single 64-bit word (native endian) to the tracee's memory.
    ///
    /// This method ensures the entire 8 bytes are written by looping on partial
    /// writes.
    ///
    /// ### Error Conditions
    /// Returns `io::ErrorKind::WriteZero` if the remote buffer is full or if
    /// the write crosses into an unmapped memory region.
    pub fn write_word(&mut self, val: u64) -> io::Result<usize> {
        self.write_fully(&val.to_ne_bytes())
    }

    /// Writes every chunk of a [`ByteRope`] (including a [`unicat::CRope`])
    /// verbatim into the buffered writer.
    ///
    /// ### Error Conditions
    /// Returns `io::ErrorKind::WriteZero` if the remote buffer is too small to
    /// fit all chunks.
    pub fn write_rope<'a>(&mut self, rope: impl Into<ByteRope<'a>>) -> io::Result<usize> {
        let mut total = 0;
        for chunk in rope.into().chunks() {
            if !chunk.is_empty() {
                total += self.write_fully(chunk)?;
            }
        }
        Ok(total)
    }

    /// Helper to ensure a buffer is written in its entirety.
    ///
    /// Returns `io::ErrorKind::WriteZero` if the underlying `write` returns 0
    /// before the buffer is fully drained.
    fn write_fully(&mut self, mut buf: &[u8]) -> io::Result<usize> {
        let total = buf.len();
        while !buf.is_empty() {
            match self.write(buf) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write whole buffer",
                    ));
                }
                Ok(n) => buf = &buf[n..],
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(total)
    }

    /// Pads the remote address to the specified alignment by writing zero
    /// bytes.
    ///
    /// This is typically used to ensure that subsequent structures or strings
    /// start on an architecture-mandated word boundary.
    ///
    /// ### Preconditions
    /// - `alignment` must be a power of two.
    /// - `alignment` must be at least 2.
    ///
    /// ### Example
    /// ```ignore
    /// writer.write_rope(some_crope)?;
    /// writer.pad_to_alignment(16)?; // Align next write to 16 bytes
    /// ```
    pub fn pad_to_alignment(&mut self, alignment: usize) -> io::Result<usize> {
        assert!(alignment >= 2, "alignment must be at least 2");
        assert!(
            alignment.is_power_of_two(),
            "alignment must be a power of two"
        );

        let offset = (*self.remote_buffer % alignment as u64) as usize;
        if offset == 0 {
            return Ok(0);
        }
        let padding_len = alignment - offset;

        // If padding fits in our zero block, use it directly.
        // Otherwise (unlikely for word alignment), fall back to a loop or allocation.
        if padding_len <= Self::ZERO_BLOCK.len() {
            self.write_fully(&Self::ZERO_BLOCK[..padding_len])
        } else {
            let mut total_padded = 0;
            let mut remaining = padding_len;
            while remaining > 0 {
                let chunk = remaining.min(Self::ZERO_BLOCK.len());
                total_padded += self.write_fully(&Self::ZERO_BLOCK[..chunk])?;
                remaining -= chunk;
            }
            Ok(total_padded)
        }
    }

    /// Records the current remote address, executes a write operation, and
    /// returns the address.
    ///
    /// This is useful for building pointer tables where you need to know where
    /// a dynamically-sized payload was just written.
    ///
    /// ### Example
    /// ```ignore
    /// let str_ptr = writer.capture_address_of(|w| {
    ///     w.write_rope(my_crope)?;
    ///     Ok(())
    /// })?;
    /// // Now write str_ptr into a table
    /// writer.write_word(str_ptr)?;
    /// ```
    pub fn capture_address_of(
        &mut self,
        mut write_op: impl FnMut(&mut Self) -> io::Result<()>,
    ) -> io::Result<u64> {
        let previous_position = *self.remote_buffer;

        write_op(self)?;

        // Assert that the position has advanced
        assert!(*self.remote_buffer > previous_position);

        Ok(previous_position)
    }
}
