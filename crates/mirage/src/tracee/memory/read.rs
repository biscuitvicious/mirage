use std::{
    ffi::{CString, OsString},
    io::IoSliceMut,
    os::unix::ffi::OsStringExt,
    path::PathBuf,
};

use unicat::ffi::{CStringResultExt, TryIntoCString};

use super::{
    TraceeMemory,
    uio::{RemoteIoVec, process_vm_readv},
};

impl TraceeMemory {
    /// Reads a null-terminated array of string pointers (like `argv` or
    /// `envp`).
    ///
    /// It stops when it encounters a null pointer (0).
    ///
    /// ### Example
    /// ```ignore
    /// let args = memory.read_string_array(argv_ptr)?;
    /// for arg in args {
    ///     println!("Arg: {}", arg);
    /// }
    /// ```
    ///
    /// ### Error Conditions
    /// The following are **examples** of conditions under which this method may
    /// fail.
    /// - `EFAULT`: An address range is invalid in the tracee's memory (e.g., an incomplete read of
    ///   a pointer or reaching unmapped memory before finding a null-terminator).
    /// - `EIO`: An internal consistency error occurred while processing read data.
    ///
    /// Because this relies on underlying read operations, consult the
    /// documentation for [`nix::sys::uio::process_vm_readv`]
    pub fn read_os_string_array(&self, address: u64) -> nix::Result<Vec<OsString>> {
        if address == 0 {
            return Ok(Vec::new());
        }

        let mut result = Vec::new();
        let mut next_cell_address = address;
        let mut pointer_buffer = [0u8; 256]; // Read up to 32 pointers at a time

        let mut data_buffer = Vec::new();
        let mut data_buffer_address = 0;

        'outer: loop {
            let bytes_read = self.read_bytes_into(next_cell_address, &mut pointer_buffer)?;
            if bytes_read == 0 || bytes_read % 8 != 0 {
                return Err(nix::Error::EFAULT); // Incomplete read of a pointer
            }

            let num_pointers = bytes_read / 8;
            for i in 0..num_pointers {
                let start = i * 8;
                let ptr_bytes: [u8; 8] = pointer_buffer[start..start + 8]
                    .try_into()
                    .map_err(|_| nix::errno::Errno::EIO)?;
                let next_string_address = u64::from_ne_bytes(ptr_bytes);

                if next_string_address == 0 {
                    break 'outer;
                }

                #[cfg(target_arch = "aarch64")]
                let max_padding = 15;
                #[cfg(not(target_arch = "aarch64"))]
                let max_padding = 7;

                let buffer_end_address = data_buffer_address + data_buffer.len() as u64;

                // If the next string is contiguous with, inside, or slightly after our current
                // buffer, reuse it.
                if next_string_address >= data_buffer_address
                    && next_string_address <= buffer_end_address + max_padding
                {
                    if next_string_address > buffer_end_address {
                        // Pad the buffer to bridge the gap to the next string
                        let gap = (next_string_address - buffer_end_address) as usize;
                        data_buffer.resize(data_buffer.len() + gap, 0);
                    }
                } else {
                    // Not contiguous or out of bounds. Reset the buffer.
                    data_buffer.clear();
                    data_buffer_address = next_string_address;
                }

                loop {
                    let offset = (next_string_address - data_buffer_address) as usize;

                    if let Some(null_pos) = data_buffer[offset..].iter().position(|&b| b == 0) {
                        let string_bytes = &data_buffer[offset..offset + null_pos];
                        result.push(OsString::from_vec(string_bytes.to_vec()));
                        break;
                    }

                    // No null terminator found, so we need to extend our buffer.
                    let start_len = data_buffer.len();
                    data_buffer.resize(start_len + 4096, 0); // Read 4KB at a time

                    let read_address = data_buffer_address + start_len as u64;
                    let chunk_bytes_read =
                        self.read_bytes_into(read_address, &mut data_buffer[start_len..])?;

                    if chunk_bytes_read == 0 {
                        return Err(nix::Error::EFAULT); // Hit unmapped memory before a null byte
                    }

                    data_buffer.truncate(start_len + chunk_bytes_read);
                }
            }

            next_cell_address += (num_pointers * 8) as u64;
        }

        Ok(result)
    }

    /// Reads a null-terminated string of raw bytes from the tracee's memory.
    pub fn read_bytes_to_null(&self, address: u64) -> nix::Result<Vec<u8>> {
        const CHUNK: usize = 256;

        let mut stack_buf = [0u8; CHUNK];
        let bytes_read = self.read_bytes_into(address, &mut stack_buf)?;
        if bytes_read == 0 {
            return Err(nix::Error::EFAULT);
        }

        if let Some(pos) = stack_buf[..bytes_read].iter().position(|&b| b == 0) {
            return Ok(stack_buf[..pos].to_vec());
        }

        let mut buffer = Vec::with_capacity(CHUNK * 2);
        buffer.extend_from_slice(&stack_buf[..bytes_read]);

        let mut current_address = address + bytes_read as u64;
        loop {
            let start_len = buffer.len();
            buffer.resize(start_len + CHUNK, 0);

            let bytes_read = self.read_bytes_into(current_address, &mut buffer[start_len..])?;
            if bytes_read == 0 {
                return Err(nix::Error::EFAULT);
            }

            let new_bytes = &buffer[start_len..start_len + bytes_read];
            if let Some(pos) = new_bytes.iter().position(|&b| b == 0) {
                buffer.truncate(start_len + pos);
                return Ok(buffer);
            }

            buffer.truncate(start_len + bytes_read);
            current_address += bytes_read as u64;
        }
    }

    /// Reads a null-terminated string from the tracee's memory and returns it
    /// as a `PathBuf`.
    pub fn read_path(&self, address: u64) -> nix::Result<PathBuf> {
        let bytes = self.read_bytes_to_null(address)?;
        Ok(PathBuf::from(OsString::from_vec(bytes)))
    }

    /// Reads a null-terminated string from the tracee's memory and returns it
    /// as a `CString`.
    ///
    /// This method reads in chunks of 256 bytes until a null terminator is
    /// found.
    ///
    /// ### Error Conditions
    /// The following is an **example** of a condition under which this method
    /// may fail.
    /// - `EFAULT`: The read crosses into unmapped memory before a null terminator is found.
    ///
    /// Consult the documentation for [`nix::sys::uio::process_vm_readv`]
    /// for examples of such underlying errors.
    pub fn read_cstring(&self, address: u64) -> nix::Result<CString> {
        const CHUNK: usize = 256;

        let mut stack_buf = [0u8; CHUNK];
        let bytes_read = self.read_bytes_into(address, &mut stack_buf)?;
        if bytes_read == 0 {
            return Err(nix::Error::EFAULT);
        }

        if let Some(pos) = stack_buf[..bytes_read].iter().position(|&b| b == 0) {
            return stack_buf[..pos].try_into_cstring().nix();
        }

        let mut buffer = Vec::with_capacity(CHUNK * 2);
        buffer.extend_from_slice(&stack_buf[..bytes_read]);

        let mut current_address = address + bytes_read as u64;
        loop {
            let start_len = buffer.len();
            buffer.resize(start_len + CHUNK, 0);

            let bytes_read = self.read_bytes_into(current_address, &mut buffer[start_len..])?;
            if bytes_read == 0 {
                return Err(nix::Error::EFAULT);
            }

            let new_bytes = &buffer[start_len..start_len + bytes_read];
            if let Some(pos) = new_bytes.iter().position(|&b| b == 0) {
                buffer.truncate(start_len + pos);
                return buffer.try_into_cstring().nix();
            }

            buffer.truncate(start_len + bytes_read);
            current_address += bytes_read as u64;
        }
    }

    /// Reads a null-terminated string from the tracee's memory and performs a
    /// lossy UTF-8 conversion.
    ///
    /// Uses a stack-allocated buffer for the common case (strings shorter than
    /// 256 bytes), falling back to heap allocation only for longer strings.
    ///
    /// ### Example
    /// ```ignore
    /// let path = memory.read_string(filename_ptr)?;
    /// ```
    ///
    /// ### Error Conditions
    /// The following is **an example** of a condition under which this method
    /// may fail.
    /// - `EFAULT`: The read crosses into unmapped memory before a null terminator is found.
    ///
    /// Consult the documentation for [`nix::sys::uio::process_vm_readv`]
    /// for examples of such underlying errors.
    pub fn read_string(&self, address: u64) -> nix::Result<String> {
        const CHUNK: usize = 256;

        let mut stack_buf = [0u8; CHUNK];
        let bytes_read = self.read_bytes_into(address, &mut stack_buf)?;
        if bytes_read == 0 {
            return Err(nix::Error::EFAULT);
        }

        if let Some(pos) = stack_buf[..bytes_read].iter().position(|&b| b == 0) {
            return Ok(String::from_utf8_lossy(&stack_buf[..pos]).into_owned());
        }

        let mut buffer = Vec::with_capacity(CHUNK * 2);
        buffer.extend_from_slice(&stack_buf[..bytes_read]);

        let mut current_address = address + bytes_read as u64;
        loop {
            let start_len = buffer.len();
            buffer.resize(start_len + CHUNK, 0);

            let bytes_read = self.read_bytes_into(current_address, &mut buffer[start_len..])?;
            if bytes_read == 0 {
                return Err(nix::Error::EFAULT);
            }

            let new_bytes = &buffer[start_len..start_len + bytes_read];
            if let Some(pos) = new_bytes.iter().position(|&b| b == 0) {
                buffer.truncate(start_len + pos);
                return Ok(String::from_utf8_lossy(&buffer).into_owned());
            }

            buffer.truncate(start_len + bytes_read);
            current_address += bytes_read as u64;
        }
    }

    /// Reads a single 64-bit word from the tracee's memory.
    ///
    /// Typical usage is for reading pointers or registers from memory.
    ///
    /// ### Example
    /// ```ignore
    /// let rip = memory.read_word(regs.rip)?;
    /// ```
    ///
    /// ### Error Conditions
    /// The following is an **example** of a condition under which this method
    /// may fail.
    /// - `EFAULT`: 8 bytes could not be read.
    ///
    /// Because this relies on `read_bytes_into`, consult the documentation for
    /// [`nix::sys::uio::process_vm_readv`]
    /// for other potential underlying errors.
    pub fn read_word(&self, address: u64) -> nix::Result<u64> {
        let mut buf = [0u8; 8];

        let bytes_read = self.read_bytes_into(address, &mut buf)?;
        if bytes_read != 8 {
            return Err(nix::Error::EFAULT);
        }

        Ok(u64::from_ne_bytes(buf))
    }

    /// Reads a fixed number of bytes from the tracee's address space and
    /// returns them in a `Vec<u8>`.
    ///
    /// This is a convenience wrapper around `read_bytes_into`.
    ///
    /// ### Example
    /// ```ignore
    /// let data = memory.read_bytes(0x400000, 64)?;
    /// assert!(data.len() <= 64);
    /// ```
    ///
    /// ### Error Conditions
    /// Similar to `read_bytes_into`. If the read is partial, the returned `Vec`
    /// will be shorter than the requested `len`. See
    /// [`nix::sys::uio::process_vm_readv`] for more examples of underlying
    /// errors.
    pub fn read_bytes(&self, address: u64, len: usize) -> nix::Result<Vec<u8>> {
        if len <= 256 {
            let mut stack_buf = [0u8; 256];
            let bytes_read = self.read_bytes_into(address, &mut stack_buf[..len])?;
            if bytes_read == 0 {
                return Ok(Vec::new());
            }
            return Ok(stack_buf[..bytes_read].to_vec());
        }

        let mut buf = vec![0u8; len];
        let bytes_read = self.read_bytes_into(address, &mut buf)?;
        if bytes_read != len {
            buf.truncate(bytes_read);
        }
        Ok(buf)
    }

    /// Reads exactly `buf.len()` bytes from the tracee's address space,
    /// returning `EFAULT` if the read is partial (e.g. crosses into an
    /// unmapped page).
    pub fn read_exact_into(&self, address: u64, buf: &mut [u8]) -> nix::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let bytes_read = self.read_bytes_into(address, buf)?;
        if bytes_read != buf.len() {
            return Err(nix::Error::EFAULT);
        }
        Ok(())
    }

    /// Reads exactly `len` bytes from the tracee's address space into a `Vec`,
    /// returning `EFAULT` on any partial read.
    pub fn read_bytes_exact(&self, address: u64, len: usize) -> nix::Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0u8; len];
        self.read_exact_into(address, &mut buf)?;
        Ok(buf)
    }

    /// Reads memory from the tracee's address space into a provided buffer.
    ///
    /// This method uses `process_vm_readv` for efficient cross-process memory
    /// reading.
    ///
    /// ### Example
    /// ```ignore
    /// let mut buf = [0u8; 16];
    /// let bytes_read = memory.read_bytes_into(0x400000, &mut buf)?;
    /// println!("Read {} bytes: {:?}", bytes_read, buf);
    /// ```
    ///
    /// ### Partial Reads
    /// It is common for this method to read fewer bytes than requested
    /// (`bytes_read < buf.len()`). This typically occurs when:
    /// 1. The read crosses a page boundary into unmapped or protected memory.
    /// 2. The tracee process terminates or its memory mapping changes during the operation.
    ///
    /// If a partial read occurs, it means only the first `bytes_read` of `buf`
    /// are valid. You should typically check if the returned length matches
    /// your requirements:
    /// ```ignore
    /// let mut buf = [0u8; 8];
    /// let n = memory.read_bytes_into(address, &mut buf)?;
    /// if n < 8 {
    ///     return Err(nix::Error::EFAULT); // Treat partial read as an error if fixed size is expected
    /// }
    /// ```
    ///
    /// ### Error Conditions
    /// The following are **examples** of conditions under which this method may
    /// fail. For a comprehensive list of potential errors, consult the
    /// documentation for [`nix::sys::uio::process_vm_readv`].
    /// - `EFAULT`: The address range is invalid in the tracee's address space.
    /// - `ESRCH`: The tracee process no longer exists.
    /// - `EPERM`: Insufficient permissions to read the tracee's memory.
    pub fn read_bytes_into(&self, address: u64, buf: &mut [u8]) -> nix::Result<usize> {
        #[cfg(target_arch = "aarch64")]
        let address = address & 0x00FF_FFFF_FFFF_FFFF;

        let len = buf.len();
        let local_iov = IoSliceMut::new(buf);

        let remote_iov = RemoteIoVec {
            base: address as usize,
            len,
        };

        process_vm_readv(self.pid, &mut [local_iov], &[remote_iov])
    }
}
