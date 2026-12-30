use nix::unistd::Pid;

pub mod buffer;
pub mod read;
pub mod uio;
pub mod write;
pub mod writer;

pub use buffer::RemoteBuffer;
pub use writer::TraceeMemoryWriter;

/// A high-level interface for inspecting and modifying the memory space of a
/// traced process (tracee).
///
/// This struct is a lightweight handle wrapping the tracee's Process ID
/// (`Pid`). It provides safe, convenient wrappers around the Linux
/// `process_vm_readv` and `process_vm_writev` syscalls. This allows the tracer
/// to efficiently read and write variables, strings, and byte arrays
/// directly in the tracee's address space without needing to inject code or
/// force the tracee to execute memory-related syscalls.
///
/// ### Architecture Notes
/// On targets like `aarch64`, memory addresses often incorporate features such
/// as Top Byte Ignore (TBI) where the upper bits are used for pointer tagging.
/// This interface automatically sanitizes these addresses by stripping tags
/// before performing read/write operations to prevent `EFAULT` errors.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct TraceeMemory {
    pub pid: Pid,
}

impl TraceeMemory {
    pub fn my() -> Self {
        Self::new(Pid::this())
    }

    pub fn new(pid: Pid) -> Self {
        TraceeMemory { pid }
    }
}

#[cfg(test)]
mod tests {
    use std::{ffi::OsString, io::Write};

    use unicat::ffi::IntoCString;

    use super::{RemoteBuffer, TraceeMemory, writer::TraceeMemoryWriter};

    #[test]
    fn test_read_write_word() {
        let memory = TraceeMemory::my();
        let mut data: u64 = 0xDEADBEEFCAFEBABE;
        let addr = &mut data as *mut _ as u64;

        let read_val = memory.read_word(addr).expect("read_word failed");
        assert_eq!(read_val, 0xDEADBEEFCAFEBABE);

        memory
            .write_word(addr, 0x1122334455667788)
            .expect("write_word failed");
        assert_eq!(data, 0x1122334455667788);
    }

    #[test]
    fn test_read_write_bytes() {
        let memory = TraceeMemory::my();
        let mut buffer = [0u8; 16];
        let addr = buffer.as_mut_ptr() as u64;

        memory
            .write_bytes(addr, b"Hello, memory!")
            .expect("write_bytes failed");
        assert_eq!(&buffer[..14], b"Hello, memory!");

        let read_data = memory.read_bytes(addr, 14).expect("read_bytes failed");
        assert_eq!(read_data.as_slice(), b"Hello, memory!");
    }

    #[test]
    fn test_read_string() {
        let memory = TraceeMemory::my();
        // Pre-allocate a buffer large enough for our string + null terminator
        let mut buffer = [0xFFu8; 32];
        let addr = buffer.as_mut_ptr() as u64;

        // Write a string
        memory
            .write_cstring(addr, "test string".into_cstring())
            .expect("write_string failed");

        // Ensure it was null-terminated properly
        assert_eq!(&buffer[..12], b"test string\0");

        // Read it back
        let read_str = memory.read_string(addr).expect("read_string failed");
        assert_eq!(read_str, "test string");

        // Try reading it as a CString
        let read_cstr = memory.read_cstring(addr).expect("read_cstring failed");
        assert_eq!(read_cstr.to_str().unwrap(), "test string");
    }

    #[test]
    fn test_write_rope_gathers_chunks() {
        use unicat::{ByteRope, ByteRopeVec};

        let memory = TraceeMemory::my();
        let mut buffer = [0xFFu8; 32];
        let addr = buffer.as_mut_ptr() as u64;

        let parts: [&[u8]; 3] = [b"hello", b", ", b"world\0"];
        let rope = ByteRope::from_slice(&parts);

        memory.write_rope(addr, rope).expect("write_rope failed");

        assert_eq!(&buffer[..13], b"hello, world\0");
        assert_eq!(buffer[13], 0xFF, "write_rope must not write past the rope");

        // Sliced ByteRope (trimmed head + mid + tail) writes cleanly via
        // scatter/gather
        buffer.fill(0xFF);
        let trimmed = rope.slice(2..11); // "llo, worl"
        memory
            .write_rope(addr, trimmed)
            .expect("write_rope(sliced) failed");
        assert_eq!(&buffer[..9], b"llo, worl");
        assert_eq!(buffer[9], 0xFF);

        // ByteRopeVec converts via `&vec`
        buffer.fill(0xFF);
        let mut vec = ByteRopeVec::from_slice(&parts[..2]);
        vec.push(b"mirage\0");
        memory
            .write_rope(addr, &vec)
            .expect("write_rope(&ByteRopeVec) failed");
        assert_eq!(&buffer[..14], b"hello, mirage\0");
        assert_eq!(buffer[14], 0xFF);

        // Fixed-size array of byte slices converts directly
        buffer.fill(0xFF);
        memory
            .write_rope(addr, &parts)
            .expect("write_rope(&parts) failed");
        assert_eq!(&buffer[..13], b"hello, world\0");
        assert_eq!(buffer[13], 0xFF);
    }

    #[test]
    fn test_write_rope_empty() {
        use unicat::ByteRope;

        let memory = TraceeMemory::my();
        let mut buffer = [0xFFu8; 4];
        let addr = buffer.as_mut_ptr() as u64;

        memory
            .write_rope(addr, ByteRope::new())
            .expect("empty write_rope failed");
        assert_eq!(buffer, [0xFF; 4]);

        let empties: [&[u8]; 3] = [b"", b"", b""];
        memory
            .write_rope(addr, &empties)
            .expect("all-empty chunks write_rope failed");
        assert_eq!(buffer, [0xFF; 4]);
    }

    #[test]
    fn test_write_rope_spills_past_stack_iov_cap() {
        let memory = TraceeMemory::my();
        let mut buffer = [0xFFu8; 32];
        let addr = buffer.as_mut_ptr() as u64;

        // 11 chunks (> STACK_IOV_CAP = 8) including empty slices
        let parts: [&[u8]; 11] = [
            b"0", b"1", b"", b"2", b"3", b"4", b"5", b"6", b"7", b"8", b"9\0",
        ];
        memory
            .write_rope(addr, &parts)
            .expect("write_rope heap spill failed");

        assert_eq!(&buffer[..11], b"0123456789\0");
        assert_eq!(buffer[11], 0xFF);
    }

    #[test]
    fn test_read_os_string_array() {
        let memory = TraceeMemory::my();

        // Set up 3 strings in memory
        let str1 = "first".into_cstring();
        let str2 = "second".into_cstring();
        let str3 = "third".into_cstring();

        let ptr1 = str1.as_ptr() as u64;
        let ptr2 = str2.as_ptr() as u64;
        let ptr3 = str3.as_ptr() as u64;
        let ptr_null = 0u64;

        // Create the pointer array
        let array = [ptr1, ptr2, ptr3, ptr_null];
        let array_addr = array.as_ptr() as u64;

        // Test the read_os_string_array implementation
        let result = memory
            .read_os_string_array(array_addr)
            .expect("read_os_string_array failed");
        assert_eq!(result.len(), 3);
        assert_eq!(result[0], OsString::from("first"));
        assert_eq!(result[1], OsString::from("second"));
        assert_eq!(result[2], OsString::from("third"));
    }

    #[test]
    fn test_read_os_string_array_null() {
        let memory = TraceeMemory::my();
        let result = memory
            .read_os_string_array(0)
            .expect("read_os_string_array(0) failed");
        assert!(result.is_empty());
    }

    #[test]
    fn test_writer_pad_to_alignment() {
        let memory = TraceeMemory::my();
        let mut buffer = [0xFFu8; 32];
        let addr = buffer.as_mut_ptr() as u64;

        // Create writer with 32 bytes limit
        let mut writer = TraceeMemoryWriter::new(memory, RemoteBuffer::new(addr, 32));

        // Write 3 bytes
        writer.write_all(b"abc").expect("write_all failed");
        assert_eq!(*writer.remote_buffer, addr + 3);

        // Pad to 8-byte alignment
        writer.pad_to_alignment(8).expect("pad_to_alignment failed");
        assert_eq!(*writer.remote_buffer, addr + 8);

        // Flush to ensure data is written
        writer.flush().expect("flush failed");

        // Check buffer: "abc" + 5 nulls
        assert_eq!(&buffer[..8], b"abc\0\0\0\0\0");
    }

    #[test]
    #[should_panic(expected = "alignment must be a power of two")]
    fn test_writer_pad_to_alignment_invalid_power_of_two() {
        let memory = TraceeMemory::my();
        let mut buffer = [0u8; 16];
        let mut writer =
            TraceeMemoryWriter::new(memory, RemoteBuffer::new(buffer.as_mut_ptr() as u64, 16));
        let _ = writer.pad_to_alignment(7);
    }

    #[test]
    #[should_panic(expected = "alignment must be at least 2")]
    fn test_writer_pad_to_alignment_one() {
        let memory = TraceeMemory::my();
        let mut buffer = [0u8; 16];
        let mut writer =
            TraceeMemoryWriter::new(memory, RemoteBuffer::new(buffer.as_mut_ptr() as u64, 16));
        let _ = writer.pad_to_alignment(1);
    }

    #[test]
    #[should_panic(expected = "alignment must be at least 2")]
    fn test_writer_pad_to_alignment_zero() {
        let memory = TraceeMemory::my();
        let mut buffer = [0u8; 16];
        let mut writer =
            TraceeMemoryWriter::new(memory, RemoteBuffer::new(buffer.as_mut_ptr() as u64, 16));
        let _ = writer.pad_to_alignment(0);
    }
}
