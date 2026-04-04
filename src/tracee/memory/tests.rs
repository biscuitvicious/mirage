use super::TraceeMemory;
use nix::unistd::Pid;
use std::ffi::CString;

// Helper to get a TraceeMemory for the current process
fn self_memory() -> TraceeMemory {
    TraceeMemory { pid: Pid::this() }
}

#[test]
fn test_read_write_word() {
    let memory = self_memory();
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
    let memory = self_memory();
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
fn test_read_write_string() {
    let memory = self_memory();
    // Pre-allocate a buffer large enough for our string + null terminator
    let mut buffer = [0xFFu8; 32];
    let addr = buffer.as_mut_ptr() as u64;

    // Write a string
    memory
        .write_string(addr, "test string")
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
fn test_read_string_array() {
    let memory = self_memory();

    // Set up 3 strings in memory
    let str1 = CString::new("first").unwrap();
    let str2 = CString::new("second").unwrap();
    let str3 = CString::new("third").unwrap();

    let ptr1 = str1.as_ptr() as u64;
    let ptr2 = str2.as_ptr() as u64;
    let ptr3 = str3.as_ptr() as u64;
    let ptr_null = 0u64;

    // Create the pointer array
    let array = [ptr1, ptr2, ptr3, ptr_null];
    let array_addr = array.as_ptr() as u64;

    // Test the read_string_array implementation
    let result = memory
        .read_string_array(array_addr)
        .expect("read_string_array failed");
    assert_eq!(result.len(), 3);
    assert_eq!(result[0], "first");
    assert_eq!(result[1], "second");
    assert_eq!(result[2], "third");
}

#[test]
fn test_writer_pad_to_alignment() {
    use super::RemoteBuffer;
    use std::io::Write;
    let memory = self_memory();
    let mut buffer = [0xFFu8; 32];
    let addr = buffer.as_mut_ptr() as u64;

    // Create writer with 32 bytes limit
    let mut writer = super::writer::TraceeMemoryWriter::new(memory, RemoteBuffer::new(addr, 32));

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
    use super::RemoteBuffer;
    let memory = self_memory();
    let mut buffer = [0u8; 16];
    let mut writer = super::writer::TraceeMemoryWriter::new(
        memory,
        RemoteBuffer::new(buffer.as_mut_ptr() as u64, 16),
    );
    let _ = writer.pad_to_alignment(7);
}

#[test]
#[should_panic(expected = "alignment must be at least 2")]
fn test_writer_pad_to_alignment_one() {
    use super::RemoteBuffer;
    let memory = self_memory();
    let mut buffer = [0u8; 16];
    let mut writer = super::writer::TraceeMemoryWriter::new(
        memory,
        RemoteBuffer::new(buffer.as_mut_ptr() as u64, 16),
    );
    let _ = writer.pad_to_alignment(1);
}

#[test]
#[should_panic(expected = "alignment must be at least 2")]
fn test_writer_pad_to_alignment_zero() {
    use super::RemoteBuffer;
    let memory = self_memory();
    let mut buffer = [0u8; 16];
    let mut writer = super::writer::TraceeMemoryWriter::new(
        memory,
        RemoteBuffer::new(buffer.as_mut_ptr() as u64, 16),
    );
    let _ = writer.pad_to_alignment(0);
}

#[test]
#[should_panic(expected = "is out of buffer bounds")]
fn test_remote_buffer_add_overflow() {
    use super::RemoteBuffer;
    let rb = RemoteBuffer::new(0x1000, 10);
    let _ = rb + 11;
}

#[test]
#[should_panic(expected = "is out of buffer bounds")]
fn test_remote_buffer_add_assign_overflow() {
    use super::RemoteBuffer;
    let mut rb = RemoteBuffer::new(0x1000, 10);
    rb += 11;
}
