use std::{ffi::CString, io, iter};

use util::{
    ffi::{CStringResultExt, TryIntoCString, TryIntoCStrings},
    mem::{WORD_SIZE, stack_align, word_align},
};

use crate::tracee::memory::{RemoteBuffer, TraceeMemory, writer::TraceeMemoryWriter};

#[derive(Default, Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub struct PackedCommandInvocation {
    pub cmd_addr: u64,
    pub args_table_addr: u64,
    pub env_table_addr: u64,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct CommandInvocationPacker {
    pub cmd: CString,
    pub args: Vec<CString>,
    pub env: Vec<CString>,
}

impl CommandInvocationPacker {
    pub fn new(cmd: String, args: Vec<String>, env: Vec<String>) -> io::Result<Self> {
        Ok(Self {
            cmd: cmd.try_into_cstring().io()?,
            args: args.try_into_cstrings().io()?,
            env: env.try_into_cstrings().io()?,
        })
    }

    /// Returns the total size required to store the packed invocation.
    /// This ensures the total size is aligned to the architecture's stack
    /// requirement.
    pub fn required_size(&self) -> usize {
        stack_align(self.index_table_size() + self.string_area_size())
    }

    /// The index table stores arrays of pointers (8 bytes each).
    /// Pointers should be contiguous with no gaps.
    pub fn index_table_size(&self) -> usize {
        let args_size = (self.args.len() + 1) * 8;
        let env_size = (self.env.len() + 1) * 8;
        args_size + env_size
    }

    /// The string area stores null-terminated strings.
    /// We align each string to the native word size (8 bytes) for efficient
    /// access.
    pub fn string_area_size(&self) -> usize {
        let mut size = 0;
        for s in iter::once(&self.cmd).chain(&self.args).chain(&self.env) {
            size += s.count_bytes() + 1;
            size = word_align(size);
        }
        size
    }

    pub fn pack_into(
        &self,
        dest_addr: u64,
        memory: TraceeMemory,
    ) -> io::Result<PackedCommandInvocation> {
        let mut index_table_writer = TraceeMemoryWriter::new(
            memory,
            RemoteBuffer::new(dest_addr, self.index_table_size()),
        );
        let mut string_area_writer = TraceeMemoryWriter::new(
            memory,
            RemoteBuffer::new(
                dest_addr + self.index_table_size() as u64,
                self.string_area_size(),
            ),
        );

        let cmd_addr = string_area_writer.capture_address_of(|w| {
            w.write_string(&self.cmd)?;
            w.pad_to_alignment(WORD_SIZE)?;

            Ok(())
        })?;

        // Pack args table
        let args_table_addr = index_table_writer.capture_address_of(|iw| {
            for item in &self.args {
                let item_addr = string_area_writer.capture_address_of(|sw| {
                    sw.write_string(item)?;
                    sw.pad_to_alignment(WORD_SIZE)?;
                    Ok(())
                })?;
                iw.write_word(item_addr)?;
            }
            iw.write_word(0)?;
            Ok(())
        })?;

        // Pack env table
        let env_table_addr = index_table_writer.capture_address_of(|iw| {
            for item in &self.env {
                let item_addr = string_area_writer.capture_address_of(|sw| {
                    sw.write_string(item)?;
                    sw.pad_to_alignment(WORD_SIZE)?;
                    Ok(())
                })?;
                iw.write_word(item_addr)?;
            }
            iw.write_word(0)?;
            Ok(())
        })?;

        debug_assert!(
            *index_table_writer.remote_buffer == cmd_addr,
            "index table size mismatch: writer at {:#x}, expected {:#x}",
            *index_table_writer.remote_buffer,
            cmd_addr,
        );

        Ok(PackedCommandInvocation {
            cmd_addr,
            args_table_addr,
            env_table_addr,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_packer_empty_cmd() {
        let packer = CommandInvocationPacker::new(
            "".to_string(),
            vec!["-c".to_string(), "echo hi".to_string()],
            vec![],
        )
        .unwrap();

        let size = packer.required_size();
        let buffer = vec![0u8; size];
        let dest_addr = buffer.as_ptr() as u64;
        let tracee_memory = TraceeMemory::my();

        let packed = packer
            .pack_into(dest_addr, tracee_memory)
            .expect("pack_into failed");

        // Verify cmd is empty string (just a NULL)
        let cmd = unsafe { std::ffi::CStr::from_ptr(packed.cmd_addr as *const _) };
        assert_eq!(cmd.to_str().unwrap(), "");

        // Verify args table still works
        let args_ptr = packed.args_table_addr as *const u64;
        let arg1_ptr = unsafe { *args_ptr };
        let arg1 = unsafe { std::ffi::CStr::from_ptr(arg1_ptr as *const _) };
        assert_eq!(arg1.to_str().unwrap(), "-c");
    }

    #[test]
    fn test_packer_new_valid() {
        let packer = CommandInvocationPacker::new(
            "/bin/sh".to_string(),
            vec!["-c".to_string(), "echo hi".to_string()],
            vec!["PATH=/usr/bin".to_string()],
        );
        assert!(packer.is_ok());
        let packer = packer.unwrap();
        assert_eq!(packer.args.len(), 2);
        assert_eq!(packer.env.len(), 1);
    }

    #[test]
    fn test_packer_new_null_in_cmd_fails() {
        let result = CommandInvocationPacker::new("/bin/\0sh".to_string(), vec![], vec![]);
        assert!(result.is_err());
    }

    #[test]
    fn test_packer_new_null_in_args_fails() {
        let result = CommandInvocationPacker::new(
            "/bin/sh".to_string(),
            vec!["ok".to_string(), "ba\0d".to_string()],
            vec![],
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_packer_new_null_in_env_fails() {
        let result = CommandInvocationPacker::new(
            "/bin/sh".to_string(),
            vec![],
            vec!["PATH=\0bad".to_string()],
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_index_table_size() {
        // 2 args + NULL_TERM = 3 entries * 8 = 24
        // 1 env + NULL_TERM = 2 entries * 8 = 16
        let packer = CommandInvocationPacker::new(
            "/bin/sh".to_string(),
            vec!["-c".to_string(), "echo".to_string()],
            vec!["HOME=/root".to_string()],
        )
        .unwrap();

        let expected_args = 3 * 8;
        let expected_env = 2 * 8;
        let expected = expected_args + expected_env;

        assert_eq!(packer.index_table_size(), expected);
    }

    #[test]
    fn test_index_table_size_empty() {
        // 0 args + NULL + 0 env + NULL = 2 entries × 8 bytes
        let packer = CommandInvocationPacker::new("/bin/sh".to_string(), vec![], vec![]).unwrap();

        let expected = 2 * 8; // NULL for args, NULL for env

        assert_eq!(packer.index_table_size(), expected);
    }

    #[test]
    fn test_string_area_size_word_aligned() {
        let packer = CommandInvocationPacker::new(
            "/bin/sh".to_string(), // 7 + 1 (nul) = 8
            vec![],
            vec![],
        )
        .unwrap();
        // Only cmd string
        // "/bin/sh\0" = 8 bytes
        let expected = word_align(8);

        assert_eq!(packer.string_area_size(), expected);
    }

    #[test]
    fn test_required_size_is_sum_aligned() {
        let packer = CommandInvocationPacker::new(
            "/bin/sh".to_string(),
            vec!["-c".to_string()],
            vec!["A=B".to_string()],
        )
        .unwrap();
        let raw = packer.index_table_size() + packer.string_area_size();
        assert_eq!(packer.required_size(), stack_align(raw));
    }

    #[test]
    fn test_string_area_accounts_for_nul() {
        // "a" = 1 byte + 1 nul = 2 bytes
        let packer = CommandInvocationPacker::new("a".to_string(), vec![], vec![]).unwrap();

        let expected = word_align(2);

        assert_eq!(packer.string_area_size(), expected);
    }

    #[test]
    fn test_pack_into() {
        let packer = CommandInvocationPacker::new(
            "/bin/sh".to_string(),
            vec!["-c".to_string(), "echo".to_string()],
            vec!["A=B".to_string()],
        )
        .unwrap();

        let size = packer.required_size();
        let buffer = vec![0u8; size];
        let dest_addr = buffer.as_ptr() as u64;
        let tracee_memory = TraceeMemory::my();

        let packed = packer
            .pack_into(dest_addr, tracee_memory)
            .expect("pack_into failed");

        // Verify cmd
        let cmd = unsafe { std::ffi::CStr::from_ptr(packed.cmd_addr as *const _) };
        assert_eq!(cmd.to_str().unwrap(), "/bin/sh");

        // Verify args
        let args_ptr = packed.args_table_addr as *const u64;
        let arg1_ptr = unsafe { *args_ptr };
        let arg2_ptr = unsafe { *args_ptr.add(1) };
        let arg3_ptr = unsafe { *args_ptr.add(2) }; // NULL
        assert_eq!(arg3_ptr, 0);

        let arg1 = unsafe { std::ffi::CStr::from_ptr(arg1_ptr as *const _) };
        let arg2 = unsafe { std::ffi::CStr::from_ptr(arg2_ptr as *const _) };
        assert_eq!(arg1.to_str().unwrap(), "-c");
        assert_eq!(arg2.to_str().unwrap(), "echo");

        // Verify env
        let env_ptr = packed.env_table_addr as *const u64;
        let env1_ptr = unsafe { *env_ptr };
        let env2_ptr = unsafe { *env_ptr.add(1) }; // NULL
        assert_eq!(env2_ptr, 0);

        let env1 = unsafe { std::ffi::CStr::from_ptr(env1_ptr as *const _) };
        assert_eq!(env1.to_str().unwrap(), "A=B");
    }

    #[test]
    fn test_string_alignment_padding() {
        // "a" -> 2 bytes (with nul) -> should pad to 8
        let packer =
            CommandInvocationPacker::new("a".to_string(), vec!["b".to_string()], vec![]).unwrap();

        let size = packer.required_size();
        let buffer = vec![0u8; size];
        let dest_addr = buffer.as_ptr() as u64;
        let tracee_memory = TraceeMemory::my();

        let packed = packer
            .pack_into(dest_addr, tracee_memory)
            .expect("pack_into failed");

        // Individual strings are always 8-byte aligned for efficiency
        assert_eq!(packed.cmd_addr % 8, 0);

        let args_ptr = packed.args_table_addr as *const u64;
        let arg1_ptr = unsafe { *args_ptr };
        assert_eq!(arg1_ptr % 8, 0);

        // Check that there is at least some padding after "a\0"
        assert!(arg1_ptr >= packed.cmd_addr + 2);
    }
}
