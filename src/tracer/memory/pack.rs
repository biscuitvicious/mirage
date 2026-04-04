use std::ffi::CString;
use std::io;
use std::iter;

use crate::tracee::memory::RemoteBuffer;
use crate::tracee::memory::writer::TraceeMemoryWriter;
use crate::tracee::process::TraceeProcess;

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
            cmd: CString::new(cmd)?,
            args: args
                .into_iter()
                .map(CString::new)
                .collect::<Result<Vec<_>, _>>()?,
            env: env
                .into_iter()
                .map(CString::new)
                .collect::<Result<Vec<_>, _>>()?,
        })
    }

    pub fn required_size(&self) -> usize {
        self.index_table_size() + self.string_area_size()
    }

    pub fn index_table_size(&self) -> usize {
        util::arch_word_align((self.args.len() + 1) * 8)
            + util::arch_word_align((self.env.len() + 1) * 8)
    }

    pub fn string_area_size(&self) -> usize {
        let mut size = 0;
        for s in iter::once(&self.cmd).chain(&self.args).chain(&self.env) {
            size += s.count_bytes() + 1;
            size = util::arch_word_align(size);
        }
        size
    }

    pub fn pack_into(
        &self,
        dest_addr: u64,
        tracee: TraceeProcess,
    ) -> io::Result<PackedCommandInvocation> {
        let mut index_table_writer = TraceeMemoryWriter::new(
            tracee.memory,
            RemoteBuffer::new(dest_addr, self.index_table_size()),
        );
        let mut string_area_writer = TraceeMemoryWriter::new(
            tracee.memory,
            RemoteBuffer::new(
                dest_addr + self.index_table_size() as u64,
                self.string_area_size(),
            ),
        );

        let cmd_addr = string_area_writer.capture_address_of(|w| {
            w.write_string(&self.cmd)?;
            w.pad_to_alignment(util::ARCH_WORD_SIZE)?;

            Ok(())
        })?;

        let [args_table_addr, env_table_addr] =
            [&self.args, &self.env].map(|vals| -> io::Result<u64> {
                index_table_writer.capture_address_of(|w| {
                    for val in vals {
                        let addr = string_area_writer.capture_address_of(|w| {
                            w.write_string(val)?;
                            w.pad_to_alignment(util::ARCH_WORD_SIZE)?;
                            Ok(())
                        })?;
                        w.write_word(addr)?;
                    }
                    w.write_word(0)?;
                    w.pad_to_alignment(util::ARCH_WORD_SIZE)?;
                    Ok(())
                })
            });

        // On aarch64, index_table_size is 16-byte aligned, but we might only write 8-byte words.
        // So position might be less than cmd_addr (padding).
        assert!(*index_table_writer.remote_buffer <= cmd_addr);

        Ok(PackedCommandInvocation {
            cmd_addr,
            args_table_addr: args_table_addr?,
            env_table_addr: env_table_addr?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // 2 args + NULL_TERM = 3 entries * 8 = 24 -> aligned to ARCH_WORD_SIZE
        // 1 env + NULL_TERM = 2 entries * 8 = 16 -> aligned to ARCH_WORD_SIZE
        let packer = CommandInvocationPacker::new(
            "/bin/sh".to_string(),
            vec!["-c".to_string(), "echo".to_string()],
            vec!["HOME=/root".to_string()],
        )
        .unwrap();

        let expected_args = util::arch_word_align(3 * 8);
        let expected_env = util::arch_word_align(2 * 8);
        let expected = expected_args + expected_env;

        assert_eq!(packer.index_table_size(), expected);
    }

    #[test]
    fn test_index_table_size_empty() {
        // 0 args + NULL + 0 env + NULL = 2 entries × 8 bytes
        let packer = CommandInvocationPacker::new("/bin/sh".to_string(), vec![], vec![]).unwrap();

        let raw_size = 2 * 8;
        let expected = raw_size;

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
        let expected = util::arch_word_align(8);

        assert_eq!(packer.string_area_size(), expected);
    }

    #[test]
    fn test_required_size_is_sum() {
        let packer = CommandInvocationPacker::new(
            "/bin/sh".to_string(),
            vec!["-c".to_string()],
            vec!["A=B".to_string()],
        )
        .unwrap();
        assert_eq!(
            packer.required_size(),
            packer.index_table_size() + packer.string_area_size()
        );
    }

    #[test]
    fn test_string_area_accounts_for_nul() {
        // "a" = 1 byte + 1 nul = 2 bytes
        let packer = CommandInvocationPacker::new("a".to_string(), vec![], vec![]).unwrap();

        let expected = util::arch_word_align(2);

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
        let tracee = TraceeProcess::new(nix::unistd::Pid::this());

        let packed = packer
            .pack_into(dest_addr, tracee)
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
        // "a" -> 2 bytes (with nul) -> should pad to 8/16
        let packer =
            CommandInvocationPacker::new("a".to_string(), vec!["b".to_string()], vec![]).unwrap();

        let size = packer.required_size();
        let buffer = vec![0u8; size];
        let dest_addr = buffer.as_ptr() as u64;
        let tracee = TraceeProcess::new(nix::unistd::Pid::this());

        let packed = packer
            .pack_into(dest_addr, tracee)
            .expect("pack_into failed");

        #[cfg(target_arch = "aarch64")]
        let alignment = 16;
        #[cfg(not(target_arch = "aarch64"))]
        let alignment = 8;

        assert_eq!(packed.cmd_addr % alignment as u64, 0);

        let args_ptr = packed.args_table_addr as *const u64;
        let arg1_ptr = unsafe { *args_ptr };
        assert_eq!(arg1_ptr % alignment as u64, 0);

        // Check that there is at least some padding after "a\0"
        // "a\0" is at packed.cmd_addr. next string is at arg1_ptr.
        assert!(arg1_ptr >= packed.cmd_addr + 2);
        assert_eq!(arg1_ptr, packed.cmd_addr + alignment as u64);
    }
}
