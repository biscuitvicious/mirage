use std::ffi::CStr;
use std::ffi::CString;
use std::io::Error;
use std::io::Write;
use std::iter;

use crate::tracee::process::TraceeProcess;

#[cfg(target_arch = "aarch64")]
use crate::types::double_word_align;
#[cfg(target_arch = "x86_64")]
use crate::types::word_align;

#[derive(Default, Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub struct PackedProcessInit {
    pub cmd_addr: u64,
    pub args_table_addr: u64,
    pub env_table_addr: u64,
}

pub struct RemoteMemoryWriter {
    pub tracee: TraceeProcess,
    pub position: u64,
}

impl Write for RemoteMemoryWriter {
    fn write(&mut self, buf: &[u8]) -> Result<usize, Error> {
        let count_written = self.tracee.memory.poke_bytes(self.position, buf)?;
        // aarch64 requires 16-byte alignment, x86_64 uses 8-byte
        #[cfg(target_arch = "aarch64")]
        let aligned_size = double_word_align(count_written);
        #[cfg(target_arch = "x86_64")]
        let aligned_size = word_align(count_written);
        Ok(self.advance(aligned_size))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl RemoteMemoryWriter {
    pub fn new(address: u64, machine: TraceeProcess) -> Self {
        Self {
            tracee: machine,
            position: address,
        }
    }

    pub fn write_word(&mut self, val: u64) -> Result<usize, Error> {
        self.tracee.memory.poke_word(self.position, val)?;

        Ok(self.advance(8))
    }

    pub fn write_str(&mut self, str: &CStr) -> Result<usize, Error> {
        self.write(str.to_bytes_with_nul())
    }

    pub fn pos_was(
        &mut self,
        mut write_op: impl FnMut(&mut Self) -> Result<usize, Error>,
    ) -> Result<u64, Error> {
        let previous_position = self.position;

        let written_count = write_op(self)?;

        // Assert that the position has advanced by the expected amount
        assert_eq!(self.position, previous_position + written_count as u64);

        Ok(previous_position)
    }

    pub fn advance(&mut self, val: usize) -> usize {
        self.position += val as u64;
        val
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct ProcessInitPacker {
    pub cmd: CString,
    pub args: Vec<CString>,
    pub env: Vec<CString>,
}

impl ProcessInitPacker {
    pub fn new(cmd: String, args: Vec<String>, env: Vec<String>) -> Result<Self, Error> {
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
        let raw_size = (self.args.len() + 1 + self.env.len() + 1) * 8;
        #[cfg(target_arch = "aarch64")]
        let aligned = double_word_align(raw_size);
        #[cfg(target_arch = "x86_64")]
        let aligned = raw_size;
        aligned
    }

    pub fn string_area_size(&self) -> usize {
        iter::once(&self.cmd)
            .chain(&self.args)
            .chain(&self.env)
            .map(|s| {
                #[cfg(target_arch = "aarch64")]
                let aligned = double_word_align(s.count_bytes() + 1);
                #[cfg(target_arch = "x86_64")]
                let aligned = word_align(s.count_bytes() + 1);
                aligned
            })
            .sum::<usize>()
    }

    pub fn pack_into(
        &self,
        dest_addr: u64,
        machine: TraceeProcess,
    ) -> Result<PackedProcessInit, Error> {
        let mut index_table_writer = RemoteMemoryWriter::new(dest_addr, machine.clone());
        let mut string_area_writer =
            RemoteMemoryWriter::new(dest_addr + self.index_table_size() as u64, machine.clone());

        let cmd_addr = string_area_writer.pos_was(|w| w.write_str(&self.cmd))?;

        let args_table_addr = index_table_writer.pos_was(|w| {
            self.args
                .iter()
                .map(|arg| {
                    let pos = string_area_writer.position;
                    string_area_writer.write_str(arg)?;
                    Ok::<u64, Error>(pos)
                })
                .chain(iter::once(Ok(0)))
                .map(|ptr| {
                    let ptr = ptr?;
                    w.write_word(ptr)
                })
                .sum::<Result<usize, Error>>()
        })?;

        let env_table_addr = index_table_writer.pos_was(|w| {
            let mut count = 0;
            for env in &self.env {
                count += w.write_word(string_area_writer.pos_was(|w| w.write_str(env))?)?;
            }
            count += w.write_word(0)?;
            Ok(count)
        })?;

        // On aarch64, index_table_size is 16-byte aligned, but we might only write 8-byte words.
        // So position might be less than cmd_addr (padding).
        assert!(index_table_writer.position <= cmd_addr);

        Ok(PackedProcessInit {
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
    fn test_packer_new_valid() {
        let packer = ProcessInitPacker::new(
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
        let result = ProcessInitPacker::new("/bin/\0sh".to_string(), vec![], vec![]);
        assert!(result.is_err());
    }

    #[test]
    fn test_packer_new_null_in_args_fails() {
        let result = ProcessInitPacker::new(
            "/bin/sh".to_string(),
            vec!["ok".to_string(), "ba\0d".to_string()],
            vec![],
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_packer_new_null_in_env_fails() {
        let result = ProcessInitPacker::new(
            "/bin/sh".to_string(),
            vec![],
            vec!["PATH=\0bad".to_string()],
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_index_table_size() {
        // 2 args + NULL_TERM + 1 env + NULL_TERM = 5 entries × 8 bytes = 40
        let packer = ProcessInitPacker::new(
            "/bin/sh".to_string(),
            vec!["-c".to_string(), "echo".to_string()],
            vec!["HOME=/root".to_string()],
        )
        .unwrap();

        let raw_size = 5 * 8;
        #[cfg(target_arch = "aarch64")]
        let expected = double_word_align(raw_size);
        #[cfg(target_arch = "x86_64")]
        let expected = word_align(raw_size);

        assert_eq!(packer.index_table_size(), expected);
    }

    #[test]
    fn test_index_table_size_empty() {
        // 0 args + NULL + 0 env + NULL = 2 entries × 8 bytes
        let packer = ProcessInitPacker::new("/bin/sh".to_string(), vec![], vec![]).unwrap();

        let raw_size = 2 * 8;
        #[cfg(target_arch = "aarch64")]
        let expected = double_word_align(raw_size);
        #[cfg(target_arch = "x86_64")]
        let expected = word_align(raw_size);

        assert_eq!(packer.index_table_size(), expected);
    }

    #[test]
    fn test_string_area_size_word_aligned() {
        let packer = ProcessInitPacker::new(
            "/bin/sh".to_string(), // 7 + 1 (nul) = 8, word_align(8) = 8
            vec![],
            vec![],
        )
        .unwrap();
        // Only cmd string
        // "/bin/sh\0" = 8 bytes
        #[cfg(target_arch = "aarch64")]
        let expected = double_word_align(8);
        #[cfg(target_arch = "x86_64")]
        let expected = word_align(8);

        assert_eq!(packer.string_area_size(), expected);
    }

    #[test]
    fn test_required_size_is_sum() {
        let packer = ProcessInitPacker::new(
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
        // "a" = 1 byte + 1 nul = 2 bytes, word_align(2) = 8
        let packer = ProcessInitPacker::new("a".to_string(), vec![], vec![]).unwrap();

        #[cfg(target_arch = "aarch64")]
        let expected = double_word_align(2);
        #[cfg(target_arch = "x86_64")]
        let expected = word_align(2);

        assert_eq!(packer.string_area_size(), expected);
    }
}
