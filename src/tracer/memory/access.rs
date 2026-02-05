use std::ffi::CStr;
use std::ffi::CString;
use std::io::Error;
use std::io::Write;
use std::iter;

use crate::{tracee::process::TraceeProcess, types::word_align};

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
        Ok(self.advance(word_align(count_written)))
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
        (self.args.len() + 1 + self.env.len() + 1) * 8
    }

    pub fn string_area_size(&self) -> usize {
        iter::once(&self.cmd)
            .chain(&self.args)
            .chain(&self.env)
            .map(|s| word_align(s.count_bytes() + 1))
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

        assert_eq!(index_table_writer.position, cmd_addr);

        Ok(PackedProcessInit {
            cmd_addr,
            args_table_addr,
            env_table_addr,
        })
    }
}
