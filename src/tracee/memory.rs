use libc;
use nix::sys::uio::process_vm_readv;
use nix::sys::uio::process_vm_writev;
use nix::sys::uio::RemoteIoVec;
use nix::unistd::Pid;
use std::io::IoSlice;
use std::io::IoSliceMut;

use crate::Data;

#[derive(Data!, Debug)]
pub struct TraceeMemory {
    pub pid: Pid,
}

impl TraceeMemory {
    pub fn read_mem(&self, addr: u64, len: usize) -> nix::Result<Vec<u8>> {
        let mut buf = vec![0u8; len];

        let local_iov = IoSliceMut::new(&mut buf);

        let remote_iov = RemoteIoVec {
            base: addr as usize,
            len,
        };

        let bytes_read = process_vm_readv(self.pid, &mut [local_iov], &[remote_iov])?;

        if bytes_read != len {
            buf.truncate(bytes_read);
        }

        Ok(buf)
    }

    pub fn write_mem(&self, addr: u64, data: &[u8]) -> nix::Result<usize> {
        let local_iov = [IoSlice::new(data)];

        let remote_iov = [RemoteIoVec {
            base: addr as usize,
            len: data.len(),
        }];

        process_vm_writev(self.pid, &local_iov, &remote_iov)
    }

    pub fn write_string(&self, addr: u64, s: &str) -> nix::Result<()> {
        #[cfg(target_arch = "aarch64")]
        let addr = addr & 0x00FF_FFFF_FFFF_FFFF;

        let mut bytes = s.as_bytes().to_vec();
        bytes.push(0);

        let written = self.write_mem(addr, &bytes)?;
        if written != bytes.len() {
            return Err(nix::Error::EFAULT);
        }
        Ok(())
    }

    pub fn peek_word(&self, addr: u64) -> nix::Result<u64> {
        #[cfg(target_arch = "aarch64")]
        let addr = addr & 0x00FF_FFFF_FFFF_FFFF;

        let bytes = self.read_mem(addr, 8)?;
        if bytes.len() != 8 {
            return Err(nix::Error::EFAULT);
        }

        let mut buf = [0u8; 8];
        buf.copy_from_slice(&bytes);
        Ok(u64::from_ne_bytes(buf))
    }

    pub fn peek_string(&self, addr: u64) -> nix::Result<String> {
        // On AArch64, the top byte of the address may be used for tagging (TBI).
        #[cfg(target_arch = "aarch64")]
        let addr = addr & 0x00FF_FFFF_FFFF_FFFF;

        let mut current_addr = addr;
        let mut buffer = Vec::new();
        let chunk_size = 256;

        loop {
            // process_vm_readv handles unaligned access correctly
            let chunk = self.read_mem(current_addr, chunk_size)?;
            if chunk.is_empty() {
                break;
            }

            if let Some(pos) = chunk.iter().position(|&b| b == 0) {
                buffer.extend_from_slice(&chunk[..pos]);
                return Ok(String::from_utf8_lossy(&buffer).into_owned());
            }

            buffer.extend_from_slice(&chunk);
            current_addr += chunk.len() as u64;

            if buffer.len() > libc::PATH_MAX as usize {
                break;
            }
        }
        Ok(String::from_utf8_lossy(&buffer).into_owned())
    }

    /// Read a null-terminated array of string pointers (like argv or envp)
    pub fn read_remote_str_array(&self, addr: u64) -> nix::Result<Vec<String>> {
        let mut result = Vec::new();
        let mut curr_ptr_addr = addr;
        loop {
            let ptr_val = self.peek_word(curr_ptr_addr)?;
            if ptr_val == 0 {
                break;
            }
            let s = self.peek_string(ptr_val)?;
            result.push(s);
            curr_ptr_addr += 8;
        }
        Ok(result)
    }

    pub fn poke_word(&mut self, addr: u64, val: u64) -> nix::Result<usize> {
        #[cfg(target_arch = "aarch64")]
        let addr = addr & 0x00FF_FFFF_FFFF_FFFF;

        let bytes = val.to_ne_bytes();
        self.write_mem(addr, &bytes)
    }

    pub fn poke_bytes(&mut self, addr: u64, bytes: &[u8]) -> nix::Result<usize> {
        #[cfg(target_arch = "aarch64")]
        let addr = addr & 0x00FF_FFFF_FFFF_FFFF;

        let written = self.write_mem(addr, bytes)?;
        if written != bytes.len() {
            return Err(nix::Error::EFAULT);
        }
        Ok(written)
    }
}
