use nix::sys::ptrace;
use nix::sys::uio::RemoteIoVec;
use nix::sys::uio::process_vm_readv;
use nix::sys::uio::process_vm_writev;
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
        let mut bytes = s.as_bytes().to_vec();
        bytes.push(0);

        let written = self.write_mem(addr, &bytes)?;
        if written != bytes.len() {
            return Err(nix::Error::EFAULT);
        }
        Ok(())
    }

    pub fn peek_word(&self, addr: u64) -> nix::Result<u64> {
        let word = ptrace::read(self.pid, addr as *mut _)?;
        Ok(word as u64)
    }

    pub fn peek_string(&self, addr: u64) -> nix::Result<String> {
        let mut current_addr = addr;
        let mut buffer = Vec::new();
        loop {
            let word = ptrace::read(self.pid, current_addr as *mut _)?;
            let bytes = word.to_ne_bytes();
            for b in bytes {
                if b == 0 {
                    return Ok(String::from_utf8_lossy(&buffer).into_owned());
                }
                buffer.push(b);
            }
            current_addr += 8;
            if buffer.len() > 1024 {
                break;
            }
        }
        Ok(String::from_utf8_lossy(&buffer).into_owned())
    }

    #[allow(dead_code)] // For now
    fn read_remote_str_array(&self, addr: u64) -> nix::Result<Vec<String>> {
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
        // ptrace on 64-bit Linux writes a 'word' (8 bytes) at a time
        ptrace::write(self.pid, addr as *mut _, val as i64)?;
        Ok(8)
    }

    pub fn poke_bytes(&mut self, addr: u64, bytes: &[u8]) -> nix::Result<usize> {
        let mut write_addr = addr;
        for chunk in bytes.chunks(8) {
            let mut buf = [0u8; 8];
            buf[..chunk.len()].copy_from_slice(chunk);
            let word = u64::from_ne_bytes(buf);
            ptrace::write(self.pid, write_addr as *mut _, word as i64)?;
            write_addr += 8;
        }
        Ok((write_addr - addr) as usize)
    }
}
