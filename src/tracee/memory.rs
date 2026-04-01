use nix::sys::uio::RemoteIoVec;
use nix::sys::uio::process_vm_readv;
use nix::sys::uio::process_vm_writev;
use nix::unistd::Pid;
use std::io::IoSlice;
use std::io::IoSliceMut;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct TraceeMemory {
    pub pid: Pid,
}

impl TraceeMemory {
    pub fn read_mem_into(&self, addr: u64, buf: &mut [u8]) -> nix::Result<usize> {
        #[cfg(target_arch = "aarch64")]
        let addr = addr & 0x00FF_FFFF_FFFF_FFFF;

        let len = buf.len();
        let local_iov = IoSliceMut::new(buf);

        let remote_iov = RemoteIoVec {
            base: addr as usize,
            len,
        };

        process_vm_readv(self.pid, &mut [local_iov], &[remote_iov])
    }

    pub fn read_mem(&self, addr: u64, len: usize) -> nix::Result<Vec<u8>> {
        let mut buf = vec![0u8; len];
        let bytes_read = self.read_mem_into(addr, &mut buf)?;
        if bytes_read != len {
            buf.truncate(bytes_read);
        }
        Ok(buf)
    }

    pub fn write_mem(&self, addr: u64, data: &[u8]) -> nix::Result<usize> {
        #[cfg(target_arch = "aarch64")]
        let addr = addr & 0x00FF_FFFF_FFFF_FFFF;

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
        let mut buf = [0u8; 8];
        let bytes_read = self.read_mem_into(addr, &mut buf)?;
        if bytes_read != 8 {
            return Err(nix::Error::EFAULT);
        }

        Ok(u64::from_ne_bytes(buf))
    }

    pub fn peek_string(&self, addr: u64) -> nix::Result<String> {
        // On AArch64, the top byte of the address may be used for tagging (TBI).
        // This is handled in read_mem_into.

        let mut current_addr = addr;
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 256];

        loop {
            let bytes_read = self.read_mem_into(current_addr, &mut chunk)?;
            if bytes_read == 0 {
                break;
            }

            if let Some(pos) = chunk[..bytes_read].iter().position(|&b| b == 0) {
                buffer.extend_from_slice(&chunk[..pos]);
                return Ok(String::from_utf8_lossy(&buffer).into_owned());
            }

            buffer.extend_from_slice(&chunk[..bytes_read]);
            current_addr += bytes_read as u64;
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
