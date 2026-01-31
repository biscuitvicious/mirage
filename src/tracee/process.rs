use crate::{
    tracee::{
        arch::NativeBridge,
        get_syscall_info::{ProgramPointers, SyscallContext},
    },
    Data,
};

use nix::{sys::ptrace, unistd::Pid};

#[derive(Data!, Default)]
pub struct Registers {
    pub syscall: SyscallContext,
    pub pointers: ProgramPointers,
    pub return_value: u64,
}

#[derive(Data!)]
pub struct TraceeProcess {
    pub pid: Pid,
}

impl TraceeProcess {
    pub fn new(pid: Pid) -> Self {
        TraceeProcess { pid }
    }

    pub fn load_regs(&self) -> nix::Result<Registers> {
        let native_regs = NativeBridge::new(self.pid).load_native_regs()?;
        Ok(Registers::from(native_regs))
    }

    pub fn save_regs(&mut self, regs: Registers) -> nix::Result<Registers> {
        let mut native_bridge = NativeBridge::new(self.pid);
        let mut native_regs = native_bridge.load_native_regs()?;

        native_regs.update_from(regs);
        native_bridge.save_native_regs(native_regs)?;

        Ok(regs)
    }

    pub fn with_regs(
        &mut self,
        mutator: &mut impl FnMut(&mut Registers),
    ) -> nix::Result<Registers> {
        let mut regs = self.load_regs()?;
        mutator(&mut regs);
        self.save_regs(regs)?;
        Ok(regs)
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
