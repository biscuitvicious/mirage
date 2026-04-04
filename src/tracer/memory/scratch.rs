use std::error::Error;
use std::fmt::Display;
use std::sync::{Arc, Mutex};

use nix::errno::Errno;
use util::{KB, arch_word_align};

use crate::tracee::process::TraceeProcess;

/// Errors that can occur during scratch area memory allocation.
#[derive(Debug)]
pub enum ScratchAllocationError {
    MmapFailed(Errno),
    RegisterAccessFailed(Errno),
    InsufficientAllocationSize { required: usize, available: usize },
    ScratchAreaNotInitialized,
}

impl Display for ScratchAllocationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl Error for ScratchAllocationError {}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ScratchAllocation {
    pub address: u64,
    pub size: usize,
}

#[derive(Debug, Clone)]
pub struct TracerScratchArea {
    pub tracee: TraceeProcess,
    pub address: u64,
    pub size: usize,
    bump_offset: Arc<Mutex<usize>>,
}

impl TracerScratchArea {
    pub const DEFAULT_SIZE: usize = 256 * KB;

    pub fn new(tracee: TraceeProcess, address: u64, size: usize) -> Self {
        Self {
            tracee,
            address,
            size,
            bump_offset: Arc::new(Mutex::new(0)),
        }
    }

    pub fn allocate(&self, required: usize) -> Result<ScratchAllocation, ScratchAllocationError> {
        let alloc_size = arch_word_align(required);

        let mut offset = self.bump_offset.lock().unwrap();
        if *offset + alloc_size > self.size {
            // wrap around without checking
            *offset = 0;
        }
        if *offset + alloc_size > self.size {
            // not enough space even in the entire scratch
            return Err(ScratchAllocationError::InsufficientAllocationSize {
                required,
                available: self.size,
            });
        }

        let address = self.address + *offset as u64;
        *offset += alloc_size;
        Ok(ScratchAllocation {
            address,
            size: alloc_size,
        })
    }
}

#[cfg(test)]
mod tests {
    use nix::unistd::Pid;

    use super::*;

    fn make_scratch(size: usize) -> TracerScratchArea {
        TracerScratchArea::new(TraceeProcess::new(Pid::from_raw(1234)), 0x10000, size)
    }

    #[test]
    fn test_bump_allocates_sequential_regions() {
        let scratch = make_scratch(1024);
        let a = scratch.allocate(10).unwrap();
        let b = scratch.allocate(20).unwrap();

        assert_eq!(a.size, arch_word_align(10));
        assert_eq!(a.address, 0x10000);

        assert_eq!(b.size, arch_word_align(20));
        assert_eq!(b.address, 0x10000 + arch_word_align(10) as u64);
    }

    #[test]
    fn test_bump_wraps_around() {
        let scratch = make_scratch(128);
        let requested = 16;

        let mut offset = 0u64;
        loop {
            let alloc = scratch.allocate(requested).unwrap();
            assert_eq!(alloc.address, 0x10000 + offset);
            offset += requested as u64;
            if offset + requested as u64 > 128 {
                break;
            }
        }

        let c = scratch.allocate(8).unwrap();
        assert_eq!(c.size, arch_word_align(8));
        assert_eq!(c.address, 0x10000);
    }

    #[test]
    fn test_alloc_exceeds_max() {
        let scratch = make_scratch(64);
        let result = scratch.allocate(65);

        assert!(result.is_err());
        match result.unwrap_err() {
            ScratchAllocationError::InsufficientAllocationSize {
                required,
                available,
            } => {
                assert_eq!(required, 65);
                assert_eq!(available, 64);
            }
            other => panic!("unexpected error: {:?}", other),
        }
    }

    #[test]
    fn test_alloc_size_rounds_to_word_boundary() {
        let scratch = make_scratch(1024);
        let alloc = scratch.allocate(5).unwrap();
        assert_eq!(alloc.size, arch_word_align(5));
    }

    #[test]
    fn test_alloc_one_byte() {
        let scratch = make_scratch(1024);
        let alloc = scratch.allocate(1).unwrap();
        assert_eq!(alloc.size, arch_word_align(1));
        assert_eq!(alloc.address, 0x10000);
    }

    #[test]
    fn test_alloc_zero() {
        let scratch = make_scratch(1024);
        let alloc = scratch.allocate(0).unwrap();
        assert_eq!(alloc.size, arch_word_align(0));
    }
}
