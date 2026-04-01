use std::sync::{Arc, Mutex};

use util::{Bounds, KB, MB};

use crate::tracee::process::TraceeProcess;
use crate::tracer::process::InjectionError;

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
    pub const SIZE_LIMIT: Bounds<usize> = Bounds {
        min: 4 * KB,
        max: MB,
    };

    pub const DEFAULT_SIZE: usize = 128 * KB;

    pub const MAX_ALLOC_FRACTION: usize = 16;

    pub fn new(tracee: TraceeProcess, address: u64, size: usize) -> Self {
        Self {
            tracee,
            address,
            size,
            bump_offset: Arc::new(Mutex::new(0)),
        }
    }

    pub fn allocate(&self, required: usize) -> Result<ScratchAllocation, InjectionError> {
        let max_alloc = self.size / Self::MAX_ALLOC_FRACTION;
        let alloc_size = required
            .checked_next_power_of_two()
            .filter(|&s| s <= max_alloc)
            .ok_or(InjectionError::InsufficientAllocationSize {
                required,
                available: max_alloc,
            })?;

        let mut offset = self.bump_offset.lock().unwrap();
        if *offset + alloc_size > self.size {
            *offset = 0;
        }

        let address = self.address + *offset as u64;
        *offset += alloc_size;
        Ok(ScratchAllocation {
            address,
            size: alloc_size,
        })
    }

    pub fn scratch_size_accommodating(required_size: usize) -> usize {
        Self::SIZE_LIMIT
            .clamp(required_size * 2)
            .next_power_of_two()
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

        assert_eq!(a.size, 16);
        assert_eq!(a.address, 0x10000);

        assert_eq!(b.size, 32);
        assert_eq!(b.address, 0x10000 + 16);
    }

    #[test]
    fn test_bump_wraps_around() {
        let scratch = make_scratch(128);
        let max_alloc = 128 / TracerScratchArea::MAX_ALLOC_FRACTION;

        let mut offset = 0u64;
        loop {
            let alloc = scratch.allocate(max_alloc).unwrap();
            assert_eq!(alloc.address, 0x10000 + offset);
            offset += max_alloc as u64;
            if offset + max_alloc as u64 > 128 {
                break;
            }
        }

        let c = scratch.allocate(8).unwrap();
        assert_eq!(c.size, 8);
        assert_eq!(c.address, 0x10000);
    }

    #[test]
    fn test_alloc_exceeds_max_fraction() {
        let scratch = make_scratch(64);
        let result = scratch.allocate(64);

        assert!(result.is_err());
        match result.unwrap_err() {
            InjectionError::InsufficientAllocationSize {
                required,
                available,
            } => {
                assert_eq!(required, 64);
                assert_eq!(available, 64 / TracerScratchArea::MAX_ALLOC_FRACTION);
            }
            other => panic!("unexpected error: {:?}", other),
        }
    }

    #[test]
    fn test_alloc_size_rounds_to_power_of_two() {
        let scratch = make_scratch(1024);
        let alloc = scratch.allocate(5).unwrap();
        assert_eq!(alloc.size, 8);
    }

    #[test]
    fn test_alloc_one_byte() {
        let scratch = make_scratch(1024);
        let alloc = scratch.allocate(1).unwrap();
        assert_eq!(alloc.size, 1);
        assert_eq!(alloc.address, 0x10000);
    }

    #[test]
    fn test_alloc_zero() {
        let scratch = make_scratch(1024);
        let alloc = scratch.allocate(0).unwrap();
        assert_eq!(alloc.size, 1);
    }

    #[test]
    fn test_scratch_size_accommodating() {
        assert_eq!(TracerScratchArea::scratch_size_accommodating(512), 4096);
        assert_eq!(TracerScratchArea::scratch_size_accommodating(1024), 4096);
        assert_eq!(TracerScratchArea::scratch_size_accommodating(4096), 8192);
        assert_eq!(TracerScratchArea::scratch_size_accommodating(4097), 16384);
        assert_eq!(TracerScratchArea::scratch_size_accommodating(MB), MB);
        assert_eq!(TracerScratchArea::scratch_size_accommodating(2 * MB), MB);
    }

    #[test]
    fn test_default_size_within_limits() {
        const {
            assert!(TracerScratchArea::DEFAULT_SIZE >= TracerScratchArea::SIZE_LIMIT.min);
            assert!(TracerScratchArea::DEFAULT_SIZE <= TracerScratchArea::SIZE_LIMIT.max);
        }
    }

    #[test]
    fn test_default_size_is_power_of_two() {
        assert!(TracerScratchArea::DEFAULT_SIZE.is_power_of_two());
    }

    #[test]
    fn test_scratch_size_accommodating_is_power_of_two() {
        for size in [1, 100, 512, 1000, 2048, 5000, 8192, 65536] {
            let result = TracerScratchArea::scratch_size_accommodating(size);
            assert!(
                result.is_power_of_two(),
                "scratch_size_accommodating({}) = {} is not a power of two",
                size,
                result
            );
        }
    }

    #[test]
    fn test_scratch_size_accommodating_at_least_doubles() {
        for size in [512, 1024, 2048] {
            let result = TracerScratchArea::scratch_size_accommodating(size);
            assert!(
                result >= size * 2,
                "scratch_size_accommodating({}) = {} should be >= {}",
                size,
                result,
                size
            );
        }
    }

    #[test]
    fn test_size_limit_constants() {
        assert_eq!(TracerScratchArea::SIZE_LIMIT.min, 4 * KB);
        assert_eq!(TracerScratchArea::SIZE_LIMIT.max, MB);
        const {
            assert!(TracerScratchArea::SIZE_LIMIT.min < TracerScratchArea::SIZE_LIMIT.max);
        }
    }

    #[test]
    fn test_scratch_size_enormous_input_clamped() {
        let result = TracerScratchArea::scratch_size_accommodating(100 * MB);
        assert_eq!(result, MB, "Should be clamped to max");
    }
}
