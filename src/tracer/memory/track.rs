use crate::{
    tracee::process::TraceeProcess,
    types::{Bounds, KB, MB},
    Data,
};

#[derive(Data!, Debug)]
pub struct TracerScratchArea {
    pub tracee: TraceeProcess,
    pub address: u64,
    pub size: usize,
}

impl TracerScratchArea {
    pub const SIZE_LIMIT: Bounds<usize> = Bounds {
        min: 4 * KB,
        max: 1 * MB,
    };

    pub const DEFAULT_SIZE: usize = 128 * KB;

    pub fn new(tracee: TraceeProcess, address: u64, size: usize) -> Self {
        Self {
            tracee,
            address,
            size,
        }
    }

    pub fn can_accommodate(&self, required_size: usize) -> bool {
        self.size >= required_size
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

    #[test]
    fn test_scratch_size_accommodating() {
        assert_eq!(TracerScratchArea::scratch_size_accommodating(512), 4096);
        assert_eq!(TracerScratchArea::scratch_size_accommodating(1024), 4096);
        assert_eq!(TracerScratchArea::scratch_size_accommodating(4096), 8192);
        assert_eq!(TracerScratchArea::scratch_size_accommodating(4097), 16384);
        assert_eq!(
            TracerScratchArea::scratch_size_accommodating(1 * MB),
            1 * MB
        );
        assert_eq!(
            TracerScratchArea::scratch_size_accommodating(2 * MB),
            1 * MB
        );
    }

    #[test]
    fn test_scratch_area_can_accommodate() {
        let scratch_area =
            TracerScratchArea::new(TraceeProcess::new(Pid::from_raw(1234)), 0x1000, 4096);

        assert!(scratch_area.can_accommodate(1024));
        assert!(scratch_area.can_accommodate(4096));
        assert!(!scratch_area.can_accommodate(4097));
    }

    #[test]
    fn test_can_accommodate_zero() {
        let scratch_area =
            TracerScratchArea::new(TraceeProcess::new(Pid::from_raw(1)), 0x1000, 4096);
        assert!(scratch_area.can_accommodate(0));
    }

    #[test]
    fn test_default_size_within_limits() {
        assert!(TracerScratchArea::DEFAULT_SIZE >= TracerScratchArea::SIZE_LIMIT.min);
        assert!(TracerScratchArea::DEFAULT_SIZE <= TracerScratchArea::SIZE_LIMIT.max);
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
        // For sizes within bounds, the result should be >= 2 * input
        for size in [512, 1024, 2048] {
            let result = TracerScratchArea::scratch_size_accommodating(size);
            assert!(
                result >= size * 2,
                "scratch_size_accommodating({}) = {} should be >= {}",
                size,
                result,
                size * 2
            );
        }
    }

    #[test]
    fn test_size_limit_constants() {
        assert_eq!(TracerScratchArea::SIZE_LIMIT.min, 4 * KB);
        assert_eq!(TracerScratchArea::SIZE_LIMIT.max, 1 * MB);
        assert!(TracerScratchArea::SIZE_LIMIT.min < TracerScratchArea::SIZE_LIMIT.max);
    }

    #[test]
    fn test_scratch_size_enormous_input_clamped() {
        let result = TracerScratchArea::scratch_size_accommodating(100 * MB);
        assert_eq!(result, 1 * MB, "Should be clamped to max");
    }
}
