use crate::{
    Data,
    tracee::process::TraceeProcess,
    types::{Bounds, KB, MB},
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
}
