use crate::{
    machine::PlatformTracedProcess,
    types::{Bounds, KB},
};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct TraceeMemoryArea {
    machine: PlatformTracedProcess,
    pub address: u64,
    pub size: usize,
}

impl TraceeMemoryArea {
    pub const SIZE_LIMIT: Bounds<usize> = Bounds {
        min: 1 * KB,
        max: 64 * KB,
    };

    pub fn new(machine: PlatformTracedProcess, address: u64, size: usize) -> Self {
        Self {
            machine,
            address,
            size,
        }
    }

    pub fn can_accommodate(&self, required_size: usize) -> bool {
        self.size >= required_size
    }

    pub fn target_size_accommodating(required_size: usize) -> usize {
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
        assert_eq!(TraceeMemoryArea::target_size_accommodating(512), 1024);
        assert_eq!(TraceeMemoryArea::target_size_accommodating(1024), 2048);
        assert_eq!(TraceeMemoryArea::target_size_accommodating(2049), 8192);
        assert_eq!(TraceeMemoryArea::target_size_accommodating(40000), 65536);
    }

    #[test]
    fn test_scratch_area_can_accommodate() {
        let scratch_area = TraceeMemoryArea::new(
            PlatformTracedProcess::new(Pid::from_raw(1234)),
            0x1000,
            4096,
        );

        assert!(scratch_area.can_accommodate(1024));
        assert!(scratch_area.can_accommodate(4096));
        assert!(!scratch_area.can_accommodate(4097));
    }
}
