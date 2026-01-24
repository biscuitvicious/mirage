use crate::types::{Bounds, KB};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct ScratchArea {
    pub address: u64,
    pub size: usize,
}

impl ScratchArea {
    pub const SIZE_LIMIT: Bounds<usize> = Bounds {
        min: 1 * KB,
        max: 64 * KB,
    };

    pub fn new(address: u64, size: usize) -> Self {
        Self { address, size }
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
    use super::*;

    #[test]
    fn test_scratch_size_accommodating() {
        assert_eq!(ScratchArea::target_size_accommodating(512), 1024);
        assert_eq!(ScratchArea::target_size_accommodating(1024), 2048);
        assert_eq!(ScratchArea::target_size_accommodating(2049), 8192);
        assert_eq!(ScratchArea::target_size_accommodating(40000), 65536);
    }

    #[test]
    fn test_scratch_area_can_accommodate() {
        let buffer = ScratchArea::new(0x1000, 4096);
        assert!(buffer.can_accommodate(1024));
        assert!(buffer.can_accommodate(4096));
        assert!(!buffer.can_accommodate(4097));
    }
}
