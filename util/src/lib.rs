pub mod err;
pub mod ffi;
pub mod fmt;
pub mod fs;
pub mod interp;
pub mod io;
pub mod mem;

use std::{fmt::Debug, ops::RangeInclusive};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Copy)]
pub struct Bounds<T: Ord + Copy> {
    pub min: T,
    pub max: T,
}

impl<T: Ord + Copy> Bounds<T> {
    pub fn clamp(&self, value: T) -> T {
        value.clamp(self.min, self.max)
    }
}

impl<T: Ord + Copy> From<RangeInclusive<T>> for Bounds<T> {
    fn from(bounds: RangeInclusive<T>) -> Self {
        Self {
            min: *bounds.start(),
            max: *bounds.end(),
        }
    }
}

impl<T: Ord + Copy> From<Bounds<T>> for RangeInclusive<T> {
    fn from(range: Bounds<T>) -> Self {
        range.min..=range.max
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ops::RangeInclusive;

    // --- Bounds ---

    #[test]
    fn test_bounds_clamp() {
        let bounds = Bounds { min: 10, max: 20 };
        assert_eq!(bounds.clamp(0), 10);
        assert_eq!(bounds.clamp(10), 10);
        assert_eq!(bounds.clamp(15), 15);
        assert_eq!(bounds.clamp(20), 20);
        assert_eq!(bounds.clamp(100), 20);
        assert_eq!(bounds.clamp(usize::MAX), 20);
    }

    #[test]
    fn test_bounds_single_point() {
        let bounds = Bounds { min: 42, max: 42 };
        assert_eq!(bounds.clamp(0), 42);
        assert_eq!(bounds.clamp(42), 42);
        assert_eq!(bounds.clamp(100), 42);
    }

    #[test]
    fn test_bounds_roundtrip_range() {
        let bounds = Bounds { min: 10, max: 20 };
        let range: RangeInclusive<usize> = bounds.into();
        assert_eq!(range, 10..=20);
        let back: Bounds<usize> = Bounds::from(range);
        assert_eq!(back, bounds);
    }
}
