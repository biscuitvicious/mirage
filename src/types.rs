use std::{
    fmt::{self, Debug, Formatter},
    ops::RangeInclusive,
};

pub const KB: usize = 1024;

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

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Hex(pub u64);

impl Debug for Hex {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}
