pub mod fmt;
pub mod fs;
pub mod mem;

use std::{
    ffi::{CString, NulError},
    fmt::Debug,
    ops::RangeInclusive,
};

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

pub fn into_c_strings<I>(vals: I) -> Result<Vec<CString>, NulError>
where
    I: IntoIterator<Item = String>,
{
    vals.into_iter()
        .map(into_c_string)
        .collect::<Result<Vec<CString>, _>>()
}

pub fn into_c_string(val: String) -> Result<CString, NulError> {
    CString::new(val)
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

    // --- into_c_strings ---

    #[test]
    fn test_into_c_strings_normal() {
        let strs = vec!["hello".to_string(), "world".to_string()];
        let result = into_c_strings(strs.into_iter()).unwrap();
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].to_str().unwrap(), "hello");
        assert_eq!(result[1].to_str().unwrap(), "world");
    }

    #[test]
    fn test_into_c_strings_empty() {
        let strs: Vec<String> = vec![];
        let result = into_c_strings(strs.into_iter()).unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn test_into_c_string_with_null_byte_fails() {
        let result = into_c_string("hello\0world".to_string());
        assert!(result.is_err(), "C strings cannot contain null bytes");
    }

    #[test]
    fn test_into_c_strings_one_bad_apple() {
        let strs = vec![
            "good".to_string(),
            "ba\0d".to_string(),
            "also_good".to_string(),
        ];
        let result = into_c_strings(strs.into_iter());
        assert!(result.is_err(), "Should fail on first null byte");
    }
}
