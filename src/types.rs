use anyhow::{Context, Result};
use std::{
    ffi::CString,
    fmt::{self, Debug, Display, Formatter},
    ops::RangeInclusive,
};

use crate::{Data, Serde};

pub const KB: usize = 1024;
pub const MB: usize = 1024 * KB;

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

#[derive(Clone, PartialEq, Eq, Hash, Serde!)]
pub struct Naked(pub String);

impl Naked {
    fn format(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Debug for Naked {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.format(f)
    }
}

impl Display for Naked {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.format(f)
    }
}

#[derive(Data!, Serde!)]
pub struct Hex(pub u64);

impl Hex {
    fn format(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}

impl Debug for Hex {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.format(f)
    }
}

impl Display for Hex {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.format(f)
    }
}

pub fn word_align(size: usize) -> usize {
    (size + 7) & !7
}

pub fn into_c_strings<J>(vals: J) -> Result<Vec<CString>>
where
    J: Iterator<Item = String>,
{
    vals.into_iter()
        .map(into_c_string)
        .collect::<Result<Vec<CString>, _>>()
}

pub fn into_c_string(val: String) -> Result<CString> {
    CString::new(val).context("Found null bytes when constructing platform C-string")
}

mod tests {
    #[test]
    fn test_bounds_logic() {
        use std::ops::RangeInclusive;

        use crate::types::Bounds;

        let bounds = Bounds { min: 10, max: 20 };

        // Test clamping
        assert_eq!(bounds.clamp(0), 10);
        assert_eq!(bounds.clamp(5), 10);
        assert_eq!(bounds.clamp(9), 10);
        assert_eq!(bounds.clamp(10), 10);
        assert_eq!(bounds.clamp(15), 15);
        assert_eq!(bounds.clamp(20), 20);
        assert_eq!(bounds.clamp(21), 20);
        assert_eq!(bounds.clamp(25), 20);
        assert_eq!(bounds.clamp(usize::MAX), 20);

        // Test From RangeInclusive
        let from_range = Bounds::from(10..=20);
        assert_eq!(from_range, bounds);

        // Test Into RangeInclusive
        let to_range: RangeInclusive<usize> = bounds.into();
        assert_eq!(to_range, 10..=20);
    }
}

/// Join items with a delimiter, truncating the result if it exceeds a maximum length.
///
/// Postconditions:
/// - The returned string will be no longer than `max_length`.
pub fn truncating_join<'a, T>(
    items: T,
    delimiter: &str,
    max_length: usize,
    ellipsis: &str,
) -> String
where
    T: IntoIterator,
    T::Item: Into<&'a str>,
{
    let mut result: String = String::new();
    for each in items {
        if !result.is_empty() {
            result.push_str(delimiter);
        }

        let each_str = each.into();
        if result.len() + each_str.len() > max_length {
            // first append as much as possible of the current item
            let space_left = max_length - result.len();
            let take_each_max = space_left.saturating_sub(ellipsis.len());
            result.push_str(&each_str[..take_each_max]);

            // make space for the ellipsis at the end (and deal with edge conditions)
            result.truncate(max_length.saturating_sub(ellipsis.len()));

            // add the ellipsis (while dealing with edge conditions)
            let take_ellipsis_max = ellipsis.len().min(max_length);
            result.push_str(&ellipsis[..take_ellipsis_max]);

            break;
        }
        result.push_str(each_str);
    }
    debug_assert!(result.len() <= max_length);
    result
}

fn quote_shell_like(arg: String) -> String {
    if arg.contains(" ") {
        format!("\"{}\"", arg)
    } else {
        arg.to_owned()
    }
}

pub fn pretty_print_command_line<'a, I>(argv: I) -> String
where
    I: IntoIterator,
    I::Item: Into<String>,
{
    argv.into_iter()
        .map(Into::into)
        .map(quote_shell_like)
        .collect::<Vec<_>>()
        .join(" ")
}
