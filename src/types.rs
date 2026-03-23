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

/// 16-byte alignment for aarch64 (SPARC/AArch64 requirement for stack data)
pub fn double_word_align(size: usize) -> usize {
    (size + 15) & !15
}

/// Architecture-specific word alignment (16-byte on aarch64, 8-byte elsewhere)
pub fn arch_word_align(size: usize) -> usize {
    #[cfg(target_arch = "aarch64")]
    {
        double_word_align(size)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        word_align(size)
    }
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

    // --- word_align ---

    #[test]
    fn test_word_align_already_aligned() {
        assert_eq!(word_align(0), 0);
        assert_eq!(word_align(8), 8);
        assert_eq!(word_align(16), 16);
        assert_eq!(word_align(4096), 4096);
    }

    #[test]
    fn test_word_align_unaligned() {
        assert_eq!(word_align(1), 8);
        assert_eq!(word_align(2), 8);
        assert_eq!(word_align(7), 8);
        assert_eq!(word_align(9), 16);
        assert_eq!(word_align(13), 16);
        assert_eq!(word_align(15), 16);
    }

    #[test]
    fn test_word_align_powers_of_two() {
        assert_eq!(word_align(1), 8);
        assert_eq!(word_align(2), 8);
        assert_eq!(word_align(4), 8);
        assert_eq!(word_align(8), 8);
        assert_eq!(word_align(16), 16);
        assert_eq!(word_align(32), 32);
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

    // --- Naked formatting ---

    #[test]
    fn test_naked_no_quotes() {
        let n = Naked("hello world".to_string());
        assert_eq!(format!("{}", n), "hello world");
        assert_eq!(format!("{:?}", n), "hello world");
    }

    // --- Hex formatting ---

    #[test]
    fn test_hex_formatting() {
        assert_eq!(format!("{}", Hex(0)), "0x0");
        assert_eq!(format!("{}", Hex(255)), "0xff");
        assert_eq!(format!("{}", Hex(0xdead_beef)), "0xdeadbeef");
        assert_eq!(format!("{:?}", Hex(16)), "0x10");
    }

    // --- truncating_join ---

    #[test]
    fn test_truncating_join_fits() {
        let result = truncating_join(["a", "b", "c"], ", ", 100, "...");
        assert_eq!(result, "a, b, c");
    }

    #[test]
    fn test_truncating_join_truncates() {
        let result = truncating_join(["hello", "world", "foo"], ", ", 12, "...");
        assert!(result.len() <= 12, "Result '{}' exceeds max_length", result);
        assert!(result.ends_with("..."));
    }

    #[test]
    fn test_truncating_join_empty_items() {
        let items: Vec<&str> = vec![];
        let result = truncating_join(items, ", ", 100, "...");
        assert_eq!(result, "");
    }

    #[test]
    fn test_truncating_join_single_item_too_long() {
        let result = truncating_join(["superlongstring"], ", ", 5, "...");
        assert!(result.len() <= 5, "Result '{}' exceeds max_length", result);
        assert!(result.ends_with("...") || result.len() <= 5);
    }

    #[test]
    fn test_truncating_join_exact_fit() {
        let result = truncating_join(["abc"], ", ", 3, "...");
        assert_eq!(result, "abc");
    }

    #[test]
    fn test_truncating_join_max_length_zero() {
        let result = truncating_join(["hello"], ", ", 0, "...");
        assert!(result.len() <= 0, "Result should be empty");
    }

    #[test]
    fn test_truncating_join_postcondition_never_exceeds_max() {
        // Stress test the postcondition with various inputs
        for max_len in 0..30 {
            let result = truncating_join(
                ["alpha", "bravo", "charlie", "delta", "echo"],
                ", ",
                max_len,
                "...",
            );
            assert!(
                result.len() <= max_len,
                "max_len={}, result='{}' (len={})",
                max_len,
                result,
                result.len()
            );
        }
    }

    #[test]
    fn test_truncating_join_utf8_boundary_safety() {
        // "🦀" is 4 bytes.
        // This test ensures we don't slice in the middle of a multibyte character
        let result = truncating_join(["🦀"], ",", 2, ".");
        assert!(result.len() <= 2);
        // Expect result to be just "." because "🦀" (4 bytes) cannot fit in 1 byte (max 2 - ellipsis 1)
        assert_eq!(result, ".");
    }

    #[test]
    fn test_truncating_join_utf8_truncate_safety() {
        // Case where `truncate` used to panic because it tried to cut a multibyte char in half.
        // Max 4, ellipsis ".", delimiter ","
        // Item 1: "🦀" (4 bytes). Fits exactly in 4? Yes.
        // Item 2: "a". Total len would be 4 + 1(delim) + 1(a) = 6 > 4.
        // Logic:
        // target_content_len = 4 - 1 = 3.
        // result is "🦀" (4 bytes).
        // 4 > 3, so we must truncate result.
        // floor_char_boundary("🦀", 3) -> 0.
        // result becomes "".
        // append ellipsis "." -> result ".".
        let result = truncating_join(["🦀", "a"], ",", 4, ".");
        assert!(result.len() <= 4);
        assert_eq!(result, ".");
    }

    // --- pretty_print_command_line ---

    #[test]
    fn test_pretty_print_simple() {
        let result = pretty_print_command_line(["ls", "-la", "/tmp"]);
        assert_eq!(result, "ls -la /tmp");
    }

    #[test]
    fn test_pretty_print_quotes_spaces() {
        let result = pretty_print_command_line(["echo", "hello world"]);
        assert_eq!(result, "echo \"hello world\"");
    }

    #[test]
    fn test_pretty_print_empty() {
        let result = pretty_print_command_line(Vec::<&str>::new());
        assert_eq!(result, "");
    }

    // --- KB / MB constants ---

    #[test]
    fn test_size_constants() {
        assert_eq!(KB, 1024);
        assert_eq!(MB, 1024 * 1024);
        assert_eq!(4 * KB, 4096);
        assert_eq!(128 * KB, 131072);
    }
}

fn floor_char_boundary(s: &str, index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    let mut i = index;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Truncate the string if it exceeds a maximum length.
///
/// Postcondition:
/// - The returned string will be no longer than `max_length`.
pub fn truncate(str: impl AsRef<str>, max_length: usize, ellipsis: impl AsRef<str>) -> String {
    // FIXME: Cheating a bit here -- do this properly
    truncating_join(Some(str.as_ref()), "", max_length, ellipsis.as_ref())
}

/// Join items with a delimiter, truncating the result if it exceeds a maximum length.
///
/// Postcondition:
/// - The returned string will be no longer than `max_length`.
pub fn truncating_join<'a, T>(
    items: T,
    delimiter: &'a str,
    max_length: usize,
    ellipsis: &'a str,
) -> String
where
    T: IntoIterator,
    T::Item: Into<String>,
{
    let mut result: String = String::new();

    for (i, item) in items.into_iter().enumerate() {
        let item_str = item.into();
        let delimiter_len = if i > 0 { delimiter.len() } else { 0 };
        let added_len = delimiter_len + item_str.len();

        if result.len() + added_len > max_length {
            // Calculate how much space we have for content (excluding ellipsis)
            let target_content_len = max_length.saturating_sub(ellipsis.len());

            // 1. Handle delimiter (if it helps fill up to target_content_len)
            if i > 0 && result.len() < target_content_len {
                let remaining = target_content_len - result.len();
                let take = remaining.min(delimiter.len());
                let cut = floor_char_boundary(delimiter, take);
                result.push_str(&delimiter[..cut]);
            }

            // 2. Handle item (if it helps fill up to target_content_len)
            if result.len() < target_content_len {
                let remaining = target_content_len - result.len();
                let take = remaining.min(item_str.len());
                let cut = floor_char_boundary(&item_str, take);
                result.push_str(&item_str[..cut]);
            }

            // 3. If result is already longer than target_content_len (from previous iterations), truncate it.
            if result.len() > target_content_len {
                let cut = floor_char_boundary(&result, target_content_len);
                result.truncate(cut);
            }

            // 4. Append ellipsis
            let ellipsis_len_avail = max_length.saturating_sub(result.len());
            let take_ellipsis = ellipsis_len_avail.min(ellipsis.len());
            let cut = floor_char_boundary(ellipsis, take_ellipsis);
            result.push_str(&ellipsis[..cut]);

            return result;
        }

        if i > 0 {
            result.push_str(delimiter);
        }
        result.push_str(&item_str);
    }

    debug_assert!(result.len() <= max_length);

    result
}

pub fn quote_shell_like<S: Into<String>>(arg: S) -> String {
    let arg = arg.into();
    if arg.contains(" ") && !(arg.starts_with('"') && arg.ends_with('"')) {
        format!(
            r#""{}""#,
            arg.replace('"', r#"\""#)
                .replace('\'', r#"\'"#)
                .replace('\n', r#"\n"#)
        )
    } else {
        arg
    }
}

pub fn pretty_print_command_line<I>(argv: I) -> String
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
