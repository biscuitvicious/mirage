use std::{
    borrow::Cow,
    fmt::{self, Debug, Display, Formatter, Write},
};

pub trait JoinTo {
    fn join_to<W: Write>(self, w: &mut W, separator: impl AsRef<str>) -> fmt::Result;
}

impl<I, T> JoinTo for I
where
    I: IntoIterator<Item = T>,
    T: Display,
{
    fn join_to<W: Write>(self, w: &mut W, separator: impl AsRef<str>) -> fmt::Result {
        let mut iterator = self.into_iter().map(|s| s.to_string());
        let separator = separator.as_ref();

        if let Some(first) = iterator.next() {
            w.write_str(&first)?;

            for item in iterator {
                w.write_str(separator)?;
                w.write_str(&item)?;
            }
        }

        Ok(())
    }
}

/// Truncate the string if it exceeds a maximum length (in Unicode characters).
///
/// Postcondition:
/// - The returned string will have at most `max_length` Unicode characters.
pub fn truncate(str: impl AsRef<str>, max_length: usize, ellipsis: impl AsRef<str>) -> String {
    let s = str.as_ref();
    let ellipsis = ellipsis.as_ref();
    let s_char_count = s.chars().count();

    if s_char_count <= max_length {
        return s.to_string();
    }

    let ellipsis_char_count = ellipsis.chars().count();
    let take_chars = max_length.saturating_sub(ellipsis_char_count);

    let mut result: String = s.chars().take(take_chars).collect();
    result.push_str(ellipsis);
    result
}

/// Join items with a delimiter, truncating the result if it exceeds a maximum length (in characters).
///
/// Postcondition:
/// - The returned string will have at most `max_length` Unicode characters.
pub fn truncating_join<'a, I>(
    items: I,
    delimiter: &'a str,
    max_length: usize,
    ellipsis: &'a str,
) -> String
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    let mut result = String::new();
    let mut current_char_count = 0;
    let delimiter_char_count = delimiter.chars().count();
    let ellipsis_char_count = ellipsis.chars().count();

    for (i, item) in items.into_iter().enumerate() {
        let item = item.as_ref();

        let item_char_count = item.chars().count();
        let added_chars = if i > 0 {
            delimiter_char_count + item_char_count
        } else {
            item_char_count
        };

        if current_char_count + added_chars > max_length {
            let target_content_chars = max_length.saturating_sub(ellipsis_char_count);

            // 1. Handle delimiter (if it helps fill up to target_content_chars)
            if i > 0 && current_char_count < target_content_chars {
                let remaining = target_content_chars - current_char_count;
                let take = remaining.min(delimiter_char_count);
                result.extend(delimiter.chars().take(take));
                current_char_count += take;
            }

            // 2. Handle item (if it helps fill up to target_content_chars)
            if current_char_count < target_content_chars {
                let remaining = target_content_chars - current_char_count;
                let take = remaining.min(item_char_count);
                result.extend(item.chars().take(take));
                current_char_count += take;
            }

            // 3. If result is already longer than target_content_chars (from previous iterations), truncate it.
            if current_char_count > target_content_chars {
                let truncated: String = result.chars().take(target_content_chars).collect();
                result = truncated;
                current_char_count = target_content_chars;
            }

            // 4. Append ellipsis
            let ellipsis_len_avail = max_length.saturating_sub(current_char_count);
            let take_ellipsis = ellipsis_len_avail.min(ellipsis_char_count);
            result.extend(ellipsis.chars().take(take_ellipsis));

            return result;
        }

        if i > 0 {
            result.push_str(delimiter);
            current_char_count += delimiter_char_count;
        }
        result.push_str(item);
        current_char_count += item_char_count;
    }

    result
}

/// Replaces illegal shell characters with safe alternatives to ensure data can be quoted.
fn sanitize_shell_arg<S: AsRef<str> + ?Sized>(arg: &S) -> Cow<'_, str> {
    let s = arg.as_ref();
    if s.contains('\0') {
        Cow::Owned(s.replace('\0', "\u{FFFD}"))
    } else {
        Cow::Borrowed(s)
    }
}

/// Formats a single string for safe use as a shell argument.
pub fn quote_shell_arg<S: AsRef<str>>(arg: S) -> String {
    shlex::try_quote(&sanitize_shell_arg(&arg))
        .expect("sanitization should have removed null bytes")
        .to_string()
}

/// Combines multiple arguments into a single, space-separated shell command string.
pub fn quote_shell_args<I, S>(args: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    // Typical shell metacharacters that usually trigger quoting in shlex.
    const METACHARS: &[char] = &[
        ' ', '\t', '\n', '\r', '\x0C', '\x0B', ';', '&', '|', '<', '>', '(', ')', '$', '*', '?',
        '[', ']', '!', '#', '`', '"', '\'',
    ];

    // Collect handles to allow a pre-allocation pass.
    // This avoids copying underlying data if S is String or &str.
    let args: Vec<S> = args.into_iter().collect();

    let capacity = args
        .iter()
        .map(|arg| {
            let s = arg.as_ref();
            // content len + 1 (space) + 2 (possible quotes)
            s.len() + if s.contains(METACHARS) { 3 } else { 1 }
        })
        .sum();

    let mut res = String::with_capacity(capacity);
    for (i, arg) in args.into_iter().enumerate() {
        if i > 0 {
            res.push(' ');
        }
        let s = arg.as_ref();
        let sanitized = sanitize_shell_arg(s);
        res.push_str(
            &shlex::try_quote(&sanitized).expect("sanitization should have removed null bytes"),
        );
    }
    res
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Raw(pub String);

impl Debug for Raw {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", &self.0)
    }
}

impl Display for Raw {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", &self.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hex(pub u64);

impl Debug for Hex {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        if self.0 < 10 {
            return write!(f, "{}", self.0);
        }
        write!(f, "{:#X}", self.0)
    }
}

impl Display for Hex {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        if self.0 < 10 {
            return write!(f, "{}", self.0);
        }
        write!(f, "{:#X}", self.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ByteSize(pub usize);

impl Debug for ByteSize {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", format_byte_size(self.0))
    }
}

impl Display for ByteSize {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", format_byte_size(self.0))
    }
}

pub fn format_byte_size(size: usize) -> String {
    let units = ["B", "kB", "MB", "GB", "TB", "PB"];
    let (size, unit) = units
        .into_iter()
        .enumerate()
        .rev()
        .map(|(i, u)| (size as f64 / (1u64 << (i * 10)) as f64, u))
        .find(|&(size, _)| size >= 0.5)
        .unwrap_or((size as f64, "B"));

    let mut formatted = format!("{:.2}", size);

    // Trim trailing zeros after the decimal point
    if formatted.contains('.') {
        formatted = formatted
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_string();
    }

    format!("{}{}", formatted, unit)
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- Naked formatting ---

    #[test]
    fn test_raw_has_no_quotes() {
        let n = Raw("hello world".to_string());
        assert_eq!(format!("{}", n), "hello world");
        assert_eq!(format!("{:?}", n), "hello world");
    }

    // --- Hex formatting ---

    #[test]
    fn test_hex_display_formatting() {
        assert_eq!(format!("{}", Hex(0)), "0");
        assert_eq!(format!("{}", Hex(9)), "9");
        assert_eq!(format!("{}", Hex(10)), "0xA");
        assert_eq!(format!("{}", Hex(16)), "0x10");
        assert_eq!(format!("{}", Hex(255)), "0xFF");
        assert_eq!(format!("{}", Hex(0x_DEAD_BEEF)), "0xDEADBEEF");
    }

    #[test]
    fn test_hex_debug_formatting() {
        assert_eq!(format!("{:?}", Hex(0)), "0");
        assert_eq!(format!("{:?}", Hex(9)), "9");
        assert_eq!(format!("{:?}", Hex(10)), "0xA");
        assert_eq!(format!("{:?}", Hex(16)), "0x10");
        assert_eq!(format!("{:?}", Hex(255)), "0xFF");
        assert_eq!(format!("{:?}", Hex(0x_DEAD_BEEF)), "0xDEADBEEF");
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
        assert!(result.is_empty(), "Result should be empty");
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
        // "🦀" is 1 char, but 4 bytes.
        // This test ensures we truncate correctly based on character count.
        let result = truncating_join(["🦀🦀🦀"], ",", 2, ".");
        // Max 2 chars. Ellipsis "." is 1 char. Target content is 1 char.
        // So "🦀" (1 char) + "." (1 char) -> "🦀."
        assert_eq!(result.chars().count(), 2);
        assert_eq!(result, "🦀.");
    }

    #[test]
    fn test_truncating_join_utf8_truncate_safety() {
        // Max 4 chars, ellipsis ".", delimiter ","
        // Items: ["🦀", "🦀", "🦀"]
        // Item 1: "🦀" (1 char)
        // Delim: "," (1 char)
        // Item 2: "🦀" (1 char) -> Total 3 chars.
        // Delim: "," (1 char) -> Total 4 chars.
        // Item 3: "🦀" (1 char) -> Total 5 chars > 4 chars.
        // Target content: 4 - 1 = 3 chars.
        // Content should be "🦀,🦀" (3 chars)
        // Then add "." -> "🦀,🦀."
        let result = truncating_join(["🦀", "🦀", "🦀"], ",", 4, ".");
        assert_eq!(result.chars().count(), 4);
        assert_eq!(result, "🦀,🦀.");
    }

    // --- quote_shell_arg tests ---

    #[test]
    fn test_quote_shell_arg_metacharacters() {
        assert_eq!(quote_shell_arg("foo;bar"), "'foo;bar'");
        assert_eq!(quote_shell_arg("foo&bar"), "'foo&bar'");
        assert_eq!(quote_shell_arg("foo|bar"), "'foo|bar'");
        assert_eq!(quote_shell_arg("foo$bar"), "'foo$bar'");
    }

    #[test]
    fn test_quote_shell_arg_single_quote_in_double() {
        assert_eq!(quote_shell_arg("foo'bar"), "\"foo'bar\"");
    }

    #[test]
    fn test_quote_shell_arg_already_quoted_naive() {
        assert_eq!(quote_shell_arg("\"foo\" \"bar\""), "'\"foo\" \"bar\"'");
    }

    // --- quote_shell_args tests ---

    #[test]
    fn test_quote_shell_args_simple() {
        let result = quote_shell_args(["ls", "-la", "/tmp"]);
        assert_eq!(result, "ls -la /tmp");
    }

    #[test]
    fn test_quote_shell_args_quotes_spaces() {
        let result = quote_shell_args(["echo", "hello world"]);
        assert_eq!(result, "echo 'hello world'");
    }

    #[test]
    fn test_quote_shell_args_empty() {
        let result = quote_shell_args(Vec::<&str>::new());
        assert_eq!(result, "");
    }

    #[test]
    fn test_quote_shell_args_complex() {
        let result = quote_shell_args(["echo", "foo;bar", "baz space"]);
        assert_eq!(result, "echo 'foo;bar' 'baz space'");
    }

    #[test]
    fn test_quote_shell_arg_null_byte_replaced() {
        // \u{FFFD} is the replacement character. shlex will also quote it.
        assert_eq!(quote_shell_arg("hello\0world"), "'hello\u{FFFD}world'");
    }

    #[test]
    fn test_quote_shell_args_null_byte_replaced() {
        let result = quote_shell_args(["echo", "hello\0world"]);
        assert_eq!(result, "echo 'hello\u{FFFD}world'");
    }

    // --- sanitize_shell_arg tests ---

    #[test]
    fn test_sanitize_shell_arg_no_nuls() {
        let input = "hello world";
        let output = sanitize_shell_arg(input);
        assert_eq!(output, "hello world");
        assert!(matches!(output, std::borrow::Cow::Borrowed(_)));
    }

    #[test]
    fn test_sanitize_shell_arg_with_nuls() {
        let input = "hello\0world\0";
        let output = sanitize_shell_arg(input);
        assert_eq!(output, "hello\u{FFFD}world\u{FFFD}");
        assert!(matches!(output, std::borrow::Cow::Owned(_)));
    }

    // --- JoinTo trait ---

    #[test]
    fn test_join_to_empty() {
        let items: Vec<String> = vec![];
        let mut buf = String::new();
        items.join_to(&mut buf, ", ").unwrap();
        assert_eq!(buf, "");
    }

    #[test]
    fn test_join_to_single() {
        let items = vec!["apple"];
        let mut buf = String::new();
        items.join_to(&mut buf, ", ").unwrap();
        assert_eq!(buf, "apple");
    }

    #[test]
    fn test_join_to_multiple() {
        let items = vec!["apple", "banana", "cherry"];
        let mut buf = String::new();
        items.join_to(&mut buf, ", ").unwrap();
        assert_eq!(buf, "apple, banana, cherry");
    }

    #[test]
    fn test_format_byte_size() {
        // Exact units
        assert_eq!(format_byte_size(0), "0B");
        assert_eq!(format_byte_size(1024), "1kB");
        assert_eq!(format_byte_size(1024 * 1024), "1MB");

        // Small values
        assert_eq!(format_byte_size(511), "511B");
        assert_eq!(format_byte_size(512), "0.5kB");
        assert_eq!(format_byte_size(512 * 1024), "0.5MB");

        // Decimals
        assert_eq!(format_byte_size(1536), "1.5kB"); // 1536 / 1024 = 1.5
        assert_eq!(format_byte_size(2427), "2.37kB"); // 2427 / 1024 = 2.3701... -> 2.37
        assert_eq!(format_byte_size(138883072), "132.45MB"); // 132.45 * 1024 * 1024

        // Large units
        assert_eq!(format_byte_size(1024 * 1024 * 1024), "1GB");
        assert_eq!(format_byte_size(1024usize.pow(4)), "1TB");
        assert_eq!(format_byte_size(1024usize.pow(5)), "1PB");
    }
}
