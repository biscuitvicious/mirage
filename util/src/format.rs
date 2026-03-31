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

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Naked(pub String);

impl Debug for Naked {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Display for Naked {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Hex(pub u64);

impl Debug for Hex {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}

impl Display for Hex {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn test_join_to_different_types() {
        let items: Vec<&dyn Display> = vec![&"apple", &123, &Hex(0xff)];
        let mut buf = String::new();
        items.iter().join_to(&mut buf, " | ").unwrap();
        assert_eq!(buf, "apple | 123 | 0xff");
    }
}
