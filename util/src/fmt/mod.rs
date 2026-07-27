use std::{
    ffi::OsStr,
    fmt::{self, Debug, Display, Formatter, Write},
    hash::Hash,
    iter::once,
    os::unix::ffi::OsStrExt,
};

pub mod trunc;
pub mod unicode;

pub trait Delimit<T> {
    fn delimit(self, delimiter: T) -> impl Iterator<Item = T>;
}

impl<I, T> Delimit<T> for I
where
    I: IntoIterator<Item = T>,
    T: Copy,
{
    fn delimit(self, delimiter: T) -> impl Iterator<Item = T> {
        let mut first = true;
        self.into_iter().flat_map(move |item| {
            let prefix = if first {
                first = false;
                None
            } else {
                Some(delimiter)
            };
            prefix.into_iter().chain(once(item))
        })
    }
}

pub trait JoinTo<'a, W: Write> {
    fn join_to(&mut self, w: &mut W, delimiter: &'a str) -> fmt::Result;
}

impl<'a, I, W: Write> JoinTo<'a, W> for I
where
    I: Iterator<Item = &'a str>,
{
    fn join_to(&mut self, w: &mut W, delimiter: &'a str) -> fmt::Result {
        for item in self.delimit(delimiter) {
            w.write_str(item)?;
        }

        Ok(())
    }
}

/// Replaces NUL bytes in a lossy string with U+FFFD.
fn replace_nul(s: String) -> String {
    if s.contains('\0') {
        s.replace('\0', "\u{FFFD}")
    } else {
        s
    }
}

/// Formats a single string for safe use as a shell argument (lossy — non-UTF-8
/// bytes are replaced with U+FFFD, including NUL bytes).
///
/// ```rust
/// # #[cfg(unix)] {
/// use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
/// use util::fmt::quote_shell_arg_lossy;
///
/// let lossy = quote_shell_arg_lossy(OsStr::from_bytes(b"a\x80b c"));
/// assert_eq!(lossy, "'a\u{FFFD}b c'");
///
/// let nul = quote_shell_arg_lossy(OsStr::from_bytes(b"hello\0world"));
/// assert_eq!(nul, "'hello\u{FFFD}world'");
/// # }
/// ```
pub fn quote_shell_arg_lossy<S: AsRef<OsStr>>(arg: S) -> String {
    let bytes = arg.as_ref().as_bytes();
    let quoted = shlex::bytes::Quoter::new()
        .allow_nul(true)
        .quote(bytes)
        .expect("allow_nul(true) guarantees no errors from shlex");
    replace_nul(String::from_utf8_lossy(&quoted).to_string())
}

/// Combines multiple arguments into a single, space-separated shell command
/// string (lossy — non-UTF-8 bytes are replaced with U+FFFD, including NUL
/// bytes).
///
/// ```rust
/// # #[cfg(unix)] {
/// use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
/// use util::fmt::quote_shell_args_lossy;
///
/// let lossy = quote_shell_args_lossy([
///     OsStr::from_bytes(b"echo"),
///     OsStr::from_bytes(b"hello\xffworld"),
/// ]);
/// assert_eq!(lossy, "echo 'hello\u{FFFD}world'");
/// # }
/// ```
pub fn quote_shell_args_lossy<I, S>(args: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut res = String::new();
    for (i, arg) in args.into_iter().enumerate() {
        if i > 0 {
            res.push(' ');
        }
        let bytes = arg.as_ref().as_bytes();
        let quoted = shlex::bytes::Quoter::new()
            .allow_nul(true)
            .quote(bytes)
            .expect("allow_nul(true) guarantees no errors from shlex");
        res.push_str(&replace_nul(String::from_utf8_lossy(&quoted).to_string()));
    }
    res
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Raw(pub String);

impl Debug for Raw {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Display for Raw {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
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

    // --- quote_shell_arg_lossy tests ---

    #[test]
    fn test_quote_shell_arg_lossy_metacharacters() {
        assert_eq!(quote_shell_arg_lossy("foo;bar"), "'foo;bar'");
        assert_eq!(quote_shell_arg_lossy("foo&bar"), "'foo&bar'");
        assert_eq!(quote_shell_arg_lossy("foo|bar"), "'foo|bar'");
        assert_eq!(quote_shell_arg_lossy("foo$bar"), "'foo$bar'");
    }

    #[test]
    fn test_quote_shell_arg_lossy_single_quote_in_double() {
        assert_eq!(quote_shell_arg_lossy("foo'bar"), "\"foo'bar\"");
    }

    #[test]
    fn test_quote_shell_arg_lossy_already_quoted_naive() {
        assert_eq!(
            quote_shell_arg_lossy("\"foo\" \"bar\""),
            "'\"foo\" \"bar\"'"
        );
    }

    // --- quote_shell_args_lossy tests ---

    #[test]
    fn test_quote_shell_args_lossy_simple() {
        let result = quote_shell_args_lossy(["ls", "-la", "/tmp"]);
        assert_eq!(result, "ls -la /tmp");
    }

    #[test]
    fn test_quote_shell_args_lossy_quotes_spaces() {
        let result = quote_shell_args_lossy(["echo", "hello world"]);
        assert_eq!(result, "echo 'hello world'");
    }

    #[test]
    fn test_quote_shell_args_lossy_empty() {
        let result = quote_shell_args_lossy(Vec::<&str>::new());
        assert_eq!(result, "");
    }

    #[test]
    fn test_quote_shell_args_lossy_complex() {
        let result = quote_shell_args_lossy(["echo", "foo;bar", "baz space"]);
        assert_eq!(result, "echo 'foo;bar' 'baz space'");
    }

    // --- NUL-byte panic tests ---

    #[test]
    fn test_quote_shell_arg_lossy_nul_byte_replaced() {
        let result = quote_shell_arg_lossy(OsStr::from_bytes(b"hello\0world"));
        assert_eq!(result, "'hello\u{FFFD}world'");
    }

    #[test]
    fn test_quote_shell_args_lossy_nul_byte_replaced() {
        let result = quote_shell_args_lossy([
            OsStr::from_bytes(b"echo"),
            OsStr::from_bytes(b"hello\0world"),
        ]);
        assert_eq!(result, "echo 'hello\u{FFFD}world'");
    }

    #[test]
    fn test_quote_shell_arg_lossy_all_nul_byte() {
        let result = quote_shell_arg_lossy(OsStr::from_bytes(b"\0\0\0"));
        assert_eq!(result, "'\u{FFFD}\u{FFFD}\u{FFFD}'");
    }

    // --- non-UTF-8 lossy tests ---

    #[test]
    fn test_quote_shell_arg_lossy_non_utf8() {
        let input = OsStr::from_bytes(b"a\x80b c");
        let result = quote_shell_arg_lossy(input);
        // non-UTF-8 \x80 becomes U+FFFD, spaces get quoted
        assert_eq!(result, "'a\u{FFFD}b c'");
    }

    #[test]
    fn test_quote_shell_arg_lossy_all_non_utf8() {
        let input = OsStr::from_bytes(b"\xff\xfe");
        let result = quote_shell_arg_lossy(input);
        // Both bytes invalid UTF-8, turn into FFFD FFFD, quoted
        assert_eq!(result, "'\u{FFFD}\u{FFFD}'");
    }

    #[test]
    fn test_quote_shell_args_lossy_non_utf8() {
        let result = quote_shell_args_lossy([
            OsStr::from_bytes(b"echo"),
            OsStr::from_bytes(b"hello\xffworld"),
        ]);
        assert_eq!(result, "echo 'hello\u{FFFD}world'");
    }

    #[test]
    fn test_quote_shell_args_lossy_mixed_utf8_and_binary() {
        let result = quote_shell_args_lossy([
            OsStr::from_bytes(b"ls"),
            OsStr::from_bytes(b"-la"),
            OsStr::from_bytes(b"\x80\x81\x82"),
        ]);
        // All three bytes are invalid UTF-8 → FFFD each, then quoted
        assert_eq!(result, "ls -la '\u{FFFD}\u{FFFD}\u{FFFD}'");
    }

    // --- JoinTo trait ---

    #[test]
    fn test_join_to_empty() {
        let items: Vec<&str> = vec![];
        let mut buf = String::new();
        items.into_iter().join_to(&mut buf, ", ").unwrap();
        assert_eq!(buf, "");
    }

    #[test]
    fn test_join_to_single() {
        let items = vec!["apple"];
        let mut buf = String::new();
        items.into_iter().join_to(&mut buf, ", ").unwrap();
        assert_eq!(buf, "apple");
    }

    #[test]
    fn test_join_to_multiple() {
        let items = vec!["apple", "banana", "cherry"];
        let mut buf = String::new();
        items.into_iter().join_to(&mut buf, ", ").unwrap();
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
