use std::{
    borrow::Cow,
    fmt::{self, Debug, Display, Formatter, Write},
    hash::Hash,
    iter::once,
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

/// Replaces illegal shell characters with safe alternatives to ensure data can
/// be quoted.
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
        .expect("sanitization should remove null bytes")
        .to_string()
}

/// Combines multiple arguments into a single, space-separated shell command
/// string.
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
