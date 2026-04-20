//! FFI utility traits and types for ergonomic conversion between Rust strings and [`CString`].
//!
//! This module provides a set of traits that simplify the conversion of various string-like types
//! (e.g., [`String`], [`&str`], [`Path`], [`PathBuf`]) into [`CString`], with support for
//! both borrowing and consuming conversions, as well as fluent error mapping to [`nix::Result`]
//! and [`std::io::Result`].

use std::{
    borrow::Cow,
    ffi::{CString, NulError},
    fmt::Display,
    io,
    path::{Path, PathBuf},
};

// --- Core Traits ---

/// Base trait for fallible conversion into a [`CString`] by consuming `self`.
pub trait TryIntoCString: Sized {
    /// Attempts to convert `self` into a [`CString`].
    ///
    /// # Errors
    /// Returns [`IntoCStringError`] if the input contains a null byte.
    fn try_into_c_string(self) -> Result<CString, IntoCStringError>;
}

/// Extension trait providing convenience methods for [`TryIntoCString`].
///
/// This trait is automatically implemented for any type that implements [`TryIntoCString`].
pub trait IntoCString: TryIntoCString {
    /// Converts `self` into a [`CString`], panicking if the conversion fails.
    ///
    /// # Panics
    /// Panics if the input contains a null byte.
    fn into_c_string(self) -> CString {
        self.try_into_c_string().unwrap_or_else(|e| panic!("{}", e))
    }
}

impl<T: TryIntoCString> IntoCString for T {}

/// Base trait for fallible conversion into a [`CString`] by borrowing `self`.
pub trait TryToCString {
    /// Attempts to convert `&self` into a [`CString`].
    ///
    /// # Errors
    /// Returns [`IntoCStringError`] if the data contains a null byte.
    fn try_to_c_string(&self) -> Result<CString, IntoCStringError>;
}

/// Blanket implementation: if `&T` can be converted to [`CString`], then `T` can be
/// converted to [`CString`] by reference.
impl<T: ?Sized> TryToCString for T
where
    for<'a> &'a T: TryIntoCString,
{
    fn try_to_c_string(&self) -> Result<CString, IntoCStringError> {
        self.try_into_c_string()
    }
}

/// Extension trait providing convenience methods for [`TryToCString`].
///
/// This trait is automatically implemented for any type that implements [`TryToCString`].
pub trait ToCString: TryToCString {
    /// Converts `&self` into a [`CString`], panicking if the conversion fails.
    ///
    /// # Panics
    /// Panics if the data contains a null byte.
    fn to_c_string(&self) -> CString {
        self.try_to_c_string().unwrap_or_else(|e| panic!("{}", e))
    }
}

impl<T: TryToCString> ToCString for T {}

/// Base trait for fallible conversion of an iterator into a [`Vec<CString>`].
pub trait TryIntoCStrings: Sized {
    /// Attempts to convert all items in `self` into [`CString`]s.
    ///
    /// # Errors
    /// Returns [`IntoCStringError`] if any item contains a null byte. The error
    /// will correspond to the first failure encountered.
    fn try_into_c_strings(self) -> Result<Vec<CString>, IntoCStringError>;
}

/// Extension trait providing convenience methods for [`TryIntoCStrings`].
///
/// This trait is automatically implemented for any type that implements [`TryIntoCStrings`].
pub trait IntoCStrings: TryIntoCStrings {
    /// Converts all items in `self` into [`CString`]s, panicking if any conversion fails.
    ///
    /// # Panics
    /// Panics if any item contains a null byte.
    fn into_c_strings(self) -> Vec<CString> {
        self.try_into_c_strings()
            .unwrap_or_else(|e| panic!("{}", e))
    }
}

impl<T: TryIntoCStrings> IntoCStrings for T {}

// --- Error & Result Extensions ---

/// Error returned when a conversion to [`CString`] fails due to an interior null byte.
#[derive(Debug, thiserror::Error)]
pub struct IntoCStringError {
    /// The position of the first null byte found.
    pub position: usize,
    /// The original bytes that caused the error.
    pub bytes: Vec<u8>,
}

impl Display for IntoCStringError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "String contains null byte at position {} in data: '{:?}'",
            self.position,
            String::from_utf8_lossy(&self.bytes)
        )
    }
}

impl From<NulError> for IntoCStringError {
    fn from(e: NulError) -> Self {
        Self {
            position: e.nul_position(),
            bytes: e.into_vec(),
        }
    }
}

/// Extension trait for `Result<T, IntoCStringError>` to provide fluent error mapping.
///
/// This allows for ergonomic conversion between string types and C-compatible formats
/// while matching the error handling patterns of the calling code (e.g., [`nix`] or [`std::io`]).
///
/// # Example
/// ```ignore
/// use util::ffi::{TryToCString, CStringResultExt};
///
/// let c_path = "/tmp/file".try_to_c_string().nix()?;
/// ```
pub trait CStringResultExt<T> {
    /// Maps the error to [`nix::Error::EINVAL`].
    fn nix(self) -> nix::Result<T>;

    /// Maps the error to [`std::io::Error`] with [`std::io::ErrorKind::InvalidInput`].
    fn io(self) -> io::Result<T>;
}

impl<T> CStringResultExt<T> for Result<T, IntoCStringError> {
    fn nix(self) -> nix::Result<T> {
        self.map_err(|_| nix::errno::Errno::EINVAL)
    }

    fn io(self) -> io::Result<T> {
        self.map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
    }
}

// --- Implementations ---

impl TryIntoCString for String {
    fn try_into_c_string(self) -> Result<CString, IntoCStringError> {
        CString::new(self).map_err(IntoCStringError::from)
    }
}

impl TryIntoCString for &String {
    fn try_into_c_string(self) -> Result<CString, IntoCStringError> {
        self.as_str().try_into_c_string()
    }
}

impl TryIntoCString for &str {
    fn try_into_c_string(self) -> Result<CString, IntoCStringError> {
        CString::new(self).map_err(IntoCStringError::from)
    }
}

impl TryIntoCString for Vec<u8> {
    fn try_into_c_string(self) -> Result<CString, IntoCStringError> {
        CString::new(self).map_err(IntoCStringError::from)
    }
}

impl TryIntoCString for &Vec<u8> {
    fn try_into_c_string(self) -> Result<CString, IntoCStringError> {
        self.as_slice().try_into_c_string()
    }
}

impl TryIntoCString for &[u8] {
    fn try_into_c_string(self) -> Result<CString, IntoCStringError> {
        CString::new(self).map_err(IntoCStringError::from)
    }
}

impl TryIntoCString for PathBuf {
    fn try_into_c_string(self) -> Result<CString, IntoCStringError> {
        CString::new(self.into_os_string().into_encoded_bytes()).map_err(IntoCStringError::from)
    }
}

impl TryIntoCString for &PathBuf {
    fn try_into_c_string(self) -> Result<CString, IntoCStringError> {
        self.as_path().try_into_c_string()
    }
}

impl TryIntoCString for &Path {
    fn try_into_c_string(self) -> Result<CString, IntoCStringError> {
        use std::os::unix::ffi::OsStrExt;
        CString::new(self.as_os_str().as_bytes()).map_err(IntoCStringError::from)
    }
}

impl<'a> TryIntoCString for Cow<'a, [u8]> {
    fn try_into_c_string(self) -> Result<CString, IntoCStringError> {
        CString::new(self.into_owned()).map_err(IntoCStringError::from)
    }
}

impl<'a> TryIntoCString for Cow<'a, str> {
    fn try_into_c_string(self) -> Result<CString, IntoCStringError> {
        CString::new(self.into_owned()).map_err(IntoCStringError::from)
    }
}

impl<I, T> TryIntoCStrings for I
where
    I: IntoIterator<Item = T>,
    T: TryIntoCString,
{
    fn try_into_c_strings(self) -> Result<Vec<CString>, IntoCStringError> {
        self.into_iter().map(|s| s.try_into_c_string()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn test_into_c_strings_normal() {
        let strs = vec!["hello".to_string(), "world".to_string()];
        let result = strs.into_c_strings();
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].to_str().unwrap(), "hello");
        assert_eq!(result[1].to_str().unwrap(), "world");
    }

    #[test]
    fn test_into_c_strings_empty() {
        let strs: Vec<String> = vec![];
        let result = strs.into_c_strings();
        assert!(result.is_empty());
    }

    #[test]
    #[should_panic(expected = "String contains null byte at position 5")]
    fn test_into_c_string_with_null_byte_panics() {
        "hello\0world".into_c_string();
    }

    #[test]
    #[should_panic(expected = "String contains null byte at position 2")]
    fn test_into_c_strings_one_bad_apple_panics() {
        let strs = vec!["good", "ba\0d", "also_good"];
        strs.into_c_strings();
    }

    #[test]
    fn test_try_into_c_string_with_null_byte_fails() {
        let result = "hello\0world".try_to_c_string();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.position, 5);
        assert_eq!(err.bytes, b"hello\0world");
    }

    #[test]
    fn test_try_into_c_strings_one_bad_apple_fails() {
        let strs = vec!["good", "ba\0d", "also_good"];
        let result = strs.try_into_c_strings();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.position, 2);
        assert_eq!(err.bytes, b"ba\0d");
    }

    #[test]
    fn test_path_into_c_string() {
        let path = Path::new("/tmp/test.txt");
        let cstr = path.into_c_string();
        assert_eq!(cstr.to_str().unwrap(), "/tmp/test.txt");

        let path_buf = PathBuf::from("/etc/passwd");
        let cstr = path_buf.into_c_string();
        assert_eq!(cstr.to_str().unwrap(), "/etc/passwd");
    }

    #[test]
    fn test_paths_into_c_strings() {
        let paths = vec![Path::new("/a"), Path::new("/b")];
        let cstrs = paths.into_c_strings();
        assert_eq!(cstrs.len(), 2);
        assert_eq!(cstrs[0].to_str().unwrap(), "/a");
        assert_eq!(cstrs[1].to_str().unwrap(), "/b");
    }

    #[test]
    fn test_into_c_string_empty() {
        assert_eq!("".into_c_string().to_bytes_with_nul(), b"\0");
        assert_eq!(Path::new("").into_c_string().to_bytes_with_nul(), b"\0");
        assert_eq!(Vec::<u8>::new().into_c_string().to_bytes_with_nul(), b"\0");
    }

    #[test]
    fn test_into_c_string_invalid_utf8() {
        // CString doesn't care about UTF-8, only null bytes.
        let invalid_utf8 = b"\xFF\xFE\xFD";
        let cstr = invalid_utf8.into_c_string();
        assert_eq!(cstr.to_bytes(), invalid_utf8);
    }

    #[test]
    fn test_into_c_string_null_at_edges() {
        assert!("\0start".try_to_c_string().is_err());
        assert!("end\0".try_to_c_string().is_err());
    }

    #[test]
    fn test_into_c_string_cow() {
        let borrowed: Cow<'_, str> = Cow::Borrowed("hello");
        assert_eq!(borrowed.into_c_string().to_str().unwrap(), "hello");

        let owned: Cow<'_, str> = Cow::Owned("world".to_string());
        assert_eq!(owned.into_c_string().to_str().unwrap(), "world");

        let borrowed_bytes: Cow<'_, [u8]> = Cow::Borrowed(b"bytes");
        assert_eq!(borrowed_bytes.into_c_string().to_bytes(), b"bytes");
    }

    #[test]
    fn test_try_to_c_string_nix() {
        let result = "bad\0apple".try_to_c_string().nix();
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), nix::Error::EINVAL);
    }

    #[test]
    fn test_into_c_strings_iterator_chain() {
        use std::iter::once;
        let iter = once("first").chain(once("second"));
        let result = iter.into_c_strings();
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].to_str().unwrap(), "first");
        assert_eq!(result[1].to_str().unwrap(), "second");
    }

    #[test]
    fn test_try_into_c_strings_nix() {
        let strs = vec!["good", "ba\0d"];
        let result = strs.try_into_c_strings().nix();
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), nix::Error::EINVAL);
    }

    #[test]
    fn test_try_into_c_strings_io() {
        let strs = vec!["good", "ba\0d"];
        let result = strs.try_into_c_strings().io();
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn test_all_implementations_error_messages() {
        let input = "bad\0apple";
        let expected_msg = "String contains null byte at position 3 in data: '\"bad\\0apple\"'";

        // &str
        assert_eq!(
            input.try_to_c_string().unwrap_err().to_string(),
            expected_msg
        );

        // String
        assert_eq!(
            input.to_string().try_to_c_string().unwrap_err().to_string(),
            expected_msg
        );

        // Cow<'_, str>
        let cow_str: Cow<'_, str> = Cow::Borrowed(input);
        assert_eq!(
            cow_str.try_to_c_string().unwrap_err().to_string(),
            expected_msg
        );

        // &[u8]
        assert_eq!(
            input.as_bytes().try_to_c_string().unwrap_err().to_string(),
            expected_msg
        );

        // Vec<u8>
        assert_eq!(
            input
                .as_bytes()
                .to_vec()
                .try_to_c_string()
                .unwrap_err()
                .to_string(),
            expected_msg
        );

        // Cow<'_, [u8]>
        let cow_bytes: Cow<'_, [u8]> = Cow::Borrowed(input.as_bytes());
        assert_eq!(
            cow_bytes.try_to_c_string().unwrap_err().to_string(),
            expected_msg
        );

        // &Path
        let path = Path::new(input);
        assert_eq!(
            path.try_to_c_string().unwrap_err().to_string(),
            expected_msg
        );

        // PathBuf
        let path_buf = PathBuf::from(input);
        assert_eq!(
            path_buf.try_to_c_string().unwrap_err().to_string(),
            expected_msg
        );
    }

    #[test]
    fn test_into_c_strings_error_propagation() {
        // When collecting results, it stops at the first error.
        let inputs = vec!["good", "bad\0", "another_bad\0"];
        let result = inputs.try_into_c_strings();

        assert!(result.is_err());
        let err = result.unwrap_err();

        // Should be the first error encountered
        assert_eq!(err.position, 3);
        assert_eq!(err.bytes, b"bad\0");
        assert_eq!(
            err.to_string(),
            "String contains null byte at position 3 in data: '\"bad\\0\"'"
        );
    }
}
