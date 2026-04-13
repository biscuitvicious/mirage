use std::{
    borrow::Cow,
    ffi::{CString, NulError},
    io,
    path::{Path, PathBuf},
};

#[derive(Debug, thiserror::Error)]
pub struct IntoCStringError {
    pub position: usize,
    pub bytes: Vec<u8>,
}

impl std::fmt::Display for IntoCStringError {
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

pub trait IntoCString {
    fn try_into_c_string(&self) -> Result<CString, IntoCStringError>;

    fn into_c_string(self) -> CString
    where
        Self: Sized,
    {
        self.try_into_c_string().unwrap_or_else(|e| panic!("{}", e))
    }

    fn into_c_string_nix(&self) -> nix::Result<CString> {
        self.try_into_c_string()
            .map_err(|_| nix::errno::Errno::EINVAL)
    }

    fn into_c_string_io(&self) -> io::Result<CString> {
        self.try_into_c_string()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
    }
}

// Implement for byte slices and vectors
impl IntoCString for &[u8] {
    fn try_into_c_string(&self) -> Result<CString, IntoCStringError> {
        CString::new(*self).map_err(IntoCStringError::from)
    }
}

impl IntoCString for Vec<u8> {
    fn try_into_c_string(&self) -> Result<CString, IntoCStringError> {
        CString::new(self.clone()).map_err(IntoCStringError::from)
    }
}

impl<'a> IntoCString for Cow<'a, [u8]> {
    fn try_into_c_string(&self) -> Result<CString, IntoCStringError> {
        CString::new(self.clone().into_owned()).map_err(IntoCStringError::from)
    }
}

// Implement for string types
impl IntoCString for &str {
    fn try_into_c_string(&self) -> Result<CString, IntoCStringError> {
        CString::new(*self).map_err(IntoCStringError::from)
    }
}

impl IntoCString for String {
    fn try_into_c_string(&self) -> Result<CString, IntoCStringError> {
        CString::new(self.clone()).map_err(IntoCStringError::from)
    }
}

impl<'a> IntoCString for Cow<'a, str> {
    fn try_into_c_string(&self) -> Result<CString, IntoCStringError> {
        CString::new(self.clone().into_owned()).map_err(IntoCStringError::from)
    }
}

// Implement for path types
impl IntoCString for &Path {
    fn try_into_c_string(&self) -> Result<CString, IntoCStringError> {
        use std::os::unix::ffi::OsStrExt;
        CString::new(self.as_os_str().as_bytes()).map_err(IntoCStringError::from)
    }
}

impl IntoCString for PathBuf {
    fn try_into_c_string(&self) -> Result<CString, IntoCStringError> {
        self.as_path().try_into_c_string()
    }
}

pub trait IntoCStrings {
    fn into_c_strings(self) -> Vec<CString>;
    fn try_into_c_strings(&self) -> Result<Vec<CString>, IntoCStringError>;

    fn into_c_strings_nix(&self) -> nix::Result<Vec<CString>> {
        self.try_into_c_strings()
            .map_err(|_| nix::errno::Errno::EINVAL)
    }

    fn into_c_strings_io(&self) -> io::Result<Vec<CString>> {
        self.try_into_c_strings()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
    }
}

impl<I, T> IntoCStrings for I
where
    I: IntoIterator<Item = T> + Clone,
    T: IntoCString,
{
    fn into_c_strings(self) -> Vec<CString> {
        self.into_iter().map(IntoCString::into_c_string).collect()
    }

    fn try_into_c_strings(&self) -> Result<Vec<CString>, IntoCStringError> {
        self.clone()
            .into_iter()
            .map(|s| s.try_into_c_string())
            .collect()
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
        let result = "hello\0world".try_into_c_string();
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
        assert!("\0start".try_into_c_string().is_err());
        assert!("end\0".try_into_c_string().is_err());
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
    fn test_try_into_c_string_nix_errno() {
        let result = "bad\0apple".into_c_string_nix();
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
    fn test_into_c_strings_nix_errno() {
        let strs = vec!["good", "ba\0d"];
        let result = strs.into_c_strings_nix();
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), nix::Error::EINVAL);
    }

    #[test]
    fn test_into_c_strings_io_error() {
        let strs = vec!["good", "ba\0d"];
        let result = strs.into_c_strings_io();
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn test_all_implementations_error_messages() {
        let input = "bad\0apple";
        let expected_msg = "String contains null byte at position 3 in data: '\"bad\\0apple\"'";

        // &str
        assert_eq!(
            input.try_into_c_string().unwrap_err().to_string(),
            expected_msg
        );

        // String
        assert_eq!(
            input
                .to_string()
                .try_into_c_string()
                .unwrap_err()
                .to_string(),
            expected_msg
        );

        // Cow<'_, str>
        let cow_str: Cow<'_, str> = Cow::Borrowed(input);
        assert_eq!(
            cow_str.try_into_c_string().unwrap_err().to_string(),
            expected_msg
        );

        // &[u8]
        assert_eq!(
            input
                .as_bytes()
                .try_into_c_string()
                .unwrap_err()
                .to_string(),
            expected_msg
        );

        // Vec<u8>
        assert_eq!(
            input
                .as_bytes()
                .to_vec()
                .try_into_c_string()
                .unwrap_err()
                .to_string(),
            expected_msg
        );

        // Cow<'_, [u8]>
        let cow_bytes: Cow<'_, [u8]> = Cow::Borrowed(input.as_bytes());
        assert_eq!(
            cow_bytes.try_into_c_string().unwrap_err().to_string(),
            expected_msg
        );

        // &Path
        let path = Path::new(input);
        assert_eq!(
            path.try_into_c_string().unwrap_err().to_string(),
            expected_msg
        );

        // PathBuf
        let path_buf = PathBuf::from(input);
        assert_eq!(
            path_buf.try_into_c_string().unwrap_err().to_string(),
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
