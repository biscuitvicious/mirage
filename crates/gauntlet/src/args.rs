use std::ffi::{OsStr, OsString};

pub struct NoArgs;

pub struct SplitArgs(String);

pub trait IntoArgs {
    /// Guest argv, as OS bytes — never `String` (exec paths and arg contents
    /// may hold arbitrary non-UTF-8 bytes on Unix).
    fn into_args(self) -> Vec<OsString>;
}

pub trait ArgsExt: private::Sealed {
    fn args(self) -> SplitArgs;
}

impl IntoArgs for NoArgs {
    fn into_args(self) -> Vec<OsString> {
        Vec::new()
    }
}

impl IntoArgs for SplitArgs {
    fn into_args(self) -> Vec<OsString> {
        self.0
            .split_whitespace()
            .map(|part| OsStr::new(part).to_os_string())
            .collect()
    }
}

impl<I: IntoIterator<Item = S>, S: AsRef<OsStr>> IntoArgs for I {
    fn into_args(self) -> Vec<OsString> {
        self.into_iter()
            .map(|s| s.as_ref().to_os_string())
            .collect()
    }
}

impl ArgsExt for &str {
    fn args(self) -> SplitArgs {
        SplitArgs(self.to_string())
    }
}

impl ArgsExt for String {
    fn args(self) -> SplitArgs {
        SplitArgs(self)
    }
}

mod private {
    pub trait Sealed {}
    impl Sealed for &str {}
    impl Sealed for String {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(|a| OsStr::new(a).to_os_string()).collect()
    }

    #[test]
    fn no_args_produces_empty_vec() {
        assert_eq!(NoArgs.into_args(), Vec::<OsString>::new());
    }

    #[test]
    fn split_whitespace() {
        assert_eq!(
            "hello world foo".args().into_args(),
            os(&["hello", "world", "foo"])
        );
    }

    #[test]
    fn split_empty() {
        assert_eq!("".args().into_args(), Vec::<OsString>::new());
    }

    #[test]
    fn split_extra_whitespace() {
        assert_eq!("  a   b  c  ".args().into_args(), os(&["a", "b", "c"]));
    }

    #[test]
    fn vec_string_identity() {
        let v = vec!["a".to_string(), "b".to_string()];
        let result = v.clone().into_args();
        assert_eq!(result, os(&["a", "b"]));
    }

    #[test]
    fn array_str_n() {
        assert_eq!(["a", "b", "c"].into_args(), os(&["a", "b", "c"]));
    }

    #[test]
    fn array_str_empty() {
        let arr: [&str; 0] = [];
        assert_eq!(arr.into_args(), Vec::<OsString>::new());
    }

    #[test]
    fn vec_str() {
        assert_eq!(vec!["x", "y"].into_args(), os(&["x", "y"]));
    }

    #[test]
    fn array_with_string_refs() {
        let s = String::from("hello");
        assert_eq!(["static", s.as_str()].into_args(), os(&["static", "hello"]));
    }
}
