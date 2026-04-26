pub struct NoArgs;

pub trait IntoArgs {
    fn into_args(self) -> Vec<String>;
}

impl IntoArgs for NoArgs {
    fn into_args(self) -> Vec<String> {
        Vec::new()
    }
}

impl IntoArgs for &str {
    fn into_args(self) -> Vec<String> {
        self.split_whitespace().map(String::from).collect()
    }
}

impl IntoArgs for String {
    fn into_args(self) -> Vec<String> {
        self.split_whitespace().map(String::from).collect()
    }
}

impl<const N: usize, S: AsRef<str>> IntoArgs for [S; N] {
    fn into_args(self) -> Vec<String> {
        self.iter().map(|s| s.as_ref().to_string()).collect()
    }
}

impl<S: AsRef<str>> IntoArgs for Vec<S> {
    fn into_args(self) -> Vec<String> {
        self.iter().map(|s| s.as_ref().to_string()).collect()
    }
}
