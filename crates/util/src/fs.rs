use std::{
    fs::File,
    io::{self, BufRead, BufReader},
    path::{Path, PathBuf},
};

#[derive(thiserror::Error, Debug)]
pub enum FsError {
    #[error("failed to open file '{path}'")]
    OpenFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to read from file '{path}'")]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

pub struct LineIterator {
    inner: io::Lines<BufReader<File>>,
    path: PathBuf,
}

impl std::fmt::Debug for LineIterator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LineIterator")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl LineIterator {
    /// Converts this iterator into one that yields pure Strings, panicking with
    /// a descriptive FsError if any line fails to read.
    pub fn expect_lines(self) -> impl Iterator<Item = String> {
        self.map(|res| match res {
            Ok(line) => line,
            Err(e) => panic!("{}", e),
        })
    }

    /// Converts this iterator into one that yields pure Strings, silently
    /// skipping any lines that fail to read.
    pub fn ignore_errors(self) -> impl Iterator<Item = String> {
        self.filter_map(Result::ok)
    }
}

impl Iterator for LineIterator {
    type Item = Result<String, FsError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|res| {
            res.map_err(|source| FsError::Read {
                path: self.path.clone(),
                source,
            })
        })
    }
}

pub trait ReadLines {
    /// Opens the file and returns a lazy iterator over its lines.
    /// Fails immediately if the file cannot be opened.
    fn read_lines(&self) -> Result<LineIterator, FsError>;

    /// Convenience method that opens the file and returns an iterator of
    /// Strings. Panics if the file cannot be opened or if any line fails to
    /// read.
    ///
    /// Ideal for test code or scenarios where I/O failure is considered fatal.
    fn read_lines_ok(&self) -> impl Iterator<Item = String> {
        self.read_lines()
            .unwrap_or_else(|e| panic!("{}", e))
            .expect_lines()
    }
}

impl ReadLines for Path {
    fn read_lines(&self) -> Result<LineIterator, FsError> {
        let file = File::open(self).map_err(|source| FsError::OpenFile {
            path: self.to_path_buf(),
            source,
        })?;

        Ok(LineIterator {
            inner: BufReader::new(file).lines(),
            path: self.to_path_buf(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_read_lines_basic() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "line1").unwrap();
        writeln!(file, "line2").unwrap();
        writeln!(file, "line3").unwrap();

        let path = file.path();

        // Using the "Safe" API
        let lines: Vec<String> = path
            .read_lines()
            .expect("should open")
            .collect::<Result<Vec<_>, _>>()
            .expect("should read all");

        assert_eq!(lines, vec!["line1", "line2", "line3"]);
    }

    #[test]
    fn test_read_lines_ok_convenience() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "line1").unwrap();
        writeln!(file, "line2").unwrap();

        let path = file.path();

        // Using the "Convenient" API
        let lines: Vec<String> = path.read_lines_ok().collect();

        assert_eq!(lines, vec!["line1", "line2"]);
    }

    #[test]
    fn test_read_lines_no_trailing_newline() {
        let mut file = NamedTempFile::new().unwrap();
        write!(file, "line1\nline2").unwrap();

        let path = file.path();
        let lines: Vec<String> = path.read_lines_ok().collect();

        assert_eq!(lines, vec!["line1", "line2"]);
    }

    #[test]
    fn test_read_lines_crlf() {
        let mut file = NamedTempFile::new().unwrap();
        write!(file, "line1\r\nline2\r\n").unwrap();

        let path = file.path();
        let lines: Vec<String> = path.read_lines_ok().collect();

        assert_eq!(lines, vec!["line1", "line2"]);
    }

    #[test]
    fn test_read_lines_with_blank_lines() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "line1").unwrap();
        writeln!(file).unwrap();
        writeln!(file, "line3").unwrap();

        let path = file.path();
        let lines: Vec<String> = path.read_lines_ok().collect();

        assert_eq!(lines, vec!["line1", "", "line3"]);
    }

    #[test]
    fn test_read_lines_non_existent() {
        let path = Path::new("/non/existent/file/path/that/should/not/exist");
        let result = path.read_lines();

        match result {
            Err(FsError::OpenFile { path: p, .. }) => {
                assert_eq!(p, path);
            }
            _ => panic!("Expected OpenFile error, got {:?}", result),
        }
    }

    #[test]
    #[should_panic(expected = "failed to open file")]
    fn test_read_lines_ok_panics_on_open() {
        let path = Path::new("/non/existent/file/path/that/should/not/exist");
        let _ = path.read_lines_ok().collect::<Vec<_>>();
    }
}
