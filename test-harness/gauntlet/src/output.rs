use anyhow::{Context, Result};
use regex::Regex;
use std::{
    borrow::Cow,
    collections::{HashMap, VecDeque},
    fmt::Display,
    fs::File,
    io::{BufRead, BufReader},
    iter::chain,
    path::{Path, PathBuf},
    thread,
};

use util::{
    fmt::{quote_shell_arg, quote_shell_args, truncate, truncating_join},
    fs::ReadLines,
};

use crate::{Mount, MountImplementation, OverlayInspector, command::Exec};

#[must_use = "Command exit status must be verified with .ok(), .err(), or .exit()"]
#[derive(Clone, Debug)]
pub struct CommandStatusInspector<'a> {
    pub exit_code: Option<i32>,
    pub result: CommandResultInspector<'a>,
}

impl<'a> CommandStatusInspector<'a> {
    pub fn ok(self) -> CommandResultInspector<'a> {
        match self.exit_code {
            Some(0) => self.result,
            Some(exit_code) => panic!(
                "Expected command to succeed, but exit code was: {}\n{}",
                exit_code, self.result,
            ),
            None => panic!(
                "Expected command to succeed, but process was killed\n{}",
                self.result,
            ),
        }
    }

    pub fn err(self) -> CommandResultInspector<'a> {
        match self.exit_code {
            Some(0) => panic!(
                "Expected command to fail, but exit code was: 0\n{}",
                self.result,
            ),
            Some(_) => self.result,
            None => panic!(
                "Expected command to fail, but process was killed\n{}",
                self.result,
            ),
        }
    }

    pub fn exit(self, expected_exit_code: i32) -> CommandResultInspector<'a> {
        assert_ne!(0, expected_exit_code, "Expected exit code must be nonzero");

        match self.exit_code {
            Some(exit_code) if exit_code != expected_exit_code => panic!(
                "Expected command to exit with exit code {}, but exit code was: {}\n{}",
                expected_exit_code, exit_code, self.result,
            ),
            Some(_) => self.result,
            None => panic!(
                "Expected command to exit with exit code {}, but process was killed\n{}",
                expected_exit_code, self.result,
            ),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Truncation<'a> {
    /// No truncation. Read full lines.
    None,
    /// Hard cap at `max_chars` Unicode characters. Extra data is silently discarded.
    At(usize),
    /// Truncate to `max_chars` Unicode characters and append the provided ellipsis
    /// if the line was longer. The resulting string will have at most `max_chars`
    /// characters (including the ellipsis).
    Ellipsis(usize, Cow<'a, str>),
}

/// Categorized view of the output content, providing different representation
/// strategies based on the size and structure of the output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OutputContent<'a> {
    /// The output is completely empty.
    Empty,

    /// The output consists of exactly one line of text.
    SingleLine { line: Cow<'a, str> },

    /// The output fits within a single display page ([2..=PAGE_SIZE] lines).
    /// All lines are held in memory and displayed in full.
    SinglePage { lines: Vec<Cow<'a, str>> },

    /// The output is large and has been truncated for display purposes.
    ///
    /// This variant is used when the total number of lines exceeds `PAGE_SIZE`.
    /// It provides a "sandwich" view of the output—showing the beginning and end
    /// of the file while omitting the middle to keep test failures readable
    /// and prevent terminal overflow.
    MultiPage {
        /// The first `PAGE_SIZE / 2` lines of the output.
        /// Useful for identifying the start of an operation or initialization errors.
        head: Vec<Cow<'a, str>>,

        /// The last `PAGE_SIZE / 2` lines of the output.
        /// Essential for seeing the final state, exit messages, or the point of failure.
        tail: Vec<Cow<'a, str>>,

        /// The physical path to the full output file on disk.
        /// Allows the developer to inspect the complete, untruncated log if needed.
        path: PathBuf,

        /// The total number of lines in the original, untruncated output.
        total_line_count: usize,

        /// The number of lines that were omitted from the middle of the output.
        /// This is always `total_line_count - PAGE_SIZE`.
        omitted_line_count: usize,
    },

    /// An error occurred while attempting to read the output content.
    ReadError {
        path: PathBuf,
        message: String,
        source: Option<String>,
    },
}

impl<'a> OutputContent<'a> {
    /// High-performance file reader that respects the provided Truncation policy.
    /// Only reads necessaryOutputContent bytes from the kernel to fulfill the policy by
    /// surgical scanning of the internal BufReader buffer.
    fn from_path(
        path: &Path,
        page_size: usize,
        policy: &Truncation,
    ) -> Result<OutputContent<'static>> {
        let file = File::open(path)
            .with_context(|| format!("failed to open file '{:?}' for reading", path))?;
        let mut reader = BufReader::new(file);

        let head_size = page_size / 2;
        let tail_size = page_size - head_size;

        let mut head = Vec::with_capacity(head_size);
        let mut tail_buffer: VecDeque<Cow<'static, str>> = VecDeque::with_capacity(tail_size);
        let mut total_count = 0;
        let mut byte_buf = Vec::with_capacity(1024);

        let target_chars = match policy {
            Truncation::None => usize::MAX,
            Truncation::At(n) => *n,
            Truncation::Ellipsis(n, _) => *n + 1, // +1 to detect if truncation occurred
        };

        loop {
            byte_buf.clear();
            let mut char_count = 0;
            let mut line_is_truncated = false;
            let mut found_newline = false;

            // Step 1: Surgical read until target_chars, newline, or EOF
            loop {
                let available = reader
                    .fill_buf()
                    .with_context(|| format!("failed to read from '{:?}'", path))?;
                if available.is_empty() {
                    break;
                }

                let mut bytes_to_consume = 0;
                let mut limit_reached = false;

                for &b in available {
                    bytes_to_consume += 1;
                    if b == b'\n' {
                        found_newline = true;
                        break;
                    }
                    // UTF-8 lead byte check: 0xxxxxxx or 11xxxxxx
                    if (b & 0xC0) != 0x80 {
                        char_count += 1;
                        if char_count > target_chars {
                            line_is_truncated = true;
                            limit_reached = true;
                            // We don't consume the byte that put us over the limit yet,
                            // we'll need to discard it and the rest of the line.
                            bytes_to_consume -= 1;
                            break;
                        }
                    }
                }

                byte_buf.extend_from_slice(&available[..bytes_to_consume]);
                reader.consume(bytes_to_consume);

                if found_newline || limit_reached {
                    break;
                }
            }

            if byte_buf.is_empty() && !found_newline {
                break; // EOF
            }

            // Step 2: If truncated, discard the remainder of the line efficiently
            if line_is_truncated {
                loop {
                    let available = reader
                        .fill_buf()
                        .with_context(|| "failed to fill discard buffer")?;
                    if available.is_empty() {
                        break;
                    }
                    if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                        reader.consume(pos + 1);
                        break;
                    } else {
                        let len = available.len();
                        reader.consume(len);
                    }
                }
            }

            let raw_str = String::from_utf8_lossy(&byte_buf);
            let trimmed = raw_str.trim_end_matches(['\r', '\n']);

            let processed = match policy {
                Truncation::None => Cow::Owned(trimmed.to_string()),
                Truncation::At(max) => {
                    if trimmed.chars().count() > *max || line_is_truncated {
                        Cow::Owned(trimmed.chars().take(*max).collect())
                    } else {
                        Cow::Owned(trimmed.to_string())
                    }
                }
                Truncation::Ellipsis(max, dots) => {
                    if line_is_truncated || trimmed.chars().count() > *max {
                        Cow::Owned(truncate(trimmed, *max, dots))
                    } else {
                        Cow::Owned(trimmed.to_string())
                    }
                }
            };

            if total_count < head_size {
                head.push(processed);
            } else {
                if tail_buffer.len() == tail_size {
                    tail_buffer.pop_front();
                }
                tail_buffer.push_back(processed);
            }

            total_count += 1;
        }

        Ok(Self::from_parts(
            total_count,
            head,
            tail_buffer,
            path,
            page_size,
        ))
    }

    #[cfg(test)]
    fn from_text(text: &'a str, path: &Path, page_size: usize, policy: &Truncation<'a>) -> Self {
        let head_size = page_size / 2;
        let tail_size = page_size - head_size;

        let mut head = Vec::with_capacity(head_size);
        let mut tail_buffer: VecDeque<Cow<'a, str>> = VecDeque::with_capacity(tail_size);
        let mut total_count = 0;

        for raw_line in text.lines() {
            let trimmed = raw_line.trim_end_matches(['\r', '\n']);

            let processed = match policy {
                Truncation::None => Cow::Borrowed(trimmed),
                Truncation::At(max_chars) => {
                    if trimmed.chars().count() > *max_chars {
                        Cow::Owned(trimmed.chars().take(*max_chars).collect())
                    } else {
                        Cow::Borrowed(trimmed)
                    }
                }
                Truncation::Ellipsis(max_chars, dots) => {
                    if trimmed.chars().count() > *max_chars {
                        Cow::Owned(truncate(trimmed, *max_chars, dots))
                    } else {
                        Cow::Borrowed(trimmed)
                    }
                }
            };

            if total_count < head_size {
                head.push(processed);
            } else {
                if tail_buffer.len() == tail_size {
                    tail_buffer.pop_front();
                }
                tail_buffer.push_back(processed);
            }
            total_count += 1;
        }

        Self::from_parts(total_count, head, tail_buffer, path, page_size)
    }

    /// Shared logic to assemble OutputContent from collected head/tail parts.
    fn from_parts<'b>(
        total_count: usize,
        mut head: Vec<Cow<'b, str>>,
        tail_buffer: VecDeque<Cow<'b, str>>,
        path: &Path,
        page_size: usize,
    ) -> OutputContent<'b> {
        use OutputContent::*;

        if total_count == 0 {
            Empty
        } else if total_count == 1 {
            SingleLine {
                line: head.pop().expect("total_count 1 ensures head is not empty"),
            }
        } else if total_count <= page_size {
            head.extend(tail_buffer);
            SinglePage { lines: head }
        } else {
            MultiPage {
                head,
                tail: tail_buffer.into_iter().collect(),
                path: path.to_owned(),
                total_line_count: total_count,
                omitted_line_count: total_count - page_size,
            }
        }
    }

    fn format(&self, label: &str) -> String {
        match self {
            OutputContent::Empty => format!("{}: <empty>\n", label),
            OutputContent::SingleLine { line } => {
                format!("{}: <1 line>: {}\n", label, line)
            }
            OutputContent::SinglePage { lines } => {
                format!(
                    "{}: <{} lines>:\n{}",
                    label,
                    lines.len(),
                    lines
                        .iter()
                        .map(|line| format!("  > {}\n", line))
                        .collect::<String>()
                )
            }
            OutputContent::MultiPage {
                head,
                tail,
                path,
                total_line_count,
                omitted_line_count,
            } => {
                let head_str = head
                    .iter()
                    .map(|line| format!("  > {}\n", line))
                    .collect::<String>();

                let omitted = format!(
                    r#"----------------------------------------8<----------------------------------------
... {} lines omitted, see: {}
----------------------------------------8<----------------------------------------
"#,
                    omitted_line_count,
                    path.display(),
                );

                let tail_str = tail
                    .iter()
                    .map(|line| format!("  > {}\n", line))
                    .collect::<String>();

                format!(
                    "{}: <{} lines>:\n{}{}{}",
                    label, total_line_count, head_str, omitted, tail_str,
                )
            }
            OutputContent::ReadError {
                path,
                message,
                source,
            } => {
                let source_str = source
                    .as_ref()
                    .map(|s| format!("  source: {}\n", s))
                    .unwrap_or_default();
                format!(
                    "{}: <read error: {} (path: {})>\n{}",
                    label,
                    message,
                    path.display(),
                    source_str
                )
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct CommandResultInspector<'a> {
    pub mounts: Vec<Mount>,
    pub envs: HashMap<String, String>,
    pub bin: PathBuf,
    pub args: Vec<String>,
    pub exec: Exec<'a>,
    pub exit_code: Option<i32>,
    pub stdout: OutputInspector,
    pub stderr: OutputInspector,
}

impl Display for CommandResultInspector<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SUB CMD: {}\nCMD:\n  $ {}\n{}{}{}",
            self.format_run_sub_cmd(),
            truncate(self.format_command_line(), Self::MAX_CMD_LENGTH, "..."),
            self.stdout,
            self.stderr,
            self.log_inspector(),
        )
    }
}

impl<'a> CommandResultInspector<'a> {
    const MAX_SUB_CMD_LENGTH: usize = 100;
    const MAX_SUB_ARG_LENGTH: usize = 50;
    const MAX_CMD_LENGTH: usize = 1000;

    fn log_inspector(&self) -> OutputInspector {
        let log_path = self
            .envs
            .get("MIRAGE_LOG_FILE")
            .map(PathBuf::from)
            .expect("MIRAGE_LOG_FILE should be present in envs");
        OutputInspector::new("LOG", log_path)
    }

    fn bin_filename(&self) -> String {
        self.bin
            .file_name()
            .expect("Command should have a filename")
            .to_string_lossy()
            .to_string()
    }

    fn format_run_sub_cmd(&self) -> String {
        let formatted_run = truncating_join(
            chain(
                Some(self.exec.cmd.clone()),
                self.exec
                    .args
                    .iter()
                    .map(|arg| truncate(arg, Self::MAX_SUB_ARG_LENGTH, "..."))
                    .map(quote_shell_arg),
            ),
            " ",
            Self::MAX_SUB_CMD_LENGTH,
            "...",
        );

        let formatted_exit_code = self.exit_code.map_or_else(
            || "<none/killed>".to_string(),
            |exit_code| exit_code.to_string(),
        );

        format!("{} # -> exit: {}", formatted_run, formatted_exit_code)
    }

    fn format_command_line(&self) -> String {
        let formatted_envs = self
            .envs
            .iter()
            .map(|(k, v)| format!("{}={}", k, quote_shell_arg(v)))
            .collect::<Vec<_>>()
            .join(" ");

        format!(
            "{} {} {}",
            formatted_envs,
            self.bin_filename(),
            quote_shell_args(&self.args)
        )
    }

    pub fn stdout<F>(self, block: F) -> Self
    where
        F: for<'b> FnOnce(OutputCheck<'b>) -> OutputCheck<'b>,
    {
        let check = OutputCheck {
            output: &self.stdout,
            failure: None,
        };

        let result = block(check);

        if let Some(failure) = result.failure {
            panic!("{}\n{}", failure, self);
        }

        self
    }

    pub fn stderr<F>(self, block: F) -> Self
    where
        F: for<'b> FnOnce(OutputCheck<'b>) -> OutputCheck<'b>,
    {
        let check = OutputCheck {
            output: &self.stderr,
            failure: None,
        };

        let result = block(check);

        if let Some(failure) = result.failure {
            panic!("{}\n{}", failure, self);
        }

        self
    }

    pub fn log<F>(self, block: F) -> Self
    where
        F: for<'b> FnOnce(OutputCheck<'b>) -> OutputCheck<'b>,
    {
        let inspector = self.log_inspector();
        let check = OutputCheck {
            output: &inspector,
            failure: None,
        };

        let result = block(check);

        if let Some(failure) = result.failure {
            panic!("{}\n{}", failure, self);
        }

        self
    }

    pub fn overlay<F>(self, mount_point: &str, block: F) -> Self
    where
        F: FnOnce(OverlayInspector) -> Result<()>,
    {
        let mount_point_path = Path::new(mount_point);

        let mounts = self.mounts();
        let mount = mounts
            .iter()
            .find(|m| m.mount_point == mount_point_path)
            .unwrap_or_else(|| {
                panic!(
                    "Expected mount at {:?}, but none was found\n{}",
                    mount_point, self
                )
            });

        let inspector = match &mount.implementation {
            MountImplementation::Overlay { layers } => OverlayInspector::new(layers.clone()),
            invalid => panic!(
                "Expected mount at {:?} to be an overlay mount, but was: {:?}\n{}",
                mount_point, invalid, self
            ),
        };

        if let Err(e) = block(inspector) {
            panic!(
                "Failure checking overlay at {:?}: {:?}\n{}",
                mount_point, e, self
            );
        }

        self
    }

    fn mounts(&'a self) -> Vec<Mount> {
        chain(self.mounts.clone(), self.exec.mounts.clone()).collect::<Vec<_>>()
    }

    pub fn print_timings(&self) -> &Self {
        for line in self.log_inspector().read_lines_ok() {
            if let Some(pos) = line.find("[bench] ") {
                eprintln!(
                    "  [{}] {}",
                    thread::current().name().unwrap(),
                    &line[pos + 8..]
                );
            }
        }

        self
    }

    pub fn contains(self, substring: &str) -> Self {
        if !(self.stdout.contains(substring) || self.stderr.contains(substring)) {
            panic!(
                "Expected output to contain {:?}, but neither stdout nor stderr contained it\n{}",
                substring, self,
            );
        }

        self
    }

    pub fn contains_all(self, substrings: &[&str]) -> Self {
        let missing = substrings
            .iter()
            .filter(|&&value| !(self.stdout.contains(value) || self.stderr.contains(value)))
            .collect::<Vec<_>>();

        if !missing.is_empty() {
            panic!(
                "Expected output to contain all of {:?}, but neither stdout nor stderr contained {:?}\n{}",
                substrings, missing, self,
            );
        }

        self
    }

    pub fn contains_any(self, substrings: &[&str]) -> Self {
        let found = substrings
            .iter()
            .filter(|&&value| self.stdout.contains(value) || self.stderr.contains(value))
            .collect::<Vec<_>>();

        if found.is_empty() {
            panic!(
                "Expected output to contain at least one of {:?}, but neither stdout nor stderr contained any of them\n{}",
                substrings, self,
            );
        }

        self
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutputInspector {
    pub label: String,
    pub path: PathBuf,
}

impl Display for OutputInspector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.content().format(&self.label))
    }
}

impl OutputInspector {
    pub const PAGE_SIZE: usize = 30;
    pub const MAX_LINE_LENGTH: usize = 1024;

    pub fn new(label: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        Self {
            label: label.into(),
            path: path.into(),
        }
    }

    pub fn read_lines_ok(&self) -> impl Iterator<Item = String> {
        self.path.as_path().read_lines_ok()
    }

    pub fn line(&self) -> String {
        match self.content() {
            OutputContent::SingleLine { line } => line.to_string(),
            _ => panic!(
                "Expected {} to be a single line, but was:\n{}",
                self.label, self
            ),
        }
    }

    /// Provides a categorized view of the output content.
    /// Lazy: only reads head/tail of the file if it's large.
    pub fn content(&self) -> OutputContent<'static> {
        match OutputContent::from_path(
            &self.path,
            Self::PAGE_SIZE,
            &Truncation::Ellipsis(Self::MAX_LINE_LENGTH, Cow::Borrowed("...")),
        ) {
            Ok(content) => content,
            Err(e) => OutputContent::ReadError {
                path: self.path.clone(),
                message: e.to_string(),
                source: e.source().map(|s| s.to_string()),
            },
        }
    }

    pub fn captures(&self, regex: &str) -> Vec<Vec<String>> {
        let regex = Regex::new(regex).unwrap_or_else(|_| panic!("Invalid regex: {:?}", regex));

        let mut result = Vec::new();
        for line in self.read_lines_ok() {
            for non_overlapping_match in regex.captures_iter(&line) {
                let mut captured_groups = Vec::new();
                for match_capture in non_overlapping_match.iter().skip(1).flatten() {
                    captured_groups.push(match_capture.as_str().to_string());
                }
                result.push(captured_groups);
            }
        }
        result
    }

    pub fn single_match_captures(&self, regex: &str) -> Vec<String> {
        self.captures(regex)
            .into_iter()
            .enumerate()
            .map(|(i, captures)| {
                assert!(
                captures.len() == 1,
                "Expected a single capture for {:?} in match #{} of {}, but was: {} captures: {:?}\n{}",
                regex,
                i,
                self.label,
                captures.len(),
                captures,
                self,
            );

                captures.into_iter().next().unwrap()
            })
            .collect()
    }

    pub fn single_match_single_capture(&self, regex: &str) -> String {
        let capture_matches = self.single_match_captures(regex);

        assert!(
            capture_matches.len() == 1,
            "Expected a single match for {:?} in {}, but was: {} matches: {:?}\n{}",
            regex,
            self.label,
            capture_matches.len(),
            capture_matches,
            self,
        );

        capture_matches.into_iter().next().unwrap()
    }

    pub fn with_label(&self, label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            path: self.path.to_owned(),
        }
    }

    pub fn contains(&self, substring: &str) -> bool {
        self.read_lines_ok().any(|line| line.contains(substring))
    }
}

pub struct OutputCheck<'a> {
    pub output: &'a OutputInspector,
    pub failure: Option<String>,
}

impl<'a> OutputCheck<'a> {
    pub fn validate<F>(mut self, description: &str, check: F) -> Self
    where
        F: Fn(String) -> bool,
    {
        if self.failure.is_none() && !self.output.read_lines_ok().all(check) {
            self.failure = Some(format!(
                "Validation of {} failed: {}",
                self.output.label, description,
            ));
        }

        self
    }

    pub fn line(mut self, expected_line: &str) -> Self {
        if self.failure.is_some() {
            return self;
        }

        let actual_line = self.output.line();

        if actual_line != expected_line {
            self.failure = Some(format!(
                "Expected {} to be a single line of exactly: {:?}",
                self.output.label, expected_line
            ));
        }

        self
    }

    pub fn lines(mut self, expected_lines: &[&str]) -> Self {
        if self.failure.is_some() {
            return self;
        }

        let expected_lines: Vec<String> = expected_lines.iter().map(|l| l.to_string()).collect();

        let actual_lines: Vec<String> = self.output.read_lines_ok().collect();

        if actual_lines != expected_lines {
            self.failure = Some(format!(
                "Expected {} to have lines: {:?}",
                self.output.label, expected_lines
            ));
        }

        self
    }

    pub fn matches(mut self, pattern: &str) -> Self {
        if self.failure.is_some() {
            return self;
        }

        let rex =
            Regex::new(pattern).unwrap_or_else(|_| panic!("Invalid regex pattern: {:?}", pattern));

        if !self.output.read_lines_ok().any(|l| rex.is_match(&l)) {
            self.failure = Some(format!(
                "Expected {} to match regex {:?}",
                self.output.label, pattern,
            ));
        }

        self
    }

    pub fn contains(mut self, substring: &str) -> Self {
        if self.failure.is_some() {
            return self;
        }

        if !self.output.contains(substring) {
            self.failure = Some(format!(
                "Expected {} to contain {:?}",
                self.output.label, substring
            ));
        }

        self
    }

    pub fn contains_all(mut self, substrings: &[&str]) -> Self {
        if self.failure.is_some() {
            return self;
        }

        let missing = substrings
            .iter()
            .filter(|&value| !self.output.contains(value))
            .collect::<Vec<_>>();

        if !missing.is_empty() {
            self.failure = Some(format!(
                "Expected {} to contain all of {:?}, but it did not contain {:?}",
                self.output.label, substrings, missing,
            ));
        }

        self
    }

    pub fn contains_any(mut self, substrings: &[&str]) -> Self {
        if self.failure.is_some() {
            return self;
        }

        let found_count = substrings
            .iter()
            .filter(|&value| self.output.contains(value))
            .count();

        if found_count == 0 {
            self.failure = Some(format!(
                "Expected {} to contain at least one of {:?}, but it contained none of them",
                self.output.label, substrings,
            ));
        }

        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_output_content_empty() {
        let file = NamedTempFile::new().unwrap();
        let path = file.path();
        let text = std::fs::read_to_string(path).unwrap();
        let content =
            OutputContent::from_text(&text, path, OutputInspector::PAGE_SIZE, &Truncation::None);
        assert_eq!(content, OutputContent::Empty);
    }

    #[test]
    fn test_output_content_single_line() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "line1").unwrap();
        let path = file.path();
        let text = std::fs::read_to_string(path).unwrap();
        let content =
            OutputContent::from_text(&text, path, OutputInspector::PAGE_SIZE, &Truncation::None);
        assert_eq!(
            content,
            OutputContent::SingleLine {
                line: Cow::Borrowed("line1")
            }
        );
    }

    #[test]
    fn test_output_content_single_page_boundary() {
        let mut file = NamedTempFile::new().unwrap();
        let lines: Vec<String> = (1..=OutputInspector::PAGE_SIZE)
            .map(|i| format!("line{}", i))
            .collect();
        for line in &lines {
            writeln!(file, "{}", line).unwrap();
        }

        let path = file.path();
        let text = std::fs::read_to_string(path).unwrap();
        let content =
            OutputContent::from_text(&text, path, OutputInspector::PAGE_SIZE, &Truncation::None);
        if let OutputContent::SinglePage {
            lines: actual_lines,
        } = content
        {
            let expected_lines: Vec<Cow<'_, str>> =
                lines.iter().map(|s| Cow::Borrowed(s.as_str())).collect();
            assert_eq!(actual_lines, expected_lines);
        } else {
            panic!("Expected SinglePage, got {:?}", content);
        }
    }

    #[test]
    fn test_output_content_multi_page_truncation() {
        let mut file = NamedTempFile::new().unwrap();
        let total_lines = OutputInspector::PAGE_SIZE + 2;
        let lines: Vec<String> = (1..=total_lines).map(|i| format!("line{}", i)).collect();
        for line in &lines {
            writeln!(file, "{}", line).unwrap();
        }

        let path = file.path();
        let text = std::fs::read_to_string(path).unwrap();
        let content =
            OutputContent::from_text(&text, path, OutputInspector::PAGE_SIZE, &Truncation::None);
        if let OutputContent::MultiPage {
            head,
            tail,
            total_line_count,
            omitted_line_count,
            ..
        } = content
        {
            assert_eq!(total_line_count, total_lines);
            assert_eq!(omitted_line_count, 2);
            assert_eq!(head.len(), OutputInspector::PAGE_SIZE / 2);
            assert_eq!(tail.len(), OutputInspector::PAGE_SIZE / 2);
            assert_eq!(head[0], "line1");
            assert_eq!(tail[tail.len() - 1], format!("line{}", total_lines));
        } else {
            panic!("Expected MultiPage, got {:?}", content);
        }
    }

    #[test]
    fn test_output_content_custom_page_size() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "line1").unwrap();
        writeln!(file, "line2").unwrap();
        writeln!(file, "line3").unwrap();

        let path = file.path();
        let text = std::fs::read_to_string(path).unwrap();
        // custom page size of 2
        let content = OutputContent::from_text(&text, path, 2, &Truncation::None);
        if let OutputContent::MultiPage {
            head,
            tail,
            total_line_count,
            omitted_line_count,
            ..
        } = content
        {
            assert_eq!(total_line_count, 3);
            assert_eq!(omitted_line_count, 1);
            assert_eq!(head, vec![Cow::Borrowed("line1")]);
            assert_eq!(tail, vec![Cow::Borrowed("line3")]);
        } else {
            panic!("Expected MultiPage, got {:?}", content);
        }
    }

    #[test]
    fn test_output_content_max_line_length() {
        let mut file = NamedTempFile::new().unwrap();
        let long_line = "this is a very long line that should be truncated";
        writeln!(file, "{}", long_line).unwrap();

        let path = file.path();
        let text = std::fs::read_to_string(path).unwrap();
        // truncate to 10 chars
        let content = OutputContent::from_text(
            &text,
            path,
            10,
            &Truncation::Ellipsis(10, Cow::Borrowed("...")),
        );
        if let OutputContent::SingleLine { line } = content {
            // "this is a " is 10 chars. truncate(s, 10, "...") should produce "this is..."
            assert_eq!(line, "this is...");
            assert!(line.chars().count() <= 10);
        } else {
            panic!("Expected SingleLine, got {:?}", content);
        }
    }

    #[test]
    fn test_output_content_unicode_safety() {
        let mut file = NamedTempFile::new().unwrap();
        // 🦀 is 4 bytes. 3 crabs = 12 bytes.
        let crab_line = "🦀🦀🦀🦀🦀";
        writeln!(file, "{}", crab_line).unwrap();

        let path = file.path();
        // Truncate to 10 characters with ellipsis "..".
        // 10 - 2 = 8 chars for content.
        // Final string: "🦀🦀🦀🦀🦀🦀🦀🦀.." (Wait, 🦀🦀🦀🦀🦀 is 5 chars).
        // Let's use 3 chars limit with ".." ellipsis -> 1 char + ".."
        let content =
            OutputContent::from_path(path, 10, &Truncation::Ellipsis(3, Cow::Borrowed("..")))
                .unwrap();

        if let OutputContent::SingleLine { line } = content {
            assert_eq!(line, "🦀..");
            assert_eq!(line.chars().count(), 3);
        } else {
            panic!("Expected SingleLine, got {:?}", content);
        }
    }

    #[test]
    fn test_output_content_crlf_safety() {
        let mut file = NamedTempFile::new().unwrap();
        // Write Windows-style line endings manually
        file.write_all(b"line1\r\nline2\r\n").unwrap();

        let path = file.path();
        let content = OutputContent::from_path(path, 10, &Truncation::None).unwrap();

        if let OutputContent::SinglePage { lines } = content {
            assert_eq!(lines, vec![Cow::Borrowed("line1"), Cow::Borrowed("line2")]);
        } else {
            panic!("Expected SinglePage, got {:?}", content);
        }
    }

    #[test]
    fn test_output_content_format() {
        let path = Path::new("/tmp/test.log");

        // Empty
        let empty = OutputContent::Empty;
        assert_eq!(empty.format("STDOUT"), "STDOUT: <empty>\n");

        // SingleLine
        let single = OutputContent::SingleLine {
            line: Cow::Borrowed("hello"),
        };
        assert_eq!(single.format("STDOUT"), "STDOUT: <1 line>: hello\n");

        // SinglePage
        let page = OutputContent::SinglePage {
            lines: vec![Cow::Borrowed("l1"), Cow::Borrowed("l2")],
        };
        assert_eq!(
            page.format("STDOUT"),
            "STDOUT: <2 lines>:\n  > l1\n  > l2\n"
        );

        // MultiPage
        let multi = OutputContent::MultiPage {
            head: vec![Cow::Borrowed("h1")],
            tail: vec![Cow::Borrowed("t1")],
            path: path.to_owned(),
            total_line_count: 10,
            omitted_line_count: 8,
        };
        let formatted = multi.format("STDOUT");
        assert!(formatted.contains("STDOUT: <10 lines>:"));
        assert!(formatted.contains("  > h1\n"));
        assert!(formatted.contains("... 8 lines omitted, see: /tmp/test.log"));
        assert!(formatted.contains("  > t1\n"));

        // ReadError
        let err = OutputContent::ReadError {
            path: path.to_owned(),
            message: "access denied".to_string(),
            source: Some("permission denied".to_string()),
        };
        let formatted = err.format("STDOUT");
        assert!(formatted.contains("STDOUT: <read error: access denied"));
        assert!(formatted.contains("(path: /tmp/test.log)"));
        assert!(formatted.contains("source: permission denied"));
    }

    #[test]
    fn test_output_inspector_basic() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "hello world").unwrap();

        let inspector = OutputInspector::new("test-label", file.path());
        assert_eq!(inspector.line(), "hello world");
    }

    #[test]
    fn test_output_inspector_missing_file() {
        let path = Path::new("/tmp/definitely_not_a_real_file_12345");
        let inspector = OutputInspector::new("test", path);
        let content = inspector.content();
        assert_eq!(
            content,
            OutputContent::ReadError {
                path: path.to_path_buf(),
                message:
                    "failed to open file '\"/tmp/definitely_not_a_real_file_12345\"' for reading"
                        .to_string(),
                source: Some("No such file or directory (os error 2)".to_string())
            }
        );
    }

    #[test]
    fn test_output_inspector_missing_file_content_no_panic() {
        let path = Path::new("/tmp/definitely_not_a_real_file_12345");
        let inspector = OutputInspector::new("test", path);
        let content = inspector.content();
        match content {
            OutputContent::ReadError { path: ref p, .. } => assert_eq!(p, path),
            _ => panic!("Expected ReadError, got {:?}", content),
        }
        assert!(content.format("STDOUT").contains("failed to open file"));
        assert!(
            content
                .format("STDOUT")
                .contains("/tmp/definitely_not_a_real_file_12345")
        );
    }

    #[test]
    fn test_output_inspector_lines() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "line1").unwrap();
        writeln!(file, "line2").unwrap();

        let inspector = OutputInspector::new("test", file.path());
        assert_eq!(
            inspector.read_lines_ok().collect::<Vec<_>>(),
            vec!["line1", "line2"]
        );
    }

    #[test]
    fn test_output_inspector_regex_captures() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "ID: 123, Name: Alice").unwrap();
        writeln!(file, "ID: 456, Name: Bob").unwrap();

        let inspector = OutputInspector::new("test", file.path());
        let captures = inspector.captures(r"ID: (\d+), Name: (\w+)");

        assert_eq!(captures.len(), 2);
        assert_eq!(captures[0], vec!["123", "Alice"]);
        assert_eq!(captures[1], vec!["456", "Bob"]);
    }

    #[test]
    fn test_output_inspector_single_match_captures() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "Version: 1.2.3").unwrap();

        let inspector = OutputInspector::new("test", file.path());
        let captures = inspector.single_match_captures(r"Version: ([\d.]+)");
        assert_eq!(captures, vec!["1.2.3"]);
    }

    #[test]
    #[should_panic(expected = "Expected a single capture")]
    fn test_output_inspector_single_match_captures_panic_on_no_capture_group() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "Version: 1.2.3").unwrap();

        let inspector = OutputInspector::new("test", file.path());
        // No capture groups in regex
        let _ = inspector.single_match_captures(r"Version: [\d.]+");
    }

    #[test]
    fn test_output_inspector_single_match_single_capture() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "Result: SUCCESS").unwrap();

        let inspector = OutputInspector::new("test", file.path());
        assert_eq!(
            inspector.single_match_single_capture(r"Result: (\w+)"),
            "SUCCESS"
        );
    }

    #[test]
    fn test_output_inspector_format_truncation() {
        let mut file = NamedTempFile::new().unwrap();
        let long_line = "a".repeat(2000);
        writeln!(file, "{}", long_line).unwrap();

        let inspector = OutputInspector::new("test", file.path());
        let formatted = format!("{}", inspector);
        assert!(formatted.contains("..."));
        assert!(formatted.len() < 1200); // Should be truncated around 1024 + label overhead
    }

    #[test]
    fn test_output_content_evil_unicode() {
        let mut file = NamedTempFile::new().unwrap();
        // ZWJ sequence: Family emoji 👨‍👩‍👧‍👦 (11 code points, 25 bytes)
        let family = "👨‍👩‍👧‍👦";
        // 4 families = 28 chars, 100 bytes.
        writeln!(file, "{}{}{}{}", family, family, family, family).unwrap();

        let path = file.path();

        // Truncate to 10 chars.
        // A ZWJ sequence is multiple chars in Rust (`chars().count()`).
        // 👨 (1) + ZWJ (1) + 👩 (1) + ZWJ (1) + 👧 (1) + ZWJ (1) + 👦 (1) = 7 chars per family.
        let content =
            OutputContent::from_path(path, 10, &Truncation::Ellipsis(10, Cow::Borrowed("...")))
                .unwrap();

        if let OutputContent::SingleLine { line } = content {
            // It will truncate at 7 chars (1 family) + 3 chars of ellipsis.
            assert_eq!(line, format!("{}...", family));

            // Let's also test At(10)
            let content_at = OutputContent::from_path(path, 10, &Truncation::At(10)).unwrap();
            if let OutputContent::SingleLine { line: line_at } = content_at {
                assert_eq!(line_at.chars().count(), 10);
            } else {
                panic!("Expected SingleLine");
            }
        } else {
            panic!("Expected SingleLine, got {:?}", content);
        }

        // Edge case: byte cut falls mid-character
        let mut file2 = NamedTempFile::new().unwrap();
        let crab = "🦀"; // 4 bytes, 1 char
        writeln!(file2, "{}{}{}", crab, crab, crab).unwrap();

        // Max chars = 2, read limit = (2+1)*4 = 12 bytes. That's exactly 3 crabs.
        // It'll truncate to 2 chars: 1 char + "."
        let content2 = OutputContent::from_path(
            file2.path(),
            10,
            &Truncation::Ellipsis(2, Cow::Borrowed(".")),
        )
        .unwrap();

        if let OutputContent::SingleLine { line } = content2 {
            assert_eq!(line, "🦀.");
        } else {
            panic!("Expected SingleLine");
        }
    }
}
