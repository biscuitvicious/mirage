use std::{
    borrow::Cow,
    collections::{HashMap, VecDeque},
    ffi::{OsStr, OsString},
    fmt::Display,
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, Cursor, Write},
    iter::chain,
    path::{Path, PathBuf},
    str, thread,
};

use anyhow::{Context, Result};
use flate2::read::GzDecoder;
use regex::Regex;

pub use util::io::{CaptureData, CaptureState, CaptureStats};
use util::{
    fmt::{
        quote_shell_arg_lossy, quote_shell_args_lossy,
        trunc::{Truncate, TruncateSubject},
        unicode::Rune,
    },
    fs::ReadLines,
};

use mirage::Mount;

use crate::{CommandStatus, OverlayInspector};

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
    /// It provides a "sandwich" view of the output—showing the beginning and
    /// end of the file while omitting the middle to keep test failures
    /// readable and prevent terminal overflow.
    MultiPage {
        /// The first `PAGE_SIZE / 2` lines of the output.
        /// Useful for identifying the start of an operation or initialization
        /// errors.
        head: Vec<Cow<'a, str>>,

        /// The last `PAGE_SIZE / 2` lines of the output.
        /// Essential for seeing the final state, exit messages, or the point of
        /// failure.
        tail: Vec<Cow<'a, str>>,

        /// The physical path to the full output file on disk.
        /// Allows the developer to inspect the complete, untruncated log if
        /// needed.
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

/// Accumulates lines into a head/tail buffer for page-based display.
///
/// The first `page_size / 2` lines go into `head`, subsequent lines go into
/// `tail` (a sliding window of `page_size / 2` lines). This allows displaying
/// the beginning and end of large outputs without loading everything into
/// memory.
struct LineCollector<'a> {
    head: Vec<Cow<'a, str>>,
    tail: VecDeque<Cow<'a, str>>,
    count: usize,
    head_size: usize,
    tail_size: usize,
    page_size: usize,
}

impl<'a> LineCollector<'a> {
    fn new(page_size: usize) -> Self {
        let head_size = page_size / 2;
        let tail_size = page_size - head_size;
        Self {
            head: Vec::with_capacity(head_size),
            tail: VecDeque::with_capacity(tail_size),
            count: 0,
            head_size,
            tail_size,
            page_size,
        }
    }

    fn push(&mut self, line: Cow<'a, str>) {
        if self.count < self.head_size {
            self.head.push(line);
        } else {
            if self.tail.len() == self.tail_size {
                self.tail.pop_front();
            }
            self.tail.push_back(line);
        }
        self.count += 1;
    }

    fn build(self, path: &Path) -> OutputContent<'a> {
        use OutputContent::*;

        if self.count == 0 {
            Empty
        } else if self.count == 1 {
            SingleLine {
                line: self
                    .head
                    .into_iter()
                    .next()
                    .expect("count 1 ensures head is non-empty"),
            }
        } else if self.count <= self.page_size {
            let mut lines = self.head;
            lines.extend(self.tail);
            SinglePage { lines }
        } else {
            MultiPage {
                head: self.head,
                tail: self.tail.into_iter().collect(),
                path: path.to_owned(),
                total_line_count: self.count,
                omitted_line_count: self.count - self.page_size,
            }
        }
    }
}

impl<'a> OutputContent<'a> {
    pub fn is_empty(&self) -> bool {
        matches!(self, OutputContent::Empty)
    }

    /// Reads a file line-by-line, applying the truncation policy to each line,
    /// and assembles the result into a page-based display view.
    fn from_path(
        path: impl AsRef<Path>,
        page_size: usize,
        policy: &Truncate<Rune>,
    ) -> Result<OutputContent<'static>> {
        let path = path.as_ref();

        let is_gz = path.extension() == Some(OsStr::new("gz"));
        let file = File::open(path)
            .with_context(|| format!("failed to open file '{}' for reading", path.display()))?;

        if is_gz {
            let decoder = GzDecoder::new(file);
            Self::from_reader(BufReader::new(decoder), path, page_size, policy)
        } else {
            Self::from_reader(BufReader::new(file), path, page_size, policy)
        }
    }

    fn from_reader<R: BufRead>(
        mut reader: R,
        path: &Path,
        page_size: usize,
        policy: &Truncate<Rune>,
    ) -> Result<OutputContent<'static>> {
        let mut collector = LineCollector::new(page_size);

        let mut line_buf = String::new();
        loop {
            line_buf.clear();
            match reader.read_line(&mut line_buf) {
                Ok(0) => break,
                Ok(_) => {
                    if line_buf.ends_with('\n') {
                        line_buf.pop();
                    }
                    if line_buf.ends_with('\r') {
                        line_buf.pop();
                    }
                    policy.curtail_mut(&mut line_buf);
                    collector.push(Cow::Owned(line_buf.clone()));
                }
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("failed to read from '{}'", path.display()));
                }
            }
        }

        Ok(collector.build(path))
    }

    fn from_text(
        text: &'a str,
        path: impl AsRef<Path>,
        page_size: usize,
        truncate: &Truncate<Rune>,
    ) -> Self {
        let path = path.as_ref();

        let mut collector = LineCollector::new(page_size);

        for line in text.lines() {
            // `line` borrows from `text` which lives for `'a`, so the Cow
            // can stay borrowed when the policy doesn't truncate.
            collector.push(line.enforce(truncate));
        }

        collector.build(path.as_ref())
    }

    fn format(&self, label: &str, base_dir: Option<&crate::BaseDir>) -> String {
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

                let rel_path = base_dir
                    .map(|bd| bd.relativize(path))
                    .unwrap_or_else(|| path.clone());

                let omitted = format!(
                    r#"----------------------------------------8<----------------------------------------
... {} lines omitted, see: {}
----------------------------------------8<----------------------------------------
"#,
                    omitted_line_count,
                    rel_path.display(),
                );

                let tail_str = tail
                    .iter()
                    .map(|line| format!("  > {}\n", line))
                    .collect::<String>();

                format!(
                    "{}: <{}/{} lines shown> (see: {}):\n{}{}{}",
                    label,
                    head.len() + tail.len(),
                    total_line_count,
                    rel_path.display(),
                    head_str,
                    omitted,
                    tail_str,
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
pub struct Invocation {
    pub bin: PathBuf,
    pub args: Vec<OsString>,
    pub backend: crate::command::Execution,
}

#[derive(Clone, Debug)]
pub struct Capture {
    pub stdout: OutputInspector,
    pub stderr: OutputInspector,
    pub log: OutputInspector,
}

impl Capture {
    pub fn flush_to_disk(&self) -> std::io::Result<()> {
        self.stdout.flush_to_disk()?;
        self.stderr.flush_to_disk()?;
        self.log.flush_to_disk()?;
        Ok(())
    }

    pub fn stats(
        &self,
    ) -> (
        Option<CaptureStats>,
        Option<CaptureStats>,
        Option<CaptureStats>,
    ) {
        (self.stdout.stats(), self.stderr.stats(), self.log.stats())
    }
}

#[derive(Clone, Debug)]
pub struct Report {
    pub merged_mounts: Vec<Mount>,
    pub envs: HashMap<OsString, OsString>,
    pub invocation: Invocation,
    pub program: OsString,
    pub program_args: Vec<OsString>,
    pub status: CommandStatus,
    pub capture: Capture,
}

impl Display for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SUB CMD: {}\n\nFULL CMD:\n  $ {}\n\n{}\n{}\n{}",
            self.format_run_sub_cmd(),
            super::settings::MAX_REPORT_CMD_LINE_LENGTH.curtail_str(&self.format_command_line()),
            self.capture.stdout,
            self.capture.stderr,
            self.capture.log,
        )
    }
}

impl Report {
    pub fn new(
        merged_mounts: Vec<Mount>,
        envs: HashMap<OsString, OsString>,
        invocation: Invocation,
        program: OsString,
        program_args: Vec<OsString>,
        status: CommandStatus,
        capture: Capture,
    ) -> Self {
        Self {
            merged_mounts,
            envs,
            invocation,
            program,
            program_args,
            status,
            capture,
        }
    }

    fn bin_filename(&self) -> String {
        self.invocation
            .bin
            .file_name()
            .expect("Command should have a filename")
            .to_string_lossy()
            .to_string()
    }

    fn format_run_sub_cmd(&self) -> String {
        let mut argv = chain(
            Some(self.program.to_string_lossy().into_owned()),
            self.program_args
                .iter()
                .map(quote_shell_arg_lossy)
                .map(|arg| {
                    Truncate::at(super::settings::MAX_REPORT_SUBCMD_ARG_LENGTH)
                        .curtail_str(&arg)
                        .into_owned()
                }),
        )
        .collect::<Vec<_>>()
        .join(" ");

        Truncate::at(super::settings::MAX_REPORT_SUBCMD_LENGTH).curtail_mut(&mut argv);

        let formatted_exit = match &self.status {
            CommandStatus::Exit(code) => code.to_string(),
            CommandStatus::Signal => "<killed>".to_string(),
            CommandStatus::Timeout(duration) => format!("<timed out after {duration:?}>"),
        };

        format!("{} # -> exit: {}", argv, formatted_exit)
    }

    fn format_command_line(&self) -> String {
        let formatted_envs = self
            .envs
            .iter()
            .map(|(k, v)| format!("{}={}", k.to_string_lossy(), quote_shell_arg_lossy(v)))
            .collect::<Vec<_>>()
            .join(" ");

        format!(
            "{} {} {}",
            formatted_envs,
            self.bin_filename(),
            quote_shell_args_lossy(&self.invocation.args)
        )
    }

    #[track_caller]
    pub fn stdout<F>(self, block: F) -> Self
    where
        F: for<'b> FnOnce(OutputCheck<'b>) -> OutputCheck<'b>,
    {
        let check = OutputCheck {
            output: &self.capture.stdout,
            failure: None,
        };

        let result = block(check);

        if let Some(failure) = result.failure {
            panic!("{}\n{}", failure, self);
        }

        self
    }

    #[track_caller]
    pub fn stderr<F>(self, block: F) -> Self
    where
        F: for<'b> FnOnce(OutputCheck<'b>) -> OutputCheck<'b>,
    {
        let check = OutputCheck {
            output: &self.capture.stderr,
            failure: None,
        };

        let result = block(check);

        if let Some(failure) = result.failure {
            panic!("{}\n{}", failure, self);
        }

        self
    }

    #[track_caller]
    pub fn log<F>(self, block: F) -> Self
    where
        F: for<'b> FnOnce(OutputCheck<'b>) -> OutputCheck<'b>,
    {
        let check = OutputCheck {
            output: &self.capture.log,
            failure: None,
        };

        let result = block(check);

        if let Some(failure) = result.failure {
            panic!("{}\n{}", failure, self);
        }

        self
    }

    #[track_caller]
    pub fn overlay<F>(self, mount_point: &str, block: F) -> Self
    where
        F: FnOnce(OverlayInspector) -> Result<()>,
    {
        let mount_point_path = Path::new(mount_point);

        let mount = self
            .merged_mounts
            .iter()
            .find(|m| m.mount_point() == mount_point_path)
            .unwrap_or_else(|| {
                panic!(
                    "Expected mount at {:?}, but none was found\n{}",
                    mount_point, self
                )
            });

        let inspector = match mount {
            Mount::Overlay { layers, .. } => OverlayInspector::new(layers.clone()),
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

    pub fn print_timings(&self) -> &Self {
        for line in self.capture.log.read_lines_ok() {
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

    #[track_caller]
    pub fn contains(self, substring: &str) -> Self {
        if !(self.capture.stdout.contains(substring) || self.capture.stderr.contains(substring)) {
            panic!(
                "Expected output to contain {:?}, but neither stdout nor stderr contained it\n{}",
                substring, self,
            );
        }

        self
    }

    #[track_caller]
    pub fn contains_all(self, substrings: &[&str]) -> Self {
        let missing = substrings
            .iter()
            .filter(|&&value| {
                !(self.capture.stdout.contains(value) || self.capture.stderr.contains(value))
            })
            .collect::<Vec<_>>();

        if !missing.is_empty() {
            panic!(
                "Expected output to contain all of {:?}, but neither stdout nor stderr contained {:?}\n{}",
                substrings, missing, self,
            );
        }

        self
    }

    #[track_caller]
    pub fn contains_any(self, substrings: &[&str]) -> Self {
        let found = substrings
            .iter()
            .filter(|&&value| {
                self.capture.stdout.contains(value) || self.capture.stderr.contains(value)
            })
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

/// Backing store for an [`OutputInspector`].
#[derive(Clone, Debug)]
pub enum OutputSource {
    /// Read from a file on disk (plain or `.gz`).
    File(PathBuf),
    /// Uncompressed bytes held in memory.
    Raw(PathBuf, Vec<u8>, CaptureStats),
    /// Gzip-compressed bytes held in memory.
    Compressed(PathBuf, Vec<u8>, CaptureStats),
    /// Uncompressed file already on disk.
    SpilledRaw(PathBuf, CaptureStats),
    /// Compressed file already on disk.
    SpilledCompressed(PathBuf, CaptureStats),
}

impl From<PathBuf> for OutputSource {
    fn from(path: PathBuf) -> Self {
        OutputSource::File(path)
    }
}

impl From<&Path> for OutputSource {
    fn from(path: &Path) -> Self {
        OutputSource::File(path.to_path_buf())
    }
}

impl From<CaptureData> for OutputSource {
    fn from(data: CaptureData) -> Self {
        match data {
            CaptureData::Raw { path, data, stats } => OutputSource::Raw(path, data, stats),
            CaptureData::Compressed { path, data, stats } => {
                OutputSource::Compressed(path, data, stats)
            }
            CaptureData::SpilledRaw { path, stats } => OutputSource::SpilledRaw(path, stats),
            CaptureData::SpilledToFile { path, stats } => {
                OutputSource::SpilledCompressed(path, stats)
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct OutputInspector {
    pub label: String,
    pub source: OutputSource,
    pub base_dir: Option<crate::BaseDir>,
}

impl Display for OutputInspector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            self.content().format(&self.label, self.base_dir.as_ref())
        )
    }
}

impl OutputInspector {
    pub fn new(label: impl Into<String>, source: impl Into<OutputSource>) -> Self {
        Self {
            label: label.into(),
            source: source.into(),
            base_dir: None,
        }
    }

    pub fn with_base_dir(mut self, base_dir: crate::BaseDir) -> Self {
        self.base_dir = Some(base_dir);
        self
    }

    /// Returns capture statistics if available.
    pub fn stats(&self) -> Option<CaptureStats> {
        match &self.source {
            OutputSource::File(_) => None,
            OutputSource::Raw(_, _, stats) => Some(*stats),
            OutputSource::Compressed(_, _, stats) => Some(*stats),
            OutputSource::SpilledRaw(_, stats) => Some(*stats),
            OutputSource::SpilledCompressed(_, stats) => Some(*stats),
        }
    }

    pub fn read_lines_ok(&self) -> Box<dyn Iterator<Item = Cow<'_, str>> + '_> {
        match &self.source {
            OutputSource::File(path)
            | OutputSource::SpilledRaw(path, _)
            | OutputSource::SpilledCompressed(path, _) => {
                Box::new(path.as_path().read_lines_ok().map(Cow::Owned))
            }
            OutputSource::Raw(_, vec, _) => match str::from_utf8(vec) {
                Ok(text) => Box::new(text.lines().map(Cow::Borrowed)),
                Err(_) => Box::new(
                    BufReader::new(Cursor::new(&vec[..]))
                        .lines()
                        .map(|l| Cow::Owned(l.unwrap_or_default())),
                ),
            },
            OutputSource::Compressed(_, vec, _) => Box::new(
                BufReader::new(GzDecoder::new(Cursor::new(&vec[..])))
                    .lines()
                    .map(|l| Cow::Owned(l.unwrap_or_default())),
            ),
        }
    }

    #[track_caller]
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
    ///
    /// For in-memory raw data that is valid UTF-8, this uses zero-copy
    /// line parsing.  For file-backed or compressed data it falls back to
    /// streaming line-by-line reading.
    pub fn content(&self) -> OutputContent<'_> {
        let page_size = super::settings::MAX_OUTPUT_LINES_PER_STREAM;
        let policy = &super::settings::MAX_OUTPUT_LINE_LENGTH;
        let display_path = self.display_path().to_path_buf();
        let result = match &self.source {
            OutputSource::File(path)
            | OutputSource::SpilledRaw(path, _)
            | OutputSource::SpilledCompressed(path, _) => {
                OutputContent::from_path(path, page_size, policy)
            }
            OutputSource::Raw(_, vec, _) => match str::from_utf8(vec) {
                Ok(text) => Ok(OutputContent::from_text(
                    text,
                    &display_path,
                    page_size,
                    policy,
                )),
                Err(_) => OutputContent::from_reader(
                    BufReader::new(Cursor::new(&vec[..])),
                    &display_path,
                    page_size,
                    policy,
                ),
            },
            OutputSource::Compressed(_, vec, _) => OutputContent::from_reader(
                BufReader::new(GzDecoder::new(Cursor::new(&vec[..]))),
                &display_path,
                page_size,
                policy,
            ),
        };
        match result {
            Ok(content) => content,
            Err(e) => OutputContent::ReadError {
                path: display_path,
                message: e.to_string(),
                source: e.source().map(|s| s.to_string()),
            },
        }
    }

    /// Flush in-memory data to disk so it can be inspected after the
    /// process exits.
    pub fn flush_to_disk(&self) -> io::Result<()> {
        match &self.source {
            OutputSource::File(_)
            | OutputSource::SpilledRaw(_, _)
            | OutputSource::SpilledCompressed(_, _) => Ok(()),
            OutputSource::Raw(path, vec, _) | OutputSource::Compressed(path, vec, _) => {
                let mut file = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open(path)?;
                file.write_all(vec)?;
                file.sync_all()?;
                Ok(())
            }
        }
    }

    fn display_path(&self) -> &Path {
        match &self.source {
            OutputSource::File(path) => path,
            OutputSource::Raw(path, _, _) => path,
            OutputSource::Compressed(path, _, _) => path,
            OutputSource::SpilledRaw(path, _) => path,
            OutputSource::SpilledCompressed(path, _) => path,
        }
    }

    #[track_caller]
    pub fn captures(&self, regex: &str) -> Vec<Vec<String>> {
        let regex = Regex::new(regex).unwrap_or_else(|_| panic!("Invalid regex: {:?}", regex));

        let mut result = Vec::new();
        for line in self.read_lines_ok() {
            for non_overlapping_match in regex.captures_iter(line.as_ref()) {
                let mut captured_groups = Vec::new();
                for match_capture in non_overlapping_match.iter().skip(1).flatten() {
                    captured_groups.push(match_capture.as_str().to_string());
                }
                result.push(captured_groups);
            }
        }
        result
    }

    #[track_caller]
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

    #[track_caller]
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
        F: Fn(&str) -> bool,
    {
        if self.failure.is_none() && !self.output.read_lines_ok().all(|l| check(&l)) {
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

        let actual: Vec<Cow<'_, str>> = self.output.read_lines_ok().collect();
        let expected: Vec<Cow<'_, str>> =
            expected_lines.iter().map(|&l| Cow::Borrowed(l)).collect();

        if actual != expected {
            self.failure = Some(format!(
                "Expected {} to have lines: {:?}",
                self.output.label, expected_lines
            ));
        }

        self
    }

    #[track_caller]
    pub fn matches(mut self, pattern: &str) -> Self {
        if self.failure.is_some() {
            return self;
        }

        let rex =
            Regex::new(pattern).unwrap_or_else(|_| panic!("Invalid regex pattern: {:?}", pattern));

        if !self
            .output
            .read_lines_ok()
            .any(|l| rex.is_match(l.as_ref()))
        {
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
    use std::io::Write;

    use tempfile::NamedTempFile;

    use util::fmt::trunc::Overflow;

    use super::*;

    #[test]
    fn test_output_content_empty() {
        let file = NamedTempFile::new().unwrap();
        let path = file.path();
        let text = std::fs::read_to_string(path).unwrap();
        let content = OutputContent::from_text(
            &text,
            path,
            super::super::settings::MAX_OUTPUT_LINES_PER_STREAM,
            &Truncate::None,
        );
        assert_eq!(content, OutputContent::Empty);
    }

    #[test]
    fn test_output_content_single_line() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "line1").unwrap();
        let path = file.path();
        let text = std::fs::read_to_string(path).unwrap();
        let content = OutputContent::from_text(
            &text,
            path,
            super::super::settings::MAX_OUTPUT_LINES_PER_STREAM,
            &Truncate::None,
        );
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
        let lines: Vec<String> = (1..=super::super::settings::MAX_OUTPUT_LINES_PER_STREAM)
            .map(|i| format!("line{}", i))
            .collect();
        for line in &lines {
            writeln!(file, "{}", line).unwrap();
        }

        let path = file.path();
        let text = std::fs::read_to_string(path).unwrap();
        let content = OutputContent::from_text(
            &text,
            path,
            super::super::settings::MAX_OUTPUT_LINES_PER_STREAM,
            &Truncate::None,
        );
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
        let total_lines = super::super::settings::MAX_OUTPUT_LINES_PER_STREAM + 2;
        let lines: Vec<String> = (1..=total_lines).map(|i| format!("line{}", i)).collect();
        for line in &lines {
            writeln!(file, "{}", line).unwrap();
        }

        let path = file.path();
        let text = std::fs::read_to_string(path).unwrap();
        let content = OutputContent::from_text(
            &text,
            path,
            super::super::settings::MAX_OUTPUT_LINES_PER_STREAM,
            &Truncate::None,
        );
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
            assert_eq!(
                head.len(),
                super::super::settings::MAX_OUTPUT_LINES_PER_STREAM / 2
            );
            assert_eq!(
                tail.len(),
                super::super::settings::MAX_OUTPUT_LINES_PER_STREAM / 2
            );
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
        let content = OutputContent::from_text(&text, path, 2, &Truncate::None);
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
        let content = OutputContent::from_text(&text, path, 10, &Truncate::at(10));
        if let OutputContent::SingleLine { line } = content {
            // "this is a " is 10 chars. truncate(s, 10, "...") should produce "this is..."
            assert_eq!(line, "this is a…");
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
        let content = OutputContent::from_path(path, 10, &Truncate::at(3)).unwrap();

        if let OutputContent::SingleLine { line } = content {
            assert_eq!(line, "🦀🦀…");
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
        let content = OutputContent::from_path(path, 10, &Truncate::None).unwrap();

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
        assert_eq!(empty.format("STDOUT", None), "STDOUT: <empty>\n");

        // SingleLine
        let single = OutputContent::SingleLine {
            line: Cow::Borrowed("hello"),
        };
        assert_eq!(single.format("STDOUT", None), "STDOUT: <1 line>: hello\n");

        // SinglePage
        let page = OutputContent::SinglePage {
            lines: vec![Cow::Borrowed("l1"), Cow::Borrowed("l2")],
        };
        assert_eq!(
            page.format("STDOUT", None),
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
        let formatted = multi.format("STDOUT", None);
        assert!(formatted.contains("STDOUT: <2/10 lines shown> (see: /tmp/test.log):"));
        assert!(formatted.contains("  > h1\n"));
        assert!(formatted.contains("... 8 lines omitted, see: /tmp/test.log"));
        assert!(formatted.contains("  > t1\n"));

        // ReadError
        let err = OutputContent::ReadError {
            path: path.to_owned(),
            message: "access denied".to_string(),
            source: Some("permission denied".to_string()),
        };
        let formatted = err.format("STDOUT", None);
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
    fn test_output_inspector_raw_zero_copy() {
        // Valid UTF-8 raw data uses the zero-copy from_text path.
        let stats = CaptureStats {
            total_uncompressed: 12,
            total_compressed: None,
            state: CaptureState::RawMemory,
        };
        let inspector = OutputInspector::new(
            "OUT",
            OutputSource::Raw(PathBuf::from("test.out"), b"line1\nline2\n".to_vec(), stats),
        );
        assert_eq!(
            inspector.read_lines_ok().collect::<Vec<_>>(),
            vec!["line1", "line2"]
        );

        let content = inspector.content();
        match content {
            OutputContent::SinglePage { lines } => {
                assert_eq!(lines, vec!["line1", "line2"]);
            }
            other => panic!("Expected SinglePage, got {:?}", other),
        }
    }

    #[test]
    fn test_output_inspector_compressed_memory() {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(b"line1\nline2\n").unwrap();
        let compressed = encoder.finish().unwrap();

        let stats = CaptureStats {
            total_uncompressed: 12,
            total_compressed: Some(compressed.len()),
            state: CaptureState::CompressedMemory,
        };
        let inspector = OutputInspector::new(
            "LOG",
            OutputSource::Compressed(PathBuf::from("test.log.gz"), compressed, stats),
        );
        assert_eq!(
            inspector.read_lines_ok().collect::<Vec<_>>(),
            vec!["line1", "line2"]
        );

        let content = inspector.content();
        match content {
            OutputContent::SinglePage { lines } => {
                assert_eq!(lines, vec!["line1", "line2"]);
            }
            other => panic!("Expected SinglePage, got {:?}", other),
        }
    }

    #[test]
    fn test_capture_flush_to_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let out_path = tmp.path().join("stdout");
        let err_path = tmp.path().join("stderr");
        let log_path = tmp.path().join("log");

        let stats = CaptureStats {
            total_uncompressed: 3,
            total_compressed: None,
            state: CaptureState::RawMemory,
        };
        let capture = Capture {
            stdout: OutputInspector::new(
                "OUT",
                OutputSource::Raw(out_path.clone(), b"out".to_vec(), stats),
            ),
            stderr: OutputInspector::new(
                "ERR",
                OutputSource::Raw(err_path.clone(), b"err".to_vec(), stats),
            ),
            log: OutputInspector::new(
                "LOG",
                OutputSource::Raw(log_path.clone(), b"log".to_vec(), stats),
            ),
        };

        capture.flush_to_disk().unwrap();

        assert_eq!(std::fs::read(out_path).unwrap(), b"out");
        assert_eq!(std::fs::read(err_path).unwrap(), b"err");
        assert_eq!(std::fs::read(log_path).unwrap(), b"log");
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
                message: "failed to open file '/tmp/definitely_not_a_real_file_12345' for reading"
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
        assert!(
            content
                .format("STDOUT", None)
                .contains("failed to open file")
        );
        assert!(
            content
                .format("STDOUT", None)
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
        assert_eq!(formatted.trim_end_matches('\n').chars().last(), Some('…'));
        assert!(formatted.len() < 1200); // Should be truncated around 1024 + label overhead
    }

    #[test]
    fn test_output_content_evil_unicode() {
        let mut file = NamedTempFile::new().unwrap();
        // ZWJ sequence: 👨‍👩‍👧‍👦 is 1 rune (7 scalar values, 25 bytes)
        let family = "👨‍👩‍👧‍👦";
        // 4 families = 4 runes
        writeln!(file, "{}{}{}{}", family, family, family, family).unwrap();

        let path = file.path();
        let four_families = format!("{}{}{}{}", family, family, family, family);

        // Budget of 10 runes — all 4 families fit, no truncation.
        let content = OutputContent::from_path(path, 10, &Truncate::at(10)).unwrap();

        if let OutputContent::SingleLine { line } = content {
            assert_eq!(line, four_families);

            // Same with Cut — still no truncation.
            let content_cut =
                OutputContent::from_path(path, 10, &Truncate::at(10).with(Overflow::Cut)).unwrap();
            if let OutputContent::SingleLine { line: line_cut } = content_cut {
                assert_eq!(line_cut, four_families);
            } else {
                panic!("Expected SingleLine");
            }
        } else {
            panic!("Expected SingleLine, got {:?}", content);
        }

        // Budget of 3 runes — truncate to 2 families + ellipsis.
        let content_truncated = OutputContent::from_path(path, 10, &Truncate::at(3)).unwrap();

        if let OutputContent::SingleLine { line } = content_truncated {
            assert_eq!(line, format!("{}{}…", family, family));
        } else {
            panic!("Expected SingleLine, got {:?}", content_truncated);
        }

        // Budget of 3 runes with Cut — truncate to 3 families, no marker.
        let content_cut =
            OutputContent::from_path(path, 10, &Truncate::at(3).with(Overflow::Cut)).unwrap();

        if let OutputContent::SingleLine { line } = content_cut {
            assert_eq!(line, format!("{}{}{}", family, family, family));
        } else {
            panic!("Expected SingleLine, got {:?}", content_cut);
        }

        // Simple emoji: 1 rune each.
        let mut file2 = NamedTempFile::new().unwrap();
        let crab = "🦀"; // 4 bytes, 1 rune
        writeln!(file2, "{}{}{}", crab, crab, crab).unwrap();

        // Budget of 2 runes — truncate to 1 crab + ellipsis.
        let content2 = OutputContent::from_path(file2.path(), 10, &Truncate::at(2)).unwrap();

        if let OutputContent::SingleLine { line } = content2 {
            assert_eq!(line, "🦀…");
        } else {
            panic!("Expected SingleLine");
        }
    }
}
