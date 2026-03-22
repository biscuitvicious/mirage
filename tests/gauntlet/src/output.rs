#![allow(dead_code)]

use crate::{CommandRunOptions, Mount, MountImplementation, OverlayInspector};

use anyhow::Result;
use regex::Regex;
use std::{
    fmt::Display,
    iter::chain,
    path::{Path, PathBuf},
};

#[must_use = "Command exit status must be verified with .ok(), .err(), or .exit()"]
#[derive(Clone, Debug)]
pub struct CommandStatusInspector {
    pub exit_code: Option<i32>,
    pub result: CommandResultInspector,
}

impl CommandStatusInspector {
    pub fn ok(self) -> CommandResultInspector {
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

    pub fn err(self) -> CommandResultInspector {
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

    pub fn exit(self, expected_exit_code: i32) -> CommandResultInspector {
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

#[derive(Clone, Debug)]
pub struct CommandResultInspector {
    pub options: CommandRunOptions,
    pub mounts: Vec<Mount>,
    pub command_name: String,
    pub args: Vec<String>,
    pub command_summary: String,
    pub command_line: String,
    pub exit_code: Option<i32>,
    pub stdout: OutputInspector,
    pub stderr: OutputInspector,
    pub log: OutputInspector,
}

impl CommandResultInspector {
    fn format_exit_code(&self) -> String {
        self.exit_code.map_or_else(
            || "<none/killed>".to_string(),
            |exit_code| exit_code.to_string(),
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
        let check = OutputCheck {
            output: &self.log,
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
        let mount = self
            .mounts
            .iter()
            .find(|m| m.mount_point == mount_point_path)
            .expect(&format!(
                "Expected mount at {:?}, but none was found\n{}",
                mount_point, self
            ));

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

    pub fn contains(self, substring: &str) -> Self {
        if !(self.stdout.text.contains(substring) || self.stderr.text.contains(substring)) {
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
            .filter(|&&value| {
                !(self.stdout.text.contains(value) || self.stderr.text.contains(value))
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

    pub fn contains_any(self, substrings: &[&str]) -> Self {
        let found = substrings
            .iter()
            .filter(|&&value| self.stdout.text.contains(value) || self.stderr.text.contains(value))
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

impl Display for CommandResultInspector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "command: {} # -> <exit code: {}>\nfull command line:\n  $ {}\n{}{}{}",
            self.command_summary,
            self.format_exit_code(),
            self.command_line,
            self.stdout,
            self.stderr,
            self.log,
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct OutputInspector {
    pub label: String,
    pub text: String,
    pub path: PathBuf,
}

impl OutputInspector {
    pub fn new(
        label: impl Into<String>,
        text: impl Into<String>,
        path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            label: label.into(),
            text: text.into(),
            path: path.into(),
        }
    }

    /// Provides a categorized view of the output content.
    pub fn content(&self) -> OutputContent<'_> {
        let lines: Vec<&str> = self.text.lines().collect();

        match lines.len() {
            0 => OutputContent::Empty,
            1 => OutputContent::SingleLine { line: lines[0] },
            _ => OutputContent::MultiLine { lines },
        }
    }

    pub fn line(&self) -> &str {
        match self.content() {
            OutputContent::SingleLine { line, .. } => line,
            _ => panic!(
                "{}",
                self.with_label(format!("Expected single line to {}, but was:", self.label)),
            ),
        }
    }

    pub fn lines(&self) -> Vec<&str> {
        match self.content() {
            OutputContent::MultiLine { lines, .. } => lines,
            _ => panic!(
                "{}",
                self.with_label(format!(
                    "Expected multiple lines to {}, but was:",
                    self.label
                )),
            ),
        }
    }

    pub fn captures(&self, regex: &str) -> Vec<Vec<&str>> {
        Regex::new(regex)
            .expect(&format!("Invalid regex: {:?}", regex))
            .captures_iter(&self.text)
            .map(|c| c.iter().skip(1).flatten().map(|m| m.as_str()).collect())
            .collect()
    }

    pub fn single_match_captures(&self, regex: &str) -> Vec<&str> {
        self.captures(regex).into_iter().enumerate().map(|(i, captures)| {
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
        }).collect()
    }

    pub fn single_match_single_capture(&self, regex: &str) -> &str {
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
            text: self.text.to_owned(),
            path: self.path.to_owned(),
        }
    }
}

impl Display for OutputInspector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.content().format(&self.label, &self.path))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum OutputContent<'a> {
    /// empty content (text == "")
    Empty,
    /// content exactly 1 line
    SingleLine { line: &'a str },
    /// content 2 or more lines
    MultiLine { lines: Vec<&'a str> },
}

impl<'a> OutputContent<'a> {
    const MAX_LINES_IN_DISPLAY: usize = 20;

    fn new(text: &'a str) -> Self {
        let lines: Vec<&str> = text.lines().collect();

        use OutputContent::*;

        match lines.len() {
            0 => Empty,
            1 => SingleLine { line: lines[0] },
            _ => MultiLine { lines },
        }
    }

    fn format(&self, label: &str, path: &Path) -> String {
        match self {
            OutputContent::Empty => format!("{}: <empty>\n", label),
            OutputContent::SingleLine { line } => {
                format!("{}: <1 line>: {}\n", label, line)
            }
            OutputContent::MultiLine { lines } => {
                if lines.len() <= Self::MAX_LINES_IN_DISPLAY {
                    format!(
                        "{}: <{} lines>:\n{}",
                        label,
                        lines.len(),
                        lines
                            .into_iter()
                            .map(|&line| format!("  > {}\n", line))
                            .collect::<String>()
                    )
                } else {
                    let count_included = Self::MAX_LINES_IN_DISPLAY;
                    let count_omitted = lines.len() - count_included;

                    format!(
                        "{}: <last {} of {} lines>:\n{}",
                        label,
                        count_included,
                        lines.len(),
                        chain(
                            Some(format!(
                                "  [ ... {} lines omitted, see: {}]\n",
                                count_omitted,
                                path.display(),
                            )),
                            lines
                                .iter()
                                .skip(count_omitted)
                                .map(|line| format!("  > {}\n", line)),
                        )
                        .collect::<String>()
                    )
                }
            }
        }
    }
}

pub struct OutputCheck<'a> {
    pub output: &'a OutputInspector,
    pub failure: Option<String>,
}

impl<'a> OutputCheck<'a> {
    pub fn validate<F>(mut self, description: &str, check: F) -> Self
    where
        F: FnOnce(&str) -> bool,
    {
        if self.failure.is_none() && !check(&self.output.text) {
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

        let actual_line: &str = self.output.line();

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

        let actual_lines: Vec<&str> = self.output.text.lines().collect();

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

        let rex = Regex::new(pattern).expect(&format!("Invalid regex pattern: {:?}", pattern));

        if !rex.is_match(&self.output.text) {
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

        if !self.output.text.contains(substring) {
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
            .filter(|&value| !self.output.text.contains(value))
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
            .filter(|&value| self.output.text.contains(value))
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
