use anyhow::{Context, Result};
use regex::Regex;
use std::{
    collections::HashMap,
    fmt::Display,
    fs::read_to_string,
    iter::chain,
    path::{Path, PathBuf},
    sync::OnceLock,
};

use util::format::{quote_shell_arg, quote_shell_args, truncate, truncating_join};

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
    const MAX_LINE_COUNT: usize = 40;
    const MAX_LINE_LENGTH: usize = 1024;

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
                format!(
                    "{}: <1 line>: {}\n",
                    label,
                    truncate(line, Self::MAX_LINE_LENGTH, "..."),
                )
            }
            OutputContent::MultiLine { lines } => {
                if lines.len() <= Self::MAX_LINE_COUNT {
                    format!(
                        "{}: <{} lines>:\n{}",
                        label,
                        lines.len(),
                        lines
                            .iter()
                            .map(|&line| format!(
                                "  > {}\n",
                                truncate(line, Self::MAX_LINE_LENGTH, "...")
                            ))
                            .collect::<String>()
                    )
                } else {
                    let count_head = Self::MAX_LINE_COUNT / 2;
                    let count_tail = Self::MAX_LINE_COUNT / 2;
                    let count_omitted = lines.len() - count_head - count_tail;

                    let head = lines
                        .iter()
                        .take(count_head)
                        .map(|line| {
                            format!("  > {}\n", truncate(line, Self::MAX_LINE_LENGTH, "..."))
                        })
                        .collect::<String>();

                    let omitted = format!(
                        r#"----------------------------------------8<----------------------------------------
... {} lines omitted, see: {}
----------------------------------------8<----------------------------------------
"#,
                        count_omitted,
                        path.display(),
                    );

                    let tail = lines
                        .iter()
                        .skip(count_head + count_omitted)
                        .map(|line| {
                            format!("  > {}\n", truncate(line, Self::MAX_LINE_LENGTH, "..."))
                        })
                        .collect::<String>();

                    format!(
                        "{}: <{} lines>:\n{}{}{}",
                        label,
                        lines.len(),
                        head,
                        omitted,
                        tail,
                    )
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct CommandResultInspector<'a> {
    pub exec: Exec,
    pub mounts: Vec<&'a Mount>,
    pub envs: HashMap<String, String>,
    pub command: String,
    pub args: Vec<String>,
    pub exit_code: Option<i32>,
    pub stdout: OutputInspector,
    pub stderr: OutputInspector,
    pub log: OutputInspector,
}

impl Display for CommandResultInspector<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RUN: {}\nCMD:\n  $ {}\n{}{}{}",
            self.format_run(),
            truncate(self.format_command_line(), Self::MAX_CMD_LENGTH, "..."),
            self.stdout,
            self.stderr,
            self.log,
        )
    }
}

impl<'a> CommandResultInspector<'a> {
    const MAX_RUN_LENGTH: usize = 100;
    const MAX_CMD_LENGTH: usize = 1024;

    fn format_run(&self) -> String {
        let formatted_run = truncating_join(
            chain(
                Some(self.exec.cmd.clone()),
                self.exec.args.iter().map(quote_shell_arg),
            ),
            " ",
            Self::MAX_RUN_LENGTH,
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
            self.command,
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

    fn mounts(&'a self) -> Vec<&'a Mount> {
        chain(
            self.mounts.clone(),
            self.exec.mounts.iter().collect::<Vec<_>>(),
        )
        .collect::<Vec<_>>()
    }

    pub fn contains(self, substring: &str) -> Self {
        if !(self.stdout.text().contains(substring) || self.stderr.text().contains(substring)) {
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
                !(self.stdout.text().contains(value) || self.stderr.text().contains(value))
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
            .filter(|&&value| {
                self.stdout.text().contains(value) || self.stderr.text().contains(value)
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutputInspector {
    pub label: String,
    pub text: OnceLock<String>,
    pub path: PathBuf,
}

impl Display for OutputInspector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.content().format(&self.label, &self.path))
    }
}

impl OutputInspector {
    pub fn new(label: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        Self {
            label: label.into(),
            text: OnceLock::new(),
            path: path.into(),
        }
    }

    pub fn text(&self) -> &str {
        &self.text.get_or_init(|| {
            read_to_string(&self.path)
                .with_context(|| {
                    format!(
                        "Should be able to read output file: {}",
                        self.path.display()
                    )
                })
                .unwrap()
        })
    }

    /// Provides a categorized view of the output content.
    pub fn content(&self) -> OutputContent<'_> {
        OutputContent::new(&self.text())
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
            .unwrap_or_else(|_| panic!("Invalid regex: {:?}", regex))
            .captures_iter(self.text())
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

pub struct OutputCheck<'a> {
    pub output: &'a OutputInspector,
    pub failure: Option<String>,
}

impl<'a> OutputCheck<'a> {
    pub fn validate<F>(mut self, description: &str, check: F) -> Self
    where
        F: FnOnce(&str) -> bool,
    {
        if self.failure.is_none() && !check(&self.output.text()) {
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

        let actual_lines: Vec<&str> = self.output.text().lines().collect();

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

        if !rex.is_match(&self.output.text()) {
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

        if !self.output.text().contains(substring) {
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
            .filter(|&value| !self.output.text().contains(value))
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
            .filter(|&value| self.output.text().contains(value))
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
