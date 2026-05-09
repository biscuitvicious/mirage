use std::sync::LazyLock;

use util::fmt::{trunc::Truncate, unicode::Rune};

/// How many lines to show per output stream in multi-page display mode.
///
/// The display shows `MAX_OUTPUT_LINES_PER_STREAM / 2` lines from the head
/// and `MAX_OUTPUT_LINES_PER_STREAM / 2` lines from the tail, with the
/// middle omitted.
///
/// Adjust this to control how much log output is printed on test failure.
pub const MAX_OUTPUT_LINES_PER_STREAM: usize = 20;

/// Maximum length of an individual line in output displays (in runes).
///
/// Lines longer than this are truncated with an ellipsis.
pub static MAX_OUTPUT_LINE_LENGTH: LazyLock<Truncate<Rune>> = LazyLock::new(|| Truncate::at(512));

/// Maximum length of the full command line shown in failure reports (in
/// runes).
///
/// The full command line includes the mirage binary, environment variables,
/// and all arguments.
pub static MAX_REPORT_CMD_LINE_LENGTH: LazyLock<Truncate<Rune>> =
    LazyLock::new(|| Truncate::at(750));

/// Maximum length of the sub-command summary line in failure reports (in
/// runes).
///
/// The sub-command is the tracee's program + args (e.g. `/bin/sh -ec '...'`).
pub const MAX_REPORT_SUBCMD_LENGTH: usize = 100;

/// Maximum length of individual arguments in the sub-command summary (in
/// runes).
pub const MAX_REPORT_SUBCMD_ARG_LENGTH: usize = 50;
