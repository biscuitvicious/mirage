use anyhow::{bail, Context, Result};
use clap::{ArgAction, CommandFactory, FromArgMatches, Parser};

use crate::plan::{Exec, Group, Plan};
use crate::routines::Routine;

/// Test helper for simulating special syscalls and high-concurrency threaded loads.
///
/// This tool allows building a 'Plan' of interleaved shell scripts and native
/// syscall routines, which can then be executed sequentially or in parallel.
#[derive(Parser, Debug, Clone, PartialEq)]
#[command(
    name = "test-helper",
    about = "Test helper for simulating special syscalls & threaded loads",
    override_usage = "test-helper [OPTIONS] [ROUTINE] [ARGS]...",
    after_help = "EXAMPLES:
  # Run fstat directly
  test-helper fstat /tmp/file.txt

  # Run interleaved scripts and routines with thread prefixing
  test-helper --prefix-output --script \"echo start\" --routine \"fstat /tmp/file.txt\"

  # Run routines in parallel (7 threads) with thread prefixing
  test-helper -p --threads 7 --routine \"access /tmp/data 4\"",
    arg_required_else_help = true
)]
pub struct AppArgs {
    /// File path or FD (integer) to write output to. Defaults to stdout.
    #[arg(short = 'o', long = "output")]
    pub output: Option<String>,

    /// Print the execution plan without actually performing any operations.
    #[arg(short = 'n', long = "dry-run")]
    pub dry_run: bool,

    /// Prefix all output lines with the thread name.
    #[arg(short = 'p', long = "prefix-output")]
    pub prefix_output: bool,

    /// Per-command timeout in seconds. Default: 60.
    #[arg(short = 'T', long = "timeout", default_value = "60")]
    pub timeout_secs: u64,

    #[command(flatten)]
    pub plan_args: PlanArgs,

    /// Documented subcommands (for help output only).
    /// Marked as skip to prevent Clap from greedily consuming them during actual parsing.
    #[arg(skip)]
    pub help_subcommand: Option<Routine>,

    /// The computed execution plan (internal use).
    #[arg(skip)]
    pub plan: Plan,
}

/// Structured collection of flags used to define command sequences and their concurrency.
#[derive(Parser, Debug, Clone, PartialEq, Default)]
pub struct PlanArgs {
    /// Number of concurrent threads for the next group of routines/scripts.
    #[arg(short = 't', long = "threads", action = ArgAction::Append)]
    pub threads: Vec<usize>,

    /// Explicitly start a new execution group.
    #[arg(short = 'g', long = "group", action = ArgAction::Append, num_args = 0, default_missing_value = "group")]
    pub group: Vec<String>,

    /// Append a native routine to the current group.
    #[arg(short = 'r', long = "routine", action = ArgAction::Append)]
    pub routines: Vec<String>,

    /// Append a shell script to the current group.
    #[arg(short = 's', long = "script", action = ArgAction::Append)]
    pub scripts: Vec<String>,

    /// Trailing arguments (interpreted as a routine and its arguments).
    #[arg(allow_hyphen_values = true, action = ArgAction::Append, value_name = "ARGS")]
    pub args: Vec<String>,
}

/// Helper struct to parse a routine from a command string.
#[derive(Parser)]
#[command(subcommand_help_heading = "Routines")]
struct RoutineParser {
    #[command(subcommand)]
    routine: Routine,
}

fn get_required_arg_count(routine_name: &str) -> Option<usize> {
    let cmd = RoutineParser::command();
    let subcommands: Vec<_> = cmd.get_subcommands().collect();
    subcommands
        .iter()
        .find(|s| s.get_name() == routine_name)
        .map(|sub| sub.get_arguments().filter(|a| a.is_required_set()).count())
}

fn parse_exec_routine(cmd_str: &str) -> Result<Exec> {
    let parts = shlex::split(cmd_str).context("Failed to parse routine command line")?;
    if parts.is_empty() {
        bail!("Empty routine");
    }
    let routine_name = &parts[0];

    // Routine subcommands expect the routine name as the first argument if we use try_parse_from
    // But since it's a subcommand, we need to prepend a dummy executable name
    let mut args = vec!["routine".to_string()];
    args.extend(parts.clone());

    match RoutineParser::try_parse_from(args) {
        Ok(parsed) => Ok(Exec::Routine(parsed.routine)),
        Err(e) => {
            use clap::error::ErrorKind;
            match e.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    e.exit();
                }
                ErrorKind::MissingRequiredArgument => {
                    if let Some(count) = get_required_arg_count(routine_name) {
                        bail!("routine {} requires {} arguments", routine_name, count);
                    }
                    bail!("routine {} requires more arguments", routine_name);
                }
                ErrorKind::InvalidSubcommand | ErrorKind::UnknownArgument => {
                    bail!(
                        "unrecognized routine or invalid arguments: {}",
                        routine_name
                    );
                }
                _ => bail!(
                    "Failed to parse arguments for routine {}: {}",
                    routine_name,
                    e
                ),
            }
        }
    }
}

fn parse_exec_script(script_str: &str) -> Result<Exec> {
    let trimmed = script_str.trim();
    if trimmed.is_empty() {
        bail!("Empty script");
    }
    Ok(Exec::Shell {
        script: trimmed.to_string(),
    })
}

/// Parses command-line arguments into a structured execution plan and application settings.
///
/// This handles --help and missing args via Clap's arg_required_else_help.
pub fn try_parse_args(args: &[String]) -> Result<AppArgs> {
    // 1. Detect if the user is asking for help (via flag or 'help' subcommand)
    let is_help = args.contains(&"--help".to_string())
        || args.contains(&"-h".to_string())
        || args.iter().any(|a| a == "help");

    if is_help {
        // Build a temporary command that includes the subcommands for help display
        let mut cmd = AppArgs::command().subcommand_help_heading("Routines");
        for sub in RoutineParser::command().get_subcommands() {
            cmd = cmd.subcommand(sub.clone());
        }

        // Support --help <routine> and help <routine> by reordering
        let routine_names: Vec<_> = RoutineParser::command()
            .get_subcommands()
            .map(|s| s.get_name().to_string())
            .collect();

        let requested_routine = args.iter().find(|a| routine_names.contains(a));

        if let Some(r) = requested_routine {
            // Re-run with just the routine and --help to trigger subcommand help
            cmd.try_get_matches_from(vec![args[0].clone(), r.clone(), "--help".to_string()])?;
        } else {
            cmd.try_get_matches_from(args)?;
        }
    }

    let matches = AppArgs::command()
        .ignore_errors(true)
        .no_binary_name(true)
        .try_get_matches_from(&args[1..])?;

    let mut app_args = AppArgs::from_arg_matches(&matches)?;

    enum Step {
        Threads(usize),
        Group,
        Routine(String),
        Script(String),
        Free(String),
    }

    let mut occurrences = Vec::new();

    if let Some(indices) = matches.indices_of("threads") {
        for (idx, val) in indices.zip(&app_args.plan_args.threads) {
            occurrences.push((idx, Step::Threads(*val)));
        }
    }

    if let Some(indices) = matches.indices_of("group") {
        for idx in indices {
            occurrences.push((idx, Step::Group));
        }
    }

    if let Some(indices) = matches.indices_of("routines") {
        for (idx, val) in indices.zip(&app_args.plan_args.routines) {
            occurrences.push((idx, Step::Routine(val.clone())));
        }
    }

    if let Some(indices) = matches.indices_of("scripts") {
        for (idx, val) in indices.zip(&app_args.plan_args.scripts) {
            occurrences.push((idx, Step::Script(val.clone())));
        }
    }

    if let Some(indices) = matches.indices_of("args") {
        for (idx, val) in indices.zip(&app_args.plan_args.args) {
            occurrences.push((idx, Step::Free(val.clone())));
        }
    }

    occurrences.sort_by_key(|(idx, _)| *idx);

    let mut plan = Plan::new();
    let mut current_group = Group::new(0);
    let mut pending_threads: Option<usize> = None;

    let mut i = 0;
    while i < occurrences.len() {
        match &occurrences[i].1 {
            Step::Threads(t) => {
                current_group.threads = *t;
                pending_threads = Some(*t);
            }
            Step::Group => {
                if !current_group.sequence.is_empty() {
                    plan.groups.push(current_group);
                    current_group = Group::new(pending_threads.unwrap_or(0));
                } else {
                    current_group.threads = pending_threads.unwrap_or(0);
                }
                pending_threads = None;
            }
            Step::Routine(c) => {
                current_group.sequence.push(parse_exec_routine(c)?);
            }
            Step::Script(s) => {
                current_group.sequence.push(parse_exec_script(s)?);
            }
            Step::Free(val) => {
                // Try to parse the free arg as a routine.
                // We peek ahead to consume all following free args as arguments to this routine.
                let mut cmd_parts = vec![val.clone()];
                let mut j = i + 1;
                while j < occurrences.len() {
                    if let Step::Free(f) = &occurrences[j].1 {
                        cmd_parts.push(f.clone());
                        j += 1;
                    } else {
                        break;
                    }
                }

                // Prepare args for RoutineParser
                let mut routine_args = vec!["routine".to_string()];
                routine_args.extend(cmd_parts.clone());

                match RoutineParser::try_parse_from(&routine_args) {
                    Ok(parsed) => {
                        if !current_group.sequence.is_empty() {
                            plan.groups.push(current_group);
                        }
                        current_group = Group::new(0);
                        pending_threads = None;

                        current_group.sequence.push(Exec::Routine(parsed.routine));
                        plan.groups.push(current_group);
                        current_group = Group::new(0);
                        i = j - 1; // Advance i to the last consumed free arg
                    }
                    Err(e) => {
                        use clap::error::ErrorKind;
                        match e.kind() {
                            ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                                e.exit();
                            }
                            ErrorKind::InvalidSubcommand | ErrorKind::UnknownArgument => {
                                bail!("unrecognized routine or invalid arguments: {}", val);
                            }
                            ErrorKind::MissingRequiredArgument => {
                                if let Some(count) = get_required_arg_count(val) {
                                    bail!("routine {} requires {} arguments", val, count);
                                }
                                bail!("routine {} requires more arguments", val);
                            }
                            _ => {
                                bail!("Failed to parse arguments for routine {}: {}", val, e);
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }

    if !current_group.sequence.is_empty() {
        plan.groups.push(current_group);
    }

    app_args.help_subcommand = None;
    app_args.plan = plan;
    Ok(app_args)
}

#[cfg(test)]
mod tests {
    use crate::plan::tests::{cmd, shell};

    use super::*;

    fn parse_args(args: &[&str]) -> Result<AppArgs> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        super::try_parse_args(&args)
    }

    #[test]
    fn test_parse_single_argument() {
        assert_eq!(
            parse_args(&["test-helper", "fstat", "/tmp/test.txt"]).unwrap(),
            AppArgs {
                output: None,
                dry_run: false,
                prefix_output: false,
                timeout_secs: 60,
                help_subcommand: None,
                plan_args: PlanArgs {
                    args: vec!["fstat".to_string(), "/tmp/test.txt".to_string()],
                    ..Default::default()
                },
                plan: Plan {
                    groups: vec![Group {
                        threads: 0,
                        sequence: vec![cmd("fstat", &["/tmp/test.txt"])],
                    }],
                }
            }
        );
    }

    #[test]
    fn test_parse_multiple_arguments() {
        assert_eq!(
            parse_args(&["test-helper", "fstat", "/tmp/test.txt"]).unwrap(),
            AppArgs {
                output: None,
                dry_run: false,
                prefix_output: false,
                timeout_secs: 60,
                help_subcommand: None,
                plan_args: PlanArgs {
                    args: vec!["fstat".to_string(), "/tmp/test.txt".to_string()],
                    ..Default::default()
                },
                plan: Plan {
                    groups: vec![Group {
                        threads: 0,
                        sequence: vec![cmd("fstat", &["/tmp/test.txt"])],
                    }],
                }
            }
        );
    }

    #[test]
    fn test_parse_routine_single_argument() {
        assert_eq!(
            parse_args(&["test-helper", "-r", "fstat /tmp/test.txt"]).unwrap(),
            AppArgs {
                output: None,
                dry_run: false,
                prefix_output: false,
                timeout_secs: 60,
                help_subcommand: None,
                plan_args: PlanArgs {
                    routines: vec!["fstat /tmp/test.txt".to_string()],
                    ..Default::default()
                },
                plan: Plan {
                    groups: vec![Group {
                        threads: 0,
                        sequence: vec![cmd("fstat", &["/tmp/test.txt"])],
                    }],
                }
            }
        );
    }

    #[test]
    fn test_parse_routine_multiple_arguments() {
        assert_eq!(
            parse_args(&["test-helper", "-r", "access /tmp/test.txt 4"]).unwrap(),
            AppArgs {
                output: None,
                dry_run: false,
                prefix_output: false,
                timeout_secs: 60,
                help_subcommand: None,
                plan_args: PlanArgs {
                    routines: vec!["access /tmp/test.txt 4".to_string()],
                    ..Default::default()
                },
                plan: Plan {
                    groups: vec![Group {
                        threads: 0,
                        sequence: vec![cmd("access", &["/tmp/test.txt", "4"])],
                    }],
                }
            }
        );
    }

    #[test]
    fn test_parse_multiple_routines() {
        assert_eq!(
            parse_args(&[
                "test-helper",
                "-r",
                "openat --dirfd 1000000 test.txt",
                "-r",
                "unlinkat --dirfd 1000000 test.txt"
            ])
            .unwrap(),
            AppArgs {
                output: None,
                dry_run: false,
                prefix_output: false,
                timeout_secs: 60,
                help_subcommand: None,
                plan_args: PlanArgs {
                    routines: vec![
                        "openat --dirfd 1000000 test.txt".to_string(),
                        "unlinkat --dirfd 1000000 test.txt".to_string()
                    ],
                    ..Default::default()
                },
                plan: Plan {
                    groups: vec![Group {
                        threads: 0,
                        sequence: vec![
                            cmd("openat", &["--dirfd", "1000000", "test.txt"]),
                            cmd("unlinkat", &["--dirfd", "1000000", "test.txt"])
                        ],
                    }],
                }
            }
        );
    }

    #[test]
    fn test_parse_threads_and_routines() {
        assert_eq!(
            parse_args(&[
                "test-helper",
                "-t",
                "7",
                "-r",
                "openat --dirfd 1000000 test.txt",
                "-r",
                "unlinkat --dirfd 1000000 test.txt"
            ])
            .unwrap(),
            AppArgs {
                output: None,
                dry_run: false,
                prefix_output: false,
                timeout_secs: 60,
                help_subcommand: None,
                plan_args: PlanArgs {
                    threads: vec![7],
                    routines: vec![
                        "openat --dirfd 1000000 test.txt".to_string(),
                        "unlinkat --dirfd 1000000 test.txt".to_string()
                    ],
                    ..Default::default()
                },
                plan: Plan {
                    groups: vec![Group {
                        threads: 7,
                        sequence: vec![
                            cmd("openat", &["--dirfd", "1000000", "test.txt"]),
                            cmd("unlinkat", &["--dirfd", "1000000", "test.txt"])
                        ],
                    }],
                }
            }
        );
    }

    #[test]
    fn test_parse_advanced_with_implicit_groups() {
        assert_eq!(
            parse_args(&[
                "test-helper",
                "-s",
                "shell routine",
                "-r",
                "openat --dirfd 1000000 test.txt",
                "-g",
                "-t",
                "7",
                "-s",
                "shell 2",
                "-r",
                "unlinkat --dirfd 1000000 test.txt",
                "fstat",
                "/tmp/test.txt",
            ])
            .unwrap(),
            AppArgs {
                output: None,
                dry_run: false,
                prefix_output: false,
                timeout_secs: 60,
                help_subcommand: None,
                plan_args: PlanArgs {
                    threads: vec![7],
                    group: vec!["group".to_string()],
                    routines: vec![
                        "openat --dirfd 1000000 test.txt".to_string(),
                        "unlinkat --dirfd 1000000 test.txt".to_string()
                    ],
                    scripts: vec!["shell routine".to_string(), "shell 2".to_string()],
                    args: vec!["fstat".to_string(), "/tmp/test.txt".to_string()],
                },
                plan: Plan {
                    groups: vec![
                        Group {
                            threads: 0,
                            sequence: vec![
                                shell("shell routine"),
                                cmd("openat", &["--dirfd", "1000000", "test.txt"])
                            ],
                        },
                        Group {
                            threads: 7,
                            sequence: vec![
                                shell("shell 2"),
                                cmd("unlinkat", &["--dirfd", "1000000", "test.txt"])
                            ],
                        },
                        Group {
                            threads: 0,
                            sequence: vec![cmd("fstat", &["/tmp/test.txt"])],
                        },
                    ],
                }
            }
        );
    }

    #[test]
    fn test_parse_advanced_with_explicit_and_empty_groups() {
        assert_eq!(
            parse_args(&[
                "test-helper",
                "-g",
                "-s",
                "shell routine",
                "-r",
                "openat --dirfd 1000000 test.txt",
                "-g",
                "-t",
                "7",
                "-s",
                "shell 2",
                "-r",
                "unlinkat --dirfd 1000000 test.txt",
                "-g",
                "-t",
                "3",
                "fstat",
                "/tmp/test.txt",
            ])
            .unwrap(),
            AppArgs {
                output: None,
                dry_run: false,
                prefix_output: false,
                timeout_secs: 60,
                help_subcommand: None,
                plan_args: PlanArgs {
                    threads: vec![7, 3],
                    group: vec![
                        "group".to_string(),
                        "group".to_string(),
                        "group".to_string(),
                    ],
                    routines: vec![
                        "openat --dirfd 1000000 test.txt".to_string(),
                        "unlinkat --dirfd 1000000 test.txt".to_string()
                    ],
                    scripts: vec!["shell routine".to_string(), "shell 2".to_string()],
                    args: vec!["fstat".to_string(), "/tmp/test.txt".to_string()],
                },
                plan: Plan {
                    groups: vec![
                        Group {
                            threads: 0,
                            sequence: vec![
                                shell("shell routine"),
                                cmd("openat", &["--dirfd", "1000000", "test.txt"])
                            ],
                        },
                        Group {
                            threads: 7,
                            sequence: vec![
                                shell("shell 2"),
                                cmd("unlinkat", &["--dirfd", "1000000", "test.txt"])
                            ],
                        },
                        Group {
                            threads: 0,
                            sequence: vec![cmd("fstat", &["/tmp/test.txt"])],
                        },
                    ],
                }
            }
        );
    }
}
