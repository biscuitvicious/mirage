use std::fmt::{Display, Formatter};

use util::fmt::quote_shell_arg_lossy;

use crate::routines::Routine;

/// A single executable unit, either a direct routine or a shell command.
#[derive(Debug, Clone, PartialEq)]
pub enum Exec {
    /// Execute a predefined routine (e.g., access, fstat, openat2).
    Routine(Routine),
    /// Execute a shell script/command.
    Shell { script: String },
}

impl Display for Exec {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Exec::Routine(r) => write!(f, "@{}", r),
            Exec::Shell { script } => f.write_str(&quote_shell_arg_lossy(script)),
        }
    }
}

/// A logical grouping of routines and/or shell commands that may be executed
/// with specified concurrency.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Group {
    pub threads: usize,
    pub sequence: Vec<Exec>,
}

impl Group {
    pub fn new(threads: usize) -> Self {
        Self {
            threads,
            sequence: Vec::new(),
        }
    }
}

impl Display for Group {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        if self.threads >= 1 {
            write!(f, "--threads")?;
            write!(f, "{}", self.threads)?;
        }

        for e in &self.sequence {
            match e {
                Exec::Routine(r) => {
                    write!(f, "--routine")?;
                    write!(f, "\"{}\"", r)?;
                }
                Exec::Shell { script } => {
                    write!(f, "--script")?;
                    write!(f, "{}", quote_shell_arg_lossy(script))?;
                }
            }
        }

        Ok(())
    }
}

/// Represents a structured execution plan for routines and shell commands.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Plan {
    pub groups: Vec<Group>,
}

impl Plan {
    pub fn new() -> Self {
        Self { groups: Vec::new() }
    }
}

impl Display for Plan {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        for (i, group) in self.groups.iter().enumerate() {
            if i > 0 {
                write!(f, " ")?;
            }
            write!(f, "{}", group)?;
        }
        Ok(())
    }
}

#[cfg(test)]
pub mod tests {
    use super::Exec;
    use crate::routines::Routine;

    pub fn shell(script: impl AsRef<str>) -> Exec {
        Exec::Shell {
            script: script.as_ref().to_string(),
        }
    }

    pub fn cmd(name: &str, args: &[&str]) -> Exec {
        // This is a bit of a hack for tests because they are used to strings.
        // We'll use RoutineParser to get the Routine from name+args.
        let mut full_args = vec!["routine".to_string(), name.to_string()];
        full_args.extend(args.iter().map(|s| s.to_string()));

        use clap::Parser;
        #[derive(Parser)]
        struct RoutineParser {
            #[command(subcommand)]
            routine: Routine,
        }

        let parsed = RoutineParser::try_parse_from(full_args)
            .expect("Failed to parse routine in test cmd helper");
        Exec::Routine(parsed.routine)
    }
}
