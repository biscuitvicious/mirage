mod run;
mod syscalls;

use clap::{CommandFactory, Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(name = "test-helper")]
#[command(about = "Syscall testing helper for Mirage VFS/ptrace testing")]
struct Args {
    /// Run a command. No prefix = shell command. Prefix with "@" for syscall commands.
    /// May be specified multiple times; commands run in order.
    #[arg(short = 'c', long)]
    command: Vec<String>,

    #[command(subcommand)]
    subcommand: Option<Commands>,
}

#[derive(Subcommand, Debug, Clone)]
enum Commands {
    /// Test openat2 syscall with file operations
    Openat2 {
        #[arg(required = true)]
        path: String,
        #[arg(required = true)]
        flags: String,
    },
    /// Test rename syscall between paths
    Rename {
        #[arg(required = true)]
        src: String,
        #[arg(required = true)]
        dst: String,
    },
    /// Test file access permissions (faccessat)
    Access {
        #[arg(required = true)]
        path: String,
        #[arg(required = true)]
        mode: String,
    },
    /// Test file timestamp modification (utimensat)
    Utime {
        #[arg(required = true)]
        path: String,
        #[arg(required = true)]
        secs: String,
    },
    /// Test file descriptor range operations
    #[command(alias = "close_range")]
    CloseRange {
        #[arg(required = true)]
        first: i32,
        #[arg(required = true)]
        last: i32,
        #[arg(required = true)]
        flags: i32,
    },
    /// Test bad file descriptor handling
    Ebadf {
        #[arg(required = true)]
        syscall: String,
    },
    /// Test file status operations
    Fstat {
        #[arg(required = true)]
        path: String,
    },
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    if args.command.is_empty() && args.subcommand.is_none() {
        Args::command().print_help().ok();
        std::process::exit(1);
    }

    run::execute(&args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    // --- Args/Commands parsing tests ---

    #[test]
    fn test_args_parse_openat2() {
        let args = Args::try_parse_from(["test-helper", "openat2", "/tmp/test.txt", "66"]).unwrap();
        match args.subcommand {
            Some(Commands::Openat2 { path, flags }) => {
                assert_eq!(path, "/tmp/test.txt");
                assert_eq!(flags, "66");
            }
            _ => panic!("Expected Openat2 command"),
        }
    }

    #[test]
    fn test_args_parse_rename() {
        let args = Args::try_parse_from(["test-helper", "rename", "/tmp/src.txt", "/tmp/dst.txt"])
            .unwrap();
        match args.subcommand {
            Some(Commands::Rename { src, dst }) => {
                assert_eq!(src, "/tmp/src.txt");
                assert_eq!(dst, "/tmp/dst.txt");
            }
            _ => panic!("Expected Rename command"),
        }
    }

    #[test]
    fn test_args_parse_access() {
        let args = Args::try_parse_from(["test-helper", "access", "/tmp/test.txt", "2"]).unwrap();
        match args.subcommand {
            Some(Commands::Access { path, mode }) => {
                assert_eq!(path, "/tmp/test.txt");
                assert_eq!(mode, "2");
            }
            _ => panic!("Expected Access command"),
        }
    }

    #[test]
    fn test_args_parse_utime() {
        let args =
            Args::try_parse_from(["test-helper", "utime", "/tmp/test.txt", "1234567890"]).unwrap();
        match args.subcommand {
            Some(Commands::Utime { path, secs }) => {
                assert_eq!(path, "/tmp/test.txt");
                assert_eq!(secs, "1234567890");
            }
            _ => panic!("Expected Utime command"),
        }
    }

    #[test]
    fn test_args_parse_close_range() {
        let args = Args::try_parse_from(["test-helper", "close-range", "100", "110", "0"]).unwrap();
        match args.subcommand {
            Some(Commands::CloseRange { first, last, flags }) => {
                assert_eq!(first, 100);
                assert_eq!(last, 110);
                assert_eq!(flags, 0);
            }
            _ => panic!("Expected CloseRange command"),
        }
    }

    #[test]
    fn test_args_parse_close_range_snake_case_alias() {
        let args = Args::try_parse_from(["test-helper", "close_range", "100", "110", "0"]).unwrap();
        match args.subcommand {
            Some(Commands::CloseRange { first, last, flags }) => {
                assert_eq!(first, 100);
                assert_eq!(last, 110);
                assert_eq!(flags, 0);
            }
            _ => panic!("Expected CloseRange command"),
        }
    }

    #[test]
    fn test_args_parse_ebadf() {
        let args = Args::try_parse_from(["test-helper", "ebadf", "openat"]).unwrap();
        match args.subcommand {
            Some(Commands::Ebadf { syscall }) => {
                assert_eq!(syscall, "openat");
            }
            _ => panic!("Expected Ebadf command"),
        }
    }

    #[test]
    fn test_args_parse_fstat() {
        let args = Args::try_parse_from(["test-helper", "fstat", "/tmp/test.txt"]).unwrap();
        match args.subcommand {
            Some(Commands::Fstat { path }) => {
                assert_eq!(path, "/tmp/test.txt");
            }
            _ => panic!("Expected Fstat command"),
        }
    }

    #[test]
    fn test_args_parse_missing_required_args() {
        let result = Args::try_parse_from(["test-helper", "openat2", "/tmp/test.txt"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_args_parse_unknown_command() {
        let result = Args::try_parse_from(["test-helper", "unknown", "arg"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_no_args_at_all() {
        let args = Args::try_parse_from(["test-helper"]).unwrap();
        assert!(args.command.is_empty());
        assert!(args.subcommand.is_none());
    }

    // --- -c flag tests ---

    #[test]
    fn test_c_flag_single() {
        let args = Args::try_parse_from(["test-helper", "-c", "echo hello"]).unwrap();
        assert_eq!(args.command, vec!["echo hello"]);
        assert!(args.subcommand.is_none());
    }

    #[test]
    fn test_c_flag_multiple() {
        let args =
            Args::try_parse_from(["test-helper", "-c", "echo one", "-c", "echo two"]).unwrap();
        assert_eq!(args.command.len(), 2);
    }

    #[test]
    fn test_c_flag_long_form() {
        let args = Args::try_parse_from(["test-helper", "--command", "echo hello"]).unwrap();
        assert_eq!(args.command.len(), 1);
    }

    #[test]
    fn test_c_flag_with_trailing_subcommand() {
        let args =
            Args::try_parse_from(["test-helper", "-c", "echo hello", "fstat", "/tmp/test.txt"])
                .unwrap();
        assert_eq!(args.command.len(), 1);
        assert!(matches!(args.subcommand, Some(Commands::Fstat { .. })));
    }

    #[test]
    fn test_c_flag_syscall_prefix_detected() {
        let args = Args::try_parse_from(["test-helper", "-c", "@ebadf openat"]).unwrap();
        assert_eq!(args.command, vec!["@ebadf openat"]);
    }

    #[test]
    fn test_c_flag_syscall_prefix_with_space() {
        let args = Args::try_parse_from(["test-helper", "-c", "@ ebadf openat"]).unwrap();
        assert_eq!(args.command, vec!["@ ebadf openat"]);
    }

    #[test]
    fn test_c_flag_syscall_prefix_with_multiple_spaces() {
        let args = Args::try_parse_from(["test-helper", "-c", "@   ebadf openat"]).unwrap();
        assert_eq!(args.command, vec!["@   ebadf openat"]);
    }

    #[test]
    fn test_c_flag_interleaved_shell_and_syscall() {
        let args = Args::try_parse_from([
            "test-helper",
            "-c",
            "echo shell_first",
            "-c",
            "@ebadf openat",
            "-c",
            "echo shell_last",
        ])
        .unwrap();
        assert_eq!(args.command.len(), 3);
        assert_eq!(args.command[0], "echo shell_first");
        assert_eq!(args.command[1], "@ebadf openat");
        assert_eq!(args.command[2], "echo shell_last");
    }

    #[test]
    fn test_dispatch_close_range_alias() {
        let args = Args::try_parse_from(["test-helper", "close_range", "100", "110", "0"]);
        assert!(args.is_ok());
        assert!(matches!(
            args.unwrap().subcommand,
            Some(Commands::CloseRange { .. })
        ));
    }
}
