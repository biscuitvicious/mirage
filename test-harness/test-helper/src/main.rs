mod syscalls;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(name = "test-helper")]
#[command(about = "Syscall testing helper for Mirage VFS/ptrace testing")]
struct Args {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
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

fn main() -> Result<()> {
    let args = Args::parse();
    match args.command {
        Commands::Openat2 { path, flags } => syscalls::openat2::run(path, flags),
        Commands::Rename { src, dst } => syscalls::rename::run(src, dst),
        Commands::Access { path, mode } => syscalls::access::run(path, mode),
        Commands::Utime { path, secs } => syscalls::utime::run(path, secs),
        Commands::CloseRange { first, last, flags } => {
            syscalls::close_range::run(first, last, flags)
        }
        Commands::Ebadf { syscall } => syscalls::ebadf::run(syscall),
        Commands::Fstat { path } => syscalls::fstat::run(path),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn test_args_parse_openat2() {
        let args = Args::try_parse_from(["test-helper", "openat2", "/tmp/test.txt", "66"]).unwrap();
        match args.command {
            Commands::Openat2 { path, flags } => {
                assert_eq!(path, "/tmp/test.txt");
                assert_eq!(flags, "66");
            }
            _ => panic!("Expected Openat2 command"),
        }
    }

    #[test]
    fn test_args_parse_openat2_with_kebab() {
        let args = Args::try_parse_from(["test-helper", "openat2", "/tmp/test.txt", "66"]).unwrap();
        match args.command {
            Commands::Openat2 { .. } => {}
            _ => panic!("Expected Openat2 command"),
        }
    }

    #[test]
    fn test_args_parse_rename() {
        let args = Args::try_parse_from(["test-helper", "rename", "/tmp/src.txt", "/tmp/dst.txt"])
            .unwrap();
        match args.command {
            Commands::Rename { src, dst } => {
                assert_eq!(src, "/tmp/src.txt");
                assert_eq!(dst, "/tmp/dst.txt");
            }
            _ => panic!("Expected Rename command"),
        }
    }

    #[test]
    fn test_args_parse_access() {
        let args = Args::try_parse_from(["test-helper", "access", "/tmp/test.txt", "2"]).unwrap();
        match args.command {
            Commands::Access { path, mode } => {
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
        match args.command {
            Commands::Utime { path, secs } => {
                assert_eq!(path, "/tmp/test.txt");
                assert_eq!(secs, "1234567890");
            }
            _ => panic!("Expected Utime command"),
        }
    }

    #[test]
    fn test_args_parse_close_range() {
        let args = Args::try_parse_from(["test-helper", "close-range", "100", "110", "0"]).unwrap();
        match args.command {
            Commands::CloseRange { first, last, flags } => {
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
        match args.command {
            Commands::CloseRange { first, last, flags } => {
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
        match args.command {
            Commands::Ebadf { syscall } => {
                assert_eq!(syscall, "openat");
            }
            _ => panic!("Expected Ebadf command"),
        }
    }

    #[test]
    fn test_args_parse_fstat() {
        let args = Args::try_parse_from(["test-helper", "fstat", "/tmp/test.txt"]).unwrap();
        match args.command {
            Commands::Fstat { path } => {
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
    fn test_commands_enum_debug() {
        let openat2 = Commands::Openat2 {
            path: "/tmp/test".to_string(),
            flags: "66".to_string(),
        };
        assert!(format!("{:?}", openat2).contains("Openat2"));
    }

    #[test]
    fn test_args_struct_debug() {
        let args = Args::try_parse_from(["test-helper", "access", "/tmp/test", "2"]).unwrap();
        assert!(format!("{:?}", args).contains("Args"));
    }
}
