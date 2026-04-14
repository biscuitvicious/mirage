use std::{
    fmt::{self, Display, Formatter},
    path::PathBuf,
};

use anyhow::Result;
use clap::Subcommand;

use crate::execute::Logger;
use crate::routines::ebadf::EbadfSyscall;

pub mod access;
pub mod close_range;
pub mod ebadf;
pub mod fstat;
pub mod getpid;
pub mod io_loop;
pub mod nop_loop;
pub mod openat2;
pub mod rename;
pub mod sleep;
pub mod utime;

/// Test routines that simulate specific system behaviors.
///
/// Each routine corresponds to a specific syscall or test scenario.
/// They can be invoked directly as a subcommand:
///   test-helper fstat /path/to/file
///
/// Or as part of an interleaved sequence using the --routine flag:
///   test-helper --script "echo start" --routine "fstat /path/to/file"
#[derive(Subcommand, Debug, Clone, PartialEq)]
#[command(rename_all = "snake_case")]
pub enum Routine {
    /// Check file access permissions using faccessat(2).
    ///
    /// Returns 0 on success, or an error string (e.g. ENOENT, EACCES) on failure.
    #[command(before_help = "Routine: access")]
    Access {
        /// Path to the file to check.
        path: PathBuf,
        /// Access mode bitmask (R_OK=4, W_OK=2, X_OK=1, F_OK=0).
        #[arg(value_parser = clap::value_parser!(u32).range(0..=7))]
        mode: u32,
    },
    /// Close a range of file descriptors using close_range(2).
    ///
    /// Efficiently closes all FDs between 'first' and 'last' (inclusive).
    #[command(before_help = "Routine: close_range")]
    CloseRange {
        /// The first file descriptor in the range to close.
        first: u32,
        /// The last file descriptor in the range to close.
        last: u32,
        /// Bitmask of flags (UNSHARE=2, CLOEXEC=4).
        #[arg(value_parser = validate_close_range_flags, default_value = "0")]
        flags: u32,
    },
    /// Verify that specific syscalls correctly return EBADF for an invalid FD (12345).
    ///
    /// This is used to test VFS error handling and hypervisor passthrough.
    #[command(before_help = "Routine: ebadf")]
    Ebadf {
        /// The syscall to test.
        #[arg(value_enum)]
        syscall: EbadfSyscall,
    },
    /// Get file status using fstat(2) on a temporary file descriptor.
    ///
    /// Opens the file, stats it, and prints inode, mode, and size information.
    #[command(before_help = "Routine: fstat")]
    Fstat {
        /// Path to the file to stat.
        path: PathBuf,
    },
    /// Get the process ID using getpid(2).
    #[command(before_help = "Routine: getpid")]
    Getpid,
    /// Read a file in a tight loop, hammering open/read/close syscalls.
    #[command(before_help = "Routine: io_loop")]
    IoLoop {
        /// Path to the file to read.
        path: PathBuf,
        /// Number of iterations (open+read-all+close per iteration).
        #[arg(default_value = "1000")]
        iterations: u64,
        /// Read block size in bytes.
        #[arg(default_value = "4096")]
        block_size: usize,
    },
    /// Tight loop of read/write/getpid on /dev/null — minimal syscall overhead benchmark.
    #[command(before_help = "Routine: nop_loop")]
    NopLoop {
        /// Number of iterations (each does read+write+getpid = 3 syscalls).
        #[arg(default_value = "100000")]
        iterations: u64,
    },
    /// Open and write to a file using the modern openat2(2) syscall.
    ///
    /// This routine verifies advanced flags and ensures CoW (Copy-on-Write) works
    /// correctly by attempting to write "modified" to the file after opening.
    ///
    /// FLAGS MUST include O_CREAT (64) and either O_WRONLY (1) or O_RDWR (2).
    /// Common values: 65 (WRONLY|CREAT), 66 (RDWR|CREAT).
    Openat2 {
        /// Path to the file to open/create.
        path: PathBuf,
        /// Syscall flags bitmask (e.g., 66 for O_RDWR|O_CREAT).
        #[arg(value_parser = clap::value_parser!(u64).range(0..=0xFFFFFFFF))]
        flags: u64,
    },
    /// Rename a file or directory using rename(2).
    #[command(before_help = "Routine: rename")]
    Rename {
        /// The current path of the file.
        src: PathBuf,
        /// The new path for the file.
        dst: PathBuf,
    },
    /// Sleep for a specified number of milliseconds.
    #[command(before_help = "Routine: sleep")]
    Sleep {
        /// Number of milliseconds to sleep.
        #[arg(default_value = "100")]
        millis: u64,
    },
    /// Update file access and modification timestamps using utimensat(2).
    #[command(before_help = "Routine: utime")]
    Utime {
        /// Path to the file to update.
        path: PathBuf,
        /// Seconds since the Unix epoch to set for both atime and mtime.
        secs: i64,
    },
}

impl Display for Routine {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Access { path, mode } => write!(f, "access {} {}", path.display(), mode),
            Self::CloseRange { first, last, flags } => {
                write!(f, "close_range {} {} {}", first, last, flags)
            }
            Self::Ebadf { syscall } => write!(f, "ebadf {}", syscall),
            Self::Fstat { path } => write!(f, "fstat {}", path.display()),
            Self::Getpid => write!(f, "getpid"),
            Self::IoLoop {
                path,
                iterations,
                block_size,
            } => {
                write!(
                    f,
                    "io_loop {} {} {}",
                    path.display(),
                    iterations,
                    block_size
                )
            }
            Self::NopLoop { iterations } => write!(f, "nop_loop {}", iterations),
            Self::Openat2 { path, flags } => write!(f, "openat2 {} {}", path.display(), flags),
            Self::Rename { src, dst } => {
                write!(f, "rename {} {}", src.display(), dst.display())
            }
            Self::Sleep { millis } => write!(f, "sleep {}", millis),
            Self::Utime { path, secs } => write!(f, "utime {} {}", path.display(), secs),
        }
    }
}

impl Routine {
    /// Runs the routine and returns an exit code (0 = success, non-zero = failure).
    pub async fn execute(&self, thread_name: &str, logger: &dyn Logger) -> Result<i32> {
        match self {
            Self::Access { path, mode } => access::run(path, *mode, thread_name, logger).await,
            Self::CloseRange { first, last, flags } => {
                close_range::run(*first, *last, *flags, thread_name, logger).await
            }
            Self::Ebadf { syscall } => ebadf::run(*syscall, thread_name, logger).await,
            Self::Fstat { path } => fstat::run(path, thread_name, logger).await,
            Self::Getpid => getpid::run(thread_name, logger).await,
            Self::IoLoop {
                path,
                iterations,
                block_size,
            } => io_loop::run(path, *iterations, *block_size, thread_name, logger).await,
            Self::NopLoop { iterations } => nop_loop::run(*iterations, thread_name, logger).await,
            Self::Openat2 { path, flags } => openat2::run(path, *flags, thread_name, logger).await,
            Self::Rename { src, dst } => rename::run(src, dst, thread_name, logger).await,
            Self::Sleep { millis } => sleep::run(*millis, thread_name, logger).await,
            Self::Utime { path, secs } => utime::run(path, *secs, thread_name, logger).await,
        }
    }
}

fn validate_close_range_flags(s: &str) -> std::result::Result<u32, String> {
    let val = s.parse::<u32>().map_err(|e| e.to_string())?;
    // Only bits 1 (UNSHARE=2) and 2 (CLOEXEC=4) are valid.
    // Combinations: 0, 2, 4, 6.
    if val == 0 || val == 2 || val == 4 || val == 6 {
        Ok(val)
    } else {
        Err(format!(
            "Invalid close_range flags: {}. Permitted values are 0, 2, 4, or 6 (combinations of UNSHARE=2, CLOEXEC=4)",
            val
        ))
    }
}
