use std::{
    fmt::{self, Display, Formatter},
    path::PathBuf,
};

use anyhow::Result;
use clap::Subcommand;

use crate::{execute::Logger, routines::execve::ExecVariant};

pub mod access;
pub mod close_range;
pub mod execve;
pub mod fallocate;
pub mod fchmod;
pub mod fchown;
pub mod fstat;
pub mod ftruncate;
pub mod futimens;
pub mod getpid;
pub mod io_loop;
pub mod lchown;
pub mod mkdir;
pub mod mount;
pub mod nop_loop;
pub mod openat;
pub mod openat2;
pub mod rename;
pub mod rlimit;
pub mod setuid;
pub mod sleep;
pub mod truncate;
pub mod umount;
pub mod unlinkat;
pub mod utime;

/// Test routines that simulate specific system behaviors.
///
/// Each routine corresponds to a specific syscall or test scenario.
/// They can be invoked directly as a subcommand:
///   scout fstat /path/to/file
///
/// Or as part of an interleaved sequence using the --routine flag:
///   scout --script "echo start" --routine "fstat /path/to/file"
#[derive(Subcommand, Debug, Clone, PartialEq)]
#[command(rename_all = "snake_case")]
pub enum Routine {
    /// Check file access permissions using faccessat(2).
    ///
    /// Returns 0 on success, or an error string (e.g. ENOENT, EACCES) on
    /// failure.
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
    /// Execute a binary via fork+execve(2) or fork+execveat(2).
    ///
    /// Forks a child process that calls the specified exec variant.
    /// Reports the child's exit code. Returns 0 on success, 127 if exec fails.
    /// Extra args are forwarded to the child as argv[1..].
    #[command(before_help = "Routine: exec")]
    Exec {
        /// Which exec syscall variant to use.
        #[arg(value_enum)]
        variant: ExecVariant,
        /// Path to the binary to execute.
        path: PathBuf,
        /// Extra arguments forwarded to the executed binary.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        extra_args: Vec<String>,
    },
    /// Opens the file and calls fchmod on the resulting fd, then closes it.
    /// Returns 0 on success, or errno on failure.
    #[command(before_help = "Routine: fchmod")]
    Fchmod {
        /// File mode bits in octal (e.g., 755 for rwxr-xr-x, 644 for
        /// rw-r--r--).
        #[arg(value_parser = parse_octal_mode)]
        mode: u32,
        /// Path to the file to chmod.
        path: PathBuf,
    },
    /// Update file access and modification timestamps using futimens(3) via a
    /// file descriptor.
    ///
    /// Opens the file and calls futimens on the resulting fd, then closes it.
    /// Returns 0 on success, or errno on failure.
    #[command(before_help = "Routine: futimens")]
    Futimens {
        /// Seconds since the Unix epoch to set for both atime and mtime.
        secs: i64,
        /// Path to the file.
        path: PathBuf,
    },
    /// Allocate disk space using fallocate(2) via a file descriptor.
    ///
    /// Opens the file and calls fallocate on the resulting fd, then closes it.
    /// Returns 0 on success, or errno on failure.
    #[command(before_help = "Routine: fallocate")]
    Fallocate {
        /// Length of the allocation in bytes.
        length: i64,
        /// Path to the file.
        path: PathBuf,
    },
    /// Change file ownership using fchown(2) via a file descriptor.
    ///
    /// Opens the file and calls fchown on the resulting fd, then closes it.
    /// Returns 0 on success, or errno on failure.
    #[command(before_help = "Routine: fchown")]
    Fchown {
        /// Numeric user ID.
        uid: u32,
        /// Numeric group ID.
        gid: u32,
        /// Path to the file.
        path: PathBuf,
    },
    /// Truncate a file using ftruncate(2) via a file descriptor.
    ///
    /// Opens the file and calls ftruncate on the resulting fd, then closes it.
    /// Returns 0 on success, or errno on failure.
    #[command(before_help = "Routine: ftruncate")]
    Ftruncate {
        /// Desired length in bytes.
        length: i64,
        /// Path to the file.
        path: PathBuf,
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
    /// Test setuid/setgid and getuid/getgid mutability.
    #[command(before_help = "Routine: setuid")]
    Setuid,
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
    /// Change file ownership using lchown(2) without following symlinks.
    ///
    /// Returns 0 on success, or errno on failure.
    #[command(before_help = "Routine: lchown")]
    Lchown {
        /// Numeric user ID.
        uid: u32,
        /// Numeric group ID.
        gid: u32,
        /// Path to the file.
        path: PathBuf,
    },
    /// Create a directory atomically using mkdir(2).
    ///
    /// Returns 0 on success, or errno (e.g. EEXIST) on failure.
    #[command(before_help = "Routine: mkdir")]
    Mkdir {
        /// Path to the directory to create.
        path: PathBuf,
        /// Directory mode bits in octal (default: 777, subject to umask).
        #[arg(long, short, value_parser = parse_octal_mode, default_value = "777")]
        mode: u32,
    },
    /// Mount a filesystem using mount(2).
    #[command(before_help = "Routine: mount")]
    Mount {
        /// Source path or device.
        #[arg(allow_hyphen_values = true)]
        source: PathBuf,
        /// Target path (mount point).
        target: PathBuf,
        /// Filesystem type (e.g., tmpfs).
        #[arg(default_value = "")]
        fstype: String,
        /// Mount flags bitmask.
        #[arg(default_value = "0")]
        flags: u64,
        /// Mount data string.
        #[arg(default_value = "")]
        data: String,
    },
    /// Tight loop of read/write/getpid on /dev/null — minimal syscall overhead
    /// benchmark.
    #[command(before_help = "Routine: nop_loop")]
    NopLoop {
        /// Number of iterations (each does read+write+getpid = 3 syscalls).
        #[arg(default_value = "100000")]
        iterations: u64,
    },
    /// Open a file using openat(2).
    ///
    /// Opens a file and returns the fd or errno on error.
    /// Useful for testing FD tracking and error handling.
    #[command(before_help = "Routine: openat")]
    Openat {
        /// Path to the file to open.
        path: PathBuf,
        /// Directory file descriptor (default: AT_FDCWD).
        #[arg(long, short)]
        dirfd: Option<i32>,
    },
    /// Unlink a file using unlinkat(2).
    ///
    /// Removes a file and returns errno on error.
    #[command(before_help = "Routine: unlinkat")]
    Unlinkat {
        /// Path to the file to unlink.
        path: PathBuf,
        /// Directory file descriptor (default: AT_FDCWD).
        #[arg(long, short)]
        dirfd: Option<i32>,
    },
    /// Open and write to a file using the modern openat2(2) syscall.
    ///
    /// This routine verifies advanced flags and ensures CoW (Copy-on-Write)
    /// works correctly by attempting to write "modified" to the file after
    /// opening.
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
    /// Get or set resource limits using prlimit64(2).
    #[command(before_help = "Routine: rlimit")]
    Rlimit {
        /// Resource ID (e.g., 7 for RLIMIT_NOFILE).
        resource: i32,
        /// New soft limit (optional).
        #[arg(long = "new-soft")]
        new_soft: Option<u64>,
        /// New hard limit (optional).
        #[arg(long = "new-hard")]
        new_hard: Option<u64>,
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
    /// Unmount a filesystem using umount2(2).
    #[command(before_help = "Routine: umount")]
    Umount {
        /// Target path (mount point).
        target: PathBuf,
        /// Unmount flags (e.g., MNT_FORCE=1, MNT_DETACH=2).
        #[arg(default_value = "0")]
        flags: i32,
    },
    /// Truncate a file using truncate(2) by path.
    ///
    /// Returns 0 on success, or errno on failure.
    #[command(before_help = "Routine: truncate")]
    Truncate {
        /// Desired length in bytes.
        length: i64,
        /// Path to the file.
        path: PathBuf,
    },
}

impl Display for Routine {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Access { path, mode } => write!(f, "access {} {}", path.display(), mode),
            Self::CloseRange { first, last, flags } => {
                write!(f, "close_range {} {} {}", first, last, flags)
            }
            Self::Exec {
                variant,
                path,
                extra_args,
            } => {
                let args_str = if extra_args.is_empty() {
                    String::new()
                } else {
                    format!(" {}", extra_args.join(" "))
                };
                write!(f, "exec {:?} {}{}", variant, path.display(), args_str)
            }
            Self::Fchmod { path, mode } => write!(f, "fchmod {:o} {}", mode, path.display()),
            Self::Futimens { secs, path } => {
                write!(f, "futimens {} {}", secs, path.display())
            }
            Self::Fallocate { length, path } => {
                write!(f, "fallocate {} {}", length, path.display())
            }
            Self::Fchown { uid, gid, path } => {
                write!(f, "fchown {} {} {}", uid, gid, path.display())
            }
            Self::Ftruncate { length, path } => {
                write!(f, "ftruncate {} {}", length, path.display())
            }
            Self::Fstat { path } => write!(f, "fstat {}", path.display()),
            Self::Getpid => write!(f, "getpid"),
            Self::Setuid => write!(f, "setuid"),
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
            Self::Lchown { uid, gid, path } => {
                write!(f, "lchown {} {} {}", uid, gid, path.display())
            }
            Self::Mkdir { path, mode } => {
                if *mode == 0o777 {
                    write!(f, "mkdir {}", path.display())
                } else {
                    write!(f, "mkdir --mode {:o} {}", mode, path.display())
                }
            }
            Self::Mount {
                source,
                target,
                fstype,
                flags,
                data,
            } => {
                write!(
                    f,
                    "mount {} {} {} {} {}",
                    source.display(),
                    target.display(),
                    fstype,
                    flags,
                    data
                )
            }
            Self::NopLoop { iterations } => write!(f, "nop_loop {}", iterations),
            Self::Openat { path, dirfd } => {
                if let Some(fd) = dirfd {
                    write!(f, "openat --dirfd {} {}", fd, path.display())
                } else {
                    write!(f, "openat {}", path.display())
                }
            }
            Self::Unlinkat { path, dirfd } => {
                if let Some(fd) = dirfd {
                    write!(f, "unlinkat --dirfd {} {}", fd, path.display())
                } else {
                    write!(f, "unlinkat {}", path.display())
                }
            }
            Self::Openat2 { path, flags } => write!(f, "openat2 {} {}", path.display(), flags),
            Self::Rename { src, dst } => {
                write!(f, "rename {} {}", src.display(), dst.display())
            }
            Self::Rlimit {
                resource,
                new_soft,
                new_hard,
            } => {
                let mut s = format!("rlimit {}", resource);
                if let Some(soft) = new_soft {
                    s.push_str(&format!(" soft={}", soft));
                }
                if let Some(hard) = new_hard {
                    s.push_str(&format!(" hard={}", hard));
                }
                write!(f, "{}", s)
            }
            Self::Sleep { millis } => write!(f, "sleep {}", millis),
            Self::Utime { path, secs } => write!(f, "utime {} {}", path.display(), secs),
            Self::Umount { target, flags } => {
                write!(f, "umount {} {}", target.display(), flags)
            }
            Self::Truncate { length, path } => {
                write!(f, "truncate {} {}", length, path.display())
            }
        }
    }
}

impl Routine {
    /// Runs the routine and returns an exit code (0 = success, non-zero =
    /// failure).
    pub async fn execute(&self, thread_name: &str, logger: &dyn Logger) -> Result<i32> {
        match self {
            Self::Access { path, mode } => access::run(path, *mode, thread_name, logger).await,
            Self::CloseRange { first, last, flags } => {
                close_range::run(*first, *last, *flags, thread_name, logger).await
            }
            Self::Exec {
                variant,
                path,
                extra_args,
            } => execve::run(*variant, path, extra_args, thread_name, logger).await,
            Self::Fchmod { path, mode } => fchmod::run(path, *mode, thread_name, logger).await,
            Self::Futimens { secs, path } => futimens::run(path, *secs, thread_name, logger).await,
            Self::Fallocate { length, path } => {
                fallocate::run(path, *length, thread_name, logger).await
            }
            Self::Fchown { uid, gid, path } => {
                fchown::run(path, *uid, *gid, thread_name, logger).await
            }
            Self::Ftruncate { length, path } => {
                ftruncate::run(path, *length, thread_name, logger).await
            }
            Self::Fstat { path } => fstat::run(path, thread_name, logger).await,
            Self::Getpid => getpid::run(thread_name, logger).await,
            Self::Setuid => setuid::run(thread_name, logger).await,
            Self::IoLoop {
                path,
                iterations,
                block_size,
            } => io_loop::run(path, *iterations, *block_size, thread_name, logger).await,
            Self::Lchown { uid, gid, path } => {
                lchown::run(path, *uid, *gid, thread_name, logger).await
            }
            Self::Mkdir { path, mode } => mkdir::run(path, *mode, thread_name, logger).await,
            Self::Mount {
                source,
                target,
                fstype,
                flags,
                data,
            } => mount::run(source, target, fstype, *flags, data, thread_name, logger).await,
            Self::NopLoop { iterations } => nop_loop::run(*iterations, thread_name, logger).await,
            Self::Openat { path, dirfd } => openat::run(path, *dirfd, thread_name, logger).await,
            Self::Unlinkat { path, dirfd } => {
                unlinkat::run(path, *dirfd, thread_name, logger).await
            }
            Self::Openat2 { path, flags } => openat2::run(path, *flags, thread_name, logger).await,
            Self::Rename { src, dst } => rename::run(src, dst, thread_name, logger).await,
            Self::Rlimit {
                resource,
                new_soft,
                new_hard,
            } => {
                let new_limit = match (new_soft, new_hard) {
                    (Some(s), Some(h)) => Some((*s, *h)),
                    _ => None,
                };
                rlimit::run(*resource, new_limit, thread_name, logger).await
            }
            Self::Sleep { millis } => sleep::run(*millis, thread_name, logger).await,
            Self::Utime { path, secs } => utime::run(path, *secs, thread_name, logger).await,
            Self::Umount { target, flags } => {
                umount::run(target, *flags, thread_name, logger).await
            }
            Self::Truncate { length, path } => {
                truncate::run(path, *length, thread_name, logger).await
            }
        }
    }
}

fn validate_close_range_flags(s: &str) -> std::result::Result<u32, String> {
    let val = s.parse::<u32>().map_err(|e| e.to_string())?;
    // Only bits 1 (UNSHARE=2) and 2 (CLOEXEC=4) are valid.
    // Combinations: 0, 2, 4, 6.
    // We also allow 0x80000000 for testing EINVAL handling.
    if val == 0 || val == 2 || val == 4 || val == 6 || val == 0x80000000 {
        Ok(val)
    } else {
        Err(format!(
            "Invalid close_range flags: {}. Permitted values are 0, 2, 4, or 6 (combinations of UNSHARE=2, CLOEXEC=4)",
            val
        ))
    }
}

fn parse_octal_mode(s: &str) -> std::result::Result<u32, String> {
    let val = u32::from_str_radix(s, 8).map_err(|e| format!("invalid file mode: {}", e))?;
    if val > 0o7777 {
        return Err(format!("invalid file mode: 0{:o} (max 0o7777)", val));
    }
    Ok(val)
}
