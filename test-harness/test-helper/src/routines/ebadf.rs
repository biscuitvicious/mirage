use anyhow::{Context, Result};
use clap::ValueEnum;
use std::fmt::{self, Display, Formatter};
use tokio::sync::mpsc;

use crate::execute::LogMessage;

/// Test syscall behavior with an invalid file descriptor (EBADF).
///
/// Opens or unlinks with a deliberately bad fd to verify error handling.
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
#[clap(rename_all = "snake_case")]
pub enum EbadfSyscall {
    /// Test openat with bad fd (returns EBADF).
    Openat,
    /// Test unlinkat with bad fd (returns EBADF).
    Unlinkat,
}

impl Display for EbadfSyscall {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Openat => write!(f, "openat"),
            Self::Unlinkat => write!(f, "unlinkat"),
        }
    }
}

/// Test syscall behavior with an invalid file descriptor (EBADF).
///
/// Opens or unlinks with a deliberately bad fd to verify error handling.
/// Returns Ok(0) if the syscall correctly returns EBADF, or Err on unexpected behavior.
pub async fn run(
    syscall: EbadfSyscall,
    thread_name: impl AsRef<str>,
    tx: mpsc::Sender<LogMessage>,
) -> Result<i32> {
    let dir_fd = 12345;
    let path = std::ffi::CString::new("test.txt").context("Path contains null byte")?;
    unsafe {
        let res = match syscall {
            EbadfSyscall::Openat => libc::syscall(
                libc::SYS_openat,
                dir_fd,
                path.as_ptr(),
                libc::O_RDWR | libc::O_CREAT,
                0o644,
            ),
            EbadfSyscall::Unlinkat => libc::syscall(libc::SYS_unlinkat, dir_fd, path.as_ptr(), 0),
        };
        if res < 0 {
            let err = std::io::Error::last_os_error();
            let errno = err.raw_os_error();
            if errno == Some(libc::EBADF) {
                tx.send(LogMessage::Stdout {
                    thread: thread_name.as_ref().to_string(),
                    line: format!("{} EBADF: success", syscall),
                })
                .await?;
                Ok(0)
            } else {
                anyhow::bail!("{} failed with wrong errno: {:?}", syscall, err);
            }
        } else {
            if libc::close(res as i32) < 0 {
                let err = std::io::Error::last_os_error();
                tx.send(LogMessage::Stdout {
                    thread: thread_name.as_ref().to_string(),
                    line: format!("close failed: {}", err),
                })
                .await?;
            }
            anyhow::bail!("{} succeeded unexpectedly", syscall);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_openat() {
        let (tx, _rx) = mpsc::channel(100);
        let result = run(EbadfSyscall::Openat, "test-thread", tx).await;
        assert!(result.is_ok(), "ebadf openat should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn test_unlinkat() {
        let (tx, _rx) = mpsc::channel(100);
        let result = run(EbadfSyscall::Unlinkat, "test-thread", tx).await;
        assert!(
            result.is_ok(),
            "ebadf unlinkat should succeed: {:?}",
            result
        );
    }
}
