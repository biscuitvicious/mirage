use anyhow::{Context, Result};
use std::ffi::CString;
use tokio::sync::mpsc;

use crate::execute::LogMessage;
use std::path::Path;

/// Runs utimensat(2) to set file timestamps.
///
/// Sets the access and modification times using the specified timestamp.
/// Sends the result as a LogMessage via the tx channel.
/// Returns Ok(0) on success, or Err on failure.
pub async fn run(
    path: &Path,
    secs_num: i64,
    thread_name: impl AsRef<str>,
    tx: mpsc::Sender<LogMessage>,
) -> Result<i32> {
    let path_cstr =
        CString::new(path.to_string_lossy().as_ref()).context("Path contains null byte")?;
    let times = [
        libc::timespec {
            tv_sec: secs_num as _,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: secs_num as _,
            tv_nsec: 0,
        },
    ];
    unsafe {
        let res = libc::utimensat(
            libc::AT_FDCWD,
            path_cstr.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        );
        if res < 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!("utimensat failed for {}: {}", path.display(), err);
        }
    }
    tx.send(LogMessage::Stdout {
        thread: thread_name.as_ref().to_string(),
        line: format!("utimensat({}) = 0", path.display()),
    })
    .await?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[tokio::test]
    async fn test_null_byte_in_path() {
        let (tx, _rx) = mpsc::channel(100);
        let result = run(
            Path::new("/tmp/test\x00.txt"),
            1234567890,
            "test-thread",
            tx,
        )
        .await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Path contains null byte")
        );
    }

    #[tokio::test]
    async fn test_real_file() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("test.txt");
        fs::write(&file_path, "test content").expect("Failed to write test file");

        let (tx, _rx) = mpsc::channel(100);
        let result = run(&file_path, 1234567890, "test-thread", tx).await;

        assert!(result.is_ok(), "Utime failed: {:?}", result);
    }
}
