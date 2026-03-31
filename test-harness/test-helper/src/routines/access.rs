use anyhow::{Context, Result};
use tokio::sync::mpsc;

use crate::execute::LogMessage;
use std::path::Path;

/// Runs the faccessat(2) system call to check file access permissions.
///
/// Sends the result as a LogMessage via the tx channel.
/// Returns Ok(0) on success, Ok(1) on access failure, or Err on fatal errors.
pub async fn run(
    path: &Path,
    mode_num: u32,
    thread_name: impl AsRef<str>,
    tx: mpsc::Sender<LogMessage>,
) -> Result<i32> {
    let c_path = std::ffi::CString::new(path.to_string_lossy().as_ref())
        .context("Path contains null byte")?;

    unsafe {
        let res = libc::faccessat(libc::AT_FDCWD, c_path.as_ptr(), mode_num as i32, 0);
        if res < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EACCES) {
                tx.send(LogMessage::Stdout {
                    thread: thread_name.as_ref().to_string(),
                    line: format!("access({}, {}) = -1 (EACCES)", path.display(), mode_num),
                })
                .await?;
                return Ok(1);
            } else if err.raw_os_error() == Some(libc::ENOENT) {
                tx.send(LogMessage::Stdout {
                    thread: thread_name.as_ref().to_string(),
                    line: format!("access({}, {}) = -1 (ENOENT)", path.display(), mode_num),
                })
                .await?;
                return Ok(1);
            } else {
                anyhow::bail!("access({}, {}) failed: {}", path.display(), mode_num, err);
            }
        } else {
            tx.send(LogMessage::Stdout {
                thread: thread_name.as_ref().to_string(),
                line: format!("access({}, {}) = 0", path.display(), mode_num),
            })
            .await?;
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use tokio::sync::mpsc;

    use crate::routines::access;

    use super::*;
    use std::fs;

    async fn run(
        file_path: impl AsRef<Path>,
        mode_num: u32,
    ) -> std::result::Result<(Vec<String>, Vec<String>), anyhow::Error> {
        let (tx, mut rx) = mpsc::channel(100);

        access::run(file_path.as_ref(), mode_num, "thread-1", tx).await?;

        let mut out = Vec::new();
        let mut err = Vec::new();

        while let Ok(msg) = rx.try_recv() {
            match msg {
                LogMessage::Stdout { line, .. } => out.push(line),
                LogMessage::Stderr { line, .. } => err.push(line),
            }
        }

        Ok((out, err))
    }

    #[tokio::test]
    async fn test_null_byte_in_path() {
        let result = run(Path::new("/tmp/test\x00.txt"), 2).await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Path contains null byte")
        );
    }

    #[tokio::test]
    async fn test_real_file_readable() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("test.txt");
        fs::write(&file_path, "test content").expect("Failed to write test file");

        let result = run(file_path, 4).await;

        assert!(result.is_ok(), "access for read failed");
    }

    #[tokio::test]
    async fn test_real_file_nonexistent() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("nonexistent.txt");

        let result = run(&file_path, 4).await;

        assert!(
            result.is_ok(),
            "access for nonexistent file should return error but not crash"
        );
    }
}
