use anyhow::{Context, Result};
use tokio::sync::mpsc;

use crate::execute::LogMessage;
use std::path::Path;

/// Runs fstat(2) on a file to get its metadata.
///
/// Opens the file and calls fstat on the resulting fd, then closes it.
/// Sends the stat result as a LogMessage via the tx channel.
/// Returns Ok(0) on success, or Err on failure.
pub async fn run(
    path: &Path,
    thread_name: impl AsRef<str>,
    tx: mpsc::Sender<LogMessage>,
) -> Result<i32> {
    let c_path = std::ffi::CString::new(path.to_string_lossy().as_ref())
        .context("Path contains null byte")?;

    unsafe {
        let fd = libc::open(c_path.as_ptr(), libc::O_RDONLY);
        if fd < 0 {
            anyhow::bail!(
                "open({}) failed: {}",
                path.display(),
                std::io::Error::last_os_error()
            );
        }

        let mut stat_buf: libc::stat = std::mem::zeroed();
        let res = libc::fstat(fd, &mut stat_buf);
        libc::close(fd);

        if res < 0 {
            anyhow::bail!(
                "fstat({}) failed: {}",
                path.display(),
                std::io::Error::last_os_error()
            );
        }

        tx.send(LogMessage::Stdout {
            thread: thread_name.as_ref().to_string(),
            line: format!(
                "fstat({}) ok: ino={} mode={:o} size={}",
                path.display(),
                stat_buf.st_ino,
                stat_buf.st_mode,
                stat_buf.st_size
            ),
        })
        .await?;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[tokio::test]
    async fn test_null_byte_in_path() {
        let (tx, _rx) = mpsc::channel(100);
        let result = run(Path::new("/tmp/test\x00.txt"), "test-thread", tx).await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Path contains null byte")
        );
    }

    #[tokio::test]
    async fn test_nonexistent_file() {
        let (tx, _rx) = mpsc::channel(100);
        let result = run(
            Path::new("/tmp/nonexistent_file_test_helper_12345.txt"),
            "test-thread",
            tx,
        )
        .await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("open"));
    }

    #[tokio::test]
    async fn test_real_file() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("test.txt");
        fs::write(&file_path, "test content").expect("Failed to write test file");

        let (tx, _rx) = mpsc::channel(100);
        let result = run(&file_path, "test-thread", tx).await;

        assert!(result.is_ok(), "fstat failed: {:?}", result);
    }
}
