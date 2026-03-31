use anyhow::{Context, Result};
use tokio::sync::mpsc;

use crate::execute::LogMessage;
use std::path::Path;

/// Runs rename(2) to move a file from source to destination.
///
/// Sends the result as a LogMessage via the tx channel.
/// Returns Ok(0) on success, or Err on failure.
pub async fn run(
    src: &Path,
    dst: &Path,
    thread_name: impl AsRef<str>,
    tx: mpsc::Sender<LogMessage>,
) -> Result<i32> {
    let src_cstr = std::ffi::CString::new(src.to_string_lossy().as_ref())
        .context("Source path contains null byte")?;
    let dst_cstr = std::ffi::CString::new(dst.to_string_lossy().as_ref())
        .context("Destination path contains null byte")?;
    unsafe {
        let res = libc::rename(src_cstr.as_ptr(), dst_cstr.as_ptr());
        if res < 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!("rename failed: {}", err);
        }
    }
    tx.send(LogMessage::Stdout {
        thread: thread_name.as_ref().to_string(),
        line: format!("rename({} -> {}) = 0", src.display(), dst.display()),
    })
    .await?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[tokio::test]
    async fn test_null_byte_in_src() {
        let (tx, _rx) = mpsc::channel(100);
        let result = run(
            Path::new("/tmp/test\x00.txt"),
            Path::new("/tmp/dst.txt"),
            "test-thread",
            tx,
        )
        .await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Source path contains null byte")
        );
    }

    #[tokio::test]
    async fn test_null_byte_in_dst() {
        let (tx, _rx) = mpsc::channel(100);
        let result = run(
            Path::new("/tmp/src.txt"),
            Path::new("/tmp/test\x00.txt"),
            "test-thread",
            tx,
        )
        .await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Destination path contains null byte")
        );
    }

    #[tokio::test]
    async fn test_real_files() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let src_path = dir.path().join("src.txt");
        let dst_path = dir.path().join("dst.txt");

        fs::write(&src_path, "test content").expect("Failed to write source file");

        let (tx, _rx) = mpsc::channel(100);
        let result = run(&src_path, &dst_path, "test-thread", tx).await;

        assert!(result.is_ok(), "Rename failed: {:?}", result);
        assert!(
            !src_path.exists(),
            "Source file should not exist after rename"
        );
        assert!(
            dst_path.exists(),
            "Destination file should exist after rename"
        );
    }
}
