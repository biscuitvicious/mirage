use crate::execute::Logger;
use anyhow::Result;
use std::path::Path;
use unicat::ffi::TryToCString;

/// Runs rename(2) to move a file from source to destination.
///
/// Sends the result as a log message via the logger.
/// Returns Ok(0) on success, or Err on failure.
pub async fn run(src: &Path, dst: &Path, thread_name: &str, logger: &dyn Logger) -> Result<i32> {
    let src_cstr = src.try_to_cstring()?;
    let dst_cstr = dst.try_to_cstring()?;
    unsafe {
        let res = libc::rename(src_cstr.as_ptr(), dst_cstr.as_ptr());
        if res < 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!("rename failed: {}", err);
        }
    }
    logger
        .log_stdout(
            thread_name,
            format!("rename({} -> {}) = 0", src.display(), dst.display()),
        )
        .await?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execute::ChannelLogger;
    use std::fs;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn test_null_byte_in_src() {
        let (tx, _rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(
            Path::new("/tmp/test\x00.txt"),
            Path::new("/tmp/dst.txt"),
            "test-thread",
            &logger,
        )
        .await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("String contains null byte")
        );
    }

    #[tokio::test]
    async fn test_null_byte_in_dst() {
        let (tx, _rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(
            Path::new("/tmp/src.txt"),
            Path::new("/tmp/test\x00.txt"),
            "test-thread",
            &logger,
        )
        .await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("String contains null byte")
        );
    }

    #[tokio::test]
    async fn test_real_files() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let src_path = dir.path().join("src.txt");
        let dst_path = dir.path().join("dst.txt");

        fs::write(&src_path, "test content").expect("Failed to write source file");

        let (tx, _rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(&src_path, &dst_path, "test-thread", &logger).await;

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
