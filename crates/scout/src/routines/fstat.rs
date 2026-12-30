use crate::execute::Logger;
use anyhow::Result;
use std::path::Path;
use unicat::ffi::TryToCString;

/// Runs fstat(2) on a file to get its metadata.
///
/// Opens the file and calls fstat on the resulting fd, then closes it.
/// Sends the stat result as a log message via the logger.
/// Returns Ok(0) on success, or Err on failure.
pub async fn run(path: &Path, thread_name: &str, logger: &dyn Logger) -> Result<i32> {
    let c_path = path.try_to_cstring()?;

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

        logger
            .log_stdout(
                thread_name,
                format!(
                    "fstat({}) ok: ino={} mode={:o} size={}",
                    path.display(),
                    stat_buf.st_ino,
                    stat_buf.st_mode,
                    stat_buf.st_size
                ),
            )
            .await?;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execute::ChannelLogger;
    use std::fs;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn test_null_byte_in_path() {
        let (tx, _rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(Path::new("/tmp/test\x00.txt"), "test-thread", &logger).await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("String contains null byte")
        );
    }

    #[tokio::test]
    async fn test_nonexistent_file() {
        let (tx, _rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(
            Path::new("/tmp/nonexistent_file_scout_12345.txt"),
            "test-thread",
            &logger,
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
        let logger = ChannelLogger { tx };
        let result = run(&file_path, "test-thread", &logger).await;

        assert!(result.is_ok(), "fstat failed: {:?}", result);
    }
}
