use crate::execute::Logger;
use anyhow::Result;
use nix::errno::Errno;
use std::path::Path;
use util::ffi::IntoCString;

pub async fn run(path: &Path, length: i64, thread_name: &str, logger: &dyn Logger) -> Result<i32> {
    let c_path = path.try_into_c_string()?;

    unsafe {
        let res = libc::truncate(c_path.as_ptr(), length);

        if res == -1 {
            let errno = Errno::last();
            logger
                .log_stdout(
                    thread_name,
                    format!("truncate({}) = {}", path.display(), errno),
                )
                .await?;
            return Ok(errno as i32);
        }

        logger
            .log_stdout(
                thread_name,
                format!("truncate({}) ok: length={}", path.display(), length),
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
    async fn test_nonexistent_file_returns_errno() {
        let (tx, _rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(
            Path::new("/tmp/nonexistent_truncate_test_xyz.txt"),
            100,
            "test-thread",
            &logger,
        )
        .await;

        assert!(result.is_ok(), "should return Ok with errno, not Err");
        let code = result.unwrap();
        assert_eq!(code, Errno::ENOENT as i32, "exit code should be ENOENT");
    }

    #[tokio::test]
    async fn test_real_file() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("test.txt");
        fs::write(&file_path, "hello world").expect("Failed to write test file");

        let (tx, _rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(&file_path, 5, "test-thread", &logger).await;

        assert!(result.is_ok(), "truncate failed: {:?}", result);
        assert_eq!(result.unwrap(), 0);

        let metadata = fs::metadata(&file_path).expect("Failed to read metadata");
        assert_eq!(metadata.len(), 5, "File should be truncated to 5 bytes");
    }

    #[tokio::test]
    async fn test_extend_file() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("test.txt");
        fs::write(&file_path, "hello").expect("Failed to write test file");

        let (tx, _rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(&file_path, 10, "test-thread", &logger).await;

        assert!(result.is_ok(), "truncate failed: {:?}", result);
        assert_eq!(result.unwrap(), 0);

        let data = fs::read(&file_path).expect("Failed to read file");
        assert_eq!(data.len(), 10, "File should be extended to 10 bytes");
        assert_eq!(&data[..5], b"hello", "Original content preserved");
        assert_eq!(
            &data[5..],
            &[0u8; 5],
            "Extended region should be null bytes"
        );
    }
}
