use crate::execute::Logger;
use anyhow::Result;
use nix::errno::Errno;
use std::path::Path;
use unicat::ffi::TryToCString;

pub async fn run(path: &Path, length: i64, thread_name: &str, logger: &dyn Logger) -> Result<i32> {
    let c_path = path.try_to_cstring()?;

    unsafe {
        let fd = libc::open(c_path.as_ptr(), libc::O_WRONLY);
        if fd < 0 {
            let errno = Errno::last();
            logger
                .log_stdout(thread_name, format!("open({}) = {}", path.display(), errno))
                .await?;
            return Ok(errno as i32);
        }

        let res = libc::ftruncate(fd, length);

        if res == -1 {
            let errno = Errno::last();
            libc::close(fd);
            logger
                .log_stdout(
                    thread_name,
                    format!("ftruncate({}) = {}", path.display(), errno),
                )
                .await?;
            return Ok(errno as i32);
        }

        libc::close(fd);

        logger
            .log_stdout(
                thread_name,
                format!("ftruncate({}) ok: length={}", path.display(), length),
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
            Path::new("/tmp/nonexistent_ftruncate_test_xyz.txt"),
            100,
            "test-thread",
            &logger,
        )
        .await;

        assert!(result.is_ok(), "should return Ok with errno, not Err");
        let code = result.unwrap();
        assert_ne!(code, 0, "exit code should be non-zero errno");
    }

    #[tokio::test]
    async fn test_real_file() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("test.txt");
        fs::write(&file_path, "test content").expect("Failed to write test file");

        let (tx, _rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(&file_path, 5, "test-thread", &logger).await;

        assert!(result.is_ok(), "ftruncate failed: {:?}", result);
        assert_eq!(result.unwrap(), 0);

        let metadata = fs::metadata(&file_path).expect("Failed to read metadata");
        assert_eq!(metadata.len(), 5, "File should be truncated to 5 bytes");
    }
}
