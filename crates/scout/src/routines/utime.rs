use crate::execute::Logger;
use anyhow::Result;
use std::path::Path;
use unicat::ffi::TryToCString;

/// Runs utimensat(2) to set file timestamps.
///
/// Sets the access and modification times using the specified timestamp.
/// Sends the result as a log message via the logger.
/// Returns Ok(0) on success, or Err on failure.
pub async fn run(
    path: &Path,
    secs_num: i64,
    thread_name: &str,
    logger: &dyn Logger,
) -> Result<i32> {
    let path_cstr = path.try_to_cstring()?;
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
    logger
        .log_stdout(thread_name, format!("utimensat({}) = 0", path.display()))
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
    async fn test_null_byte_in_path() {
        let (tx, _rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(
            Path::new("/tmp/test\x00.txt"),
            1234567890,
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
    async fn test_real_file() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("test.txt");
        fs::write(&file_path, "test content").expect("Failed to write test file");

        let (tx, _rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(&file_path, 1234567890, "test-thread", &logger).await;

        assert!(result.is_ok(), "Utime failed: {:?}", result);
    }
}
