use anyhow::{Context, Result};
use tokio::sync::mpsc;

use crate::execute::LogMessage;
use std::path::Path;

/// Runs openat2(2) to open a file with extended flags.
///
/// Uses the Linux-specific openat2 syscall which allows fine-grained
/// control over open behavior. Sends the resulting fd as a LogMessage.
/// Returns Ok(0) on success, or Err on failure.
pub async fn run(
    path: &Path,
    flags_num: u64,
    thread_name: impl AsRef<str>,
    tx: mpsc::Sender<LogMessage>,
) -> Result<i32> {
    if flags_num & 3 == 0 || flags_num & (libc::O_CREAT as u64) == 0 {
        anyhow::bail!("openat2 requires O_RDWR or O_WRONLY with O_CREAT for write test");
    }
    let c_path = std::ffi::CString::new(path.to_string_lossy().as_ref())
        .context("Path contains null byte")?;

    #[repr(C)]
    #[allow(non_camel_case_types)]
    struct open_how {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    let how = open_how {
        flags: flags_num,
        mode: 0,
        resolve: 0,
    };

    unsafe {
        let res = libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            c_path.as_ptr(),
            &how,
            std::mem::size_of::<open_how>(),
        );
        if res < 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!("openat2 failed: {}", err);
        }
        let fd = res as i32;
        if libc::write(fd, "modified".as_ptr() as *const _, 8) != 8 {
            libc::close(fd);
            anyhow::bail!("write failed: expected 8 bytes");
        }
        tx.send(LogMessage::Stdout {
            thread: thread_name.as_ref().to_string(),
            line: format!("FD: {}", fd),
        })
        .await?;
        if libc::close(fd) < 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!("close failed: {}", err);
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[tokio::test]
    async fn test_no_write_flag() {
        let (tx, _rx) = mpsc::channel(100);
        let result = run(Path::new("/tmp/test.txt"), 0, "test-thread", tx).await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("openat2 requires O_RDWR or O_WRONLY with O_CREAT")
        );
    }

    #[tokio::test]
    async fn test_no_creat_flag() {
        let (tx, _rx) = mpsc::channel(100);
        let flags = (libc::O_RDWR as u64) | 0o10;
        let result = run(Path::new("/tmp/test.txt"), flags, "test-thread", tx).await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("openat2 requires O_RDWR or O_WRONLY with O_CREAT")
        );
    }

    #[tokio::test]
    async fn test_null_byte_in_path() {
        let (tx, _rx) = mpsc::channel(100);
        let result = run(Path::new("/tmp/test\x00.txt"), 66, "test-thread", tx).await;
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
        let flags = (libc::O_RDWR as u64) | (libc::O_CREAT as u64);
        let result = run(&file_path, flags, "test-thread", tx).await;

        assert!(result.is_ok(), "openat2 failed: {:?}", result);
    }
}
