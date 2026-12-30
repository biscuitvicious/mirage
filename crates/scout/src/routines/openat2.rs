use crate::execute::Logger;
use anyhow::Result;
use std::path::Path;
use unicat::ffi::TryToCString;

/// Runs openat2(2) to open a file with extended flags.
///
/// Uses the Linux-specific openat2 syscall which allows fine-grained
/// control over open behavior. Sends the resulting fd as a log message via the
/// logger. Returns Ok(0) on success, or Err on failure.
pub async fn run(
    path: &Path,
    flags_num: u64,
    thread_name: &str,
    logger: &dyn Logger,
) -> Result<i32> {
    if flags_num & 3 == 0 || flags_num & (libc::O_CREAT as u64) == 0 {
        anyhow::bail!("openat2 requires O_RDWR or O_WRONLY with O_CREAT for write test");
    }
    let c_path = path.try_to_cstring()?;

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
        logger
            .log_stdout(thread_name, format!("FD: {}", fd))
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
    use crate::execute::ChannelLogger;
    use std::fs;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn test_no_write_flag() {
        let (tx, _rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(Path::new("/tmp/test.txt"), 0, "test-thread", &logger).await;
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
        let logger = ChannelLogger { tx };
        let flags = (libc::O_RDWR as u64) | 0o10;
        let result = run(Path::new("/tmp/test.txt"), flags, "test-thread", &logger).await;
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
        let logger = ChannelLogger { tx };
        let result = run(Path::new("/tmp/test\x00.txt"), 66, "test-thread", &logger).await;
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
        let flags = (libc::O_RDWR as u64) | (libc::O_CREAT as u64);
        let result = run(&file_path, flags, "test-thread", &logger).await;

        // openat2 was added in Linux 5.6; skip the test on older kernels or
        // under QEMU user-mode emulation where the syscall is not available.
        match result {
            Ok(_) => {}
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("Function not implemented") || msg.contains("os error 38") {
                    eprintln!("Skipping test_real_file: openat2 not supported on this kernel");
                    return;
                }
                panic!("openat2 failed unexpectedly: {}", e);
            }
        }
    }
}
