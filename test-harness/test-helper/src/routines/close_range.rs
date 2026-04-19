use crate::execute::Logger;
use anyhow::Result;

/// Runs the close_range(2) system call to close a range of file descriptors.
///
/// Sends the result as a log message via the logger.
/// Returns Ok(0) on success, or Err on failure.
pub async fn run(
    first: u32,
    last: u32,
    flags: u32,
    thread_name: &str,
    logger: &dyn Logger,
) -> Result<i32> {
    unsafe {
        let res = libc::syscall(libc::SYS_close_range, first, last, flags);
        if res < 0 {
            let err = std::io::Error::last_os_error();
            logger
                .log_stdout(
                    thread_name,
                    format!(
                        "close_range({}, {}, {}) = -1 (errno {})",
                        first,
                        last,
                        flags,
                        err.raw_os_error().unwrap_or(0)
                    ),
                )
                .await?;
            return Ok(err.raw_os_error().unwrap_or(1));
        }
        logger
            .log_stdout(
                thread_name,
                format!("close_range({}, {}, {}) = {}", first, last, flags, res),
            )
            .await?;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use crate::execute::ChannelLogger;
    use libc::c_uint;
    use tokio::sync::mpsc;

    use super::*;

    const CLOSE_RANGE_UNSHARE: c_uint = 1 << 1;
    const CLOSE_RANGE_CLOEXEC: c_uint = 1 << 2;

    #[tokio::test]
    async fn test_success() {
        let (tx, _rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(1000, 1100, 0, "test-thread", &logger).await;
        assert!(result.is_ok(), "close_range failed: {:?}", result);
    }

    #[tokio::test]
    async fn test_cloexec() {
        let (tx, _rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(1000, 1100, CLOSE_RANGE_CLOEXEC, "test-thread", &logger).await;
        assert!(
            result.is_ok(),
            "close_range with CLOEXEC failed: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn test_unshare() {
        let (tx, _rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(1000, 1100, CLOSE_RANGE_UNSHARE, "test-thread", &logger).await;
        assert!(
            result.is_ok(),
            "close_range with UNSHARE failed: {:?}",
            result
        );
    }
}
