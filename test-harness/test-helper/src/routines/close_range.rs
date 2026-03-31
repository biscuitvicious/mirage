use anyhow::Result;
use tokio::sync::mpsc;

use crate::execute::LogMessage;

/// Runs the close_range(2) system call to close a range of file descriptors.
///
/// Sends the result as a LogMessage via the tx channel.
/// Returns Ok(0) on success, or Err on failure.
pub async fn run(
    first: u32,
    last: u32,
    flags: u32,
    thread_name: impl AsRef<str>,
    tx: mpsc::Sender<LogMessage>,
) -> Result<i32> {
    unsafe {
        let res = libc::syscall(libc::SYS_close_range, first, last, flags);
        if res < 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!(
                "close_range({}, {}, {}) failed: {}",
                first,
                last,
                flags,
                err
            );
        }
        tx.send(LogMessage::Stdout {
            thread: thread_name.as_ref().to_string(),
            line: format!("close_range({}, {}, {}) = {}", first, last, flags, res),
        })
        .await?;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_success() {
        let (tx, _rx) = mpsc::channel(100);
        let result = run(1000, 1100, 0, "test-thread", tx).await;
        assert!(result.is_ok(), "close_range failed: {:?}", result);
    }

    #[tokio::test]
    async fn test_cloexec() {
        let (tx, _rx) = mpsc::channel(100);
        let result = run(
            1000,
            1100,
            libc::CLOSE_RANGE_CLOEXEC as u32,
            "test-thread",
            tx,
        )
        .await;
        assert!(
            result.is_ok(),
            "close_range with CLOEXEC failed: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn test_unshare() {
        let (tx, _rx) = mpsc::channel(100);
        let result = run(
            1000,
            1100,
            libc::CLOSE_RANGE_UNSHARE as u32,
            "test-thread",
            tx,
        )
        .await;
        assert!(
            result.is_ok(),
            "close_range with UNSHARE failed: {:?}",
            result
        );
    }
}
