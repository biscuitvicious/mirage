use anyhow::Result;
use std::io::Write;

pub fn run(first: u32, last: u32, flags: u32, out: &mut dyn Write) -> Result<()> {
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
        writeln!(out, "close_range({}, {}, {}) = {}", first, last, flags, res)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_success() {
        let mut buf = Vec::new();
        let result = run(1000, 1100, 0, &mut buf);
        assert!(result.is_ok(), "close_range failed: {:?}", result);
    }

    #[test]
    fn test_cloexec() {
        let mut buf = Vec::new();
        let result = run(1000, 1100, libc::CLOSE_RANGE_CLOEXEC as u32, &mut buf);
        assert!(
            result.is_ok(),
            "close_range with CLOEXEC failed: {:?}",
            result
        );
    }

    #[test]
    fn test_unshare() {
        let mut buf = Vec::new();
        let result = run(1000, 1100, libc::CLOSE_RANGE_UNSHARE as u32, &mut buf);
        assert!(
            result.is_ok(),
            "close_range with UNSHARE failed: {:?}",
            result
        );
    }
}
