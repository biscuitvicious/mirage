use anyhow::{bail, Result};

pub fn run(first: i32, last: i32, flags: i32) -> Result<()> {
    unsafe {
        let res = libc::syscall(libc::SYS_close_range, first, last, flags);
        if res < 0 {
            let err = std::io::Error::last_os_error();
            bail!(
                "close_range({}, {}, {}) failed: {}",
                first,
                last,
                flags,
                err
            );
        }
        println!("close_range({}, {}, {}) = {}", first, last, flags, res);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_success() {
        let result = run(1000, 1100, 0);
        assert!(result.is_ok(), "close_range failed: {:?}", result);
    }

    #[test]
    fn test_cloexec() {
        let result = run(1000, 1100, libc::CLOSE_RANGE_CLOEXEC as i32);
        assert!(
            result.is_ok(),
            "close_range with CLOEXEC failed: {:?}",
            result
        );
    }

    #[test]
    fn test_unshare() {
        let result = run(1000, 1100, libc::CLOSE_RANGE_UNSHARE as i32);
        assert!(
            result.is_ok(),
            "close_range with UNSHARE failed: {:?}",
            result
        );
    }
}
