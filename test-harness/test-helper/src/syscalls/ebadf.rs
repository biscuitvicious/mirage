use anyhow::{Context, Result, bail};

pub fn run(syscall: String) -> Result<()> {
    let dir_fd = 12345;
    let path = std::ffi::CString::new("test.txt").context("Path contains null byte")?;
    unsafe {
        let res = match syscall.as_str() {
            "openat" => libc::syscall(
                libc::SYS_openat,
                dir_fd,
                path.as_ptr(),
                libc::O_RDWR | libc::O_CREAT,
                0o644,
            ),
            "unlinkat" => libc::syscall(libc::SYS_unlinkat, dir_fd, path.as_ptr(), 0),
            _ => bail!("unknown syscall for ebadf test: {}", syscall),
        };
        if res < 0 {
            let err = std::io::Error::last_os_error();
            let errno = err.raw_os_error();
            if errno == Some(libc::EBADF) {
                println!("{} EBADF: success", syscall);
            } else {
                bail!("{} failed with wrong errno: {:?}", syscall, err);
            }
        } else {
            if libc::close(res as i32) < 0 {
                let err = std::io::Error::last_os_error();
                eprintln!("close failed: {}", err);
            }
            bail!("{} succeeded unexpectedly", syscall);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unknown_syscall() {
        let result = run("unknown".to_string());
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("unknown syscall for ebadf test: unknown")
        );
    }

    #[test]
    fn test_openat() {
        let result = run("openat".to_string());
        assert!(result.is_ok(), "ebadf openat should succeed: {:?}", result);
    }

    #[test]
    fn test_unlinkat() {
        let result = run("unlinkat".to_string());
        assert!(
            result.is_ok(),
            "ebadf unlinkat should succeed: {:?}",
            result
        );
    }
}
