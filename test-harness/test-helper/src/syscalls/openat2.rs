use anyhow::{Context, Result, bail};

pub fn run(path: String, flags: String) -> Result<()> {
    let flags_num = flags
        .parse::<u64>()
        .context("Failed to parse 'flags' as u64")?;
    if flags_num & 3 == 0 || flags_num & (libc::O_CREAT as u64) == 0 {
        bail!("openat2 requires O_RDWR or O_WRONLY with O_CREAT for write test");
    }
    let c_path = std::ffi::CString::new(path.as_str()).context("Path contains null byte")?;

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
            bail!("openat2 failed: {}", err);
        }
        let fd = res as i32;
        if libc::write(fd, "modified".as_ptr() as *const _, 8) != 8 {
            libc::close(fd);
            bail!("write failed: expected 8 bytes");
        }
        println!("FD: {}", fd);
        if libc::close(fd) < 0 {
            let err = std::io::Error::last_os_error();
            bail!("close failed: {}", err);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_invalid_flags() {
        let result = run("/tmp/test.txt".to_string(), "invalid".to_string());
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Failed to parse 'flags' as u64")
        );
    }

    #[test]
    fn test_no_write_flag() {
        let result = run("/tmp/test.txt".to_string(), "0".to_string());
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("openat2 requires O_RDWR or O_WRONLY with O_CREAT")
        );
    }

    #[test]
    fn test_no_creat_flag() {
        let flags = (libc::O_RDWR as u64) | 0o10;
        let result = run("/tmp/test.txt".to_string(), flags.to_string());
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("openat2 requires O_RDWR or O_WRONLY with O_CREAT")
        );
    }

    #[test]
    fn test_null_byte_in_path() {
        let result = run("/tmp/test\x00.txt".to_string(), "66".to_string());
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Path contains null byte")
        );
    }

    #[test]
    fn test_real_file() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("test.txt");
        fs::write(&file_path, "test content").expect("Failed to write test file");

        let flags = (libc::O_RDWR as u64) | (libc::O_CREAT as u64);
        let result = run(file_path.to_string_lossy().to_string(), flags.to_string());

        assert!(result.is_ok(), "openat2 failed: {:?}", result);
    }
}
