use anyhow::{Context, Result};

pub fn run(path: String, secs: String) -> Result<()> {
    let path_cstr = std::ffi::CString::new(path.as_str()).context("Path contains null byte")?;
    let secs_num = secs
        .parse::<i64>()
        .context("Failed to parse 'secs' as i64")?;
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
            anyhow::bail!("utimensat failed for {}: {}", path, err);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_invalid_secs() {
        let result = run("/tmp/test.txt".to_string(), "invalid".to_string());
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Failed to parse 'secs' as i64")
        );
    }

    #[test]
    fn test_null_byte_in_path() {
        let result = run("/tmp/test\x00.txt".to_string(), "1234567890".to_string());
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

        let result = run(
            file_path.to_string_lossy().to_string(),
            "1234567890".to_string(),
        );

        assert!(result.is_ok(), "Utime failed: {:?}", result);
    }
}
