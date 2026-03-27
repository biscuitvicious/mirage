use anyhow::{Context, Result};

pub fn run(path: String, mode: String) -> Result<()> {
    let mode_num = mode
        .parse::<i32>()
        .context("Failed to parse 'mode' as i32")?;
    let c_path = std::ffi::CString::new(path.as_str()).context("Path contains null byte")?;

    unsafe {
        let res = libc::faccessat(libc::AT_FDCWD, c_path.as_ptr(), mode_num, 0);
        if res < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EACCES) {
                println!("access({}, {}) = -1 (EACCES)", path, mode);
            } else if err.raw_os_error() == Some(libc::ENOENT) {
                println!("access({}, {}) = -1 (ENOENT)", path, mode);
            } else {
                anyhow::bail!("access({}, {}) failed: {}", path, mode, err);
            }
        } else {
            println!("access({}, {}) = 0", path, mode);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_invalid_mode() {
        let result = run("/tmp/test.txt".to_string(), "invalid".to_string());
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Failed to parse 'mode' as i32")
        );
    }

    #[test]
    fn test_null_byte_in_path() {
        let result = run("/tmp/test\x00.txt".to_string(), "2".to_string());
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Path contains null byte")
        );
    }

    #[test]
    fn test_real_file_readable() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("test.txt");
        fs::write(&file_path, "test content").expect("Failed to write test file");

        let result = run(file_path.to_string_lossy().to_string(), "4".to_string());

        assert!(result.is_ok(), "access for read failed: {:?}", result);
    }

    #[test]
    fn test_real_file_nonexistent() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("nonexistent.txt");

        let result = run(file_path.to_string_lossy().to_string(), "4".to_string());

        assert!(
            result.is_ok(),
            "access for nonexistent file should return error but not crash: {:?}",
            result
        );
    }
}
