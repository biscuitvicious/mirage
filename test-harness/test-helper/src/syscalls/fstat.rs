use anyhow::{Context, Result, bail};

pub fn run(path: String) -> Result<()> {
    let c_path = std::ffi::CString::new(path.as_str()).context("Path contains null byte")?;

    unsafe {
        let fd = libc::open(c_path.as_ptr(), libc::O_RDONLY);
        if fd < 0 {
            bail!("open({}) failed: {}", path, std::io::Error::last_os_error());
        }

        let mut stat_buf: libc::stat = std::mem::zeroed();
        let res = libc::fstat(fd, &mut stat_buf);
        libc::close(fd);

        if res < 0 {
            bail!(
                "fstat({}) failed: {}",
                path,
                std::io::Error::last_os_error()
            );
        }

        println!(
            "fstat({}) ok: ino={} mode={:o} size={}",
            path, stat_buf.st_ino, stat_buf.st_mode, stat_buf.st_size
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_null_byte_in_path() {
        let result = run("/tmp/test\x00.txt".to_string());
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Path contains null byte")
        );
    }

    #[test]
    fn test_nonexistent_file() {
        let result = run("/tmp/nonexistent_file_test_helper_12345.txt".to_string());
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("open"));
    }

    #[test]
    fn test_real_file() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("test.txt");
        fs::write(&file_path, "test content").expect("Failed to write test file");

        let result = run(file_path.to_string_lossy().to_string());

        assert!(result.is_ok(), "fstat failed: {:?}", result);
    }
}
