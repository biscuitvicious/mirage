use anyhow::{Context, Result};
use std::io::Write;
use std::path::Path;

pub fn run(path: &Path, out: &mut dyn Write) -> Result<()> {
    let c_path = std::ffi::CString::new(path.to_string_lossy().as_ref())
        .context("Path contains null byte")?;

    unsafe {
        let fd = libc::open(c_path.as_ptr(), libc::O_RDONLY);
        if fd < 0 {
            anyhow::bail!(
                "open({}) failed: {}",
                path.display(),
                std::io::Error::last_os_error()
            );
        }

        let mut stat_buf: libc::stat = std::mem::zeroed();
        let res = libc::fstat(fd, &mut stat_buf);
        libc::close(fd);

        if res < 0 {
            anyhow::bail!(
                "fstat({}) failed: {}",
                path.display(),
                std::io::Error::last_os_error()
            );
        }

        writeln!(
            out,
            "fstat({}) ok: ino={} mode={:o} size={}",
            path.display(),
            stat_buf.st_ino,
            stat_buf.st_mode,
            stat_buf.st_size
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_null_byte_in_path() {
        let mut buf = Vec::new();
        let result = run(Path::new("/tmp/test\x00.txt"), &mut buf);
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
        let mut buf = Vec::new();
        let result = run(
            Path::new("/tmp/nonexistent_file_test_helper_12345.txt"),
            &mut buf,
        );
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("open"));
    }

    #[test]
    fn test_real_file() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("test.txt");
        fs::write(&file_path, "test content").expect("Failed to write test file");

        let mut buf = Vec::new();
        let result = run(&file_path, &mut buf);

        assert!(result.is_ok(), "fstat failed: {:?}", result);
    }
}
