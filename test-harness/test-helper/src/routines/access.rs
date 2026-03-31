use anyhow::{Context, Result};
use std::io::Write;
use std::path::Path;

pub fn run(path: &Path, mode_num: u32, out: &mut dyn Write) -> Result<()> {
    let c_path = std::ffi::CString::new(path.to_string_lossy().as_ref())
        .context("Path contains null byte")?;

    unsafe {
        let res = libc::faccessat(libc::AT_FDCWD, c_path.as_ptr(), mode_num as i32, 0);
        if res < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EACCES) {
                writeln!(
                    out,
                    "access({}, {}) = -1 (EACCES)",
                    path.display(),
                    mode_num
                )?;
            } else if err.raw_os_error() == Some(libc::ENOENT) {
                writeln!(
                    out,
                    "access({}, {}) = -1 (ENOENT)",
                    path.display(),
                    mode_num
                )?;
            } else {
                anyhow::bail!("access({}, {}) failed: {}", path.display(), mode_num, err);
            }
        } else {
            writeln!(out, "access({}, {}) = 0", path.display(), mode_num)?;
        }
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
        let result = run(Path::new("/tmp/test\x00.txt"), 2, &mut buf);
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

        let mut buf = Vec::new();
        let result = run(&file_path, 4, &mut buf);

        assert!(result.is_ok(), "access for read failed: {:?}", result);
    }

    #[test]
    fn test_real_file_nonexistent() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("nonexistent.txt");

        let mut buf = Vec::new();
        let result = run(&file_path, 4, &mut buf);

        assert!(
            result.is_ok(),
            "access for nonexistent file should return error but not crash: {:?}",
            result
        );
    }
}
