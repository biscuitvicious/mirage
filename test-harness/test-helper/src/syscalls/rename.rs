use anyhow::{Context, Result};

pub fn run(src: String, dst: String) -> Result<()> {
    let src_cstr =
        std::ffi::CString::new(src.as_str()).context("Source path contains null byte")?;
    let dst_cstr =
        std::ffi::CString::new(dst.as_str()).context("Destination path contains null byte")?;
    unsafe {
        let res = libc::rename(src_cstr.as_ptr(), dst_cstr.as_ptr());
        if res < 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!("rename failed: {}", err);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_null_byte_in_src() {
        let result = run("/tmp/test\x00.txt".to_string(), "/tmp/dst.txt".to_string());
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Source path contains null byte")
        );
    }

    #[test]
    fn test_null_byte_in_dst() {
        let result = run("/tmp/src.txt".to_string(), "/tmp/test\x00.txt".to_string());
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Destination path contains null byte")
        );
    }

    #[test]
    fn test_real_files() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let src_path = dir.path().join("src.txt");
        let dst_path = dir.path().join("dst.txt");

        fs::write(&src_path, "test content").expect("Failed to write source file");

        let result = run(
            src_path.to_string_lossy().to_string(),
            dst_path.to_string_lossy().to_string(),
        );

        assert!(result.is_ok(), "Rename failed: {:?}", result);
        assert!(
            !src_path.exists(),
            "Source file should not exist after rename"
        );
        assert!(
            dst_path.exists(),
            "Destination file should exist after rename"
        );
    }
}
