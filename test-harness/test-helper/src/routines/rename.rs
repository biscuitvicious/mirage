use anyhow::{Context, Result};
use std::io::Write;
use std::path::Path;

pub fn run(src: &Path, dst: &Path, _out: &mut dyn Write) -> Result<()> {
    let src_cstr = std::ffi::CString::new(src.to_string_lossy().as_ref())
        .context("Source path contains null byte")?;
    let dst_cstr = std::ffi::CString::new(dst.to_string_lossy().as_ref())
        .context("Destination path contains null byte")?;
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
        let mut buf = Vec::new();
        let result = run(
            Path::new("/tmp/test\x00.txt"),
            Path::new("/tmp/dst.txt"),
            &mut buf,
        );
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
        let mut buf = Vec::new();
        let result = run(
            Path::new("/tmp/src.txt"),
            Path::new("/tmp/test\x00.txt"),
            &mut buf,
        );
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

        let mut buf = Vec::new();
        let result = run(&src_path, &dst_path, &mut buf);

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
