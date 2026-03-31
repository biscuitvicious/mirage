use anyhow::{Context, Result};
use std::io::Write;
use std::path::Path;

pub fn run(path: &Path, secs_num: i64, _out: &mut dyn Write) -> Result<()> {
    let path_cstr = std::ffi::CString::new(path.to_string_lossy().as_ref())
        .context("Path contains null byte")?;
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
            anyhow::bail!("utimensat failed for {}: {}", path.display(), err);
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
        let result = run(Path::new("/tmp/test\x00.txt"), 1234567890, &mut buf);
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

        let mut buf = Vec::new();
        let result = run(&file_path, 1234567890, &mut buf);

        assert!(result.is_ok(), "Utime failed: {:?}", result);
    }
}
