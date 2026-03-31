use anyhow::{Context, Result};
use std::io::Write;
use std::path::Path;

pub fn run(path: &Path, flags_num: u64, out: &mut dyn Write) -> Result<()> {
    if flags_num & 3 == 0 || flags_num & (libc::O_CREAT as u64) == 0 {
        anyhow::bail!("openat2 requires O_RDWR or O_WRONLY with O_CREAT for write test");
    }
    let c_path = std::ffi::CString::new(path.to_string_lossy().as_ref())
        .context("Path contains null byte")?;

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
            anyhow::bail!("openat2 failed: {}", err);
        }
        let fd = res as i32;
        if libc::write(fd, "modified".as_ptr() as *const _, 8) != 8 {
            libc::close(fd);
            anyhow::bail!("write failed: expected 8 bytes");
        }
        writeln!(out, "FD: {}", fd)?;
        if libc::close(fd) < 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!("close failed: {}", err);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_no_write_flag() {
        let mut buf = Vec::new();
        let result = run(Path::new("/tmp/test.txt"), 0, &mut buf);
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
        let mut buf = Vec::new();
        let flags = (libc::O_RDWR as u64) | 0o10;
        let result = run(Path::new("/tmp/test.txt"), flags, &mut buf);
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
        let mut buf = Vec::new();
        let result = run(Path::new("/tmp/test\x00.txt"), 66, &mut buf);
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
        let flags = (libc::O_RDWR as u64) | (libc::O_CREAT as u64);
        let result = run(&file_path, flags, &mut buf);

        assert!(result.is_ok(), "openat2 failed: {:?}", result);
    }
}
