use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(name = "test-helper")]
#[command(about = "Syscall testing helper for Mirage VFS/ptrace testing")]
struct Args {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Test openat2 syscall with file operations
    Openat2 {
        #[arg(required = true)]
        path: String,
        #[arg(required = true)]
        flags: String,
    },
    /// Test rename syscall between paths
    Rename {
        #[arg(required = true)]
        src: String,
        #[arg(required = true)]
        dst: String,
    },
    /// Test file access permissions (faccessat)
    Access {
        #[arg(required = true)]
        path: String,
        #[arg(required = true)]
        mode: String,
    },
    /// Test file timestamp modification (utimensat)
    Utime {
        #[arg(required = true)]
        path: String,
        #[arg(required = true)]
        secs: String,
    },
    /// Test file descriptor range operations
    #[command(alias = "close_range")]
    CloseRange {
        #[arg(required = true)]
        first: i32,
        #[arg(required = true)]
        last: i32,
        #[arg(required = true)]
        flags: i32,
    },
    /// Test bad file descriptor handling
    Ebadf {
        #[arg(required = true)]
        syscall: String,
    },
    /// Test file status operations
    Fstat {
        #[arg(required = true)]
        path: String,
    },
}

fn handle_openat2(path: String, flags: String) -> Result<()> {
    let flags_num = flags
        .parse::<u64>()
        .context("Failed to parse 'flags' as u64")?;
    // Check that neither O_RDWR nor O_WRONLY is set (flags & 3 == 0 means bits 0 and 1 are both 0, i.e., O_RDONLY)
    // O_CREAT (0o100) must also be set to avoid ENOENT for missing files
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

fn handle_rename(src: String, dst: String) -> Result<()> {
    let src_cstr =
        std::ffi::CString::new(src.as_str()).context("Source path contains null byte")?;
    let dst_cstr =
        std::ffi::CString::new(dst.as_str()).context("Destination path contains null byte")?;
    unsafe {
        let res = libc::rename(src_cstr.as_ptr(), dst_cstr.as_ptr());
        if res < 0 {
            let err = std::io::Error::last_os_error();
            bail!("rename failed: {}", err);
        }
    }
    Ok(())
}

fn handle_ebadf(syscall: String) -> Result<()> {
    let dir_fd = 12345;
    let path = std::ffi::CString::new("test.txt").context("Path contains null byte")?;
    unsafe {
        let res = match syscall.as_str() {
            "openat" => libc::syscall(
                libc::SYS_openat,
                dir_fd,
                path.as_ptr(),
                libc::O_RDWR | libc::O_CREAT,
                0o644,
            ),
            "unlinkat" => libc::syscall(libc::SYS_unlinkat, dir_fd, path.as_ptr(), 0),
            _ => bail!("unknown syscall for ebadf test: {}", syscall),
        };
        if res < 0 {
            let err = std::io::Error::last_os_error();
            let errno = err.raw_os_error();
            if errno == Some(libc::EBADF) {
                println!("{} EBADF: success", syscall);
            } else {
                bail!("{} failed with wrong errno: {:?}", syscall, err);
            }
        } else {
            if libc::close(res as i32) < 0 {
                let err = std::io::Error::last_os_error();
                eprintln!("close failed: {}", err);
            }
            bail!("{} succeeded unexpectedly", syscall);
        }
    }
    Ok(())
}

fn handle_utime(path: String, secs: String) -> Result<()> {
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
            bail!("utimensat failed for {}: {}", path, err);
        }
    }
    Ok(())
}

fn handle_close_range(first: i32, last: i32, flags: i32) -> Result<()> {
    unsafe {
        let res = libc::syscall(libc::SYS_close_range, first, last, flags);
        if res < 0 {
            let err = std::io::Error::last_os_error();
            bail!(
                "close_range({}, {}, {}) failed: {}",
                first,
                last,
                flags,
                err
            );
        }
        println!("close_range({}, {}, {}) = {}", first, last, flags, res);
    }
    Ok(())
}

fn handle_access(path: String, mode: String) -> Result<()> {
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
                bail!("access({}, {}) failed: {}", path, mode, err);
            }
        } else {
            println!("access({}, {}) = 0", path, mode);
        }
    }
    Ok(())
}

fn handle_fstat(path: String) -> Result<()> {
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

fn main() -> Result<()> {
    let args = Args::parse();
    match args.command {
        Commands::Openat2 { path, flags } => handle_openat2(path, flags),
        Commands::Rename { src, dst } => handle_rename(src, dst),
        Commands::Access { path, mode } => handle_access(path, mode),
        Commands::Utime { path, secs } => handle_utime(path, secs),
        Commands::CloseRange { first, last, flags } => handle_close_range(first, last, flags),
        Commands::Ebadf { syscall } => handle_ebadf(syscall),
        Commands::Fstat { path } => handle_fstat(path),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_args_parse_openat2() {
        let args = Args::try_parse_from(["test-helper", "openat2", "/tmp/test.txt", "66"]).unwrap();
        match args.command {
            Commands::Openat2 { path, flags } => {
                assert_eq!(path, "/tmp/test.txt");
                assert_eq!(flags, "66");
            }
            _ => panic!("Expected Openat2 command"),
        }
    }

    #[test]
    fn test_args_parse_openat2_with_kebab() {
        let args = Args::try_parse_from(["test-helper", "openat2", "/tmp/test.txt", "66"]).unwrap();
        match args.command {
            Commands::Openat2 { .. } => {}
            _ => panic!("Expected Openat2 command"),
        }
    }

    #[test]
    fn test_args_parse_rename() {
        let args = Args::try_parse_from(["test-helper", "rename", "/tmp/src.txt", "/tmp/dst.txt"])
            .unwrap();
        match args.command {
            Commands::Rename { src, dst } => {
                assert_eq!(src, "/tmp/src.txt");
                assert_eq!(dst, "/tmp/dst.txt");
            }
            _ => panic!("Expected Rename command"),
        }
    }

    #[test]
    fn test_args_parse_access() {
        let args = Args::try_parse_from(["test-helper", "access", "/tmp/test.txt", "2"]).unwrap();
        match args.command {
            Commands::Access { path, mode } => {
                assert_eq!(path, "/tmp/test.txt");
                assert_eq!(mode, "2");
            }
            _ => panic!("Expected Access command"),
        }
    }

    #[test]
    fn test_args_parse_utime() {
        let args =
            Args::try_parse_from(["test-helper", "utime", "/tmp/test.txt", "1234567890"]).unwrap();
        match args.command {
            Commands::Utime { path, secs } => {
                assert_eq!(path, "/tmp/test.txt");
                assert_eq!(secs, "1234567890");
            }
            _ => panic!("Expected Utime command"),
        }
    }

    #[test]
    fn test_args_parse_close_range() {
        let args = Args::try_parse_from(["test-helper", "close-range", "100", "110", "0"]).unwrap();
        match args.command {
            Commands::CloseRange { first, last, flags } => {
                assert_eq!(first, 100);
                assert_eq!(last, 110);
                assert_eq!(flags, 0);
            }
            _ => panic!("Expected CloseRange command"),
        }
    }

    #[test]
    fn test_args_parse_close_range_snake_case_alias() {
        let args = Args::try_parse_from(["test-helper", "close_range", "100", "110", "0"]).unwrap();
        match args.command {
            Commands::CloseRange { first, last, flags } => {
                assert_eq!(first, 100);
                assert_eq!(last, 110);
                assert_eq!(flags, 0);
            }
            _ => panic!("Expected CloseRange command"),
        }
    }

    #[test]
    fn test_args_parse_ebadf() {
        let args = Args::try_parse_from(["test-helper", "ebadf", "openat"]).unwrap();
        match args.command {
            Commands::Ebadf { syscall } => {
                assert_eq!(syscall, "openat");
            }
            _ => panic!("Expected Ebadf command"),
        }
    }

    #[test]
    fn test_args_parse_fstat() {
        let args = Args::try_parse_from(["test-helper", "fstat", "/tmp/test.txt"]).unwrap();
        match args.command {
            Commands::Fstat { path } => {
                assert_eq!(path, "/tmp/test.txt");
            }
            _ => panic!("Expected Fstat command"),
        }
    }

    #[test]
    fn test_args_parse_missing_required_args() {
        let result = Args::try_parse_from(["test-helper", "openat2", "/tmp/test.txt"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_args_parse_unknown_command() {
        let result = Args::try_parse_from(["test-helper", "unknown", "arg"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_handle_openat2_invalid_flags() {
        let result = handle_openat2("/tmp/test.txt".to_string(), "invalid".to_string());
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Failed to parse 'flags' as u64"));
    }

    #[test]
    fn test_handle_openat2_no_write_flag() {
        let result = handle_openat2("/tmp/test.txt".to_string(), "0".to_string());
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("openat2 requires O_RDWR or O_WRONLY with O_CREAT"));
    }

    #[test]
    fn test_handle_openat2_no_creat_flag() {
        let flags = (libc::O_RDWR as u64) | 0o10;
        let result = handle_openat2("/tmp/test.txt".to_string(), flags.to_string());
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("openat2 requires O_RDWR or O_WRONLY with O_CREAT"));
    }

    #[test]
    fn test_handle_openat2_null_byte_in_path() {
        let result = handle_openat2("/tmp/test\x00.txt".to_string(), "66".to_string());
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Path contains null byte"));
    }

    #[test]
    fn test_handle_rename_null_byte_in_src() {
        let result = handle_rename("/tmp/test\x00.txt".to_string(), "/tmp/dst.txt".to_string());
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Source path contains null byte"));
    }

    #[test]
    fn test_handle_rename_null_byte_in_dst() {
        let result = handle_rename("/tmp/src.txt".to_string(), "/tmp/test\x00.txt".to_string());
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Destination path contains null byte"));
    }

    #[test]
    fn test_handle_ebadf_unknown_syscall() {
        let result = handle_ebadf("unknown".to_string());
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("unknown syscall for ebadf test: unknown"));
    }

    #[test]
    fn test_handle_utime_invalid_secs() {
        let result = handle_utime("/tmp/test.txt".to_string(), "invalid".to_string());
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Failed to parse 'secs' as i64"));
    }

    #[test]
    fn test_handle_utime_null_byte_in_path() {
        let result = handle_utime("/tmp/test\x00.txt".to_string(), "1234567890".to_string());
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Path contains null byte"));
    }

    #[test]
    fn test_handle_access_invalid_mode() {
        let result = handle_access("/tmp/test.txt".to_string(), "invalid".to_string());
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Failed to parse 'mode' as i32"));
    }

    #[test]
    fn test_handle_access_null_byte_in_path() {
        let result = handle_access("/tmp/test\x00.txt".to_string(), "2".to_string());
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Path contains null byte"));
    }

    #[test]
    fn test_handle_fstat_null_byte_in_path() {
        let result = handle_fstat("/tmp/test\x00.txt".to_string());
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Path contains null byte"));
    }

    #[test]
    fn test_handle_fstat_nonexistent_file() {
        let result = handle_fstat("/tmp/nonexistent_file_test_helper_12345.txt".to_string());
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("open"));
    }

    #[test]
    fn test_handle_rename_real_files() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let src_path = dir.path().join("src.txt");
        let dst_path = dir.path().join("dst.txt");

        fs::write(&src_path, "test content").expect("Failed to write source file");

        let result = handle_rename(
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

    #[test]
    fn test_handle_utime_real_file() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("test.txt");
        fs::write(&file_path, "test content").expect("Failed to write test file");

        let result = handle_utime(
            file_path.to_string_lossy().to_string(),
            "1234567890".to_string(),
        );

        assert!(result.is_ok(), "Utime failed: {:?}", result);
    }

    #[test]
    fn test_handle_close_range_cloexec() {
        let result = handle_close_range(1000, 1100, libc::CLOSE_RANGE_CLOEXEC as i32);
        assert!(
            result.is_ok(),
            "close_range with CLOEXEC failed: {:?}",
            result
        );
    }

    #[test]
    fn test_handle_close_range_unshare() {
        let result = handle_close_range(1000, 1100, libc::CLOSE_RANGE_UNSHARE as i32);
        assert!(
            result.is_ok(),
            "close_range with UNSHARE failed: {:?}",
            result
        );
    }

    #[test]
    fn test_handle_access_real_file_readable() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("test.txt");
        fs::write(&file_path, "test content").expect("Failed to write test file");

        let result = handle_access(file_path.to_string_lossy().to_string(), "4".to_string());

        assert!(result.is_ok(), "access for read failed: {:?}", result);
    }

    #[test]
    fn test_handle_access_real_file_nonexistent() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("nonexistent.txt");

        let result = handle_access(file_path.to_string_lossy().to_string(), "4".to_string());

        assert!(
            result.is_ok(),
            "access for nonexistent file should return error but not crash: {:?}",
            result
        );
    }

    #[test]
    fn test_handle_fstat_real_file() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("test.txt");
        fs::write(&file_path, "test content").expect("Failed to write test file");

        let result = handle_fstat(file_path.to_string_lossy().to_string());

        assert!(result.is_ok(), "fstat failed: {:?}", result);
    }

    #[test]
    fn test_handle_openat2_real_file() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("test.txt");
        fs::write(&file_path, "test content").expect("Failed to write test file");

        let flags = (libc::O_RDWR as u64) | (libc::O_CREAT as u64);
        let result = handle_openat2(file_path.to_string_lossy().to_string(), flags.to_string());

        assert!(result.is_ok(), "openat2 failed: {:?}", result);
    }

    #[test]
    fn test_handle_ebadf_openat() {
        let result = handle_ebadf("openat".to_string());
        assert!(result.is_ok(), "ebadf openat should succeed: {:?}", result);
    }

    #[test]
    fn test_handle_ebadf_unlinkat() {
        let result = handle_ebadf("unlinkat".to_string());
        assert!(
            result.is_ok(),
            "ebadf unlinkat should succeed: {:?}",
            result
        );
    }

    #[test]
    fn test_commands_enum_debug() {
        let openat2 = Commands::Openat2 {
            path: "/tmp/test".to_string(),
            flags: "66".to_string(),
        };
        assert!(format!("{:?}", openat2).contains("Openat2"));
    }

    #[test]
    fn test_args_struct_debug() {
        let args = Args::try_parse_from(["test-helper", "access", "/tmp/test", "2"]).unwrap();
        assert!(format!("{:?}", args).contains("Args"));
    }
}
