use anyhow::{bail, Context, Result};

fn main() -> Result<()> {
    // Security: Only allow test syscalls when running in test mode
    std::env::var("MIRAGE_TEST_MODE")
        .ok()
        .filter(|v| v == "1")
        .context("Test syscalls are only available in test mode (set MIRAGE_TEST_MODE=1)")?;

    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        bail!("Usage: mirage-test-helper <syscall> [args...]");
    }

    let spec = &args[1];
    let syscall_args = &args[2..];

    match spec.as_str() {
        "openat2" => {
            if syscall_args.len() < 2 {
                bail!("openat2 requires path and flags arguments");
            }
            // openat2(path, flags)
            let path = &syscall_args[0];
            let flags = syscall_args[1]
                .parse::<u64>()
                .context("Failed to parse 'flags' as u64")?;
            // O_RDWR (2) or O_WRONLY (1) required for write test
            // O_CREAT (0o100) must also be set to avoid ENOENT for missing files
            if flags & 3 == 0 || flags & (libc::O_CREAT as u64) == 0 {
                bail!("openat2 requires O_RDWR or O_WRONLY flags AND O_CREAT for write test");
            }
            let c_path =
                std::ffi::CString::new(path.as_str()).context("Path contains null byte")?;

            #[repr(C)]
            struct open_how {
                flags: u64,
                mode: u64,
                resolve: u64,
            }
            let how = open_how {
                flags,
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
                if libc::write(fd, "modified".as_ptr() as *const _, 8) < 0 {
                    let err = std::io::Error::last_os_error();
                    libc::close(fd);
                    bail!("write failed: {}", err);
                }
                println!("FD: {}", fd);
                if libc::close(fd) < 0 {
                    let err = std::io::Error::last_os_error();
                    bail!("close failed: {}", err);
                }
            }
        }
        "rename" => {
            if syscall_args.len() < 2 {
                bail!("rename requires src and dst arguments");
            }
            let src = std::ffi::CString::new(syscall_args[0].as_str())
                .context("Source path contains null byte")?;
            let dst = std::ffi::CString::new(syscall_args[1].as_str())
                .context("Destination path contains null byte")?;
            unsafe {
                let res = libc::rename(src.as_ptr(), dst.as_ptr());
                if res < 0 {
                    let err = std::io::Error::last_os_error();
                    bail!("rename failed: {}", err);
                }
            }
        }
        "ebadf" => {
            if syscall_args.is_empty() {
                bail!("ebadf requires syscall name argument (openat or unlinkat)");
            }
            // syscall_args[0] is syscall name: openat or unlinkat
            let sys = &syscall_args[0];
            let dir_fd = 12345;
            let path = std::ffi::CString::new("test.txt").context("Path contains null byte")?;
            unsafe {
                let res = match sys.as_str() {
                    "openat" => libc::syscall(
                        libc::SYS_openat,
                        dir_fd,
                        path.as_ptr(),
                        libc::O_RDWR | libc::O_CREAT,
                        0o644,
                    ),
                    "unlinkat" => libc::syscall(libc::SYS_unlinkat, dir_fd, path.as_ptr(), 0),
                    _ => panic!("unknown syscall for ebadf test"),
                };
                if res < 0 {
                    let err = std::io::Error::last_os_error();
                    let errno = err.raw_os_error();
                    if errno == Some(libc::EBADF) {
                        println!("{} EBADF: success", sys);
                    } else {
                        bail!("{} failed with wrong errno: {:?}", sys, err);
                    }
                } else {
                    if libc::close(res as i32) < 0 {
                        let err = std::io::Error::last_os_error();
                        eprintln!("close failed: {}", err);
                    }
                    bail!("{} succeeded unexpectedly", sys);
                }
            }
        }
        "utime" => {
            if syscall_args.len() < 2 {
                bail!("utime requires path and secs arguments");
            }
            let path_str = &syscall_args[0];
            let path =
                std::ffi::CString::new(path_str.as_str()).context("Path contains null byte")?;
            let secs = syscall_args[1]
                .parse::<i64>()
                .context("Failed to parse 'secs' as i64")?;
            let times = [
                libc::timespec {
                    tv_sec: secs as _,
                    tv_nsec: 0,
                },
                libc::timespec {
                    tv_sec: secs as _,
                    tv_nsec: 0,
                },
            ];
            unsafe {
                let res = libc::utimensat(
                    libc::AT_FDCWD,
                    path.as_ptr(),
                    times.as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                );
                if res < 0 {
                    let err = std::io::Error::last_os_error();
                    bail!("utimensat failed for {}: {}", path_str, err);
                }
            }
        }
        "close_range" => {
            if syscall_args.len() < 3 {
                bail!("close_range requires first, last, and flags arguments");
            }
            let first: i32 = syscall_args[0]
                .parse()
                .context("Failed to parse 'first' as i32")?;
            let last: i32 = syscall_args[1]
                .parse()
                .context("Failed to parse 'last' as i32")?;
            let flags: i32 = syscall_args[2]
                .parse()
                .context("Failed to parse 'flags' as i32")?;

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
        }
        _ => bail!("Unknown test syscall: {}", spec),
    }
    Ok(())
}
