use anyhow::{bail, Context, Result};

fn main() -> Result<()> {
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
            // Check that neither O_RDWR nor O_WRONLY is set (flags & 3 == 0 means bits 0 and 1 are both 0, i.e., O_RDONLY)
            // O_CREAT (0o100) must also be set to avoid ENOENT for missing files
            if flags & 3 == 0 || flags & (libc::O_CREAT as u64) == 0 {
                bail!("openat2 requires O_RDWR or O_WRONLY with O_CREAT for write test");
            }
            let c_path =
                std::ffi::CString::new(path.as_str()).context("Path contains null byte")?;

            #[repr(C)]
            #[allow(non_camel_case_types)]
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
        "access" => {
            if syscall_args.len() < 2 {
                bail!("access requires path and mode arguments");
            }
            let path = &syscall_args[0];
            let mode = syscall_args[1]
                .parse::<i32>()
                .context("Failed to parse 'mode' as i32")?;
            let c_path =
                std::ffi::CString::new(path.as_str()).context("Path contains null byte")?;

            unsafe {
                let res = libc::faccessat(libc::AT_FDCWD, c_path.as_ptr(), mode, 0);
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
        }
        "fstat" => {
            if syscall_args.len() < 1 {
                bail!("fstat requires path argument");
            }
            // fstat(path) - opens path and calls fstat on the fd
            let path = &syscall_args[0];
            let c_path =
                std::ffi::CString::new(path.as_str()).context("Path contains null byte")?;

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
        }
        _ => bail!("Unknown test syscall: {}", spec),
    }
    Ok(())
}
