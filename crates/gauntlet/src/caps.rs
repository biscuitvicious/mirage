//! Cached kernel-version and host-filesystem/SELinux capability probes.
//!
//! Centralizes guards previously scattered across `crates/mirage/tests/e2e.rs`
//! and individual test files so E2E tests skip cleanly on older kernels (e.g.
//! Android 11 / Linux 5.4) or restricted filesystems (e.g. SELinux blocking
//! `mkfifo` / hard links / `AF_UNIX` binds) without duplicating probe code.

use std::{ffi::CStr, fs, io, path::Path, sync::OnceLock};

use libc::utsname;

/// Host `uname` fields as a 6-element vector matching `[sysname, "localhost",
/// release, version, machine, domainname]`.
pub fn host_uname() -> Vec<String> {
    let mut uts: utsname = unsafe { std::mem::zeroed() };
    unsafe { libc::uname(&mut uts) };

    let mut parts: Vec<String> = [
        uts.sysname,
        uts.release,
        uts.version,
        uts.machine,
        uts.domainname,
    ]
    .into_iter()
    .map(|data| {
        unsafe { CStr::from_ptr(data.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    })
    .collect();

    parts.insert(1, "localhost".into());
    parts
}

/// Parse a Linux `utsname.release` string into `[major, minor, patch]`.
fn parse_kernel_release(release: &str) -> [u32; 3] {
    let mut parts = release.split(['.', '-', '+']).filter_map(|p| {
        let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            None
        } else {
            digits.parse::<u32>().ok()
        }
    });
    [
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    ]
}

/// Guest kernel release as a comparable `[major, minor, patch]` (zero-padded).
/// Cached once per process; the test process runs on the guest kernel (the
/// device itself for Android runs).
pub fn kernel_release() -> [u32; 3] {
    static RELEASE: OnceLock<[u32; 3]> = OnceLock::new();
    *RELEASE.get_or_init(|| parse_kernel_release(&host_uname()[2]))
}

/// True if the guest kernel implements `openat2` (Linux >= 5.6).
pub fn supports_openat2() -> bool {
    kernel_release() >= [5, 6, 0]
}

/// True if the guest kernel implements `close_range` (Linux >= 5.9).
pub fn supports_close_range() -> bool {
    kernel_release() >= [5, 9, 0]
}

/// True if the guest kernel implements `fchmodat2` (Linux >= 6.6).
pub fn supports_fchmodat2() -> bool {
    kernel_release() >= [6, 6, 0]
}

/// True if a raw OS errno represents permission denial (`EACCES` or `EPERM`).
pub fn is_perm_denied(err: Option<i32>) -> bool {
    matches!(err, Some(libc::EACCES | libc::EPERM))
}

/// True if the host permits `mkfifo(2)` inside `dir`.
pub fn allows_mkfifo(dir: impl AsRef<Path>) -> bool {
    let p = dir.as_ref().join(".probe.fifo");
    let Some(s) = p.to_str() else {
        return false;
    };
    let Ok(c) = std::ffi::CString::new(s) else {
        return false;
    };
    let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
    if rc == 0 {
        let _ = fs::remove_file(&p);
        true
    } else {
        !is_perm_denied(io::Error::last_os_error().raw_os_error())
    }
}

/// True if the host permits `mknod(S_IFSOCK)` inside `dir`.
pub fn allows_mknod_sock(dir: impl AsRef<Path>) -> bool {
    let p = dir.as_ref().join(".probe.mknod.sock");
    let Some(s) = p.to_str() else {
        return false;
    };
    let Ok(c) = std::ffi::CString::new(s) else {
        return false;
    };
    let rc = unsafe { libc::mknod(c.as_ptr(), libc::S_IFSOCK | 0o600, 0) };
    if rc == 0 {
        let _ = fs::remove_file(&p);
        true
    } else {
        !is_perm_denied(io::Error::last_os_error().raw_os_error())
    }
}

/// True if the host permits `link(2)` hard links inside `dir`.
pub fn allows_hard_link(dir: impl AsRef<Path>) -> bool {
    let dir = dir.as_ref();
    let src = dir.join(".probe.hl.src");
    let dst = dir.join(".probe.hl.dst");
    if fs::write(&src, b"").is_err() {
        return false;
    }
    let allowed = match fs::hard_link(&src, &dst) {
        Ok(()) => {
            let _ = fs::remove_file(&dst);
            true
        }
        Err(e) => !is_perm_denied(e.raw_os_error()),
    };
    let _ = fs::remove_file(&src);
    allowed
}

/// True if the host permits binding an `AF_UNIX` socket path inside `dir`.
pub fn allows_unix_bind(dir: impl AsRef<Path>) -> bool {
    let p = dir.as_ref().join(".p.sock");
    let Some(s) = p.to_str() else {
        return false;
    };
    let bytes = s.as_bytes();
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() + 1 > addr.sun_path.len() {
        return false;
    }
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return false;
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (i, &b) in bytes.iter().enumerate() {
        addr.sun_path[i] = b as libc::c_char;
    }
    let len = (2 + bytes.len() + 1) as libc::socklen_t;
    let rc = unsafe { libc::bind(fd, (&addr as *const libc::sockaddr_un).cast(), len) };
    let err = if rc < 0 {
        io::Error::last_os_error().raw_os_error()
    } else {
        None
    };
    unsafe { libc::close(fd) };
    let _ = fs::remove_file(&p);
    rc == 0 || !is_perm_denied(err)
}

/// True if the filesystem backing `dir` supports `user.*` extended attributes.
pub fn allows_user_xattr(dir: impl AsRef<Path>) -> bool {
    let p = dir.as_ref().join(".probe.xattr");
    if fs::write(&p, b"").is_err() {
        return false;
    }
    let supported = match p.to_str().and_then(|s| std::ffi::CString::new(s).ok()) {
        Some(c_path) => {
            let val = b"v";
            let rc = unsafe {
                libc::lsetxattr(
                    c_path.as_ptr(),
                    c"user.mirage_probe".as_ptr(),
                    val.as_ptr().cast(),
                    val.len(),
                    0,
                )
            };
            if rc == 0 {
                true
            } else {
                !matches!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(libc::ENOTSUP | libc::EPERM | libc::EACCES)
                )
            }
        }
        None => false,
    };
    let _ = fs::remove_file(&p);
    supported
}

/// True if the filesystem backing `dir` supports `O_TMPFILE`.
pub fn allows_o_tmpfile(dir: impl AsRef<Path>) -> bool {
    const O_TMPFILE_PORTABLE: libc::c_int = libc::O_DIRECTORY | 0o2000_0000;
    let Some(s) = dir.as_ref().to_str() else {
        return false;
    };
    let Ok(c_path) = std::ffi::CString::new(s) else {
        return false;
    };
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            O_TMPFILE_PORTABLE | libc::O_RDWR | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd >= 0 {
        unsafe { libc::close(fd) };
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_kernel_release_variants() {
        assert_eq!(parse_kernel_release("6.8.12-generic"), [6, 8, 12]);
        assert_eq!(parse_kernel_release("5.4"), [5, 4, 0]);
        assert_eq!(parse_kernel_release("6.1.0-rc3+"), [6, 1, 0]);
        assert_eq!(parse_kernel_release("6.12.5-100.fc41.x86_64"), [6, 12, 5]);
        assert_eq!(parse_kernel_release(""), [0, 0, 0]);
    }

    #[test]
    fn test_host_uname_and_kernel_release_shape() {
        let parts = host_uname();
        assert_eq!(parts.len(), 6);
        assert_eq!(parts[1], "localhost");
        assert!(kernel_release()[0] >= 3);
    }

    #[test]
    fn test_is_perm_denied() {
        assert!(is_perm_denied(Some(libc::EACCES)));
        assert!(is_perm_denied(Some(libc::EPERM)));
        assert!(!is_perm_denied(Some(libc::ENOENT)));
        assert!(!is_perm_denied(None));
    }

    #[test]
    fn test_host_fs_probes_on_tempdir_and_missing_dir() {
        let tmp = tempfile::tempdir().unwrap();
        // Smoke-check every probe runs cleanly and cleans up its probe files.
        let _ = allows_mkfifo(tmp.path());
        let _ = allows_mknod_sock(tmp.path());
        #[cfg(not(target_os = "android"))]
        assert!(allows_hard_link(tmp.path()));
        #[cfg(target_os = "android")]
        let _ = allows_hard_link(tmp.path());
        let _ = allows_unix_bind(tmp.path());
        let _ = allows_user_xattr(tmp.path());
        let _ = allows_o_tmpfile(tmp.path());

        let missing = tmp.path().join("does-not-exist");
        assert!(!allows_hard_link(&missing));
        assert!(!allows_user_xattr(&missing));
        assert!(!allows_o_tmpfile(&missing));
        // Overlong AF_UNIX path (> sun_path.len()) returns false cleanly.
        let long_dir = PathBuf::from("/").join("a".repeat(120));
        assert!(!allows_unix_bind(&long_dir));
    }

    use std::path::PathBuf;
}
