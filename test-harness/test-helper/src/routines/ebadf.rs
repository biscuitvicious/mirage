use anyhow::{Context, Result};
use clap::ValueEnum;
use std::fmt::{self, Display, Formatter};
use std::io::Write;

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
#[clap(rename_all = "snake_case")]
pub enum EbadfSyscall {
    Openat,
    Unlinkat,
}

impl Display for EbadfSyscall {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Openat => write!(f, "openat"),
            Self::Unlinkat => write!(f, "unlinkat"),
        }
    }
}

pub fn run(syscall: EbadfSyscall, out: &mut dyn Write) -> Result<()> {
    let dir_fd = 12345;
    let path = std::ffi::CString::new("test.txt").context("Path contains null byte")?;
    unsafe {
        let res = match syscall {
            EbadfSyscall::Openat => libc::syscall(
                libc::SYS_openat,
                dir_fd,
                path.as_ptr(),
                libc::O_RDWR | libc::O_CREAT,
                0o644,
            ),
            EbadfSyscall::Unlinkat => libc::syscall(libc::SYS_unlinkat, dir_fd, path.as_ptr(), 0),
        };
        if res < 0 {
            let err = std::io::Error::last_os_error();
            let errno = err.raw_os_error();
            if errno == Some(libc::EBADF) {
                writeln!(out, "{} EBADF: success", syscall)?;
            } else {
                anyhow::bail!("{} failed with wrong errno: {:?}", syscall, err);
            }
        } else {
            if libc::close(res as i32) < 0 {
                let err = std::io::Error::last_os_error();
                writeln!(out, "close failed: {}", err)?;
            }
            anyhow::bail!("{} succeeded unexpectedly", syscall);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_openat() {
        let mut buf = Vec::new();
        let result = run(EbadfSyscall::Openat, &mut buf);
        assert!(result.is_ok(), "ebadf openat should succeed: {:?}", result);
    }

    #[test]
    fn test_unlinkat() {
        let mut buf = Vec::new();
        let result = run(EbadfSyscall::Unlinkat, &mut buf);
        assert!(
            result.is_ok(),
            "ebadf unlinkat should succeed: {:?}",
            result
        );
    }
}
