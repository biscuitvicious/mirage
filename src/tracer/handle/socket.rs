use std::{
    borrow::Cow,
    ffi::OsStr,
    fs,
    io::{Cursor, Write},
    ops::ControlFlow,
    os::unix::ffi::OsStrExt,
    path::Path,
};

use anyhow::Result;
use nix::errno::Errno;
use tracing::{debug, info};
use util::err::IntoNixErrno;

use crate::{
    registry::generated::Sysnr::*,
    tracee::registers::EntryStop,
    tracer::{
        thread::TracedThread,
        vfs::{Intent, Links},
        work_state::CurrentSyscall,
    },
};

/// Maximum length of `sockaddr_un.sun_path` on Linux (`UNIX_PATH_MAX`).
const UNIX_PATH_MAX: usize = 108;

/// Encodes `path_bytes` into a Linux `struct sockaddr_un` buffer (`AF_UNIX`),
/// returning `(buffer, addrlen)`. Returns `Err(Errno::ENAMETOOLONG)` if
/// `path_bytes.len() > UNIX_PATH_MAX`.
fn encode_sockaddr_un(
    path_bytes: &[u8],
) -> std::result::Result<([u8; 2 + UNIX_PATH_MAX], usize), Errno> {
    if path_bytes.len() > UNIX_PATH_MAX {
        return Err(Errno::ENAMETOOLONG);
    }
    let mut buf = [0u8; 2 + UNIX_PATH_MAX];
    buf[0..2].copy_from_slice(&(libc::AF_UNIX as u16).to_ne_bytes());
    buf[2..2 + path_bytes.len()].copy_from_slice(path_bytes);
    let addrlen = if path_bytes.len() < UNIX_PATH_MAX {
        2 + path_bytes.len() + 1
    } else {
        2 + UNIX_PATH_MAX
    };
    Ok((buf, addrlen))
}

/// Translates filesystem-backed `AF_UNIX` `sockaddr_un.sun_path` arguments for
/// `bind(2)` and `connect(2)` through Mirage's VFS.
///
/// Non-`AF_UNIX` sockets (`AF_INET`, `AF_INET6`, `AF_NETLINK`, ...), unnamed
/// sockets (`addrlen == 2`), and Linux abstract namespace sockets
/// (`sun_path[0] == 0`) pass straight through untouched.
pub fn af_unix_entry(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    let addr_ptr = syscall.args[1];
    let addrlen = syscall.args[2] as usize;
    if addr_ptr == 0 || addrlen < 2 {
        return Ok(ControlFlow::Continue(()));
    }

    let Some(family_bytes) =
        super::try_guest_entry(thread, syscall, |mem| mem.read_bytes(addr_ptr, 2))?
    else {
        return Ok(ControlFlow::Break(()));
    };
    let family = u16::from_ne_bytes([family_bytes[0], family_bytes[1]]);
    if family != libc::AF_UNIX as u16 || addrlen == 2 {
        return Ok(ControlFlow::Continue(()));
    }

    let raw_len = (addrlen - 2).min(UNIX_PATH_MAX);
    let Some(raw) =
        super::try_guest_entry(thread, syscall, |mem| mem.read_bytes(addr_ptr + 2, raw_len))?
    else {
        return Ok(ControlFlow::Break(()));
    };

    // Linux abstract namespace socket (`\0name`): not filesystem-backed.
    if raw.is_empty() || raw[0] == 0 {
        return Ok(ControlFlow::Continue(()));
    }

    let path_end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let raw_path = &raw[..path_end];
    if raw_path.is_empty() {
        return Ok(ControlFlow::Continue(()));
    }

    let original_path = Path::new(OsStr::from_bytes(raw_path));
    let guest_path = super::path::resolve_guest_path(thread, original_path, None)?;

    let (intent, links) = if syscall.nr == bind {
        (Intent::Write, Links::Stop)
    } else {
        (Intent::Read, Links::Follow)
    };

    let cwd = thread.env.lock().cwd.clone();
    let resolved = match thread.vfs.lock().resolve(&guest_path, intent, links, &cwd) {
        Ok(r) => r,
        Err(e) => {
            debug!(
                syscall = %syscall.nr,
                ?guest_path,
                error = ?e,
                "AF_UNIX VFS resolve error, suppressing with errno"
            );
            super::suppress(thread, syscall, Err(e.into_nix()))?;
            return Ok(ControlFlow::Break(()));
        }
    };

    thread.vfs.lock().commit(&resolved.mutations)?;

    if resolved.suppress_syscall {
        let errno = if syscall.nr == bind {
            Errno::EADDRINUSE
        } else {
            Errno::ECONNREFUSED
        };
        debug!(
            syscall = %syscall.nr,
            ?guest_path,
            ?errno,
            "AF_UNIX target is virtual ancestor, suppressing"
        );
        super::suppress(thread, syscall, Err(errno))?;
        return Ok(ControlFlow::Break(()));
    }

    if !resolved.is_mount_transformed && resolved.host_path == original_path {
        return Ok(ControlFlow::Continue(()));
    }

    // Fit the resolved host path into `UNIX_PATH_MAX` (108 bytes). If the
    // absolute host path exceeds 108 bytes, try expressing it relative to the
    // tracee's real host CWD before failing with ENAMETOOLONG.
    let wire_path: Cow<'_, Path> = {
        let abs = resolved.host_path.as_path();
        if abs.as_os_str().as_bytes().len() <= UNIX_PATH_MAX {
            Cow::Borrowed(abs)
        } else {
            let mut proc_buf = [0u8; 32];
            let mut cursor = Cursor::new(&mut proc_buf[..]);
            write!(cursor, "/proc/{}/cwd", thread.pid.as_raw())
                .expect("/proc/<pid>/cwd fits in 32 bytes");
            let len = cursor.position() as usize;
            let proc_cwd = Path::new(OsStr::from_bytes(&proc_buf[..len]));
            if let Ok(host_cwd) = fs::read_link(proc_cwd)
                && let Ok(rel) = abs.strip_prefix(&host_cwd)
                && !rel.as_os_str().is_empty()
                && rel.as_os_str().as_bytes().len() <= UNIX_PATH_MAX
            {
                Cow::Owned(rel.to_path_buf())
            } else {
                Cow::Borrowed(abs)
            }
        }
    };
    let wire_bytes = wire_path.as_os_str().as_bytes();

    let (sockaddr_buf, new_addrlen) = match encode_sockaddr_un(wire_bytes) {
        Ok(v) => v,
        Err(errno) => {
            debug!(
                syscall = %syscall.nr,
                host_path = ?resolved.host_path,
                len = wire_bytes.len(),
                "AF_UNIX resolved host path exceeds UNIX_PATH_MAX (108), suppressing with ENAMETOOLONG"
            );
            super::suppress(thread, syscall, Err(errno))?;
            return Ok(ControlFlow::Break(()));
        }
    };

    let allocation = super::scratch::allocate_scratch_memory(thread, syscall, new_addrlen)?;
    thread
        .tracee
        .memory
        .write_bytes(*allocation, &sockaddr_buf[..new_addrlen])?;

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    regs.with(|r| {
        r.syscall.args[1] = *allocation;
        r.syscall.args[2] = new_addrlen as u64;
    })?;

    info!(
        syscall = %syscall.nr,
        ?original_path,
        host_path = ?resolved.host_path,
        new_addrlen,
        "AF_UNIX sockaddr_un rewritten"
    );

    Ok(ControlFlow::Continue(()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_sockaddr_un_bounds() {
        let (buf, len) = encode_sockaddr_un(b"/tmp/s.sock").unwrap();
        assert_eq!(len, 2 + 11 + 1);
        assert_eq!(u16::from_ne_bytes([buf[0], buf[1]]), libc::AF_UNIX as u16);
        assert_eq!(&buf[2..13], b"/tmp/s.sock");
        assert_eq!(buf[13], 0);

        let exact_107 = vec![b'a'; 107];
        let (buf, len) = encode_sockaddr_un(&exact_107).unwrap();
        assert_eq!(len, 110);
        assert_eq!(buf[109], 0);

        let exact_108 = vec![b'b'; 108];
        let (buf, len) = encode_sockaddr_un(&exact_108).unwrap();
        assert_eq!(len, 110);
        assert_eq!(&buf[2..110], exact_108.as_slice());

        let too_long = vec![b'c'; 109];
        assert_eq!(encode_sockaddr_un(&too_long), Err(Errno::ENAMETOOLONG));
    }
}
