use std::{
    borrow::Cow,
    ffi::OsStr,
    fs,
    io::{Cursor, ErrorKind, Write},
    mem,
    ops::ControlFlow,
    os::unix::ffi::OsStrExt,
    path::Path,
};

use anyhow::Result;
use nix::{errno::Errno, unistd::Pid};
use tracing::{debug, info};
use util::err::IntoNixErrno;

use crate::{
    registry::generated::Sysnr::*,
    tracee::registers::EntryStop,
    tracer::{
        thread::TracedThread,
        vfs::{Intent, Links, mask_host_path, try_mask_host_path},
        work_state::{CurrentSyscall, PendingUnixBind, SendmmsgRewrite},
    },
};

/// Maximum length of `sockaddr_un.sun_path` on Linux (`UNIX_PATH_MAX`).
const UNIX_PATH_MAX: usize = 108;

/// Maximum socket address length accepted by Linux `move_addr_to_kernel`
/// (`sizeof(struct sockaddr_storage)`).
const MAX_SOCK_ADDR: usize = 128;

/// Linux `UIO_MAXIOV` cap applied by `sendmmsg`/`recvmmsg`.
const MAX_MMSG_VLEN: usize = 1024;

/// Maximum control-message buffer read during `SCM_RIGHTS` FD tracking.
const MAX_CMSG_INSPECT: usize = 64 * 1024;

/// Size of Linux `struct ucred { pid: i32, uid: u32, gid: u32 }`.
const UCRED_SIZE: usize = 12;

/// Linux `CAP_SYS_ADMIN` bit index.
const CAP_SYS_ADMIN: u32 = 21;

/// Kernel-ABI `struct mmsghdr` layout on 64-bit Linux (portable across glibc,
/// musl, and Android Bionic).
#[repr(C)]
struct LinuxMmsghdr {
    msg_hdr: libc::msghdr,
    msg_len: libc::c_uint,
}

const MSGHDR_SIZE: usize = mem::size_of::<libc::msghdr>();
const OFF_MSG_NAME: usize = mem::offset_of!(libc::msghdr, msg_name);
const OFF_MSG_NAMELEN: usize = mem::offset_of!(libc::msghdr, msg_namelen);
const OFF_MSG_CONTROL: usize = mem::offset_of!(libc::msghdr, msg_control);
const OFF_MSG_CONTROLLEN: usize = mem::offset_of!(libc::msghdr, msg_controllen);

const MMSGHDR_SIZE: usize = mem::size_of::<LinuxMmsghdr>();
const OFF_MMSG_LEN: usize = mem::offset_of!(LinuxMmsghdr, msg_len);

const CMSGHDR_SIZE: usize = mem::size_of::<libc::cmsghdr>();
const OFF_CMSG_LEN: usize = mem::offset_of!(libc::cmsghdr, cmsg_len);
const OFF_CMSG_LEVEL: usize = mem::offset_of!(libc::cmsghdr, cmsg_level);
const OFF_CMSG_TYPE: usize = mem::offset_of!(libc::cmsghdr, cmsg_type);

#[inline]
fn cmsg_align(len: usize) -> Option<usize> {
    let align = mem::size_of::<usize>();
    len.checked_add(align - 1).map(|n| n & !(align - 1))
}

#[inline]
fn read_u32_at(buf: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap())
}

#[inline]
fn read_u64_at(buf: &[u8], offset: usize) -> u64 {
    u64::from_ne_bytes(buf[offset..offset + 8].try_into().unwrap())
}

#[inline]
fn write_u32_at(buf: &mut [u8], offset: usize, val: u32) {
    buf[offset..offset + 4].copy_from_slice(&val.to_ne_bytes());
}

#[inline]
fn write_u64_at(buf: &mut [u8], offset: usize, val: u64) {
    buf[offset..offset + 8].copy_from_slice(&val.to_ne_bytes());
}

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

/// Parses `"socket:[12345]"` from `/proc/<pid>/fd/<n>` into `Some(12345)`.
fn parse_socket_inode(target: &OsStr) -> Option<u64> {
    let bytes = target.as_bytes();
    let inner = bytes.strip_prefix(b"socket:[")?.strip_suffix(b"]")?;
    std::str::from_utf8(inner).ok()?.parse::<u64>().ok()
}

/// Checks `/proc/<pid>/net/unix` to determine whether `socket_ino` belongs to
/// an `AF_UNIX` socket. Returns `None` if `/proc/<pid>/net/unix` cannot be
/// read (e.g. SELinux on Android).
fn is_unix_socket_inode(pid: Pid, socket_ino: u64) -> Option<bool> {
    let mut path_buf = [0u8; 32];
    let mut cursor = Cursor::new(&mut path_buf[..]);
    write!(cursor, "/proc/{}/net/unix", pid.as_raw()).ok()?;
    let len = cursor.position() as usize;
    let proc_path = Path::new(OsStr::from_bytes(&path_buf[..len]));
    let contents = fs::read_to_string(proc_path).ok()?;
    // Format: "Num RefCount Protocol Flags Type St Inode Path"
    for line in contents.lines().skip(1) {
        if let Some(ino_str) = line.split_whitespace().nth(6)
            && ino_str.parse::<u64>().ok() == Some(socket_ino)
        {
            return Some(true);
        }
    }
    Some(false)
}

/// Parses all file descriptors carried in `SOL_SOCKET` / `SCM_RIGHTS` control
/// messages inside a raw `msg_control` buffer.
fn parse_scm_rights_fds(ctrl_bytes: &[u8]) -> Vec<i32> {
    let mut fds = Vec::new();
    let mut offset = 0usize;
    let hdr_aligned = cmsg_align(CMSGHDR_SIZE).unwrap_or(CMSGHDR_SIZE);

    while offset + CMSGHDR_SIZE <= ctrl_bytes.len() {
        let cmsg_len = read_u64_at(ctrl_bytes, offset + OFF_CMSG_LEN) as usize;
        if cmsg_len < CMSGHDR_SIZE || cmsg_len > ctrl_bytes.len() - offset {
            break;
        }
        let cmsg_level = read_u32_at(ctrl_bytes, offset + OFF_CMSG_LEVEL) as i32;
        let cmsg_type = read_u32_at(ctrl_bytes, offset + OFF_CMSG_TYPE) as i32;

        if cmsg_level == libc::SOL_SOCKET && cmsg_type == libc::SCM_RIGHTS && cmsg_len > hdr_aligned
        {
            let data = &ctrl_bytes[offset + hdr_aligned..offset + cmsg_len];
            for chunk in data.as_chunks::<{ mem::size_of::<i32>() }>().0 {
                fds.push(i32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
        }

        let Some(step) = cmsg_align(cmsg_len) else {
            break;
        };
        if step == 0 {
            break;
        }
        offset = match offset.checked_add(step) {
            Some(next) => next,
            None => break,
        };
    }

    fds
}

/// Rewrites `SOL_SOCKET` / `SCM_CREDENTIALS` `struct ucred` payloads in place
/// inside a received `msg_control` buffer. Returns `true` if any byte changed.
fn rewrite_recv_scm_credentials_cmsg(
    ctrl_bytes: &mut [u8],
    mut translate: impl FnMut(i32, u32, u32) -> (i32, u32, u32),
) -> bool {
    let mut modified = false;
    let mut offset = 0usize;
    let hdr_aligned = cmsg_align(CMSGHDR_SIZE).unwrap_or(CMSGHDR_SIZE);

    while offset + CMSGHDR_SIZE <= ctrl_bytes.len() {
        let cmsg_len = read_u64_at(ctrl_bytes, offset + OFF_CMSG_LEN) as usize;
        if cmsg_len < CMSGHDR_SIZE || cmsg_len > ctrl_bytes.len() - offset {
            break;
        }
        let cmsg_level = read_u32_at(ctrl_bytes, offset + OFF_CMSG_LEVEL) as i32;
        let cmsg_type = read_u32_at(ctrl_bytes, offset + OFF_CMSG_TYPE) as i32;

        if cmsg_level == libc::SOL_SOCKET
            && cmsg_type == libc::SCM_CREDENTIALS
            && cmsg_len >= hdr_aligned + UCRED_SIZE
        {
            let data_off = offset + hdr_aligned;
            let pid = read_u32_at(ctrl_bytes, data_off) as i32;
            let uid = read_u32_at(ctrl_bytes, data_off + 4);
            let gid = read_u32_at(ctrl_bytes, data_off + 8);
            let (new_pid, new_uid, new_gid) = translate(pid, uid, gid);
            if (new_pid, new_uid, new_gid) != (pid, uid, gid) {
                write_u32_at(ctrl_bytes, data_off, new_pid as u32);
                write_u32_at(ctrl_bytes, data_off + 4, new_uid);
                write_u32_at(ctrl_bytes, data_off + 8, new_gid);
                modified = true;
            }
        }

        let Some(step) = cmsg_align(cmsg_len) else {
            break;
        };
        if step == 0 {
            break;
        }
        offset = match offset.checked_add(step) {
            Some(next) => next,
            None => break,
        };
    }

    modified
}

/// Validates outbound `SOL_SOCKET` / `SCM_CREDENTIALS` payloads against the
/// caller's virtual credentials and rewrites them to real host self credentials
/// so the unprivileged host kernel accepts `sendmsg`/`sendmmsg`.
fn rewrite_send_scm_credentials_cmsg_raw(
    ctrl_bytes: &mut [u8],
    is_privileged: bool,
    caller_pid: i32,
    allowed_uids: [u32; 3],
    allowed_gids: [u32; 3],
    host_self: (i32, u32, u32),
) -> std::result::Result<bool, Errno> {
    let mut modified = false;
    let mut offset = 0usize;
    let hdr_aligned = cmsg_align(CMSGHDR_SIZE).unwrap_or(CMSGHDR_SIZE);

    while offset + CMSGHDR_SIZE <= ctrl_bytes.len() {
        let cmsg_len = read_u64_at(ctrl_bytes, offset + OFF_CMSG_LEN) as usize;
        if cmsg_len < CMSGHDR_SIZE || cmsg_len > ctrl_bytes.len() - offset {
            break;
        }
        let cmsg_level = read_u32_at(ctrl_bytes, offset + OFF_CMSG_LEVEL) as i32;
        let cmsg_type = read_u32_at(ctrl_bytes, offset + OFF_CMSG_TYPE) as i32;

        if cmsg_level == libc::SOL_SOCKET
            && cmsg_type == libc::SCM_CREDENTIALS
            && cmsg_len >= hdr_aligned + UCRED_SIZE
        {
            let data_off = offset + hdr_aligned;
            let req_pid = read_u32_at(ctrl_bytes, data_off) as i32;
            let req_uid = read_u32_at(ctrl_bytes, data_off + 4);
            let req_gid = read_u32_at(ctrl_bytes, data_off + 8);
            if !is_privileged {
                let pid_ok = req_pid == 0 || req_pid == caller_pid;
                let uid_ok = req_uid == u32::MAX || allowed_uids.contains(&req_uid);
                let gid_ok = req_gid == u32::MAX || allowed_gids.contains(&req_gid);
                if !pid_ok || !uid_ok || !gid_ok {
                    return Err(Errno::EPERM);
                }
            }
            let (host_pid, host_euid, host_egid) = host_self;
            if (req_pid, req_uid, req_gid) != (host_pid, host_euid, host_egid) {
                write_u32_at(ctrl_bytes, data_off, host_pid as u32);
                write_u32_at(ctrl_bytes, data_off + 4, host_euid);
                write_u32_at(ctrl_bytes, data_off + 8, host_egid);
                modified = true;
            }
        }

        let Some(step) = cmsg_align(cmsg_len) else {
            break;
        };
        if step == 0 {
            break;
        }
        offset = match offset.checked_add(step) {
            Some(next) => next,
            None => break,
        };
    }

    Ok(modified)
}

fn rewrite_send_scm_credentials_cmsg(
    ctrl_bytes: &mut [u8],
    thread: &TracedThread,
) -> std::result::Result<bool, Errno> {
    let caller_pid = thread
        .env
        .pid_map
        .as_ref()
        .and_then(|pm| pm.lock().guest_tgid_of_host(thread.pid.as_raw()))
        .unwrap_or(thread.tgid);
    let (is_privileged, allowed_uids, allowed_gids) = {
        let id = thread.env.identity.lock();
        let priv_ok = id.euid == 0 || (id.caps.effective & (1u64 << CAP_SYS_ADMIN)) != 0;
        (
            priv_ok,
            [id.ruid, id.euid, id.suid],
            [id.rgid, id.egid, id.sgid],
        )
    };
    // SAFETY: `geteuid`/`getegid` are infallible read-only queries.
    let (host_euid, host_egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    rewrite_send_scm_credentials_cmsg_raw(
        ctrl_bytes,
        is_privileged,
        caller_pid,
        allowed_uids,
        allowed_gids,
        (thread.tgid, host_euid, host_egid),
    )
}

enum UnixSockaddrRewrite {
    Passthrough,
    Suppressed,
    Rewritten {
        buf: [u8; 2 + UNIX_PATH_MAX],
        len: usize,
        bind_record: Option<PendingUnixBind>,
    },
}

/// Validates and translates a guest `struct sockaddr_un` pointer for `bind`,
/// `connect`, `sendto`, `sendmsg`, or `sendmmsg`.
fn resolve_unix_sockaddr_entry(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    is_bind: bool,
    sockfd: u64,
    addr_ptr: u64,
    addrlen_raw: u64,
) -> Result<UnixSockaddrRewrite> {
    if addr_ptr == 0 || addrlen_raw == 0 {
        return Ok(UnixSockaddrRewrite::Passthrough);
    }

    let addrlen_i32 = addrlen_raw as i32;
    if addrlen_i32 < 0 || (addrlen_i32 as usize) > MAX_SOCK_ADDR {
        // Kernel `move_addr_to_kernel` rejects with EINVAL before touching addr_ptr.
        return Ok(UnixSockaddrRewrite::Passthrough);
    }
    let addrlen = addrlen_i32 as usize;
    if addrlen < 2 {
        return Ok(UnixSockaddrRewrite::Passthrough);
    }

    let Some(family_bytes) = super::try_guest_entry(thread, syscall, |mem| {
        let mut buf = [0u8; 2];
        mem.read_exact_into(addr_ptr, &mut buf)?;
        Ok(buf)
    })?
    else {
        return Ok(UnixSockaddrRewrite::Suppressed);
    };
    let family = u16::from_ne_bytes(family_bytes);
    if family != libc::AF_UNIX as u16 || addrlen == 2 {
        return Ok(UnixSockaddrRewrite::Passthrough);
    }

    // Read the entire caller-supplied sockaddr payload so page-straddling
    // partial reads return EFAULT before checking UNIX_PATH_MAX bounds
    // (matching kernel `move_addr_to_kernel` -> `unix_mkname` order).
    let payload_len = addrlen - 2;
    let Some(raw) = super::try_guest_entry(thread, syscall, |mem| {
        mem.read_bytes_exact(addr_ptr + 2, payload_len)
    })?
    else {
        return Ok(UnixSockaddrRewrite::Suppressed);
    };

    if addrlen > 2 + UNIX_PATH_MAX {
        debug!(
            syscall = %syscall.nr,
            addrlen,
            "AF_UNIX addrlen exceeds sizeof(sockaddr_un), suppressing with EINVAL"
        );
        super::suppress(thread, syscall, Err(Errno::EINVAL))?;
        return Ok(UnixSockaddrRewrite::Suppressed);
    }

    // Linux abstract namespace socket (`\0name`): not filesystem-backed.
    if raw.is_empty() || raw[0] == 0 {
        return Ok(UnixSockaddrRewrite::Passthrough);
    }

    let path_end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let raw_path = &raw[..path_end];
    if raw_path.is_empty() {
        return Ok(UnixSockaddrRewrite::Passthrough);
    }

    let original_path = Path::new(OsStr::from_bytes(raw_path));
    let guest_path = match super::path::resolve_guest_path(thread, original_path, None) {
        Ok(p) => p,
        Err(errno) => {
            super::suppress(thread, syscall, Err(errno))?;
            return Ok(UnixSockaddrRewrite::Suppressed);
        }
    };
    let cwd = thread.env.cwd();

    // For `bind(2)`, validate the socket FD, read-only mount status, and
    // target non-existence BEFORE resolving with Intent::Write / committing
    // any upper-layer mutations (preventing spurious copy-ups on EADDRINUSE,
    // ENOTSOCK, EBADF, or non-AF_UNIX sockets).
    let mut bind_socket_inode: Option<u64> = None;
    if is_bind {
        if thread.env.files.lock().synthetic_fds.contains(&sockfd) {
            super::suppress(thread, syscall, Err(Errno::ENOTSOCK))?;
            return Ok(UnixSockaddrRewrite::Suppressed);
        }

        let mut fd_buf = [0u8; 48];
        let mut cursor = Cursor::new(&mut fd_buf[..]);
        write!(cursor, "/proc/{}/fd/{}", thread.pid.as_raw(), sockfd)
            .expect("/proc/<pid>/fd/<fd> fits in 48 bytes");
        let len = cursor.position() as usize;
        let fd_link = Path::new(OsStr::from_bytes(&fd_buf[..len]));
        match fs::read_link(fd_link) {
            Ok(target) => {
                let Some(ino) = parse_socket_inode(target.as_os_str()) else {
                    super::suppress(thread, syscall, Err(Errno::ENOTSOCK))?;
                    return Ok(UnixSockaddrRewrite::Suppressed);
                };
                bind_socket_inode = Some(ino);
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                super::suppress(thread, syscall, Err(Errno::EBADF))?;
                return Ok(UnixSockaddrRewrite::Suppressed);
            }
            Err(_) => {
                // EACCES / EPERM (e.g. Android SELinux): fall through gracefully.
            }
        }

        // Match Linux `unix_bind_bsd` -> `kern_path_create`: check EROFS first,
        // then check if target already exists (EADDRINUSE).
        match thread.vfs_view().is_read_only(&guest_path, &cwd) {
            Ok(true) => {
                super::suppress(thread, syscall, Err(Errno::EROFS))?;
                return Ok(UnixSockaddrRewrite::Suppressed);
            }
            Err(e) => {
                super::suppress(thread, syscall, Err(e.into_nix()))?;
                return Ok(UnixSockaddrRewrite::Suppressed);
            }
            Ok(false) => {}
        }

        match thread
            .vfs_view()
            .resolve(&guest_path, Intent::Read, Links::Stop, &cwd)
        {
            Ok(existing) => {
                if existing.suppress_syscall
                    || existing
                        .host_path()
                        .is_some_and(|hp| fs::symlink_metadata(hp).is_ok())
                {
                    debug!(
                        ?guest_path,
                        "AF_UNIX bind target already exists, suppressing with EADDRINUSE"
                    );
                    super::suppress(thread, syscall, Err(Errno::EADDRINUSE))?;
                    return Ok(UnixSockaddrRewrite::Suppressed);
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                super::suppress(thread, syscall, Err(e.into_nix()))?;
                return Ok(UnixSockaddrRewrite::Suppressed);
            }
        }
    }

    let (intent, links) = if is_bind {
        (Intent::Create, Links::Stop)
    } else {
        (Intent::Read, Links::Follow)
    };

    let resolved = match thread.vfs_view().resolve(&guest_path, intent, links, &cwd) {
        Ok(r) => r,
        Err(e) => {
            debug!(
                syscall = %syscall.nr,
                ?guest_path,
                error = ?e,
                "AF_UNIX VFS resolve error, suppressing with errno"
            );
            super::suppress(thread, syscall, Err(e.into_nix()))?;
            return Ok(UnixSockaddrRewrite::Suppressed);
        }
    };

    if is_bind
        && !resolved.mutations.is_empty()
        && let Some(ino) = bind_socket_inode
        && is_unix_socket_inode(thread.pid, ino) == Some(false)
    {
        // Non-AF_UNIX socket passed a sockaddr_un: avoid mutating upper dirs
        // and let the kernel return EINVAL / EAFNOSUPPORT.
        return Ok(UnixSockaddrRewrite::Passthrough);
    }

    if let Err(e) = thread.vfs_view().commit(&resolved.mutations) {
        super::suppress(thread, syscall, Err(e.into_nix()))?;
        return Ok(UnixSockaddrRewrite::Suppressed);
    }
    if !resolved.post_mutations.is_empty() {
        syscall.tracked.post_mutations = resolved.post_mutations.clone();
    }

    if resolved.suppress_syscall {
        let errno = if is_bind {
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
        return Ok(UnixSockaddrRewrite::Suppressed);
    }

    let is_mount_transformed = resolved.is_mount_transformed;
    let resolved_host_path = match resolved.try_into_host_path_or(if is_bind {
        libc::EADDRINUSE
    } else {
        libc::ECONNREFUSED
    }) {
        Ok(hp) => hp,
        Err(e) => {
            super::suppress(thread, syscall, Err(e.into_nix()))?;
            return Ok(UnixSockaddrRewrite::Suppressed);
        }
    };

    if !is_mount_transformed && resolved_host_path == original_path {
        return Ok(UnixSockaddrRewrite::Passthrough);
    }

    // Fit the resolved host path into `UNIX_PATH_MAX` (108 bytes). If the
    // absolute host path exceeds 108 bytes, try expressing it relative to the
    // tracee's real host CWD before failing with ENAMETOOLONG.
    let wire_path: Cow<'_, Path> = {
        let abs = resolved_host_path.as_path();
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
                host_path = ?resolved_host_path,
                len = wire_bytes.len(),
                "AF_UNIX resolved host path exceeds UNIX_PATH_MAX (108), suppressing with ENAMETOOLONG"
            );
            super::suppress(thread, syscall, Err(errno))?;
            return Ok(UnixSockaddrRewrite::Suppressed);
        }
    };

    let bind_record = if is_bind {
        let wire_owned = wire_path.into_owned();
        Some(PendingUnixBind {
            wire_path: wire_owned,
            host_path: resolved_host_path,
            guest_path: original_path.to_path_buf(),
        })
    } else {
        None
    };

    Ok(UnixSockaddrRewrite::Rewritten {
        buf: sockaddr_buf,
        len: new_addrlen,
        bind_record,
    })
}

/// Translates filesystem-backed `AF_UNIX` `sockaddr_un.sun_path` arguments for
/// `bind(2)`, `connect(2)`, and `sendto(2)` through Mirage's VFS.
pub fn af_unix_entry(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    let (addr_idx, len_idx) = if syscall.nr == sendto { (4, 5) } else { (1, 2) };
    let is_bind = syscall.nr == bind;
    let sockfd = syscall.args[0];
    let addr_ptr = syscall.args[addr_idx];
    let addrlen_raw = syscall.args[len_idx];

    match resolve_unix_sockaddr_entry(thread, syscall, is_bind, sockfd, addr_ptr, addrlen_raw)? {
        UnixSockaddrRewrite::Passthrough => Ok(ControlFlow::Continue(())),
        UnixSockaddrRewrite::Suppressed => Ok(ControlFlow::Break(())),
        UnixSockaddrRewrite::Rewritten {
            buf,
            len,
            bind_record,
        } => {
            let allocation = super::scratch::allocate_scratch_memory(thread, syscall, len)?;
            thread.tracee.memory.write_bytes(*allocation, &buf[..len])?;

            let regs = thread.tracee.registers.load::<EntryStop>()?;
            regs.with(|r| {
                r.syscall.args[addr_idx] = *allocation;
                r.syscall.args[len_idx] = len as u64;
            })?;

            if let Some(rec) = bind_record {
                syscall.tracked.unix_bind = Some(rec);
            }

            info!(
                syscall = %syscall.nr,
                new_addrlen = len,
                "AF_UNIX sockaddr_un rewritten"
            );
            Ok(ControlFlow::Continue(()))
        }
    }
}

/// Records the forward-tracked `host/wire -> guest` mapping when `bind(2)`
/// succeeds so `getsockname`/`getpeername`/`accept*`/`recv*` can recover the
/// exact guest `sun_path`.
pub fn bind_exit(thread: &mut TracedThread, syscall: &mut CurrentSyscall) {
    if let Some(rec) = syscall.tracked.unix_bind.take()
        && syscall.result == Ok(0)
    {
        let mut vfs = thread.vfs_view();
        vfs.unix_socket_paths
            .insert(rec.wire_path, rec.guest_path.clone());
        vfs.unix_socket_paths.insert(rec.host_path, rec.guest_path);
    }
}

/// Translates `msg->msg_name` (for filesystem `AF_UNIX` sockets) and
/// `SOL_SOCKET`/`SCM_CREDENTIALS` ancillary messages for `sendmsg(2)`. Copies
/// `struct msghdr` (and any rewritten buffers) into scratch memory so
/// read-only caller structs are never mutated in place.
pub fn sendmsg_entry(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    let msg_ptr = syscall.args[1];
    if msg_ptr == 0 {
        return Ok(ControlFlow::Continue(()));
    }

    let Some(mut msg_bytes) = super::try_guest_entry(thread, syscall, |mem| {
        let mut b = [0u8; MSGHDR_SIZE];
        mem.read_exact_into(msg_ptr, &mut b)?;
        Ok(b)
    })?
    else {
        return Ok(ControlFlow::Break(()));
    };

    let msg_name = read_u64_at(&msg_bytes, OFF_MSG_NAME);
    let msg_namelen = read_u32_at(&msg_bytes, OFF_MSG_NAMELEN);
    let name_rw = if msg_name != 0 && msg_namelen != 0 {
        match resolve_unix_sockaddr_entry(
            thread,
            syscall,
            false,
            syscall.args[0],
            msg_name,
            msg_namelen as u64,
        )? {
            UnixSockaddrRewrite::Passthrough => None,
            UnixSockaddrRewrite::Suppressed => return Ok(ControlFlow::Break(())),
            UnixSockaddrRewrite::Rewritten { buf, len, .. } => Some((buf, len)),
        }
    } else {
        None
    };

    let msg_control = read_u64_at(&msg_bytes, OFF_MSG_CONTROL);
    let msg_controllen = read_u64_at(&msg_bytes, OFF_MSG_CONTROLLEN) as usize;
    let ctrl_rw = if msg_control != 0 && (CMSGHDR_SIZE..=MAX_CMSG_INSPECT).contains(&msg_controllen)
    {
        let Some(mut ctrl_bytes) = super::try_guest_entry(thread, syscall, |mem| {
            mem.read_bytes_exact(msg_control, msg_controllen)
                .map_err(|_| Errno::EFAULT)
        })?
        else {
            return Ok(ControlFlow::Break(()));
        };
        match rewrite_send_scm_credentials_cmsg(&mut ctrl_bytes, thread) {
            Ok(true) => Some(ctrl_bytes),
            Ok(false) => None,
            Err(errno) => {
                super::suppress(thread, syscall, Err(errno))?;
                return Ok(ControlFlow::Break(()));
            }
        }
    } else {
        None
    };

    if name_rw.is_none() && ctrl_rw.is_none() {
        return Ok(ControlFlow::Continue(()));
    }

    let mut combined = Vec::with_capacity(
        MSGHDR_SIZE
            + name_rw.as_ref().map_or(0, |(_, l)| *l)
            + ctrl_rw.as_ref().map_or(0, |c| c.len() + 8),
    );
    combined.extend_from_slice(&msg_bytes);

    let name_off = name_rw.as_ref().map(|(buf, len)| {
        let off = combined.len();
        combined.extend_from_slice(&buf[..*len]);
        (off, *len)
    });
    let ctrl_off = ctrl_rw.as_ref().map(|ctrl| {
        let aligned = cmsg_align(combined.len()).unwrap_or(combined.len());
        combined.resize(aligned, 0);
        let off = combined.len();
        combined.extend_from_slice(ctrl);
        off
    });

    let allocation = super::scratch::allocate_scratch_memory(thread, syscall, combined.len())?;
    if let Some((off, len)) = name_off {
        write_u64_at(&mut msg_bytes, OFF_MSG_NAME, *allocation + off as u64);
        write_u32_at(&mut msg_bytes, OFF_MSG_NAMELEN, len as u32);
    }
    if let Some(off) = ctrl_off {
        write_u64_at(&mut msg_bytes, OFF_MSG_CONTROL, *allocation + off as u64);
    }
    combined[..MSGHDR_SIZE].copy_from_slice(&msg_bytes);
    thread.tracee.memory.write_bytes(*allocation, &combined)?;

    let scratch_ptr = *allocation;
    super::rewrite_entry_args(thread, syscall, |args| args[1] = scratch_ptr)?;

    info!(
        rewrote_name = name_off.is_some(),
        rewrote_ctrl = ctrl_off.is_some(),
        "AF_UNIX sendmsg rewritten"
    );
    Ok(ControlFlow::Continue(()))
}

/// Translates `msgvec[i].msg_hdr.msg_name` and `SCM_CREDENTIALS` control
/// messages for `sendmmsg(2)` when any message requires virtualization.
pub fn sendmmsg_entry(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    let msgvec_ptr = syscall.args[1];
    let vlen = (syscall.args[2] as usize).min(MAX_MMSG_VLEN);
    if msgvec_ptr == 0 || vlen == 0 {
        return Ok(ControlFlow::Continue(()));
    }

    let mut entries: Vec<[u8; MMSGHDR_SIZE]> = Vec::with_capacity(vlen);
    let mut name_rewrites: Vec<Option<([u8; 2 + UNIX_PATH_MAX], usize)>> = Vec::with_capacity(vlen);
    let mut ctrl_rewrites: Vec<Option<Vec<u8>>> = Vec::with_capacity(vlen);
    let mut any_rewritten = false;

    for i in 0..vlen {
        let entry_ptr = msgvec_ptr + (i * MMSGHDR_SIZE) as u64;
        let Some(entry_bytes) = super::try_guest_entry(thread, syscall, |mem| {
            let mut b = [0u8; MMSGHDR_SIZE];
            mem.read_exact_into(entry_ptr, &mut b)?;
            Ok(b)
        })?
        else {
            return Ok(ControlFlow::Break(()));
        };

        let msg_name = read_u64_at(&entry_bytes, OFF_MSG_NAME);
        let msg_namelen = read_u32_at(&entry_bytes, OFF_MSG_NAMELEN);
        let rw = if msg_name != 0 && msg_namelen != 0 {
            match resolve_unix_sockaddr_entry(
                thread,
                syscall,
                false,
                syscall.args[0],
                msg_name,
                msg_namelen as u64,
            )? {
                UnixSockaddrRewrite::Passthrough => None,
                UnixSockaddrRewrite::Suppressed => return Ok(ControlFlow::Break(())),
                UnixSockaddrRewrite::Rewritten { buf, len, .. } => {
                    any_rewritten = true;
                    Some((buf, len))
                }
            }
        } else {
            None
        };

        let msg_control = read_u64_at(&entry_bytes, OFF_MSG_CONTROL);
        let msg_controllen = read_u64_at(&entry_bytes, OFF_MSG_CONTROLLEN) as usize;
        let crw = if msg_control != 0 && (CMSGHDR_SIZE..=MAX_CMSG_INSPECT).contains(&msg_controllen)
        {
            let Some(mut ctrl_bytes) = super::try_guest_entry(thread, syscall, |mem| {
                mem.read_bytes_exact(msg_control, msg_controllen)
                    .map_err(|_| Errno::EFAULT)
            })?
            else {
                return Ok(ControlFlow::Break(()));
            };
            match rewrite_send_scm_credentials_cmsg(&mut ctrl_bytes, thread) {
                Ok(true) => {
                    any_rewritten = true;
                    Some(ctrl_bytes)
                }
                Ok(false) => None,
                Err(errno) => {
                    super::suppress(thread, syscall, Err(errno))?;
                    return Ok(ControlFlow::Break(()));
                }
            }
        } else {
            None
        };

        entries.push(entry_bytes);
        name_rewrites.push(rw);
        ctrl_rewrites.push(crw);
    }

    if !any_rewritten {
        return Ok(ControlFlow::Continue(()));
    }

    let vec_bytes = vlen * MMSGHDR_SIZE;
    let extra_bytes: usize = name_rewrites
        .iter()
        .filter_map(|r| r.map(|(_, l)| l))
        .sum::<usize>()
        + ctrl_rewrites
            .iter()
            .filter_map(|r| r.as_ref().map(|c| c.len() + 8))
            .sum::<usize>();
    let mut combined = Vec::with_capacity(vec_bytes + extra_bytes);
    combined.resize(vec_bytes, 0);

    for i in 0..vlen {
        if let Some((buf, len)) = &name_rewrites[i] {
            let off = combined.len();
            combined.extend_from_slice(&buf[..*len]);
            write_u64_at(&mut entries[i], OFF_MSG_NAME, off as u64);
            write_u32_at(&mut entries[i], OFF_MSG_NAMELEN, *len as u32);
        }
        if let Some(ctrl) = &ctrl_rewrites[i] {
            let aligned = cmsg_align(combined.len()).unwrap_or(combined.len());
            combined.resize(aligned, 0);
            let off = combined.len();
            combined.extend_from_slice(ctrl);
            write_u64_at(&mut entries[i], OFF_MSG_CONTROL, off as u64);
        }
    }

    let allocation = super::scratch::allocate_scratch_memory(thread, syscall, combined.len())?;
    for i in 0..vlen {
        if name_rewrites[i].is_some() {
            let rel = read_u64_at(&entries[i], OFF_MSG_NAME);
            write_u64_at(&mut entries[i], OFF_MSG_NAME, *allocation + rel);
        }
        if ctrl_rewrites[i].is_some() {
            let rel = read_u64_at(&entries[i], OFF_MSG_CONTROL);
            write_u64_at(&mut entries[i], OFF_MSG_CONTROL, *allocation + rel);
        }
        let dst = i * MMSGHDR_SIZE;
        combined[dst..dst + MMSGHDR_SIZE].copy_from_slice(&entries[i]);
    }

    thread.tracee.memory.write_bytes(*allocation, &combined)?;

    let scratch_ptr = *allocation;
    super::rewrite_entry_args(thread, syscall, |args| args[1] = scratch_ptr)?;

    syscall.tracked.sendmmsg_rewrite = Some(SendmmsgRewrite {
        orig_msgvec_ptr: msgvec_ptr,
        scratch_msgvec_ptr: scratch_ptr,
        vlen,
    });

    info!(vlen, "AF_UNIX sendmmsg rewritten");
    Ok(ControlFlow::Continue(()))
}

/// Copies kernel-written `mmsghdr.msg_len` fields back into the guest's
/// original `msgvec` after a rewritten `sendmmsg(2)` completes.
pub fn sendmmsg_exit(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let Some(rw) = syscall.tracked.sendmmsg_rewrite.take() else {
        return Ok(());
    };
    let Ok(sent) = syscall.result else {
        return Ok(());
    };
    let sent = (sent as usize).min(rw.vlen);
    for i in 0..sent {
        let scratch_len_ptr = rw.scratch_msgvec_ptr + (i * MMSGHDR_SIZE + OFF_MMSG_LEN) as u64;
        let orig_len_ptr = rw.orig_msgvec_ptr + (i * MMSGHDR_SIZE + OFF_MMSG_LEN) as u64;
        let mut len_bytes = [0u8; 4];
        if thread
            .tracee
            .memory
            .read_exact_into(scratch_len_ptr, &mut len_bytes)
            .is_ok()
        {
            let _ = thread.tracee.memory.write_bytes(orig_len_ptr, &len_bytes);
        }
    }
    Ok(())
}

/// Captures initial output `socklen_t` capacities at entry for `getsockname`,
/// `getpeername`, `accept`, `accept4`, `recvfrom`, `recvmsg`, and `recvmmsg`.
pub fn sock_out_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let mem = &thread.tracee.memory;
    match syscall.nr {
        getsockname | getpeername | accept | accept4 => {
            let addr_ptr = syscall.args[1];
            let len_ptr = syscall.args[2];
            if addr_ptr != 0 && len_ptr != 0 {
                let mut b = [0u8; 4];
                if mem.read_exact_into(len_ptr, &mut b).is_ok() {
                    syscall.tracked.sock_out_cap = Some(u32::from_ne_bytes(b));
                }
            }
        }
        recvfrom => {
            let addr_ptr = syscall.args[4];
            let len_ptr = syscall.args[5];
            if addr_ptr != 0 && len_ptr != 0 {
                let mut b = [0u8; 4];
                if mem.read_exact_into(len_ptr, &mut b).is_ok() {
                    syscall.tracked.sock_out_cap = Some(u32::from_ne_bytes(b));
                }
            }
        }
        recvmsg => {
            let msg_ptr = syscall.args[1];
            if msg_ptr != 0 {
                let mut hdr = [0u8; MSGHDR_SIZE];
                if mem.read_exact_into(msg_ptr, &mut hdr).is_ok()
                    && read_u64_at(&hdr, OFF_MSG_NAME) != 0
                {
                    syscall.tracked.sock_out_cap = Some(read_u32_at(&hdr, OFF_MSG_NAMELEN));
                }
            }
        }
        recvmmsg => {
            let msgvec_ptr = syscall.args[1];
            let vlen = (syscall.args[2] as usize).min(MAX_MMSG_VLEN);
            if msgvec_ptr != 0 && vlen > 0 {
                let mut caps = Vec::new();
                let mut any_name = false;
                for i in 0..vlen {
                    let ptr = msgvec_ptr + (i * MMSGHDR_SIZE) as u64;
                    let mut hdr = [0u8; MSGHDR_SIZE];
                    if mem.read_exact_into(ptr, &mut hdr).is_err() {
                        break;
                    }
                    let cap = if read_u64_at(&hdr, OFF_MSG_NAME) != 0 {
                        any_name = true;
                        read_u32_at(&hdr, OFF_MSG_NAMELEN)
                    } else {
                        0
                    };
                    caps.push(cap);
                }
                if any_name {
                    syscall.tracked.recvmmsg_caps = Some(caps);
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Reverse-maps returned `AF_UNIX` host `sun_path` values back to guest paths
/// and tracks `SCM_RIGHTS` received FDs on exit from `getsockname`,
/// `getpeername`, `accept`, `accept4`, `recvfrom`, `recvmsg`, and `recvmmsg`.
pub fn sock_out_exit(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let Ok(ret) = syscall.result else {
        return Ok(());
    };

    match syscall.nr {
        getsockname | getpeername | accept | accept4 => {
            let addr_ptr = syscall.args[1];
            let len_ptr = syscall.args[2];
            if addr_ptr != 0 && len_ptr != 0 {
                let cap = syscall.tracked.sock_out_cap.take();
                reverse_map_sockaddr_with_len_ptr(thread, syscall, addr_ptr, len_ptr, cap)?;
            }
        }
        recvfrom => {
            let addr_ptr = syscall.args[4];
            let len_ptr = syscall.args[5];
            if addr_ptr != 0 && len_ptr != 0 {
                let cap = syscall.tracked.sock_out_cap.take();
                reverse_map_sockaddr_with_len_ptr(thread, syscall, addr_ptr, len_ptr, cap)?;
            }
        }
        recvmsg => {
            let msg_ptr = syscall.args[1];
            if msg_ptr != 0 {
                let cap = syscall.tracked.sock_out_cap.take();
                handle_recv_msghdr_exit(thread, syscall, msg_ptr, cap)?;
            }
        }
        recvmmsg => {
            let msgvec_ptr = syscall.args[1];
            let count = (ret as usize).min(MAX_MMSG_VLEN);
            let caps = syscall.tracked.recvmmsg_caps.take();
            if msgvec_ptr != 0 {
                for i in 0..count {
                    let cap = caps.as_ref().and_then(|v| v.get(i).copied());
                    let entry_ptr = msgvec_ptr + (i * MMSGHDR_SIZE) as u64;
                    handle_recv_msghdr_exit(thread, syscall, entry_ptr, cap)?;
                }
            }
        }
        _ => {}
    }

    Ok(())
}

fn reverse_map_sockaddr_with_len_ptr(
    thread: &mut TracedThread,
    syscall: &CurrentSyscall,
    addr_ptr: u64,
    len_ptr: u64,
    orig_cap: Option<u32>,
) -> Result<()> {
    let mut len_bytes = [0u8; 4];
    if thread
        .tracee
        .memory
        .read_exact_into(len_ptr, &mut len_bytes)
        .is_err()
    {
        return Ok(());
    }
    let returned_len = u32::from_ne_bytes(len_bytes);
    if let Some(new_len) =
        reverse_map_sockaddr_buf(thread, syscall, addr_ptr, returned_len, orig_cap)?
    {
        let _ = super::try_guest_exit(thread, syscall, |mem| {
            mem.write_bytes(len_ptr, &new_len.to_ne_bytes())
        })?;
    }
    Ok(())
}

fn handle_recv_msghdr_exit(
    thread: &mut TracedThread,
    syscall: &CurrentSyscall,
    msghdr_ptr: u64,
    orig_cap: Option<u32>,
) -> Result<()> {
    let mut hdr = [0u8; MSGHDR_SIZE];
    if thread
        .tracee
        .memory
        .read_exact_into(msghdr_ptr, &mut hdr)
        .is_err()
    {
        return Ok(());
    }

    let msg_name = read_u64_at(&hdr, OFF_MSG_NAME);
    let msg_namelen = read_u32_at(&hdr, OFF_MSG_NAMELEN);
    if msg_name != 0
        && msg_namelen > 2
        && let Some(new_len) =
            reverse_map_sockaddr_buf(thread, syscall, msg_name, msg_namelen, orig_cap)?
    {
        let _ = super::try_guest_exit(thread, syscall, |mem| {
            mem.write_bytes(msghdr_ptr + OFF_MSG_NAMELEN as u64, &new_len.to_ne_bytes())
        })?;
    }

    let msg_control = read_u64_at(&hdr, OFF_MSG_CONTROL);
    let msg_controllen = read_u64_at(&hdr, OFF_MSG_CONTROLLEN) as usize;
    if msg_control != 0 && msg_controllen >= CMSGHDR_SIZE {
        let inspect_len = msg_controllen.min(MAX_CMSG_INSPECT);
        if let Ok(mut ctrl_bytes) = thread
            .tracee
            .memory
            .read_bytes_exact(msg_control, inspect_len)
        {
            for fd in parse_scm_rights_fds(&ctrl_bytes) {
                if fd >= 0 {
                    track_scm_rights_fd(thread, fd as u64);
                }
            }
            let modified = rewrite_recv_scm_credentials_cmsg(
                &mut ctrl_bytes,
                |host_pid, host_uid, host_gid| {
                    if let Some(pid_map) = &thread.env.pid_map {
                        if host_pid <= 0 {
                            (host_pid, host_uid, host_gid)
                        } else {
                            match pid_map.lock().peer_cred_for_host_tgid(host_pid) {
                                Some((guest_tgid, euid, egid)) => (guest_tgid, euid, egid),
                                None => (0, host_uid, host_gid),
                            }
                        }
                    } else if host_pid == thread.tgid {
                        let id = thread.env.identity.lock();
                        (host_pid, id.euid, id.egid)
                    } else {
                        (host_pid, host_uid, host_gid)
                    }
                },
            );
            if modified {
                let _ = super::try_guest_exit(thread, syscall, |mem| {
                    mem.write_bytes(msg_control, &ctrl_bytes)
                })?;
            }
        }
    }

    Ok(())
}

fn reverse_map_sockaddr_buf(
    thread: &mut TracedThread,
    syscall: &CurrentSyscall,
    addr_ptr: u64,
    returned_len: u32,
    orig_cap: Option<u32>,
) -> Result<Option<u32>> {
    if addr_ptr == 0 || returned_len <= 2 {
        return Ok(None);
    }

    let cap = orig_cap.unwrap_or(returned_len) as usize;
    let readable = (returned_len as usize).min(cap).min(2 + UNIX_PATH_MAX);
    if readable <= 2 {
        return Ok(None);
    }

    let raw = match thread.tracee.memory.read_bytes_exact(addr_ptr, readable) {
        Ok(b) => b,
        Err(_) => return Ok(None),
    };
    let family = u16::from_ne_bytes([raw[0], raw[1]]);
    if family != libc::AF_UNIX as u16 || raw[2] == 0 {
        return Ok(None);
    }

    let path_slice = &raw[2..];
    let path_end = path_slice
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(path_slice.len());
    let host_bytes = &path_slice[..path_end];
    if host_bytes.is_empty() {
        return Ok(None);
    }
    let host_path = Path::new(OsStr::from_bytes(host_bytes));

    let guest_path = {
        let vfs = thread.vfs_view();
        vfs.unix_socket_paths
            .get(host_path)
            .cloned()
            .or_else(|| try_mask_host_path(&vfs, host_path))
    };

    let Some(guest_path) = guest_path else {
        return Ok(None);
    };
    let guest_bytes = guest_path.as_os_str().as_bytes();
    if guest_bytes == host_bytes {
        return Ok(None);
    }

    let Ok((buf, new_len)) = encode_sockaddr_un(guest_bytes) else {
        return Ok(None);
    };
    let write_len = new_len.min(cap);
    if super::try_guest_exit(thread, syscall, |mem| {
        mem.write_bytes(addr_ptr, &buf[..write_len])
    })?
    .is_none()
    {
        return Ok(None);
    }

    debug!(
        syscall = %syscall.nr,
        ?host_path,
        ?guest_path,
        new_len,
        "AF_UNIX output sockaddr_un reverse-mapped"
    );
    Ok(Some(new_len as u32))
}

fn track_scm_rights_fd(thread: &TracedThread, fd: u64) {
    let mut path_buf = [0u8; 48];
    let mut cursor = Cursor::new(&mut path_buf[..]);
    write!(cursor, "/proc/{}/fd/{}", thread.pid.as_raw(), fd)
        .expect("/proc/<pid>/fd/<fd> fits in 48 bytes");
    let len = cursor.position() as usize;
    let fd_link = Path::new(OsStr::from_bytes(&path_buf[..len]));

    let Ok(host_target) = fs::read_link(fd_link) else {
        return;
    };
    // Only path-backed FDs start with '/'; opaque kernel tokens such as
    // `socket:[...]`, `pipe:[...]`, or `anon_inode:[...]` are left untracked.
    if !host_target.as_os_str().as_bytes().starts_with(b"/") {
        return;
    }

    let guest_path = {
        let vfs = thread.vfs_view();
        mask_host_path(&vfs, &host_target)
    };
    debug!(
        fd,
        ?host_target,
        ?guest_path,
        "Tracked SCM_RIGHTS received FD in fd_paths"
    );
    let mut files = thread.env.files.lock();
    files.synthetic_fds.remove(&fd);
    files.fd_paths.insert(fd, guest_path);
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

    #[test]
    fn test_parse_socket_inode() {
        assert_eq!(
            parse_socket_inode(OsStr::new("socket:[12345]")),
            Some(12345)
        );
        assert_eq!(parse_socket_inode(OsStr::new("pipe:[12345]")), None);
        assert_eq!(parse_socket_inode(OsStr::new("/tmp/foo")), None);
        assert_eq!(parse_socket_inode(OsStr::new("socket:[abc]")), None);
        assert_eq!(parse_socket_inode(OsStr::new("socket:[123")), None);
    }

    #[test]
    fn test_parse_scm_rights_fds_multiple_and_malformed() {
        // Build two cmsgs: first non-SCM_RIGHTS (SCM_CREDENTIALS), second SCM_RIGHTS with 2 FDs.
        let hdr_aligned = cmsg_align(CMSGHDR_SIZE).unwrap();
        let c1_len = hdr_aligned + 12; // credentials payload (12 bytes)
        let c1_space = cmsg_align(c1_len).unwrap();
        let c2_len = hdr_aligned + 8; // two i32 FDs
        let c2_space = cmsg_align(c2_len).unwrap();

        let mut buf = vec![0u8; c1_space + c2_space];
        write_u64_at(&mut buf, OFF_CMSG_LEN, c1_len as u64);
        write_u32_at(&mut buf, OFF_CMSG_LEVEL, libc::SOL_SOCKET as u32);
        write_u32_at(&mut buf, OFF_CMSG_TYPE, libc::SCM_CREDENTIALS as u32);

        write_u64_at(&mut buf, c1_space + OFF_CMSG_LEN, c2_len as u64);
        write_u32_at(&mut buf, c1_space + OFF_CMSG_LEVEL, libc::SOL_SOCKET as u32);
        write_u32_at(&mut buf, c1_space + OFF_CMSG_TYPE, libc::SCM_RIGHTS as u32);
        write_u32_at(&mut buf, c1_space + hdr_aligned, 7);
        write_u32_at(&mut buf, c1_space + hdr_aligned + 4, 42);

        assert_eq!(parse_scm_rights_fds(&buf), vec![7, 42]);

        // Zero-length or oversized cmsg_len terminates safely without looping.
        let zero = vec![0u8; 32];
        assert!(parse_scm_rights_fds(&zero).is_empty());

        let mut truncated = vec![0u8; CMSGHDR_SIZE + 4];
        write_u64_at(&mut truncated, OFF_CMSG_LEN, 999);
        write_u32_at(&mut truncated, OFF_CMSG_LEVEL, libc::SOL_SOCKET as u32);
        write_u32_at(&mut truncated, OFF_CMSG_TYPE, libc::SCM_RIGHTS as u32);
        assert!(parse_scm_rights_fds(&truncated).is_empty());
    }

    #[test]
    fn test_rewrite_recv_scm_credentials_cmsg_and_malformed() {
        let hdr_aligned = cmsg_align(CMSGHDR_SIZE).unwrap();
        let c1_len = hdr_aligned + UCRED_SIZE;
        let c1_space = cmsg_align(c1_len).unwrap();
        let c2_len = hdr_aligned + 4;
        let c2_space = cmsg_align(c2_len).unwrap();

        let mut buf = vec![0u8; c1_space + c2_space];
        write_u64_at(&mut buf, OFF_CMSG_LEN, c1_len as u64);
        write_u32_at(&mut buf, OFF_CMSG_LEVEL, libc::SOL_SOCKET as u32);
        write_u32_at(&mut buf, OFF_CMSG_TYPE, libc::SCM_CREDENTIALS as u32);
        write_u32_at(&mut buf, hdr_aligned, 12345u32);
        write_u32_at(&mut buf, hdr_aligned + 4, 1000u32);
        write_u32_at(&mut buf, hdr_aligned + 8, 1000u32);

        write_u64_at(&mut buf, c1_space + OFF_CMSG_LEN, c2_len as u64);
        write_u32_at(&mut buf, c1_space + OFF_CMSG_LEVEL, libc::SOL_SOCKET as u32);
        write_u32_at(&mut buf, c1_space + OFF_CMSG_TYPE, libc::SCM_RIGHTS as u32);
        write_u32_at(&mut buf, c1_space + hdr_aligned, 9u32);

        let changed = rewrite_recv_scm_credentials_cmsg(&mut buf, |pid, _uid, _gid| {
            assert_eq!(pid, 12345);
            (7, 0, 0)
        });
        assert!(changed);
        assert_eq!(read_u32_at(&buf, hdr_aligned) as i32, 7);
        assert_eq!(read_u32_at(&buf, hdr_aligned + 4), 0);
        assert_eq!(read_u32_at(&buf, hdr_aligned + 8), 0);
        assert_eq!(parse_scm_rights_fds(&buf), vec![9]);

        // Unchanged translation reports false.
        assert!(!rewrite_recv_scm_credentials_cmsg(&mut buf, |p, u, g| (
            p, u, g
        )));

        // Truncated or zero-length buffer safely returns false.
        let mut short = vec![0u8; hdr_aligned + 4];
        write_u64_at(&mut short, OFF_CMSG_LEN, (hdr_aligned + 4) as u64);
        write_u32_at(&mut short, OFF_CMSG_LEVEL, libc::SOL_SOCKET as u32);
        write_u32_at(&mut short, OFF_CMSG_TYPE, libc::SCM_CREDENTIALS as u32);
        assert!(!rewrite_recv_scm_credentials_cmsg(&mut short, |_, _, _| (
            1, 0, 0
        )));

        let mut zero = vec![0u8; 32];
        assert!(!rewrite_recv_scm_credentials_cmsg(&mut zero, |_, _, _| (
            1, 0, 0
        )));
    }

    #[test]
    fn test_rewrite_send_scm_credentials_cmsg_auth_and_translation() {
        let hdr_aligned = cmsg_align(CMSGHDR_SIZE).unwrap();
        let clen = hdr_aligned + UCRED_SIZE;
        let make_buf = |pid: i32, uid: u32, gid: u32| {
            let mut b = vec![0u8; cmsg_align(clen).unwrap()];
            write_u64_at(&mut b, OFF_CMSG_LEN, clen as u64);
            write_u32_at(&mut b, OFF_CMSG_LEVEL, libc::SOL_SOCKET as u32);
            write_u32_at(&mut b, OFF_CMSG_TYPE, libc::SCM_CREDENTIALS as u32);
            write_u32_at(&mut b, hdr_aligned, pid as u32);
            write_u32_at(&mut b, hdr_aligned + 4, uid);
            write_u32_at(&mut b, hdr_aligned + 8, gid);
            b
        };

        // Privileged caller can send arbitrary virtual creds, rewritten to host self.
        let mut priv_buf = make_buf(42, 0, 0);
        let res = rewrite_send_scm_credentials_cmsg_raw(
            &mut priv_buf,
            true,
            1,
            [0, 0, 0],
            [0, 0, 0],
            (999, 1000, 1000),
        );
        assert_eq!(res, Ok(true));
        assert_eq!(read_u32_at(&priv_buf, hdr_aligned) as i32, 999);
        assert_eq!(read_u32_at(&priv_buf, hdr_aligned + 4), 1000);
        assert_eq!(read_u32_at(&priv_buf, hdr_aligned + 8), 1000);

        // Unprivileged caller with matching self creds succeeds.
        let mut self_buf = make_buf(5, 1234, 5678);
        let res = rewrite_send_scm_credentials_cmsg_raw(
            &mut self_buf,
            false,
            5,
            [1234, 1234, 1234],
            [5678, 5678, 5678],
            (888, 1000, 1000),
        );
        assert_eq!(res, Ok(true));
        assert_eq!(read_u32_at(&self_buf, hdr_aligned) as i32, 888);

        // Unprivileged caller spoofing uid=0 fails with EPERM.
        let mut spoof_buf = make_buf(5, 0, 5678);
        let res = rewrite_send_scm_credentials_cmsg_raw(
            &mut spoof_buf,
            false,
            5,
            [1234, 1234, 1234],
            [5678, 5678, 5678],
            (888, 1000, 1000),
        );
        assert_eq!(res, Err(Errno::EPERM));

        // No SCM_CREDENTIALS returns Ok(false).
        let mut rights_only = vec![0u8; cmsg_align(hdr_aligned + 4).unwrap()];
        write_u64_at(&mut rights_only, OFF_CMSG_LEN, (hdr_aligned + 4) as u64);
        write_u32_at(&mut rights_only, OFF_CMSG_LEVEL, libc::SOL_SOCKET as u32);
        write_u32_at(&mut rights_only, OFF_CMSG_TYPE, libc::SCM_RIGHTS as u32);
        assert_eq!(
            rewrite_send_scm_credentials_cmsg_raw(
                &mut rights_only,
                false,
                5,
                [1234, 1234, 1234],
                [5678, 5678, 5678],
                (888, 1000, 1000),
            ),
            Ok(false)
        );
    }
}
