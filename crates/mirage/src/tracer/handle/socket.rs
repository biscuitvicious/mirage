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
        match thread.vfs.lock().is_read_only(&guest_path, &cwd) {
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
            .vfs
            .lock()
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

    if let Err(e) = thread.vfs.lock().commit(&resolved.mutations) {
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
        let mut vfs = thread.vfs.lock();
        vfs.unix_socket_paths
            .insert(rec.wire_path, rec.guest_path.clone());
        vfs.unix_socket_paths.insert(rec.host_path, rec.guest_path);
    }
}

/// Translates `msg->msg_name` for `sendmsg(2)` when targeting a filesystem
/// `AF_UNIX` socket. Copies `struct msghdr` into scratch memory so read-only
/// caller structs are never mutated in place.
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
    if msg_name == 0 || msg_namelen == 0 {
        return Ok(ControlFlow::Continue(()));
    }

    match resolve_unix_sockaddr_entry(
        thread,
        syscall,
        false,
        syscall.args[0],
        msg_name,
        msg_namelen as u64,
    )? {
        UnixSockaddrRewrite::Passthrough => Ok(ControlFlow::Continue(())),
        UnixSockaddrRewrite::Suppressed => Ok(ControlFlow::Break(())),
        UnixSockaddrRewrite::Rewritten { buf, len, .. } => {
            let total = MSGHDR_SIZE + len;
            let allocation = super::scratch::allocate_scratch_memory(thread, syscall, total)?;
            let sockaddr_addr = *allocation + MSGHDR_SIZE as u64;

            write_u64_at(&mut msg_bytes, OFF_MSG_NAME, sockaddr_addr);
            write_u32_at(&mut msg_bytes, OFF_MSG_NAMELEN, len as u32);

            let mut combined = Vec::with_capacity(total);
            combined.extend_from_slice(&msg_bytes);
            combined.extend_from_slice(&buf[..len]);
            thread.tracee.memory.write_bytes(*allocation, &combined)?;

            let regs = thread.tracee.registers.load::<EntryStop>()?;
            regs.with(|r| r.syscall.args[1] = *allocation)?;

            info!(new_addrlen = len, "AF_UNIX sendmsg msg_name rewritten");
            Ok(ControlFlow::Continue(()))
        }
    }
}

/// Translates `msgvec[i].msg_hdr.msg_name` entries for `sendmmsg(2)` when any
/// message targets a virtualized `AF_UNIX` path.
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
    let mut rewrites: Vec<Option<([u8; 2 + UNIX_PATH_MAX], usize)>> = Vec::with_capacity(vlen);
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

        entries.push(entry_bytes);
        rewrites.push(rw);
    }

    if !any_rewritten {
        return Ok(ControlFlow::Continue(()));
    }

    let vec_bytes = vlen * MMSGHDR_SIZE;
    let extra_bytes: usize = rewrites.iter().filter_map(|r| r.map(|(_, l)| l)).sum();
    let total = vec_bytes + extra_bytes;
    let allocation = super::scratch::allocate_scratch_memory(thread, syscall, total)?;

    let mut combined = Vec::with_capacity(total);
    let mut next_sockaddr_off = vec_bytes;

    for (entry_bytes, rw) in entries.iter_mut().zip(rewrites.iter()) {
        if let Some((_, len)) = rw {
            let sockaddr_addr = *allocation + next_sockaddr_off as u64;
            write_u64_at(entry_bytes, OFF_MSG_NAME, sockaddr_addr);
            write_u32_at(entry_bytes, OFF_MSG_NAMELEN, *len as u32);
            next_sockaddr_off += *len;
        }
        combined.extend_from_slice(entry_bytes);
    }
    for (buf, len) in rewrites.into_iter().flatten() {
        combined.extend_from_slice(&buf[..len]);
    }

    thread.tracee.memory.write_bytes(*allocation, &combined)?;

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    regs.with(|r| r.syscall.args[1] = *allocation)?;

    syscall.tracked.sendmmsg_rewrite = Some(SendmmsgRewrite {
        orig_msgvec_ptr: msgvec_ptr,
        scratch_msgvec_ptr: *allocation,
        vlen,
    });

    info!(vlen, "AF_UNIX sendmmsg msgvec rewritten");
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
        if let Ok(ctrl_bytes) = thread
            .tracee
            .memory
            .read_bytes_exact(msg_control, inspect_len)
        {
            for fd in parse_scm_rights_fds(&ctrl_bytes) {
                if fd >= 0 {
                    track_scm_rights_fd(thread, fd as u64);
                }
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
        let vfs = thread.vfs.lock();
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
        let vfs = thread.vfs.lock();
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
}
