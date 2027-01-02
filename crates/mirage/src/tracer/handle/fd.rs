use std::{
    ffi::OsStr,
    fs::{self, read_link},
    io::{Cursor, Write},
    ops::ControlFlow,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use nix::errno::Errno;
use tracing::debug;
use unicat::ffi::{CStringResultExt, TryToCRope};
use util::err::IntoNixErrno;

use crate::tracee::registers::EntryStop;

use crate::{
    registry::{
        generated::{Sysnr, Sysnr::*},
        types::{ArgKind, FdKind},
    },
    tracer::vfs::{Intent, Links},
};

use crate::tracer::{thread::TracedThread, work_state::CurrentSyscall};

/// Outcome of checking whether an FD targets a read-only overlay lower layer
/// that needs CoW redirection before a metadata-mutating syscall.
pub(super) enum LowerFdCow {
    /// Not a lower-layer overlay FD — proceed natively on the kernel FD.
    Native,
    /// Copied up (or already copied up) to this upper host path.
    UpperPath(PathBuf),
    /// Opened `O_RDONLY` on lower and subsequently unlinked while open: must
    /// neither mutate lower nor resurrect the unlinked name in upper.
    UnlinkedLower,
}

/// Ensures an `O_RDONLY` lower-layer overlay FD is copied up to upper before
/// applying metadata mutations, returning the upper host path to redirect to.
pub(super) fn resolve_or_copyup_lower_fd(
    thread: &mut TracedThread,
    fd: u64,
) -> std::result::Result<LowerFdCow, Errno> {
    let (cached_upper, is_lower, guest_path) = {
        let files = thread.env.files.lock();
        (
            files.copied_up_host.get(&fd).cloned(),
            files.lower_overlay_fds.contains(&fd),
            files.fd_paths.get(&fd).cloned(),
        )
    };

    if let Some(upper) = cached_upper
        && upper.symlink_metadata().is_ok()
    {
        return Ok(LowerFdCow::UpperPath(upper));
    }

    if !is_lower {
        return Ok(LowerFdCow::Native);
    }

    let Some(guest_path) = guest_path else {
        return Ok(LowerFdCow::Native);
    };

    let cwd = thread.env.cwd();
    let vfs = thread.vfs_view();
    match vfs.resolve(&guest_path, Intent::Read, Links::Stop, &cwd) {
        Ok(r) if r.is_virtual() => return Ok(LowerFdCow::UnlinkedLower),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LowerFdCow::UnlinkedLower);
        }
        Err(e) => return Err(e.into_nix()),
    }

    let copyup = vfs
        .resolve(&guest_path, Intent::CopyUp, Links::Stop, &cwd)
        .map_err(|e| e.into_nix())?;
    vfs.commit(&copyup.mutations).map_err(|e| e.into_nix())?;
    drop(vfs);

    let upper_path = copyup.try_into_host_path().map_err(|e| e.into_nix())?;
    thread
        .env
        .files
        .lock()
        .copied_up_host
        .insert(fd, upper_path.clone());
    Ok(LowerFdCow::UpperPath(upper_path))
}

/// Rewrites an FD-based syscall (`fchmod`, `fchmodat2("", AT_EMPTY_PATH)`,
/// `fsetxattr`, `fremovexattr`, `utimensat(fd, NULL)`, `futimesat(fd, NULL)`)
/// to its path-based upper-layer equivalent when `fd` points to a lower-layer
/// overlay file (Variant A from Step 14).
pub(super) fn try_redirect_lower_fd_metadata(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    fd: u64,
) -> Result<ControlFlow<()>> {
    // Linux 6.6+ supports `fchmodat2(opath_fd, "", mode, AT_EMPTY_PATH)` on
    // `O_PATH` FDs (used by `systemd-journald` on sockets); keep rejecting
    // `O_PATH` FDs with `EBADF` for `fchmod`/`fsetxattr`/`fremovexattr`/`utimensat`.
    if syscall.nr != fchmodat2 && thread.env.files.lock().opath_fds.contains(&fd) {
        super::suppress(thread, syscall, Err(Errno::EBADF))?;
        return Ok(ControlFlow::Break(()));
    }

    // Linux `utimensat(fd, NULL, times, flags)` rejects any non-zero `flags`
    // (including `AT_SYMLINK_NOFOLLOW`) with `EINVAL`.
    if syscall.nr == utimensat && syscall.args[1] == 0 && syscall.args[3] != 0 {
        super::suppress(thread, syscall, Err(Errno::EINVAL))?;
        return Ok(ControlFlow::Break(()));
    }

    let upper_path = match resolve_or_copyup_lower_fd(thread, fd) {
        Ok(LowerFdCow::Native) => return Ok(ControlFlow::Continue(())),
        Ok(LowerFdCow::UnlinkedLower) => {
            super::suppress(thread, syscall, Ok(0))?;
            return Ok(ControlFlow::Break(()));
        }
        Ok(LowerFdCow::UpperPath(p)) => p,
        Err(errno) => {
            super::suppress(thread, syscall, Err(errno))?;
            return Ok(ControlFlow::Break(()));
        }
    };

    let crope = upper_path.try_to_crope().nix()?;
    let alloc = super::scratch::allocate_scratch_memory(thread, syscall, crope.len())?;
    thread.tracee.memory.write_rope(&alloc, crope)?;

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    match syscall.nr {
        fchmod => {
            let mode = regs.syscall.args[1];
            regs.with(|r| {
                r.syscall.nr = fchmodat;
                r.syscall.args[0] = libc::AT_FDCWD as u64;
                r.syscall.args[1] = *alloc;
                r.syscall.args[2] = mode;
                r.syscall.args[3] = 0;
            })?;
        }
        fchmodat2 => {
            regs.with(|r| {
                r.syscall.args[0] = libc::AT_FDCWD as u64;
                r.syscall.args[1] = *alloc;
                r.syscall.args[3] &= !(libc::AT_EMPTY_PATH as u64);
            })?;
        }
        fsetxattr => {
            regs.with(|r| {
                r.syscall.nr = lsetxattr;
                r.syscall.args[0] = *alloc;
            })?;
        }
        fremovexattr => {
            regs.with(|r| {
                r.syscall.nr = lremovexattr;
                r.syscall.args[0] = *alloc;
            })?;
        }
        utimensat => {
            regs.with(|r| {
                r.syscall.args[0] = libc::AT_FDCWD as u64;
                r.syscall.args[1] = *alloc;
                r.syscall.args[3] = libc::AT_SYMLINK_NOFOLLOW as u64;
            })?;
        }
        #[cfg(target_arch = "x86_64")]
        futimesat => {
            regs.with(|r| {
                r.syscall.args[0] = libc::AT_FDCWD as u64;
                r.syscall.args[1] = *alloc;
            })?;
        }
        _ => return Ok(ControlFlow::Continue(())),
    }

    debug!(
        syscall = %syscall.nr,
        fd,
        upper_path = ?upper_path,
        "Redirected lower-layer FD metadata mutation to copied-up upper path"
    );
    Ok(ControlFlow::Break(()))
}

pub fn resolve_fd(thread: &TracedThread, fd: u64) -> Result<PathBuf> {
    if let Some(path) = thread.env.files.lock().fd_paths.get(&fd).cloned() {
        debug!(fd, ?path, pid = %thread.pid, "Resolved FD from env cache");
        return Ok(path);
    }

    // Path FDs are tracked in fd_paths at creation time (open/dup/bootstrap),
    // so a cache miss means this is a non-path FD (pipe, socket, memfd, ...)
    // whose link target is an opaque token rather than a real path. Return it
    // verbatim — there is no guest path to synthesize.
    let mut buf = [0u8; 48]; // "/proc/" (6) + i32 (<=11) + "/fd/" (4) + u64 (<=20) <= 41 bytes
    let mut cursor = Cursor::new(&mut buf[..]);
    write!(cursor, "/proc/{}/fd/{}", thread.pid.as_raw(), fd)
        .expect("/proc/<pid>/fd/<fd> fits in 48 bytes");
    let len = cursor.position() as usize;
    let fd_link = Path::new(OsStr::from_bytes(&buf[..len]));
    let token =
        read_link(fd_link).with_context(|| format!("Failed to resolve {}", fd_link.display()))?;

    debug!(fd, ?token, pid = %thread.pid, "Resolved FD from proc fd link (untracked)");
    Ok(token)
}

fn fd_virtualize_intent(nr: Sysnr, args: &[u64]) -> Option<Intent> {
    match nr {
        fchmod | fchown | ftruncate | fallocate | fsetxattr | fremovexattr => Some(Intent::Write),
        utimensat | futimesat if args[1] == 0 => Some(Intent::Write),
        _ => None,
    }
}

fn find_fd_arg_index(def: &crate::registry::SyscallDef) -> Option<usize> {
    def.args.iter().position(|a| {
        matches!(
            &a.kind,
            ArgKind::Fd {
                kind: FdKind::Generic,
                ..
            }
        )
    })
}

pub fn try_fd_virtualization(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    if matches!(syscall.nr, fgetxattr | flistxattr) {
        let fd = syscall.args[0];
        let (is_synth, copied_upper) = {
            let files = thread.env.files.lock();
            (
                files.synthetic_fds.contains(&fd),
                files.copied_up_host.get(&fd).cloned(),
            )
        };
        if is_synth {
            let regs = thread.tracee.registers.load::<EntryStop>()?;
            let res = if syscall.nr == fgetxattr {
                Err(Errno::ENODATA)
            } else {
                Ok(0)
            };
            debug!(
                syscall = %syscall.nr,
                fd,
                ?res,
                "Synthetic FD: suppressing read-only xattr syscall"
            );
            syscall.suppress(res, &regs)?;
            return Ok(ControlFlow::Break(()));
        }
        if let Some(upper_path) = copied_upper
            && upper_path.symlink_metadata().is_ok()
        {
            let crope = upper_path.try_to_crope().nix()?;
            let alloc = super::scratch::allocate_scratch_memory(thread, syscall, crope.len())?;
            thread.tracee.memory.write_rope(&alloc, crope)?;
            let regs = thread.tracee.registers.load::<EntryStop>()?;
            let target_nr = if syscall.nr == fgetxattr {
                lgetxattr
            } else {
                llistxattr
            };
            regs.with(|r| {
                r.syscall.nr = target_nr;
                r.syscall.args[0] = *alloc;
            })?;
            return Ok(ControlFlow::Break(()));
        }
        return Ok(ControlFlow::Continue(()));
    }

    let Some(intent) = fd_virtualize_intent(syscall.nr, &syscall.args) else {
        return Ok(ControlFlow::Continue(()));
    };

    let fd_idx = if matches!(syscall.nr, utimensat | futimesat) && syscall.args[1] == 0 {
        0
    } else {
        let def = crate::registry::GLOBAL_REGISTRY
            .lookup(syscall.nr)
            .expect("fd virtualize sysnr must have a registry entry");
        let Some(idx) = find_fd_arg_index(def) else {
            return Ok(ControlFlow::Continue(()));
        };
        idx
    };

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    let fd = regs.syscall.args[fd_idx];

    if enforce_fd_write_policy(thread, syscall, fd, intent)?.is_break() {
        return Ok(ControlFlow::Break(()));
    }

    if syscall.nr == fchown {
        let raw_fd = fd as i32;
        if raw_fd < 0 {
            syscall.suppress(Err(Errno::EBADF), &regs)?;
            return Ok(ControlFlow::Break(()));
        }
        let (is_opath, is_tracked, copied_upper) = {
            let files = thread.env.files.lock();
            (
                files.opath_fds.contains(&fd),
                files.fd_paths.contains_key(&fd),
                files.copied_up_host.get(&fd).cloned(),
            )
        };
        if is_opath {
            syscall.suppress(Err(Errno::EBADF), &regs)?;
            return Ok(ControlFlow::Break(()));
        }
        let proc_fd = PathBuf::from(format!("/proc/{}/fd/{}", thread.pid.as_raw(), fd));
        let is_open = is_tracked || fs::symlink_metadata(&proc_fd).is_ok();
        if !is_open {
            syscall.suppress(Err(Errno::EBADF), &regs)?;
            return Ok(ControlFlow::Break(()));
        }
        let owner = syscall.args[1] as u32;
        let group = syscall.args[2] as u32;
        let target_meta = copied_upper
            .as_deref()
            .and_then(|p| fs::symlink_metadata(p).ok())
            .or_else(|| fs::metadata(&proc_fd).ok());
        if let Some(m) = target_meta {
            use std::os::unix::fs::MetadataExt;
            let vfs = thread.vfs_view();
            let guest_ino = vfs.get_guest_inode(m.dev(), m.ino());
            vfs.set_virtual_owner(
                guest_ino,
                (owner != u32::MAX).then_some(owner),
                (group != u32::MAX).then_some(group),
            );
        }
        debug!(
            syscall = %syscall.nr,
            fd,
            owner,
            group,
            "Recorded virtual fchown in rootless mode"
        );
        syscall.suppress(Ok(0), &regs)?;
        return Ok(ControlFlow::Break(()));
    }

    if matches!(
        syscall.nr,
        fchmod | fsetxattr | fremovexattr | utimensat | futimesat
    ) && try_redirect_lower_fd_metadata(thread, syscall, fd)?.is_break()
    {
        return Ok(ControlFlow::Break(()));
    }

    debug!(
        syscall = %syscall.nr,
        fd,
        "FD is real and not on mount point, allowing syscall to pass through to kernel"
    );
    Ok(ControlFlow::Continue(()))
}

/// Enforces synthetic-FD (`EBUSY`) and read-only mount (`EROFS`) guards for an
/// FD-targeted write syscall (e.g. `fchmod`, `fchown`, `fsetxattr`, `futimens`,
/// `ftruncate`, `fchmodat2(..., "", ..., AT_EMPTY_PATH)`). Real FDs targeting a
/// writable directory mount root are allowed through so metadata updates match
/// Linux semantics (structural `rmdir`/`rename` remain `EBUSY`).
pub(super) fn enforce_fd_write_policy(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    fd: u64,
    intent: Intent,
) -> Result<ControlFlow<()>> {
    let (guest_path, is_synthetic, is_writable_mount, mount_api) = {
        let files = thread.env.files.lock();
        (
            files.fd_paths.get(&fd).cloned(),
            files.synthetic_fds.contains(&fd),
            files.writable_mount_fds.contains(&fd),
            files.mount_api_fds.get(&fd).cloned(),
        )
    };

    if let Some(mfd) = mount_api {
        match mfd {
            crate::tracer::process_env::MountApiFd::FsContext(_) => {
                super::suppress(thread, syscall, Err(Errno::EINVAL))?;
                return Ok(ControlFlow::Break(()));
            }
            crate::tracer::process_env::MountApiFd::DetachedMount(m)
            | crate::tracer::process_env::MountApiFd::DetachedSubFd { mount: m, .. } => {
                let (attached, read_only) = {
                    let st = m.lock();
                    (st.attached_at.is_some(), st.read_only)
                };
                if !attached {
                    if intent.is_write() && read_only {
                        super::suppress(thread, syscall, Err(Errno::EROFS))?;
                        return Ok(ControlFlow::Break(()));
                    }
                    return Ok(ControlFlow::Continue(()));
                }
            }
        }
    }

    if is_synthetic {
        debug!(
            syscall = %syscall.nr,
            fd,
            virtual_path = ?guest_path,
            ?intent,
            "Synthetic FD: suppressing with EBUSY (virtual mount point)"
        );
        super::suppress(thread, syscall, Err(Errno::EBUSY))?;
        return Ok(ControlFlow::Break(()));
    }

    if intent.is_write()
        && let Some(ref path) = guest_path
    {
        if syscall.nr == ftruncate
            && thread
                .env
                .pid_map
                .as_ref()
                .is_some_and(|pm| pm.lock().is_pending_loginuid_fd(thread.tgid, fd))
        {
            return Ok(ControlFlow::Continue(()));
        }
        let cwd = thread.env.cwd();
        match thread.vfs_view().is_read_only(path, &cwd) {
            Ok(true) => {
                debug!(
                    syscall = %syscall.nr,
                    fd,
                    ?path,
                    ?intent,
                    "Real FD on read-only mount with write intent: suppressing with EROFS"
                );
                super::suppress(thread, syscall, Err(Errno::EROFS))?;
                return Ok(ControlFlow::Break(()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && is_writable_mount => {
                // Open-but-unlinked FD opened on a writable mount: allow the
                // kernel to operate on the still-open unlinked inode.
                debug!(
                    syscall = %syscall.nr,
                    fd,
                    ?path,
                    "Open-but-unlinked writable FD: allowing kernel operation"
                );
            }
            Err(e) => {
                super::suppress(thread, syscall, Err(e.into_nix()))?;
                return Ok(ControlFlow::Break(()));
            }
            Ok(false) => {}
        }
    }

    Ok(ControlFlow::Continue(()))
}
