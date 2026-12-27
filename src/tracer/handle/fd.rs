use std::{
    ffi::OsStr,
    fs::read_link,
    io::{Cursor, Write},
    ops::ControlFlow,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use nix::errno::Errno;
use tracing::debug;
use util::err::IntoNixErrno;

use crate::tracee::registers::EntryStop;

use crate::{
    registry::{
        generated::{Sysnr, Sysnr::*},
        types::{ArgKind, FdKind},
    },
    tracer::vfs::Intent,
};

use crate::tracer::{thread::TracedThread, work_state::CurrentSyscall};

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
        if thread.env.files.lock().synthetic_fds.contains(&fd) {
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
        debug!(syscall = %syscall.nr, fd, "Mocking fchown in rootless mode");
        syscall.suppress(Ok(0), &regs)?;
        return Ok(ControlFlow::Break(()));
    }

    debug!(
        syscall = %syscall.nr,
        fd,
        "FD is real and not on mount point, allowing syscall to pass through to kernel"
    );
    Ok(ControlFlow::Continue(()))
}

/// Enforces synthetic-FD (`EBUSY`), mount-point (`EBUSY`), and read-only mount
/// (`EROFS`) guards for an FD-targeted write syscall (e.g. `fchmod`,
/// `ftruncate`, `fchmodat2(..., "", ..., AT_EMPTY_PATH)`).
pub(super) fn enforce_fd_write_policy(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    fd: u64,
    intent: Intent,
) -> Result<ControlFlow<()>> {
    let files = thread.env.files.lock();
    let guest_path = files.fd_paths.get(&fd).cloned();
    let is_synthetic = files.synthetic_fds.contains(&fd);
    drop(files);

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

    if let Some(ref path) = guest_path {
        let cwd = thread.env.cwd();
        let is_dir_mount_point = {
            let vfs = thread.vfs.lock();
            vfs.is_path_mount_point(path) && vfs.is_dir_path(path, &cwd)
        };
        if is_dir_mount_point {
            debug!(
                syscall = %syscall.nr,
                fd,
                ?path,
                "Real FD on directory mount point: suppressing with EBUSY"
            );
            super::suppress(thread, syscall, Err(Errno::EBUSY))?;
            return Ok(ControlFlow::Break(()));
        }
    }

    if intent.is_write()
        && let Some(ref path) = guest_path
    {
        let cwd = thread.env.cwd();
        match thread.vfs.lock().is_read_only(path, &cwd) {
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
            Err(e) => {
                super::suppress(thread, syscall, Err(e.into_nix()))?;
                return Ok(ControlFlow::Break(()));
            }
            Ok(false) => {}
        }
    }

    Ok(ControlFlow::Continue(()))
}
