use std::{fs::read_link, ops::ControlFlow, path::PathBuf};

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
    if let Some(path) = thread.env.lock().fd_paths.get(&fd).cloned() {
        debug!(fd, ?path, pid = %thread.pid, "Resolved FD from env cache");
        return Ok(path);
    }

    let fd_link = format!("/proc/{}/fd/{}", thread.pid, fd);
    let host_path = read_link(&fd_link)
        .with_context(|| format!("Failed to resolve FD {} (proc fd link: {})", fd, fd_link))?;

    // Path FDs are tracked in fd_paths at creation time (open/dup/bootstrap),
    // so a cache miss means this is a non-path FD (pipe, socket, memfd, ...)
    // whose link target is an opaque token rather than a real path. Return it
    // verbatim — there is no guest path to synthesize.
    debug!(fd, ?host_path, pid = %thread.pid, "Resolved FD from proc fd link (untracked)");
    Ok(host_path)
}

fn fd_virtualize_intent(nr: Sysnr, args: &[u64]) -> Option<Intent> {
    match nr {
        fchmod | fchown | ftruncate | fallocate => Some(Intent::Write),
        utimensat if args[1] == 0 => Some(Intent::Write),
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
    let Some(intent) = fd_virtualize_intent(syscall.nr, &syscall.args) else {
        return Ok(ControlFlow::Continue(()));
    };

    let fd_idx = if syscall.nr == utimensat && syscall.args[1] == 0 {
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

    let env = thread.env.lock();
    let guest_path = env.fd_paths.get(&fd).cloned();
    let is_synthetic = env.synthetic_fds.contains(&fd);
    drop(env);

    if is_synthetic {
        debug!(
            syscall = %syscall.nr,
            fd,
            virtual_path = ?guest_path,
            ?intent,
            "Synthetic FD: suppressing with EBUSY (virtual mount point)"
        );

        syscall.suppress(Err(Errno::EBUSY), &regs)?;
        return Ok(ControlFlow::Break(()));
    }

    if let Some(ref path) = guest_path
        && thread.vfs.lock().is_path_mount_point(path)
    {
        debug!(
            syscall = %syscall.nr,
            fd,
            ?path,
            "Real FD on mount point: suppressing with EBUSY"
        );

        syscall.suppress(Err(Errno::EBUSY), &regs)?;
        return Ok(ControlFlow::Break(()));
    }

    if intent.is_write()
        && let Some(ref path) = guest_path
    {
        let cwd = thread.env.lock().cwd.clone();
        match thread.vfs.lock().is_read_only(path, &cwd) {
            Ok(true) => {
                debug!(
                    syscall = %syscall.nr,
                    fd,
                    ?path,
                    ?intent,
                    "Real FD on read-only mount with write intent: suppressing with EROFS"
                );
                syscall.suppress(Err(Errno::EROFS), &regs)?;
                return Ok(ControlFlow::Break(()));
            }
            Err(e) => {
                syscall.suppress(Err(e.into_nix()), &regs)?;
                return Ok(ControlFlow::Break(()));
            }
            Ok(false) => {}
        }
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
