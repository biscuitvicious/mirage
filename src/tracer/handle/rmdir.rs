use std::ops::ControlFlow;

use anyhow::Result;
use nix::errno::Errno;
use tracing::{debug, info};

use util::err::IntoNixErrno;

use crate::{
    registry::{GLOBAL_REGISTRY, SyscallPaths},
    tracee::registers::EntryStop,
    tracer::{
        thread::TracedThread,
        vfs::{Intent, Links},
        work_state::CurrentSyscall,
    },
};

/// Handles `rmdir` and `unlinkat(..., AT_REMOVEDIR)` for virtualized/overlay
/// directories **before** `try_path_virtualization` can prematurely commit a
/// whiteout (which would cause `readdir()` to see `ENOENT`).
pub fn handle_rmdir(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    let paths = match GLOBAL_REGISTRY.paths(syscall.nr, &syscall.args, &thread.tracee) {
        Ok(p) => p,
        Err(e) if e.downcast_ref::<Errno>() == Some(&Errno::EFAULT) => {
            super::suppress(thread, syscall, Err(Errno::EFAULT))?;
            return Ok(ControlFlow::Break(()));
        }
        Err(e) => return Err(e),
    };

    let SyscallPaths::Single(path_info) = paths else {
        return Ok(ControlFlow::Continue(()));
    };
    let Some(original_path) = path_info.path else {
        return Ok(ControlFlow::Continue(()));
    };
    if original_path.as_os_str().is_empty() {
        return Ok(ControlFlow::Continue(()));
    }

    let guest_path = match super::path::resolve_guest_path(thread, &original_path, path_info.dirfd)
    {
        Ok(p) => p,
        Err(_) => {
            super::suppress(thread, syscall, Err(Errno::EBADF))?;
            return Ok(ControlFlow::Break(()));
        }
    };

    let cwd = thread.env.lock().cwd.clone();
    let (is_busy, resolved) = {
        let vfs = thread.vfs.lock();
        let is_busy = vfs.is_path_mount_point(&guest_path) || vfs.is_ancestor_of_mount(&guest_path);
        if is_busy {
            (true, None)
        } else {
            (
                false,
                Some(vfs.resolve(&guest_path, Intent::Read, Links::Stop, &cwd)),
            )
        }
    };

    if is_busy {
        debug!(
            ?guest_path,
            "Blocking rmdir on mount point or ancestor (EBUSY)"
        );
        super::suppress(thread, syscall, Err(Errno::EBUSY))?;
        return Ok(ControlFlow::Break(()));
    }

    let resolved = match resolved.unwrap() {
        Ok(r) => r,
        Err(e) => {
            super::suppress(thread, syscall, Err(e.into_nix()))?;
            return Ok(ControlFlow::Break(()));
        }
    };

    let is_overlay_dir = resolved.host_path.exists()
        && resolved.host_path.is_dir()
        && resolved.host_path.join(".wh..wh..opq").exists();

    if !resolved.is_mount_transformed && !is_overlay_dir {
        return Ok(ControlFlow::Continue(()));
    }

    // Check symlink/file type before invoking readdir/rmdir_virtual so removing
    // a symlink or non-directory returns ENOTDIR (matching Linux).
    if !resolved.is_virtual
        && let Ok(meta) = std::fs::symlink_metadata(&resolved.host_path)
        && !meta.is_dir()
    {
        super::suppress(thread, syscall, Err(Errno::ENOTDIR))?;
        return Ok(ControlFlow::Break(()));
    }

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    let entries_res = thread.vfs.lock().readdir(&resolved.guest_path, &cwd);
    match entries_res {
        Ok(entries) if entries.len() > 2 => {
            debug!(
                path = ?resolved.guest_path,
                "Blocking rmdir: directory not logically empty"
            );
            syscall.suppress(Err(Errno::ENOTEMPTY), &regs)?;
        }
        Ok(_) => match thread.vfs.lock().rmdir_virtual(&cwd, &resolved.guest_path) {
            Ok(()) => {
                info!(path = ?resolved.guest_path, "Virtual rmdir success");
                syscall.suppress(Ok(0), &regs)?;
            }
            Err(e) => {
                syscall.suppress(Err(e.into_nix()), &regs)?;
            }
        },
        Err(e) => {
            syscall.suppress(Err(e.into_nix()), &regs)?;
        }
    }

    Ok(ControlFlow::Break(()))
}
