use std::{ops::ControlFlow, os::unix::ffi::OsStrExt};

use anyhow::Result;
use nix::errno::Errno;
use tracing::{debug, info};

use util::err::IntoNixErrno;

use crate::{
    registry::SyscallPaths,
    tracee::registers::EntryStop,
    tracer::{
        thread::TracedThread,
        vfs::{Intent, Links},
        work_state::CurrentSyscall,
    },
};

/// Inspects the final syntactic component of `raw` (ignoring trailing `/`) for
/// POSIX `rmdir` dot-component errors (`"."` -> `EINVAL`, `".."` -> `ENOTEMPTY`).
fn rmdir_dot_error(raw: &[u8]) -> Option<Errno> {
    let trimmed = raw
        .iter()
        .rposition(|&b| b != b'/')
        .map(|i| &raw[..=i])
        .unwrap_or(b"");
    if trimmed.is_empty() {
        return None;
    }
    let last = match trimmed.iter().rposition(|&b| b == b'/') {
        Some(pos) => &trimmed[pos + 1..],
        None => trimmed,
    };
    if last == b"." {
        Some(Errno::EINVAL)
    } else if last == b".." {
        Some(Errno::ENOTEMPTY)
    } else {
        None
    }
}

/// Handles `rmdir` and `unlinkat(..., AT_REMOVEDIR)` for virtualized/overlay
/// directories **before** `try_path_virtualization` can prematurely commit a
/// whiteout (which would cause `readdir()` to see `ENOENT`).
pub fn handle_rmdir(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    let Some(paths) = super::try_read_paths_entry(thread, syscall)? else {
        return Ok(ControlFlow::Break(()));
    };

    let SyscallPaths::Single(path_info) = paths else {
        return Ok(ControlFlow::Continue(()));
    };
    let Some(original_path) = path_info.path else {
        return Ok(ControlFlow::Continue(()));
    };
    let raw_bytes = original_path.as_os_str().as_bytes();
    if raw_bytes.is_empty() {
        super::suppress(thread, syscall, Err(Errno::ENOENT))?;
        return Ok(ControlFlow::Break(()));
    }
    if let Some(errno) = rmdir_dot_error(raw_bytes) {
        super::suppress(thread, syscall, Err(errno))?;
        return Ok(ControlFlow::Break(()));
    }

    let guest_path = match super::path::resolve_guest_path(thread, &original_path, path_info.dirfd)
    {
        Ok(p) => p,
        Err(errno) => {
            super::suppress(thread, syscall, Err(errno))?;
            return Ok(ControlFlow::Break(()));
        }
    };

    // Strip any trailing `/` before resolving `Read` with `Links::Stop` so
    // `rmdir("sym_dir/")` does NOT follow the symlink and instead returns
    // `ENOTDIR` (matching Linux `do_rmdir`).
    let lookup_path = if crate::tracer::vfs::resolve::has_trailing_slash(&guest_path) {
        let b = guest_path.as_os_str().as_bytes();
        let trimmed = b
            .iter()
            .rposition(|&c| c != b'/')
            .map(|i| &b[..=i])
            .unwrap_or(b"/");
        std::path::PathBuf::from(std::ffi::OsStr::from_bytes(trimmed))
    } else {
        guest_path
    };

    let cwd = thread.env.cwd();
    let resolved = match thread
        .vfs_view()
        .resolve(&lookup_path, Intent::Read, Links::Stop, &cwd)
    {
        Ok(r) => r,
        Err(e) => {
            super::suppress(thread, syscall, Err(e.into_nix()))?;
            return Ok(ControlFlow::Break(()));
        }
    };

    let is_busy = {
        let vfs = thread.vfs_view();
        vfs.is_protected_mount_point(&resolved.guest_path)
            || vfs.is_ancestor_of_mount(&resolved.guest_path)
    };
    if is_busy {
        debug!(
            guest_path = ?resolved.guest_path,
            "Blocking rmdir on mount point or ancestor (EBUSY)"
        );
        super::suppress(thread, syscall, Err(Errno::EBUSY))?;
        return Ok(ControlFlow::Break(()));
    }

    if let Some((_mp, _host_root, rel)) = thread.vfs_view().cgroup2_info_for(&resolved.guest_path)
        && let Some(hp) = resolved.host_path()
        && let Ok(meta) = std::fs::symlink_metadata(hp)
        && meta.is_dir()
    {
        // Linux checks for child subdirectories (ENOTEMPTY) before checking
        // whether processes still inhabit the cgroup (EBUSY).
        let control_files = match crate::tracer::vfs::collect_cgroup_control_files_for_rmdir(hp) {
            Ok(files) => files,
            Err(e) => {
                super::suppress(thread, syscall, Err(e.into_nix()))?;
                return Ok(ControlFlow::Break(()));
            }
        };
        if let Some(pid_map) = &thread.env.pid_map {
            let mut pm = pid_map.lock();
            pm.flush_pending_cgroup_writes();
            let cg_rel = crate::tracer::vfs::canonical_cgroup_rel_path(&rel);
            if pm.is_cgroup_populated(&cg_rel) {
                super::suppress(thread, syscall, Err(Errno::EBUSY))?;
                return Ok(ControlFlow::Break(()));
            }
        }
        if let Err(e) = crate::tracer::vfs::remove_cgroup_control_files(&control_files) {
            super::suppress(thread, syscall, Err(e.into_nix()))?;
            return Ok(ControlFlow::Break(()));
        }
    }

    if !thread.vfs_view().needs_virtual_rmdir(&resolved) {
        return Ok(ControlFlow::Continue(()));
    }

    // Check symlink/file type before invoking readdir/rmdir_virtual so removing
    // a symlink or non-directory returns ENOTDIR (matching Linux).
    if let Some(hp) = resolved.host_path()
        && let Ok(meta) = std::fs::symlink_metadata(hp)
        && !meta.is_dir()
    {
        super::suppress(thread, syscall, Err(Errno::ENOTDIR))?;
        return Ok(ControlFlow::Break(()));
    }

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    let entries_res = thread.vfs_view().readdir(&resolved.guest_path, &cwd);
    match entries_res {
        Ok(entries) if entries.len() > 2 => {
            debug!(
                path = ?resolved.guest_path,
                "Blocking rmdir: directory not logically empty"
            );
            syscall.suppress(Err(Errno::ENOTEMPTY), &regs)?;
        }
        Ok(_) => match thread.vfs_view().rmdir_virtual(&cwd, &resolved.guest_path) {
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
