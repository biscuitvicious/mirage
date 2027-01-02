use std::{fs, io, ops::ControlFlow, os::unix::ffi::OsStrExt};

use anyhow::{Context, Result};
use nix::errno::Errno;
use tracing::info;
use util::err::IntoNixErrno;

use crate::tracer::{
    thread::TracedThread,
    vfs::{Intent, Links},
    work_state::CurrentSyscall,
};

/// Linux `CAP_SYS_CHROOT` capability bit (18, checked by `fs/open.c: ksys_chroot`).
const CAP_SYS_CHROOT_BIT: u32 = 18;

/// Handles `chroot(2)` virtually against `FsState.root` (never invoking host
/// `chroot(2)`). Matches Linux `do_sys_chroot` error ordering: path resolution
/// and directory validation run before the `CAP_SYS_CHROOT` check.
pub fn chroot_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let path_ptr = syscall.args[0];
    if path_ptr == 0 {
        return super::suppress(thread, syscall, Err(Errno::EFAULT));
    }
    let Some(raw_path) = super::try_guest_entry(thread, syscall, |mem| mem.read_path(path_ptr))?
    else {
        return Ok(());
    };
    let bytes = raw_path.as_os_str().as_bytes();
    if bytes.is_empty() {
        return super::suppress(thread, syscall, Err(Errno::ENOENT));
    }
    if bytes.len() + 1 > 4096 {
        return super::suppress(thread, syscall, Err(Errno::ENAMETOOLONG));
    }

    let cwd = thread.env.cwd();
    let root = thread.env.root();
    let joined = super::path::join_guest_path_with_root(&raw_path, &cwd, &root);
    let resolved = match thread
        .vfs_view()
        .resolve(&joined, Intent::Read, Links::Follow, &cwd)
    {
        Ok(r) => r,
        Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
    };

    let is_dir = if let Some(entry) = resolved.virtual_entry() {
        entry.is_dir()
    } else if let Some(hp) = resolved.host_path() {
        match fs::metadata(hp) {
            Ok(meta) => meta.is_dir(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return super::suppress(thread, syscall, Err(Errno::ENOENT));
            }
            Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
        }
    } else {
        true
    };
    if !is_dir {
        return super::suppress(thread, syscall, Err(Errno::ENOTDIR));
    }

    let has_cap = (thread.env.identity.lock().caps.effective & (1u64 << CAP_SYS_CHROOT_BIT)) != 0;
    if !has_cap {
        return super::suppress(thread, syscall, Err(Errno::EPERM));
    }

    let new_root = resolved.guest_path;
    info!(?new_root, "CHROOT: Updating virtual root");
    thread.env.fs.lock().root = new_root;
    super::suppress(thread, syscall, Ok(0))
}

/// Handle `fchdir` on kernel-backed synthetic FDs (virtual dirs backed by
/// `/dev/null`, or virtual files backed by `memfd`/temp file).
pub fn fchdir_synthetic_entry(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    let fd = syscall.args[0];
    let guest_path = {
        let files = thread.env.files.lock();
        if !files.synthetic_fds.contains(&fd) {
            return Ok(ControlFlow::Continue(()));
        }
        files.fd_paths.get(&fd).cloned()
    };
    let Some(new_cwd) = guest_path else {
        return Ok(ControlFlow::Continue(()));
    };
    let cwd = thread.env.cwd();
    if !thread.vfs_view().is_dir_path(&new_cwd, &cwd) {
        super::suppress(thread, syscall, Err(Errno::ENOTDIR))?;
        return Ok(ControlFlow::Break(()));
    }
    info!(fd, ?new_cwd, "FCHDIR: Updating CWD for synthetic fd");
    thread.env.fs.lock().cwd = new_cwd;
    super::suppress(thread, syscall, Ok(0))?;
    Ok(ControlFlow::Break(()))
}

pub fn chdir_exit(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    if let Some(guest_path) = syscall.tracked.chdir_guest_path.take()
        && let Ok(0) = syscall.result
    {
        info!(?guest_path, "CHDIR: Updating CWD from saved guest path");
        thread.env.fs.lock().cwd = guest_path;
    }

    Ok(())
}

pub fn fchdir_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    if let Ok(0) = syscall.result {
        let fd = syscall.args[0];
        let path = super::fd::resolve_fd(thread, fd).with_context(|| {
            format!(
                "Failed to update working directory state: could not resolve path for file descriptor {}. This is an internal error.",
                fd
            )
        })?;

        let new_cwd = path.clone();
        info!(?new_cwd, "FCHDIR: Updating CWD");
        thread.env.fs.lock().cwd = new_cwd;
    }

    Ok(())
}
