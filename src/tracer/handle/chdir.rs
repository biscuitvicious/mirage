use std::ops::ControlFlow;

use crate::registry::SyscallPaths;
use crate::registry::generated::Sysnr;
use anyhow::{Context, Result};
use tracing::{debug, info, warn};

use crate::tracer::{
    handle::auto_resolve::AutoResolvePath, thread::TracedThread, work_state::CurrentSyscall,
};

pub fn track_entry(thread: &TracedThread, syscall: &mut CurrentSyscall) {
    if AutoResolvePath::of(Sysnr::chdir).is_none() {
        return;
    }

    if let Ok(SyscallPaths::Single(p)) =
        crate::registry::GLOBAL_REGISTRY.paths(syscall.no, &syscall.args, &thread.tracee)
        && let Some(path_str) = p.path
    {
        match super::path::resolve_guest_path(thread, &path_str, p.dirfd) {
            Ok(guest_path) => {
                syscall.tracked.chdir_guest_path = Some(guest_path);
            }
            Err(e) => {
                warn!(path = ?path_str, dirfd = ?p.dirfd, error = %e, "Failed to resolve guest path for chdir");
            }
        }
    }
}

pub fn virtual_ancestor_entry(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    let paths =
        crate::registry::GLOBAL_REGISTRY.paths(syscall.no, &syscall.args, &thread.tracee)?;
    let path = match paths {
        SyscallPaths::Single(p) => match p.path {
            Some(path) => path,
            None => return Ok(ControlFlow::Continue(())),
        },
        _ => return Ok(ControlFlow::Continue(())),
    };

    if !thread.vfs.is_virtual_ancestor(&path) {
        return Ok(ControlFlow::Continue(()));
    }

    let mut env = thread.env.borrow_mut();
    env.cwd = path.to_path_buf();
    env.cwd_dirty = true;
    drop(env);
    syscall.tracked.chdir_guest_path = None;

    debug!(?path, "CHDIR: Suppressing chdir to virtual ancestor");

    super::suppress(thread, syscall, Ok(0))?;
    Ok(ControlFlow::Break(()))
}

pub fn chdir_exit(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    if let Some(guest_path) = syscall.tracked.chdir_guest_path.take()
        && let Ok(0) = syscall.result
    {
        info!(?guest_path, "CHDIR: Updating CWD from saved guest path");
        let mut env = thread.env.borrow_mut();
        env.cwd = guest_path;
        env.cwd_dirty = true;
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
        let mut env = thread.env.borrow_mut();
        env.cwd = new_cwd;
        env.cwd_dirty = true;
    }

    Ok(())
}
