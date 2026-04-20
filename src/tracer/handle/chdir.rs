use std::{ops::ControlFlow, path::Path};

use anyhow::{Context, Result};
use syscalls::Sysno;
use tracing::{debug, info, warn};

use crate::tracee::SyscallResult;

use crate::tracer::{
    handle::auto_resolve::AutoResolvePath, thread::TracedThread, work_state::LastEntryStop,
};

pub fn track_entry(thread: &TracedThread, syscall: &mut LastEntryStop) {
    let Some(auto_resolve) = AutoResolvePath::of(Sysno::chdir) else {
        return;
    };

    let path_ptr = syscall.args[auto_resolve.path];
    if path_ptr != 0
        && let Ok(path_str) = thread.tracee.memory.read_string(path_ptr)
    {
        match super::path::resolve_guest_path(thread, &path_str, None) {
            Ok(guest_path) => {
                syscall.pending_chdir_path = Some(guest_path);
            }
            Err(e) => {
                warn!(
                    "Failed to resolve guest path for chdir ({}): {}",
                    path_str, e
                );
            }
        }
    }
}

pub fn virtual_ancestor_entry(
    thread: &mut TracedThread,
    syscall: &mut LastEntryStop,
) -> Result<ControlFlow<()>> {
    let path_ptr = syscall.args[0];
    if path_ptr == 0 {
        return Ok(ControlFlow::Continue(()));
    }

    let Ok(path_str) = thread.tracee.memory.read_string(path_ptr) else {
        return Ok(ControlFlow::Continue(()));
    };

    let path = Path::new(&path_str);
    if !thread.vfs.is_virtual_ancestor(path) {
        return Ok(ControlFlow::Continue(()));
    }

    let mut env = thread.env.borrow_mut();
    env.cwd = path.to_path_buf();
    env.cwd_dirty = true;
    drop(env);
    syscall.pending_chdir_path = None;

    debug!(path = ?path, "CHDIR: Suppressing chdir to virtual ancestor");

    super::suppress(thread, syscall, Ok(0))?;
    Ok(ControlFlow::Break(()))
}

pub fn chdir_exit(
    thread: &mut TracedThread,
    syscall: &mut LastEntryStop,
    ret: SyscallResult,
) -> Result<()> {
    if let Some(guest_path) = syscall.pending_chdir_path.take()
        && let Ok(0) = ret
    {
        info!(?guest_path, "CHDIR: Updating CWD from saved guest path");
        let mut env = thread.env.borrow_mut();
        env.cwd = guest_path;
        env.cwd_dirty = true;
    }

    Ok(())
}

pub fn fchdir_exit(
    thread: &mut TracedThread,
    syscall: &LastEntryStop,
    ret: SyscallResult,
) -> Result<()> {
    if let Ok(0) = ret {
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
