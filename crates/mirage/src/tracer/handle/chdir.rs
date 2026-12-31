use std::ops::ControlFlow;

use anyhow::{Context, Result};
use nix::errno::Errno;
use tracing::info;

use crate::tracer::{thread::TracedThread, work_state::CurrentSyscall};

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
