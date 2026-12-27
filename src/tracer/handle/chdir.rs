use anyhow::{Context, Result};
use tracing::info;

use crate::tracer::{thread::TracedThread, work_state::CurrentSyscall};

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
