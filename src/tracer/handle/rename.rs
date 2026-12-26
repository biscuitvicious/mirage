use crate::registry::generated::Sysnr::*;
use anyhow::Result;
use nix::errno::Errno;
use tracing::{debug, info, warn};

use util::err::IntoNixErrno;

use crate::tracee::registers::EntryStop;

use crate::tracer::{thread::TracedThread, work_state::CurrentSyscall};

pub fn handle_rename(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let regs = thread.tracee.registers.load::<EntryStop>()?;

    let is_at_variant = syscall.nr == renameat || syscall.nr == renameat2;
    let old_idx = if is_at_variant { 1 } else { 0 };
    let new_idx = if is_at_variant { 3 } else { 1 };

    let old_ptr = regs.syscall.args[old_idx];
    let new_ptr = regs.syscall.args[new_idx];

    let dfds = if is_at_variant {
        (
            Some(regs.syscall.args[0] as i32),
            Some(regs.syscall.args[2] as i32),
        )
    } else {
        (None, None)
    };

    let Some(old_path) = super::try_guest_entry(thread, syscall, |mem| mem.read_path(old_ptr))?
    else {
        return Ok(());
    };
    let Some(new_path) = super::try_guest_entry(thread, syscall, |mem| mem.read_path(new_ptr))?
    else {
        return Ok(());
    };

    let old_guest = match super::path::resolve_guest_path(thread, &old_path, dfds.0) {
        Ok(p) => p,
        Err(e) => {
            warn!(?old_path, dirfd = ?dfds.0, error = %e, "Failed to resolve old path for rename");
            syscall.suppress(Err(Errno::EBADF), &regs)?;
            return Ok(());
        }
    };
    let new_guest = match super::path::resolve_guest_path(thread, &new_path, dfds.1) {
        Ok(p) => p,
        Err(e) => {
            warn!(?new_path, dirfd = ?dfds.1, error = %e, "Failed to resolve new path for rename");
            syscall.suppress(Err(Errno::EBADF), &regs)?;
            return Ok(());
        }
    };

    let cwd = thread.env.lock().cwd.clone();
    debug!(?old_guest, ?new_guest, "Handling rename");
    match thread.vfs.lock().rename(&cwd, &old_guest, &new_guest) {
        Ok(()) => {
            info!(?old_guest, ?new_guest, "Rename succeeded");
            syscall.suppress(Ok(0), &regs)?;
        }
        Err(e) => {
            let errno = e.into_nix();
            info!(?old_guest, ?new_guest, ?errno, "Rename failed");
            syscall.suppress(Err(errno), &regs)?;
        }
    }
    Ok(())
}
