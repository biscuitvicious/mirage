use anyhow::Result;
use nix::errno::Errno;
use tracing::{debug, info};

use crate::tracee::registers::EntryStop;
use crate::tracer::{thread::TracedThread, vfs::map_to_nix_errno, work_state::LastEntryStop};

pub fn handle_rmdir(thread: &mut TracedThread, syscall: &mut LastEntryStop) -> Result<()> {
    let Some(rewrite) = &syscall.pending_path_rewrite else {
        return Ok(());
    };

    let is_virtual = rewrite.is_virtualized;
    let is_overlay_dir = rewrite.host_path.exists()
        && rewrite.host_path.is_dir()
        && rewrite.host_path.join(".wh..wh..opq").exists();

    if !is_virtual && !is_overlay_dir {
        return Ok(());
    }

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    let cwd = thread.env.borrow().cwd.clone();
    match thread.vfs.readdir(&rewrite.resolved_guest_path, &cwd) {
        Ok(entries) if entries.len() > 2 => {
            debug!(
                path = ?rewrite.resolved_guest_path,
                "Blocking rmdir: directory not logically empty"
            );
            syscall.suppress(Err(Errno::ENOTEMPTY), &regs)?;
        }
        Ok(_) => {
            let cwd = thread.env.borrow().cwd.clone();
            match thread.vfs.rmdir_virtual(&cwd, &rewrite.resolved_guest_path) {
                Ok(()) => {
                    info!(
                        path = ?rewrite.resolved_guest_path,
                        "Virtual rmdir success"
                    );
                    syscall.suppress(Ok(0), &regs)?;
                }
                Err(e) => {
                    syscall.suppress(Err(map_to_nix_errno(&e)), &regs)?;
                }
            }
        }
        Err(e) => {
            syscall.suppress(Err(map_to_nix_errno(&e)), &regs)?;
        }
    }

    Ok(())
}
