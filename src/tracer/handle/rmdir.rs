use anyhow::Result;
use nix::errno::Errno;
use tracing::{debug, info};

use util::err::IntoNixErrno;

use crate::tracee::registers::EntryStop;

use crate::tracer::{thread::TracedThread, work_state::CurrentSyscall};

pub fn handle_rmdir(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let Some(rewrite) = syscall.tracked.path_rewrites.first() else {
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
    let cwd = thread.env.lock().cwd.clone();
    let entries_res = thread
        .vfs
        .lock()
        .readdir(&rewrite.resolved_guest_path, &cwd);
    match entries_res {
        Ok(entries) if entries.len() > 2 => {
            debug!(
                path = ?rewrite.resolved_guest_path,
                "Blocking rmdir: directory not logically empty"
            );
            syscall.suppress(Err(Errno::ENOTEMPTY), &regs)?;
        }
        Ok(_) => match thread
            .vfs
            .lock()
            .rmdir_virtual(&cwd, &rewrite.resolved_guest_path)
        {
            Ok(()) => {
                info!(
                    path = ?rewrite.resolved_guest_path,
                    "Virtual rmdir success"
                );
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

    Ok(())
}
