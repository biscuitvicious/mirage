use anyhow::Result;
use tracing::{debug, error, warn};

use util::err::IntoNixErrno;

use crate::tracee::registers::ExitStop;

use crate::tracer::{thread::TracedThread, vfs::ReaddirSessionKey, work_state::CurrentSyscall};

pub fn try_getdents64_merge(thread: &mut TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    // Read fd and buffer args from the entry-time CurrentSyscall rather than
    // re-loading exit-stop registers. On aarch64, args[0] at exit stop comes
    // from orig_x0, which holds the syscall number (61), not the actual fd —
    // causing the fd_paths lookup to always miss and VFS merge to be bypassed.
    let fd = syscall.args[0];
    let buf_addr = syscall.args[1];
    let count = syscall.args[2];

    let path_opt = thread.env.lock().fd_paths.get(&fd).cloned();
    if let Some(path) = path_opt {
        let regs = thread.tracee.registers.load::<ExitStop>()?;
        debug!(fd, path = %path.display(), count, "getdents64: ensuring readdir session");
        let cwd = thread.env.lock().cwd.clone();
        if let Err(e) = thread.vfs.lock().ensure_readdir_session(
            ReaddirSessionKey {
                tgid: thread.tgid,
                fd,
            },
            &path,
            &cwd,
        ) {
            error!(
                ?e,
                fd, "Failed to ensure readdir session (not a directory?), returning error"
            );
            let errno = e.into_nix();
            regs.with(move |r| {
                r.result = Err(errno);
            })?;
            return Ok(());
        }

        match thread.vfs.lock().read_readdir_session(
            ReaddirSessionKey {
                tgid: thread.tgid,
                fd,
            },
            count,
        ) {
            Ok((merged_buf, eof)) => {
                debug!(
                    fd,
                    buf_size = merged_buf.len(),
                    eof,
                    "getdents64: readdir session result"
                );
                if !merged_buf.is_empty() {
                    thread.tracee.memory.write_bytes(buf_addr, &merged_buf)?;
                    regs.with(|r| r.result = Ok(merged_buf.len() as u64))?;
                } else if eof {
                    regs.with(|r| r.result = Ok(0))?;
                } else {
                    regs.with(|r| r.result = Ok(0))?;
                }
            }
            Err(e) => {
                warn!(?e, "read_readdir_session returned error, returning error");
                let errno = e.into_nix();
                regs.with(|r| r.result = Err(errno))?;
            }
        }
    } else {
        debug!(fd, "getdents64: FD not tracked, bypassing VFS");
    }

    Ok(())
}
