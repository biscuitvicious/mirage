use anyhow::Result;
use tracing::{debug, error, warn};

use util::err::IntoNixErrno;

use crate::tracee::registers::ExitStop;

use crate::tracer::{thread::TracedThread, vfs::ReaddirSessionKey};

pub fn try_getdents64_merge(thread: &mut TracedThread) -> Result<()> {
    let regs = thread.tracee.registers.load::<ExitStop>()?;
    let fd = regs.syscall.args[0];
    let buf_addr = regs.syscall.args[1];
    let count = regs.syscall.args[2];

    if let Some(path) = thread.env.borrow().fd_paths.get(&fd).cloned() {
        debug!(fd, path = %path.display(), count, "getdents64: ensuring readdir session");
        if let Err(e) = thread.vfs.ensure_readdir_session(
            ReaddirSessionKey {
                tgid: thread.tgid,
                fd,
            },
            &path,
            &thread.env.borrow().cwd,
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

        match thread.vfs.read_readdir_session(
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
