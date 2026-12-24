use std::ops::ControlFlow;

use nix::errno::Errno;
use tracing::{debug, warn};
use util::err::IntoNixErrno;

use crate::tracee::registers::ExitStop;

use crate::tracer::{thread::TracedThread, vfs::ReaddirSessionKey, work_state::CurrentSyscall};

pub fn try_getdents64_merge(
    thread: &mut TracedThread,
    syscall: &CurrentSyscall,
) -> anyhow::Result<()> {
    // Read fd and buffer args from the entry-time CurrentSyscall rather than
    // re-loading exit-stop registers. On aarch64, args[0] at exit stop comes
    // from orig_x0, which holds the syscall number (61), not the actual fd —
    // causing the fd_paths lookup to always miss and VFS merge to be bypassed.
    let fd = syscall.args[0];
    let buf_addr = syscall.args[1];
    let count = syscall.args[2];

    let key = ReaddirSessionKey {
        tgid: thread.tgid,
        fd,
    };

    let env = thread.env.lock();
    let Some(path) = env.fd_paths.get(&fd) else {
        debug!(fd, "getdents64: FD not tracked, bypassing VFS");
        return Ok(());
    };
    let regs = thread.tracee.registers.load::<ExitStop>()?;
    debug!(fd, path = %path.display(), count, "getdents64: reading readdir session");

    let vfs = thread.vfs.lock();
    let read_res = vfs.read_readdir_session(key, path, &env.cwd, count, |chunk| {
        thread.tracee.memory.write_bytes(buf_addr, chunk)
    });
    drop(vfs);
    drop(env);

    match read_res {
        Ok(Ok(written)) => {
            let bytes = written.unwrap_or(0);
            debug!(
                fd,
                buf_size = bytes,
                eof = written.is_none(),
                "getdents64: readdir session result"
            );
            regs.with(|r| r.result = Ok(bytes as u64))?;
        }
        Ok(Err(Errno::EFAULT)) => {
            debug!(
                fd,
                buf_addr = %util::fmt::Hex(buf_addr),
                "getdents64: guest buffer fault at exit, returning EFAULT from syscall"
            );
            regs.with(|r| r.result = Err(Errno::EFAULT))?;
        }
        Ok(Err(e)) => return Err(e.into()),
        Err(e) => {
            warn!(?e, "read_readdir_session returned error, returning error");
            let errno = e.into_nix();
            regs.with(|r| r.result = Err(errno))?;
        }
    }

    Ok(())
}

/// Intercepts `lseek` on active directory readdir sessions (or synthetic
/// directory FDs) so `rewinddir`, `seekdir`, `telldir`, `SEEK_CUR`, and
/// `SEEK_END` stay consistent with Mirage's virtualized directory stream.
/// Regular-file FDs pass through untouched.
pub fn lseek_dir_entry(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> anyhow::Result<ControlFlow<()>> {
    let fd = syscall.args[0];
    let offset = syscall.args[1] as i64;
    let whence = syscall.args[2] as i32;
    let key = ReaddirSessionKey {
        tgid: thread.tgid,
        fd,
    };

    if !thread.vfs.lock().has_readdir_session(key) && !thread.env.lock().synthetic_fds.contains(&fd)
    {
        return Ok(ControlFlow::Continue(()));
    }

    let env = thread.env.lock();
    let Some(path) = env.fd_paths.get(&fd) else {
        return Ok(ControlFlow::Continue(()));
    };
    let res = thread
        .vfs
        .lock()
        .seek_readdir_session(key, path, &env.cwd, offset, whence);
    drop(env);

    debug!(
        fd,
        offset,
        whence,
        ?res,
        "lseek: virtualized directory seek"
    );
    super::suppress(thread, syscall, res)?;
    Ok(ControlFlow::Break(()))
}
