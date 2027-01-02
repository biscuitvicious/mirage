use std::ops::ControlFlow;

use nix::errno::Errno;
use tracing::{debug, warn};

use crate::tracee::registers::ExitStop;

use crate::tracer::{thread::TracedThread, vfs::DirentFormat, work_state::CurrentSyscall};

pub fn try_getdents_merge(
    thread: &mut TracedThread,
    syscall: &CurrentSyscall,
    format: DirentFormat,
) -> anyhow::Result<()> {
    // Read fd and buffer args from the entry-time CurrentSyscall rather than
    // re-loading exit-stop registers. On aarch64, args[0] at exit stop comes
    // from orig_x0, which holds the syscall number (61), not the actual fd —
    // causing the fd_paths lookup to always miss and VFS merge to be bypassed.
    let fd = syscall.args[0];
    let buf_addr = syscall.args[1];
    let count = syscall.args[2];

    let (path, is_synthetic, handle) = {
        let mut files = thread.env.files.lock();
        let Some(path) = files.fd_paths.get(&fd).cloned() else {
            debug!(fd, syscall = %syscall.nr, "getdents: FD not tracked, bypassing VFS");
            return Ok(());
        };
        let is_synthetic = files.synthetic_fds.contains(&fd);
        // Preserve kernel errors on real (non-synthetic) FDs — e.g. ENOTDIR when
        // getdents/getdents64 is called on a regular file, EBADF, EACCES, EFAULT.
        // Only allow EINVAL through in case the host dir had a long shadowed entry
        // that did not fit while Mirage's virtualized stream does (or also returns EINVAL).
        if !is_synthetic && matches!(syscall.result, Err(e) if e != Errno::EINVAL) {
            debug!(
                fd,
                syscall = %syscall.nr,
                errno = ?syscall.result.unwrap_err(),
                "getdents: preserving kernel error on non-synthetic FD"
            );
            return Ok(());
        }
        let handle = files.dir_session_handle(fd);
        (path, is_synthetic, handle)
    };
    let _ = is_synthetic;

    let regs = thread.tracee.registers.load::<ExitStop>()?;
    debug!(fd, path = %path.display(), count, syscall = %syscall.nr, "getdents: reading readdir session");

    let cwd = thread.env.cwd();
    let mut tracer_err = None;
    let vfs = thread.vfs_view();
    let read_res = vfs.read_readdir_session(&handle, &path, &cwd, count, format, |chunk| {
        thread
            .tracee
            .memory
            .write_bytes(buf_addr, chunk)
            .inspect_err(|&e| {
                if e != Errno::EFAULT {
                    tracer_err = Some(e);
                }
            })
    });
    drop(vfs);

    if let Some(e) = tracer_err {
        return Err(e.into());
    }

    match read_res {
        Ok(written) => {
            let bytes = written.unwrap_or(0);
            debug!(
                fd,
                syscall = %syscall.nr,
                buf_size = bytes,
                eof = written.is_none(),
                "getdents: readdir session result"
            );
            regs.with(|r| r.result = Ok(bytes as u64))?;
        }
        Err(Errno::EFAULT) => {
            debug!(
                fd,
                syscall = %syscall.nr,
                buf_addr = %util::fmt::Hex(buf_addr),
                "getdents: guest buffer fault at exit, returning EFAULT from syscall"
            );
            regs.with(|r| r.result = Err(Errno::EFAULT))?;
        }
        Err(errno) => {
            warn!(
                ?errno,
                "read_readdir_session returned error, returning error"
            );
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

    let cwd = thread.env.cwd();
    let refreshable = if offset == 0 && whence == libc::SEEK_SET {
        let files = thread.env.files.lock();
        match (
            files.refreshable_virtual_files.get(&fd).cloned(),
            files.fd_paths.get(&fd).cloned(),
        ) {
            (Some(file), Some(path)) => Some((file, path)),
            _ => None,
        }
    } else {
        None
    };
    if let Some((file_shared, guest_path)) = refreshable {
        use std::io::{Seek, SeekFrom, Write};
        let open_ctx = crate::tracer::vfs::VirtualOpenContext::default();
        if let Some(content) = thread
            .vfs_view()
            .resolve_virtual_open_content(&guest_path, &open_ctx)
        {
            let mut f = file_shared.lock();
            if f.set_len(0).is_ok()
                && f.seek(SeekFrom::Start(0)).is_ok()
                && f.write_all(&content).is_ok()
            {
                let _ = f.seek(SeekFrom::Start(0));
            }
            debug!(
                fd,
                path = ?guest_path,
                len = content.len(),
                "lseek(0, SEEK_SET): refreshed live virtual mount table"
            );
        }
        return Ok(ControlFlow::Continue(()));
    }

    let (path, handle) = {
        let mut files = thread.env.files.lock();
        let Some(path) = files.fd_paths.get(&fd).cloned() else {
            return Ok(ControlFlow::Continue(()));
        };
        let is_dir_fd =
            files.dir_sessions.contains_key(&fd) || thread.vfs_view().is_dir_path(&path, &cwd);
        if !is_dir_fd {
            return Ok(ControlFlow::Continue(()));
        }
        let handle = files.dir_session_handle(fd);
        (path, handle)
    };

    let res = thread
        .vfs_view()
        .seek_readdir_session(&handle, &path, &cwd, offset, whence);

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
