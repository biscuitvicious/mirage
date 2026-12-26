use std::ops::ControlFlow;

use anyhow::Result;
use tracing::{debug, info, warn};

use crate::tracer::{thread::TracedThread, vfs::ReaddirSessionKey, work_state::CurrentSyscall};

pub fn synthetic_entry(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    let fd = syscall.args[0];
    if !thread.env.files.lock().synthetic_fds.contains(&fd) {
        return Ok(ControlFlow::Continue(()));
    }

    debug!(fd, "CLOSE: Suppressing close for synthetic FD");
    let mut files = thread.env.files.lock();
    files.fd_dirty.insert(fd);
    if files.fd_paths.remove(&fd).is_some() {
        thread.vfs.lock().close_readdir_session(ReaddirSessionKey {
            tgid: thread.tgid,
            fd,
        });
    }
    files.synthetic_fds.remove(&fd);
    drop(files);

    super::suppress(thread, syscall, Ok(0))?;
    Ok(ControlFlow::Break(()))
}

pub fn cleanup_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) {
    let fd = syscall.args[0];
    if let Ok(0) = syscall.result {
        let mut files = thread.env.files.lock();
        files.fd_dirty.insert(fd);
        if files.fd_paths.remove(&fd).is_some() {
            thread.vfs.lock().close_readdir_session(ReaddirSessionKey {
                tgid: thread.tgid,
                fd,
            });
        }
        files.synthetic_fds.remove(&fd);
        drop(files);
        thread.env.uts.lock().close_pending_fd(thread.tgid, fd);
    }
}

pub fn range_cleanup_exit(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let Ok(_) = syscall.result else {
        return Ok(());
    };

    let first = syscall.args[0];
    let last = syscall.args[1];
    let flags = syscall.args[2] as u32;

    #[cfg(any(
        target_arch = "aarch64",
        all(target_arch = "x86_64", target_os = "android")
    ))]
    const CLOSE_RANGE_CLOEXEC: u32 = 1 << 2;
    #[cfg(not(any(
        target_arch = "aarch64",
        all(target_arch = "x86_64", target_os = "android")
    )))]
    const CLOSE_RANGE_CLOEXEC: u32 = libc::CLOSE_RANGE_CLOEXEC;

    const CLOSE_RANGE_UNSHARE: u32 = 1 << 1;

    let is_cloexec = (flags & CLOSE_RANGE_CLOEXEC) != 0;
    let is_unshare = (flags & CLOSE_RANGE_UNSHARE) != 0;

    let valid_flags = CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_UNSHARE;
    if (flags & !valid_flags) != 0 {
        warn!(
            flags = flags,
            "close_range called with unknown flags, allowing kernel result to stand"
        );
    }

    if is_unshare {
        debug!(
            first,
            last, "CLOSE_RANGE: Unsharing calling thread FD table"
        );
        thread.env.unshare_files();
    }

    // Even if it's CLOEXEC, the FD state has mutated, so we mark it dirty.
    info!(
        first,
        last, is_cloexec, is_unshare, "CLOSE_RANGE: Marking range as dirty"
    );
    let mut files = thread.env.files.lock();
    files.add_dirty_range(first, last);

    if !is_cloexec && syscall.result.is_ok() {
        let to_remove: Vec<u64> = files
            .fd_paths
            .keys()
            .filter(|&&fd| fd >= first && fd <= last)
            .cloned()
            .collect();
        for fd in to_remove {
            info!(fd, "CLOSE_RANGE: Removing metadata for FD in range");
            files.fd_paths.remove(&fd);
            files.synthetic_fds.remove(&fd);
            if !is_unshare {
                thread.vfs.lock().close_readdir_session(ReaddirSessionKey {
                    tgid: thread.tgid,
                    fd,
                });
            }
        }
        drop(files);
        if !is_unshare {
            thread
                .env
                .uts
                .lock()
                .close_pending_range(thread.tgid, first, last);
        }
    }

    Ok(())
}
