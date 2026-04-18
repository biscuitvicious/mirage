use std::ops::ControlFlow;

use anyhow::Result;
use nix::errno::Errno;
use tracing::{debug, info};

use crate::tracee::{SyscallResult, registers::ExitStop};
use crate::tracer::thread::TracedThread;
use crate::tracer::vfs::ReaddirSessionKey;
use crate::tracer::work_state::LastEntryStop;

pub fn synthetic_entry(
    thread: &mut TracedThread,
    syscall: &mut LastEntryStop,
) -> Result<ControlFlow<()>> {
    let fd = syscall.args[0];
    if !thread.env.borrow().synthetic_fds.contains(&fd) {
        return Ok(ControlFlow::Continue(()));
    }

    debug!(fd, "CLOSE: Suppressing close for synthetic FD");
    let mut env = thread.env.borrow_mut();
    env.fd_dirty.insert(fd);
    if env.fd_paths.remove(&fd).is_some() {
        thread.vfs.close_readdir_session(ReaddirSessionKey {
            tgid: thread.tgid,
            fd,
        });
    }
    env.synthetic_fds.remove(&fd);
    drop(env);

    super::suppress(thread, syscall, Ok(0))?;
    Ok(ControlFlow::Break(()))
}

pub fn cleanup_exit(thread: &mut TracedThread, syscall: &LastEntryStop, ret: SyscallResult) {
    let fd = syscall.args[0];
    if let Ok(0) = ret {
        let mut env = thread.env.borrow_mut();
        env.fd_dirty.insert(fd);
        if env.fd_paths.remove(&fd).is_some() {
            thread.vfs.close_readdir_session(ReaddirSessionKey {
                tgid: thread.tgid,
                fd,
            });
        }
        env.synthetic_fds.remove(&fd);
    }
}

pub fn range_cleanup_exit(
    thread: &mut TracedThread,
    syscall: &mut LastEntryStop,
    ret: SyscallResult,
) -> Result<()> {
    if !matches!(ret, Ok(0)) {
        return Ok(());
    }

    let first = syscall.args[0];
    let last = syscall.args[1];
    let flags = syscall.args[2] as u32;

    #[cfg(target_arch = "aarch64")]
    const CLOSE_RANGE_CLOEXEC: u32 = 1 << 2;
    #[cfg(not(target_arch = "aarch64"))]
    const CLOSE_RANGE_CLOEXEC: u32 = libc::CLOSE_RANGE_CLOEXEC;

    const CLOSE_RANGE_UNSHARE: u32 = 1 << 1;

    let is_cloexec = (flags & CLOSE_RANGE_CLOEXEC) != 0;

    let valid_flags = CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_UNSHARE;
    if (flags & !valid_flags) != 0 {
        debug!(
            flags = flags,
            "close_range called with unknown flags, returning EINVAL"
        );
        let regs = thread.tracee.registers.load::<ExitStop>()?;
        regs.with(|r| r.result = Err(Errno::EINVAL))?;
        return Ok(());
    }

    if !is_cloexec {
        info!(first, last, "CLOSE_RANGE: Marking range as dirty");
        let mut env = thread.env.borrow_mut();
        env.add_dirty_range(first, last);

        let to_remove: Vec<u64> = env
            .fd_paths
            .keys()
            .filter(|&&fd| fd >= first && fd <= last)
            .cloned()
            .collect();
        for fd in to_remove {
            env.fd_paths.remove(&fd);
            env.synthetic_fds.remove(&fd);
            thread.vfs.close_readdir_session(ReaddirSessionKey {
                tgid: thread.tgid,
                fd,
            });
        }
    }

    Ok(())
}
