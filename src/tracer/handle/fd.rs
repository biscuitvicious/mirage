use std::fs::read_link;
use std::ops::ControlFlow;
use std::path::PathBuf;

use anyhow::Result;
use nix::errno::Errno;
use tracing::debug;

use crate::tracee::registers::EntryStop;

use crate::tracer::{auto_resolve::AutoResolveFd, thread::TracedThread, work_state::LastEntryStop};

pub fn resolve_fd(thread: &TracedThread, fd: u64) -> Option<PathBuf> {
    if let Some(path) = thread.env.borrow().fd_paths.get(&fd) {
        return Some(path.clone());
    }

    let fd_link = format!("/proc/{}/fd/{}", thread.pid, fd);
    if let Ok(host_path) = read_link(fd_link)
        && let Some(guest_path) = thread.vfs.mask_path(&host_path)
    {
        thread
            .env
            .borrow_mut()
            .fd_paths
            .insert(fd, guest_path.clone());
        return Some(guest_path);
    }

    None
}

pub fn try_fd_virtualization(
    thread: &mut TracedThread,
    syscall: &mut LastEntryStop,
) -> Result<ControlFlow<()>> {
    let Some(auto_resolve) = AutoResolveFd::of(syscall.no) else {
        return Ok(ControlFlow::Continue(()));
    };

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    auto_resolve_fd_arg(thread, syscall, auto_resolve, &regs)
}

fn auto_resolve_fd_arg(
    thread: &mut TracedThread,
    syscall: &mut LastEntryStop,
    auto_resolve: AutoResolveFd,
    regs: &crate::tracee::registers::Registers<EntryStop>,
) -> Result<ControlFlow<()>> {
    let fd = regs.syscall.args[auto_resolve.fd];

    let env = thread.env.borrow();
    let guest_path = env.fd_paths.get(&fd).cloned();
    let is_synthetic = env.synthetic_fds.contains(&fd);
    drop(env);

    if is_synthetic {
        debug!(
            syscall = %syscall.no,
            fd,
            virtual_path = ?guest_path,
            intent = ?auto_resolve.intent,
            "Synthetic FD: suppressing with EBUSY (virtual mount point)"
        );

        syscall.suppress(Err(Errno::EBUSY), regs)?;
        return Ok(ControlFlow::Break(()));
    }

    if let Some(ref path) = guest_path
        && thread.vfs.is_path_mount_point(path)
    {
        debug!(
            syscall = %syscall.no,
            fd,
            ?path,
            "Real FD on mount point: suppressing with EBUSY"
        );

        syscall.suppress(Err(Errno::EBUSY), regs)?;
        return Ok(ControlFlow::Break(()));
    }

    if auto_resolve.intent.is_write()
        && let Some(ref path) = guest_path
        && thread.vfs.is_mount_stack_read_only(path)
    {
        debug!(
            syscall = %syscall.no,
            fd,
            ?path,
            intent = ?auto_resolve.intent,
            "Real FD on read-only mount with write intent: suppressing with EROFS"
        );

        syscall.suppress(Err(Errno::EROFS), regs)?;
        return Ok(ControlFlow::Break(()));
    }

    debug!(
        syscall = %syscall.no,
        fd,
        "FD is real and not on mount point, allowing syscall to pass through to kernel"
    );
    Ok(ControlFlow::Continue(()))
}
