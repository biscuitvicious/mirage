use anyhow::Result;
use nix::errno::Errno;
use tracing::{debug, info, warn};

use crate::tracer::{thread::TracedThread, work_state::CurrentSyscall};

pub fn cleanup_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) {
    let fd = syscall.args[0];
    // On Linux, `close(2)` ALWAYS removes the FD from the process's FD table
    // even when returning `EINTR` or `EIO`; only `EBADF` means the FD was not
    // open in the first place.
    if syscall.result != Err(Errno::EBADF) {
        thread.env.files.lock().close_fd(fd);
        thread.env.uts.lock().close_pending_fd(thread.tgid, fd);
        if let Some(pid_map) = &thread.env.pid_map {
            let mut pm = pid_map.lock();
            pm.close_pending_comm_fd(thread.tgid, fd);
            pm.close_pending_loginuid_fd(thread.tgid, fd);
            pm.close_pending_cgroup_fd(thread.tgid, fd);
        }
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

    if is_cloexec {
        let mut files = thread.env.files.lock();
        let in_range: Vec<u64> = files
            .fd_paths
            .keys()
            .chain(files.synthetic_fds.iter())
            .chain(files.dir_sessions.keys())
            .chain(files.mount_api_fds.keys())
            .chain(files.refreshable_virtual_files.keys())
            .chain(files.virtual_epoll_watches.keys())
            .copied()
            .filter(|&fd| fd >= first && fd <= last)
            .collect();
        for fd in in_range {
            files.set_cloexec(fd, true);
        }
    } else {
        let mut files = thread.env.files.lock();
        let to_remove: Vec<u64> = files
            .fd_paths
            .keys()
            .chain(files.synthetic_fds.iter())
            .chain(files.cloexec_fds.iter())
            .chain(files.dir_sessions.keys())
            .chain(files.mount_api_fds.keys())
            .chain(files.refreshable_virtual_files.keys())
            .chain(files.virtual_epoll_watches.keys())
            .copied()
            .filter(|&fd| fd >= first && fd <= last)
            .collect();
        for fd in to_remove {
            info!(fd, "CLOSE_RANGE: Removing metadata for FD in range");
            files.close_fd(fd);
        }
        drop(files);
        if !is_unshare {
            thread
                .env
                .uts
                .lock()
                .close_pending_range(thread.tgid, first, last);
            if let Some(pid_map) = &thread.env.pid_map {
                let mut pm = pid_map.lock();
                pm.close_pending_comm_range(thread.tgid, first, last);
                pm.close_pending_loginuid_range(thread.tgid, first, last);
                pm.close_pending_cgroup_range(thread.tgid, first, last);
            }
        }
    }

    Ok(())
}
