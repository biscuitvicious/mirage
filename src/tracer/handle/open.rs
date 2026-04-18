use tracing::{debug, error};

use crate::tracee::SyscallResult;
use crate::tracer::{thread::TracedThread, work_state::LastEntryStop};

pub fn track_exit(thread: &mut TracedThread, syscall: &mut LastEntryStop, ret: SyscallResult) {
    let Some(guest_path) = syscall.pending_open_path.take() else {
        return;
    };

    let Ok(fd) = ret else {
        error!(
            errno = %ret.unwrap_err(),
            guest_path = %guest_path.to_string_lossy(),
            "open failed"
        );

        return;
    };

    let mut env = thread.env.borrow_mut();
    env.fd_dirty.insert(fd);
    env.fd_paths.insert(fd, guest_path.clone());

    debug!(
        fd,
        guest_path = %guest_path.to_string_lossy(),
        "open success (fd tracked)"
    );
}
