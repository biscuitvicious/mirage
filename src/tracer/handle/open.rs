use tracing::{debug, error};

use crate::tracee::SyscallResult;
use crate::tracer::{thread::TracedThread, work_state::LastEntryStop};

pub fn track_exit(thread: &mut TracedThread, syscall: &mut LastEntryStop, ret: SyscallResult) {
    let pending_open_path = syscall.pending_open_path.take();

    let Some(guest_path) = pending_open_path else {
        return;
    };

    match ret {
        Ok(fd) => {
            let mut env = thread.env.borrow_mut();
            env.fd_dirty.insert(fd);
            env.fd_paths.insert(fd, guest_path.clone());
            debug!(
                fd,
                guest_path = %guest_path.to_string_lossy(),
                "open success (fd tracked)"
            );
        }
        Err(errno) => {
            error!(
                %errno,
                guest_path = %guest_path.to_string_lossy(),
                "open failed"
            );
        }
    }
}
