use tracing::{debug, error};

use crate::tracer::{thread::TracedThread, work_state::CurrentSyscall};

pub fn track_exit(thread: &mut TracedThread, syscall: &mut CurrentSyscall) {
    let Some(open_guest_path) = syscall.tracked.open_guest_path.take() else {
        return;
    };

    let Ok(fd) = syscall.result else {
        error!(
            errno = %syscall.result.unwrap_err(),
            open_guest_path = %open_guest_path.display(),
            "open failed"
        );

        return;
    };

    let mut env = thread.env.borrow_mut();
    env.fd_dirty.insert(fd);
    env.fd_paths.insert(fd, open_guest_path.clone());

    debug!(
        fd,
        open_guest_path = %open_guest_path.display(),
        "open success (fd tracked)"
    );
}
