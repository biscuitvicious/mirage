use tracing::{debug, error};

use crate::tracer::{thread::TracedThread, work_state::CurrentSyscall};

pub fn track_exit(thread: &mut TracedThread, syscall: &mut CurrentSyscall) {
    let pending_uts = thread.work.pending_uts_open.take();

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

    let mut files = thread.env.files.lock();
    files.fd_dirty.insert(fd);
    files.fd_paths.insert(fd, open_guest_path.clone());
    drop(files);

    if let Some(pending) = pending_uts {
        // Immediately unlink the temporary backing path from host tmpdir while
        // keeping the File handle alive for writable UTS files.
        let (file, temp_path) = pending.temp_file.into_parts();
        drop(temp_path);
        if pending.is_write {
            thread.env.uts.lock().register_pending_write(
                thread.tgid,
                fd,
                pending.field,
                file,
                pending.initial_bytes,
            );
        }
    }

    debug!(
        fd,
        open_guest_path = %open_guest_path.display(),
        "open success (fd tracked)"
    );
}
