use crate::registry::generated::Sysnr::*;
use tracing::{debug, info};

use crate::tracer::{thread::TracedThread, work_state::CurrentSyscall};

fn track_duplicated_fd(thread: &mut TracedThread, old_fd: u64, new_fd: u64, cloexec: bool) {
    let is_dir = {
        let files = thread.env.files.lock();
        if files.synthetic_fds.contains(&old_fd) || files.dir_sessions.contains_key(&old_fd) {
            true
        } else if let Some(path) = files.fd_paths.get(&old_fd).cloned() {
            drop(files);
            let cwd = thread.env.cwd();
            thread.vfs_view().is_dir_path(&path, &cwd)
        } else {
            false
        }
    };
    thread
        .env
        .files
        .lock()
        .dup_fd(old_fd, new_fd, cloexec, is_dir);
    thread
        .env
        .uts
        .lock()
        .dup_pending_fd(thread.tgid, old_fd, new_fd);
    if let Some(pid_map) = &thread.env.pid_map {
        let mut pm = pid_map.lock();
        pm.dup_pending_comm_fd(thread.tgid, old_fd, new_fd);
        pm.dup_pending_loginuid_fd(thread.tgid, old_fd, new_fd);
        pm.dup_pending_cgroup_fd(thread.tgid, old_fd, new_fd);
    }

    info!(
        old_fd,
        new_fd, cloexec, is_dir, "DUP: Tracking duplicated FD"
    );
}

pub fn track_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) {
    let is_dup_op = syscall.nr == dup || syscall.nr == dup2 || syscall.nr == dup3;

    if !is_dup_op {
        return;
    }

    let Ok(new_fd) = syscall.result else {
        return;
    };

    let cloexec = syscall.nr == dup3 && ((syscall.args[2] as i32) & libc::O_CLOEXEC) != 0;
    track_duplicated_fd(thread, syscall.args[0], new_fd, cloexec);
}

pub fn fcntl_track_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) {
    if syscall.nr != fcntl {
        return;
    }

    let Ok(ret) = syscall.result else {
        return;
    };

    let old_fd = syscall.args[0];
    let cmd = syscall.args[1] as i32;
    match cmd {
        libc::F_DUPFD => track_duplicated_fd(thread, old_fd, ret, false),
        libc::F_DUPFD_CLOEXEC => track_duplicated_fd(thread, old_fd, ret, true),
        libc::F_SETFD => {
            let cloexec = ((syscall.args[2] as i32) & libc::FD_CLOEXEC) != 0;
            thread.env.files.lock().set_cloexec(old_fd, cloexec);
            debug!(fd = old_fd, cloexec, "FCNTL: Updated FD_CLOEXEC");
        }
        _ => {}
    }
}
