use std::ops::ControlFlow;

use crate::registry::generated::Sysnr::*;
use anyhow::Result;
use nix::errno::Errno;
use tracing::info;

use crate::tracer::{thread::TracedThread, vfs::ReaddirSessionKey, work_state::CurrentSyscall};

pub fn virtualize_entry(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    let is_dup_op = syscall.nr == dup || syscall.nr == dup2 || syscall.nr == dup3;

    if !is_dup_op {
        return Ok(ControlFlow::Continue(()));
    }

    let old_fd = syscall.args[0];
    if !thread.env.files.lock().synthetic_fds.contains(&old_fd) {
        return Ok(ControlFlow::Continue(()));
    }

    let target_fd = match syscall.nr {
        dup2 | dup3 => {
            let target = syscall.args[1];
            if (target as i32) < 0 {
                super::suppress(thread, syscall, Err(Errno::EBADF))?;
                return Ok(ControlFlow::Break(()));
            }
            if syscall.nr == dup3 {
                let flags = syscall.args[2] as i32;
                if target == old_fd || (flags & !libc::O_CLOEXEC) != 0 {
                    super::suppress(thread, syscall, Err(Errno::EINVAL))?;
                    return Ok(ControlFlow::Break(()));
                }
            }
            if target == old_fd {
                super::suppress(thread, syscall, Ok(old_fd))?;
                return Ok(ControlFlow::Break(()));
            }
            Some(target)
        }
        _ => None,
    };

    let mut files = thread.env.files.lock();
    let new_fd = if let Some(fd) = target_fd {
        fd
    } else {
        (3..)
            .find(|&fd| !files.fd_paths.contains_key(&(fd as u64)))
            .unwrap_or(3) as u64
    };

    if let Some(path) = files.fd_paths.get(&old_fd).cloned() {
        files.fd_dirty.insert(new_fd);
        files.fd_paths.insert(new_fd, path);
        files.synthetic_fds.insert(new_fd);
        drop(files);
        thread.vfs.lock().close_readdir_session(ReaddirSessionKey {
            tgid: thread.tgid,
            fd: new_fd,
        });
        info!(old_fd, new_fd, %syscall.nr, "DUP: Virtualizing synthetic FD duplication");
        super::suppress(thread, syscall, Ok(new_fd))?;
        return Ok(ControlFlow::Break(()));
    }

    Ok(ControlFlow::Continue(()))
}

pub fn fcntl_entry(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    if syscall.nr != fcntl {
        return Ok(ControlFlow::Continue(()));
    }

    let old_fd = syscall.args[0];
    let cmd = syscall.args[1] as i32;
    let is_dup = cmd == libc::F_DUPFD || cmd == libc::F_DUPFD_CLOEXEC;

    if !is_dup || !thread.env.files.lock().synthetic_fds.contains(&old_fd) {
        return Ok(ControlFlow::Continue(()));
    }

    let min_fd = syscall.args[2];
    if (min_fd as i32) < 0 {
        super::suppress(thread, syscall, Err(Errno::EINVAL))?;
        return Ok(ControlFlow::Break(()));
    }
    let mut files = thread.env.files.lock();
    let new_fd = (min_fd..)
        .find(|&fd| !files.fd_paths.contains_key(&fd))
        .unwrap_or(min_fd);

    if let Some(path) = files.fd_paths.get(&old_fd).cloned() {
        files.fd_dirty.insert(new_fd);
        files.fd_paths.insert(new_fd, path);
        files.synthetic_fds.insert(new_fd);
        drop(files);
        info!(
            old_fd,
            new_fd, "FCNTL: Virtualizing synthetic FD duplication"
        );
        super::suppress(thread, syscall, Ok(new_fd))?;
        return Ok(ControlFlow::Break(()));
    }

    Ok(ControlFlow::Continue(()))
}

fn track_duplicated_fd(thread: &mut TracedThread, old_fd: u64, new_fd: u64) {
    if new_fd == old_fd {
        return;
    }

    let mut files = thread.env.files.lock();
    files.fd_dirty.insert(new_fd);
    files.synthetic_fds.remove(&new_fd);
    let path = files.fd_paths.get(&old_fd).cloned();
    match &path {
        Some(p) => {
            files.fd_paths.insert(new_fd, p.clone());
        }
        None => {
            files.fd_paths.remove(&new_fd);
        }
    }
    drop(files);
    thread
        .env
        .uts
        .lock()
        .dup_pending_fd(thread.tgid, old_fd, new_fd);

    thread.vfs.lock().close_readdir_session(ReaddirSessionKey {
        tgid: thread.tgid,
        fd: new_fd,
    });
    info!(old_fd, new_fd, ?path, "DUP: Tracking duplicated FD");
}

pub fn track_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) {
    let is_dup_op = syscall.nr == dup || syscall.nr == dup2 || syscall.nr == dup3;

    if !is_dup_op {
        return;
    }

    let Ok(new_fd) = syscall.result else {
        return;
    };

    track_duplicated_fd(thread, syscall.args[0], new_fd);
}

pub fn fcntl_track_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) {
    if syscall.nr != fcntl {
        return;
    }

    let Ok(new_fd) = syscall.result else {
        return;
    };

    let cmd = syscall.args[1] as i32;
    let is_dup = cmd == libc::F_DUPFD || cmd == libc::F_DUPFD_CLOEXEC;

    if is_dup {
        track_duplicated_fd(thread, syscall.args[0], new_fd);
    }
}
