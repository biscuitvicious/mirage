use std::ops::ControlFlow;

use anyhow::Result;
use syscalls::Sysno::*;
use tracing::info;

use crate::tracee::SyscallResult;
use crate::tracer::thread::TracedThread;
use crate::tracer::work_state::LastEntryStop;

use super::fd;

pub fn virtualize_entry(
    thread: &mut TracedThread,
    syscall: &mut LastEntryStop,
) -> Result<ControlFlow<()>> {
    #[cfg(target_arch = "x86_64")]
    let is_dup_op = syscall.no == dup || syscall.no == dup2 || syscall.no == dup3;
    #[cfg(target_arch = "aarch64")]
    let is_dup_op = syscall.no == dup || syscall.no == dup3;

    if !is_dup_op {
        return Ok(ControlFlow::Continue(()));
    }

    let old_fd = syscall.args[0];
    if !thread.env.borrow().synthetic_fds.contains(&old_fd) {
        return Ok(ControlFlow::Continue(()));
    }

    let target_fd = match syscall.no {
        #[cfg(target_arch = "x86_64")]
        dup2 | dup3 => Some(syscall.args[1]),
        #[cfg(target_arch = "aarch64")]
        dup3 => Some(syscall.args[1]),
        _ => None,
    };

    let mut env = thread.env.borrow_mut();
    let new_fd = if let Some(fd) = target_fd {
        fd
    } else {
        (3..)
            .find(|&fd| !env.fd_paths.contains_key(&(fd as u64)))
            .unwrap_or(3) as u64
    };

    if let Some(path) = env.fd_paths.get(&old_fd).cloned() {
        env.fd_paths.insert(new_fd, path);
        env.synthetic_fds.insert(new_fd);
        drop(env);
        info!(old_fd, new_fd, %syscall.no, "DUP: Virtualizing synthetic FD duplication");
        super::suppress(thread, syscall, Ok(new_fd))?;
        return Ok(ControlFlow::Break(()));
    }

    Ok(ControlFlow::Continue(()))
}

pub fn fcntl_entry(
    thread: &mut TracedThread,
    syscall: &mut LastEntryStop,
) -> Result<ControlFlow<()>> {
    if syscall.no != fcntl {
        return Ok(ControlFlow::Continue(()));
    }

    let old_fd = syscall.args[0];
    let cmd = syscall.args[1] as i32;
    let is_dup = cmd == libc::F_DUPFD || cmd == libc::F_DUPFD_CLOEXEC;

    if !is_dup || !thread.env.borrow().synthetic_fds.contains(&old_fd) {
        return Ok(ControlFlow::Continue(()));
    }

    let min_fd = syscall.args[2];
    let mut env = thread.env.borrow_mut();
    let new_fd = (min_fd..)
        .find(|&fd| !env.fd_paths.contains_key(&fd))
        .unwrap_or(min_fd);

    if let Some(path) = env.fd_paths.get(&old_fd).cloned() {
        env.fd_paths.insert(new_fd, path);
        env.synthetic_fds.insert(new_fd);
        drop(env);
        info!(
            old_fd,
            new_fd, "FCNTL: Virtualizing synthetic FD duplication"
        );
        super::suppress(thread, syscall, Ok(new_fd))?;
        return Ok(ControlFlow::Break(()));
    }

    Ok(ControlFlow::Continue(()))
}

pub fn track_exit(
    thread: &mut TracedThread,
    syscall: &LastEntryStop,
    ret: SyscallResult,
) -> Result<()> {
    #[cfg(target_arch = "x86_64")]
    let is_dup_op = syscall.no == dup || syscall.no == dup2 || syscall.no == dup3;
    #[cfg(target_arch = "aarch64")]
    let is_dup_op = syscall.no == dup || syscall.no == dup3;

    if !is_dup_op {
        return Ok(());
    }

    let Ok(new_fd) = ret else {
        return Ok(());
    };

    let mut env = thread.env.borrow_mut();
    env.fd_dirty.insert(new_fd);
    let old_fd = syscall.args[0];
    drop(env);
    let path = fd::resolve_fd(thread, old_fd)?;
    info!(old_fd, new_fd, ?path, "DUP: Tracking duplicated FD");
    thread.env.borrow_mut().fd_paths.insert(new_fd, path);

    Ok(())
}

pub fn fcntl_track_exit(
    thread: &mut TracedThread,
    syscall: &LastEntryStop,
    ret: SyscallResult,
) -> Result<()> {
    if syscall.no != fcntl {
        return Ok(());
    }

    let Ok(new_fd) = ret else {
        return Ok(());
    };

    let old_fd = syscall.args[0];
    let cmd = syscall.args[1] as i32;
    let is_dup = cmd == libc::F_DUPFD || cmd == libc::F_DUPFD_CLOEXEC;

    if is_dup {
        let mut env = thread.env.borrow_mut();
        env.fd_dirty.insert(new_fd);
        drop(env);
        let path = fd::resolve_fd(thread, old_fd)?;
        info!(old_fd, new_fd, ?path, "FCNTL DUP: Tracking duplicated FD");
        thread.env.borrow_mut().fd_paths.insert(new_fd, path);
    }

    Ok(())
}
