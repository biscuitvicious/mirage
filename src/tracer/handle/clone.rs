use std::{
    collections::{HashMap, hash_map::Entry},
    sync::Arc,
};

use anyhow::Result;
use nix::{sys::ptrace, unistd::Pid};
use tracing::{Level, debug, error, info, instrument};

use crate::tracee::thread::TraceeThread;

use crate::tracer::{
    ThreadAction, memory::scratch::TracerScratchArea, process_env::ProcessEnvironment,
    thread::TracedThread,
};

#[instrument(level = Level::INFO, skip(thread, threads), fields(%thread.pid), err)]
pub fn clone_fork_event_stop(
    thread: &mut TracedThread,
    threads: &mut HashMap<Pid, TracedThread>,
) -> Result<ThreadAction> {
    match ptrace::getevent(thread.pid) {
        Ok(child_raw_pid) => {
            let child_pid = Pid::from_raw(child_raw_pid as i32);

            let is_thread = thread
                .work
                .pending_clone_flags
                .map(|flags| (flags as i32) & libc::CLONE_THREAD != 0)
                .unwrap_or(false);

            let (child_tgid, child_env) = if is_thread {
                debug!(parent = %thread.pid, child = %child_pid, "Thread created (CLONE_THREAD)");
                (thread.tgid, Arc::clone(&thread.env))
            } else {
                debug!(parent = %thread.pid, child = %child_pid, "Process forked");
                (
                    child_pid.as_raw(),
                    ProcessEnvironment::inherit_from(&thread.env.borrow()),
                )
            };

            match threads.entry(child_pid) {
                Entry::Vacant(slot) => {
                    let mut child_thread = TracedThread::new(
                        TraceeThread::new(child_pid),
                        &mut thread.vfs,
                        Arc::clone(&thread.stats),
                    );

                    child_thread.work.pending_sigstop_suppression = true;
                    child_thread.tgid = child_tgid;

                    if let Some(parent_scratch) = &thread.env.borrow().scratch_area {
                        child_thread.env.borrow_mut().scratch_area =
                            Some(TracerScratchArea::new(parent_scratch.orig));
                    }

                    child_thread.env = child_env;

                    info!(
                        parent = %thread.pid,
                        child = %child_pid,
                        tgid = child_tgid,
                        is_thread = is_thread,
                        scratch_inherited = thread.env.borrow().scratch_area.is_some(),
                        "Child process registered with inherited state"
                    );
                    slot.insert(child_thread);
                }
                Entry::Occupied(mut slot) => {
                    let child_thread = slot.get_mut();

                    child_thread.work.pending_sigstop_suppression = true;
                    child_thread.tgid = child_tgid;

                    if is_thread {
                        let parent_env = thread.env.borrow();
                        let mut child_env = child_thread.env.borrow_mut();

                        if !child_env.cwd_dirty {
                            child_env.cwd = parent_env.cwd.clone();
                        }

                        for (fd, path) in &parent_env.fd_paths {
                            if !child_env.is_fd_dirty(*fd) {
                                child_env
                                    .fd_paths
                                    .entry(*fd)
                                    .or_insert_with(|| path.clone());
                            }
                        }
                    } else {
                        let parent_env = thread.env.borrow();
                        let mut child_env = child_thread.env.borrow_mut();

                        if !child_env.cwd_dirty {
                            child_env.cwd = parent_env.cwd.clone();
                        }

                        for (fd, path) in &parent_env.fd_paths {
                            if !child_env.is_fd_dirty(*fd) {
                                child_env
                                    .fd_paths
                                    .entry(*fd)
                                    .or_insert_with(|| path.clone());
                            }
                        }
                    }

                    let (cwd_display, fd_count) = {
                        let env = child_thread.env.borrow();
                        (env.cwd.display().to_string(), env.fd_paths.len())
                    };

                    info!(
                        parent = %thread.pid,
                        child = %child_pid,
                        cwd = %cwd_display,
                        fd_count = fd_count,
                        "Late parent event: merged inherited state into existing child"
                    );
                }
            }
        }
        Err(e) => {
            error!(
                error = ?e,
                "Failed to get child PID from ptrace event!"
            );
        }
    }

    Ok(ThreadAction::Resume)
}
