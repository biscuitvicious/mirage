use std::collections::{HashMap, HashSet};

use anyhow::Result;
use nix::{sys::ptrace, unistd::Pid};
use tracing::{Level, debug, error, info, instrument};

use crate::tracee::thread::TraceeThread;

use crate::tracer::{
    ThreadAction, memory::scratch::TracerScratchArea, process_env::ProcessEnvironment,
    shared::Shared, thread::TracedThread,
};

#[instrument(level = Level::INFO, skip(thread, threads, pending_children), fields(%thread.pid), err)]
pub fn clone_fork_event_stop(
    thread: &mut TracedThread,
    threads: &mut HashMap<Pid, TracedThread>,
    pending_children: &mut HashSet<Pid>,
    seccomp_mode: bool,
) -> Result<ThreadAction> {
    match ptrace::getevent(thread.pid) {
        Ok(child_raw_pid) => {
            let child_pid = Pid::from_raw(child_raw_pid as i32);

            let was_pending = pending_children.remove(&child_pid);
            if was_pending {
                debug!(
                    parent = %thread.pid,
                    child = %child_pid,
                    "Child was stashed in pending_children — now setting up"
                );
            }

            let is_thread = thread
                .work
                .pending
                .clone_flags
                .map(|flags| (flags as i32) & libc::CLONE_THREAD != 0)
                .unwrap_or(false);

            let (child_tgid, child_env) = if is_thread {
                debug!(parent = %thread.pid, child = %child_pid, "Thread created (CLONE_THREAD)");
                (thread.tgid, thread.env.clone())
            } else {
                debug!(parent = %thread.pid, child = %child_pid, "Process forked");
                (
                    child_pid.as_raw(),
                    Shared::new(ProcessEnvironment::inherit_from(&thread.env.lock())),
                )
            };

            let child_identity = thread.virtual_identity();
            // Capture the UTS names before building the config literal: a
            // second `thread.env.lock()` inside the literal would deadlock,
            // because the first guard lives until the end of the statement.
            let (child_hostname, child_domainname) = {
                let env = thread.env.lock();
                let mut uts = env.uts.lock();
                if !is_thread {
                    uts.fork_pending_fds(thread.tgid, child_tgid);
                }
                uts.uts_snapshot()
            };
            let mut child_thread = TracedThread::new(
                TraceeThread::new(child_pid),
                thread.vfs.clone(),
                thread.stats.clone(),
                &crate::config::IdentityConfig {
                    uid: child_identity.uid,
                    gid: child_identity.gid,
                    euid: child_identity.euid,
                    egid: child_identity.egid,
                    ruid: child_identity.ruid,
                    rgid: child_identity.rgid,
                    suid: child_identity.suid,
                    sgid: child_identity.sgid,
                    groups: child_identity.groups,
                    // The child's `ProcessEnvironment` comes from
                    // `inherit_from`; these values only keep the literal
                    // faithful to the parent.
                    hostname: child_hostname,
                    domainname: child_domainname,
                },
            );

            child_thread.work.pending.sigstop_suppression = true;
            child_thread.tgid = child_tgid;

            let parent_scratch_orig = thread.env.lock().scratch_area.as_ref().map(|s| s.orig);
            if let Some(orig) = parent_scratch_orig {
                child_thread.env.lock().scratch_area = Some(TracerScratchArea::new(orig));
            }

            child_thread.env = child_env;

            info!(
                parent = %thread.pid,
                child = %child_pid,
                tgid = child_tgid,
                is_thread = is_thread,
                was_pending = was_pending,
                scratch_inherited = thread.env.lock().scratch_area.is_some(),
                "Child registered with inherited state"
            );

            let child = threads.entry(child_pid).or_insert(child_thread);

            if was_pending {
                child.resume(seccomp_mode, ThreadAction::Resume)?;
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
