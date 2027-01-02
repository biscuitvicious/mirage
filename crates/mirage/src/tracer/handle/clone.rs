use std::collections::HashMap;

use anyhow::Result;
use nix::{sys::ptrace, unistd::Pid};
use tracing::{Level, debug, error, info, instrument};

use crate::tracee::thread::TraceeThread;

use crate::tracer::{ThreadAction, thread::TracedThread};

#[instrument(level = Level::INFO, skip(thread, threads), fields(%thread.pid), err)]
pub fn clone_fork_event_stop(
    thread: &mut TracedThread,
    threads: &mut HashMap<Pid, TracedThread>,
    event_raw_id: i32,
) -> Result<ThreadAction> {
    match ptrace::getevent(thread.pid) {
        Ok(child_raw_pid) => {
            let child_pid = Pid::from_raw(child_raw_pid as i32);

            let flags = thread.work.pending.clone_flags.unwrap_or({
                if event_raw_id == libc::PTRACE_EVENT_VFORK {
                    (libc::CLONE_VM | libc::CLONE_VFORK) as u64
                } else {
                    0
                }
            });

            let is_thread = (flags & libc::CLONE_THREAD as u64) != 0;
            let child_tgid = if is_thread {
                debug!(parent = %thread.pid, child = %child_pid, flags, "Thread created (CLONE_THREAD)");
                thread.tgid
            } else {
                debug!(parent = %thread.pid, child = %child_pid, flags, "Process created");
                child_pid.as_raw()
            };

            let child_env = thread.env.clone_for_child(flags);

            let child_identity = thread.virtual_identity();
            let (child_hostname, child_domainname) = {
                let mut uts = thread.env.uts.lock();
                if !is_thread {
                    uts.fork_pending_fds(thread.tgid, child_tgid);
                }
                uts.uts_snapshot()
            };
            let child_vfs = if (flags & super::identity::CLONE_NEWNS) != 0 {
                crate::tracer::shared::Shared::new(thread.vfs.lock().clone_for_new_namespace())
            } else {
                thread.vfs.clone()
            };
            let mut child_thread = TracedThread::new(
                TraceeThread::new(child_pid),
                child_vfs.clone(),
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
                    hostname: child_hostname,
                    domainname: child_domainname,
                },
            );

            child_thread.tgid = child_tgid;
            child_thread.env = child_env;

            let pending_cgroup = thread.work.pending.clone_cgroup_target.take();
            let mut hold_parent = None;
            if let Some(pid_map) = &thread.env.pid_map {
                let mut pm = pid_map.lock();
                let entry = pm.register_clone(thread.pid.as_raw(), child_pid.as_raw(), is_thread);
                pm.set_ns_ids(
                    child_pid.as_raw(),
                    child_vfs.lock().mnt_ns_id(),
                    child_thread.env.uts_ns_id(),
                );
                if !is_thread {
                    pm.set_rlimits(child_tgid, child_thread.env.rlimits.clone());
                    pm.fork_pending_loginuid_fds(thread.tgid, child_tgid);
                }
                if !is_thread && let Some((host_root, cg_rel)) = pending_cgroup {
                    pm.set_cgroup_path(child_tgid, cg_rel.clone());
                    pm.sync_cgroup_dir_files(&host_root, &cg_rel);
                }
                drop(pm);
                let guest_tid = entry.guest_tid;
                if (flags & libc::CLONE_PARENT_SETTID as u64) != 0
                    && let Some(ptr) = thread.work.pending.clone_parent_tidptr
                    && let Err(e) = thread
                        .tracee
                        .memory
                        .write_bytes(ptr, &guest_tid.to_ne_bytes())
                {
                    // Linux ignores `put_user` faults for CLONE_PARENT_SETTID.
                    debug!(?e, ptr, guest_tid, "Failed to rewrite CLONE_PARENT_SETTID");
                }
                if (flags & libc::CLONE_CHILD_SETTID as u64) != 0
                    && let Some(ptr) = thread.work.pending.clone_child_tidptr
                {
                    // Apply on the child's initial PTRACE_EVENT_STOP so the
                    // write lands strictly after kernel `schedule_tail()` wrote
                    // `host_tid` and before any child user instruction runs.
                    child_thread.work.pending.child_settid = Some((ptr, guest_tid));
                    if (flags & libc::CLONE_VM as u64) != 0 {
                        // Prevent the parent from observing `host_tid` via
                        // shared memory (e.g. `pthread_kill`) before the child
                        // reaches its initial stop and rewrites `*ctid`.
                        hold_parent = Some(child_pid);
                    }
                }
                debug!(
                    parent = %thread.pid,
                    child = %child_pid,
                    guest_tid = entry.guest_tid,
                    guest_tgid = entry.guest_tgid,
                    guest_ppid = entry.guest_ppid,
                    "Registered clone/fork in PidMap"
                );
            }

            info!(
                parent = %thread.pid,
                child = %child_pid,
                tgid = child_tgid,
                flags,
                is_thread,
                scratch_inherited = thread.env.mm.lock().scratch_area.is_some(),
                "Child registered with inherited state"
            );

            threads.entry(child_pid).or_insert(child_thread);

            return Ok(match hold_parent {
                Some(cpid) => ThreadAction::HoldForChildInit(cpid),
                None => ThreadAction::Resume,
            });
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
