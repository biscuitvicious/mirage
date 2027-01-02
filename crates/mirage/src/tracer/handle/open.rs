use tracing::debug;

use crate::tracer::{thread::TracedThread, work_state::CurrentSyscall};

pub fn track_exit(thread: &mut TracedThread, syscall: &mut CurrentSyscall) {
    let pending_uts = thread.work.pending_uts_open.take();
    let pending_comm = thread.work.pending_comm_open.take();
    let pending_loginuid = thread.work.pending_loginuid_open.take();
    let pending_cgroup = thread.work.pending_cgroup_open.take();
    let pending_virtual_file = thread.work.pending_virtual_file_open.take();
    let pending_virtual_file_refreshable =
        std::mem::take(&mut thread.work.pending_virtual_file_refreshable);
    let pending_detached_subfd = thread.work.pending_detached_subfd.take();
    let is_synthetic = syscall.tracked.open_is_synthetic;
    let is_cloexec = syscall.tracked.open_is_cloexec;
    let is_opath = syscall.tracked.open_is_opath;
    let is_writable_mount = syscall.tracked.open_is_writable_mount;
    let is_lower_overlay = syscall.tracked.open_is_lower_overlay;

    if let Some((mount, rel_path, cloexec)) = pending_detached_subfd {
        if let Ok(fd) = syscall.result {
            let mut files = thread.env.files.lock();
            files.close_fd(fd);
            files.mount_api_fds.insert(
                fd,
                crate::tracer::process_env::MountApiFd::DetachedSubFd { mount, rel_path },
            );
            files.set_cloexec(fd, cloexec);
            debug!(fd, cloexec, "open relative to detached mount succeeded");
        }
        return;
    }

    if syscall.tracked.open_is_tmpfile {
        if let Ok(fd) = syscall.result {
            let mut files = thread.env.files.lock();
            files.close_fd(fd);
            files.set_cloexec(fd, is_cloexec);
            if is_writable_mount {
                files.writable_mount_fds.insert(fd);
            }
            debug!(
                fd,
                is_cloexec, "open(O_TMPFILE) success (unlinked tmpfile fd)"
            );
        }
        return;
    }

    let Some(open_guest_path) = syscall.tracked.open_guest_path.take() else {
        return;
    };

    let Ok(fd) = syscall.result else {
        debug!(
            errno = %syscall.result.unwrap_err(),
            open_guest_path = %open_guest_path.display(),
            "open failed"
        );

        return;
    };

    {
        let mut files = thread.env.files.lock();
        files.fd_paths.insert(fd, open_guest_path.clone());
        if is_synthetic {
            files.synthetic_fds.insert(fd);
        } else {
            files.synthetic_fds.remove(&fd);
        }
        if is_opath {
            files.opath_fds.insert(fd);
        } else {
            files.opath_fds.remove(&fd);
        }
        if is_writable_mount {
            files.writable_mount_fds.insert(fd);
        } else {
            files.writable_mount_fds.remove(&fd);
        }
        if is_lower_overlay {
            files.lower_overlay_fds.insert(fd);
        } else {
            files.lower_overlay_fds.remove(&fd);
        }
        files.copied_up_host.remove(&fd);
        files.set_cloexec(fd, is_cloexec);
        // Fresh open gets a fresh open file description (never inherits a prior
        // readdir session that happened to reuse this FD number).
        files.dir_sessions.remove(&fd);
        if pending_virtual_file_refreshable && let Some(pvf) = pending_virtual_file {
            let backing_file = match pvf {
                crate::tracer::work_state::PendingVirtualFileOpen::Memfd(owned) => {
                    std::fs::File::from(owned)
                }
                crate::tracer::work_state::PendingVirtualFileOpen::TempFile(tf) => {
                    let (file, temp_path) = tf.into_parts();
                    drop(temp_path);
                    file
                }
            };
            files
                .refreshable_virtual_files
                .insert(fd, crate::tracer::shared::Shared::new(backing_file));
        } else {
            files.refreshable_virtual_files.remove(&fd);
        }
    }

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

    if let Some(pending) = pending_comm {
        let (file, temp_path) = pending.temp_file.into_parts();
        drop(temp_path);
        if let Some(pid_map) = &thread.env.pid_map {
            pid_map.lock().register_pending_comm_write(
                pending.target_host_tid,
                thread.tgid,
                fd,
                file,
                pending.initial_bytes,
            );
        }
    }

    if let Some(pending) = pending_loginuid {
        let (file, temp_path) = pending.temp_file.into_parts();
        drop(temp_path);
        if let Some(pid_map) = &thread.env.pid_map {
            pid_map.lock().register_pending_loginuid_write(
                pending.target_host_tgid,
                thread.tgid,
                fd,
                file,
                pending.initial_bytes,
            );
        }
    }

    if let Some(pending) = pending_cgroup {
        let (file, temp_path) = pending.temp_file.into_parts();
        drop(temp_path);
        if let Some(pid_map) = &thread.env.pid_map {
            pid_map.lock().register_pending_cgroup_write(
                crate::tracer::pid_map::CgroupWriteTarget {
                    host_root: pending.host_cgroup_root,
                    rel_path: pending.cgroup_rel_path,
                    caller_host_tgid: pending.caller_host_tgid,
                },
                thread.tgid,
                fd,
                file,
                pending.initial_bytes,
            );
        }
    }

    debug!(
        fd,
        is_synthetic,
        is_cloexec,
        open_guest_path = %open_guest_path.display(),
        "open success (fd tracked)"
    );
}
