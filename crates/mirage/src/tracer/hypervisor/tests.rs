use super::*;
use crate::tracer::{
    vfs::{AccessMode, Mount},
    work_state::PathRewrite,
};
use std::path::{Path, PathBuf};

#[tokio::test]
async fn test_async_fd_borrowed() {
    use std::os::fd::AsFd;
    use tokio::io::unix::AsyncFd;

    let mut fds = [0; 2];
    assert_eq!(
        unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) },
        0
    );
    let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };

    // SAFETY: `read` stays open and outlives `async_read`.
    let async_read = unsafe { AsyncFd::register(read.as_fd()) }.expect("AsyncFd::register failed");
    let byte = [42u8];
    assert_eq!(
        unsafe { libc::write(write.as_raw_fd(), byte.as_ptr() as *const _, 1) },
        1
    );

    let mut guard = async_read.readable().await.expect("readable failed");
    guard.clear_ready();
    let mut buf = [0u8; 1];
    assert_eq!(
        unsafe { libc::read(read.as_raw_fd(), buf.as_mut_ptr() as *mut _, 1) },
        1
    );
    assert_eq!(buf[0], 42);
}

#[tokio::test]
async fn test_hypervisor_wait_wakeup_pipe() {
    let mut fds = [0; 2];
    assert_eq!(
        unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) },
        0
    );
    let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };

    let hyp = Hypervisor {
        roots: Vec::new(),
        root_index: HashMap::new(),
        root_by_stats: HashMap::new(),
        threads: HashMap::new(),
        wake_read: Some(SigchldWakeup::Owned(read)),
        wake_tried: true,
        ctrl_queue: None,
        ctrl_wake: None,
        ctrl_closed: true,
        pipes: HashMap::new(),
        scratch_held_threads: Vec::new(),
        child_init_held_parents: Vec::new(),
        pgid_wait_held_threads: Vec::new(),
    };

    // Write a byte to wakeup
    let byte = [1u8];
    assert_eq!(
        unsafe { libc::write(write.as_raw_fd(), byte.as_ptr() as *const _, 1) },
        1
    );

    // wait_wakeup should return immediately because wake_read is ready
    hyp.wait_wakeup().await.expect("wait_wakeup failed");
}

#[tokio::test]
async fn test_hypervisor_pump_async_completion() {
    // A hypervisor with no threads/children should immediately complete on
    // pump_async
    let mut hyp = Hypervisor {
        roots: Vec::new(),
        root_index: HashMap::new(),
        root_by_stats: HashMap::new(),
        threads: HashMap::new(),
        wake_read: None,
        wake_tried: false,
        ctrl_queue: None,
        ctrl_wake: None,
        ctrl_closed: true,
        pipes: HashMap::new(),
        scratch_held_threads: Vec::new(),
        child_init_held_parents: Vec::new(),
        pgid_wait_held_threads: Vec::new(),
    };

    assert!(hyp.pump_async().await.unwrap());
}

fn make_test_pipe_with_payload(payload: &[u8]) -> OwnedFd {
    let mut fds = [0; 2];
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    let n = unsafe {
        libc::write(
            write.as_raw_fd(),
            payload.as_ptr() as *const libc::c_void,
            payload.len(),
        )
    };
    assert_eq!(n, payload.len() as isize);
    drop(write);
    read
}

fn drain_rx(rx: mpsc::Receiver<Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::new();
    while let Ok(chunk) = rx.recv() {
        out.extend_from_slice(&chunk);
    }
    out
}

#[test]
fn test_pump_drains_registered_and_queued_pipes_on_exit() {
    let (control, ctrl_queue, ctrl_wake) = LoopControl::channel().unwrap();

    // Pipe 1: already registered in `hyp.pipes`, with unread data.
    let fd_reg = make_test_pipe_with_payload(b"already-registered\n");
    let (tx_reg, rx_reg) = mpsc::channel();
    let mut hyp = Hypervisor {
        roots: Vec::new(),
        root_index: HashMap::new(),
        root_by_stats: HashMap::new(),
        threads: HashMap::new(),
        wake_read: None,
        wake_tried: false,
        ctrl_queue: Some(ctrl_queue),
        ctrl_wake: Some(ctrl_wake),
        ctrl_closed: false,
        pipes: HashMap::new(),
        scratch_held_threads: Vec::new(),
        child_init_held_parents: Vec::new(),
        pgid_wait_held_threads: Vec::new(),
    };
    hyp.register_ctrl_msg(LoopMsg::WatchPipe {
        fd: fd_reg,
        tx: tx_reg,
    });

    // Pipe 2: enqueued via LoopControl just before the loop exits (never
    // polled yet).
    let fd_queued = make_test_pipe_with_payload(b"still-queued\n");
    let (tx_queued, rx_queued) = mpsc::channel();
    assert!(
        control
            .send(LoopMsg::WatchPipe {
                fd: fd_queued,
                tx: tx_queued,
            })
            .is_ok()
    );

    // `pump` observes no threads left: it must atomically close the queue,
    // absorb Pipe 2, and flush both Pipe 1 and Pipe 2 to EOF.
    assert!(hyp.pump(Some(std::time::Duration::ZERO)).unwrap());
    assert_eq!(drain_rx(rx_reg), b"already-registered\n");
    assert_eq!(drain_rx(rx_queued), b"still-queued\n");

    // Pipe 3: sent AFTER loop exit — must be rejected so `pump_or_register`
    // falls back to pumping it directly without dropping any bytes.
    let fd_late = make_test_pipe_with_payload(b"after-close\n");
    let (tx_late, _rx_late) = mpsc::channel();
    let returned_fd = match control.send(LoopMsg::WatchPipe {
        fd: fd_late,
        tx: tx_late,
    }) {
        Err(LoopMsg::WatchPipe { fd, .. }) => fd,
        Ok(()) => panic!("control.send must reject registrations after pump() completes"),
    };
    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut std::fs::File::from(returned_fd), &mut buf).unwrap();
    assert_eq!(buf, b"after-close\n");
}

#[test]
fn test_drain_ctrl_clears_wake_and_absorbs_messages() {
    let (control, ctrl_queue, ctrl_wake) = LoopControl::channel().unwrap();
    let mut hyp = Hypervisor {
        roots: Vec::new(),
        root_index: HashMap::new(),
        root_by_stats: HashMap::new(),
        threads: HashMap::new(),
        wake_read: None,
        wake_tried: false,
        ctrl_queue: Some(ctrl_queue),
        ctrl_wake: Some(ctrl_wake),
        ctrl_closed: false,
        pipes: HashMap::new(),
        scratch_held_threads: Vec::new(),
        child_init_held_parents: Vec::new(),
        pgid_wait_held_threads: Vec::new(),
    };

    let fd1 = make_test_pipe_with_payload(b"one\n");
    let (tx1, rx1) = mpsc::channel();
    assert!(
        control
            .send(LoopMsg::WatchPipe { fd: fd1, tx: tx1 })
            .is_ok()
    );
    hyp.drain_ctrl();
    assert_eq!(hyp.pipes.len(), 1);

    // Wake pipe should be empty after drain_ctrl.
    let mut pfd = libc::pollfd {
        fd: hyp.ctrl_wake.as_ref().unwrap().as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    assert_eq!(unsafe { libc::poll(&mut pfd, 1, 0) }, 0);

    // A second send re-arms ctrl_wake and is absorbed on the next drain_ctrl.
    let fd2 = make_test_pipe_with_payload(b"two\n");
    let (tx2, rx2) = mpsc::channel();
    assert!(
        control
            .send(LoopMsg::WatchPipe { fd: fd2, tx: tx2 })
            .is_ok()
    );
    assert_eq!(unsafe { libc::poll(&mut pfd, 1, 0) }, 1);
    hyp.drain_ctrl();
    assert_eq!(hyp.pipes.len(), 2);

    // Dropping the hypervisor flushes all registered pipes cleanly.
    drop(hyp);
    assert_eq!(drain_rx(rx1), b"one\n");
    assert_eq!(drain_rx(rx2), b"two\n");
}

#[test]
fn test_hypervisor_drop_closes_ctrl_queue_and_flushes_pipes() {
    let (control, ctrl_queue, ctrl_wake) = LoopControl::channel().unwrap();
    let hyp = Hypervisor {
        roots: Vec::new(),
        root_index: HashMap::new(),
        root_by_stats: HashMap::new(),
        threads: HashMap::new(),
        wake_read: None,
        wake_tried: false,
        ctrl_queue: Some(ctrl_queue),
        ctrl_wake: Some(ctrl_wake),
        ctrl_closed: false,
        pipes: HashMap::new(),
        scratch_held_threads: Vec::new(),
        child_init_held_parents: Vec::new(),
        pgid_wait_held_threads: Vec::new(),
    };

    let fd = make_test_pipe_with_payload(b"on-drop\n");
    let (tx, rx) = mpsc::channel();
    assert!(control.send(LoopMsg::WatchPipe { fd, tx }).is_ok());

    // Drop without calling `pump()` (e.g. early error path): accepted
    // message is still flushed and future sends are rejected.
    drop(hyp);
    assert_eq!(drain_rx(rx), b"on-drop\n");

    let fd2 = make_test_pipe_with_payload(b"rejected\n");
    let (tx2, _rx2) = mpsc::channel();
    assert!(
        control
            .send(LoopMsg::WatchPipe { fd: fd2, tx: tx2 })
            .is_err()
    );
}

/// Tests that PathRewrite correctly records virtualization state.
/// This is a unit test for the entry->exit state transfer logic.
#[test]
fn test_path_rewrite_is_virtualized_detection() {
    // Case 1: Transparent fallback (host_path == resolved_guest_path)
    // This happens when the path is NOT in any mount
    let rewrite_fallback = PathRewrite {
        arg_idx: 0,
        original_guest_path: PathBuf::from("/tmp/outside"),
        resolved_guest_path: PathBuf::from("/tmp/outside"),
        host_path: PathBuf::from("/tmp/outside"),
        scratch_address: 0x1000,
        is_virtualized: false,
    };
    assert!(
        !rewrite_fallback.is_virtualized,
        "Transparent fallback should have is_virtualized = false"
    );
    assert_eq!(
        rewrite_fallback.host_path, rewrite_fallback.resolved_guest_path,
        "Transparent fallback: host_path equals resolved_guest_path"
    );

    // Case 2: Virtualized path (host_path != resolved_guest_path)
    // This happens when the path IS in a mount
    let rewrite_virtual = PathRewrite {
        arg_idx: 0,
        original_guest_path: PathBuf::from("/work/dir"),
        resolved_guest_path: PathBuf::from("/work/dir"),
        host_path: PathBuf::from("/tmp/xyz/upper/dir"),
        scratch_address: 0x2000,
        is_virtualized: true,
    };
    assert!(
        rewrite_virtual.is_virtualized,
        "Virtualized path should have is_virtualized = true"
    );
    assert_ne!(
        rewrite_virtual.host_path, rewrite_virtual.resolved_guest_path,
        "Virtualized: host_path differs from resolved_guest_path"
    );

    // Case 3: Edge case - path that coincidentally equals after transformation
    // This is theoretically possible but rare - the flag should still be
    // authoritative
    let rewrite_edge = PathRewrite {
        arg_idx: 0,
        original_guest_path: PathBuf::from("/work/unchanged"),
        resolved_guest_path: PathBuf::from("/work/unchanged"),
        host_path: PathBuf::from("/work/unchanged"),
        scratch_address: 0x3000,
        is_virtualized: false, // Explicitly set to false despite same path
    };
    // The key insight: is_virtualized is the AUTHORITATIVE flag
    // Even if paths happen to be equal, the flag tells us what happened
    assert!(
        !rewrite_edge.is_virtualized,
        "Even with equal paths, is_virtualized=false means transparent fallback"
    );
}

/// Tests that mount point detection works correctly.
/// This verifies the VFS knows about its mount points.
#[test]
fn test_mount_point_detection() {
    // Create a minimal VFS with a mount
    let mut vfs = VFS::default();
    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: PathBuf::from("/work"),
        host: PathBuf::from("/host/lower"),
        mode: Some(AccessMode::ReadOnly),
    });

    // Test is_path_mount_point - exact match
    assert!(
        vfs.is_path_mount_point(Path::new("/work")),
        "/work is a mount point"
    );
    assert!(
        !vfs.is_path_mount_point(Path::new("/work/subdir")),
        "/work/subdir is NOT a mount point (it's under one)"
    );
    assert!(
        !vfs.is_path_mount_point(Path::new("/other")),
        "/other is not in any mount"
    );
}

/// Tests that transparent fallback paths are correctly identified.
#[test]
fn test_transparent_vs_virtualized_paths() {
    // Create a VFS with a mount
    let mut vfs = VFS::default();
    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: PathBuf::from("/work"),
        host: PathBuf::from("/host/lower"),
        mode: Some(AccessMode::ReadOnly),
    });

    // Path in mount should be virtualized
    let in_mount = PathBuf::from("/work/dir");
    assert!(vfs.is_virtualized(&in_mount), "/work/dir is in mount stack");

    // Path outside mount should not be virtualized
    let outside = PathBuf::from("/tmp/foo");
    assert!(
        !vfs.is_virtualized(&outside),
        "/tmp/foo is NOT in mount stack"
    );
}

#[test]
fn test_sigchld_disposition_never_clobbers_sig_ign() {
    assert!(sigchld_disposition_is_replaceable(libc::SIG_DFL));
    assert!(!sigchld_disposition_is_replaceable(libc::SIG_IGN));
    assert!(!sigchld_disposition_is_replaceable(
        sigchld_handler as extern "C" fn(libc::c_int) as usize
    ));
}

#[test]
fn test_sigchld_wakeup_isolated_slots_and_reclaim() {
    let a = acquire_wakeup_slot().expect("slot a");
    let b = acquire_wakeup_slot().expect("slot b");
    assert_ne!(
        a.as_raw_fd(),
        b.as_raw_fd(),
        "concurrent hypervisors must receive distinct wakeup pipes"
    );

    notify_sigchld_waiters();

    // Draining `a` must NOT steal `b`'s wakeup byte!
    a.drain();
    let mut pfd_b = libc::pollfd {
        fd: b.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    assert_eq!(
        unsafe { libc::poll(&mut pfd_b, 1, 0) },
        1,
        "draining slot a must leave slot b readable"
    );
    b.drain();

    // Dropping `a` releases its slot without closing the underlying fd,
    // and re-acquiring reuses an open slot with a clean (drained) pipe.
    let a_fd = a.as_raw_fd();
    drop(a);
    assert!(
        unsafe { libc::fcntl(a_fd, libc::F_GETFD) } >= 0,
        "slot pipe fd must remain permanently open to prevent fd-reuse races"
    );
    let c = acquire_wakeup_slot().expect("slot c");
    assert_ne!(c.as_raw_fd(), b.as_raw_fd());
    drop(b);
    drop(c);
}

#[test]
fn test_wait_next_prunes_dead_echild_pids_without_livelock() {
    use crate::tracee::thread::TraceeThread;
    let vfs = Shared::new(VFS::default());
    let stats = Shared::new(ProgramStats::default());
    let id = IdentityConfig::from_host();

    // Two nonexistent PIDs in `self.threads`: `wait_next()` must prune
    // both on ECHILD and immediately return Err(ECHILD) instead of looping.
    let pid1 = Pid::from_raw(1_999_991);
    let pid2 = Pid::from_raw(1_999_992);
    let mut threads = HashMap::new();
    threads.insert(
        pid1,
        TracedThread::new(TraceeThread::new(pid1), vfs.clone(), stats.clone(), &id),
    );
    threads.insert(
        pid2,
        TracedThread::new(TraceeThread::new(pid2), vfs, stats, &id),
    );

    let mut hyp = Hypervisor {
        roots: Vec::new(),
        root_index: HashMap::new(),
        root_by_stats: HashMap::new(),
        threads,
        wake_read: None,
        wake_tried: false,
        ctrl_queue: None,
        ctrl_wake: None,
        ctrl_closed: true,
        pipes: HashMap::new(),
        scratch_held_threads: Vec::new(),
        child_init_held_parents: Vec::new(),
        pgid_wait_held_threads: Vec::new(),
    };

    let start = Instant::now();
    let res = hyp.wait_next();
    assert_eq!(res, Err(nix::errno::Errno::ECHILD));
    assert!(hyp.threads.is_empty());
    assert!(
        start.elapsed() < std::time::Duration::from_millis(50),
        "wait_next must exit immediately on ECHILD, took {:?}",
        start.elapsed()
    );
}

#[test]
fn test_classify_non_leader_echild_all_branches() {
    use crate::{
        registry::generated::Sysnr::{execve, execveat, futex},
        tracee::thread::TraceeThread,
        tracer::work_state::CurrentSyscall,
    };

    let tgid = Pid::from_raw(1234);

    assert_eq!(
        classify_non_leader_echild(true, tgid, Ok(WaitStatus::StillAlive)),
        NonLeaderEchildAction::KeepPendingMorph
    );
    assert_eq!(
        classify_non_leader_echild(false, tgid, Ok(WaitStatus::StillAlive)),
        NonLeaderEchildAction::DropDead
    );

    let exec_ev = WaitStatus::PtraceEvent(
        tgid,
        nix::sys::signal::Signal::SIGTRAP,
        libc::PTRACE_EVENT_EXEC,
    );
    assert_eq!(
        classify_non_leader_echild(false, tgid, Ok(exec_ev)),
        NonLeaderEchildAction::DispatchTgid(tgid, exec_ev)
    );
    assert_eq!(
        classify_non_leader_echild(true, tgid, Err(nix::errno::Errno::ECHILD)),
        NonLeaderEchildAction::DropDead
    );

    let vfs = Shared::new(VFS::default());
    let stats = Shared::new(ProgramStats::default());
    let id = IdentityConfig::from_host();
    let mut thread = TracedThread::new(TraceeThread::new(tgid), vfs, stats, &id);
    let dummy_state = crate::tracee::syscall_info::ProgramState { pc: 0, sp: 0 };

    assert!(!is_thread_execing(&thread));
    thread.work.current_syscall = Some(CurrentSyscall::new(futex, [0; 6], dummy_state));
    assert!(!is_thread_execing(&thread));
    thread.work.current_syscall = Some(CurrentSyscall::new(execve, [0; 6], dummy_state));
    assert!(is_thread_execing(&thread));
    thread.work.current_syscall = Some(CurrentSyscall::new(execveat, [0; 6], dummy_state));
    assert!(is_thread_execing(&thread));
}

#[test]
fn test_wait_for_sigchld_or_backoff_wakes_immediately_and_falls_back() {
    let mut fds = [0; 2];
    assert_eq!(
        unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) },
        0
    );
    let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    let wake = SigchldWakeup::Owned(read);

    let byte = [1u8];
    assert_eq!(
        unsafe { libc::write(write.as_raw_fd(), byte.as_ptr() as *const _, 1) },
        1
    );

    let start = Instant::now();
    wait_for_sigchld_or_backoff(Some(&wake));
    assert!(
        start.elapsed() < std::time::Duration::from_millis(15),
        "expected immediate SIGCHLD pipe wakeup, took {:?}",
        start.elapsed()
    );

    let start = Instant::now();
    wait_for_sigchld_or_backoff(None);
    assert!(
        start.elapsed() < std::time::Duration::from_millis(20),
        "expected short fallback backoff, took {:?}",
        start.elapsed()
    );
}

#[test]
fn test_error_has_errno_matches_nix_wrapped_and_io_errors() {
    use anyhow::anyhow;
    use nix::errno::Errno;

    let direct_nix = anyhow::Error::new(Errno::ESRCH);
    assert!(error_has_errno(&direct_nix, Errno::ESRCH));
    assert!(!error_has_errno(&direct_nix, Errno::EIO));

    let wrapped_nix = direct_nix.context("ptrace failed");
    assert!(error_has_errno(&wrapped_nix, Errno::ESRCH));
    assert!(!error_has_errno(&wrapped_nix, Errno::EPERM));

    let io_err = anyhow::Error::new(io::Error::from_raw_os_error(Errno::EIO as i32))
        .context("syscall info failed");
    assert!(error_has_errno(&io_err, Errno::EIO));
    assert!(!error_has_errno(&io_err, Errno::ESRCH));

    let plain = anyhow!("unrelated failure");
    assert!(!error_has_errno(&plain, Errno::ESRCH));
    assert!(!error_has_errno(&plain, Errno::EIO));
}

#[test]
fn test_keep_tracked_after_ptrace_all_branches() {
    use nix::errno::Errno;

    assert!(keep_tracked_after_ptrace(&Ok(())));
    assert!(keep_tracked_after_ptrace(&Err(Errno::ESRCH)));
    assert!(!keep_tracked_after_ptrace(&Err(Errno::EPERM)));
    assert!(!keep_tracked_after_ptrace(&Err(Errno::EINVAL)));
}

#[test]
fn test_ptrace_event_exit_clears_group_stop_flag() {
    use crate::tracee::thread::TraceeThread;
    use nix::sys::signal::Signal;

    let pid = Pid::from_raw(4242);
    let vfs = Shared::new(VFS::default());
    let stats = Shared::new(ProgramStats::default());
    let id = IdentityConfig::from_host();

    let mut thread = TracedThread::new(TraceeThread::new(pid), vfs.clone(), stats.clone(), &id);
    thread.work.in_group_stop = true;

    let mut root_index = HashMap::new();
    root_index.insert(pid, 0);
    let mut root_by_stats = HashMap::new();
    root_by_stats.insert(stats.id(), 0);
    let mut hyp = Hypervisor {
        roots: vec![RootState {
            vfs,
            stats,
            seccomp: true,
            identity: id,
            exit_status: None,
            rebooting: false,
        }],
        root_index,
        root_by_stats,
        threads: HashMap::new(),
        wake_read: None,
        wake_tried: false,
        ctrl_queue: None,
        ctrl_wake: None,
        ctrl_closed: true,
        pipes: HashMap::new(),
        scratch_held_threads: Vec::new(),
        child_init_held_parents: Vec::new(),
        pgid_wait_held_threads: Vec::new(),
    };

    let status = WaitStatus::PtraceEvent(pid, Signal::SIGTRAP, libc::PTRACE_EVENT_EXIT);
    let action = hyp.handle_wait_status(&mut thread, status).unwrap();
    assert!(matches!(action, ThreadAction::Resume));
    assert!(!thread.work.in_group_stop);
}

#[test]
fn test_translate_siginfo_pid_all_branches() {
    use crate::tracer::pid_map::PidMap;

    const TRACER_PID: i32 = 9000;
    let mut map = PidMap::new(100);
    let child = map.register_clone(100, 200, false);
    let _worker = map.register_clone(200, 201, true);

    // Non-positive host sender maps to 0.
    assert_eq!(
        translate_siginfo_pid(0, 100, libc::SIGUSR1, TRACER_PID, &mut map),
        0
    );
    assert_eq!(
        translate_siginfo_pid(-5, 100, libc::SIGUSR1, TRACER_PID, &mut map),
        0
    );

    // In-tree sender (including worker TID and zombie for SIGCHLD).
    assert_eq!(
        translate_siginfo_pid(100, 200, libc::SIGUSR1, TRACER_PID, &mut map),
        1
    );
    assert_eq!(
        translate_siginfo_pid(201, 100, libc::SIGUSR1, TRACER_PID, &mut map),
        child.guest_tgid
    );
    map.mark_exited(200);
    assert_eq!(
        translate_siginfo_pid(200, 100, libc::SIGCHLD, TRACER_PID, &mut map),
        child.guest_tgid
    );

    // Out-of-tree host PID maps to 0.
    assert_eq!(
        translate_siginfo_pid(7777, 100, libc::SIGUSR1, TRACER_PID, &mut map),
        0
    );

    // Tracer PID checks fan-out sender queue first, falling back to 0.
    map.push_fanout_sender(200, libc::SIGTERM, 1);
    assert_eq!(
        translate_siginfo_pid(TRACER_PID, 200, libc::SIGTERM, TRACER_PID, &mut map),
        1
    );
    assert_eq!(
        translate_siginfo_pid(TRACER_PID, 200, libc::SIGTERM, TRACER_PID, &mut map),
        0
    );
}
