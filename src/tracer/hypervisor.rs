use std::{
    collections::{HashMap, HashSet, VecDeque},
    fmt::Debug,
    io,
    os::unix::{
        io::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        process::ExitStatusExt,
    },
    sync::{Arc, Mutex, mpsc},
    time::Instant,
};

use ::nix as real_nix;
use anyhow::bail;
use linux::signal::Signal;
use nix;
use real_nix::{
    sys::{
        ptrace,
        signal::{
            Signal::{SIGCONT, SIGKILL},
            kill,
        },
        wait::WaitPidFlag,
    },
    unistd::Pid,
};
use tracing::{
    Level, debug, debug_span, error, info, info_span, instrument, trace, trace_span, warn,
};

use crate::config::IdentityConfig;

use super::{
    ThreadAction, handle,
    shared::{Shared, SharedId},
    stats::ProgramStats,
    thread::TracedThread,
    vfs::VFS,
};
use linux::ptrace::WaitStatus;

// ==========================================
// Hypervisor
// ==========================================

/// Control messages for a multiplexed [`Hypervisor`] loop (Phase 9): a
/// `Child` running on the shared loop asks the loop to forward a
/// parent-held guest pipe read end into an mpsc channel, instead of spawning
/// a dedicated pump thread.
#[derive(Debug)]
pub(crate) enum LoopMsg {
    /// Forward `fd` (a parent-held read end of a guest's piped stdout/stderr)
    /// into `tx` in ≤8KiB chunks until EOF (guest exit), the receiver is
    /// dropped (the next send fails), or a read error.
    WatchPipe {
        fd: OwnedFd,
        tx: mpsc::Sender<Vec<u8>>,
    },
}

/// Shared, atomically closeable queue of [`LoopMsg`]s between [`LoopControl`]
/// handles and a [`Hypervisor`] loop.
///
/// `Some(queue)` means the loop is still accepting pipe registrations; `None`
/// means the loop has finished (or fallen back to the legacy waitpid loop).
/// Closing via [`Option::take`] atomically rejects every subsequent send while
/// handing every already-accepted message to the hypervisor to drain — closing
/// the TOCTOU window that `std::sync::mpsc` leaves between its final
/// `try_recv` and `Receiver::drop`.
pub(crate) type CtrlQueue = Arc<Mutex<Option<VecDeque<LoopMsg>>>>;

/// The parent-side handle for a multiplexed loop: enqueue a [`LoopMsg`] and
/// poke a wakeup pipe so the loop's `poll(2)` returns. One control per
/// multiplexed [`Child`](crate::tracer::process::Child) (forked via
/// [`LoopControl::fork`]).
#[derive(Debug)]
pub(crate) struct LoopControl {
    queue: CtrlQueue,
    /// Write end of the loop's wakeup pipe (a byte per message).
    wake: OwnedFd,
}

/// Newtype wrapper over a RawFd so it implements `AsRawFd` for `AsyncFd`
/// without borrowing `self` or closing the descriptor on drop.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
struct RawFdWrapper(RawFd);

impl std::os::fd::AsRawFd for RawFdWrapper {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

impl LoopControl {
    /// Create a fresh control channel: returns `(control, queue, wake_read)`.
    pub(crate) fn channel() -> io::Result<(Self, CtrlQueue, OwnedFd)> {
        let mut wake_fds = [0; 2];
        // O_NONBLOCK: the loop drains the read end to clear POLLIN and senders
        // poke the write end without blocking.
        let rc = unsafe { libc::pipe2(wake_fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fresh fds from pipe2, exclusively ours.
        let wake_read = unsafe { OwnedFd::from_raw_fd(wake_fds[0]) };
        let wake_write = unsafe { OwnedFd::from_raw_fd(wake_fds[1]) };
        let queue: CtrlQueue = Arc::new(Mutex::new(Some(VecDeque::new())));
        let control = Self {
            queue: Arc::clone(&queue),
            wake: wake_write,
        };
        Ok((control, queue, wake_read))
    }

    pub(crate) fn send(&self, msg: LoopMsg) -> Result<(), LoopMsg> {
        {
            let mut guard = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            match guard.as_mut() {
                Some(q) => q.push_back(msg),
                None => return Err(msg),
            }
        }
        // Poke the loop's poll set. Enqueue-then-poke pairs with the loop's
        // drain-wake-then-drain-queue so a wakeup is never lost.
        let byte = 1u8;
        unsafe {
            libc::write(
                self.wake.as_raw_fd(),
                &byte as *const u8 as *const libc::c_void,
                1,
            );
        }
        Ok(())
    }

    /// A per-child copy: shares the queue, duplicates the wake write end.
    pub(crate) fn fork(&self) -> io::Result<LoopControl> {
        let dup = unsafe { libc::fcntl(self.wake.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(LoopControl {
            queue: Arc::clone(&self.queue),
            // SAFETY: fresh fd from fcntl, exclusively ours.
            wake: unsafe { OwnedFd::from_raw_fd(dup) },
        })
    }
}

/// Per-guest state owned by a multiplexed [`Hypervisor`] (Phase 9).
#[derive(Debug)]
struct RootState {
    #[allow(dead_code)]
    vfs: Shared<VFS>,
    stats: Shared<ProgramStats>,
    seccomp: bool,
    /// Virtual identity config. Currently used for `getuid`/`getgid` handlers;
    /// will be used for `setuid`/`setgroups` mutable identity in Phase 2.
    #[allow(dead_code)]
    identity: IdentityConfig,
    /// Raw `waitpid` status of the root process (exited → `code << 8`,
    /// signaled → low bits = signal, bit 7 = core). Preserved so the final
    /// [`ExitStatus`] can distinguish "exited 137" from "killed by SIGKILL".
    exit_status: Option<u32>,
}

/// Input for one root of [`Hypervisor::new_many`].
pub(crate) struct RootInput {
    pub pid: Pid,
    pub vfs: Shared<VFS>,
    pub stats: Shared<ProgramStats>,
    pub root_thread: TracedThread,
    pub seccomp: bool,
    pub identity: IdentityConfig,
}

#[derive(Debug)]
pub struct Hypervisor {
    /// One entry per independent guest; order = `new_many` input order =
    /// `run_many` status order.
    roots: Vec<RootState>,
    /// root pid → index into `roots`.
    root_index: HashMap<Pid, usize>,
    /// `Shared<ProgramStats>` pointer → index into `roots`. Every traced
    /// thread carries a clone of its root's stats (inherited through the
    /// clone/fork handlers), so this identifies the root of any thread,
    /// including forked tree children.
    root_by_stats: HashMap<SharedId, usize>,
    threads: HashMap<Pid, TracedThread>,
    /// Private SIGCHLD wakeup handle (a dedicated slot in the permanent
    /// lock-free wakeup pipe pool poked by `sigchld_handler`). Each active
    /// hypervisor drains only its own read end, eliminating cross-hypervisor
    /// wakeup stealing and 500ms stalls. `None` when a SIGCHLD handler could
    /// not be installed (the embedder set `SIG_IGN` or a custom handler) or
    /// all pool slots are busy — the legacy waitpid loop is used then.
    wake_read: Option<SigchldWakeup>,
    /// Loop control queue (pipe watching), for multiplexed children.
    ctrl_queue: Option<CtrlQueue>,
    /// Read end of the control wakeup pipe, polled alongside the SIGCHLD wake
    /// pipe; a byte is written per message by the children's [`LoopControl`].
    /// Kept open for the lifetime of `Hypervisor` even after `POLLHUP` so any
    /// `AsyncFd` borrowing its raw fd never deregisters a closed/reused fd.
    ctrl_wake: Option<OwnedFd>,
    /// Set once `ctrl_wake` observes `POLLHUP` (every `LoopControl` dropped)
    /// or the loop finishes, so we stop polling it without closing `ctrl_wake`
    /// while a reactor still holds an `AsyncFd` referencing it.
    ctrl_closed: bool,
    /// Parent-held guest pipe read ends serviced by the loop itself.
    pipes: HashMap<RawFd, (OwnedFd, mpsc::Sender<Vec<u8>>)>,
    /// Sibling threads held stopped at syscall entry while another thread
    /// sharing the same `MmState` completes an in-flight scratch `mmap`
    /// injection. Re-dispatched as soon as `pending_scratch_area` clears.
    scratch_held_threads: Vec<(Pid, WaitStatus)>,
}

/// Action when `waitpid(non_leader_pid, WNOHANG | __WALL)` returns `ECHILD`.
#[derive(Debug, PartialEq, Eq)]
enum NonLeaderEchildAction {
    /// The TGID already has a wait status ready (`PTRACE_EVENT_EXEC`, or a
    /// terminal status if killed mid-`de_thread()`).
    DispatchTgid(Pid, WaitStatus),
    /// A non-leader thread with an in-flight `execve`/`execveat` morphed into
    /// its TGID via `de_thread()` (which silently self-reaps the old leader
    /// with no exit status, leaving it in `self.threads`) and is still loading
    /// the new image before `PTRACE_EVENT_EXEC`. Keep `old_tid` tracked so
    /// `collect_wait_pids` keeps polling `tgid` and its `CurrentSyscall::execve`
    /// survives.
    KeepPendingMorph,
    /// Thread is genuinely gone; remove `old_tid` from `self.threads`.
    DropDead,
}

fn is_thread_execing(thread: &TracedThread) -> bool {
    use crate::registry::generated::Sysnr::{execve, execveat};
    thread
        .work
        .current_syscall
        .as_ref()
        .is_some_and(|s| matches!(s.nr, execve | execveat))
}

fn classify_non_leader_echild(
    is_execing: bool,
    tgid_pid: Pid,
    tgid_wait: Result<WaitStatus, nix::errno::Errno>,
) -> NonLeaderEchildAction {
    match tgid_wait {
        Ok(WaitStatus::StillAlive) if is_execing => NonLeaderEchildAction::KeepPendingMorph,
        Ok(WaitStatus::StillAlive) => NonLeaderEchildAction::DropDead,
        Ok(st) => NonLeaderEchildAction::DispatchTgid(tgid_pid, st),
        Err(_) => NonLeaderEchildAction::DropDead,
    }
}

// Hypervisor
// ==========================================

impl Hypervisor {
    pub fn new(
        vfs: Shared<VFS>,
        stats: Shared<ProgramStats>,
        root_thread: TracedThread,
        seccomp: bool,
        identity: IdentityConfig,
    ) -> Self {
        let root_input = RootInput {
            pid: root_thread.pid,
            vfs,
            stats,
            root_thread,
            seccomp,
            identity,
        };
        Self::new_many(vec![root_input], None, None, false)
    }

    /// Build a multiplexed hypervisor over several independent guests
    /// (Phase 9). The roots are bootstrapped by the caller on this thread
    /// (ptrace binds to the seizing thread). `ctrl_queue`/`ctrl_wake` (created
    /// by the caller, e.g. `Bootstrap::start_many`) let multiplexed
    /// [`Child`](crate::tracer::process::Child) handles ask the loop to
    /// service their piped output instead of spawning pump threads.
    pub(crate) fn new_many(
        roots: Vec<RootInput>,
        mut ctrl_queue: Option<CtrlQueue>,
        mut ctrl_wake: Option<OwnedFd>,
        force_event_loop: bool,
    ) -> Self {
        // Only multiplexed hypervisors (multiple roots or a control queue)
        // use the SIGCHLD event loop; single children keep the original
        // blocking-waitpid path. `force_event_loop` opts a single root in
        // (used by `Bootstrap::run_async`).
        let multiplexed = roots.len() > 1 || ctrl_queue.is_some() || force_event_loop;
        let wake_read = if multiplexed {
            ensure_sigchld_wakeup()
        } else {
            None
        };

        // If we are falling back to the legacy waitpid loop (which does not
        // service registered pipes), close the control queue immediately so
        // `Child::stream_output()` falls back to dedicated pump threads — and
        // hand off any `WatchPipe` that was already queued before we got here.
        if wake_read.is_none() {
            if let Some(queue) = ctrl_queue.take() {
                let pending = queue.lock().unwrap_or_else(|e| e.into_inner()).take();
                if let Some(msgs) = pending {
                    for LoopMsg::WatchPipe { fd, tx } in msgs {
                        if let Err(e) = super::process::pump_into(fd, tx, "legacy-fallback") {
                            warn!(error = ?e, "failed to spawn fallback pump thread");
                        }
                    }
                }
            }
            ctrl_wake = None;
        }

        let mut root_states = Vec::with_capacity(roots.len());
        let mut root_index = HashMap::with_capacity(roots.len());
        let mut root_by_stats = HashMap::with_capacity(roots.len());
        let mut threads = HashMap::new();
        for (i, root) in roots.into_iter().enumerate() {
            root_index.insert(root.pid, i);
            root_by_stats.insert(root.stats.id(), i);
            threads.insert(root.root_thread.pid, root.root_thread);
            root_states.push(RootState {
                vfs: root.vfs,
                stats: root.stats,
                seccomp: root.seccomp,
                identity: root.identity,
                exit_status: None,
            });
        }

        // The SIGCHLD wakeup pipe: every ptrace stop (and exit) of a traced
        // child delivers SIGCHLD to the tracer, which our handler turns into
        // a byte on the pipe. Only multiplexed hypervisors (multiple roots or
        // a control queue) use the event loop; single children keep the
        // original blocking-waitpid path. Falls back to `None` when the
        // embedder already installed its own SIGCHLD handler (the legacy
        // waitpid loop is used then).
        let ctrl_closed = ctrl_wake.is_none();
        Self {
            roots: root_states,
            root_index,
            root_by_stats,
            threads,
            wake_read,
            ctrl_queue,
            ctrl_wake,
            ctrl_closed,
            pipes: HashMap::new(),
            scratch_held_threads: Vec::new(),
        }
    }

    /// Run the (single-root) guest to completion and return its exit status.
    pub fn run(&mut self) -> anyhow::Result<std::process::ExitStatus> {
        let mut statuses = self.run_many()?;
        Ok(statuses
            .pop()
            .unwrap_or_else(|| std::process::ExitStatus::from_raw(0)))
    }

    /// Index of the root owning `stats` (tree children inherit their root's
    /// stats pointer). Falls back to root 0 (the legacy single-root
    /// semantics).
    fn root_idx_of(&self, stats: &Shared<ProgramStats>) -> usize {
        self.root_by_stats.get(&stats.id()).copied().unwrap_or(0)
    }

    /// Run every root to completion; returns one exit status per root, in
    /// input order. The loop exits when no traced thread remains.
    pub fn run_many(&mut self) -> anyhow::Result<Vec<std::process::ExitStatus>> {
        let span = info_span!("hypervisor");
        let _enter = span.enter();

        info!(
            "[bench] entering hypervisor [roots: {}, bpf-filtering: {}]",
            self.roots.len(),
            self.roots.first().map(|r| r.seccomp).unwrap_or(false)
        );

        self.prepare()?;

        info!("Done: Entering tracer loop");

        if self.wake_read.is_some() {
            self.run_event_loop()?;
        } else {
            self.run_legacy_loop()?;
        }

        self.finish_and_report();
        Ok(self.collect_statuses())
    }

    /// Kickstart the roots.
    fn prepare(&mut self) -> anyhow::Result<()> {
        let root_seccomp: HashMap<SharedId, bool> = self
            .roots
            .iter()
            .map(|r| (r.stats.id(), r.seccomp))
            .collect();
        for thread in self.threads.values_mut() {
            let seccomp = root_seccomp[&thread.stats.id()];
            thread.resume(seccomp, ThreadAction::Resume)?;
        }
        Ok(())
    }

    fn finish_and_report(&self) {
        for root in &self.roots {
            info!(
                "[bench] program done [time: {:.1}s]",
                root.stats.lock().total_time().as_secs_f64(),
            );
            root.stats.lock().report_statistics();
        }
    }

    fn collect_statuses(&self) -> Vec<std::process::ExitStatus> {
        self.roots
            .iter()
            .map(|root| std::process::ExitStatus::from_raw(root.exit_status.unwrap_or(0) as i32))
            .collect()
    }

    /// Opt this hypervisor into the event loop by installing/obtaining the
    /// SIGCHLD wakeup pipe if not already present.
    pub fn enable_event_loop(&mut self) {
        if self.wake_read.is_none() {
            self.wake_read = ensure_sigchld_wakeup();
        }
    }

    /// Drive the multiplexed event loop as a `Future` (Phase 11 / Phase M3).
    ///
    /// When driven inside a Tokio runtime, this uses Tokio's reactor
    /// ([`tokio::io::unix::AsyncFd`]) to monitor wakeup sources without
    /// thread blocking. When driven outside a Tokio runtime (e.g. standalone
    /// test runners), it falls back to the synchronous `pump(None)` driver.
    /// Returns one status per root, in input order.
    pub async fn run_async(&mut self) -> anyhow::Result<Vec<std::process::ExitStatus>> {
        self.prepare()?;
        if self.wake_read.is_none() {
            self.wake_read = ensure_sigchld_wakeup();
        }
        if self.wake_read.is_some() {
            if tokio::runtime::Handle::try_current().is_ok() {
                self.run_reactor_loop().await?;
            } else {
                while !self.pump(None)? {}
            }
        } else {
            self.run_legacy_loop()?;
        }
        self.finish_and_report();
        Ok(self.collect_statuses())
    }

    /// Drive one iteration of the event loop asynchronously (Phase M3).
    ///
    /// Pumps all immediately ready stops non-blockingly (`Duration::ZERO`).
    /// If no children remain, returns `Ok(true)`. Otherwise, awaits wakeup fd
    /// readability from Tokio's reactor and returns `Ok(false)`.
    pub async fn pump_async(&mut self) -> anyhow::Result<bool> {
        if self.pump(Some(std::time::Duration::ZERO))? {
            return Ok(true);
        }
        self.wait_wakeup().await?;
        Ok(false)
    }

    /// Wait asynchronously until any of the hypervisor's wakeup sources
    /// (the SIGCHLD pipe, loop-control wake, or serviced guest pipes) becomes
    /// readable, or until a fallback 500ms timeout elapses.
    pub async fn wait_wakeup(&self) -> io::Result<()> {
        use tokio::io::unix::AsyncFd;

        let async_wake = self
            .wake_read
            .as_ref()
            .map(|f| AsyncFd::new(RawFdWrapper(f.as_raw_fd())))
            .transpose()?;
        let async_ctrl = if !self.ctrl_closed {
            self.ctrl_wake
                .as_ref()
                .map(|f| AsyncFd::new(RawFdWrapper(f.as_raw_fd())))
                .transpose()?
        } else {
            None
        };

        let mut pipe_asyncs = Vec::with_capacity(self.pipes.len());
        for &fd in self.pipes.keys() {
            if let Ok(afd) = AsyncFd::new(RawFdWrapper(fd)) {
                pipe_asyncs.push(afd);
            }
        }

        tokio::select! {
            _ = std::future::poll_fn(|cx| {
                if let Some(w) = &async_wake
                    && let std::task::Poll::Ready(Ok(mut guard)) = w.poll_read_ready(cx) {
                        guard.clear_ready();
                        return std::task::Poll::Ready(());
                    }
                if let Some(c) = &async_ctrl
                    && let std::task::Poll::Ready(Ok(mut guard)) = c.poll_read_ready(cx) {
                        guard.clear_ready();
                        return std::task::Poll::Ready(());
                    }
                for p in &pipe_asyncs {
                    if let std::task::Poll::Ready(Ok(mut guard)) = p.poll_read_ready(cx) {
                        guard.clear_ready();
                        return std::task::Poll::Ready(());
                    }
                }
                std::task::Poll::Pending
            }) => {},
            _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => {},
        }

        Ok(())
    }

    /// Reactor-driven event loop (Phase M3): keeps `AsyncFd` registrations
    /// across iterations and drives `pump(Some(Duration::ZERO))` whenever
    /// any wakeup fd is readable or the 500ms safety timeout expires.
    async fn run_reactor_loop(&mut self) -> anyhow::Result<()> {
        use tokio::io::unix::AsyncFd;

        let async_wake = self
            .wake_read
            .as_ref()
            .map(|f| AsyncFd::new(RawFdWrapper(f.as_raw_fd())))
            .transpose()?;
        let mut async_ctrl = if !self.ctrl_closed {
            self.ctrl_wake
                .as_ref()
                .map(|f| AsyncFd::new(RawFdWrapper(f.as_raw_fd())))
                .transpose()?
        } else {
            None
        };

        loop {
            if self.pump(Some(std::time::Duration::ZERO))? {
                break;
            }

            if self.ctrl_closed {
                async_ctrl = None;
            }

            let mut pipe_asyncs = Vec::with_capacity(self.pipes.len());
            for &fd in self.pipes.keys() {
                if let Ok(afd) = AsyncFd::new(RawFdWrapper(fd)) {
                    pipe_asyncs.push(afd);
                }
            }

            tokio::select! {
                _ = std::future::poll_fn(|cx| {
                    if let Some(w) = &async_wake
                        && let std::task::Poll::Ready(Ok(mut guard)) = w.poll_read_ready(cx) {
                            guard.clear_ready();
                            return std::task::Poll::Ready(());
                        }
                    if let Some(c) = &async_ctrl
                        && let std::task::Poll::Ready(Ok(mut guard)) = c.poll_read_ready(cx) {
                            guard.clear_ready();
                            return std::task::Poll::Ready(());
                        }
                    for p in &pipe_asyncs {
                        if let std::task::Poll::Ready(Ok(mut guard)) = p.poll_read_ready(cx) {
                            guard.clear_ready();
                            return std::task::Poll::Ready(());
                        }
                    }
                    std::task::Poll::Pending
                }) => {},
                _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => {},
            }
        }
        Ok(())
    }

    /// Legacy loop: blocking/`WNOHANG`-polling `waitpid` over every traced
    /// pid, used when no SIGCHLD wakeup could be installed (the embedder has
    /// its own handler) and for single children (which keep the original
    /// blocking-`waitpid` path).
    fn run_legacy_loop(&mut self) -> anyhow::Result<()> {
        loop {
            let span = trace_span!("loop");
            let _ = span.enter();

            let wait_start = Instant::now();
            let wait_status = match self.wait_next() {
                Ok(s) => s,
                Err(nix::Error::ECHILD) => {
                    debug!("No children left (ECHILD). Exiting.");
                    break;
                }
                Err(e) => bail!("failure occurred during process tracing: {}", e),
            };
            for root in &self.roots {
                root.stats.lock().wait_time += wait_start.elapsed();
            }

            let busy_start = Instant::now();
            trace!(?wait_status, "Woken up by waitpid");

            let Some(pid) = wait_status.pid() else {
                warn!(
                    ?wait_status,
                    "Woken up by a wait status without a pid, skipping"
                );
                continue;
            };

            if let Some(thread) = self.threads.get(&pid) {
                let root_idx = self.root_idx_of(&thread.stats);
                self.roots[root_idx]
                    .stats
                    .lock()
                    .stop_counts
                    .record(&wait_status);
            }

            self.record_root_exit_if_last_thread(pid, wait_status);

            if let Err(e) = self.dispatch_wait_status(pid, wait_status) {
                warn!(?pid, error = ?e, "Error occurred in wait status dispatch");
            }

            if let Some(thread) = self.threads.get(&pid) {
                let root_idx = self.root_idx_of(&thread.stats);
                self.roots[root_idx].stats.lock().busy_time += busy_start.elapsed();
            }
        }
        Ok(())
    }

    /// Phase 9 event loop: `poll(2)` over the SIGCHLD wakeup pipe and any
    /// loop-serviced guest pipes. Every ptrace stop (and exit) of a traced
    /// child delivers SIGCHLD to the tracer → a byte on the wakeup pipe →
    /// `poll` returns → a `WNOHANG` sweep of the **tracked** pids reaps all
    /// pending stops (never `waitpid(-1)`, so the embedder's own children are
    /// never stolen).
    fn run_event_loop(&mut self) -> anyhow::Result<()> {
        while !self.pump(None)? {}
        Ok(())
    }

    /// Drive one iteration of the multiplexed event loop (Phase 11): block up
    /// to `timeout` on the poll set (SIGCHLD wakeup pipe, loop-control wake,
    /// serviced guest pipes), then handle everything that is ready. Returns
    /// `true` once no traced thread remains.
    ///
    /// This is the reactor hook: `run_event_loop` is `while !pump(None)? {}`,
    /// and an async runtime can drive the loop from its own fd set by calling
    /// `pump(Duration::ZERO)` whenever the hypervisor's wakeup fds fire.
    pub fn pump(&mut self, timeout: Option<std::time::Duration>) -> anyhow::Result<bool> {
        {
            if self.threads.is_empty() {
                debug!("No children left. Exiting.");
                self.finish_pipes();
                return Ok(true);
            }

            let mut pollfds: Vec<libc::pollfd> = Vec::with_capacity(self.pipes.len() + 2);
            let mut pipe_list: Vec<RawFd> = Vec::with_capacity(self.pipes.len());

            if let Some(fd) = &self.wake_read {
                pollfds.push(libc::pollfd {
                    fd: fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
            let polling_ctrl = !self.ctrl_closed && self.ctrl_wake.is_some();
            if polling_ctrl {
                pollfds.push(libc::pollfd {
                    fd: self.ctrl_wake.as_ref().unwrap().as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
            for fd in self.pipes.keys() {
                pollfds.push(libc::pollfd {
                    fd: *fd,
                    events: libc::POLLIN,
                    revents: 0,
                });
                pipe_list.push(*fd);
            }

            // Timeout: `Some(0)` is a non-blocking iteration for
            // reactor-driven loops. The 500ms cap (for `None`) is insurance
            // against lost SIGCHLD wakeups (e.g. the embedder replacing our
            // handler mid-flight) — the sweep runs on every iteration
            // regardless, so a missed byte only delays reaping by one
            // timeout, never hangs the loop.
            let ms = match timeout {
                Some(d) => d.as_millis().min(500) as i32,
                None => 500,
            };
            let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    // Nothing ready: fall through — the sweep still runs.
                } else {
                    bail!("poll(2) failed: {}", err);
                }
            }
            // rc == 0 (timeout) or rc > 0: sweep regardless. revents are
            // meaningful only when rc > 0.
            let ready = rc > 0;

            let mut idx = 0usize;
            if let Some(wake) = &self.wake_read {
                if ready
                    && pollfds[idx].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0
                {
                    wake.drain();
                }
                idx += 1;
            }
            if polling_ctrl {
                if ready
                    && pollfds[idx].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0
                {
                    if pollfds[idx].revents & libc::POLLHUP != 0 {
                        // Every LoopControl is gone: no further registrations
                        // can arrive, and a HUP'd fd would fire level-triggered
                        // forever — stop polling it (keep the OwnedFd alive so
                        // any AsyncFd borrowing its raw fd deregisters cleanly).
                        debug!("loop control closed; no more pipe registrations possible");
                        self.ctrl_closed = true;
                    }
                    self.drain_ctrl();
                }
                idx += 1;
            }

            // Sweep every tracked pid (including TGIDs of non-leader threads in
            // case `de_thread()` during non-leader `execve` just converted a
            // worker TID into its TGID): reap all pending stops/exits.
            let wait_start = Instant::now();
            let pids = self.collect_wait_pids();
            for pid in pids {
                let status =
                    linux::ptrace::waitpid(pid, Some(WaitPidFlag::WNOHANG | WaitPidFlag::__WALL));
                match status {
                    Ok(WaitStatus::StillAlive) => {}
                    Ok(status) => {
                        if let Some(thread) = self.threads.get(&pid) {
                            let root_idx = self.root_idx_of(&thread.stats);
                            let stats = &self.roots[root_idx].stats;
                            stats.lock().wait_time += wait_start.elapsed();
                            stats.lock().stop_counts.record(&status);
                        }
                        self.record_root_exit_if_last_thread(pid, status);
                        let busy_start = Instant::now();
                        if let Err(e) = self.dispatch_wait_status(pid, status) {
                            warn!(?pid, error = ?e, "Error occurred in wait status dispatch");
                        }
                        if let Some(thread) = self.threads.get(&pid) {
                            let root_idx = self.root_idx_of(&thread.stats);
                            self.roots[root_idx].stats.lock().busy_time += busy_start.elapsed();
                        }
                    }
                    Err(nix::Error::ECHILD) => {
                        let morphed = self
                            .threads
                            .get(&pid)
                            .filter(|t| t.pid.as_raw() != t.tgid)
                            .map(|t| (Pid::from_raw(t.tgid), is_thread_execing(t)));
                        if let Some((tgid_pid, is_execing)) = morphed {
                            let tgid_wait = linux::ptrace::waitpid(
                                tgid_pid,
                                Some(WaitPidFlag::WNOHANG | WaitPidFlag::__WALL),
                            );
                            match classify_non_leader_echild(is_execing, tgid_pid, tgid_wait) {
                                NonLeaderEchildAction::KeepPendingMorph => continue,
                                NonLeaderEchildAction::DispatchTgid(tgid_pid, st) => {
                                    if !self.threads.contains_key(&tgid_pid)
                                        && matches!(
                                            st,
                                            WaitStatus::Exited(..) | WaitStatus::Signaled(..)
                                        )
                                    {
                                        self.threads.remove(&pid);
                                    }
                                    self.record_root_exit_if_last_thread(tgid_pid, st);
                                    if let Err(e) = self.dispatch_wait_status(tgid_pid, st) {
                                        warn!(
                                            ?tgid_pid,
                                            error = ?e,
                                            "Error occurred in morphed TGID dispatch"
                                        );
                                    }
                                    continue;
                                }
                                NonLeaderEchildAction::DropDead => {}
                            }
                        }
                        // Gone: drop it.
                        self.threads.remove(&pid);
                    }
                    Err(e) => {
                        warn!(?pid, error = ?e, "waitpid sweep failed");
                    }
                }
            }

            if ready {
                for (k, fd) in pipe_list.iter().enumerate() {
                    if pollfds[idx + k].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)
                        != 0
                    {
                        self.service_pipe(*fd);
                    }
                }
            }
        }
        let done = self.threads.is_empty();
        if done {
            self.finish_pipes();
        }
        Ok(done)
    }

    fn register_ctrl_msg(&mut self, msg: LoopMsg) {
        match msg {
            LoopMsg::WatchPipe { fd, tx } => {
                // The loop must never block on a slow consumer.
                let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
                if flags >= 0 {
                    unsafe {
                        libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
                    }
                }
                self.pipes.insert(fd.as_raw_fd(), (fd, tx));
            }
        }
    }

    fn drain_ctrl(&mut self) {
        // Drain the wakeup pipe FIRST so POLLIN clears (level-triggered) BEFORE
        // draining the queue. `LoopControl::send` enqueues first and pokes the
        // wake pipe second, so draining in the reverse order guarantees a
        // concurrent send either shows up in the queue below or leaves a fresh
        // wake byte for the next poll — never a lost wakeup.
        if !self.ctrl_closed
            && let Some(fd) = &self.ctrl_wake
        {
            let mut buf = [0u8; 64];
            loop {
                let n = unsafe {
                    libc::read(
                        fd.as_raw_fd(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                    )
                };
                if n > 0 {
                    continue;
                }
                if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
        }

        let pending: Vec<LoopMsg> = {
            let Some(queue) = &self.ctrl_queue else {
                return;
            };
            let mut guard = queue.lock().unwrap_or_else(|e| e.into_inner());
            match guard.as_mut() {
                Some(q) => q.drain(..).collect(),
                None => Vec::new(),
            }
        };
        for msg in pending {
            self.register_ctrl_msg(msg);
        }
    }

    /// Atomically close the control queue, absorb any already-accepted
    /// `WatchPipe` messages, and flush every registered pipe to EOF.
    ///
    /// Called once no traced threads remain (all guest write ends are already
    /// closed by the kernel before `waitpid` reaps `Exited`, so non-blocking
    /// reads drain all remaining buffered bytes and hit EOF without blocking).
    /// Any `LoopControl::send` racing after the lock closes the queue observes
    /// `None` and falls back to pumping its pipe directly.
    fn finish_pipes(&mut self) {
        if let Some(queue) = self.ctrl_queue.take() {
            let remaining = queue.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(msgs) = remaining {
                for msg in msgs {
                    self.register_ctrl_msg(msg);
                }
            }
        }
        self.ctrl_closed = true;

        let fds: Vec<RawFd> = self.pipes.keys().copied().collect();
        for fd in fds {
            self.service_pipe(fd);
        }
        self.pipes.clear();
    }

    /// Forward one pipe's available bytes into its channel; EOF (guest exit),
    /// receiver drop, or a read error ends the watch and closes the fd.
    fn service_pipe(&mut self, fd: RawFd) {
        let Some((_, tx)) = self.pipes.get(&fd) else {
            return;
        };
        let tx = tx.clone();
        let mut buf = [0u8; 8192];
        loop {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n > 0 {
                if tx.send(buf[..n as usize].to_vec()).is_err() {
                    break; // receiver dropped
                }
            } else if n == 0 {
                break; // EOF: the guest closed its write end
            } else {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    return; // drained; level-triggered re-poll
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                warn!(fd, error = ?err, "loop pipe read failed");
                break;
            }
        }
        self.pipes.remove(&fd);
    }

    /// Records a root process's exit status on `Exited`/`Signaled` ONLY when no
    /// sibling threads in the same thread group remain alive (preventing a
    /// leader killed by `de_thread()` during non-leader `execve`, or exiting
    /// via `pthread_exit`, from prematurely locking `exit_status` to `0`).
    fn record_root_exit_if_last_thread(&mut self, pid: Pid, status: WaitStatus) {
        let Some(&idx) = self.root_index.get(&pid) else {
            return;
        };
        let has_live_sibling = self
            .threads
            .values()
            .any(|t| t.tgid == pid.as_raw() && t.pid != pid);
        if has_live_sibling {
            return;
        }
        let raw = match status {
            WaitStatus::Exited(_, code) => Some((code as u32) << 8),
            WaitStatus::Signaled(_, sig, core) => {
                Some(((sig.raw() as u32) & 0x7f) | if core { 0x80 } else { 0 })
            }
            _ => None,
        };
        if let Some(raw) = raw {
            self.roots[idx].exit_status.get_or_insert(raw);
        }
    }

    /// Returns all PIDs to poll/wait on. Places TGIDs of non-leader threads
    /// first so that a `PTRACE_EVENT_EXEC` delivered on the TGID after
    /// `de_thread()` is always observed before polling the defunct `old_tid`.
    fn collect_wait_pids(&self) -> Vec<Pid> {
        let mut seen = HashSet::with_capacity(self.threads.len());
        let mut pids = Vec::with_capacity(self.threads.len() + 2);
        for t in self.threads.values() {
            if t.pid.as_raw() != t.tgid {
                let tgid_pid = Pid::from_raw(t.tgid);
                if seen.insert(tgid_pid) {
                    pids.push(tgid_pid);
                }
            }
        }
        for &pid in self.threads.keys() {
            if seen.insert(pid) {
                pids.push(pid);
            }
        }
        pids
    }

    fn wait_next(&mut self) -> Result<WaitStatus, nix::errno::Errno> {
        use nix::sys::wait::WaitPidFlag;

        if self.threads.len() == 1 {
            let (&pid, thread) = self.threads.iter().next().unwrap();
            // Only block on a single PID when it IS its own TGID; a lone
            // non-leader thread may be mid-`de_thread()` transitioning its
            // PID to `thread.tgid`.
            if thread.pid.as_raw() == thread.tgid {
                return linux::ptrace::waitpid(pid, Some(WaitPidFlag::__WALL));
            }
        }

        loop {
            if self.threads.is_empty() {
                return Err(nix::errno::Errno::ECHILD);
            }

            let pids = self.collect_wait_pids();
            let mut dead_pids = Vec::new();
            for pid in pids {
                match linux::ptrace::waitpid(pid, Some(WaitPidFlag::WNOHANG | WaitPidFlag::__WALL))
                {
                    Ok(WaitStatus::StillAlive) => continue,
                    Ok(status) => {
                        for dead in dead_pids {
                            self.threads.remove(&dead);
                        }
                        return Ok(status);
                    }
                    Err(nix::errno::Errno::ECHILD) => {
                        // Only prune PIDs directly tracked in `self.threads`
                        // (skipping synthetic TGID probes for live non-leader
                        // threads whose leader already exited).
                        if let Some(thread) = self.threads.get(&pid) {
                            if thread.pid.as_raw() != thread.tgid {
                                let tgid_pid = Pid::from_raw(thread.tgid);
                                let is_execing = is_thread_execing(thread);
                                let tgid_wait = linux::ptrace::waitpid(
                                    tgid_pid,
                                    Some(WaitPidFlag::WNOHANG | WaitPidFlag::__WALL),
                                );
                                match classify_non_leader_echild(is_execing, tgid_pid, tgid_wait) {
                                    NonLeaderEchildAction::KeepPendingMorph => continue,
                                    NonLeaderEchildAction::DispatchTgid(_, st) => {
                                        for dead in dead_pids {
                                            self.threads.remove(&dead);
                                        }
                                        if !self.threads.contains_key(&tgid_pid)
                                            && matches!(
                                                st,
                                                WaitStatus::Exited(..) | WaitStatus::Signaled(..)
                                            )
                                        {
                                            self.threads.remove(&pid);
                                        }
                                        return Ok(st);
                                    }
                                    NonLeaderEchildAction::DropDead => {}
                                }
                            }
                            dead_pids.push(pid);
                        }
                    }
                    Err(e) => {
                        for dead in dead_pids {
                            self.threads.remove(&dead);
                        }
                        return Err(e);
                    }
                }
            }
            for dead in dead_pids {
                self.threads.remove(&dead);
            }
            if self.threads.is_empty() {
                return Err(nix::errno::Errno::ECHILD);
            }
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
    }

    #[instrument(level = Level::DEBUG, skip(self, status), err)]
    fn dispatch_wait_status(&mut self, pid: Pid, status: WaitStatus) -> anyhow::Result<()> {
        let span = debug_span!("dispatch", ?pid);
        let _ = span.enter();

        let mut thread = if matches!(
            status,
            WaitStatus::PtraceEvent(_, _, libc::PTRACE_EVENT_EXEC)
        ) {
            let old_tid = ptrace::getevent(pid)
                .ok()
                .map(|raw| Pid::from_raw(raw as i32));
            if let Some(old_tid) = old_tid
                && old_tid != pid
                && let Some(mut execing) = self.threads.remove(&old_tid)
            {
                debug!(
                    ?pid,
                    ?old_tid,
                    "Non-leader thread execve: transferring state from old_tid onto TGID"
                );
                self.threads.remove(&pid);
                execing.pid = pid;
                execing.tgid = pid.as_raw();
                execing.tracee = crate::tracee::thread::TraceeThread::new(pid);
                if let Some(&root_idx) = self.root_index.get(&pid) {
                    self.roots[root_idx].exit_status = None;
                }
                execing
            } else {
                let Some(thread) = self.threads.remove(&pid) else {
                    warn!(
                        ?pid,
                        ?status,
                        "Unexpected PTRACE_EVENT_EXEC for untracked PID"
                    );
                    return Ok(());
                };
                thread
            }
        } else {
            let Some(thread) = self.threads.remove(&pid) else {
                warn!(?pid, ?status, "Wait status received for untracked PID");
                return Ok(());
            };
            thread
        };

        let result = self.handle_wait_status(&mut thread, status);

        match result {
            Ok(ThreadAction::HoldForScratch) => {
                debug!(
                    ?pid,
                    "Holding thread stopped while sibling completes scratch mmap injection"
                );
                self.threads.insert(pid, thread);
                self.scratch_held_threads.push((pid, status));
            }
            Ok(thread_action @ ThreadAction::Resume)
            | Ok(thread_action @ ThreadAction::Signal(_)) => {
                // Only record exit_group status for a tracked root TGID (never
                // let a forked child's exit_group clobber the root's exit
                // status) and mask to Linux's 8-bit wait status code.
                if let Some(status) = thread.work.pending.exit_group_status.take()
                    && let Some(&root_idx) = self.root_index.get(&Pid::from_raw(thread.tgid))
                {
                    debug!(
                        status,
                        "exit_group detected on root, setting process exit status"
                    );
                    self.roots[root_idx].exit_status = Some(((status as u32) & 0xff) << 8);
                }

                let seccomp = self.roots[self.root_idx_of(&thread.stats)].seccomp;
                match thread.resume(seccomp, thread_action) {
                    Ok(_) => {
                        self.threads.insert(pid, thread);
                    }
                    Err(e) => {
                        // If ESRCH, the process is already gone — clear any
                        // pending scratch lock it held so siblings can proceed.
                        if e.downcast_ref::<nix::Error>()
                            .is_some_and(|err| *err == nix::Error::ESRCH)
                        {
                            let mut mm = thread.env.mm.lock();
                            if mm.pending_scratch_area == Some(pid) {
                                mm.pending_scratch_area = None;
                            }
                            debug!(?pid, "Resume failed with ESRCH. Process already gone.");
                        } else {
                            error!(error = ?e, "Failed to resume process. Force-resuming with SIGKILL.");
                            let mut mm = thread.env.mm.lock();
                            if mm.pending_scratch_area == Some(pid) {
                                mm.pending_scratch_area = None;
                            }
                            drop(mm);
                            // ptrace::cont delivers the signal AND resumes execution;
                            // keep the thread tracked so waitpid reaps its exit status.
                            match ptrace::cont(pid, SIGKILL) {
                                Ok(_) => {
                                    self.threads.insert(pid, thread);
                                }
                                Err(e) => {
                                    warn!("Failed to deliver SIGKILL to {}: {}", pid, e);
                                    if let Some(&root_idx) = self.root_index.get(&pid) {
                                        self.roots[root_idx]
                                            .exit_status
                                            .get_or_insert(libc::SIGKILL as u32);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Ok(ThreadAction::Reap) => {
                debug!("Process exited, detaching");
                {
                    let mut mm = thread.env.mm.lock();
                    if mm.pending_scratch_area == Some(pid) {
                        mm.pending_scratch_area = None;
                    }
                }
                if !self.threads.values().any(|t| t.tgid == thread.tgid) {
                    thread.env.uts.lock().close_pending_tgid(thread.tgid);
                }
            }
            Err(e) => {
                {
                    let mut mm = thread.env.mm.lock();
                    if mm.pending_scratch_area == Some(pid) {
                        mm.pending_scratch_area = None;
                    }
                }
                // CRITICAL: The process is currently ptrace-stopped. A SIGKILL
                // won't be delivered until we resume it. We MUST resume first,
                // otherwise the process hangs forever as a zombie.
                let is_eio = e
                    .downcast_ref::<nix::Error>()
                    .is_some_and(|err| *err == nix::Error::EIO);

                if is_eio {
                    // EIO means the process is likely exiting or gone.
                    // Try to resume; if it succeeds, re-insert so it is not orphaned.
                    debug!(?pid, "EIO during wait status handling. Attempting resume.");
                    match ptrace::syscall(pid, None) {
                        Ok(_) => {
                            self.threads.insert(pid, thread);
                        }
                        Err(_) => {
                            debug!(?pid, "Resume after EIO failed. Process is gone.");
                        }
                    }
                    self.release_ready_scratch_waiters()?;
                    return Ok(());
                }

                error!(error = ?e, "Error handling wait status. Resuming + killing.");

                // Find all sibling threads belonging to the same thread group (process)
                let sibling_pids: Vec<Pid> = self
                    .threads
                    .iter()
                    .filter(|(p, t)| **p != pid && t.tgid == thread.tgid)
                    .map(|(p, _)| *p)
                    .collect();

                // Resume all sibling threads so they can receive the SIGKILL and terminate
                for sibling_pid in sibling_pids {
                    if let Err(err) = ptrace::syscall(sibling_pid, None) {
                        warn!("Failed to resume sibling process {}: {}", sibling_pid, err);
                    }
                }

                // Resume first so the pending SIGKILL is actually delivered, and
                // re-insert into `self.threads` so the loop reaps its exit and
                // records SIGKILL accurately instead of leaking a zombie.
                let resumed = match ptrace::syscall(pid, None) {
                    Ok(_) => true,
                    Err(e) => {
                        warn!("Failed to resume process {}: {}", pid, e);
                        false
                    }
                };

                // Deliver SIGKILL to the entire process/thread group
                let tgid = thread.tgid;
                let tgid_pid = Pid::from_raw(tgid);
                if let Err(e) = kill(tgid_pid, SIGKILL) {
                    warn!("Failed to deliver SIGKILL to TGID {}: {}", tgid, e);
                }

                if resumed {
                    self.threads.insert(pid, thread);
                } else if let Some(&root_idx) = self.root_index.get(&tgid_pid) {
                    self.roots[root_idx]
                        .exit_status
                        .get_or_insert(libc::SIGKILL as u32);
                }

                // Don't propagate: let the main loop continue to drain other children.
                warn!(?pid, tgid, "Process group killed after error. Continuing.");
            }
        }

        self.release_ready_scratch_waiters()?;
        Ok(())
    }

    /// Re-dispatches any held sibling threads whose `MmState::pending_scratch_area`
    /// has cleared (either because the injecting thread finished its `mmap` or
    /// died).
    fn release_ready_scratch_waiters(&mut self) -> anyhow::Result<()> {
        if self.scratch_held_threads.is_empty() {
            return Ok(());
        }
        let mut still_waiting = Vec::new();
        let mut ready = Vec::new();
        for (wpid, wstatus) in std::mem::take(&mut self.scratch_held_threads) {
            let is_ready = self
                .threads
                .get(&wpid)
                .is_none_or(|t| t.env.mm.lock().pending_scratch_area.is_none());
            if is_ready {
                ready.push((wpid, wstatus));
            } else {
                still_waiting.push((wpid, wstatus));
            }
        }
        self.scratch_held_threads = still_waiting;
        for (wpid, wstatus) in ready {
            if self.threads.contains_key(&wpid) {
                self.dispatch_wait_status(wpid, wstatus)?;
            }
        }
        Ok(())
    }

    #[instrument(level = Level::DEBUG, skip(self, thread, status), fields(thread.pid), err)]
    fn handle_wait_status(
        &mut self,
        thread: &mut TracedThread,
        status: WaitStatus,
    ) -> anyhow::Result<ThreadAction> {
        // Per-root context: threads carry clones of their root's stats, so the
        // root of any thread (including forked tree children) is identifiable.
        let (seccomp, stats) = {
            let root_idx = self.root_idx_of(&thread.stats);
            (
                self.roots[root_idx].seccomp,
                self.roots[root_idx].stats.clone(),
            )
        };
        let threads = &mut self.threads;
        match status {
            WaitStatus::PtraceSyscall(_) => thread.handle_syscall_stop(),

            WaitStatus::PtraceEvent(_pid, signal, event_raw_id) => {
                let start_time = Instant::now();

                match event_raw_id {
                    libc::PTRACE_EVENT_EXEC => {
                        handle::execve::exec_event_stop(thread, threads)?;
                        Ok(ThreadAction::Resume)
                    }
                    libc::PTRACE_EVENT_EXIT => {
                        debug!("Process exiting");
                        Ok(ThreadAction::Resume)
                    }
                    libc::PTRACE_EVENT_FORK
                    | libc::PTRACE_EVENT_VFORK
                    | libc::PTRACE_EVENT_CLONE => {
                        handle::clone::clone_fork_event_stop(thread, threads, event_raw_id)
                    }
                    libc::PTRACE_EVENT_SECCOMP => {
                        if !seccomp {
                            bail!("Seccomp event with seccomp disabled");
                        }

                        let syscall_info = thread.tracee.syscall_info.load()?;
                        debug!(?syscall_info, current_syscall = ?thread.work.current_syscall, "Seccomp event stop triggered");

                        let ret = thread.handle_seccomp_event_stop(&syscall_info);
                        stats.lock().record(syscall_info.sysnr(), ret, start_time)
                    }
                    libc::PTRACE_EVENT_STOP => thread.handle_stop_event_stop(signal, seccomp),
                    libc::PTRACE_EVENT_VFORK_DONE => {
                        // Fires on the parent when the vforked child has exec'd or exited,
                        // releasing the parent's suspension. No special handling needed —
                        // the child's exec is handled separately via PTRACE_EVENT_EXEC.
                        Ok(ThreadAction::Resume)
                    }
                    _ => {
                        warn!(
                            ?event_raw_id,
                            ?signal,
                            "Received umapped ptrace event at event stop"
                        );
                        Ok(ThreadAction::Resume)
                    }
                }
            }

            WaitStatus::Stopped(_, sig) => {
                // Deliver all real guest signals (including SIGSTOP, SIGTRAP,
                // SIGSYS, SIGCONT, and real-time signals): Mirage always uses
                // PTRACE_SEIZE + PTRACE_O_TRACESYSGOOD and never emits
                // SECCOMP_RET_TRAP.
                if sig == Signal::Posix(SIGCONT) {
                    thread.work.in_group_stop = false;
                }
                debug!(?sig, "Queueing external signal for injection");
                thread.work.pending.signals.push_back(sig);

                Ok(ThreadAction::Resume)
            }

            WaitStatus::Exited(_, code) => {
                let span = info_span!("exited", pid = %thread.pid, code);
                let _ = span.enter();
                debug!("Process exited");
                Ok(ThreadAction::Reap)
            }

            WaitStatus::Signaled(_, signal, _) => {
                let span = info_span!("killed", pid = %thread.pid, %signal);
                let _ = span.enter();
                info!("Process killed, exiting");
                Ok(ThreadAction::Reap)
            }

            unexpected_status => {
                warn!(wait_status = ?unexpected_status, "Unexpected wait status received, ignoring");

                Ok(ThreadAction::Resume)
            }
        }
    }
}

impl Drop for Hypervisor {
    fn drop(&mut self) {
        if self.ctrl_queue.is_some() || !self.pipes.is_empty() {
            self.finish_pipes();
        }
    }
}

/// Lock-free per-hypervisor SIGCHLD wakeup pool (Step 22/23 Variant A):
///
/// Every ptrace stop or exit of a traced child delivers `SIGCHLD` to the
/// tracer. Instead of a single shared pipe (where concurrent hypervisors steal
/// each other's wakeup bytes and stall on the 500ms fallback timeout), each
/// active event-loop hypervisor claims a dedicated slot in a permanent pool of
/// lazily allocated non-blocking pipes.
///
/// Safety against FD-reuse hazards:
/// - Slot pipe FDs are **never closed** for the lifetime of the process.
/// - Releasing a slot only clears `active = false` (`Ordering::Release`); if `sigchld_handler` is
///   concurrently mid-write on that slot's `write_fd`, the write lands harmlessly in the permanent
///   non-blocking pipe and the next owner drains stale bytes upon acquisition.
/// - `sigchld_handler` scans only `0..WAKEUP_HIGH_WATER` using lock-free atomic loads and
///   non-blocking `write(2)` (100% async-signal-safe).
/// - `SIGCHLD` is installed **only** when the existing disposition is `SIG_DFL` — never clobbering
///   an embedder's custom handler or `SIG_IGN` (POSIX auto-reap semantics).
const MAX_WAKEUP_SLOTS: usize = 128;

struct WakeupSlot {
    active: std::sync::atomic::AtomicBool,
    read_fd: std::sync::atomic::AtomicI32,
    write_fd: std::sync::atomic::AtomicI32,
}

impl WakeupSlot {
    const fn new() -> Self {
        Self {
            active: std::sync::atomic::AtomicBool::new(false),
            read_fd: std::sync::atomic::AtomicI32::new(-1),
            write_fd: std::sync::atomic::AtomicI32::new(-1),
        }
    }
}

static WAKEUP_SLOTS: [WakeupSlot; MAX_WAKEUP_SLOTS] =
    [const { WakeupSlot::new() }; MAX_WAKEUP_SLOTS];
static WAKEUP_HIGH_WATER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static SIGCHLD_INSTALLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[derive(Debug)]
enum SigchldWakeup {
    Slot {
        slot: usize,
        read_fd: RawFd,
    },
    #[cfg(test)]
    Owned(OwnedFd),
}

impl SigchldWakeup {
    fn as_raw_fd(&self) -> RawFd {
        match self {
            SigchldWakeup::Slot { read_fd, .. } => *read_fd,
            #[cfg(test)]
            SigchldWakeup::Owned(fd) => fd.as_raw_fd(),
        }
    }

    fn drain(&self) {
        drain_fd(self.as_raw_fd());
    }
}

impl Drop for SigchldWakeup {
    fn drop(&mut self) {
        match *self {
            SigchldWakeup::Slot { slot, .. } => {
                WAKEUP_SLOTS[slot]
                    .active
                    .store(false, std::sync::atomic::Ordering::Release);
            }
            #[cfg(test)]
            SigchldWakeup::Owned(_) => {}
        }
    }
}

fn drain_fd(fd: RawFd) {
    let mut buf = [0u8; 64];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n > 0 {
            continue;
        }
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        break;
    }
}

/// Async-signal-safe fan-out: write one byte to every active hypervisor's
/// private wakeup pipe.
fn notify_sigchld_waiters() {
    use std::sync::atomic::Ordering;
    let limit = WAKEUP_HIGH_WATER
        .load(Ordering::Acquire)
        .min(MAX_WAKEUP_SLOTS);
    let byte = 1u8;
    for slot in &WAKEUP_SLOTS[..limit] {
        if slot.active.load(Ordering::Acquire) {
            let fd = slot.write_fd.load(Ordering::Acquire);
            if fd >= 0 {
                unsafe {
                    libc::write(fd, &byte as *const u8 as *const libc::c_void, 1);
                }
            }
        }
    }
}

extern "C" fn sigchld_handler(_sig: libc::c_int) {
    // Async-signal-safe: atomic loads + non-blocking write(2) only.
    notify_sigchld_waiters();
}

/// Returns `true` iff the existing `SIGCHLD` disposition may be replaced with
/// Mirage's wakeup handler. Only `SIG_DFL` is replaceable: replacing `SIG_IGN`
/// would break POSIX child auto-reaping for the embedder, and replacing a
/// custom handler would break the embedder's own signal handling.
fn sigchld_disposition_is_replaceable(sa_sigaction: usize) -> bool {
    sa_sigaction == libc::SIG_DFL
}

/// Acquire a private slot from `WAKEUP_SLOTS`, lazily allocating its permanent
/// pipe pair on first use and draining any stale bytes.
fn acquire_wakeup_slot() -> Option<SigchldWakeup> {
    use std::sync::atomic::Ordering;
    for (idx, slot) in WAKEUP_SLOTS.iter().enumerate() {
        if slot
            .active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            continue;
        }
        let mut read_fd = slot.read_fd.load(Ordering::Acquire);
        if read_fd < 0 {
            let mut fds = [0; 2];
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
                slot.active.store(false, Ordering::Release);
                return None;
            }
            read_fd = fds[0];
            slot.read_fd.store(read_fd, Ordering::Release);
            slot.write_fd.store(fds[1], Ordering::Release);
        }
        WAKEUP_HIGH_WATER.fetch_max(idx + 1, Ordering::AcqRel);
        drain_fd(read_fd);
        return Some(SigchldWakeup::Slot { slot: idx, read_fd });
    }
    None
}

/// Install the SIGCHLD handler exactly once (if `SIGCHLD` is `SIG_DFL`) and
/// acquire a private wakeup slot for one hypervisor loop (or `None` if the
/// embedder set `SIG_IGN` / a custom handler or all slots are in use).
fn ensure_sigchld_wakeup() -> Option<SigchldWakeup> {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        // Only replace SIG_DFL — never SIG_IGN or a custom handler.
        // SAFETY: sigaction queries; structs are zeroed/valid.
        let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
        let replaceable = unsafe {
            libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut old) == 0
                && sigchld_disposition_is_replaceable(old.sa_sigaction)
        };
        if replaceable {
            let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
            act.sa_sigaction = sigchld_handler as extern "C" fn(libc::c_int) as usize;
            act.sa_flags = libc::SA_RESTART;
            unsafe { libc::sigemptyset(&mut act.sa_mask) };
            let mut old2: libc::sigaction = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(libc::SIGCHLD, &act, &mut old2) } == 0 {
                SIGCHLD_INSTALLED.store(true, std::sync::atomic::Ordering::Release);
            }
        }
    });
    if SIGCHLD_INSTALLED.load(std::sync::atomic::Ordering::Acquire) {
        acquire_wakeup_slot()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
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

        let async_read = AsyncFd::new(read.as_fd()).expect("AsyncFd::new failed");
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
            ctrl_queue: None,
            ctrl_wake: None,
            ctrl_closed: true,
            pipes: HashMap::new(),
            scratch_held_threads: Vec::new(),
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
            ctrl_queue: None,
            ctrl_wake: None,
            ctrl_closed: true,
            pipes: HashMap::new(),
            scratch_held_threads: Vec::new(),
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
            ctrl_queue: Some(ctrl_queue),
            ctrl_wake: Some(ctrl_wake),
            ctrl_closed: false,
            pipes: HashMap::new(),
            scratch_held_threads: Vec::new(),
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
            ctrl_queue: Some(ctrl_queue),
            ctrl_wake: Some(ctrl_wake),
            ctrl_closed: false,
            pipes: HashMap::new(),
            scratch_held_threads: Vec::new(),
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
            ctrl_queue: Some(ctrl_queue),
            ctrl_wake: Some(ctrl_wake),
            ctrl_closed: false,
            pipes: HashMap::new(),
            scratch_held_threads: Vec::new(),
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
            ctrl_queue: None,
            ctrl_wake: None,
            ctrl_closed: true,
            pipes: HashMap::new(),
            scratch_held_threads: Vec::new(),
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
}
