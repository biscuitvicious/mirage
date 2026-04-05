use std::{
    cell::RefCell,
    collections::{HashMap, HashSet, VecDeque},
    fmt::Debug,
    ops::RangeInclusive,
    path::PathBuf,
    sync::Arc,
};

use anyhow::{Context, Result};
use nix::{
    errno::Errno,
    sys::{ptrace, signal::Signal},
    unistd::Pid,
};
use syscalls::Sysno::{self, getpid, mmap};
use tracing::debug;

use crate::tracee::{
    arch::native::NativeRegistersBackup,
    get_syscall_info::SyscallDefinition,
    process::TraceeProcess,
    registers::{Registers, SyscallEntry, SyscallExit},
};

use super::memory::scratch::{ScratchAllocation, TracerScratchArea};

#[cfg(target_os = "android")]
const PTRACE_LISTEN: libc::c_int = 0x4208;

#[cfg(not(target_os = "android"))]
use libc::PTRACE_LISTEN;

fn ptrace_listen(pid: Pid, signal: Option<Signal>) -> nix::Result<()> {
    let sig = signal.map_or(0, |s| s as i32);
    Errno::result(unsafe {
        libc::ptrace(
            PTRACE_LISTEN,
            pid.as_raw() as libc::c_ulong,
            std::ptr::null_mut::<libc::c_void>(),
            sig as libc::c_ulong,
        )
    })
    .map(|_| ())
}

// ==========================================
// State & Context Management
// ==========================================

/// Lifecycle state of a supervised process as seen by the hypervisor.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ProcessStatus {
    Alive,
    Exited,
}

/// Which side of a syscall stop we're currently processing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallBoundary {
    Entry,
    Exit,
}

/// How to resume a tracee after processing a ptrace stop.
///
/// In SEIZE mode, group-stops (SIGSTOP, SIGTSTP, etc.) arrive as
/// `PTRACE_EVENT_STOP` instead of `WaitStatus::Stopped`. Resuming with
/// `PTRACE_SYSCALL` would bypass the group-stop (tracee continues executing).
/// `PTRACE_LISTEN` keeps the tracee stopped while still receiving ptrace events
/// for its children.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResumeMode {
    /// Resume with `PTRACE_SYSCALL` — normal syscall-tracing mode.
    #[default]
    Syscall,
    /// Resume with `PTRACE_LISTEN` — keep tracee in group-stop but notify on events.
    Listen,
    /// Resume with `PTRACE_CONT` — continue without syscall tracing.
    Cont,
}

/// Metadata for an injected mmap syscall used to allocate tracer scratch space.
#[derive(Clone, Debug)]
pub struct PendingMmapInjection {
    pub size: usize,
    pub register_backup: NativeRegistersBackup,
    pub injected_at: SyscallBoundary,
}

/// Records a path argument rewrite performed during syscall entry.
///
/// This allows exit handlers to know exactly what was changed without
/// making assumptions about memory locations or argument indices.
#[derive(Clone, Debug)]
pub struct PathRewrite {
    /// Which syscall argument index was rewritten (0-5)
    pub arg_idx: usize,
    /// The original guest path before rewriting (as passed by the guest)
    pub original_guest_path: PathBuf,
    /// The resolved guest path (after CWD resolution, symlink handling, etc.)
    pub resolved_guest_path: PathBuf,
    /// The host path written to scratch memory
    pub host_path: PathBuf,
    /// Address in tracee memory where host path is stored
    pub scratch_address: u64,
    /// Whether the path was transformed by the VFS (in a mount) or passed through unchanged.
    /// Entry handler knows this definitively - record it explicitly for exit handlers.
    pub is_virtualized: bool,
}

/// Per-thread, per-syscall transient state.
///
/// Holds ephemeral data that lives only between a syscall entry and its corresponding exit.
/// This state is **never shared** between threads — each `SupervisedProcess` has its own copy.
///
/// # Design Decisions
///
/// - **Plain value, not Arc**: This struct is `Clone` and copied on fork. For thread clones
///   (`CLONE_THREAD`), a fresh `Default` instance is created — threads don't inherit pending
///   syscall state from their parent.
/// - **Not just syscalls**: While most fields track syscall entry/exit state, this struct may
///   also hold other transient data (e.g., signal queues) that is per-thread but not strictly
///   syscall-bound. The name `TransientState` reflects this broader scope.
/// - **Why not in `ProcessEnvironment`?**: `ProcessEnvironment` is shared via `Arc` across
///   threads in the same thread group. Putting per-syscall state there would cause threads to
///   clobber each other's pending state (a bug we discovered during development).
#[derive(Clone, Default, Debug)]
pub struct TransientState {
    /// Records path argument rewrites from syscall entry for use by exit handlers.
    /// Exit instrumentation should check this instead of making assumptions.
    pub pending_path_rewrite: Option<PathRewrite>,
    /// Any scratch allocations made for the current syscall. Held here to keep them
    /// alive until the syscall completes.
    pub scratch_allocations: HashSet<ScratchAllocation>,
    /// Pending open tracking: (guest_path, host_path) — stores both to check if directory at exit.
    pub pending_open_path: Option<(PathBuf, PathBuf)>,
    /// Guest path saved at entry time for chdir, used at exit to update CWD tracking.
    pub pending_chdir_path: Option<PathBuf>,
    /// Tracks a pending mmap injection. Set when we inject an mmap syscall and cleared
    /// when the injection result is processed at syscall exit.
    pub pending_mmap_injection: Option<PendingMmapInjection>,
    /// Tracks a suppressed syscall. When we replace a syscall with getpid to bypass
    /// seccomp, we store the original syscall number and intended result here.
    pub pending_suppression: Option<(Sysno, Result<u64, u64>)>,
    /// Buffer pointer for stat-like syscalls, used at exit to inject synthetic stat data.
    pub pending_stat_ptr: Option<u64>,
    /// Buffer pointer for statx, used at exit to inject synthetic statx data.
    pub pending_statx_ptr: Option<u64>,
    /// State for getcwd: (buffer_address, buffer_size). Used at exit to rewrite the
    /// returned path from host-space to guest-space.
    pub getcwd_state: Option<(u64, u64)>,
    /// State for getdents64: (fd, buffer_address, count). Used at exit to merge
    /// VFS directory entries with kernel entries.
    pub getdents_state: Option<(u64, u64, u64)>,

    // --- Per-thread tracking (not strictly per-syscall, but still transient) ---
    /// Queue of signals to be delivered to this thread on next resume.
    /// Per-thread because signals can be directed at specific threads via tgkill.
    pub pending_signals: VecDeque<Signal>,
    /// The last syscall entry record, used at exit to know which syscall we're exiting.
    pub last_syscall_entry: Option<SyscallDefinition>,
    /// Whether we're currently at syscall entry or exit.
    pub boundary: Option<SyscallBoundary>,
    /// Clone flags captured at clone() syscall entry. Used at PTRACE_EVENT_CLONE to
    /// determine if the child is a thread (CLONE_THREAD) or a new process.
    pub pending_clone_flags: Option<u64>,
    /// Exit status captured when a thread calls exit_group().
    /// The kernel terminates all threads in the group with this status.
    pub pending_exit_group_status: Option<i32>,
    /// Set to `true` when a new process/thread is created via fork/clone.
    /// The kernel delivers an initial SIGSTOP to the new child; this flag
    /// lets the SIGSTOP handler distinguish that internal stop from an
    /// external SIGSTOP (e.g., `kill -STOP`, Ctrl+Z) which must be forwarded.
    /// Cleared on the first syscall entry after creation.
    pub pending_sigstop_suppression: bool,
    /// How to resume this tracee after the current ptrace stop is processed.
    /// Defaults to `ResumeMode::Syscall`. Set to `ResumeMode::Listen` when
    /// a group-stop must be preserved (SEIZE mode), then auto-resets to `Syscall`.
    pub resume_mode: ResumeMode,
}

/// Per-process environment shared by all threads in a thread group.
///
/// Holds persistent state that is shared across threads via `Arc<RefCell<ProcessEnvironment>>`.
/// This mirrors Linux semantics where `CLONE_FS` shares CWD and `CLONE_FILES` shares the
/// FD table.
///
/// # Design Decisions
///
/// - **`Arc<RefCell<...>>`**: The tracer is single-threaded, so `RefCell` is sufficient
///   (no `Mutex` needed). `Arc` enables shared ownership between parent and child threads.
/// - **Fork vs thread**: On fork, a deep copy is created via `inherit_from()`. On thread
///   clone (`CLONE_THREAD`), the same `Arc` is cloned — all threads share the same env.
/// - **What's NOT here**: Per-syscall transient state lives in `TransientState`, not here.
///   Mixing them caused race conditions when threads shared this struct.
#[derive(Debug)]
pub struct ProcessEnvironment {
    /// Current working directory from the guest's perspective.
    pub cwd: PathBuf,
    /// Maps FD numbers to guest paths for directory FDs. Used to resolve dirfd arguments
    /// in `*at` syscalls without hitting procfs.
    pub fd_paths: HashMap<u64, PathBuf>,
    /// Set of FDs that are synthetic (created by Mirage for virtual ancestors).
    /// These FDs don't correspond to real kernel FDs and must be handled specially.
    pub synthetic_fds: HashSet<u64>,
    /// Tracer scratch area: an mmap'd region in the tracee's address space used for
    /// path rewriting and other memory operations. Shared across threads because
    /// `CLONE_VM` means they share the same address space.
    ///
    /// TODO: Make thread-safe with a bump-offset allocator for concurrent access.
    pub scratch_area: Option<TracerScratchArea>,
    /// Whether the CWD has been explicitly modified by this process.
    /// Used to prevent late parent state inheritance from overwriting a child's changes
    /// in the fork/clone race condition.
    pub cwd_dirty: bool,
    /// Tracks FDs that have been modified (opened, closed, duped) by this process.
    /// Used to prevent late parent state inheritance from overwriting a child's changes.
    pub fd_dirty: HashSet<u64>,
    /// Merged ranges of dirty FDs for efficient close_range handling.
    pub fd_dirty_ranges: Vec<RangeInclusive<u64>>,
}

impl Default for ProcessEnvironment {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessEnvironment {
    pub fn new() -> Self {
        ProcessEnvironment {
            cwd: PathBuf::from("/"),
            fd_paths: HashMap::new(),
            synthetic_fds: HashSet::new(),
            scratch_area: None,
            cwd_dirty: false,
            fd_dirty: HashSet::new(),
            fd_dirty_ranges: Vec::new(),
        }
    }

    pub fn is_fd_dirty(&self, fd: u64) -> bool {
        self.fd_dirty.contains(&fd) || self.fd_dirty_ranges.iter().any(|r| r.contains(&fd))
    }

    pub fn add_dirty_range(&mut self, first: u64, last: u64) {
        if first > last {
            return;
        }

        if last == u64::MAX {
            return;
        }

        let mut new_range = first..=last;

        let mut i = 0;
        while i < self.fd_dirty_ranges.len() {
            let r = &self.fd_dirty_ranges[i];

            let r_end_plus_1 = r.end().checked_add(1);
            let new_range_end_plus_1 = new_range.end().checked_add(1);

            let ranges_overlap = *new_range.start() <= *r.end() && *new_range.end() >= *r.start();

            let overlap_or_adjacent = ranges_overlap
                || r_end_plus_1.is_some_and(|val| *new_range.start() == val)
                || new_range_end_plus_1.is_some_and(|val| *r.start() == val);

            if overlap_or_adjacent {
                let start = std::cmp::min(*new_range.start(), *r.start());
                let end = std::cmp::max(*new_range.end(), *r.end());
                new_range = start..=end;
                self.fd_dirty_ranges.remove(i);
            } else {
                i += 1;
            }
        }

        self.fd_dirty_ranges.push(new_range);

        if self.fd_dirty_ranges.len() > 16 {
            self.fd_dirty_ranges.sort_by_key(|r| *r.start());
            let mut new_ranges = Vec::with_capacity(self.fd_dirty_ranges.len());
            if let Some(first_r) = self.fd_dirty_ranges.first().cloned() {
                let mut current = first_r;
                for next in self.fd_dirty_ranges.iter().skip(1) {
                    let current_end_plus_1 = current.end().checked_add(1);
                    if current_end_plus_1.is_some_and(|val| *next.start() <= val) {
                        current = *current.start()..=std::cmp::max(*current.end(), *next.end());
                    } else {
                        new_ranges.push(current);
                        current = next.clone();
                    }
                }
                new_ranges.push(current);
            }
            self.fd_dirty_ranges = new_ranges;
        }
    }

    /// Creates a deep copy of the environment for a forked child.
    ///
    /// Only persistent state (CWD, FD paths, synthetic FDs, scratch area) is inherited.
    /// Dirty tracking is reset so the child can establish its own modification history.
    ///
    /// Returns an `Arc<RefCell<Self>>` ready to be assigned to the child's
    /// `SupervisedProcess.env` field — or shared via `Arc::clone()` for threads.
    ///
    /// # Safety Note
    ///
    /// `Arc<RefCell<Self>>` is not `Send + Sync` because `RefCell` is not thread-safe.
    /// This is intentional: the **tracer** is strictly single-threaded (all events are
    /// processed sequentially in the `waitpid` loop), so `RefCell` is sufficient.
    /// The `Arc` is used for shared ownership between parent and child threads of the
    /// *tracee*, not for sharing across tracer threads.
    #[allow(clippy::arc_with_non_send_sync)]
    pub fn inherit_from(parent: &Self) -> Arc<RefCell<Self>> {
        Arc::new(RefCell::new(Self {
            cwd: parent.cwd.clone(),
            fd_paths: parent.fd_paths.clone(),
            synthetic_fds: parent.synthetic_fds.clone(),
            scratch_area: parent.scratch_area.clone(),
            cwd_dirty: false,
            fd_dirty: HashSet::new(),
            fd_dirty_ranges: Vec::new(),
        }))
    }
}

/// A process (or thread) being supervised by the hypervisor.
///
/// This is the top-level representation of a single ptraced tracee from the hypervisor's
/// perspective. Each entry in the hypervisor's `processes` HashMap is one `SupervisedProcess`.
///
/// # Architecture
///
/// The struct is deliberately kept lean, delegating to two sub-structs:
///
/// - **`env: Arc<ProcessEnvironment>`** — Shared, persistent state (CWD, FD table, scratch area).
///   Cloned via `Arc::clone()` for threads (`CLONE_THREAD`), deep-copied for forks.
/// - **`state: TransientState`** — Per-thread, ephemeral state (pending syscall data, signal
///   queues). Always a plain value, never shared. Fresh `Default` for threads, cloned for forks.
///
/// # Naming
///
/// Called "SupervisedProcess" (not "ProcessContext") to avoid the vague "context" term and
/// to clearly distinguish from `TraceeProcess` which lives on the "tracee" side of the
/// codebase (low-level ptrace register/memory access). This struct lives on the "tracer"
/// side — the hypervisor supervises the tracee.
#[derive(Clone, Debug)]
pub struct SupervisedProcess {
    /// Process ID as seen by ptrace.
    pub pid: Pid,
    /// Thread group ID. For the initial thread, `tgid == pid`. For threads created with
    /// `CLONE_THREAD`, the child inherits the parent's tgid.
    pub tgid: i32,
    /// Low-level ptrace interface for register and memory access.
    pub tracee: TraceeProcess,
    /// Shared process environment (CWD, FDs, scratch area).
    /// Shared across threads via `Arc::clone()` for `CLONE_THREAD` clones.
    pub env: Arc<RefCell<ProcessEnvironment>>,
    /// Per-thread transient state (pending syscall data, signals).
    /// Never shared — each thread has its own copy.
    pub state: TransientState,
}

impl SupervisedProcess {
    /// Creates a new `SupervisedProcess` for the given tracee.
    ///
    /// # Safety Note
    ///
    /// The `env` field uses `Arc<RefCell<ProcessEnvironment>>`. This is not `Send + Sync`
    /// because `RefCell` is not thread-safe. This is intentional: the **tracer** runs
    /// single-threaded, so `RefCell` is sufficient. The `Arc` enables shared ownership
    /// between parent and child threads of the *tracee* (via `CLONE_THREAD`), not across
    /// tracer threads.
    #[allow(clippy::arc_with_non_send_sync)]
    pub fn new(tracee: TraceeProcess) -> Self {
        Self {
            pid: tracee.pid,
            tgid: tracee.pid.as_raw(),
            tracee,
            env: Arc::new(RefCell::new(ProcessEnvironment::new())),
            state: TransientState::default(),
        }
    }

    /// Injects an mmap syscall to allocate tracer scratch space in the tracee's address space.
    ///
    /// This works by:
    /// 1. Backing up current registers
    /// 2. Overwriting the syscall registers with an mmap call
    /// 3. Storing the backup so it can be restored after the injection completes
    pub fn inject_mmap(&mut self, size: usize, boundary: SyscallBoundary) -> Result<()> {
        let backup = match boundary {
            SyscallBoundary::Entry => self.tracee.registers.backup::<SyscallEntry>()?,
            SyscallBoundary::Exit => self.tracee.registers.backup::<SyscallExit>()?,
        };

        self.tracee.registers.entry.with(|r| {
            r.syscall = SyscallDefinition {
                nr: mmap.id() as u64,
                args: [
                    0,
                    size as u64,
                    (libc::PROT_READ | libc::PROT_WRITE) as u64,
                    (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
                    !0u64,
                    0,
                ],
            };
        })?;

        self.state.pending_mmap_injection = Some(PendingMmapInjection {
            size,
            register_backup: backup,
            injected_at: boundary,
        });

        Ok(())
    }

    /// Resumes the tracee using the current `resume_mode`, delivering any
    /// pending signals in FIFO order.
    ///
    /// After resuming with `Listen` or `Cont`, the mode auto-resets to `Syscall`
    /// so the next stop defaults to normal syscall tracing.
    pub fn resume(&mut self, seccomp: bool) -> Result<()> {
        let signal = self.state.pending_signals.pop_front();
        if seccomp {
            match self.state.resume_mode {
                ResumeMode::Syscall => ptrace::syscall(self.pid, signal),
                ResumeMode::Listen => {
                    let result = ptrace_listen(self.pid, signal);
                    self.state.resume_mode = ResumeMode::Syscall;
                    return result
                        .with_context(|| format!("Failed to PTRACE_LISTEN {:?}", self.pid));
                }
                ResumeMode::Cont => {
                    let result = ptrace::cont(self.pid, signal);
                    self.state.resume_mode = ResumeMode::Syscall;
                    return result.with_context(|| format!("Failed to PTRACE_CONT {:?}", self.pid));
                }
            }
        } else {
            ptrace::syscall(self.pid, signal)
        }
        .with_context(|| {
            format!(
                "Failed to resume {:?} (with signal: {:?})",
                self.pid, signal
            )
        })
    }

    /// Suppresses the current syscall by replacing it with a harmless mock (getpid)
    /// and scheduling a forced result injection at syscall exit.
    ///
    /// This is used to bypass seccomp filters for syscalls like setuid/setgid
    /// that would otherwise be blocked on Android.
    pub fn suppress_syscall(&mut self, sysno: Sysno, result: Result<u64, u64>) -> Result<()> {
        debug!(?sysno, ?result, "Mocking syscall with getpid");
        self.tracee
            .registers
            .entry
            .with(|r| r.syscall.set_sysno(getpid))?;
        self.state.pending_suppression = Some((sysno, result));
        Ok(())
    }

    pub fn suppress_syscall_with_loaded(
        &mut self,
        sysno: Sysno,
        result: Result<u64, u64>,
        entry_regs: Registers<SyscallEntry>,
    ) -> Result<()> {
        debug!(?sysno, ?result, "Mocking syscall with getpid (preloaded)");
        self.tracee
            .registers
            .entry
            .with_loaded(entry_regs, |r| r.syscall.set_sysno(getpid))?;
        self.state.pending_suppression = Some((sysno, result));
        Ok(())
    }
}
