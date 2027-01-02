//! Bidirectional virtual PID/TID/TGID/PPID/PGID/SID map for `--init` mode.
//!
//! Shared across every thread and process in one `--init` guest tree via
//! `Shared<PidMap>`. The root guest process is registered at bootstrap with
//! virtual PID `1` (`tgid = 1`, `ppid = 0`, `pgid = 1`, `sid = 1`). All
//! subsequent guest TIDs/PIDs are allocated monotonically starting at `2` and
//! are never reused, preventing ABA aliasing on delayed signals, `wait4`, or
//! stale `/proc` lookups.

use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap, VecDeque},
    ffi::OsString,
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use nix::errno::Errno;

use super::process_env::{PidCreds, VirtualIdentity, VirtualResourceLimits};
use super::shared::Shared;

fn write_file_if_changed(path: &Path, content: &[u8]) {
    if fs::read(path).ok().as_deref() == Some(content) {
        return;
    }
    let _ = fs::write(path, content);
}

/// Linux `TASK_COMM_LEN` (15 characters plus trailing NUL byte).
pub const TASK_COMM_LEN: usize = 16;

/// Encodes raw bytes as a Linux `task->comm` buffer: truncates at the first
/// NUL byte and at 15 bytes, always NUL-terminated.
pub fn encode_comm(raw: &[u8]) -> [u8; TASK_COMM_LEN] {
    let mut out = [0u8; TASK_COMM_LEN];
    let end = raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(raw.len())
        .min(TASK_COMM_LEN - 1);
    out[..end].copy_from_slice(&raw[..end]);
    out
}

/// Parses bytes written to `/proc/<pid>/comm`: stops at the first NUL byte,
/// strips trailing newlines (`\n`), and encodes via [`encode_comm`].
pub fn parse_proc_comm_write(raw: &[u8]) -> [u8; TASK_COMM_LEN] {
    let nul_trimmed = match raw.iter().position(|&b| b == 0) {
        Some(pos) => &raw[..pos],
        None => raw,
    };
    let nl_trimmed = nul_trimmed
        .iter()
        .rposition(|&b| b != b'\n')
        .map_or(&[][..], |idx| &nul_trimmed[..=idx]);
    encode_comm(nl_trimmed)
}

/// Encodes a guest `argv` slice into `/proc/<pid>/cmdline` format (NUL-separated,
/// NUL-terminated bytes).
pub fn encode_cmdline(argv: &[OsString]) -> Vec<u8> {
    let cap: usize = argv.iter().map(|s| s.as_bytes().len() + 1).sum();
    let mut out = Vec::with_capacity(cap);
    for arg in argv {
        out.extend_from_slice(arg.as_bytes());
        out.push(0);
    }
    out
}

/// Parses bytes written to `/proc/<pid>/loginuid`: stops at the first NUL byte,
/// trims ASCII whitespace, accepts `"-1"` as `u32::MAX`, or decimal `u32`.
pub fn parse_proc_loginuid_write(raw: &[u8]) -> Option<u32> {
    let nul_trimmed = match raw.iter().position(|&b| b == 0) {
        Some(pos) => &raw[..pos],
        None => raw,
    };
    let s = std::str::from_utf8(nul_trimmed).ok()?.trim();
    if s == "-1" {
        return Some(u32::MAX);
    }
    s.parse::<u32>().ok()
}

/// Open writable backing file for `/proc/{self,thread-self,<pid>}[/task/<tid>]/loginuid`.
#[derive(Debug)]
struct PendingLoginUidWrite {
    target_host_tgid: i32,
    fds: Vec<(i32, u64)>,
    file: File,
    initial_bytes: Vec<u8>,
}

/// Open writable backing file for `/proc/{self,thread-self,<pid>}[/task/<tid>]/comm`.
#[derive(Debug)]
struct PendingCommWrite {
    target_host_tid: i32,
    fds: Vec<(i32, u64)>,
    file: File,
    initial_bytes: Vec<u8>,
}

/// Destination descriptor for a writable `cgroup.{procs,threads}` staging file.
#[derive(Debug)]
pub struct CgroupWriteTarget {
    /// Host root of the `Cgroup2Filesystem` mount.
    pub host_root: PathBuf,
    /// Canonical relative cgroup path (always leading `/`, e.g. `/` or `/init.scope`).
    pub rel_path: PathBuf,
    /// Caller's `host_tgid` (used when guest writes `"0"`).
    pub caller_host_tgid: i32,
}

/// Open writable backing file for `<cgroup2>/<path>/cgroup.{procs,threads}`.
#[derive(Debug)]
struct PendingCgroupWrite {
    /// Host root of the `Cgroup2Filesystem` mount.
    host_cgroup_root: PathBuf,
    /// Canonical relative cgroup path (always leading `/`, e.g. `/` or `/init.scope`).
    cgroup_rel_path: PathBuf,
    /// Caller's `host_tgid` (used when guest writes `"0"`).
    caller_host_tgid: i32,
    /// `(owner_tgid, fd)` pairs referencing this open file description.
    fds: Vec<(i32, u64)>,
    /// Unlinked staging backing file.
    file: File,
    /// Previously flushed bytes (avoids redundant re-renders).
    initial_bytes: Vec<u8>,
}

/// Lifecycle state of a tracked guest thread/process entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadState {
    /// Currently running (or stopped in ptrace/group-stop) and addressable.
    Alive,
    /// Exited (`PTRACE_EVENT_EXIT`) and awaiting reap via `wait4`/`waitid`.
    Zombie,
    /// Already reaped by its parent via `wait4`/`waitid` (without `WNOWAIT`).
    /// Kept for host→guest translation until replaced or pruned.
    Reaped,
}

/// Complete virtual PID namespace record for a single host TID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PidEntry {
    /// Real host thread ID (`tid`, as seen by ptrace).
    pub host_tid: i32,
    /// Real host thread-group ID (`tgid` / host PID).
    pub host_tgid: i32,
    /// Virtual guest thread ID (monotonic, never reused).
    pub guest_tid: i32,
    /// Virtual guest thread-group ID (shared across `CLONE_THREAD` siblings).
    pub guest_tgid: i32,
    /// Virtual guest parent process ID (`0` for PID 1).
    pub guest_ppid: i32,
    /// Virtual guest process group ID.
    pub guest_pgid: i32,
    /// Virtual guest session ID.
    pub guest_sid: i32,
    /// Virtual effective UID synchronized with `VirtualIdentity` (used by
    /// `SO_PEERCRED` in `--init` mode).
    pub virtual_euid: u32,
    /// Virtual effective GID synchronized with `VirtualIdentity` (used by
    /// `SO_PEERCRED` in `--init` mode).
    pub virtual_egid: u32,
    /// Full virtual credential snapshot (UIDs, GIDs, capabilities) synchronized
    /// with `VirtualIdentity` for `/proc/<pid>/status` and `PIDFD_GET_INFO`.
    pub creds: PidCreds,
    /// Virtual audit login UID reported by `/proc/<pid>/loginuid` (`u32::MAX` when unset).
    pub loginuid: u32,
    /// Virtual mount namespace ID reported by `/proc/<pid>/ns/mnt`.
    pub mnt_ns_id: u64,
    /// Virtual UTS namespace ID reported by `/proc/<pid>/ns/uts`.
    pub uts_ns_id: u64,
    /// Virtual `task->comm` name (truncated to 15 bytes, NUL-terminated; all
    /// zeros means fall back to host `/proc/<host_tid>/comm`).
    pub comm: [u8; TASK_COMM_LEN],
    /// Whether this process has called `execve` since its last `fork`/`clone`
    /// (used to reject post-`execve` child `setpgid` with `EACCES`).
    pub has_execed: bool,
    /// Current lifecycle state of this thread.
    pub state: ThreadState,
}

impl PidEntry {
    /// Returns the virtual `comm` bytes up to the first NUL terminator.
    pub fn comm_bytes(&self) -> &[u8] {
        let len = self
            .comm
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(TASK_COMM_LEN - 1);
        &self.comm[..len]
    }

    /// Returns `true` when an explicit virtual `comm` has been recorded.
    pub fn has_comm(&self) -> bool {
        !self.comm_bytes().is_empty()
    }

    /// Returns the virtual `comm` decoded lossily as UTF-8.
    pub fn comm_lossy(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(self.comm_bytes())
    }
}

/// Bidirectional host↔guest PID/TID map for an `--init` mode guest tree.
#[derive(Debug)]
pub struct PidMap {
    /// Next monotonic guest TID/PID to allocate (starts at `2`; never reused).
    next_guest_pid: i32,
    /// Map from real `host_tid` to its virtual [`PidEntry`].
    by_host: HashMap<i32, PidEntry>,
    /// Reverse index from virtual `guest_tid` to real `host_tid`.
    by_guest: HashMap<i32, i32>,
    /// Virtual `/proc/<pid>/cmdline` bytes keyed by `host_tgid`.
    cmdlines: HashMap<i32, Vec<u8>>,
    /// Virtual cgroup2 relative path (leading `/`, default `"/"`) keyed by `host_tgid`.
    cgroup_paths: HashMap<i32, PathBuf>,
    /// Shared virtual resource limits per process keyed by `host_tgid` (used
    /// to synthesize `/proc/<pid>/limits`).
    rlimits: HashMap<i32, Shared<VirtualResourceLimits>>,
    /// Active writable `/proc/*/comm` backing files awaiting eager flush.
    pending_comm_writes: Vec<PendingCommWrite>,
    /// Active writable `/proc/*/loginuid` backing files awaiting eager flush.
    pending_loginuid_writes: Vec<PendingLoginUidWrite>,
    /// Active writable `cgroup.{procs,threads}` backing files awaiting eager flush.
    pending_cgroup_writes: Vec<PendingCgroupWrite>,
    /// Virtual foreground process group ID per controlling TTY device `(st_dev, st_rdev)`.
    tty_fg_pgids: HashMap<(u64, u64), i32>,
    /// FIFO queue of original guest sender TGIDs for tracer-dispatched
    /// `kill(0 | -1 | -pgid, sig)` fan-outs, keyed by `(target_host_tgid, signo)`.
    /// Consumed when the target receives the signal from the tracer PID so
    /// `si_pid` reflects the real guest sender rather than `0`.
    pending_fanout_senders: HashMap<(i32, i32), VecDeque<i32>>,
}

impl PidMap {
    /// Creates a new `PidMap` rooted at `root_host_pid` mapped to guest PID `1`,
    /// seeded with the current host effective UID/GID.
    pub fn new(root_host_pid: i32) -> Self {
        // SAFETY: `geteuid`/`getegid` are infallible queries with no side effects.
        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        Self::new_with_creds(root_host_pid, euid, egid)
    }

    /// Creates a new `PidMap` rooted at `root_host_pid` mapped to guest PID `1`,
    /// seeded with explicit virtual effective `(euid, egid)`.
    pub fn new_with_creds(root_host_pid: i32, euid: u32, egid: u32) -> Self {
        let root = PidEntry {
            host_tid: root_host_pid,
            host_tgid: root_host_pid,
            guest_tid: 1,
            guest_tgid: 1,
            guest_ppid: 0,
            guest_pgid: 1,
            guest_sid: 1,
            virtual_euid: euid,
            virtual_egid: egid,
            creds: PidCreds::from_euid_egid(euid, egid),
            loginuid: u32::MAX,
            mnt_ns_id: 0,
            uts_ns_id: 0,
            comm: [0u8; TASK_COMM_LEN],
            has_execed: false,
            state: ThreadState::Alive,
        };
        let mut by_host = HashMap::new();
        let mut by_guest = HashMap::new();
        by_host.insert(root_host_pid, root);
        by_guest.insert(1, root_host_pid);
        Self {
            next_guest_pid: 2,
            by_host,
            by_guest,
            cmdlines: HashMap::new(),
            cgroup_paths: HashMap::new(),
            rlimits: HashMap::new(),
            pending_comm_writes: Vec::new(),
            pending_loginuid_writes: Vec::new(),
            pending_cgroup_writes: Vec::new(),
            tty_fg_pgids: HashMap::new(),
            pending_fanout_senders: HashMap::new(),
        }
    }

    /// Seeds guest PID `1`'s virtual `comm` and `cmdline` at bootstrap (left
    /// `None` for in-guest closures so they keep real host metadata).
    pub fn set_root_image(&mut self, comm: Option<&[u8]>, cmdline: Option<Vec<u8>>) {
        let Some(&root_host_pid) = self.by_guest.get(&1) else {
            return;
        };
        if let Some(c) = comm
            && let Some(entry) = self.by_host.get_mut(&root_host_pid)
        {
            entry.comm = encode_comm(c);
        }
        if let Some(cl) = cmdline {
            self.cmdlines.insert(root_host_pid, cl);
        }
    }

    /// Associates a process's shared [`VirtualResourceLimits`] with `host_tgid`
    /// so `/proc/<pid>/limits` reflects live virtual `setrlimit`/`prlimit64` calls.
    pub fn set_rlimits(&mut self, host_tgid: i32, rlimits: Shared<VirtualResourceLimits>) {
        self.rlimits.insert(host_tgid, rlimits);
    }

    /// Returns the shared [`VirtualResourceLimits`] associated with `host_tgid`, if any.
    pub fn rlimits_of_host_tgid(&self, host_tgid: i32) -> Option<Shared<VirtualResourceLimits>> {
        self.rlimits.get(&host_tgid).cloned()
    }

    /// Returns the number of tracked threads currently in [`ThreadState::Alive`].
    pub fn alive_thread_count(&self) -> usize {
        self.by_host
            .values()
            .filter(|e| e.state == ThreadState::Alive)
            .count()
    }

    /// Returns the entry for a real `host_tid`, if tracked.
    pub fn get_by_host(&self, host_tid: i32) -> Option<PidEntry> {
        self.by_host.get(&host_tid).copied()
    }

    /// Returns the entry for a virtual `guest_tid`, if tracked.
    pub fn get_by_guest(&self, guest_tid: i32) -> Option<PidEntry> {
        let &host_tid = self.by_guest.get(&guest_tid)?;
        self.by_host.get(&host_tid).copied()
    }

    /// Resolves a virtual `guest_tid` to its real `host_tid` iff the entry is
    /// still [`ThreadState::Alive`].
    pub fn guest_to_host_alive(&self, guest_tid: i32) -> Option<i32> {
        let entry = self.get_by_guest(guest_tid)?;
        (entry.state == ThreadState::Alive).then_some(entry.host_tid)
    }

    /// Resolves a real `host_tid` to its virtual `guest_tid` (alive or zombie).
    pub fn host_to_guest(&self, host_tid: i32) -> Option<i32> {
        self.by_host.get(&host_tid).map(|e| e.guest_tid)
    }

    /// Returns the virtual `guest_tgid` for `host_tid`.
    pub fn guest_tgid_of_host(&self, host_tid: i32) -> Option<i32> {
        self.by_host.get(&host_tid).map(|e| e.guest_tgid)
    }

    /// Returns the virtual `guest_ppid` for `host_tid`.
    pub fn guest_ppid_of_host(&self, host_tid: i32) -> Option<i32> {
        self.by_host.get(&host_tid).map(|e| e.guest_ppid)
    }

    /// Returns the virtual `guest_tid` for `host_tid`.
    pub fn guest_tid_of_host(&self, host_tid: i32) -> Option<i32> {
        self.by_host.get(&host_tid).map(|e| e.guest_tid)
    }

    /// Returns the virtual `guest_tgid` for `host_tid` (alive or zombie).
    pub fn host_to_guest_tgid(&self, host_tid: i32) -> Option<i32> {
        self.by_host.get(&host_tid).map(|e| e.guest_tgid)
    }

    /// Resolves a virtual `guest_pid` (process TGID or any thread TID within
    /// it) to its real `host_tgid` iff at least one thread in that `guest_tgid`
    /// is still [`ThreadState::Alive`].
    pub fn alive_host_tgid_for_guest(&self, guest_pid: i32) -> Option<i32> {
        let entry = self.get_by_guest(guest_pid)?;
        if entry.state == ThreadState::Alive {
            return Some(entry.host_tgid);
        }
        self.by_host
            .values()
            .any(|e| e.guest_tgid == entry.guest_tgid && e.state == ThreadState::Alive)
            .then_some(entry.host_tgid)
    }

    /// Returns deduplicated, sorted `host_tgid`s of all alive processes whose
    /// virtual process group equals `guest_pgid`.
    pub fn alive_host_tgids_in_pgid(&self, guest_pgid: i32) -> Vec<i32> {
        self.by_host
            .values()
            .filter(|e| e.state == ThreadState::Alive && e.guest_pgid == guest_pgid)
            .map(|e| e.host_tgid)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Returns all alive `host_tid`s belonging to `guest_tgid`.
    pub fn alive_host_tids_for_guest_tgid(&self, guest_tgid: i32) -> Vec<i32> {
        self.by_host
            .values()
            .filter(|e| e.state == ThreadState::Alive && e.guest_tgid == guest_tgid)
            .map(|e| e.host_tid)
            .collect()
    }

    /// Returns deduplicated, sorted `host_tgid`s of all alive processes for a
    /// `kill(-1, sig)` broadcast: excludes guest PID `1` and the caller's own
    /// `guest_tgid` (mirroring Linux PID namespace rules).
    pub fn alive_host_tgids_for_broadcast(&self, caller_guest_tgid: i32) -> Vec<i32> {
        self.by_host
            .values()
            .filter(|e| {
                e.state == ThreadState::Alive
                    && e.guest_tgid != 1
                    && e.guest_tgid != caller_guest_tgid
            })
            .map(|e| e.host_tgid)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Records the original guest sender TGID for a tracer-dispatched fan-out
    /// signal targeting `(target_host_tgid, sig)`.
    pub fn push_fanout_sender(&mut self, target_host_tgid: i32, sig: i32, sender_guest_tgid: i32) {
        self.pending_fanout_senders
            .entry((target_host_tgid, sig))
            .or_default()
            .push_back(sender_guest_tgid);
    }

    /// Consumes the oldest queued guest sender TGID for `(target_host_tgid, sig)`.
    pub fn pop_fanout_sender(&mut self, target_host_tgid: i32, sig: i32) -> Option<i32> {
        let key = (target_host_tgid, sig);
        let q = self.pending_fanout_senders.get_mut(&key)?;
        let sender = q.pop_front();
        if q.is_empty() {
            self.pending_fanout_senders.remove(&key);
        }
        sender
    }

    /// Reverts the most recently queued guest sender TGID for
    /// `(target_host_tgid, sig)` (used if `libc::kill` fails immediately).
    pub fn revert_fanout_sender(&mut self, target_host_tgid: i32, sig: i32) {
        let key = (target_host_tgid, sig);
        if let Some(q) = self.pending_fanout_senders.get_mut(&key) {
            q.pop_back();
            if q.is_empty() {
                self.pending_fanout_senders.remove(&key);
            }
        }
    }

    /// Registers a newly forked process or cloned thread with a fresh
    /// monotonic guest TID. Any stale entry reusing `child_host_tid` is evicted
    /// first to eliminate ABA aliasing.
    pub fn register_clone(
        &mut self,
        parent_host_tid: i32,
        child_host_tid: i32,
        is_thread: bool,
    ) -> PidEntry {
        // Evict any stale mapping if the kernel recycled `child_host_tid`.
        if let Some(stale) = self.by_host.remove(&child_host_tid) {
            self.by_guest.remove(&stale.guest_tid);
            if stale.host_tid == stale.host_tgid {
                self.cmdlines.remove(&child_host_tid);
                self.cgroup_paths.remove(&child_host_tid);
            }
        }

        let parent = self
            .by_host
            .get(&parent_host_tid)
            .copied()
            .expect("parent host TID must be registered in PidMap before clone/fork");

        let guest_tid = self.next_guest_pid;
        self.next_guest_pid = self
            .next_guest_pid
            .checked_add(1)
            .expect("guest PID counter overflowed i32::MAX");

        let entry = if is_thread {
            PidEntry {
                host_tid: child_host_tid,
                host_tgid: parent.host_tgid,
                guest_tid,
                guest_tgid: parent.guest_tgid,
                guest_ppid: parent.guest_ppid,
                guest_pgid: parent.guest_pgid,
                guest_sid: parent.guest_sid,
                virtual_euid: parent.virtual_euid,
                virtual_egid: parent.virtual_egid,
                creds: parent.creds,
                loginuid: parent.loginuid,
                mnt_ns_id: parent.mnt_ns_id,
                uts_ns_id: parent.uts_ns_id,
                comm: parent.comm,
                has_execed: parent.has_execed,
                state: ThreadState::Alive,
            }
        } else {
            if let Some(cl) = self.cmdlines.get(&parent.host_tgid).cloned() {
                self.cmdlines.insert(child_host_tid, cl);
            }
            if let Some(cg) = self.cgroup_paths.get(&parent.host_tgid).cloned() {
                self.cgroup_paths.insert(child_host_tid, cg);
            }
            PidEntry {
                host_tid: child_host_tid,
                host_tgid: child_host_tid,
                guest_tid,
                guest_tgid: guest_tid,
                guest_ppid: parent.guest_tgid,
                guest_pgid: parent.guest_pgid,
                guest_sid: parent.guest_sid,
                virtual_euid: parent.virtual_euid,
                virtual_egid: parent.virtual_egid,
                creds: parent.creds,
                loginuid: parent.loginuid,
                mnt_ns_id: parent.mnt_ns_id,
                uts_ns_id: parent.uts_ns_id,
                comm: parent.comm,
                has_execed: false,
                state: ThreadState::Alive,
            }
        };

        self.by_host.insert(child_host_tid, entry);
        self.by_guest.insert(guest_tid, child_host_tid);
        entry
    }

    /// Sets both virtual mount and UTS namespace IDs for `host_tid`.
    pub fn set_ns_ids(&mut self, host_tid: i32, mnt_ns_id: u64, uts_ns_id: u64) {
        if let Some(entry) = self.by_host.get_mut(&host_tid) {
            entry.mnt_ns_id = mnt_ns_id;
            entry.uts_ns_id = uts_ns_id;
        }
    }

    /// Updates the virtual mount namespace ID for `host_tid`.
    pub fn set_mnt_ns_id(&mut self, host_tid: i32, mnt_ns_id: u64) {
        if let Some(entry) = self.by_host.get_mut(&host_tid) {
            entry.mnt_ns_id = mnt_ns_id;
        }
    }

    /// Updates the virtual UTS namespace ID for `host_tid`.
    pub fn set_uts_ns_id(&mut self, host_tid: i32, uts_ns_id: u64) {
        if let Some(entry) = self.by_host.get_mut(&host_tid) {
            entry.uts_ns_id = uts_ns_id;
        }
    }

    /// Resolves a direct child `target_guest_pid` of `caller_host_tid` to its
    /// real `host_tid` (accepting both [`ThreadState::Alive`] and unreaped
    /// [`ThreadState::Zombie`] children, rejecting [`ThreadState::Reaped`]).
    pub fn wait_child_host_tid(&self, caller_host_tid: i32, target_guest_pid: i32) -> Option<i32> {
        let caller = self.get_by_host(caller_host_tid)?;
        let target = self.get_by_guest(target_guest_pid)?;
        (target.state != ThreadState::Reaped
            && target.guest_ppid == caller.guest_tgid
            && target.guest_tgid != caller.guest_tgid)
            .then_some(target.host_tid)
    }

    /// Returns `(matching_host_tids, all_children_match)` for unreaped direct
    /// process children of `caller_host_tid` whose virtual process group equals
    /// `target_guest_pgid`.
    ///
    /// `matching_host_tids` is deduplicated and sorted ascending.
    /// `all_children_match` is `true` iff `caller` has at least one unreaped
    /// direct process child and every unreaped direct process child belongs to
    /// `target_guest_pgid`.
    pub fn wait_children_in_pgid(
        &self,
        caller_host_tid: i32,
        target_guest_pgid: i32,
    ) -> (Vec<i32>, bool) {
        let Some(caller) = self.get_by_host(caller_host_tid) else {
            return (Vec::new(), false);
        };
        let mut total_children = 0usize;
        let mut matching = BTreeSet::new();
        for e in self.by_host.values() {
            if e.state != ThreadState::Reaped
                && e.guest_ppid == caller.guest_tgid
                && e.guest_tgid != caller.guest_tgid
                && e.host_tid == e.host_tgid
            {
                total_children += 1;
                if e.guest_pgid == target_guest_pgid {
                    matching.insert(e.host_tid);
                }
            }
        }
        let all_match = total_children > 0 && matching.len() == total_children;
        (matching.into_iter().collect(), all_match)
    }

    /// Returns the smallest `host_tid` of a direct process child of
    /// `caller_host_tid` in `target_guest_pgid` that is currently in
    /// [`ThreadState::Zombie`] (ready to reap immediately).
    pub fn ready_zombie_in_pgid(
        &self,
        caller_host_tid: i32,
        target_guest_pgid: i32,
    ) -> Option<i32> {
        let caller = self.get_by_host(caller_host_tid)?;
        self.by_host
            .values()
            .filter(|e| {
                e.state == ThreadState::Zombie
                    && e.guest_ppid == caller.guest_tgid
                    && e.guest_tgid != caller.guest_tgid
                    && e.host_tid == e.host_tgid
                    && e.guest_pgid == target_guest_pgid
            })
            .map(|e| e.host_tid)
            .min()
    }

    /// Marks `host_tid` as [`ThreadState::Reaped`] after a parent reaps it via
    /// `wait4`/`waitid` (without `WNOWAIT`).
    pub fn mark_reaped(&mut self, host_tid: i32) {
        if let Some(entry) = self.by_host.get_mut(&host_tid) {
            entry.state = ThreadState::Reaped;
        }
    }

    /// Returns the recorded virtual foreground process group ID for the TTY
    /// device `(st_dev, st_rdev)`, if one has been set via `TIOCSPGRP`.
    pub fn tty_fg_pgid(&self, key: (u64, u64)) -> Option<i32> {
        self.tty_fg_pgids.get(&key).copied()
    }

    /// Records the virtual foreground process group ID for TTY device
    /// `(st_dev, st_rdev)`.
    pub fn set_tty_fg_pgid(&mut self, key: (u64, u64), guest_pgid: i32) {
        self.tty_fg_pgids.insert(key, guest_pgid);
    }

    fn pgid_exists_in_session(&self, guest_pgid: i32, guest_sid: i32) -> bool {
        self.by_host.values().any(|e| {
            e.state != ThreadState::Reaped && e.guest_pgid == guest_pgid && e.guest_sid == guest_sid
        })
    }

    /// Resolves `getpgid(pid)` for `caller_host_tid`.
    pub fn getpgid(&self, caller_host_tid: i32, pid: i32) -> Result<i32, Errno> {
        if pid == 0 {
            return self
                .get_by_host(caller_host_tid)
                .map(|e| e.guest_pgid)
                .ok_or(Errno::ESRCH);
        }
        if pid < 0 {
            return Err(Errno::ESRCH);
        }
        self.get_by_guest(pid)
            .filter(|e| e.state != ThreadState::Reaped)
            .map(|e| e.guest_pgid)
            .ok_or(Errno::ESRCH)
    }

    /// Resolves `getsid(pid)` for `caller_host_tid`.
    pub fn getsid(&self, caller_host_tid: i32, pid: i32) -> Result<i32, Errno> {
        if pid == 0 {
            return self
                .get_by_host(caller_host_tid)
                .map(|e| e.guest_sid)
                .ok_or(Errno::ESRCH);
        }
        if pid < 0 {
            return Err(Errno::ESRCH);
        }
        self.get_by_guest(pid)
            .filter(|e| e.state != ThreadState::Reaped)
            .map(|e| e.guest_sid)
            .ok_or(Errno::ESRCH)
    }

    /// Validates and applies `setpgid(pid, pgid)` for `caller_host_tid`
    /// following POSIX/Linux process-group rules.
    pub fn setpgid(&mut self, caller_host_tid: i32, pid: i32, pgid: i32) -> Result<(), Errno> {
        if pid < 0 || pgid < 0 {
            return Err(Errno::EINVAL);
        }
        let caller = self.get_by_host(caller_host_tid).ok_or(Errno::ESRCH)?;
        let target_pid = if pid == 0 { caller.guest_tgid } else { pid };
        let target = self
            .get_by_guest(target_pid)
            .filter(|e| e.state != ThreadState::Reaped && e.guest_tid == e.guest_tgid)
            .ok_or(Errno::ESRCH)?;

        let is_self = target.guest_tgid == caller.guest_tgid;
        let is_child = target.guest_ppid == caller.guest_tgid && !is_self;
        if !is_self && !is_child {
            return Err(Errno::ESRCH);
        }
        if is_child && target.has_execed {
            return Err(Errno::EACCES);
        }
        if target.guest_sid != caller.guest_sid {
            return Err(Errno::EPERM);
        }
        if target.guest_tgid == target.guest_sid {
            return Err(Errno::EPERM);
        }

        let new_pgid = if pgid == 0 { target.guest_tgid } else { pgid };
        if new_pgid != target.guest_tgid && !self.pgid_exists_in_session(new_pgid, caller.guest_sid)
        {
            return Err(Errno::EPERM);
        }

        let target_tgid = target.guest_tgid;
        for entry in self.by_host.values_mut() {
            if entry.guest_tgid == target_tgid {
                entry.guest_pgid = new_pgid;
            }
        }
        Ok(())
    }

    /// Validates whether `caller_host_tid` may call `setsid()`.
    ///
    /// Fails with `EPERM` if the caller is already a process group leader or
    /// any non-reaped process already uses the caller's TGID as its PGID.
    pub fn can_setsid(&self, caller_host_tid: i32) -> Result<i32, Errno> {
        let caller = self.get_by_host(caller_host_tid).ok_or(Errno::ESRCH)?;
        let conflict = self
            .by_host
            .values()
            .any(|e| e.state != ThreadState::Reaped && e.guest_pgid == caller.guest_tgid);
        if conflict {
            return Err(Errno::EPERM);
        }
        Ok(caller.guest_tgid)
    }

    /// Applies `setsid()` to all threads of `caller_host_tid`, setting
    /// `guest_pgid = guest_sid = caller.guest_tgid`.
    pub fn apply_setsid(&mut self, caller_host_tid: i32) -> Option<i32> {
        let caller_tgid = self.get_by_host(caller_host_tid)?.guest_tgid;
        for entry in self.by_host.values_mut() {
            if entry.guest_tgid == caller_tgid {
                entry.guest_pgid = caller_tgid;
                entry.guest_sid = caller_tgid;
            }
        }
        Some(caller_tgid)
    }

    /// Validates `ioctl(fd, TIOCSPGRP, &guest_pgid)` for `caller_host_tid`.
    pub fn validate_tiocspgrp(&self, caller_host_tid: i32, guest_pgid: i32) -> Result<(), Errno> {
        if guest_pgid < 0 {
            return Err(Errno::EINVAL);
        }
        let caller = self.get_by_host(caller_host_tid).ok_or(Errno::ESRCH)?;
        let exists = self
            .by_host
            .values()
            .any(|e| e.state != ThreadState::Reaped && e.guest_pgid == guest_pgid);
        if !exists {
            return Err(Errno::ESRCH);
        }
        if !self.pgid_exists_in_session(guest_pgid, caller.guest_sid) {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    /// Updates cached virtual effective `(euid, egid)` for every thread in
    /// `host_tgid` so `SO_PEERCRED` reflects `setuid`/`setgid` mutations.
    pub fn update_creds(&mut self, host_tgid: i32, euid: u32, egid: u32) {
        self.update_creds_full(host_tgid, PidCreds::from_euid_egid(euid, egid));
    }

    /// Updates cached full virtual credentials (`creds`, `virtual_euid`,
    /// `virtual_egid`) for every thread in `host_tgid`.
    pub fn update_creds_full(&mut self, host_tgid: i32, creds: PidCreds) {
        for entry in self.by_host.values_mut() {
            if entry.host_tgid == host_tgid {
                entry.virtual_euid = creds.euid;
                entry.virtual_egid = creds.egid;
                entry.creds = creds;
            }
        }
    }

    /// Synchronizes cached `PidMap` credentials from `id` for `host_tgid`.
    pub fn update_identity(&mut self, host_tgid: i32, id: &VirtualIdentity) {
        self.update_creds_full(host_tgid, PidCreds::from_identity(id));
    }

    /// Returns `(guest_tgid, virtual_euid, virtual_egid)` for `host_tgid` (used
    /// to rewrite `getsockopt(SOL_SOCKET, SO_PEERCRED)` in `--init` mode).
    pub fn peer_cred_for_host_tgid(&self, host_tgid: i32) -> Option<(i32, u32, u32)> {
        let entry = self
            .by_host
            .get(&host_tgid)
            .or_else(|| self.by_host.values().find(|e| e.host_tgid == host_tgid))?;
        Some((entry.guest_tgid, entry.virtual_euid, entry.virtual_egid))
    }

    /// Resolves a `pidfd_open(guest_pid, flags)` target to its real host ID.
    ///
    /// - `guest_pid <= 0` → `Err(Errno::EINVAL)`
    /// - missing or [`ThreadState::Reaped`] → `Err(Errno::ESRCH)`
    /// - `thread == true` (`PIDFD_THREAD` / `O_EXCL`) → `Ok(entry.host_tid)`
    /// - non-leader TID with `thread == false` → `Err(Errno::EINVAL)`
    /// - thread-group leader → `Ok(entry.host_tgid)`
    pub fn pidfd_target_host_tid(&self, guest_pid: i32, thread: bool) -> Result<i32, Errno> {
        if guest_pid <= 0 {
            return Err(Errno::EINVAL);
        }
        let entry = self
            .get_by_guest(guest_pid)
            .filter(|e| e.state != ThreadState::Reaped)
            .ok_or(Errno::ESRCH)?;
        if thread {
            return Ok(entry.host_tid);
        }
        if entry.guest_tid != entry.guest_tgid {
            return Err(Errno::EINVAL);
        }
        Ok(entry.host_tgid)
    }

    /// Returns a representative alive `host_tgid` for `guest_pgid` (preferring
    /// the process group leader if alive, else the smallest alive `host_tgid`).
    pub fn pgid_representative_host_tgid(&self, guest_pgid: i32) -> Option<i32> {
        self.by_host
            .values()
            .find(|e| {
                e.state == ThreadState::Alive
                    && e.guest_tgid == guest_pgid
                    && e.guest_pgid == guest_pgid
            })
            .map(|e| e.host_tgid)
            .or_else(|| self.alive_host_tgids_in_pgid(guest_pgid).into_iter().next())
    }

    /// Returns the virtual `guest_pgid` for any tracked entry whose
    /// `host_tgid == host_pgid` (used to translate `tpgid` in `/proc/<pid>/stat`
    /// without leaking host PGIDs).
    pub fn guest_pgid_for_host_pgid(&self, host_pgid: i32) -> Option<i32> {
        self.by_host
            .values()
            .find(|e| e.host_tgid == host_pgid)
            .map(|e| e.guest_pgid)
    }

    /// Returns the real host PGID of any non-reaped member belonging to
    /// `guest_pgid` (used to forward `setpgid`/`TIOCSPGRP` inside detached
    /// guest sessions).
    pub fn host_pgid_for_guest_pgid(&self, guest_pgid: i32) -> Option<i32> {
        for entry in self.by_host.values() {
            if entry.state != ThreadState::Reaped && entry.guest_pgid == guest_pgid {
                // SAFETY: `getpgid` is a side-effect-free query.
                let pgid = unsafe { libc::getpgid(entry.host_tgid) };
                if pgid > 0 {
                    return Some(pgid);
                }
            }
        }
        None
    }

    /// Returns deduplicated, sorted `guest_tgid`s of all processes visible in
    /// `/proc`: alive processes plus unreaped zombie leaders (matching Linux).
    pub fn live_guest_tgids(&self) -> Vec<i32> {
        self.by_host
            .values()
            .filter(|e| {
                e.state == ThreadState::Alive
                    || (e.host_tid == e.host_tgid && e.state == ThreadState::Zombie)
            })
            .map(|e| e.guest_tgid)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Returns sorted `guest_tid`s of all [`ThreadState::Alive`] threads in
    /// `guest_tgid` (for `/proc/<guest_pid>/task` readdir filtering).
    pub fn live_guest_tids_in_tgid(&self, guest_tgid: i32) -> Vec<i32> {
        self.by_host
            .values()
            .filter(|e| e.state == ThreadState::Alive && e.guest_tgid == guest_tgid)
            .map(|e| e.guest_tid)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Returns the most recently allocated monotonic guest PID (at least `1`),
    /// used to synthesize field 5 of `/proc/loadavg`.
    pub fn last_allocated_guest_pid(&self) -> i32 {
        (self.next_guest_pid - 1).max(1)
    }

    /// Resolves a `/proc/<guest_pid>` entry iff the entry itself is
    /// [`ThreadState::Alive`], or it is a thread-group leader that is an
    /// unreaped [`ThreadState::Zombie`] (matching Linux `/proc/<pid>`
    /// visibility until `wait()` reaps it) or still has an alive sibling.
    pub fn lookup_proc_entry(&self, guest_pid: i32) -> Option<PidEntry> {
        let entry = self.get_by_guest(guest_pid)?;
        if entry.state == ThreadState::Alive {
            return Some(entry);
        }
        (entry.host_tid == entry.host_tgid
            && (entry.state == ThreadState::Zombie
                || self
                    .by_host
                    .values()
                    .any(|e| e.guest_tgid == entry.guest_tgid && e.state == ThreadState::Alive)))
        .then_some(entry)
    }

    /// Resolves a `/proc/<guest_pid>/task/<guest_tid>` entry iff the parent
    /// process is visible via [`Self::lookup_proc_entry`] and `guest_tid` is an
    /// alive thread belonging to that same `guest_tgid`.
    pub fn lookup_proc_task_entry(&self, guest_pid: i32, guest_tid: i32) -> Option<PidEntry> {
        let proc_entry = self.lookup_proc_entry(guest_pid)?;
        let task = self.get_by_guest(guest_tid)?;
        (task.state == ThreadState::Alive && task.guest_tgid == proc_entry.guest_tgid)
            .then_some(task)
    }

    /// Updates the map on `PTRACE_EVENT_EXEC`: drops all non-leader sibling
    /// threads of `host_tgid`, ensures the TGID leader entry is marked
    /// [`ThreadState::Alive`] (covering non-leader `execve` via `de_thread()`
    /// even if the original leader had already called `pthread_exit`), and
    /// records the new virtual `comm` / `cmdline` when supplied.
    pub fn on_exec(&mut self, host_tgid: i32, comm: Option<&[u8]>, cmdline: Option<Vec<u8>>) {
        let stale_tids: Vec<(i32, i32)> = self
            .by_host
            .values()
            .filter(|e| e.host_tgid == host_tgid && e.host_tid != host_tgid)
            .map(|e| (e.host_tid, e.guest_tid))
            .collect();
        for (htid, gtid) in stale_tids {
            self.by_host.remove(&htid);
            self.by_guest.remove(&gtid);
        }
        if let Some(leader) = self.by_host.get_mut(&host_tgid) {
            leader.state = ThreadState::Alive;
            leader.has_execed = true;
            if let Some(c) = comm {
                leader.comm = encode_comm(c);
            }
        }
        if let Some(cl) = cmdline {
            self.cmdlines.insert(host_tgid, cl);
        }
    }

    /// Sets `host_tid`'s virtual `comm` (flushing pending `/proc/*/comm`
    /// writes first so ordering matches kernel semantics).
    pub fn set_comm(&mut self, host_tid: i32, raw: &[u8]) {
        self.flush_pending_comm_writes();
        if let Some(entry) = self.by_host.get_mut(&host_tid) {
            entry.comm = encode_comm(raw);
        }
    }

    /// Returns `host_tid`'s virtual `comm` buffer (flushing pending
    /// `/proc/*/comm` writes first), or `None` if unset/untracked.
    pub fn comm_of_host(&mut self, host_tid: i32) -> Option<[u8; TASK_COMM_LEN]> {
        self.flush_pending_comm_writes();
        self.by_host
            .get(&host_tid)
            .filter(|e| e.has_comm())
            .map(|e| e.comm)
    }

    /// Returns the virtual `/proc/<pid>/cmdline` bytes recorded for `host_tgid`.
    pub fn cmdline_of_host_tgid(&self, host_tgid: i32) -> Option<&[u8]> {
        self.cmdlines.get(&host_tgid).map(Vec::as_slice)
    }

    /// Registers a writable `/proc/*/comm` backing file for eager flushing.
    pub fn register_pending_comm_write(
        &mut self,
        target_host_tid: i32,
        owner_tgid: i32,
        fd: u64,
        file: File,
        initial_bytes: Vec<u8>,
    ) {
        self.pending_comm_writes.push(PendingCommWrite {
            target_host_tid,
            fds: vec![(owner_tgid, fd)],
            file,
            initial_bytes,
        });
    }

    /// Flushes any modified writable `/proc/*/comm` backing files into their
    /// target [`PidEntry::comm`].
    pub fn flush_pending_comm_writes(&mut self) {
        for pending in &mut self.pending_comm_writes {
            let mut buf = Vec::new();
            if pending.file.seek(SeekFrom::Start(0)).is_ok()
                && pending.file.read_to_end(&mut buf).is_ok()
                && buf != pending.initial_bytes
            {
                let comm = parse_proc_comm_write(&buf);
                if let Some(target) = self.by_host.get_mut(&pending.target_host_tid) {
                    target.comm = comm;
                }
                pending.initial_bytes = buf;
            }
        }
    }

    /// Tracks `new_fd` as sharing any pending `/proc/*/comm` open held by `old_fd`.
    pub fn dup_pending_comm_fd(&mut self, owner_tgid: i32, old_fd: u64, new_fd: u64) {
        for pending in &mut self.pending_comm_writes {
            if pending.fds.contains(&(owner_tgid, old_fd))
                && !pending.fds.contains(&(owner_tgid, new_fd))
            {
                pending.fds.push((owner_tgid, new_fd));
            }
        }
    }

    /// Flushes pending `/proc/*/comm` writes and drops `(owner_tgid, fd)`.
    pub fn close_pending_comm_fd(&mut self, owner_tgid: i32, fd: u64) {
        if self.pending_comm_writes.is_empty() {
            return;
        }
        self.flush_pending_comm_writes();
        for pending in &mut self.pending_comm_writes {
            pending.fds.retain(|&pair| pair != (owner_tgid, fd));
        }
        self.pending_comm_writes.retain(|p| !p.fds.is_empty());
    }

    /// Flushes pending `/proc/*/comm` writes and drops FDs in `first..=last`.
    pub fn close_pending_comm_range(&mut self, owner_tgid: i32, first: u64, last: u64) {
        if self.pending_comm_writes.is_empty() {
            return;
        }
        self.flush_pending_comm_writes();
        for pending in &mut self.pending_comm_writes {
            pending
                .fds
                .retain(|&(t, fd)| t != owner_tgid || fd < first || fd > last);
        }
        self.pending_comm_writes.retain(|p| !p.fds.is_empty());
    }

    /// Flushes pending `/proc/*/comm` writes and drops all FDs owned by `owner_tgid`.
    pub fn close_pending_comm_tgid(&mut self, owner_tgid: i32) {
        if self.pending_comm_writes.is_empty() {
            return;
        }
        self.flush_pending_comm_writes();
        for pending in &mut self.pending_comm_writes {
            pending.fds.retain(|&(t, _)| t != owner_tgid);
        }
        self.pending_comm_writes.retain(|p| !p.fds.is_empty());
    }

    /// Registers a writable `/proc/*/loginuid` backing file for eager flushing.
    pub fn register_pending_loginuid_write(
        &mut self,
        target_host_tgid: i32,
        owner_tgid: i32,
        fd: u64,
        file: File,
        initial_bytes: Vec<u8>,
    ) {
        self.pending_loginuid_writes.push(PendingLoginUidWrite {
            target_host_tgid,
            fds: vec![(owner_tgid, fd)],
            file,
            initial_bytes,
        });
    }

    /// Flushes any modified writable `/proc/*/loginuid` backing files into `PidEntry::loginuid`.
    pub fn flush_pending_loginuid_writes(&mut self) {
        for pending in &mut self.pending_loginuid_writes {
            let mut buf = Vec::new();
            if pending.file.seek(SeekFrom::Start(0)).is_ok()
                && pending.file.read_to_end(&mut buf).is_ok()
                && buf != pending.initial_bytes
            {
                if let Some(uid) = parse_proc_loginuid_write(&buf) {
                    for entry in self.by_host.values_mut() {
                        if entry.host_tgid == pending.target_host_tgid {
                            entry.loginuid = uid;
                        }
                    }
                }
                pending.initial_bytes = buf;
            }
        }
    }

    pub fn dup_pending_loginuid_fd(&mut self, owner_tgid: i32, old_fd: u64, new_fd: u64) {
        for pending in &mut self.pending_loginuid_writes {
            if pending.fds.contains(&(owner_tgid, old_fd))
                && !pending.fds.contains(&(owner_tgid, new_fd))
            {
                pending.fds.push((owner_tgid, new_fd));
            }
        }
    }

    pub fn fork_pending_loginuid_fds(&mut self, parent_tgid: i32, child_tgid: i32) {
        for pending in &mut self.pending_loginuid_writes {
            let inherited: Vec<(i32, u64)> = pending
                .fds
                .iter()
                .filter_map(|&(t, fd)| (t == parent_tgid).then_some((child_tgid, fd)))
                .collect();
            for pair in inherited {
                if !pending.fds.contains(&pair) {
                    pending.fds.push(pair);
                }
            }
        }
    }

    pub fn close_pending_loginuid_fd(&mut self, owner_tgid: i32, fd: u64) {
        if self.pending_loginuid_writes.is_empty() {
            return;
        }
        self.flush_pending_loginuid_writes();
        for pending in &mut self.pending_loginuid_writes {
            pending.fds.retain(|&pair| pair != (owner_tgid, fd));
        }
        self.pending_loginuid_writes.retain(|p| !p.fds.is_empty());
    }

    pub fn close_pending_loginuid_range(&mut self, owner_tgid: i32, first: u64, last: u64) {
        if self.pending_loginuid_writes.is_empty() {
            return;
        }
        self.flush_pending_loginuid_writes();
        for pending in &mut self.pending_loginuid_writes {
            pending
                .fds
                .retain(|&(t, fd)| !(t == owner_tgid && fd >= first && fd <= last));
        }
        self.pending_loginuid_writes.retain(|p| !p.fds.is_empty());
    }

    pub fn close_pending_loginuid_tgid(&mut self, owner_tgid: i32) {
        if self.pending_loginuid_writes.is_empty() {
            return;
        }
        self.flush_pending_loginuid_writes();
        for pending in &mut self.pending_loginuid_writes {
            pending.fds.retain(|&(t, _)| t != owner_tgid);
        }
        self.pending_loginuid_writes.retain(|p| !p.fds.is_empty());
    }

    pub fn is_pending_loginuid_fd(&self, owner_tgid: i32, fd: u64) -> bool {
        self.pending_loginuid_writes
            .iter()
            .any(|p| p.fds.contains(&(owner_tgid, fd)))
    }

    /// Sets `host_tgid`'s virtual cgroup2 relative path directly (used by
    /// `clone3(CLONE_INTO_CGROUP)`).
    pub fn set_cgroup_path(&mut self, host_tgid: i32, rel_path: PathBuf) {
        self.cgroup_paths.insert(host_tgid, rel_path);
    }

    /// Returns the virtual cgroup2 path (leading `/`, defaulting to `"/"`) for
    /// `host_tgid`, flushing pending `cgroup.{procs,threads}` writes first.
    pub fn cgroup_path_of_host_tgid(&mut self, host_tgid: i32) -> PathBuf {
        self.flush_pending_cgroup_writes();
        self.cgroup_paths
            .get(&host_tgid)
            .cloned()
            .unwrap_or_else(|| PathBuf::from("/"))
    }

    /// Returns `true` if any alive process currently belongs to `rel_path`
    /// (canonical leading `/`) or a descendant cgroup under `rel_path`.
    pub fn is_cgroup_populated(&self, rel_path: &Path) -> bool {
        let is_root = rel_path == Path::new("/");
        self.by_host.values().any(|e| {
            if e.state != ThreadState::Alive {
                return false;
            }
            let cg = self
                .cgroup_paths
                .get(&e.host_tgid)
                .map(PathBuf::as_path)
                .unwrap_or_else(|| Path::new("/"));
            is_root || cg == rel_path || cg.starts_with(rel_path)
        })
    }

    /// Returns sorted unique live guest TGIDs placed directly in `rel_path`.
    pub fn live_guest_tgids_in_cgroup(&self, rel_path: &Path) -> Vec<i32> {
        self.by_host
            .values()
            .filter(|e| {
                if e.state != ThreadState::Alive {
                    return false;
                }
                let cg = self
                    .cgroup_paths
                    .get(&e.host_tgid)
                    .map(PathBuf::as_path)
                    .unwrap_or_else(|| Path::new("/"));
                cg == rel_path
            })
            .map(|e| e.guest_tgid)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Re-renders `cgroup.procs` and `cgroup.events` on disk for `rel_path` and
    /// its ancestor directories inside `host_cgroup_root`, skipping writes when
    /// the contents are unchanged so `inotify(IN_MODIFY)` watchers (e.g.
    /// `systemd`) never enter a self-triggering read->write->event loop.
    pub fn sync_cgroup_dir_files(&self, host_cgroup_root: &Path, rel_path: &Path) {
        let mut cur = rel_path.to_path_buf();
        loop {
            let sub = cur.strip_prefix("/").unwrap_or(cur.as_path());
            let host_dir = if sub.as_os_str().is_empty() {
                host_cgroup_root.to_path_buf()
            } else {
                host_cgroup_root.join(sub)
            };
            if host_dir.is_dir() {
                let tgids = self.live_guest_tgids_in_cgroup(&cur);
                let mut procs = String::new();
                for pid in &tgids {
                    use std::fmt::Write;
                    let _ = writeln!(procs, "{pid}");
                }
                write_file_if_changed(&host_dir.join("cgroup.procs"), procs.as_bytes());
                let populated = if self.is_cgroup_populated(&cur) { 1 } else { 0 };
                let events = format!("populated {populated}\nfrozen 0\n");
                write_file_if_changed(&host_dir.join("cgroup.events"), events.as_bytes());
            }
            if cur == Path::new("/") || !cur.pop() {
                break;
            }
            if cur.as_os_str().is_empty() {
                cur = PathBuf::from("/");
            }
        }
    }

    /// Registers a writable `cgroup.{procs,threads}` staging file for eager
    /// flushing.
    pub fn register_pending_cgroup_write(
        &mut self,
        target: CgroupWriteTarget,
        owner_tgid: i32,
        fd: u64,
        file: File,
        initial_bytes: Vec<u8>,
    ) {
        self.pending_cgroup_writes.push(PendingCgroupWrite {
            host_cgroup_root: target.host_root,
            cgroup_rel_path: target.rel_path,
            caller_host_tgid: target.caller_host_tgid,
            fds: vec![(owner_tgid, fd)],
            file,
            initial_bytes,
        });
    }

    /// Flushes any modified writable `cgroup.{procs,threads}` backing files
    /// into `self.cgroup_paths` and updates `cgroup.procs`/`cgroup.events`.
    pub fn flush_pending_cgroup_writes(&mut self) {
        let mut raw_writes: Vec<(PathBuf, PathBuf, i32, String)> = Vec::new();
        for pending in &mut self.pending_cgroup_writes {
            let mut buf = Vec::new();
            if pending.file.seek(SeekFrom::Start(0)).is_ok()
                && pending.file.read_to_end(&mut buf).is_ok()
                && buf != pending.initial_bytes
            {
                let text = String::from_utf8_lossy(&buf).into_owned();
                raw_writes.push((
                    pending.host_cgroup_root.clone(),
                    pending.cgroup_rel_path.clone(),
                    pending.caller_host_tgid,
                    text,
                ));
                pending.initial_bytes = buf;
            }
        }
        let mut updates: Vec<(PathBuf, PathBuf, PathBuf)> = Vec::new();
        for (root, new_cg, caller_host_tgid, text) in raw_writes {
            let trimmed = text.trim();
            let target_host_tgid = if trimmed == "0" {
                Some(caller_host_tgid)
            } else if let Ok(gpid) = trimmed.parse::<i32>()
                && gpid > 0
            {
                self.alive_host_tgid_for_guest(gpid)
            } else {
                None
            };
            if let Some(htgid) = target_host_tgid {
                let prev = self
                    .cgroup_paths
                    .insert(htgid, new_cg.clone())
                    .unwrap_or_else(|| PathBuf::from("/"));
                updates.push((root, prev, new_cg));
            }
        }
        for (root, old_cg, new_cg) in updates {
            self.sync_cgroup_dir_files(&root, &old_cg);
            if new_cg != old_cg {
                self.sync_cgroup_dir_files(&root, &new_cg);
            }
        }
    }

    /// Tracks `new_fd` as sharing any pending `cgroup.{procs,threads}` open held by `old_fd`.
    pub fn dup_pending_cgroup_fd(&mut self, owner_tgid: i32, old_fd: u64, new_fd: u64) {
        for pending in &mut self.pending_cgroup_writes {
            if pending.fds.contains(&(owner_tgid, old_fd))
                && !pending.fds.contains(&(owner_tgid, new_fd))
            {
                pending.fds.push((owner_tgid, new_fd));
            }
        }
    }

    /// Flushes pending `cgroup.{procs,threads}` writes and drops `(owner_tgid, fd)`.
    pub fn close_pending_cgroup_fd(&mut self, owner_tgid: i32, fd: u64) {
        if self.pending_cgroup_writes.is_empty() {
            return;
        }
        self.flush_pending_cgroup_writes();
        for pending in &mut self.pending_cgroup_writes {
            pending.fds.retain(|&pair| pair != (owner_tgid, fd));
        }
        self.pending_cgroup_writes.retain(|p| !p.fds.is_empty());
    }

    /// Flushes pending `cgroup.{procs,threads}` writes and drops FDs in `first..=last`.
    pub fn close_pending_cgroup_range(&mut self, owner_tgid: i32, first: u64, last: u64) {
        if self.pending_cgroup_writes.is_empty() {
            return;
        }
        self.flush_pending_cgroup_writes();
        for pending in &mut self.pending_cgroup_writes {
            pending
                .fds
                .retain(|&(t, fd)| t != owner_tgid || fd < first || fd > last);
        }
        self.pending_cgroup_writes.retain(|p| !p.fds.is_empty());
    }

    /// Flushes pending `cgroup.{procs,threads}` writes and drops all FDs owned by `owner_tgid`.
    pub fn close_pending_cgroup_tgid(&mut self, owner_tgid: i32) {
        if self.pending_cgroup_writes.is_empty() {
            return;
        }
        self.flush_pending_cgroup_writes();
        for pending in &mut self.pending_cgroup_writes {
            pending.fds.retain(|&(t, _)| t != owner_tgid);
        }
        self.pending_cgroup_writes.retain(|p| !p.fds.is_empty());
    }

    /// Marks `host_tid` as [`ThreadState::Zombie`] (unless already
    /// [`ThreadState::Reaped`]). If it was the last alive thread of a non-PID-1
    /// process, reparents all unreaped children of that process to guest PID `1`.
    pub fn mark_exited(&mut self, host_tid: i32) {
        let (exiting_tgid, exiting_host_tgid) = match self.by_host.get_mut(&host_tid) {
            Some(entry) => {
                if entry.state != ThreadState::Reaped {
                    entry.state = ThreadState::Zombie;
                }
                (entry.guest_tgid, entry.host_tgid)
            }
            None => return,
        };

        let any_alive_in_tgid = self
            .by_host
            .values()
            .any(|e| e.guest_tgid == exiting_tgid && e.state == ThreadState::Alive);
        if !any_alive_in_tgid {
            self.pending_fanout_senders
                .retain(|&(htgid, _), _| htgid != exiting_host_tgid);
            if exiting_tgid != 1 {
                for entry in self.by_host.values_mut() {
                    if entry.guest_ppid == exiting_tgid {
                        entry.guest_ppid = 1;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pid_map_root_initialization() {
        let map = PidMap::new(5000);
        let root = map.get_by_host(5000).expect("root entry");
        assert_eq!(root.host_tid, 5000);
        assert_eq!(root.host_tgid, 5000);
        assert_eq!(root.guest_tid, 1);
        assert_eq!(root.guest_tgid, 1);
        assert_eq!(root.guest_ppid, 0);
        assert_eq!(root.guest_pgid, 1);
        assert_eq!(root.guest_sid, 1);
        assert_eq!(root.state, ThreadState::Alive);

        assert_eq!(map.get_by_guest(1), Some(root));
        assert_eq!(map.guest_to_host_alive(1), Some(5000));
        assert_eq!(map.host_to_guest(5000), Some(1));
        assert_eq!(map.guest_tgid_of_host(5000), Some(1));
        assert_eq!(map.guest_ppid_of_host(5000), Some(0));
        assert_eq!(map.guest_tid_of_host(5000), Some(1));
        assert_eq!(map.get_by_guest(99), None);
        assert_eq!(map.host_to_guest(9999), None);
    }

    #[test]
    fn test_pid_map_fork_thread_and_monotonic_non_reuse() {
        let mut map = PidMap::new(100);
        let t1 = map.register_clone(100, 101, true);
        assert_eq!(
            (t1.host_tgid, t1.guest_tid, t1.guest_tgid, t1.guest_ppid),
            (100, 2, 1, 0)
        );

        map.mark_exited(101);
        assert_eq!(map.guest_to_host_alive(2), None);
        assert_eq!(map.host_to_guest(101), Some(2));

        // Recycling host TID 101 must evict the stale reverse entry and allocate
        // a brand-new monotonic guest TID (3, never reusing 2).
        let t2 = map.register_clone(100, 101, true);
        assert_eq!(t2.guest_tid, 3);
        assert_eq!(t2.guest_tgid, 1);
        assert_eq!(map.get_by_guest(2), None);
        assert_eq!(map.get_by_guest(3), Some(t2));

        // Fork creates a new guest TGID and sets guest_ppid to parent's TGID.
        let child = map.register_clone(101, 200, false);
        assert_eq!(
            (
                child.host_tgid,
                child.guest_tid,
                child.guest_tgid,
                child.guest_ppid
            ),
            (200, 4, 4, 1)
        );
        let grandchild = map.register_clone(200, 300, false);
        assert_eq!(
            (
                grandchild.guest_tid,
                grandchild.guest_tgid,
                grandchild.guest_ppid
            ),
            (5, 5, 4)
        );
    }

    #[test]
    fn test_pid_map_on_exec_drops_siblings_and_revives_leader() {
        let mut map = PidMap::new(100);
        let child = map.register_clone(100, 200, false);
        let worker = map.register_clone(200, 201, true);
        let unrelated = map.register_clone(100, 300, false);

        // Simulate leader calling pthread_exit before worker calls execve().
        map.mark_exited(200);
        assert_eq!(map.guest_to_host_alive(child.guest_tid), None);

        map.on_exec(200, None, None);
        assert_eq!(map.get_by_host(201), None);
        assert_eq!(map.get_by_guest(worker.guest_tid), None);
        assert_eq!(map.guest_to_host_alive(child.guest_tid), Some(200));
        assert_eq!(map.get_by_host(300), Some(unrelated));
    }

    #[test]
    fn test_pid_map_mark_exited_reparents_only_when_last_thread_exits() {
        let mut map = PidMap::new(100);
        let parent = map.register_clone(100, 200, false);
        let _parent_worker = map.register_clone(200, 201, true);
        let _grandchild = map.register_clone(200, 300, false);

        // Leader exits while worker is still alive: grandchild keeps parent PPID.
        map.mark_exited(200);
        assert_eq!(map.guest_ppid_of_host(300), Some(parent.guest_tgid));

        // Worker exits (last thread of parent TGID): grandchild reparents to 1.
        map.mark_exited(201);
        assert_eq!(map.guest_ppid_of_host(300), Some(1));

        // Marking an unknown host TID or PID 1 is a safe no-op for reparenting.
        map.mark_exited(9999);
        map.mark_exited(100);
        assert_eq!(map.guest_ppid_of_host(300), Some(1));
    }

    #[test]
    fn test_pid_map_signal_targets_and_fanout_queue() {
        let mut map = PidMap::new(100);
        let c1 = map.register_clone(100, 200, false);
        let _c1_w = map.register_clone(200, 201, true);
        let c2 = map.register_clone(100, 300, false);

        // Even after c1 leader exits, c1_w keeps guest_tgid alive.
        map.mark_exited(200);
        assert_eq!(map.host_to_guest_tgid(200), Some(c1.guest_tgid));
        assert_eq!(map.alive_host_tgid_for_guest(c1.guest_tid), Some(200));

        // PGID query deduplicates multi-thread processes and sorts ascending.
        assert_eq!(map.alive_host_tgids_in_pgid(1), vec![100, 200, 300]);
        assert_eq!(map.alive_host_tgids_in_pgid(99), Vec::<i32>::new());

        // Broadcast excludes PID 1 and caller's own guest_tgid.
        assert_eq!(map.alive_host_tgids_for_broadcast(1), vec![200, 300]);
        assert_eq!(map.alive_host_tgids_for_broadcast(c1.guest_tgid), vec![300]);

        // Fanout queue FIFO + revert + cleanup on final thread exit.
        map.push_fanout_sender(200, libc::SIGUSR1, 1);
        map.push_fanout_sender(200, libc::SIGUSR1, c2.guest_tgid);
        map.push_fanout_sender(200, libc::SIGUSR1, 999);
        map.revert_fanout_sender(200, libc::SIGUSR1);
        assert_eq!(map.pop_fanout_sender(200, libc::SIGUSR1), Some(1));

        // Last thread of c1 exits: remaining fanout queue entry is pruned.
        map.mark_exited(201);
        assert_eq!(map.alive_host_tgid_for_guest(c1.guest_tid), None);
        assert_eq!(map.pop_fanout_sender(200, libc::SIGUSR1), None);
    }

    #[test]
    fn test_pid_map_zombie_reparenting_and_wait_helpers() {
        let mut map = PidMap::new(100);
        let root_worker = map.register_clone(100, 101, true);
        let child_a = map.register_clone(100, 200, false);
        let child_b = map.register_clone(100, 300, false);
        let grandchild = map.register_clone(200, 400, false);

        // Zombie grandchild must also reparent to PID 1 when parent exits.
        map.mark_exited(400);
        assert_eq!(map.guest_ppid_of_host(400), Some(child_a.guest_tgid));
        assert_eq!(map.wait_child_host_tid(100, grandchild.guest_tid), None);
        assert_eq!(
            map.wait_child_host_tid(200, grandchild.guest_tid),
            Some(400)
        );

        // Self, own thread, siblings, and unknown IDs are rejected.
        assert_eq!(map.wait_child_host_tid(100, 1), None);
        assert_eq!(map.wait_child_host_tid(100, root_worker.guest_tid), None);
        assert_eq!(map.wait_child_host_tid(200, child_b.guest_tid), None);
        assert_eq!(map.wait_child_host_tid(100, 9999), None);
        assert_eq!(map.wait_child_host_tid(9999, child_a.guest_tid), None);

        // Direct child accepted when alive and when zombie.
        assert_eq!(map.wait_child_host_tid(100, child_a.guest_tid), Some(200));
        map.mark_exited(200);
        assert_eq!(map.wait_child_host_tid(100, child_a.guest_tid), Some(200));

        // Now grandchild (zombie) is reparented to PID 1 and waitable by root.
        assert_eq!(map.guest_ppid_of_host(400), Some(1));
        assert_eq!(
            map.wait_child_host_tid(100, grandchild.guest_tid),
            Some(400)
        );

        // PGID wait helper: unknown caller, non-matching PGID, all match, partial match.
        assert_eq!(map.wait_children_in_pgid(9999, 1), (Vec::new(), false));
        assert_eq!(map.wait_children_in_pgid(100, 42), (Vec::new(), false));
        assert_eq!(
            map.wait_children_in_pgid(100, 1),
            (vec![200, 300, 400], true)
        );

        map.by_host.get_mut(&300).unwrap().guest_pgid = 77;
        assert_eq!(map.wait_children_in_pgid(100, 77), (vec![300], false));
        assert_eq!(map.wait_children_in_pgid(100, 1), (vec![200, 400], false));
    }

    #[test]
    fn test_pid_map_proc_queries() {
        let mut map = PidMap::new(100);
        let root_worker = map.register_clone(100, 101, true);
        let child = map.register_clone(100, 200, false);
        let child_worker = map.register_clone(200, 201, true);
        map.by_host.get_mut(&200).unwrap().guest_pgid = 55;
        map.by_host.get_mut(&201).unwrap().guest_pgid = 55;

        assert_eq!(map.last_allocated_guest_pid(), child_worker.guest_tid);
        assert_eq!(map.live_guest_tgids(), vec![1, child.guest_tgid]);
        assert_eq!(
            map.live_guest_tids_in_tgid(1),
            vec![1, root_worker.guest_tid]
        );
        assert_eq!(map.guest_pgid_for_host_pgid(200), Some(55));
        assert_eq!(map.guest_pgid_for_host_pgid(9999), None);
        assert_eq!(map.host_pgid_for_guest_pgid(9999), None);

        // Zombie leader stays visible while sibling worker is alive.
        map.mark_exited(200);
        assert_eq!(
            map.lookup_proc_entry(child.guest_tid).map(|e| e.host_tgid),
            Some(200)
        );
        assert_eq!(
            map.lookup_proc_task_entry(child.guest_tid, child.guest_tid),
            None
        );
        assert_eq!(
            map.lookup_proc_task_entry(child.guest_tid, child_worker.guest_tid)
                .map(|e| e.host_tid),
            Some(201)
        );
        // Cross-process task lookup rejected.
        assert_eq!(map.lookup_proc_task_entry(1, child_worker.guest_tid), None);

        // Once final thread exits, the unreaped zombie leader remains visible
        // in /proc (with no alive tasks) until reaped via wait().
        map.mark_exited(201);
        assert_eq!(
            map.lookup_proc_entry(child.guest_tid).map(|e| e.host_tgid),
            Some(200)
        );
        assert_eq!(map.live_guest_tgids(), vec![1, child.guest_tgid]);
        assert_eq!(
            map.live_guest_tids_in_tgid(child.guest_tgid),
            Vec::<i32>::new()
        );
        // Once reaped, the process disappears from /proc queries.
        map.mark_reaped(200);
        assert_eq!(map.lookup_proc_entry(child.guest_tid), None);
        assert_eq!(map.live_guest_tgids(), vec![1]);
    }

    #[test]
    fn test_pid_map_pgid_sid_reaped_and_tty_rules() {
        let mut map = PidMap::new(100);
        let root_worker = map.register_clone(100, 101, true);
        let a = map.register_clone(100, 200, false);
        let a_worker = map.register_clone(200, 201, true);
        let b = map.register_clone(100, 300, false);
        let c = map.register_clone(100, 400, false);

        // Basic getpgid / getsid / unknown caller / negative / non-leader.
        assert_eq!(map.getpgid(100, 0), Ok(1));
        assert_eq!(map.getpgid(100, a.guest_tgid), Ok(1));
        assert_eq!(map.getpgid(100, -1), Err(Errno::ESRCH));
        assert_eq!(map.getpgid(9999, 0), Err(Errno::ESRCH));
        assert_eq!(map.getsid(100, 0), Ok(1));
        assert_eq!(map.getsid(100, a.guest_tgid), Ok(1));
        assert_eq!(map.getsid(100, -1), Err(Errno::ESRCH));
        assert_eq!(map.getsid(9999, 0), Err(Errno::ESRCH));

        // setpgid validation: negatives, unknown caller, non-leader TID, non-child.
        assert_eq!(map.setpgid(100, -1, 0), Err(Errno::EINVAL));
        assert_eq!(map.setpgid(100, 0, -1), Err(Errno::EINVAL));
        assert_eq!(map.setpgid(9999, 0, 0), Err(Errno::ESRCH));
        assert_eq!(
            map.setpgid(100, root_worker.guest_tid, 0),
            Err(Errno::ESRCH)
        );
        assert_eq!(map.setpgid(200, b.guest_tgid, 0), Err(Errno::ESRCH));
        // Session leader (root) cannot change PGID.
        assert_eq!(map.setpgid(100, 0, 0), Err(Errno::EPERM));
        // Non-existent PGID rejected with EPERM.
        assert_eq!(map.setpgid(100, a.guest_tgid, 9999), Err(Errno::EPERM));

        // Move a (and its worker thread) into new PGID a.guest_tgid, then join b.
        assert_eq!(map.setpgid(100, a.guest_tgid, 0), Ok(()));
        assert_eq!(map.getpgid(200, 0), Ok(a.guest_tgid));
        assert_eq!(map.getpgid(201, 0), Ok(a.guest_tgid));
        assert_eq!(map.setpgid(100, b.guest_tgid, a.guest_tgid), Ok(()));
        assert_eq!(map.getpgid(300, 0), Ok(a.guest_tgid));
        // No-op move into current PGID succeeds for non-leader before exec.
        assert_eq!(map.setpgid(100, b.guest_tgid, a.guest_tgid), Ok(()));
        // Self setpgid after execve is allowed (EACCES applies only to child).
        map.on_exec(300, None, None);
        assert_eq!(map.setpgid(300, 0, 0), Ok(()));
        assert_eq!(map.getpgid(300, 0), Ok(b.guest_tgid));
        // Parent setpgid on exec'd child fails with EACCES.
        assert_eq!(map.setpgid(100, b.guest_tgid, 0), Err(Errno::EACCES));
        // Restore b into a's PGID via self call? Wait: b is now in its own PGID;
        // check setsid rejects PGID leader and allows non-leader.
        assert_eq!(map.can_setsid(9999), Err(Errno::ESRCH));
        assert_eq!(map.can_setsid(100), Err(Errno::EPERM));
        assert_eq!(map.can_setsid(300), Err(Errno::EPERM));
        assert_eq!(map.can_setsid(400), Ok(c.guest_tgid));
        assert_eq!(map.apply_setsid(9999), None);
        assert_eq!(map.apply_setsid(400), Some(c.guest_tgid));
        assert_eq!(map.getsid(400, 0), Ok(c.guest_tgid));
        assert_eq!(map.getpgid(400, 0), Ok(c.guest_tgid));
        assert_eq!(map.setpgid(100, c.guest_tgid, 1), Err(Errno::EPERM));

        // validate_tiocspgrp checks negative, unknown caller, missing PGID, cross-session, ok.
        assert_eq!(map.validate_tiocspgrp(100, -1), Err(Errno::EINVAL));
        assert_eq!(map.validate_tiocspgrp(9999, 1), Err(Errno::ESRCH));
        assert_eq!(map.validate_tiocspgrp(100, 7777), Err(Errno::ESRCH));
        assert_eq!(map.validate_tiocspgrp(100, c.guest_tgid), Err(Errno::EPERM));
        assert_eq!(map.validate_tiocspgrp(100, a.guest_tgid), Ok(()));

        // TTY foreground PGID storage.
        assert_eq!(map.tty_fg_pgid((1, 2)), None);
        map.set_tty_fg_pgid((1, 2), a.guest_tgid);
        assert_eq!(map.tty_fg_pgid((1, 2)), Some(a.guest_tgid));

        // Reaped state excludes entries from wait helpers, ready_zombie_in_pgid,
        // getpgid, getsid, and mark_exited does not downgrade Reaped to Zombie.
        let d = map.register_clone(100, 500, false);
        assert_eq!(map.setpgid(100, d.guest_tgid, a.guest_tgid), Ok(()));
        assert_eq!(map.ready_zombie_in_pgid(9999, a.guest_tgid), None);
        assert_eq!(map.ready_zombie_in_pgid(100, a.guest_tgid), None);
        map.mark_exited(500);
        assert_eq!(map.ready_zombie_in_pgid(100, a.guest_tgid), Some(500));
        map.mark_reaped(500);
        assert_eq!(map.get_by_host(500).unwrap().state, ThreadState::Reaped);
        map.mark_exited(500);
        assert_eq!(map.get_by_host(500).unwrap().state, ThreadState::Reaped);
        assert_eq!(map.ready_zombie_in_pgid(100, a.guest_tgid), None);
        assert_eq!(map.wait_child_host_tid(100, d.guest_tgid), None);
        assert_eq!(map.getpgid(100, d.guest_tgid), Err(Errno::ESRCH));
        assert_eq!(map.getsid(100, d.guest_tgid), Err(Errno::ESRCH));
        // a_worker is still alive; wait_children_in_pgid excludes reaped d and worker.
        let (matching, all_match) = map.wait_children_in_pgid(100, a.guest_tgid);
        assert_eq!(matching, vec![200]);
        assert!(!all_match);
        let _ = a_worker;
    }

    #[test]
    fn test_pid_map_creds_pidfd_and_pgid_representative() {
        let mut map = PidMap::new_with_creds(100, 0, 0);
        let root_w = map.register_clone(100, 101, true);
        let child = map.register_clone(100, 200, false);
        assert_eq!(map.peer_cred_for_host_tgid(100), Some((1, 0, 0)));
        assert_eq!(
            map.peer_cred_for_host_tgid(200),
            Some((child.guest_tgid, 0, 0))
        );
        assert_eq!(map.peer_cred_for_host_tgid(9999), None);

        // Updating creds updates every thread in the TGID without affecting others.
        map.update_creds(200, 1234, 5678);
        assert_eq!(map.peer_cred_for_host_tgid(100), Some((1, 0, 0)));
        assert_eq!(
            map.peer_cred_for_host_tgid(200),
            Some((child.guest_tgid, 1234, 5678))
        );

        // pidfd_target_host_tid edge cases.
        assert_eq!(map.pidfd_target_host_tid(0, false), Err(Errno::EINVAL));
        assert_eq!(map.pidfd_target_host_tid(-1, false), Err(Errno::EINVAL));
        assert_eq!(map.pidfd_target_host_tid(9999, false), Err(Errno::ESRCH));
        assert_eq!(
            map.pidfd_target_host_tid(root_w.guest_tid, false),
            Err(Errno::EINVAL)
        );
        assert_eq!(map.pidfd_target_host_tid(root_w.guest_tid, true), Ok(101));
        assert_eq!(map.pidfd_target_host_tid(1, false), Ok(100));
        map.mark_exited(200);
        assert_eq!(map.pidfd_target_host_tid(child.guest_tgid, false), Ok(200));
        map.mark_reaped(200);
        assert_eq!(
            map.pidfd_target_host_tid(child.guest_tgid, false),
            Err(Errno::ESRCH)
        );

        // pgid_representative_host_tgid prefers leader, falls back to smallest alive member.
        let p1 = map.register_clone(100, 300, false);
        let p2 = map.register_clone(100, 400, false);
        assert_eq!(map.setpgid(100, p1.guest_tgid, 0), Ok(()));
        assert_eq!(map.setpgid(100, p2.guest_tgid, p1.guest_tgid), Ok(()));
        assert_eq!(map.pgid_representative_host_tgid(p1.guest_tgid), Some(300));
        map.mark_exited(300);
        assert_eq!(map.pgid_representative_host_tgid(p1.guest_tgid), Some(400));
        map.mark_exited(400);
        assert_eq!(map.pgid_representative_host_tgid(p1.guest_tgid), None);
    }

    #[test]
    fn test_pid_map_comm_cmdline_and_pending_writes() {
        use std::io::Write;

        assert_eq!(&encode_comm(b"short\0extra")[..6], b"short\0");
        assert_eq!(
            encode_comm(b"0123456789abcdef_extra"),
            *b"0123456789abcde\0"
        );
        assert_eq!(&parse_proc_comm_write(b"mycmd\n\n")[..6], b"mycmd\0");
        assert_eq!(&parse_proc_comm_write(b"cut\0ignored\n")[..4], b"cut\0");
        assert_eq!(parse_proc_comm_write(b"\n\n"), [0u8; TASK_COMM_LEN]);
        assert_eq!(
            encode_cmdline(&[OsString::from("/bin/sh"), OsString::from("-c")]),
            b"/bin/sh\0-c\0"
        );

        let mut map = PidMap::new_with_creds(100, 0, 0);
        assert_eq!(map.comm_of_host(100), None);
        assert_eq!(map.cmdline_of_host_tgid(100), None);

        map.set_root_image(Some(b"sh"), Some(b"/bin/sh\0-c\0".to_vec()));
        assert_eq!(map.get_by_host(100).unwrap().comm_bytes(), b"sh");
        assert_eq!(map.cmdline_of_host_tgid(100), Some(&b"/bin/sh\0-c\0"[..]));

        // Thread and fork inherit comm; fork clones cmdline.
        let _w = map.register_clone(100, 101, true);
        let child = map.register_clone(100, 200, false);
        assert_eq!(map.get_by_host(101).unwrap().comm_bytes(), b"sh");
        assert_eq!(child.comm_bytes(), b"sh");
        assert_eq!(map.cmdline_of_host_tgid(200), Some(&b"/bin/sh\0-c\0"[..]));

        // on_exec updates leader comm & cmdline without affecting parent.
        map.on_exec(200, Some(b"sleep"), Some(b"sleep\x005\0".to_vec()));
        assert_eq!(map.get_by_host(200).unwrap().comm_bytes(), b"sleep");
        assert_eq!(map.cmdline_of_host_tgid(200), Some(&b"sleep\x005\0"[..]));
        assert_eq!(map.get_by_host(100).unwrap().comm_bytes(), b"sh");

        // set_comm updates only the target thread.
        map.set_comm(101, b"worker");
        assert_eq!(map.get_by_host(101).unwrap().comm_bytes(), b"worker");
        assert_eq!(map.get_by_host(100).unwrap().comm_bytes(), b"sh");

        // Pending comm write: flush, dup, close_fd, close_range, close_tgid.
        let mut f = tempfile::tempfile().unwrap();
        let mut f_dup = f.try_clone().unwrap();
        map.register_pending_comm_write(100, 100, 5, f.try_clone().unwrap(), b"sh\n".to_vec());
        map.dup_pending_comm_fd(100, 5, 6);
        f.write_all(b"renamed1\n").unwrap();
        assert_eq!(
            map.comm_of_host(100).as_ref().map(|c| &c[..9]),
            Some(&b"renamed1\0"[..])
        );
        map.close_pending_comm_fd(100, 5);
        // Still tracked via dup'd fd 6.
        f_dup.set_len(0).unwrap();
        f_dup.seek(SeekFrom::Start(0)).unwrap();
        f_dup.write_all(b"renamed2\n").unwrap();
        map.close_pending_comm_range(100, 6, 8);
        assert_eq!(
            map.comm_of_host(100).as_ref().map(|c| &c[..9]),
            Some(&b"renamed2\0"[..])
        );

        let mut f2 = tempfile::tempfile().unwrap();
        map.register_pending_comm_write(100, 100, 9, f2.try_clone().unwrap(), Vec::new());
        f2.write_all(b"on_exit\n").unwrap();
        map.close_pending_comm_tgid(100);
        assert_eq!(
            map.comm_of_host(100).as_ref().map(|c| &c[..8]),
            Some(&b"on_exit\0"[..])
        );
    }

    #[test]
    fn test_pid_map_cgroup_tracking_inheritance_and_pending_writes() {
        use std::io::Write;
        let cg_root = tempfile::tempdir().unwrap();
        let scope_dir = cg_root.path().join("init.scope");
        fs::create_dir_all(&scope_dir).unwrap();

        let mut map = PidMap::new(100);
        assert_eq!(map.cgroup_path_of_host_tgid(100), PathBuf::from("/"));
        assert!(map.is_cgroup_populated(Path::new("/")));
        assert!(!map.is_cgroup_populated(Path::new("/init.scope")));
        assert_eq!(map.live_guest_tgids_in_cgroup(Path::new("/")), vec![1]);

        let mut f = tempfile::tempfile().unwrap();
        let mut f_dup = f.try_clone().unwrap();
        map.register_pending_cgroup_write(
            CgroupWriteTarget {
                host_root: cg_root.path().to_path_buf(),
                rel_path: PathBuf::from("/init.scope"),
                caller_host_tgid: 100,
            },
            100,
            5,
            f.try_clone().unwrap(),
            Vec::new(),
        );
        map.dup_pending_cgroup_fd(100, 5, 6);
        f.write_all(b"0\n").unwrap();
        assert_eq!(
            map.cgroup_path_of_host_tgid(100),
            PathBuf::from("/init.scope")
        );
        assert!(map.is_cgroup_populated(Path::new("/init.scope")));
        assert_eq!(
            map.live_guest_tgids_in_cgroup(Path::new("/init.scope")),
            vec![1]
        );
        assert_eq!(
            fs::read_to_string(scope_dir.join("cgroup.procs")).unwrap(),
            "1\n"
        );
        assert!(
            fs::read_to_string(scope_dir.join("cgroup.events"))
                .unwrap()
                .contains("populated 1")
        );

        // Fork inherits parent's cgroup path.
        let child = map.register_clone(100, 200, false);
        assert_eq!(
            map.cgroup_path_of_host_tgid(child.host_tgid),
            PathBuf::from("/init.scope")
        );

        // Close original fd; dup'd fd remains active and flushes on close_range.
        map.close_pending_cgroup_fd(100, 5);
        f_dup.set_len(0).unwrap();
        f_dup.seek(SeekFrom::Start(0)).unwrap();
        f_dup
            .write_all(format!("{}\n", child.guest_tgid).as_bytes())
            .unwrap();
        map.close_pending_cgroup_range(100, 6, 8);

        // Move root back to "/" on tgid close.
        let mut f2 = tempfile::tempfile().unwrap();
        map.register_pending_cgroup_write(
            CgroupWriteTarget {
                host_root: cg_root.path().to_path_buf(),
                rel_path: PathBuf::from("/"),
                caller_host_tgid: 100,
            },
            100,
            9,
            f2.try_clone().unwrap(),
            Vec::new(),
        );
        f2.write_all(b"0\n").unwrap();
        map.close_pending_cgroup_tgid(100);
        assert_eq!(map.cgroup_path_of_host_tgid(100), PathBuf::from("/"));
    }

    #[test]
    fn test_sync_cgroup_dir_files_no_spurious_inotify_modify() {
        let cg_root = tempfile::tempdir().unwrap();
        let scope_dir = cg_root.path().join("test.scope");
        fs::create_dir_all(&scope_dir).unwrap();
        let events_path = scope_dir.join("cgroup.events");
        fs::write(&events_path, "populated 0\nfrozen 0\n").unwrap();
        fs::write(scope_dir.join("cgroup.procs"), "").unwrap();

        let ino_fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(ino_fd >= 0);
        let c_path = std::ffi::CString::new(events_path.to_str().unwrap()).unwrap();
        let wd = unsafe { libc::inotify_add_watch(ino_fd, c_path.as_ptr(), libc::IN_MODIFY) };
        assert!(wd >= 0);

        let read_event = || -> isize {
            let mut buf = [0u8; 256];
            unsafe { libc::read(ino_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) }
        };

        let mut map = PidMap::new(100);
        // Unchanged content must not emit IN_MODIFY.
        map.sync_cgroup_dir_files(cg_root.path(), Path::new("/test.scope"));
        assert!(read_event() < 0);
        assert_eq!(Errno::last(), Errno::EAGAIN);

        // Transition populated 0 -> 1 must emit IN_MODIFY.
        let child = map.register_clone(100, 200, false);
        map.set_cgroup_path(child.host_tgid, PathBuf::from("/test.scope"));
        map.sync_cgroup_dir_files(cg_root.path(), Path::new("/test.scope"));
        assert!(read_event() > 0);
        // Drain any remaining events and verify repeated sync emits none.
        while read_event() > 0 {}
        map.sync_cgroup_dir_files(cg_root.path(), Path::new("/test.scope"));
        assert!(read_event() < 0);
        assert_eq!(Errno::last(), Errno::EAGAIN);

        // Transition populated 1 -> 0 on exit must emit IN_MODIFY.
        map.mark_exited(child.host_tid);
        map.sync_cgroup_dir_files(cg_root.path(), Path::new("/test.scope"));
        assert!(read_event() > 0);

        unsafe {
            libc::close(ino_fd);
        }
    }

    #[test]
    fn test_pid_map_loginuid_inheritance_and_pending_writes() {
        use std::io::Write;

        let mut map = PidMap::new(100);
        assert_eq!(map.get_by_host(100).unwrap().loginuid, u32::MAX);

        let mut f = tempfile::tempfile().unwrap();
        map.register_pending_loginuid_write(100, 100, 5, f.try_clone().unwrap(), Vec::new());
        map.dup_pending_loginuid_fd(100, 5, 6);
        f.write_all(b"1000\n").unwrap();
        map.flush_pending_loginuid_writes();
        assert_eq!(map.get_by_host(100).unwrap().loginuid, 1000);

        // Child inherits parent's loginuid.
        let child = map.register_clone(100, 200, false);
        assert_eq!(map.get_by_host(child.host_tid).unwrap().loginuid, 1000);

        // Closing original fd keeps dup'd fd active; invalid write is ignored.
        map.close_pending_loginuid_fd(100, 5);
        f.set_len(0).unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(b"not-a-uid").unwrap();
        map.close_pending_loginuid_range(100, 6, 8);
        assert_eq!(map.get_by_host(100).unwrap().loginuid, 1000);

        // "-1" resets to u32::MAX on tgid close.
        let mut f2 = tempfile::tempfile().unwrap();
        map.register_pending_loginuid_write(100, 100, 9, f2.try_clone().unwrap(), Vec::new());
        f2.write_all(b"-1").unwrap();
        map.close_pending_loginuid_tgid(100);
        assert_eq!(map.get_by_host(100).unwrap().loginuid, u32::MAX);

        // Fork inherits pending fd tracking.
        let mut f3 = tempfile::tempfile().unwrap();
        map.register_pending_loginuid_write(100, 100, 10, f3.try_clone().unwrap(), Vec::new());
        map.fork_pending_loginuid_fds(100, 200);
        map.close_pending_loginuid_fd(100, 10);
        f3.write_all(b"0").unwrap();
        map.close_pending_loginuid_fd(200, 10);
        assert_eq!(map.get_by_host(100).unwrap().loginuid, 0);
    }
}
