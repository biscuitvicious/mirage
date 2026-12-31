//! Bidirectional virtual PID/TID/TGID/PPID/PGID/SID map for `--init` mode.
//!
//! Shared across every thread and process in one `--init` guest tree via
//! `Shared<PidMap>`. The root guest process is registered at bootstrap with
//! virtual PID `1` (`tgid = 1`, `ppid = 0`, `pgid = 1`, `sid = 1`). All
//! subsequent guest TIDs/PIDs are allocated monotonically starting at `2` and
//! are never reused, preventing ABA aliasing on delayed signals, `wait4`, or
//! stale `/proc` lookups.

use std::collections::{BTreeSet, HashMap, VecDeque};

use nix::errno::Errno;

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
    /// Whether this process has called `execve` since its last `fork`/`clone`
    /// (used to reject post-`execve` child `setpgid` with `EACCES`).
    pub has_execed: bool,
    /// Current lifecycle state of this thread.
    pub state: ThreadState,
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
            tty_fg_pgids: HashMap::new(),
            pending_fanout_senders: HashMap::new(),
        }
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
                has_execed: parent.has_execed,
                state: ThreadState::Alive,
            }
        } else {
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
                has_execed: false,
                state: ThreadState::Alive,
            }
        };

        self.by_host.insert(child_host_tid, entry);
        self.by_guest.insert(guest_tid, child_host_tid);
        entry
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
        for entry in self.by_host.values_mut() {
            if entry.host_tgid == host_tgid {
                entry.virtual_euid = euid;
                entry.virtual_egid = egid;
            }
        }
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

    /// Returns deduplicated, sorted `guest_tgid`s of all processes that have at
    /// least one [`ThreadState::Alive`] thread (for `/proc` readdir filtering).
    pub fn live_guest_tgids(&self) -> Vec<i32> {
        self.by_host
            .values()
            .filter(|e| e.state == ThreadState::Alive)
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
    /// [`ThreadState::Alive`], or it is a thread-group leader whose process
    /// still has at least one alive sibling thread.
    pub fn lookup_proc_entry(&self, guest_pid: i32) -> Option<PidEntry> {
        let entry = self.get_by_guest(guest_pid)?;
        if entry.state == ThreadState::Alive {
            return Some(entry);
        }
        (entry.host_tid == entry.host_tgid
            && self
                .by_host
                .values()
                .any(|e| e.guest_tgid == entry.guest_tgid && e.state == ThreadState::Alive))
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
    /// threads of `host_tgid` and ensures the TGID leader entry is marked
    /// [`ThreadState::Alive`] (covering non-leader `execve` via `de_thread()`
    /// even if the original leader had already called `pthread_exit`).
    pub fn on_exec(&mut self, host_tgid: i32) {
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
        }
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

        map.on_exec(200);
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

        // Once final thread exits, process disappears from /proc queries.
        map.mark_exited(201);
        assert_eq!(map.lookup_proc_entry(child.guest_tid), None);
        assert_eq!(map.live_guest_tgids(), vec![1]);
        assert_eq!(
            map.live_guest_tids_in_tgid(child.guest_tgid),
            Vec::<i32>::new()
        );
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
        map.on_exec(300);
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
}
