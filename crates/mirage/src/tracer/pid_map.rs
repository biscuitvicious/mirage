//! Bidirectional virtual PID/TID/TGID/PPID/PGID/SID map for `--init` mode.
//!
//! Shared across every thread and process in one `--init` guest tree via
//! `Shared<PidMap>`. The root guest process is registered at bootstrap with
//! virtual PID `1` (`tgid = 1`, `ppid = 0`, `pgid = 1`, `sid = 1`). All
//! subsequent guest TIDs/PIDs are allocated monotonically starting at `2` and
//! are never reused, preventing ABA aliasing on delayed signals, `wait4`, or
//! stale `/proc` lookups.

use std::collections::{BTreeSet, HashMap, VecDeque};

/// Lifecycle state of a tracked guest thread/process entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadState {
    /// Currently running (or stopped in ptrace/group-stop) and addressable.
    Alive,
    /// Exited (`PTRACE_EVENT_EXIT` or reaped); kept for host→guest translation
    /// until replaced or pruned.
    Zombie,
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
    /// FIFO queue of original guest sender TGIDs for tracer-dispatched
    /// `kill(0 | -1 | -pgid, sig)` fan-outs, keyed by `(target_host_tgid, signo)`.
    /// Consumed when the target receives the signal from the tracer PID so
    /// `si_pid` reflects the real guest sender rather than `0`.
    pending_fanout_senders: HashMap<(i32, i32), VecDeque<i32>>,
}

impl PidMap {
    /// Creates a new `PidMap` rooted at `root_host_pid` mapped to guest PID `1`.
    pub fn new(root_host_pid: i32) -> Self {
        let root = PidEntry {
            host_tid: root_host_pid,
            host_tgid: root_host_pid,
            guest_tid: 1,
            guest_tgid: 1,
            guest_ppid: 0,
            guest_pgid: 1,
            guest_sid: 1,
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
                state: ThreadState::Alive,
            }
        };

        self.by_host.insert(child_host_tid, entry);
        self.by_guest.insert(guest_tid, child_host_tid);
        entry
    }

    /// Resolves a direct child `target_guest_pid` of `caller_host_tid` to its
    /// real `host_tid` (accepting both [`ThreadState::Alive`] and
    /// [`ThreadState::Zombie`] children).
    pub fn wait_child_host_tid(&self, caller_host_tid: i32, target_guest_pid: i32) -> Option<i32> {
        let caller = self.get_by_host(caller_host_tid)?;
        let target = self.get_by_guest(target_guest_pid)?;
        (target.guest_ppid == caller.guest_tgid && target.guest_tgid != caller.guest_tgid)
            .then_some(target.host_tid)
    }

    /// Returns `(matching_host_tids, all_children_match)` for direct process
    /// children of `caller_host_tid` whose virtual process group equals
    /// `target_guest_pgid`.
    ///
    /// `matching_host_tids` is deduplicated and sorted ascending.
    /// `all_children_match` is `true` iff `caller` has at least one direct
    /// process child and every direct process child belongs to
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
            if e.guest_ppid == caller.guest_tgid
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
        }
    }

    /// Marks `host_tid` as [`ThreadState::Zombie`]. If it was the last alive
    /// thread of a non-PID-1 process, reparents all alive children of that
    /// process to guest PID `1`.
    pub fn mark_exited(&mut self, host_tid: i32) {
        let (exiting_tgid, exiting_host_tgid) = match self.by_host.get_mut(&host_tid) {
            Some(entry) => {
                entry.state = ThreadState::Zombie;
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
}
