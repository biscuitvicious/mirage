use std::{
    collections::{HashMap, HashSet},
    ffi::OsString,
    fs::File,
    io::{Read, Seek, SeekFrom},
    ops::RangeInclusive,
    os::unix::ffi::OsStringExt,
    path::PathBuf,
};

use nix::unistd::Pid;

use crate::config::{IdentityConfig, MAX_UTS_NAME_LEN};

use super::{memory::scratch::TracerScratchArea, shared::Shared};

/// Which virtual UTS field a syscall or `/proc/sys/kernel/*` file targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UtsField {
    Hostname,
    Domainname,
}

/// An open writable backing file for `/proc/sys/kernel/{hostname,domainname}`.
///
/// Tracks every `(tgid, fd)` currently referencing this open file description
/// (across `dup*`/`F_DUPFD*` and `fork`) so shell redirections like
/// `echo foo > /proc/sys/kernel/hostname` (`open` → `dup2(fd, 1)` → `close(fd)`
/// → `write(1, ...)`) keep flushing until the last descriptor closes.
#[derive(Debug)]
pub struct PendingUtsWrite {
    fds: HashSet<(i32, u64)>,
    field: UtsField,
    file: File,
    last_bytes: Vec<u8>,
}

/// Virtual UTS namespace state shared across a Mirage root's process tree.
///
/// Mirrors a Linux `struct uts_namespace`: `fork()` inherits the same
/// `Shared<UtsState>`, so `sethostname`/`setdomainname` and writes to
/// `/proc/sys/kernel/{hostname,domainname}` from any process are immediately
/// visible to `uname(2)` and `/proc/sys/kernel/*` reads across the tree.
#[derive(Debug)]
pub struct UtsState {
    pub hostname: OsString,
    pub domainname: Option<OsString>,
    pending_writes: Vec<PendingUtsWrite>,
}

impl UtsState {
    pub fn new(hostname: OsString, domainname: Option<OsString>) -> Self {
        Self {
            hostname,
            domainname,
            pending_writes: Vec::new(),
        }
    }

    pub fn register_pending_write(
        &mut self,
        tgid: i32,
        fd: u64,
        field: UtsField,
        file: File,
        initial_bytes: Vec<u8>,
    ) {
        let mut fds = HashSet::new();
        fds.insert((tgid, fd));
        self.pending_writes.push(PendingUtsWrite {
            fds,
            field,
            file,
            last_bytes: initial_bytes,
        });
    }

    /// Reads every open writable `/proc/sys/kernel/{hostname,domainname}`
    /// backing file and applies any newly written valid UTS name.
    pub fn flush_pending_writes(&mut self) {
        const MAX_READ: u64 = 4096;
        for entry in &mut self.pending_writes {
            if entry.file.seek(SeekFrom::Start(0)).is_err() {
                continue;
            }
            let mut bytes = Vec::new();
            if (&entry.file)
                .take(MAX_READ)
                .read_to_end(&mut bytes)
                .is_err()
            {
                continue;
            }
            if bytes == entry.last_bytes {
                continue;
            }
            // Match Linux `proc_dostring`/`proc_do_uts_string`: truncate at
            // first NUL, strip a single trailing newline, and accept names
            // within the 64-byte UTS budget.
            let nul_end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            let mut slice = &bytes[..nul_end];
            if let Some(stripped) = slice.strip_suffix(b"\n") {
                slice = stripped;
            }
            if slice.len() <= MAX_UTS_NAME_LEN {
                let name = OsString::from_vec(slice.to_vec());
                match entry.field {
                    UtsField::Hostname => self.hostname = name,
                    UtsField::Domainname => self.domainname = Some(name),
                }
            }
            entry.last_bytes = bytes;
        }
    }

    pub fn uts_snapshot(&mut self) -> (OsString, Option<OsString>) {
        self.flush_pending_writes();
        (self.hostname.clone(), self.domainname.clone())
    }

    pub fn set_hostname(&mut self, name: OsString) {
        self.flush_pending_writes();
        self.hostname = name;
    }

    pub fn set_domainname(&mut self, name: OsString) {
        self.flush_pending_writes();
        self.domainname = Some(name);
    }

    pub fn dup_pending_fd(&mut self, tgid: i32, old_fd: u64, new_fd: u64) {
        if old_fd == new_fd {
            return;
        }
        self.flush_pending_writes();
        let mut duplicated_idx = None;
        for (i, entry) in self.pending_writes.iter_mut().enumerate() {
            if entry.fds.contains(&(tgid, old_fd)) {
                duplicated_idx = Some(i);
            } else {
                entry.fds.remove(&(tgid, new_fd));
            }
        }
        if let Some(i) = duplicated_idx {
            self.pending_writes[i].fds.insert((tgid, new_fd));
        }
        self.pending_writes.retain(|e| !e.fds.is_empty());
    }

    pub fn fork_pending_fds(&mut self, parent_tgid: i32, child_tgid: i32) {
        for entry in &mut self.pending_writes {
            let inherited: Vec<u64> = entry
                .fds
                .iter()
                .filter_map(|&(t, fd)| (t == parent_tgid).then_some(fd))
                .collect();
            for fd in inherited {
                entry.fds.insert((child_tgid, fd));
            }
        }
    }

    pub fn close_pending_fd(&mut self, tgid: i32, fd: u64) {
        if self.pending_writes.is_empty() {
            return;
        }
        self.flush_pending_writes();
        for entry in &mut self.pending_writes {
            entry.fds.remove(&(tgid, fd));
        }
        self.pending_writes.retain(|e| !e.fds.is_empty());
    }

    pub fn close_pending_range(&mut self, tgid: i32, first: u64, last: u64) {
        if self.pending_writes.is_empty() {
            return;
        }
        self.flush_pending_writes();
        for entry in &mut self.pending_writes {
            entry
                .fds
                .retain(|&(t, fd)| t != tgid || fd < first || fd > last);
        }
        self.pending_writes.retain(|e| !e.fds.is_empty());
    }

    pub fn close_pending_tgid(&mut self, tgid: i32) {
        if self.pending_writes.is_empty() {
            return;
        }
        self.flush_pending_writes();
        for entry in &mut self.pending_writes {
            entry.fds.retain(|&(t, _)| t != tgid);
        }
        self.pending_writes.retain(|e| !e.fds.is_empty());
    }
}

/// Per-process environment shared by all threads in a thread group.
///
/// Holds persistent state that is shared across threads via
/// `Arc<RefCell<ProcessEnvironment>>`. This mirrors Linux semantics where
/// `CLONE_FS` shares CWD and `CLONE_FILES` shares the FD table.
///
/// # Design Decisions
///
/// - **`Arc<RefCell<...>>`**: The tracer is single-threaded, so `RefCell` is sufficient (no `Mutex`
///   needed). `Arc` enables shared ownership between parent and child threads.
/// - **Fork vs thread**: On fork, a deep copy is created via `inherit_from()`. On thread clone
///   (`CLONE_THREAD`), the same `Arc` is cloned — all threads share the same env.
/// - **What's NOT here**: Per-syscall working state lives in `WorkState`, not here.
#[derive(Debug)]
pub struct ProcessEnvironment {
    /// Current working directory from the guest's perspective.
    pub cwd: PathBuf,
    /// Maps FD numbers to guest paths for path FDs. Populated at FD creation
    /// (open/openat/openat2/creat, dup family, inherited FDs at bootstrap) and
    /// used to resolve dirfd arguments in `*at` syscalls and synthesize
    /// `/proc/self/fd/N` readlinks without backwards-resolving host paths.
    pub fd_paths: HashMap<u64, PathBuf>,
    /// Guest path of the currently executed binary. Set on successful execve;
    /// used to synthesize `/proc/self/exe` readlink results without
    /// backwards-resolving the host path.
    pub exe_guest_path: Option<PathBuf>,
    /// Set of FDs that are synthetic (created by Mirage for virtual ancestors).
    /// These FDs don't correspond to real kernel FDs and must be handled
    /// specially.
    pub synthetic_fds: HashSet<u64>,
    /// Tracer scratch area: an mmap'd region in the tracee's address space used
    /// for path rewriting and other memory operations. Shared across
    /// threads because `CLONE_VM` means they share the same address space.
    pub scratch_area: Option<TracerScratchArea>,
    pub pending_scratch_area: Option<Pid>,
    /// Whether the CWD has been explicitly modified by this process.
    /// Used to prevent late parent state inheritance from overwriting a child's
    /// changes in the fork/clone race condition.
    pub cwd_dirty: bool,
    /// Tracks FDs that have been modified (opened, closed, duped) by this
    /// process. Used to prevent late parent state inheritance from
    /// overwriting a child's changes.
    pub fd_dirty: HashSet<u64>,
    /// Merged ranges of dirty FDs for efficient close_range handling.
    pub fd_dirty_ranges: Vec<RangeInclusive<u64>>,
    /// Current virtual identity. Mutable via `setuid`/`setgid`/`setgroups`
    /// handlers.
    pub virtual_identity: VirtualIdentity,
    /// Virtual UTS namespace state (`hostname`, `domainname`, and open
    /// writable `/proc/sys/kernel/{hostname,domainname}` backing files).
    /// Shared across `fork()` like a real Linux UTS namespace.
    pub uts: Shared<UtsState>,
    /// Current virtual resource limits. Mutable via `setrlimit`/`prlimit64`
    /// handlers.
    pub virtual_resource_limits: VirtualResourceLimits,
}

impl ProcessEnvironment {
    pub fn new(identity: &IdentityConfig) -> Self {
        ProcessEnvironment {
            cwd: PathBuf::from("/"),
            fd_paths: HashMap::new(),
            exe_guest_path: None,
            synthetic_fds: HashSet::new(),
            scratch_area: None,
            pending_scratch_area: None,
            cwd_dirty: false,
            fd_dirty: HashSet::new(),
            fd_dirty_ranges: Vec::new(),
            virtual_identity: VirtualIdentity::from(identity),
            uts: Shared::new(UtsState::new(
                identity.hostname.clone(),
                identity.domainname.clone(),
            )),
            virtual_resource_limits: VirtualResourceLimits::new(),
        }
    }

    pub fn is_fd_dirty(&self, fd: u64) -> bool {
        self.fd_dirty.contains(&fd) || self.fd_dirty_ranges.iter().any(|r| r.contains(&fd))
    }

    pub fn add_dirty_range(&mut self, first: u64, last: u64) {
        if first > last {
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
    /// Only persistent state (CWD, FD paths, synthetic FDs, scratch area) is
    /// inherited. Dirty tracking is reset so the child can establish its
    /// own modification history.
    ///
    /// Returns a plain `ProcessEnvironment`; the caller wraps it in
    /// `Shared` (or assigns the shared env for `CLONE_THREAD` threads).
    pub fn inherit_from(parent: &Self) -> Self {
        Self {
            cwd: parent.cwd.clone(),
            fd_paths: parent.fd_paths.clone(),
            exe_guest_path: parent.exe_guest_path.clone(),
            synthetic_fds: parent.synthetic_fds.clone(),
            scratch_area: parent.scratch_area.clone(),
            pending_scratch_area: None,
            cwd_dirty: false,
            fd_dirty: HashSet::new(),
            fd_dirty_ranges: Vec::new(),
            virtual_identity: parent.virtual_identity.clone(),
            // Linux fork() stays in the same UTS namespace: parent and child
            // share the virtual UTS state.
            uts: parent.uts.clone(),
            virtual_resource_limits: parent.virtual_resource_limits.clone(),
        }
    }
}

impl From<&IdentityConfig> for VirtualIdentity {
    fn from(cfg: &IdentityConfig) -> Self {
        Self {
            uid: cfg.uid,
            gid: cfg.gid,
            euid: cfg.euid,
            egid: cfg.egid,
            ruid: cfg.ruid,
            rgid: cfg.rgid,
            suid: cfg.suid,
            sgid: cfg.sgid,
            fsuid: cfg.euid,
            fsgid: cfg.egid,
            groups: cfg.groups.clone(),
        }
    }
}

/// Mutable virtual identity state for a tracee process.
///
/// Initialized from `IdentityConfig` at process creation, but can be mutated
/// by `setuid`/`setgid`/`setgroups`/`setfsuid`/`setfsgid` handlers so that
/// credential queries return the *current* virtual identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualIdentity {
    /// Real user ID.
    pub uid: u32,
    /// Real group ID.
    pub gid: u32,
    /// Effective user ID.
    pub euid: u32,
    /// Effective group ID.
    pub egid: u32,
    /// Real user ID (as seen by setresuid).
    pub ruid: u32,
    /// Real group ID (as seen by setresgid).
    pub rgid: u32,
    /// Saved set-user-ID.
    pub suid: u32,
    /// Saved set-group-ID.
    pub sgid: u32,
    /// Filesystem user ID (mutable via `setfsuid`, synced to `euid` on `set*uid`).
    pub fsuid: u32,
    /// Filesystem group ID (mutable via `setfsgid`, synced to `egid` on `set*gid`).
    pub fsgid: u32,
    /// Supplementary group IDs.
    pub groups: Vec<u32>,
}

/// A single virtualized resource limit (soft and hard).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualResourceLimit {
    /// The current (soft) limit.
    pub cur: u64,
    /// The maximum (hard) limit.
    pub max: u64,
}

/// Container for all virtualized resource limits.
///
/// Limits not present in the map default to `RLIM_INFINITY`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct VirtualResourceLimits {
    /// Map of resource IDs (e.g., `RLIMIT_NOFILE`) to their virtual limits.
    pub limits: HashMap<i32, VirtualResourceLimit>,
}

impl VirtualResourceLimits {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, resource: i32) -> VirtualResourceLimit {
        self.limits
            .get(&resource)
            .cloned()
            .unwrap_or(VirtualResourceLimit {
                cur: libc::RLIM_INFINITY,
                max: libc::RLIM_INFINITY,
            })
    }

    pub fn set(&mut self, resource: i32, limit: VirtualResourceLimit) {
        self.limits.insert(resource, limit);
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::*;

    fn test_identity() -> IdentityConfig {
        IdentityConfig::from_host()
    }

    #[test]
    fn test_uts_names_seeded_and_shared_across_fork() {
        let mut identity = test_identity();
        identity.hostname = OsString::from("build-01");
        identity.domainname = Some(OsString::from("lab.example"));

        let env = ProcessEnvironment::new(&identity);
        assert_eq!(env.uts.lock().hostname, OsString::from("build-01"));
        assert_eq!(
            env.uts.lock().domainname.as_deref(),
            Some(OsStr::new("lab.example"))
        );

        let child = ProcessEnvironment::inherit_from(&env);
        child.uts.lock().set_hostname(OsString::from("child-host"));
        assert_eq!(env.uts.lock().hostname, OsString::from("child-host"));
        assert_eq!(
            child.uts.lock().domainname.as_deref(),
            Some(OsStr::new("lab.example"))
        );
    }

    #[test]
    fn test_uts_pending_write_edge_cases() {
        use std::io::Write;

        let mut uts = UtsState::new(OsString::from("initial"), None);

        // 1. Unmodified O_RDWR backing file must NOT overwrite hostname.
        let mut tf = tempfile::tempfile().unwrap();
        tf.write_all(b"initial\n").unwrap();
        let writer = tf.try_clone().unwrap();
        uts.register_pending_write(10, 3, UtsField::Hostname, tf, b"initial\n".to_vec());
        uts.set_hostname(OsString::from("via-sethostname"));
        assert_eq!(uts.uts_snapshot().0, OsString::from("via-sethostname"));

        // 2. Embedded NUL and >64-byte write handling.
        let mut writer = writer;
        writer.seek(SeekFrom::Start(0)).unwrap();
        writer.set_len(0).unwrap();
        writer.write_all(b"cut\0ignored\n").unwrap();
        assert_eq!(uts.uts_snapshot().0, OsString::from("cut"));

        let too_long = vec![b'x'; MAX_UTS_NAME_LEN + 1];
        writer.seek(SeekFrom::Start(0)).unwrap();
        writer.set_len(0).unwrap();
        writer.write_all(&too_long).unwrap();
        assert_eq!(
            uts.uts_snapshot().0,
            OsString::from("cut"),
            "over-64-byte write must not overwrite hostname"
        );

        // 3. dup2 + close original fd keeps tracking until duplicated fd closes,
        // and fork/tgid cleanup drops only the exiting process's references.
        uts.dup_pending_fd(10, 3, 3); // no-op self-dup
        uts.dup_pending_fd(10, 3, 1);
        uts.fork_pending_fds(10, 20);
        uts.close_pending_fd(10, 3);
        assert_eq!(uts.pending_writes.len(), 1);
        writer.seek(SeekFrom::Start(0)).unwrap();
        writer.set_len(0).unwrap();
        writer.write_all(b"after-dup\n").unwrap();
        uts.close_pending_range(10, 0, 2);
        // Child tgid 20 still holds fd 1 & 3, so entry remains until tgid 20 exits.
        assert_eq!(uts.pending_writes.len(), 1);
        assert_eq!(uts.hostname, OsString::from("after-dup"));
        uts.close_pending_tgid(20);
        assert!(uts.pending_writes.is_empty());

        // Fast-path no-ops when no pending writes exist.
        uts.close_pending_fd(10, 1);
        uts.close_pending_range(10, 0, 10);
        uts.close_pending_tgid(10);
    }

    #[test]
    fn test_add_dirty_range_max() {
        let mut env = ProcessEnvironment::new(&test_identity());
        env.add_dirty_range(100, u64::MAX);
        assert!(env.is_fd_dirty(100));
        assert!(env.is_fd_dirty(1000));
        assert!(env.is_fd_dirty(u64::MAX));
        assert!(!env.is_fd_dirty(99));
    }

    #[test]
    fn test_is_fd_dirty_ranges() {
        let mut env = ProcessEnvironment::new(&test_identity());
        env.add_dirty_range(10, 20);
        assert!(env.is_fd_dirty(10));
        assert!(env.is_fd_dirty(15));
        assert!(env.is_fd_dirty(20));
        assert!(!env.is_fd_dirty(9));
        assert!(!env.is_fd_dirty(21));
    }

    #[test]
    fn test_add_dirty_range_merging() {
        let mut env = ProcessEnvironment::new(&test_identity());
        env.add_dirty_range(10, 20);
        env.add_dirty_range(21, 30);
        assert_eq!(env.fd_dirty_ranges.len(), 1);
        assert_eq!(env.fd_dirty_ranges[0], 10..=30);

        env.add_dirty_range(5, 9);
        assert_eq!(env.fd_dirty_ranges.len(), 1);
        assert_eq!(env.fd_dirty_ranges[0], 5..=30);
    }
}
