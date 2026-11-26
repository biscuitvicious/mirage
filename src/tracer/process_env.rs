use std::{
    collections::{HashMap, HashSet},
    ffi::OsString,
    ops::RangeInclusive,
    path::PathBuf,
};

use nix::unistd::Pid;

use crate::config::IdentityConfig;

use super::memory::scratch::TracerScratchArea;

/// Per-process environment shared by all threads in a thread group.
///
/// Holds persistent state that is shared across threads via
/// `Arc<RefCell<ProcessEnvironment>>`. This mirrors Linux semantics where
/// `CLONE_FS` shares CWD and `CLONE_FILES` shares the FD table.
///
/// # Design Decisions
///
/// - **`Arc<RefCell<...>>`**: The tracer is single-threaded, so `RefCell` is
///   sufficient (no `Mutex` needed). `Arc` enables shared ownership between
///   parent and child threads.
/// - **Fork vs thread**: On fork, a deep copy is created via `inherit_from()`.
///   On thread clone (`CLONE_THREAD`), the same `Arc` is cloned — all threads
///   share the same env.
/// - **What's NOT here**: Per-syscall working state lives in `WorkState`, not
///   here.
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
    /// Virtual host name (`utsname.nodename`). Mutable via `sethostname`.
    pub hostname: OsString,
    /// Virtual NIS domain name (`utsname.domainname`). `None` passes the
    /// kernel's value through; mutable via `setdomainname`.
    pub domainname: Option<OsString>,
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
            hostname: identity.hostname.clone(),
            domainname: identity.domainname.clone(),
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
            // Fork semantics: the child keeps the name in effect at fork time,
            // like a real fork inside a UTS namespace.
            hostname: parent.hostname.clone(),
            domainname: parent.domainname.clone(),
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
            groups: cfg.groups.clone(),
        }
    }
}

/// Mutable virtual identity state for a tracee process.
///
/// Initialized from `IdentityConfig` at process creation, but can be mutated
/// by `setuid`/`setgid`/`setgroups` handlers so that `getuid`/`getgid` return
/// the *current* virtual identity, not just the startup default.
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
    fn test_uts_names_seeded_and_inherited() {
        let mut identity = test_identity();
        identity.hostname = OsString::from("build-01");
        identity.domainname = Some(OsString::from("lab.example"));

        let env = ProcessEnvironment::new(&identity);
        assert_eq!(env.hostname, OsString::from("build-01"));
        assert_eq!(env.domainname.as_deref(), Some(OsStr::new("lab.example")));

        let child = ProcessEnvironment::inherit_from(&env);
        assert_eq!(child.hostname, env.hostname);
        assert_eq!(child.domainname, env.domainname);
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
