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

/// Filesystem context shared across `CLONE_FS`.
#[derive(Clone, Debug)]
pub struct FsState {
    /// Current working directory from the guest's perspective.
    pub cwd: PathBuf,
    /// Whether the CWD has been explicitly modified by this process.
    pub cwd_dirty: bool,
}

impl FsState {
    pub fn new() -> Self {
        Self {
            cwd: PathBuf::from("/"),
            cwd_dirty: false,
        }
    }

    pub fn fork_clone(&self) -> Self {
        Self {
            cwd: self.cwd.clone(),
            cwd_dirty: false,
        }
    }
}

impl Default for FsState {
    fn default() -> Self {
        Self::new()
    }
}

/// File descriptor table shared across `CLONE_FILES` and unshared via
/// `close_range(..., CLOSE_RANGE_UNSHARE)`.
#[derive(Clone, Debug, Default)]
pub struct FdTable {
    /// Maps FD numbers to guest paths for path FDs. Populated at FD creation
    /// (open/openat/openat2/creat, dup family, inherited FDs at bootstrap) and
    /// used to resolve dirfd arguments in `*at` syscalls and synthesize
    /// `/proc/self/fd/N` readlinks without backwards-resolving host paths.
    pub fd_paths: HashMap<u64, PathBuf>,
    /// Set of FDs that are synthetic (created by Mirage for virtual ancestors).
    /// These FDs don't correspond to real kernel FDs and must be handled
    /// specially.
    pub synthetic_fds: HashSet<u64>,
    /// Tracks FDs that have been modified (opened, closed, duped) by this
    /// process.
    pub fd_dirty: HashSet<u64>,
    /// Merged ranges of dirty FDs for efficient close_range handling.
    pub fd_dirty_ranges: Vec<RangeInclusive<u64>>,
}

impl FdTable {
    pub fn fork_clone(&self) -> Self {
        Self {
            fd_paths: self.fd_paths.clone(),
            synthetic_fds: self.synthetic_fds.clone(),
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
}

/// Address-space state shared across `CLONE_VM` / `vfork` and replaced with a
/// fresh `MmState` on `execve`.
#[derive(Clone, Debug, Default)]
pub struct MmState {
    /// Tracer scratch area: an mmap'd region in the tracee's address space used
    /// for path rewriting and other memory operations.
    pub scratch_area: Option<TracerScratchArea>,
    pub pending_scratch_area: Option<Pid>,
    /// Guest path of the currently executed binary. Set on successful execve;
    /// used to synthesize `/proc/self/exe` readlink results without
    /// backwards-resolving the host path.
    pub exe_guest_path: Option<PathBuf>,
}

impl MmState {
    /// Clones address-space metadata for a `fork()` child (non-`CLONE_VM`).
    ///
    /// The child inherits the CoW-mapped scratch page at the same virtual
    /// address, but gets a brand-new `TracerScratchArea` free-list so parent
    /// and child allocations never alias each other's free-list.
    pub fn fork_clone(&self) -> Self {
        Self {
            scratch_area: self
                .scratch_area
                .as_ref()
                .map(|s| TracerScratchArea::new(s.orig)),
            pending_scratch_area: None,
            exe_guest_path: self.exe_guest_path.clone(),
        }
    }
}

/// Per-thread handle to independently shareable process sub-resources.
///
/// Directly mirrors Linux `task_struct` resource sharing:
/// - `fs` (`cwd`): shared iff `CLONE_FS`
/// - `files` (`fd_paths`, `synthetic_fds`): shared iff `CLONE_FILES` (unshared on
///   `CLOSE_RANGE_UNSHARE`)
/// - `mm` (`scratch_area`, `exe_guest_path`): shared iff `CLONE_VM` / `vfork` (replaced on
///   `execve`)
/// - `identity`, `rlimits`: shared iff `CLONE_THREAD`
/// - `uts`: shared across `fork`/`clone` like a Linux UTS namespace
///
/// Per-syscall working state lives in `WorkState`, not here.
#[derive(Clone, Debug)]
pub struct ProcessEnvironment {
    pub fs: Shared<FsState>,
    pub files: Shared<FdTable>,
    pub mm: Shared<MmState>,
    pub identity: Shared<VirtualIdentity>,
    pub rlimits: Shared<VirtualResourceLimits>,
    pub uts: Shared<UtsState>,
}

impl ProcessEnvironment {
    pub fn new(identity: &IdentityConfig) -> Self {
        ProcessEnvironment {
            fs: Shared::new(FsState::new()),
            files: Shared::new(FdTable::default()),
            mm: Shared::new(MmState::default()),
            identity: Shared::new(VirtualIdentity::from(identity)),
            rlimits: Shared::new(VirtualResourceLimits::new()),
            uts: Shared::new(UtsState::new(
                identity.hostname.clone(),
                identity.domainname.clone(),
            )),
        }
    }

    /// Convenience helper returning a cloned copy of the guest CWD.
    pub fn cwd(&self) -> PathBuf {
        self.fs.lock().cwd.clone()
    }

    /// Builds the child's `ProcessEnvironment` according to Linux `clone(2)` /
    /// `clone3(2)` flags, decoupling `CLONE_VM`/`CLONE_VFORK`, `CLONE_FS`,
    /// `CLONE_FILES`, and `CLONE_THREAD`.
    pub fn clone_for_child(&self, flags: u64) -> Self {
        let is_thread = (flags & libc::CLONE_THREAD as u64) != 0;
        let share_vm = (flags & (libc::CLONE_VM | libc::CLONE_VFORK) as u64) != 0;
        let share_fs = (flags & libc::CLONE_FS as u64) != 0;
        let share_files = (flags & libc::CLONE_FILES as u64) != 0;

        let mm = if share_vm {
            self.mm.clone()
        } else {
            Shared::new(self.mm.lock().fork_clone())
        };
        let fs = if share_fs {
            self.fs.clone()
        } else {
            Shared::new(self.fs.lock().fork_clone())
        };
        let files = if share_files {
            self.files.clone()
        } else {
            Shared::new(self.files.lock().fork_clone())
        };
        let identity = if is_thread {
            self.identity.clone()
        } else {
            Shared::new(self.identity.lock().clone())
        };
        let rlimits = if is_thread {
            self.rlimits.clone()
        } else {
            Shared::new(self.rlimits.lock().clone())
        };

        Self {
            fs,
            files,
            mm,
            identity,
            rlimits,
            uts: self.uts.clone(),
        }
    }

    /// Creates a forked child environment (`flags == 0`).
    pub fn inherit_from(parent: &Self) -> Self {
        parent.clone_for_child(0)
    }

    /// Unshares this thread's FD table (`close_range(..., CLOSE_RANGE_UNSHARE)`
    /// or `unshare(CLONE_FILES)`) without affecting sibling threads.
    pub fn unshare_files(&mut self) {
        let cloned = self.files.lock().clone();
        self.files = Shared::new(cloned);
    }

    /// Replaces this thread's address-space state on `PTRACE_EVENT_EXEC`.
    /// Detaching into a fresh `Shared<MmState>` ensures a `vfork()` child
    /// calling `execve()` never clobbers its parent's `TracerScratchArea`.
    pub fn reset_mm_for_exec(&mut self) {
        self.mm = Shared::new(MmState::default());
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
        let env = ProcessEnvironment::new(&test_identity());
        let mut files = env.files.lock();
        files.add_dirty_range(100, u64::MAX);
        assert!(files.is_fd_dirty(100));
        assert!(files.is_fd_dirty(1000));
        assert!(files.is_fd_dirty(u64::MAX));
        assert!(!files.is_fd_dirty(99));
    }

    #[test]
    fn test_is_fd_dirty_ranges() {
        let env = ProcessEnvironment::new(&test_identity());
        let mut files = env.files.lock();
        files.add_dirty_range(10, 20);
        assert!(files.is_fd_dirty(10));
        assert!(files.is_fd_dirty(15));
        assert!(files.is_fd_dirty(20));
        assert!(!files.is_fd_dirty(9));
        assert!(!files.is_fd_dirty(21));
    }

    #[test]
    fn test_add_dirty_range_merging() {
        let env = ProcessEnvironment::new(&test_identity());
        let mut files = env.files.lock();
        files.add_dirty_range(10, 20);
        files.add_dirty_range(21, 30);
        assert_eq!(files.fd_dirty_ranges.len(), 1);
        assert_eq!(files.fd_dirty_ranges[0], 10..=30);

        files.add_dirty_range(5, 9);
        assert_eq!(files.fd_dirty_ranges.len(), 1);
        assert_eq!(files.fd_dirty_ranges[0], 5..=30);
    }

    #[test]
    fn test_clone_for_child_decouples_vm_fs_files_thread_and_unshare() {
        use crate::tracee::memory::RemoteBuffer;

        let parent = ProcessEnvironment::new(&test_identity());
        parent.fs.lock().cwd = PathBuf::from("/parent");
        parent
            .files
            .lock()
            .fd_paths
            .insert(3, PathBuf::from("/parent/file"));
        parent.mm.lock().scratch_area =
            Some(TracerScratchArea::new(RemoteBuffer::new(0x7000_0000, 4096)));

        // 1. fork (flags = 0): independent scratch free-list, fs, files, identity; shared uts.
        let forked = parent.clone_for_child(0);
        let p_alloc = parent
            .mm
            .lock()
            .scratch_area
            .as_ref()
            .unwrap()
            .allocate(256)
            .unwrap();
        let f_alloc = forked
            .mm
            .lock()
            .scratch_area
            .as_ref()
            .unwrap()
            .allocate(256)
            .unwrap();
        // Both allocate from the start of their own CoW page without aliasing free-lists.
        assert_eq!(p_alloc.addr(), f_alloc.addr());
        forked.fs.lock().cwd = PathBuf::from("/forked");
        assert_eq!(parent.cwd(), PathBuf::from("/parent"));
        forked.files.lock().fd_paths.remove(&3);
        assert!(parent.files.lock().fd_paths.contains_key(&3));
        drop(p_alloc);
        drop(f_alloc);

        // 2. vfork (CLONE_VM | CLONE_VFORK): shares mm, independent fs/files; exec detaches mm.
        let mut vforked = parent.clone_for_child((libc::CLONE_VM | libc::CLONE_VFORK) as u64);
        let p_alloc = parent
            .mm
            .lock()
            .scratch_area
            .as_ref()
            .unwrap()
            .allocate(256)
            .unwrap();
        let v_alloc = vforked
            .mm
            .lock()
            .scratch_area
            .as_ref()
            .unwrap()
            .allocate(256)
            .unwrap();
        assert_ne!(
            p_alloc.addr(),
            v_alloc.addr(),
            "CLONE_VM must share scratch allocator so concurrent slices do not collide"
        );
        drop(p_alloc);
        drop(v_alloc);
        vforked.reset_mm_for_exec();
        assert!(vforked.mm.lock().scratch_area.is_none());
        assert!(
            parent.mm.lock().scratch_area.is_some(),
            "vfork child execve must not wipe parent scratch_area"
        );

        // 3. CLONE_FILES without CLONE_THREAD shares only files; CLONE_FS shares only fs.
        let files_only = parent.clone_for_child(libc::CLONE_FILES as u64);
        files_only
            .files
            .lock()
            .fd_paths
            .insert(9, PathBuf::from("/shared_fd"));
        assert_eq!(
            parent.files.lock().fd_paths.get(&9),
            Some(&PathBuf::from("/shared_fd"))
        );
        files_only.fs.lock().cwd = PathBuf::from("/isolated_cwd");
        assert_eq!(parent.cwd(), PathBuf::from("/parent"));

        let fs_only = parent.clone_for_child(libc::CLONE_FS as u64);
        fs_only.fs.lock().cwd = PathBuf::from("/shared_cwd");
        assert_eq!(parent.cwd(), PathBuf::from("/shared_cwd"));
        fs_only.files.lock().fd_paths.remove(&9);
        assert!(parent.files.lock().fd_paths.contains_key(&9));

        // 4. Thread clone + CLOSE_RANGE_UNSHARE detaches only the calling thread's files.
        let mut thr = parent.clone_for_child(
            (libc::CLONE_VM | libc::CLONE_FS | libc::CLONE_FILES | libc::CLONE_THREAD) as u64,
        );
        thr.unshare_files();
        thr.files.lock().fd_paths.remove(&3);
        assert!(
            parent.files.lock().fd_paths.contains_key(&3),
            "unshare_files must not mutate sibling thread's FD table"
        );
    }
}
