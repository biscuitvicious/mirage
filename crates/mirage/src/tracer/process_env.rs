use std::{
    collections::{HashMap, HashSet},
    ffi::OsString,
    fs::File,
    io::{Read, Seek, SeekFrom},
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
    /// Set of `(tgid, fd)` pairs currently referring to this open file
    /// description (tracked across `dup*`, `F_DUPFD*`, `close`, and `fork`).
    fds: HashSet<(i32, u64)>,
    /// Target UTS field updated when new bytes are observed.
    field: UtsField,
    /// Open handle to the backing temporary file shared with the guest.
    file: File,
    /// Last contents read from `file`, used to skip unchanged flushes.
    last_bytes: Vec<u8>,
}

/// Virtual UTS namespace state shared across a Mirage root's process tree.
///
/// Mirrors a Linux `struct uts_namespace`: `fork()` inherits the same
/// `Shared<UtsState>`, so `sethostname`/`setdomainname` and writes to
/// `/proc/sys/kernel/{hostname,domainname}` from any process are immediately
/// visible to `uname(2)` and `/proc/sys/kernel/*` reads across the tree.
static NEXT_UTS_NS_ID: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0xF000_0001);

pub(crate) fn next_uts_ns_id() -> u64 {
    NEXT_UTS_NS_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

#[derive(Debug)]
pub struct UtsState {
    /// Virtual UTS namespace identifier exposed by `/proc/<pid>/ns/uts`.
    pub ns_id: u64,
    /// Current virtual hostname (reported by `uname` and `/proc/sys/kernel/hostname`).
    pub hostname: OsString,
    /// Optional virtual NIS domainname (reported by `uname` and `/proc/sys/kernel/domainname`).
    pub domainname: Option<OsString>,
    /// Open writable `/proc/sys/kernel/{hostname,domainname}` backing files
    /// polled on UTS reads, updates, and descriptor closes.
    pending_writes: Vec<PendingUtsWrite>,
}

impl UtsState {
    pub fn new(hostname: OsString, domainname: Option<OsString>) -> Self {
        Self {
            ns_id: next_uts_ns_id(),
            hostname,
            domainname,
            pending_writes: Vec::new(),
        }
    }

    /// Creates an isolated UTS namespace snapshot with a distinct `ns_id`.
    pub fn clone_for_new_namespace(&self) -> Self {
        Self {
            ns_id: next_uts_ns_id(),
            hostname: self.hostname.clone(),
            domainname: self.domainname.clone(),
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
    /// Effective virtual root directory (`"/"` outside `chroot(2)`).
    pub root: PathBuf,
}

impl FsState {
    pub fn new() -> Self {
        Self {
            cwd: PathBuf::from("/"),
            root: PathBuf::from("/"),
        }
    }

    pub fn fork_clone(&self) -> Self {
        Self {
            cwd: self.cwd.clone(),
            root: self.root.clone(),
        }
    }

    /// Updates `cwd` and `root` after a successful rename (`old -> new`),
    /// `MS_MOVE`, or `RENAME_EXCHANGE` (`old <-> new`), including descendant paths.
    pub fn apply_rename(&mut self, old: &std::path::Path, new: &std::path::Path, exchange: bool) {
        rewrite_path_for_rename(&mut self.cwd, old, new, exchange);
        rewrite_path_for_rename(&mut self.root, old, new, exchange);
    }
}

/// Rewrites `path` if it equals or descends from `old` (or swaps `old` <-> `new`
/// when `exchange` is true). Uses `Path::strip_prefix` so component boundaries
/// are respected (`/a/bc` is never matched by `/a/b`).
pub(crate) fn rewrite_path_for_rename(
    path: &mut PathBuf,
    old: &std::path::Path,
    new: &std::path::Path,
    exchange: bool,
) {
    if let Ok(rel) = path.strip_prefix(old) {
        *path = if rel.as_os_str().is_empty() {
            new.to_path_buf()
        } else {
            new.join(rel)
        };
    } else if exchange && let Ok(rel) = path.strip_prefix(new) {
        *path = if rel.as_os_str().is_empty() {
            old.to_path_buf()
        } else {
            old.join(rel)
        };
    }
}

impl Default for FsState {
    fn default() -> Self {
        Self::new()
    }
}

/// Configuration state for a virtual filesystem context FD opened by
/// `fsopen(2)` and configured via `fsconfig(2)`.
#[derive(Clone, Debug)]
pub struct FsContextState {
    /// Requested filesystem type name (e.g. `b"tmpfs"`, `b"ramfs"`, `b"overlay"`).
    pub fstype: Vec<u8>,
    /// Optional `source` parameter passed via `fsconfig`.
    pub source: Option<Vec<u8>>,
    /// Optional root directory mode bits (octal, masked to `0o7777`).
    pub mode: Option<u32>,
    /// Whether `ro` was requested via `fsconfig`.
    pub read_only: bool,
    /// Overlay `lowerdir` / `lowerdir+` entries in mount-option order.
    pub lowerdirs: Vec<Vec<u8>>,
    /// Overlay `upperdir` path bytes.
    pub upperdir: Option<Vec<u8>>,
    /// Overlay `workdir` path bytes.
    pub workdir: Option<Vec<u8>>,
    /// Whether `FSCONFIG_CMD_CREATE` / `FSCONFIG_CMD_CREATE_EXCL` has succeeded.
    pub created: bool,
    /// Whether `fsmount(2)` has already produced a detached mount FD from this context.
    pub mounted: bool,
}

/// Shared state for a detached virtual mount FD returned by `fsmount(2)` (and
/// any sub-FDs opened relative to it prior to `move_mount(2)`).
#[derive(Debug)]
pub struct DetachedMountState {
    /// Prepared virtual filesystem backend (anchored at placeholder `"/"` until attached).
    pub fs: Box<dyn super::vfs::Filesystem>,
    /// Host backing root directory when host-backed (e.g. `ScratchFilesystem` tempdir).
    pub host_root: Option<PathBuf>,
    /// Effective read-only flag for this detached mount.
    pub read_only: bool,
    /// Optional mount propagation state set via `mount_setattr(2)` prior to attach.
    pub propagation: Option<super::vfs::mount::MountPropagation>,
    /// Guest path where this detached mount was attached by `move_mount(2)`, if any.
    pub attached_at: Option<PathBuf>,
    /// Whether this detached mount is a `cgroup2` filesystem requiring `PidMap` sync on attach.
    pub is_cgroup2: bool,
}

/// Per-FD metadata for the virtualized Linux fd-mount API (`fsopen`/`fsmount`).
#[derive(Clone, Debug)]
pub enum MountApiFd {
    /// Filesystem configuration context created by `fsopen(2)`.
    FsContext(Shared<FsContextState>),
    /// Detached mount root created by `fsmount(2)`.
    DetachedMount(Shared<DetachedMountState>),
    /// File or directory FD opened relative to an unattached detached mount.
    DetachedSubFd {
        /// Shared detached mount state.
        mount: Shared<DetachedMountState>,
        /// Clamped relative path inside the detached mount root.
        rel_path: PathBuf,
    },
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
    /// Set of kernel-backed synthetic FDs for purely virtual entries (virtual
    /// directories backed by `/dev/null` with `O_DIRECTORY` stripped and
    /// `fchdir` suppressed; virtual files backed by `memfd`/temp file). These
    /// are real kernel FDs (so allocation, `dup*`, `fcntl`, `close`, and
    /// `O_CLOEXEC` are handled natively by the kernel), tagged here so
    /// `fstat`/`fstatfs`/`getdents`/`lseek`/`fchdir` synthesize virtual state.
    pub synthetic_fds: HashSet<u64>,
    /// Set of FDs known to have `FD_CLOEXEC` set (updated on `open*`, `dup3`,
    /// `fcntl(F_DUPFD_CLOEXEC | F_SETFD)`, and `close_range(CLOSE_RANGE_CLOEXEC)`).
    /// Pruned at `PTRACE_EVENT_EXEC`.
    pub cloexec_fds: HashSet<u64>,
    /// Per-FD shared open-file-description handles for virtualized directory
    /// streams (`getdents`/`getdents64`/`lseek`). Cloned (Arc refcount bump)
    /// across `dup*`/`F_DUPFD*` and `fork()` so duplicated directory FDs share
    /// read/seek offset as POSIX requires.
    pub dir_sessions: HashMap<u64, super::vfs::ReaddirSessionHandle>,
    /// Set of FDs opened with `O_PATH` (metadata-mutating FD syscalls like
    /// `fchmod`/`fchown`/`fsetxattr`/`utimensat(fd, NULL)` must fail `EBADF`).
    pub opath_fds: HashSet<u64>,
    /// Set of FDs whose guest path lived on a writable mount (or passthrough)
    /// at `open` time, so open-but-unlinked writable FDs succeed on
    /// `ftruncate`/`fchmod`/`fallocate` without hitting a whiteout `ENOENT`.
    pub writable_mount_fds: HashSet<u64>,
    /// Set of FDs opened `O_RDONLY` on an overlay read-only lower layer
    /// (requiring CoW protection on metadata-mutating FD syscalls).
    pub lower_overlay_fds: HashSet<u64>,
    /// Maps an `O_RDONLY` lower-layer FD to its copied-up upper host path once
    /// a metadata mutation (`fchmod`/`fsetxattr`/`utimensat(fd, NULL)`) has
    /// triggered CoW, keeping subsequent `fstat`/`statx`/`fgetxattr` coherent.
    pub copied_up_host: HashMap<u64, PathBuf>,
    /// Shared open-file-description handles tracking virtual PGID ownership set
    /// via `fcntl(F_SETOWN | F_SETOWN_EX)` in `--init` mode so `dup*`/`fork()`
    /// share ownership semantics identically to the Linux kernel.
    pub fd_pgrp_owners: HashMap<u64, Shared<Option<i32>>>,
    /// Per-FD metadata for virtualized `fsopen(2)`/`fsmount(2)` handles and
    /// sub-FDs opened relative to unattached detached mounts.
    pub mount_api_fds: HashMap<u64, MountApiFd>,
    /// Live backing `File` handles for open virtual `/proc/mounts` and
    /// `/proc/*/mountinfo` FDs so `lseek(fd, 0, SEEK_SET)` refreshes their
    /// contents with the current mount table (required by systemd's
    /// `bind_remount_recursive_with_mountinfo`).
    pub refreshable_virtual_files: HashMap<u64, Shared<std::fs::File>>,
    /// Per-epoll-FD shared open-file-description sets of virtually registered
    /// pollable virtual `/proc` FDs (whose kernel backing is a regular file or
    /// `memfd`, so real `epoll_ctl` returns `EPERM`).
    pub virtual_epoll_watches: HashMap<u64, Shared<HashSet<u64>>>,
}

impl FdTable {
    pub fn fork_clone(&self) -> Self {
        Self {
            fd_paths: self.fd_paths.clone(),
            synthetic_fds: self.synthetic_fds.clone(),
            cloexec_fds: self.cloexec_fds.clone(),
            dir_sessions: self.dir_sessions.clone(),
            opath_fds: self.opath_fds.clone(),
            writable_mount_fds: self.writable_mount_fds.clone(),
            lower_overlay_fds: self.lower_overlay_fds.clone(),
            copied_up_host: self.copied_up_host.clone(),
            fd_pgrp_owners: self.fd_pgrp_owners.clone(),
            mount_api_fds: self.mount_api_fds.clone(),
            refreshable_virtual_files: self.refreshable_virtual_files.clone(),
            virtual_epoll_watches: self.virtual_epoll_watches.clone(),
        }
    }

    pub fn close_fd(&mut self, fd: u64) {
        self.fd_paths.remove(&fd);
        self.synthetic_fds.remove(&fd);
        self.cloexec_fds.remove(&fd);
        self.dir_sessions.remove(&fd);
        self.opath_fds.remove(&fd);
        self.writable_mount_fds.remove(&fd);
        self.lower_overlay_fds.remove(&fd);
        self.copied_up_host.remove(&fd);
        self.fd_pgrp_owners.remove(&fd);
        self.mount_api_fds.remove(&fd);
        self.refreshable_virtual_files.remove(&fd);
        self.virtual_epoll_watches.remove(&fd);
        for set in self.virtual_epoll_watches.values() {
            set.lock().remove(&fd);
        }
    }

    /// Sets or clears the virtual PGID owner on `fd`'s open-file-description
    /// handle (updating the shared handle in place when already present).
    pub fn set_fd_pgrp_owner(&mut self, fd: u64, pgid: Option<i32>) {
        if let Some(handle) = self.fd_pgrp_owners.get(&fd) {
            *handle.lock() = pgid;
        } else if pgid.is_some() {
            self.fd_pgrp_owners.insert(fd, Shared::new(pgid));
        }
    }

    /// Returns the virtual PGID owner recorded on `fd`'s open-file-description
    /// handle, if any.
    pub fn fd_pgrp_owner(&self, fd: u64) -> Option<i32> {
        self.fd_pgrp_owners.get(&fd).and_then(|h| *h.lock())
    }

    pub fn set_cloexec(&mut self, fd: u64, cloexec: bool) {
        if cloexec {
            self.cloexec_fds.insert(fd);
        } else {
            self.cloexec_fds.remove(&fd);
        }
    }

    /// Updates FD table metadata for a successful `dup`/`dup2`/`dup3`/
    /// `fcntl(F_DUPFD*)`. When `is_dir` is true, shares the open-file-
    /// description `dir_sessions` handle between `old_fd` and `new_fd`;
    /// otherwise clears any stale `dir_sessions` entry on `new_fd` so
    /// overwriting a directory FD with a regular file FD never hijacks `lseek`.
    pub fn dup_fd(&mut self, old_fd: u64, new_fd: u64, cloexec: bool, is_dir: bool) {
        if new_fd == old_fd {
            return;
        }
        self.set_cloexec(new_fd, cloexec);

        for set in [
            &mut self.synthetic_fds,
            &mut self.opath_fds,
            &mut self.writable_mount_fds,
            &mut self.lower_overlay_fds,
        ] {
            if set.contains(&old_fd) {
                set.insert(new_fd);
            } else {
                set.remove(&new_fd);
            }
        }
        if let Some(host) = self.copied_up_host.get(&old_fd).cloned() {
            self.copied_up_host.insert(new_fd, host);
        } else {
            self.copied_up_host.remove(&new_fd);
        }

        if let Some(owner) = self.fd_pgrp_owners.get(&old_fd).cloned() {
            self.fd_pgrp_owners.insert(new_fd, owner);
        } else {
            self.fd_pgrp_owners.remove(&new_fd);
        }

        if let Some(mount_fd) = self.mount_api_fds.get(&old_fd).cloned() {
            self.mount_api_fds.insert(new_fd, mount_fd);
        } else {
            self.mount_api_fds.remove(&new_fd);
        }

        for set in self.virtual_epoll_watches.values() {
            set.lock().remove(&new_fd);
        }
        if let Some(w) = self.virtual_epoll_watches.get(&old_fd).cloned() {
            self.virtual_epoll_watches.insert(new_fd, w);
        } else {
            self.virtual_epoll_watches.remove(&new_fd);
        }

        if let Some(vf) = self.refreshable_virtual_files.get(&old_fd).cloned() {
            self.refreshable_virtual_files.insert(new_fd, vf);
        } else {
            self.refreshable_virtual_files.remove(&new_fd);
        }

        if let Some(p) = self.fd_paths.get(&old_fd).cloned() {
            self.fd_paths.insert(new_fd, p);
            if is_dir {
                let handle = self
                    .dir_sessions
                    .entry(old_fd)
                    .or_insert_with(|| Shared::new(None))
                    .clone();
                self.dir_sessions.insert(new_fd, handle);
            } else {
                self.dir_sessions.remove(&new_fd);
            }
        } else {
            self.fd_paths.remove(&new_fd);
            self.dir_sessions.remove(&new_fd);
        }
    }

    /// Returns (creating if absent) the shared open-file-description readdir
    /// handle for `fd`.
    pub fn dir_session_handle(&mut self, fd: u64) -> super::vfs::ReaddirSessionHandle {
        self.dir_sessions
            .entry(fd)
            .or_insert_with(|| Shared::new(None))
            .clone()
    }

    /// Updates tracked `fd_paths` after a successful rename (`old -> new`) or
    /// `RENAME_EXCHANGE` (`old <-> new`), including descendant paths.
    pub fn apply_rename(&mut self, old: &std::path::Path, new: &std::path::Path, exchange: bool) {
        for p in self.fd_paths.values_mut() {
            rewrite_path_for_rename(p, old, new, exchange);
        }
    }

    /// Prunes all FDs closed by `execve` (all tracked `cloexec_fds`, plus any
    /// tracked FD no longer present in `/proc/<pid>/fd` when readable) and
    /// returns the list of pruned FDs.
    pub fn prune_on_exec(&mut self, pid: Pid) -> Vec<u64> {
        let mut to_prune: HashSet<u64> = std::mem::take(&mut self.cloexec_fds);

        // Belt-and-suspenders reconciliation against `/proc/<pid>/fd`: catches
        // inherited/untraced `O_CLOEXEC` FDs that the kernel closed during exec.
        if let Ok(entries) = std::fs::read_dir(format!("/proc/{}/fd", pid.as_raw())) {
            let live: HashSet<u64> = entries
                .flatten()
                .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse::<u64>().ok()))
                .collect();
            for &fd in self
                .fd_paths
                .keys()
                .chain(self.synthetic_fds.iter())
                .chain(self.dir_sessions.keys())
                .chain(self.fd_pgrp_owners.keys())
                .chain(self.mount_api_fds.keys())
                .chain(self.refreshable_virtual_files.keys())
                .chain(self.virtual_epoll_watches.keys())
            {
                if !live.contains(&fd) {
                    to_prune.insert(fd);
                }
            }
        }

        let pruned: Vec<u64> = to_prune.into_iter().collect();
        for &fd in &pruned {
            self.close_fd(fd);
        }
        pruned
    }
}

/// Address-space state shared across `CLONE_VM` / `vfork` and replaced with a
/// fresh `MmState` on `execve`.
#[derive(Clone, Debug, Default)]
pub struct MmState {
    /// Tracer scratch area: an mmap'd region in the tracee's address space used
    /// for path rewriting and other memory operations.
    pub scratch_area: Option<TracerScratchArea>,
    /// PID of the thread currently injecting a scratch `mmap` (initial
    /// allocation or region growth) into this shared address space, if any.
    ///
    /// Acts as an address-space-wide lock: sibling threads sharing this
    /// `MmState` that need scratch memory while `Some(_)` are held stopped in
    /// `Hypervisor::scratch_held_threads` (`ThreadAction::HoldForScratch`) and
    /// re-dispatched once the owner finishes the `mmap` injection (or exits /
    /// fails and clears this field).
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
                .map(|s| TracerScratchArea::from_regions(&s.regions())),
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
    /// Filesystem context (`cwd`), shared iff `CLONE_FS` (unshared via `unshare(CLONE_FS)`).
    pub fs: Shared<FsState>,
    /// File descriptor metadata table, shared iff `CLONE_FILES` (unshared via
    /// `CLOSE_RANGE_UNSHARE` or `unshare(CLONE_FILES)`).
    pub files: Shared<FdTable>,
    /// Address-space metadata (scratch area, `exe_guest_path`), shared iff
    /// `CLONE_VM` / `vfork` and replaced with a fresh `MmState` on `execve`.
    pub mm: Shared<MmState>,
    /// Virtual UID/GID/groups/capabilities, shared iff `CLONE_THREAD`.
    pub identity: Shared<VirtualIdentity>,
    /// Virtualized `RLIMIT_*` table, shared iff `CLONE_THREAD`.
    pub rlimits: Shared<VirtualResourceLimits>,
    /// Virtual UTS namespace (`hostname`, `domainname`, pending proc writes),
    /// shared across the root's process tree.
    pub uts: Shared<UtsState>,
    /// Bidirectional host↔guest PID/TID map when `--init` mode is enabled;
    /// `None` in default VFS mode (host PIDs remain untouched).
    pub pid_map: Option<Shared<super::pid_map::PidMap>>,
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
            pid_map: None,
        }
    }

    /// Convenience helper returning a cloned copy of the guest CWD.
    pub fn cwd(&self) -> PathBuf {
        self.fs.lock().cwd.clone()
    }

    /// Convenience helper returning a cloned copy of the effective virtual `chroot` root.
    pub fn root(&self) -> PathBuf {
        self.fs.lock().root.clone()
    }

    /// Builds the child's `ProcessEnvironment` according to Linux `clone(2)` /
    /// `clone3(2)` flags, decoupling `CLONE_VM`/`CLONE_VFORK`, `CLONE_FS`,
    /// `CLONE_FILES`, and `CLONE_THREAD`.
    pub fn clone_for_child(&self, flags: u64) -> Self {
        const CLONE_NEWUTS: u64 = 0x0400_0000;
        let is_thread = (flags & libc::CLONE_THREAD as u64) != 0;
        let share_vm = (flags & (libc::CLONE_VM | libc::CLONE_VFORK) as u64) != 0;
        let share_fs = (flags & libc::CLONE_FS as u64) != 0;
        let share_files = (flags & libc::CLONE_FILES as u64) != 0;
        let new_uts = (flags & CLONE_NEWUTS) != 0;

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

        let uts = if new_uts {
            Shared::new(self.uts.lock().clone_for_new_namespace())
        } else {
            self.uts.clone()
        };

        Self {
            fs,
            files,
            mm,
            identity,
            rlimits,
            uts,
            pid_map: self.pid_map.clone(),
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

    /// Unshares this thread's filesystem state (`unshare(CLONE_FS)`) without
    /// affecting sibling threads.
    pub fn unshare_fs(&mut self) {
        let cloned = self.fs.lock().clone();
        self.fs = Shared::new(cloned);
    }

    /// Unshares this thread's UTS namespace (`unshare(CLONE_NEWUTS)`) into a
    /// fresh `UtsState` with a distinct `ns_id`.
    pub fn unshare_uts(&mut self) {
        let cloned = self.uts.lock().clone_for_new_namespace();
        self.uts = Shared::new(cloned);
    }

    /// Returns this thread's current virtual UTS namespace ID.
    pub fn uts_ns_id(&self) -> u64 {
        self.uts.lock().ns_id
    }

    /// Replaces this thread's address-space state on `PTRACE_EVENT_EXEC`.
    /// Detaching into a fresh `Shared<MmState>` ensures a `vfork()` child
    /// calling `execve()` never clobbers its parent's `TracerScratchArea`.
    pub fn reset_mm_for_exec(&mut self) {
        self.mm = Shared::new(MmState::default());
    }
}

/// Highest valid Linux capability number (`CAP_CHECKPOINT_RESTORE`).
pub const CAP_LAST_CAP: u32 = 40;

/// Capability required to drop bounding bits and modify securebits.
pub const CAP_SETPCAP: u32 = 8;

/// Full Linux capability bitmask through `CAP_LAST_CAP` (40,
/// `CAP_CHECKPOINT_RESTORE`).
pub const FULL_LINUX_CAPS: u64 = (1u64 << (CAP_LAST_CAP + 1)) - 1;

// Linux `linux/securebits.h` constants.
pub const SECBIT_NOROOT: u32 = 1 << 0;
pub const SECBIT_NOROOT_LOCKED: u32 = 1 << 1;
pub const SECBIT_NO_SETUID_FIXUP: u32 = 1 << 2;
pub const SECBIT_NO_SETUID_FIXUP_LOCKED: u32 = 1 << 3;
pub const SECBIT_KEEP_CAPS: u32 = 1 << 4;
pub const SECBIT_KEEP_CAPS_LOCKED: u32 = 1 << 5;
pub const SECBIT_NO_CAP_AMBIENT_RAISE: u32 = 1 << 6;
pub const SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED: u32 = 1 << 7;
pub const SECURE_ALL_BITS: u32 =
    SECBIT_NOROOT | SECBIT_NO_SETUID_FIXUP | SECBIT_KEEP_CAPS | SECBIT_NO_CAP_AMBIENT_RAISE;
pub const SECURE_ALL_LOCKS: u32 = SECURE_ALL_BITS << 1;

/// Virtual Linux capability sets (`effective`, `permitted`, `inheritable`,
/// `bounding`, `ambient`) and `securebits` for a tracee process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtualCapabilities {
    /// Bitmask of currently effective capabilities (`CAP_*`).
    pub effective: u64,
    /// Bitmask of capabilities permitted for the process to raise into `effective`.
    pub permitted: u64,
    /// Bitmask of capabilities preserved across `execve` (when eligible).
    pub inheritable: u64,
    /// Bounding set limiting capabilities gained across `execve`.
    pub bounding: u64,
    /// Ambient set preserved across `execve` for eligible unprivileged binaries.
    pub ambient: u64,
    /// `SECBIT_*` capability transition flags (`prctl(PR_{GET,SET}_SECUREBITS)`).
    pub securebits: u32,
}

impl Default for VirtualCapabilities {
    fn default() -> Self {
        Self {
            effective: 0,
            permitted: 0,
            inheritable: 0,
            bounding: FULL_LINUX_CAPS,
            ambient: 0,
            securebits: 0,
        }
    }
}

impl VirtualCapabilities {
    pub fn for_euid(euid: u32) -> Self {
        if euid == 0 {
            Self {
                effective: FULL_LINUX_CAPS,
                permitted: FULL_LINUX_CAPS,
                inheritable: 0,
                bounding: FULL_LINUX_CAPS,
                ambient: 0,
                securebits: 0,
            }
        } else {
            Self::default()
        }
    }
}

/// Virtual credential snapshot cached per thread in `PidMap` so
/// `/proc/<pid>/status`, `SO_PEERCRED`, and `PIDFD_GET_INFO` report coherent
/// guest UIDs, GIDs, and capabilities across processes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PidCreds {
    /// Real user ID.
    pub ruid: u32,
    /// Effective user ID.
    pub euid: u32,
    /// Saved set-user-ID.
    pub suid: u32,
    /// Filesystem user ID.
    pub fsuid: u32,
    /// Real group ID.
    pub rgid: u32,
    /// Effective group ID.
    pub egid: u32,
    /// Saved set-group-ID.
    pub sgid: u32,
    /// Filesystem group ID.
    pub fsgid: u32,
    /// Virtual Linux capability sets and `securebits`.
    pub caps: VirtualCapabilities,
}

impl PidCreds {
    /// Captures a snapshot from a process's [`VirtualIdentity`].
    pub fn from_identity(id: &VirtualIdentity) -> Self {
        Self {
            ruid: id.ruid,
            euid: id.euid,
            suid: id.suid,
            fsuid: id.fsuid,
            rgid: id.rgid,
            egid: id.egid,
            sgid: id.sgid,
            fsgid: id.fsgid,
            caps: id.caps,
        }
    }

    /// Initializes uniform credentials from effective `(euid, egid)`.
    pub fn from_euid_egid(euid: u32, egid: u32) -> Self {
        Self {
            ruid: euid,
            euid,
            suid: euid,
            fsuid: euid,
            rgid: egid,
            egid,
            sgid: egid,
            fsgid: egid,
            caps: VirtualCapabilities::for_euid(euid),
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
            caps: VirtualCapabilities::for_euid(cfg.euid),
            base_uid: cfg.uid,
            base_gid: cfg.gid,
        }
    }
}

/// Mutable virtual identity state for a tracee process.
///
/// Initialized from `IdentityConfig` at process creation, but can be mutated
/// by `setuid`/`setgid`/`setgroups`/`setfsuid`/`setfsgid`/`capset` handlers so
/// that credential queries return the *current* virtual identity.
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
    /// Virtual Linux capability sets (`capget`/`capset`).
    pub caps: VirtualCapabilities,
    /// Initial configured virtual UID from `IdentityConfig` (used to map
    /// host-user-owned files in `stat`/`statx` when `--uid` is set).
    pub base_uid: u32,
    /// Initial configured virtual GID from `IdentityConfig` (used to map
    /// host-group-owned files in `stat`/`statx` when `--gid` is set).
    pub base_gid: u32,
}

/// Number of Linux `RLIMIT_*` resources (`RLIM_NLIMITS`).
pub const LINUX_RLIM_NLIMITS: i32 = 16;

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
/// Seeded from the host process's real `getrlimit(2)` values at process
/// creation so `RLIMIT_NOFILE`, `RLIMIT_STACK`, etc. match real kernel limits
/// rather than reporting `RLIM_INFINITY`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct VirtualResourceLimits {
    /// Map of resource IDs (e.g., `RLIMIT_NOFILE`) to their virtual limits.
    pub limits: HashMap<i32, VirtualResourceLimit>,
}

impl VirtualResourceLimits {
    pub fn new() -> Self {
        let mut limits = HashMap::with_capacity(LINUX_RLIM_NLIMITS as usize);
        for res in 0..LINUX_RLIM_NLIMITS {
            let mut rl = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: valid resource index in 0..RLIM_NLIMITS and valid out-pointer.
            if unsafe { libc::getrlimit(res as _, &mut rl) } == 0 {
                limits.insert(
                    res,
                    VirtualResourceLimit {
                        cur: rl.rlim_cur,
                        max: rl.rlim_max,
                    },
                );
            }
        }
        Self { limits }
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

    #[test]
    fn test_fd_table_dup_shared_dir_session_cloexec_and_exec_prune() {
        let mut table = FdTable::default();
        table.fd_paths.insert(3, PathBuf::from("/virt"));
        table.synthetic_fds.insert(3);
        table.set_cloexec(3, true);

        // dup2 without O_CLOEXEC clears FD_CLOEXEC on new_fd and shares dir_session Arc.
        table.dup_fd(3, 7, false, true);
        assert_eq!(table.fd_paths.get(&7), Some(&PathBuf::from("/virt")));
        assert!(table.synthetic_fds.contains(&7));
        assert!(table.cloexec_fds.contains(&3));
        assert!(!table.cloexec_fds.contains(&7));
        assert_eq!(
            table.dir_sessions.get(&3).unwrap().id(),
            table.dir_sessions.get(&7).unwrap().id(),
            "dup must share the open-file-description dir_session handle"
        );

        // dup3 with O_CLOEXEC sets FD_CLOEXEC on new_fd.
        table.dup_fd(7, 8, true, true);
        assert!(table.cloexec_fds.contains(&8));

        // Overwriting a directory FD with a regular file FD must clear dir_sessions[target].
        table.fd_paths.insert(9, PathBuf::from("/regular.txt"));
        table.dup_fd(9, 8, true, false);
        assert!(!table.dir_sessions.contains_key(&8));
        assert!(!table.synthetic_fds.contains(&8));

        // fork_clone shares the same dir_session Arc across parent & child.
        let child = table.fork_clone();
        assert_eq!(
            child.dir_sessions.get(&7).unwrap().id(),
            table.dir_sessions.get(&7).unwrap().id()
        );

        // prune_on_exec with nonexistent pid (so /proc/<pid>/fd is skipped) prunes cloexec_fds
        // only.
        let pruned = table.prune_on_exec(Pid::from_raw(i32::MAX));
        assert!(pruned.contains(&3));
        assert!(pruned.contains(&8));
        assert!(!pruned.contains(&7));
        assert!(!table.fd_paths.contains_key(&3));
        assert!(!table.synthetic_fds.contains(&3));
        assert!(!table.fd_paths.contains_key(&8));
        assert!(table.fd_paths.contains_key(&7));
        assert!(table.synthetic_fds.contains(&7));

        // close_fd cleans all four maps/sets.
        table.close_fd(7);
        table.close_fd(9);
        assert!(table.fd_paths.is_empty());
        assert!(table.synthetic_fds.is_empty());
        assert!(table.cloexec_fds.is_empty());
        assert!(table.dir_sessions.is_empty());
    }

    #[test]
    fn test_fd_table_virtual_epoll_watches_lifecycle() {
        let mut table = FdTable::default();
        let watches = Shared::new(HashSet::from([10u64, 11u64]));
        table.virtual_epoll_watches.insert(5, watches.clone());

        // dup_fd shares the epoll watch set across epfd duplicates.
        table.dup_fd(5, 6, false, false);
        assert!(
            table
                .virtual_epoll_watches
                .get(&6)
                .unwrap()
                .lock()
                .contains(&10)
        );

        // fork_clone shares the same watch set handle across parent and child.
        let child = table.fork_clone();
        child
            .virtual_epoll_watches
            .get(&5)
            .unwrap()
            .lock()
            .insert(12);
        assert!(
            table
                .virtual_epoll_watches
                .get(&6)
                .unwrap()
                .lock()
                .contains(&12)
        );

        // Overwriting watched fd 10 via dup2 removes 10 from all watch sets.
        table.dup_fd(20, 10, false, false);
        assert!(!watches.lock().contains(&10));
        assert!(watches.lock().contains(&11));

        // Overwriting epfd 6 with non-epoll fd 20 drops epfd 6's handle only.
        table.dup_fd(20, 6, false, false);
        assert!(!table.virtual_epoll_watches.contains_key(&6));
        assert!(table.virtual_epoll_watches.contains_key(&5));

        // Closing watched fd 11 removes it from surviving epoll watch sets.
        table.close_fd(11);
        assert!(!watches.lock().contains(&11));

        // prune_on_exec with nonexistent pid removes cloexec epoll fd.
        table.set_cloexec(5, true);
        let pruned = table.prune_on_exec(Pid::from_raw(i32::MAX));
        assert!(pruned.contains(&5));
        assert!(!table.virtual_epoll_watches.contains_key(&5));
    }

    #[test]
    fn test_rewrite_path_for_rename_boundaries_and_exchange() {
        let old = PathBuf::from("/a/b");
        let new = PathBuf::from("/x/y");

        // Exact match, descendant, and component-boundary non-match (/a/bc).
        let mut exact = PathBuf::from("/a/b");
        rewrite_path_for_rename(&mut exact, &old, &new, false);
        assert_eq!(exact, PathBuf::from("/x/y"));

        let mut child = PathBuf::from("/a/b/sub/file");
        rewrite_path_for_rename(&mut child, &old, &new, false);
        assert_eq!(child, PathBuf::from("/x/y/sub/file"));

        let mut sibling_prefix = PathBuf::from("/a/bc");
        rewrite_path_for_rename(&mut sibling_prefix, &old, &new, false);
        assert_eq!(sibling_prefix, PathBuf::from("/a/bc"));

        // RENAME_EXCHANGE swaps both directions without double-rewriting.
        let mut from_new = PathBuf::from("/x/y/deep");
        rewrite_path_for_rename(&mut from_new, &old, &new, true);
        assert_eq!(from_new, PathBuf::from("/a/b/deep"));

        let mut exact_new = PathBuf::from("/x/y");
        rewrite_path_for_rename(&mut exact_new, &old, &new, true);
        assert_eq!(exact_new, PathBuf::from("/a/b"));

        // Non-exchange leaves paths under `new` untouched.
        let mut untouched = PathBuf::from("/x/y/deep");
        rewrite_path_for_rename(&mut untouched, &old, &new, false);
        assert_eq!(untouched, PathBuf::from("/x/y/deep"));
    }

    #[test]
    fn test_uts_namespace_unshare_and_clone() {
        const CLONE_NEWUTS: u64 = 0x0400_0000;
        let id = IdentityConfig::root();
        let mut parent = ProcessEnvironment::new(&id);
        let parent_ns = parent.uts_ns_id();
        parent.uts.lock().hostname = OsString::from("orig-host");

        let shared_child = parent.clone_for_child(0);
        assert_eq!(shared_child.uts_ns_id(), parent_ns);

        let uts_child = parent.clone_for_child(CLONE_NEWUTS);
        assert_ne!(uts_child.uts_ns_id(), parent_ns);
        uts_child.uts.lock().hostname = OsString::from("child-host");
        assert_eq!(parent.uts.lock().hostname, OsString::from("orig-host"));

        parent.unshare_uts();
        assert_ne!(parent.uts_ns_id(), parent_ns);
        assert_ne!(parent.uts_ns_id(), uts_child.uts_ns_id());
        parent.uts.lock().hostname = OsString::from("unshared-host");
        assert_eq!(
            shared_child.uts.lock().hostname,
            OsString::from("orig-host")
        );
    }
}
