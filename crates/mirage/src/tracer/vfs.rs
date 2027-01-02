mod cache;
mod filesystem;
mod masking;
pub mod mount;
pub mod ops;
pub mod readdir;
pub mod resolve;
mod view;

pub use filesystem::{
    CGROUP2_SUPER_MAGIC, DEVPTS_SUPER_MAGIC, Filesystem, OVERLAYFS_SUPER_MAGIC, PROC_SUPER_MAGIC,
    RAMFS_MAGIC, SYSFS_MAGIC, TMPFS_MAGIC, VirtualOpenContext, fstype_magic,
};
pub(crate) use filesystem::{
    canonical_cgroup_rel_path, collect_cgroup_control_files_for_rmdir, remove_cgroup_control_files,
    seed_cgroup_dir,
};
pub use mount::{AccessMode, AnchoredPath, Mount, MountStack, OverlayLayer, OverlayLayerKind};
pub use view::{VfsCaller, VfsView};

// Bootstrap-only backwards host→guest mapping. Re-exported as free functions
// (NOT methods on `VFS`) so the runtime types don't carry this dangerous
// capability; see `masking.rs` for the full "here be dragons" warning.
pub(in crate::tracer) use masking::{mask_host_path, resolve_guest_workdir, try_mask_host_path};

#[cfg(test)]
mod tests;

use std::{
    borrow::Cow,
    cell::RefCell,
    collections::HashMap,
    ffi::{OsStr, OsString},
    fmt::Debug,
    fs, io,
    num::NonZeroUsize,
    path::{Component, Path, PathBuf},
};

use lru::LruCache;
use tracing::Level;

use super::{shared::Shared, stats::ProgramStats};

use cache::ResolutionCache;

/// Shared handle to a directory open file description's readdir session.
///
/// Stored per FD in `FdTable::dir_sessions` and cloned across `dup`/`dup2`/
/// `dup3`/`F_DUPFD*` and `fork()` so duplicated directory FDs share the same
/// read offset and seek position (POSIX open file description semantics) and
/// automatically free on last close.
pub type ReaddirSessionHandle = Shared<Option<ReaddirSession>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Intent {
    Read,
    /// Mutates an existing target (non-creating `open`, `chmod`, `chown`,
    /// `truncate`, `utimensat`, `*xattr`). Returns `ENOENT` on whiteouts.
    Write,
    /// Creates a target if absent (`open(O_CREAT)`, `creat`, `symlink`, `link`
    /// dst, `mknod`, `bind`). Resurrects whiteouts via post-syscall cleanup.
    Create,
    /// Unlinks a non-directory (`unlink`, `unlinkat` without `AT_REMOVEDIR`).
    DeleteFile,
    /// Removes an empty directory (`rmdir`, `unlinkat` with `AT_REMOVEDIR`).
    DeleteDir,
    Mkdir,
    CopyUp,
    CheckWrite,
}

impl Intent {
    pub fn is_write(self) -> bool {
        matches!(
            self,
            Intent::Write
                | Intent::Create
                | Intent::DeleteFile
                | Intent::DeleteDir
                | Intent::Mkdir
                | Intent::CopyUp
                | Intent::CheckWrite
        )
    }

    pub fn is_delete(self) -> bool {
        matches!(self, Intent::DeleteFile | Intent::DeleteDir)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Links {
    Follow,
    Stop,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum VfsMutation {
    /// Create a directory in the upper layer.
    /// Used for parent directory copy-up or virtual ancestors.
    CreateDir {
        path: PathBuf,
        is_opaque: bool, // If true, add .wh..wh..opq
        /// When copying up an existing lower directory, carries its host path
        /// so permissions (incl. sticky/setgid/0555), timestamps, xattrs, and
        /// guest inode stability are preserved.
        source_dir: Option<PathBuf>,
    },
    /// Copy a file, symlink, FIFO, socket, or device node from lower to upper.
    CopyUp {
        from: PathBuf,
        to: PathBuf,
        metadata_mode: u32, // Cached mode to avoid re-statting
        /// Owning overlay upper-layer root, used to index multi-link lower
        /// inodes (`nlink > 1`) for hard-link preservation across copy-up.
        upper_root: Option<PathBuf>,
    },
    /// Create a whiteout file to hide a lower entry.
    CreateWhiteout {
        path: PathBuf,
        /// Non-empty raw guest filename bytes written into the file when using
        /// a hashed whiteout (`.wh..wh.h.<16-hex>`).
        target_name: Option<OsString>,
    },
    /// Remove an existing whiteout (Resurrection).
    RemoveWhiteout { path: PathBuf },
}

/// Overlay metadata mutations that must execute **only after** the host
/// syscall succeeds (at syscall exit stop), guaranteeing failed syscalls never
/// resurrect whiteouted entries or leave orphaned whiteouts behind.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PostSyscallMutation {
    /// Create `.wh..wh..opq` inside a newly `mkdir`'d directory resurrecting a
    /// previously whiteouted directory (in upper or frozen layer).
    MarkOpaque { dir: PathBuf },
    /// Remove an upper whiteout after a creating syscall succeeds.
    RemoveWhiteout { path: PathBuf },
    /// Create an upper whiteout after `unlink`/`unlinkat` succeeds on an upper
    /// entry that shadowed a lower-layer entry.
    CreateWhiteout {
        path: PathBuf,
        target_name: Option<OsString>,
    },
}

/// Type of a purely virtual (host-less) filesystem entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum VirtualKind {
    Dir,
    File,
    Symlink { target: OsString },
}

/// Logical metadata describing a purely virtual VFS entry that has no host
/// filesystem backing.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VirtualEntry {
    pub kind: VirtualKind,
    pub mode: u32,
    pub writable: bool,
    pub size: Option<u64>,
    pub ino: Option<u64>,
}

/// Synthesized `stat`/`statx` attributes for a purely virtual VFS entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VirtualStat {
    pub ino: u64,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub blksize: u32,
    pub blocks: u64,
}

impl VirtualEntry {
    /// Construct a virtual directory entry (`0o777` if `writable`, else `0o555`).
    pub fn dir(writable: bool) -> Self {
        Self {
            kind: VirtualKind::Dir,
            mode: if writable { 0o40777 } else { 0o40555 },
            writable,
            size: None,
            ino: None,
        }
    }

    /// Construct a virtual regular file entry (`0o666` if `writable`, else `0o444`).
    pub fn file(size: u64, writable: bool) -> Self {
        Self {
            kind: VirtualKind::File,
            mode: if writable { 0o100666 } else { 0o100444 },
            writable,
            size: Some(size),
            ino: None,
        }
    }

    /// Construct a virtual symlink entry (`0o120777`, read-only).
    pub fn symlink(target: impl Into<OsString>) -> Self {
        Self {
            kind: VirtualKind::Symlink {
                target: target.into(),
            },
            mode: 0o120777,
            writable: false,
            size: None,
            ino: None,
        }
    }

    pub fn readlink_target(&self) -> Option<&OsStr> {
        match &self.kind {
            VirtualKind::Symlink { target } => Some(target.as_os_str()),
            VirtualKind::Dir | VirtualKind::File => None,
        }
    }

    pub fn d_type(&self) -> u8 {
        match &self.kind {
            VirtualKind::Dir => libc::DT_DIR,
            VirtualKind::File => libc::DT_REG,
            VirtualKind::Symlink { .. } => libc::DT_LNK,
        }
    }

    pub fn is_dir(&self) -> bool {
        matches!(self.kind, VirtualKind::Dir)
    }

    pub fn is_file(&self) -> bool {
        matches!(self.kind, VirtualKind::File)
    }

    pub fn is_symlink(&self) -> bool {
        matches!(self.kind, VirtualKind::Symlink { .. })
    }
}

/// Backing target produced by VFS path resolution.
///
/// `Host(PathBuf)` is always a concrete, non-empty host path. `Virtual(VirtualEntry)`
/// represents a purely logical entry with no host filesystem path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HostBacking {
    Host(PathBuf),
    Virtual(VirtualEntry),
}

impl HostBacking {
    pub fn host_path(&self) -> Option<&Path> {
        match self {
            Self::Host(p) => Some(p.as_path()),
            Self::Virtual(_) => None,
        }
    }

    pub fn into_host_path(self) -> Option<PathBuf> {
        match self {
            Self::Host(p) => Some(p),
            Self::Virtual(_) => None,
        }
    }

    pub fn try_host_path(&self) -> io::Result<&Path> {
        self.try_host_path_or(libc::EOPNOTSUPP)
    }

    pub fn try_host_path_or(&self, errno: i32) -> io::Result<&Path> {
        self.host_path()
            .ok_or_else(|| io::Error::from_raw_os_error(errno))
    }

    pub fn try_into_host_path(self) -> io::Result<PathBuf> {
        self.try_into_host_path_or(libc::EOPNOTSUPP)
    }

    pub fn try_into_host_path_or(self, errno: i32) -> io::Result<PathBuf> {
        self.into_host_path()
            .ok_or_else(|| io::Error::from_raw_os_error(errno))
    }

    pub fn virtual_entry(&self) -> Option<&VirtualEntry> {
        match self {
            Self::Host(_) => None,
            Self::Virtual(entry) => Some(entry),
        }
    }

    pub fn is_virtual(&self) -> bool {
        matches!(self, Self::Virtual(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResolutionResult {
    pub guest_path: PathBuf,
    /// Host path backing or purely virtual entry description.
    pub backing: HostBacking,
    /// If true, the hypervisor must NOT execute the actual system call on the
    /// host. This occurs when the VFS has fully handled the operation (e.g.,
    /// creating a whiteout) or when the operation targets a purely virtual
    /// path.
    pub suppress_syscall: bool,
    /// Explicitly tracks whether the path was transformed by a mount
    /// (overlayfs). This is authoritative - entry handlers should use this,
    /// not compare paths.
    pub is_mount_transformed: bool,
    /// Cached file type from the last symlink_metadata call during resolution.
    /// Avoids redundant stat syscalls in resolve_impl when checking for
    /// symlinks.
    pub file_type: Option<fs::FileType>,
    /// Planned mutations to the host filesystem to prepare the layers for the
    /// requested operation. These must be applied via `VFS::commit` before
    /// executing the host syscall.
    pub mutations: Vec<VfsMutation>,
    /// Overlay metadata mutations to commit **only after** the host syscall
    /// succeeds (via `VFS::commit_post`).
    pub post_mutations: Vec<PostSyscallMutation>,
}

impl ResolutionResult {
    pub fn host_path(&self) -> Option<&Path> {
        self.backing.host_path()
    }

    pub fn into_host_path(self) -> Option<PathBuf> {
        self.backing.into_host_path()
    }

    pub fn try_host_path(&self) -> io::Result<&Path> {
        self.backing.try_host_path()
    }

    pub fn try_host_path_or(&self, errno: i32) -> io::Result<&Path> {
        self.backing.try_host_path_or(errno)
    }

    pub fn try_into_host_path(self) -> io::Result<PathBuf> {
        self.backing.try_into_host_path()
    }

    pub fn try_into_host_path_or(self, errno: i32) -> io::Result<PathBuf> {
        self.backing.try_into_host_path_or(errno)
    }

    pub fn virtual_entry(&self) -> Option<&VirtualEntry> {
        self.backing.virtual_entry()
    }

    pub fn is_virtual(&self) -> bool {
        self.backing.is_virtual()
    }
}

/// Metadata for a virtualized `AF_UNIX` pathname socket backed by a regular
/// placeholder file and an abstract namespace socket (`\0mirage-sock:...`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualUnixSocket {
    /// Abstract socket name bytes (without the leading `\0`).
    pub abstract_name: Vec<u8>,
    /// Original guest `sun_path` passed to `bind(2)`.
    pub guest_path: PathBuf,
}

/// Shared registry mapping placeholder `(host_dev, host_ino)` and abstract
/// socket names for virtualized `AF_UNIX` sockets. Shared via `Arc` across
/// `CLONE_NEWNS` boundaries so cross-namespace daemons stay reachable.
#[derive(Clone, Debug, Default)]
pub struct VirtualUnixSocketRegistry {
    /// Active placeholder inode -> abstract socket binding.
    pub by_inode: HashMap<(u64, u64), VirtualUnixSocket>,
    /// Abstract socket name -> guest path for reverse-mapping `getsockname`,
    /// `getpeername`, `accept*`, and `recv*` (kept after `unlink` while open).
    pub by_abstract: HashMap<Vec<u8>, PathBuf>,
    /// Monotonic generation counter ensuring unique abstract socket names.
    next_gen: u64,
}

/// In-memory virtual ownership and special mode bits (`S_ISUID`/`S_ISGID`)
/// recorded for a guest inode on `chown`/`lchown`/`fchown`/`fchownat`/`chmod*`
/// so `stat`/`lstat`/`fstat`/`newfstatat`/`statx` round-trip rootless metadata
/// mutations faithfully.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtualFileMeta {
    /// Virtual owner UID override (reported by `stat`/`statx` instead of host UID).
    pub uid: Option<u32>,
    /// Virtual owner GID override (reported by `stat`/`statx` instead of host GID).
    pub gid: Option<u32>,
    /// Virtual `S_ISUID` (`0o4000`) / `S_ISGID` (`0o2000`) bits preserved when
    /// rootless host filesystems strip them.
    pub special_mode_bits: Option<u32>,
}

static NEXT_MNT_NS_ID: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0xF000_0001);

pub(crate) fn next_mnt_ns_id() -> u64 {
    NEXT_MNT_NS_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Shared virtual filesystem state for a guest process tree.
#[derive(Clone, Debug)]
pub struct VFS {
    /// Virtual mount namespace identifier exposed by `/proc/<pid>/ns/mnt`.
    mnt_ns_id: u64,
    /// Ordered mount stack (last matching mount wins).
    pub mount_stack: MountStack,
    /// Maps (host_dev, host_ino) pairs to stable guest inode numbers. Essential
    /// for maintaining inode consistency across VFS operations.
    pub inode_map: RefCell<LruCache<(u64, u64), u64>>,
    /// Monotonic allocator for synthetic/guest inode numbers.
    pub next_inode: RefCell<u64>,
    /// In-memory virtual metadata overrides keyed by `guest_ino` (preserved
    /// across `rename`, hard links, `fchown`, and overlay copy-up).
    pub virtual_meta: RefCell<HashMap<u64, VirtualFileMeta>>,
    /// Tracks copied-up upper host paths for multi-link (`nlink > 1`) lower
    /// inodes, keyed by `(upper_root, lower_dev, lower_ino)` so pre-existing
    /// hard links in a lower layer stay linked to the same upper inode after
    /// CoW copy-up (`overlayfs index=on` parity).
    pub(super) lower_copyup_index: RefCell<HashMap<(PathBuf, u64, u64), PathBuf>>,
    /// Forward-tracked mapping from bound `AF_UNIX` host/wire paths to the
    /// guest `sun_path` passed to `bind(2)`. Shared across all processes in
    /// the Mirage root so `getsockname`, `getpeername`, `accept*`, and
    /// `recv*` return exact guest paths.
    pub unix_socket_paths: HashMap<PathBuf, PathBuf>,
    /// Shared registry of virtualized `AF_UNIX` sockets backed by placeholder
    /// files + abstract namespace sockets (`EACCES` / `ENAMETOOLONG` fallback).
    pub virtual_unix_sockets: Shared<VirtualUnixSocketRegistry>,
    /// Cached per-`st_dev` probe results for whether the host filesystem
    /// allows creating pathname `AF_UNIX` sockets (`sock_file:create`).
    pub host_unix_bind_allowed: Shared<HashMap<u64, bool>>,
    /// Fingerprint-validated cache for pure VFS path resolutions.
    resolution_cache: ResolutionCache,
    /// Shared timing and cache-hit statistics accumulator.
    pub stats: Shared<ProgramStats>,
}

/// Single merged directory entry produced by VFS `readdir`.
#[derive(Clone, Debug)]
pub struct DirEntry {
    /// Entry basename (no path separators).
    pub name: OsString,
    /// Dirent file type constant (`DT_REG`, `DT_DIR`, `DT_LNK`, etc.).
    pub d_type: u8,
    /// Underlying host device ID (`st_dev`).
    pub host_dev: u64,
    /// Underlying host inode number (`st_ino`).
    pub host_ino: u64,
    /// Stable virtualized inode number exposed to the guest.
    pub guest_ino: u64,
}

pub use readdir::{DirentBuf, DirentFormat};

/// Per-open-file-description cursor state for virtualized `getdents*`/`lseek`.
#[derive(Clone, Debug)]
pub struct ReaddirSession {
    /// Pre-serialized merged directory stream (`getdents` or `getdents64` format).
    pub buf: DirentBuf,
    /// Current logical entry index (0-based) within `buf`.
    pub offset: usize,
    /// Preserves the exact logical position returned when a caller seeks past
    /// `total_entries` so subsequent `SEEK_CUR(0)` agrees with `SEEK_SET(n)`.
    pub past_eof_pos: Option<u64>,
}

#[tracing::instrument(level = Level::TRACE, fields(path = ?path.as_ref()), ret)]
pub fn normalize_path(path: impl AsRef<Path>) -> PathBuf {
    let path = path.as_ref();
    let is_absolute = path.is_absolute();
    let mut components: Vec<Cow<'_, OsStr>> = Vec::new();

    for component in path.components() {
        match component {
            Component::Normal(c) => components.push(Cow::Borrowed(c)),
            Component::ParentDir => {
                if let Some(last) = components.last()
                    && last != OsStr::new("..")
                {
                    components.pop();
                } else if !is_absolute {
                    components.push(Cow::Borrowed(OsStr::new("..")));
                }
            }
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
        }
    }

    let mut result = if is_absolute {
        PathBuf::from("/")
    } else {
        PathBuf::new()
    };

    result.extend(components);
    result
}

pub fn diff_paths(from: impl AsRef<Path>, to: impl AsRef<Path>) -> Option<PathBuf> {
    let from = from.as_ref();
    let to = to.as_ref();

    if from.is_absolute() != to.is_absolute() {
        return None;
    }

    let from_comps: Vec<_> = from.components().collect();
    let to_comps: Vec<_> = to.components().collect();

    let mut common_idx = 0;
    while common_idx < from_comps.len()
        && common_idx < to_comps.len()
        && from_comps[common_idx] == to_comps[common_idx]
    {
        common_idx += 1;
    }

    let mut rel_path = PathBuf::new();
    for _ in 0..(from_comps.len() - common_idx) {
        rel_path.push("..");
    }
    for comp in &to_comps[common_idx..] {
        rel_path.push(comp);
    }

    if rel_path.as_os_str().is_empty() {
        rel_path.push(".");
    }

    Some(rel_path)
}

impl Default for VFS {
    fn default() -> Self {
        Self::new(Shared::new(ProgramStats::default()))
    }
}

impl VFS {
    pub fn new(stats: Shared<ProgramStats>) -> Self {
        Self {
            mnt_ns_id: next_mnt_ns_id(),
            mount_stack: MountStack::new(),
            inode_map: RefCell::new(LruCache::new(NonZeroUsize::new(100_000).unwrap())),
            next_inode: RefCell::new(1000),
            virtual_meta: RefCell::new(HashMap::new()),
            lower_copyup_index: RefCell::new(HashMap::new()),
            unix_socket_paths: HashMap::new(),
            virtual_unix_sockets: Shared::new(VirtualUnixSocketRegistry::default()),
            host_unix_bind_allowed: Shared::new(HashMap::new()),
            resolution_cache: ResolutionCache::new(),
            stats,
        }
    }

    /// Returns this mount namespace's virtual identifier (`/proc/<pid>/ns/mnt`).
    pub fn mnt_ns_id(&self) -> u64 {
        self.mnt_ns_id
    }

    /// Deep-clones this `VFS` into an independent virtual mount namespace with
    /// a fresh namespace ID and cleared resolution cache.
    pub fn clone_for_new_namespace(&self) -> Self {
        let mut cloned = self.clone();
        cloned.mnt_ns_id = next_mnt_ns_id();
        cloned.clear_cache();
        cloned
    }

    /// Creates a lightweight scoped [`VfsView`] bound to `caller` so
    /// caller-sensitive operations run in that tracee's context without
    /// mutating `VFS`.
    pub fn view(&self, caller: VfsCaller) -> VfsView<&VFS> {
        VfsView::new(self, caller)
    }

    /// Return `true` if `guest_path` is captured by a `Mount::Proc` mount.
    pub fn is_proc_mount(&self, guest_path: &Path) -> bool {
        self.find_mount(guest_path)
            .and_then(|fs| fs.origin())
            .is_some_and(|m| matches!(m, Mount::Proc { .. }))
    }

    /// If `guest_path` is captured by a `Mount::Proc` mount, returns its
    /// relative sub-path beneath that mount point (supporting custom mount
    /// points such as `-m /altproc:proc`).
    pub fn proc_subpath(&self, guest_path: &Path) -> Option<PathBuf> {
        let fs = self.find_mount(guest_path)?;
        if !matches!(fs.origin(), Some(Mount::Proc { .. })) {
            return None;
        }
        let rel = guest_path.strip_prefix(fs.mount_point()).ok()?;
        Some(rel.to_path_buf())
    }

    /// Returns the host root directories of all active
    /// [`Cgroup2Filesystem`](filesystem::Cgroup2Filesystem) mounts.
    pub(crate) fn cgroup2_host_roots(&self) -> Vec<PathBuf> {
        self.mount_stack
            .filesystems
            .iter()
            .filter_map(|fs| {
                fs.as_any()
                    .downcast_ref::<filesystem::Cgroup2Filesystem>()
                    .map(|cg| cg.host_target().to_path_buf())
            })
            .collect()
    }

    /// Attaches the guest tree's shared [`PidMap`](crate::tracer::pid_map::PidMap)
    /// to every [`ProcFilesystem`](filesystem::ProcFilesystem) mount in this
    /// VFS so `/proc` operates in `--init` mode, and seeds any active
    /// [`Cgroup2Filesystem`](filesystem::Cgroup2Filesystem) root files.
    pub(crate) fn attach_pid_map(&mut self, pid_map: Shared<crate::tracer::pid_map::PidMap>) {
        for fs in self.mount_stack.filesystems_mut() {
            if let Some(proc_fs) = fs.as_any_mut().downcast_mut::<filesystem::ProcFilesystem>() {
                proc_fs.set_pid_map(pid_map.clone());
            } else if let Some(cg_fs) = fs.as_any().downcast_ref::<filesystem::Cgroup2Filesystem>()
            {
                pid_map
                    .lock()
                    .sync_cgroup_dir_files(cg_fs.host_target(), Path::new("/"));
            }
        }
        self.clear_cache();
    }

    pub fn clear_cache(&self) {
        self.resolution_cache.clear();
    }

    /// Resolve synthesized `stat`/`statx` attributes for a virtual entry.
    ///
    /// Gives the capturing mount's [`Filesystem::virtual_stat`] hook first
    /// refusal, otherwise synthesizes attributes from `entry`, and always
    /// applies in-memory `virtual_meta` ownership/special-mode overrides.
    pub fn resolve_virtual_stat(
        &self,
        guest_path: &Path,
        entry: &VirtualEntry,
        cwd: &Path,
        base_uid: u32,
        base_gid: u32,
    ) -> VirtualStat {
        self.view(VfsCaller::current())
            .resolve_virtual_stat(guest_path, entry, cwd, base_uid, base_gid)
    }

    /// Resolve a virtual symlink's target via the capturing mount's
    /// [`Filesystem::virtual_readlink`] hook or the entry's inline target.
    pub fn resolve_virtual_readlink(
        &self,
        guest_path: &Path,
        entry: &VirtualEntry,
    ) -> Option<OsString> {
        self.view(VfsCaller::current())
            .resolve_virtual_readlink(guest_path, entry)
    }

    /// Fetch the byte contents of a virtual file from its capturing mount's
    /// [`Filesystem::virtual_open_content`] hook.
    pub fn resolve_virtual_open_content(
        &self,
        guest_path: &Path,
        ctx: &VirtualOpenContext,
    ) -> Option<Vec<u8>> {
        self.find_mount(guest_path).and_then(|fs| {
            let sub = guest_path.strip_prefix(fs.mount_point()).ok()?;
            fs.virtual_open_content(self, sub, ctx)
        })
    }

    /// Record virtual ownership set by `chown`/`lchown`/`fchown`/`fchownat` for
    /// `guest_ino`. Clears any virtual `S_ISUID`/`S_ISGID` bits, matching Linux
    /// `notify_change` semantics on ownership changes.
    pub fn set_virtual_owner(&self, guest_ino: u64, uid: Option<u32>, gid: Option<u32>) {
        if uid.is_none() && gid.is_none() {
            return;
        }
        let mut map = self.virtual_meta.borrow_mut();
        let entry = map.entry(guest_ino).or_default();
        if let Some(u) = uid {
            entry.uid = Some(u);
        }
        if let Some(g) = gid {
            entry.gid = Some(g);
        }
        if entry.special_mode_bits.is_some() {
            entry.special_mode_bits = Some(0);
        }
    }

    /// Record virtual `S_ISUID`/`S_ISGID` mode bits (`0o6000` mask) requested
    /// by a successful `chmod`/`fchmod`/`fchmodat`/`fchmodat2`.
    pub fn set_virtual_special_mode(&self, guest_ino: u64, mode: u32) {
        let special = mode & 0o6000;
        let mut map = self.virtual_meta.borrow_mut();
        if special == 0 {
            if let Some(entry) = map.get_mut(&guest_ino) {
                entry.special_mode_bits = Some(0);
            }
        } else {
            map.entry(guest_ino).or_default().special_mode_bits = Some(special);
        }
    }

    pub fn virtual_meta_for(&self, guest_ino: u64) -> Option<VirtualFileMeta> {
        self.virtual_meta.borrow().get(&guest_ino).copied()
    }

    /// Returns `true` when at least one virtualized `AF_UNIX` socket exists.
    pub fn has_virtual_unix_sockets(&self) -> bool {
        !self.virtual_unix_sockets.lock().by_inode.is_empty()
    }

    /// Returns `true` if `(host_dev, host_ino)` backs a virtualized `AF_UNIX`
    /// socket placeholder.
    pub fn is_virtual_unix_socket(&self, host_dev: u64, host_ino: u64) -> bool {
        self.virtual_unix_sockets
            .lock()
            .by_inode
            .contains_key(&(host_dev, host_ino))
    }

    /// Allocates a unique abstract socket name (without leading `\0`),
    /// guaranteed well under Linux's `UNIX_PATH_MAX - 1` (`107`) byte limit.
    pub fn allocate_virtual_unix_abstract_name(&self, host_dev: u64, host_ino: u64) -> Vec<u8> {
        let mut reg = self.virtual_unix_sockets.lock();
        let seq = reg.next_gen;
        reg.next_gen = reg.next_gen.wrapping_add(1);
        format!(
            "mirage-sock:{}:{host_dev:x}:{host_ino:x}:{seq:x}",
            std::process::id()
        )
        .into_bytes()
    }

    /// Registers a successfully bound virtualized `AF_UNIX` socket.
    pub fn register_virtual_unix_socket(
        &self,
        host_dev: u64,
        host_ino: u64,
        abstract_name: Vec<u8>,
        guest_path: PathBuf,
    ) {
        let mut reg = self.virtual_unix_sockets.lock();
        reg.by_abstract
            .insert(abstract_name.clone(), guest_path.clone());
        reg.by_inode.insert(
            (host_dev, host_ino),
            VirtualUnixSocket {
                abstract_name,
                guest_path,
            },
        );
    }

    /// Looks up the abstract socket name for a virtual socket placeholder inode.
    pub fn lookup_virtual_unix_socket_by_inode(
        &self,
        host_dev: u64,
        host_ino: u64,
    ) -> Option<Vec<u8>> {
        self.virtual_unix_sockets
            .lock()
            .by_inode
            .get(&(host_dev, host_ino))
            .map(|entry| entry.abstract_name.clone())
    }

    /// Reverse-maps an abstract socket name back to its guest `sun_path`.
    pub fn lookup_virtual_unix_socket_by_abstract(&self, abstract_name: &[u8]) -> Option<PathBuf> {
        self.virtual_unix_sockets
            .lock()
            .by_abstract
            .get(abstract_name)
            .cloned()
    }

    /// Removes a placeholder inode mapping after `unlink(2)` (keeping
    /// `by_abstract` intact so already-open sockets still reverse-map).
    pub fn remove_virtual_unix_socket_inode(&self, host_dev: u64, host_ino: u64) {
        self.virtual_unix_sockets
            .lock()
            .by_inode
            .remove(&(host_dev, host_ino));
    }

    /// Compute guest-visible `(uid, gid)` for `guest_ino`: applies any explicit
    /// `virtual_meta` override first, otherwise maps host-process ownership to
    /// the configured virtual `(base_uid, base_gid)` (transparent when `--uid`/
    /// `--gid` were not overridden).
    pub fn effective_uid_gid(
        &self,
        guest_ino: u64,
        host_file_uid: u32,
        host_file_gid: u32,
        base_uid: u32,
        base_gid: u32,
    ) -> (u32, u32) {
        // SAFETY: side-effect-free kernel queries for the tracer's own euid/egid.
        let host_proc_uid = unsafe { libc::geteuid() };
        let host_proc_gid = unsafe { libc::getegid() };
        let default_uid = if host_file_uid == host_proc_uid {
            base_uid
        } else {
            host_file_uid
        };
        let default_gid = if host_file_gid == host_proc_gid {
            base_gid
        } else {
            host_file_gid
        };
        if let Some(meta) = self.virtual_meta_for(guest_ino) {
            (
                meta.uid.unwrap_or(default_uid),
                meta.gid.unwrap_or(default_gid),
            )
        } else {
            (default_uid, default_gid)
        }
    }

    /// Compute accurate Linux `st_nlink` (`2 + merged subdirectory count`) for
    /// directories that span overlay layers or have virtual child mounts.
    /// Returns `None` for plain single-layer directories with no child mounts
    /// so the host kernel's `st_nlink` is preserved at zero extra cost.
    pub fn merged_dir_nlink(&self, guest_path: &Path, cwd: &Path) -> Option<u32> {
        self.view(VfsCaller::current())
            .merged_dir_nlink(guest_path, cwd)
    }

    /// Returns `true` if guest paths `a` and `b` are captured by the same
    /// active mount (or both fall outside all mounts).
    pub fn same_mount(&self, a: &Path, b: &Path) -> bool {
        match (self.find_mount(a), self.find_mount(b)) {
            (Some(ma), Some(mb)) => std::ptr::eq(
                ma as *const dyn Filesystem as *const (),
                mb as *const dyn Filesystem as *const (),
            ),
            (None, None) => true,
            _ => false,
        }
    }

    /// Returns `true` if `host_path` resides in a read-only lower layer
    /// beneath a writable upper layer of the mount capturing `guest_path`.
    pub fn is_lower_overlay_backing(&self, guest_path: &Path, host_path: &Path) -> bool {
        self.find_mount(guest_path)
            .is_some_and(|m| m.is_lower_layer_host(host_path))
    }

    /// Returns `true` if removing `resolved` requires Mirage's virtual
    /// `rmdir` path rather than raw kernel `rmdir`.
    pub fn needs_virtual_rmdir(&self, resolved: &ResolutionResult) -> bool {
        if resolved.is_mount_transformed {
            return true;
        }
        resolved.host_path().is_some_and(|hp| {
            self.find_mount(&resolved.guest_path)
                .is_some_and(|m| m.needs_virtual_rmdir(hp))
        })
    }

    /// Construct a VFS from an iterator of `Mount`s.
    ///
    /// Each mount is pushed in sequence with `push_mount`, which resolves
    /// relative host paths, optionally creates directories, canonicalizes,
    /// and resolves relative mount points against the state built so far.
    pub fn from_mounts(
        mounts: impl IntoIterator<Item = Mount>,
        stats: Shared<ProgramStats>,
        host_cwd: &Path,
        mkdir: bool,
    ) -> io::Result<Self> {
        let mut vfs = Self::new(stats);
        for mount in mounts {
            vfs.push_mount(mount, host_cwd, mkdir)?;
        }
        Ok(vfs)
    }
}

pub(super) const WH_PREFIX: &str = ".wh.";
pub(super) const WH_WH_OPQ: &str = ".wh..wh..opq";
pub(super) const WH_HASH_PREFIX: &str = ".wh..wh.h.";
pub(super) const MIRAGE_ESCAPE_PREFIX: &str = ".mirage_e.";

/// Encodes a guest filename for storage inside an overlay layer so literal
/// guest files starting with `.wh.` or `.mirage_` never collide with overlay
/// whiteout/opaque/staging metadata.
pub(super) fn encode_overlay_name(name: &OsStr) -> Cow<'_, OsStr> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = name.as_bytes();
    if (bytes.starts_with(b".wh.") || bytes.starts_with(b".mirage_")) && bytes.len() <= 245 {
        let mut s = OsString::from(MIRAGE_ESCAPE_PREFIX);
        s.push(name);
        Cow::Owned(s)
    } else {
        Cow::Borrowed(name)
    }
}

/// Decodes a host filename inside an overlay layer back to its guest-visible
/// name. Returns `None` for internal Mirage staging files (`.mirage_s.*`,
/// `.mirage_staging.*`) that must be hidden from `readdir` and emptiness checks.
pub(super) fn decode_overlay_name(name: &OsStr) -> Option<&OsStr> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = name.as_bytes();
    if let Some(unescaped) = bytes.strip_prefix(MIRAGE_ESCAPE_PREFIX.as_bytes()) {
        Some(OsStr::from_bytes(unescaped))
    } else if bytes.starts_with(b".mirage_") {
        None
    } else {
        Some(name)
    }
}

/// Returns `true` when whiteout naming for `name` must use the fixed-length
/// hashed form `.wh..wh.h.<16-hex>` (for 252–255 byte `NAME_MAX` filenames or
/// names that would collide with `.wh..wh..opq` / `.wh..wh.h.*`).
pub(super) fn wh_uses_hash(name: &OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let bytes = name.as_bytes();
    bytes.len() > 251 || bytes == b".wh..opq" || bytes.starts_with(b".wh.h.")
}

pub(super) fn wh_name(name: &OsStr) -> OsString {
    use std::os::unix::ffi::OsStrExt;
    if wh_uses_hash(name) {
        OsString::from(format!(
            "{WH_HASH_PREFIX}{:016x}",
            VFS::fnv1a_hash(name.as_bytes())
        ))
    } else {
        let mut s = OsString::from(WH_PREFIX);
        s.push(name);
        s
    }
}

pub(super) fn wh_path(parent: &Path, name: &OsStr) -> PathBuf {
    parent.join(wh_name(name))
}

pub(super) fn wh_target_payload(name: &OsStr) -> Option<OsString> {
    wh_uses_hash(name).then(|| name.to_os_string())
}

/// Checks whether a whiteout for `guest_name` exists in `parent_dir`.
/// For hashed whiteouts (`.wh..wh.h.<hex>`), verifies the stored target name
/// bytes match `guest_name` exactly.
pub(super) fn is_whiteout_present(parent_dir: &Path, guest_name: &OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let p = wh_path(parent_dir, guest_name);
    if p.symlink_metadata().is_err() {
        return false;
    }
    if wh_uses_hash(guest_name) {
        fs::read(&p).is_ok_and(|bytes| bytes == guest_name.as_bytes())
    } else {
        true
    }
}

/// If `entry_name` is a whiteout marker (`.wh.<target>` or `.wh..wh.h.<hex>`,
/// excluding `.wh..wh..opq`), returns the guest filename it hides.
pub(super) fn read_whiteout_target(entry_name: &OsStr, entry_path: &Path) -> Option<OsString> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let bytes = entry_name.as_bytes();
    if bytes == WH_WH_OPQ.as_bytes() {
        None
    } else if bytes.starts_with(WH_HASH_PREFIX.as_bytes()) {
        fs::read(entry_path).ok().map(OsString::from_vec)
    } else {
        bytes
            .strip_prefix(WH_PREFIX.as_bytes())
            .map(|target| OsStr::from_bytes(target).to_os_string())
    }
}

/// Joins overlay-encoded guest components onto `base`.
pub(super) fn join_overlay_encoded(base: &Path, sub_path: &Path) -> PathBuf {
    let mut out = base.to_path_buf();
    for comp in sub_path.components() {
        if let Component::Normal(c) = comp {
            out.push(&*encode_overlay_name(c));
        }
    }
    out
}
