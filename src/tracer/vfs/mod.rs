mod cache;
pub mod mount;
pub mod ops;
pub mod readdir;
pub mod resolve;

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    ffi::{OsStr, OsString},
    fmt::Debug,
    fs::{self, File},
    io,
    num::NonZeroUsize,
    ops::{Deref, DerefMut},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use lru::LruCache;
use tracing::warn;

use super::stats::ProgramStats;

use cache::ResolutionCache;

/// Key for identifying a readdir session: (thread_group_id, file_descriptor).
///
/// All threads in the same thread group (same tgid) share the same FD table,
/// so they share readdir sessions for the same fd. This replaces the old
/// `(Pid, u64)` key which incorrectly created separate sessions per thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReaddirSessionKey {
    pub tgid: i32,
    pub fd: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FsOp {
    Read,
    Write,
    Delete,
    Mkdir,
    CopyUp,
    CheckWrite,
}

impl FsOp {
    pub fn is_write(self) -> bool {
        matches!(
            self,
            FsOp::Write | FsOp::Delete | FsOp::Mkdir | FsOp::CopyUp | FsOp::CheckWrite
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Symlinks {
    Follow,
    Leave,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MountMode {
    ReadOnly,
    ReadWrite,
    WorkDir,
}

#[derive(Debug, Clone)]
pub struct MountEntry {
    pub host_path: PathBuf,
    pub guest_path: PathBuf,
    pub mode: MountMode,
    /// An open file handle to the host path. Used to anchor operations and prevent TOCTOU (Time-of-Check Time-of-Use) attacks where the mount point might be moved or replaced on the host.
    pub anchor: Option<Arc<File>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum VfsMutation {
    /// Create a directory in the upper layer.
    /// Used for parent directory copy-up or virtual ancestors.
    CreateDir {
        path: PathBuf,
        is_opaque: bool, // If true, add .wh..wh..opq
    },
    /// Copy a file or symlink from lower to upper.
    CopyUp {
        from: PathBuf,
        to: PathBuf,
        metadata_mode: u32, // Cached mode to avoid re-statting
    },
    /// Create a brand new file (e.g. during resurrection).
    CreateFile { path: PathBuf },
    /// Create a whiteout file to hide a lower entry.
    CreateWhiteout {
        path: PathBuf, // Path to the .wh.<name> file
    },
    /// Remove an existing whiteout (Resurrection).
    RemoveWhiteout { path: PathBuf },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResolutionResult {
    pub guest_path: PathBuf,
    pub host_path: PathBuf,
    /// If true, the hypervisor must NOT execute the actual system call on the host. This occurs when the VFS has fully handled the operation (e.g., creating a whiteout) or when the operation targets a purely virtual path.
    pub suppress_syscall: bool,
    /// Indicates the path exists only in the VFS's logical view (e.g., a virtual ancestor mount
    /// point directory that doesn't physically exist on the host). Host syscalls on this path will
    /// inevitably fail. Used both internally by the VFS (symlink checking, rename blocking) and by
    /// handlers (mkdir/chdir cwd update, stat synthesis, chown existence checks).
    pub is_virtual: bool,
    /// Explicitly tracks whether the path was transformed by a mount (overlayfs).
    /// This is authoritative - entry handlers should use this, not compare paths.
    pub is_mount_transformed: bool,
    /// Cached file type from the last symlink_metadata call during resolution.
    /// Avoids redundant stat syscalls in resolve_impl when checking for symlinks.
    pub file_type: Option<fs::FileType>,
    /// Planned mutations to the host filesystem to prepare the layers for the requested operation.
    /// These must be applied via `VFS::commit` before executing the host syscall.
    pub mutations: Vec<VfsMutation>,
}

/// A raw pointer wrapper that provides `Deref`/`DerefMut` access to a `VFS`.
///
/// Safe because the tracer is strictly single-threaded — the `VFS` is owned by the
/// `Hypervisor` and outlives all `TracedThread`s. The pointer is created at
/// `TracedThread` construction and never stored beyond the hypervisor's lifetime.
pub struct VfsRef(*mut VFS);

impl VfsRef {
    pub fn new(vfs: &mut VFS) -> Self {
        Self(vfs as *mut VFS)
    }
}

impl Deref for VfsRef {
    type Target = VFS;
    fn deref(&self) -> &Self::Target {
        unsafe { &*self.0 }
    }
}

impl DerefMut for VfsRef {
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *self.0 }
    }
}

impl Clone for VfsRef {
    fn clone(&self) -> Self {
        Self(self.0)
    }
}

impl Debug for VfsRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VfsRef").finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
pub struct VFS {
    pub mounts: Vec<MountEntry>,
    pub mount_ancestors: HashSet<PathBuf>,
    pub readdir_sessions: RefCell<HashMap<ReaddirSessionKey, ReaddirSession>>,
    /// Maps (host_dev, host_ino) pairs to stable guest inode numbers. Essential for maintaining inode consistency across VFS operations.
    pub inode_map: RefCell<LruCache<(u64, u64), u64>>,
    pub next_inode: RefCell<u64>,
    resolution_cache: ResolutionCache,
    pub stats: Arc<RefCell<ProgramStats>>,
}

#[derive(Clone, Debug)]
pub struct DirEntry {
    pub name: String,
    pub d_type: u8,
    pub host_dev: u64,
    pub host_ino: u64,
    pub guest_ino: u64,
    pub host_path: PathBuf,
}

#[derive(Clone, Debug)]
pub struct ReaddirSession {
    pub entries: Vec<DirEntry>,
    pub cursor: usize,
    pub current_offset: u64,
    pub is_exhausted: bool,
    pub is_populated: bool,
    pub guest_path: PathBuf,
    pub cwd: PathBuf,
}

pub fn normalize_path(path: impl AsRef<Path>) -> PathBuf {
    let mut components = Vec::new();
    for component in path.as_ref().components() {
        match component {
            Component::Prefix(_) => {}
            Component::RootDir => components.clear(),
            Component::CurDir => {}
            Component::ParentDir => {
                // Never go above root
                components.pop();
            }
            Component::Normal(c) => components.push(c),
        }
    }
    let mut result = PathBuf::from("/");
    for c in components {
        result.push(c);
    }
    result
}

impl Default for VFS {
    fn default() -> Self {
        #[allow(clippy::arc_with_non_send_sync)]
        Self::new(Arc::new(RefCell::new(ProgramStats::default())))
    }
}

impl VFS {
    pub fn new(stats: Arc<RefCell<ProgramStats>>) -> Self {
        Self {
            mounts: Vec::new(),
            mount_ancestors: HashSet::new(),
            readdir_sessions: RefCell::new(HashMap::new()),
            inode_map: RefCell::new(LruCache::new(NonZeroUsize::new(100_000).unwrap())),
            next_inode: RefCell::new(1000),
            resolution_cache: ResolutionCache::new(),
            stats,
        }
    }
}

pub fn map_to_nix_errno(e: &io::Error) -> nix::errno::Errno {
    if let Some(raw) = e.raw_os_error() {
        nix::errno::Errno::from_raw(raw)
    } else {
        match e.kind() {
            io::ErrorKind::NotFound => nix::errno::Errno::ENOENT,
            io::ErrorKind::PermissionDenied => nix::errno::Errno::EACCES,
            io::ErrorKind::AlreadyExists => nix::errno::Errno::EEXIST,
            io::ErrorKind::InvalidInput => nix::errno::Errno::EINVAL,
            io::ErrorKind::TimedOut => nix::errno::Errno::ETIMEDOUT,
            io::ErrorKind::ReadOnlyFilesystem => nix::errno::Errno::EROFS,
            io::ErrorKind::DirectoryNotEmpty => nix::errno::Errno::ENOTEMPTY,
            io::ErrorKind::IsADirectory => nix::errno::Errno::EISDIR,
            io::ErrorKind::NotADirectory => nix::errno::Errno::ENOTDIR,
            _ => {
                warn!("Unmapped VFS error kind: {:?}", e.kind());
                nix::errno::Errno::EIO
            }
        }
    }
}

pub(super) const WH_WH_OPQ: &str = ".wh..wh..opq";

pub(super) fn wh_name(name: &OsStr) -> OsString {
    let mut s = OsString::from(".wh.");
    s.push(name);
    s
}

pub(super) fn wh_path(parent: &Path, name: &OsStr) -> PathBuf {
    parent.join(wh_name(name))
}

pub(super) fn sub_path_slice(components: &[&OsStr]) -> PathBuf {
    let mut p = PathBuf::new();
    for c in components {
        p.push(c);
    }
    p
}
