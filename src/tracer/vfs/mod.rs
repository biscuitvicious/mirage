mod cache;
pub mod mount;
pub mod ops;
pub mod readdir;
pub mod resolve;

#[cfg(test)]
mod tests;

use std::{
    borrow::Cow,
    cell::RefCell,
    collections::{HashMap, HashSet},
    ffi::{OsStr, OsString},
    fmt::Debug,
    fs::{self, File},
    num::NonZeroUsize,
    ops::{Deref, DerefMut},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, bail};

use lru::LruCache;
use tracing::Level;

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
pub enum Intent {
    Read,
    Write,
    Delete,
    Mkdir,
    CopyUp,
    CheckWrite,
}

impl Intent {
    pub fn is_write(self) -> bool {
        matches!(
            self,
            Intent::Write | Intent::Delete | Intent::Mkdir | Intent::CopyUp | Intent::CheckWrite
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Links {
    Follow,
    Remain,
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MountMode {
    ReadOnly,

    #[default]
    ReadWrite,

    WorkDir,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountSpec {
    pub guest_path: PathBuf,
    pub host_path: PathBuf,
    pub mode: MountMode,
}

impl MountSpec {
    pub fn parse(spec: &str) -> anyhow::Result<Vec<Self>> {
        let parts: Vec<&str> = spec.split(':').collect();

        let (guest_str, host_str, mode_str, scratch_str) = match parts.len() {
            1 => (parts[0], parts[0], "rw", None),
            2 => (parts[0], parts[1], "rw", None),
            3 => {
                let guest = parts[0];
                let host = if parts[1].is_empty() {
                    parts[0]
                } else {
                    parts[1]
                };
                (guest, host, parts[2], None)
            }
            4 => {
                if parts[2] != "rw" {
                    bail!(
                        "Scratch directory can only be specified for 'rw' mounts: {}",
                        spec
                    );
                }
                (parts[0], parts[1], "rw", Some(parts[3]))
            }
            _ => bail!("Invalid bind mount spec (expected 1-4 segments): {}", spec),
        };

        let guest_path = PathBuf::from(guest_str);
        let host_path = PathBuf::from(host_str);
        let mode = match mode_str {
            "ro" => MountMode::ReadOnly,
            "rw" => MountMode::ReadWrite,
            "wk" => MountMode::WorkDir,
            _ => bail!("Invalid mount mode (expected ro, rw, or wk): {}", mode_str),
        };

        let mut results = vec![Self {
            guest_path: guest_path.clone(),
            host_path,
            mode,
        }];

        if let Some(s) = scratch_str {
            results.push(Self {
                guest_path,
                host_path: PathBuf::from(s),
                mode: MountMode::WorkDir,
            });
        }

        Ok(results)
    }

    pub fn canonicalize_host(&mut self) -> anyhow::Result<()> {
        if !self.host_path.exists() {
            fs::create_dir_all(&self.host_path).with_context(|| {
                format!(
                    "Failed to create directory {:?} for mount {:?}",
                    self.host_path, self.guest_path
                )
            })?;
        }

        self.host_path = fs::canonicalize(&self.host_path).with_context(|| {
            format!(
                "Failed to resolve directory {:?} for mount {:?}",
                self.host_path, self.guest_path
            )
        })?;

        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct MountEntry {
    pub guest_mount_point_path: PathBuf,
    pub host_mount_target_path: PathBuf,
    pub mode: MountMode,
    /// An open file handle to the host path. Used to anchor operations and
    /// prevent TOCTOU (Time-of-Check Time-of-Use) attacks where the mount point
    /// might be moved or replaced on the host.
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
    /// If true, the hypervisor must NOT execute the actual system call on the
    /// host. This occurs when the VFS has fully handled the operation (e.g.,
    /// creating a whiteout) or when the operation targets a purely virtual
    /// path.
    pub suppress_syscall: bool,
    /// Indicates the path exists only in the VFS's logical view (e.g., a
    /// virtual ancestor mount point directory that doesn't physically exist
    /// on the host). Host syscalls on this path will inevitably fail. Used
    /// both internally by the VFS (symlink checking, rename blocking) and by
    /// handlers (mkdir/chdir cwd update, stat synthesis, chown existence
    /// checks).
    pub is_virtual: bool,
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
}

/// A raw pointer wrapper that provides `Deref`/`DerefMut` access to a `VFS`.
///
/// Safe because the tracer is strictly single-threaded — the `VFS` is owned by
/// the `Hypervisor` and outlives all `TracedThread`s. The pointer is created at
/// `TracedThread` construction and never stored beyond the hypervisor's
/// lifetime.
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
    /// Maps (host_dev, host_ino) pairs to stable guest inode numbers. Essential
    /// for maintaining inode consistency across VFS operations.
    pub inode_map: RefCell<LruCache<(u64, u64), u64>>,
    pub next_inode: RefCell<u64>,
    resolution_cache: ResolutionCache,
    pub stats: Arc<RefCell<ProgramStats>>,
}

#[derive(Clone, Debug)]
pub struct DirEntry {
    pub name: OsString,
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

    pub fn clear_cache(&self) {
        self.resolution_cache.clear();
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
