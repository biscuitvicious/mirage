mod cache;
pub mod mount;
pub mod readdir;
pub mod resolve;

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    ffi::{OsStr, OsString},
    fmt::Debug,
    fs::{self, File, read_dir, remove_file},
    io,
    num::NonZeroUsize,
    ops::{Deref, DerefMut},
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use lru::LruCache;
use tracing::{debug, warn};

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

    pub fn rename(&self, cwd: &Path, old_guest: &Path, new_guest: &Path) -> io::Result<()> {
        // 1. Block rename on mount points or their ancestors FIRST.
        let old_is_mount =
            self.is_path_mount_point(old_guest) || self.is_ancestor_of_mount(old_guest);
        let new_is_mount =
            self.is_path_mount_point(new_guest) || self.is_ancestor_of_mount(new_guest);
        if old_is_mount || new_is_mount {
            return Err(io::Error::from_raw_os_error(libc::EBUSY));
        }

        // 2. Resolve both paths.
        // Resolve for old_guest with Read
        let old_res = self.resolve(old_guest, FsOp::Read, Symlinks::Leave, cwd)?;
        // Resolve for new_guest with Write (triggers copy-up of parent if needed)
        let new_res = self.resolve(new_guest, FsOp::Write, Symlinks::Leave, cwd)?;

        // 3. Prepare target: remove existing whiteout or file in upper if present
        if let Some(up) = self.find_upper_mount(new_guest) {
            let stripped = new_guest.strip_prefix(&up.guest_path).unwrap();
            let upper_path = up.host_path.join(stripped);
            let wh = wh_path(
                upper_path.parent().unwrap(),
                upper_path.file_name().unwrap(),
            );
            if wh.exists() {
                let _ = remove_file(&wh);
            }
            // If it's a file/symlink (not a directory), remove it so rename works cleanly
            if upper_path.exists() && !upper_path.is_dir() {
                let _ = remove_file(&upper_path);
            }
        }

        // 4. Check for cross-device or lower-to-upper move
        let cross_device = {
            let old_dev = fs::symlink_metadata(&old_res.host_path)
                .map(|m| m.dev())
                .unwrap_or(0);
            let new_parent = new_res.host_path.parent().unwrap_or(&new_res.host_path);
            let new_dev = fs::symlink_metadata(new_parent)
                .map(|m| m.dev())
                .unwrap_or(old_dev);
            old_dev != new_dev
        };

        let mut source_in_upper = false;
        if let Some(up) = self.find_upper_mount(old_guest)
            && old_res.host_path.starts_with(&up.host_path)
        {
            source_in_upper = true;
        }

        if cross_device || !source_in_upper {
            // Manual copy + delete (or whiteout)
            let meta = fs::symlink_metadata(&old_res.host_path)?;
            if meta.is_dir() {
                self.copy_dir_recursive(&old_res.host_path, &new_res.host_path)?;
                if source_in_upper {
                    let _ = fs::remove_dir_all(&old_res.host_path);
                }
            } else {
                if meta.file_type().is_symlink() {
                    let target = fs::read_link(&old_res.host_path)?;
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(target, &new_res.host_path)?;
                } else {
                    fs::copy(&old_res.host_path, &new_res.host_path)?;
                }
                if source_in_upper {
                    let _ = remove_file(&old_res.host_path);
                }
            }
        } else {
            // Normal rename in Upper
            fs::rename(&old_res.host_path, &new_res.host_path)?;
        }

        // 5. Create whiteout for the old name if it shadowed a lower layer
        if let Some((_, stack)) = self.find_mount_stack(old_guest) {
            let lowers: Vec<_> = stack
                .iter()
                .filter(|m| m.mode == MountMode::ReadOnly)
                .collect();
            if !lowers.is_empty() {
                let mut found_in_lower = false;
                if let Some(prefix) = stack.first().map(|m| &m.guest_path) {
                    let rel = old_guest.strip_prefix(prefix).unwrap();
                    for low in lowers {
                        if low.host_path.join(rel).exists() {
                            found_in_lower = true;
                            break;
                        }
                    }
                }
                if found_in_lower && let Some(up) = self.find_upper_mount(old_guest) {
                    let rel = old_guest.strip_prefix(&up.guest_path).unwrap();
                    let upper_path = up.host_path.join(rel);
                    let parent = upper_path.parent().unwrap();
                    let name = upper_path.file_name().unwrap();
                    let _ = fs::create_dir_all(parent);
                    let _ = File::create(wh_path(parent, name));
                }
            }
        }

        Ok(())
    }

    fn copy_dir_recursive(&self, from: &Path, to: &Path) -> io::Result<()> {
        if !to.exists() {
            fs::create_dir_all(to)?;
        }

        for entry in read_dir(from)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            let dest_path = to.join(entry.file_name());

            if file_type.is_dir() {
                self.copy_dir_recursive(&entry.path(), &dest_path)?;
            } else {
                fs::copy(entry.path(), &dest_path)?;
            }
        }

        Ok(())
    }

    /// Performs a virtual directory removal. This involves:
    /// 1. Verifying the upper directory contains only whiteouts (is logically empty).
    /// 2. Deleting those whiteouts.
    /// 3. Removing the upper directory.
    /// 4. Creating a whiteout in the parent to hide the directory from lower layers.
    ///    Returns Ok(()) if successful, or Err(ENOTEMPTY) if real files exist.
    pub fn rmdir_virtual(&self, cwd: &Path, guest_path: &Path) -> io::Result<()> {
        let span = tracing::debug_span!("rmdir_virtual", path = %guest_path.display());
        let _enter = span.enter();

        #[allow(clippy::io_other_error)]
        let resolved = self
            .resolve(guest_path, FsOp::Write, Symlinks::Follow, cwd)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

        if !resolved.is_mount_transformed {
            // Not in VFS, let the kernel handle it
            #[allow(clippy::io_other_error)]
            return Err(io::Error::new(io::ErrorKind::Other, "pass through"));
        }

        if self.is_path_mount_point(guest_path) {
            debug!(?guest_path, "Cannot rmdir: path is a mount point");
            return Err(io::Error::from_raw_os_error(libc::EBUSY));
        }

        // 1. Find the upper layer path (deepest matching RW mount)
        let mut best_match: Option<(&MountEntry, PathBuf)> = None;

        for m in &self.mounts {
            if m.mode == MountMode::ReadWrite
                && let Ok(sub) = guest_path.strip_prefix(&m.guest_path)
            {
                let candidate = m.host_path.join(sub);
                match &best_match {
                    None => best_match = Some((m, candidate)),
                    Some((best_m, _)) => {
                        // Select deepest match
                        if m.guest_path.components().count()
                            > best_m.guest_path.components().count()
                        {
                            best_match = Some((m, candidate));
                        }
                    }
                }
            }
        }

        let (best_mount, upper_path) = if let Some((m, path)) = best_match {
            (m, path)
        } else {
            return Err(io::Error::from_raw_os_error(libc::EACCES));
        };

        if !upper_path.exists() {
            // If it doesn't exist in upper, we can just jump to whiteout creation
            debug!(
                ?upper_path,
                "rmdir_virtual: upper path doesn't exist, skipping scan"
            );
        } else if !upper_path.is_dir() {
            debug!(?upper_path, "rmdir_virtual: upper path is not a directory");
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        } else {
            // 2. Scan upper directory to fail if real files exist
            //    and collect whiteouts to delete.
            let mut whiteouts_to_delete = Vec::new();

            for entry in read_dir(&upper_path)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().into_owned();

                if name == "." || name == ".." {
                    continue;
                }

                if let Some(_stripped) = name.strip_prefix(".wh.") {
                    // This includes standard whiteouts and .wh..wh..opq
                    whiteouts_to_delete.push(entry.path());
                } else if name.starts_with(".mirage_") {
                    // Internal transient files should also be cleaned up
                    whiteouts_to_delete.push(entry.path());
                } else {
                    // Start of non-whiteout file -> Directory not empty!
                    debug!(?name, path = ?upper_path, "rmdir_virtual: directory not empty (found real file)");
                    return Err(io::Error::from_raw_os_error(libc::ENOTEMPTY));
                }
            }

            // 3. Delete all whiteouts / internal files
            for wh in whiteouts_to_delete {
                debug!(?wh, "rmdir_virtual: cleaning up internal/whiteout file");
                remove_file(wh)?;
            }

            // 4. Remove the now-empty upper directory
            debug!(path = ?upper_path, "rmdir_virtual: removing upper directory");
            fs::remove_dir(&upper_path)?;
        }

        // 5. Create whiteout for the directory itself in the parent
        // Only create whiteout if the directory existed in the lower layer (i.e., it was shadowing something).
        // If the directory was created entirely in upper (never existed in lower), no whiteout is needed.
        if let Some(parent_guest) = guest_path.parent() {
            // Resolve parent with Write intent to trigger copy-up if needed
            let parent_res = self.resolve(parent_guest, FsOp::Write, Symlinks::Follow, cwd)?;

            if let Some(dirname) = guest_path.file_name() {
                // Check if this directory existed in any lower layer (any mount that
                // appears before the best match in the stack). If it shadows something
                // in a lower layer, a whiteout must be created.
                let mut exists_in_lower = false;
                for m in &self.mounts {
                    // Skip the best match itself and any mounts after it
                    if std::ptr::eq(m, best_mount) {
                        break;
                    }
                    if let Ok(sub) = guest_path.strip_prefix(&m.guest_path) {
                        let lower_path = m.host_path.join(sub);
                        if lower_path.is_dir() {
                            exists_in_lower = true;
                            debug!(
                                ?guest_path,
                                ?lower_path,
                                "rmdir_virtual: directory exists in lower, will create whiteout"
                            );
                            break;
                        }
                    }
                }

                if exists_in_lower {
                    let _ = Self::atomic_create_in_upper(
                        &parent_res.host_path,
                        &wh_name(dirname),
                        &self::resolve::next_staging_id().to_string(),
                        |staging_path| {
                            File::create(staging_path)?;
                            Ok(())
                        },
                    )?;
                } else {
                    debug!(
                        ?guest_path,
                        "rmdir_virtual: directory never existed in lower, skipping whiteout"
                    );
                }
            }
        }

        Ok(())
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
