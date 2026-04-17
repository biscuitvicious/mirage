mod cache;

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    ffi::{OsStr, OsString},
    fmt::Debug,
    fs::{self, File, OpenOptions, create_dir, read_dir, remove_file},
    io,
    num::NonZeroUsize,
    ops::{Deref, DerefMut},
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

use lru::LruCache;
use tracing::{Level, debug, error, instrument, trace, warn};

use util::{
    ffi::{CStringResultExt, TryToCString},
    mem::word_align,
};

use super::stats::ProgramStats;

use cache::{CacheKey, ResolutionCache, ResolutionFingerprint};

/// Bundles mutable state threaded through the recursive resolution loop.
/// Keeps function signatures manageable while allowing the resolver to
/// track symlink depth, total depth, and the fingerprint for caching.
#[derive(Default)]
struct ResolveContext {
    symlink_count: usize,
    total_depth_count: usize,
    fingerprint: ResolutionFingerprint,
}

static STAGING_COUNTER: AtomicU64 = AtomicU64::new(0);

fn next_staging_id() -> u64 {
    STAGING_COUNTER.fetch_add(1, Ordering::Relaxed)
}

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
    /// Indicates the path exists only in the VFS's logical view (e.g., a mount point directory that doesn't exist on the host). Host syscalls on this path will inevitably fail.
    ///
    /// TODO: This field is only used internally by VFS for path resolution logic (symlink checking, rename blocking).
    /// Consider making it internal-only rather than exposing it in the public ResolutionResult.
    pub is_virtual: bool, // Path only exists in Mirage imagination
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

    pub fn get_guest_inode(&self, host_dev: u64, host_ino: u64) -> u64 {
        let mut map = self.inode_map.borrow_mut();
        if let Some(&guest_ino) = map.get(&(host_dev, host_ino)) {
            guest_ino
        } else {
            let mut next = self.next_inode.borrow_mut();
            let guest_ino = *next;
            *next += 1;
            map.put((host_dev, host_ino), guest_ino);
            guest_ino
        }
    }

    pub fn add_mount(
        &mut self,
        host_path: PathBuf,
        guest_path: PathBuf,
        mode: MountMode,
        anchor: Option<Arc<File>>,
    ) {
        let normalized_host = normalize_path(&host_path);
        let normalized_guest = normalize_path(&guest_path);
        debug!(
            ?host_path,
            ?normalized_host,
            ?guest_path,
            ?normalized_guest,
            mode = ?mode,
            "Adding mount"
        );
        self.mounts.push(MountEntry {
            host_path: normalized_host,
            guest_path: normalized_guest.clone(),
            mode,
            anchor,
        });

        // Add all ancestors of the guest path to the ancestor cache
        // Note: we don't cache "/" or empty paths because is_ancestor_of_mount() handles root specially
        let mut ancestor = normalized_guest;
        while ancestor.pop() {
            if ancestor == Path::new("/") || ancestor.as_os_str().is_empty() {
                break;
            }

            self.mount_ancestors.insert(ancestor.clone());
        }
    }

    /// Check if a guest path is within any mount stack (i.e., it's a virtualized path)
    pub fn is_path_in_mount_stack(&self, guest_path: &Path) -> bool {
        self.find_mount_stack(guest_path).is_some()
    }

    /// Check if a guest path is on a read-only mount (no ReadWrite entry in its mount stack).
    pub fn is_mount_stack_read_only(&self, guest_path: &Path) -> bool {
        let Some((_prefix, stack)) = self.find_mount_stack(guest_path) else {
            return false;
        };
        !stack.iter().any(|m| m.mode == MountMode::ReadWrite)
    }

    /// Check if a guest path IS a mount point (exact match).
    pub fn is_path_mount_point(&self, guest_path: &Path) -> bool {
        self.mounts.iter().any(|m| m.guest_path == guest_path)
    }

    /// Checks if a path is an ancestor of any mount point (regardless of whether the path exists).
    /// This is used to block operations like rmdir/rename on mount ancestors, matching Linux EBUSY semantics.
    ///
    /// Note: Root ("/") is handled specially - it returns true explicitly rather than being stored
    /// in the mount_ancestors set, since we don't add root to avoid polluting the cache.
    pub fn is_ancestor_of_mount(&self, guest_path: &Path) -> bool {
        // Root "/" is only a virtual ancestor if there are actual mounts defined.
        // For transparent passthrough (no mounts), "/" should pass through to host.
        if guest_path == Path::new("/") {
            return !self.mounts.is_empty();
        }

        // A path is only a proper ancestor of a mount if it's strictly shorter
        // than the mount point. For example, /home is an ancestor of /home/user,
        // but /home/user is NOT an ancestor of /home/user (it's the mount point itself).
        if self.mount_ancestors.contains(guest_path) {
            return true;
        }

        for m in &self.mounts {
            if m.guest_path.starts_with(guest_path)
                && m.guest_path.components().count() > guest_path.components().count()
            {
                return true;
            }
        }
        false
    }

    #[instrument(level = Level::TRACE, skip(self))]
    fn find_mount_stack(&self, guest_path: &Path) -> Option<(PathBuf, Vec<&MountEntry>)> {
        trace!(available_mounts = self.mounts.len(), "Available mounts");
        for (i, m) in self.mounts.iter().enumerate() {
            trace!(mount_index = i, guest_path = ?m.guest_path, "Mount info");
        }

        let mut best_prefix: Option<PathBuf> = None;
        for (idx, m) in self.mounts.iter().enumerate() {
            // Only match if guest_path is AT or UNDER the mount point
            // (not just sharing a common prefix like /tmp/a vs /tmp/alice)
            let is_under_mount = if guest_path == m.guest_path {
                // Exact match - this path IS the mount point
                true
            } else if guest_path.starts_with(&m.guest_path) {
                // Subpath match - ensure the next character is "/" to avoid /tmp/a matching /tmp/alice
                // e.g., /tmp/alice should NOT match /tmp/alice-bob
                // For root mount ("/"), always match subpaths
                if m.guest_path.as_os_str().len() == 1 {
                    // Mount is root "/", so any path under "/" is under this mount
                    true
                } else {
                    let mount_len = m.guest_path.as_os_str().len();
                    let guest_str = guest_path.as_os_str();
                    if mount_len < guest_str.len() {
                        let next_char = guest_str.as_bytes().get(mount_len).copied();
                        next_char == Some(b'/')
                    } else {
                        true // Exact match handled above
                    }
                }
            } else {
                false
            };

            if is_under_mount {
                trace!(mount_index = idx, mount_path = ?m.guest_path, "Match found");
                match &best_prefix {
                    None => best_prefix = Some(m.guest_path.clone()),
                    Some(best) => {
                        if m.guest_path.components().count() > best.components().count() {
                            best_prefix = Some(m.guest_path.clone());
                        }
                    }
                }
            } else {
                trace!(mount_index = idx, mount_path = ?m.guest_path, "No match");
            }
        }

        if let Some(prefix) = best_prefix {
            let stack: Vec<_> = self
                .mounts
                .iter()
                .filter(|m| m.guest_path == prefix)
                .collect();
            trace!(
                prefix = ?prefix,
                stack_len = stack.len(),
                "Mount stack matches"
            );
            Some((prefix, stack))
        } else {
            debug!(?guest_path, "No mount stack matches");
            None
        }
    }

    /// Checks if a path is a "virtual ancestor" of any mount point.
    pub fn is_virtual_ancestor(&self, guest_path: &Path) -> bool {
        self.is_ancestor_of_mount(guest_path)
    }

    /// Checks if there's a writable mount point at or below the given guest path.
    /// This is used to determine if writes to virtual ancestors should be allowed.
    pub fn has_writable_mount_below(&self, guest_path: &Path) -> bool {
        for m in &self.mounts {
            if m.mode == MountMode::ReadWrite {
                // Check if mount's guest path is at or below guest_path
                if m.guest_path.starts_with(guest_path) || guest_path == Path::new("/") {
                    return true;
                }
            }
        }
        false
    }

    /// Strips a suffix path from a host path by removing the same number of components.
    /// For example: strip_suffix_path("/host/upper/b", "/b") = "/host/upper"
    fn strip_suffix_path(host_path: &Path, suffix: &Path) -> PathBuf {
        let suffix_components = suffix.components().count();
        let mut result = host_path.to_path_buf();
        for _ in 0..suffix_components {
            result = result.parent().unwrap_or(&result).to_path_buf();
        }
        result
    }

    fn generate_staging_name(prefix: &str, name: &OsStr, pid: &str) -> OsString {
        let mut staging = OsString::from(prefix);
        staging.push(name);
        staging.push(".");
        staging.push(pid);
        staging
    }

    fn atomic_install(staging_path: &Path, target_path: &Path) -> io::Result<()> {
        if let Err(e) = fs::rename(staging_path, target_path) {
            if e.raw_os_error() == Some(libc::EXDEV) {
                // EXDEV: Fallback to copy-and-delete for files
                if staging_path.is_dir() {
                    return Err(e);
                }
                let copy_result = fs::copy(staging_path, target_path);
                if let Err(e) = remove_file(staging_path) {
                    warn!("Cleanup failed: {}", e);
                }
                copy_result?;
            } else {
                // Check if target exists now (race condition)
                if !target_path.exists() {
                    return Err(e);
                }
                // Cleanup
                if staging_path.is_dir() {
                    if let Err(e) = fs::remove_dir_all(staging_path) {
                        warn!("Cleanup failed: {}", e);
                    }
                } else if let Err(e) = remove_file(staging_path) {
                    warn!("Cleanup failed: {}", e);
                }
            }
        }
        Ok(())
    }

    fn atomic_create_in_upper<F>(
        upper_dir: &Path,
        name: &OsStr,
        pid_str: &str,
        create_fn: F,
    ) -> io::Result<PathBuf>
    where
        F: FnOnce(&Path) -> io::Result<()>,
    {
        let target_path = upper_dir.join(name);
        let staging_name = Self::generate_staging_name(".mirage_staging.", name, pid_str);
        let staging_path = upper_dir.join(staging_name);

        create_fn(&staging_path)?;
        if let Err(e) = Self::atomic_install(&staging_path, &target_path) {
            if let Err(e) = remove_file(&staging_path) {
                warn!("Cleanup failed: {}", e);
            }
            return Err(e);
        }
        Ok(target_path)
    }

    /// Resolves the path component-by-component to strictly enforce jail boundaries. This prevents "wormhole" attacks where a symlink in the middle of a path points outside the jail.
    /// Resolves a guest path to a host path, handling layering, copy-up, and whiteouts.
    ///
    /// # Side Effects
    ///
    /// WARNING: This function performs filesystem mutations when `op` implies writing or deleting.
    /// - `FsOp::Write` / `FsOp::Mkdir`: May trigger copy-up from lower layers to upper layer.
    /// - `FsOp::Delete`: May create whiteout files in the upper layer.
    ///
    /// Do not call this function with mutating operations unless you intend to perform the mutation.
    /// For checking existence or permissions without mutation, use `FsOp::Read`.
    ///
    /// TODO: Refactor `resolve` to be side-effect free. Currently, it performs CoW and resurrection
    /// during resolution if `op` implies mutation. This can lead to unintended filesystem changes
    /// if resolution is called speculatively or fails later.
    #[instrument(level = Level::DEBUG, skip(self))]
    pub fn resolve(
        &self,
        guest_path: &Path,
        op: FsOp,
        symlinks: Symlinks,
        cwd: &Path,
    ) -> io::Result<ResolutionResult> {
        let start = Instant::now();

        let normalized = normalize_path(cwd.join(guest_path));

        let key = CacheKey {
            guest_path: normalized.clone(),
            op,
            symlinks,
        };

        let result = if let Some(result) = self.resolution_cache.lookup(&key) {
            trace!(path = %normalized.display(), "Cache HIT");
            self.stats.borrow_mut().vfs.record_cache_hit();
            Ok(result)
        } else {
            let mut ctx = ResolveContext::default();
            let result = self.resolve_impl(&normalized, op, symlinks, cwd, &mut ctx);

            if let Ok(res) = &result {
                self.stats.borrow_mut().vfs.record_cache_miss();
                self.resolution_cache
                    .insert(key, res.clone(), ctx.fingerprint);
                trace!(path = %normalized.display(), "Cache MISS");
            }

            result
        };

        self.stats.borrow_mut().vfs.resolve.record(result, start)
    }

    fn resolve_impl(
        &self,
        guest_path: &Path,
        op: FsOp,
        symlinks: Symlinks,
        cwd: &Path,
        ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        let span = tracing::debug_span!("resolve", path = %guest_path.display(), op = ?op, symlinks = ?symlinks);
        let _enter = span.enter();

        if guest_path.as_os_str().len() + 1 > 4096 {
            return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }

        let current_guest = normalize_path(cwd.join(guest_path));

        const MAX_SYMLINKS: usize = 40;
        const MAX_DEPTH: usize = 255;

        // We resolve the path component by component to handle intermediate symlinks correctly.
        // This is the only way to prevent "wormhole" escapes where an intermediate component
        // is a symlink pointing outside the jail.
        let mut resolved_guest = PathBuf::from("/");
        let components: Vec<_> = current_guest
            .components()
            .filter(|c| matches!(c, std::path::Component::Normal(_)))
            .collect();

        for (i, comp) in components.iter().enumerate() {
            ctx.total_depth_count += 1;
            if ctx.total_depth_count > MAX_DEPTH {
                return Err(io::Error::from_raw_os_error(libc::ELOOP));
            }

            let is_last = i == components.len() - 1;
            resolved_guest.push(comp);

            loop {
                // Resolve the current prefix
                // Strategy: Use Read first to avoid side effects (copy-up) on symlinks if we are following them.
                // If it turns out to be a non-symlink (or doesn't exist) and we needed Write, we re-resolve.
                let first_op = if is_last && symlinks == Symlinks::Leave {
                    op
                } else {
                    FsOp::Read
                };

                let mut res = self.resolve_prefix(&resolved_guest, guest_path, first_op, ctx);

                // If we used Read but needed Write/Delete/etc, check if we need to upgrade.
                let mut cached_file_type = res.as_ref().ok().and_then(|r| r.file_type);
                if is_last && symlinks == Symlinks::Follow && op != FsOp::Read {
                    let needs_upgrade = match &res {
                        Ok(r) => match cached_file_type {
                            Some(ft) => !ft.is_symlink(),
                            None => match fs::symlink_metadata(&r.host_path) {
                                Ok(meta) => {
                                    cached_file_type = Some(meta.file_type());
                                    !meta.file_type().is_symlink()
                                }
                                Err(_) => true,
                            },
                        },
                        Err(e) if e.kind() == io::ErrorKind::NotFound => true,
                        _ => false,
                    };

                    if needs_upgrade {
                        cached_file_type = None;
                        res = self.resolve_prefix(&resolved_guest, guest_path, op, ctx);
                    }
                }

                let res = res?;

                let file_type = cached_file_type.or(res.file_type).or_else(|| {
                    fs::symlink_metadata(&res.host_path)
                        .ok()
                        .map(|m| m.file_type())
                });

                if res.is_virtual || res.host_path.as_os_str().is_empty() || file_type.is_none() {
                    if is_last {
                        return Ok(res);
                    }
                    break;
                }

                ctx.fingerprint.record(&res.host_path);

                let file_type = file_type.unwrap();
                if file_type.is_symlink() {
                    ctx.symlink_count += 1;
                    if ctx.symlink_count > MAX_SYMLINKS {
                        return Err(io::Error::from_raw_os_error(libc::ELOOP));
                    }

                    // If we are at the last component and Symlinks::Leave is requested, we are done.
                    if is_last && symlinks == Symlinks::Leave {
                        return Ok(res);
                    }

                    let target = fs::read_link(&res.host_path)?;
                    if target.is_absolute() {
                        // Absolute symlink: restart resolution from the new absolute path
                        let mut new_path = normalize_path(&target);
                        // Append remaining components
                        for next_comp in &components[i + 1..] {
                            new_path.push(next_comp);
                        }
                        // Tail call optimization: restart the whole resolve with the new path
                        return self.resolve_impl(&new_path, op, symlinks, cwd, ctx);
                    } else {
                        // Relative symlink: replace current component and continue
                        resolved_guest.pop();
                        resolved_guest.push(target);
                        resolved_guest = normalize_path(&resolved_guest);
                        // Continue the inner loop to resolve the new symlink target
                    }
                } else {
                    // Not a symlink, proceed to next component
                    if is_last {
                        return Ok(res);
                    }
                    break;
                }
            }
        }

        // Final resolution of the fully expanded path
        self.resolve_prefix(&resolved_guest, guest_path, op, ctx)
    }

    /// Internal helper to resolve a path prefix without symlink following
    fn resolve_prefix(
        &self,
        guest_path: &Path,
        original_path: &Path,
        op: FsOp,
        ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        if let Some((prefix, stack)) = self.find_mount_stack(guest_path) {
            let sub_path = guest_path.strip_prefix(&prefix).unwrap();
            self.resolve_stack(original_path, stack, sub_path, op, ctx)
        } else if self.is_virtual_ancestor(guest_path) {
            if op == FsOp::Read {
                let host_path = guest_path.to_path_buf();
                if host_path.is_dir() {
                    return Ok(ResolutionResult {
                        guest_path: original_path.to_path_buf(),
                        host_path,
                        suppress_syscall: false,
                        is_virtual: false,
                        is_mount_transformed: true,
                        file_type: None,
                    });
                }
                return Ok(ResolutionResult {
                    guest_path: original_path.to_path_buf(),
                    host_path,
                    suppress_syscall: true,
                    is_virtual: true,
                    is_mount_transformed: true,
                    file_type: None,
                });
            }

            // For writes, "mkdir on demand": create ancestor directories in the host
            if self.has_writable_mount_below(guest_path) {
                // Find the deepest writable mount
                let mut best_mount: Option<&MountEntry> = None;
                let mut best_depth = 0;
                for m in &self.mounts {
                    if m.mode == MountMode::ReadWrite && m.guest_path.starts_with(guest_path) {
                        let depth = m.guest_path.components().count();
                        if depth > best_depth {
                            best_depth = depth;
                            best_mount = Some(m);
                        }
                    }
                }

                if let Some(mount) = best_mount {
                    // Compute the host path for the virtual ancestor write
                    // If mount is at /guest/a/b mapping to /host/x/b,
                    // then /guest/a maps to /host/x, and /guest/a/file maps to /host/x/file
                    let mount_relative = mount.guest_path.strip_prefix(guest_path).unwrap();
                    let host_ancestor = Self::strip_suffix_path(&mount.host_path, mount_relative);
                    let target_relative = original_path
                        .strip_prefix(guest_path)
                        .unwrap_or(std::path::Path::new(""));
                    let host_path = host_ancestor.join(target_relative);

                    return Ok(ResolutionResult {
                        guest_path: original_path.to_path_buf(),
                        host_path,
                        suppress_syscall: false,
                        is_virtual: true,
                        is_mount_transformed: true,
                        file_type: None,
                    });
                }
            }

            // Read-only virtual ancestor - deny write
            Err(io::Error::from_raw_os_error(libc::EROFS))
        } else {
            // Transparent fallback
            Ok(ResolutionResult {
                guest_path: original_path.to_path_buf(),
                host_path: guest_path.to_path_buf(),
                suppress_syscall: false,
                is_virtual: false,
                is_mount_transformed: false,
                file_type: None,
            })
        }
    }

    /// Implements the core OverlayFS behavior: searching from top (RW) to bottom (RO) layers, respecting whiteouts (`.wh.prefix`), and handling Copy-On-Write (CoW) for modifications.
    fn resolve_stack(
        &self,
        original_path: &Path,
        stack: Vec<&MountEntry>,
        sub_path: &Path,
        op: FsOp,
        ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        if let Some(first_mount) = stack.first()
            && first_mount.host_path.is_file()
            && !sub_path.as_os_str().is_empty()
        {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }

        let sub_components: Vec<_> = sub_path.components().map(|c| c.as_os_str()).collect();
        if sub_components.is_empty() {
            let path = if let Some(up) = stack.iter().rfind(|m| m.mode == MountMode::ReadWrite) {
                up.host_path.clone()
            } else {
                stack
                    .iter()
                    .rfind(|m| m.mode == MountMode::ReadOnly)
                    .unwrap()
                    .host_path
                    .clone()
            };
            return Ok(ResolutionResult {
                guest_path: original_path.to_path_buf(),
                host_path: path,
                suppress_syscall: false,
                is_virtual: false,
                is_mount_transformed: true, // Mount transformation
                file_type: None,
            });
        }

        let uppers: Vec<&MountEntry> = stack
            .iter()
            .filter(|m| m.mode == MountMode::ReadWrite)
            .copied()
            .collect();
        let lowers: Vec<&MountEntry> = stack
            .iter()
            .filter(|m| m.mode == MountMode::ReadOnly)
            .copied()
            .collect();

        debug!(?uppers, ?lowers, "Mount stack for resolution");

        let upper = uppers.last().cloned();

        let mut current_upper_dir = if let Some(up) = &upper {
            up.host_path.clone()
        } else {
            PathBuf::new()
        };

        let mut current_top = if let Some(up) = upper {
            up.host_path.clone()
        } else {
            // If no RW layer, use the topmost RO layer to track the path.
            // This ensures we return a valid host path even if the file doesn't exist.
            lowers
                .last()
                .expect("Mount stack must have at least one layer")
                .host_path
                .clone()
        };
        let mut is_in_lower = false;
        let mut found_lower_path = PathBuf::new();
        let mut lower_blocked = false;
        let mut final_file_type: Option<fs::FileType> = None;

        let pid_str = next_staging_id().to_string();

        let mut current_guest_path = stack[0].guest_path.clone();

        for (i, &comp) in sub_components.iter().enumerate() {
            let is_last = i == sub_components.len() - 1;
            current_guest_path.push(comp);
            let mut is_resurrection = false;

            if !current_upper_dir.as_os_str().is_empty()
                && current_upper_dir.exists()
                && let wh_path = wh_path(&current_upper_dir, comp)
                && wh_path.exists()
            {
                debug!(wh_path = %wh_path.display(), "Found whiteout");

                if is_last && op == FsOp::Mkdir {
                    // PLANT-THEN-REVEAL RESURRECTION
                    Self::atomic_create_in_upper(
                        &current_upper_dir,
                        comp,
                        &pid_str,
                        |staging_path| {
                            create_dir(staging_path)?;
                            File::create(staging_path.join(WH_WH_OPQ))?;

                            Ok(())
                        },
                    )?;

                    // 4. Reveal (Remove Whiteout)
                    if let Err(e) = remove_file(&wh_path) {
                        warn!("Cleanup failed: {}", e);
                    }

                    is_resurrection = true;
                } else if is_last && op == FsOp::Write {
                    // File resurrection
                    Self::atomic_create_in_upper(
                        &current_upper_dir,
                        comp,
                        &pid_str,
                        |staging_path| {
                            OpenOptions::new()
                                .write(true)
                                .create_new(true)
                                .open(staging_path)?;

                            Ok(())
                        },
                    )?;

                    // 3. Reveal (Remove Whiteout)
                    if let Err(e) = remove_file(&wh_path) {
                        warn!("Cleanup failed: {}", e);
                    }

                    is_resurrection = true;
                } else {
                    debug!(
                        wh_path = %wh_path.display(),
                        "Lower layer blocked by whiteout"
                    );

                    return Err(io::Error::from(io::ErrorKind::NotFound));
                }
            }

            let next_upper = if current_upper_dir.as_os_str().is_empty() {
                PathBuf::new()
            } else {
                current_upper_dir.join(comp)
            };

            let mut next_lower = PathBuf::new();
            let mut next_lower_meta: Option<fs::Metadata> = None;
            if !is_resurrection && !lower_blocked {
                for low in lowers.iter().rev() {
                    let sub = sub_path_slice(&sub_components[..i + 1]);
                    let candidate = low.host_path.join(&sub);
                    trace!(?candidate, "Checking lower layer");
                    if let Ok(meta) = candidate.symlink_metadata() {
                        next_lower = candidate.clone();
                        next_lower_meta = Some(meta);
                        ctx.fingerprint.record(&candidate);
                        trace!(host_path = ?next_lower, "Found in lower layer");
                        break;
                    }
                }
            }

            if let Ok(upper_meta) = next_upper.symlink_metadata() {
                ctx.fingerprint.record_with_meta(&next_upper, &upper_meta);
                debug!(?next_upper, "Found in upper");
                current_top = next_upper.clone();
                current_upper_dir = next_upper;
                is_in_lower = false;

                if is_last {
                    final_file_type = Some(upper_meta.file_type());
                }

                // Opaque Directory Check
                if current_top.is_dir() && current_top.join(WH_WH_OPQ).exists() {
                    debug!("Directory is opaque");
                    found_lower_path = PathBuf::new();
                    lower_blocked = true;
                } else if !next_lower.as_os_str().is_empty() {
                    found_lower_path = next_lower;
                }
            } else if !next_lower.as_os_str().is_empty() {
                debug!(?next_lower, "Not in upper, using lower");
                if upper.is_some() {
                    current_top = next_upper.clone();
                } else {
                    current_top = next_lower.clone();
                }
                current_upper_dir = next_upper;
                found_lower_path = next_lower;
                is_in_lower = true;
                if is_last {
                    final_file_type = next_lower_meta.as_ref().map(|m| m.file_type());
                }
            } else {
                // Not found in any physical layer.
                if upper.is_some() {
                    current_top = next_upper.clone();
                } else {
                    current_top = current_top.join(comp);
                }

                // If this path component is a virtual ancestor of another mount point,
                // it logically exists as a virtual directory.
                if self.is_ancestor_of_mount(&current_guest_path) {
                    if is_last {
                        if op == FsOp::Read {
                            if current_top.is_dir() {
                                return Ok(ResolutionResult {
                                    guest_path: original_path.to_path_buf(),
                                    host_path: current_top,
                                    suppress_syscall: false,
                                    is_virtual: false,
                                    is_mount_transformed: true,
                                    file_type: None,
                                });
                            }
                            return Ok(ResolutionResult {
                                guest_path: original_path.to_path_buf(),
                                host_path: current_top,
                                suppress_syscall: true,
                                is_virtual: true,
                                is_mount_transformed: true,
                                file_type: None,
                            });
                        }

                        // For destructive writes (Delete), block with EBUSY.
                        // You cannot remove a mount ancestor (matches Linux semantics).
                        if op == FsOp::Delete {
                            return Err(io::Error::from_raw_os_error(libc::EBUSY));
                        }

                        // For non-destructive writes (Mkdir, Write, etc.), allow.
                        // The directory should be created so the mount point can be used.
                        // This allows `mkdir -p /work/parent` when /work/parent/child is a mount.
                        if op == FsOp::Mkdir {
                            // "mkdir on demand" - find the PARENT mount (the mount whose
                            // guest_path is the longest prefix of current_guest_path) and
                            // compute host path relative to it.
                            if self.has_writable_mount_below(&current_guest_path)
                                && let Some(parent_mount) = self
                                    .mounts
                                    .iter()
                                    .filter(|m| {
                                        m.mode == MountMode::ReadWrite
                                            && current_guest_path.starts_with(&m.guest_path)
                                            && m.guest_path != current_guest_path
                                    })
                                    .max_by_key(|m| m.guest_path.components().count())
                            {
                                let mount_relative = current_guest_path
                                    .strip_prefix(&parent_mount.guest_path)
                                    .unwrap_or(Path::new(""));
                                let host_path = parent_mount.host_path.join(mount_relative);

                                return Ok(ResolutionResult {
                                    guest_path: original_path.to_path_buf(),
                                    host_path,
                                    suppress_syscall: false,
                                    is_virtual: true,
                                    is_mount_transformed: true,
                                    file_type: None,
                                });
                            }
                        }

                        // For other writes on virtual ancestors, return EBUSY
                        return Err(io::Error::from_raw_os_error(libc::EBUSY));
                    }
                    // Not last component: continue traversal through virtual directory.
                    current_upper_dir = PathBuf::new();
                    is_in_lower = false;
                    continue;
                }

                if is_last {
                    // Check writability before returning Ok for a new file
                    if (op == FsOp::Write
                        || op == FsOp::Mkdir
                        || op == FsOp::CopyUp
                        || op == FsOp::CheckWrite)
                        && upper.is_none()
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::ReadOnlyFilesystem,
                            "No writable layer",
                        ));
                    }

                    return Ok(ResolutionResult {
                        guest_path: original_path.to_path_buf(),
                        host_path: current_top,
                        suppress_syscall: false,
                        is_virtual: false,
                        is_mount_transformed: true, // Mount transformation
                        file_type: None,
                    });
                }
                return Err(io::Error::from(io::ErrorKind::NotFound));
            }

            if !is_last
                && (op == FsOp::Write || op == FsOp::Mkdir)
                && is_in_lower
                && !current_top.as_os_str().is_empty()
                && !current_top.exists()
            {
                // Atomic directory creation (ignore if already exists)
                let _ = create_dir(&current_top);
            }
        }

        if is_in_lower {
            if op == FsOp::Write
                || op == FsOp::Mkdir
                || op == FsOp::CopyUp
                || op == FsOp::CheckWrite
            {
                if upper.is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::ReadOnlyFilesystem,
                        "No writable layer",
                    ));
                }

                if op == FsOp::CheckWrite {
                    let path = if !found_lower_path.as_os_str().is_empty() {
                        found_lower_path
                    } else {
                        current_top
                    };
                    return Ok(ResolutionResult {
                        guest_path: original_path.to_path_buf(),
                        host_path: path,
                        suppress_syscall: false,
                        is_virtual: false,
                        is_mount_transformed: true,
                        file_type: final_file_type,
                    });
                }

                // If it exists already, we just proceed.
                // If it doesn't, we copy up or create it.
                if !current_top.exists() {
                    if let Some(p) = current_top.parent() {
                        let _ = fs::create_dir_all(p);
                    }
                    if found_lower_path.is_dir() {
                        // Atomic mkdir (ignore if exists)
                        let _ = create_dir(&current_top);
                    } else {
                        // File copy-up
                        let target_name = current_top.file_name().unwrap_or_default();
                        let parent = current_top.parent().expect("RW target must have parent");

                        let _ = Self::atomic_create_in_upper(
                            parent,
                            target_name,
                            &pid_str,
                            |staging_path| {
                                fs::copy(&found_lower_path, staging_path)?;
                                Ok(())
                            },
                        )?;
                    }
                }

                // For CopyUp, we are done. For others, we proceed to host syscall.
                Ok(ResolutionResult {
                    guest_path: original_path.to_path_buf(),
                    host_path: current_top,
                    suppress_syscall: op == FsOp::CopyUp,
                    is_virtual: false,
                    is_mount_transformed: true, // Mount transformation
                    file_type: final_file_type,
                })
            } else if op == FsOp::Delete {
                // For ReadOnly mounts (no upper layer), delete should fail entirely.
                // For overlays with writable upper, allow whiteout creation.
                if upper.is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "Read-only filesystem",
                    ));
                }

                // Create a whiteout ONLY if it shadows a lower layer
                if let Some(filename) = current_top.file_name()
                    && let Some(parent) = current_top.parent()
                {
                    fs::create_dir_all(parent)?;

                    let _ = Self::atomic_create_in_upper(
                        parent,
                        &wh_name(filename),
                        &pid_str,
                        |staging_path| {
                            File::create(staging_path)?;
                            Ok(())
                        },
                    )?;
                }
                Ok(ResolutionResult {
                    guest_path: original_path.to_path_buf(),
                    host_path: current_top,
                    suppress_syscall: true, // MUST suppress because host path is in RO layer
                    is_virtual: false,
                    is_mount_transformed: true, // Mount transformation
                    file_type: final_file_type,
                })
            } else {
                Ok(ResolutionResult {
                    guest_path: original_path.to_path_buf(),
                    host_path: found_lower_path,
                    suppress_syscall: false,
                    is_virtual: false,
                    is_mount_transformed: true, // Mount transformation
                    file_type: final_file_type,
                })
            }
        } else {
            // Path is fully in upper (or doesn't exist in lower).
            if op == FsOp::Read && !current_top.exists() && self.is_ancestor_of_mount(original_path)
            {
                return Ok(ResolutionResult {
                    guest_path: original_path.to_path_buf(),
                    host_path: current_top,
                    suppress_syscall: true,
                    is_virtual: true,
                    is_mount_transformed: true,
                    file_type: final_file_type,
                });
            }

            if op == FsOp::Write
                || op == FsOp::Mkdir
                || op == FsOp::CopyUp
                || op == FsOp::CheckWrite
            {
                // Check if the topmost layer is actually writable
                if upper.is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::ReadOnlyFilesystem,
                        "No writable layer",
                    ));
                }
            }

            if op == FsOp::Delete {
                // Check if it shadows any lower layer - must check ALL lower layers,
                // not just the last one. found_lower_path may contain the path of an
                // ancestor, so we need to check if the actual file (current_top) has
                // a corresponding path in ANY lower layer.
                if !found_lower_path.as_os_str().is_empty()
                    && let Some(upper_prefix) = upper
                    && let Ok(stripped) = current_top.strip_prefix(&upper_prefix.host_path)
                    // Check ALL lower layers, not just the last one
                    && lowers.iter().rev().any(|lower_mount| {
                        lower_mount.host_path.join(stripped).exists()
                    })
                    // Create whiteout
                    && let Some(parent) = current_top.parent()
                    && let Some(filename) = current_top.file_name()
                {
                    // Atomic creation
                    File::create(wh_path(parent, filename))?;
                }
            }

            if op == FsOp::Read && !current_top.exists() && self.is_ancestor_of_mount(original_path)
            {
                return Ok(ResolutionResult {
                    guest_path: original_path.to_path_buf(),
                    host_path: current_top,
                    suppress_syscall: true,
                    is_virtual: true,
                    is_mount_transformed: true,
                    file_type: final_file_type,
                });
            }

            Ok(ResolutionResult {
                guest_path: original_path.to_path_buf(),
                host_path: current_top,
                suppress_syscall: false,
                is_virtual: false,
                is_mount_transformed: true, // Mount transformation
                file_type: final_file_type,
            })
        }
    }

    pub fn mask_path(&self, host_path: impl AsRef<Path>) -> Option<PathBuf> {
        let mut best_match: Option<(&MountEntry, PathBuf)> = None;
        let host_path = normalize_path(host_path);

        for m in &self.mounts {
            // m.host_path is already normalized by add_mount
            if let Ok(rel) = host_path.strip_prefix(&m.host_path) {
                let guest = m.guest_path.join(rel);
                match &best_match {
                    None => best_match = Some((m, guest)),
                    Some((best_m, _))
                        if m.host_path.components().count()
                            > best_m.host_path.components().count() =>
                    {
                        best_match = Some((m, guest));
                    }
                    _ => {}
                }
            }
        }
        best_match.map(|(_, guest)| normalize_path(&guest))
    }

    pub fn readdir(&self, guest_path: &Path, cwd: &Path) -> io::Result<Vec<DirEntry>> {
        let start = Instant::now();
        let span = tracing::debug_span!("readdir", path = %guest_path.display());
        let _enter = span.enter();

        let guest_path = normalize_path(guest_path);
        let mut entries = HashMap::new();
        let mut whiteouts = std::collections::HashSet::new();

        // First resolve the guest_path to get host paths for . and ..
        let dir_host_path = match self.resolve(&guest_path, FsOp::Read, Symlinks::Follow, cwd) {
            Ok(res) if !res.host_path.as_os_str().is_empty() => Some(res.host_path.clone()),
            _ => None,
        };

        let dotdot_host_path =
            match self.resolve(&guest_path.join(".."), FsOp::Read, Symlinks::Follow, cwd) {
                Ok(res) if !res.host_path.as_os_str().is_empty() => res.host_path.clone(),
                _ => PathBuf::from("/"),
            };

        // Use dummy dev/ino for . and ..
        let dot_ino = Self::fnv1a_hash(".".as_bytes());

        entries.insert(
            ".".to_string(),
            DirEntry {
                name: ".".to_string(),
                d_type: 4,
                host_dev: 0,
                host_ino: 0,
                guest_ino: dot_ino,
                host_path: dir_host_path.clone().unwrap_or_default(),
            },
        );

        let dotdot_ino = Self::fnv1a_hash("..".as_bytes());

        entries.insert(
            "..".to_string(),
            DirEntry {
                name: "..".to_string(),
                d_type: 4,
                host_dev: 0,
                host_ino: 0,
                guest_ino: dotdot_ino,
                host_path: dotdot_host_path,
            },
        );

        // 1. Standard readdir if exists on host
        // We must resolve the guest path to its host equivalent before reading.
        if let Some(dir_host_path) = &dir_host_path
            && let Ok(dir) = read_dir(dir_host_path)
        {
            for entry in dir.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();

                // Filter out whiteout markers and internal files from host directory listing
                if name.starts_with(".wh.") || name.starts_with(".mirage_") {
                    continue;
                }

                // Get metadata - if this fails (e.g., file was removed between readdir and stat), skip this entry
                let meta = match entry.metadata() {
                    Ok(meta) => meta,
                    Err(_) => continue, // Skip entries that disappeared
                };

                let d_type = match entry.file_type() {
                    Ok(filetype) if filetype.is_dir() => 4,
                    Err(_) => continue, // Skip entries we can't determine the type of
                    _ => 8,
                };

                let host_dev = meta.dev();
                let host_ino = meta.ino();
                let guest_ino = self.get_guest_inode(host_dev, host_ino);

                let host_path = dir_host_path.join(&name);

                entries.insert(
                    name.clone(),
                    DirEntry {
                        name,
                        d_type,
                        host_dev,
                        host_ino,
                        guest_ino,
                        host_path,
                    },
                );
            }
        }

        // 2. Overlay injection
        if let Some((prefix, stack)) = self.find_mount_stack(&guest_path) {
            let sub = guest_path.strip_prefix(&prefix).unwrap();

            // Forward iteration: Lower to Upper.
            // Later layers override earlier ones (OverlayFS behavior).
            for m in stack {
                if m.mode == MountMode::WorkDir {
                    continue;
                }

                let layer_path = m.host_path.join(sub);
                if let Ok(dir) = read_dir(&layer_path) {
                    let entry_dir_path = layer_path.clone();
                    // Check for opaque marker in THIS layer
                    if layer_path.join(WH_WH_OPQ).exists() {
                        // If opaque, clear previous entries from lower layers/host
                        entries.retain(|name, _| name == "." || name == "..");
                        whiteouts.clear();
                    }

                    for entry in dir.flatten() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if name == WH_WH_OPQ || name.starts_with(".mirage_") {
                            continue;
                        } // Hide marker and internal files from output

                        if let Some(stripped) = name.strip_prefix(".wh.") {
                            let target = stripped.to_string();
                            entries.remove(&target);
                            whiteouts.insert(target);
                        } else {
                            let target = name.clone();
                            // A real file in a higher layer resurrects a whiteout from a lower one
                            whiteouts.remove(&target);

                            let ft = entry.file_type().ok();
                            let d_type = if ft.map(|f| f.is_dir()).unwrap_or(false) {
                                4
                            } else {
                                8
                            };
                            let meta = entry.metadata().ok();
                            let host_dev = meta.as_ref().map(|m| m.dev()).unwrap_or(0);
                            let host_ino = meta.as_ref().map(|m| m.ino()).unwrap_or(0);
                            let guest_ino = if host_dev == 0 && host_ino == 0 {
                                // Dummy inode for virtual entries: stable across calls
                                Self::fnv1a_hash(target.as_bytes())
                            } else {
                                self.get_guest_inode(host_dev, host_ino)
                            };

                            entries.insert(
                                target.clone(),
                                DirEntry {
                                    name: target,
                                    d_type,
                                    host_dev,
                                    host_ino,
                                    guest_ino,
                                    host_path: entry_dir_path.join(&name),
                                },
                            );
                        }
                    }
                }
            }
        }

        // Virtual mount point appearance
        for m in &self.mounts {
            if let Ok(rel) = m.guest_path.strip_prefix(&guest_path) {
                // Ensure it's a child mount, not the directory itself
                if !rel.as_os_str().is_empty()
                    && let Some(comp) = rel.components().next()
                    && let Component::Normal(c) = comp
                {
                    let name = c.to_string_lossy().into_owned();
                    // Virtual mount points take precedence over anything in the layers,
                    // including whiteouts. If it's a mount point, we want it to be visible.
                    if !entries.contains_key(&name) {
                        let guest_ino = Self::fnv1a_hash(name.as_bytes());

                        entries.insert(
                            name.clone(),
                            DirEntry {
                                name,
                                d_type: 4,
                                host_dev: 0,
                                host_ino: 0,
                                guest_ino,
                                host_path: PathBuf::new(),
                            },
                        );
                    }
                }
            }
        }

        let result = Ok(entries.into_values().collect());
        self.stats.borrow_mut().vfs.readdir.record(result, start)
    }

    pub fn rename(&self, cwd: &Path, old_guest: &Path, new_guest: &Path) -> io::Result<()> {
        // 1. Block rename on mount points or their ancestors FIRST.
        // This matches Linux EBUSY semantics and works even for non-existent paths.
        let old_is_mount =
            self.is_path_mount_point(old_guest) || self.is_ancestor_of_mount(old_guest);
        let new_is_mount =
            self.is_path_mount_point(new_guest) || self.is_ancestor_of_mount(new_guest);
        if old_is_mount || new_is_mount {
            return Err(io::Error::from_raw_os_error(libc::EBUSY));
        }

        // 2. Resolve both paths.
        // Resolve for old_guest with Read (we don't want to whiteout it yet!)
        let old_res = self.resolve(old_guest, FsOp::Read, Symlinks::Leave, cwd)?;
        // Resolve for new_guest with Write (triggers copy-up of parent if needed)
        let new_res = self.resolve(new_guest, FsOp::Write, Symlinks::Leave, cwd)?;

        let old_stack = self.find_mount_stack(old_guest);
        let new_stack = self.find_mount_stack(new_guest);

        // Different mount stacks always get EXDEV - the VFS layer cannot handle
        // cross-stack renames, the child process must handle this.
        if old_stack.as_ref().map(|(p, _)| p) != new_stack.as_ref().map(|(p, _)| p) {
            return Err(io::Error::from_raw_os_error(libc::EXDEV));
        }

        // Additionally check host device IDs to catch same-prefix renames across
        // different host filesystems (e.g., two bind mounts with the same guest prefix
        // but on different host disks).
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

        if cross_device {
            // Cross-device rename: copy + delete, then whiteout.
            let meta = fs::symlink_metadata(&old_res.host_path)?;
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&old_res.host_path)?;
                #[cfg(unix)]
                std::os::unix::fs::symlink(target, &new_res.host_path)?;
                if let Err(e) = remove_file(&old_res.host_path) {
                    warn!("Cleanup failed: {}", e);
                }
            } else if meta.is_dir() {
                self.copy_dir_recursive(&old_res.host_path, &new_res.host_path)?;
                if let Err(e) = fs::remove_dir_all(&old_res.host_path) {
                    if let Err(e) = fs::remove_dir_all(&new_res.host_path) {
                        warn!("Cleanup failed: {}", e);
                    }
                    return Err(e);
                }
            } else {
                fs::copy(&old_res.host_path, &new_res.host_path)?;
                if let Err(e) = remove_file(&old_res.host_path) {
                    if let Err(e) = remove_file(&new_res.host_path) {
                        warn!("Cleanup failed: {}", e);
                    }
                    return Err(e);
                }
            }
            // Create whiteout for the old name if it was shadowing a lower layer.
            let _ = self.resolve(old_guest, FsOp::Delete, Symlinks::Leave, cwd)?;
            return Ok(());
        }

        // 3. Perform the actual rename or copy-up
        let mut source_in_upper = false;
        if let Some((_, stack)) = self.find_mount_stack(old_guest) {
            // Find the upper layer (ReadWrite)
            if let Some(upper) = stack.iter().find(|m| m.mode == MountMode::ReadWrite)
                && old_res.host_path.starts_with(&upper.host_path)
            {
                source_in_upper = true;
            }
        }

        if !source_in_upper {
            // Manual copy-up (don't move out of RO layer!)
            // Atomic Copy-Up: Copy to staging file, then rename.
            let parent = new_res
                .host_path
                .parent()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
            let staging_name = format!(".mirage_tmp_rename_{}", next_staging_id());
            let staging_path = parent.join(staging_name);

            let meta = fs::symlink_metadata(&old_res.host_path)?;

            let copy_result = if meta.file_type().is_symlink() {
                fs::read_link(&old_res.host_path).and_then(|target| {
                    #[cfg(unix)]
                    {
                        std::os::unix::fs::symlink(target, &staging_path)
                    }
                    #[cfg(not(unix))]
                    {
                        Err(io::Error::new(io::ErrorKind::Other, "Not supported"))
                    }
                })
            } else if meta.is_dir() {
                self.copy_dir_recursive(&old_res.host_path, &staging_path)
            } else {
                fs::copy(&old_res.host_path, &staging_path).map(|_| ())
            };

            if let Err(e) = copy_result {
                if meta.is_dir() {
                    if let Err(e) = fs::remove_dir_all(&staging_path) {
                        warn!("Cleanup failed: {}", e);
                    }
                } else if let Err(e) = remove_file(&staging_path) {
                    warn!("Cleanup failed: {}", e);
                }
                return Err(e);
            }

            // Atomic rename from staging to target
            if let Err(e) = fs::rename(&staging_path, &new_res.host_path) {
                // Cleanup staging if rename fails
                if meta.is_dir() {
                    if let Err(e) = fs::remove_dir_all(&staging_path) {
                        warn!("Cleanup failed: {}", e);
                    }
                } else if let Err(e) = remove_file(&staging_path) {
                    warn!("Cleanup failed: {}", e);
                }
                return Err(e);
            }
        } else {
            // Normal rename in Upper
            if let Err(e) = fs::rename(&old_res.host_path, &new_res.host_path) {
                // If rename failed with EXDEV (cross-device), fall back to copy
                if e.raw_os_error() == Some(libc::EXDEV) {
                    let meta = fs::symlink_metadata(&old_res.host_path)?;
                    if meta.file_type().is_symlink() {
                        let target = fs::read_link(&old_res.host_path)?;
                        #[cfg(unix)]
                        std::os::unix::fs::symlink(target, &new_res.host_path)?;
                        if let Err(e) = remove_file(&old_res.host_path) {
                            warn!("Cleanup failed: {}", e);
                        }
                    } else if meta.is_dir() {
                        self.copy_dir_recursive(&old_res.host_path, &new_res.host_path)?;
                        if let Err(e) = fs::remove_dir_all(&old_res.host_path) {
                            // Rollback: try to remove the copy we just made
                            if let Err(e) = fs::remove_dir_all(&new_res.host_path) {
                                warn!("Cleanup failed: {}", e);
                            }
                            return Err(e);
                        }
                    } else {
                        fs::copy(&old_res.host_path, &new_res.host_path)?;
                        if let Err(e) = remove_file(&old_res.host_path) {
                            // Rollback: try to remove the copy we just made
                            if let Err(e) = remove_file(&new_res.host_path) {
                                warn!("Cleanup failed: {}", e);
                            }
                            return Err(e);
                        }
                    }
                } else {
                    return Err(e);
                }
            }
        }

        // 4. Create whiteout for the old name if it was shadowing a lower layer
        // We call resolve with Delete to trigger whiteout creation.
        let _ = self.resolve(old_guest, FsOp::Delete, Symlinks::Leave, cwd)?;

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
                        &next_staging_id().to_string(),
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

    pub fn fnv1a_hash(bytes: &[u8]) -> u64 {
        let mut hash: u64 = 0xcbf29ce484222325;
        for &b in bytes {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        hash
    }

    pub fn open_readdir_session(
        &self,
        key: ReaddirSessionKey,
        guest_path: &Path,
        cwd: &Path,
    ) -> io::Result<()> {
        debug!(
            tgid = key.tgid,
            fd = key.fd,
            path = %guest_path.display(),
            "Creating lazy readdir session (will populate on first read)"
        );
        self.readdir_sessions.borrow_mut().insert(
            key,
            ReaddirSession {
                entries: Vec::new(),
                cursor: 0,
                current_offset: 0,
                is_exhausted: false,
                is_populated: false,
                guest_path: guest_path.to_path_buf(),
                cwd: cwd.to_path_buf(),
            },
        );
        Ok(())
    }

    pub fn ensure_readdir_session(
        &self,
        key: ReaddirSessionKey,
        guest_path: &Path,
        cwd: &Path,
    ) -> io::Result<()> {
        if !self.readdir_sessions.borrow().contains_key(&key) {
            self.open_readdir_session(key, guest_path, cwd)?;
        }
        Ok(())
    }

    pub fn read_readdir_session(
        &self,
        key: ReaddirSessionKey,
        max_bytes: u64,
    ) -> io::Result<(Vec<u8>, bool)> {
        let needs_population;
        let guest_path;
        let session_cwd;
        {
            let mut sessions = self.readdir_sessions.borrow_mut();
            if let Some(session) = sessions.get_mut(&key) {
                if session.is_exhausted {
                    return Ok((Vec::new(), true));
                }
                needs_population = !session.is_populated;
                guest_path = if needs_population {
                    Some(session.guest_path.clone())
                } else {
                    None
                };
                session_cwd = session.cwd.clone();
            } else {
                return Ok((Vec::new(), true));
            }
        }

        if needs_population && let Some(path) = guest_path {
            let entries = self.readdir(&path, &session_cwd).map_err(|e| {
                error!(
                    tgid = key.tgid,
                    fd = key.fd,
                    path = %path.display(),
                    %e,
                    "readdir failed during lazy population"
                );
                e
            })?;
            debug!(
                tgid = key.tgid,
                fd = key.fd,
                path = %path.display(),
                entry_count = entries.len(),
                "Lazily populating readdir session (entries fresh at read time)"
            );
            let mut sessions = self.readdir_sessions.borrow_mut();
            if let Some(session) = sessions.get_mut(&key) {
                session.entries = entries;
                session.is_populated = true;
            }
        }

        let mut sessions = self.readdir_sessions.borrow_mut();
        if let Some(session) = sessions.get_mut(&key) {
            if session.is_exhausted {
                return Ok((Vec::new(), true));
            }
            let mut buf = Vec::new();
            let mut consumed = 0;

            for entry in session.entries.iter().skip(session.cursor) {
                // Directory entries are a snapshot at open time - we don't filter or
                // reconcile changes that happened after the directory was opened.
                // This matches the semantics of readdir on any filesystem.

                let name_bytes = entry.name.try_to_c_string().io()?.into_bytes_with_nul();

                let raw_reclen = 8 + 8 + 2 + 1 + name_bytes.len();
                let reclen = word_align(raw_reclen);

                if (buf.len() + reclen) as u64 <= max_bytes {
                    let guest_ino = entry.guest_ino;

                    // Linux dirent64 layout:
                    // u64 d_ino
                    // u64 d_off
                    // u16 d_reclen
                    // u8  d_type
                    // char d_name[]
                    buf.extend_from_slice(&guest_ino.to_ne_bytes()); // d_ino
                    buf.extend_from_slice(&session.current_offset.to_ne_bytes()); // d_off
                    buf.extend_from_slice(&(reclen as u16).to_ne_bytes()); // d_reclen
                    buf.push(entry.d_type); // d_type
                    buf.extend_from_slice(&name_bytes); // d_name

                    let current_len = buf.len();
                    buf.resize(word_align(current_len), 0);

                    consumed += 1;
                } else {
                    if buf.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "Buffer too small",
                        ));
                    }
                    break;
                }
            }

            session.cursor += consumed;
            if session.cursor >= session.entries.len() {
                session.is_exhausted = true;
            }
            let is_empty = buf.is_empty();
            debug!(
                tgid = key.tgid,
                fd = key.fd,
                returned_entries = consumed,
                total_entries = session.entries.len(),
                cursor = session.cursor,
                buf_size = buf.len(),
                is_exhausted = session.is_exhausted,
                "read_readdir_session result"
            );
            Ok((buf, is_empty && session.is_exhausted))
        } else {
            Ok((Vec::new(), true))
        }
    }

    pub fn close_readdir_session(&self, key: ReaddirSessionKey) {
        self.readdir_sessions.borrow_mut().remove(&key);
    }

    pub fn close_readdir_sessions_for_tgid(&self, tgid: i32) {
        self.readdir_sessions
            .borrow_mut()
            .retain(|key, _| key.tgid != tgid);
    }
}

pub fn map_to_nix_errno(e: &std::io::Error) -> nix::errno::Errno {
    nix::errno::Errno::from_raw(map_vfs_error(e))
}

pub fn map_vfs_error(e: &std::io::Error) -> i32 {
    match e.kind() {
        io::ErrorKind::NotFound => libc::ENOENT,
        io::ErrorKind::PermissionDenied => libc::EACCES,
        io::ErrorKind::AlreadyExists => libc::EEXIST,
        io::ErrorKind::ReadOnlyFilesystem => libc::EROFS,
        _ => e.raw_os_error().unwrap_or_else(|| {
            warn!("VFS error without raw OS error: {}", e);
            libc::EIO
        }),
    }
}

const WH_WH_OPQ: &str = ".wh..wh..opq";

fn wh_name(filename: impl AsRef<OsStr>) -> OsString {
    let mut wh_name = OsString::from(".wh.");
    wh_name.push(filename);
    wh_name
}

fn wh_path(parent_dir: impl AsRef<Path>, filename: impl AsRef<OsStr>) -> PathBuf {
    parent_dir.as_ref().join(wh_name(filename))
}

fn sub_path_slice(components: &[&OsStr]) -> PathBuf {
    let mut p = PathBuf::new();
    for c in components {
        p.push(c);
    }
    p
}

#[cfg(test)]
mod tests;
