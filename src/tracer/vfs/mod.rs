use lru::LruCache;
use nix::unistd::Pid;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::num::NonZeroUsize;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use tracing::{debug, info, trace};

use crate::types::arch_word_align;

use crate::Service;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FsOp {
    Read,
    Write,
    Delete,
    Mkdir,
    CopyUp,
    CheckWrite,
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
}

#[derive(Service!, Debug)]
pub struct VFS {
    pub mounts: Vec<MountEntry>,
    pub readdir_sessions: RefCell<HashMap<(Pid, u64), ReaddirSession>>,
    /// Maps (host_dev, host_ino) pairs to stable guest inode numbers. Essential for maintaining inode consistency across VFS operations.
    pub inode_map: RefCell<LruCache<(u64, u64), u64>>,
    pub next_inode: RefCell<u64>,
}

#[derive(Service!, Debug)]
pub struct DirEntry {
    pub name: String,
    pub d_type: u8,
    pub host_dev: u64,
    pub host_ino: u64,
    pub guest_ino: u64,
}

#[derive(Service!, Debug)]
pub struct ReaddirSession {
    pub entries: Vec<DirEntry>,
    pub cursor: usize,
    pub current_offset: u64,
    pub is_exhausted: bool,
}

pub fn normalize_path(path: &Path) -> PathBuf {
    let mut components = Vec::new();
    for component in path.components() {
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
        Self::new()
    }
}

impl VFS {
    pub fn new() -> Self {
        Self {
            mounts: Vec::new(),
            readdir_sessions: RefCell::new(HashMap::new()),
            inode_map: RefCell::new(LruCache::new(NonZeroUsize::new(100_000).unwrap())),
            next_inode: RefCell::new(1000), // Start guest inodes at 1000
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
            host_path = ?normalized_host,
            guest_path = ?normalized_guest,
            mode = ?mode,
            "Adding mount"
        );
        self.mounts.push(MountEntry {
            host_path: normalized_host,
            guest_path: normalized_guest,
            mode,
            anchor,
        });
        debug!(total_mounts = self.mounts.len(), "Total mounts after add");
    }

    /// Check if a guest path is within any mount stack (i.e., it's a virtualized path)
    pub fn is_path_in_mount_stack(&self, guest_path: &Path) -> bool {
        self.find_mount_stack(guest_path).is_some()
    }

    /// Check if a guest path IS a mount point (exact match).
    /// Returns true if the path exactly matches any mount's guest_path.
    /// This is used to prevent deletion of mount points.
    pub fn is_path_mount_point(&self, guest_path: &Path) -> bool {
        self.mounts.iter().any(|m| m.guest_path == guest_path)
    }

    fn find_mount_stack(&self, guest_path: &Path) -> Option<(PathBuf, Vec<&MountEntry>)> {
        debug!(guest_path = ?guest_path, "find_mount_stack called");
        trace!(available_mounts = self.mounts.len(), "Available mounts");
        for (i, m) in self.mounts.iter().enumerate() {
            trace!(mount_index = i, guest_path = ?m.guest_path, "Mount info");
        }

        let mut best_prefix: Option<PathBuf> = None;
        for (idx, m) in self.mounts.iter().enumerate() {
            let is_match = guest_path.starts_with(&m.guest_path);

            if is_match {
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
            debug!(
                prefix = ?prefix,
                stack_len = stack.len(),
                "Mount stack found"
            );
            Some((prefix, stack))
        } else {
            info!(guest_path = ?guest_path, "No mount stack found for path");
            None
        }
    }

    /// Checks if a path is a "virtual ancestor" of any mount point.
    fn is_virtual_ancestor(&self, guest_path: &Path) -> bool {
        self.is_ancestor_of_mount(guest_path)
    }

    /// Checks if a path is an ancestor of any mount point (regardless of whether the path exists).
    /// This is used to block operations like rmdir/rename on mount ancestors, matching Linux EBUSY semantics.
    pub fn is_ancestor_of_mount(&self, guest_path: &Path) -> bool {
        let guest_str = guest_path.to_string_lossy();
        if guest_str == "/" {
            return true;
        } // Root is always an ancestor
        for m in &self.mounts {
            let m_guest_str = m.guest_path.to_string_lossy();
            if m_guest_str.starts_with(guest_str.as_ref())
                && m_guest_str.len() > guest_str.len()
                && m_guest_str.as_bytes()[guest_str.len()] == b'/'
            {
                return true;
            }
        }
        false
    }

    // ================================================================================================
    // TODO: Deep Virtual Existence - Mount Points and Their Ancestors Should Appear to Exist
    // ================================================================================================
    // Currently, operations like stat() on mount points/ancestors that don't exist on the host
    // return ENOENT. However, from the guest's perspective, these paths SHOULD exist as normal
    // directories - they just happen to be mount points or ancestors of mount points.
    //
    // This affects multiple syscalls beyond rename/rmdir:
    // - stat/lstat/newfstatat: Should return struct stat for virtual directories
    // - readdir: Should enumerate virtual mount ancestors as empty directories
    // - access/faccessat: Should return 0 for R_OK|W_OK|X_OK on virtual ancestors
    // - etc.
    //
    // The fix requires making is_ancestor_of_mount (and is_path_mount_point) "transparent" for
    // read operations - returning virtual success instead of ENOENT. This is a deeper architectural
    // change that touches resolve(), getdents, and all stat-like operations.
    // ================================================================================================

    fn generate_staging_name(
        prefix: &str,
        name: &std::ffi::OsStr,
        pid: &str,
    ) -> std::ffi::OsString {
        let mut staging = std::ffi::OsString::from(prefix);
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
                if let Err(e) = fs::remove_file(staging_path) {
                    tracing::warn!("Cleanup failed: {}", e);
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
                        tracing::warn!("Cleanup failed: {}", e);
                    }
                } else if let Err(e) = fs::remove_file(staging_path) {
                    tracing::warn!("Cleanup failed: {}", e);
                }
            }
        }
        Ok(())
    }

    fn atomic_create_in_upper<F>(
        upper_dir: &Path,
        name: &std::ffi::OsStr,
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
            if let Err(e) = fs::remove_file(&staging_path) {
                tracing::warn!("Cleanup failed: {}", e);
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
    pub fn resolve(
        &self,
        guest_path: &Path,
        op: FsOp,
        symlinks: Symlinks,
        pid: Option<Pid>,
    ) -> io::Result<ResolutionResult> {
        self.resolve_impl(guest_path, op, symlinks, pid, &mut 0, &mut 0)
    }

    fn resolve_impl(
        &self,
        guest_path: &Path,
        op: FsOp,
        symlinks: Symlinks,
        pid: Option<Pid>,
        symlink_count: &mut usize,     // Max 40 (standard Unix limit)
        total_depth_count: &mut usize, // Max 255/1024 to prevent infinite loops in deep hierarchies
    ) -> io::Result<ResolutionResult> {
        let span = tracing::debug_span!("resolve", path = %guest_path.display(), op = ?op, symlinks = ?symlinks);
        let _enter = span.enter();

        if guest_path.as_os_str().len() + 1 > 4096 {
            return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }

        let current_guest = if guest_path.is_absolute() {
            normalize_path(guest_path)
        } else {
            let base = if let Some(p) = pid {
                self.get_virtual_cwd(p)
            } else {
                PathBuf::from("/")
            };
            normalize_path(&base.join(guest_path))
        };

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
            *total_depth_count += 1;
            if *total_depth_count > MAX_DEPTH {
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

                let mut res = self.resolve_prefix(&resolved_guest, guest_path, first_op, pid);

                // If we used Read but needed Write/Delete/etc, check if we need to upgrade
                if is_last && symlinks == Symlinks::Follow && op != FsOp::Read {
                    let needs_upgrade = match &res {
                        Ok(r) => {
                            // If it exists, check if it's a symlink
                            if let Ok(meta) = fs::symlink_metadata(&r.host_path) {
                                !meta.file_type().is_symlink()
                            } else {
                                // Metadata failed (race?), try upgrade to be safe
                                true
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            // Doesn't exist, so we might be creating
                            true
                        }
                        _ => false,
                    };

                    if needs_upgrade {
                        res = self.resolve_prefix(&resolved_guest, guest_path, op, pid);
                    }
                }

                let res = res?;

                // If it's a virtual ancestor or doesn't exist on host, we can't check for symlinks
                // Note: use symlink_metadata to check existence because exists() follows symlinks
                // and returns false for broken symlinks (which we need to handle!)
                let exists = fs::symlink_metadata(&res.host_path).is_ok();
                if res.is_virtual || res.host_path.as_os_str().is_empty() || !exists {
                    if is_last {
                        return Ok(res);
                    }
                    break;
                }

                // Check if this component is a symlink
                let meta = fs::symlink_metadata(&res.host_path)?;
                if meta.file_type().is_symlink() {
                    *symlink_count += 1;
                    if *symlink_count > MAX_SYMLINKS {
                        return Err(io::Error::from_raw_os_error(libc::ELOOP));
                    }

                    // If we are at the last component and Symlinks::Leave is requested, we are done.
                    if is_last && symlinks == Symlinks::Leave {
                        return Ok(res);
                    }

                    let target = if res.host_path == Path::new("/proc/self") {
                        if let Some(p) = pid {
                            PathBuf::from(p.as_raw().to_string())
                        } else {
                            fs::read_link(&res.host_path)?
                        }
                    } else {
                        fs::read_link(&res.host_path)?
                    };
                    if target.is_absolute() {
                        // Absolute symlink: restart resolution from the new absolute path
                        let mut new_path = normalize_path(&target);
                        // Append remaining components
                        for next_comp in &components[i + 1..] {
                            new_path.push(next_comp);
                        }
                        // Tail call optimization: restart the whole resolve with the new path
                        return self.resolve_impl(
                            &new_path,
                            op,
                            symlinks,
                            pid,
                            symlink_count,
                            total_depth_count,
                        );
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
        self.resolve_prefix(&resolved_guest, guest_path, op, pid)
    }

    /// Internal helper to resolve a path prefix without symlink following
    fn resolve_prefix(
        &self,
        guest_path: &Path,
        original_path: &Path,
        op: FsOp,
        pid: Option<Pid>,
    ) -> io::Result<ResolutionResult> {
        if let Some((prefix, stack)) = self.find_mount_stack(guest_path) {
            let sub_path = guest_path.strip_prefix(&prefix).unwrap();
            self.resolve_stack(pid, original_path, stack, sub_path, op)
        } else if self.is_virtual_ancestor(guest_path) {
            Ok(ResolutionResult {
                guest_path: original_path.to_path_buf(),
                host_path: guest_path.to_path_buf(), // Best effort host path
                suppress_syscall: true,
                is_virtual: true,
                is_mount_transformed: true, // Side-effect of mount configuration
            })
        } else {
            // Transparent fallback - in a strict jail, this should probably fail
            // or be re-anchored to the jail root.
            Ok(ResolutionResult {
                guest_path: original_path.to_path_buf(),
                host_path: guest_path.to_path_buf(),
                suppress_syscall: false,
                is_virtual: false,
                is_mount_transformed: false, // Transparent fallback - not transformed
            })
        }
    }

    /// Implements the core OverlayFS behavior: searching from top (RW) to bottom (RO) layers, respecting whiteouts (`.wh.prefix`), and handling Copy-On-Write (CoW) for modifications.
    fn resolve_stack(
        &self,
        pid: Option<Pid>,
        original_path: &Path,
        stack: Vec<&MountEntry>,
        sub_path: &Path,
        op: FsOp,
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

        let pid_str = pid
            .map(|p| p.as_raw().to_string())
            .unwrap_or_else(|| "0".to_string());

        for (i, &comp) in sub_components.iter().enumerate() {
            let is_last = i == sub_components.len() - 1;
            let mut is_resurrection = false;

            if !current_upper_dir.as_os_str().is_empty() && current_upper_dir.exists() {
                let mut wh_name = std::ffi::OsString::from(".wh.");
                wh_name.push(comp);
                let wh_path = current_upper_dir.join(&wh_name);
                if wh_path.exists() {
                    if is_last && (op == FsOp::Mkdir) {
                        // PLANT-THEN-REVEAL RESURRECTION
                        let _ = Self::atomic_create_in_upper(
                            &current_upper_dir,
                            comp,
                            &pid_str,
                            |staging_path| {
                                fs::create_dir(staging_path)?;
                                File::create(staging_path.join(".wh..wh..opq"))?;
                                Ok(())
                            },
                        )?;

                        // 4. Reveal (Remove Whiteout)
                        if let Err(e) = fs::remove_file(&wh_path) {
                            tracing::warn!("Cleanup failed: {}", e);
                        }
                        is_resurrection = true;
                    } else if is_last && op == FsOp::Write {
                        // File resurrection
                        let _ = Self::atomic_create_in_upper(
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
                        if let Err(e) = fs::remove_file(&wh_path) {
                            tracing::warn!("Cleanup failed: {}", e);
                        }

                        is_resurrection = true;
                    } else {
                        return Err(io::Error::from(io::ErrorKind::NotFound));
                    }
                }
            }

            let next_upper = if current_upper_dir.as_os_str().is_empty() {
                PathBuf::new()
            } else {
                current_upper_dir.join(comp)
            };

            let mut next_lower = PathBuf::new();
            if !is_resurrection && !lower_blocked {
                for low in lowers.iter().rev() {
                    let sub = sub_path_slice(&sub_components[..i + 1]);
                    let candidate = low.host_path.join(&sub);
                    if candidate.exists() || candidate.is_symlink() {
                        next_lower = candidate;
                        break;
                    }
                }
            }

            if !next_upper.as_os_str().is_empty()
                && (next_upper.exists() || next_upper.is_symlink())
            {
                current_top = next_upper.clone();
                current_upper_dir = next_upper;
                is_in_lower = false;

                // Opaque Directory Check
                if current_top.is_dir() && current_top.join(".wh..wh..opq").exists() {
                    found_lower_path = PathBuf::new();
                    lower_blocked = true;
                } else if !next_lower.as_os_str().is_empty() {
                    found_lower_path = next_lower;
                }
            } else if !next_lower.as_os_str().is_empty() {
                if upper.is_some() {
                    current_top = next_upper.clone();
                } else {
                    current_top = next_lower.clone();
                }
                current_upper_dir = next_upper;
                found_lower_path = next_lower;
                is_in_lower = true;
            } else {
                if upper.is_some() {
                    current_top = next_upper.clone();
                } else {
                    current_top = current_top.join(comp);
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
                    if op == FsOp::Read
                        && !current_top.exists()
                        && self.is_ancestor_of_mount(original_path)
                    {
                        return Ok(ResolutionResult {
                            guest_path: original_path.to_path_buf(),
                            host_path: PathBuf::new(),
                            suppress_syscall: true,
                            is_virtual: true,
                            is_mount_transformed: true,
                        });
                    }

                    return Ok(ResolutionResult {
                        guest_path: original_path.to_path_buf(),
                        host_path: current_top,
                        suppress_syscall: false,
                        is_virtual: false,
                        is_mount_transformed: true, // Mount transformation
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
                let _ = fs::create_dir(&current_top);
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
                        let _ = fs::create_dir(&current_top);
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
                })
            } else if op == FsOp::Delete {
                // Create a whiteout ONLY if it shadows a lower layer
                if let Some(filename) = current_top.file_name() {
                    let mut wh_name = std::ffi::OsString::from(".wh.");
                    wh_name.push(filename);
                    if let Some(parent) = current_top.parent() {
                        fs::create_dir_all(parent)?;

                        let _ = Self::atomic_create_in_upper(
                            parent,
                            &wh_name,
                            &pid_str,
                            |staging_path| {
                                File::create(staging_path)?;
                                Ok(())
                            },
                        )?;
                    }
                }
                Ok(ResolutionResult {
                    guest_path: original_path.to_path_buf(),
                    host_path: current_top,
                    suppress_syscall: true, // MUST suppress because host path is in RO layer
                    is_virtual: false,
                    is_mount_transformed: true, // Mount transformation
                })
            } else {
                Ok(ResolutionResult {
                    guest_path: original_path.to_path_buf(),
                    host_path: found_lower_path,
                    suppress_syscall: false,
                    is_virtual: false,
                    is_mount_transformed: true, // Mount transformation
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
                // Check if it shadows lower
                if !found_lower_path.as_os_str().is_empty() {
                    // Create whiteout
                    if let Some(filename) = current_top.file_name() {
                        let mut wh_name = std::ffi::OsString::from(".wh.");
                        wh_name.push(filename);
                        if let Some(parent) = current_top.parent() {
                            // Atomic creation
                            let _ = fs::File::create(parent.join(wh_name));
                        }
                    }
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
                });
            }

            Ok(ResolutionResult {
                guest_path: original_path.to_path_buf(),
                host_path: current_top,
                suppress_syscall: false,
                is_virtual: false,
                is_mount_transformed: true, // Mount transformation
            })
        }
    }

    pub fn mask_path(&self, host_path: &Path) -> Option<PathBuf> {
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

    pub fn get_virtual_cwd(&self, pid: Pid) -> PathBuf {
        let cwd_link = format!("/proc/{}/cwd", pid);
        if let Ok(real_cwd) = fs::read_link(cwd_link)
            && let Some(guest) = self.mask_path(&real_cwd)
        {
            return guest;
        }
        PathBuf::from("/")
    }

    pub fn readdir(&self, guest_path: &Path) -> io::Result<Vec<DirEntry>> {
        let span = tracing::debug_span!("readdir", path = %guest_path.display());
        let _enter = span.enter();

        let guest_path = normalize_path(guest_path);
        let mut entries = HashMap::new();
        let mut whiteouts = std::collections::HashSet::new();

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
            },
        );

        // 1. Standard readdir if exists on host
        // We must resolve the guest path to its host equivalent before reading.
        if let Ok(res) = self.resolve(&guest_path, FsOp::Read, Symlinks::Follow, None)
            && let Ok(dir) = fs::read_dir(&res.host_path)
        {
            for entry in dir.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                // Filter out whiteout markers and internal files from host directory listing
                if name.starts_with(".wh.") || name.starts_with(".mirage_") {
                    continue;
                }
                let ft = entry.file_type().ok();
                let d_type = if ft.map(|f| f.is_dir()).unwrap_or(false) {
                    4
                } else {
                    8
                };
                let meta = entry.metadata().ok();
                let host_dev = meta.as_ref().map(|m| m.dev()).unwrap_or(0);
                let host_ino = meta.as_ref().map(|m| m.ino()).unwrap_or(0);
                let guest_ino = self.get_guest_inode(host_dev, host_ino);
                entries.insert(
                    name.clone(),
                    DirEntry {
                        name,
                        d_type,
                        host_dev,
                        host_ino,
                        guest_ino,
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
                if let Ok(dir) = fs::read_dir(&layer_path) {
                    // Check for opaque marker in THIS layer
                    if layer_path.join(".wh..wh..opq").exists() {
                        // If opaque, clear previous entries from lower layers/host
                        entries.retain(|name, _| name == "." || name == "..");
                        whiteouts.clear();
                    }

                    for entry in dir.flatten() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if name == ".wh..wh..opq" || name.starts_with(".mirage_") {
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
                            },
                        );
                    }
                }
            }
        }

        Ok(entries.into_values().collect())
    }

    pub fn rename(&self, pid: Pid, old_guest: &Path, new_guest: &Path) -> io::Result<()> {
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
        let old_res = self.resolve(old_guest, FsOp::Read, Symlinks::Leave, Some(pid))?;
        // Resolve for new_guest with Write (triggers copy-up of parent if needed)
        let new_res = self.resolve(new_guest, FsOp::Write, Symlinks::Leave, Some(pid))?;

        let old_stack = self.find_mount_stack(old_guest);
        let new_stack = self.find_mount_stack(new_guest);

        // If they are in different mount stacks, return EXDEV.
        // This is critical for virtual isolation.
        if old_stack.as_ref().map(|(p, _)| p) != new_stack.as_ref().map(|(p, _)| p) {
            return Err(io::Error::from_raw_os_error(libc::EXDEV));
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
            let staging_name = format!(".mirage_tmp_rename_{}", pid);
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
                        tracing::warn!("Cleanup failed: {}", e);
                    }
                } else if let Err(e) = fs::remove_file(&staging_path) {
                    tracing::warn!("Cleanup failed: {}", e);
                }
                return Err(e);
            }

            // Atomic rename from staging to target
            if let Err(e) = fs::rename(&staging_path, &new_res.host_path) {
                // Cleanup staging if rename fails
                if meta.is_dir() {
                    if let Err(e) = fs::remove_dir_all(&staging_path) {
                        tracing::warn!("Cleanup failed: {}", e);
                    }
                } else if let Err(e) = fs::remove_file(&staging_path) {
                    tracing::warn!("Cleanup failed: {}", e);
                }
                return Err(e);
            }
        } else {
            // Normal rename in Upper
            if let Err(e) = fs::rename(&old_res.host_path, &new_res.host_path) {
                // If rename failed with EXDEV (cross-device), fall back to copy
                if e.raw_os_error() == Some(18) {
                    let meta = fs::symlink_metadata(&old_res.host_path)?;
                    if meta.file_type().is_symlink() {
                        let target = fs::read_link(&old_res.host_path)?;
                        #[cfg(unix)]
                        std::os::unix::fs::symlink(target, &new_res.host_path)?;
                        if let Err(e) = fs::remove_file(&old_res.host_path) {
                            tracing::warn!("Cleanup failed: {}", e);
                        }
                    } else if meta.is_dir() {
                        self.copy_dir_recursive(&old_res.host_path, &new_res.host_path)?;
                        if let Err(e) = fs::remove_dir_all(&old_res.host_path) {
                            // Rollback: try to remove the copy we just made
                            if let Err(e) = fs::remove_dir_all(&new_res.host_path) {
                                tracing::warn!("Cleanup failed: {}", e);
                            }
                            return Err(e);
                        }
                    } else {
                        fs::copy(&old_res.host_path, &new_res.host_path)?;
                        if let Err(e) = fs::remove_file(&old_res.host_path) {
                            // Rollback: try to remove the copy we just made
                            if let Err(e) = fs::remove_file(&new_res.host_path) {
                                tracing::warn!("Cleanup failed: {}", e);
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
        let _ = self.resolve(old_guest, FsOp::Delete, Symlinks::Leave, Some(pid))?;

        Ok(())
    }

    fn copy_dir_recursive(&self, from: &Path, to: &Path) -> io::Result<()> {
        if !to.exists() {
            fs::create_dir_all(to)?;
        }

        for entry in fs::read_dir(from)? {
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
    pub fn rmdir_virtual(&self, pid: Pid, guest_path: &Path) -> io::Result<()> {
        let span = tracing::debug_span!("rmdir_virtual", path = %guest_path.display());
        let _enter = span.enter();

        let guest_path = normalize_path(guest_path);

        // 0. Check if this path IS a mount point - cannot delete mount points while mounted
        for m in &self.mounts {
            if m.guest_path == guest_path {
                debug!(?guest_path, "Cannot rmdir: path is a mount point");
                return Err(io::Error::from_raw_os_error(libc::EBUSY));
            }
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

        let upper_path = if let Some((_, path)) = best_match {
            path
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

            for entry in fs::read_dir(&upper_path)? {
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
                fs::remove_file(wh)?;
            }

            // 4. Remove the now-empty upper directory
            debug!(path = ?upper_path, "rmdir_virtual: removing upper directory");
            fs::remove_dir(&upper_path)?;
        }

        // 5. Create whiteout for the directory itself in the parent
        // We use an atomic plant-then-reveal strategy with a unique staging name
        // to prevent race conditions during concurrent rmdir/mkdir operations.
        if let Some(parent_guest) = guest_path.parent() {
            // Resolve parent with Write intent to trigger copy-up if needed
            let parent_res =
                self.resolve(parent_guest, FsOp::Write, Symlinks::Follow, Some(pid))?;

            if let Some(dirname) = guest_path.file_name() {
                let wh_name = format!(".wh.{}", dirname.to_string_lossy());
                let _ = Self::atomic_create_in_upper(
                    &parent_res.host_path,
                    std::ffi::OsStr::new(&wh_name),
                    &pid.as_raw().to_string(),
                    |staging_path| {
                        File::create(staging_path)?;
                        Ok(())
                    },
                )?;
            }
        }

        Ok(())
    }

    fn fnv1a_hash(bytes: &[u8]) -> u64 {
        let mut hash: u64 = 0xcbf29ce484222325;
        for &b in bytes {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        hash
    }

    pub fn open_readdir_session(&self, pid: Pid, fd: u64, guest_path: &Path) -> io::Result<()> {
        let entries = self.readdir(guest_path)?;
        self.readdir_sessions.borrow_mut().insert(
            (pid, fd),
            ReaddirSession {
                entries,
                cursor: 0,
                current_offset: 0,
                is_exhausted: false,
            },
        );
        Ok(())
    }

    pub fn ensure_readdir_session(&self, pid: Pid, fd: u64, guest_path: &Path) -> io::Result<()> {
        if !self.readdir_sessions.borrow().contains_key(&(pid, fd)) {
            self.open_readdir_session(pid, fd, guest_path)?;
        }
        Ok(())
    }

    pub fn read_readdir_session(
        &self,
        pid: Pid,
        fd: u64,
        max_bytes: u64,
    ) -> io::Result<(Vec<u8>, bool)> {
        let mut sessions = self.readdir_sessions.borrow_mut();
        if let Some(session) = sessions.get_mut(&(pid, fd)) {
            if session.is_exhausted {
                return Ok((Vec::new(), true));
            }
            let mut buf = Vec::new();
            let mut consumed = 0;

            for entry in session.entries.iter().skip(session.cursor) {
                let mut name_bytes = entry.name.clone().into_bytes();
                name_bytes.push(0);

                let raw_reclen = 8 + 8 + 2 + 1 + name_bytes.len();
                let reclen = arch_word_align(raw_reclen);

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
                    buf.resize(arch_word_align(current_len), 0);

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
            Ok((buf, is_empty && session.is_exhausted))
        } else {
            Ok((Vec::new(), true))
        }
    }

    pub fn close_readdir_session(&self, pid: Pid, fd: u64) {
        self.readdir_sessions.borrow_mut().remove(&(pid, fd));
    }

    pub fn close_all_sessions_for_pid(&self, pid: Pid) {
        self.readdir_sessions
            .borrow_mut()
            .retain(|(p, _), _| *p != pid);
    }
}

fn sub_path_slice(components: &[&std::ffi::OsStr]) -> PathBuf {
    let mut p = PathBuf::new();
    for c in components {
        p.push(c);
    }
    p
}

#[cfg(test)]
mod tests;
