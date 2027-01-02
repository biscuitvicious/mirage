//! Per-call scoped view over [`VFS`] carrying caller execution context.
//!
//! [`VFS`] itself stores only mount-stack and shared filesystem state — never
//! mutable per-thread caller identity. Tracer handlers bind a [`VfsCaller`]
//! via `TracedThread::vfs_view()` (producing `VfsView<MutexGuard<'_, VFS>>`),
//! and standalone callers/tests may use `VFS::view(caller)` (producing a
//! zero-cost `Copy` `VfsView<&VFS>`).
//!
//! All caller-sensitive methods (`resolve`, `resolve_with_flags`,
//! `resolve_virtual_readlink`, `resolve_virtual_stat`, `is_dir_path`,
//! `readdir`, `merged_dir_nlink`, `is_read_only`, `rename_with_flags`,
//! `rmdir_virtual`) are defined inherently on `VfsView<G>` so they always
//! shadow the `VfsCaller::current()` convenience delegators on `VFS`.

use std::{
    ffi::{OsStr, OsString},
    io,
    ops::{Deref, DerefMut},
    path::{Path, PathBuf},
};

use super::{
    DirEntry, Intent, Links, ResolutionResult, VFS, VirtualEntry, VirtualKind, VirtualStat,
    cache::ResolutionFingerprint, normalize_path,
};

/// Caller identity (`pid`, `tgid`, `uts_ns_id`) threaded into caller-sensitive VFS
/// operations so [`VFS`] never holds mutable per-caller runtime state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VfsCaller {
    /// Thread ID (TID / ptrace PID) of the calling thread.
    pub pid: i32,
    /// Thread group ID (TGID / guest PID) of the calling process.
    pub tgid: i32,
    /// Virtual UTS namespace ID (`0` outside traced threads).
    pub uts_ns_id: u64,
}

impl VfsCaller {
    pub const fn new(pid: i32, tgid: i32) -> Self {
        Self {
            pid,
            tgid,
            uts_ns_id: 0,
        }
    }

    pub const fn with_uts_ns(pid: i32, tgid: i32, uts_ns_id: u64) -> Self {
        Self {
            pid,
            tgid,
            uts_ns_id,
        }
    }

    /// Fallback caller using the current host process ID (used by standalone
    /// `VFS` convenience methods and unit tests).
    pub fn current() -> Self {
        let me = std::process::id() as i32;
        Self {
            pid: me,
            tgid: me,
            uts_ns_id: 0,
        }
    }
}

/// Thin scoped wrapper binding a [`VFS`] reference or guard (`&VFS`,
/// `MutexGuard<'_, VFS>`, etc.) to per-call execution context.
///
/// Implements `Deref<Target = VFS>` and `DerefMut` so non-caller-sensitive
/// methods (`commit`, `commit_post`, `clear_cache`, `same_mount`, etc.) remain
/// directly accessible.
#[derive(Clone)]
pub struct VfsView<G> {
    /// Underlying borrowed reference or guard granting access to the shared [`VFS`].
    pub(super) vfs: G,
    /// Caller identity bound to every caller-sensitive operation on this view.
    pub(super) caller: VfsCaller,
    /// Optional chroot virtual root (`None` means `"/"` fast path).
    pub(super) root: Option<PathBuf>,
}

impl<G> VfsView<G> {
    pub const fn new(vfs: G, caller: VfsCaller) -> Self {
        Self {
            vfs,
            caller,
            root: None,
        }
    }

    pub fn with_root(vfs: G, caller: VfsCaller, root: PathBuf) -> Self {
        let root = (root != Path::new("/")).then_some(root);
        Self { vfs, caller, root }
    }

    pub const fn caller(&self) -> VfsCaller {
        self.caller
    }
}

impl<G: Deref<Target = VFS>> Deref for VfsView<G> {
    type Target = VFS;

    fn deref(&self) -> &VFS {
        &self.vfs
    }
}

impl<G: DerefMut<Target = VFS>> DerefMut for VfsView<G> {
    fn deref_mut(&mut self) -> &mut VFS {
        &mut self.vfs
    }
}

impl<G: Deref<Target = VFS>> VfsView<G> {
    /// Borrows this view as a `VfsView<&VFS>`.
    pub fn as_ref(&self) -> VfsView<&VFS> {
        VfsView {
            vfs: &self.vfs,
            caller: self.caller,
            root: self.root.clone(),
        }
    }

    pub fn resolve(
        &self,
        guest_path: &Path,
        op: Intent,
        symlinks: Links,
        cwd: &Path,
    ) -> io::Result<ResolutionResult> {
        self.as_ref().resolve_inner(guest_path, op, symlinks, cwd)
    }

    pub fn resolve_with_flags(
        &self,
        raw_path: &Path,
        base_dir: &Path,
        op: Intent,
        symlinks: Links,
        resolve_flags: u64,
    ) -> io::Result<ResolutionResult> {
        self.as_ref()
            .resolve_with_flags_inner(raw_path, base_dir, op, symlinks, resolve_flags)
    }

    pub fn resolve_virtual_readlink(
        &self,
        guest_path: &Path,
        entry: &VirtualEntry,
    ) -> Option<OsString> {
        self.as_ref()
            .resolve_virtual_readlink_inner(guest_path, entry)
    }

    pub fn resolve_virtual_stat(
        &self,
        guest_path: &Path,
        entry: &VirtualEntry,
        cwd: &Path,
        base_uid: u32,
        base_gid: u32,
    ) -> VirtualStat {
        self.as_ref()
            .resolve_virtual_stat_inner(guest_path, entry, cwd, base_uid, base_gid)
    }

    pub fn is_dir_path(&self, guest_path: impl AsRef<Path>, cwd: impl AsRef<Path>) -> bool {
        self.as_ref().is_dir_path_inner(guest_path, cwd)
    }

    pub fn readdir(
        &self,
        guest_path: impl AsRef<Path>,
        cwd: impl AsRef<Path>,
    ) -> io::Result<Vec<DirEntry>> {
        self.as_ref().readdir_inner(guest_path, cwd)
    }

    pub fn merged_dir_nlink(&self, guest_path: &Path, cwd: &Path) -> Option<u32> {
        self.as_ref().merged_dir_nlink_inner(guest_path, cwd)
    }

    pub fn is_read_only(&self, guest_path: &Path, cwd: &Path) -> io::Result<bool> {
        self.as_ref().is_read_only_inner(guest_path, cwd)
    }

    pub fn rename_with_flags(
        &self,
        cwd: &Path,
        source_guest: &Path,
        target_guest: &Path,
        flags: u32,
    ) -> io::Result<(PathBuf, PathBuf)> {
        self.as_ref()
            .rename_with_flags_inner(cwd, source_guest, target_guest, flags)
    }

    pub fn rmdir_virtual(&self, cwd: &Path, guest_path: &Path) -> io::Result<()> {
        self.as_ref().rmdir_virtual_inner(cwd, guest_path)
    }

    pub fn read_readdir_session(
        &self,
        handle: &super::ReaddirSessionHandle,
        guest_path: impl AsRef<Path>,
        cwd: impl AsRef<Path>,
        max_bytes: u64,
        format: super::DirentFormat,
        write: impl FnOnce(&[u8]) -> nix::Result<()>,
    ) -> nix::Result<Option<usize>> {
        self.as_ref()
            .read_readdir_session_inner(handle, guest_path, cwd, max_bytes, format, write)
    }

    pub fn seek_readdir_session(
        &self,
        handle: &super::ReaddirSessionHandle,
        guest_path: impl AsRef<Path>,
        cwd: impl AsRef<Path>,
        offset: i64,
        whence: i32,
    ) -> Result<u64, nix::errno::Errno> {
        self.as_ref()
            .seek_readdir_session_inner(handle, guest_path, cwd, offset, whence)
    }
}

impl VfsView<&VFS> {
    pub(super) fn resolve_virtual_stat_inner(
        &self,
        guest_path: &Path,
        entry: &VirtualEntry,
        cwd: &Path,
        base_uid: u32,
        base_gid: u32,
    ) -> VirtualStat {
        use std::os::unix::ffi::OsStrExt;

        let mut vstat = self
            .vfs
            .find_mount(guest_path)
            .and_then(|fs| {
                let sub = guest_path.strip_prefix(fs.mount_point()).ok()?;
                fs.virtual_stat(sub, entry)
            })
            .unwrap_or_else(|| {
                let ino = entry
                    .ino
                    .unwrap_or_else(|| VFS::virtual_dir_inode(guest_path));
                let nlink = if entry.is_dir() {
                    self.merged_dir_nlink(guest_path, cwd).unwrap_or(2)
                } else {
                    1
                };
                let size = entry.size.unwrap_or_else(|| match &entry.kind {
                    VirtualKind::Dir => 4096,
                    VirtualKind::File => 0,
                    VirtualKind::Symlink { target } => target.as_bytes().len() as u64,
                });
                let blocks = if size == 0 { 0 } else { size.div_ceil(512) };
                VirtualStat {
                    ino,
                    mode: entry.mode,
                    nlink,
                    uid: 0,
                    gid: 0,
                    size,
                    blksize: 4096,
                    blocks,
                }
            });

        let (uid, gid) = self
            .vfs
            .effective_uid_gid(vstat.ino, vstat.uid, vstat.gid, base_uid, base_gid);
        vstat.uid = uid;
        vstat.gid = gid;
        vstat
    }

    pub(super) fn resolve_virtual_readlink_inner(
        &self,
        guest_path: &Path,
        entry: &VirtualEntry,
    ) -> Option<OsString> {
        self.vfs
            .find_mount(guest_path)
            .and_then(|fs| {
                let sub = guest_path.strip_prefix(fs.mount_point()).ok()?;
                fs.virtual_readlink(self.vfs, sub, self.caller)
            })
            .or_else(|| entry.readlink_target().map(OsStr::to_os_string))
    }

    pub(super) fn merged_dir_nlink_inner(&self, guest_path: &Path, cwd: &Path) -> Option<u32> {
        let norm = normalize_path(guest_path);
        let is_ancestor = self.vfs.is_ancestor_of_mount(&norm);
        let mut has_hidden_child = false;
        let mut has_dynamic_child = false;
        for fs in self.vfs.mount_stack.active_filesystems() {
            if fs.mount_point().parent() == Some(norm.as_path()) {
                if !fs.is_present() {
                    has_hidden_child = true;
                }
                if fs.has_dynamic_presence() {
                    has_dynamic_child = true;
                }
            }
        }
        let overlay_sources = self.vfs.find_mount(&norm).and_then(|m| {
            let sub = norm.strip_prefix(m.mount_point()).ok()?;
            m.merged_dir_nlink_sources(sub)
        });
        if !is_ancestor && !has_hidden_child && overlay_sources.is_none() {
            return None;
        }
        let epoch = self.vfs.resolution_cache.epoch();
        if !has_dynamic_child
            && let Some(cached) = self.vfs.resolution_cache.lookup_nlink(&norm, epoch)
        {
            return Some(cached);
        }
        let entries = self.readdir(&norm, cwd).ok()?;
        let nlink = entries
            .iter()
            .filter(|e| e.d_type == libc::DT_DIR)
            .count()
            .max(2) as u32;
        if !has_dynamic_child {
            let mut fp = ResolutionFingerprint::new();
            if let Some(sources) = overlay_sources {
                for p in sources {
                    fp.record_dir_chain(&p);
                }
            } else if let Ok(res) = self.resolve(&norm, Intent::Read, Links::Stop, cwd)
                && let Some(hp) = res.host_path()
            {
                fp.record_dir_chain(hp);
            }
            self.vfs
                .resolution_cache
                .insert_nlink(norm, nlink, fp, epoch);
        }
        Some(nlink)
    }

    pub(super) fn is_read_only_inner(&self, guest_path: &Path, cwd: &Path) -> io::Result<bool> {
        let abs_path = normalize_path(cwd.join(guest_path));
        let Some(entry) = self.vfs.find_mount(&abs_path) else {
            return Ok(false);
        };
        if !entry.has_writable_layer() {
            return Ok(true);
        }
        match self.resolve(&abs_path, Intent::CheckWrite, Links::Stop, cwd) {
            Ok(_) => Ok(false),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) if e.kind() == io::ErrorKind::ReadOnlyFilesystem => Ok(true),
            Err(e) => Err(e),
        }
    }
}
