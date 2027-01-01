use std::{
    any::Any,
    ffi::OsString,
    io,
    path::{Path, PathBuf},
};

use super::super::{
    AccessMode, HostBacking, Intent, ResolutionResult, VFS, VirtualEntry, mount::Mount,
    resolve::ResolveContext,
};
use super::Filesystem;

// ── AbsentFilesystem ───────────────────────────────────────────────────────

/// A purely virtual read-only non-existence mask (`-m /path:absent`).
///
/// Always reports `is_present() == false`. When no active, present mount sits
/// strictly beneath `mount_point`, lookups return `ENOENT` (and exact-root
/// `Create`/`Mkdir` returns `EROFS`). Stacking a present mount beneath it —
/// including beneath `/:absent` — activates only the ancestor chain as
/// read-only virtual directories while keeping everything else detached.
#[derive(Clone, Debug)]
pub(in crate::tracer::vfs) struct AbsentFilesystem {
    pub origin: Mount,
}

impl AbsentFilesystem {
    pub fn new(mount_point: impl Into<PathBuf>) -> Self {
        Self {
            origin: Mount::Absent {
                mount_point: mount_point.into(),
            },
        }
    }
}

impl Filesystem for AbsentFilesystem {
    fn clone_box(&self) -> Box<dyn Filesystem> {
        Box::new(self.clone())
    }

    fn clone_at(&self, new_mount_point: PathBuf) -> Box<dyn Filesystem> {
        Box::new(Self::new(new_mount_point))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn origin(&self) -> Option<&Mount> {
        Some(&self.origin)
    }

    fn try_unmap_host_path(&self, _host_path: &Path) -> Option<PathBuf> {
        None
    }

    fn mount_point(&self) -> &Path {
        self.origin.mount_point()
    }

    fn has_writable_layer(&self) -> bool {
        false
    }

    fn set_mode(&mut self, mode: AccessMode) -> io::Result<()> {
        // Absent filesystems are always read-only; reject attempts to thaw with EROFS.
        match mode {
            AccessMode::ReadOnly => Ok(()),
            AccessMode::ReadWrite => Err(io::Error::from_raw_os_error(libc::EROFS)),
        }
    }

    fn mode(&self) -> AccessMode {
        AccessMode::ReadOnly
    }

    fn to_os_string(&self) -> OsString {
        self.origin.to_os_string()
    }

    fn prepare(&mut self, _host_cwd: &Path, _mkdir: bool) -> io::Result<()> {
        Ok(())
    }

    fn writable_host_for(&self, _sub_path: &Path) -> Option<PathBuf> {
        None
    }

    fn is_present(&self) -> bool {
        false
    }

    fn resolve(
        &self,
        vfs: &VFS,
        guest_path: &Path,
        sub_path: &Path,
        op: Intent,
        _ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        // 1. If an active present mount sits strictly beneath `guest_path`
        //    (e.g. `-m /:absent -m /app:...` or `-m /secret:absent -m /secret/ok:...`),
        //    `guest_path` activates as a read-only virtual ancestor directory.
        if vfs.is_ancestor_of_mount(guest_path) {
            return match op {
                Intent::Read => Ok(ResolutionResult {
                    mutations: Vec::new(),
                    post_mutations: Vec::new(),
                    guest_path: guest_path.to_path_buf(),
                    backing: HostBacking::Virtual(VirtualEntry::dir(false)),
                    suppress_syscall: true,
                    is_mount_transformed: true,
                    file_type: None,
                }),
                Intent::Mkdir => Err(io::Error::from_raw_os_error(libc::EEXIST)),
                op if op.is_delete() => Err(io::Error::from_raw_os_error(libc::EBUSY)),
                _ => Err(io::Error::from_raw_os_error(libc::EROFS)),
            };
        }

        let is_root = sub_path.components().next().is_none();
        if is_root {
            return match op {
                Intent::Create | Intent::Mkdir => Err(io::Error::from_raw_os_error(libc::EROFS)),
                _ => Err(io::Error::from_raw_os_error(libc::ENOENT)),
            };
        }

        // Non-empty sub-path: if its immediate parent is an activated virtual
        // ancestor directory (e.g. `mkdir /foo` under `-m /:absent -m /app:...`),
        // creating a direct child fails with EROFS; otherwise parent is missing (ENOENT).
        if matches!(op, Intent::Create | Intent::Mkdir)
            && guest_path
                .parent()
                .is_some_and(|p| vfs.is_ancestor_of_mount(p))
        {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        }

        Err(io::Error::from_raw_os_error(libc::ENOENT))
    }
}
