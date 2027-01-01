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

// ── EmptyFilesystem ────────────────────────────────────────────────────────

/// A purely virtual filesystem presenting an empty, read-only directory at a
/// guest path with no host backing directory on disk.
#[derive(Clone, Debug)]
pub(in crate::tracer::vfs) struct EmptyFilesystem {
    pub origin: Mount,
}

impl EmptyFilesystem {
    pub fn new(mount_point: impl Into<PathBuf>) -> Self {
        Self {
            origin: Mount::Empty {
                mount_point: mount_point.into(),
            },
        }
    }
}

impl Filesystem for EmptyFilesystem {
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
        // Empty filesystems present an empty read-only directory; the mode is
        // always ReadOnly — reject attempts to thaw with EROFS.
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

    fn resolve(
        &self,
        vfs: &VFS,
        guest_path: &Path,
        sub_path: &Path,
        op: Intent,
        _ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        let is_root = sub_path.components().next().is_none();
        if is_root {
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
                _ => Err(io::Error::new(
                    io::ErrorKind::ReadOnlyFilesystem,
                    "Read-only mount",
                )),
            };
        }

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
                op if op.is_delete() => Err(io::Error::from_raw_os_error(libc::EBUSY)),
                _ => Err(io::Error::new(
                    io::ErrorKind::ReadOnlyFilesystem,
                    "Read-only mount",
                )),
            };
        }

        Err(if op.is_write() {
            io::Error::new(io::ErrorKind::ReadOnlyFilesystem, "No writable layer")
        } else {
            io::Error::new(io::ErrorKind::NotFound, "path not found in empty mount")
        })
    }
}
