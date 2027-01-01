use std::{
    any::Any,
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
};

use super::super::{
    AccessMode, HostBacking, Intent, ResolutionResult, VFS, VfsMutation, VirtualEntry,
    mount::{AnchoredPath, Mount},
    normalize_path,
    resolve::ResolveContext,
};
use super::{Filesystem, resolve_simple};

// ── ShadowFilesystem ───────────────────────────────────────────────────────

/// A disk-backed bind mount whose host target may start absent or be removed
/// and recreated at runtime (`Mount::Shadow`).
///
/// Anchors on the canonical parent directory so presence tracks the live host
/// path via `is_present()` (`has_dynamic_presence() == true`,
/// `allows_root_unlink() == true`).
#[derive(Clone, Debug)]
pub(in crate::tracer::vfs) struct ShadowFilesystem {
    /// The immutable `Mount::Shadow` that produced this filesystem
    /// (pre-resolve).
    pub origin: Mount,
    /// Resolved host path (canonicalized parent + target leaf name).
    resolved_host: AnchoredPath,
    /// TOCTOU anchor on the canonical parent directory (since the target
    /// itself may start absent or be deleted/recreated).
    parent_anchor: Option<AnchoredPath>,
    /// Resolved access mode (never `None` after construction).
    resolved_mode: AccessMode,
}

impl ShadowFilesystem {
    pub(super) fn new(mount_point: PathBuf, host: PathBuf, mode: Option<AccessMode>) -> Self {
        Self {
            origin: Mount::Shadow {
                mount_point,
                host: host.clone(),
                mode,
            },
            resolved_host: AnchoredPath::new(host),
            parent_anchor: None,
            resolved_mode: mode.unwrap_or(AccessMode::ReadWrite),
        }
    }

    fn host_target(&self) -> &Path {
        let resolved = &self.resolved_host.path;
        if !resolved.as_os_str().is_empty() {
            resolved
        } else if let Mount::Shadow { host, .. } = &self.origin {
            host.as_path()
        } else {
            unreachable!()
        }
    }
}

impl Filesystem for ShadowFilesystem {
    fn clone_box(&self) -> Box<dyn Filesystem> {
        Box::new(self.clone())
    }

    fn clone_at(&self, new_mount_point: PathBuf) -> Box<dyn Filesystem> {
        let origin = match &self.origin {
            Mount::Shadow { host, mode, .. } => Mount::Shadow {
                mount_point: new_mount_point,
                host: host.clone(),
                mode: *mode,
            },
            _ => unreachable!(),
        };
        Box::new(Self {
            origin,
            resolved_host: self.resolved_host.clone(),
            parent_anchor: self.parent_anchor.clone(),
            resolved_mode: self.resolved_mode,
        })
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

    fn try_unmap_host_path(&self, host_path: &Path) -> Option<PathBuf> {
        let mount_point = self.origin.mount_point();
        host_path
            .strip_prefix(self.host_target())
            .ok()
            .map(|suffix| normalize_path(mount_point.join(suffix)))
    }

    fn mount_point(&self) -> &Path {
        self.origin.mount_point()
    }

    fn has_writable_layer(&self) -> bool {
        self.resolved_mode.is_writable()
    }

    fn set_mode(&mut self, mode: AccessMode) -> io::Result<()> {
        self.resolved_mode = mode;
        Ok(())
    }

    fn mode(&self) -> AccessMode {
        self.resolved_mode
    }

    fn to_os_string(&self) -> OsString {
        self.origin.to_os_string()
    }

    fn prepare(&mut self, host_cwd: &Path, mkdir: bool) -> io::Result<()> {
        let raw = match &self.origin {
            Mount::Shadow { host, .. } => host.clone(),
            _ => unreachable!(),
        };
        let raw_abs = if raw.is_relative() {
            host_cwd.join(&raw)
        } else {
            raw
        };
        if self.mount_point() == Path::new("/") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shadow mount point cannot be '/'",
            ));
        }
        let (Some(parent), Some(file_name)) = (raw_abs.parent(), raw_abs.file_name()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shadow mount host target cannot be '/'",
            ));
        };
        if parent.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shadow mount host target must have a parent directory",
            ));
        }
        if mkdir && !parent.exists() {
            fs::create_dir_all(parent)?;
        }
        let canonical_parent = fs::canonicalize(parent)?;
        let mut parent_ap = AnchoredPath::new(canonical_parent.clone());
        let _ = parent_ap.open_anchor(host_cwd);
        self.parent_anchor = Some(parent_ap);
        self.resolved_host = AnchoredPath::new(canonical_parent.join(file_name));
        Ok(())
    }

    fn is_present(&self) -> bool {
        self.host_target().symlink_metadata().is_ok()
    }

    fn has_dynamic_presence(&self) -> bool {
        true
    }

    fn allows_root_unlink(&self) -> bool {
        true
    }

    fn resolve(
        &self,
        vfs: &VFS,
        guest_path: &Path,
        sub_path: &Path,
        op: Intent,
        ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        if self.host_target().symlink_metadata().is_err() {
            if vfs.is_ancestor_of_mount(guest_path) {
                return match op {
                    Intent::Read => Ok(ResolutionResult {
                        mutations: Vec::new(),
                        post_mutations: Vec::new(),
                        guest_path: guest_path.to_path_buf(),
                        backing: HostBacking::Virtual(VirtualEntry::dir(
                            self.resolved_mode.is_writable(),
                        )),
                        suppress_syscall: true,
                        is_mount_transformed: true,
                        file_type: None,
                    }),
                    Intent::Mkdir => Err(io::Error::from_raw_os_error(libc::EEXIST)),
                    op if op.is_delete() => Err(io::Error::from_raw_os_error(libc::EBUSY)),
                    _ => Err(io::Error::from_raw_os_error(libc::EROFS)),
                };
            }

            if sub_path.components().next().is_none() {
                return match op {
                    Intent::Create | Intent::Mkdir => {
                        if !self.resolved_mode.is_writable() {
                            return Err(io::Error::from_raw_os_error(libc::EROFS));
                        }
                        ctx.fingerprint.record_absent(self.host_target());
                        Ok(ResolutionResult {
                            mutations: Vec::new(),
                            post_mutations: Vec::new(),
                            guest_path: guest_path.to_path_buf(),
                            backing: HostBacking::Host(self.host_target().to_path_buf()),
                            suppress_syscall: false,
                            is_mount_transformed: true,
                            file_type: None,
                        })
                    }
                    _ => Err(io::Error::from_raw_os_error(libc::ENOENT)),
                };
            }

            if matches!(op, Intent::Create | Intent::Mkdir)
                && guest_path
                    .parent()
                    .is_some_and(|p| vfs.is_ancestor_of_mount(p))
            {
                if !self.resolved_mode.is_writable() {
                    return Err(io::Error::from_raw_os_error(libc::EROFS));
                }
                ctx.fingerprint.record_absent(self.host_target());
                ctx.mutations.push(VfsMutation::CreateDir {
                    path: self.host_target().to_path_buf(),
                    is_opaque: false,
                    source_dir: None,
                });
                return Ok(ResolutionResult {
                    mutations: Vec::new(),
                    post_mutations: Vec::new(),
                    guest_path: guest_path.to_path_buf(),
                    backing: HostBacking::Host(self.host_target().join(sub_path)),
                    suppress_syscall: false,
                    is_mount_transformed: true,
                    file_type: None,
                });
            }

            return Err(io::Error::from_raw_os_error(libc::ENOENT));
        }

        resolve_simple(
            vfs,
            self.host_target(),
            self.mount_point(),
            guest_path,
            op,
            self.resolved_mode.is_writable(),
            ctx,
        )
    }

    fn writable_host_for(&self, sub_path: &Path) -> Option<PathBuf> {
        if !self.resolved_mode.is_writable() {
            return None;
        }
        Some(self.host_target().join(sub_path))
    }

    fn dir_exists_at(&self, sub_path: &Path) -> bool {
        self.host_target().join(sub_path).is_dir()
    }
}
