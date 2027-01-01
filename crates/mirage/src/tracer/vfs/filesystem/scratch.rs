use std::{
    any::Any,
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
};

use tempfile::TempDir;

use super::super::{
    AccessMode, Intent, ResolutionResult, VFS,
    mount::{AnchoredPath, Mount},
    normalize_path,
    resolve::ResolveContext,
};
use super::{Filesystem, resolve_simple};

// ── ScratchFilesystem ──────────────────────────────────────────────────────

/// An always-RW ephemeral directory mount (`Mount::Scratch`, `-m /path:scratch`).
///
/// Lazily allocates a `mirage-scratch-*` directory in `$TMPDIR` during
/// [`prepare`](Filesystem::prepare) and shares ownership across `VFS` clones
/// via `Arc<TempDir>`, deleting it automatically when the last clone drops.
#[derive(Clone, Debug)]
pub(in crate::tracer::vfs) struct ScratchFilesystem {
    /// The immutable `Mount::Scratch` that produced this filesystem
    /// (pre-resolve).
    pub origin: Mount,
    /// Resolved host path (canonicalized temporary directory, with TOCTOU anchor).
    resolved_host: AnchoredPath,
    /// Resolved access mode (initialized to `ReadWrite`).
    resolved_mode: AccessMode,
    /// Ephemeral host directory backing this mount.
    owned_temp_dir: Option<Arc<TempDir>>,
    /// Optional `/proc/mounts` fstype override (e.g. `"ramfs"`).
    fstype_override: Option<&'static str>,
}

impl ScratchFilesystem {
    pub(in crate::tracer::vfs) fn new(mount_point: PathBuf) -> Self {
        Self {
            origin: Mount::Scratch { mount_point },
            resolved_host: AnchoredPath::new(PathBuf::new()),
            resolved_mode: AccessMode::ReadWrite,
            owned_temp_dir: None,
            fstype_override: None,
        }
    }

    pub(in crate::tracer::vfs) fn with_fstype_override(mut self, fstype: &'static str) -> Self {
        self.fstype_override = Some(fstype);
        self
    }

    pub(in crate::tracer::vfs) fn set_root_mode(&self, mode: u32) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(self.host_target(), fs::Permissions::from_mode(mode))?;
        }
        let _ = mode;
        Ok(())
    }

    fn host_target(&self) -> &Path {
        &self.resolved_host.path
    }
}

impl Filesystem for ScratchFilesystem {
    fn clone_box(&self) -> Box<dyn Filesystem> {
        Box::new(self.clone())
    }

    fn clone_at(&self, new_mount_point: PathBuf) -> Box<dyn Filesystem> {
        Box::new(Self {
            origin: Mount::Scratch {
                mount_point: new_mount_point,
            },
            resolved_host: self.resolved_host.clone(),
            resolved_mode: self.resolved_mode,
            owned_temp_dir: self.owned_temp_dir.clone(),
            fstype_override: self.fstype_override,
        })
    }

    fn fstype_override(&self) -> Option<&'static str> {
        self.fstype_override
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

    fn prepare(&mut self, host_cwd: &Path, _mkdir: bool) -> io::Result<()> {
        if self.owned_temp_dir.is_some() {
            return Ok(());
        }
        let dir = tempfile::Builder::new()
            .prefix("mirage-scratch-")
            .tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o1777));
        }
        let mut ap = AnchoredPath::new(fs::canonicalize(dir.path())?);
        let _ = ap.open_anchor(host_cwd);
        self.resolved_host = ap;
        self.owned_temp_dir = Some(Arc::new(dir));
        Ok(())
    }

    fn resolve(
        &self,
        vfs: &VFS,
        guest_path: &Path,
        _sub_path: &Path,
        op: Intent,
        ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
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
