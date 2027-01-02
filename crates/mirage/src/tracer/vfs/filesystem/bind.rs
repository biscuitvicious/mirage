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

// ── BindFilesystem ─────────────────────────────────────────────────────────

/// A filesystem that maps a guest path to a different host path.
///
/// `origin` is the immutable pre-resolve `Mount::Bind` spec. `resolved_host`
/// and `resolved_mode` are populated during [`prepare`](Filesystem::prepare).
#[derive(Clone, Debug)]
pub(in crate::tracer::vfs) struct BindFilesystem {
    /// The immutable `Mount::Bind` that produced this filesystem
    /// (pre-resolve).
    pub origin: Mount,
    /// Resolved host path (canonicalized, with TOCTOU anchor).
    resolved_host: AnchoredPath,
    /// Resolved access mode (never `None` after construction).
    resolved_mode: AccessMode,
    /// Optional `/proc/mounts` fstype override (e.g. `"sysfs"` / `"devtmpfs"`).
    fstype_override: Option<&'static str>,
    /// Ephemeral backing tempdir for virtual-file `MS_BIND` mounts (deleted
    /// automatically when the last `VFS` clone drops).
    owned_temp_dir: Option<Arc<TempDir>>,
}

impl BindFilesystem {
    pub(in crate::tracer::vfs) fn new(
        mount_point: PathBuf,
        host: PathBuf,
        mode: Option<AccessMode>,
    ) -> Self {
        Self {
            origin: Mount::Bind {
                mount_point,
                host: host.clone(),
                mode,
            },
            resolved_host: AnchoredPath::new(host),
            resolved_mode: mode.unwrap_or(AccessMode::ReadWrite),
            fstype_override: None,
            owned_temp_dir: None,
        }
    }

    pub(in crate::tracer::vfs) fn with_fstype_override(mut self, fstype: &'static str) -> Self {
        self.fstype_override = Some(fstype);
        self
    }

    pub(in crate::tracer::vfs) fn with_owned_temp_dir(mut self, dir: Arc<TempDir>) -> Self {
        self.owned_temp_dir = Some(dir);
        self
    }

    pub(in crate::tracer::vfs) fn with_resolved(
        mount_point: PathBuf,
        resolved_host: AnchoredPath,
        mode: AccessMode,
        fstype_override: Option<&'static str>,
        owned_temp_dir: Option<Arc<TempDir>>,
    ) -> Self {
        Self {
            origin: Mount::Bind {
                mount_point,
                host: resolved_host.path.clone(),
                mode: Some(mode),
            },
            resolved_host,
            resolved_mode: mode,
            fstype_override,
            owned_temp_dir,
        }
    }

    fn host_target(&self) -> &Path {
        let resolved = &self.resolved_host.path;
        if !resolved.as_os_str().is_empty() {
            resolved
        } else if let Mount::Bind { host, .. } = &self.origin {
            host.as_path()
        } else {
            unreachable!()
        }
    }
}

impl Filesystem for BindFilesystem {
    fn clone_box(&self) -> Box<dyn Filesystem> {
        Box::new(self.clone())
    }

    fn clone_at(&self, new_mount_point: PathBuf) -> Box<dyn Filesystem> {
        Box::new(Self::with_resolved(
            new_mount_point,
            self.resolved_host.clone(),
            self.resolved_mode,
            self.fstype_override,
            self.owned_temp_dir.clone(),
        ))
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

    fn prepare(&mut self, host_cwd: &Path, mkdir: bool) -> io::Result<()> {
        let raw = match &self.origin {
            Mount::Bind { host, .. } => host.clone(),
            _ => unreachable!(),
        };
        let raw_abs = if raw.is_relative() {
            host_cwd.join(&raw)
        } else {
            raw
        };
        let mut ap = AnchoredPath::new(raw_abs);
        if mkdir && !ap.path.exists() {
            fs::create_dir_all(&ap.path)?;
        }
        ap.path = fs::canonicalize(&ap.path)?;
        let _ = ap.open_anchor(host_cwd);
        self.resolved_host = ap;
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
