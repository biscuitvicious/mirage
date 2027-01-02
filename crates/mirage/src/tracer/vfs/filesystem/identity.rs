use std::{
    any::Any,
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
};

use super::super::{
    AccessMode, Intent, ResolutionResult, VFS,
    mount::{AnchoredPath, Mount},
    resolve::ResolveContext,
};
use super::{Filesystem, resolve_simple};

// ── IdentityFilesystem ─────────────────────────────────────────────────────

/// A filesystem that exposes a host directory at the identical guest path.
///
/// `origin` is the immutable pre-resolve `Mount::Identity` spec.
/// `resolved_host` and `resolved_mode` are populated during
/// [`prepare`](Filesystem::prepare).
#[derive(Clone, Debug)]
pub(in crate::tracer::vfs) struct IdentityFilesystem {
    /// The immutable `Mount::Identity` that produced this filesystem
    /// (pre-resolve).
    pub origin: Mount,
    /// Resolved host path (canonicalized, with TOCTOU anchor).
    resolved_host: AnchoredPath,
    /// Resolved access mode (never `None` after construction).
    resolved_mode: AccessMode,
}

impl IdentityFilesystem {
    pub(in crate::tracer::vfs) fn new(host: PathBuf, mode: Option<AccessMode>) -> Self {
        Self {
            origin: Mount::Identity {
                mount_point: host.clone(),
                mode,
                host: host.clone(),
            },
            resolved_host: AnchoredPath::new(host),
            resolved_mode: mode.unwrap_or(AccessMode::ReadWrite),
        }
    }

    fn host_target(&self) -> &Path {
        let resolved = &self.resolved_host.path;
        if !resolved.as_os_str().is_empty() {
            resolved
        } else if let Mount::Identity { host, .. } = &self.origin {
            host.as_path()
        } else {
            unreachable!()
        }
    }
}

impl Filesystem for IdentityFilesystem {
    fn clone_box(&self) -> Box<dyn Filesystem> {
        Box::new(self.clone())
    }

    fn clone_at(&self, new_mount_point: PathBuf) -> Box<dyn Filesystem> {
        if new_mount_point == self.mount_point() {
            return Box::new(self.clone());
        }
        let fstype_override = match self.mount_point().as_os_str().as_encoded_bytes() {
            b"/sys" => Some("sysfs"),
            b"/dev" => Some("devtmpfs"),
            b"/dev/pts" => Some("devpts"),
            _ => None,
        };
        Box::new(super::BindFilesystem::with_resolved(
            new_mount_point,
            self.resolved_host.clone(),
            self.resolved_mode,
            fstype_override,
            None,
        ))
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
        // Identity: guest == host. Strip mount_point (guest path) — for
        // Identity this is the same as the host path.
        host_path
            .strip_prefix(self.origin.mount_point())
            .ok()
            .map(|_| host_path.to_path_buf())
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
            Mount::Identity { host, .. } => host.clone(),
            _ => unreachable!(),
        };
        let mut ap = if raw.is_relative() {
            AnchoredPath::new(host_cwd.join(&raw))
        } else {
            AnchoredPath::new(raw)
        };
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
        self.resolved_host.path.join(sub_path).into()
    }

    fn dir_exists_at(&self, sub_path: &Path) -> bool {
        self.resolved_host.path.join(sub_path).is_dir()
    }
}
