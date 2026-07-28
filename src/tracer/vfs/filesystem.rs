//! Filesystem trait and concrete implementations.
//!
//! Each `Filesystem` wraps the `Mount` that produced it as `origin`, keeping a
//! live (prepared) copy that `prepare()` mutates in-place (path normalization,
//! directory creation, canonicalization, and anchor opening).  `origin()` gives
//! callers access to the post-preparation state for display and round-tripping.
//!
//! `EmptyFilesystem` is the one exception: it is created programmatically and
//! has no `Mount` origin.

use std::{
    ffi::OsString,
    fmt, io,
    path::{Path, PathBuf},
};

use super::mount::{Mount, ResolvedLayer};

// ── Trait ──────────────────────────────────────────────────────────────────

/// A mountable filesystem backend in the VFS.
///
/// Each implementation owns its `Mount` origin (or equivalent state) and
/// exposes a uniform interface for path resolution and lifecycle management.
pub trait Filesystem: fmt::Debug + Send + Sync {
    /// Returns a heap-allocated clone of this filesystem.
    fn clone_box(&self) -> Box<dyn Filesystem>;

    /// Returns the `Mount` that originally produced this filesystem, if any.
    ///
    /// The origin is mutated in-place by [`prepare`](Self::prepare), so it
    /// reflects the post-canonicalization state rather than the raw CLI spec.
    /// Returns `None` for programmatically constructed filesystems such as
    /// [`EmptyFilesystem`].
    fn origin(&self) -> Option<&Mount>;

    /// Returns the guest mount point path for this filesystem.
    fn mount_point(&self) -> &Path;

    /// Returns `true` if this filesystem has at least one writable layer.
    fn has_writable_layer(&self) -> bool;

    /// Resolves the layers of this filesystem into zero-copy [`ResolvedLayer`]
    /// views.
    fn resolve_layers(&self) -> Vec<ResolvedLayer<'_>>;

    /// Formats this filesystem as an `OsString` for display or serialization.
    ///
    /// For origin-backed filesystems this delegates to `Mount::to_os_string`,
    /// giving a round-trip representation of the original CLI spec (with
    /// canonicalized paths).
    fn to_os_string(&self) -> OsString;

    /// Performs all host-side setup:
    ///
    /// 1. Makes relative host paths absolute against `host_cwd`.
    /// 2. Creates missing host directories when `mkdir` is `true`.
    /// 3. Canonicalizes host paths (fails if they still don't exist).
    /// 4. Opens TOCTOU anchor handles for each host path.
    fn prepare(&mut self, host_cwd: &Path, mkdir: bool) -> io::Result<()>;
}

impl Clone for Box<dyn Filesystem> {
    fn clone(&self) -> Self {
        self.clone_box()
    }
}

// ── Mount → Filesystem conversion ─────────────────────────────────────────

impl Mount {
    /// Converts this `Mount` specification into a heap-allocated `Filesystem`
    /// trait object, taking ownership and embedding it as the `origin`.
    pub fn into_filesystem(self) -> Box<dyn Filesystem> {
        match &self {
            Mount::Identity { .. } => Box::new(IdentityFilesystem { origin: self }),
            Mount::Bind { .. } => Box::new(BindFilesystem { origin: self }),
            Mount::Overlay { .. } => Box::new(OverlayFilesystem { origin: self }),
        }
    }
}

impl From<Mount> for Box<dyn Filesystem> {
    fn from(mount: Mount) -> Self {
        mount.into_filesystem()
    }
}

// ── IdentityFilesystem ─────────────────────────────────────────────────────

/// A filesystem that exposes a host directory at the identical guest path.
///
/// Contains a `Mount::Identity` origin which is updated in-place during
/// [`prepare`](Filesystem::prepare).
#[derive(Clone, Debug)]
pub struct IdentityFilesystem {
    /// The `Mount::Identity` that produced this filesystem.
    pub origin: Mount,
}

impl Filesystem for IdentityFilesystem {
    fn clone_box(&self) -> Box<dyn Filesystem> {
        Box::new(self.clone())
    }

    fn origin(&self) -> Option<&Mount> {
        Some(&self.origin)
    }

    fn mount_point(&self) -> &Path {
        self.origin.mount_point()
    }

    fn has_writable_layer(&self) -> bool {
        self.origin.has_writable_layer()
    }

    fn resolve_layers(&self) -> Vec<ResolvedLayer<'_>> {
        self.origin.resolve_layers()
    }

    fn to_os_string(&self) -> OsString {
        self.origin.to_os_string()
    }

    fn prepare(&mut self, host_cwd: &Path, mkdir: bool) -> io::Result<()> {
        self.origin.resolve_host_paths(host_cwd);
        if mkdir {
            self.origin.ensure_host_dirs()?;
        }
        self.origin.canonicalize_host()?;
        self.origin.open_anchors(host_cwd);
        Ok(())
    }
}

// ── BindFilesystem ─────────────────────────────────────────────────────────

/// A filesystem that maps a guest path to a different host path.
///
/// Contains a `Mount::Bind` origin which is updated in-place during
/// [`prepare`](Filesystem::prepare).
#[derive(Clone, Debug)]
pub struct BindFilesystem {
    /// The `Mount::Bind` that produced this filesystem.
    pub origin: Mount,
}

impl Filesystem for BindFilesystem {
    fn clone_box(&self) -> Box<dyn Filesystem> {
        Box::new(self.clone())
    }

    fn origin(&self) -> Option<&Mount> {
        Some(&self.origin)
    }

    fn mount_point(&self) -> &Path {
        self.origin.mount_point()
    }

    fn has_writable_layer(&self) -> bool {
        self.origin.has_writable_layer()
    }

    fn resolve_layers(&self) -> Vec<ResolvedLayer<'_>> {
        self.origin.resolve_layers()
    }

    fn to_os_string(&self) -> OsString {
        self.origin.to_os_string()
    }

    fn prepare(&mut self, host_cwd: &Path, mkdir: bool) -> io::Result<()> {
        self.origin.resolve_host_paths(host_cwd);
        if mkdir {
            self.origin.ensure_host_dirs()?;
        }
        self.origin.canonicalize_host()?;
        self.origin.open_anchors(host_cwd);
        Ok(())
    }
}

// ── OverlayFilesystem ──────────────────────────────────────────────────────

/// A filesystem that stacks multiple lower (read-only) and upper (read-write)
/// layers at a single guest path.
///
/// Contains a `Mount::Overlay` origin which is updated in-place during
/// [`prepare`](Filesystem::prepare).
#[derive(Clone, Debug)]
pub struct OverlayFilesystem {
    /// The `Mount::Overlay` that produced this filesystem.
    pub origin: Mount,
}

impl Filesystem for OverlayFilesystem {
    fn clone_box(&self) -> Box<dyn Filesystem> {
        Box::new(self.clone())
    }

    fn origin(&self) -> Option<&Mount> {
        Some(&self.origin)
    }

    fn mount_point(&self) -> &Path {
        self.origin.mount_point()
    }

    fn has_writable_layer(&self) -> bool {
        self.origin.has_writable_layer()
    }

    fn resolve_layers(&self) -> Vec<ResolvedLayer<'_>> {
        self.origin.resolve_layers()
    }

    fn to_os_string(&self) -> OsString {
        self.origin.to_os_string()
    }

    fn prepare(&mut self, host_cwd: &Path, mkdir: bool) -> io::Result<()> {
        self.origin.resolve_host_paths(host_cwd);
        if mkdir {
            self.origin.ensure_host_dirs()?;
        }
        self.origin.canonicalize_host()?;
        self.origin.open_anchors(host_cwd);
        Ok(())
    }
}

// ── EmptyFilesystem ────────────────────────────────────────────────────────

/// A logical filesystem that presents an empty, read-only directory at a guest
/// path.
///
/// Unlike the other implementations this filesystem has no `Mount` origin — it
/// is always created programmatically.  Once Phase 12 (syscall emulation) is
/// in place, resolution of sub-paths will be handled via fabricated responses
/// instead of a real sentinel directory.
#[derive(Clone, Debug)]
pub struct EmptyFilesystem {
    pub mount_point: PathBuf,
}

impl Filesystem for EmptyFilesystem {
    fn clone_box(&self) -> Box<dyn Filesystem> {
        Box::new(self.clone())
    }

    fn origin(&self) -> Option<&Mount> {
        None
    }

    fn mount_point(&self) -> &Path {
        &self.mount_point
    }

    fn has_writable_layer(&self) -> bool {
        false
    }

    fn resolve_layers(&self) -> Vec<ResolvedLayer<'_>> {
        vec![]
    }

    fn to_os_string(&self) -> OsString {
        // No canonical Mount representation; emit a synthetic form.
        let mut s = OsString::from(self.mount_point.as_os_str());
        s.push(":empty");
        s
    }

    fn prepare(&mut self, _host_cwd: &Path, _mkdir: bool) -> io::Result<()> {
        Ok(())
    }
}
