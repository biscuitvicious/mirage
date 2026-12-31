//! Filesystem trait and concrete implementations.
//!
//! Each `Filesystem` wraps the `Mount` that produced it as `origin` — the
//! immutable, pre-resolve CLI spec. The impl's own resolved-state fields
//! (canonicalized paths, opened anchors, resolved access mode) are populated
//! during [`prepare`](Filesystem::prepare).  `origin()` returns the original
//! pre-resolve `Mount` for display and round-tripping.

#![allow(clippy::too_many_arguments)]

use std::{
    any::Any,
    ffi::OsString,
    fmt, fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use tracing::{debug, trace};

use std::collections::{HashMap, HashSet};

use super::{
    AccessMode, DirEntry, HostBacking, Intent, PostSyscallMutation, ResolutionResult, VFS,
    VfsMutation, VirtualEntry, VirtualStat, WH_WH_OPQ, decode_overlay_name, encode_overlay_name,
    is_whiteout_present, join_overlay_encoded,
    mount::{AnchoredPath, Mount, OverlayLayer, OverlayLayerKind},
    read_whiteout_target,
    resolve::{ResolveContext, is_in_upper, is_opaque_in_upper},
    wh_path, wh_target_payload,
};

// ── Trait ──────────────────────────────────────────────────────────────────

/// Per-open dynamic context supplied to [`Filesystem::virtual_open_content`].
#[derive(Clone, Debug, Default)]
pub struct VirtualOpenContext {
    pub hostname: Option<OsString>,
    pub domainname: Option<OsString>,
}

/// A mountable filesystem backend in the VFS.
///
/// Each implementation owns its `Mount` origin (or equivalent state) and
/// exposes a uniform interface for path resolution and lifecycle management.
pub trait Filesystem: fmt::Debug + Send + Sync {
    /// Returns a heap-allocated clone of this filesystem.
    fn clone_box(&self) -> Box<dyn Filesystem>;

    /// Downcast support: lets callers `match` on the concrete filesystem type
    /// (e.g. `fs.as_any_mut().downcast_mut::<OverlayFilesystem>()`) to reach
    /// per-layer state such as `OverlayFilesystem::layers`.
    fn as_any(&self) -> &dyn Any;

    /// Mutable variant of [`Self::as_any`].
    fn as_any_mut(&mut self) -> &mut dyn Any;

    /// Returns the `Mount` that originally produced this filesystem, if any.
    ///
    /// The origin is mutated in-place by [`prepare`](Self::prepare), so it
    /// reflects the post-canonicalization state rather than the raw CLI spec.
    /// Returns `None` for custom programmatically constructed filesystems
    /// that do not originate from a [`Mount`] spec.
    fn origin(&self) -> Option<&Mount>;

    /// Try to map a host path back to a guest path through this filesystem.
    ///
    /// ⚠️ Internal plumbing for `vfs::masking` (bootstrap-only backwards
    /// mapping). Do not call: this returns an *unvalidated* candidate with no
    /// round-trip guarantee, and is only meaningful as a building block of
    /// [`mask_host_path`](crate::tracer::vfs::mask_host_path). Guest paths
    /// should always be tracked forward instead.
    #[doc(hidden)]
    fn try_unmap_host_path(&self, host_path: &Path) -> Option<PathBuf>;

    /// Returns the guest mount point path for this filesystem.
    fn mount_point(&self) -> &Path;

    /// Returns `true` if this filesystem has at least one writable layer.
    fn has_writable_layer(&self) -> bool;

    // ── access mode control ────────────────────────────────────────────────

    /// Sets the access mode of this filesystem — and only that.
    /// [`freeze`](Self::freeze)/[`thaw`](Self::thaw) are sugar for
    /// `set_mode(ReadOnly)` / `set_mode(ReadWrite)`.
    ///
    /// For overlays the mode is applied to *every* layer (the filesystem is
    /// writable iff any layer is); per-layer control is available by drilling
    /// into [`OverlayFilesystem::layers`].
    ///
    /// **Atomicity**: the hypervisor is strictly single-threaded, so
    /// `&mut self` guarantees the flip can never interleave with an in-flight
    /// resolution. The mode is a single field — when the VFS becomes shared
    /// (multi-threaded multi-guest), the flip becomes a single atomic store;
    /// this contract is unchanged.
    ///
    /// ⚠️ Does **not** clear the VFS resolution cache (a mode flip changes no
    /// host mtimes, so cached resolutions — including copy-up plans — stay
    /// valid by fingerprint but stale in semantics). Callers must call
    /// `VFS::clear_cache` after a mode change — the cache-safe accessors
    /// [`VFS::set_mount_mode`] / [`VFS::freeze_mount`] / [`VFS::thaw_mount`]
    /// do this for you.
    fn set_mode(&mut self, mode: AccessMode) -> io::Result<()>;

    /// Freeze: seal this filesystem against mutations
    /// (`set_mode(ReadOnly)`).
    fn freeze(&mut self) -> io::Result<()> {
        self.set_mode(AccessMode::ReadOnly)
    }

    /// Thaw: re-open this filesystem for mutations
    /// (`set_mode(ReadWrite)`).
    fn thaw(&mut self) -> io::Result<()> {
        self.set_mode(AccessMode::ReadWrite)
    }

    /// Returns the current access mode of this filesystem.
    fn mode(&self) -> AccessMode;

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

    /// Resolve a guest path within this filesystem to a host path.
    ///
    /// `vfs` provides access to cross-mount queries (`is_ancestor_of_mount`,
    /// `has_writable_mount_below`, the mount stack) needed when this
    /// filesystem's resolution encounters a nested mount pushed on top of it.
    /// `guest_path` is the full normalized guest path (e.g. `/mnt/file.txt`),
    /// `mount_point` is this filesystem's mount point and `sub_path` is
    /// `guest_path` relative to `mount_point`. `original_path` is the path the
    /// caller originally requested (preserved for result reporting). `ctx`
    /// accumulates planned mutations and virtual-upper state across the
    /// recursive component loop in `VFS::resolve_impl`.
    fn resolve(
        &self,
        vfs: &VFS,
        guest_path: &Path,
        mount_point: &Path,
        sub_path: &Path,
        original_path: &Path,
        op: Intent,
        ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult>;

    // ── Mkdir-on-demand ──────────────────────────────────────────────────

    /// Returns the host path of the writable layer for the given guest
    /// sub-path, if this filesystem is writable.
    ///
    /// `sub_path` is relative to `mount_point()`. For Identity/Bind this is
    /// `host_target.join(sub_path)` when writable, `None` when read-only.
    /// For Overlay this is `upper_host.join(sub_path)` when an upper layer
    /// exists.
    fn writable_host_for(&self, sub_path: &Path) -> Option<PathBuf>;

    // ── readdir overlay injection ───────────────────────────────────────

    /// Merge this filesystem's layer entries into the readdir result.
    ///
    /// `sub_path` is relative to `mount_point()`. `entries` and `whiteouts`
    /// are the accumulators from previous layers / host readdir. `get_inode`
    /// maps `(dev, ino)` to a stable guest inode.
    ///
    /// Default: no-op (host readdir already covers Identity/Bind).
    fn inject_readdir(
        &self,
        sub_path: &Path,
        entries: &mut HashMap<OsString, DirEntry>,
        whiteouts: &mut HashSet<OsString>,
        get_inode: &dyn Fn(u64, u64) -> u64,
    ) {
        let _ = (sub_path, entries, whiteouts, get_inode);
    }

    // ── Virtual / emulated filesystem hooks ──────────────────────────────

    /// Optional synthesized `stat`/`statx` attributes for a purely virtual
    /// entry under this filesystem. Returning `None` falls back to synthesizing
    /// from [`VirtualEntry`].
    fn virtual_stat(&self, _sub_path: &Path, _entry: &VirtualEntry) -> Option<VirtualStat> {
        None
    }

    /// Optional synthesized directory entries for a purely virtual directory
    /// under this filesystem (`.` and `..` and child mounts are merged by
    /// `VFS::readdir`).
    fn virtual_readdir(&self, _sub_path: &Path) -> Option<Vec<DirEntry>> {
        None
    }

    /// Optional symlink target payload for a purely virtual symlink under this
    /// filesystem. Returning `None` falls back to [`VirtualEntry::readlink_target`].
    fn virtual_readlink(
        &self,
        _vfs: &VFS,
        _sub_path: &Path,
        _caller: super::VfsCaller,
    ) -> Option<OsString> {
        None
    }

    /// Optional byte payload materialized into an anonymous `memfd` (or temp
    /// file on Android) when a purely virtual regular file is opened.
    fn virtual_open_content(
        &self,
        _vfs: &VFS,
        _sub_path: &Path,
        _ctx: &VirtualOpenContext,
    ) -> Option<Vec<u8>> {
        None
    }

    // ── rmdir_virtual lower-layer checks ────────────────────────────────

    /// Returns `true` if any read-only (lower) layer of this filesystem
    /// contains a directory at `sub_path` (relative to `mount_point()`).
    ///
    /// Default: `false` (no lower layers).
    fn lower_dir_exists(&self, sub_path: &Path) -> bool {
        let _ = sub_path;
        false
    }

    /// Returns `true` if any read-only (lower) layer of this filesystem
    /// contains a directory at `sub_path` that has an entry named `entry_name`
    /// which is NOT covered by a whiteout in `unwhiteouted`.
    ///
    /// `unwhiteouted` is the set of byte-sequences of names that have whiteouts
    /// in the upper layer (so they're hidden). We check if any lower layer has
    /// a non-whiteouted entry.
    ///
    /// Default: `false` (no lower layers).
    fn lower_has_unwhiteouted_entry(
        &self,
        sub_path: &Path,
        unwhiteouted: &HashSet<Vec<u8>>,
    ) -> bool {
        let _ = (sub_path, unwhiteouted);
        false
    }

    // ── rename whiteout planning ────────────────────────────────────────

    /// If renaming a file away from this filesystem requires creating a
    /// whiteout (because it existed in a lower layer), return the host path
    /// where the whiteout file should be created.
    ///
    /// `sub_path` is the path relative to `mount_point()`.
    /// `source_host` is the resolved host path of the source file.
    ///
    /// Default: `None` (no whiteout needed — no lower layers to shadow).
    fn whiteout_host_for_rename(&self, sub_path: &Path, source_host: &Path) -> Option<PathBuf> {
        let _ = (sub_path, source_host);
        None
    }

    /// Returns `true` if `sub_path` (relative to `mount_point()`) exists as a
    /// directory in any layer (read-only or read-write) of this filesystem.
    ///
    /// Default: `false`.
    fn dir_exists_at(&self, sub_path: &Path) -> bool {
        let _ = sub_path;
        false
    }

    // ── Encapsulated mount/layer queries ────────────────────────────────

    /// Returns `true` if this filesystem merges multiple layers (e.g. an
    /// overlay), requiring merged directory `nlink` and multi-layer rename
    /// semantics.
    fn has_merged_layers(&self) -> bool {
        false
    }

    /// Returns `true` if `host_path` resides in a read-only lower layer
    /// beneath a writable upper layer of this filesystem (requiring copy-up
    /// before in-place mutation or hard-linking).
    fn is_lower_layer_host(&self, _host_path: &Path) -> bool {
        false
    }

    /// Returns `true` if removing `host_path` requires Mirage's virtual
    /// `rmdir` path rather than raw kernel `rmdir` (e.g. an overlay opaque
    /// directory containing internal markers).
    fn needs_virtual_rmdir(&self, _host_path: &Path) -> bool {
        false
    }

    // ── Mount presence & root-unlink hooks ───────────────────────────────

    /// Returns `true` if this mount point currently exists as a visible node
    /// in the guest view. Returning `false` hides the entry from parent
    /// `readdir`, suppresses virtual ancestor synthesis above it, updates
    /// parent `merged_dir_nlink`, and avoids `EBUSY` existence leaks.
    ///
    /// Default: `true`.
    fn is_present(&self) -> bool {
        true
    }

    /// Returns `true` if `is_present()` can change dynamically at runtime
    /// without pushing/removing mounts (e.g. disk-backed `:shadow` binds).
    /// Dynamic-presence mounts are excluded from the static `ancestors` cache
    /// and checked live in `is_ancestor_of_mount`.
    ///
    /// Default: `false`.
    fn has_dynamic_presence(&self) -> bool {
        false
    }

    /// Returns `true` if guest `unlink`/`rmdir` at the exact mount point is
    /// permitted instead of returning `EBUSY` (e.g. `:shadow` binds whose
    /// host target can be deleted back to absent).
    ///
    /// Default: `false`.
    fn allows_root_unlink(&self) -> bool {
        false
    }
}

impl Clone for Box<dyn Filesystem> {
    fn clone(&self) -> Self {
        self.clone_box()
    }
}

// ── Mount → Filesystem conversion ─────────────────────────────────────────

impl Mount {
    /// Converts this `Mount` specification into a heap-allocated `Filesystem`
    /// trait object, taking ownership and embedding it as the immutable
    /// `origin`.
    ///
    /// Resolved-state fields are initialised empty; host-side preparation
    /// (canonicalization, anchor opening) happens in `prepare()`.
    pub fn into_filesystem(self) -> Box<dyn Filesystem> {
        match self {
            Mount::Identity { mode, host, .. } => Box::new(IdentityFilesystem {
                origin: Mount::Identity {
                    mount_point: host.clone(),
                    mode,
                    host: host.clone(),
                },
                resolved_host: AnchoredPath::new(host.clone()),
                resolved_mode: mode.unwrap_or(AccessMode::ReadWrite),
            }),
            Mount::Bind {
                mount_point,
                host,
                mode,
            } => Box::new(BindFilesystem {
                origin: Mount::Bind {
                    mount_point,
                    host: host.clone(),
                    mode,
                },
                resolved_host: AnchoredPath::new(host.clone()),
                parent_anchor: None,
                resolved_mode: mode.unwrap_or(AccessMode::ReadWrite),
                shadow: false,
                owned_temp_dir: None,
            }),
            Mount::Shadow {
                mount_point,
                host,
                mode,
            } => Box::new(BindFilesystem {
                origin: Mount::Shadow {
                    mount_point,
                    host: host.clone(),
                    mode,
                },
                resolved_host: AnchoredPath::new(host.clone()),
                parent_anchor: None,
                resolved_mode: mode.unwrap_or(AccessMode::ReadWrite),
                shadow: true,
                owned_temp_dir: None,
            }),
            Mount::Scratch { mount_point } => Box::new(BindFilesystem {
                origin: Mount::Scratch { mount_point },
                resolved_host: AnchoredPath::new(PathBuf::new()),
                parent_anchor: None,
                resolved_mode: AccessMode::ReadWrite,
                shadow: false,
                owned_temp_dir: None,
            }),
            Mount::Overlay {
                mount_point,
                layers,
                ..
            } => {
                let unresolved: Vec<ResolvedOverlayLayer> = layers
                    .iter()
                    .map(|spec| {
                        let (path, work, kind) = match spec {
                            OverlayLayer::Lower { path } => (
                                AnchoredPath::new(path.clone()),
                                None,
                                OverlayLayerKind::Lower,
                            ),
                            OverlayLayer::Upper { path, work } => (
                                AnchoredPath::new(path.clone()),
                                work.clone().map(AnchoredPath::new),
                                OverlayLayerKind::Upper,
                            ),
                            OverlayLayer::Absent { path } => (
                                AnchoredPath::new(path.clone()),
                                None,
                                OverlayLayerKind::Absent,
                            ),
                        };
                        ResolvedOverlayLayer { path, work, kind }
                    })
                    .collect();
                Box::new(OverlayFilesystem {
                    origin: Mount::Overlay {
                        mount_point,
                        layers,
                    },
                    layers: unresolved,
                })
            }
            Mount::Empty { mount_point } => Box::new(EmptyFilesystem::new(mount_point)),
            Mount::Absent { mount_point } => Box::new(AbsentFilesystem::new(mount_point)),
            Mount::Proc { mount_point } => {
                Box::new(super::procfs::ProcFilesystem::new(mount_point))
            }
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
/// `origin` is the immutable pre-resolve `Mount::Identity` spec.
/// `resolved_host` and `resolved_mode` are populated during
/// [`prepare`](Filesystem::prepare).
#[derive(Clone, Debug)]
pub(super) struct IdentityFilesystem {
    /// The immutable `Mount::Identity` that produced this filesystem
    /// (pre-resolve).
    pub origin: Mount,
    /// Resolved host path (canonicalized, with TOCTOU anchor).
    resolved_host: AnchoredPath,
    /// Resolved access mode (never `None` after construction).
    resolved_mode: AccessMode,
}

impl IdentityFilesystem {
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
        _guest_path: &Path,
        mount_point: &Path,
        sub_path: &Path,
        original_path: &Path,
        op: Intent,
        ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        resolve_simple(
            vfs,
            self.host_target(),
            mount_point,
            sub_path,
            original_path,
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

// ── BindFilesystem ─────────────────────────────────────────────────────────

/// A filesystem that maps a guest path to a different host path.
///
/// `origin` is the immutable pre-resolve `Mount::Bind` spec. `resolved_host`
/// and `resolved_mode` are populated during [`prepare`](Filesystem::prepare).
#[derive(Clone, Debug)]
pub(super) struct BindFilesystem {
    /// The immutable `Mount::Bind` or `Mount::Shadow` that produced this
    /// filesystem (pre-resolve).
    pub origin: Mount,
    /// Resolved host path (canonicalized, with TOCTOU anchor for non-shadow
    /// mounts).
    resolved_host: AnchoredPath,
    /// TOCTOU anchor on the canonical parent directory for `shadow` mounts
    /// (since the target itself may start absent or be deleted/recreated).
    parent_anchor: Option<AnchoredPath>,
    /// Resolved access mode (never `None` after construction).
    resolved_mode: AccessMode,
    /// Whether this bind allows the host target to be absent/deleted back to
    /// absent (`Mount::Shadow`).
    shadow: bool,
    /// Ephemeral host directory backing a `Mount::Scratch` mount; kept alive
    /// via `Arc` so cloned `VFS` instances share ownership and deletion happens
    /// automatically when the last clone drops.
    owned_temp_dir: Option<std::sync::Arc<tempfile::TempDir>>,
}

impl BindFilesystem {
    fn host_target(&self) -> &Path {
        let resolved = &self.resolved_host.path;
        if !resolved.as_os_str().is_empty() {
            resolved
        } else if let Mount::Bind { host, .. } | Mount::Shadow { host, .. } = &self.origin {
            host.as_path()
        } else if matches!(self.origin, Mount::Scratch { .. }) {
            Path::new("")
        } else {
            unreachable!()
        }
    }
}

impl Filesystem for BindFilesystem {
    fn clone_box(&self) -> Box<dyn Filesystem> {
        Box::new(self.clone())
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
            .map(|suffix| super::normalize_path(mount_point.join(suffix)))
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
        if matches!(self.origin, Mount::Scratch { .. }) {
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
            self.owned_temp_dir = Some(std::sync::Arc::new(dir));
            return Ok(());
        }
        let raw = match &self.origin {
            Mount::Bind { host, .. } | Mount::Shadow { host, .. } => host.clone(),
            _ => unreachable!(),
        };
        let raw_abs = if raw.is_relative() {
            host_cwd.join(&raw)
        } else {
            raw
        };
        if self.shadow {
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
            return Ok(());
        }
        let mut ap = AnchoredPath::new(raw_abs);
        if mkdir && !ap.path.exists() {
            fs::create_dir_all(&ap.path)?;
        }
        ap.path = fs::canonicalize(&ap.path)?;
        let _ = ap.open_anchor(host_cwd);
        self.resolved_host = ap;
        Ok(())
    }

    fn is_present(&self) -> bool {
        if self.shadow {
            self.host_target().symlink_metadata().is_ok()
        } else {
            true
        }
    }

    fn has_dynamic_presence(&self) -> bool {
        self.shadow
    }

    fn allows_root_unlink(&self) -> bool {
        self.shadow
    }

    fn resolve(
        &self,
        vfs: &VFS,
        guest_path: &Path,
        mount_point: &Path,
        sub_path: &Path,
        original_path: &Path,
        op: Intent,
        ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        if self.shadow && self.host_target().symlink_metadata().is_err() {
            if vfs.is_ancestor_of_mount(guest_path) {
                return match op {
                    Intent::Read => Ok(ResolutionResult {
                        mutations: Vec::new(),
                        post_mutations: Vec::new(),
                        guest_path: original_path.to_path_buf(),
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
                            guest_path: original_path.to_path_buf(),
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
                    guest_path: original_path.to_path_buf(),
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
            mount_point,
            sub_path,
            original_path,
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

// ── ResolvedOverlayLayer ───────────────────────────────────────────────────

/// A single overlay layer with resolved (canonicalized, anchored) host paths.
///
/// The layer's `kind` *is* its access mode: `Lower` is frozen (read-only),
/// `Upper` is live (read-write). `freeze()`/`thaw()`/`mode()` reclassify the
/// kind — no other state changes. The **segment rule** determines all
/// precedence: each upper is the CoW (copy-up) target for the contiguous run
/// of lowers directly beneath it until the next upper (0+ lowers). Freezing
/// an upper absorbs its segment into the segment of the next upper above (or
/// leaves it uncaptured → writes EROFS).
#[derive(Clone, Debug)]
pub struct ResolvedOverlayLayer {
    pub(super) path: AnchoredPath,
    #[allow(dead_code)]
    pub(super) work: Option<AnchoredPath>,
    pub(super) kind: OverlayLayerKind,
}

impl ResolvedOverlayLayer {
    /// Host path of this layer (canonicalized, TOCTOU-anchored).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Structural kind of this layer — also its access mode
    /// (`Lower` = frozen / read-only, `Upper` = live / read-write).
    #[cfg(test)]
    pub(super) fn kind(&self) -> OverlayLayerKind {
        self.kind
    }

    /// Sets this layer's access mode: `ReadOnly` reclassifies to `Lower`
    /// (frozen), `ReadWrite` to `Upper` (live). Setting the mode it already
    /// has is a no-op, and `Absent` layers are immutable.
    pub fn set_mode(&mut self, mode: AccessMode) {
        if self.is_absent() || self.mode() == mode {
            return;
        }
        self.kind = mode.into();
    }

    /// Freeze this layer: reclassify to `Lower` (read-only) — it stops
    /// capturing writes; its segment joins the next upper above it.
    #[cfg(test)]
    pub(super) fn freeze(&mut self) {
        self.set_mode(AccessMode::ReadOnly);
    }

    /// Thaw this layer: reclassify to `Upper` (read-write) — it starts a new
    /// segment capturing the lowers directly beneath it.
    #[cfg(test)]
    pub(super) fn thaw(&mut self) {
        self.set_mode(AccessMode::ReadWrite);
    }

    /// Current access mode of this layer (`kind` as `AccessMode`).
    pub fn mode(&self) -> AccessMode {
        self.kind.into()
    }

    #[allow(dead_code)]
    pub(super) fn work(&self) -> Option<&Path> {
        self.work.as_deref()
    }

    pub(super) fn is_upper(&self) -> bool {
        matches!(self.kind, OverlayLayerKind::Upper)
    }

    pub(super) fn is_lower(&self) -> bool {
        matches!(self.kind, OverlayLayerKind::Lower)
    }

    pub(super) fn is_absent(&self) -> bool {
        matches!(self.kind, OverlayLayerKind::Absent)
    }

    /// Prepare a resolved layer from a spec `OverlayLayer`: resolve relative
    /// paths, create dirs if requested, canonicalize, open anchors.
    fn prepare_from(spec: &OverlayLayer, host_cwd: &Path, mkdir: bool) -> io::Result<Self> {
        let (path, work, kind) = match spec {
            OverlayLayer::Lower { path } => {
                let ap = resolve_anchored(path, host_cwd, mkdir)?;
                (ap, None, OverlayLayerKind::Lower)
            }
            OverlayLayer::Upper { path, work } => {
                let ap = resolve_anchored(path, host_cwd, mkdir)?;
                let wk = work
                    .as_ref()
                    .map(|w| resolve_anchored(w, host_cwd, mkdir))
                    .transpose()?;
                (ap, wk, OverlayLayerKind::Upper)
            }
            OverlayLayer::Absent { path } => {
                use std::path::Component;
                if path.is_absolute() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "overlay :absent path must be relative",
                    ));
                }
                let mut norm = PathBuf::new();
                for comp in path.components() {
                    match comp {
                        Component::Normal(c) => norm.push(c),
                        Component::CurDir => {}
                        Component::RootDir | Component::Prefix(_) | Component::ParentDir => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "overlay :absent path must be a non-empty relative path without '..'",
                            ));
                        }
                    }
                }
                if norm.as_os_str().is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "overlay :absent path must be a non-empty relative path without '..'",
                    ));
                }
                (AnchoredPath::new(norm), None, OverlayLayerKind::Absent)
            }
        };
        Ok(Self { path, work, kind })
    }
}

fn resolve_anchored(raw: &Path, host_cwd: &Path, mkdir: bool) -> io::Result<AnchoredPath> {
    let mut ap = if raw.is_relative() {
        AnchoredPath::new(host_cwd.join(raw))
    } else {
        AnchoredPath::new(raw)
    };
    if mkdir && !ap.path.exists() {
        fs::create_dir_all(&ap.path)?;
    }
    ap.path = fs::canonicalize(&ap.path)?;
    let _ = ap.open_anchor(host_cwd);
    Ok(ap)
}

// ── OverlayFilesystem ──────────────────────────────────────────────────────

/// A filesystem that stacks multiple lower (read-only) and upper (read-write)
/// layers at a single guest path.
///
/// `origin` is the immutable pre-resolve `Mount::Overlay` spec.
/// `layers` is populated during [`prepare`](Filesystem::prepare).
///
/// **Segment rule** (all precedence): each upper captures the contiguous run
/// of lowers directly beneath it until the next upper (0+ lowers) — the CoW
/// (copy-up) target for that segment. `freeze()`/`thaw()`/`mode()` on the
/// filesystem apply to every layer; drill into `layers` for per-layer
/// control.
#[derive(Clone, Debug)]
pub(super) struct OverlayFilesystem {
    /// The immutable `Mount::Overlay` that produced this filesystem
    /// (pre-resolve).
    pub origin: Mount,
    /// Resolved overlay layers (canonicalized, with TOCTOU anchors),
    /// topmost last. Each layer's `kind` doubles as its access mode
    /// (`Lower` = frozen, `Upper` = live).
    pub layers: Vec<ResolvedOverlayLayer>,
}

impl Filesystem for OverlayFilesystem {
    fn clone_box(&self) -> Box<dyn Filesystem> {
        Box::new(self.clone())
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
        for layer in self.layers.iter().rev() {
            if layer.is_absent() {
                continue;
            }
            if let Ok(suffix) = host_path.strip_prefix(layer.path()) {
                return Some(super::normalize_path(mount_point.join(suffix)));
            }
        }
        None
    }

    fn mount_point(&self) -> &Path {
        self.origin.mount_point()
    }

    fn has_writable_layer(&self) -> bool {
        self.layers.iter().any(|l| l.is_upper())
    }

    fn set_mode(&mut self, mode: AccessMode) -> io::Result<()> {
        // No-op when every non-absent layer already has this mode (e.g.
        // freezing an already-frozen mount) — per-layer, not aggregate: on a
        // mixed stack `set_mode(ReadWrite)` must still flip the frozen layers.
        if self
            .layers
            .iter()
            .filter(|l| !l.is_absent())
            .all(|l| l.mode() == mode)
        {
            return Ok(());
        }
        for layer in &mut self.layers {
            if !layer.is_absent() {
                layer.set_mode(mode);
            }
        }
        Ok(())
    }

    fn mode(&self) -> AccessMode {
        if self.layers.iter().any(|l| l.is_upper()) {
            AccessMode::ReadWrite
        } else {
            AccessMode::ReadOnly
        }
    }

    fn to_os_string(&self) -> OsString {
        self.origin.to_os_string()
    }

    fn prepare(&mut self, host_cwd: &Path, mkdir: bool) -> io::Result<()> {
        let layers = match &self.origin {
            Mount::Overlay { layers, .. } => layers,
            _ => unreachable!(),
        };
        let resolved: Vec<ResolvedOverlayLayer> = layers
            .iter()
            .map(|spec| ResolvedOverlayLayer::prepare_from(spec, host_cwd, mkdir))
            .collect::<io::Result<_>>()?;
        self.layers = resolved;
        Ok(())
    }

    fn resolve(
        &self,
        vfs: &VFS,
        _guest_path: &Path,
        mount_point: &Path,
        sub_path: &Path,
        original_path: &Path,
        op: Intent,
        ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        resolve_layer_stack(
            vfs,
            &self.layers,
            mount_point,
            sub_path,
            original_path,
            op,
            ctx,
        )
    }

    fn writable_host_for(&self, sub_path: &Path) -> Option<PathBuf> {
        let upper = self.layers.iter().rfind(|l| l.is_upper())?;
        Some(join_overlay_encoded(upper.path(), sub_path))
    }

    fn inject_readdir(
        &self,
        sub_path: &Path,
        entries: &mut HashMap<OsString, DirEntry>,
        whiteouts: &mut HashSet<OsString>,
        get_inode: &dyn Fn(u64, u64) -> u64,
    ) {
        use std::os::unix::ffi::OsStrExt;
        for layer in &self.layers {
            if layer.is_absent() {
                if sub_path.starts_with(layer.path()) {
                    entries.retain(|name, _| name == "." || name == "..");
                    whiteouts.clear();
                } else if layer.path().parent() == Some(sub_path)
                    && let Some(target) = layer.path().file_name()
                {
                    let t = target.to_os_string();
                    entries.remove(&t);
                    whiteouts.insert(t);
                }
                continue;
            }
            // Check whether any ancestor component (or `sub_path` itself) is
            // whiteouted or made opaque in this layer; if so, entries from
            // lower layers below `layer` are masked out.
            let mut cur = layer.path().to_path_buf();
            let mut blocks_lower = false;
            for comp in sub_path.components() {
                if let std::path::Component::Normal(name) = comp {
                    if cur.join(WH_WH_OPQ).exists() || is_whiteout_present(&cur, name) {
                        blocks_lower = true;
                        break;
                    }
                    cur.push(&*encode_overlay_name(name));
                }
            }
            if blocks_lower {
                entries.retain(|name, _| name == "." || name == "..");
                whiteouts.clear();
            }

            let layer_path = join_overlay_encoded(layer.path(), sub_path);
            if let Ok(dir) = std::fs::read_dir(&layer_path) {
                if layer_path.join(WH_WH_OPQ).exists() {
                    entries.retain(|name, _| name == "." || name == "..");
                    whiteouts.clear();
                }

                for entry in dir.flatten() {
                    let name = entry.file_name();
                    let name_bytes = name.as_bytes();
                    if name_bytes == WH_WH_OPQ.as_bytes() {
                        continue;
                    }

                    if let Some(target) = read_whiteout_target(&name, &entry.path()) {
                        entries.remove(&target);
                        whiteouts.insert(target);
                        continue;
                    }

                    let Some(guest_name) = decode_overlay_name(&name) else {
                        // Internal staging artifact (`.mirage_s.*`).
                        continue;
                    };
                    let target = guest_name.to_os_string();
                    whiteouts.remove(&target);

                    let d_type = entry
                        .file_type()
                        .map(super::readdir::file_type_to_d_type)
                        .unwrap_or(libc::DT_UNKNOWN);
                    let meta = entry.metadata().ok();
                    let host_dev = meta.as_ref().map(|m| m.dev()).unwrap_or(0);
                    let host_ino = meta.as_ref().map(|m| m.ino()).unwrap_or(0);
                    let guest_ino = if host_dev == 0 && host_ino == 0 {
                        super::VFS::fnv1a_hash(target.as_bytes())
                    } else {
                        get_inode(host_dev, host_ino)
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

    fn lower_dir_exists(&self, sub_path: &Path) -> bool {
        for l in self.layers.iter().rev().filter(|l| !l.is_upper()) {
            if l.is_absent() && sub_path.starts_with(l.path()) {
                return false;
            }
            if l.is_lower() && join_overlay_encoded(l.path(), sub_path).is_dir() {
                return true;
            }
        }
        false
    }

    fn lower_has_unwhiteouted_entry(
        &self,
        sub_path: &Path,
        upper_whiteouts: &HashSet<Vec<u8>>,
    ) -> bool {
        use std::os::unix::ffi::OsStrExt;
        // Walk lower/absent layers top → bottom so frozen-layer whiteouts,
        // opaque markers, and `:absent` layers accurately mask deeper entries.
        let mut hidden: HashSet<Vec<u8>> = upper_whiteouts.clone();
        for layer in self.layers.iter().rev().filter(|l| !l.is_upper()) {
            if layer.is_absent() {
                if sub_path.starts_with(layer.path()) {
                    break;
                }
                if layer.path().parent() == Some(sub_path)
                    && let Some(name) = layer.path().file_name()
                {
                    hidden.insert(name.as_bytes().to_vec());
                }
                continue;
            }
            let mut cur = layer.path().to_path_buf();
            let mut ancestor_blocks = false;
            for comp in sub_path.components() {
                if let std::path::Component::Normal(name) = comp {
                    if cur.join(WH_WH_OPQ).exists() || is_whiteout_present(&cur, name) {
                        ancestor_blocks = true;
                        break;
                    }
                    cur.push(&*encode_overlay_name(name));
                }
            }
            if ancestor_blocks {
                break;
            }

            let lower_dir = join_overlay_encoded(layer.path(), sub_path);
            if lower_dir.is_dir()
                && let Ok(dir) = std::fs::read_dir(&lower_dir)
            {
                let mut layer_whiteouts = Vec::new();
                let mut layer_entries = Vec::new();
                let mut layer_opaque = false;

                for entry in dir.flatten() {
                    let name = entry.file_name();
                    let name_bytes = name.as_bytes();
                    if name_bytes == b"." || name_bytes == b".." {
                        continue;
                    }
                    if name_bytes == WH_WH_OPQ.as_bytes() {
                        layer_opaque = true;
                    } else if let Some(target) = read_whiteout_target(&name, &entry.path()) {
                        layer_whiteouts.push(target.as_bytes().to_vec());
                    } else if let Some(guest_name) = decode_overlay_name(&name) {
                        layer_entries.push(guest_name.as_bytes().to_vec());
                    }
                }

                for entry_bytes in layer_entries {
                    if !hidden.contains(&entry_bytes) {
                        return true;
                    }
                }
                hidden.extend(layer_whiteouts);
                if layer_opaque {
                    break;
                }
            }
        }
        false
    }

    fn whiteout_host_for_rename(&self, sub_path: &Path, _source_host: &Path) -> Option<PathBuf> {
        let ro_match = self.layers.iter().rposition(|l| {
            l.is_lower()
                && join_overlay_encoded(l.path(), sub_path)
                    .symlink_metadata()
                    .is_ok()
        })?;

        if self.layers[ro_match + 1..]
            .iter()
            .any(|l| l.is_absent() && sub_path.starts_with(l.path()))
        {
            return None;
        }

        let up = self.layers[ro_match + 1..].iter().find(|l| l.is_upper())?;

        let upper_host = join_overlay_encoded(up.path(), sub_path);
        let parent = upper_host.parent()?;
        let guest_name = sub_path.file_name()?;
        Some(wh_path(parent, guest_name))
    }

    fn dir_exists_at(&self, sub_path: &Path) -> bool {
        for l in self.layers.iter().rev() {
            if l.is_absent() && sub_path.starts_with(l.path()) {
                return false;
            }
            if !l.is_absent() && join_overlay_encoded(l.path(), sub_path).is_dir() {
                return true;
            }
        }
        false
    }

    fn has_merged_layers(&self) -> bool {
        true
    }

    fn is_lower_layer_host(&self, host_path: &Path) -> bool {
        self.writable_host_for(Path::new(""))
            .is_some_and(|uh| !host_path.starts_with(&uh))
    }

    fn needs_virtual_rmdir(&self, host_path: &Path) -> bool {
        host_path.is_dir() && host_path.join(WH_WH_OPQ).exists()
    }
}

/// Plans `VfsMutation::CreateDir` for every missing ancestor directory between
/// `upper_root` (exclusive) and `target_parent` (inclusive) in top-down order,
/// preserving lower directory metadata whenever a matching directory exists in
/// `below`.
fn plan_missing_upper_parents(
    upper_root: &Path,
    target_parent: &Path,
    below: &[&ResolvedOverlayLayer],
    ctx: &mut ResolveContext,
) {
    let Ok(rel) = target_parent.strip_prefix(upper_root) else {
        return;
    };
    let mut cur = upper_root.to_path_buf();
    let mut rel_so_far = PathBuf::new();
    for comp in rel.components() {
        if let std::path::Component::Normal(c) = comp {
            cur.push(c);
            rel_so_far.push(c);
            if !is_in_upper(&cur, ctx) {
                let source_dir = below.iter().find_map(|low| {
                    if low.is_absent() {
                        return None;
                    }
                    let cand = low.path().join(&rel_so_far);
                    cand.is_dir().then_some(cand)
                });
                ctx.mutations.push(VfsMutation::CreateDir {
                    path: cur.clone(),
                    is_opaque: false,
                    source_dir,
                });
                ctx.virtual_upper.insert(cur.clone(), false);
            }
        }
    }
}

/// Implements the core OverlayFS behavior: searching from top (RW) to
/// bottom (RO) layers, respecting whiteouts (`.wh.prefix`), and handling
/// Copy-On-Write (CoW) for modifications.
///
/// Operates on the resolved overlay layers from `OverlayFilesystem`.
pub(super) fn resolve_layer_stack(
    vfs: &VFS,
    layers: &[ResolvedOverlayLayer],
    mount_point: &Path,
    sub_path: &Path,
    original_path: &Path,
    op: Intent,
    ctx: &mut ResolveContext,
) -> io::Result<ResolutionResult> {
    // Check the topmost layer where the mount point path exists. If it's not a
    // directory (file, FIFO, socket, device), sub-paths fail with ENOTDIR.
    // Lower-layer non-dirs that have been whiteouted and replaced by a
    // directory in the upper layer are fine.
    if !sub_path.as_os_str().is_empty()
        && let Some(top) = layers
            .iter()
            .rfind(|l| !l.is_absent() && l.path().symlink_metadata().is_ok())
        && fs::metadata(top.path()).is_ok_and(|m| !m.is_dir())
    {
        return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
    }

    let sub_components: Vec<_> = sub_path.components().map(|c| c.as_os_str()).collect();
    if sub_components.is_empty() {
        let writable = layers.iter().any(|l| l.is_upper());
        if op.is_write() && !writable && op != Intent::Mkdir {
            return Err(io::Error::new(
                io::ErrorKind::ReadOnlyFilesystem,
                "Read-only mount",
            ));
        }
        let path = if let Some(up) = layers.iter().rfind(|l| l.is_upper()) {
            up.path().to_path_buf()
        } else if let Some(low) = layers.iter().rfind(|l| l.is_lower()) {
            low.path().to_path_buf()
        } else {
            if op == Intent::Mkdir {
                return Err(io::Error::from_raw_os_error(libc::EEXIST));
            }
            if op.is_delete() {
                return Err(io::Error::from_raw_os_error(libc::EBUSY));
            }
            return Ok(ResolutionResult {
                mutations: Vec::new(),
                post_mutations: Vec::new(),
                guest_path: original_path.to_path_buf(),
                backing: HostBacking::Virtual(VirtualEntry::dir(false)),
                suppress_syscall: true,
                is_mount_transformed: true,
                file_type: None,
            });
        };
        ctx.fingerprint.record(&path);
        return Ok(ResolutionResult {
            mutations: Vec::new(),
            post_mutations: Vec::new(),
            guest_path: original_path.to_path_buf(),
            backing: HostBacking::Host(path),
            suppress_syscall: false,
            is_mount_transformed: true,
            file_type: None,
        });
    }

    if layers.is_empty() {
        return Err(if op != Intent::Read && op.is_write() {
            io::Error::new(io::ErrorKind::ReadOnlyFilesystem, "No writable layer")
        } else {
            io::Error::new(io::ErrorKind::NotFound, "path not found in empty mount")
        });
    }

    let uppers: Vec<&ResolvedOverlayLayer> = layers.iter().filter(|l| l.is_upper()).collect();
    let lowers: Vec<&ResolvedOverlayLayer> = layers.iter().filter(|l| l.is_lower()).collect();

    debug!(
        "Mount stack for resolution: {} uppers, {} lowers",
        uppers.len(),
        lowers.len()
    );

    let upper = uppers.last().copied();

    if upper.is_none() && lowers.is_empty() {
        return Err(if op != Intent::Read && op.is_write() {
            io::Error::from_raw_os_error(libc::EROFS)
        } else {
            io::Error::from_raw_os_error(libc::ENOENT)
        });
    }

    // Above-`:up` `:absent` layer barrier: any `:absent` layer positioned above
    // the topmost `:up` acts as a hard-no mask over both lower and upper layers.
    if let Some(top_upper_idx) = layers.iter().rposition(|l| l.is_upper()) {
        for l in layers[top_upper_idx + 1..].iter().rev() {
            if !l.is_absent() {
                if join_overlay_encoded(l.path(), sub_path)
                    .symlink_metadata()
                    .is_ok()
                {
                    break;
                }
                continue;
            }
            if sub_path.starts_with(l.path()) {
                if vfs.is_ancestor_of_mount(original_path) {
                    return match op {
                        Intent::Read => Ok(ResolutionResult {
                            mutations: Vec::new(),
                            post_mutations: Vec::new(),
                            guest_path: original_path.to_path_buf(),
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
                if sub_path == l.path() {
                    return Err(io::Error::from_raw_os_error(
                        if matches!(op, Intent::Create | Intent::Mkdir) {
                            libc::EROFS
                        } else {
                            libc::ENOENT
                        },
                    ));
                }
                return Err(io::Error::from_raw_os_error(
                    if matches!(op, Intent::Create | Intent::Mkdir)
                        && original_path
                            .parent()
                            .is_some_and(|p| vfs.is_ancestor_of_mount(p))
                    {
                        libc::EROFS
                    } else {
                        libc::ENOENT
                    },
                ));
            }
        }
    }

    // All layers *except the top upper*, top → bottom. The top upper's
    // subtree is walked with priority (`current_upper_dir`); everything else
    // — lowers, frozen (snapshotted) layers, and **non-top uppers** — is
    // walked here. A file found in a live non-top upper is writable in place;
    // a file found in a read-only layer copies up to the first upper
    // at-or-above it (the segment rule: each upper captures the contiguous
    // run of read-only layers directly beneath it until the next upper).
    let below: Vec<&ResolvedOverlayLayer> = match upper {
        Some(up) => layers
            .iter()
            .filter(|l| !std::ptr::eq(*l, up))
            .rev()
            .collect(),
        None => layers.iter().rev().collect(),
    };

    let mut current_upper_dir = if let Some(up) = upper {
        up.path().to_path_buf()
    } else {
        PathBuf::new()
    };

    let mut current_top = if let Some(up) = upper {
        up.path().to_path_buf()
    } else {
        lowers
            .last()
            .expect("Mount stack must have at least one layer")
            .path()
            .to_path_buf()
    };
    let mut is_in_lower = false;
    // True when the below-walk found the candidate in a live (non-top) upper:
    // the file is writable in place — no copy-up, no EROFS.
    let mut found_below_upper = false;
    let mut found_lower_path = PathBuf::new();
    let mut lower_blocked = false;
    // The deepest layer the below-walk may descend to: a directory found with
    // an opaque marker in a *frozen* (recycled) layer blocks everything below
    // it — the walk may check that layer and above, not below. Index into the
    // top→bottom `below` list (the opaque layer itself is allowed; deeper
    // layers — higher indices — are not).
    let mut floor: Option<usize> = None;
    let mut final_file_type: Option<fs::FileType> = None;

    let mut current_guest_path = mount_point.to_path_buf();
    let mut found_lower_path_meta: Option<fs::Metadata> = None;

    let mut encoded_prefix = PathBuf::new();
    let mut guest_prefix = PathBuf::new();

    for (i, &comp) in sub_components.iter().enumerate() {
        let is_last = i == sub_components.len() - 1;
        let host_comp = encode_overlay_name(comp);
        current_guest_path.push(comp);
        guest_prefix.push(comp);
        let mut is_resurrection = false;
        found_lower_path_meta = None;

        // Directory-level fingerprint on the upper layer directory (or its
        // nearest existing ancestor): catches external upper file, `.wh.*`
        // whiteout, and `.wh..wh..opq` opaque marker creation in O(1) stats.
        if !current_upper_dir.as_os_str().is_empty() {
            ctx.fingerprint.record_dir_chain(&current_upper_dir);
        }

        if !current_upper_dir.as_os_str().is_empty() && is_in_upper(&current_upper_dir, ctx) {
            if is_whiteout_present(&current_upper_dir, comp) {
                let wh = wh_path(&current_upper_dir, comp);
                debug!(wh_path = %wh.display(), "Found whiteout");

                if is_last && op == Intent::Mkdir {
                    let target_path = current_upper_dir.join(&*host_comp);
                    // Do NOT pre-create the directory before the kernel `mkdir`
                    // syscall (which would fail EEXIST). Instead mark opaque and
                    // remove the whiteout ONLY after kernel `mkdir` succeeds.
                    ctx.post_mutations.push(PostSyscallMutation::MarkOpaque {
                        dir: target_path.clone(),
                    });
                    ctx.post_mutations
                        .push(PostSyscallMutation::RemoveWhiteout { path: wh });
                    is_resurrection = true;
                } else if is_last && op == Intent::Create {
                    // Do NOT pre-create a 0-byte file before the kernel syscall
                    // (so `O_CREAT|O_EXCL`, `symlink`, `link`, `mknod`, `bind`
                    // succeed natively and preserve umask/mode). Remove whiteout
                    // ONLY after the creating syscall succeeds.
                    ctx.post_mutations
                        .push(PostSyscallMutation::RemoveWhiteout { path: wh });
                    is_resurrection = true;
                } else {
                    debug!(
                        wh_path = %wh.display(),
                        "Lower layer blocked by whiteout"
                    );

                    return Err(io::Error::from(io::ErrorKind::NotFound));
                }
            } else {
                // Record negative stamps for the absent whiteout and opaque
                // marker so creation inside the same coarse FS timestamp tick
                // still invalidates the cached resolution.
                ctx.fingerprint
                    .record_absent(&wh_path(&current_upper_dir, comp));
                ctx.fingerprint
                    .record_absent(&current_upper_dir.join(WH_WH_OPQ));
            }
        }

        let next_upper = if current_upper_dir.as_os_str().is_empty() {
            PathBuf::new()
        } else {
            current_upper_dir.join(&*host_comp)
        };

        let mut next_lower = PathBuf::new();
        let mut next_lower_meta: Option<fs::Metadata> = None;
        if !is_resurrection && !lower_blocked {
            // Walk the non-top-upper layers top → bottom, honoring each
            // layer's markers — a frozen (snapshotted) layer carries
            // whiteouts and opaque dirs that must mask everything below it.
            for (k, low) in below.iter().enumerate() {
                if let Some(floor) = floor
                    && k > floor
                {
                    // A higher layer's opaque directory blocks the layers
                    // below it (frozen-upper snapshot semantics).
                    break;
                }
                if low.is_absent() {
                    if low.path() == guest_prefix {
                        if is_last && op == Intent::Mkdir {
                            if upper.is_none() {
                                return Err(io::Error::from_raw_os_error(libc::EROFS));
                            }
                            if next_upper.symlink_metadata().is_err() {
                                ctx.post_mutations.push(PostSyscallMutation::MarkOpaque {
                                    dir: next_upper.clone(),
                                });
                            }
                            break;
                        }
                        if is_last && op == Intent::Create {
                            if upper.is_none() {
                                return Err(io::Error::from_raw_os_error(libc::EROFS));
                            }
                            break;
                        }
                        if next_upper.as_os_str().is_empty() || !is_in_upper(&next_upper, ctx) {
                            if vfs.is_ancestor_of_mount(&current_guest_path) {
                                if is_last {
                                    return handle_virtual_ancestor(
                                        vfs,
                                        &current_guest_path,
                                        &next_upper,
                                        original_path,
                                        op,
                                        upper.is_some(),
                                        ctx,
                                    );
                                }
                                lower_blocked = true;
                                break;
                            }
                            return Err(io::Error::from_raw_os_error(libc::ENOENT));
                        }
                        lower_blocked = true;
                        break;
                    }
                    continue;
                }
                // A whiteout marker at this layer deletes the name here.
                // Reads, traversals, and non-creating writes (`Intent::Write`)
                // are NotFound unless the upper itself shadows the marker with
                // a real entry; creating syscalls (`Create` / `Mkdir`)
                // resurrect it in upper (with `MarkOpaque` for `Mkdir`).
                let parent_dir = low.path().join(&encoded_prefix);
                ctx.fingerprint.record_dir_chain(&parent_dir);
                if is_whiteout_present(&parent_dir, comp) {
                    if is_last && op == Intent::Mkdir {
                        if upper.is_none() {
                            return Err(io::Error::new(
                                io::ErrorKind::ReadOnlyFilesystem,
                                "No writable layer",
                            ));
                        }
                        if next_upper.symlink_metadata().is_err() {
                            ctx.post_mutations.push(PostSyscallMutation::MarkOpaque {
                                dir: next_upper.clone(),
                            });
                        }
                        break;
                    }
                    if is_last && op == Intent::Create {
                        break;
                    }
                    if next_upper.as_os_str().is_empty() || next_upper.symlink_metadata().is_err() {
                        return Err(io::Error::from(io::ErrorKind::NotFound));
                    }
                    // Upper has a real entry masking the frozen whiteout:
                    // nothing at or below this frozen layer may leak through
                    // on deeper component traversal.
                    lower_blocked = true;
                    break;
                }
                let candidate = parent_dir.join(&*host_comp);
                trace!(?candidate, "Checking lower layer");
                if let Ok(meta) = candidate.symlink_metadata() {
                    next_lower = candidate.clone();
                    next_lower_meta = Some(meta.clone());
                    found_lower_path_meta = Some(meta.clone());
                    found_below_upper = low.is_upper();
                    ctx.fingerprint.record_with_meta(&candidate, &meta);
                    trace!(host_path = ?next_lower, "Found in layer below the top upper");
                    if meta.is_dir() && candidate.join(WH_WH_OPQ).exists() {
                        // The found dir is a frozen upper's opaque dir: deeper
                        // resolution must not descend below this layer.
                        floor = Some(k);
                    }
                    break;
                }
            }
        }
        encoded_prefix.push(&*host_comp);

        if is_in_upper(&next_upper, ctx) {
            if let Ok(meta) = next_upper.symlink_metadata() {
                ctx.fingerprint.record_with_meta(&next_upper, &meta);
                if is_last {
                    final_file_type = Some(meta.file_type());
                } else if !meta.is_dir() && !meta.file_type().is_symlink() {
                    return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                }
            }

            debug!(?next_upper, "Found in upper");
            current_top = next_upper.clone();
            current_upper_dir = next_upper;
            is_in_lower = false;
            found_lower_path = next_lower.clone();
            found_lower_path_meta = next_lower_meta.clone();

            // Opaque Directory Check
            if is_opaque_in_upper(&current_top, ctx) {
                debug!("Directory is opaque");
                found_lower_path = PathBuf::new();
                found_lower_path_meta = None;
                lower_blocked = true;
            } else if !next_lower.as_os_str().is_empty() {
                found_lower_path = next_lower;
                found_lower_path_meta = next_lower_meta;
            }
        } else if !next_lower.as_os_str().is_empty() {
            if !next_upper.as_os_str().is_empty() {
                // Negative stamp catches external upper creation within the
                // same coarse FS timestamp tick.
                ctx.fingerprint.record_absent(&next_upper);
            }
            debug!(?next_lower, "Not in upper, using lower");
            if !is_last
                && !next_lower_meta.as_ref().unwrap().is_dir()
                && !next_lower_meta.as_ref().unwrap().file_type().is_symlink()
            {
                return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
            }

            if upper.is_some() {
                current_top = next_upper.clone();
            } else {
                current_top = next_lower.clone();
            }
            current_upper_dir = next_upper;
            found_lower_path = next_lower;
            found_lower_path_meta = next_lower_meta.clone();
            is_in_lower = true;
            if is_last {
                final_file_type = next_lower_meta.as_ref().map(|m| m.file_type());
            }
        } else {
            if !next_upper.as_os_str().is_empty() {
                ctx.fingerprint.record_absent(&next_upper);
            }
            // Not found in any physical layer.
            current_top = current_top.join(&*host_comp);

            // If this path component is a virtual ancestor of another mount point,
            // it logically exists as a virtual directory.
            if vfs.is_ancestor_of_mount(&current_guest_path) {
                if is_last {
                    return handle_virtual_ancestor(
                        vfs,
                        &current_guest_path,
                        &current_top,
                        original_path,
                        op,
                        upper.is_some(),
                        ctx,
                    );
                }
                // Not last component: continue traversal through virtual directory.
                current_upper_dir = PathBuf::new();
                is_in_lower = false;
                continue;
            }

            // Path does not exist physically or virtually.
            // We allow resolving it logically for all intents, returning file_type: None.
            if is_last {
                // Check writability for mutating intents.
                if op != Intent::Read && op.is_write() && upper.is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::ReadOnlyFilesystem,
                        "No writable layer",
                    ));
                }
            }

            current_upper_dir = PathBuf::new();
            is_in_lower = false;
            found_lower_path = PathBuf::new();
            found_lower_path_meta = None;
            final_file_type = None;
            continue;
        }

        if !is_last
            && matches!(op, Intent::Write | Intent::Create | Intent::Mkdir)
            && is_in_lower
            && let Some(meta) = &found_lower_path_meta
            && meta.is_dir()
            && upper.is_some()
            && !is_in_upper(&current_top, ctx)
        {
            // Plan atomic directory creation preserving lower dir metadata.
            ctx.mutations.push(VfsMutation::CreateDir {
                path: current_top.clone(),
                is_opaque: false,
                source_dir: Some(found_lower_path.clone()),
            });
            ctx.virtual_upper.insert(current_top.clone(), false);
        }
    }

    if is_in_lower {
        if found_below_upper {
            // The file lives in a live (non-top) upper: every intent resolves
            // in place — the layer is already writable, so no copy-up is
            // planned and nothing is read-only.
            if op.is_delete()
                && let Some(meta) = &found_lower_path_meta
            {
                if op == Intent::DeleteFile && meta.is_dir() {
                    return Err(io::Error::from_raw_os_error(libc::EISDIR));
                }
                if op == Intent::DeleteDir && !meta.is_dir() {
                    return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                }
            }
            return Ok(ResolutionResult {
                mutations: Vec::new(),
                post_mutations: Vec::new(),
                guest_path: original_path.to_path_buf(),
                backing: HostBacking::Host(found_lower_path),
                suppress_syscall: false,
                is_mount_transformed: true,
                file_type: final_file_type,
            });
        }

        let target_low = layers
            .iter()
            .filter(|l| l.is_lower())
            .rfind(|l| found_lower_path.starts_with(l.path()));
        let active_upper = target_low.and_then(|low| {
            let start_idx = layers.iter().position(|l| l.path() == low.path())?;
            layers[start_idx..].iter().find(|l| l.is_upper())
        });

        if matches!(
            op,
            Intent::Write | Intent::Create | Intent::Mkdir | Intent::CopyUp | Intent::CheckWrite
        ) {
            if active_upper.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::ReadOnlyFilesystem,
                    "No writable layer capturing this lower layer",
                ));
            }

            let up = active_upper.unwrap();
            let rel = original_path.strip_prefix(mount_point).unwrap();
            let target_upper_path = join_overlay_encoded(up.path(), rel);

            if op == Intent::CheckWrite {
                let path = if !found_lower_path.as_os_str().is_empty() {
                    found_lower_path
                } else {
                    target_upper_path
                };
                return Ok(ResolutionResult {
                    mutations: Vec::new(),
                    post_mutations: Vec::new(),
                    guest_path: original_path.to_path_buf(),
                    backing: HostBacking::Host(path),
                    suppress_syscall: false,
                    is_mount_transformed: true,
                    file_type: final_file_type,
                });
            }

            if let Some(upper_parent) = target_upper_path.parent() {
                plan_missing_upper_parents(up.path(), upper_parent, &below, ctx);
            }

            if let Some(meta) = &found_lower_path_meta {
                if meta.is_dir() {
                    if !is_in_upper(&target_upper_path, ctx) {
                        ctx.mutations.push(VfsMutation::CreateDir {
                            path: target_upper_path.clone(),
                            is_opaque: false,
                            source_dir: Some(found_lower_path.clone()),
                        });
                        ctx.virtual_upper.insert(target_upper_path.clone(), false);
                    }
                } else {
                    ctx.mutations.push(VfsMutation::CopyUp {
                        from: found_lower_path,
                        to: target_upper_path.clone(),
                        metadata_mode: meta.mode(),
                        upper_root: Some(up.path().to_path_buf()),
                    });
                    ctx.virtual_upper.insert(target_upper_path.clone(), false);
                }
            }

            Ok(ResolutionResult {
                mutations: Vec::new(),
                post_mutations: Vec::new(),
                guest_path: original_path.to_path_buf(),
                backing: HostBacking::Host(target_upper_path),
                suppress_syscall: op == Intent::CopyUp,
                is_mount_transformed: true,
                file_type: final_file_type
                    .or_else(|| found_lower_path_meta.as_ref().map(|m| m.file_type())),
            })
        } else if op.is_delete() {
            if active_upper.is_none() {
                return Err(io::Error::from_raw_os_error(libc::EROFS));
            }

            if let Some(meta) = &found_lower_path_meta {
                if op == Intent::DeleteFile && meta.is_dir() {
                    return Err(io::Error::from_raw_os_error(libc::EISDIR));
                }
                if op == Intent::DeleteDir && !meta.is_dir() {
                    return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                }
            }

            let up = active_upper.unwrap();
            let rel = original_path.strip_prefix(mount_point).unwrap();
            let target_upper_path = join_overlay_encoded(up.path(), rel);
            let filename = current_guest_path.file_name().unwrap();
            let upper_parent = target_upper_path
                .parent()
                .expect("Upper target must have parent");

            plan_missing_upper_parents(up.path(), upper_parent, &below, ctx);

            ctx.mutations.push(VfsMutation::CreateWhiteout {
                path: wh_path(upper_parent, filename),
                target_name: wh_target_payload(filename),
            });

            Ok(ResolutionResult {
                mutations: Vec::new(),
                post_mutations: Vec::new(),
                guest_path: original_path.to_path_buf(),
                backing: HostBacking::Host(target_upper_path),
                suppress_syscall: true,
                is_mount_transformed: true,
                file_type: final_file_type,
            })
        } else {
            // If this multi-link lower inode was already copied up via a hard
            // link peer, serve the copied-up upper inode on read so hard links
            // share modifications and `st_ino` coherently (`index=on` parity).
            let host_path = if let Some(up) = active_upper
                && let Some(meta) = &found_lower_path_meta
                && meta.nlink() > 1
                && !meta.is_dir()
                && let Some(indexed) = vfs
                    .lower_copyup_index
                    .borrow()
                    .get(&(up.path().to_path_buf(), meta.dev(), meta.ino()))
                    .filter(|p| p.symlink_metadata().is_ok())
                    .cloned()
            {
                indexed
            } else {
                found_lower_path
            };
            Ok(ResolutionResult {
                mutations: Vec::new(),
                post_mutations: Vec::new(),
                guest_path: original_path.to_path_buf(),
                backing: HostBacking::Host(host_path),
                suppress_syscall: false,
                is_mount_transformed: true,
                file_type: final_file_type,
            })
        }
    } else {
        if op == Intent::Read && !current_top.exists() && vfs.is_ancestor_of_mount(original_path) {
            return Ok(ResolutionResult {
                mutations: Vec::new(),
                post_mutations: Vec::new(),
                guest_path: original_path.to_path_buf(),
                backing: HostBacking::Virtual(VirtualEntry::dir(
                    upper.is_some() && vfs.has_writable_mount_below(original_path),
                )),
                suppress_syscall: true,
                is_mount_transformed: true,
                file_type: final_file_type,
            });
        }

        if op.is_write() && upper.is_none() {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        }

        if op.is_delete() {
            if let Ok(meta) = current_top.symlink_metadata() {
                if op == Intent::DeleteFile && meta.is_dir() {
                    return Err(io::Error::from_raw_os_error(libc::EISDIR));
                }
                if op == Intent::DeleteDir && !meta.is_dir() {
                    return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                }
            }

            // Check if this upper entry shadows ANY lower layer (using
            // `symlink_metadata` so lower dangling symlinks are also caught!).
            // Commit the whiteout in `post_mutations` ONLY AFTER the host
            // `unlink`/`rmdir` succeeds so failed deletes never leave an
            // orphaned whiteout hiding the lower entry.
            if !found_lower_path.as_os_str().is_empty()
                && let Some(upper_prefix) = upper
                && let Ok(stripped) = current_top.strip_prefix(upper_prefix.path())
                && lowers
                    .iter()
                    .rev()
                    .any(|lower_mount| lower_mount.path().join(stripped).symlink_metadata().is_ok())
                && let Some(parent) = current_top.parent()
                && let Some(guest_filename) = current_guest_path.file_name()
            {
                ctx.post_mutations
                    .push(PostSyscallMutation::CreateWhiteout {
                        path: wh_path(parent, guest_filename),
                        target_name: wh_target_payload(guest_filename),
                    });
            }
        }

        Ok(ResolutionResult {
            mutations: Vec::new(),
            post_mutations: Vec::new(),
            guest_path: original_path.to_path_buf(),
            backing: HostBacking::Host(current_top),
            suppress_syscall: false,
            is_mount_transformed: true, // Mount transformation
            file_type: final_file_type,
        })
    }
}

// ── Simple (non-overlay) component walk ───────────────────────────────────

/// Resolve a path within a single-host-directory filesystem (Identity or
/// Bind) by walking the guest sub-path component-by-component against the
/// host target directory.
///
/// Unlike [`resolve_layer_stack`], this does NOT implement overlay semantics
/// (whiteouts, opaque dirs, lower/upper layer search, CoW copy-up). It only
/// handles:
/// - ENOTDIR when an intermediate component is a file (not a directory).
/// - Nested-mount ancestor detection: when a deeper mount is pushed on top of this one,
///   intermediate guest prefixes that don't exist on the host but are ancestors of another mount
///   point are returned as virtual directories.
/// - mkdir-on-demand for write intents on virtual ancestors.
/// - Read-only mount enforcement (EROFS for writes on RO mounts).
///
/// `host_target` is the single host directory backing this filesystem (the
/// identity path for `IdentityFilesystem`, the bind target for
/// `BindFilesystem`). `writable` is whether the mount permits writes.
pub(super) fn resolve_simple(
    vfs: &VFS,
    host_target: &Path,
    mount_point: &Path,
    sub_path: &Path,
    original_path: &Path,
    op: Intent,
    writable: bool,
    ctx: &mut ResolveContext,
) -> io::Result<ResolutionResult> {
    let sub_components: Vec<_> = sub_path.components().map(|c| c.as_os_str()).collect();

    // Mount point itself — resolves to the host target. The kernel handles
    // EEXIST for mkdir on existing dirs (busybox `mkdir -p` probes the root),
    // but a WRITE to a read-only mount (e.g. a file bind's mount point IS the
    // file) must be EROFS — the host file is not read-only, so the kernel
    // would otherwise accept it. Mkdir is excluded: the kernel's EEXIST for a
    // mkdir on an existing mount root is the correct answer.
    if sub_components.is_empty() {
        if op.is_write() && !writable && op != Intent::Mkdir {
            return Err(io::Error::new(
                io::ErrorKind::ReadOnlyFilesystem,
                "Read-only mount",
            ));
        }
        ctx.fingerprint.record(host_target);
        return Ok(ResolutionResult {
            mutations: Vec::new(),
            post_mutations: Vec::new(),
            guest_path: original_path.to_path_buf(),
            backing: HostBacking::Host(host_target.to_path_buf()),
            suppress_syscall: false,
            is_mount_transformed: true,
            file_type: None,
        });
    }

    // If the host target is not a directory (regular file, FIFO, socket,
    // device, etc.) and we're resolving a sub-path, fail with ENOTDIR.
    if fs::metadata(host_target).is_ok_and(|m| !m.is_dir()) {
        return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
    }

    let mut current_host = host_target.to_path_buf();
    let mut current_guest = mount_point.to_path_buf();

    for (i, &comp) in sub_components.iter().enumerate() {
        let is_last = i == sub_components.len() - 1;
        current_host.push(comp);
        current_guest.push(comp);

        match current_host.symlink_metadata() {
            Ok(meta) => {
                ctx.fingerprint.record(&current_host);
                if is_last {
                    if op.is_write() && !writable {
                        return Err(io::Error::new(
                            io::ErrorKind::ReadOnlyFilesystem,
                            "Read-only mount",
                        ));
                    }
                    return Ok(ResolutionResult {
                        mutations: Vec::new(),
                        post_mutations: Vec::new(),
                        guest_path: original_path.to_path_buf(),
                        backing: HostBacking::Host(current_host),
                        suppress_syscall: false,
                        is_mount_transformed: true,
                        file_type: Some(meta.file_type()),
                    });
                }
                // Intermediate component: must be a dir or symlink to continue.
                if !meta.is_dir() && !meta.file_type().is_symlink() {
                    return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                }
            }
            Err(_) => {
                // Not found on host — check if it's a virtual ancestor of
                // another mount point pushed on top of this one.
                if vfs.is_ancestor_of_mount(&current_guest) {
                    if is_last {
                        return handle_virtual_ancestor(
                            vfs,
                            &current_guest,
                            &current_host,
                            original_path,
                            op,
                            writable,
                            ctx,
                        );
                    }
                    // Not last: continue traversing through the virtual dir.
                    continue;
                }

                // Genuinely non-existent path. Allow logical resolution
                // (return the host path even if it doesn't exist) so the
                // kernel can return ENOENT, or the handler can create it.
                if is_last {
                    if op != Intent::Read && op.is_write() && !writable {
                        return Err(io::Error::new(
                            io::ErrorKind::ReadOnlyFilesystem,
                            "Read-only mount",
                        ));
                    }
                    ctx.fingerprint.record_dir_chain(&current_host);
                    return Ok(ResolutionResult {
                        mutations: Vec::new(),
                        post_mutations: Vec::new(),
                        guest_path: original_path.to_path_buf(),
                        backing: HostBacking::Host(current_host),
                        suppress_syscall: false,
                        is_mount_transformed: true,
                        file_type: None,
                    });
                }

                // Not last and not an ancestor — keep walking so nested
                // mount detection can fire on deeper components.
                continue;
            }
        }
    }

    // Reached only if the loop completes without an early return (shouldn't
    // happen for non-empty sub_components, but guard anyway).
    Ok(ResolutionResult {
        mutations: Vec::new(),
        post_mutations: Vec::new(),
        guest_path: original_path.to_path_buf(),
        backing: HostBacking::Host(current_host),
        suppress_syscall: false,
        is_mount_transformed: true,
        file_type: None,
    })
}

/// Handle resolution of a guest path that is a virtual ancestor of a deeper
/// mount point (i.e. the path doesn't exist on the host but a child mount is
/// pushed below it). Shared between [`resolve_simple`] and
/// [`resolve_layer_stack`].
///
/// - Read intent: return a suppressed virtual-directory result.
/// - Delete intent: EBUSY (cannot remove a mount ancestor).
/// - Mkdir intent: plan directory creation in the nearest writable parent mount (mkdir-on-demand).
/// - Other writes: EBUSY.
pub(super) fn handle_virtual_ancestor(
    vfs: &VFS,
    current_guest: &Path,
    current_host: &Path,
    original_path: &Path,
    op: Intent,
    writable: bool,
    ctx: &mut ResolveContext,
) -> io::Result<ResolutionResult> {
    match op {
        Intent::Read => {
            if current_host.is_dir() {
                Ok(ResolutionResult {
                    mutations: Vec::new(),
                    post_mutations: Vec::new(),
                    guest_path: original_path.to_path_buf(),
                    backing: HostBacking::Host(current_host.to_path_buf()),
                    suppress_syscall: false,
                    is_mount_transformed: true,
                    file_type: None,
                })
            } else {
                Ok(ResolutionResult {
                    mutations: Vec::new(),
                    post_mutations: Vec::new(),
                    guest_path: original_path.to_path_buf(),
                    backing: HostBacking::Virtual(VirtualEntry::dir(
                        writable && vfs.has_writable_mount_below(current_guest),
                    )),
                    suppress_syscall: true,
                    is_mount_transformed: true,
                    file_type: None,
                })
            }
        }

        // Gate mkdir-on-demand on the capturing parent mount's own writability
        // (not `has_writable_mount_below`), so a writable parent with a RO
        // child mount works and a RO parent never writes into a shadowed mount.
        Intent::Mkdir if writable => {
            let host_path = current_host.to_path_buf();
            if !is_in_upper(&host_path, ctx) {
                ctx.mutations.push(VfsMutation::CreateDir {
                    path: host_path.clone(),
                    is_opaque: false,
                    source_dir: None,
                });
                ctx.virtual_upper.insert(host_path.clone(), false);
            }

            Ok(ResolutionResult {
                mutations: Vec::new(),
                post_mutations: Vec::new(),
                guest_path: original_path.to_path_buf(),
                backing: HostBacking::Host(host_path),
                suppress_syscall: false,
                is_mount_transformed: true,
                file_type: None,
            })
        }

        Intent::Mkdir => Err(io::Error::new(
            io::ErrorKind::ReadOnlyFilesystem,
            "Read-only mount",
        )),

        // Write, Delete, CopyUp, or CheckWrite on a virtual ancestor.
        _ => Err(io::Error::from_raw_os_error(libc::EBUSY)),
    }
}

// ── EmptyFilesystem ────────────────────────────────────────────────────────

/// A purely virtual filesystem presenting an empty, read-only directory at a
/// guest path with no host backing directory on disk.
#[derive(Clone, Debug)]
pub(super) struct EmptyFilesystem {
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
        _mount_point: &Path,
        sub_path: &Path,
        original_path: &Path,
        op: Intent,
        _ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        let is_root = sub_path.components().next().is_none();
        if is_root {
            return match op {
                Intent::Read => Ok(ResolutionResult {
                    mutations: Vec::new(),
                    post_mutations: Vec::new(),
                    guest_path: original_path.to_path_buf(),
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
                    guest_path: original_path.to_path_buf(),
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

// ── AbsentFilesystem ───────────────────────────────────────────────────────

/// A purely virtual read-only non-existence mask (`-m /path:absent`).
///
/// Always reports `is_present() == false`. When no active, present mount sits
/// strictly beneath `mount_point`, lookups return `ENOENT` (and exact-root
/// `Create`/`Mkdir` returns `EROFS`). Stacking a present mount beneath it —
/// including beneath `/:absent` — activates only the ancestor chain as
/// read-only virtual directories while keeping everything else detached.
#[derive(Clone, Debug)]
pub(super) struct AbsentFilesystem {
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
        _mount_point: &Path,
        sub_path: &Path,
        original_path: &Path,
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
                    guest_path: original_path.to_path_buf(),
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
