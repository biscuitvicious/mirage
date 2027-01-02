//! Filesystem trait, `Mount::into_filesystem` dispatch, and shared helpers.
//!
//! Each `Filesystem` wraps the `Mount` that produced it as `origin` — the
//! immutable, pre-resolve CLI spec. The impl's own resolved-state fields
//! (canonicalized paths, opened anchors, resolved access mode) are populated
//! during [`prepare`](Filesystem::prepare).  `origin()` returns the original
//! pre-resolve `Mount` for display and round-tripping.

mod absent;
mod bind;
mod cgroup2;
mod empty;
mod identity;
mod overlay;
mod proc;
mod scratch;
mod shadow;

pub(super) use absent::AbsentFilesystem;
pub(super) use bind::BindFilesystem;
pub(super) use cgroup2::Cgroup2Filesystem;
pub(crate) use cgroup2::{
    canonical_cgroup_rel_path, collect_cgroup_control_files_for_rmdir, remove_cgroup_control_files,
    seed_cgroup_dir,
};
pub(super) use empty::EmptyFilesystem;
pub(super) use identity::IdentityFilesystem;
pub(super) use overlay::OverlayFilesystem;
pub(super) use proc::ProcFilesystem;
pub(super) use scratch::ScratchFilesystem;
pub(super) use shadow::ShadowFilesystem;

use std::{
    any::Any,
    collections::{HashMap, HashSet},
    ffi::OsString,
    fmt, fs, io,
    path::{Path, PathBuf},
};

use super::{
    AccessMode, DirEntry, HostBacking, Intent, ResolutionResult, VFS, VfsMutation, VirtualEntry,
    VirtualStat,
    mount::Mount,
    resolve::{ResolveContext, is_in_upper},
};

// ── Linux statfs.f_type magic constants ────────────────────────────────────

pub const PROC_SUPER_MAGIC: i64 = 0x9fa0;
pub const TMPFS_MAGIC: i64 = 0x0102_1994;
pub const RAMFS_MAGIC: i64 = 0x8584_58f6;
pub const SYSFS_MAGIC: i64 = 0x6265_6572;
pub const DEVPTS_SUPER_MAGIC: i64 = 0x1cd1;
pub const OVERLAYFS_SUPER_MAGIC: i64 = 0x794c_7630;
pub const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;

/// Maps a Linux filesystem type name (as stored in `fstype_override`) to its
/// canonical `statfs.f_type` magic number.
pub fn fstype_magic(fstype: &str) -> Option<i64> {
    match fstype {
        "proc" => Some(PROC_SUPER_MAGIC),
        "tmpfs" | "devtmpfs" => Some(TMPFS_MAGIC),
        "ramfs" => Some(RAMFS_MAGIC),
        "sysfs" => Some(SYSFS_MAGIC),
        "devpts" => Some(DEVPTS_SUPER_MAGIC),
        "overlay" => Some(OVERLAYFS_SUPER_MAGIC),
        "cgroup2" => Some(CGROUP2_SUPER_MAGIC),
        _ => None,
    }
}

// ── Trait ──────────────────────────────────────────────────────────────────

/// Per-open dynamic context supplied to [`Filesystem::virtual_open_content`].
#[derive(Clone, Debug, Default)]
pub struct VirtualOpenContext {
    pub hostname: Option<OsString>,
    pub domainname: Option<OsString>,
    pub rlimits: Option<crate::tracer::process_env::VirtualResourceLimits>,
}

/// A mountable filesystem backend in the VFS.
///
/// Each implementation owns its `Mount` origin (or equivalent state) and
/// exposes a uniform interface for path resolution and lifecycle management.
pub trait Filesystem: fmt::Debug + Send + Sync {
    /// Returns a heap-allocated clone of this filesystem.
    fn clone_box(&self) -> Box<dyn Filesystem>;

    /// Returns a heap-allocated clone of this filesystem re-anchored at
    /// `new_mount_point` (preserving resolved host paths, anchors, mode, and
    /// backend state for `MS_BIND` / `MS_MOVE`).
    fn clone_at(&self, new_mount_point: PathBuf) -> Box<dyn Filesystem>;

    /// Optional `/proc/mounts` and `/proc/*/mountinfo` filesystem type override
    /// (used for dynamically mounted `ramfs`, `sysfs`, and `devtmpfs` at custom
    /// mount points).
    fn fstype_override(&self) -> Option<&'static str> {
        None
    }

    /// Synthesized Linux `statfs.f_type` magic value for this mount, or `None`
    /// to preserve the underlying host filesystem's `f_type`.
    fn statfs_f_type(&self) -> Option<i64> {
        if let Some(ft) = self.fstype_override() {
            return fstype_magic(ft);
        }
        match self.origin()? {
            Mount::Proc { .. } => Some(PROC_SUPER_MAGIC),
            Mount::Cgroup2 { .. } => Some(CGROUP2_SUPER_MAGIC),
            Mount::Scratch { .. } | Mount::Empty { .. } => Some(TMPFS_MAGIC),
            Mount::Overlay { .. } => Some(OVERLAYFS_SUPER_MAGIC),
            Mount::Identity { mount_point, .. } => {
                match mount_point.as_os_str().as_encoded_bytes() {
                    b"/proc" => Some(PROC_SUPER_MAGIC),
                    b"/sys" => Some(SYSFS_MAGIC),
                    b"/dev" => Some(TMPFS_MAGIC),
                    b"/dev/pts" => Some(DEVPTS_SUPER_MAGIC),
                    _ => None,
                }
            }
            Mount::Bind { .. } | Mount::Shadow { .. } | Mount::Absent { .. } => None,
        }
    }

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
    /// into `OverlayFilesystem::layers`.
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

    /// Resolve a guest path within this filesystem to a backing entry.
    ///
    /// - `vfs`: access to cross-mount queries (`is_ancestor_of_mount`,
    ///   `has_writable_mount_below`, the mount stack) when resolution
    ///   encounters a nested mount pushed on top of this one.
    /// - `guest_path`: full normalized guest path (e.g. `/mnt/file.txt`).
    /// - `sub_path`: `guest_path` relative to `self.mount_point()`.
    /// - `op`: requested resolution intent (`Read`, `Write`, `Create`, etc.).
    /// - `ctx`: accumulates planned mutations and virtual-upper state across
    ///   the iterative component loop in `VFS::resolve_impl`.
    fn resolve(
        &self,
        vfs: &VFS,
        guest_path: &Path,
        sub_path: &Path,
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

    /// Returns the host layer directory paths backing `sub_path` when multiple
    /// layers or absent-layer masks require merged `st_nlink` computation via
    /// `readdir`. Returns `None` when a single host layer's `st_nlink` is
    /// already exact (no merge or absent-layer masking needed).
    fn merged_dir_nlink_sources(&self, _sub_path: &Path) -> Option<Vec<PathBuf>> {
        None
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
            Mount::Identity { mode, host, .. } => Box::new(IdentityFilesystem::new(host, mode)),
            Mount::Bind {
                mount_point,
                host,
                mode,
            } => Box::new(BindFilesystem::new(mount_point, host, mode)),
            Mount::Shadow {
                mount_point,
                host,
                mode,
            } => Box::new(ShadowFilesystem::new(mount_point, host, mode)),
            Mount::Scratch { mount_point } => Box::new(ScratchFilesystem::new(mount_point)),
            Mount::Overlay {
                mount_point,
                layers,
            } => Box::new(OverlayFilesystem::new(mount_point, layers)),
            Mount::Empty { mount_point } => Box::new(EmptyFilesystem::new(mount_point)),
            Mount::Absent { mount_point } => Box::new(AbsentFilesystem::new(mount_point)),
            Mount::Proc { mount_point } => Box::new(ProcFilesystem::new(mount_point)),
            Mount::Cgroup2 { mount_point } => Box::new(Cgroup2Filesystem::new(mount_point)),
        }
    }
}

impl From<Mount> for Box<dyn Filesystem> {
    fn from(mount: Mount) -> Self {
        mount.into_filesystem()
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
    guest_path: &Path,
    op: Intent,
    writable: bool,
    ctx: &mut ResolveContext,
) -> io::Result<ResolutionResult> {
    let sub_path = guest_path
        .strip_prefix(mount_point)
        .unwrap_or(Path::new(""));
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
            guest_path: guest_path.to_path_buf(),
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
                        guest_path: guest_path.to_path_buf(),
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
                        guest_path: guest_path.to_path_buf(),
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
        guest_path: guest_path.to_path_buf(),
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
    guest_path: &Path,
    host_path: &Path,
    op: Intent,
    writable: bool,
    ctx: &mut ResolveContext,
) -> io::Result<ResolutionResult> {
    match op {
        Intent::Read => {
            if host_path.is_dir() {
                Ok(ResolutionResult {
                    mutations: Vec::new(),
                    post_mutations: Vec::new(),
                    guest_path: guest_path.to_path_buf(),
                    backing: HostBacking::Host(host_path.to_path_buf()),
                    suppress_syscall: false,
                    is_mount_transformed: true,
                    file_type: None,
                })
            } else {
                Ok(ResolutionResult {
                    mutations: Vec::new(),
                    post_mutations: Vec::new(),
                    guest_path: guest_path.to_path_buf(),
                    backing: HostBacking::Virtual(VirtualEntry::dir(
                        writable && vfs.has_writable_mount_below(guest_path),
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
            let host_path = host_path.to_path_buf();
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
                guest_path: guest_path.to_path_buf(),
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
