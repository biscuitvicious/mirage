use std::{
    collections::{HashMap, VecDeque},
    ffi::{OsStr, OsString},
    fs, io,
    os::unix::ffi::OsStrExt,
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

/// Linux `openat2(2)` `open_how.resolve` flags (`include/uapi/linux/openat2.h`).
pub const RESOLVE_NO_XDEV: u64 = 0x01;
pub const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
pub const RESOLVE_NO_SYMLINKS: u64 = 0x04;
pub const RESOLVE_BENEATH: u64 = 0x08;
pub const RESOLVE_IN_ROOT: u64 = 0x10;
pub const RESOLVE_CACHED: u64 = 0x20;
pub const RESOLVE_KNOWN_MASK: u64 = 0x3f;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcMagicKind {
    Fd,
    Cwd,
    Root,
    Exe,
}

fn proc_magic_link_kind(guest_path: &Path) -> Option<ProcMagicKind> {
    let bytes = guest_path.as_os_str().as_bytes();
    let after_proc = bytes.strip_prefix(b"/proc/")?;
    let mut parts = after_proc.split(|&b| b == b'/').filter(|p| !p.is_empty());
    let who = parts.next()?;
    let valid_who = who == b"self"
        || who == b"thread-self"
        || (!who.is_empty() && who.iter().all(|b| b.is_ascii_digit()));
    if !valid_who {
        return None;
    }
    let next = parts.next()?;
    let target = if next == b"task" {
        let tid = parts.next()?;
        if tid.is_empty() || !tid.iter().all(|b| b.is_ascii_digit()) {
            return None;
        }
        parts.next()?
    } else {
        next
    };
    match target {
        b"cwd" if parts.next().is_none() => Some(ProcMagicKind::Cwd),
        b"root" if parts.next().is_none() => Some(ProcMagicKind::Root),
        b"exe" if parts.next().is_none() => Some(ProcMagicKind::Exe),
        b"fd" => match (parts.next(), parts.next()) {
            (Some(fd), None) if !fd.is_empty() && fd.iter().all(|b| b.is_ascii_digit()) => {
                Some(ProcMagicKind::Fd)
            }
            _ => None,
        },
        _ => None,
    }
}

/// Returns true if `guest_path` names a Linux procfs magic link
/// (`/proc/<self|thread-self|<pid>>/{fd/<n>,cwd,root,exe}` or
/// `/proc/<pid>/task/<tid>/{fd/<n>,cwd,root,exe}`).
pub(crate) fn is_proc_magic_link(guest_path: &Path) -> bool {
    proc_magic_link_kind(guest_path).is_some()
}

/// Returns true if `path` names a Linux procfs file-descriptor magic link
/// (`/proc/<self|thread-self|<pid>>/fd/<n>` or
/// `/proc/<pid>/task/<tid>/fd/<n>`).
pub(crate) fn is_proc_fd_magic_link(path: &Path) -> bool {
    proc_magic_link_kind(path) == Some(ProcMagicKind::Fd)
}

use tracing::{Level, instrument, trace, warn};

use super::{
    HostBacking, Intent, Links, ResolutionResult, VFS, VfsCaller, VfsView, VirtualEntry,
    VirtualKind, WH_WH_OPQ,
    cache::{CacheKey, ResolutionFingerprint},
};

/// Returns `true` if `path` has a trailing `/` (other than bare `"/"`).
pub(crate) fn has_trailing_slash(path: &Path) -> bool {
    let bytes = path.as_os_str().as_bytes();
    bytes.len() > 1 && bytes.ends_with(b"/")
}

/// Returns `true` if `path` syntactically requires the final resolved target
/// to be a directory (either a trailing `/` or a trailing `/.` component).
pub(crate) fn path_requires_dir(path: &Path) -> bool {
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() > 1 && bytes.ends_with(b"/") {
        return true;
    }
    bytes.ends_with(b"/.")
}

/// Returns `true` if `path` contains any `.` or `..` component.
fn has_dot_components(path: &Path) -> bool {
    let bytes = path.as_os_str().as_bytes();
    if bytes == b"." || bytes == b".." || bytes.ends_with(b"/.") || bytes.ends_with(b"/..") {
        return true;
    }
    path.components()
        .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
}

/// Bundles mutable state threaded through the resolution loop.
/// Keeps function signatures manageable while allowing the resolver to
/// track symlink depth and the fingerprint for caching.
///
/// Shared with `Filesystem::resolve` implementations (notably
/// `OverlayFilesystem`) that need to accumulate mutations and track
/// virtual-upper state across the component loop. The type itself
/// is `pub` (matching `Filesystem::resolve`'s trait-level visibility), but
/// its fields stay `pub(super)` — only VFS-internal code constructs or reads
/// them directly.
#[derive(Clone)]
pub struct ResolveContext {
    /// Caller identity (`pid`, `tgid`, `uts_ns_id`) used by caller-sensitive mounts such as `ProcFilesystem`.
    pub(super) caller: VfsCaller,
    /// Whether the final component symlink should be followed (`Follow`) or left intact (`Stop`).
    pub(super) links: Links,
    /// Number of symlinks expanded so far during this resolution (capped to detect loops).
    pub(super) symlink_count: usize,
    /// Filesystem state fingerprint collected along the traversal to validate cache hits.
    pub(super) fingerprint: ResolutionFingerprint,
    /// Tracks directories that we have planned to create in the upper layer
    /// but haven't physically created yet. Key is the host path.
    /// Boolean value indicates if it's an opaque directory.
    pub(super) virtual_upper: HashMap<PathBuf, bool>,
    /// Accumulated plan of mutations required to prepare the filesystem.
    pub(super) mutations: Vec<super::VfsMutation>,
    /// Overlay metadata mutations to commit only after the host syscall succeeds.
    pub(super) post_mutations: Vec<super::PostSyscallMutation>,
    /// When `true`, skip inserting the resolved result into `ResolutionCache`
    /// (used by dynamic virtual filesystems such as `ProcFilesystem`).
    pub(super) no_cache: bool,
    /// Effective virtual root directory (`"/"` outside `chroot(2)`).
    pub(super) root: PathBuf,
}

impl ResolveContext {
    pub(super) fn new(caller: VfsCaller) -> Self {
        Self {
            caller,
            links: Links::Follow,
            symlink_count: 0,
            fingerprint: ResolutionFingerprint::default(),
            virtual_upper: HashMap::new(),
            mutations: Vec::new(),
            post_mutations: Vec::new(),
            no_cache: false,
            root: PathBuf::from("/"),
        }
    }
}

impl Default for ResolveContext {
    fn default() -> Self {
        Self::new(VfsCaller::current())
    }
}

static STAGING_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(super) fn next_staging_id() -> u64 {
    STAGING_COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// Checks if a path exists in the upper layer, either physically or planned.
///
/// Free function (not a `VFS` method) — depends only on `ctx` and the host
/// filesystem, so it's shared between `VFS::resolve_prefix` and
/// `Filesystem::resolve` implementations (notably `OverlayFilesystem`).
pub(super) fn is_in_upper(host_path: &Path, ctx: &ResolveContext) -> bool {
    ctx.virtual_upper.contains_key(host_path) || host_path.symlink_metadata().is_ok()
}

/// Checks if a path is an opaque directory in the upper layer, either
/// physically or planned.
pub(super) fn is_opaque_in_upper(host_path: &Path, ctx: &ResolveContext) -> bool {
    if let Some(&opaque) = ctx.virtual_upper.get(host_path) {
        opaque
    } else if let Ok(meta) = host_path.symlink_metadata() {
        meta.is_dir() && host_path.join(WH_WH_OPQ).exists()
    } else {
        false
    }
}

impl VFS {
    /// Generates a fixed-length (26-byte) in-directory staging name so
    /// `atomic_create_in_upper` never fails with `ENAMETOOLONG` for up to
    /// 255-byte `NAME_MAX` target filenames and always stays on the same
    /// filesystem as `upper_dir` (zero `EXDEV`).
    fn generate_short_staging_name() -> OsString {
        OsString::from(format!(".mirage_s.{:016x}", next_staging_id()))
    }

    pub(super) fn atomic_install(staging_path: &Path, target_path: &Path) -> io::Result<()> {
        if let Err(e) = fs::rename(staging_path, target_path) {
            if e.raw_os_error() == Some(libc::EXDEV) {
                // EXDEV: Fallback to copy-and-delete for files
                if staging_path.is_dir() {
                    return Err(e);
                }
                let copy_result = fs::copy(staging_path, target_path);
                if let Err(e) = fs::remove_file(staging_path) {
                    warn!("Cleanup failed: {}", e);
                }
                copy_result?;
            } else {
                // Check if target exists now (race condition)
                if !target_path.exists() {
                    return Err(e);
                }
                // Cleanup
                if staging_path.is_dir() {
                    if let Err(e) = fs::remove_dir_all(staging_path) {
                        warn!("Cleanup failed: {}", e);
                    }
                } else if let Err(e) = fs::remove_file(staging_path) {
                    warn!("Cleanup failed: {}", e);
                }
            }
        }
        Ok(())
    }

    pub(super) fn atomic_create_in_upper<F>(
        upper_dir: &Path,
        name: &OsStr,
        create_fn: F,
    ) -> io::Result<PathBuf>
    where
        F: FnOnce(&Path) -> io::Result<()>,
    {
        let target_path = upper_dir.join(name);
        let staging_name = Self::generate_short_staging_name();
        let staging_path = upper_dir.join(staging_name);

        create_fn(&staging_path)?;
        if let Err(e) = Self::atomic_install(&staging_path, &target_path) {
            if staging_path.is_dir() {
                if let Err(e) = fs::remove_dir_all(&staging_path) {
                    warn!("Cleanup failed: {}", e);
                }
            } else if let Err(e) = fs::remove_file(&staging_path) {
                warn!("Cleanup failed: {}", e);
            }
            return Err(e);
        }
        Ok(target_path)
    }

    /// Resolves the path component-by-component to strictly enforce jail
    /// boundaries. This prevents "wormhole" attacks where a symlink in the
    /// middle of a path points outside the jail. Resolves a guest path to a
    /// host path, handling layering, copy-up, and whiteouts.
    ///
    /// This function is side-effect free; it does not perform filesystem
    /// mutations (like CoW or whiteout creation). Instead, it returns any
    /// required mutations in the `ResolutionResult.mutations` vector, which
    /// must be committed via `VFS::commit` before the host operation is
    /// performed.
    #[instrument(level = Level::DEBUG, skip(self))]
    pub fn resolve(
        &self,
        guest_path: &Path,
        op: Intent,
        symlinks: Links,
        cwd: &Path,
    ) -> io::Result<ResolutionResult> {
        self.view(VfsCaller::current())
            .resolve(guest_path, op, symlinks, cwd)
    }

    /// Resolves `raw_path` relative to `base_dir` while enforcing Linux
    /// `openat2(2)` `open_how.resolve` flags (`RESOLVE_NO_XDEV`,
    /// `RESOLVE_NO_MAGICLINKS`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_BENEATH`,
    /// `RESOLVE_IN_ROOT`).
    pub fn resolve_with_flags(
        &self,
        raw_path: &Path,
        base_dir: &Path,
        op: Intent,
        symlinks: Links,
        resolve_flags: u64,
    ) -> io::Result<ResolutionResult> {
        self.view(VfsCaller::current()).resolve_with_flags(
            raw_path,
            base_dir,
            op,
            symlinks,
            resolve_flags,
        )
    }

    /// Returns an opaque identity for the mount owning `guest_path` (or `None`
    /// if unmounted/virtual), used to enforce `openat2(RESOLVE_NO_XDEV)`.
    fn mount_identity(&self, guest_path: &Path) -> Option<usize> {
        self.find_mount(guest_path)
            .map(|m| (m as *const dyn super::Filesystem).cast::<()>() as usize)
    }
}

impl VfsView<&VFS> {
    #[instrument(level = Level::DEBUG, skip(self))]
    pub(super) fn resolve_inner(
        &self,
        guest_path: &Path,
        op: Intent,
        symlinks: Links,
        cwd: &Path,
    ) -> io::Result<ResolutionResult> {
        let start = std::time::Instant::now();

        if guest_path.as_os_str().is_empty() {
            return self
                .vfs
                .stats
                .lock()
                .vfs
                .resolve
                .record(Err(io::Error::from_raw_os_error(libc::ENOENT)), start);
        }

        // Enforce Linux `PATH_MAX` on the raw pathname before joining with
        // `cwd`, matching `getname_flags` (so a valid relative path inside a
        // deep `cwd` is not falsely rejected).
        if guest_path.as_os_str().as_bytes().len() + 1 > 4096 {
            return self
                .vfs
                .stats
                .lock()
                .vfs
                .resolve
                .record(Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG)), start);
        }

        let requires_dir = path_requires_dir(guest_path);
        let base = super::normalize_path(cwd);
        let raw_abs = if guest_path.is_absolute() {
            guest_path.to_path_buf()
        } else {
            base.join(guest_path)
        };
        let cache_path = if has_dot_components(&raw_abs) {
            raw_abs
        } else {
            super::normalize_path(&raw_abs)
        };

        let key = CacheKey {
            guest_path: cache_path,
            requires_dir,
            op,
            symlinks,
        };

        // Snapshot the epoch before the first lookup: the result is only
        // valid while the mount state is unchanged. `insert` re-checks it —
        // a result computed across a mode flip / mount mutation is dropped.
        let epoch = self.vfs.resolution_cache.epoch();
        let chroot_active = self.root.is_some();
        let result =
            if !chroot_active && let Some(result) = self.vfs.resolution_cache.lookup(&key, epoch) {
                trace!(path = %guest_path.display(), "Cache HIT");
                self.vfs.stats.lock().vfs.record_cache_hit();
                Ok(result)
            } else {
                let mut ctx = ResolveContext::new(self.caller);
                ctx.links = symlinks;
                if let Some(root) = &self.root {
                    ctx.root = root.clone();
                    ctx.no_cache = true;
                }
                let result = self
                    .vfs
                    .resolve_impl(guest_path, &base, op, symlinks, &mut ctx);

                if let Ok(mut res) = result {
                    self.vfs.stats.lock().vfs.record_cache_miss();
                    // Move accumulated mutations from context to the final result
                    res.mutations = ctx.mutations.clone();
                    res.post_mutations = ctx.post_mutations.clone();

                    if !ctx.no_cache {
                        self.vfs
                            .resolution_cache
                            .insert(key, res.clone(), ctx.fingerprint, epoch);
                    }
                    trace!(path = %guest_path.display(), "Cache MISS");
                    Ok(res)
                } else {
                    result
                }
            };

        self.vfs.stats.lock().vfs.resolve.record(result, start)
    }

    #[instrument(level = Level::DEBUG, skip(self))]
    pub(super) fn resolve_with_flags_inner(
        &self,
        raw_path: &Path,
        base_dir: &Path,
        op: Intent,
        symlinks: Links,
        resolve_flags: u64,
    ) -> io::Result<ResolutionResult> {
        let mut ctx = ResolveContext::new(self.caller);
        ctx.links = symlinks;
        ctx.root = self.root.clone().unwrap_or_else(|| PathBuf::from("/"));
        self.vfs
            .resolve_with_flags_impl(raw_path, base_dir, op, symlinks, resolve_flags, &mut ctx)
    }
}

impl VFS {
    fn resolve_with_flags_impl(
        &self,
        raw_path: &Path,
        base_dir: &Path,
        op: Intent,
        symlinks: Links,
        resolve_flags: u64,
        ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        let beneath = (resolve_flags & RESOLVE_BENEATH) != 0;
        let in_root = (resolve_flags & RESOLVE_IN_ROOT) != 0;
        let no_symlinks = (resolve_flags & RESOLVE_NO_SYMLINKS) != 0;
        let no_magiclinks = (resolve_flags & RESOLVE_NO_MAGICLINKS) != 0;
        let no_xdev = (resolve_flags & RESOLVE_NO_XDEV) != 0;

        if (resolve_flags & !RESOLVE_KNOWN_MASK) != 0 || (beneath && in_root) {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }

        if raw_path.as_os_str().is_empty() {
            return Err(io::Error::from_raw_os_error(libc::ENOENT));
        }

        if raw_path.as_os_str().as_bytes().len() + 1 > 4096 {
            return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }

        if beneath && raw_path.is_absolute() {
            return Err(io::Error::from_raw_os_error(libc::EXDEV));
        }

        let root_base = super::normalize_path(base_dir);
        let start_mount = self.mount_identity(&root_base);
        const MAX_SYMLINKS: usize = 40;
        let mut requires_dir = path_requires_dir(raw_path);

        let mut cur = if in_root {
            root_base.clone()
        } else if raw_path.is_absolute() {
            ctx.root.clone()
        } else {
            root_base.clone()
        };

        if no_xdev && self.mount_identity(&cur) != start_mount {
            return Err(io::Error::from_raw_os_error(libc::EXDEV));
        }

        let mut queue: VecDeque<OsString> = VecDeque::new();
        for comp in raw_path.components() {
            match comp {
                Component::RootDir | Component::Prefix(_) => {}
                Component::CurDir => queue.push_back(OsString::from(".")),
                Component::ParentDir => queue.push_back(OsString::from("..")),
                Component::Normal(s) => queue.push_back(s.to_os_string()),
            }
        }

        let mut last_res: Option<ResolutionResult> = None;

        while let Some(comp) = queue.pop_front() {
            let is_last = queue.is_empty();

            if comp == "." {
                if is_last {
                    let mut res = self.resolve_prefix(&cur, op, ctx)?;
                    res.mutations = std::mem::take(&mut ctx.mutations);
                    res.post_mutations = std::mem::take(&mut ctx.post_mutations);
                    return Ok(res);
                }
                continue;
            }

            if comp == ".." {
                if in_root {
                    if cur != root_base {
                        cur.pop();
                    }
                } else {
                    if cur != ctx.root && cur != Path::new("/") {
                        cur.pop();
                    }
                    if beneath && !cur.starts_with(&root_base) {
                        return Err(io::Error::from_raw_os_error(libc::EXDEV));
                    }
                }
                if no_xdev && self.mount_identity(&cur) != start_mount {
                    return Err(io::Error::from_raw_os_error(libc::EXDEV));
                }
                if is_last {
                    let mut res = self.resolve_prefix(&cur, op, ctx)?;
                    res.mutations = std::mem::take(&mut ctx.mutations);
                    res.post_mutations = std::mem::take(&mut ctx.post_mutations);
                    return Ok(res);
                }
                continue;
            }

            cur.push(&comp);

            if no_xdev && self.mount_identity(&cur) != start_mount {
                return Err(io::Error::from_raw_os_error(libc::EXDEV));
            }
            if (no_magiclinks || no_symlinks) && is_proc_magic_link(&cur) {
                return Err(io::Error::from_raw_os_error(libc::ELOOP));
            }

            let effective_symlinks =
                if is_last && requires_dir && !op.is_delete() && op != Intent::Mkdir {
                    Links::Follow
                } else {
                    symlinks
                };

            let first_op = if is_last && effective_symlinks == Links::Stop {
                op
            } else {
                Intent::Read
            };

            let mut res = self.resolve_prefix(&cur, first_op, ctx);
            let mut cached_file_type = res.as_ref().ok().and_then(|r| r.file_type);

            if is_last && effective_symlinks == Links::Follow && op != Intent::Read {
                let needs_upgrade = match &res {
                    Ok(r) if r.host_path().is_some_and(is_proc_fd_magic_link) => true,
                    Ok(r) => match cached_file_type {
                        Some(ft) => !ft.is_symlink(),
                        None => match r.host_path() {
                            Some(hp) => match fs::symlink_metadata(hp) {
                                Ok(meta) => {
                                    cached_file_type = Some(meta.file_type());
                                    !meta.file_type().is_symlink()
                                }
                                Err(_) => true,
                            },
                            None => !r.virtual_entry().is_some_and(|v| v.is_symlink()),
                        },
                    },
                    Err(e) if e.kind() == io::ErrorKind::NotFound => true,
                    _ => false,
                };
                if needs_upgrade {
                    cached_file_type = None;
                    res = self.resolve_prefix(&cur, op, ctx);
                }
            }

            let mut res = res?;
            if let Some(entry) = res.virtual_entry().cloned() {
                if entry.is_symlink() {
                    if is_last && effective_symlinks == Links::Stop {
                        if requires_dir && op.is_delete() {
                            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                        }
                        res.mutations = std::mem::take(&mut ctx.mutations);
                        res.post_mutations = std::mem::take(&mut ctx.post_mutations);
                        return Ok(res);
                    }
                    if no_symlinks {
                        return Err(io::Error::from_raw_os_error(libc::ELOOP));
                    }
                    ctx.symlink_count += 1;
                    if ctx.symlink_count > MAX_SYMLINKS {
                        return Err(io::Error::from_raw_os_error(libc::ELOOP));
                    }
                    let target = self
                        .view(ctx.caller)
                        .resolve_virtual_readlink(&cur, &entry)
                        .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
                    let target_path = Path::new(&target);
                    if beneath && target_path.is_absolute() {
                        return Err(io::Error::from_raw_os_error(libc::EXDEV));
                    }
                    if is_last && path_requires_dir(target_path) {
                        requires_dir = true;
                    }
                    if target_path.is_absolute() {
                        cur = if in_root {
                            root_base.clone()
                        } else {
                            ctx.root.clone()
                        };
                        if no_xdev && self.mount_identity(&cur) != start_mount {
                            return Err(io::Error::from_raw_os_error(libc::EXDEV));
                        }
                    } else {
                        cur.pop();
                    }
                    let mut target_comps: Vec<OsString> = Vec::new();
                    for c in target_path.components() {
                        match c {
                            Component::RootDir | Component::Prefix(_) => {}
                            Component::CurDir => target_comps.push(OsString::from(".")),
                            Component::ParentDir => target_comps.push(OsString::from("..")),
                            Component::Normal(s) => target_comps.push(s.to_os_string()),
                        }
                    }
                    for c in target_comps.into_iter().rev() {
                        queue.push_front(c);
                    }
                    continue;
                }
                if entry.is_file() {
                    if !is_last || (requires_dir && op != Intent::Mkdir) {
                        return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                    }
                    res.mutations = std::mem::take(&mut ctx.mutations);
                    res.post_mutations = std::mem::take(&mut ctx.post_mutations);
                    return Ok(res);
                }
                if is_last {
                    res.mutations = std::mem::take(&mut ctx.mutations);
                    res.post_mutations = std::mem::take(&mut ctx.post_mutations);
                    return Ok(res);
                }
                last_res = Some(res);
                continue;
            }

            if self.is_ancestor_of_mount(&cur) {
                if is_last {
                    res.mutations = std::mem::take(&mut ctx.mutations);
                    res.post_mutations = std::mem::take(&mut ctx.post_mutations);
                    return Ok(res);
                }
                last_res = Some(res);
                continue;
            }

            let file_type = cached_file_type.or(res.file_type).or_else(|| {
                res.host_path()
                    .and_then(|hp| fs::symlink_metadata(hp).ok())
                    .map(|m| m.file_type())
            });

            match file_type {
                None => {
                    if is_last {
                        res.mutations = std::mem::take(&mut ctx.mutations);
                        res.post_mutations = std::mem::take(&mut ctx.post_mutations);
                        return Ok(res);
                    }
                    if matches!(
                        queue.front().map(|s| s.as_bytes()),
                        Some(b"..") | Some(b".")
                    ) {
                        return Err(io::Error::from_raw_os_error(libc::ENOENT));
                    }
                    last_res = Some(res);
                }
                Some(ft) if ft.is_symlink() => {
                    if is_last && effective_symlinks == Links::Stop {
                        res.mutations = std::mem::take(&mut ctx.mutations);
                        res.post_mutations = std::mem::take(&mut ctx.post_mutations);
                        return Ok(res);
                    }
                    if no_symlinks {
                        return Err(io::Error::from_raw_os_error(libc::ELOOP));
                    }
                    let host_path = res.try_host_path()?;
                    if is_last && is_proc_fd_magic_link(host_path) {
                        if no_magiclinks {
                            return Err(io::Error::from_raw_os_error(libc::ELOOP));
                        }
                        if requires_dir
                            && op != Intent::Mkdir
                            && fs::metadata(host_path).is_ok_and(|m| !m.is_dir())
                        {
                            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                        }
                        res.mutations = std::mem::take(&mut ctx.mutations);
                        res.post_mutations = std::mem::take(&mut ctx.post_mutations);
                        return Ok(res);
                    }
                    ctx.symlink_count += 1;
                    if ctx.symlink_count > MAX_SYMLINKS {
                        return Err(io::Error::from_raw_os_error(libc::ELOOP));
                    }

                    let target = if let Some(super::VfsMutation::CopyUp { from, .. }) =
                        ctx.mutations.iter().rev().find(|m| {
                            matches!(m, super::VfsMutation::CopyUp { to, .. } if to == host_path)
                        }) {
                        fs::read_link(from)?
                    } else {
                        fs::read_link(host_path)?
                    };

                    if beneath && target.is_absolute() {
                        return Err(io::Error::from_raw_os_error(libc::EXDEV));
                    }

                    if is_last && path_requires_dir(&target) {
                        requires_dir = true;
                    }

                    if target.is_absolute() {
                        cur = if in_root {
                            root_base.clone()
                        } else {
                            ctx.root.clone()
                        };
                        if no_xdev && self.mount_identity(&cur) != start_mount {
                            return Err(io::Error::from_raw_os_error(libc::EXDEV));
                        }
                    } else {
                        cur.pop();
                    }

                    let mut target_comps: Vec<OsString> = Vec::new();
                    for c in target.components() {
                        match c {
                            Component::RootDir | Component::Prefix(_) => {}
                            Component::CurDir => target_comps.push(OsString::from(".")),
                            Component::ParentDir => target_comps.push(OsString::from("..")),
                            Component::Normal(s) => target_comps.push(s.to_os_string()),
                        }
                    }
                    for c in target_comps.into_iter().rev() {
                        queue.push_front(c);
                    }
                    last_res = None;
                }
                Some(ft) if !ft.is_dir() => {
                    if !is_last || (requires_dir && op != Intent::Mkdir) {
                        return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                    }
                    res.mutations = std::mem::take(&mut ctx.mutations);
                    res.post_mutations = std::mem::take(&mut ctx.post_mutations);
                    return Ok(res);
                }
                Some(_) => {
                    if is_last {
                        res.mutations = std::mem::take(&mut ctx.mutations);
                        res.post_mutations = std::mem::take(&mut ctx.post_mutations);
                        return Ok(res);
                    }
                    last_res = Some(res);
                }
            }
        }

        if let Some(mut res) = last_res {
            res.mutations = std::mem::take(&mut ctx.mutations);
            res.post_mutations = std::mem::take(&mut ctx.post_mutations);
            Ok(res)
        } else {
            let mut res = self.resolve_prefix(&cur, op, ctx)?;
            res.mutations = std::mem::take(&mut ctx.mutations);
            res.post_mutations = std::mem::take(&mut ctx.post_mutations);
            Ok(res)
        }
    }

    fn resolve_impl(
        &self,
        raw_path: &Path,
        base_dir: &Path,
        op: Intent,
        symlinks: Links,
        ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        let span = tracing::debug_span!("resolve", path = %raw_path.display(), op = ?op, symlinks = ?symlinks);
        let _enter = span.enter();

        const MAX_SYMLINKS: usize = 40;

        let mut requires_dir = path_requires_dir(raw_path);
        let mut trailing_slash = has_trailing_slash(raw_path);

        let mut cur = if raw_path.is_absolute() {
            PathBuf::from("/")
        } else {
            base_dir.to_path_buf()
        };

        let mut queue: VecDeque<OsString> = VecDeque::new();
        for comp in raw_path.components() {
            match comp {
                Component::RootDir | Component::Prefix(_) => {}
                Component::CurDir => queue.push_back(OsString::from(".")),
                Component::ParentDir => queue.push_back(OsString::from("..")),
                Component::Normal(s) => queue.push_back(s.to_os_string()),
            }
        }

        while let Some(comp) = queue.pop_front() {
            let is_last = queue.is_empty();

            if comp == "." {
                if is_last {
                    return self.resolve_prefix(&cur, op, ctx);
                }
                continue;
            }

            if comp == ".." {
                if cur != ctx.root && cur != Path::new("/") {
                    cur.pop();
                }
                if is_last {
                    return self.resolve_prefix(&cur, op, ctx);
                }
                continue;
            }

            cur.push(&comp);

            trace!(?cur, ?comp, "Resolving component");

            let effective_symlinks =
                if is_last && requires_dir && !op.is_delete() && op != Intent::Mkdir {
                    Links::Follow
                } else {
                    symlinks
                };

            // Strategy: Use Read first to avoid side effects (copy-up) on symlinks if we
            // are following them. If it turns out to be a non-symlink (or
            // doesn't exist) and we needed Write, we re-resolve.
            let first_op = if is_last && effective_symlinks == Links::Stop {
                op
            } else {
                Intent::Read
            };

            let mut res = self.resolve_prefix(&cur, first_op, ctx);

            // If we used Read but needed Write/Delete/etc, check if we need to upgrade.
            let mut cached_file_type: Option<fs::FileType> =
                res.as_ref().ok().and_then(|r| r.file_type);
            if is_last && effective_symlinks == Links::Follow && op != Intent::Read {
                let needs_upgrade = match &res {
                    Ok(r) if r.host_path().is_some_and(is_proc_fd_magic_link) => true,
                    Ok(r) => match cached_file_type {
                        Some(ft) => !ft.is_symlink(),
                        None => match r.host_path() {
                            Some(hp) => match fs::symlink_metadata(hp) {
                                Ok(meta) => {
                                    cached_file_type = Some(meta.file_type());
                                    !meta.file_type().is_symlink()
                                }
                                Err(_) => true,
                            },
                            None => !r.virtual_entry().is_some_and(|v| v.is_symlink()),
                        },
                    },
                    Err(e) if e.kind() == io::ErrorKind::NotFound => true,
                    _ => false,
                };

                if needs_upgrade {
                    cached_file_type = None;
                    res = self.resolve_prefix(&cur, op, ctx);
                }
            }

            let res = res?;
            trace!(?res, "Component resolved");

            if let Some(entry) = res.virtual_entry().cloned() {
                if entry.is_symlink() {
                    if is_last && effective_symlinks == Links::Stop {
                        if requires_dir && op.is_delete() {
                            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                        }
                        return Ok(res);
                    }
                    ctx.symlink_count += 1;
                    if ctx.symlink_count > MAX_SYMLINKS {
                        return Err(io::Error::from_raw_os_error(libc::ELOOP));
                    }
                    let target = self
                        .view(ctx.caller)
                        .resolve_virtual_readlink(&cur, &entry)
                        .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
                    let target_path = Path::new(&target);
                    if is_last {
                        if path_requires_dir(target_path) {
                            requires_dir = true;
                        }
                        if has_trailing_slash(target_path) {
                            trailing_slash = true;
                        }
                    }
                    if target_path.is_absolute() {
                        cur = ctx.root.clone();
                    } else {
                        cur.pop();
                    }
                    let mut target_comps: Vec<OsString> = Vec::new();
                    for c in target_path.components() {
                        match c {
                            Component::RootDir | Component::Prefix(_) => {}
                            Component::CurDir => target_comps.push(OsString::from(".")),
                            Component::ParentDir => target_comps.push(OsString::from("..")),
                            Component::Normal(s) => target_comps.push(s.to_os_string()),
                        }
                    }
                    for c in target_comps.into_iter().rev() {
                        queue.push_front(c);
                    }
                    continue;
                }
                if entry.is_file() {
                    if !is_last || (requires_dir && op != Intent::Mkdir) {
                        return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                    }
                    return Ok(res);
                }
                if is_last {
                    return Ok(res);
                }
                continue;
            }

            if self.is_ancestor_of_mount(&cur) {
                if is_last {
                    return Ok(res);
                }
                continue;
            }

            let host_path = res.try_host_path()?;
            let file_type = cached_file_type
                .or(res.file_type)
                .or_else(|| fs::symlink_metadata(host_path).ok().map(|m| m.file_type()));

            if file_type.is_none() {
                ctx.fingerprint.record_dir_chain(host_path);
                if is_last {
                    return Ok(res);
                }
                if matches!(
                    queue.front().map(|s| s.as_bytes()),
                    Some(b"..") | Some(b".")
                ) {
                    return Err(io::Error::from_raw_os_error(libc::ENOENT));
                }
                continue;
            }
            ctx.fingerprint.record(host_path);

            let file_type = file_type.unwrap();
            if file_type.is_symlink() {
                // If we are at the last component and Links::Stop applies, we are done.
                if is_last && effective_symlinks == Links::Stop {
                    if trailing_slash && op.is_delete() {
                        return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                    }
                    return Ok(res);
                }

                // Terminal `/proc/.../fd/<n>` magic links must not be expanded
                // via `readlink` (pipes/sockets yield pseudo-targets like
                // `pipe:[...]`); let the kernel traverse the magic link itself.
                if is_last && is_proc_fd_magic_link(host_path) {
                    if requires_dir
                        && op != Intent::Mkdir
                        && fs::metadata(host_path).is_ok_and(|m| !m.is_dir())
                    {
                        return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                    }
                    ctx.no_cache = true;
                    return Ok(res);
                }

                ctx.symlink_count += 1;
                if ctx.symlink_count > MAX_SYMLINKS {
                    return Err(io::Error::from_raw_os_error(libc::ELOOP));
                }

                // Read the link target. If it's a planned CopyUp, read from the source.
                let target = if let Some(super::VfsMutation::CopyUp { from, .. }) =
                    ctx.mutations.iter().rev().find(
                        |m| matches!(m, super::VfsMutation::CopyUp { to, .. } if to == host_path),
                    ) {
                    fs::read_link(from)?
                } else {
                    fs::read_link(host_path)?
                };

                if is_last {
                    if path_requires_dir(&target) {
                        requires_dir = true;
                    }
                    if has_trailing_slash(&target) {
                        trailing_slash = true;
                    }
                }

                // Symlink payloads are guest-namespace strings: expand left-to-right
                // onto the front of `queue` so following `..` components apply AFTER
                // symlink expansion (matching Linux `link_path_walk`).
                if target.is_absolute() {
                    cur = ctx.root.clone();
                } else {
                    cur.pop();
                }

                let mut target_comps: Vec<OsString> = Vec::new();
                for c in target.components() {
                    match c {
                        Component::RootDir | Component::Prefix(_) => {}
                        Component::CurDir => target_comps.push(OsString::from(".")),
                        Component::ParentDir => target_comps.push(OsString::from("..")),
                        Component::Normal(s) => target_comps.push(s.to_os_string()),
                    }
                }
                for c in target_comps.into_iter().rev() {
                    queue.push_front(c);
                }
            } else if !file_type.is_dir() {
                if !is_last || (requires_dir && op != Intent::Mkdir) {
                    return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                }
                return Ok(res);
            } else if is_last {
                return Ok(res);
            }
        }

        // Final resolution (e.g. `/`, `.`, or symlink resolving to `/`).
        self.resolve_prefix(&cur, op, ctx)
    }

    /// Internal helper to resolve a path prefix without symlink following
    fn resolve_prefix(
        &self,
        guest_path: &Path,
        op: Intent,
        ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        let res = if let Some(entry) = self.find_mount(guest_path) {
            let prefix = entry.mount_point();
            let sub_path = guest_path.strip_prefix(prefix).unwrap();
            entry.resolve(self, guest_path, sub_path, op, ctx)
        } else if self.is_ancestor_of_mount(guest_path) {
            if op == Intent::Read {
                let host_path = guest_path.to_path_buf();
                if host_path.is_dir() {
                    return Ok(ResolutionResult {
                        mutations: Vec::new(),
                        post_mutations: Vec::new(),
                        guest_path: guest_path.to_path_buf(),
                        backing: HostBacking::Host(host_path),
                        suppress_syscall: false,
                        is_mount_transformed: true,
                        file_type: None,
                    });
                }
                return Ok(ResolutionResult {
                    mutations: Vec::new(),
                    post_mutations: Vec::new(),
                    guest_path: guest_path.to_path_buf(),
                    backing: HostBacking::Virtual(VirtualEntry {
                        kind: VirtualKind::Dir,
                        mode: if self.has_writable_mount_below(guest_path) {
                            0o40777
                        } else {
                            0o40555
                        },
                        writable: false,
                        size: None,
                        ino: None,
                    }),
                    suppress_syscall: true,
                    is_mount_transformed: true,
                    file_type: None,
                });
            }

            // Unmounted virtual ancestor (outside all mounts): never synthesize
            // a host path outside the child mount (`strip_suffix_path` escape).
            if op.is_delete() {
                return Err(io::Error::from_raw_os_error(libc::EBUSY));
            }
            if op == Intent::Mkdir {
                return Err(io::Error::from_raw_os_error(libc::EEXIST));
            }
            Err(io::Error::from_raw_os_error(libc::EROFS))
        } else {
            // Transparent fallback
            ctx.fingerprint.record_dir_chain(guest_path);
            Ok(ResolutionResult {
                mutations: Vec::new(),
                post_mutations: Vec::new(),
                guest_path: guest_path.to_path_buf(),
                backing: HostBacking::Host(guest_path.to_path_buf()),
                suppress_syscall: false,
                is_mount_transformed: false,
                file_type: None,
            })
        }?;
        debug_assert!(
            res.host_path().is_none_or(|p| !p.as_os_str().is_empty()),
            "HostBacking::Host path must never be empty"
        );
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_proc_magic_link() {
        assert!(is_proc_magic_link(Path::new("/proc/self/fd/0")));
        assert!(is_proc_magic_link(Path::new("/proc/self/cwd")));
        assert!(is_proc_magic_link(Path::new("/proc/self/root")));
        assert!(is_proc_magic_link(Path::new("/proc/self/exe")));
        assert!(is_proc_magic_link(Path::new("/proc/thread-self/fd/42")));
        assert!(is_proc_magic_link(Path::new("/proc/1234/exe")));
        assert!(is_proc_magic_link(Path::new("/proc/1234/task/5678/fd/3")));
        assert!(is_proc_magic_link(Path::new("/proc/1234/task/5678/cwd")));

        assert!(!is_proc_magic_link(Path::new("/proc/self/status")));
        assert!(!is_proc_magic_link(Path::new("/proc/self/fd")));
        assert!(!is_proc_magic_link(Path::new("/proc/self/fd/abc")));
        assert!(!is_proc_magic_link(Path::new("/proc/self/fd/3/extra")));
        assert!(!is_proc_magic_link(Path::new("/proc/1234/task/abc/cwd")));
        assert!(!is_proc_magic_link(Path::new("/tmp/proc/self/fd/0")));

        assert!(is_proc_fd_magic_link(Path::new("/proc/self/fd/0")));
        assert!(is_proc_fd_magic_link(Path::new("/proc/thread-self/fd/42")));
        assert!(is_proc_fd_magic_link(Path::new("/proc/1234/fd/1")));
        assert!(is_proc_fd_magic_link(Path::new(
            "/proc/1234/task/5678/fd/3"
        )));
        assert!(!is_proc_fd_magic_link(Path::new("/proc/self/cwd")));
        assert!(!is_proc_fd_magic_link(Path::new("/proc/self/root")));
        assert!(!is_proc_fd_magic_link(Path::new("/proc/self/exe")));
        assert!(!is_proc_fd_magic_link(Path::new("/proc/self/fd")));
        assert!(!is_proc_fd_magic_link(Path::new("/proc/self/fd/3/extra")));
        assert!(!is_proc_fd_magic_link(Path::new("/tmp/proc/self/fd/0")));
    }

    #[test]
    fn test_resolve_empty_path_returns_enoent() {
        let vfs = VFS::default();
        let err = vfs
            .resolve(Path::new(""), Intent::Read, Links::Follow, Path::new("/"))
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
    }

    #[test]
    fn test_resolve_path_max_checked_before_cwd_join() -> io::Result<()> {
        // Construct a mount point > 2500 bytes long mapped to a short host dir,
        // and resolve a 2000-byte relative path inside it. The combined
        // `cwd + rel` exceeds PATH_MAX (4096), but the raw relative path does
        // not, matching Linux `getname_flags`.
        let host = tempfile::tempdir()?;
        let mut long_mount = PathBuf::from("/");
        for _ in 0..30 {
            long_mount.push("segment_of_mount_path_0123456789012345678901234567890123456789012345678901234567890");
        }
        assert!(long_mount.as_os_str().len() > 2500);

        let mut vfs = VFS::default();
        vfs.mount_stack.push_last(super::super::Mount::Bind {
            mount_point: long_mount.clone(),
            host: host.path().to_path_buf(),
            mode: Some(super::super::AccessMode::ReadOnly),
        });

        let mut rel = String::new();
        for _ in 0..20 {
            if !rel.is_empty() {
                rel.push('/');
            }
            rel.push_str("rel_dir_012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789");
        }
        assert!(rel.len() > 1900 && rel.len() < 4096);
        assert!(long_mount.as_os_str().len() + rel.len() > 4096);

        let res = vfs.resolve(Path::new(&rel), Intent::Read, Links::Stop, &long_mount)?;
        assert_eq!(res.host_path().unwrap(), host.path().join(&rel));
        Ok(())
    }

    #[test]
    fn test_path_requires_dir_and_trailing_slash() {
        assert!(!has_trailing_slash(Path::new("/")));
        assert!(has_trailing_slash(Path::new("/a/")));
        assert!(!has_trailing_slash(Path::new("/a")));
        assert!(path_requires_dir(Path::new("/a/")));
        assert!(path_requires_dir(Path::new("/a/.")));
        assert!(!path_requires_dir(Path::new("/a")));
        assert!(!path_requires_dir(Path::new("/a/..")));
    }
}
