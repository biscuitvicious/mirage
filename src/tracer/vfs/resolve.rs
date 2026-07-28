use std::{
    collections::HashMap,
    ffi::{OsStr, OsString},
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{
        LazyLock,
        atomic::{AtomicU64, Ordering},
    },
};

/// A temporary empty directory used as backing for mounts with no layers.
/// The directory is created once and persists for the lifetime of the process
/// (cleaned up by the OS on reboot). This lets empty overlays behave as a
/// valid, empty, unwritable filesystem at the mount point.
static EMPTY_MOUNT_DIR: LazyLock<PathBuf> = LazyLock::new(|| {
    let dir = std::env::temp_dir().join(format!(
        "mirage-empty-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&dir).expect("failed to create empty mount temp dir");
    dir
});

use tracing::{Level, debug, instrument, trace, warn};

use super::{
    Intent, Links, ResolutionResult, ResolvedLayer, VFS, WH_WH_OPQ,
    cache::{CacheKey, ResolutionFingerprint},
    wh_path,
};

/// Bundles mutable state threaded through the recursive resolution loop.
/// Keeps function signatures manageable while allowing the resolver to
/// track symlink depth, total depth, and the fingerprint for caching.
#[derive(Default, Clone)]
struct ResolveContext {
    symlink_count: usize,
    total_depth_count: usize,
    fingerprint: ResolutionFingerprint,
    /// Tracks directories that we have planned to create in the upper layer
    /// but haven't physically created yet. Key is the host path.
    /// Boolean value indicates if it's an opaque directory.
    virtual_upper: HashMap<PathBuf, bool>,
    /// Accumulated plan of mutations required to prepare the filesystem.
    mutations: Vec<super::VfsMutation>,
}

static STAGING_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(super) fn next_staging_id() -> u64 {
    STAGING_COUNTER.fetch_add(1, Ordering::Relaxed)
}

impl VFS {
    /// Checks if a path exists in the upper layer, either physically or
    /// planned.
    fn is_in_upper(&self, host_path: &Path, ctx: &ResolveContext) -> bool {
        ctx.virtual_upper.contains_key(host_path) || host_path.symlink_metadata().is_ok()
    }

    /// Checks if a path is an opaque directory in the upper layer, either
    /// physically or planned.
    fn is_opaque_in_upper(&self, host_path: &Path, ctx: &ResolveContext) -> bool {
        if let Some(&opaque) = ctx.virtual_upper.get(host_path) {
            opaque
        } else if let Ok(meta) = host_path.symlink_metadata() {
            meta.is_dir() && host_path.join(WH_WH_OPQ).exists()
        } else {
            false
        }
    }

    fn generate_staging_name(prefix: &str, name: &OsStr, pid: &str) -> OsString {
        let mut staging = OsString::from(prefix);
        staging.push(name);
        staging.push(".");
        staging.push(pid);
        staging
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
        pid_str: &str,
        create_fn: F,
    ) -> io::Result<PathBuf>
    where
        F: FnOnce(&Path) -> io::Result<()>,
    {
        let target_path = upper_dir.join(name);
        let staging_name = Self::generate_staging_name(".mirage_staging.", name, pid_str);
        let staging_path = upper_dir.join(staging_name);

        create_fn(&staging_path)?;
        if let Err(e) = Self::atomic_install(&staging_path, &target_path) {
            if let Err(e) = fs::remove_file(&staging_path) {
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
        let start = std::time::Instant::now();

        let normalized = super::normalize_path(cwd.join(guest_path));

        let key = CacheKey {
            guest_path: normalized.clone(),
            op,
            symlinks,
        };

        let result = if let Some(result) = self.resolution_cache.lookup(&key) {
            trace!(path = %normalized.display(), "Cache HIT");
            self.stats.borrow_mut().vfs.record_cache_hit();
            Ok(result)
        } else {
            let mut ctx = ResolveContext::default();
            let result = self.resolve_impl(&normalized, op, symlinks, &mut ctx);

            if let Ok(mut res) = result {
                self.stats.borrow_mut().vfs.record_cache_miss();
                // Move accumulated mutations from context to the final result
                res.mutations = ctx.mutations.clone();

                self.resolution_cache
                    .insert(key, res.clone(), ctx.fingerprint);
                trace!(path = %normalized.display(), "Cache MISS");
                Ok(res)
            } else {
                result
            }
        };

        self.stats.borrow_mut().vfs.resolve.record(result, start)
    }

    fn resolve_impl(
        &self,
        guest_path: &Path,
        op: Intent,
        symlinks: Links,
        ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        let span = tracing::debug_span!("resolve", path = %guest_path.display(), op = ?op, symlinks = ?symlinks);
        let _enter = span.enter();

        if guest_path.as_os_str().len() + 1 > 4096 {
            return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }

        let current_guest = guest_path.to_path_buf();

        const MAX_SYMLINKS: usize = 40;
        const MAX_DEPTH: usize = 255;

        // We resolve the path component by component to handle intermediate symlinks
        // correctly. This is the only way to prevent "wormhole" escapes where
        // an intermediate component is a symlink pointing outside the jail.
        let mut resolved_guest = PathBuf::from("/");
        let components: Vec<_> = current_guest
            .components()
            .filter(|c| matches!(c, std::path::Component::Normal(_)))
            .collect();

        for (i, comp) in components.iter().enumerate() {
            ctx.total_depth_count += 1;
            if ctx.total_depth_count > MAX_DEPTH {
                return Err(io::Error::from_raw_os_error(libc::ELOOP));
            }

            let is_last = i == components.len() - 1;
            resolved_guest.push(comp);

            trace!(?resolved_guest, ?comp, "Resolving component");
            // Resolve the current prefix
            // Strategy: Use Read first to avoid side effects (copy-up) on symlinks if we
            // are following them. If it turns out to be a non-symlink (or
            // doesn't exist) and we needed Write, we re-resolve.
            let first_op = if is_last && symlinks == Links::Remain {
                op
            } else {
                Intent::Read
            };

            let mut res = self.resolve_prefix(&resolved_guest, guest_path, first_op, ctx);

            // If we used Read but needed Write/Delete/etc, check if we need to upgrade.
            let mut cached_file_type: Option<fs::FileType> =
                res.as_ref().ok().and_then(|r| r.file_type);
            if is_last && symlinks == Links::Follow && op != Intent::Read {
                let needs_upgrade = match &res {
                    Ok(r) => match cached_file_type {
                        Some(ft) => !ft.is_symlink(),
                        None => match fs::symlink_metadata(&r.host_path) {
                            Ok(meta) => {
                                cached_file_type = Some(meta.file_type());
                                !meta.file_type().is_symlink()
                            }
                            Err(_) => true,
                        },
                    },
                    Err(e) if e.kind() == io::ErrorKind::NotFound => true,
                    _ => false,
                };

                if needs_upgrade {
                    cached_file_type = None;
                    res = self.resolve_prefix(&resolved_guest, guest_path, op, ctx);
                }
            }

            let res = res?;
            trace!(?res, "Component resolved");

            let file_type = cached_file_type.or(res.file_type).or_else(|| {
                fs::symlink_metadata(&res.host_path)
                    .ok()
                    .map(|m| m.file_type())
            });

            if res.is_virtual || res.host_path.as_os_str().is_empty() || file_type.is_none() {
                if is_last {
                    return Ok(res);
                }
                continue;
            }
            ctx.fingerprint.record(&res.host_path);

            let file_type = file_type.unwrap();
            if file_type.is_symlink() {
                ctx.symlink_count += 1;
                if ctx.symlink_count > MAX_SYMLINKS {
                    return Err(io::Error::from_raw_os_error(libc::ELOOP));
                }

                // If we are at the last component and Symlinks::Leave is requested, we are
                // done.
                if is_last && symlinks == Links::Remain {
                    return Ok(res);
                }

                // Read the link target. If it's a planned CopyUp, read from the source.
                let target = if let Some(super::VfsMutation::CopyUp { from, .. }) = ctx.mutations.iter().rev().find(|m| {
                    matches!(m, super::VfsMutation::CopyUp { to, .. } if to == &res.host_path)
                }) {
                    fs::read_link(from)?
                } else {
                    fs::read_link(&res.host_path)?
                };

                // Calculate the absolute HOST target
                let host_target = if target.is_absolute() {
                    target.to_path_buf()
                } else {
                    let parent = res.host_path.parent().unwrap_or(Path::new("/"));
                    parent.join(&target)
                };

                // Convert back to absolute GUEST target
                let mut new_path = self.mask_host_path(&host_target);

                // Append remaining components
                for next_comp in &components[i + 1..] {
                    new_path.push(next_comp);
                }

                // Tail call optimization: restart the whole resolve with the new path.
                // We keep the same ctx to accumulate mutations and track depth/symlink counts
                // globally.
                return self.resolve_impl(&new_path, op, symlinks, ctx);
            } else {
                // Not a symlink, proceed to next component
                if is_last {
                    return Ok(res);
                }
            }
        }

        // Final resolution of the fully expanded path
        self.resolve_prefix(&resolved_guest, guest_path, op, ctx)
    }

    /// Internal helper to resolve a path prefix without symlink following
    fn resolve_prefix(
        &self,
        guest_path: &Path,
        original_path: &Path,
        op: Intent,
        ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        if let Some(entry) = self.find_mount(guest_path) {
            let prefix = entry.mount.mount_point();
            let sub_path = guest_path.strip_prefix(prefix).unwrap();
            let layers = entry.resolve_layers();
            self.resolve_stack(original_path, prefix, &layers, sub_path, op, ctx)
        } else if self.is_virtual_ancestor(guest_path) {
            if op == Intent::Read {
                let host_path = guest_path.to_path_buf();
                if host_path.is_dir() {
                    return Ok(ResolutionResult {
                        mutations: Vec::new(),
                        guest_path: original_path.to_path_buf(),
                        host_path,
                        suppress_syscall: false,
                        is_virtual: false,
                        is_mount_transformed: true,
                        file_type: None,
                    });
                }
                return Ok(ResolutionResult {
                    mutations: Vec::new(),
                    guest_path: original_path.to_path_buf(),
                    host_path,
                    suppress_syscall: true,
                    is_virtual: true,
                    is_mount_transformed: true,
                    file_type: None,
                });
            }

            // For writes, "mkdir on demand": create ancestor directories in the host
            if self.has_writable_mount_below(guest_path) {
                // Find the most recently pushed writable mount below this ancestor
                let best_layer = self.mount_stack.mounts.iter().rev().find_map(|m| {
                    let mp = m.mount.mount_point();
                    if mp.starts_with(guest_path) {
                        m.resolve_layers()
                            .into_iter()
                            .rfind(|l| l.mode.is_writable())
                    } else {
                        None
                    }
                });

                if let Some(layer) = best_layer {
                    // Compute the host path for the virtual ancestor write
                    // If mount is at /guest/a/b mapping to /host/x/b,
                    // then /guest/a maps to /host/x, and /guest/a/file maps to /host/x/file
                    let mount_relative = layer.guest.strip_prefix(guest_path).unwrap();
                    let host_ancestor = Self::strip_suffix_path(layer.host, mount_relative);
                    let target_relative = original_path
                        .strip_prefix(guest_path)
                        .unwrap_or(std::path::Path::new(""));
                    let host_path = host_ancestor.join(target_relative);

                    // Plan directory creation instead of doing it immediately
                    if !self.is_in_upper(&host_path, ctx) {
                        ctx.mutations.push(super::VfsMutation::CreateDir {
                            path: host_path.clone(),
                            is_opaque: false,
                        });
                        ctx.virtual_upper.insert(host_path.clone(), false);
                    }

                    return Ok(ResolutionResult {
                        mutations: Vec::new(), // Mutations are in ctx
                        guest_path: original_path.to_path_buf(),
                        host_path,
                        suppress_syscall: false,
                        is_virtual: true,
                        is_mount_transformed: true,
                        file_type: None,
                    });
                }
            }

            // Read-only virtual ancestor - deny write
            Err(io::Error::from_raw_os_error(libc::EROFS))
        } else {
            // Transparent fallback
            Ok(ResolutionResult {
                mutations: Vec::new(),
                guest_path: original_path.to_path_buf(),
                host_path: guest_path.to_path_buf(),
                suppress_syscall: false,
                is_virtual: false,
                is_mount_transformed: false,
                file_type: None,
            })
        }
    }

    /// Implements the core OverlayFS behavior: searching from top (RW) to
    /// bottom (RO) layers, respecting whiteouts (`.wh.prefix`), and handling
    /// Copy-On-Write (CoW) for modifications.
    fn resolve_stack(
        &self,
        original_path: &Path,
        guest_mount_point: &Path,
        layers: &[ResolvedLayer],
        sub_path: &Path,
        op: Intent,
        ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        if let Some(first_layer) = layers.first()
            && first_layer.host.is_file()
            && !sub_path.as_os_str().is_empty()
        {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }

        let sub_components: Vec<_> = sub_path.components().map(|c| c.as_os_str()).collect();
        if sub_components.is_empty() {
            let path = if let Some(up) = layers.iter().rfind(|l| l.mode.is_writable()) {
                up.host.to_path_buf()
            } else if let Some(low) = layers.iter().rfind(|l| l.mode.is_readonly()) {
                low.host.to_path_buf()
            } else {
                // Empty overlay — mount point exists as an empty, unwritable dir
                EMPTY_MOUNT_DIR.clone()
            };
            return Ok(ResolutionResult {
                mutations: Vec::new(),
                guest_path: original_path.to_path_buf(),
                host_path: path,
                suppress_syscall: false,
                is_virtual: false,
                is_mount_transformed: true,
                file_type: None,
            });
        }

        // Empty overlay with components beyond the mount point — path doesn't exist
        if layers.is_empty() {
            return Err(if op != Intent::Read && op.is_write() {
                io::Error::new(io::ErrorKind::ReadOnlyFilesystem, "No writable layer")
            } else {
                io::Error::new(io::ErrorKind::NotFound, "path not found in empty mount")
            });
        }

        let uppers: Vec<&ResolvedLayer<'_>> =
            layers.iter().filter(|l| l.mode.is_writable()).collect();
        let lowers: Vec<&ResolvedLayer<'_>> =
            layers.iter().filter(|l| l.mode.is_readonly()).collect();

        debug!(?uppers, ?lowers, "Mount stack for resolution");

        let upper = uppers.last().cloned();

        let mut current_upper_dir = if let Some(up) = &upper {
            up.host.to_path_buf()
        } else {
            PathBuf::new()
        };

        let mut current_top = if let Some(up) = upper {
            up.host.to_path_buf()
        } else {
            // If no RW layer, use the topmost RO layer to track the path.
            // This ensures we return a valid host path even if the file doesn't exist.
            lowers
                .last()
                .expect("Mount stack must have at least one layer")
                .host
                .to_path_buf()
        };
        let mut is_in_lower = false;
        let mut found_lower_path = PathBuf::new();
        let mut lower_blocked = false;
        let mut final_file_type: Option<fs::FileType> = None;

        let mut current_guest_path = guest_mount_point.to_path_buf();
        let mut found_lower_path_meta: Option<fs::Metadata> = None;

        for (i, &comp) in sub_components.iter().enumerate() {
            let is_last = i == sub_components.len() - 1;
            current_guest_path.push(comp);
            let mut is_resurrection = false;
            found_lower_path_meta = None;

            if !current_upper_dir.as_os_str().is_empty()
                && self.is_in_upper(&current_upper_dir, ctx)
                && let wh_path = wh_path(&current_upper_dir, comp)
                && wh_path.exists()
            {
                debug!(wh_path = %wh_path.display(), "Found whiteout");

                if is_last && op == Intent::Mkdir {
                    let target_path = current_upper_dir.join(comp);
                    ctx.mutations.push(super::VfsMutation::CreateDir {
                        path: target_path.clone(),
                        is_opaque: true,
                    });
                    ctx.mutations
                        .push(super::VfsMutation::RemoveWhiteout { path: wh_path });
                    ctx.virtual_upper.insert(target_path, true);
                    is_resurrection = true;
                } else if is_last && op == Intent::Write {
                    let target_path = current_upper_dir.join(comp);
                    ctx.mutations.push(super::VfsMutation::CreateFile {
                        path: target_path.clone(),
                    });
                    ctx.mutations
                        .push(super::VfsMutation::RemoveWhiteout { path: wh_path });
                    ctx.virtual_upper.insert(target_path, false);
                    is_resurrection = true;
                } else {
                    debug!(
                        wh_path = %wh_path.display(),
                        "Lower layer blocked by whiteout"
                    );

                    return Err(io::Error::from(io::ErrorKind::NotFound));
                }
            }

            let next_upper = if current_upper_dir.as_os_str().is_empty() {
                PathBuf::new()
            } else {
                current_upper_dir.join(comp)
            };

            let mut next_lower = PathBuf::new();
            let mut next_lower_meta: Option<fs::Metadata> = None;
            if !is_resurrection && !lower_blocked {
                for low in lowers.iter().rev() {
                    let sub = PathBuf::from_iter(&sub_components[..i + 1]);
                    let candidate = low.host.join(&sub);
                    trace!(?candidate, "Checking lower layer");
                    if let Ok(meta) = candidate.symlink_metadata() {
                        next_lower = candidate.clone();
                        next_lower_meta = Some(meta.clone());
                        found_lower_path_meta = Some(meta.clone());
                        ctx.fingerprint.record_with_meta(&candidate, &meta);
                        trace!(host_path = ?next_lower, "Found in lower layer");
                        break;
                    }
                }
            }

            if self.is_in_upper(&next_upper, ctx) {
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
                if self.is_opaque_in_upper(&current_top, ctx) {
                    debug!("Directory is opaque");
                    found_lower_path = PathBuf::new();
                    found_lower_path_meta = None;
                    lower_blocked = true;
                } else if !next_lower.as_os_str().is_empty() {
                    found_lower_path = next_lower;
                    found_lower_path_meta = next_lower_meta;
                }
            } else if !next_lower.as_os_str().is_empty() {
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
                // Not found in any physical layer.
                current_top = current_top.join(comp);

                // If this path component is a virtual ancestor of another mount point,
                // it logically exists as a virtual directory.
                if self.is_ancestor_of_mount(&current_guest_path) {
                    if is_last {
                        if op == Intent::Read {
                            if current_top.is_dir() {
                                return Ok(ResolutionResult {
                                    mutations: Vec::new(),
                                    guest_path: original_path.to_path_buf(),
                                    host_path: current_top,
                                    suppress_syscall: false,
                                    is_virtual: false,
                                    is_mount_transformed: true,
                                    file_type: None,
                                });
                            }
                            return Ok(ResolutionResult {
                                mutations: Vec::new(),
                                guest_path: original_path.to_path_buf(),
                                host_path: current_top,
                                suppress_syscall: true,
                                is_virtual: true,
                                is_mount_transformed: true,
                                file_type: None,
                            });
                        }

                        // For destructive writes (Delete), block with EBUSY.
                        // You cannot remove a mount ancestor (matches Linux semantics).
                        if op == Intent::Delete {
                            return Err(io::Error::from_raw_os_error(libc::EBUSY));
                        }

                        // For non-destructive writes (Mkdir, Write, etc.), allow.
                        // The directory should be created so the mount point can be used.
                        // This allows `mkdir -p /work/parent` when /work/parent/child is a mount.
                        if op == Intent::Mkdir {
                            // "mkdir on demand" - find the PARENT mount (the most recently pushed
                            // mount whose guest_path is a prefix of current_guest_path) and
                            // compute host path relative to it.
                            if self.has_writable_mount_below(&current_guest_path)
                                && let Some((parent_mount, parent_layer)) = self
                                    .mount_stack
                                    .mounts
                                    .iter()
                                    .rev()
                                    .filter_map(|m| {
                                        let mp = m.mount.mount_point();
                                        if current_guest_path.starts_with(mp)
                                            && mp != current_guest_path
                                        {
                                            m.resolve_layers()
                                                .into_iter()
                                                .rfind(|l| l.mode.is_writable())
                                                .map(|l| (m, l))
                                        } else {
                                            None
                                        }
                                    })
                                    .next()
                            {
                                let mp = parent_mount.mount.mount_point();
                                let mount_relative =
                                    current_guest_path.strip_prefix(mp).unwrap_or(Path::new(""));
                                let host_path = parent_layer.host.join(mount_relative);

                                // Plan directory creation instead of doing it immediately
                                if !self.is_in_upper(&host_path, ctx) {
                                    ctx.mutations.push(super::VfsMutation::CreateDir {
                                        path: host_path.clone(),
                                        is_opaque: false,
                                    });
                                    ctx.virtual_upper.insert(host_path.clone(), false);
                                }

                                return Ok(ResolutionResult {
                                    mutations: Vec::new(),
                                    guest_path: original_path.to_path_buf(),
                                    host_path,
                                    suppress_syscall: false,
                                    is_virtual: true,
                                    is_mount_transformed: true,
                                    file_type: None,
                                });
                            }
                        }

                        // For other writes on virtual ancestors, return EBUSY
                        return Err(io::Error::from_raw_os_error(libc::EBUSY));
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
                && (op == Intent::Write || op == Intent::Mkdir)
                && is_in_lower
                && let Some(meta) = &found_lower_path_meta
                && meta.is_dir()
                && !self.is_in_upper(&current_top, ctx)
            {
                // Plan atomic directory creation instead of doing it immediately
                ctx.mutations.push(super::VfsMutation::CreateDir {
                    path: current_top.clone(),
                    is_opaque: false,
                });
                ctx.virtual_upper.insert(current_top.clone(), false);
            }
        }

        if is_in_lower {
            let target_low = layers
                .iter()
                .filter(|l| l.mode.is_readonly())
                .rfind(|l| found_lower_path.starts_with(l.host));
            let active_upper = target_low.and_then(|low| {
                let start_idx = layers.iter().position(|l| l.host == low.host)?;
                layers[start_idx..]
                    .iter()
                    .find(|l| l.mode.is_writable())
                    .cloned()
            });

            if op == Intent::Write
                || op == Intent::Mkdir
                || op == Intent::CopyUp
                || op == Intent::CheckWrite
            {
                if active_upper.is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::ReadOnlyFilesystem,
                        "No writable layer capturing this lower layer",
                    ));
                }

                let up = active_upper.unwrap();
                let rel = original_path.strip_prefix(guest_mount_point).unwrap();
                let target_upper_path = up.host.join(rel);

                if op == Intent::CheckWrite {
                    let path = if !found_lower_path.as_os_str().is_empty() {
                        found_lower_path
                    } else {
                        target_upper_path
                    };
                    return Ok(ResolutionResult {
                        mutations: Vec::new(),
                        guest_path: original_path.to_path_buf(),
                        host_path: path,
                        suppress_syscall: false,
                        is_virtual: false,
                        is_mount_transformed: true,
                        file_type: final_file_type,
                    });
                }

                if let Some(meta) = &found_lower_path_meta {
                    if meta.is_dir() {
                        // Plan atomic mkdir
                        if !self.is_in_upper(&target_upper_path, ctx) {
                            ctx.mutations.push(super::VfsMutation::CreateDir {
                                path: target_upper_path.clone(),
                                is_opaque: false,
                            });
                            ctx.virtual_upper.insert(target_upper_path.clone(), false);
                        }
                    } else {
                        // Plan file or symlink copy-up
                        ctx.mutations.push(super::VfsMutation::CopyUp {
                            from: found_lower_path,
                            to: target_upper_path.clone(),
                            metadata_mode: meta.mode(),
                        });
                        ctx.virtual_upper.insert(target_upper_path.clone(), false);
                    }
                }

                // For CopyUp, we are done. For others, we proceed to host syscall.
                Ok(ResolutionResult {
                    mutations: Vec::new(),
                    guest_path: original_path.to_path_buf(),
                    host_path: target_upper_path,
                    suppress_syscall: op == Intent::CopyUp,
                    is_virtual: false,
                    is_mount_transformed: true, // Mount transformation
                    file_type: final_file_type
                        .or_else(|| found_lower_path_meta.as_ref().map(|m| m.file_type())),
                })
            } else if op == Intent::Delete {
                if active_upper.is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "Read-only filesystem",
                    ));
                }

                let up = active_upper.unwrap();
                let rel = original_path.strip_prefix(guest_mount_point).unwrap();
                let target_upper_path = up.host.join(rel);
                let filename = current_guest_path.file_name().unwrap();
                let upper_parent = target_upper_path
                    .parent()
                    .expect("Upper target must have parent");

                // Ensure parent exists in plan
                if !self.is_in_upper(upper_parent, ctx) {
                    ctx.mutations.push(super::VfsMutation::CreateDir {
                        path: upper_parent.to_path_buf(),
                        is_opaque: false,
                    });
                    ctx.virtual_upper.insert(upper_parent.to_path_buf(), false);
                }

                ctx.mutations.push(super::VfsMutation::CreateWhiteout {
                    path: wh_path(upper_parent, filename),
                });

                Ok(ResolutionResult {
                    mutations: Vec::new(),
                    guest_path: original_path.to_path_buf(),
                    host_path: target_upper_path,
                    suppress_syscall: true, // MUST suppress because host path is in RO layer
                    is_virtual: false,
                    is_mount_transformed: true, // Mount transformation
                    file_type: final_file_type,
                })
            } else {
                Ok(ResolutionResult {
                    mutations: Vec::new(),
                    guest_path: original_path.to_path_buf(),
                    host_path: found_lower_path,
                    suppress_syscall: false,
                    is_virtual: false,
                    is_mount_transformed: true, // Mount transformation
                    file_type: final_file_type,
                })
            }
        } else {
            // Path is fully in upper (or doesn't exist in lower).
            if op == Intent::Read
                && !current_top.exists()
                && self.is_ancestor_of_mount(original_path)
            {
                return Ok(ResolutionResult {
                    mutations: Vec::new(),
                    guest_path: original_path.to_path_buf(),
                    host_path: current_top,
                    suppress_syscall: true,
                    is_virtual: true,
                    is_mount_transformed: true,
                    file_type: final_file_type,
                });
            }

            if op == Intent::Write
                || op == Intent::Mkdir
                || op == Intent::CopyUp
                || op == Intent::CheckWrite
            {
                // Check if the topmost layer is actually writable
                if upper.is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::ReadOnlyFilesystem,
                        "No writable layer",
                    ));
                }
            }

            if op == Intent::Delete {
                // Check if it shadows any lower layer
                if !found_lower_path.as_os_str().is_empty()
                    && let Some(upper_prefix) = upper
                    && let Ok(stripped) = current_top.strip_prefix(upper_prefix.host)
                    && lowers
                        .iter()
                        .rev()
                        .any(|lower_mount| lower_mount.host.join(stripped).exists())
                    && let Some(parent) = current_top.parent()
                    && let Some(filename) = current_top.file_name()
                {
                    // Plan whiteout
                    ctx.mutations.push(super::VfsMutation::CreateWhiteout {
                        path: wh_path(parent, filename),
                    });
                }
            }

            Ok(ResolutionResult {
                mutations: Vec::new(),
                guest_path: original_path.to_path_buf(),
                host_path: current_top,
                suppress_syscall: false,
                is_virtual: false,
                is_mount_transformed: true, // Mount transformation
                file_type: final_file_type,
            })
        }
    }

    /// Validated host→guest path conversion.
    ///
    /// Iterates mounts in reverse (most recently pushed first). For each
    /// Validated host→guest path conversion returning Option<PathBuf>.
    ///
    /// Iterates mounts in reverse (most recently pushed first). For each
    /// matching host layer prefix, it performs a forward resolution
    /// (`self.resolve(...)`) to verify that the candidate `guest_path`
    /// resolves back to a host path matching the same layer. If shadowed or
    /// invalid, iteration continues. Returns None if no mount layer matches.
    pub fn try_mask_host_path(&self, host_path: impl AsRef<Path>) -> Option<PathBuf> {
        let normalized_host = super::normalize_path(host_path);

        debug!(
            ?normalized_host,
            "try_mask_host_path: checking against mounts"
        );

        for m in self.mount_stack.mounts.iter().rev() {
            let layers = m.resolve_layers();
            for layer in &layers {
                let Ok(relative_path) = normalized_host.strip_prefix(layer.host) else {
                    continue;
                };

                let candidate_guest = super::normalize_path(layer.guest.join(relative_path));

                // Double-resolve validation: verify candidate_guest resolves through VFS
                // back to a host path residing within any layer of this mount.
                if let Ok(res) = self.resolve(
                    &candidate_guest,
                    super::Intent::Read,
                    super::Links::Remain,
                    Path::new("/"),
                ) && layers.iter().any(|l| {
                    res.host_path.starts_with(l.host) || normalized_host.starts_with(&res.host_path)
                }) {
                    return Some(candidate_guest);
                }
            }
        }

        None
    }

    /// Validated host→guest path conversion falling back to host_path if
    /// unmapped.
    pub fn mask_host_path(&self, host_path: impl AsRef<Path>) -> PathBuf {
        let normalized_host = super::normalize_path(&host_path);
        self.try_mask_host_path(&host_path)
            .unwrap_or(normalized_host)
    }
}
