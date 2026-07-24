use std::{
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use tracing::{debug, trace};

use super::{MountMode, VFS};

/// Specifies the access permissions for a VFS mount or overlay layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AccessMode {
    /// Read-only access; mutations will fail with EROFS or trigger copy-up if
    /// stacked.
    ReadOnly,
    /// Read-write access; mutations are permitted and applied directly to the
    /// layer.
    ReadWrite,
    /// Read-write access representing the default configuration. Used for
    /// round-trip serialization: mounts created without an explicit mode
    /// suffix (e.g. `/dev` in displays as `/dev` out, not `/dev:rw`).
    DefaultReadWrite,
}

impl AccessMode {
    /// Returns true if this mode permits file writes/mutations.
    pub fn is_writable(&self) -> bool {
        matches!(self, Self::ReadWrite | Self::DefaultReadWrite)
    }

    /// Returns true if this mode is read-only.
    pub fn is_readonly(&self) -> bool {
        matches!(self, Self::ReadOnly)
    }
}

/// Specifies the operational type of an overlay layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OverlayLayerKind {
    /// Read-only base layer that cannot receive mutations.
    Lower,
    /// Read-write layer that captures all mutations and copy-ups.
    Upper,
}

/// An individual layer configuration inside an Overlay mount.
///
/// Both `path` and `work` specify host-space paths.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum OverlayLayer {
    /// A read-only base layer.
    Lower {
        /// Host path where this base layer's files reside.
        path: PathBuf,
    },
    /// A read-write layer capturing mutations.
    Upper {
        /// Host path where mutations and copy-ups are written.
        path: PathBuf,
        /// Host path of the overlay work directory (metadata staging area).
        work: Option<PathBuf>,
    },
}

impl OverlayLayer {
    pub fn path(&self) -> &Path {
        match self {
            OverlayLayer::Lower { path } | OverlayLayer::Upper { path, .. } => path,
        }
    }

    pub fn kind(&self) -> OverlayLayerKind {
        match self {
            OverlayLayer::Lower { .. } => OverlayLayerKind::Lower,
            OverlayLayer::Upper { .. } => OverlayLayerKind::Upper,
        }
    }

    pub fn work(&self) -> Option<&Path> {
        match self {
            OverlayLayer::Lower { .. } => None,
            OverlayLayer::Upper { work, .. } => work.as_deref(),
        }
    }
}

/// A filesystem mount defined in the guest workspace.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Mount {
    /// Transparently exposes a host directory at the identical guest path.
    Identity {
        /// Guest and host path.
        mount_point: PathBuf,
        /// Access permissions for this identity mount.
        mode: AccessMode,
    },
    /// Maps a guest path to a different directory or file on the host.
    Bind {
        /// Guest mount point.
        mount_point: PathBuf,
        /// Host target path to bind.
        path: PathBuf,
        /// Access permissions for this bind mount.
        mode: AccessMode,
    },
    /// Stacks multiple read-only base layers and read-write mutation layers at
    /// a single guest path.
    Overlay {
        /// Guest mount point.
        mount_point: PathBuf,
        /// The stack of overlay layers, ordered from bottom/oldest to
        /// top/newest.
        layers: Vec<OverlayLayer>,
    },
}

impl Mount {
    /// Returns the guest mount point path for this mount configuration.
    pub fn mount_point(&self) -> &Path {
        match self {
            Self::Identity { mount_point, .. }
            | Self::Bind { mount_point, .. }
            | Self::Overlay { mount_point, .. } => mount_point,
        }
    }
}

/// An internal wrapper for a guest mount.
#[derive(Clone, Debug)]
pub struct MountEntry {
    /// The guest mount configuration.
    pub mount: Mount,
}

/// A zero-copy resolved view of a single filesystem layer, borrowing path
/// references for high-performance lookup and translation operations.
#[derive(Clone, Debug)]
pub struct ResolvedLayer<'a> {
    /// Guest mount point path prefix.
    pub guest: &'a Path,
    /// Host target path prefix where the physical files are located.
    pub host: &'a Path,
    /// Access permissions of this resolved layer.
    pub mode: AccessMode,
    /// Host work directory path, if this is a writable upper layer of an
    /// overlay.
    pub work: Option<&'a Path>,
}

impl MountEntry {
    /// Returns true if any layer in this mount is writable.
    /// Avoids allocating a `Vec` — use this in hot paths instead of
    /// `resolve_layers().iter().any(...)`.
    pub fn has_writable_layer(&self) -> bool {
        match &self.mount {
            Mount::Identity { mode, .. } | Mount::Bind { mode, .. } => mode.is_writable(),
            Mount::Overlay { layers, .. } => layers
                .iter()
                .any(|l| matches!(l, OverlayLayer::Upper { .. })),
        }
    }

    pub fn resolve_layers(&self) -> Vec<ResolvedLayer<'_>> {
        match &self.mount {
            Mount::Identity { mount_point, mode } => vec![ResolvedLayer {
                guest: mount_point.as_path(),
                host: mount_point.as_path(),
                mode: *mode,
                work: None,
            }],
            Mount::Bind {
                mount_point,
                path,
                mode,
            } => vec![ResolvedLayer {
                guest: mount_point.as_path(),
                host: path.as_path(),
                mode: *mode,
                work: None,
            }],
            Mount::Overlay {
                mount_point,
                layers,
            } => layers
                .iter()
                .map(|layer| ResolvedLayer {
                    guest: mount_point.as_path(),
                    host: layer.path(),
                    mode: match layer.kind() {
                        OverlayLayerKind::Upper => AccessMode::ReadWrite,
                        OverlayLayerKind::Lower => AccessMode::ReadOnly,
                    },
                    work: layer.work(),
                })
                .collect(),
        }
    }
}

impl VFS {
    pub fn add_mount(
        &mut self,
        guest_mount_point_path: PathBuf,
        host_mount_target_path: PathBuf,
        mode: MountMode,
    ) {
        let normalized_guest = super::normalize_path(&guest_mount_point_path);
        let normalized_host = super::normalize_path(&host_mount_target_path);
        debug!(
            ?guest_mount_point_path,
            ?normalized_guest,
            ?host_mount_target_path,
            ?normalized_host,
            mode = ?mode,
            "Adding mount"
        );

        if let Some(pos) = self
            .mounts
            .iter()
            .position(|m| m.mount.mount_point() == normalized_guest)
        {
            let existing = &mut self.mounts[pos];
            match (&mut existing.mount, mode) {
                (Mount::Overlay { layers, .. }, MountMode::ReadOnly) => {
                    layers.push(OverlayLayer::Lower {
                        path: normalized_host,
                    });
                }
                (Mount::Overlay { layers, .. }, MountMode::ReadWrite) => {
                    layers.push(OverlayLayer::Upper {
                        path: normalized_host,
                        work: None,
                    });
                }
                (Mount::Overlay { layers, .. }, MountMode::WorkDir) => {
                    if let Some(OverlayLayer::Upper { work, .. }) = layers
                        .iter_mut()
                        .rfind(|l| matches!(l, OverlayLayer::Upper { .. }))
                    {
                        *work = Some(normalized_host);
                    } else {
                        panic!(
                            "internal invariant violated: WorkDir mount ({:?} -> {:?}) has no \
                             preceding upper layer. This should have been caught by CLI \
                             validation in build_vfs_and_workdir.",
                            normalized_guest, normalized_host,
                        );
                    }
                }
                (other, legacy_mode) => {
                    let mut layers = match other {
                        Mount::Identity { mount_point, mode } => vec![match mode {
                            AccessMode::ReadOnly => OverlayLayer::Lower {
                                path: mount_point.clone(),
                            },
                            _ => OverlayLayer::Upper {
                                path: mount_point.clone(),
                                work: None,
                            },
                        }],
                        Mount::Bind {
                            mount_point: _,
                            path,
                            mode,
                        } => vec![match mode {
                            AccessMode::ReadOnly => OverlayLayer::Lower { path: path.clone() },
                            _ => OverlayLayer::Upper {
                                path: path.clone(),
                                work: None,
                            },
                        }],
                        Mount::Overlay { .. } => unreachable!(),
                    };
                    match legacy_mode {
                        MountMode::ReadOnly => {
                            layers.push(OverlayLayer::Lower {
                                path: normalized_host,
                            });
                        }
                        MountMode::ReadWrite => {
                            layers.push(OverlayLayer::Upper {
                                path: normalized_host,
                                work: None,
                            });
                        }
                        MountMode::WorkDir => {
                            if let Some(OverlayLayer::Upper { work, .. }) = layers
                                .iter_mut()
                                .rfind(|l| matches!(l, OverlayLayer::Upper { .. }))
                            {
                                *work = Some(normalized_host);
                            } else {
                                panic!(
                                    "internal invariant violated: WorkDir mount ({:?} -> {:?}) \
                                     has no preceding upper layer. This should have been caught \
                                     by CLI validation in build_vfs_and_workdir.",
                                    normalized_guest, normalized_host,
                                );
                            }
                        }
                    }
                    existing.mount = Mount::Overlay {
                        mount_point: normalized_guest.clone(),
                        layers,
                    };
                }
            }
        } else {
            let mount = match mode {
                MountMode::ReadOnly => {
                    if normalized_guest == normalized_host {
                        Mount::Identity {
                            mount_point: normalized_guest.clone(),
                            mode: AccessMode::ReadOnly,
                        }
                    } else {
                        Mount::Bind {
                            mount_point: normalized_guest.clone(),
                            path: normalized_host,
                            mode: AccessMode::ReadOnly,
                        }
                    }
                }
                MountMode::ReadWrite | MountMode::WorkDir => {
                    if normalized_guest == normalized_host {
                        Mount::Identity {
                            mount_point: normalized_guest.clone(),
                            mode: AccessMode::ReadWrite,
                        }
                    } else {
                        Mount::Bind {
                            mount_point: normalized_guest.clone(),
                            path: normalized_host,
                            mode: AccessMode::ReadWrite,
                        }
                    }
                }
            };
            self.mounts.push(MountEntry { mount });
        }

        // Add all ancestors of the guest path to the ancestor cache
        let mut ancestor = normalized_guest;
        while ancestor.pop() {
            if ancestor == Path::new("/") || ancestor.as_os_str().is_empty() {
                break;
            }

            self.mount_ancestors.insert(ancestor.clone());
        }
    }

    /// Check if a guest path is within any mount stack (i.e., it's a
    /// virtualized path)
    pub fn is_path_in_mount_stack(&self, guest_path: &Path) -> bool {
        self.find_mount_stack(guest_path).is_some()
    }

    /// Check if a guest path is on a read-only mount (no ReadWrite entry in its
    /// mount stack).
    pub fn is_mount_stack_read_only(&self, guest_path: &Path) -> bool {
        let Some((_prefix, stack)) = self.find_mount_stack(guest_path) else {
            return false;
        };
        !stack.iter().any(|m| m.has_writable_layer())
    }

    /// Check if a guest path IS a mount point (exact match).
    pub fn is_path_mount_point(&self, guest_path: &Path) -> bool {
        self.mounts
            .iter()
            .any(|m| m.mount.mount_point() == guest_path)
    }

    /// Checks if a path is an ancestor of any mount point (regardless of
    /// whether the path exists). This is used to block operations like
    /// rmdir/rename on mount ancestors, matching Linux EBUSY semantics.
    ///
    /// Note: Root ("/") is handled specially - it returns true explicitly
    /// rather than being stored in the mount_ancestors set, since we don't
    /// add root to avoid polluting the cache.
    pub fn is_ancestor_of_mount(&self, guest_path: &Path) -> bool {
        // Root "/" is only a virtual ancestor if there are actual mounts defined.
        // For transparent passthrough (no mounts), "/" should pass through to host.
        if guest_path == Path::new("/") {
            return !self.mounts.is_empty();
        }

        // A path is only a proper ancestor of a mount if it's strictly shorter
        // than the mount point. For example, /home is an ancestor of /home/user,
        // but /home/user is NOT an ancestor of /home/user (it's the mount point
        // itself).
        if self.mount_ancestors.contains(guest_path) {
            return true;
        }

        for m in &self.mounts {
            let mp = m.mount.mount_point();
            if mp.starts_with(guest_path)
                && mp.components().count() > guest_path.components().count()
            {
                return true;
            }
        }
        false
    }

    #[tracing::instrument(level = tracing::Level::TRACE, skip(self))]
    pub fn find_mount_stack(&self, guest_path: &Path) -> Option<(PathBuf, Vec<&MountEntry>)> {
        trace!(available_mounts = self.mounts.len(), "Available mounts");
        for (i, m) in self.mounts.iter().enumerate() {
            trace!(
                mount_index = i,
                guest_path = ?m.mount.mount_point(),
                "Mount info"
            );
        }

        let mut best_prefix: Option<PathBuf> = None;
        for (idx, m) in self.mounts.iter().enumerate() {
            // Only match if guest_path is AT or UNDER the mount point
            // (not just sharing a common prefix like /tmp/a vs /tmp/alice)

            let mp = m.mount.mount_point();
            let is_under_mount = if guest_path == mp {
                // Exact match - this path IS the mount point
                true
            } else if guest_path.starts_with(mp) {
                // Subpath match - ensure the next character is "/" to avoid /tmp/a matching
                // /tmp/alice e.g., /tmp/alice should NOT match /tmp/alice-bob
                // For root mount ("/"), always match subpaths
                if mp.as_os_str().len() == 1 {
                    // Mount is root "/", so any path under "/" is under this mount
                    true
                } else {
                    let mount_len = mp.as_os_str().len();
                    let guest_str = guest_path.as_os_str();
                    if mount_len < guest_str.len() {
                        let next_char = guest_str.as_bytes().get(mount_len).copied();
                        next_char == Some(b'/')
                    } else {
                        true
                    }
                }
            } else {
                false
            };

            if is_under_mount {
                trace!(
                    mount_index = idx,
                    mount_path = ?mp,
                    "Match found"
                );
                match &best_prefix {
                    None => best_prefix = Some(mp.to_path_buf()),
                    Some(best) => {
                        if mp.components().count() > best.components().count() {
                            best_prefix = Some(mp.to_path_buf());
                        }
                    }
                }
            } else {
                trace!(
                    mount_index = idx,
                    mount_path = ?mp,
                    "No match"
                );
            }
        }

        if let Some(prefix) = best_prefix {
            let stack: Vec<_> = self
                .mounts
                .iter()
                .filter(|m| m.mount.mount_point() == prefix)
                .collect();
            trace!(
                prefix = ?prefix,
                stack_len = stack.len(),
                "Mount stack matches"
            );
            Some((prefix, stack))
        } else {
            debug!(?guest_path, "No mount stack matches");
            None
        }
    }

    /// Finds the nearest `ReadWrite` upper layer positioned at or above a given
    /// lower layer target path (`start_host`), scanning forwards (upwards)
    /// in the mount stack.
    ///
    /// This is used to route copy-ups and create whiteouts in the correct
    /// capturing layer in multi-overlay layer setups.
    /// Checks if a path is a "virtual ancestor" of any mount point.
    pub fn is_virtual_ancestor(&self, guest_path: &Path) -> bool {
        self.is_ancestor_of_mount(guest_path)
    }

    /// Checks if there's a writable mount point at or below the given guest
    /// path. This is used to determine if writes to virtual ancestors
    /// should be allowed.
    pub fn has_writable_mount_below(&self, guest_path: &Path) -> bool {
        for m in &self.mounts {
            if m.has_writable_layer() {
                let mp = m.mount.mount_point();
                if mp.starts_with(guest_path) || guest_path == Path::new("/") {
                    return true;
                }
            }
        }
        false
    }

    /// Strips a suffix path from a host path by removing the same number of
    /// Normal components from the end. Counts only Normal components (not
    /// RootDir), so both absolute and relative suffixes work correctly.
    /// Example: strip_suffix_path("/host/upper/b", "b") = "/host/upper"
    pub(crate) fn strip_suffix_path(host_path: &Path, suffix: &Path) -> PathBuf {
        use std::path::Component;
        let suffix_components = suffix
            .components()
            .filter(|c| matches!(c, Component::Normal(_)))
            .count();
        let mut result = host_path.to_path_buf();
        for _ in 0..suffix_components {
            result = result.parent().unwrap_or(&result).to_path_buf();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    // ── AccessMode ──────────────────────────────────────────────

    #[test]
    fn test_access_mode_is_writable() {
        assert!(AccessMode::ReadWrite.is_writable());
        assert!(AccessMode::DefaultReadWrite.is_writable());
        assert!(!AccessMode::ReadOnly.is_writable());
    }

    #[test]
    fn test_access_mode_is_readonly() {
        assert!(AccessMode::ReadOnly.is_readonly());
        assert!(!AccessMode::ReadWrite.is_readonly());
        assert!(!AccessMode::DefaultReadWrite.is_readonly());
    }

    // ── OverlayLayerKind ────────────────────────────────────────

    #[test]
    fn test_overlay_layer_kind_variants() {
        assert_eq!(OverlayLayerKind::Lower as isize, 0);
        assert_eq!(OverlayLayerKind::Upper as isize, 1);
    }

    // ── OverlayLayer ────────────────────────────────────────────

    #[test]
    fn test_overlay_layer_lower() {
        let layer = OverlayLayer::Lower {
            path: PathBuf::from("/lower"),
        };
        assert_eq!(layer.path(), Path::new("/lower"));
        assert_eq!(layer.kind(), OverlayLayerKind::Lower);
        assert_eq!(layer.work(), None);
    }

    #[test]
    fn test_overlay_layer_upper_no_work() {
        let layer = OverlayLayer::Upper {
            path: PathBuf::from("/upper"),
            work: None,
        };
        assert_eq!(layer.path(), Path::new("/upper"));
        assert_eq!(layer.kind(), OverlayLayerKind::Upper);
        assert_eq!(layer.work(), None);
    }

    #[test]
    fn test_overlay_layer_upper_with_work() {
        let layer = OverlayLayer::Upper {
            path: PathBuf::from("/upper"),
            work: Some(PathBuf::from("/work")),
        };
        assert_eq!(layer.path(), Path::new("/upper"));
        assert_eq!(layer.kind(), OverlayLayerKind::Upper);
        assert_eq!(layer.work(), Some(Path::new("/work")));
    }

    // ── Mount ───────────────────────────────────────────────────

    #[test]
    fn test_mount_identity_mount_point() {
        let m = Mount::Identity {
            mount_point: PathBuf::from("/mnt"),
            mode: AccessMode::ReadOnly,
        };
        assert_eq!(m.mount_point(), Path::new("/mnt"));
    }

    #[test]
    fn test_mount_bind_mount_point() {
        let m = Mount::Bind {
            mount_point: PathBuf::from("/guest"),
            path: PathBuf::from("/host"),
            mode: AccessMode::ReadWrite,
        };
        assert_eq!(m.mount_point(), Path::new("/guest"));
    }

    #[test]
    fn test_mount_overlay_mount_point() {
        let m = Mount::Overlay {
            mount_point: PathBuf::from("/overlay"),
            layers: vec![],
        };
        assert_eq!(m.mount_point(), Path::new("/overlay"));
    }

    // ── MountEntry ──────────────────────────────────────────────

    fn entry(mount: Mount) -> MountEntry {
        MountEntry { mount }
    }

    #[test]
    fn test_has_writable_layer_identity_ro() {
        assert!(
            !entry(Mount::Identity {
                mount_point: PathBuf::from("/p"),
                mode: AccessMode::ReadOnly,
            })
            .has_writable_layer()
        );
    }

    #[test]
    fn test_has_writable_layer_identity_rw() {
        assert!(
            entry(Mount::Identity {
                mount_point: PathBuf::from("/p"),
                mode: AccessMode::ReadWrite,
            })
            .has_writable_layer()
        );
    }

    #[test]
    fn test_has_writable_layer_identity_default_rw() {
        assert!(
            entry(Mount::Identity {
                mount_point: PathBuf::from("/p"),
                mode: AccessMode::DefaultReadWrite,
            })
            .has_writable_layer()
        );
    }

    #[test]
    fn test_has_writable_layer_bind_ro() {
        assert!(
            !entry(Mount::Bind {
                mount_point: PathBuf::from("/p"),
                path: PathBuf::from("/h"),
                mode: AccessMode::ReadOnly,
            })
            .has_writable_layer()
        );
    }

    #[test]
    fn test_has_writable_layer_bind_rw() {
        assert!(
            entry(Mount::Bind {
                mount_point: PathBuf::from("/p"),
                path: PathBuf::from("/h"),
                mode: AccessMode::ReadWrite,
            })
            .has_writable_layer()
        );
    }

    #[test]
    fn test_has_writable_layer_overlay_only_lower() {
        assert!(
            !entry(Mount::Overlay {
                mount_point: PathBuf::from("/p"),
                layers: vec![OverlayLayer::Lower {
                    path: PathBuf::from("/lo")
                }],
            })
            .has_writable_layer()
        );
    }

    #[test]
    fn test_has_writable_layer_overlay_with_upper() {
        assert!(
            entry(Mount::Overlay {
                mount_point: PathBuf::from("/p"),
                layers: vec![
                    OverlayLayer::Lower {
                        path: PathBuf::from("/lo")
                    },
                    OverlayLayer::Upper {
                        path: PathBuf::from("/up"),
                        work: None,
                    },
                ],
            })
            .has_writable_layer()
        );
    }

    // ── ResolveLayers ───────────────────────────────────────────

    #[test]
    fn test_resolve_layers_identity_rw() {
        let e = entry(Mount::Identity {
            mount_point: PathBuf::from("/id"),
            mode: AccessMode::ReadWrite,
        });
        let layers = e.resolve_layers();
        assert_eq!(layers.len(), 1);
        assert_eq!(layers[0].guest, Path::new("/id"));
        assert_eq!(layers[0].host, Path::new("/id"));
        assert_eq!(layers[0].mode, AccessMode::ReadWrite);
        assert_eq!(layers[0].work, None);
    }

    #[test]
    fn test_resolve_layers_identity_ro() {
        let e = entry(Mount::Identity {
            mount_point: PathBuf::from("/id"),
            mode: AccessMode::ReadOnly,
        });
        let layers = e.resolve_layers();
        assert_eq!(layers.len(), 1);
        assert_eq!(layers[0].mode, AccessMode::ReadOnly);
    }

    #[test]
    fn test_resolve_layers_bind_rw() {
        let e = entry(Mount::Bind {
            mount_point: PathBuf::from("/g"),
            path: PathBuf::from("/h"),
            mode: AccessMode::ReadWrite,
        });
        let layers = e.resolve_layers();
        assert_eq!(layers.len(), 1);
        assert_eq!(layers[0].guest, Path::new("/g"));
        assert_eq!(layers[0].host, Path::new("/h"));
        assert_eq!(layers[0].mode, AccessMode::ReadWrite);
        assert_eq!(layers[0].work, None);
    }

    #[test]
    fn test_resolve_layers_bind_ro() {
        let e = entry(Mount::Bind {
            mount_point: PathBuf::from("/g"),
            path: PathBuf::from("/h"),
            mode: AccessMode::ReadOnly,
        });
        let layers = e.resolve_layers();
        assert_eq!(layers.len(), 1);
        assert_eq!(layers[0].mode, AccessMode::ReadOnly);
    }

    #[test]
    fn test_resolve_layers_overlay_mixed() {
        let e = entry(Mount::Overlay {
            mount_point: PathBuf::from("/o"),
            layers: vec![
                OverlayLayer::Lower {
                    path: PathBuf::from("/lo1"),
                },
                OverlayLayer::Lower {
                    path: PathBuf::from("/lo2"),
                },
                OverlayLayer::Upper {
                    path: PathBuf::from("/up"),
                    work: Some(PathBuf::from("/wk")),
                },
            ],
        });
        let layers = e.resolve_layers();
        assert_eq!(layers.len(), 3);
        assert_eq!(layers[0].guest, Path::new("/o"));
        assert_eq!(layers[0].host, Path::new("/lo1"));
        assert_eq!(layers[0].mode, AccessMode::ReadOnly);
        assert_eq!(layers[0].work, None);

        assert_eq!(layers[1].host, Path::new("/lo2"));
        assert_eq!(layers[1].mode, AccessMode::ReadOnly);

        assert_eq!(layers[2].host, Path::new("/up"));
        assert_eq!(layers[2].mode, AccessMode::ReadWrite);
        assert_eq!(layers[2].work, Some(Path::new("/wk")));
    }

    // ── FindMountStack ──────────────────────────────────────────

    fn vfs_with(mounts: Vec<MountEntry>) -> VFS {
        let stats = std::sync::Arc::new(std::cell::RefCell::new(
            crate::tracer::stats::ProgramStats::default(),
        ));
        let mut vfs = VFS::new(stats);
        vfs.mounts = mounts;
        vfs
    }

    #[test]
    fn test_find_mount_stack_no_mounts() {
        let vfs = vfs_with(vec![]);
        assert!(vfs.find_mount_stack(Path::new("/")).is_none());
    }

    #[test]
    fn test_find_mount_stack_exact_match() {
        let vfs = vfs_with(vec![entry(Mount::Identity {
            mount_point: PathBuf::from("/mnt"),
            mode: AccessMode::ReadOnly,
        })]);
        let (prefix, stack) = vfs.find_mount_stack(Path::new("/mnt")).unwrap();
        assert_eq!(prefix, Path::new("/mnt"));
        assert_eq!(stack.len(), 1);
    }

    #[test]
    fn test_find_mount_stack_subpath_match() {
        let vfs = vfs_with(vec![entry(Mount::Identity {
            mount_point: PathBuf::from("/mnt"),
            mode: AccessMode::ReadOnly,
        })]);
        let (prefix, stack) = vfs.find_mount_stack(Path::new("/mnt/file")).unwrap();
        assert_eq!(prefix, Path::new("/mnt"));
        assert_eq!(stack.len(), 1);
    }

    #[test]
    fn test_find_mount_stack_no_match() {
        let vfs = vfs_with(vec![entry(Mount::Identity {
            mount_point: PathBuf::from("/mnt"),
            mode: AccessMode::ReadOnly,
        })]);
        assert!(vfs.find_mount_stack(Path::new("/other")).is_none());
    }

    #[test]
    fn test_find_mount_stack_prefix_mismatch() {
        // /tmp/a should NOT match /tmp/alice
        let vfs = vfs_with(vec![entry(Mount::Identity {
            mount_point: PathBuf::from("/tmp/a"),
            mode: AccessMode::ReadOnly,
        })]);
        assert!(vfs.find_mount_stack(Path::new("/tmp/alice")).is_none());
    }

    #[test]
    fn test_find_mount_stack_root_mount() {
        let vfs = vfs_with(vec![entry(Mount::Identity {
            mount_point: PathBuf::from("/"),
            mode: AccessMode::ReadOnly,
        })]);
        let (prefix, stack) = vfs.find_mount_stack(Path::new("/anything")).unwrap();
        assert_eq!(prefix, Path::new("/"));
        assert_eq!(stack.len(), 1);
    }

    #[test]
    fn test_find_mount_stack_longest_prefix_wins() {
        let vfs = vfs_with(vec![
            entry(Mount::Identity {
                mount_point: PathBuf::from("/"),
                mode: AccessMode::ReadOnly,
            }),
            entry(Mount::Identity {
                mount_point: PathBuf::from("/mnt"),
                mode: AccessMode::ReadWrite,
            }),
        ]);
        let (prefix, stack) = vfs.find_mount_stack(Path::new("/mnt/file")).unwrap();
        assert_eq!(prefix, Path::new("/mnt"));
        // stack includes all mounts at /mnt (only one in this case)
        assert_eq!(stack.len(), 1);
    }

    // ── Misc VFS helpers ────────────────────────────────────────

    #[test]
    fn test_is_path_mount_point() {
        let vfs = vfs_with(vec![entry(Mount::Identity {
            mount_point: PathBuf::from("/mnt"),
            mode: AccessMode::ReadOnly,
        })]);
        assert!(vfs.is_path_mount_point(Path::new("/mnt")));
        assert!(!vfs.is_path_mount_point(Path::new("/other")));
    }

    #[test]
    fn test_is_path_in_mount_stack() {
        let vfs = vfs_with(vec![entry(Mount::Identity {
            mount_point: PathBuf::from("/mnt"),
            mode: AccessMode::ReadOnly,
        })]);
        assert!(vfs.is_path_in_mount_stack(Path::new("/mnt/file")));
        assert!(!vfs.is_path_in_mount_stack(Path::new("/other")));
    }

    #[test]
    fn test_is_mount_stack_read_only() {
        let vfs_ro = vfs_with(vec![entry(Mount::Identity {
            mount_point: PathBuf::from("/p"),
            mode: AccessMode::ReadOnly,
        })]);
        assert!(vfs_ro.is_mount_stack_read_only(Path::new("/p")));

        let vfs_rw = vfs_with(vec![entry(Mount::Identity {
            mount_point: PathBuf::from("/p"),
            mode: AccessMode::ReadWrite,
        })]);
        assert!(!vfs_rw.is_mount_stack_read_only(Path::new("/p")));
    }

    #[test]
    fn test_is_mount_stack_read_only_no_mount() {
        let vfs = vfs_with(vec![]);
        assert!(!vfs.is_mount_stack_read_only(Path::new("/p")));
    }

    #[test]
    fn test_is_virtual_ancestor_no_mounts() {
        let vfs = vfs_with(vec![]);
        assert!(!vfs.is_virtual_ancestor(Path::new("/")));
        assert!(!vfs.is_virtual_ancestor(Path::new("/foo")));
    }

    #[test]
    fn test_is_virtual_ancestor_with_mounts() {
        let vfs = vfs_with(vec![entry(Mount::Identity {
            mount_point: PathBuf::from("/mnt/point"),
            mode: AccessMode::ReadOnly,
        })]);
        // Root is a virtual ancestor when mounts exist
        assert!(vfs.is_virtual_ancestor(Path::new("/")));
        // /mnt is an ancestor of /mnt/point
        assert!(vfs.is_virtual_ancestor(Path::new("/mnt")));
        // /mnt/point itself is NOT an ancestor (it's the mount point)
        assert!(!vfs.is_virtual_ancestor(Path::new("/mnt/point")));
        // /other is not related
        assert!(!vfs.is_virtual_ancestor(Path::new("/other")));
    }

    #[test]
    fn test_has_writable_mount_below() {
        let vfs = vfs_with(vec![
            entry(Mount::Identity {
                mount_point: PathBuf::from("/mnt"),
                mode: AccessMode::ReadOnly,
            }),
            entry(Mount::Identity {
                mount_point: PathBuf::from("/mnt/rw"),
                mode: AccessMode::ReadWrite,
            }),
        ]);
        assert!(vfs.has_writable_mount_below(Path::new("/")));
        assert!(vfs.has_writable_mount_below(Path::new("/mnt")));
        assert!(!vfs.has_writable_mount_below(Path::new("/other")));
    }

    #[test]
    fn test_has_writable_mount_below_no_mounts() {
        let vfs = vfs_with(vec![]);
        assert!(!vfs.has_writable_mount_below(Path::new("/")));
    }

    #[test]
    fn test_strip_suffix_path_relative() {
        let result = VFS::strip_suffix_path(Path::new("/host/upper/b"), Path::new("b"));
        assert_eq!(result, Path::new("/host/upper"));
    }

    #[test]
    fn test_strip_suffix_path_absolute() {
        // Absolute suffix (with RootDir) — now works correctly
        let result = VFS::strip_suffix_path(Path::new("/host/upper/b"), Path::new("/b"));
        assert_eq!(result, Path::new("/host/upper"));
    }

    #[test]
    fn test_strip_suffix_path_multiple() {
        let result = VFS::strip_suffix_path(Path::new("/host/upper/a/b"), Path::new("a/b"));
        assert_eq!(result, Path::new("/host/upper"));
    }

    #[test]
    fn test_strip_suffix_path_empty() {
        let result = VFS::strip_suffix_path(Path::new("/host"), Path::new(""));
        assert_eq!(result, Path::new("/host"));
    }
}
