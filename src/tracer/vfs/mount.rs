use std::{
    fs::File,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::Arc,
};

use tracing::{debug, trace};

use super::{MountEntry, MountMode, VFS};

impl VFS {
    pub fn add_mount(
        &mut self,
        guest_mount_point_path: PathBuf,
        host_mount_target_path: PathBuf,
        mode: MountMode,
        anchor: Option<Arc<File>>,
    ) {
        let normalized_guest_mount_point = super::normalize_path(&guest_mount_point_path);
        let normalized_host_mount_target = super::normalize_path(&host_mount_target_path);
        debug!(
            ?guest_mount_point_path,
            ?normalized_guest_mount_point,
            ?host_mount_target_path,
            ?normalized_host_mount_target,
            mode = ?mode,
            "Adding mount"
        );
        self.mounts.push(MountEntry {
            guest_mount_point_path: normalized_guest_mount_point.clone(),
            host_mount_target_path: normalized_host_mount_target,
            mode,
            anchor,
        });

        // Add all ancestors of the guest path to the ancestor cache
        // Note: we don't cache "/" or empty paths because is_ancestor_of_mount()
        // handles root specially
        let mut ancestor = normalized_guest_mount_point;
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
        !stack.iter().any(|m| m.mode == MountMode::ReadWrite)
    }

    /// Check if a guest path IS a mount point (exact match).
    pub fn is_path_mount_point(&self, guest_path: &Path) -> bool {
        self.mounts
            .iter()
            .any(|m| m.guest_mount_point_path == guest_path)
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
            if m.guest_mount_point_path.starts_with(guest_path)
                && m.guest_mount_point_path.components().count() > guest_path.components().count()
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
            trace!(mount_index = i, guest_path = ?m.guest_mount_point_path, "Mount info");
        }

        let mut best_prefix: Option<PathBuf> = None;
        for (idx, m) in self.mounts.iter().enumerate() {
            // Only match if guest_path is AT or UNDER the mount point
            // (not just sharing a common prefix like /tmp/a vs /tmp/alice)
            let is_under_mount = if guest_path == m.guest_mount_point_path {
                // Exact match - this path IS the mount point
                true
            } else if guest_path.starts_with(&m.guest_mount_point_path) {
                // Subpath match - ensure the next character is "/" to avoid /tmp/a matching
                // /tmp/alice e.g., /tmp/alice should NOT match /tmp/alice-bob
                // For root mount ("/"), always match subpaths
                if m.guest_mount_point_path.as_os_str().len() == 1 {
                    // Mount is root "/", so any path under "/" is under this mount
                    true
                } else {
                    let mount_len = m.guest_mount_point_path.as_os_str().len();
                    let guest_str = guest_path.as_os_str();
                    if mount_len < guest_str.len() {
                        let next_char = guest_str.as_bytes().get(mount_len).copied();
                        next_char == Some(b'/')
                    } else {
                        true // Exact match handled above
                    }
                }
            } else {
                false
            };

            if is_under_mount {
                trace!(mount_index = idx, mount_path = ?m.guest_mount_point_path, "Match found");
                match &best_prefix {
                    None => best_prefix = Some(m.guest_mount_point_path.clone()),
                    Some(best) => {
                        if m.guest_mount_point_path.components().count() > best.components().count()
                        {
                            best_prefix = Some(m.guest_mount_point_path.clone());
                        }
                    }
                }
            } else {
                trace!(mount_index = idx, mount_path = ?m.guest_mount_point_path, "No match");
            }
        }

        if let Some(prefix) = best_prefix {
            let stack: Vec<_> = self
                .mounts
                .iter()
                .filter(|m| m.guest_mount_point_path == prefix)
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

    pub fn find_upper_mount(&self, guest_path: &Path) -> Option<&MountEntry> {
        self.find_mount_stack(guest_path).and_then(|(_, stack)| {
            stack
                .iter()
                .rfind(|m| m.mode == MountMode::ReadWrite)
                .copied()
        })
    }

    /// Checks if a path is a "virtual ancestor" of any mount point.
    pub fn is_virtual_ancestor(&self, guest_path: &Path) -> bool {
        self.is_ancestor_of_mount(guest_path)
    }

    /// Checks if there's a writable mount point at or below the given guest
    /// path. This is used to determine if writes to virtual ancestors
    /// should be allowed.
    pub fn has_writable_mount_below(&self, guest_path: &Path) -> bool {
        for m in &self.mounts {
            if m.mode == MountMode::ReadWrite {
                // Check if mount's guest path is at or below guest_path
                if m.guest_mount_point_path.starts_with(guest_path) || guest_path == Path::new("/")
                {
                    return true;
                }
            }
        }
        false
    }

    /// Strips a suffix path from a host path by removing the same number of
    /// components. For example: strip_suffix_path("/host/upper/b", "/b") =
    /// "/host/upper"
    pub(crate) fn strip_suffix_path(host_path: &Path, suffix: &Path) -> PathBuf {
        let suffix_components = suffix.components().count();
        let mut result = host_path.to_path_buf();
        for _ in 0..suffix_components {
            result = result.parent().unwrap_or(&result).to_path_buf();
        }
        result
    }
}
