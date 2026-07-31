//! ⚠️ HERE BE DRAGONS ⚠️ — backwards host→guest path mapping.
//!
//! This module exists for ONE purpose: the bootstrap-time recovery of guest
//! paths from host paths when the guest path is genuinely unknowable by
//! forward tracking — the process's original working directory and inherited
//! file descriptors, both of which were created *before* Mirage's fork+exec.
//! It is used exclusively during config/bootstrap (relative mount-point
//! resolution, `resolve_guest_workdir`, `populate_initial_fds`), and the
//! results are cached forever in `ProcessEnvironment` (`cwd`, `fd_paths`,
//! `exe_guest_path`).
//!
//! ## Why you should not use this "normally"
//!
//! Backwards mapping is **heuristic**. A host path does not uniquely identify
//! a guest path — or any guest path at all:
//!
//! - The mapping is not a function: the same host path can be bound into
//!   several guest locations, or produced by several layer combinations of an
//!   overlay. Backwards mapping must guess (newest push wins) which one the
//!   guest actually used; forward tracking *knows*.
//! - A host path may have **no guest name at all**: it is outside every mount,
//!   or shadowed/whiteouted so the candidate no longer resolves.
//! - Backwards mapping cannot distinguish a guest-namespace string from a host
//!   path, so it can silently return plausible-but-wrong answers.
//!
//! The syscall handlers therefore **never** use this module. Guest paths are
//! tracked **forward** instead: `env.fd_paths` (open/openat/creat/dup/
//! bootstrap), `env.exe_guest_path` (exec), symlink payloads (guest-namespace,
//! stored verbatim). See `doc/Known Limitations.md`.
//!
//! ## What to look out for if you really do need it
//!
//! - **Mount table must be static.** The algorithm assumes the mount stack
//!   cannot change after bootstrap. Guests are denied `mount`/`umount2`
//!   (EPERM), so this holds — but do not call these from anywhere that could
//!   observe a mutated stack.
//! - **`find_mount` is newest-wins with no depth preference** (mimics Linux
//!   kernel mount shadowing). A later shallow mount shadows everything beneath
//!   it, and `try_unmap_host_path` candidates must round-trip through the
//!   *same* mount to be accepted.
//! - **Round-trip closure is load-bearing.** `try_mask_host_path` validates
//!   each candidate by resolving it forward through the VFS and unmapping the
//!   result back through the same filesystem to the same candidate. A
//!   same-filesystem check alone produces false positives (see the regression
//!   tests below). Do not weaken this.
//! - **Callers must accept fallback.** `mask_host_path` returns the raw host
//!   path when no faithful guest name exists. Leaking a host path into the
//!   guest namespace is the documented, accepted behavior — but only from
//!   bootstrap-time, cached call sites.
//! - **Bootstrap-only, cached forever.** Never invoke from the hypervisor event
//!   loop or any syscall handler, and never for a path whose guest name could
//!   have been tracked forward.
//!
//! ## Why the per-filesystem unmap impls are NOT here
//!
//! The `try_unmap_host_path` methods on [`Filesystem`] are implemented in
//! `filesystem.rs`, not here. Rust requires a single monolithic `impl
//! Filesystem for X` block per type (splitting it across files fails with
//! E0119), so the dangerous primitives cannot physically co-locate with the
//! stack-level algorithm. They are marked `#[doc(hidden)]` on the trait and
//! their only consumer is this module — treat them as if they lived here.

use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
};

use tracing::debug;

use super::{Intent, Links, VFS};

// ── Stack-level algorithm ─────────────────────────────────────────────────

/// Validated host→guest path conversion returning Option<PathBuf>.
///
/// Iterates mounts in reverse (most recently pushed first). For each
/// matching host layer prefix, it performs a forward resolution
/// (`vfs.resolve(...)`) to verify that the candidate `guest_path` resolves
/// back to a host path matching the same layer. If shadowed or invalid,
/// iteration continues. Returns None if no mount layer matches.
///
/// Backwards resolution is heuristic by nature — it cannot distinguish
/// guest-namespace strings from host paths. Use ONLY where the guest path
/// is genuinely unknowable by forward tracking: bootstrap-time guest cwd
/// and inherited-FD snapshots. Everywhere else, track the guest path
/// forward (`fd_paths`, `exe_guest_path`, guest-space symlink payloads).
pub(in crate::tracer) fn try_mask_host_path(
    vfs: &VFS,
    host_path: impl AsRef<Path>,
) -> Option<PathBuf> {
    let normalized_host = super::normalize_path(host_path);

    debug!(
        ?normalized_host,
        "try_mask_host_path: checking against mounted filesystems"
    );

    for fs in vfs.mount_stack.filesystems.iter().rev() {
        let Some(candidate_guest) = fs.try_unmap_host_path(&normalized_host) else {
            continue;
        };

        // Double-resolve validation: verify candidate_guest resolves through VFS
        // back to a host path that unmaps through the SAME mount to the SAME
        // candidate (round-trip closure). A same-filesystem check alone is not
        // enough: if the candidate is shadowed by a deeper mount whose host
        // backing happens to also be a prefix-match for this mount, the
        // resolved host path can unmap through this mount to a *different*
        // guest path while still returning `Some`. Requiring the unmap to
        // round-trip back to `candidate_guest` rejects that false positive
        // while still accepting legitimate cases (overlay lower candidate
        // resolving to the upper file, intra-mount symlink redirects, etc.).
        if let Ok(res) = vfs.resolve(&candidate_guest, Intent::Read, Links::Stop, Path::new("/"))
            && fs.try_unmap_host_path(&res.host_path).as_deref() == Some(candidate_guest.as_path())
        {
            return Some(candidate_guest);
        }
    }

    None
}

/// Validated host→guest path conversion falling back to host_path if
/// unmapped.
pub(in crate::tracer) fn mask_host_path(vfs: &VFS, host_path: impl AsRef<Path>) -> PathBuf {
    let normalized_host = super::normalize_path(&host_path);
    try_mask_host_path(vfs, &host_path).unwrap_or(normalized_host)
}

/// Resolve the guest working directory from a host path and optional
/// `--workdir` argument.
pub(in crate::tracer) fn resolve_guest_workdir(
    vfs: &VFS,
    host_cwd: &Path,
    work_dir_arg: Option<&OsStr>,
) -> PathBuf {
    let snapped_cwd = if let Some(guest) = try_mask_host_path(vfs, host_cwd) {
        guest
    } else {
        let has_root_mount = vfs
            .mount_stack
            .filesystems
            .iter()
            .any(|m| super::normalize_path(m.mount_point()) == Path::new("/"));
        if has_root_mount {
            PathBuf::from("/")
        } else {
            host_cwd.to_path_buf()
        }
    };

    super::normalize_path(
        work_dir_arg
            .map(|w| snapped_cwd.join(w))
            .unwrap_or(snapped_cwd),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        super::{AccessMode, Mount},
        *,
    };

    #[test]
    fn test_mask_host_path_prefix_safety() {
        let mut vfs = VFS::default();
        vfs.add_mount(
            PathBuf::from("/work"),
            PathBuf::from("/host/work"),
            AccessMode::ReadOnly,
        );

        // Exact match
        assert_eq!(
            mask_host_path(&vfs, Path::new("/host/work")),
            PathBuf::from("/work")
        );
        // Sub-path match
        assert_eq!(
            mask_host_path(&vfs, Path::new("/host/work/file")),
            PathBuf::from("/work/file")
        );
        // Sibling path match (prefix but not component boundary) - SHOULD RETURN HOST
        // PATH
        assert_eq!(
            mask_host_path(&vfs, Path::new("/host/workspace")),
            PathBuf::from("/host/workspace"),
            "Should not match partial component prefix '/host/work' to '/host/workspace'"
        );
    }

    #[test]
    fn test_mask_host_path_best_match() {
        let mut vfs = VFS::default();
        vfs.add_mount(
            PathBuf::from("/"),
            PathBuf::from("/host"),
            AccessMode::ReadOnly,
        );
        vfs.add_mount(
            PathBuf::from("/sub"),
            PathBuf::from("/host/sub"),
            AccessMode::ReadOnly,
        );

        // Should pick /host/sub mapping over /host mapping
        assert_eq!(
            mask_host_path(&vfs, Path::new("/host/sub/file")),
            PathBuf::from("/sub/file")
        );
    }

    #[test]
    fn test_vfs_mask_host_path_overlapping() {
        let mut vfs = VFS::default();
        vfs.add_mount(
            PathBuf::from("/guest/a"),
            PathBuf::from("/host/a"),
            AccessMode::ReadOnly,
        );
        vfs.add_mount(
            PathBuf::from("/guest/a/b"),
            PathBuf::from("/host/a/b"),
            AccessMode::ReadOnly,
        );

        // Should pick the longest host prefix
        assert_eq!(
            mask_host_path(&vfs, Path::new("/host/a/b/c")),
            PathBuf::from("/guest/a/b/c")
        );
        assert_eq!(
            mask_host_path(&vfs, Path::new("/host/a/x")),
            PathBuf::from("/guest/a/x")
        );
    }

    #[test]
    fn test_mask_host_path_newest_mount_wins() {
        let mut vfs = VFS::default();
        vfs.mount_stack.push_last(Mount::Bind {
            mount_point: "/guest/a".into(),
            host: "/host/a".into(),
            mode: Some(AccessMode::ReadOnly),
        });
        vfs.mount_stack.push_last(Mount::Bind {
            mount_point: "/guest/b".into(),
            host: "/host/a".into(),
            mode: Some(AccessMode::ReadWrite),
        });
        assert_eq!(
            mask_host_path(&vfs, Path::new("/host/a/file")),
            PathBuf::from("/guest/b/file"),
        );
    }

    #[test]
    fn test_mask_host_path_shallow_host_shadows_when_pushed_later() {
        let mut vfs = VFS::default();
        vfs.mount_stack.push_last(Mount::Bind {
            mount_point: "/deep".into(),
            host: "/host/a/b".into(),
            mode: Some(AccessMode::ReadOnly),
        });
        vfs.mount_stack.push_last(Mount::Bind {
            mount_point: "/root".into(),
            host: "/host".into(),
            mode: Some(AccessMode::ReadOnly),
        });
        assert_eq!(
            mask_host_path(&vfs, Path::new("/host/a/b/file")),
            PathBuf::from("/root/a/b/file"),
        );
    }

    #[test]
    fn test_mask_host_path_no_match_returns_original() {
        let vfs = VFS::default();
        assert_eq!(
            mask_host_path(&vfs, Path::new("/some/random/path")),
            PathBuf::from("/some/random/path"),
        );
    }

    /// Regression test for a real bug in the double-resolve validation: it used
    /// to check only that the forward-resolved host path unmaps through the
    /// *same filesystem* (`try_unmap_host_path(..).is_some()`), not that it
    /// round-trips back to the *same candidate*. That's insufficient when a
    /// candidate is shadowed by a deeper-in-guest-space, newer mount whose host
    /// backing happens to be a sub-path of the candidate's source mount's host
    /// backing.
    ///
    /// Mount table (push order, oldest → newest):
    ///   M2: /c      -> /base          (unrelated alternate route to /base)
    ///   M:  /a      -> /base
    ///   M': /a/sub  -> /base/other    (shadows the /a/sub subtree entirely)
    ///
    /// `find_mount` is newest-wins with no depth preference (matches real mount
    /// shadowing semantics), so guest path `/a/sub/*` is served exclusively by
    /// M' once it's mounted — M's own `/a/sub/*` is unreachable.
    ///
    /// Query host path `/base/sub/f`:
    ///   - M's candidate `/a/sub/f` forward-resolves through M' (which shadows
    ///     `/a/sub`) to `/base/other/f` — a DIFFERENT file. The old "same
    ///     filesystem" check accepted this anyway, because `/base/other` is a
    ///     sub-path of M's own host base `/base`. WRONG.
    ///   - The real, round-tripping name is `/c/sub/f`, reached via M2, which
    ///     shares M's host base but isn't shadowed by M'.
    #[test]
    fn test_mask_host_path_round_trip_closure_rejects_shadowed_false_positive() {
        let mut vfs = VFS::default();
        vfs.mount_stack.push_last(Mount::Bind {
            mount_point: "/c".into(),
            host: "/base".into(),
            mode: Some(AccessMode::ReadOnly),
        });
        vfs.mount_stack.push_last(Mount::Bind {
            mount_point: "/a".into(),
            host: "/base".into(),
            mode: Some(AccessMode::ReadOnly),
        });
        vfs.mount_stack.push_last(Mount::Bind {
            mount_point: "/a/sub".into(),
            host: "/base/other".into(),
            mode: Some(AccessMode::ReadOnly),
        });

        assert_eq!(
            mask_host_path(&vfs, Path::new("/base/sub/f")),
            PathBuf::from("/c/sub/f"),
            "Should find the real round-tripping name via M2, not the false \
             positive '/a/sub/f' (which actually names '/base/other/f' once \
             M' shadows '/a/sub')",
        );
    }

    /// A shadowed sub-path with a genuinely *disjoint* host backing has no
    /// faithful guest name at all (the content is unreachable through any
    /// mount) — `mask_host_path` must fall back to the raw, unvirtualized
    /// host path rather than inventing a name.
    ///
    /// Mount table (push order, oldest → newest):
    ///   A: /work       -> /work_host
    ///   B: /work/cache -> /cache_host   (disjoint host backing, shadows a
    ///                                     subtree of A)
    #[test]
    fn test_mask_host_path_unreachable_shadowed_subpath_falls_back_to_raw() {
        let mut vfs = VFS::default();
        vfs.mount_stack.push_last(Mount::Bind {
            mount_point: "/work".into(),
            host: "/work_host".into(),
            mode: Some(AccessMode::ReadOnly),
        });
        vfs.mount_stack.push_last(Mount::Bind {
            mount_point: "/work/cache".into(),
            host: "/cache_host".into(),
            mode: Some(AccessMode::ReadOnly),
        });

        // /work_host/cache/f lives inside A's backing, at the exact sub-path
        // that B shadows in guest space. No guest path reaches it.
        assert_eq!(
            mask_host_path(&vfs, Path::new("/work_host/cache/f")),
            PathBuf::from("/work_host/cache/f"),
            "Unreachable content should fall back to the raw host path",
        );
    }
}
