//! Pure virtual `cgroup2` filesystem (`Mount::Cgroup2`, `-m /sys/fs/cgroup:cgroup2`).
//!
//! Backed by an ephemeral host temporary directory (`mirage-cgroup2-*`, deleted
//! when the last handle owning the VFS drops). Each cgroup directory is seeded
//! with standard `cgroup.*` control files (`cgroup.controllers`,
//! `cgroup.subtree_control`, `cgroup.procs`, `cgroup.threads`, `cgroup.events`,
//! `cgroup.type`, `cgroup.stat`, `cgroup.freeze`, `cgroup.kill`,
//! `cgroup.max.depth`, `cgroup.max.descendants`) so `systemd`, OpenRC, and
//! container tooling can create scopes/slices and migrate processes without
//! touching host cgroups.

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

/// Standard `cgroup2` interface files seeded into the root and every child
/// cgroup directory.
pub(crate) const CGROUP_CONTROL_FILES: &[(&str, &str)] = &[
    ("cgroup.controllers", ""),
    ("cgroup.subtree_control", ""),
    ("cgroup.procs", ""),
    ("cgroup.threads", ""),
    ("cgroup.events", "populated 0\nfrozen 0\n"),
    ("cgroup.type", "domain\n"),
    ("cgroup.stat", "nr_descendants 0\nnr_dying_descendants 0\n"),
    ("cgroup.freeze", "0\n"),
    ("cgroup.kill", ""),
    ("cgroup.max.depth", "max\n"),
    ("cgroup.max.descendants", "max\n"),
];

/// Returns `true` if `name` is one of the seeded `cgroup.*` control files.
pub(crate) fn is_cgroup_control_file(name: &str) -> bool {
    CGROUP_CONTROL_FILES.iter().any(|(n, _)| *n == name)
}

/// Seeds the standard `cgroup.*` control files into `host_dir` (creating only
/// missing files so existing contents are preserved).
pub(crate) fn seed_cgroup_dir(host_dir: &Path) -> io::Result<()> {
    for &(name, contents) in CGROUP_CONTROL_FILES {
        let p = host_dir.join(name);
        if p.symlink_metadata().is_err() {
            fs::write(&p, contents)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o644));
            }
        }
    }
    Ok(())
}

/// Verifies `host_dir` contains only seeded `cgroup.*` control files (no child
/// subdirectories or non-control entries), returning `ENOTEMPTY` otherwise.
pub(crate) fn collect_cgroup_control_files_for_rmdir(host_dir: &Path) -> io::Result<Vec<PathBuf>> {
    let entries = fs::read_dir(host_dir)?;
    let mut to_remove = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let meta = entry.file_type()?;
        if meta.is_dir() {
            return Err(io::Error::from_raw_os_error(libc::ENOTEMPTY));
        }
        let Some(name_str) = name.to_str() else {
            return Err(io::Error::from_raw_os_error(libc::ENOTEMPTY));
        };
        if !is_cgroup_control_file(name_str) {
            return Err(io::Error::from_raw_os_error(libc::ENOTEMPTY));
        }
        to_remove.push(entry.path());
    }
    Ok(to_remove)
}

/// Removes the given seeded `cgroup.*` control files from disk so `rmdir` can
/// remove an otherwise empty cgroup directory.
pub(crate) fn remove_cgroup_control_files(to_remove: &[PathBuf]) -> io::Result<()> {
    for path in to_remove {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Removes seeded `cgroup.*` control files from `host_dir` so `rmdir` can
/// remove an otherwise empty cgroup directory. Returns `ENOTEMPTY` if any child
/// subdirectory or non-control entry remains.
#[cfg(test)]
pub(crate) fn clean_cgroup_dir_for_rmdir(host_dir: &Path) -> io::Result<()> {
    let files = collect_cgroup_control_files_for_rmdir(host_dir)?;
    remove_cgroup_control_files(&files)
}

/// Formats a normalized relative cgroup path (always starting with `/`, no
/// trailing slash except for `"/"`).
pub(crate) fn canonical_cgroup_rel_path(sub_path: &Path) -> PathBuf {
    let norm = normalize_path(Path::new("/").join(sub_path));
    if norm.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        norm
    }
}

/// Purely virtual unified `cgroup2` hierarchy (`Mount::Cgroup2`,
/// `-m /sys/fs/cgroup:cgroup2`).
#[derive(Clone, Debug)]
pub(in crate::tracer::vfs) struct Cgroup2Filesystem {
    /// Immutable `Mount::Cgroup2` origin.
    pub origin: Mount,
    /// Resolved host backing directory (ephemeral tempdir with TOCTOU anchor).
    resolved_host: AnchoredPath,
    /// Resolved access mode (`ReadWrite` unless mounted `MS_RDONLY`).
    resolved_mode: AccessMode,
    /// Ephemeral host directory backing this cgroup hierarchy.
    owned_temp_dir: Option<Arc<TempDir>>,
}

impl Cgroup2Filesystem {
    pub(in crate::tracer::vfs) fn new(mount_point: PathBuf) -> Self {
        Self {
            origin: Mount::Cgroup2 { mount_point },
            resolved_host: AnchoredPath::new(PathBuf::new()),
            resolved_mode: AccessMode::ReadWrite,
            owned_temp_dir: None,
        }
    }

    pub(in crate::tracer::vfs) fn host_target(&self) -> &Path {
        &self.resolved_host.path
    }
}

impl Filesystem for Cgroup2Filesystem {
    fn clone_box(&self) -> Box<dyn Filesystem> {
        Box::new(self.clone())
    }

    fn clone_at(&self, new_mount_point: PathBuf) -> Box<dyn Filesystem> {
        Box::new(Self {
            origin: Mount::Cgroup2 {
                mount_point: new_mount_point,
            },
            resolved_host: self.resolved_host.clone(),
            resolved_mode: self.resolved_mode,
            owned_temp_dir: self.owned_temp_dir.clone(),
        })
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

    fn prepare(&mut self, host_cwd: &Path, _mkdir: bool) -> io::Result<()> {
        if self.owned_temp_dir.is_some() {
            return Ok(());
        }
        let dir = tempfile::Builder::new()
            .prefix("mirage-cgroup2-")
            .tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755));
        }
        seed_cgroup_dir(dir.path())?;
        let mut ap = AnchoredPath::new(fs::canonicalize(dir.path())?);
        let _ = ap.open_anchor(host_cwd);
        self.resolved_host = ap;
        self.owned_temp_dir = Some(Arc::new(dir));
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
        ctx.no_cache = true;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_seed_and_clean_cgroup_dir() {
        let dir = TempDir::new().unwrap();
        seed_cgroup_dir(dir.path()).unwrap();
        for &(name, _) in CGROUP_CONTROL_FILES {
            assert!(dir.path().join(name).is_file(), "missing {name}");
        }
        // Idempotent when re-seeded with custom content.
        fs::write(dir.path().join("cgroup.procs"), "1\n").unwrap();
        seed_cgroup_dir(dir.path()).unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join("cgroup.procs")).unwrap(),
            "1\n"
        );

        // Child directory blocks cleaning with ENOTEMPTY.
        fs::create_dir(dir.path().join("child")).unwrap();
        assert_eq!(
            clean_cgroup_dir_for_rmdir(dir.path())
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOTEMPTY)
        );
        fs::remove_dir(dir.path().join("child")).unwrap();

        // Unknown non-control file also blocks cleaning with ENOTEMPTY.
        fs::write(dir.path().join("extra"), "x").unwrap();
        assert_eq!(
            clean_cgroup_dir_for_rmdir(dir.path())
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOTEMPTY)
        );
        fs::remove_file(dir.path().join("extra")).unwrap();

        clean_cgroup_dir_for_rmdir(dir.path()).unwrap();
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn test_canonical_cgroup_rel_path() {
        assert_eq!(canonical_cgroup_rel_path(Path::new("")), Path::new("/"));
        assert_eq!(
            canonical_cgroup_rel_path(Path::new("init.scope")),
            Path::new("/init.scope")
        );
        assert_eq!(
            canonical_cgroup_rel_path(Path::new("/system.slice/foo.service/")),
            Path::new("/system.slice/foo.service")
        );
    }
}
