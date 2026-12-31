//! Declarative host-side fixture tree builder for seeding bind and overlay mounts.

use std::{
    ffi::{CString, OsString},
    fs, io,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, bail};

use crate::{GauntletTemp, caps};

/// Optional metadata applied to a seeded file, directory, or symlink.
#[derive(Clone, Debug, Default)]
pub struct EntryMeta {
    pub(crate) mode: Option<u32>,
    pub(crate) atime: Option<i64>,
    pub(crate) mtime: Option<i64>,
    pub(crate) xattrs: Vec<XattrSpec>,
}

#[derive(Clone, Debug)]
pub(crate) struct XattrSpec {
    name: OsString,
    value: Vec<u8>,
    required: bool,
}

impl EntryMeta {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mode(mut self, mode: u32) -> Self {
        self.mode = Some(mode);
        self
    }

    pub fn mtime(mut self, secs: i64) -> Self {
        self.mtime = Some(secs);
        self
    }

    pub fn atime(mut self, secs: i64) -> Self {
        self.atime = Some(secs);
        self
    }

    pub fn xattr(mut self, name: impl Into<OsString>, value: impl Into<Vec<u8>>) -> Self {
        self.xattrs.push(XattrSpec {
            name: name.into(),
            value: value.into(),
            required: true,
        });
        self
    }

    pub fn try_xattr(mut self, name: impl Into<OsString>, value: impl Into<Vec<u8>>) -> Self {
        self.xattrs.push(XattrSpec {
            name: name.into(),
            value: value.into(),
            required: false,
        });
        self
    }

    pub(crate) fn apply(
        &self,
        path: &Path,
        is_dir: bool,
        tmp: Option<&GauntletTemp>,
    ) -> anyhow::Result<()> {
        let path_c = path_cstring(path)?;

        // Apply xattrs and timestamps before chmod so restrictive modes like
        // 0o444 / 0o000 / 0o555 do not block metadata setup.
        for xattr in &self.xattrs {
            if !xattr.required && !caps::allows_user_xattr(path.parent().unwrap_or(path)) {
                continue;
            }
            let name_c = CString::new(xattr.name.as_os_str().as_bytes())
                .with_context(|| format!("Invalid xattr name {:?}", xattr.name))?;
            let rc = unsafe {
                libc::lsetxattr(
                    path_c.as_ptr(),
                    name_c.as_ptr(),
                    xattr.value.as_ptr().cast(),
                    xattr.value.len(),
                    0,
                )
            };
            if rc != 0 {
                let err = io::Error::last_os_error();
                if xattr.required {
                    bail!(
                        "lsetxattr({:?}, '{}') failed: {err}",
                        xattr.name,
                        path.display()
                    );
                }
            }
        }

        if self.atime.is_some() || self.mtime.is_some() {
            let to_timespec = |sec: Option<i64>| match sec {
                Some(tv_sec) => libc::timespec { tv_sec, tv_nsec: 0 },
                None => libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                },
            };
            let times = [to_timespec(self.atime), to_timespec(self.mtime)];
            let rc = unsafe {
                libc::utimensat(
                    libc::AT_FDCWD,
                    path_c.as_ptr(),
                    times.as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc != 0 {
                bail!(
                    "utimensat('{}') failed: {}",
                    path.display(),
                    io::Error::last_os_error()
                );
            }
        }

        if let Some(mode) = self.mode {
            fs::set_permissions(path, fs::Permissions::from_mode(mode))
                .with_context(|| format!("chmod({mode:#o}, '{}')", path.display()))?;
            if is_dir
                && (mode & 0o700 != 0o700)
                && let Some(tmp) = tmp
            {
                tmp.register_mode_restore(path.to_path_buf());
            }
        }

        Ok(())
    }
}

#[derive(Clone, Debug)]
enum TreeEntry {
    File {
        path: PathBuf,
        bytes: Vec<u8>,
        meta: EntryMeta,
    },
    Dir {
        path: PathBuf,
        children: FsTree,
        meta: EntryMeta,
    },
    Symlink {
        path: PathBuf,
        target: PathBuf,
        meta: EntryMeta,
    },
    Hardlink {
        path: PathBuf,
        target: PathBuf,
        required: bool,
    },
    Fifo {
        path: PathBuf,
        mode: u32,
        required: bool,
    },
    Socket {
        path: PathBuf,
        mode: u32,
        required: bool,
    },
    Whiteout {
        path: PathBuf,
    },
    OpaqueDir {
        path: PathBuf,
        children: FsTree,
        meta: EntryMeta,
    },
}

/// Declarative, stackable directory tree specification for test fixtures.
#[derive(Clone, Debug, Default)]
pub struct FsTree {
    entries: Vec<TreeEntry>,
}

impl FsTree {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn file(self, path: impl Into<PathBuf>, content: impl Into<Vec<u8>>) -> Self {
        self.file_with(path, content, EntryMeta::default())
    }

    pub fn file_with(
        mut self,
        path: impl Into<PathBuf>,
        content: impl Into<Vec<u8>>,
        meta: EntryMeta,
    ) -> Self {
        self.entries.push(TreeEntry::File {
            path: path.into(),
            bytes: content.into(),
            meta,
        });
        self
    }

    pub fn exec(self, path: impl Into<PathBuf>, content: impl Into<Vec<u8>>) -> Self {
        self.file_with(path, content, EntryMeta::new().mode(0o755))
    }

    pub fn empty_dir(self, path: impl Into<PathBuf>) -> Self {
        self.dir_with(path, EntryMeta::default(), |d| d)
    }

    pub fn dir(self, path: impl Into<PathBuf>, build: impl FnOnce(FsTree) -> FsTree) -> Self {
        self.dir_with(path, EntryMeta::default(), build)
    }

    pub fn dir_with(
        mut self,
        path: impl Into<PathBuf>,
        meta: EntryMeta,
        build: impl FnOnce(FsTree) -> FsTree,
    ) -> Self {
        self.entries.push(TreeEntry::Dir {
            path: path.into(),
            children: build(FsTree::new()),
            meta,
        });
        self
    }

    pub fn symlink(self, path: impl Into<PathBuf>, target: impl Into<PathBuf>) -> Self {
        self.symlink_with(path, target, EntryMeta::default())
    }

    pub fn symlink_with(
        mut self,
        path: impl Into<PathBuf>,
        target: impl Into<PathBuf>,
        meta: EntryMeta,
    ) -> Self {
        self.entries.push(TreeEntry::Symlink {
            path: path.into(),
            target: target.into(),
            meta,
        });
        self
    }

    pub fn hardlink(mut self, path: impl Into<PathBuf>, target: impl Into<PathBuf>) -> Self {
        self.entries.push(TreeEntry::Hardlink {
            path: path.into(),
            target: target.into(),
            required: true,
        });
        self
    }

    pub fn try_hardlink(mut self, path: impl Into<PathBuf>, target: impl Into<PathBuf>) -> Self {
        self.entries.push(TreeEntry::Hardlink {
            path: path.into(),
            target: target.into(),
            required: false,
        });
        self
    }

    pub fn fifo(mut self, path: impl Into<PathBuf>, mode: u32) -> Self {
        self.entries.push(TreeEntry::Fifo {
            path: path.into(),
            mode,
            required: true,
        });
        self
    }

    pub fn try_fifo(mut self, path: impl Into<PathBuf>, mode: u32) -> Self {
        self.entries.push(TreeEntry::Fifo {
            path: path.into(),
            mode,
            required: false,
        });
        self
    }

    pub fn socket(mut self, path: impl Into<PathBuf>, mode: u32) -> Self {
        self.entries.push(TreeEntry::Socket {
            path: path.into(),
            mode,
            required: true,
        });
        self
    }

    pub fn try_socket(mut self, path: impl Into<PathBuf>, mode: u32) -> Self {
        self.entries.push(TreeEntry::Socket {
            path: path.into(),
            mode,
            required: false,
        });
        self
    }

    /// Seed an overlay whiteout marker `<parent>/.wh.<name>` relative to `root`.
    pub fn whiteout(mut self, path: impl Into<PathBuf>) -> Self {
        self.entries.push(TreeEntry::Whiteout { path: path.into() });
        self
    }

    /// Seed an overlay opaque directory containing `.wh..wh..opq`.
    pub fn opaque_dir(
        self,
        path: impl Into<PathBuf>,
        build: impl FnOnce(FsTree) -> FsTree,
    ) -> Self {
        self.opaque_dir_with(path, EntryMeta::default(), build)
    }

    /// Seed an overlay opaque directory containing `.wh..wh..opq` and apply `meta`.
    pub fn opaque_dir_with(
        mut self,
        path: impl Into<PathBuf>,
        meta: EntryMeta,
        build: impl FnOnce(FsTree) -> FsTree,
    ) -> Self {
        self.entries.push(TreeEntry::OpaqueDir {
            path: path.into(),
            children: build(FsTree::new()),
            meta,
        });
        self
    }

    /// Materialize this tree under `root`, creating any missing parent
    /// directories. Restrictive directory modes (`mode & 0o700 != 0o700`) are
    /// registered with `tmp` for automatic `0o755` restoration on drop.
    pub fn materialize(&self, root: &Path, tmp: Option<&GauntletTemp>) -> anyhow::Result<()> {
        fs::create_dir_all(root)
            .with_context(|| format!("create tree root '{}'", root.display()))?;

        for entry in &self.entries {
            match entry {
                TreeEntry::File { path, bytes, meta } => {
                    let full = root.join(path);
                    ensure_parent(&full)?;
                    fs::write(&full, bytes)
                        .with_context(|| format!("write fixture file '{}'", full.display()))?;
                    meta.apply(&full, false, tmp)?;
                }
                TreeEntry::Dir {
                    path,
                    children,
                    meta,
                } => {
                    let full = root.join(path);
                    fs::create_dir_all(&full)
                        .with_context(|| format!("create fixture dir '{}'", full.display()))?;
                    children.materialize(&full, tmp)?;
                    meta.apply(&full, true, tmp)?;
                }
                TreeEntry::Symlink { path, target, meta } => {
                    let full = root.join(path);
                    ensure_parent(&full)?;
                    std::os::unix::fs::symlink(target, &full).with_context(|| {
                        format!("symlink '{}' -> '{}'", full.display(), target.display())
                    })?;
                    meta.apply(&full, false, tmp)?;
                }
                TreeEntry::Hardlink {
                    path,
                    target,
                    required,
                } => {
                    if !*required && !caps::allows_hard_link(root) {
                        continue;
                    }
                    let full = root.join(path);
                    let target_full = root.join(target);
                    ensure_parent(&full)?;
                    if let Err(err) = fs::hard_link(&target_full, &full)
                        && *required
                    {
                        bail!(
                            "hard_link('{}', '{}') failed: {err}",
                            target_full.display(),
                            full.display()
                        );
                    }
                }
                TreeEntry::Fifo {
                    path,
                    mode,
                    required,
                } => {
                    if !*required && !caps::allows_mkfifo(root) {
                        continue;
                    }
                    let full = root.join(path);
                    ensure_parent(&full)?;
                    let c = path_cstring(&full)?;
                    let rc = unsafe { libc::mkfifo(c.as_ptr(), *mode as libc::mode_t) };
                    if rc != 0 && *required {
                        bail!(
                            "mkfifo('{}') failed: {}",
                            full.display(),
                            io::Error::last_os_error()
                        );
                    }
                }
                TreeEntry::Socket {
                    path,
                    mode,
                    required,
                } => {
                    if !*required && !caps::allows_mknod_sock(root) {
                        continue;
                    }
                    let full = root.join(path);
                    ensure_parent(&full)?;
                    let c = path_cstring(&full)?;
                    let rc = unsafe {
                        libc::mknod(c.as_ptr(), (libc::S_IFSOCK | *mode) as libc::mode_t, 0)
                    };
                    if rc != 0 && *required {
                        bail!(
                            "mknod(S_IFSOCK, '{}') failed: {}",
                            full.display(),
                            io::Error::last_os_error()
                        );
                    }
                }
                TreeEntry::Whiteout { path } => {
                    let wh = whiteout_sub_path(path)?;
                    let full = root.join(wh);
                    ensure_parent(&full)?;
                    fs::write(&full, b"")
                        .with_context(|| format!("write whiteout '{}'", full.display()))?;
                }
                TreeEntry::OpaqueDir {
                    path,
                    children,
                    meta,
                } => {
                    let full = root.join(path);
                    fs::create_dir_all(&full)
                        .with_context(|| format!("create opaque dir '{}'", full.display()))?;
                    children.materialize(&full, tmp)?;
                    let opq = full.join(".wh..wh..opq");
                    fs::write(&opq, b"")
                        .with_context(|| format!("write opaque marker '{}'", opq.display()))?;
                    meta.apply(&full, true, tmp)?;
                }
            }
        }

        Ok(())
    }
}

pub(crate) fn whiteout_sub_path(path: &Path) -> anyhow::Result<PathBuf> {
    let file_name = path
        .file_name()
        .with_context(|| format!("whiteout path '{}' has no file name", path.display()))?;
    let mut wh_name = OsString::from(".wh.");
    wh_name.push(file_name);
    Ok(match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(wh_name),
        _ => PathBuf::from(wh_name),
    })
}

fn ensure_parent(path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("create parent dir '{}'", parent.display()))?;
    }
    Ok(())
}

fn path_cstring(path: &Path) -> anyhow::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("path contains interior NUL: '{}'", path.display()))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::fs::MetadataExt;

    use super::*;
    use crate::{Alpine, BaseDir, GauntletEnv, Scout};
    use std::sync::{Arc, Mutex};

    fn test_env(tmp_dir: &Path) -> GauntletEnv {
        let tar = std::env::var("MIRAGE_ALPINE_TAR_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(crate::ALPINE_TAR_PATH));
        GauntletEnv {
            base_dir: BaseDir::new(tmp_dir),
            tmp_dir: tmp_dir.to_path_buf(),
            mirage_cmd_path: "/usr/bin/true".into(),
            scout: Scout::new("/tmp/scout"),
            alpine: Alpine::new(tar, tmp_dir),
            source_filename: "tree_test".into(),
            created_datetime: "0".into(),
            stats_registry: Arc::new(Mutex::new(Vec::new())),
        }
    }

    #[test]
    fn materialize_files_exec_symlinks_and_non_utf8_target() {
        let tmp = tempfile::tempdir().unwrap();
        let non_utf8_target = PathBuf::from(OsStr::from_bytes(b"target_\xff"));
        let tree = FsTree::new()
            .file("a/b.txt", "hello")
            .exec("bin/run.sh", "#!/bin/sh\necho ok\n")
            .symlink("sym", non_utf8_target.clone())
            .empty_dir("empty");

        tree.materialize(tmp.path(), None).unwrap();

        assert_eq!(
            fs::read_to_string(tmp.path().join("a/b.txt")).unwrap(),
            "hello"
        );
        let run_meta = fs::metadata(tmp.path().join("bin/run.sh")).unwrap();
        assert_eq!(run_meta.mode() & 0o777, 0o755);
        assert_eq!(
            fs::read_link(tmp.path().join("sym")).unwrap(),
            non_utf8_target
        );
        assert!(tmp.path().join("empty").is_dir());
    }

    #[test]
    fn materialize_metadata_mtime_xattr_and_specials() {
        let tmp = tempfile::tempdir().unwrap();
        let tree = FsTree::new()
            .file_with(
                "ro.txt",
                "data",
                EntryMeta::new()
                    .mode(0o444)
                    .mtime(1_600_000_000)
                    .try_xattr("user.gauntlet_test", b"val"),
            )
            .try_hardlink("ro_hl.txt", "ro.txt")
            .try_fifo("p.fifo", 0o640)
            .try_socket("s.sock", 0o644)
            .whiteout("dir/gone.txt")
            .opaque_dir("opq", |d| d.file("fresh.txt", "hi"));

        tree.materialize(tmp.path(), None).unwrap();

        let meta = fs::symlink_metadata(tmp.path().join("ro.txt")).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o444);
        assert_eq!(meta.mtime(), 1_600_000_000);
        assert!(tmp.path().join("dir/.wh.gone.txt").is_file());
        assert!(tmp.path().join("opq/.wh..wh..opq").is_file());
        assert_eq!(
            fs::read_to_string(tmp.path().join("opq/fresh.txt")).unwrap(),
            "hi"
        );
        if caps::allows_hard_link(tmp.path()) {
            let hl_meta = fs::symlink_metadata(tmp.path().join("ro_hl.txt")).unwrap();
            assert_eq!(hl_meta.ino(), meta.ino());
        }
        if caps::allows_mkfifo(tmp.path()) {
            assert!(tmp.path().join("p.fifo").exists());
        }
        if caps::allows_mknod_sock(tmp.path()) {
            assert!(tmp.path().join("s.sock").exists());
        }
    }

    #[test]
    fn mode_restore_cleans_up_0o555_dirs_on_drop() {
        let host_tmp = tempfile::tempdir().unwrap();
        let env = test_env(host_tmp.path());
        let created_path: PathBuf;
        {
            let g_tmp = GauntletTemp::new(&env).unwrap();
            let root = g_tmp.create_dir("ro_tree");
            created_path = g_tmp.inner.tmp_dir.path().to_path_buf();
            FsTree::new()
                .dir_with("locked", EntryMeta::new().mode(0o555), |d| {
                    d.dir_with("nested", EntryMeta::new().mode(0o555), |nd| {
                        nd.file("inner.txt", "x")
                    })
                })
                .materialize(&root, Some(&g_tmp))
                .unwrap();

            assert_eq!(
                fs::metadata(root.join("locked")).unwrap().mode() & 0o777,
                0o555
            );
            assert_eq!(
                fs::metadata(root.join("locked/nested")).unwrap().mode() & 0o777,
                0o555
            );
        }
        assert!(
            !created_path.exists(),
            "0o555 nested dirs should have been restored and deleted on drop: {}",
            created_path.display()
        );
    }

    #[test]
    fn whiteout_sub_path_handles_root_and_nested() {
        assert_eq!(
            whiteout_sub_path(Path::new("gone.txt")).unwrap(),
            PathBuf::from(".wh.gone.txt")
        );
        assert_eq!(
            whiteout_sub_path(Path::new("a/b/gone.txt")).unwrap(),
            PathBuf::from("a/b/.wh.gone.txt")
        );
        assert!(whiteout_sub_path(Path::new("/")).is_err());
    }
}
