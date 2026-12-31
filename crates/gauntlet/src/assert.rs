//! Composable host-side filesystem assertions for `Report::overlay`,
//! `Report::bind`, and standalone path checks.

use std::{
    cell::RefCell,
    ffi::{CString, OsStr},
    fs, io,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    panic::Location,
    path::{Path, PathBuf},
};

use mirage::tracer::vfs::OverlayLayerKind;

use crate::OverlayInspector;

/// Chainable host-side assertions for a single path.
///
/// When created from [`OverlayCheck`] or [`BindCheck`], failures are collected
/// into the parent checker and reported together with the full [`crate::Report`]
/// context. When created standalone via [`PathCheck::new`], failures panic
/// immediately at the caller location.
pub struct PathCheck<'a> {
    path: PathBuf,
    failures: Option<&'a RefCell<Vec<String>>>,
}

impl PathCheck<'static> {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            failures: None,
        }
    }
}

impl<'a> PathCheck<'a> {
    pub(crate) fn with_collector(path: PathBuf, failures: &'a RefCell<Vec<String>>) -> Self {
        Self {
            path,
            failures: Some(failures),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    #[track_caller]
    fn record(&self, msg: String) {
        let loc = Location::caller();
        let formatted = format!("{} ({}:{})", msg, loc.file(), loc.line());
        if let Some(failures) = self.failures {
            failures.borrow_mut().push(formatted);
        } else {
            panic!("{formatted}");
        }
    }

    #[track_caller]
    pub fn exists(self) -> Self {
        if !self.path.exists() {
            self.record(format!("Expected path '{}' to exist", self.path.display()));
        }
        self
    }

    /// Asserts that neither a node nor a dangling symlink exists at this path.
    #[track_caller]
    pub fn missing(self) -> Self {
        if fs::symlink_metadata(&self.path).is_ok() {
            self.record(format!(
                "Expected path '{}' to be missing",
                self.path.display()
            ));
        }
        self
    }

    #[track_caller]
    pub fn is_file(self) -> Self {
        if !self.path.is_file() {
            self.record(format!(
                "Expected path '{}' to be a regular file",
                self.path.display()
            ));
        }
        self
    }

    #[track_caller]
    pub fn is_dir(self) -> Self {
        if !self.path.is_dir() {
            self.record(format!(
                "Expected path '{}' to be a directory",
                self.path.display()
            ));
        }
        self
    }

    #[track_caller]
    pub fn is_symlink(self) -> Self {
        match fs::symlink_metadata(&self.path) {
            Ok(m) if m.file_type().is_symlink() => {}
            Ok(m) => self.record(format!(
                "Expected path '{}' to be a symlink, got {:?}",
                self.path.display(),
                m.file_type()
            )),
            Err(e) => self.record(format!(
                "Expected path '{}' to be a symlink, but stat failed: {e}",
                self.path.display()
            )),
        }
        self
    }

    #[track_caller]
    pub fn content(self, expected: &str) -> Self {
        match fs::read_to_string(&self.path) {
            Ok(actual) if actual == expected => {}
            Ok(actual) => self.record(format!(
                "Expected '{}' content to be {:?}, got {:?}",
                self.path.display(),
                expected,
                actual
            )),
            Err(e) => self.record(format!(
                "Failed to read '{}' as UTF-8 string: {e}",
                self.path.display()
            )),
        }
        self
    }

    #[track_caller]
    pub fn content_trimmed(self, expected: &str) -> Self {
        match fs::read_to_string(&self.path) {
            Ok(actual) if actual.trim() == expected => {}
            Ok(actual) => self.record(format!(
                "Expected '{}' trimmed content to be {:?}, got {:?}",
                self.path.display(),
                expected,
                actual.trim()
            )),
            Err(e) => self.record(format!(
                "Failed to read '{}' as UTF-8 string: {e}",
                self.path.display()
            )),
        }
        self
    }

    #[track_caller]
    pub fn bytes(self, expected: &[u8]) -> Self {
        match fs::read(&self.path) {
            Ok(actual) if actual == expected => {}
            Ok(actual) => self.record(format!(
                "Expected '{}' bytes to be {:?}, got {:?}",
                self.path.display(),
                expected,
                actual
            )),
            Err(e) => self.record(format!(
                "Failed to read bytes from '{}': {e}",
                self.path.display()
            )),
        }
        self
    }

    #[track_caller]
    pub fn contains(self, substring: &str) -> Self {
        match fs::read_to_string(&self.path) {
            Ok(actual) if actual.contains(substring) => {}
            Ok(actual) => self.record(format!(
                "Expected '{}' to contain {:?}, got {:?}",
                self.path.display(),
                substring,
                actual
            )),
            Err(e) => self.record(format!(
                "Failed to read '{}' as UTF-8 string: {e}",
                self.path.display()
            )),
        }
        self
    }

    /// Asserts POSIX permission bits masked with `0o777`.
    #[track_caller]
    pub fn perm(self, expected: u32) -> Self {
        match fs::symlink_metadata(&self.path) {
            Ok(meta) if meta.mode() & 0o777 == expected => {}
            Ok(meta) => self.record(format!(
                "Expected '{}' perm to be {:03o}, got {:03o}",
                self.path.display(),
                expected,
                meta.mode() & 0o777
            )),
            Err(e) => self.record(format!(
                "Failed to stat '{}' for perm check: {e}",
                self.path.display()
            )),
        }
        self
    }

    /// Asserts POSIX permission and special bits masked with `0o7777`.
    #[track_caller]
    pub fn mode_bits(self, expected: u32) -> Self {
        match fs::symlink_metadata(&self.path) {
            Ok(meta) if meta.mode() & 0o7777 == expected => {}
            Ok(meta) => self.record(format!(
                "Expected '{}' mode bits to be {:04o}, got {:04o}",
                self.path.display(),
                expected,
                meta.mode() & 0o7777
            )),
            Err(e) => self.record(format!(
                "Failed to stat '{}' for mode_bits check: {e}",
                self.path.display()
            )),
        }
        self
    }

    #[track_caller]
    pub fn uid(self, expected: u32) -> Self {
        match fs::symlink_metadata(&self.path) {
            Ok(meta) if meta.uid() == expected => {}
            Ok(meta) => self.record(format!(
                "Expected '{}' uid to be {expected}, got {}",
                self.path.display(),
                meta.uid()
            )),
            Err(e) => self.record(format!(
                "Failed to stat '{}' for uid check: {e}",
                self.path.display()
            )),
        }
        self
    }

    #[track_caller]
    pub fn gid(self, expected: u32) -> Self {
        match fs::symlink_metadata(&self.path) {
            Ok(meta) if meta.gid() == expected => {}
            Ok(meta) => self.record(format!(
                "Expected '{}' gid to be {expected}, got {}",
                self.path.display(),
                meta.gid()
            )),
            Err(e) => self.record(format!(
                "Failed to stat '{}' for gid check: {e}",
                self.path.display()
            )),
        }
        self
    }

    #[track_caller]
    pub fn same_inode(self, other: impl AsRef<Path>) -> Self {
        let other = other.as_ref();
        match (
            fs::symlink_metadata(&self.path),
            fs::symlink_metadata(other),
        ) {
            (Ok(a), Ok(b)) if (a.dev(), a.ino()) == (b.dev(), b.ino()) => {}
            (Ok(a), Ok(b)) => self.record(format!(
                "Expected '{}' (dev={}, ino={}) to share inode with '{}' (dev={}, ino={})",
                self.path.display(),
                a.dev(),
                a.ino(),
                other.display(),
                b.dev(),
                b.ino()
            )),
            (Err(e), _) => self.record(format!(
                "Failed to stat '{}' for same_inode check: {e}",
                self.path.display()
            )),
            (_, Err(e)) => self.record(format!(
                "Failed to stat '{}' for same_inode check: {e}",
                other.display()
            )),
        }
        self
    }

    #[track_caller]
    pub fn diff_inode(self, other: impl AsRef<Path>) -> Self {
        let other = other.as_ref();
        match (
            fs::symlink_metadata(&self.path),
            fs::symlink_metadata(other),
        ) {
            (Ok(a), Ok(b)) if (a.dev(), a.ino()) != (b.dev(), b.ino()) => {}
            (Ok(a), Ok(_)) => self.record(format!(
                "Expected '{}' and '{}' to have different inodes, both were (dev={}, ino={})",
                self.path.display(),
                other.display(),
                a.dev(),
                a.ino()
            )),
            (Err(e), _) => self.record(format!(
                "Failed to stat '{}' for diff_inode check: {e}",
                self.path.display()
            )),
            (_, Err(e)) => self.record(format!(
                "Failed to stat '{}' for diff_inode check: {e}",
                other.display()
            )),
        }
        self
    }

    #[track_caller]
    pub fn mtime_secs(self, expected: i64) -> Self {
        match fs::symlink_metadata(&self.path) {
            Ok(meta) if meta.mtime() == expected => {}
            Ok(meta) => self.record(format!(
                "Expected '{}' mtime_secs to be {expected}, got {}",
                self.path.display(),
                meta.mtime()
            )),
            Err(e) => self.record(format!(
                "Failed to stat '{}' for mtime_secs check: {e}",
                self.path.display()
            )),
        }
        self
    }

    #[track_caller]
    pub fn symlink_target(self, expected: impl AsRef<Path>) -> Self {
        let expected = expected.as_ref();
        match fs::read_link(&self.path) {
            Ok(actual) if actual == expected => {}
            Ok(actual) => self.record(format!(
                "Expected symlink '{}' target to be '{}', got '{}'",
                self.path.display(),
                expected.display(),
                actual.display()
            )),
            Err(e) => self.record(format!(
                "Failed to read_link '{}': {e}",
                self.path.display()
            )),
        }
        self
    }

    #[track_caller]
    pub fn xattr(self, name: impl AsRef<OsStr>, expected: &[u8]) -> Self {
        let name = name.as_ref();
        let path_c = match CString::new(self.path.as_os_str().as_bytes()) {
            Ok(c) => c,
            Err(_) => {
                self.record(format!(
                    "Path '{}' contains interior NUL byte",
                    self.path.display()
                ));
                return self;
            }
        };
        let name_c = match CString::new(name.as_bytes()) {
            Ok(c) => c,
            Err(_) => {
                self.record(format!("Xattr name {name:?} contains interior NUL byte"));
                return self;
            }
        };

        let len =
            unsafe { libc::lgetxattr(path_c.as_ptr(), name_c.as_ptr(), std::ptr::null_mut(), 0) };
        if len < 0 {
            self.record(format!(
                "Failed to read xattr {name:?} on '{}': {}",
                self.path.display(),
                io::Error::last_os_error()
            ));
            return self;
        }
        let mut buf = vec![0u8; len as usize];
        let got = unsafe {
            libc::lgetxattr(
                path_c.as_ptr(),
                name_c.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if got < 0 {
            self.record(format!(
                "Failed to read xattr {name:?} value on '{}': {}",
                self.path.display(),
                io::Error::last_os_error()
            ));
            return self;
        }
        buf.truncate(got as usize);
        if buf != expected {
            self.record(format!(
                "Expected xattr {name:?} on '{}' to be {:?}, got {:?}",
                self.path.display(),
                expected,
                buf
            ));
        }
        self
    }
}

/// Composable assertions over an overlay mount's host backing layers.
pub struct OverlayCheck {
    inspector: OverlayInspector,
    failures: RefCell<Vec<String>>,
}

impl OverlayCheck {
    pub(crate) fn new(inspector: OverlayInspector) -> Self {
        Self {
            inspector,
            failures: RefCell::new(Vec::new()),
        }
    }

    pub(crate) fn into_failures(self) -> Vec<String> {
        self.failures.into_inner()
    }

    pub fn inspector(&self) -> &OverlayInspector {
        &self.inspector
    }

    pub fn lower(&self, sub: &str) -> PathCheck<'_> {
        PathCheck::with_collector(self.inspector.lower(sub), &self.failures)
    }

    pub fn lower_at(&self, idx: usize, sub: &str) -> PathCheck<'_> {
        PathCheck::with_collector(self.inspector.lower_at(idx, sub), &self.failures)
    }

    pub fn upper(&self, sub: &str) -> PathCheck<'_> {
        PathCheck::with_collector(self.inspector.upper(sub), &self.failures)
    }

    pub fn layer(&self, kind: OverlayLayerKind, idx: usize, sub: &str) -> PathCheck<'_> {
        PathCheck::with_collector(self.inspector.layer(kind, idx).join(sub), &self.failures)
    }

    #[track_caller]
    pub fn has_whiteout(&self, sub: &str) -> &Self {
        if !self.inspector.has_whiteout(sub) {
            let loc = Location::caller();
            self.failures.borrow_mut().push(format!(
                "Expected whiteout for '{sub}' at '{}' ({}:{})",
                self.inspector.whiteout_path(sub).display(),
                loc.file(),
                loc.line()
            ));
        }
        self
    }

    #[track_caller]
    pub fn no_whiteout(&self, sub: &str) -> &Self {
        if self.inspector.whiteout_path(sub).exists() {
            let loc = Location::caller();
            self.failures.borrow_mut().push(format!(
                "Expected no whiteout for '{sub}', but found '{}' ({}:{})",
                self.inspector.whiteout_path(sub).display(),
                loc.file(),
                loc.line()
            ));
        }
        self
    }

    #[track_caller]
    pub fn is_opaque(&self, dir: &str) -> &Self {
        if !self.inspector.is_opaque(dir) {
            let loc = Location::caller();
            self.failures.borrow_mut().push(format!(
                "Expected directory '{dir}' to be opaque at '{}' ({}:{})",
                self.inspector.opaque_path(dir).display(),
                loc.file(),
                loc.line()
            ));
        }
        self
    }

    #[track_caller]
    pub fn not_opaque(&self, dir: &str) -> &Self {
        if self.inspector.opaque_path(dir).exists() {
            let loc = Location::caller();
            self.failures.borrow_mut().push(format!(
                "Expected directory '{dir}' not to be opaque, but found '{}' ({}:{})",
                self.inspector.opaque_path(dir).display(),
                loc.file(),
                loc.line()
            ));
        }
        self
    }
}

/// Composable assertions over a bind mount's host backing path.
pub struct BindCheck {
    root: PathBuf,
    failures: RefCell<Vec<String>>,
}

impl BindCheck {
    pub(crate) fn new(root: PathBuf) -> Self {
        Self {
            root,
            failures: RefCell::new(Vec::new()),
        }
    }

    pub(crate) fn into_failures(self) -> Vec<String> {
        self.failures.into_inner()
    }

    pub fn root(&self) -> PathCheck<'_> {
        PathCheck::with_collector(self.root.clone(), &self.failures)
    }

    pub fn path(&self, sub: &str) -> PathCheck<'_> {
        PathCheck::with_collector(self.root.join(sub), &self.failures)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use mirage::tracer::vfs::OverlayLayer;

    use super::*;
    use crate::{EntryMeta, FsTree, caps};

    #[test]
    fn path_check_passes_all_predicates() {
        let tmp = tempfile::tempdir().unwrap();
        let tree = FsTree::new()
            .file_with(
                "a.txt",
                "hello world\n",
                EntryMeta::new()
                    .mode(0o640)
                    .mtime(1_700_000_000)
                    .try_xattr("user.gauntlet_assert", b"ok"),
            )
            .file("b.txt", "other")
            .empty_dir("sub")
            .symlink("sym", "a.txt")
            .try_hardlink("hl.txt", "a.txt");
        tree.materialize(tmp.path(), None).unwrap();

        let a = tmp.path().join("a.txt");
        let b = tmp.path().join("b.txt");
        let meta = fs::symlink_metadata(&a).unwrap();

        PathCheck::new(&a)
            .exists()
            .is_file()
            .content("hello world\n")
            .content_trimmed("hello world")
            .bytes(b"hello world\n")
            .contains("world")
            .perm(0o640)
            .mode_bits(0o0640)
            .uid(meta.uid())
            .gid(meta.gid())
            .mtime_secs(1_700_000_000)
            .diff_inode(&b);

        if caps::allows_hard_link(tmp.path()) {
            PathCheck::new(tmp.path().join("hl.txt")).same_inode(&a);
        }
        if caps::allows_user_xattr(tmp.path()) {
            PathCheck::new(&a).xattr("user.gauntlet_assert", b"ok");
        }
        PathCheck::new(tmp.path().join("sub")).is_dir();
        PathCheck::new(tmp.path().join("missing")).missing();
        PathCheck::new(tmp.path().join("sym"))
            .is_symlink()
            .symlink_target("a.txt");
    }

    #[test]
    fn path_check_missing_detects_dangling_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let dangling = tmp.path().join("dangling");
        symlink("nonexistent", &dangling).unwrap();
        let failures = RefCell::new(Vec::new());
        PathCheck::with_collector(dangling, &failures).missing();
        assert_eq!(failures.borrow().len(), 1);
        assert!(failures.borrow()[0].contains("to be missing"));
    }

    #[test]
    fn path_check_collects_all_failures() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("f.txt");
        fs::write(&f, "abc").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();

        let failures = RefCell::new(Vec::new());
        PathCheck::with_collector(f.clone(), &failures)
            .is_dir()
            .content("xyz")
            .content_trimmed("xyz")
            .bytes(b"xyz")
            .contains("nope")
            .perm(0o600)
            .mode_bits(0o4600)
            .uid(u32::MAX)
            .gid(u32::MAX)
            .mtime_secs(1)
            .diff_inode(&f)
            .same_inode(tmp.path())
            .is_symlink()
            .symlink_target("x");
        assert_eq!(failures.borrow().len(), 14);
    }

    #[test]
    #[should_panic(expected = "Expected path")]
    fn path_check_standalone_panics_immediately() {
        PathCheck::new("/definitely/missing/gauntlet_assert_path").exists();
    }

    #[test]
    fn overlay_check_pass_and_failure_aggregation() {
        let tmp = tempfile::tempdir().unwrap();
        let lo0 = tmp.path().join("lo0");
        let lo1 = tmp.path().join("lo1");
        let up = tmp.path().join("up");
        FsTree::new()
            .file("a.txt", "l0")
            .materialize(&lo0, None)
            .unwrap();
        FsTree::new()
            .file("b.txt", "l1")
            .materialize(&lo1, None)
            .unwrap();
        FsTree::new()
            .file("a.txt", "up")
            .whiteout("gone.txt")
            .opaque_dir("opq", |d| d.file("x", "1"))
            .materialize(&up, None)
            .unwrap();

        let inspector = OverlayInspector::new(vec![
            OverlayLayer::Lower { path: lo0 },
            OverlayLayer::Lower { path: lo1 },
            OverlayLayer::Upper { path: up },
        ]);

        let ok = OverlayCheck::new(inspector.clone());
        ok.lower("a.txt").content("l0");
        ok.lower_at(1, "b.txt").content("l1");
        ok.upper("a.txt").content("up");
        ok.layer(OverlayLayerKind::Lower, 0, "a.txt").exists();
        ok.has_whiteout("gone.txt")
            .no_whiteout("a.txt")
            .is_opaque("opq")
            .not_opaque("other");
        assert!(ok.into_failures().is_empty());

        let bad = OverlayCheck::new(inspector);
        bad.has_whiteout("a.txt")
            .no_whiteout("gone.txt")
            .is_opaque("other")
            .not_opaque("opq");
        assert_eq!(bad.into_failures().len(), 4);
    }

    #[test]
    fn bind_check_pass_and_failure() {
        let tmp = tempfile::tempdir().unwrap();
        FsTree::new()
            .file("hello.txt", "hi")
            .materialize(tmp.path(), None)
            .unwrap();

        let ok = BindCheck::new(tmp.path().to_path_buf());
        ok.root().is_dir();
        ok.path("hello.txt").content("hi");
        assert!(ok.into_failures().is_empty());

        let bad = BindCheck::new(tmp.path().to_path_buf());
        bad.path("hello.txt").content("bye");
        assert_eq!(bad.into_failures().len(), 1);
    }
}
