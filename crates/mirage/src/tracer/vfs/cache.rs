use std::{
    cell::RefCell,
    fs,
    num::NonZeroUsize,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use lru::LruCache;

use super::{Intent, Links, ResolutionResult};

// ── Cache Key
// ─────────────────────────────────────────────────────────────────

/// Cache key: uniquely identifies a resolution request.
/// The combination of guest path, operation mode, and symlink policy
/// determines the resolved host path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct CacheKey {
    pub guest_path: PathBuf,
    pub requires_dir: bool,
    pub op: Intent,
    pub symlinks: Links,
}

// ── File Stamp & Resolution Fingerprint ─────────────────────────────────────

/// Captures host metadata sufficient to detect content, permission, inode-swap,
/// and directory-entry mutations without colliding with Unix epoch `0.0` mtimes
/// (represented distinctly as `Option<FileStamp>::None` for non-existent paths).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    size: u64,
    nlink: u64,
    ctime: i64,
    ctime_nsec: i64,
    mtime: i64,
    mtime_nsec: i64,
    mode: u32,
}

impl FileStamp {
    fn from_meta(meta: &fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            nlink: meta.nlink(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            mode: meta.mode(),
        }
    }

    fn of(path: &Path) -> Option<Self> {
        fs::symlink_metadata(path).ok().map(|m| Self::from_meta(&m))
    }
}

/// Records deduplicated directory-level and target `Option<FileStamp>` entries
/// observed during path resolution (Variant B from Step 16).
///
/// Empty fingerprints are never considered valid and are never cached, ensuring
/// virtual ancestors and un-fingerprinted lookups cannot go stale silently.
#[derive(Debug, Clone)]
pub(super) struct ResolutionFingerprint {
    entries: Vec<(PathBuf, Option<FileStamp>)>,
}

impl Default for ResolutionFingerprint {
    fn default() -> Self {
        Self::new()
    }
}

impl ResolutionFingerprint {
    pub fn new() -> Self {
        Self {
            entries: Vec::with_capacity(8),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn insert_unique(&mut self, path: &Path, stamp: Option<FileStamp>) {
        if self.entries.iter().any(|(p, _)| p == path) {
            return;
        }
        self.entries.push((path.to_path_buf(), stamp));
    }

    /// Records the `Option<FileStamp>` of a host path.
    pub fn record(&mut self, path: &Path) {
        if self.entries.iter().any(|(p, _)| p == path) {
            return;
        }
        self.entries.push((path.to_path_buf(), FileStamp::of(path)));
    }

    /// Records a path using already-obtained metadata, avoiding an extra stat.
    pub fn record_with_meta(&mut self, path: &Path, meta: &fs::Metadata) {
        self.insert_unique(path, Some(FileStamp::from_meta(meta)));
    }

    /// Records a path already known to be absent (negative stamp), catching
    /// external file/marker creation even on coarse-tick filesystems where
    /// the parent directory's `mtime`/`ctime` does not advance within the tick.
    pub fn record_absent(&mut self, path: &Path) {
        self.insert_unique(path, None);
    }

    /// Records `path` and, if `path` does not currently exist, walks up to the
    /// nearest existing ancestor directory and records its `FileStamp` too.
    /// Creating any intermediate directory or file under that ancestor updates
    /// its `ctime`/`mtime` and invalidates the cached entry immediately.
    pub fn record_dir_chain(&mut self, path: &Path) {
        if path.as_os_str().is_empty() {
            return;
        }
        if let Ok(meta) = fs::symlink_metadata(path) {
            self.record_with_meta(path, &meta);
            return;
        }
        self.insert_unique(path, None);
        let mut cur = path.parent();
        while let Some(dir) = cur {
            if dir.as_os_str().is_empty() {
                break;
            }
            if let Ok(meta) = fs::symlink_metadata(dir) {
                self.record_with_meta(dir, &meta);
                break;
            }
            cur = dir.parent();
        }
    }

    /// Validates that the fingerprint is non-empty and all recorded stamps
    /// still match the host filesystem.
    fn is_valid(&self) -> bool {
        if self.entries.is_empty() {
            return false;
        }
        self.entries
            .iter()
            .all(|(path, expected)| FileStamp::of(path) == *expected)
    }
}

// ── Resolution Cache ────────────────────────────────────────────────────────

const DEFAULT_CAPACITY: usize = 2048;
const NLINK_CACHE_CAPACITY: usize = 512;

/// LRU cache for path resolution results and merged directory `st_nlink`
/// counts with directory/target stamp validation and **epoch-based invalidation**.
#[derive(Debug)]
pub(super) struct ResolutionCache {
    cache: RefCell<LruCache<CacheKey, ResolutionFingerprint>>,
    results: RefCell<LruCache<CacheKey, (u64, ResolutionResult)>>,
    nlink_cache: RefCell<LruCache<PathBuf, (u64, ResolutionFingerprint, u32)>>,
    epoch: AtomicU64,
}

impl Clone for ResolutionCache {
    fn clone(&self) -> Self {
        Self {
            cache: RefCell::new(LruCache::new(NonZeroUsize::new(DEFAULT_CAPACITY).unwrap())),
            results: RefCell::new(LruCache::new(NonZeroUsize::new(DEFAULT_CAPACITY).unwrap())),
            nlink_cache: RefCell::new(LruCache::new(
                NonZeroUsize::new(NLINK_CACHE_CAPACITY).unwrap(),
            )),
            epoch: AtomicU64::new(self.epoch.load(Ordering::Relaxed)),
        }
    }
}

impl ResolutionCache {
    pub fn new() -> Self {
        Self {
            cache: RefCell::new(LruCache::new(NonZeroUsize::new(DEFAULT_CAPACITY).unwrap())),
            results: RefCell::new(LruCache::new(NonZeroUsize::new(DEFAULT_CAPACITY).unwrap())),
            nlink_cache: RefCell::new(LruCache::new(
                NonZeroUsize::new(NLINK_CACHE_CAPACITY).unwrap(),
            )),
            epoch: AtomicU64::new(0),
        }
    }

    /// Current epoch. A resolution must snapshot this *before* its first
    /// lookup and pass it to both `lookup` and `insert`.
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Relaxed)
    }

    pub fn lookup(&self, key: &CacheKey, epoch: u64) -> Option<ResolutionResult> {
        let fingerprint = self.cache.borrow().peek(key)?.clone();
        if !fingerprint.is_valid() {
            self.cache.borrow_mut().pop(key);
            self.results.borrow_mut().pop(key);
            return None;
        }
        let (entry_epoch, result) = self.results.borrow_mut().get(key)?.clone();
        if entry_epoch != epoch {
            self.cache.borrow_mut().pop(key);
            self.results.borrow_mut().pop(key);
            return None;
        }
        Some(result)
    }

    pub fn insert(
        &self,
        key: CacheKey,
        result: ResolutionResult,
        fingerprint: ResolutionFingerprint,
        epoch: u64,
    ) {
        if fingerprint.is_empty() || self.epoch.load(Ordering::Relaxed) != epoch {
            return;
        }
        self.cache.borrow_mut().put(key.clone(), fingerprint);
        self.results.borrow_mut().put(key, (epoch, result));
    }

    pub fn lookup_nlink(&self, guest_path: &Path, epoch: u64) -> Option<u32> {
        let (entry_epoch, fingerprint, nlink) = self.nlink_cache.borrow().peek(guest_path)?.clone();
        if entry_epoch != epoch || !fingerprint.is_valid() {
            self.nlink_cache.borrow_mut().pop(guest_path);
            return None;
        }
        let _ = self.nlink_cache.borrow_mut().get(guest_path);
        Some(nlink)
    }

    pub fn insert_nlink(
        &self,
        guest_path: PathBuf,
        nlink: u32,
        fingerprint: ResolutionFingerprint,
        epoch: u64,
    ) {
        if fingerprint.is_empty() || self.epoch.load(Ordering::Relaxed) != epoch {
            return;
        }
        self.nlink_cache
            .borrow_mut()
            .put(guest_path, (epoch, fingerprint, nlink));
    }

    /// Invalidate every cached entry. Epoch-based: a single atomic bump makes
    /// all entries computed under an older epoch stale at lookup — race-free
    /// even against an in-flight resolution inserting after this call.
    pub fn clear(&self) {
        self.epoch.fetch_add(1, Ordering::Relaxed);
        self.cache.borrow_mut().clear();
        self.results.borrow_mut().clear();
        self.nlink_cache.borrow_mut().clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_record_absent_invalidates_even_when_parent_mtime_unchanged() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("created.txt");
        let dir_meta_before = fs::symlink_metadata(tmp.path()).unwrap();

        let mut fp = ResolutionFingerprint::new();
        fp.record_with_meta(tmp.path(), &dir_meta_before);
        fp.record_absent(&target);
        assert!(fp.is_valid());

        fs::write(&target, "hello").unwrap();
        // Restore parent directory's mtime/atime to simulate coarse-tick FS
        // where directory timestamps do not advance within the same tick.
        let orig_times = [
            libc::timespec {
                tv_sec: dir_meta_before.atime(),
                tv_nsec: dir_meta_before.atime_nsec(),
            },
            libc::timespec {
                tv_sec: dir_meta_before.mtime(),
                tv_nsec: dir_meta_before.mtime_nsec(),
            },
        ];
        let dir_c = std::ffi::CString::new(tmp.path().to_str().unwrap()).unwrap();
        unsafe {
            libc::utimensat(libc::AT_FDCWD, dir_c.as_ptr(), orig_times.as_ptr(), 0);
        }

        assert!(
            !fp.is_valid(),
            "negative stamp must invalidate fingerprint when file appears"
        );
    }
}
