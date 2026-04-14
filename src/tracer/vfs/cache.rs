use std::cell::{Cell, RefCell};
use std::num::NonZeroUsize;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use lru::LruCache;

use super::{FsOp, ResolutionResult, Symlinks};

// ── Cache Key ─────────────────────────────────────────────────────────────────

/// Cache key: uniquely identifies a resolution request.
/// The combination of guest path, operation mode, and symlink policy
/// determines the resolved host path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct CacheKey {
    pub guest_path: PathBuf,
    pub op: FsOp,
    pub symlinks: Symlinks,
}

// ── Resolution Fingerprint ───────────────────────────────────────────────────

/// Records filesystem metadata observed during path resolution.
/// On cache lookup, each recorded path is re-stat'd. If any mtime
/// differs (or the path no longer exists), the cache entry is invalidated.
///
/// This correctly handles:
/// - Symlink retargeted by external actor → symlink mtime changes → miss
/// - File dropped into overlay → parent dir mtime changes → miss
/// - Whiteout added/removed → parent dir mtime changes → miss
/// - Nothing changed → all mtimes match → hit
#[derive(Debug, Clone)]
pub(super) struct ResolutionFingerprint {
    /// (host_path, mtime_nsec) for each path stat'd during resolution.
    entries: Vec<(PathBuf, i64)>,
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

    /// Record the mtime of a host path that was stat'd during resolution.
    /// If the path doesn't exist, still record it (existence is part of the fingerprint).
    pub fn record(&mut self, path: &PathBuf) {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => self.entries.push((path.clone(), meta.mtime_nsec())),
            Err(_) => {
                self.entries.push((path.clone(), 0));
            }
        }
    }

    /// Record the mtime of a path using already-obtained metadata.
    /// Avoids a redundant symlink_metadata syscall.
    pub fn record_with_meta(&mut self, path: &std::path::Path, meta: &std::fs::Metadata) {
        self.entries.push((path.to_path_buf(), meta.mtime_nsec()));
    }

    /// Validate that all recorded mtimes still match the filesystem.
    /// Returns true if the fingerprint is still valid (cache hit).
    fn is_valid(&self) -> bool {
        self.entries.iter().all(
            |(path, cached_mtime)| match std::fs::symlink_metadata(path) {
                Ok(meta) => meta.mtime_nsec() == *cached_mtime,
                Err(_) => false,
            },
        )
    }
}

// ── Resolution Cache ────────────────────────────────────────────────────────

const DEFAULT_CAPACITY: usize = 2048;

/// LRU cache for path resolution results with modtime validation.
#[derive(Debug)]
pub(super) struct ResolutionCache {
    cache: RefCell<LruCache<CacheKey, ResolutionFingerprint>>,
    results: RefCell<LruCache<CacheKey, ResolutionResult>>,
    hits: Cell<usize>,
    misses: Cell<usize>,
}

impl Clone for ResolutionCache {
    fn clone(&self) -> Self {
        // Cache contents are discarded on clone (VFS is cloned infrequently).
        Self {
            cache: RefCell::new(LruCache::new(NonZeroUsize::new(DEFAULT_CAPACITY).unwrap())),
            results: RefCell::new(LruCache::new(NonZeroUsize::new(DEFAULT_CAPACITY).unwrap())),
            hits: Cell::new(self.hits.get()),
            misses: Cell::new(self.misses.get()),
        }
    }
}

impl ResolutionCache {
    pub fn new() -> Self {
        Self {
            cache: RefCell::new(LruCache::new(NonZeroUsize::new(DEFAULT_CAPACITY).unwrap())),
            results: RefCell::new(LruCache::new(NonZeroUsize::new(DEFAULT_CAPACITY).unwrap())),
            hits: Cell::new(0),
            misses: Cell::new(0),
        }
    }

    /// Look up a cached result. Returns `Some(result)` if the cache entry
    /// exists and its fingerprint is still valid.
    pub fn lookup(&self, key: &CacheKey) -> Option<ResolutionResult> {
        let fingerprint = self.cache.borrow().peek(key)?.clone();
        if fingerprint.is_valid() {
            self.hits.set(self.hits.get() + 1);
            return self.results.borrow_mut().get(key).cloned();
        }
        // Fingerprint invalid — remove stale entry
        self.cache.borrow_mut().pop(key);
        self.results.borrow_mut().pop(key);
        None
    }

    /// Insert a new resolution result with its fingerprint.
    pub fn insert(
        &self,
        key: CacheKey,
        result: ResolutionResult,
        fingerprint: ResolutionFingerprint,
    ) {
        self.misses.set(self.misses.get() + 1);
        self.cache.borrow_mut().put(key.clone(), fingerprint);
        self.results.borrow_mut().put(key, result);
    }

    pub fn stats(&self) -> (usize, usize) {
        (self.hits.get(), self.misses.get())
    }
}
