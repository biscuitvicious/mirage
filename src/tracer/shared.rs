//! `Shared<T>` — an `Arc<RefCell<T>>` that can cross a thread boundary.
//!
//! `Arc<T>` is only `Send` when `T: Sync`, and `RefCell<T>` is never `Sync`,
//! so a plain `Arc<RefCell<T>>` cannot be moved into a spawned thread — even
//! though such a handoff is actually sound here: the tracer is strictly
//! single-threaded, and the cell is never accessed by two threads at once.

use std::{cell::RefCell, ops::Deref, sync::Arc};

/// An `Arc<RefCell<T>>` with `Send + Sync`, for the single-threaded tracer.
///
/// The inner `RefCell` is still the access primitive: `Deref` exposes the
/// `Arc<RefCell<T>>`, so call sites keep using `borrow()`/`borrow_mut()` with
/// no added synchronization (and no lock-poisoning or re-entrancy concerns).
///
/// # Safety contract
///
/// A `Shared<T>` may cross threads only as part of the bootstrap state being
/// moved atomically into the hypervisor's single background thread (in
/// `Child::spawn`, `Mirage::start`). That thread runs the **entire** bootstrap
/// — `posix_spawn`, `PTRACE_SEIZE`, the execve-stop wait, and the handover —
/// because the ptrace relationship is bound to the seizing thread. It then
/// drives the whole process tree from the same thread; every
/// `borrow`/`borrow_mut` of the wrapped cell happens there.
/// `Hypervisor::run` re-points every thread's `VfsRef` and hands out clones of
/// `stats`/`env` — all within the owning thread — so the cell is never touched
/// by two threads at once, which is exactly the condition `RefCell` requires.
///
/// `RefCell`'s runtime borrow checker remains as a backstop: even a contract
/// violation panics cleanly rather than causing data races.
///
/// If the tracer ever gains a second thread that touches the same
/// `ProcessEnvironment`/`ProgramStats` (e.g. Phase 9 multiplexing helpers),
/// this must be replaced with a `Mutex`/`RwLock`.
pub struct Shared<T>(Arc<RefCell<T>>);

impl<T> Shared<T> {
    pub fn new(value: T) -> Self {
        Shared(Arc::new(RefCell::new(value)))
    }

    /// Identity of the underlying `Arc` — equal for every clone of the same
    /// `Shared`, distinct across `Shared::new` calls.
    pub(crate) fn id(&self) -> SharedId {
        SharedId(Arc::as_ptr(&self.0) as usize)
    }
}

/// A stable identity for a [`Shared<T>`] instance (the address of its
/// underlying `Arc`), equal for every clone. Used to key per-root state in
/// the multiplexed hypervisor, where traced threads carry clones of their
/// root's `Shared<ProgramStats>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SharedId(usize);

impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        Shared(Arc::clone(&self.0))
    }
}

impl<T> Deref for Shared<T> {
    type Target = Arc<RefCell<T>>;

    fn deref(&self) -> &Arc<RefCell<T>> {
        &self.0
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for Shared<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

// SAFETY: only one thread accesses the wrapped cell at a time (see the module
// contract); the wrapper exists solely to move the single-owner `Arc` across
// the thread boundary at `Mirage::start`.
unsafe impl<T: Send> Send for Shared<T> {}
// `Sync` requires only `T: Send` (not `T: Sync`): clones of the `Arc` may be
// shared, but access still happens only on the one tracing thread.
unsafe impl<T: Send> Sync for Shared<T> {}

#[cfg(test)]
mod tests {
    use super::*;

    /// `SharedId` is stable across clones of the same `Shared` and distinct
    /// across independent instances (the multiplexed hypervisor keys
    /// per-root state by it).
    #[test]
    fn test_shared_id_identity() {
        let a = Shared::new(1usize);
        let b = a.clone();
        let c = Shared::new(1usize);

        assert_eq!(a.id(), b.id(), "clones share one identity");
        assert_ne!(a.id(), c.id(), "independent instances differ");
    }

    /// The id survives moving through the map (Hash/Eq/Copy ergonomics).
    #[test]
    fn test_shared_id_as_map_key() {
        let mut map = std::collections::HashMap::new();
        let s = Shared::new(0u8);
        map.insert(s.id(), "root");
        assert_eq!(map.get(&s.clone().id()), Some(&"root"));
    }
}
