//! `Shared<T>` — thread-safe shared state wrapped in `Arc<Mutex<T>>`.
//!
//! Provides thread-safe interior mutability across the hypervisor and traced
//! threads. Replaces the legacy `Arc<RefCell<T>>` single-threaded container as
//! part of the multi-threaded hypervisor architecture (Phase M1).

use std::{
    fmt,
    sync::{Arc, Mutex, MutexGuard},
};

/// An `Arc<Mutex<T>>` container for shared per-process and per-root state
/// (`ProcessEnvironment`, `ProgramStats`).
pub struct Shared<T>(Arc<Mutex<T>>);

impl<T> Shared<T> {
    pub fn new(value: T) -> Self {
        Shared(Arc::new(Mutex::new(value)))
    }

    /// Acquires exclusive access to the wrapped value.
    ///
    /// # Panics
    /// Panics if the lock is poisoned (another thread panicked while holding
    /// it).
    pub fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock().expect("Shared lock poisoned")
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

impl<T: fmt::Debug> fmt::Debug for Shared<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.try_lock() {
            Ok(guard) => f.debug_tuple("Shared").field(&*guard).finish(),
            Err(_) => f.debug_tuple("Shared").field(&"<locked>").finish(),
        }
    }
}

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

    #[test]
    fn test_shared_lock_mutation() {
        let shared = Shared::new(42);
        *shared.lock() += 1;
        assert_eq!(*shared.lock(), 43);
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
