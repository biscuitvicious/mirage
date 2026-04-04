use nix::sys::uio::RemoteIoVec;
use std::ops::{Add, AddAssign, Deref, DerefMut};

/// Represents a specific region of memory in a traced process.
///
/// A `RemoteBuffer` encapsulates a starting virtual address and a total length.
/// It maintains a `curr` pointer which acts as an offset-aware cursor into the region.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct RemoteBuffer {
    /// The base virtual address of the memory region.
    base: u64,
    /// The current absolute virtual address (the cursor).
    curr: u64,
    /// The total capacity of the memory region in bytes.
    len: usize,
}

impl RemoteBuffer {
    /// Creates a new `RemoteBuffer` starting at `address` with the given `length`.
    pub fn new(address: u64, length: usize) -> Self {
        Self {
            base: address,
            curr: address,
            len: length,
        }
    }

    /// Returns the base virtual address of the memory region.
    pub fn base(&self) -> u64 {
        self.base
    }

    /// Returns the total capacity of the memory region in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns the number of bytes remaining in the buffer from the current offset.
    pub fn remaining_length(&self) -> usize {
        let offset = (self.curr - self.base) as usize;
        self.len.saturating_sub(offset)
    }

    /// Sets the cursor to a specific absolute address.
    ///
    /// ### Preconditions
    /// - `addr` must be within the bounds of the buffer: `[base, base + len]`.
    pub fn set(&mut self, addr: u64) {
        self.check_bounds(addr);
        self.curr = addr;
    }

    fn check_bounds(&self, addr: u64) {
        let end = self.base + self.len as u64;
        assert!(
            addr >= self.base && addr <= end,
            "address 0x{:x} is out of buffer bounds [0x{:x}, 0x{:x}]",
            addr,
            self.base,
            end
        );
    }
}

impl Deref for RemoteBuffer {
    type Target = u64;

    /// Dereferences the buffer to its current absolute virtual address.
    fn deref(&self) -> &Self::Target {
        &self.curr
    }
}

impl DerefMut for RemoteBuffer {
    /// Returns a mutable reference to the cursor.
    ///
    /// ### Warning
    /// Assignments made directly through this reference are **not** bounds-checked.
    /// Use [`Self::set`] or [`AddAssign`] for validated mutations.
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.curr
    }
}

impl From<RemoteBuffer> for u64 {
    /// Converts the buffer to its current absolute virtual address.
    fn from(rb: RemoteBuffer) -> Self {
        rb.curr
    }
}

impl From<RemoteBuffer> for RemoteIoVec {
    /// Converts the remaining part of the `RemoteBuffer` into a `RemoteIoVec`.
    fn from(rb: RemoteBuffer) -> Self {
        RemoteIoVec {
            base: rb.curr as usize,
            len: rb.remaining_length(),
        }
    }
}

impl Add<usize> for RemoteBuffer {
    type Output = Self;

    /// Advances the buffer cursor by `rhs` bytes.
    ///
    /// ### Preconditions
    /// - The resulting address must be within the bounds of the buffer.
    fn add(self, rhs: usize) -> Self::Output {
        let new_curr = self.curr + rhs as u64;
        self.check_bounds(new_curr);
        Self {
            base: self.base,
            curr: new_curr,
            len: self.len,
        }
    }
}

impl AddAssign<usize> for RemoteBuffer {
    /// Advances the buffer cursor by `rhs` bytes in place.
    ///
    /// ### Preconditions
    /// - The resulting address must be within the bounds of the buffer.
    fn add_assign(&mut self, rhs: usize) {
        let new_curr = self.curr + rhs as u64;
        self.check_bounds(new_curr);
        self.curr = new_curr;
    }
}
