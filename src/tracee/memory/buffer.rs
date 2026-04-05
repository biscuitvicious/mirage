use nix::sys::uio::RemoteIoVec;
use std::ops::{Add, AddAssign, Deref};

/// Represents a specific region of memory in a traced process.
///
/// A `RemoteBuffer` encapsulates a virtual address and a length.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct RemoteBuffer {
    /// The virtual address of the memory region.
    addr: u64,
    /// The total capacity of the memory region in bytes.
    len: usize,
}

impl RemoteBuffer {
    /// Creates a new `RemoteBuffer` starting at `address` with the given `length`.
    pub fn new(address: u64, length: usize) -> Self {
        Self {
            addr: address,
            len: length,
        }
    }

    /// Returns the virtual address of the memory region.
    pub fn addr(&self) -> u64 {
        self.addr
    }

    /// Returns the total capacity of the memory region in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the buffer is empty (i.e., `len()` is 0).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn check_add(&self, offset: usize) {
        assert!(
            offset <= self.len,
            "offset 0x{:x} is out of buffer bounds [0x{:x}]",
            offset,
            self.len,
        );
    }
}

impl Deref for RemoteBuffer {
    type Target = u64;

    /// Dereferences the buffer to its current absolute virtual address.
    fn deref(&self) -> &Self::Target {
        &self.addr
    }
}

impl From<RemoteBuffer> for u64 {
    /// Converts the buffer to its current absolute virtual address.
    fn from(rb: RemoteBuffer) -> Self {
        rb.addr
    }
}

impl From<RemoteBuffer> for RemoteIoVec {
    /// Converts the remaining part of the `RemoteBuffer` into a `RemoteIoVec`.
    fn from(rb: RemoteBuffer) -> Self {
        RemoteIoVec {
            base: rb.addr as usize,
            len: rb.len,
        }
    }
}

impl Add<usize> for RemoteBuffer {
    type Output = Self;

    /// Advances the buffer cursor by `rhs` bytes.
    ///
    /// ### Preconditions
    /// - `rhs` must be <= [`Self::len()`]
    fn add(self, rhs: usize) -> Self::Output {
        self.check_add(rhs);
        Self {
            addr: self.addr + rhs as u64,
            len: self.len - rhs,
        }
    }
}

impl AddAssign<usize> for RemoteBuffer {
    /// Advances the buffer cursor by `rhs` bytes in place.
    ///
    /// ### Preconditions
    /// - `rhs` must be <= [`Self::len()`]
    fn add_assign(&mut self, rhs: usize) {
        self.check_add(rhs);
        self.addr = self.addr + rhs as u64;
        self.len -= rhs;
    }
}
