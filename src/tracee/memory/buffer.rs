use std::{
    fmt::{Debug, Display},
    ops::{Add, AddAssign, Deref},
};

use util::fmt::{ByteSize, Hex};

use super::uio::RemoteIoVec;

/// Represents a specific region of memory in a traced process.
///
/// A `RemoteBuffer` encapsulates a virtual address and a length.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RemoteBuffer {
    /// The virtual address of the memory region.
    addr: u64,
    /// The total capacity of the memory region in bytes.
    size: usize,
}

impl RemoteBuffer {
    /// Creates a new `RemoteBuffer` starting at `address` with the given
    /// `length`.
    pub fn new(address: u64, length: usize) -> Self {
        Self {
            addr: address,
            size: length,
        }
    }

    /// Returns the virtual address of the memory region.
    pub fn addr(&self) -> u64 {
        self.addr
    }

    /// Returns the total capacity of the memory region in bytes.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Returns `true` if the buffer is empty (i.e., `len()` is 0).
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }
}

impl Debug for RemoteBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RemoteBuffer@{}:{}B", &Hex(self.addr), self.size)
    }
}

impl Display for RemoteBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "@{}:{}", &Hex(self.addr), &ByteSize(self.size))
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
            len: rb.size,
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
        let mut copy = self;
        copy += rhs;
        copy
    }
}

impl AddAssign<usize> for RemoteBuffer {
    /// Advances the buffer cursor by `rhs` bytes in place.
    ///
    /// ### Preconditions
    /// - `rhs` must be <= [`Self::len()`]
    fn add_assign(&mut self, rhs: usize) {
        assert!(
            rhs <= self.size,
            "offset {} is out of buffer bounds: {}",
            rhs,
            self.size,
        );

        self.addr = self.addr + rhs as u64;
        self.size -= rhs;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_and_getters() {
        let rb = RemoteBuffer::new(0x1234, 100);
        assert_eq!(rb.addr(), 0x1234);
        assert_eq!(rb.size(), 100);
        assert!(!rb.is_empty());

        let empty = RemoteBuffer::new(0x5678, 0);
        assert_eq!(empty.addr(), 0x5678);
        assert_eq!(empty.size(), 0);
        assert!(empty.is_empty());
    }

    #[test]
    fn test_debug_display() {
        let rb = RemoteBuffer::new(0x1234ABCD, 1024);
        // format_byte_size(1024) -> "1kB"
        // Hex(0x1234ABCD) -> "0x1234ABCD"
        // Debug format: "RemoteBuffer@0x1234ABCD:1024B"
        assert_eq!(format!("{:?}", rb), "RemoteBuffer@0x1234ABCD:1024B");
        // Display format: "@0x1234ABCD:1kB"
        assert_eq!(format!("{}", rb), "@0x1234ABCD:1kB");

        let rb = RemoteBuffer::new(0x1234ABCD, 12345678);
        // format_byte_size(12345678) -> "11.77MB" (12345678 / 1024 / 1024 = 11.7737...)
        assert_eq!(format!("{:?}", rb), "RemoteBuffer@0x1234ABCD:12345678B");
        assert_eq!(format!("{}", rb), "@0x1234ABCD:11.77MB");

        let rb_small = RemoteBuffer::new(5, 10);
        // Hex(5) -> "5"
        // ByteSize(10) -> "10B"
        assert_eq!(format!("{}", rb_small), "@5:10B");
    }

    #[test]
    fn test_deref_and_into_u64() {
        let rb = RemoteBuffer::new(0x1234, 100);
        assert_eq!(*rb, 0x1234);
        let addr: u64 = u64::from(rb);
        assert_eq!(addr, 0x1234);
    }

    #[test]
    fn test_into_remote_io_vec() {
        let rb = RemoteBuffer::new(0x1234, 100);
        let iov: RemoteIoVec = rb.into();
        assert_eq!(iov.base, 0x1234);
        assert_eq!(iov.len, 100);
    }

    #[test]
    fn test_add() {
        let rb = RemoteBuffer::new(0x1000, 100);
        let rb2 = rb + 10;
        assert_eq!(rb2.addr(), 0x100a);
        assert_eq!(rb2.size(), 90);

        // Original should be unchanged
        assert_eq!(rb.addr(), 0x1000);
        assert_eq!(rb.size(), 100);

        let rb3 = rb + 0;
        assert_eq!(rb3.addr(), 0x1000);
        assert_eq!(rb3.size(), 100);

        let rb4 = rb + 100;
        assert_eq!(rb4.addr(), 0x1064);
        assert_eq!(rb4.size(), 0);
    }

    #[test]
    fn test_add_assign() {
        let mut rb = RemoteBuffer::new(0x1000, 100);
        rb += 10;
        assert_eq!(rb.addr(), 0x100a);
        assert_eq!(rb.size(), 90);

        rb += 90;
        assert_eq!(rb.addr(), 0x1064);
        assert_eq!(rb.size(), 0);
    }

    #[test]
    #[should_panic(expected = "is out of buffer bounds")]
    fn test_add_overflow() {
        let rb = RemoteBuffer::new(0x1000, 10);
        let _ = rb + 11;
    }

    #[test]
    #[should_panic(expected = "is out of buffer bounds")]
    fn test_add_assign_overflow() {
        let mut rb = RemoteBuffer::new(0x1000, 10);
        rb += 11;
    }
}
