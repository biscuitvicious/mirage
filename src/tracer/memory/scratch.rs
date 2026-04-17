use std::{
    collections::BTreeMap,
    error::Error,
    fmt::{Debug, Display},
    hash::{Hash, Hasher},
    ops::Deref,
    sync::{Arc, Mutex},
};

use nix::errno::Errno;

use util::{
    fmt::{ByteSize, Hex, Raw},
    mem::KB,
};

use crate::tracee::memory::buffer::RemoteBuffer;

/// Errors that can occur during scratch area memory allocation.
#[derive(Debug)]
pub enum ScratchAllocationError {
    MmapFailed(Errno),
    RegisterAccessFailed(Errno),
    InsufficientAllocationSize { required: usize, available: usize },
    ScratchAreaNotInitialized,
}

impl Display for ScratchAllocationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl Error for ScratchAllocationError {}

#[derive(Clone)]
pub struct ScratchAllocation(Arc<ScratchAllocationInner>);

impl ScratchAllocation {
    pub fn addr(&self) -> u64 {
        self.0.buffer.addr()
    }

    pub fn size(&self) -> usize {
        self.0.buffer.size()
    }
}

impl Debug for ScratchAllocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScratchAllocation")
            .field("addr", &Hex(self.0.buffer.addr()))
            .field("size", &ByteSize(self.0.buffer.size()).to_string())
            .finish()
    }
}

impl Display for ScratchAllocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "@{}: {}",
            &Hex(self.0.buffer.addr()),
            &ByteSize(self.0.buffer.size())
        )
    }
}

impl From<ScratchAllocation> for u64 {
    fn from(allocation: ScratchAllocation) -> Self {
        allocation.addr()
    }
}

impl From<&ScratchAllocation> for u64 {
    fn from(allocation: &ScratchAllocation) -> Self {
        allocation.addr()
    }
}

impl Deref for ScratchAllocation {
    type Target = u64;

    fn deref(&self) -> &Self::Target {
        self.0.buffer.deref()
    }
}

impl PartialEq for ScratchAllocation {
    fn eq(&self, other: &Self) -> bool {
        self.0.buffer == other.0.buffer
    }
}

impl Eq for ScratchAllocation {}

impl Hash for ScratchAllocation {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.buffer.hash(state);
    }
}

struct ScratchAllocationInner {
    buffer: RemoteBuffer,
    area: TracerScratchArea,
}

impl Drop for ScratchAllocationInner {
    fn drop(&mut self) {
        self.area.release(self.buffer);
    }
}

#[derive(Clone)]
pub struct TracerScratchArea {
    pub orig: RemoteBuffer,
    inner: Arc<Mutex<Inner>>,
}

impl TracerScratchArea {
    pub const DEFAULT_SIZE: usize = 64 * KB;
    pub const MIN_ALLOC_SIZE: usize = 256;

    pub fn new(buffer: RemoteBuffer) -> Self {
        Self {
            orig: buffer,
            inner: Arc::new(Mutex::new(Inner {
                remain: buffer,
                ready: BTreeMap::new(),
            })),
        }
    }

    pub fn allocate(&self, required: usize) -> Result<ScratchAllocation, ScratchAllocationError> {
        let alloc_size = required
            .next_power_of_two()
            .max(TracerScratchArea::MIN_ALLOC_SIZE);

        let mut inner = self.inner.lock().unwrap();

        // 1. Search for matching allocation in free list
        // We look for the smallest bucket that is >= alloc_size and not empty.
        let found = inner
            .ready
            .range_mut(alloc_size..)
            .find(|(_, v)| !v.is_empty())
            .map(|(_, v)| v.pop().unwrap());

        if let Some(buffer) = found {
            return Ok(ScratchAllocation(Arc::new(ScratchAllocationInner {
                buffer,
                area: self.clone(),
            })));
        }

        // 2. Bump allocate if no pooled buffer fits
        if alloc_size > inner.remain.size() {
            return Err(ScratchAllocationError::InsufficientAllocationSize {
                required: alloc_size,
                available: inner.remain.size(),
            });
        }

        let buffer = RemoteBuffer::new(inner.remain.addr(), alloc_size);
        inner.remain += alloc_size;

        Ok(ScratchAllocation(Arc::new(ScratchAllocationInner {
            buffer,
            area: self.clone(),
        })))
    }

    fn release(&self, buffer: RemoteBuffer) {
        let mut inner = self.inner.lock().unwrap();
        inner.ready.entry(buffer.size()).or_default().push(buffer);
    }
}

impl Debug for TracerScratchArea {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.inner.lock().unwrap();

        f.debug_struct("TracerScratchArea")
            .field("addr", &Hex(self.orig.addr()))
            .field("size", &ByteSize(self.orig.size()))
            .field("remain", &ByteSize(inner.remain.size()))
            .field(
                "pool",
                &Raw(format!(
                    "{}/{}:{{{}}}",
                    inner.ready.values().map(|bufs| bufs.len()).sum::<usize>(),
                    ByteSize(
                        inner
                            .ready
                            .iter()
                            .map(|(size, bufs)| size * bufs.len())
                            .sum::<usize>()
                    ),
                    inner
                        .ready
                        .iter()
                        .map(|(size, bufs)| format!("{}x{}", bufs.len(), ByteSize(*size)))
                        .collect::<Vec<_>>()
                        .join("+")
                )),
            )
            .finish()
    }
}

struct Inner {
    remain: RemoteBuffer,
    ready: BTreeMap<usize, Vec<RemoteBuffer>>,
}

#[cfg(test)]
mod tests {

    use super::*;

    fn make_scratch(size: usize) -> TracerScratchArea {
        TracerScratchArea::new(RemoteBuffer::new(0x10000, size))
    }

    #[test]
    fn test_pooling_reuses_same_size() {
        let scratch = make_scratch(1024);
        let addr_a;
        {
            let a = scratch.allocate(10).unwrap();
            addr_a = a.addr();
            assert_eq!(a.size(), 256); // 10.next_power_of_two() is 16, but MIN_ALLOC_SIZE is 256
        }
        // a is dropped here, so it should be in the free list

        let b = scratch.allocate(10).unwrap();
        assert_eq!(b.addr(), addr_a);
        assert_eq!(b.size(), 256);
    }

    #[test]
    fn test_pooling_prefers_exact_or_larger() {
        let scratch = make_scratch(1024);
        let addr_256;
        let addr_512;

        {
            let a = scratch.allocate(100).unwrap(); // MIN_ALLOC_SIZE = 256
            addr_256 = a.addr();
        }
        {
            let b = scratch.allocate(512).unwrap();
            addr_512 = b.addr();
        }

        // Both 256 and 512 are in free list now.
        // If we ask for 10, it should take 256 (the smallest that fits).
        let c = scratch.allocate(10).unwrap();
        assert_eq!(c.addr(), addr_256);
        assert_eq!(c.size(), 256);

        // If we ask for 300, it should take 512.
        let d = scratch.allocate(300).unwrap();
        assert_eq!(d.addr(), addr_512);
        assert_eq!(d.size(), 512);
    }

    #[test]
    fn test_bump_allocates_sequential_regions() {
        let scratch = make_scratch(1024);
        let a = scratch.allocate(10).unwrap();
        let b = scratch.allocate(512).unwrap();

        assert_eq!(a.size(), 256);
        assert_eq!(a.addr(), 0x10000);

        assert_eq!(b.size(), 512);
        assert_eq!(b.addr(), 0x10000 + 256);
    }

    #[test]
    fn test_alloc_exceeds_max() {
        let scratch = make_scratch(64);
        let result = scratch.allocate(65);

        assert!(result.is_err());
        match result.unwrap_err() {
            ScratchAllocationError::InsufficientAllocationSize {
                required,
                available,
            } => {
                assert_eq!(required, 256); // 65.next_power_of_two() is 128, but MIN_ALLOC_SIZE is 256
                assert_eq!(available, 64);
            }
            other => panic!("unexpected error: {:?}", other),
        }
    }

    #[test]
    fn test_alloc_one_byte() {
        let scratch = make_scratch(1024);
        let alloc = scratch.allocate(1).unwrap();
        assert_eq!(alloc.size(), 256);
        assert_eq!(alloc.addr(), 0x10000);
    }

    #[test]
    fn test_alloc_zero() {
        let scratch = make_scratch(1024);
        let alloc = scratch.allocate(0).unwrap();
        // 0.next_power_of_two() is 1, but MIN_ALLOC_SIZE is 256
        assert_eq!(alloc.size(), 256);
    }
}
