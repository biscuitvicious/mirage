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
            Hex(self.0.buffer.addr()),
            ByteSize(self.0.buffer.size())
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
        Self::from_regions(&[buffer])
    }

    /// Creates a fresh allocator owning `regions` with all spans initially
    /// free (used on `fork()` so the child inherits the CoW-mapped scratch
    /// pages with an independent free-list).
    pub fn from_regions(regions: &[RemoteBuffer]) -> Self {
        let orig = regions
            .first()
            .copied()
            .unwrap_or_else(|| RemoteBuffer::new(0, 0));
        let mut free_by_addr = BTreeMap::new();
        for &r in regions {
            if r.size() > 0 {
                insert_coalesced(&mut free_by_addr, r.addr(), r.size());
            }
        }
        Self {
            orig,
            inner: Arc::new(Mutex::new(Inner {
                regions: regions.to_vec(),
                free_by_addr,
            })),
        }
    }

    /// Returns a snapshot of all backing `mmap` regions owned by this area.
    pub fn regions(&self) -> Vec<RemoteBuffer> {
        self.inner.lock().unwrap().regions.clone()
    }

    /// Adds a newly `mmap`'d region to this scratch area, making its span
    /// immediately available for allocation (and coalescing if adjacent).
    pub fn add_region(&self, buffer: RemoteBuffer) {
        if buffer.size() == 0 {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        inner.regions.push(buffer);
        insert_coalesced(&mut inner.free_by_addr, buffer.addr(), buffer.size());
    }

    fn align_size(required: usize) -> usize {
        let min = Self::MIN_ALLOC_SIZE;
        let clamped = required.max(min);
        clamped.div_ceil(min) * min
    }

    pub fn allocate(&self, required: usize) -> Result<ScratchAllocation, ScratchAllocationError> {
        let alloc_size = Self::align_size(required);

        let mut inner = self.inner.lock().unwrap();

        // Best-fit search across coalesced free spans so small requests do not
        // fragment large contiguous spans unnecessarily.
        let best = inner
            .free_by_addr
            .iter()
            .filter(|&(_, &len)| len >= alloc_size)
            .min_by_key(|&(&addr, &len)| (len, addr))
            .map(|(&addr, &len)| (addr, len));

        let Some((addr, len)) = best else {
            let max_avail = inner.free_by_addr.values().copied().max().unwrap_or(0);
            return Err(ScratchAllocationError::InsufficientAllocationSize {
                required: alloc_size,
                available: max_avail,
            });
        };

        inner.free_by_addr.remove(&addr);
        if len > alloc_size {
            inner
                .free_by_addr
                .insert(addr + alloc_size as u64, len - alloc_size);
        }

        let buffer = RemoteBuffer::new(addr, alloc_size);
        Ok(ScratchAllocation(Arc::new(ScratchAllocationInner {
            buffer,
            area: self.clone(),
        })))
    }

    fn release(&self, buffer: RemoteBuffer) {
        let mut inner = self.inner.lock().unwrap();
        insert_coalesced(&mut inner.free_by_addr, buffer.addr(), buffer.size());
    }
}

/// Inserts `[addr, addr + len)` into `free_by_addr`, coalescing with any
/// immediately adjacent predecessor and/or successor free spans.
fn insert_coalesced(free_by_addr: &mut BTreeMap<u64, usize>, mut addr: u64, mut len: usize) {
    if let Some((&prev_addr, &prev_len)) = free_by_addr.range(..addr).next_back()
        && prev_addr + prev_len as u64 == addr
    {
        free_by_addr.remove(&prev_addr);
        addr = prev_addr;
        len += prev_len;
    }

    let end = addr + len as u64;
    if let Some(&next_len) = free_by_addr.get(&end) {
        free_by_addr.remove(&end);
        len += next_len;
    }

    free_by_addr.insert(addr, len);
}

impl Debug for TracerScratchArea {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.inner.lock().unwrap();
        let total_size: usize = inner.regions.iter().map(|r| r.size()).sum();
        let free_total: usize = inner.free_by_addr.values().sum();

        f.debug_struct("TracerScratchArea")
            .field("addr", &Hex(self.orig.addr()))
            .field("regions", &inner.regions.len())
            .field("size", &ByteSize(total_size))
            .field("free", &ByteSize(free_total))
            .field(
                "spans",
                &Raw(format!(
                    "{}/{}",
                    inner.free_by_addr.len(),
                    ByteSize(free_total)
                )),
            )
            .finish()
    }
}

struct Inner {
    regions: Vec<RemoteBuffer>,
    free_by_addr: BTreeMap<u64, usize>,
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
            assert_eq!(a.size(), 256);
        }
        // a is dropped here, so [0x10000, 1024) is coalesced back.

        let b = scratch.allocate(10).unwrap();
        assert_eq!(b.addr(), addr_a);
        assert_eq!(b.size(), 256);
    }

    #[test]
    fn test_best_fit_and_coalescing_prevent_fragmentation() {
        let scratch = make_scratch(64 * KB);

        // Fill the entire 64 KiB pool with 256 x 256-byte allocations.
        let mut smalls = Vec::new();
        for _ in 0..256 {
            smalls.push(scratch.allocate(100).unwrap());
        }
        assert!(scratch.allocate(1).is_err());

        // Drop all 256 allocations: coalescing must restore a single 64 KiB span!
        drop(smalls);
        let full = scratch.allocate(64 * KB).unwrap();
        assert_eq!(full.addr(), 0x10000);
        assert_eq!(full.size(), 64 * KB);
        drop(full);

        // Best-fit check with pinned barrier between a 256-byte hole and a 512-byte hole.
        let a = scratch.allocate(256).unwrap();
        let barrier1 = scratch.allocate(256).unwrap();
        let b = scratch.allocate(512).unwrap();
        let barrier2 = scratch.allocate(256).unwrap();
        let addr_256 = a.addr();
        let addr_512 = b.addr();
        drop(a);
        drop(b);

        let c = scratch.allocate(10).unwrap();
        assert_eq!(c.addr(), addr_256);
        let d = scratch.allocate(300).unwrap();
        assert_eq!(d.addr(), addr_512);
        drop((barrier1, barrier2, c, d));
    }

    #[test]
    fn test_dynamic_growth_and_fork_region_isolation() {
        let scratch = make_scratch(1024);
        assert!(scratch.allocate(2048).is_err());

        // Add a second 4 KiB region -> 2048-byte allocation now succeeds!
        scratch.add_region(RemoteBuffer::new(0x20000, 4096));
        let big = scratch.allocate(2048).unwrap();
        assert_eq!(big.addr(), 0x20000);
        assert_eq!(big.size(), 2048);

        // Fork clone sees both regions completely free independently of parent.
        let child = TracerScratchArea::from_regions(&scratch.regions());
        let child_big = child.allocate(4096).unwrap();
        assert_eq!(child_big.addr(), 0x20000);
        assert_eq!(child_big.size(), 4096);
        drop((big, child_big));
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
                assert_eq!(required, 256);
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
        assert_eq!(alloc.size(), 256);
    }
}
