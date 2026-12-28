# VFS Performance Optimizations — Phase 2

## TODO

- [x] **Optimization 5**: Collapse redundant `entry.load()` calls — load registers once, pass `Registers` through call chain
- [x] **Optimization 6**: Fix `with()` pattern — eliminate redundant re-read in `save()`
- [x] **Optimization 7**: Stack-allocate `read_mem` buffer — replace `Vec<u8>` with `[u8; 256]`
- [x] **Optimization 8**: Return symlink info from resolve — avoid re-stat in `resolve_impl`
- [x] **Optimization 9**: Path resolution cache with modtime validation
- [x] **Optimization 10**: Swap global allocator — `mimalloc` or `tikv-jemallocator` to address musl gap
- [x] **Optimization 4**: Add cwd to Gauntlet and pass it to mirage via `--workdir`, or default to the actual current directory back-resolved to a guest path — `Gauntlet::with_workdir`/`with_workdir_ref` and `vfs::resolve_guest_workdir` implemented.

---

## Background & Metrics

Baseline (after Phase 1 optimizations), gnu target, `test_threading_stress_heavy_filesystem::case_1`:

| Metric | Value |
|--------|-------|
| Total | ~6.5s |
| Dispatch | ~5.5s |
| Syscalls | ~590K |
| Top syscalls | openat (20%), newfstatat (14%), access (10%) |

Per intercepted path syscall, the cost model:
- ~7 ptrace calls (PTRACE_GETREGS/PTRACE_SETREGS)
- ~2-3 process_vm_readv/writev calls
- ~10-12 host stat syscalls (VFS resolution)
- **~20-22 total kernel crossings per path syscall**

Musl target is ~2x slower than gnu (~14s vs ~6.5s) despite identical syscall counts. Root cause: musl's allocator lacks per-thread caches (tcache), causing overhead on the ~10-20 small allocations per path syscall.

---

## Optimization 5: Collapse redundant `entry.load()` calls

**Problem:** `handle_syscall_entry` calls `registers.entry.load()` (PTRACE_GETREGS) multiple times per intercepted syscall. Each load is a kernel ptrace call (~1-5μs). For `openat`, registers are loaded 3 times (write-intent check, symlink rule check, inside `auto_resolve_path_args`). Registers don't change while the tracee is stopped — these are pure waste.

**Files:** `src/tracer/hypervisor.rs` (handle_syscall_entry, handle_syscall_exit, auto_resolve_path_args, determine_symlink_rule)

**What to change:**
1. Load registers once at the top of `handle_syscall_entry` before the match on `sysno`
2. Pass the loaded `Registers` (or just the args slice) to `determine_symlink_rule()`, `auto_resolve_path_args()`, and the stat/getcwd/getdents tracking sections
3. Remove the individual `entry.load()` calls inside those functions

**Impact:** ~2 fewer ptrace syscalls per path syscall = ~1.2M fewer ptrace syscalls in the stress test

---

## Optimization 6: Fix `with()` pattern

**Problem:** `registers.entry.with(f)` is implemented as `load()` + `save()`. But `save()` calls `load()` again before writing, so the pattern is GETREGS + GETREGS + SETREGS = 3 ptrace calls instead of the optimal GETREGS + SETREGS = 2.

**Files:** `src/tracee/registers.rs` (the `with()` and `save()` methods)

**What to change:**
1. Refactor `save()` to accept a pre-loaded `NativeRegisters` instead of re-reading from the tracee
2. In `with()`, pass the already-loaded registers from the initial `load()` to `save()`
3. Alternatively, create a new method `with_loaded(native_regs, f)` that takes pre-loaded registers

**Impact:** ~1 fewer ptrace syscall per register rewrite = ~590K fewer ptrace syscalls

---

## Optimization 7: Stack-allocate `read_mem` buffer

**Problem:** `TraceeMemory::read_mem` allocates a `Vec<u8>` (256 bytes) on every call — immediately freed after use. With musl's allocator (no tcache), this alloc/free cycle is expensive. `peek_string()` calls `read_mem` potentially multiple times per path.

**Files:** `src/tracee/memory.rs`

**What to change:**
1. Replace the `Vec<u8>` allocation with a stack-allocated `[u8; 256]`
2. For paths longer than 256 bytes, fall through to a `Vec<u8>` allocation (rare case)

**Impact:** Eliminates ~2-4 allocator calls per path syscall. Particularly impactful for musl.

---

## Optimization 8: Return symlink info from resolve

**Problem:** `resolve_stack()` already calls `symlink_metadata()` to find path components (checking whiteouts, upper/lower layers, opaque directories). Then `resolve_impl` calls `symlink_metadata()` AGAIN on the final resolved result to check if it's a symlink. For a 3-component path, this is ~3 redundant stat syscalls.

**Files:** `src/tracer/vfs/mod.rs` (ResolutionResult struct, resolve_stack, resolve_impl)

**What to change:**
1. Add `is_symlink: bool` (or `file_type: Option<Metadata>`) to `ResolutionResult`
2. In `resolve_stack()`, bubble up the symlink status from the final `symlink_metadata()` call
3. In `resolve_impl`, use the cached info instead of re-stating

**Impact:** ~3 fewer stat syscalls per path resolve

---

## Optimization 9: Path resolution cache with modtime validation

**Problem:** The same paths (e.g., `/usr/bin/env`, `/etc/ld.so.cache`, `/lib/x86_64-linux-gnu/`) are resolved identically thousands of times. Each resolution re-does the full mount stack search and filesystem stats.

**Design constraints (resolved):**
- Overlay directories are NOT private — external actors can modify files, retarget symlinks, drop new files
- The VFS must not trust that resolved paths remain valid between calls
- Simple "resolve once, cache forever" is unsafe due to external modification
- We need to verify inputs haven't changed, not re-do the full resolution

**Solution: modtime-validated cache**

Cache entries store the resolved result alongside the modification times of every directory and symlink traversed during resolution. On cache lookup, stat each component:
- If all mtimes match → cache hit (skip resolution, use cached result)
- If any mtime differs → cache miss (re-resolve, update cache)

**Why this is correct:**
- Symlink retargeted by external actor → symlink inode mtime changes → cache miss → correct re-resolution
- File dropped into overlay → parent directory mtime changes → cache miss → correct
- Whiteout removed → parent directory mtime changes → cache miss → correct
- Nothing changed → all mtimes match → cache hit → same result as uncached
- File contents modified in-place → we cache path resolution, not contents → irrelevant

**Data structure:**
```rust
struct CacheEntry {
    result: ResolutionResult,
    components: Vec<(PathBuf, u64)>,  // (host_path, mtime_nsec) for each dir/symlink traversed
}
```

**Files:** `src/tracer/vfs/mod.rs` (VFS struct, resolve method)

**What to change:**
1. Add `resolution_cache: HashMap<PathBuf, CacheEntry>` to `VFS`
2. During `resolve_impl`, record `(host_path, mtime_nsec)` for each directory stat and symlink readlink
3. Before resolving, check cache. If hit, validate all component mtimes. If valid, return cached result.
4. On cache miss, resolve normally and populate cache
5. Cache all paths — both mount-stack paths (expensive) and passthrough paths (cheap, but still free to cache-validate)

**Impact:** Eliminates mount stack search and all VFS stats for cache hits. For frequently-accessed system paths, this is a ~10x reduction in per-resolve cost.

---

## Optimization 10: Swap global allocator

**Problem:** musl's allocator (dlmalloc-derived) lacks per-thread caches (tcache). The hot path does 10-20 small allocations per path syscall (PathBuf, String, Vec, format! strings). glibc's ptmalloc2 recycles these via tcache without touching the central allocator. musl does metadata work on every malloc/free pair.

**Solution:** Use `mimalloc` or `tikv-jemallocator` as the global allocator. Both have thread-local caches and are drop-in replacements via `#[global_allocator]`.

**Files:** `src/main.rs` or a new `src/allocator.rs`

**What to change:**
1. Add `mimalloc` (or `tikv-jemallocator`) as a dependency
2. Add `#[global_allocator]` attribute
3. ~3 lines of code

**Impact:** Addresses the root cause of the musl performance gap. Eliminates allocator overhead from the ~10-20 small allocations per path syscall.

---

## Recommended Implementation Order

1. **Optimization 5** (collapse entry.load) — highest ROI, straightforward refactoring
2. **Optimization 6** (fix with pattern) — small change, synergizes with #5
3. **Optimization 7** (stack-allocate read_mem) — simple, addresses musl gap
4. **Optimization 8** (symlink info from resolve) — medium, reduces stat syscalls
5. **Optimization 9** (resolution cache) — highest potential impact, most complex
6. **Optimization 10** (swap allocator) — global change, easy to A/B test
7. **Optimization 4** (Gauntlet cwd) — test infrastructure, not runtime perf
