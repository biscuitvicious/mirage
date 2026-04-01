# VFS Performance Optimizations Plan

## TODO

- [x] **Optimization 1**: Fix `is_ancestor_of_mount` to use the `mount_ancestors` cache
- [x] **Optimization 2**: Eliminate redundant `fs::symlink_metadata()` calls
- [x] **Optimization 3**: Cache virtual CWD per-PID (replaced `pid: Option<Pid>` with `cwd: &Path` on all VFS methods; removed `get_virtual_cwd` entirely)
- [ ] **Optimization 4**: Add cwd to Gauntlet and pass it to mirage via `--workdir`, or default to the actual current directory back-resolved to a guest path

---

## Optimization 1: Fix `is_ancestor_of_mount` to use the `mount_ancestors` cache

**Current state:** The `mount_ancestors` HashSet is populated in `add_mount()` (line 186) but `is_ancestor_of_mount()` (lines 207-225) ignores it entirely and does a linear scan of all mounts on every call.

**Changes needed:**
- **File:** `src/tracer/vfs/mod.rs`
- **Lines:** 207-225
- **What to change:** Add a HashSet lookup before the linear scan:
  ```rust
  pub fn is_ancestor_of_mount(&self, guest_path: &Path) -> bool {
      if guest_path == Path::new("/") {
          return !self.mounts.is_empty();
      }
      // Use the pre-computed cache
      if self.mount_ancestors.contains(guest_path) {
          return true;
      }
      // Fallback: linear scan for edge cases (e.g., paths not in cache)
      for m in &self.mounts { ... }
  }
  ```
- **Complexity:** Low — ~5 line change
- **Risk:** Low — the cache is already being populated correctly
- **Expected impact:** O(1) lookup instead of O(M) for the common case. This method is called from `resolve_prefix` and `resolve_stack` on every path component.

---

## Optimization 2: Eliminate redundant `fs::symlink_metadata()` calls

**Current state:** In `resolve_impl` (lines 469-509), the same `res.host_path` gets `symlink_metadata()` called up to 3 times within a single iteration:
1. Line 476: `fs::symlink_metadata(&r.host_path)` — check if symlink during upgrade
2. Line 500: `fs::symlink_metadata(&res.host_path)` — check existence
3. Line 509: `fs::symlink_metadata(&res.host_path)` — check if symlink (again)

Additionally, in `resolve_stack` (lines 734-735), `current_upper_dir.exists()` and `wh_path.exists()` are separate syscalls, and at line 804, `candidate.exists()` is called in a loop over all lower layers.

**Changes needed:**
- **File:** `src/tracer/vfs/mod.rs`
- **Lines:** 469-510 (resolve_impl), 734-735, 804, 813, 821 (resolve_stack)
- **What to change:**
  1. In `resolve_impl` (lines 500-509): Cache the `symlink_metadata` result in a local variable and reuse it:
     ```rust
     let meta_opt = fs::symlink_metadata(&res.host_path).ok();
     let exists = meta_opt.is_some();
     if res.is_virtual || res.host_path.as_os_str().is_empty() || !exists {
         if is_last { return Ok(res); }
         break;
     }
     let meta = meta_opt.unwrap();
     if meta.file_type().is_symlink() { ... }
     ```
  2. In `resolve_stack` (line 804): The loop does `candidate.exists() || candidate.is_symlink()` — replace with a single `symlink_metadata` call:
     ```rust
     if candidate.symlink_metadata().is_ok() { ... }
     ```
  3. Lines 734-735: The two `.exists()` calls are on different paths so they can't be merged, but line 813 has `next_upper.exists() || next_upper.is_symlink()` which is the same pattern as #2.
- **Complexity:** Low — straightforward local variable caching
- **Risk:** Low — same semantics, fewer syscalls
- **Expected impact:** 2-3 fewer syscalls per path component in the hot path. With ~350K syscalls and multiple path components each, this could save hundreds of thousands of `stat()` calls.

---

## Optimization 3: Cache virtual CWD per-PID

**Current state:** Every relative path resolution calls `get_virtual_cwd()` (lines 1149-1157), which:
1. Does `fs::read_link("/proc/{pid}/cwd")` — a real syscall
2. Calls `mask_path()` which does a linear scan of all mounts
3. Normalizes the result

This happens on every relative path, even though CWD rarely changes between consecutive syscalls from the same process.

**Changes needed:**
- **File:** `src/tracer/vfs/mod.rs`
- **Lines:** 1149-1157 (get_virtual_cwd), plus VFS struct definition
- **What to change:**
  1. Add a `HashMap<Pid, PathBuf>` field to `VFS` struct for CWD cache
  2. Add a `HashSet<Pid>` for dirty PIDs (those that have done `chdir`)
  3. Modify `get_virtual_cwd()` to check the cache first, only doing the expensive resolution if the PID is dirty or not cached
  4. Invalidate the cache entry when `chdir` is intercepted (already tracked in hypervisor via `pending_chdir_path`)
  5. Alternatively, since the hypervisor already tracks CWD in `SupervisedProcess.env.cwd`, the VFS could accept the CWD as a parameter from the caller rather than looking it up
- **Complexity:** Medium — requires coordination with hypervisor's chdir tracking
- **Risk:** Medium — need to ensure cache invalidation is correct on `chdir`, `execve`, and process exit
- **Expected impact:** Eliminates `readlink(/proc/.../cwd)` + linear mount scan for every relative path. This is called frequently in the stress test (cd, relative file ops, etc.).

---

## Recommended Implementation Order

1. **Optimization 1** (mount_ancestors cache) — lowest risk, highest ROI per line of code
2. **Optimization 2** (redundant stat calls) — straightforward, no architectural changes
3. **Optimization 3** (CWD cache) — most complex, requires careful cache invalidation
