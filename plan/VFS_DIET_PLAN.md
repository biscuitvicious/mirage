# VFS Diet Plan

Break `src/tracer/vfs/mod.rs` (~2000 lines) into focused submodules.
Strictly behaviour-preserving: tests must pass after every step.

---

## TODO

- [ ] Step 1 — Extract `mount.rs`
- [ ] Step 2 — Extract `readdir.rs`
- [ ] Step 3 — Extract `resolve.rs`
- [ ] Step 4 — Extract `ops.rs`
- [ ] Step 5 — Final `mod.rs` cleanup pass

---

## Background / Findings

### What already exists

```
src/tracer/vfs/
  cache.rs          ← already a submodule (resolution fingerprint cache)
  mod.rs            ← everything else (~2000 lines)
  tests/
    mod.rs
    general.rs
    idempotency.rs
    overlay.rs
    resurrection.rs
    security.rs
```

### External consumers (must stay re-exported from vfs root)

| Symbol | Imported by |
|--------|-------------|
| `FsOp`, `Symlinks` | `handle/auto_resolve.rs`, `handle/execve.rs`, `handle/path.rs` |
| `MountMode`, `MountEntry` | `app.rs`, `handle/*` |
| `ResolutionResult` | `handle/path.rs`, `handle/execve.rs` |
| `ReaddirSessionKey` | `handle/close.rs` |
| `VFS`, `VfsRef` | test files |
| `normalize_path` | `handle/execve.rs`, `handle/path.rs` |
| `map_to_nix_errno` | `handle/execve.rs`, `handle/path.rs` |

All of these live in `mod.rs` today and will stay there (or be re-exported from there).

### Cross-cutting free functions (not methods on VFS)

| Function / Const | Used by | Decision |
|-----------------|---------|----------|
| `wh_name` | `resolve_stack`, `rename`, `rmdir_virtual` | Stay in `mod.rs` (private, accessible to all submodules) |
| `wh_path` | `resolve_stack`, `rename` | Stay in `mod.rs` (same reason) |
| `WH_WH_OPQ` | `resolve_stack` | Move to `resolve.rs` (only used there) |
| `sub_path_slice` | `resolve_stack` only | Move to `resolve.rs` (private) |
| `normalize_path` | external callers | Stay in `mod.rs` (pub) |
| `map_to_nix_errno` | external callers | Stay in `mod.rs` (pub) |
| `STAGING_COUNTER` / `next_staging_id` | `resolve_stack`, `rmdir_virtual` | Move to `resolve.rs` as `pub(super)` so `ops.rs` can reach it |

### CoW methods (currently private on VFS)

| Method | Used by | Decision |
|--------|---------|----------|
| `generate_staging_name` | `resolve_stack` only | Move to `resolve.rs`, stays private |
| `atomic_install` | `resolve_stack` only | Move to `resolve.rs`, stays private |
| `atomic_create_in_upper` | `resolve_stack` **and** `rmdir_virtual` | Move to `resolve.rs`, promoted to `pub(super)` |

---

## Target Layout

```
src/tracer/vfs/
  cache.rs       (unchanged)
  mod.rs         (types, VFS struct, new/default, shared free fns, module decls)
  mount.rs       (mount stack management)
  resolve.rs     (path resolution engine + CoW helpers)
  readdir.rs     (directory listing + session management + inode mapping)
  ops.rs         (rename, rmdir_virtual, copy_dir_recursive)
  tests/         (unchanged)
```

---

## Module Contents

### `mod.rs` (shrinks to ~200 lines)

Keeps:
- All public type/struct definitions: `FsOp`, `Symlinks`, `MountMode`, `MountEntry`,
  `ResolutionResult`, `VfsRef`, `VFS`, `DirEntry`, `ReaddirSession`, `ReaddirSessionKey`
- `VFS::new`, `impl Default for VFS`
- `normalize_path` (pub)
- `map_to_nix_errno` (pub)
- `wh_name`, `wh_path` (private free fns, shared between resolve and ops submodules)
- Module declarations: `mod mount; mod resolve; mod readdir; mod ops;`
- Existing: `mod cache; mod tests;`

### `mount.rs` (~250 lines)

`impl VFS` methods for mount stack management. No cross-submodule deps.

- `add_mount`
- `is_path_in_mount_stack`
- `is_mount_stack_read_only`
- `is_path_mount_point`
- `is_ancestor_of_mount`
- `find_mount_stack`
- `find_upper_mount`
- `is_virtual_ancestor`
- `has_writable_mount_below`
- `strip_suffix_path` (private helper)

### `resolve.rs` (~900 lines)

The resolution engine and CoW primitives.

Moves here:
- `ResolveContext` (private struct)
- `STAGING_COUNTER`, `next_staging_id` → promoted to `pub(super)`
- `WH_WH_OPQ`, `sub_path_slice` (private, only used in resolve_stack)
- `generate_staging_name`, `atomic_install` (private)
- `atomic_create_in_upper` → promoted to `pub(super)`
- `resolve` (pub)
- `resolve_impl`, `resolve_prefix`, `resolve_stack` (private)
- `mask_host_path` (pub)

`wh_name` and `wh_path` stay in `mod.rs` (used by ops too); resolve.rs uses them
via the implicit `super::` scope (they're in the parent module).

### `readdir.rs` (~600 lines)

Directory listing and session management. Self-contained — calls `self.resolve`
which is a method on VFS regardless of which file defines it.

- `readdir` (pub)
- `get_guest_inode` (pub)
- `fnv1a_hash` (pub)
- `open_readdir_session` (pub)
- `ensure_readdir_session` (pub)
- `read_readdir_session` (pub)
- `close_readdir_session` (pub)
- `close_readdir_sessions_for_tgid` (pub)

### `ops.rs` (~300 lines)

Rename, rmdir, directory copy. Depends on:
- `self.resolve`, `self.find_upper_mount`, `self.find_mount_stack`,
  `self.is_path_mount_point`, `self.is_ancestor_of_mount` → all method calls on self, fine
- `Self::atomic_create_in_upper` → `pub(super)` in `resolve.rs`
- `next_staging_id()` → `pub(super)` in `resolve.rs`
- `wh_name`, `wh_path` → private free fns in `mod.rs`, accessible to all submodules

Methods:
- `rename` (pub)
- `copy_dir_recursive` (private)
- `rmdir_virtual` (pub)

---

## Step-by-Step Execution

### Step 1 — Extract `mount.rs`

Most self-contained step. Mount methods only call other mount methods on `self` —
no CoW, no resolution, no readdir. Zero visibility changes needed.

1. Create `src/tracer/vfs/mount.rs`
2. Move the `impl VFS` block containing all mount methods + `strip_suffix_path`
3. Add `mod mount;` to `mod.rs`
4. Verify: `cargo test --workspace --lib && cargo test --test e2e_gauntlet`

### Step 2 — Extract `readdir.rs`

Readdir and session methods are self-contained. They call `self.resolve()` (a VFS
method, works regardless of where defined) and manipulate `self.readdir_sessions`
and `self.inode_map` directly. No visibility changes needed.

1. Create `src/tracer/vfs/readdir.rs`
2. Move the `impl VFS` block for all readdir/session/inode methods
3. Add `mod readdir;` to `mod.rs`
4. Verify: `cargo test --workspace --lib && cargo test --test e2e_gauntlet`

### Step 3 — Extract `resolve.rs`

The largest chunk. Requires two visibility promotions.

1. Promote `atomic_create_in_upper` from private to `pub(super)`
2. Promote `next_staging_id` (and `STAGING_COUNTER`) from `pub(crate)` to `pub(super)`
   (tightening its visibility, since it was never actually needed outside vfs)
3. Create `src/tracer/vfs/resolve.rs`
4. Move: `ResolveContext`, `STAGING_COUNTER`, `next_staging_id`, `WH_WH_OPQ`,
   `sub_path_slice`, `generate_staging_name`, `atomic_install`,
   `atomic_create_in_upper`, `resolve`, `resolve_impl`, `resolve_prefix`,
   `resolve_stack`, `mask_host_path`
5. `wh_name` and `wh_path` stay in `mod.rs`; resolve.rs references them
   (they are in the parent scope so accessible without any import)
6. Add `mod resolve;` to `mod.rs`
7. Verify: `cargo test --workspace --lib && cargo test --test e2e_gauntlet`

### Step 4 — Extract `ops.rs`

1. Create `src/tracer/vfs/ops.rs`
2. Move: `rename`, `copy_dir_recursive`, `rmdir_virtual`
3. Add imports in ops.rs:
   - `use super::resolve::{atomic_create_in_upper, next_staging_id};`  
     (or call as `Self::atomic_create_in_upper` / `super::resolve::next_staging_id()`)
4. Add `mod ops;` to `mod.rs`
5. Verify: `cargo test --workspace --lib && cargo test --test e2e_gauntlet`

### Step 5 — Final `mod.rs` cleanup pass

1. Remove any dead `use` imports from `mod.rs` that were only needed by moved code
2. Ensure all public symbols are still reachable from outside the module
3. Run `cargo fmt --all` and `cargo clippy`
4. Run full suite: `./check_all_the_things.sh`

---

## Invariants

- No public API changes: all symbols visible outside `vfs` before the refactor
  are visible (from the same path) after it.
- No logic changes: pure file-level reorganisation.
- Tests green after every step.
- `wh_name` / `wh_path` stay in `mod.rs` as the shared whiteout helpers rather
  than being duplicated or threaded through `pub(super)` chains between siblings.
