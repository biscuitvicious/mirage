# VFS Diet Plan

Break `src/tracer/vfs/mod.rs` (~2000 lines) into focused submodules.
Strictly behaviour-preserving: tests must pass after every step.

---

## TODO

- [x] Step 1 — Extract `mount.rs`
- [x] Step 2 — Extract `readdir.rs`
- [x] Step 3 — Extract `resolve.rs`
- [x] Step 4 — Extract `ops.rs`
- [x] Step 5 — Final `mod.rs` cleanup pass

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

## Status

Modularization complete. `mod.rs` is now a lean ~150-line hub for public types and shared helpers.
Logic is distributed across focused submodules, maintaining strict behavior-preservation as verified by the full gauntlet test suite.
