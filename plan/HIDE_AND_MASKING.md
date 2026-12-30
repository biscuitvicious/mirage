# Node Hiding & Path Masking Plan

## Roadmap & Status

- [x] **Step 1 (Action)** — [Encapsulate VFS internal leaks behind VFS and Filesystem methods](#step-1-action--encapsulate-vfs-internal-leaks-behind-vfs-and-filesystem-methods)
- [x] **Step 2 (Action)** — [Add Filesystem presence and root-unlink hooks](#step-2-action--add-filesystem-presence-and-root-unlink-hooks)
- [x] **Step 3 (Action)** — [Implement AbsentFilesystem and Mount::Absent (-m /path:absent, including /:absent)](#step-3-action--implement-absentfilesystem-and-mountabsent--m-pathabsent-including-absent)
- [x] **Step 4 (Action)** — [Support disk-backed :shadow Bind mounts (:shadow, :rw,shadow, :ro,shadow)](#step-4-action--support-disk-backed-shadow-bind-mounts-shadow-rwshadow-roshadow)
- [ ] **Step 5 (Action)** — [Add :absent layers inside Mount::Overlay](#step-5-action--add-absent-layers-inside-mountoverlay)

---

## Executive Summary

**Goal:** Clean up existing VFS-internal leaks in syscall handlers, then introduce composable node-hiding/masking layers — stateless read-only `:absent` mounts (including `/:absent` for total root detachment), disk-backed `:shadow` bind mounts (`:shadow`, `:rw,shadow`, `:ro,shadow`), and `:absent` layers inside `Mount::Overlay` — without RAM blowup or surprise ephemerality.

**Problem:** (a) Syscall handlers (`handle/rmdir.rs`, `handle/link.rs`, `handle/path.rs`) currently peek at VFS internals (`.wh..wh..opq`, `OverlayFilesystem` downcasts, raw trait-object pointer identity). (b) `Mount::Empty` (`:empty`) leaves a visible `0o555` directory, and `MountStack` assumes every active mount is always visible (`readdir`, `ancestors`, `EBUSY` guards).

**Governing Invariants:**
1. **Strict VFS encapsulation:** Handlers in `tracer/handle/` never inspect `.wh.*` markers, downcast concrete `*Filesystem` types, or compare raw `Filesystem` pointers — all VFS/overlay queries go through semantic `VFS` / `Filesystem` methods, enforced by hiding concrete `*Filesystem` structs inside `vfs/`.
2. **Visibility decoupled from backing:** `Filesystem::is_present(&self) -> bool` and `allows_root_unlink(&self) -> bool` drive `readdir`, ancestor synthesis, `merged_dir_nlink`, and `EBUSY` checks uniformly.
3. **Uniform root detachment:** `-m /:absent` works with zero special-casing — alone it detaches `/` completely (`ENOENT` globally); stacking present mounts above it activates `/` (or any hidden ancestor) as a read-only virtual ancestor directory exposing only the explicitly mounted subtrees.
4. **Never clobber the hidden host node & no silent RAM blowup:** Writable masking uses real host disk backing chosen by the caller (`:shadow` host path or overlay `:up` layer).
5. **Explicitly bounded seams & round-trip CLI:** Document remaining seams honestly (`EROFS` on exact-root create under standalone `:absent` in a RW parent; cross-mount `EXDEV` on raw `rename(2)` across a `:shadow` bind boundary); preserve `s.parse::<Mount>().unwrap().to_string() == s`.

---

## Living Truth Table

| Operation | `:absent` (Step 3) | `:shadow` / `:rw,shadow` / `:ro,shadow` (Step 4) | `Overlay` `:absent` layer (Step 5) |
|-----------|--------------------|--------------------------------------------------|------------------------------------|
| `stat` / `lstat` / `open(O_RDONLY)` on masked path (absent) | `ENOENT` | `ENOENT` | `ENOENT` |
| `stat` / `open` / `open(O_CREAT)` / `mkdir` on `/masked/sub` (absent) | `ENOENT` (parent missing; no leak) | `ENOENT` (parent missing; no leak) | `ENOENT` (parent missing; no leak) |
| `readdir` on parent directory (absent) | Entry omitted | Entry omitted | Entry omitted |
| `stat` `st_nlink` on parent directory when a hidden subdirectory is masked | Accurate merged `nlink` (hidden subdir excluded) via `merged_dir_nlink` | Accurate merged `nlink` (hidden subdir excluded) via `merged_dir_nlink` | Accurate merged `nlink` (hidden subdir excluded) via `merged_dir_nlink` |
| `unlink` / `rmdir` / `rename` source on masked path (absent) | `ENOENT` (never `EBUSY`) | `ENOENT` (never `EBUSY`) | `ENOENT` (never `EBUSY`) |
| `mkdir` / `open(O_CREAT)` / `symlink` on exact masked path | `EROFS` | `:shadow` / `:rw,shadow`: succeeds, materializes host shadow path, `is_present()` flips to `true`, `readdir` shows new entry, real node untouched; `:ro,shadow`: `EROFS` (whether absent or present on disk) | `:lo,.ssh:absent,:up`: succeeds in `upper` (with `.wh..wh..opq` for dirs), real `lower` untouched; `:lo,:up,.ssh:absent`: `EROFS` (hard-no above `:up`) |
| `unlink` / `rmdir` on recreated path | N/A | Removes shadow node and reverts to absent (`ENOENT`, omitted from `readdir`, real node never resurfaces) | Below `:up`: removes `upper` node and reverts to `:absent` layer (`ENOENT`, omitted from `readdir`, `lower` never resurfaces) |
| `rename(2)` into masked path | `EROFS` / `EXDEV` | `EXDEV` (known cross-mount seam; `mv` falls back to copy+unlink cleanly) | Below `:up`: `Ok(0)` (same-mount in `upper`, zero leak); above `:up`: `EROFS` |
| `-m /:absent` alone | Global `ENOENT` on `/` and all paths | N/A (rejected in `prepare()` with `InvalidInput`) | N/A (sub-paths only) |
| `-m /:absent -m /app:/host/app:ro` | `/` activates as RO virtual ancestor dir containing only `app`; host `/` completely detached | N/A | N/A |
| `-m /:absent -m /:/rootfs:ro` | Newer `/` mount shadows `/:absent` | N/A | N/A |
| `-m /secret:absent -m /secret/ok:/host/ok:ro` | `/secret` activates as RO virtual ancestor dir containing only `ok`; all other contents of host `/secret` remain hidden | Same rule when a present descendant mount sits below | N/A |
| `--workdir /masked` (absent) | Fails with `ENOENT` | Fails with `ENOENT` | Fails with `ENOENT` |
| `ResolutionCache` coherency | Absent lookups never leak stale entries | Absent↔present transitions never serve stale `ENOENT` or stale host paths | Absent↔present transitions never serve stale `ENOENT` or stale `lower` paths |

---

## Step 1 (Action) — Encapsulate VFS internal leaks behind VFS and Filesystem methods

Eliminate every VFS-internal leak found outside `crates/mirage/src/tracer/vfs/` and tighten visibility so future leaks fail to compile:

- **`crates/mirage/src/tracer/handle/rmdir.rs` (~L121–125):** replace `hp.exists() && hp.is_dir() && hp.join(".wh..wh..opq").exists()` with `vfs.needs_virtual_rmdir(&resolved)` backed by `Filesystem::needs_virtual_rmdir(&self, host_path: &Path) -> bool` (default `false`, overridden by `OverlayFilesystem` using `WH_WH_OPQ`).
- **`crates/mirage/src/tracer/handle/link.rs` (~L312–315) and `crates/mirage/src/tracer/handle/path.rs` (~L1301–1306):** replace duplicated `m.as_any().is::<OverlayFilesystem>() && m.writable_host_for(Path::new("")).is_some_and(|uh| !hp.starts_with(&uh))` with `vfs.is_lower_overlay_backing(&guest_path, host_path)` backed by `Filesystem::is_lower_layer_host(&self, host_path: &Path) -> bool` (default `false`, overridden by `OverlayFilesystem`).
- **`crates/mirage/src/tracer/handle/link.rs` (~L95–102 and ~L259–268):** replace both duplicated `vfs.find_mount` raw fat-pointer `std::ptr::eq` checks with `vfs.same_mount(a, b)`.
- **`crates/mirage/src/tracer/vfs.rs` (~L661, `merged_dir_nlink`):** replace `m.as_any().is::<OverlayFilesystem>()` with `m.has_merged_layers()` (`Filesystem::has_merged_layers(&self) -> bool`, default `false`, `true` on `OverlayFilesystem`).
- **`crates/mirage/src/tracer/vfs.rs` (~L10):** stop re-exporting concrete `*Filesystem` structs (`IdentityFilesystem`, `BindFilesystem`, `OverlayFilesystem`, `EmptyFilesystem`) outside `vfs/` (keep them `pub(super)` / internal to `vfs/`) so compile-time visibility prevents future handler leaks.

---

## Step 2 (Action) — Add Filesystem presence and root-unlink hooks

Decouple mount visibility from backing storage so all hiding mechanisms share one mechanism across `MountStack`, `readdir`, `merged_dir_nlink`, and mount-point guards with zero behavior change for existing mounts (`Identity`, `Bind`, `Overlay`, `Empty`):

- **`crates/mirage/src/tracer/vfs/filesystem.rs`:** add default methods on `trait Filesystem`:
  - `fn is_present(&self) -> bool { true }`
  - `fn allows_root_unlink(&self) -> bool { false }`
- **`crates/mirage/src/tracer/vfs/mount.rs`:**
  - Exclude non-present mounts (`!fs.is_present()`) from `MountStack::rebuild_ancestors` and `VFS::is_ancestor_of_mount`, handling dynamic presence (Step 4) cleanly so `ancestors` never goes stale.
  - Fix the `/` special case in `VFS::is_ancestor_of_mount` to check `self.mount_stack.active_filesystems().any(|fs| fs.is_present() && fs.mount_point() != Path::new("/"))` so `/:absent` alone does not consider `/` an ancestor of itself, while stacking `-m /app:...` activates `/`.
  - Gate `EBUSY` mount-point protection on `m.is_present() && !m.allows_root_unlink()` (either via `is_path_mount_point` + `is_protected_mount_point`).
- **`crates/mirage/src/tracer/vfs/readdir.rs`:** in the active child mounts loop, handle `is_direct_mount && !m.is_present()` by calling `entries.remove(&name)` (and skip virtual-ancestor insertion when `!m.is_present()`); order removal vs. present-descendant ancestor insertion so `-m /secret:absent -m /secret/ok:...` still exposes `secret` as a virtual ancestor dir in `/`.
- **`crates/mirage/src/tracer/vfs.rs` (`merged_dir_nlink`):** also recompute `nlink` from `readdir` when a directory has a non-present direct child mount (`has_hidden_direct_child`), closing the parent `st_nlink` leak automatically.
- **`crates/mirage/src/tracer/vfs/ops.rs` & `crates/mirage/src/tracer/handle/{path,rmdir,fd}.rs`:** route `EBUSY` checks through the presence/root-unlink-aware VFS methods.

---

## Step 3 (Action) — Implement AbsentFilesystem and Mount::Absent (-m /path:absent, including /:absent)

Add the stateless read-only non-existence mount — the exact counterpart to `Mount::Empty` (`:empty` = visible empty RO dir; `:absent` = absent RO node; `/:absent` = total root detachment):

- **`crates/mirage/src/tracer/vfs/mount.rs`:**
  - Add `Mount::Absent { mount_point: PathBuf }`.
  - Parse `<path>:absent` in `classify_and_parse_os`; format in `to_os_string` / `Display` preserving the `FromStr` / `Display` round-trip invariant.
  - Update `mount_point()`, `with_mount_point()`, `has_writable_layer() -> false`, `try_unmap_host_path() -> None`, and `into_filesystem()`.
- **`crates/mirage/src/tracer/vfs/filesystem.rs`:** add `AbsentFilesystem { pub origin: Mount }`:
  - `is_present(&self) -> bool { false }`, `mode() -> AccessMode::ReadOnly`, `has_writable_layer() -> false`, `prepare() -> Ok(())` (allows `/`!).
  - `resolve()`:
    - If `vfs.is_ancestor_of_mount(guest_path)` (whether `sub_path` is empty, e.g. `/` with `/app` above it or `/secret` with `/secret/ok` above it, OR non-empty intermediate ancestor): serve a read-only virtual ancestor dir (`Intent::Read` → `HostBacking::Virtual(VirtualEntry::dir(false))`, `Intent::Mkdir` → `EEXIST`, delete → `EBUSY`, other writes → `EROFS`).
    - Otherwise, if `sub_path` is empty (exact mount point, no present descendant): `Intent::Create | Intent::Mkdir` → `EROFS`; `Intent::Read | Intent::Write | Intent::CheckWrite | DeleteFile | DeleteDir` → `ENOENT`.
    - Otherwise (`sub_path` non-empty, no present descendant): always `ENOENT` (even for `Create` / `Mkdir` — parent missing).
- **`crates/gauntlet/src/{lib,mount}.rs`:** handle `Mount::Absent` exhaustively.
- **`crates/mirage/src/tracer/bootstrap.rs`:** verify `--workdir /absent` fails with `ENOENT`, `--workdir /absent --mkdir` fails with `EROFS`, and `--workdir /` under `-m /:absent -m /app:...` succeeds.
- **Tests & docs:** unit tests (`vfs/tests/mount.rs`, `vfs/tests/virtual_fs.rs`), Gauntlet E2E (`crates/mirage/tests/e2e_process.rs`) including `/:absent` detachment + punch-through child mount + parent `st_nlink`, and sync `AGENTS.md`, `crates/mirage/src/tracer/vfs/AGENTS.md`, and `README.md`.

---

## Step 4 (Action) — Support disk-backed :shadow Bind mounts (:shadow, :rw,shadow, :ro,shadow)

Allow a bind mount whose host target does not need to exist initially and can be created/deleted back to absent without tearing down the mount — keeping writes on real disk with caller-controlled persistence:

- **`crates/mirage/src/tracer/vfs/mount.rs`:** add `Mount::Shadow { mount_point, host, mode }` (non-breaking; reuses `BindFilesystem` internally with `shadow: true`); parse 3-part mode tokens:
  - `b"shadow"` → `mode: None, shadow: true` (defaults to `ReadWrite`, formats back as `:shadow`).
  - `b"rw,shadow"` → `mode: Some(AccessMode::ReadWrite), shadow: true` (formats back as `:rw,shadow`).
  - `b"ro,shadow"` → `mode: Some(AccessMode::ReadOnly), shadow: true` (formats back as `:ro,shadow`).
  - Keep `:ro` and `:rw` unchanged (`shadow: false`). Guarantee full `FromStr` / `Display` round-trip.
- **`crates/mirage/src/tracer/vfs/filesystem.rs` (`BindFilesystem`):**
  - `prepare()` when `shadow`: reject `/` as guest mount point or host target (`InvalidInput`); canonicalize the *parent* of `host` (creating parent dirs if `mkdir` is `true`), open the TOCTOU anchor on the parent dir, and store `parent_canonical.join(file_name)`.
  - `is_present(&self) -> bool`: if `self.shadow`, `self.host_target().symlink_metadata().is_ok()`, else `true`.
  - `allows_root_unlink(&self) -> bool`: `self.shadow`.
  - `resolve()` when `shadow`:
    - Empty `sub_path`: if target absent, `Intent::Create | Intent::Mkdir` returns `HostBacking::Host(host_target)` when writable (else `EROFS` for `:ro,shadow`), `Intent::Read | Intent::Write | Intent::CheckWrite | Delete*` returns `ENOENT` (unless `is_ancestor_of_mount` activates a virtual ancestor). Once present, behaves like a normal `BindFilesystem` — except `DeleteFile` / `DeleteDir` at root delete `host_target` and flip `is_present()` back to `false`.
    - Non-empty `sub_path`: if target absent (and not `is_ancestor_of_mount`), `ENOENT`; if present and non-dir, `ENOTDIR`; if present and dir, normal bind resolution.
- **`ResolutionCache` & `ancestors`:** maintain coherency across absent↔present transitions; document and test the known cross-mount `EXDEV` seam on raw `rename(2)` (while `mv` succeeds via copy+unlink).
- **Tests:** unit + Gauntlet E2E for `:shadow`, `:rw,shadow`, `:ro,shadow` (file/dir/symlink creation, persistence on host shadow path, `rm -rf` reverting to absent without uncovering the hidden host node, `readdir` & `st_nlink` transitions).

---

## Step 5 (Action) — Add :absent layers inside Mount::Overlay

Reuse `:absent` as an ordered overlay layer inside `Mount::Overlay` so stack position relative to `:up` naturally governs both recreatable virtual whiteouts and strict hard-no masks:

- **`crates/mirage/src/tracer/vfs/mount.rs`:**
  - Add `OverlayLayer::Absent { path: PathBuf }` (relative sub-path inside the overlay mount).
  - In `parse_overlay_bytes` (`has_overlay_tokens` continues matching `:lo`/`:up`/`:wk`, so standalone `-m /path:absent` has zero ambiguity): recognize `piece.ends_with(b":absent")` → `OverlayLayer::Absent { path }`. Reject empty/root path or `..` traversal in `prepare()`. Preserve `FromStr` / `Display` round-trip.
- **`crates/mirage/src/tracer/vfs/filesystem.rs` (`OverlayFilesystem` & `resolve_layer_stack`):**
  - Store `OverlayLayerKind::Absent` (or a `ResolvedOverlayLayer` enum variant) in exact bottom→top stack order:
    - Below `:up` (`-m /home:/real_home:lo,.ssh:absent,/upper:up`): masks `.ssh` from all layers below it; `/upper` above it allows `mkdir`, `open(O_CREAT)`, `symlink`, and same-mount `rename(2)` (emitting `PostSyscallMutation::MarkOpaque` when recreating a directory over a lower directory); deleting from `/upper` falls back to the `:absent` layer.
    - Above `:up` (`-m /home:/real_home:lo,/upper:up,.ssh:absent`): masks `.ssh` above all writable layers, returning `ENOENT` on reads/sub-paths/deletes and `EROFS` on exact-path create (hard-no).
  - Update `OverlayFilesystem::inject_readdir`, `lower_has_unwhiteouted_entry`, `dir_exists_at`, and `VFS::rename_with_flags` to honor `Absent` layers in stack order.
- **Tests:** unit tests (`vfs/tests/mount.rs`, `vfs/tests/overlay.rs`) + Gauntlet E2E covering both below-`:up` (read, `readdir`, `st_nlink`, create, `mkdir`+opaque, same-mount `rename(2)`, delete-reverts-to-absent, `upper` stays clean until written) and above-`:up` (hard-no `EROFS`).
