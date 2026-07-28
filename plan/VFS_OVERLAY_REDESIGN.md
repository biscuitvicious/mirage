# VFS Overlay Architecture Redesign Plan

## TODO List
- [x] **Phase 1: `Mount` Type Refactor** — Replace `MountEntry` with a `Mount` enum (`Identity`, `Bind`, `Overlay`), define `OverlayLayer` and a revised `MountMode` (dropping `WorkDir`) in `src/tracer/vfs/mount.rs`. Update all callsites in VFS, handlers, and bootstrap.
- [x] **Phase 2: Mount Argument Parser** — Implement `FromStr` + `Display` for `Mount` with strict 1:1 round-trip fidelity. One argument = one mount. Overlay layers are comma-separated within a single argument (`mount_point:path:lo,path:up`); `lo`/`up` discriminators are unambiguous against `ro`/`rw` used by Bind and Identity. Update gauntlet's `cmd_mnt_arg_specs()` to emit the new format.
- [x] **Phase 3: `MountStack` Struct** — Encapsulate `Vec<MountEntry>` and `HashSet<PathBuf>` ancestor cache into `MountStack` in `src/tracer/vfs/mount.rs`. Implements `push_last`, `remove_last`, ancestor cache management. Replaces `VFS.mounts` / `VFS.mount_ancestors` with `VFS.mount_stack`. All direct field accesses migrated.
- [x] **Phase 4: Reverse-Lookup First-Match** — Replace the forward longest-prefix-count scan in `find_mount` and `mask_host_path` with reverse-order first-match (most recently added wins).
- [x] **Phase 5: Workdir and CWD Resolution** — Restructure `build_vfs_and_workdir` in `app.rs` to construct the VFS before resolving the initial CWD, replacing the manual `resolve_workdir` scan with `vfs.mask_host_path(host_cwd)`. Verify `resolve_existing_workdir` in `bootstrap.rs` is correct under the new mount model.
- [x] **Phase 6: Shadowing Verification** — Restructure `is_path_mount_point` and `is_ancestor_of_mount` to query only active (non-shadowed) mounts, avoiding invalid `EBUSY` blocks.
- [ ] **Phase 7: Integrate and Validate** — Wire `mount_stack` into `resolve.rs`, `ops.rs`, and `readdir.rs`; verify CLI bootstrap entries; ensure all integration and Gauntlet tests pass.
- [ ] **Phase 8: Post-Refactor Cleanup** — Remove the backward-compat `add_mount` shim and all other now-dead types, aliases, and helpers; tighten API visibility; leave the codebase in a clean post-refactor state.

---

## 1. Executive Summary
This document outlines the redesign of the Mirage VFS overlay layer. The goals are to increase modularity and align path resolution with native Linux mount shadowing semantics.

We first replace the flat `MountEntry` struct with a self-describing `Mount` enum (variants `Identity`, `Bind`, `Overlay`) and introduce a canonical mount argument syntax with strict 1:1 round-trip serialization. On that foundation, we encapsulate mount tracking in a dedicated `MountStack` struct and replace the component-count "longest-prefix" matching loop with a strict "reverse-lookup first-match" scan (most recently added wins).

## 2. Core Design Points
* **`Mount` Enum:** Replaces the flat `MountEntry` struct with a self-describing enum whose variants (`Identity`, `Bind`, `Overlay`) carry all mount-type-specific data. Mirrors the `MountImplementation` design already established in gauntlet, collapsed into a single type with a shared `mount_point()` accessor.
* **`OverlayLayer` and revised `MountMode`:** Both defined in `src/tracer/vfs/mount.rs`. `MountMode` drops the existing `WorkDir` variant — workdir paths are now embedded directly in `OverlayLayer::Upper { work: Option<PathBuf> }`, eliminating the need for a standalone workdir mount entry.
* **Round-Trip Argument Syntax:** A new mount argument string format where every string maps to exactly one `Mount` variant and `Display` reproduces the original string verbatim. One argument encodes one complete mount: overlay layers are bundled as a comma-separated list within a single argument (`mount_point:path:lo,path:up:work_path`). The `lo`/`up` layer-kind tokens are distinct from the `ro`/`rw` mode tokens used by Bind and Identity, making all three variants unambiguously parseable without lookahead. Multiple `-m` arguments sharing the same mount point are independent mounts pushed onto the stack (each shadows the previous), not layers of the same overlay.
* **`MountStack` Encapsulation:** Encapsulates the raw mount list (`Vec<Mount>`) and ancestor cache (`HashSet<PathBuf>`) in `src/tracer/vfs/mount.rs`, delegating queries from `VFS`. Resolution cache invalidation is triggered directly by `push_last` and `remove_last`.
* **`AsRef<Path>` APIs:** All path-accepting methods (e.g. lookups, stack mutations, and validation checks) use the `AsRef<Path>` generic boundary for zero-cost conversions.
* **Reverse-Lookup First-Match:** Scans the mount stack in reverse (newest to oldest) for both guest→host lookup (`find_mount`) and host→guest reverse-mapping (`mask_host_path`). The first match wins, allowing newer mounts to shadow older ones and aligning with native Linux mount semantics.
* **Active Mount Verification:** Shadowed/hidden mounts are ignored during mount-point and ancestor checks (`is_path_mount_point` and `is_ancestor_of_mount`), preventing incorrect `EBUSY` returns when deleting or renaming paths that reside under a newer mount.


## 3. Detailed Implementation Steps

### Phase 1: `Mount` Type Refactor
1. Define the following types in `src/tracer/vfs/mount.rs`:
   - `enum MountMode { ReadOnly, ReadWrite, DefaultReadWrite }` — replaces the existing `MountMode`. The `WorkDir` variant is removed; workdir paths move into `OverlayLayer::Upper`.
   - `enum OverlayLayerKind { Lower, Upper }` and `struct OverlayLayer { path: PathBuf, kind: OverlayLayerKind, work: Option<PathBuf> }` — `work` is only meaningful for `Upper` layers.
   - `enum Mount { Identity { mount_point: PathBuf, mode: MountMode }, Bind { mount_point: PathBuf, path: PathBuf, mode: MountMode }, Overlay { mount_point: PathBuf, layers: Vec<OverlayLayer> } }`
2. Implement `fn mount_point(&self) -> &Path` on `Mount` as a shared accessor across all variants.
3. Replace all uses of `MountEntry` throughout `VFS`, handlers, and bootstrap with the new `Mount` enum. Existing `MountMode::WorkDir` usages map to `OverlayLayer::Upper { work: Some(...) }`.
4. Derive `Clone`, `Debug`, `PartialEq`, `Eq` on `Mount` and all associated types.
5. **Design decision: Remove anchor from `MountEntry`.** The previous `MountEntry.anchor: Option<Arc<File>>` was a placeholder for TOCTOU protection that was never consumed — it was stored and cloned but never used for actual path validation. Rather than carrying dead code through the redesign, we removed `anchor` entirely (and the `File::open` anchor creation in `app.rs`) and added **Phase 9: TOCTOU Anchor Protection** as a dedicated phase to implement this feature properly with real functionality.
6. **Unit tests (100% branch coverage):** Add tests in `src/tracer/vfs/mount.rs` covering all enum variants, `mount_point()` accessor, `OverlayLayer` construction, and `MountMode` semantics. Every branch in the new code must be exercised.

### Phase 2: Mount Argument Parser
1. Define the canonical mount argument syntax. One `-m` value = one `Mount`.
   - **Colon encoding:** Colons in paths must be percent-encoded as `%3A` (and `%` as `%25`); unencoded colons are always structural.
   - **Comma handling:** Commas in paths require no encoding. For overlays, the parser uses terminal-token reassembly (accumulate comma-split pieces until `:lo`, `:up`, or `:wk` is reached). For Identity and Bind mounts, commas are simply part of the path.
   - **Identity** (0 or 1 colon):
     - `path` — Identity, DefaultReadWrite
     - `path:ro` — Identity, ReadOnly
     - `path:rw` — Identity, ReadWrite
   - **Bind** (1 or 2 colons, second segment is not `ro`/`rw`):
     - `mount_point:host_path` — Bind, DefaultReadWrite
     - `mount_point:host_path:ro` — Bind, ReadOnly
     - `mount_point:host_path:rw` — Bind, ReadWrite
     - To bind to a directory literally named `ro` or `rw`, use a path prefix: `mount_point:./ro` or `mount_point:/ro`.
   - **Overlay** (identified by `:lo`/`:up`/`:wk` terminal tokens, not colon count):
     - `mount_point:layer:lo,layer:up,layer:up:/workdir:wk` — comma-separated layers. Grammar: `overlay = mount_point ':' layer (',' layer)*` where `layer = path ':' ('lo' | 'up' (':' path ':wk')?)`.
     - **Workdir constraint:** `:wk` is only valid immediately following an `:up` layer (`path:up:/workdir:wk`). A `:wk` after `:lo` (e.g. `path:lo:/workdir:wk`) is a parse error — workdirs are meaningless for read-only layers.
     - **Layer stacking semantics:** Each `up` layer creates a "capture zone" for copy-up operations from all `lo` layers below it, down to the previous `up` layer (or root). Examples:
       - `lo,up:wk` — standard overlay: writes copy-up from `lo` to `up`
       - `lo` — read-only overlay (no upper layer)
       - `lo,lo,lo` — stacked read-only layers
       - `lo,lo,lo,up` — all three `lo` layers copy-up to `up`
       - `lo,up,lo,up` — `lo#1` copies to `up#1`; `lo#2` copies to `up#2`. Multiple capture zones.
       - `lo,up,up` — consecutive `up` layers: `up#2` has an empty capture zone (no `lo` layers between it and `up#1`), making it a no-op for copy-up. All writes go to `up#1`, which captures from `lo`.
   - **Error** (3+ unencoded colons without overlay tokens): Emit a clear error explaining percent-encoding for colons.
   - Multiple `-m` arguments sharing the same mount point are independent mounts on the stack (each shadows the previous), not layers of the same overlay.
2. Implement `FromStr for Mount` using the above syntax:
   - First, check for overlay terminal tokens (`:lo`, `:up`, `:wk`). If found, parse as overlay using comma-reassembly.
   - Otherwise, split on unencoded `:` and dispatch by count: 1 part → Identity; 2 parts → Identity-with-mode or Bind; 3 parts → Bind-with-mode; 4+ parts → error.
   - Percent-decode all path components after structural parsing.
3. Implement `Display for Mount` as the exact inverse of `FromStr`, guaranteeing `s.parse::<Mount>().unwrap().to_string() == s` for all valid inputs. **Doc-comment this guarantee on both `impl`s** — the round-trip invariant is a contract between the implementations and their callers, and must be stated explicitly. Note: `DefaultReadWrite` must serialise without a mode suffix — `Bind { mode: DefaultReadWrite }` displays as `mount:path`, not `mount:path:rw`. This means `DefaultReadWrite` and `ReadWrite` are distinct values that both behave as read-write at runtime but round-trip differently.
4. Rename the mount CLI flag from `-b` ("bind") to `-m` ("mount"). The old `-b` name was accurate only for bind mounts; `-m` reflects that the flag now accepts all mount types through a single unified syntax.
5. Implement `MountValueParser: TypedValueParser` in the CLI crate. `parse_ref()` delegates to `Mount::from_str()` (keeping parsing logic in the VFS crate); `possible_values()` returns representative non-exhaustive example specs with per-example `help` annotations for all mount types, syntax forms, and mode/kind tokens. Clap surfaces these in shell completions and `--help` without restricting valid input. Declare `-m Vec<Mount>` in the Clap `Args` struct using `MountValueParser` as the `value_parser`. Also set `value_name` (e.g. `MOUNT_SPEC`) and concise `help` / `long_help` on the argument itself.
6. **Migrate gauntlet to use VFS `Mount` types.** Where possible, gauntlet should import `Mount`, `MountMode`, `OverlayLayer`, etc. from the VFS crate rather than maintaining parallel definitions. Gauntlet-specific extensions (e.g. `AutoTmpOverlayLayerSpec`, test-only helpers) remain in gauntlet. Update `cmd_mnt_arg_specs()` to emit the new single-string overlay format.
7. **Unit tests (100% branch coverage):** Add tests in `src/tracer/vfs/mount.rs` covering all Identity, Bind, and Overlay variants across every mode/kind combination. Must include:
   - Round-trip invariant: `s.parse::<Mount>().unwrap().to_string() == s` for all valid inputs.
   - Parse error paths: 3+ unencoded colons, invalid mode tokens, `:wk` after `:lo`, percent-encoding violations.
   - Bind ambiguity: host path literally named `ro` or `rw` resolves correctly.
   - Commas embedded in layer paths: reassembly correctly accumulates until terminal token.
   - Overlay layer stacking: all 6 example syntaxes in step 1 parse to the expected `OverlayLayer` structures.

### Phase 3: The `MountStack` Struct **[DONE]**
1. `MountStack` defined in `src/tracer/vfs/mount.rs` with `mounts: Vec<MountEntry>` and `ancestors: HashSet<PathBuf>`.
2. `push_last(entry: Mount)` appends entries and updates the ancestor cache via `insert_ancestors`.
3. `remove_last(guest_mount_point: &Path) -> Option<Mount>` removes the most recently pushed mount at the given guest path and rebuilds the ancestor cache from scratch.
4. Cache invalidation note: `resolution_cache` lives on `VFS`, not `MountStack`. VFS callers clear the resolution cache before/after calling push/remove. This keeps `MountStack` free of VFS dependencies.
5. `VFS.mounts` and `VFS.mount_ancestors` replaced with `VFS.mount_stack: MountStack`. All direct field accesses migrated across `resolve.rs`, `ops.rs`, `readdir.rs`, `bootstrap.rs`, and tests.
6. **Unit tests:** added in `src/tracer/vfs/mount.rs` covering:
   - `push_last` appends and shadows earlier mounts at the same guest path.
   - `remove_last` removes only the most recent mount, leaving older ones intact.
   - `remove_last` on a non-existent mount point returns `None` without panic.
   - Ancestor cache populated correctly on `push_last`.
   - Empty stack edge cases: `remove_last` on empty stack, `iter` on empty stack.

### Phase 4: Reverse-Lookup First-Match Migration
1. Rename `find_mount_stack` to `find_mount`. Re-implement it using `.iter().rev()` to return the first (most recently added) `Mount` whose `mount_point()` is a prefix of `guest_path`. Return `Option<&Mount>` — there is no second scan to gather multiple entries for the same mount point, because `Mount::Overlay` already carries all its layers internally.
2. Re-implement `mask_host_path` with the same reverse-order iteration: scan mounts newest-to-oldest, return the guest path from the first mount whose host path is a prefix of the given host path. This ensures symlink expansion (which calls `mask_host_path` to convert host symlink targets back to guest paths) respects the same shadowing order as forward resolution.
3. **Unit tests (100% branch coverage):** Add tests in `src/tracer/vfs/mod.rs` covering:
   - `find_mount` returns the newest mount when multiple match the same prefix.
   - `find_mount` returns `None` when no mount matches.
   - `mask_host_path` shadows correctly: newer host-prefix match wins over older.
   - `mask_host_path` with no matching mount returns the original host path unchanged.
   - Both functions handle exact-match vs. prefix-match boundary cases.

### Phase 5: Workdir and CWD Resolution
1. **Resequence `build_vfs_and_workdir` in `app.rs`** — currently `resolve_workdir` runs before the VFS is constructed, operating on raw `MountSpec` slices with its own forward/longest-prefix-count scan. This is a duplicate of `mask_host_path` with the same ordering bug. After Phase 4, restructure `build_vfs_and_workdir` to construct the VFS first (pushing all `Mount` entries via `push_last`), then resolve the initial guest CWD as `vfs.mask_host_path(host_cwd)`. Apply the `-w` offset to the result as before.
2. **Delete `resolve_workdir`** once step 1 is in place. Also update the unit tests in `app.rs` that test it directly — they should instead test the combined `build_vfs_and_workdir` behaviour.
3. **Verify `resolve_existing_workdir` in `bootstrap.rs`** — this function already uses `vfs.resolve()` correctly (walking up ancestor directories until one resolves to an existing host path, with a fallback to `/`). Confirm it remains correct under the new `Mount` enum after Phase 1; in particular, verify that overlay `Mount` entries resolve the mount-point host path correctly and that the fallback chain still terminates as expected.
4. **Audit the `host_workdir` / `guest_workdir` split in `BootstrapInit`** — ensure the boundary between the host path passed to the fork-child `chdir` and the guest path tracked by the tracer remains consistent after the above changes.
5. **Unit tests (100% branch coverage):** Update existing tests in `src/app.rs` and `src/tracer/bootstrap.rs` to cover:
   - The resequenced `build_vfs_and_workdir` (replaces `resolve_workdir` tests).
   - Deepest-mount-point semantics via the new `mask_host_path` delegation.
   - `-w` offset works correctly on both snapped and non-snapped CWD paths.
   - `resolve_existing_workdir` fallback chain terminates with overlay mounts.

### Phase 6: Shadowing Verification
1. Update `is_path_mount_point` to return `true` if and only if the path exactly matches the `mount_point()` of the *active* (most recently added, non-shadowed) mount at that location — i.e., the mount that `find_mount` would return.
2. Update `is_ancestor_of_mount` to check if a path is a strict parent of any *active* mount point in the stack, skipping shadowed mounts.
3. **Unit tests (100% branch coverage):** Add tests covering:
   - `is_path_mount_point` returns `true` for active mount, `false` for shadowed mount at same path.
   - `is_path_mount_point` returns `false` for paths that are not mount points.
   - `is_ancestor_of_mount` correctly identifies ancestors of active mounts only.
   - Shadowed mounts are transparent to both ancestor and mount-point checks.

### Phase 7: Integration and Tests
1. Wire `mount_stack` into `resolve.rs`, `ops.rs`, and `readdir.rs`.
2. **E2E tests:** Create `tests/e2e_vfs.rs` modeled on `tests/e2e_gauntlet.rs`. Add dedicated integration tests for each major feature:
   - Identity mount: single `-m /path` bootstraps and is accessible from guest.
   - Bind mount: `-m /guest:/host` maps host dir to guest path.
   - Overlay mount: `-m /point:/lower:lo,/upper:up:/work:wk` creates a functional overlay.
   - Shadowing: two bind mounts at overlapping prefixes; later mount takes priority.
   - Percent-encoded colons: paths containing `%3A` are decoded correctly.
   - Workdir resolution: `-w /subdir` offsets from the resolved CWD.
3. Verify compilation and run the full test suite (unit + integration + Gauntlet). Confirm all 1470+ Gauntlet tests still pass unchanged.

### Phase 8: Post-Refactor Cleanup
1. **Remove `VFS::add_mount`** — the backward-compat shim is no longer needed. Update all callsites (bootstrap, handlers, tests) to call `mount_stack.push_last(...)` directly.
2. **Delete `MountSpec` and `MountSpec::parse()`** from `src/tracer/vfs/mod.rs` — superseded by `Mount::from_str()` from Phase 2. Verify no callsites remain.
3. **Delete dead legacy types** from `src/tracer/vfs/mod.rs`: the old `MountEntry` struct, the old `MountMode` enum (with `WorkDir`), and any re-exports of them. These should be unreachable after Phases 1 and 3 but must be explicitly removed.
4. **Remove `is_virtual_ancestor`** from `mount.rs` — it is a pure forwarding alias for `is_ancestor_of_mount` with no distinct semantics. Replace all callsites with `is_ancestor_of_mount` directly.
5. **Rework or remove `find_upper_mount`** — currently returns `Option<&MountEntry>` where `mode == ReadWrite`. In the new model, "upper" is a property of an `Overlay`'s layers, not a standalone mount entry. Either replace with a method on `Mount::Overlay` or remove if no callsite survives the refactor.
6. **Update helper predicates** to use the new `MountStack` API rather than iterating `self.mounts` directly:
   - `is_path_in_mount_stack` → `mount_stack.find_mount(path).is_some()`
   - `is_mount_stack_read_only` → inspect `Mount` variant (no `Upper` layer in `Overlay`, or `mode == ReadOnly` for `Bind`/`Identity`)
   - `has_writable_mount_below` → query `mount_stack` instead of raw `self.mounts` iteration
7. **Update `resolve_stack` signature** — currently takes `Vec<&MountEntry>`; after Phase 4 `find_mount` returns `Option<&Mount>`, so `resolve_stack` (or its replacement) should accept `&Mount` directly.
8. **Visibility audit** — review all `pub` fields and methods on `VFS` and `MountStack`. Fields that are only accessed through the new `MountStack` API should become private; methods that are now redundant wrappers should be removed.
   - **`MountEntry`: `pub(crate)` → private.** Once all external access has been migrated to `MountStack` methods, drop the `pub(crate)` on `MountEntry` so it is module-private to `mount.rs`. Handlers, bootstrap, and VFS submodules must go through `find_mount`, `iter()`, or other `MountStack` accessors instead of touching `MountEntry` directly.
9. **Update all documentation** — update README, all `AGENTS.md` files, and any other user-facing documentation to reflect the new `-m` syntax, mount types, layer stacking semantics, and percent-encoding rules.

### Phase 9: TOCTOU Anchor Protection
1. **Design anchor storage:** Decide between per-layer anchors (`OverlayLayer.anchor: Option<Arc<File>>`) or mount-level anchors (`MountEntry.anchor: Option<Arc<File>>`). Per-layer is more secure (each layer = different host path); mount-level is simpler. The choice affects the `Mount` derive macros (`PartialEq`, `Eq`, `Hash`) if anchors are added to `OverlayLayer`.
2. **Implement anchor creation:** In `app.rs`, open file descriptors to host paths and store them on the mount entry or layer. Handle the case where `File::open` fails (log warning, continue without anchor).
3. **Enforce TOCTOU protection:** Use anchors in path resolution and operations to verify the host path hasn't moved between resolution and access. This is the core functionality that anchors enable.
4. **Update `add_mount` API:** If using per-layer anchors, update the `add_mount` signature to accept an anchor per layer. If using mount-level anchors, ensure only the first layer's anchor is used and subsequent layers must not provide one.
5. **Unit tests (100% branch coverage):** Add tests covering:
   - Anchor creation succeeds for valid paths.
   - Anchor creation fails gracefully for invalid paths.
   - TOCTOU protection detects moved directories.
   - Overlay mounts with multiple layers handle anchors correctly.
   - Anchor is preserved across mount operations (copy-up, whiteout, etc.).

### Phase 10: `Filesystem` Trait Abstraction
1. **Define a `Filesystem` trait** in `src/tracer/vfs/mod.rs` representing a mountable filesystem backend. The trait captures the resolution operation that `VFS` currently dispatches via `match mount { ... }`:
   - `fn resolve(&self, guest_path: &Path, op: Intent, ...) -> io::Result<ResolutionResult>` — resolve a path within this filesystem. Each implementation owns its own resolution logic.
   - `fn mount_point(&self) -> &Path` — the guest path at which this filesystem is mounted.
   - Optional lifecycle hooks (`fn on_mount(...)`, `fn on_unmount(...)`) for setup/teardown.
   - **Note: purely logical filesystems (no host backing) require Phase 12's syscall emulation layer.** Until then, every `ResolutionResult` must return a `host_path` that exists on the real filesystem.
2. **Implement `Filesystem` for existing mount types:**
   - **`BindFilesystem`** — maps guest paths to host paths 1:1 via the bind target prefix. Simple pass-through resolution.
   - **`IdentityFilesystem`** — guest path == host path identity mapping.
   - **`OverlayFilesystem`** — the current overlay stack logic (lower/upper layers, CoW, whiteouts, copy-up). Migrate `resolve_stack` into this implementation.
   - **`EmptyFilesystem`** — resolves the mount point to the sentinel empty directory (as currently implemented), and returns `ENOENT`/`EROFS` for sub-paths. Once Phase 12 provides syscall emulation, the sentinel dir can be removed entirely and replaced with logical-only resolution.
3. **Replace `Mount` enum with `Filesystem` trait object usage:**
   - Store `Box<dyn Filesystem>` in the mount stack instead of the `Mount` enum.
   - `MountStack::push_last` accepts `impl Filesystem + 'static`.
   - Resolution dispatches to `filesystem.resolve(...)` via the trait, removing the `match mount { ... }` dispatch.
4. **Registration API:** any component can implement `Filesystem` and inject itself into the mount stack, not just the four built-in types. This enables:
   - A virtual `/proc` filesystem that filters/mutates host `/proc` entries and injects synthetic entries (Phase 11 candidate).
   - A `tmpfs`-like memory-backed filesystem.
   - Test/mock filesystems for unit testing.
   - User-defined FUSE-style filesystems (future).
5. **Keep `Mount` enum for CLI parsing only:** `FromStr`/`Display` on `Mount` still parse CLI arguments. The parsed `Mount` is converted to the appropriate `Filesystem` impl at construction time via `fn into_filesystem(self) -> Box<dyn Filesystem>`. This separates serialization from runtime dispatch.
6. **Resolution dispatch becomes trait-based:**
   ```rust
   // Before (Phase 4):
   fn resolve_stack(&self, mount: &Mount, ...) -> io::Result<ResolutionResult> {
       match mount {
           Mount::Overlay { layers, .. } => { /* overlay logic */ }
           Mount::Bind { path, .. } => { /* bind logic */ }
           Mount::Identity { .. } => { /* identity logic */ }
       }
   }

   // After (Phase 10):
   fn resolve_mount(&self, fs: &dyn Filesystem, ...) -> io::Result<ResolutionResult> {
       fs.resolve(guest_path, op, ...)
   }
   ```
7. **Backward compatibility:** `Mount` enum continues to exist for CLI parsing and round-trip serialization. All internal VFS operations use the `Filesystem` trait. Conversion is one-way: `Mount` → `Box<dyn Filesystem>` at construction time. No requirement to convert back.
8. **Unit tests (100% branch coverage):** Add tests for:
   - Each `Filesystem` implementation resolves paths correctly (edge cases included).
   - The mount stack correctly dispatches through the trait.
   - `Mount::into_filesystem()` produces the correct impl for each variant.
   - Custom/test `Filesystem` impls integrate correctly.

### Phase 11: Virtual `/proc` Filesystem (Stretch)
1. **Implement `ProcFilesystem: Filesystem`** that wraps the host `/proc` but filters entries to prevent jailbreak (e.g. hiding `/proc/1` from the guest, masking host mounts under `/proc/self/mountinfo`).
2. **Synthetic entries:** Inject guest-specific entries (`/proc/self/root` → guest root, `/proc/self/mounts` → guest mount list) that don't exist on the host.
3. **Requires Phase 12** for purely synthetic entries that have no host backing — until then, all injected entries need a real host path, likely served by the sentinel empty dir or a dedicated temp dir.

### Phase 12: Syscall Emulation Layer
1. **Why this exists:** The current architecture always resolves guest paths to real host paths and passes them through to the kernel. This means every "virtual" file/directory needs a physical host backing (file, dir, FIFO, etc.) — there is no mechanism to fabricate syscall results. A purely logical `EmptyFilesystem` (no sentinel dir), a virtual `/proc` with synthetic entries, or a `tmpfs` all require the ability to intercept syscalls and return fabricated results instead of forwarding to the kernel.
2. **Extend `ResolutionResult`** with an optional `emulate: Option<EmulatedResponse>` field:
   ```rust
   enum EmulatedResponse {
       /// Return a fabricated stat result (device, inode, mode, etc.).
       Stat(libc::stat),
       /// Return a fabricated directory listing.
       Readdir(Vec<DirEntry>),
       /// Return a fabricated open fd (must be a real host fd, e.g. /dev/null).
       Open { fd: i32, flags: i32 },
       /// Suppress the syscall entirely and return a fabricated errno.
       Errno(i32),
   }
   ```
   When `emulate` is `Some`, the tracer's syscall handlers skip the normal path-rewrite-and-forward flow and instead fabricate the return value directly into the tracee's registers.
3. **Update tracer dispatch** in `handle/` modules:
   - Before executing a syscall, check if the resolved path's `Filesystem` provides an emulated response.
   - If so, write the fabricated result to the tracee's `rax`/`a0` register and skip the actual syscall.
   - If not, proceed with the existing path-rewrite-and-forward flow.
4. **Implement `EmptyFilesystem.resolve` without sentinel dir:**
   - Mount point → emulate `Stat` (empty directory) and `Open` (fd pointing to `/dev/null` or a real empty dir).
   - Sub-paths → emulate `Errno(ENOENT)` for reads, `Errno(EROFS)` for writes.
   - `Readdir` → return an empty `Vec<DirEntry>`.
   - No host-side temp dir needed. The filesystem is purely logical.
5. **Gate the emulation path** — Phase 10's `Filesystem` trait gains a method:
   ```rust
   fn supports_emulation(&self) -> bool { false }
   ```
   Only `EmptyFilesystem` (and future `ProcFilesystem`) override this to `true`. The existing Bind/Identity/Overlay implementations return `false` and continue using the path-rewrite path unchanged.
6. **Minimal initial scope:** Only `stat`, `openat`, `readdir`, `access`, and `newfstatat` need emulation in Phase 12. Other syscalls (`unlink`, `mkdir`, `rename`, etc.) on purely logical filesystems should return the appropriate emulated errno without full response fabrication.
7. **Unit tests (100% branch coverage):** Add tests for:
   - `EmptyFilesystem` without sentinel dir: stat, open, readdir, access all return correct fabricated results.
   - Emulated `Errno(ENOENT)` for non-existent sub-paths.
   - Emulated `Errno(EROFS)` for write intents.
   - Non-emulated filesystems (Bind, Identity, Overlay) are unaffected — their results still have `emulate: None`.
   - Tracer dispatch correctly routes emulated vs. non-emulated results.
