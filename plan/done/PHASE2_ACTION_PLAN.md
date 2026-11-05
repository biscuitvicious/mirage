# Phase 2: Mount Argument Parser — Action Plan

> **Status (2026-11): complete — archived.** The unified `-m`/`--mount` argument (`FromStr` + `Display` for `Mount` with strict 1:1 round-trip fidelity) replaced `-b` and `MountSpec::parse()`; all callers (CLI, Gauntlet, tests) were migrated. Mount ordering semantics are documented in the root `AGENTS.md`.

> **Goal:** Implement `FromStr` + `Display` for `Mount` with strict 1:1 round-trip fidelity, replace `MountSpec::parse()` and the `-b` flag with a unified `-m` / `--mount` argument, and migrate all callers (CLI, Gauntlet, tests) to the new syntax.

**Estimated scope:** ~800–1200 lines changed across ~15 files.

---

## Step 1: Canonical Syntax Definition (documentation only)

Define the grammar formally before writing any code. This lives in `VFS_OVERLAY_REDESIGN.md` (already written) and `PHASE2_ACTION_PLAN.md` (this document). The syntax is:

```
mount      = identity | bind | overlay
identity   = path [ ":" mode ]
bind       = mount_point ":" host_path [ ":" mode ]
overlay    = mount_point ":" layer ( "," layer )*
layer      = path ":" ( "lo" | "up" [ ":" workdir ":wk" ] )
mode       = "ro" | "rw"
workdir    = path
```

Colons in paths must be percent-encoded as `%3A` (and `%` as `%25`). Commas in paths require no encoding; overlay parsing uses terminal-token reassembly.

**Deliverable:** Reviewed and signed-off syntax in `VFS_OVERLAY_REDESIGN.md` §Phase 2.

---

## Step 2: Implement `FromStr for Mount` in `src/tracer/vfs/mount.rs`

### 2a — Core parser scaffold
- Add `use std::str::FromStr;` and `impl FromStr for Mount` with `type Err = String` (or a dedicated `ParseMountError` type).
- Implement the dispatch:
  1. Check for overlay terminal tokens (`:lo`, `:up`, `:wk`) in the input string. If found, delegate to `parse_overlay()`.
  2. Otherwise, split on unencoded `:` and dispatch by count:
     - 1 part → `Identity { mount_point, mode: DefaultReadWrite }`
     - 2 parts → if second part is `"ro"`/`"rw"` → identity with mode; else → bind without mode
     - 3 parts → bind with mode (`mount_point:host:ro` / `mount_point:host:rw`)
     - 4+ parts → error (explain percent-encoding for colons)
- Percent-decode path components after structural parsing (`%3A` → `:`, `%25` → `%`).

### 2b — Identity parsing
- `"/path"` → `Identity { mount_point: "/path", mode: DefaultReadWrite }`
- `"/path:ro"` → `Identity { mount_point: "/path", mode: ReadOnly }`
- `"/path:rw"` → `Identity { mount_point: "/path", mode: ReadWrite }`

### 2c — Bind parsing
- `"/guest:/host"` → `Bind { mount_point: "/guest", path: "/host", mode: DefaultReadWrite }`
- `"/guest:/host:ro"` → `Bind { mount_point: "/guest", path: "/host", mode: ReadOnly }`
- `"/guest:/host:rw"` → `Bind { mount_point: "/guest", path: "/host", mode: ReadWrite }`
- **Ambiguity:** A host path literally named `ro` or `rw` — require a path prefix (`./ro` or `/ro`). Detect and handle.

### 2d — Overlay parsing (comma-reassembly)
- Split input on first `:` to get `mount_point` and `rest`.
- Split `rest` on `,`. Accumulate pieces until a piece ends with `:lo`, `:up`, or `:wk`.
- Reassemble: join accumulated pieces with `,`, then strip the terminal token.
- Parse each reassembled layer:
  - `path:lo` → `OverlayLayer::Lower { path }`
  - `path:up` → `OverlayLayer::Upper { path, work: None }`
  - `path:up:workdir:wk` → `OverlayLayer::Upper { path, work: Some(workdir) }`
- Validate: `:wk` only after `:up` (error if after `:lo`)
- Empty layers list → allowed (represents an empty mount; Phase 1 handles this)
- **Six canonical forms to support:**
  - `mount:lo` — single lower (read-only overlay)
  - `mount:lo,lo,lo` — stacked lowers
  - `mount:lo,up` — lower + upper (no workdir)
  - `mount:lo,up:wk` — standard overlay
  - `mount:lo,lo,lo,up:wk` — multi-lower + upper
  - `mount:lo,up:wk,lo,up:wk` — nested capture zones

### 2e — Percent-encoding helper
- Add `fn percent_decode(s: &str) -> String` that replaces `%3A` → `:` and `%25` → `%`.
- Add `fn percent_encode(s: &str) -> String` that replaces `:` → `%3A` and `%` → `%25`.
- Apply `percent_decode` to all parsed path components.
- **Important:** Only decode AFTER structural parsing (colon splitting, comma splitting). Structural colons/commas are the unencoded ones.

### 2f — Error type
- Define `pub struct ParseMountError(String);` with `Display` + `Error` impls.
- Include the original input and a human-readable explanation.

**Deliverable:** `impl FromStr for Mount` in `mount.rs` with all Identity, Bind, and Overlay variants.

---

## Step 3: Implement `Display for Mount` in `src/tracer/vfs/mount.rs`

### 3a — Core serialization
- `impl Display for Mount` that is the exact inverse of `FromStr`.
- Doc-comment on both `impl`s: "This implementation guarantees `s.parse::<Mount>().unwrap().to_string() == s` for all valid inputs."
- **Identity:** `DefaultReadWrite` serializes without suffix (`/path`); `ReadOnly` → `/path:ro`; `ReadWrite` → `/path:rw`.
- **Bind:** `DefaultReadWrite` → `/guest:/host`; `ReadOnly` → `/guest:/host:ro`; `ReadWrite` → `/guest:/host:rw`.
- **Overlay:** Serialize layers comma-separated, e.g., `/mount:/lower:lo,/upper:up:/work:wk`.

### 3b — Percent-encoding in Display
- Apply `percent_encode` to all path components before serialization.
- This ensures paths containing `:` round-trip correctly.

### 3c — Workdir serialization
- `OverlayLayer::Upper { path, work: Some(workdir) }` → `path:up:workdir:wk`
- `OverlayLayer::Upper { path, work: None }` → `path:up`
- `OverlayLayer::Lower { path }` → `path:lo`

**Deliverable:** `Display for Mount` in `mount.rs` with round-trip invariant documented.

---

## Step 4: Unit Tests for `FromStr`/`Display` in `src/tracer/vfs/mount.rs`

Add a comprehensive test module. Target: >95% branch coverage of `FromStr` and `Display`.

### 4a — Round-trip invariant tests (property-based)
- Generate every valid `Mount` variant and verify:
  ```rust
  let s = mount.to_string();
  let parsed = s.parse::<Mount>().unwrap();
  assert_eq!(mount, parsed);
  ```
- Test matrix:
  - Identity: `DefaultReadWrite`, `ReadOnly`, `ReadWrite`
  - Bind: guest/host with all 3 modes, host path named `ro`/`rw`
  - Overlay: all 6 canonical forms, with/without workdir, single/multi layer

### 4b — Parse error paths
- 3+ unencoded colons (e.g., `a:b:c:d`)
- Invalid mode token (e.g., `path:xx`)
- `:wk` after `:lo` (e.g., `mount:path:lo:/work:wk`)
- Percent-encoding violations (e.g., `%XX` where `XX` is not hex)
- Empty input
- Trailing colon

### 4c — Bind ambiguity tests
- Host path `ro`: `mount:/ro` → Bind (not Identity with mode)
- Host path `rw`: `mount:./rw` → Bind (prefix disambiguates)
- Host path `foo/ro`: `mount:foo/ro` → Bind (not a mode token)

### 4d — Overlay layer syntax tests
- All 6 canonical forms parse to expected `OverlayLayer` structures
- Comma in path: `mount:path,with,commas:lo` → single lower layer
- Multiple commas: `mount:a:lo,b,c,d:up:wk` → `lo` is `a`, `up` is `b,c,d`

### 4e — Percent-encoding tests
- `path%3Awithcolon:lo` → decoded to `path:withcolon` as `Lower`
- `%2525:lo` → decoded to `%25` as `Lower`
- Round-trip: encoded input → parse → display → equal

**Deliverable:** 60–80 new unit tests in `mount.rs` covering all branches.

---

## Step 5: Reform the CLI Flag (`src/app.rs`)

### 5a — Replace `-b`/`--bind` with `-m`/`--mount`
- In the `Args` struct: rename `bind: Vec<String>` to `mount: Vec<String>`.
- Change clap attribute from `#[arg(short, long)]` to `#[arg(short = 'm', long)]`.

### 5b — Add `MountValueParser`
- Implement a `TypedValueParser` for `Mount`:
  ```rust
  struct MountValueParser;
  impl TypedValueParser for MountValueParser { ... }
  ```
- `parse_ref()` calls `s.parse::<Mount>()` and converts the error.
- `possible_values()` returns representative examples with `help` annotations.
- Wire into Clap:
  ```rust
  #[arg(short = 'm', long, alias = "b", value_parser = MountValueParser, value_name = "MOUNT_SPEC")]
  mount: Vec<Mount>,
  ```

### 5c — Update `build_vfs_and_workdir`
- Change iteration from `bind_specs: &[String]` to `mounts: &[Mount]`.
- Remove the `MountSpec::parse(spec)` call — `Mount` is already parsed by Clap.
- Call `canonicalize_host()` on `Mount` variants (resolve relative paths, create missing dirs).
- Feed `Mount` entries directly into `VFS::add_mount()` via a new adapter that converts `Mount` → calls to `add_mount`.
- The WorkDir ordering validation still applies — check after parsing.

### 5d — Remove `MountSpec`
- After migration, delete `MountSpec` struct, `MountSpec::parse()`, and `MountSpec::canonicalize_host()` from `src/tracer/vfs/mod.rs`.
- Update all imports across the codebase.

**Deliverable:** `-m` / `--mount` flag working, `-b` as hidden alias, `MountSpec` deleted.

---

## Step 6: Update `VFS::add_mount` to accept `Mount`

### 6a — New public API
- Add `pub fn push_mount(&mut self, mount: Mount) -> io::Result<()>` that:
  1. Normalizes the mount point
  2. Performs WorkDir ordering validation
  3. Pushes to `self.mounts` as `MountEntry { mount }`
  4. Updates `mount_ancestors` cache
- This replaces the backward-compat `add_mount` shim.

### 6b — Keep `add_mount` as internal shim or delete
- Phase 8 calls for its removal. For Phase 2, we can either:
  - Keep it but deprecate it (mark `#[deprecated]`)
  - Remove it immediately if all callers are migrated
- Preferred: remove it in Phase 2 and update all callers.

### 6c — Update callers
- Callers of `add_mount` in:
  - `app.rs` (build_vfs_and_workdir)
  - `bootstrap.rs` (system mount setup)
  - Tests (various)
- Each needs to construct `Mount` directly and call `push_mount`.

**Deliverable:** `push_mount(Mount)` public API, `add_mount` removed or deprecated.

---

## Step 7: Migrate Gauntlet (`test-harness/gauntlet/src/mount.rs`)

### 7a — Import VFS `Mount` types
- Replace gauntlet's own `Mount`, `MountImplementation`, `MountMode`, `OverlayLayer`, `OverlayLayerKind` with imports from the VFS crate (`mirage::tracer::vfs::mount::*`).
- Gauntlet-specific extensions like `AutoTmpOverlayLayerSpec` remain local.

### 7b — Update `cmd_mnt_arg_specs()`
- Change from returning multiple `-b` specs to returning a single `-m` spec per mount.
- Overlay mounts now produce one string (e.g., `/mount:/lower:lo,/upper:up:/work:wk`) instead of one `-b` per layer.
- This is the key behavioral change: `-m` accepts one complete mount per argument.

### 7c — Update `build_args()`
- Change flag from `-b` to `-m`.
- Each mount produces exactly one `-m` argument (since overlays are now single-string).

### 7d — Update test fixtures
- `fixtures.rs` macros construct `Gauntlet` instances. These use builder methods that create `Mount` structs. The builder methods don't change — only the serialization changes.
- Verify that `cmd_mnt_arg_specs()` output is valid: `spec.parse::<Mount>().unwrap().to_string() == spec`.

**Deliverable:** Gauntlet imports VFS `Mount` types, emits `-m` strings.

---

## Step 8: Documentation Updates

### 8a — `src/tracer/vfs/mount.rs`
- Doc-comments on `FromStr` and `Display` with round-trip guarantee.
- Doc-comments on `MountValueParser` with usage examples.
- Module-level doc with syntax summary.

### 8b — `src/app.rs`
- Update `--help` output description for `-m` flag.
- Update any inline comments referencing `-b`.

### 8c — `README.md`
- Update CLI examples from `-b /guest:/host` to `-m /guest:/host`.
- Add overlay example: `-m /mount:/lower:lo,/upper:up:/work:wk`.

### 8d — `AGENTS.md` (root and subdirectories)
- Update CLI flag references.
- Update mount architecture description if needed.

### 8e — `plan/VFS_OVERLAY_REDESIGN.md`
- Mark Phase 2 as complete after verification.

**Deliverable:** All docs updated to reflect `-m` syntax.

---

## Step 9: E2E Tests

### 9a — New Gauntlet e2e tests
Add to `tests/e2e_gauntlet.rs`:

1. **`test_mount_flag_identity`**: Run `mirage -m /path ...` — verify identity mount works.
2. **`test_mount_flag_bind`**: Run `mirage -m /guest:/host ...` — verify bind mount works.
3. **`test_mount_flag_overlay`**: Run `mirage -m /point:/lower:lo,/upper:up:/work:wk ...` — verify overlay works.
4. **`test_mount_flag_ro`**: Verify `:ro` mode is honored.
5. **`test_mount_flag_rw`**: Verify `:rw` mode is honored.
6. **`test_mount_flag_overlay_ro_only`**: Overlay with only `:lo` layers — verify writes fail.
7. **`test_mount_flag_invalid_syntax`**: Verify parse errors produce clear messages.


### 9b — Verify all 1470 existing Gauntlet tests still pass
- The migration should be transparent — Gauntlet builder API doesn't change, only serialization format changes.
- Run full Gauntlet suite after Gauntlet migration.

**Deliverable:** 8 new e2e tests, 1470 existing tests still passing.

---

## Step 10: Adversarial Code Review

Conduct a systematic review of all new code before merging. Check for:

### 10a — Parser edge cases
- Empty input → error (not panic)
- Whitespace handling: strip or reject?
- Leading/trailing colons
- Percent-encoding: `%`, partial `%3`, invalid hex, mixed-case hex
- Unicode paths (e.g., Japanese characters containing colons? — UTF-8 bytes don't contain `:` so safe)
- Comma in host path for non-overlay mounts (should be treated as literal path character)
- Overlay with single layer and no terminal token (error, not silent misinterpretation)

### 10b — Round-trip correctness
- `DefaultReadWrite` must round-trip without mode suffix
- `ReadWrite` must round-trip with `:rw` suffix
- Verify: every variant round-trips, not just the ones in the test matrix
- Edge: overlay with empty layers list (0 layers) — `Display` should produce a valid string that `FromStr` can parse back

### 10c — Display pitfalls
- Percent-encoding must be applied to all path fields, not just some
- The `mount_point` field in overlay must be percent-encoded separately from layer paths
- Workdir path must be percent-encoded

### 10d — CLI integration
- `MountValueParser` error messages should include the original input string
- `possible_values()` must not restrict valid syntax (use `TypedValueParser`, not `PossibleValue`-based restriction)
- Hidden `-b` alias doesn't appear in `--help` but still works

### 10e — Gauntlet migration
- `cmd_mnt_arg_specs()` output must round-trip correctly
- Old overlay format (one `-b` per layer) must no longer be emitted
- All builder methods produce the correct `Mount` variants

### 10f — Clean removal
- Old `MountSpec`-based workflow removed cleanly — no dangling references, no dead code left behind
- No backward-compat shims remain

**Deliverable:** Reviewed and resolved issues, filed as follow-up tasks if out of scope.

---

## Implementation Order (Recommended)

| Step | Effort | Risk | Dependencies |
|------|--------|------|-------------|
| 1. Syntax definition | Small | Low | None |
| 2. `FromStr` | Medium | Medium | Step 1 |
| 3. `Display` | Medium | Medium | Step 2 (must mirror) |
| 4. Unit tests | Medium | Low | Steps 2, 3 |
| 5. CLI flag | Small | Medium | Step 2 |
| 6. `push_mount` | Small | Medium | Step 5 |
| 7. Gauntlet migration | Medium | High | Steps 2, 3 |
| 8. Documentation | Small | Low | Steps 5, 7 |
| 9. E2E tests | Medium | Low | Step 7 |
| 10. Code review | Medium | Low | All above |

**Total estimated effort:** ~4–6 focused sessions.

---

## Files Changed (definitive list)

| File | Change |
|------|--------|
| `src/tracer/vfs/mount.rs` | `FromStr`, `Display`, percent-encoding, unit tests (~400–600 lines) |
| `src/tracer/vfs/mod.rs` | Delete `MountSpec`, `MountMode` (old), `MountSpec::parse()`, `MountSpec::canonicalize_host()` |
| `src/app.rs` | Replace `-b Vec<String>` with `-m Vec<Mount>` + `MountValueParser`, update `build_vfs_and_workdir` |
| `test-harness/gauntlet/src/mount.rs` | Import VFS types, update `cmd_mnt_arg_specs()` |
| `test-harness/gauntlet/src/command.rs` | Change `-b` to `-m` in `build_args()` |
| `test-harness/gauntlet/src/lib.rs` | Update any hardcoded `-b` refs |
| `tests/e2e_gauntlet.rs` | Add 8 new e2e tests |
| `README.md` | Update CLI examples |
| `AGENTS.md` | Update flag references |
| `src/tracer/AGENTS.md` | Update flag references |
| `plan/VFS_OVERLAY_REDESIGN.md` | Mark Phase 2 complete |

**Optional / if-time:**
| File | Change |
|------|--------|
| `src/tracer/bootstrap.rs` | If `add_mount` API changes affect bootstrap setup |
| `src/tracer/vfs/tests/` | Any test files that construct `MountSpec` directly |
