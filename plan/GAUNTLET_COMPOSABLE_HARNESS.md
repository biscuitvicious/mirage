# Gauntlet Composable Harness Redesign

## Roadmap & Status

- [x] **Step 1 (Action)** — [Fix Latent Bugs, Collapse Runner into Gauntlet, and Unify Config Knobs](#step-1-action--fix-latent-bugs-collapse-runner-into-gauntlet-and-unify-config-knobs)
- [ ] **Step 2 (Action)** — [Right-Size Test Matrices (`gauntlet_lib_test`, `gauntlet_bin_test`) and Centralize Capability Probes (`gauntlet::caps`)](#step-2-action--right-size-test-matrices-gauntlet_lib_test-gauntlet_bin_test-and-centralize-capability-probes-gauntletcaps)
- [ ] **Step 3 (Action)** — [Declarative `FsTree` Fixture Seeding and Unified `MountSpec` Algebra](#step-3-action--declarative-fstree-fixture-seeding-and-unified-mountspec-algebra)
- [ ] **Step 4 (Action)** — [Composable Post-Run Assertions (`OutputCheck`, `PathCheck`, `OverlayCheck`, `BindCheck`)](#step-4-action--composable-post-run-assertions-outputcheck-pathcheck-overlaycheck-bindcheck)
- [ ] **Step 5 (Action)** — [First-Class In-Guest Probe Toolkit (`gauntlet::probe` + `gauntlet_probe!`) and Runtime/IPC/Identity Closure Migration](#step-5-action--first-class-in-guest-probe-toolkit-gauntletprobe--gauntlet_probe-and-runtimeipcidentity-closure-migration)
- [ ] **Step 6 (Action)** — [Migrate VFS & FS In-Guest Closure Suites onto `gauntlet_probe!`, `FsTree`, and `MountSpec`](#step-6-action--migrate-vfs--fs-in-guest-closure-suites-onto-gauntlet_probe-fstree-and-mountspec)
- [ ] **Step 7 (Action)** — [Process, Pipeline, Async, CLI-Env Parity, Stress Deduplication, and Legacy Cleanup](#step-7-action--process-pipeline-async-cli-env-parity-stress-deduplication-and-legacy-cleanup)

---

## Executive Summary

An audit of `crates/gauntlet` and all 12 E2E modules under `crates/mirage/tests/e2e/` (`20,597` LOC, `2,655` test cases) showed that the test suite has fractured into three parallel worlds as Mirage outgrew the original CLI-only harness:

1. **Classic Gauntlet** (`gauntlet.with_basic_tmp_overlay_mount(...).run_sh(...).ok()`) — clean for basic shell/scout cases, but missing declarative fixture seeding, host-FS assertions, virtual mounts, and negative output assertions.
2. **The `case_mirage` closure escape hatch** — `105` `if !gauntlet.is_library() { return Ok(()); }` skips (`332` ghost binary runs creating and destroying tempdirs only to return `Ok(())`), `81` `register_guest_entrypoint!` sites, `79` `case_mirage(&gauntlet)` calls (silently dropping `envs`/`workdir`), `36` hand-rolled `failures: Vec<String>` collectors, `27` `let last_err = ...` closures, `7` `mmap(PROT_NONE)` guard-page setups, `8` `getdents64` parsers, and `5` `make_unix_addr` copies.
3. **Raw `#[test]` bypass** — `13` standalone tests allocating `tempfile::tempdir()` (`48×` across the suite) and invoking `Mirage::new()` (`28×`) or raw `std::process::Command::new(&mirage_bin)` (`15×`), losing `GauntletTemp` failure preservation, `Report` diagnostics, timeouts, and matrix coverage.

Additionally, `Gauntlet` and `Runner` carry the exact same 8 fields, `Gauntlet::with_mounts` replaces instead of appending (`33×` calls, `16×` manual `mounts.clone(); mounts.push(...)`, and `8` tests accidentally dropping the root jail), whiteout internals (`.wh.` `57×`, `.wh..wh..opq` `9×`) leak into test bodies, and `311×` `fs::write` / `92×` `read_to_string` / `481×` raw `assert!` calls duplicate host setup and verification.

### Governing Principles

1. **Orthogonal, stackable algebras**: Replace combinatorial `with_<ro|rw|short>_tmp_<type>_mount` helpers with six small, composable layers (`FsTree`, `MountSpec`, unified `Gauntlet`, `gauntlet::probe`, `OutputCheck`/`PathCheck`/`OverlayCheck`, and `gauntlet::caps`).
2. **Append-by-default mount composition**: `Gauntlet::mount(MountSpec)` always appends to the mount stack so root-jail mounts are never silently dropped; replacing mounts is explicit (`replace_mounts`).
3. **Single source of truth for Mirage configuration**: One unified `Gauntlet` builder feeds CLI (`Execution::Binary`), Library (`Execution::Library`), Process/Async, and In-Guest Probes without drift.
4. **Incremental vertical slices**: Each Action adds one coherent capability to `crates/gauntlet` and immediately migrates the corresponding E2E slice, keeping the workspace green and reviewable at every step.
5. **Coverage preservation**: Every migrated test retains 100% of its behavioral assertions; only ghost binary no-ops (`if !gauntlet.is_library()`) and duplicate benchmark runs are removed.

---

## Latent Bugs & Defects Uncovered by the Audit

| # | Location | Defect | Fixed In |
|---|----------|--------|----------|
| 1 | `crates/gauntlet/src/error.rs:47-51` | `From<mirage::GuestError<E>> for TestError` omits `mark_current_temp_failed()`, so failing in-guest probes delete their temp dir instead of preserving it. | Step 1 |
| 2 | `crates/mirage/tests/e2e/real_world.rs:293` | `test_tar_roundtrip` returns `anyhow::Result<()>` instead of `gauntlet::Result<()>`, bypassing `GauntletTemp` failure preservation on `?`. | Step 1 |
| 3 | `crates/mirage/tests/e2e/mounts.rs:14-88` | `test_e2e_identity_mount`, `test_e2e_bind_mount`, and `test_e2e_mount_shadowing_priority` all mount a single overlay and `cat` a file instead of testing identity, bind, or shadowing. | Step 1 |
| 4 | `crates/mirage/tests/e2e/{overlay,mounts}.rs` | `8` snapshot (`overlay.rs:1404,1479,1495,1564,1638`) and file-bind (`mounts.rs:501,579,611,646`) tests call `with_mounts(vec![...])` and silently drop root-jail mounts. | Step 1 (cleaned further in Step 3) |
| 5 | `crates/mirage/tests/e2e/bench.rs:95-285` | `4` async/many benchmarks omit `if !gauntlet.is_library()` and use `Mirage::new()` directly, executing `16` duplicate runs across binary cases and dropping `clear_env` for `alpine_bind_lib`. | Step 2 (cleaned in Step 7) |
| 6 | `crates/mirage/tests/e2e/fs_paths.rs:1851` | `test_openat2_resolve_flags_semantics` omits `guest_supports_openat2()`, failing with `ENOSYS` on Linux < 5.6 (e.g., Android 11). | Step 2 |
| 7 | `crates/mirage/tests/e2e/identity.rs:25-32` | `test_seccomp_bpf_filter` hardcodes `host_*` cases without `#[cfg(not(remote_exec = "adb"))]`. | Step 2 |

---

## Capability Matrix & Target Architecture

| Layer | Module in `crates/gauntlet/src/` | Core Types / Macros | Primary Responsibility |
|-------|----------------------------------|---------------------|------------------------|
| Unified Builder | `lib.rs`, `command.rs`, `error.rs` | `Gauntlet` (absorbs `Runner`), `Command`, `TestError` | Single immutable config feeding CLI, Library, `Mirage`, Process/Async, and Probes; `mount()` appends; expected-error paths |
| Matrices & Caps | `fixtures.rs`, `caps.rs` | `gauntlet_test`, `gauntlet_lib_test`, `gauntlet_bin_test`, `alpine_test`, `gauntlet::caps` | Right-sized matrices + cached `OnceLock` kernel/host FS/SELinux capability probes |
| Fixture Seeding | `tree.rs` | `FsTree`, `Entry`, `Meta`, `ModeGuard` | Declarative file/dir/exec/symlink/hardlink/fifo/socket/xattr/whiteout/opaque seeding + `0o555` drop restoration |
| Mount Algebra | `mount.rs` | `MountSpec`, `OverlaySpec`, `BindSpec`, `ShadowSpec`, `snapshot_overlay` | Unified stackable specs for `Overlay` (multi-lower, RO, `:absent`), `Bind` (dir/file/short-path), `Identity`, `Empty`, `Absent`, `Shadow`, `Scratch`, `Proc` |
| Assertions | `output.rs`, `assert.rs` | `OutputCheck`, `PathCheck`, `OverlayCheck`, `BindCheck`, `Command::exit_errno` | Chainable report-attached output and host-FS assertions + temp-leak assertions |
| In-Guest Probes | `probe.rs` | `Probe`, `GuardPage`, `gauntlet_probe!`, `read_dir_entries`, `make_unix_addr`, `find_unused_fd` | First-class in-guest syscall probe runner and shared low-level guest primitives |

### Target Composable Shape (Illustrative)

```rust
let g = gauntlet
    .mount(
        MountSpec::overlay("/work")
            .lower(FsTree::new()
                .file("a.txt", "original")
                .file("gone.txt", "bye")
                .dir("locked", |d| d.mode(0o555).file("inner", "x")))
            .absent()
            .upper(FsTree::new()),
    )
    .mount(MountSpec::file("/etc/cfg", "k=v").ro());

g.run_sh("echo new > /work/a.txt && rm /work/gone.txt")
    .ok()
    .stdout(|o| o.is_empty())
    .overlay("/work", |ov| {
        ov.lower("a.txt").content("original");
        ov.upper("a.txt").content_trimmed("new");
        ov.has_whiteout("gone.txt");
        ov.no_whiteout("a.txt");
    });

gauntlet_probe!(&g, |p| {
    p.expect_errno("ro file write", Errno::EROFS, || open_rw("/etc/cfg"));
    let guard = p.guard_page();
    p.expect_efault("stat guard", || raw_stat(guard.ptr()));
})?;
```

---

## Step 1 (Action) — Fix Latent Bugs, Collapse Runner into Gauntlet, and Unify Config Knobs

Eliminate the redundant `Runner` struct, make `Gauntlet` the single immutable configuration/execution entry point carrying all Mirage knobs, fix the immediate latent bugs (#1–#4), and stop `case_mirage` drift.

### Harness Changes (`crates/gauntlet/src/`)
- **`error.rs`**:
  - Add `mark_current_temp_failed()` to `From<mirage::GuestError<E>> for TestError` (fixes Defect #1).
- **`lib.rs`**:
  - Collapse `Runner` into `Gauntlet` (`pub type Runner = Gauntlet;` temporarily removed or migrated cleanly in the same step — prefer removing `Runner` and deleting `.runner()` calls in one mechanical pass so only one type exists).
  - Move `sh`, `cmd`, `scout` onto `Gauntlet` directly (renamed `run_sh`, `run_cmd`, `run_scout`), and unify all string-like parameters across `Mirage`, `Pipeline`, `Gauntlet`, and `Command` onto `impl Into<OsString>` (removing all `*_ref` splits).
  - Add missing unified config fields & immutable setters on `Gauntlet` (all overridable per `Command`):
    - `with_mount(mount: Mount)` (appends — leaving `replace_mounts(Vec<Mount>)` / deprecating replacing `with_mounts`),
    - `with_uid(u32)`, `with_gid(u32)`,
    - `with_hostname(impl Into<OsString>)`,
    - `with_domainname(impl Into<OsString>)`,
    - `with_mkdir(bool)`,
    - `with_env(key, val)` (exposing the previously setter-less `Gauntlet.envs`),
    - `with_rootfs(impl Into<PathBuf>)` / `with_rootfs_mount(Mount)`,
    - `with_inherit_fd(RawFd)`.
  - Add `Gauntlet::mirage(&self) -> mirage::Mirage` (replaces `case_mirage(&gauntlet)` and preserves `mounts`, `envs`, `workdir`, `mkdir`, `clear_env`, `seccomp`, `uid`, `gid`, `hostname`, `domainname`, `inherit_fds`).
  - Add `Gauntlet::bare(env)` and `Gauntlet::root_jail(env)` presets (replacing `root_jail()` in `bootstrap.rs`).
- **`command.rs`**:
  - Propagate `mkdir` and `inherit_fds` in both `build_mirage()` and `build_args()` (emitting `--mkdir` where applicable).
  - Add `#[track_caller] require_library()` checks to `Command::pipe` and `Command::start_many`.
  - Document and separate `Command::guest_env` vs tracer env (full CLI `-e KEY[=VAL]` parity lands in Step 7).

### E2E Migration Slice
- Mechanical removal of `.runner()` across `crates/mirage/tests/e2e/*.rs` (`266` call sites) and replacing `case_mirage(&gauntlet)` (`79` call sites) with `gauntlet.mirage()`; delete `case_mirage` from `crates/mirage/tests/e2e.rs` and `root_jail` from `crates/mirage/tests/e2e/bootstrap.rs`.
- Replace all `16` `let mut mounts = gauntlet.mounts.clone(); mounts.push(...); gauntlet.with_mounts(mounts);` sites with `.with_mount(...)`.
- Fix Defect #2: change `test_tar_roundtrip` in `real_world.rs:293` to return `gauntlet::Result<()>`.
- Fix Defect #3: fix `test_e2e_identity_mount`, `test_e2e_bind_mount`, and `test_e2e_mount_shadowing_priority` in `mounts.rs:14-88` so each actually mounts and verifies its named mount type (identity, bind, shadowing priority).
- Fix Defect #4: stop `file_bind_gauntlet` and the `4` snapshot tests in `overlay.rs`/`mounts.rs` from wiping the root jail when adding mounts (preserving root mounts via `.with_mount(...)` or updating the mount entry in place).
- Update `crates/gauntlet/AGENTS.md` and `crates/mirage/tests/AGENTS.md` to reflect `Runner` removal.

### Non-Obvious Constraints
- **Borrowed vs owned string contract (`AGENTS.md`)**: Keep owned `impl Into<OsString>` unmarked and borrowed `impl AsRef<OsStr>` suffixed with `_ref`; paths take `impl Into<PathBuf>`.
- **Scout path on Android/Termux**: Keep `Scout` mounted at `/.mirage/bin/scout` so Termux shell prefix rewriting never intercepts it.

---

## Step 2 (Action) — Right-Size Test Matrices (`gauntlet_lib_test`, `gauntlet_bin_test`) and Centralize Capability Probes (`gauntlet::caps`)

Eliminate the `332` ghost binary runs on library-only tests, fix the `16` duplicate benchmark runs, make binary-only tests Android-safe, and move scattered capability/kernel probes into one cached module.

### Harness Changes (`crates/gauntlet/src/`)
- **`fixtures.rs`**:
  - Add `define_gauntlet_lib_test_template!()` → `gauntlet_lib_test`:
    - Host: `host_passthru_lib`, `host_bind_lib`, `host_overlay_lib`, `alpine_bind_lib`, `host_overlay_bpf_off_lib` (`5` variants).
    - `cfg(remote_exec = "adb")`: `alpine_bind_lib`, `alpine_overlay_lib`, `alpine_overlay_bpf_off_lib` (`3` variants).
  - Add `define_gauntlet_bin_test_template!()` → `gauntlet_bin_test`:
    - Host: `host_passthru_bin`, `host_bind_bin`, `host_overlay_bin`, `host_overlay_bpf_off` (`4` variants).
    - `cfg(remote_exec = "adb")`: `alpine_bind_bpf_on`, `alpine_overlay_bpf_on`, `alpine_bind_bpf_off`, `alpine_overlay_bpf_off` (`4` variants).
  - Add helper `Gauntlet::is_host_rootfs_available()` / `has_os_release()` for tests inspecting `/etc/os-release`.
- **`caps.rs`** (new module, re-exported as `gauntlet::caps`):
  - Cached `OnceLock` kernel probes: `kernel_release() -> [u32; 3]`, `supports_close_range()` (5.9+), `supports_openat2()` (5.6+), `supports_fchmodat2()` (6.6+).
  - Host FS / SELinux probes (moved from `crates/mirage/tests/e2e.rs`): `is_perm_denied(Option<i32>)`, `allows_mkfifo(&Path)`, `allows_mknod_sock(&Path)`, `allows_hard_link(&Path)`, `allows_unix_bind(&Path)`, `allows_user_xattr(&Path)`, `allows_o_tmpfile(&Path)`.
  - Cached tool probe: `has_host_tool(&str)` (Wait: guest availability differs from host in Alpine jails — provide `guest_has_tool(&Gauntlet, &str)` or document host vs guest scope explicitly).
  - Inline unit tests covering `kernel_release` parsing and capability-helper edge cases (e.g., non-existent dir, permission-denied classification).

### E2E Migration Slice
- Convert the `83` library-only `#[apply(gauntlet_test)]` tests across `process.rs` (`58`), `identity.rs` (`12`), `threading.rs` (`6`), `fds_and_ipc.rs` (`5`), `bootstrap.rs` (`2`), `overlay.rs` (`6`), `mounts.rs` (`2`), `fs_metadata.rs` (`6`), `fs_paths.rs` (`8`) to `#[apply(gauntlet_lib_test)]` and delete all `if !gauntlet.is_library() { return Ok(()); }` guards.
- Fix Defect #5: convert the `4` async/many benchmarks in `bench.rs:95-285` to `#[apply(gauntlet_lib_test)]` and use `gauntlet.mirage()` so `clear_env` is preserved and binary duplicates stop running.
- Fix Defect #6: add `if !caps::supports_openat2() { return Ok(()); }` to `test_openat2_resolve_flags_semantics` (`fs_paths.rs:1851`).
- Fix Defect #7: migrate `test_seccomp_bpf_filter` (`identity.rs:25-32`) onto `#[apply(gauntlet_bin_test)]` (or `cfg(not(remote_exec = "adb"))` guard) so it stays valid on `adb`.
- Replace coarse `if cfg!(target_os = "android") { return Ok(()); }` in `fs_metadata.rs:776,862,892` with `caps::allows_hard_link` / `caps::allows_mkfifo`.
- Add `caps::allows_user_xattr` check in `fs_metadata.rs:1030` (`test_xattr_...`) and replace duplicated `host_allows_*` / `guest_supports_*` / `get_host_uname` in `crates/mirage/tests/e2e.rs`.
- Replace duplicated `runner.root().join("etc/os-release").exists()` checks (`mounts.rs:114,137,352`, `fs_paths.rs:41`).

### Non-Obvious Constraints
- **Exact test-count delta tracking**: Record the exact reduction in `cargo test -p mirage --test e2e -- --list` (expected: exactly the eliminated ghost binary variants + 16 duplicate bench runs; zero real library or binary tests lost).
- **`test_seccomp_bpf_filter` requires `Execution::Binary`**: Library mode leaves `.log` empty because `CaptureSession` disables the TCP log listener in-process; keep `gauntlet_bin_test` for log-asserting tests.

---

## Step 3 (Action) — Declarative `FsTree` Fixture Seeding and Unified `MountSpec` Algebra

Replace ad-hoc `tempfile::tempdir()`, `fs::write`, `unsafe libc::mkfifo`/`mknod`/`utimensat`, `.wh.*` seeding, file-bind helpers, snapshot boilerplate, and missing virtual mount builders with two orthogonal algebras: `FsTree` and `MountSpec`.

### Harness Changes (`crates/gauntlet/src/`)
- **`tree.rs`** (new module):
  - `Meta`: builder for `mode(u32)`, `mtime(i64)` / `atime(i64)` (via `utimensat`), and `xattr(name, value)`.
  - `FsTree` / `Entry`:
    - `.file(path, content)` / `.file_bytes(path, bytes)` / `.file_with(path, content, Meta)` / `.exec(path, content)` (0o755 without 4-line `metadata→set_mode→set_permissions` boilerplate).
    - `.dir(path, |sub: &mut FsTree| ...)` / `.dir_with(path, Meta, |sub| ...)` (automatically registers any restrictive directory mode `< 0o700` into `GauntletTemp`'s `ModeGuard` drop list so `TempDir::drop` restores `0o755` automatically — eliminating manual cleanup in `overlay.rs:2800`!).
    - `.symlink(path, target)` (supports `OsStr` / non-UTF-8 targets), `.hardlink(path, target)`.
    - `.fifo(path)` / `.try_fifo(path)` (capability-gated via `caps::allows_mkfifo`), `.socket(path)` / `.try_socket(path)`.
    - `.whiteout(path)` (encapsulates `.wh.<name>`), `.opaque_dir(path)` / `.opaque_dir_with(path, |sub| ...)` (encapsulates `.wh..wh..opq`).
    - `.materialize(root: &Path, guard: &ModeGuard) -> anyhow::Result<()>`.
  - Inline unit tests for nesting, metadata, whiteout/opaque layout, non-UTF-8 symlink targets, and `ModeGuard` drop restoration on `0o555` dirs.
- **`mount.rs`**:
  - `MountSpec` enum/builder wrapping all 8 Mirage `Mount` variants, all backed by `GauntletTemp` (preserving failure artifacts!):
    - `MountSpec::overlay(guest)` → `OverlaySpec`: `.lower(FsTree)`, `.lower_dir(PathBuf)`, `.absent()`, `.upper(FsTree)`, `.upper_dir(PathBuf)` (omitting `.upper()` creates a read-only overlay; `.lower()` repeatable for multi-lower stacks).
    - `MountSpec::bind(guest)` → `BindSpec`: `.tree(FsTree)`, `.host(PathBuf)`, `.ro()`, `.rw()`, `.short_path()` (allocates under `/tmp` via a short-lived `TempDir` owned by `GauntletTemp` to stay under Linux's 108-byte `UNIX_PATH_MAX` for `AF_UNIX` tests, while still honoring `keep()` on failure!).
    - `MountSpec::file(guest, content)` / `MountSpec::file_bytes(guest, bytes)` / `MountSpec::fifo(guest)` (`.ro()`/`.rw()`, `.mode(u32)`).
    - `MountSpec::identity(guest)` (`.ro()`/`.rw()`, optional `.tree(FsTree)` for tmp identity mounts).
    - `MountSpec::empty(guest)`, `MountSpec::absent(guest)`, `MountSpec::scratch(guest)`, `MountSpec::proc(guest)`.
    - `MountSpec::shadow(guest)` → `.ro()`/`.rw()`, `.tree(FsTree)`.
  - `Gauntlet::mount(self_or_ref, MountSpec) -> Gauntlet` (appends! Keeps immutable `&self` convention).
  - `Gauntlet::snapshot_overlay(&self, mount_point: &str) -> Gauntlet` (promotes the overlay's current `upper` layer to a new `OverlayLayer::Lower` beneath a fresh empty `upper`, updating **only** that mount while preserving all root-jail and sibling mounts).
  - `Gauntlet::assert_no_temp_leaks(&self, prefix: &str)` helper (or scoped `with_temp_leak_check` for `mirage-empty-*` / `mirage-scratch-*`).
  - `OverlayInspector`: add `lower_at(idx)` / `upper_path()` / `has_whiteout(sub)` / `is_opaque(sub)` helpers so tests never touch `.wh.` filenames directly.
  - Inline unit tests for `MountSpec` compilation (RO overlay, multi-lower + absent, short-path bind, file bind, snapshot promotion preserving sibling mounts).

### E2E Migration Slice
- **`overlay.rs`**:
  - Migrate the `4` snapshot tests (`test_snapshot_two_generations`, `test_snapshot_three_generations`, `test_snapshot_opaque_dir`, `test_snapshot_readdir_merged`) to `gauntlet.snapshot_overlay("/work")` and delete `lower_at`.
  - Migrate `test_overlay_absent_layer_truth_table` (`overlay.rs:2820`) from raw `#[test]` + `tempfile::tempdir()` to `MountSpec::overlay(...).absent()` (using `Gauntlet::bare` where root-free).
  - Migrate `test_cow_copyup_specials_metadata_hardlinks_and_inode_stability` (`overlay.rs:2531`) and `test_rename_merged_dir_...` (`overlay.rs:2396`) onto `FsTree` (removing manual `libc::mkfifo`/`mknod`/`utimensat` and manual `0o555` restore).
- **`mounts.rs`**:
  - Replace `file_bind_gauntlet` and inline file-bind setups (`mounts.rs:491–779`) with `MountSpec::file(...)` / `MountSpec::fifo(...)`.
  - Migrate `test_empty_mount_pure_virtual_truth_table`, `test_absent_mount_truth_table_and_root_detachment`, `test_shadow_mount_truth_table`, and `test_scratch_mount_e2e` from standalone `tempfile::tempdir()` onto `Gauntlet::bare(&GAUNTLET_ENV)` + `MountSpec::{empty,absent,shadow,scratch,proc}` (keeping CLI-vs-lib parity checks where applicable).
- **`fds_and_ipc.rs`**:
  - Replace the two raw `/tmp` `tempfile::tempdir()` workarounds (`:582`, `:1027`) with `MountSpec::bind(...).short_path()`, restoring `GauntletTemp` failure preservation for `AF_UNIX` tests.
- **`bootstrap.rs`**:
  - Replace repeated `metadata→set_mode→set_permissions` chmod blocks (`:265–279`, `:302–344`, `:394–410`, `:750`) with `FsTree::exec(...)`.
- **`real_world.rs`**:
  - Use `MountSpec::bind` / `FsTree` where tests currently copy `alpine_tar` manually or do inline seeding.

### Non-Obvious Constraints
- **`UNIX_PATH_MAX` (108 bytes)**: Short-path tempdirs must be created under `/tmp` (or `env::var("TMPDIR")` if shorter, e.g., Android `/data/local/tmp`) and tracked by `GauntletTempInner` so `keep()` preserves them on failure.
- **Drop order of `ModeGuard`**: Restoring `0o555` directories to `0o755` must run inside `GauntletTempInner::drop` *before* `TempDir` drops (drop `ModeGuard` field first or implement restoration explicitly in `Drop`).
- **Keep `with_basic_tmp_overlay_mount` / `with_tmp_bind_mount` working** until Step 7 removes any remaining callers so unrelated test files keep compiling cleanly throughout Steps 3–6.

---

## Step 4 (Action) — Composable Post-Run Assertions (`OutputCheck`, `PathCheck`, `OverlayCheck`, `BindCheck`)

Eliminate tests dropping out of `Report` (losing full command/capture panic context), eliminate raw `.wh.` checks in assertions, and replace inconsistent stderr regexes and magic exit codes.

### Harness Changes (`crates/gauntlet/src/`)
- **`output.rs`**:
  - Extend `OutputCheck`:
    - `.not_contains(substring)`
    - `.not_matches(pattern)`
    - `.is_empty()` / `.is_not_empty()`
    - `.trim_eq(expected)`
    - `.has_line(expected)` / `.no_line(expected)`
    - `.lines_unordered(&[...])`
    - `.matches_ci(pattern)` (sugar for case-insensitive regex, normalizing `(?i)` vs `(?i:...)`)
    - `.contains_none(&[...])`
  - Add `Report::bind(&self, mount_point, |BindCheck| ...)` and upgrade `Report::overlay` to pass `OverlayCheck` (wrapping `OverlayInspector` + `PathCheck`) so host-FS failures print the full `Report` context.
  - Add `Report::does_not_contain(substring)` mirroring `Report::contains`.
- **`assert.rs`** (new module):
  - `PathCheck`: chainable host-side assertions wrapping a `PathBuf` with `#[track_caller]`:
    - `.exists()`, `.missing()`, `.is_file()`, `.is_dir()`, `.is_symlink()`
    - `.content(expected)`, `.content_trimmed(expected)`, `.bytes(expected)`, `.contains(sub)`
    - `.mode(expected)` (full or masked via `.perm(0o644)` = `& 0o777` vs `.mode_bits(0o4755)` = `& 0o7777` — fixing the `0o100600` vs `0o7777` vs `0o777` inconsistency!)
    - `.uid(u32)`, `.gid(u32)`, `.same_inode(&other_path)`, `.mtime_secs(i64)`, `.symlink_target(target)`
    - `.xattr(name, expected)` (platform-gated)
  - `OverlayCheck`:
    - `.lower(sub) -> PathCheck`, `.upper(sub) -> PathCheck`, `.layer(kind, idx, sub) -> PathCheck`
    - `.has_whiteout(sub)`, `.no_whiteout(sub)` (verifying `.wh.<name>` cleanly)
    - `.is_opaque(dir)`, `.not_opaque(dir)` (verifying `.wh..wh..opq` cleanly)
  - `BindCheck`: `.path(sub) -> PathCheck`.
  - Inline unit tests for every `OutputCheck`, `PathCheck`, and `OverlayCheck` failure message and matching branch.
- **`command.rs`**:
  - Add `Command::exit_errno(self, errno: nix::errno::Errno) -> Report` (replacing `.exit(Errno::EROFS as i32)` and magic `.exit(2)` / `.exit(30)`).
  - Add `Command::expect_startup_err(self) -> anyhow::Error` (or `Command::try_execute`) working in **both** Binary and Library mode without panicking or falsely marking `GauntletTemp` failed.

### E2E Migration Slice
- **`overlay.rs`**:
  - Convert all `49` `.wh.` / `8` `.wh..wh..opq` assertion sites and `42` `read_to_string` host checks in shell tests to `.overlay("/work", |ov| ...)`.
  - Replace `assert!(!result.capture.stdout.contains(...))` (`overlay.rs:653–668, 692–701`) and the extra `ls /work | grep -c gone.txt` `.exit(1)` call (`overlay.rs:1653`) with `.stdout(|o| o.not_contains(...))`.
- **`fs_metadata.rs`**:
  - Convert all `17` `.exit(Errno::... as i32)` calls to `.exit_errno(Errno::...)`.
  - Normalize mode assertions (`0o100600` / `0o7777` / `0o777`) onto `PathCheck::perm` / `PathCheck::mode_bits` and `same_inode`.
- **`fs_paths.rs`**:
  - Replace the `3` `.capture.stdout.line().trim()` checks (`:207–210, 230–234, 257–258`) with `.stdout(|o| o.trim_eq(...))`.
  - Replace magic `.exit(2)` / `.exit(30)` (`:169, 179`) with `.exit_errno(Errno::ENOENT)` / `.exit_errno(Errno::EROFS)`.
- **`mounts.rs`**:
  - Normalize `(?i:resource busy)` / `(?i)resource busy` stderr checks to `.matches_ci(...)`.
  - Migrate `test_bootstrap_root_jail_rejects_host_path_command` (`bootstrap.rs:475`) to test both Binary and Library via `expect_startup_err()` where applicable.

---

## Step 5 (Action) — First-Class In-Guest Probe Toolkit (`gauntlet::probe` + `gauntlet_probe!`) and Runtime/IPC/Identity Closure Migration

Make in-guest syscall probes first-class Gauntlet operations and eliminate the repeated `failures: Vec<String>`, `last_err`, `GuardPage`, `getdents64`, `make_unix_addr`, and `read_utsname_raw` boilerplate across `threading.rs`, `bootstrap.rs`, `identity.rs`, `fds_and_ipc.rs`, and `process.rs`.

### Harness Changes (`crates/gauntlet/src/probe.rs` + macro export)
- **`gauntlet_probe!(&gauntlet, |p| { ... })`** (plus payload variant `gauntlet_probe!(&gauntlet, payload, |p, payload| { ... })` and `gauntlet_spawn_probe!`):
  - Wraps `mirage::register_guest_entrypoint!` so the call site's `module_path!() + line!() + column!()` stays unique inside the `mirage_entrypoints` linker section.
  - Builds `let mirage = gauntlet.mirage();`, executes the probe, collects `Probe::finish() -> GuestResult<(), String>`, and integrates with `TestError` (with temp-dir preservation from Step 1!).
- **`Probe` collector**:
  - `.check(label, bool, detail)`
  - `.expect_eq(label, actual, expected)` / `.expect_ne(...)`
  - `.expect_ok(label, io_result)`
  - `.expect_errno(label, Errno, || rc_or_result)` (captures `last_os_error()` immediately after the syscall!)
  - `.expect_efault(label, || rc_or_result)`
  - `.expect_dir_entries(path, &[...])` / `.read_dir_entries(path)` (single `SYS_getdents64` parser using `mirage::registry::ffi::dirent64_header::from_bytes`, removing 8 duplicates!)
  - `.guard_page()` → RAII `GuardPage` (`PROT_NONE` single page, auto-`munmap` on drop)
  - `.rw_guard_pages()` → RAII `RwGuardPages` (1 RW page + 1 `PROT_NONE` guard page for boundary-overflow tests)
  - `.find_unused_fd(start)` (moved from `e2e.rs`)
  - `.make_unix_addr(path)` (`sockaddr_un` + `socklen_t`, deduplicating 5 copies)
  - `.read_utsname_raw()` (poison-filled `MaybeUninit<libc::utsname>` reader for `identity.rs`)
  - `.last_errno() -> i32`
- Inline unit tests (run directly in host process, no ptrace needed) covering `Probe` error aggregation, `expect_errno`, `GuardPage` / `RwGuardPages` RAII cleanup, `read_dir_entries`, `make_unix_addr`, and `read_utsname_raw`.

### E2E Migration Slice
- **`threading.rs`**: migrate all `6` closure tests (`:248–840`), removing `failures`, `last_err`, inline `PROT_NONE`, and the `getdents64` parser.
- **`bootstrap.rs`**: migrate all `6` closure tests (`:614–1179`), removing `failures` and `last_err`.
- **`identity.rs`**: migrate all `15` closure tests (`:505–2045`), removing duplicated `utsname` poison readers, `failures`, `last_err`, `RwGuardPages` boilerplate, and naming raw syscall numbers with `Sysnr` constants instead of magic `425`/`444`/`428`.
- **`fds_and_ipc.rs`**: migrate all `5` closure tests (`:146–2117`), removing duplicated `getdents64` parsers, `make_unix_addr`, `PROT_NONE` guard pages, `failures`, and `last_err`.
- **`process.rs`**: migrate the `2` EFAULT closure tests (`:1766–2122`), removing `expect_efault`/`expect_errno` and duplicated `PROT_NONE` / `make_unix_addr` helpers.
- Delete `find_unused_fd` from `crates/mirage/tests/e2e.rs`.

### Non-Obvious Constraints
- **`register_guest_entrypoint!` macro requirement**: The entry key is generated from `concat!(module_path!(), ":", line!(), ":", column!())` at the macro call site, so `gauntlet_probe!` MUST be a macro invoking `register_guest_entrypoint!` directly at the caller's line (never wrapped inside a non-macro function).
- **Android `libnetd_client.so` & musl wrapper bypasses**: Keep raw `libc::syscall(SYS_bind / SYS_connect / SYS_utimensat / SYS_fchmod / SYS_fchown / SYS_statx)` inside tests that specifically verify `EFAULT` / NULL-path behavior, using `Probe::expect_errno` / `Probe::expect_efault` around the raw call.
- **Signals / exit-status tests in `threading.rs`**: Use `gauntlet_spawn_probe!` where `task.child.wait()?` is required to inspect `WIFSIGNALED` / raw exit status instead of the deserialized envelope.

---

## Step 6 (Action) — Migrate VFS & FS In-Guest Closure Suites onto `gauntlet_probe!`, `FsTree`, and `MountSpec`

Complete the closure-suite migration across the remaining 4 heavy VFS/FS modules so zero `failures: Vec<String>`, `last_err`, or `tempfile::tempdir()` closure workarounds remain anywhere in `tests/e2e/`.

### E2E Migration Slice
- **`overlay.rs`**: migrate the `6` library-only closure tests (`:1672–2811`) and the `OverlayLayer::Absent` truth-table test (`:2820`) onto `gauntlet_probe!`, `FsTree`, `MountSpec`, and `Probe`.
- **`mounts.rs`**: migrate the `2` library-only closure tests (`:709–1020`) and the `3` truth-table monoliths (`test_empty_mount_pure_virtual_truth_table`, `test_absent_mount_truth_table_and_root_detachment`, `test_shadow_mount_truth_table`) onto `gauntlet_probe!`, `MountSpec`, and `Probe`. Where helpful for readability, decompose the giant `300+` LOC truth-table closures into named sub-helper functions calling `&mut Probe`.
- **`fs_metadata.rs`**: migrate the `6` library-only closure tests (`:1030–2380`, including `test_xattr_...` and `test_access_faccessat_...` using `gauntlet.with_uid(0).with_gid(0)`) onto `gauntlet_probe!`, `FsTree`, `MountSpec`, and `Probe`. Remove duplicate `KernelStatfs` (use `mirage::registry::ffi::statfs`).
- **`fs_paths.rs`**: migrate all `8` library-only closure tests (`:733–2720`) onto `gauntlet_probe!`, `FsTree`, `MountSpec`, and `Probe`. Remove the `find_unused_fd` + `open` + `dup2` synthetic-FD dance behind a small `Probe::open_synthetic_fd` helper if used across `fs_metadata.rs` + `fs_paths.rs`.

### Non-Obvious Constraints
- Keep `#[cfg(target_arch = "x86_64")]` around `test_legacy_getdents_and_utime_family` and avoid unused-import warnings on `aarch64-linux-android` / `aarch64-unknown-linux-musl`.
- Preserve `Gauntlet::bare` root-detachment semantics for `test_absent_mount_truth_table_and_root_detachment` (explicitly identity-mounting `/lib`, `/lib64`, `/usr`, and exe parent where the in-guest Rust probe binary requires dynamic loader libraries).

---

## Step 7 (Action) — Process, Pipeline, Async, CLI-Env Parity, Stress Deduplication, and Legacy Cleanup

Finish the redesign by fixing the remaining `Command`/`Mirage` ergonomics (`pipe`, `start_many`, async, guest `-e` env), deduplicating `stress.rs` scripts, retiring the last raw CLI bypasses, and removing deprecated Gauntlet shims.

### Harness Changes (`crates/gauntlet/src/`)
- **`command.rs`**:
  - Fix `Command::pipe(self, right: Command)` so it runs `self`'s and `right`'s actual `program`/`args` without making the caller pass `left.0`/`right.0` twice (e.g., returning a thin `GauntletPipeline` whose `.run()`/`.start()` forwards both commands' programs/args cleanly).
  - Fix `Gauntlet::start_many(cmds: Vec<Command>)` so no dummy receiver `Command` is required, and add `try_start_many` returning `anyhow::Result<Vec<Child>>` so expected-error tests (`process.rs:809`) do not falsely trigger `mark_current_temp_failed()`.
  - Add `Gauntlet::run_async` / `spawn_async` / `spawn_async_one` wrappers and a shared `gauntlet::async_util` (`block_on_single_poll` + `with_tokio_rt(workers, fut)`), plus `ChildExt` helper (`read_stdout_to_end`, `drain_stream_outputs`) to delete the `6×` `File::from(child.stdout.take())` and `5×` `stream_output()` drain loops.
  - Add `Command::guest_env(k, v)` / `guest_inherit_env(k)` / `tracer_env(k, v)` so Binary mode emits `-e KEY[=VAL]` and `-i`/`--clear-env` cleanly without conflating guest env with tracer `RUST_LOG`/`MIRAGE_LOG_FILE`.
  - Support `Command::timeout` and in-process log capture (optional tracing layer) or explicitly document `Execution::Binary`-only `.log()` if in-process tracing remains global.
- **`lib.rs` / `mount.rs`**:
  - Remove temporary deprecated shims (`with_mounts` if fully migrated to `replace_mounts` / `mount`, `with_basic_tmp_overlay_mount` / `with_tmp_bind_mount` once zero callers remain, or keep them as 2-line delegators if genuinely concise for simple tests).

### E2E Migration Slice
- **`process.rs`**: replace `run_pipeline`, dummy-receiver `start_many` calls, `gauntlet.mirage().start_many()` workaround, `7×` inline Tokio runtime builders, `test_pipe` (upgrade to `pipe2(O_CLOEXEC)` helper), and repeated `read_to_end`/`stream_output` loops.
- **`bench.rs`**: remove `e2e.rs`'s duplicate `block_on` and wire all `4` async/many benchmarks through `gauntlet.mirage()` / `gauntlet::async_util`.
- **`bootstrap.rs` & `mounts.rs`**: migrate raw `std::process::Command::new(&mirage_bin)` tests (`test_clear_env_vs_default_inherit_e2e`, `test_rootfs_macro_cli_and_library_e2e`, `test_scratch_mount_e2e`, `test_proc_filesystem_and_rootfs_mounts_e2e`) to reuse `GAUNTLET_ENV.mirage_cmd_path`, `GAUNTLET_ENV.alpine`, and `Command::guest_env`/`inherit_env` where parity applies.
- **`stress.rs`**: factor the ~350 duplicated lines between `STRESS_SCRIPT` and `THREADING_STRESS_SCRIPT` (and setup/validation loops) into shared helpers + `FsTree`/`OverlayCheck`.
- **`crates/mirage/tests/e2e.rs`**: shrink to just `define_gauntlet_env!()`, the template invocations, and the 12 `mod` declarations (no leftover ad-hoc helpers!).
- Update `crates/gauntlet/AGENTS.md` and `crates/mirage/tests/AGENTS.md` (and `README.md` / `DEV_GUIDELINES.md` if API examples changed).

### Non-Obvious Constraints
- **`test_clear_env_vs_default_inherit_e2e`**: Verify that host env inheritance probes still genuinely inherit an arbitrary host env var when `--clear-env` is false and strip `HOME`/`TERM` when `--clear-env` is true.
- **`test_spawn_async_16_workers_no_sigchld_stalls`**: Keep running *without* a Tokio runtime to continue exercising the standalone `poll` fallback.
- **No `GauntletTemp` pollution on expected errors**: `try_start_many` must return `anyhow::Result` before `TestError` conversion so expected failures do not leave preserved temp dirs behind.
