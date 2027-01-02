# Gauntlet Test Harness

> Immutable builder-pattern test harness for Mirage e2e tests. Provides mount builders, command execution, and post-run validation.

## Key Types

| Type | File | Role |
|------|------|------|
| `Gauntlet` | `lib.rs` | Unified test blueprint & execution entry point (absorbed `Runner`): mounts, `rootfs`, env vars, workdir, `mkdir`, `uid`/`gid`, `hostname`/`domainname`, `inherit_fds`, `timeout`, `execution`, `seccomp`, `init_mode: Option<bool>` (`with_init(bool)`, unset by default so `--rootfs` promotes to `--init` and `with_init(false)` emits `--no-init`), `root_identity: Option<bool>` (`with_root(bool)`, unset by default so `--rootfs` promotes to `--root` and `with_root(false)` emits `--no-root`), `clear_env`. Immutable builder (`&self` methods). `with_mount`/`with_extra_mounts` accept `impl Into<MountSpec>` and append; `with_rootfs`/`with_rootfs_mount` accept `PathBuf` or `impl Into<MountSpec>`; `replace_mounts` explicitly replaces; `snapshot_overlay(mount_point)` promotes an overlay's upper layer to lower and installs a fresh upper in place (preserving siblings/root jail); `start_many`/`try_start_many`/`spawn_async` multiplex or spawn batches of `Command`s (library backend); `mirage()` builds a `mirage::Mirage` carrying every configured knob. Also provides `count_temp_entries` / `assert_no_temp_leaks`. |
| `GauntletEnv` | `lib.rs` | Shared environment: base dir, tmp dir, mirage binary path, Scout, Alpine rootfs. `LazyLock` static. |
| `GauntletTemp` | `lib.rs` | Temp directory management. Thread-safe via `AtomicBool`/`Mutex`. Also owns `short_dirs` (under `/tmp`, or `/data/local/tmp` on Android, for `UNIX_PATH_MAX`, preserved on panic/`keep()`), `mode_restore_dirs` (restores `0o555`-class dirs deepest-first on normal drop), and `next_mnt_dir` sequence numbering. |
| `Command` / `GauntletPipeline` | `command.rs` | Command builder. `#[must_use]` terminators: `.ok()` / `.err()` / `.exit(n)` / `.errno(Errno)` (report-based), `.expect_startup_err()` (binary + library startup errors without marking `GauntletTemp` failed), and the **embedder terminators** `.start()` / `.output()` / `.run_async()` / `.spawn_async()` (library backend only), plus `.pipe(right)` returning a `GauntletPipeline` (`start`/`run`/`output`) that forwards both commands' programs/args. Environment knobs: `.guest_env(k, v)` / `.guest_inherit_env(k)` emit `-e KEY[=VAL]` in binary mode and `Mirage::env(...)` in library mode; `.tracer_env(k, v)` sets env only on the tracer process. Embedder stdio mirroring `Mirage`: `.stdin/.stdout/.stderr(Stdio)`, `.quiet()`, `.stdin_fd/.stdout_fd/.stderr_fd(fd)` — applied in `build_mirage()` (defaults: `Inherit` stdin, `Piped` stdout/stderr). Identity/UTS and env knobs mirror `Mirage` too: `.root(bool)`/`.uid(u32)`/`.gid(u32)`, `.hostname(impl Into<OsString>)`/`.domainname(impl Into<OsString>)`, and `.clear_env(bool)` (Alpine rootfs builders default to `true`), emitted as `--root`/`--no-root`/`--uid`/`--gid`/`--hostname`/`--domainname`/`--clear-env` by `build_args()` and applied in both `build_mirage()` and the inline library path. |
| `async_util` | `async_util.rs` | Shared async, pipe, and `mirage::Child` draining helpers: `block_on_single_poll`, `with_tokio_rt`, `cloexec_pipe`, `ChildExt` (`read_stdout_to_end`, `read_stderr_to_end`), and `drain_stream_outputs`. |
| `Execution` | `command.rs` | Execution backend: `Binary` (spawn `mirage` CLI) or `Library` (call `Mirage::run` in-process). Selected via `Gauntlet::via_library()` / `via_binary()`. |
| `CaptureSession` | `command.rs` | Internally manages stdout/stderr/log setup, background forwarding, timeout-based process termination, and capture completion. |
| `Report` | `output.rs` | Post-execution: exit code, `Capture`, `Invocation`, merged mounts. Chainable assertions: `.stdout`, `.stderr`, `.log` (`OutputCheck`: `contains`, `contains_all`, `contains_any`, `not_contains`, `contains_none`, `matches`, `matches_ci`, `not_matches`, `is_empty`, `is_not_empty`, `line`, `lines`, `has_line`, `no_line`, `lines_unordered`, `trim_eq`, `validate`), `.contains`/`.does_not_contain`, `.overlay(mnt, \|&OverlayCheck\|)`, `.bind(mnt, \|&BindCheck\|)`. |
| `PathCheck` / `OverlayCheck` / `BindCheck` | `assert.rs` | Composable host-side assertions collecting failures into the parent `Report`: `exists`, `missing` (checks `symlink_metadata`), `is_file`, `is_dir`, `is_symlink`, `content`, `content_trimmed`, `bytes`, `contains`, `perm` (`& 0o777`), `mode_bits` (`& 0o7777`), `uid`, `gid`, `same_inode`/`diff_inode`, `mtime_secs`, `symlink_target`, `xattr`; `OverlayCheck` adds `has_whiteout`/`no_whiteout`/`is_opaque`/`not_opaque` and `lower`/`lower_at`/`upper`/`layer`. |
| `Probe` / `GuardPage` / `RwGuardPages` / `gauntlet_probe!` / `gauntlet_spawn_probe!` | `probe.rs` | First-class in-guest syscall probe toolkit: failure-aggregating `Probe` (`check`, `expect_eq`, `expect_ne`, `expect_ok`, `expect_io_errno`, `expect_errno`, `expect_efault`, `expect_errno_in`, `expect_sys_ok`, `expect_sys_err`, `expect_sys_err_in`, `expect_sys_efault`, `expect_dir_entries`, `open_synthetic_fd`), RAII `PROT_NONE` `GuardPage` (implementing `mirage::registry::sys` pointer/path/buf traits for direct fault injection) and `RwGuardPages`, shared `find_unused_fd`, `make_unix_addr`/`extract_unix_path`, `SYS_getdents64` `read_dir_entries`/`read_dir_entries_fd`, and poison-filled `read_utsname_raw`. Re-exports `mirage::registry::sys` (`gauntlet::sys`) for autogenerated 1:1 typed syscall wrappers. Macros expand `mirage::register_guest_entrypoint!` directly at the caller's line so linker keys stay unique. |
| `Capture` | `output.rs` | Groups `OutputInspector` for stdout, stderr, log. |
| `Scout` | `scout.rs` | Embedded binary manager. Lazy-extracts scout to temp file. |
| `Alpine` / `AlpineTar` | `alpine.rs` | Alpine minirootfs preset wrapping `rootfs::RootfsTar`. Fetches pinned `3.25.1` tarballs into workspace root `assets/rootfs/` on demand with SHA-256 verification (via `ensure_alpine_tar` / `scripts/fetch-alpine.sh`); `assets/` contents (except `assets/README.md`) are gitignored. |
| `RootfsTar` / `RootfsSpec` / `RootfsSource` | `rootfs.rs` | Reusable rootfs archive downloader, SHA-256 verifier, and locked extraction cache under `assets/rootfs/` (overridable via `MIRAGE_ASSETS_DIR` / `MIRAGE_ROOTFS_DIR`). Supports pinned URLs (Alpine) and rolling Incus images (`ubuntu-noble`, `fedora-43`, `archlinux`, `voidlinux`, or `<distro>/<release>` via `meta/1.0/index-system` + `SHA256SUMS`). `ensure_extracted()` reuses pre-extracted `<rootfs_dir>/<name>/` trees directly, otherwise extracts once into `<rootfs_dir>/extracted/<name>-<arch>/` with a `.ready` fingerprint marker. |
| `FsTree` / `EntryMeta` | `tree.rs` | Declarative host-side fixture tree builder: `file`, `file_with`, `exec` (`0o755`), `empty_dir`, `dir`/`dir_with`, `symlink`/`symlink_with` (supports non-UTF-8 targets), `hardlink`/`try_hardlink`, `fifo`/`try_fifo`, `socket`/`try_socket`, `whiteout`, `opaque_dir`/`opaque_dir_with`. `EntryMeta` supports `mode`, `mtime`, `atime`, `xattr`/`try_xattr`, and automatically registers restrictive dirs (`mode & 0o700 != 0o700`) with `GauntletTemp` for drop restoration. |
| `MountSpec` / `OverlayInspector` | `mount.rs` | Unified declarative mount spec covering all 9 Mirage `Mount` variants: `overlay`/`basic_overlay` (`OverlaySpec`: multi-lower, `upper`/`upper_empty`/`upper_scratch`, `absent`, `short_path`), `bind` (`BindSpec`: `tree`, `host`, `ro`/`rw`, `short_path`), `file`/`fifo` (`FileBindSpec`), `identity` (`IdentitySpec`), `empty`, `absent`, `shadow` (`ShadowSpec`: absent by default, or `host`/`tree`/`file`), `scratch`, `proc`, and `cgroup2`. `OverlayInspector` adds `lower_at`, `whiteout_path`, `opaque_path`, `has_whiteout`, `is_opaque`. |
| `caps` | `caps.rs` | Cached kernel-version (`host_uname`, `kernel_release`, `supports_openat2`, `supports_close_range`, `supports_fchmodat2`) and host-FS/SELinux (`is_perm_denied`, `allows_mkfifo`, `allows_mknod_sock`, `allows_hard_link`, `allows_unix_bind`, `allows_user_xattr`, `allows_o_tmpfile`) probes. |
| `TestError` | `error.rs` | Custom error wrapping `anyhow::Error` that intercepts early exits (via `?`) and marks the context as failed for preservation. |
| `Result` | `error.rs` | Standard result type alias `Result<T, TestError>` used as the return type in test methods. |

## Builder Pattern

```rust
// Immutable builder — methods take &self, return new Gauntlet
let gauntlet = Gauntlet::host_bind(&env)
    .with_basic_tmp_overlay_mount("/work", |inspector| Ok(()))
    .with_workdir("/work");

// Execute commands directly on Gauntlet
gauntlet.run_sh("echo hello")
    .env("KEY", "val")
    .ok()                     // execute + assert exit 0
    .stdout(|o| o.contains("hello"));
```

## Test Templates

Tests use `rstest` + `rstest_reuse` with macros in `fixtures.rs`:

```rust
define_gauntlet_env!();
define_gauntlet_test_template!();

#[apply(gauntlet_test)]
fn test_something(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet.run_sh("cmd").ok();
}
```

Generates **9 variants** (host): `host_passthru`, `host_bind`, `host_overlay` × `binary`/`lib` backends, plus `alpine_bind_lib` (Alpine minirootfs bind, library backend) and the two seccomp-off `host_overlay_bpf_off` (binary) / `host_overlay_bpf_off_lib` (library) cases. On-device (`remote_exec = "adb"`): 7 alpine-only cases (bind/overlay × bpf on/off binary + `alpine_bind_lib`, `alpine_overlay_lib`, `alpine_overlay_bpf_off_lib`). `alpine_test` (3, incl. the seccomp-off `alpine_overlay_bpf_off` variant) is used by `tests/e2e/real_world.rs`.

**`gauntlet_lib_test` (5 host / 3 adb)** is the library-only subset of `gauntlet_test` for embedder API and in-guest closure tests so binary variants are never instantiated just to skip. **`gauntlet_bin_test` (5 host / 2 adb)** is the binary-only matrix (seccomp on by default, for CLI/TCP-log tests like `test_seccomp_bpf_filter`).

The library backend runs `Mirage::run` **in-process** in the test thread — possible because the Phase 3 `posix_spawn` + `.init_array` trampoline eliminated `fork()`, so embedding from a multithreaded process is safe (no `std::env` locks to trip). stdio is wired by passing raw pipe write FDs via the `stdin_fd`/`stdout_fd`/`stderr_fd` builder methods, which `posix_spawn_file_actions` redirect in the child only.

## IntoArgs

`Command` and `Gauntlet::run_scout()` accept `impl IntoArgs`:
- `["arg1", "arg2"]` — array, one arg per element
- `"arg1 arg2".args()` — explicit whitespace split (sealed `ArgsExt`)
- `vec!["a", "b"]` — dynamic args
- `NoArgs` — explicit zero-args marker

No implicit string-to-args conversion.

## Commands

```bash
# Gauntlet is a workspace member — built automatically
cargo test --workspace --test e2e

# Single test
cargo test test_cow_workflow -- --nocapture
```
