# Gauntlet Test Harness

> Immutable builder-pattern test harness for Mirage e2e tests. Provides mount builders, command execution, and post-run validation.

## Key Types

| Type | File | Role |
|------|------|------|
| `Gauntlet` | `lib.rs` | Unified test blueprint & execution entry point (absorbed `Runner`): mounts, `rootfs`, env vars, workdir, `mkdir`, `uid`/`gid`, `hostname`/`domainname`, `inherit_fds`, `timeout`, `execution`, `seccomp`, `clear_env`. Immutable builder (`&self` methods). `with_mount`/`with_extra_mounts` append; `replace_mounts` explicitly replaces; `mirage()` builds a `mirage::Mirage` carrying every configured knob. |
| `GauntletEnv` | `lib.rs` | Shared environment: base dir, tmp dir, mirage binary path, Scout, Alpine rootfs. `LazyLock` static. |
| `GauntletTemp` | `lib.rs` | Temp directory management. Thread-safe via `AtomicBool`/`Mutex`. |
| `Command` | `command.rs` | Command builder. `#[must_use]` terminators: `.ok()` / `.err()` / `.exit(n)` (report-based) and the **embedder terminators** `.start()` / `.output()` (library backend only, return a live `mirage::Child` / captured `mirage::Output`), plus `.pipe(other)` (compose two commands into a `mirage::Pipeline`) and `.start_many(others)` (multiplex several commands onto one `mirage` hypervisor loop). Embedder stdio mirroring `Mirage`: `.stdin/.stdout/.stderr(Stdio)`, `.quiet()`, `.stdin_fd/.stdout_fd/.stderr_fd(fd)` — applied in `build_mirage()` (defaults: `Inherit` stdin, `Piped` stdout/stderr). Identity/UTS and env knobs mirror `Mirage` too: `.uid(u32)`/`.gid(u32)`, `.hostname(impl Into<OsString>)`/`.domainname(impl Into<OsString>)`, and `.clear_env(bool)` (Alpine rootfs builders default to `true`), emitted as `--uid`/`--gid`/`--hostname`/`--domainname`/`--clear-env` by `build_args()` and applied in both `build_mirage()` and the inline library path. |
| `Execution` | `command.rs` | Execution backend: `Binary` (spawn `mirage` CLI) or `Library` (call `Mirage::run` in-process). Selected via `Gauntlet::via_library()` / `via_binary()`. |
| `CaptureSession` | `command.rs` | Internally manages stdout/stderr/log setup, background forwarding, timeout-based process termination, and capture completion. |
| `Report` | `output.rs` | Post-execution: exit code, `Capture`, `Invocation`, merged mounts. |
| `Capture` | `output.rs` | Groups `OutputInspector` for stdout, stderr, log. |
| `Scout` | `scout.rs` | Embedded binary manager. Lazy-extracts scout to temp file. |
| `Alpine` / `AlpineTar` | `alpine.rs` | Alpine minirootfs manager. Fetches pinned `3.25.1` tarballs on demand with SHA-256 verification (via `ensure_alpine_tar` / `scripts/fetch-alpine.sh`); tarballs are gitignored. |
| `Mount` | `mount.rs` | Mount spec: bind, overlay, or identity. |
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
