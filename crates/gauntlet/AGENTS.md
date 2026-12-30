# Gauntlet Test Harness

> Immutable builder-pattern test harness for Mirage e2e tests. Provides mount builders, command execution, and post-run validation.

## Key Types

| Type | File | Role |
|------|------|------|
| `Gauntlet` | `lib.rs` | Test config: mounts, env vars, workdir. Immutable builder (`&self` methods). |
| `Runner` | `lib.rs` | Execution phase: creates `Command`s. Holds cloned `Arc<GauntletTemp>`. |
| `GauntletEnv` | `lib.rs` | Shared environment: base dir, tmp dir, mirage binary path, Scout, Alpine rootfs. `LazyLock` static. |
| `GauntletTemp` | `lib.rs` | Temp directory management. Thread-safe via `AtomicBool`/`Mutex`. |
| `Command` | `command.rs` | Command builder. `#[must_use]` terminators: `.ok()` / `.err()` / `.exit(n)` (report-based) and the **embedder terminators** `.start()` / `.output()` (library backend only, return a live `mirage::Child` / captured `mirage::Output`), plus `.pipe(other)` (compose two commands into a `mirage::Pipeline`) and `.start_many(others)` (multiplex several commands onto one `mirage` hypervisor loop). Embedder stdio mirroring `Mirage`: `.stdin/.stdout/.stderr(Stdio)`, `.quiet()`, `.stdin_fd/.stdout_fd/.stderr_fd(fd)` — applied in `build_mirage()` (defaults: `Inherit` stdin, `Piped` stdout/stderr). Identity/UTS and env knobs mirror `Mirage` too: `.uid(u32)`/`.gid(u32)`, `.hostname(OsString)`/`.domainname(OsString)` (with `_ref` conveniences), and `.clear_env(bool)` (Alpine rootfs builders default to `true`), emitted as `--uid`/`--gid`/`--hostname`/`--domainname`/`--clear-env` by `build_args()` and applied in both `build_mirage()` and the inline library path. |
| `Execution` | `command.rs` | Execution backend: `Binary` (spawn `mirage` CLI) or `Library` (call `Mirage::run` in-process). Selected via `Gauntlet::via_library()` / `via_binary()`. |
| `CaptureSession` | `command.rs` | Internally manages stdout/stderr/log setup, background forwarding, timeout-based process termination, and capture completion. |
| `Report` | `output.rs` | Post-execution: exit code, `Capture`, `Invocation`, merged mounts. |
| `Capture` | `output.rs` | Groups `OutputInspector` for stdout, stderr, log. |
| `Scout` | `scout.rs` | Embedded binary manager. Lazy-extracts scout to temp file. |
| `Alpine` / `AlpineTar` | `alpine.rs` | Alpine minirootfs manager. Fetches pinned `3.25.1` tarballs on demand with SHA-256 verification (via `ensure_alpine_tar` / `scripts/fetch-alpine.sh`); tarballs are gitignored. |
| `Mount` | `mount.rs` | Mount spec: bind, overlay, or identity. |
| `TestError` | `error.rs` | Custom error wrapping `anyhow::Error` that intercepts early exits (via `?`) and marks the context as failed for preservation. |
| `Result` | `error.rs` | Standard result type alias `Result<T, TestError>` used as the return type in test methods. |

## Builder Pattern

```rust
// Immutable builder — methods take &self, return new Gauntlet
let gauntlet = Gauntlet::host_bind(&env)
    .with_overlay_mount("/work", host_lower, host_upper, host_workdir)
    .with_workdir("/work");

// Runner owns Arc<GauntletTemp> keeping temp dirs alive
let runner = gauntlet.runner();

// Command cloned from runner state
runner.sh("echo hello")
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
    gauntlet.runner().sh("cmd").ok();
}
```

Generates **9 variants** (host): `host_passthru`, `host_bind`, `host_overlay` × `binary`/`lib` backends, plus `alpine_bind_lib` (Alpine minirootfs bind, library backend) and the two seccomp-off `host_overlay_bpf_off` (binary) / `host_overlay_bpf_off_lib` (library) cases. On-device (`remote_exec = "adb"`): 7 alpine-only cases (bind/overlay × bpf on/off binary + `alpine_bind_lib`, `alpine_overlay_lib`, `alpine_overlay_bpf_off_lib`). `alpine_test` (3, incl. the seccomp-off `alpine_overlay_bpf_off` variant) is used by `e2e_real_world.rs`.

**`gauntlet_test` is the single default matrix** — the mount/VFS suites and the process-API suite (`crates/mirage/tests/e2e_process.rs`) both ride it. The process-API tests skip the binary-backend cases (`if !gauntlet.is_library() { return Ok(()); }` — see `Gauntlet::is_library()`): the embedder API (`Command::start()` — live `mirage::Child` — and `Command::output()`) only exists in-process; the binary backend keeps full coverage through the report-terminator suites.

The library backend runs `Mirage::run` **in-process** in the test thread — possible because the Phase 3 `posix_spawn` + `.init_array` trampoline eliminated `fork()`, so embedding from a multithreaded process is safe (no `std::env` locks to trip). stdio is wired by passing raw pipe write FDs via the `stdin_fd`/`stdout_fd`/`stderr_fd` builder methods, which `posix_spawn_file_actions` redirect in the child only.

## IntoArgs

`Command` and `Runner::scout()` accept `impl IntoArgs`:
- `["arg1", "arg2"]` — array, one arg per element
- `"arg1 arg2".args()` — explicit whitespace split (sealed `ArgsExt`)
- `vec!["a", "b"]` — dynamic args
- `NoArgs` — explicit zero-args marker

No implicit string-to-args conversion.

## Commands

```bash
# Gauntlet is a workspace member — built automatically
cargo test --workspace --test e2e_gauntlet

# Single test
cargo test test_cow_workflow -- --nocapture
```
