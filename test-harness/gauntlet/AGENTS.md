# Gauntlet Test Harness

> Immutable builder-pattern test harness for Mirage e2e tests. Provides mount builders, command execution, and post-run validation.

## Key Types

| Type | File | Role |
|------|------|------|
| `Gauntlet` | `lib.rs` | Test config: mounts, env vars, workdir. Immutable builder (`&self` methods). |
| `Runner` | `lib.rs` | Execution phase: creates `Command`s. Holds cloned `Arc<GauntletTemp>`. |
| `GauntletEnv` | `lib.rs` | Shared environment: base dir, tmp dir, mirage binary path, librunner binary path, Scout, Alpine rootfs. `LazyLock` static. |
| `GauntletTemp` | `lib.rs` | Temp directory management. Thread-safe via `AtomicBool`/`Mutex`. |
| `Command` | `command.rs` | Command builder. `#[must_use]` terminators: `.ok()` / `.err()` / `.exit(n)`. |
| `Execution` | `command.rs` | Execution backend: `Binary` (spawn `mirage` CLI) or `Library` (spawn the single-threaded `librunner` embedder helper). Selected via `Gauntlet::via_library()` / `via_binary()`. |
| `CaptureSession` | `command.rs` | Internally manages stdout/stderr/log setup, background forwarding, timeout-based process termination, and capture completion. |
| `Report` | `output.rs` | Post-execution: exit code, `Capture`, `Invocation`, merged mounts. |
| `Capture` | `output.rs` | Groups `OutputInspector` for stdout, stderr, log. |
| `Scout` | `scout.rs` | Embedded binary manager. Lazy-extracts scout to temp file. |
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

Generates 6 variants: `host_passthru`, `host_bind`, `host_overlay` × `binary`, `lib` backends. `gauntlet_bin_test` (3, binary only), `gauntlet_lib_test` (3, library only), and `alpine_test` (3, incl. the single seccomp-off `alpine_overlay_bpf_off` variant) are also available.

The library backend spawns the mirage package's `librunner` `[[bin]]` (`src/bin/librunner.rs`) via duct with the same args/env as the CLI, then reads the guest's raw wait status from the `$MIRAGE_STATUS_OUT` file for true code-vs-signal fidelity. librunner is resolved from `CARGO_BIN_EXE_librunner` (overridable via `MIRAGE_LIBRUNNER_PATH`). It must not `fork` from the test process — `std::env` locks are not fork-reset, which deadlocked the earlier wrapper-child design under parallel rstest.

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
