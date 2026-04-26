# Mirage Development Guidelines

## General

#### Import ordering
  1. `std`
  2. dependencies
  3. different workspace crates (e.g. `util::`)
  4. same crate (`crate::`)
  5. parent module (`super::`).

#### Method ordering
From most public at the top to most private at the bottom.

#### Error Handling
Use `Result`s and `?`-shortcuts whenever possible, avoiding `panic`s. `Result` type relevant to current context, but generally prefer `anyhow::Result` over `Box<dyn Error>` or manual `Result` types where context is needed. **Examples:**
  - Tracer: `anyhow::Result` + `.with_context()`.
  - VFS: `io::Result`.
  - Handlers + Tracee: `nix::Result`.
  - Utils/Libraries: `thiserror`.
    
#### Logging
`tracing`, configured in `src/logging.rs`. Use `#[instrument(...)]` on key methods. Use spans for key workflows. Use `debug` for debugging messages, `info` level for key state tracking, `warn` for recoverable errors, `error` for invalid state or critical errors.

#### Comments
Code should be self-documenting. No code comments unless explicitly asked. Use idiomatic doc-comments for APIs / libraries / public methods.

#### Emojis
May be used internally in comments / debug / tests. No emojis in user-facing/production messages.

#### Tests
  - `#[cfg(test)] mod tests` inline for unit tests.
  - E2E in `tests/e2e_*.rs` using rstest + gauntlet harness.

## Handler Architecture (handle/ module)

#### One module per syscall domain
Group tightly related syscalls (e.g., dup/dup2/dup3/fcntl dup).

#### Handlers are free functions
Taking `&mut TracedThread` as first arg.

#### Dispatcher in `handle/mod.rs`
Uses `match syscall.no { ... }` with explicit arms for handler delegation. Generally syscall nr should not need to be checked in handlers.

#### Syscall Suppression/Mocking
`Syscall::suppress()`: Generic entry-time suppression (load regs + suppress).

#### Pre-resolve vs Post-resolve
Handlers that suppress before path resolution go in the match arm before path/fd resolution; handlers that need resolved paths run after.

#### Helper Methods
(`resolve_guest_path`, `allocate_scratch_memory`, `auto_resolve_path_arg`, etc.) stay on `TracedThread` for now. Handlers call them via `thread.method()`.

## Ptrace Model

#### No async tracing
Single-threaded ptrace event loop, threads/async must not be used for ptrace handling. Background tasks or support libraries may use threading/async if it does not conflict with ptrace processing.

## VFS

#### Overlay stack
lower (RO) → upper (RW) → workdir. CoW on first write.

#### Atomic copy-up
Via staging file + rename. Opaque dirs via `.wh..wh..opq`.

#### Whiteout files
`.wh.<name>` in upper layer. Unlink checks ALL lower layers before creating whiteout.

#### `EXDEV`
Enforced for cross-virtual-mount renames.

## Seccomp

#### `SECCOMP_TRACE_SYSCALLS`
Single source of truth for which syscalls the BPF filter intercepts.

#### `is_seccomp_traced_syscall()`
Provides runtime shortcut fuse — skips handling for untraced syscalls.

#### Shortcut Fuse
Runs after mmap injection but before handler dispatch.

## Testing

#### Full CI "check everything" Script
`./check_all_the_things.sh`: fmt + clippy + check + build + test + e2e x all targets.

#### Unit Tests
`cargo test --workspace --lib`: Quick unit-only loop.

#### End-to-End Tests (e.g. Integration Tests)
  - `cargo test --tests --target x86_64-unknown-linux-gnu` (ptrace doesn't work under QEMU).
  - Run a single e2e test file: `cargo test --test e2e_gauntlet --target x86_64-unknown-linux-gnu`.
  - Run a single test by name (all variants): `cargo test --test e2e_gauntlet test_cow_workflow --target x86_64-unknown-linux-gnu`.
  - Run a single specific variant: `cargo test --test e2e_gauntlet "test_cow_workflow::host_overlay" --target x86_64-unknown-linux-gnu`.

#### Benchmark Tests
Benchmark tests live in `tests/e2e_bench.rs` and are tagged `#[ignore = "benchmark"]` so they are skipped during normal test runs. Run them explicitly:
  - All benchmarks: `cargo test --test e2e_bench --target x86_64-unknown-linux-gnu -- --ignored`.
  - Single benchmark: `cargo test --test e2e_bench test_tar_stress --target x86_64-unknown-linux-gnu -- --ignored`.
  - Timings are printed via `.print_timings()` on the result inspector and appear in the test output.

#### Gauntlet E2E Harness

Immutable builder pattern: `Gauntlet` (configuration) → `.runner()` → `Runner` (execution). Builder methods take `&self` and return a new `Gauntlet`, keeping the original alive and preserving the temp dir via `Arc<GauntletTemp>`.

- **Configuration**: `with_basic_tmp_overlay_mount`, `with_bind_mount`, `with_tmp_identity_mount`, `with_workdir`, `bpf_off`, `with_env` (all take `&self`, return new `Gauntlet`)
- **Execution**: `runner.sh("script")`, `runner.cmd("/bin/ls")`, `runner.scout(args)`
- **Inspection**: `overlay()`, `lower()`, `upper()`, `bind()`, `root()` (available on both `Gauntlet` and `Runner`)

Generates 10 variants per test (host_passthru, host_bind, host_overlay, alpine_bind, alpine_overlay × seccomp and no-seccomp variants). Setup via macros:

```rust
define_gauntlet_env!();
define_gauntlet_test_template!();
```

`Command` is `#[must_use]` — execution and validation happen in a single `.ok()` / `.err()` / `.exit(n)` call. No `.run()` escape hatch. All validation methods use `#[track_caller]` so panics point to the test line, not harness internals.

#### IntoArgs + ArgsExt

`Command` and `Runner::scout()` accept `impl IntoArgs`:

- `["arg1", "arg2"]` — array, each element is one arg
- `"arg1 arg2".args()` — explicit whitespace split (via sealed `ArgsExt` trait on `&str`/`String`)
- `vec!["a", "b"]` — for dynamically built args
- `NoArgs` — explicit zero-args marker

No implicit string-to-args conversion — splitting must be explicitly opted into via `.args()`.

#### Report + Capture

`Report` is returned by `.ok()` / `.err()` / `.exit(n)` and provides chainable inspection:

- `report.stdout(|o| o.contains("expected"))` — closure-based output validation
- `report.stderr(|e| ...)` / `report.log(|l| ...)` — same for stderr and log
- `report.contains("text")` — checks both stdout and stderr
- `report.overlay("/work", |o| { ... })` — inspect overlay filesystem
- `report.capture.stdout.line()` — direct field access for ad-hoc inspection
- `report.capture.stdout.single_match_single_capture(r"FD: (\d+)")` — regex capture

#### Gauntlet Tmp Dirs
Each test run creates a timestamped temp directory under `CARGO_TARGET_TMPDIR` (typically `target/tmp/` for the test target), e.g.:

```
target/tmp/gauntlet-241130-153042-123/
  mounts/
    root-lower/       ← lower layer for overlay root
    root-upper/       ← upper layer (CoW writes land here)
    root-workdir/     ← overlay workdir
    work-rw/          ← any extra tmp bind mounts
  run-001/
    mirage.log        ← mirage daemon log for this invocation
    stdout.txt        ← captured stdout of the guest command
    stderr.txt        ← captured stderr of the guest command
  run-002/            ← next invocation within the same test
    ...
```

Tmp dirs are deleted on test exit unless you call `gauntlet.with_keep_tmp_dir()` (or set `keep = true` on `GauntletTemp`). To keep them for inspection, either add that call in the test or just kill the test process mid-run.

#### Logs and Debug Output
  - Log level defaults to `info` inside the gauntlet harness. To raise it: `RUST_LOG=debug cargo test --test e2e_gauntlet`.
  - `RUST_LOG=trace` gives full syscall-level tracing — very verbose.
  - Each Gauntlet runner() invocation writes its log to `run-NNN.log` inside the gauntlet tmp dir. The path is printed in test failure output.
  - `run-NNN.stdout` and `run-NNN.stderr` (also in the Gauntlet tmp dir) capture the guest process output for every invocation.
  - The full mirage command line (binary + all `-b` mount args) is included in failure output via `Report`.
  - `RUST_BACKTRACE=1` is always set by the harness; set `RUST_BACKTRACE=full` in your shell for full backtraces.
  - To write logs to a custom file instead: `MIRAGE_LOG_FILE=/tmp/mirage.log cargo test ...`.
  - To disable seccomp for an entire test run: `MIRAGE_SECCOMP=0 cargo test ...`.

#### Test Scout
Binary is force-optimized (`opt-level = 2`) — spawned as subprocess.

## Build

#### Linkers
X86_64 uses `clang` + `mold`. Aarch64-musl uses `aarch64-linux-gnu-gcc`. Android linker via env var.

#### mimalloc
Global allocator on x86_64 only (not Android/musl). Configured in `main.rs`.

#### `CARGO_WORKSPACE_DIR`
Set by `.cargo/config.toml`. E2E tests use `env!("CARGO_WORKSPACE_DIR")` and `env!("CARGO_BIN_EXE_mirage")`.

#### Registry Generator
When modifying syscall definitions in `registry/` or changing the generator in `util/registry-gen/`, regenerate the syscall registry:
```bash
cargo regen
```
This runs the `mirage-registry-gen` binary and outputs to `src/registry/generated.rs`. Must be run from workspace root.

## Naming Conventions

#### Handler files
Named after syscall domain (`chdir.rs`, `dup.rs`, `rename.rs`).

#### Handler functions
`entry_stop` / `exit_stop` or descriptive (`track_entry`, `virtual_ancestor_entry`).

#### `CurrentSyscall`
The syscall context passed between entry and exit handlers.
