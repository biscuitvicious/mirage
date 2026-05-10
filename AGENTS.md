# Mirage

> **What Mirage is:** A filesystem virtualization tool that lets you present custom mount stacks, overlay directories, and copy-on-write layers to unprivileged programs using only `ptrace` + seccomp-bpf. It is designed to give programs the filesystem layout they expect (e.g. rooted trees, layered package installs) on systems where you cannot create real mounts — most notably Android (Termux) and other restricted environments.
>
> **What Mirage is not:** A security sandbox or jail. It does not isolate network access, PIDs, signals, or user identities for the sake of hardening. While it intercepts some syscalls for correctness (e.g. preventing a tracee from calling `mount` and breaking the host mount namespace), the goal is *virtualization convenience*, not *security isolation*. If you need a real sandbox, use a proper container runtime with namespaces and cgroups.

Modular Rust userspace container runtime for Android (Termux). Uses `ptrace` (SEIZE mode) + seccomp-bpf to virtualize the filesystem and intercept syscalls — no root required.

See [DEV_GUIDELINES.md](DEV_GUIDELINES.md) for code conventions and development patterns.

## Architecture

```
src/main.rs → src/app.rs (CLI via clap)
             src/tracer/bootstrap.rs (fork, seize, execve)
             src/tracer/hypervisor.rs (ptrace event loop)
             src/tracer/thread.rs (TracedThread, per-thread state)
             src/tracer/work_state.rs (WorkState, PathRewrite, PendingMmapInjection)
             src/tracer/process_env.rs (ProcessEnvironment, shared across threads)
             src/tracer/vfs/ (path resolution, CoW overlay)
             src/tracer/syscalls.rs (auto-resolve rule table per Sysno)
             src/tracer/seccomp.rs (BPF filter generation)
             src/tracee/thread.rs (low-level ptrace: regs, memory)
             src/tracee/memory/ (process_vm_readv/writev, buffer mgmt)
             src/tracee/arch/ (x86_64, aarch64 register layouts)
             src/config/ (Config, Verbose)
```

### Key Types

| Type | File | Role |
|------|------|------|
| `Hypervisor` | `tracer/hypervisor.rs` | Event loop. `HashMap<Pid, TracedThread>`. |
| `TracedThread` | `tracer/thread.rs` | One per thread. Holds `TraceeThread`, `Arc<RefCell<ProcessEnvironment>>`, `WorkState`. |
| `ProcessEnvironment` | `tracer/process_env.rs` | Per-process (shared across threads): cwd, fd table, scratch area. |
| `WorkState` | `tracer/work_state.rs` | Per-thread transient state: tracked rewrites, mmap injections, signals, group-stop/tracing flags. |
| `TraceeThread` | `tracee/thread.rs` | Low-level: pid, registers, memory, syscall info. |
| `VFS` | `tracer/vfs/mod.rs` | Mount stack (`Vec<MountEntry>`), path resolution, CoW. |
| `MountEntry` | `tracer/vfs/mod.rs` | `host_path`, `guest_path`, `MountMode` (ReadOnly/ReadWrite/WorkDir), `anchor`. |
| `FsOp` | `tracer/vfs/mod.rs` | Read/Write/Delete/Mkdir/CopyUp/CheckWrite. |
| `AutoResolvePath` | `tracer/auto_resolve.rs` | Per-sysno automatic path resolution config (path arg idx, dirfd arg idx, fs intent, symlink strategy). |
| `AutoResolveFd` | `tracer/auto_resolve.rs` | Per-sysno automatic fd resolution config (fd arg idx, fs intent). |

### Key Types (Gauntlet Test Harness)

| Type | File | Role |
|------|------|------|
| `Gauntlet` | `gauntlet/src/lib.rs` | Test configuration: mounts, env vars, workdir. Immutable builder pattern (methods take `&self`). |
| `Runner` | `gauntlet/src/lib.rs` | Execution phase: creates `Command`s. Holds cloned `Arc<GauntletTemp>` for temp dir lifetime. |
| `GauntletEnv` | `gauntlet/src/lib.rs` | Shared environment: base dir, tmp dir, mirage binary path, Scout, Alpine rootfs. Lives in a `LazyLock` static. |
| `GauntletTemp` | `gauntlet/src/lib.rs` | Temp directory management: `Arc<GauntletTempInner>` with `TempDir`, run file naming, mount point dir creation. Thread-safe via `AtomicBool`/`Mutex`. |
| `Command` | `gauntlet/src/command.rs` | Command builder. Clones state from `Runner`. `#[must_use]` terminators: `.ok()`/`.err()`/`.exit(n)`. |
| `Report` | `gauntlet/src/output.rs` | Post-execution inspection: exit code, `Capture` (stdout/stderr/log), `Invocation`, merged mounts. Chainable validation. |
| `Capture` | `gauntlet/src/output.rs` | Groups `OutputInspector` for stdout, stderr, and log streams. |
| `Invocation` | `gauntlet/src/output.rs` | Groups mirage binary path + full arg list for `Display` formatting. |
| `IntoArgs` / `ArgsExt` | `gauntlet/src/args.rs` | Trait for command arg conversion. `ArgsExt` sealed on `&str`/`String` for explicit `.args()` splitting. |
| `Scout` | `gauntlet/src/scout.rs` | Embedded binary manager. Lazy-extracts scout binary to temp file. `.scout()` / `.mount()` convenience methods. |
| `Mount` | `gauntlet/src/mount.rs` | Mount specification: bind, overlay, or identity. |

### Ptrace Model

- **SEIZE mode** (not TRACEME). Options: `EXITKILL`, `TRACESYSGOOD`, `TRACEEXEC`, `TRACEFORK`, `TRACEVFORK`, `TRACECLONE`, `TRACEEXIT`, `TRACESECCOMP`.
- Seccomp mode is default; legacy mode available via `MIRAGE_SECCOMP=0`.
- Group-stops (SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU) arrive as `PTRACE_EVENT_STOP` in SEIZE mode → resume with `PTRACE_LISTEN`.
- SIGCONT arrives as `PTRACE_EVENT_STOP` → clears `in_group_stop`, resumes with `Cont`.
- `PTRACE_LISTEN` must never be called with tracked signals (guard in `resume()`).

### VFS

- Overlay stack: lower (RO) → upper (RW) → workdir. CoW on first write.
- Atomic copy-up via staging file + rename. Opaque dirs via `.wh..wh..opq`.
- Resolution limits: 40 symlinks, 255 path components.
- Readdir sessions keyed by `(tgid, fd)` with LRU inode remapping.
- Whiteout files: `.wh.<name>` in upper layer. Unlink must check ALL lower layers before deciding whether to create a whiteout.
- `EXDEV` enforced for cross-virtual-mount renames.

### Bootstrap

- Fork → child blocks on sync pipe → parent seizes with all options → interrupt → release → execve stop → populate FDs from procfs.

### Syscall Interception

- `auto_resolve.rs` defines `AutoResolvePath`/`AutoResolveFd` per syscall (architecture-conditional x86_64 vs aarch64).
- Path syscalls resolved at entry, rewritten in scratch memory, host path injected.
- `setuid`/`setgid` mocked to `getpid` to bypass Android seccomp filters.
- Ghost stack injection: strings injected at `sp - 1024` to avoid Android's hardened allocator.

## Critical Invariants

1. Path isolation: guest sees `/`, physically at jail root.
2. `/dev`, `/proc`, `/sys` pass through to host untouched.
3. SIGSTOP on fork/clone suppressed (shell must not see child suspended).
4. `ESRCH` from ptrace resume silently ignored (process already exited — race condition).
5. Never operate on paths blindly — always resolve via VFS mount stack.
6. Mount ordering matters: args processed sequentially. `-b /path:/` shadows everything before it. Always put `-s` and sub-mounts *after* the root mount.

## Build & Test

```bash
./check_all_the_things.sh                           # full CI: fmt + clippy + test all targets

cargo test --workspace --lib                         # quick unit-only loop
cargo test --workspace --target x86_64-unknown-linux-gnu  # e2e (x86_64 only — ptrace fails under QEMU)
cargo test test_cow_workflow -- --nocapture          # single test

cargo fmt --all -- --check
cargo clippy --no-deps --target x86_64-unknown-linux-gnu -- -D warnings
```

CI runs clippy/fmt across all 4 targets. Unit tests on x86_64-gnu, x86_64-musl, aarch64-musl (QEMU). Android compiles only.

### Build quirks

- **Linkers**: x86_64 uses `clang` + `mold` (`.cargo/config.toml`). aarch64-musl uses `aarch64-linux-gnu-gcc`. Android linker via `CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER` env var.
- **mimalloc**: Global allocator on x86_64 only (not Android/musl). Configured in `main.rs`.
- **scout**: Force-optimized (`opt-level = 2`) in dev and test profiles — it's spawned as a subprocess.
- **`CARGO_WORKSPACE_DIR`**: Set to project root by `.cargo/config.toml`. E2e tests use `env!("CARGO_WORKSPACE_DIR")` and `env!("CARGO_BIN_EXE_mirage")`.
- **Logging**: Default level OFF. Use `RUST_LOG=debug` or `MIRAGE_LOG_FILE=<path>` env var.

## Workspace

```
mirage/              # main crate (binary)
util/                # shared utilities (fmt, fs, mem)
test-harness/
  gauntlet/          # test harness: Gauntlet, GauntletEnv, mount builders
  scout/             # binary run inside the jail for raw syscall tests
tests/
  e2e_gauntlet.rs    # CoW, whiteout, rename, mount semantics
  e2e_stress.rs      # deep nesting, batch ops, stress tests
  e2e_threading.rs   # multi-threaded fork/clone scenarios
  e2e_real_world.rs  # real-world scenario tests
  e2e_bench.rs       # benchmark tests (ignored by default)
```

All crates use edition 2024, Rust 1.94.1 (pinned in `rust-toolchain.toml`).

## E2e Test Harness (Gauntlet)

### Immutable Builder Pattern

`Gauntlet` uses an immutable builder pattern where configuration methods take `&self` and return a new `Gauntlet`:

- **`Gauntlet`** — holds mounts, env vars, workdir, and shared `Arc<GauntletTemp>` for temp dir lifetime
- **Builder methods** (`with_bind_mount`, `with_overlay_mount`, etc.) — take `&self`, return new `Gauntlet` with modifications
- **`.runner()`** — returns `Runner` which owns a cloned `Arc<GauntletTemp>`, keeping temp dirs alive
- **`Runner`** — execution phase: creates `Command`s via `.sh()`, `.cmd()`, `.scout()`

The original `gauntlet` parameter (from test function) stays alive for the entire test, keeping its `Arc<GauntletTemp>` reference and preventing temp dir cleanup until the test returns.

### Command Lifecycle

```
Gauntlet::host_bind(&env)       // constructor → Gauntlet
  .with_overlay_mount(...)      // builder → new Gauntlet (&self, original unchanged)
  .runner()                     // → Runner (owns Arc<GauntletTemp>)
  .sh("script")                 // → Command (cloned state)
  .ok()                         // execute + validate exit 0 → Report
  .stdout(|o| o.contains("x"))  // inspect output → Self
```

For simple tests, chain everything from the `gauntlet` parameter:
```rust
gauntlet
    .with_basic_tmp_overlay_mount("/work", |o| { ... })
    .runner()
    .sh("script")
    .ok()
    .stdout(|o| o.contains("expected"));
```

For tests needing post-execution inspection (e.g., overlay paths), bind the runner:
```rust
let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |o| { ... });
let runner = gauntlet.runner();
let work = runner.overlay("/work");
runner.sh("echo x > /work/file").ok();
assert!(work.upper("file").exists());
```

`Command` is `#[must_use]` — execution and validation happen in a single `.ok()` / `.err()` / `.exit(n)` call. There is no `.run()` escape hatch. All validation methods use `#[track_caller]` so panics point to the test line, not harness internals.

### IntoArgs + ArgsExt

`Command` and `Runner::scout()` accept `impl IntoArgs`:

- `["arg1", "arg2"]` — array, each element is one arg
- `"arg1 arg2".args()` — explicit whitespace split (via sealed `ArgsExt` trait)
- `vec!["a", "b"]` — for dynamically built args
- `NoArgs` — explicit zero-args marker

There is no implicit string-to-args conversion — splitting must be explicitly opted into via `.args()`.

### API Reference

```rust
// Configuration (all methods take &self, return new Gauntlet)
gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| { ... });
gauntlet.with_bind_mount("/guest", host_path, MountMode::ReadOnly);
gauntlet.with_tmp_identity_mount(MountMode::ReadWrite);  // → (Gauntlet, PathBuf)
gauntlet.with_workdir("/work");
gauntlet.bpf_off();

// Execution (via Runner)
let runner = gauntlet.runner();
runner.sh("script body");                      // shell command
runner.cmd("/bin/ls");                         // binary, chain .args()
runner.scout(["fstat", "/work/file"]);         // scout binary directly
runner.scout("fstat /work/file".args());       // same, with split
runner.scout(vec![...]);                       // dynamic args

// Or chained directly:
gauntlet.runner().sh("script").ok();

// Command builder chain (from Runner)
runner.sh("script")
    .env("KEY", "val")
    .bpf_off()
    .workdir("/tmp")
    .mount(some_mount)
    .ok();                                     // execute + assert exit 0

// Or fully chained from gauntlet:
gauntlet.runner()
    .sh("script")
    .env("KEY", "val")
    .ok();

// Inspection
report.stdout(|o| o.contains("expected"));
report.stderr(|e| e.contains("error"));
report.contains("text in either stream");
report.overlay("/work", |o| { ... });
report.capture.stdout.line();
report.capture.stdout.single_match_single_capture(r"FD: (\d+)");
```

### Test Setup

Tests use `rstest` + `rstest_reuse` with `#[apply(gauntlet_test)]` template generating 5 variants (host_passthru, host_bind, host_overlay, alpine_bind, alpine_overlay). Setup is via macros:

```rust
define_gauntlet_env!();
define_gauntlet_test_template!();
```

Alpine tests need a rootfs at the path in `Alpine::new()` (defaults to `/dev/shm`). Missing rootfs = those cases are skipped.

## Code Style

- **Imports**: std → external → local (crate::).
- **Errors**: `anyhow::Result` + `.with_context()`. `thiserror` exists as dep but prefer anyhow.
- **Logging**: `tracing::{debug, info, warn, error}`.
- **Sync**: No async. Single-threaded event loop. `RefCell` over `Mutex`.
- **Tests**: `#[cfg(test)] mod tests` inline. E2E in `tests/e2e_*.rs`.

## Common Tasks

**Add syscall handler**: Rule in `syscalls.rs` → handler in `hypervisor.rs` → VFS resolve if path-based → tests.

**Add VFS op**: Variant in `FsOp` → implement in relevant handler → consider CoW semantics.

## Android Testing

### Build
```bash
cargo build --release --target aarch64-linux-android --bin mirage
cargo build --release --target aarch64-linux-android --bin scout
```

### Deploy to Physical Device
Use the deployment script:
```bash
./scripts/android-test-helper.sh [DEVICE_SERIAL]
```

Or manually:
```bash
adb push target/aarch64-linux-android/release/mirage /data/local/tmp/
adb shell chmod 755 /data/local/tmp/mirage
adb shell /data/local/tmp/mirage --help
```

### Emulator Requirements
The Android Emulator **requires hardware virtualization** (KVM on Linux, HVF on macOS). Running without acceleration produces:

```
x86_64 emulation currently requires hardware acceleration!
CPU acceleration status: KVM requires a CPU that supports vmx or svm
```

**Options:**
1. **Physical device** — Any Android phone with USB debugging enabled
2. **KVM-enabled host** — Bare metal or VM with nested virtualization
3. **ARM64 host** — Apple Silicon Macs run ARM64 emulators natively
4. **Cloud CI** — Use a runner with KVM (`.metal` instances, GCP nested virt)

The CI workflow uses `tonistiigi/binfmt:qemu-v9.2.0` for aarch64-musl cross-compilation tests, but this is for **Linux user-mode emulation** (running individual binaries), not full Android system emulation.

### Termux
Mirage is designed for Termux on Android. The Termux environment provides:
- A Linux-compatible shell
- Access to `/data/data/com.termux/files/home`
- Proot for limited chroot capabilities

For Termux-specific builds, you may need to adjust the linker path in `.cargo/config.toml`.
