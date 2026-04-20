# Mirage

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
- **test-helper**: Force-optimized (`opt-level = 2`) in dev and test profiles — it's spawned as a subprocess.
- **`CARGO_WORKSPACE_DIR`**: Set to project root by `.cargo/config.toml`. E2e tests use `env!("CARGO_WORKSPACE_DIR")` and `env!("CARGO_BIN_EXE_mirage")`.
- **Logging**: Default level OFF. Use `RUST_LOG=debug` or `LOG_FILE=<path>` env var.

## Workspace

```
mirage/              # main crate (binary)
util/                # shared utilities (fmt, fs, mem)
test-harness/
  gauntlet/          # test harness: Gauntlet, GauntletEnv, mount builders
  test-helper/       # binary run inside the jail for raw syscall tests
tests/
  e2e_gauntlet.rs    # CoW, whiteout, rename, mount semantics
  e2e_stress.rs      # deep nesting, batch ops, stress tests
  e2e_threading.rs   # multi-threaded fork/clone scenarios
```

All crates use edition 2024, Rust 1.94.1 (pinned in `rust-toolchain.toml`).

## E2e Test Harness (Gauntlet)

Tests use `rstest` + `rstest_reuse` with `#[apply(gauntlet_test)]` template generating 5 variants (host_passthru, host_bind, host_overlay, alpine_bind, alpine_overlay).

- `gauntlet.sh("cmd")` — run shell command inside mirage; `.ok()`, `.exit(n)`, `.stdout(|o| ...)`, `.stderr(|e| ...)`
- `gauntlet.helper_sh("syscall_name args")` — raw syscall via test-helper binary
- `gauntlet.upper("/mount", "file")` / `.lower(...)` — access overlay layer paths
- `gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| ...)` — set up temp overlay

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

**Android deploy**: `cargo build --target aarch64-linux-android` → `adb push` → run in Termux.
