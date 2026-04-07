# LLM Context: Mirage

Modular Rust userspace container runtime for Android (Termux). Uses `ptrace` (SEIZE mode) + seccomp-bpf to virtualize the filesystem and intercept syscalls — no root required.

## Architecture

```
src/main.rs → src/app.rs (CLI via clap)
             src/tracer/bootstrap.rs (fork, seize, execve)
             src/tracer/hypervisor.rs (ptrace event loop)
             src/tracer/process.rs (SupervisedProcess, per-thread state)
             src/tracer/vfs/ (path resolution, CoW overlay)
             src/tracer/syscalls.rs (auto-resolve rule table per Sysno)
             src/tracer/seccomp.rs (BPF filter generation)
             src/tracee/process.rs (low-level ptrace: regs, memory)
             src/tracee/memory/ (process_vm_readv/writev, buffer mgmt)
             src/tracee/arch/ (x86_64, aarch64 register layouts)
             src/config/ (Config, Verbose)
```

### Key Types

| Type | File | Role |
|------|------|------|
| `Hypervisor` | `tracer/hypervisor.rs` | Event loop. `HashMap<Pid, SupervisedProcess>`. |
| `SupervisedProcess` | `tracer/process.rs` | One per thread. Holds `TraceeProcess`, `Arc<RefCell<ProcessEnvironment>>`, `WorkState`. |
| `ProcessEnvironment` | `tracer/process.rs` | Per-process (shared across threads): cwd, fd table, scratch area, `in_group_stop`. |
| `WorkState` | `tracer/process.rs` | Per-thread transient state: pending rewrites, mmap injections, signals, `ResumeMode`. |
| `ResumeMode` | `tracer/process.rs` | `Cont` / `Syscall` / `Listen` (PTRACE_LISTEN for group-stop). |
| `ProcessRetention` | `tracer/process.rs` | `Resume(mode, signal)` or `Exited`. |
| `SyscallStopKind` | `tracer/process.rs` | `Seccomp` / `Entry` / `Exit`. |
| `TraceeProcess` | `tracee/process.rs` | Low-level: pid, registers, memory, syscall info. |
| `VFS` | `tracer/vfs/mod.rs` | Mount stack (`Vec<MountEntry>`), path resolution, CoW. |
| `MountEntry` | `tracer/vfs/mod.rs` | `host_path`, `guest_path`, `MountMode` (ReadOnly/ReadWrite/WorkDir), `anchor`. |
| `FsOp` | `tracer/vfs/mod.rs` | Read/Write/Delete/Mkdir/CopyUp/CheckWrite. |
| `AutoResolveRule` | `tracer/syscalls.rs` | Per-sysno path resolution config (arg idx, dirfd, access, symlink strategy). |

### Ptrace Model

- **SEIZE mode** (not TRACEME). Options: `EXITKILL`, `TRACESYSGOOD`, `TRACEEXEC`, `TRACEFORK`, `TRACEVFORK`, `TRACECLONE`, `TRACEEXIT`, `TRACESECCOMP`.
- Seccomp mode is default; legacy mode available via `MIRAGE_SECCOMP=0`.
- Group-stops (SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU) arrive as `PTRACE_EVENT_STOP` in SEIZE mode → resume with `PTRACE_LISTEN`.
- SIGCONT arrives as `PTRACE_EVENT_STOP` → clears `in_group_stop`, resumes with `Cont`.
- `PTRACE_LISTEN` must never be called with pending signals (guard in `resume()`).

### VFS

- Overlay stack: lower (RO) → upper (RW) → workdir. CoW on first write.
- Atomic copy-up via staging file + rename. Opaque dirs via `.wh..wh..opq`.
- Resolution limits: 40 symlinks, 255 path components.
- Readdir sessions keyed by `(tgid, fd)` with LRU inode remapping.

### Bootstrap

- Fork → child blocks on sync pipe → parent seizes with all options → interrupt → release → execve stop → populate FDs from procfs.

### Syscall Interception

- `syscalls.rs` defines `AutoResolveRule` per syscall (architecture-conditional x86_64 vs aarch64).
- Path syscalls resolved at entry, rewritten in scratch memory, host path injected.
- `setuid`/`setgid` mocked to `getpid` to bypass Android seccomp filters.

## Critical Invariants

1. Path isolation: guest sees `/`, physically at jail root.
2. `/dev`, `/proc`, `/sys` pass through to host untouched.
3. SIGSTOP on fork/clone suppressed (shell must not see child suspended).
4. `ESRCH` from ptrace resume silently ignored (process already exited — race condition).
5. Never operate on paths blindly — always resolve via VFS mount stack.

## Build & Test

```bash
cargo build                        # host (x86_64)
cargo build --release              # release
cargo build --target aarch64-linux-android  # Android (NDK in PATH)

cargo test                        # all tests
cargo test --test e2e_gauntlet     # E2E only
cargo test --lib                  # unit tests only
RUST_LOG=debug cargo test -- --nocapture

cargo fmt                         # format
cargo clippy -- -D warnings       # lint
```

E2E tests use workspace crate `test-harness/gauntlet/` with `rstest` templates (`#[apply(gauntlet_test)]`) running against multiple mount configs. Native C `test-helper` binary for direct syscall tests.

## Code Style

- **Imports**: std → external → local (crate::).
- **Errors**: `anyhow::Result` + `.with_context()`. No `thiserror` (dep exists but unused).
- **Logging**: `tracing::{debug, info, warn, error}`.
- **Sync**: No async. Single-threaded event loop. `RefCell` over `Mutex`.
- **Naming**: snake_case vars/fns, PascalCase types, SCREAMING_SNAKE consts, `is_`/`has_`/`can_` bools.
- **Tests**: `#[cfg(test)] mod tests` inline. E2E in `tests/e2e_*.rs`.

## Common Tasks

**Add syscall handler**: Rule in `syscalls.rs` → handler in `hypervisor.rs` → VFS resolve if path-based → tests.

**Add VFS op**: Variant in `FsOp` → implement in relevant handler → consider CoW semantics.

**Android deploy**: `cargo build --target aarch64-linux-android` → `adb push` → run in Termux.
