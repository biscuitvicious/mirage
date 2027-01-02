# Mirage

A rootless filesystem virtualization tool that lets you present custom mount stacks, overlay directories, and copy-on-write layers to unprivileged programs using only `ptrace` + seccomp-bpf. Designed for systems where you cannot create real mounts — most notably Android (Termux) and other restricted environments.

Mirage ships as both a CLI binary and an embeddable Rust library.

> **What Mirage is:** A filesystem virtualization tool that intercepts and rewrites filesystem syscalls to present a custom view of the filesystem to a tracee process.
>
> **What Mirage is not:** A security sandbox or jail. It does not isolate network access, PIDs, signals, or user identities. If you need a real sandbox, use a proper container runtime with namespaces and cgroups.

## Table of Contents

- [Quick Start](#quick-start)
- [Library Usage](#library-usage)
- [System Requirements](#system-requirements)
- [How It Works](#how-it-works)
  - [The Big Picture](#the-big-picture)
  - [Bootstrap](#bootstrap)
  - [Syscall Interception](#syscall-interception)
  - [VFS Overlay](#vfs-overlay)
- [Architecture](#architecture)
- [Usage](#usage)
  - [Mount Syntax](#mount-syntax)
  - [Examples](#examples)
- [Building](#building)
  - [Host (Linux x86_64)](#host-linux-x86_64)
  - [Android](#android)
  - [Cross-Compilation](#cross-compilation)
- [Testing](#testing)
- [Development](#development)
  - [Project Structure](#project-structure)
  - [Key Concepts](#key-concepts)
  - [Adding a Syscall Handler](#adding-a-syscall-handler)
- [License](#license)

## Quick Start

```bash
# Run a shell inside an Alpine rootfs (wires /proc, /sys:ro, /sys/fs/cgroup, /dev, ephemeral /tmp, clean env, --init PID 1, and --root uid/gid 0; pass --no-init / --no-root to opt out)
mirage --rootfs ./alpine -- /bin/ash

# Boot a Linux rootfs as PID 1 into an interactive login console (ephemeral :scratch upper layer; works with Alpine, Ubuntu, Fedora, Arch, Void)
mirage --rootfs ./alpine:lo,:scratch --boot

# Mount a host directory read-only into the guest
mirage -m ./data:/data:ro -- ls /data

# Overlay mount: lower (RO) + upper (RW) with copy-on-write
mirage -m /work:/lower:lo,/upper:up -- /bin/ash
```

## Library Usage

The crate root exposes the embeddable process and hypervisor API (`Mirage`, `Bootstrap`, `BootstrapOptions`, `Mount`, `VFS`, `Child`, `Stdio`, `Output`, `OutputStreams`, `LineStreams`, `LineReader`, `LineEvent`, `Pipeline`, `PipelineChild`):

- `Mirage::run(cmd, args)` — blocking process runner returning `Result<std::process::ExitStatus>`
- `Mirage::start(cmd, args)` — non-blocking handle returning a live `Child` with piped `stdin`/`stdout`/`stderr`
- `Mirage::output(cmd, args)` / `Child::output()` — capture piped stdout/stderr concurrently with the hypervisor
- `Mirage::pipe(self, right)` / `Pipeline` — compose two guests over a shared kernel pipe
- `Mirage::start_many(pairs)` — multiplex N guests onto a single hypervisor event loop
- `Mirage::run_async` / `Mirage::spawn_async` — Tokio reactor-driven hypervisors via `AsyncFd` wakeup polling
- `register_guest_entrypoint!` — run typed Rust closures *inside* the VFS via the `.init_array` trampoline without `fork()`

See [crates/mirage/examples/run_command.rs](crates/mirage/examples/run_command.rs) and [crates/mirage/examples/guest_closure.rs](crates/mirage/examples/guest_closure.rs) for runnable examples.

## System Requirements

To run Mirage, the host system must meet the following requirements:

### Kernel Requirements
- **Linux Kernel 5.4+**: The full test suite passes on kernel 5.4 (Android 11) through 6.6 (Android 17). The `pidfd_getfd` fast path for safely inspecting shebangs across SELinux boundaries requires **5.6+**; on older kernels Mirage falls back to `readlink(2)` on the magic link, so script execution still works.
- **Ptrace & Seccomp**: The host kernel must have `ptrace` enabled and permitted under the active security policy.

### Platform Requirements
- **Linux**: Any modern distribution running a kernel version of 5.4 or later.
- **Android**: **Android 11 (API level 30) through Android 17 (API level 37)**.
  - The full unit and Gauntlet E2E test suite passes on Android 11 (kernel 5.4) through Android 17 (kernel 6.6).
  - Kernel-gated tests are skipped automatically on older kernels via uname-based detection: `close_range` (Linux 5.9+) and `openat2` (Linux 5.6+).

## How It Works

### The Big Picture

Mirage runs a target program (the "tracee") under `ptrace` control. Every time the tracee makes a filesystem-related syscall (open, read, stat, mkdir, etc.), Mirage intercepts it, rewrites the path arguments from guest paths to host paths, and resumes the syscall against the real host filesystem. The tracee sees the virtual filesystem layout; the host sees normal filesystem operations.

```
Guest view                 Mirage                  Host reality
───────────                ──────                  ────────────
/bin/ash        ──────►   path resolution    ──►   ./alpine/bin/ash
/work/file.txt  ──────►   + CoW copy-up       ──►   ./upper/work/file.txt
/dev/null       ──────►   transparent passthrough  ──►   /dev/null
```

### Bootstrap

Process creation uses `posix_spawn` and an ELF `.init_array` trampoline (`__mirage_trampoline__`) to eliminate `fork()`, making Mirage safe to embed directly inside multithreaded applications:

1. **Parse CLI / Build Options** — Mount specs, env vars, identity config (`BootstrapOptions`)
2. **Build VFS** — Resolve and canonicalize mount points, set up overlay layers
3. **Spawn** — Parent spawns the guest via `posix_spawn` entering `__mirage_trampoline__`
4. **Seize** — Parent attaches with `PTRACE_SEIZE` (options: fork, vfork, clone, exec, exit, seccomp)
5. **Synchronize** — Trampoline signals readiness via sync pipe; parent confirms attachment
6. **Seccomp** — Trampoline installs the BPF filter (when enabled) so only relevant syscalls stop
7. **Execve** — Guest executes the target program (or dispatches a registered in-guest closure)
8. **Handover** — `Bootstrap` completes and `Hypervisor` takes over the event loop

### Syscall Interception

Mirage uses `ptrace` in **SEIZE mode** with `TRACESYSGOOD` and `TRACESECCOMP`. The BPF filter (generated in `crates/mirage/src/tracer/seccomp.rs`) optimizes which syscalls cause stops:

- **Allowed syscalls** pass through with zero overhead
- **Trace syscalls** trigger a seccomp stop; Mirage inspects arguments and handles virtual paths, identity/capabilities, `--init` PID/signal/wait/`cgroup2`/`SCM_CREDENTIALS` virtualization, virtual `CLONE_NEWNS`/`CLONE_NEWUTS` namespaces, and guest `mount(2)`/`umount2(2)` plus the fd-mount API (`fsopen`/`fsconfig`/`fsmount`/`move_mount`/`mount_setattr`)
- **Mode-aware filtering** keeps `--init` PID/signal/mount/cgroup syscalls out of the stop path when not needed in non-`--init` mode

The key insight: **the BPF filter is purely an optimization**. If you remove it (or pass `--no-seccomp`), every syscall triggers a ptrace stop and the handlers process them the same way. Handlers never rely on filtering for correctness.

When a traced syscall fires:

1. Hypervisor's event loop wakes on `waitpid`
2. `dispatch_wait_status` routes to `handle_wait_status`
3. If it's a seccomp/entry stop, the handler resolves paths (guest → host), injects the host path into remote `mmap`-backed scratch memory, and updates the syscall argument registers
4. The tracee resumes with the rewritten syscall
5. On exit stop, the handler may post-process results (e.g., CoW copy-up for write operations)

### VFS Overlay

The Virtual File System (VFS) provides the mount stack and path resolution:

- **Mount stack** — Ordered `MountStack` of `Mount` variants (`Identity`, `Bind`, `Shadow`, `Overlay`, `Empty`, `Absent`, `Scratch`, `Proc`, `Cgroup2`). Later mounts shadow earlier ones.
- **Overlay mode** — Lower (read-only) + upper (read-write). First write to a lower-layer file triggers atomic copy-up to the upper layer (staged in-directory).
- **Whiteout files** — `.wh.<name>` in upper layer marks a file as deleted (visible in union mounts)
- **Opaque directories** — `.wh..wh..opq` in a directory hides all lower-layer entries
- **Path resolution** — Follows symlinks (max 40 hops), normalizes components, resolves against mount stack
- **Readdir sessions** — LRU-cached inode remapping for consistent directory listings across overlay layers

## Architecture

The `crates/mirage/src/app.rs` ↔ `crates/mirage/src/tracer/bootstrap.rs` seam is the embeddability boundary: `app.rs` is the CLI frontend, while everything needed to run a program under VFS from another application is re-exported from `crates/mirage/src/lib.rs`.

```
crates/mirage/
  src/main.rs          Thin binary wrapper
  src/lib.rs           Public library re-exports
  src/app.rs           CLI parsing (clap), identity setup, Bootstrap dispatch
  src/config/          Config, Verbose levels

  src/tracer/
    bootstrap.rs       VFS construction + posix_spawn/seize/execve (BootstrapOptions)
    console.rs         Virtual console PTY bridge (ConsolePty / ConsoleRelay)
    hypervisor.rs      Ptrace event loop (poll + AsyncFd/Tokio reactor support)
    pid_map.rs         --init PID/PGID/SID/cgroup/loginuid namespace tracking
    thread.rs          TracedThread: per-thread state (pid, tracee, env, work)
    process_env.rs     ProcessEnvironment: shared across threads (CWD, FD table, scratch)
    work_state.rs      WorkState: pending syscalls, path rewrites, mmap injections
    memory/            Scratch memory allocation (pack.rs, scratch.rs)
    handle/            Per-syscall handlers (free functions taking &mut TracedThread)
    handle/auto_resolve.rs  Auto-resolve rule table: which args are paths/FDs per syscall
    vfs/               Mount stack (mount.rs), path resolution, CoW overlay, readdir
    seccomp.rs         BPF filter generation
    stats.rs           Timing and syscall statistics

  src/tracee/
    thread.rs          Low-level ptrace: registers, memory, syscall info
    memory/            process_vm_readv/writev, buffer management
    arch/              x86_64 and aarch64 register layouts

  tests/
    e2e.rs             Single integration test root (shared helpers, rstest templates)
    e2e/
      bench.rs         Benchmarks (ignored by default)
      boot.rs          Full-rootfs PID 1 boot tests (Alpine default; Ubuntu/Fedora/Arch/Void ignored)
      bootstrap.rs     Shell/execve/shebang, root-jail, inherited-fd, scratch growth
      console.rs       Virtual console PTY allocation, relay, and /dev/console bridge
      fds_and_ipc.rs   close_range, dup2/dup3, synthetic FDs, AF_UNIX, SCM_RIGHTS
      fs_metadata.rs   stat/statx/statfs, xattr, chmod/chown/utimens/truncate/link/mknod/fallocate
      fs_paths.rs      open/openat2/O_TMPFILE, readdir/lseek/getdents, symlinks, chdir/getcwd
      identity.rs      UID/GID, capabilities/prctl, UTS/hostname, /proc/sys/kernel/*, rlimits
      mount.rs         Dynamic guest mount(2)/umount2(2), fd-mount API, CLONE_NEWNS/CLONE_NEWUTS, and cgroup2 virtualization
      mounts.rs        Identity, bind, file bind, empty/absent/shadow/scratch/proc, rootfs
      overlay.rs       CoW, whiteout, opaque dirs, snapshots, NAME_MAX, rename, :absent layers
      pid_namespace.rs --init PID/signal/wait/PGID/SID/pidfd/SO_PEERCRED/SCM_CREDENTIALS/loginuid
      process.rs       Process API, Stdio, pipelines, start_many, async, closures, EFAULT
      real_world.rs    Real-world Alpine scenario tests
      reboot.rs        reboot(2) interception, clean shutdown, and PID 1 signal immunity
      stress.rs        Deep nesting, batch operations, concurrency stress
      threading.rs     Multi-threaded fork/clone/clone3/execve/signals

crates/linux/          Low-level Linux, ptrace, syscall registry, and signal utilities
crates/util/           Shared formatting, filesystem, and memory utilities
crates/gauntlet/       E2E test harness: immutable builder, Alpine rootfs, Scout
crates/scout/          Binary run inside jail for raw syscall tests
unicat/                Unicode formatting, truncation, rope, and CString FFI utilities (submodule)
```

### Key Types

| Type | File | Role |
|------|------|------|
| `Hypervisor` | `crates/mirage/src/tracer/hypervisor.rs` | Event loop. Owns `HashMap<Pid, TracedThread>`. |
| `TracedThread` | `crates/mirage/src/tracer/thread.rs` | One per thread. Holds `TraceeThread`, `Shared<ProcessEnvironment>`, `Shared<VFS>`, `Shared<ProgramStats>`, `WorkState`. |
| `ProcessEnvironment` | `crates/mirage/src/tracer/process_env.rs` | Per-process shared state: CWD, FD table, scratch memory area. |
| `WorkState` | `crates/mirage/src/tracer/work_state.rs` | Per-thread transient state: tracked rewrites, pending mmap injections, signals. |
| `TraceeThread` | `crates/mirage/src/tracee/thread.rs` | Low-level: pid, register access, memory read/write. |
| `VFS` | `crates/mirage/src/tracer/vfs.rs` | Path resolution, CoW, readdir. Holds `mount_stack: MountStack`. |
| `MountStack` | `crates/mirage/src/tracer/vfs/mount.rs` | Encapsulates `Vec<Mount>` + ancestor `HashSet`. `push_last`, `remove_last`. |
| `Mount` | `crates/mirage/src/tracer/vfs/mount.rs` | Enum carrying `Identity`, `Bind`, `Shadow`, `Overlay`, `Empty`, `Absent`, `Scratch`, `Proc`, or `Cgroup2` mount definitions. |

`Shared<T>` is `Arc<Mutex<T>>` (thread-safe shared interior mutability used across per-guest hypervisors and Tokio reactor integration).

## Usage

```
Usage: mirage [OPTIONS] [-- <CMD_AND_ARGS>...]

Arguments:
  [CMD_AND_ARGS]...  Command and its arguments (optional when `--boot` is set).
                     Use `--` before this to prevent mirage from consuming flags
                     meant for the traced command (e.g. `mirage -m /:/:ro -- mycommand -v`)

Options:
  -m, --mount <MOUNT_SPEC>  Mount specification (see "Mount Syntax" below)
      --rootfs <SPEC>       Root filesystem layout macro: mount SPEC (directory
                            bind or overlay) at `/`, wire `/proc`, `/sys:ro`
                            (if present), `/sys/fs/cgroup`, `/dev`, and
                            ephemeral RW `/tmp`, default `workdir` to `/`, and
                            imply `--clear-env`, `--init` (override with
                            `--no-init`), and `--root` (override with
                            `--no-root`). User `-m` mounts apply after macro
                            mounts so overrides always win
  -p, --mkdir               Create host mount directories if they don't exist
  -i, --clear-env           Start with a clean environment (only default PATH
                            and virtual HOSTNAME)
  -e, --env <KEY[=VALUE]>   Pass through/set specific environment variables
  -q, --quiet               Suppress output (conflicts with `--console`)
      --console             Allocate a virtual console PTY, bind-mount it onto
                            `/dev/console` and `/dev/tty1`, and bridge host
                            stdin/stdout/`SIGWINCH` in raw terminal mode
      --boot                Boot the root filesystem as PID 1: implies
                            `--console`, `--init` (unless `--no-init`), and
                            `--root` (unless `--no-root`), generates a
                            Docker-style `adjective-noun` hostname (unless
                            `--hostname` is given), bind-mounts `/etc/hostname`
                            ephemerally (unless explicitly mounted), seeds
                            `container=mirage` (unless overridden), and launches
                            `/sbin/init` (or systemd fallback) when
                            `<CMD_AND_ARGS>` is omitted
      --no-seccomp          Disable seccomp-bpf syscall filtering (intercept all
                            syscalls via ptrace stops)
      --init                Enable coherent PID namespace virtualization (implied
                            by `--rootfs` unless `--no-init` is passed)
      --no-init             Disable `--init` mode (keep host PIDs) even when
                            `--rootfs` is set
      --root                Simulate virtual root identity (`uid=0, gid=0,
                            groups=[0]`). Implied by `--rootfs` unless
                            `--no-root` is passed
      --no-root             Disable default virtual root identity (keep host
                            UID/GID) even when `--rootfs` is set
  -v, --verbose             Verbose output
  -w, --work-dir <DIR>      Working directory inside the guest
      --uid <UID>           Virtual UID (default: host UID, or 0 under
                            `--root`/`--rootfs`)
      --gid <GID>           Virtual GID (default: host GID, or 0 under
                            `--root`/`--rootfs`)
      --hostname <NAME>     Virtual host name (default: localhost)
      --domainname <NAME>   Virtual NIS domain name (default: the host's)
  -h, --help                Print help
  -V, --version             Print version
```

### Mount Syntax

Each `-m` / `--mount` flag accepts a single mount specification. Three mount types are
available:

**Identity mount** — guest and host paths are the same (passthrough, no mapping):
```
-m /path          identity mount, read-write
-m /path:ro       identity mount, read-only
-m /path:rw       identity mount, read-write (explicit)
```

**Bind mount** — guest path maps to a different host path:
```
-m /guest:/host         bind mount, read-write
-m /guest:/host:ro      bind mount, read-only
-m /guest:/host:rw      bind mount, read-write (explicit)
```

**Overlay mount** — stacks read-only lower layers and a read-write upper layer at a
single guest path:
```
-m /mnt:/lower:lo                          single lower (RO overlay)
-m /mnt:/lower:lo,/upper:up                lower + upper
-m /mnt:/lower:lo,:scratch                 lower + ephemeral scratch upper (deleted on exit)
-m /mnt:/lower_a:lo,/lower_b:lo,/upper:up  multi-layer stacked lowers
```

**Special / virtual mounts:**
```
-m /tmp:scratch         ephemeral RW scratch directory (deleted on exit)
-m /proc:proc           pure virtual read-only /proc filesystem
-m /sys/fs/cgroup:cgroup2  pure virtual cgroup2 filesystem
-m /mnt:empty           pure virtual empty directory
-m /path:absent         hide a path (returns ENOENT)
-m /guest:/host:shadow  disk-backed shadow bind mount
```

Layer tokens:
- `:lo` — Read-only lower layer (one or more, ordered bottom-up)
- `:up` — Read-write upper layer (one or more; each captures the lowers directly beneath it)
- `:scratch` — Ephemeral read-write upper layer (no path; deleted automatically on exit)

Percent-encoding: literal colons in paths must be encoded as `%3A` (and `%` as `%25`).

**Important:** Mounts are ordered. Later mounts shadow earlier ones. Put sub-mounts
*after* the root mount. Use `--` before the command to prevent mirage from consuming
flags meant for the traced program.

### Examples

```bash
# Run a shell with an Alpine rootfs
mirage -m ./alpine:/ -m /proc -m /dev -m /sys -- /bin/ash

# Read-only data mount + working directory
mirage -m ./data:/data:ro -w /data -- ls -la

# Overlay: lower (RO) + upper (RW) with CoW
mirage -m /work:/lower:lo,/upper:up -- /bin/ash

# Start with a clean environment and set a custom variable
mirage -i -e MY_VAR=hello -m ./root:/ -- /bin/ash

# Run with a different virtual identity
mirage --uid 1000 --gid 1000 -m ./root:/ -- id
```

## Building

### Host (Linux x86_64)

```bash
cargo build --release
```

Requirements: `clang`, `mold` (linker), Linux kernel with ptrace and seccomp-bpf support.

### Android

```bash
cargo build --release --target aarch64-linux-android --bin mirage
cargo build --release --target aarch64-linux-android --bin scout
```

Set the linker via environment:
```bash
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=<path-to-android-linker>
```

Deploy to device:
```bash
adb push target/aarch64-linux-android/release/mirage /data/local/tmp/
adb shell chmod 755 /data/local/tmp/mirage
adb shell /data/local/tmp/mirage --help
```

### Cross-Compilation

The workspace supports 5 targets:
- `x86_64-unknown-linux-gnu` (primary dev target)
- `x86_64-unknown-linux-musl`
- `aarch64-unknown-linux-musl` (unit tests run under QEMU)
- `aarch64-linux-android` (compile-only in CI; E2E via ADB)
- `x86_64-linux-android` (compile-only in CI; E2E via ADB)

Linker configuration is in `.cargo/config.toml`.

## Testing

Alpine minirootfs tarballs and optional external distro rootfs images are fetched on demand into the gitignored workspace-root `assets/rootfs/` directory (verified against pinned SHA-256 digests or Incus `SHA256SUMS`). To pre-fetch explicitly:

```bash
./scripts/fetch-alpine.sh x86_64            # or aarch64 | all
./scripts/fetch-rootfs.sh voidlinux x86_64  # ubuntu-noble | fedora-43 | archlinux | voidlinux | all
```

Common test commands:

```bash
# Fast: fmt + clippy (host + aarch64-android/musl) + host unit & integration tests (shares target/debug cache)
./scripts/check.sh

# Thorough: + probed cross-targets + Android e2e (before commit)
./scripts/check.sh --pre-commit

# Android e2e against every connected device, all architectures in parallel
# (skips gracefully when no device/adb is present)
scripts/android-test-all.sh

# Quick unit tests only
cargo test --workspace --lib

# E2E tests (x86_64 only — ptrace fails under QEMU)
cargo test --workspace --target x86_64-unknown-linux-gnu

# Single test with output
cargo test test_cow_workflow -- --nocapture

# Format and clippy checks
cargo fmt --all -- --check
cargo clippy --no-deps --target x86_64-unknown-linux-gnu -- -D warnings
```

**Note:** E2E tests require a real `ptrace` implementation and will fail under QEMU user-mode emulation. Run them on native x86_64 Linux or a physical Android device.

## Development

### Project Structure

| Directory | Purpose |
|-----------|---------|
| `crates/mirage/src/tracer/` | Ptrace event loop, syscall handlers, VFS overlay |
| `crates/mirage/src/tracee/` | Low-level ptrace: registers, memory, architecture abstraction |
| `crates/linux/` | Low-level Linux, ptrace, syscall registry, and signal utilities |
| `crates/util/` | Shared formatting, filesystem, and memory utilities |
| `crates/gauntlet/` | E2E test harness (immutable builder pattern) |
| `crates/scout/` | Binary run inside jail for raw syscall tests |
| `crates/mirage/tests/` | E2E integration tests (CoW, whiteout, threading, stress) |
| `unicat/` | Unicode formatting, truncation, rope, and CString FFI utilities (submodule) |

See subdirectory `AGENTS.md` files for module-specific deep dives.

### Key Concepts

**Ptrace SEIZE Mode:**
- Uses `PTRACE_SEIZE` (not `TRACEME`). Options: `EXITKILL`, `TRACESYSGOOD`, `TRACEEXEC`, `TRACEFORK`, `TRACEVFORK`, `TRACECLONE`, `TRACEEXIT`, `TRACESECCOMP`.
- Group-stops (SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU) arrive as `PTRACE_EVENT_STOP` → resume with `PTRACE_LISTEN`.
- SIGCONT arrives as `PTRACE_EVENT_STOP` → clear group-stop flag, resume with `Cont`.
- `PTRACE_LISTEN` must never be called with tracked signals (guarded in `resume()`).

**Path Isolation:**
- The guest sees `/` as the virtual root. All paths are resolved against the mount stack.
- `/dev`, `/proc`, `/sys` are not automatically remapped. Mount them explicitly (`-m /proc -m /dev -m /sys`) when needed.
- Never operate on paths blindly — always resolve via VFS.

**Copy-on-Write (CoW):**
- First write to a read-only lower-layer file triggers atomic copy-up: copy to staging file in upper layer → rename to final name.
- Unlink checks all lower layers before deciding whether to create a whiteout.
- `EXDEV` is enforced for cross-virtual-mount renames.

### Adding a Syscall Handler

1. **Rule** — Add `AutoResolvePath` or `AutoResolveFd` entry in `src/tracer/handle/auto_resolve.rs` if the syscall takes path/FD arguments.
2. **Handler** — Add free function in `src/tracer/handle/` (takes `&mut TracedThread`).
3. **Dispatch** — Add arm in `src/tracer/handle.rs` match expression.
4. **Tests** — Add E2E test in `crates/mirage/tests/e2e/<category>.rs` using the Gauntlet harness.

### Code Style

- **Imports:** `std` → external → workspace crates (`util::`) → same crate (`crate::`) → parent (`super::`).
- **Errors:** `anyhow::Result` + `.with_context()` in tracer; `io::Result` in VFS; `nix::Result` in tracee.
- **Logging:** `tracing::{debug, info, warn, error}`. Use `#[instrument(...)]` on key methods.
- **Concurrency:** Shared hypervisor state uses `Shared<T>` (`Arc<Mutex<T>>`). The event loop supports both synchronous `poll(2)` multiplexing and Tokio reactor-driven async execution (`AsyncFd` wakeup polling).
- **Tests:** Inline `#[cfg(test)] mod tests` for unit tests; E2E in `tests/e2e_*.rs`.

See [DEV_GUIDELINES.md](DEV_GUIDELINES.md) for code conventions and [DEV_WORKFLOW.md](DEV_WORKFLOW.md) for common development workflows and testing guides.

## License

Licensed under the [MIT License](LICENSE).

Note: `linux/registry/sys.txt` retains its upstream Apache-2.0 header from syzkaller.
