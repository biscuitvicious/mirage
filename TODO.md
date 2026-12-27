# Mirage TODO

## Plan Document Status

| File | Topic | Status | Notes |
|------|-------|--------|-------|
| `done/GAUNTLET_REDESIGN.md` | Gauntlet type-state + Command refactor | **Complete** | Migrated to `done/`. Final design uses `Arc<GauntletTemp>` instead of type-state. |
| `done/E2E_ANDROID.md` | Remote ADB E2E Testing Plan | **Complete** | Migrated to `done/`. All 4 phases implemented. |
| `done/THREADING_TODO.md` | Pthread tracing (CLONE event semantics, etc.) | **Complete** | Migrated to `done/`. All P0/P1/P2 items implemented: tgid tracking, `Arc<RefCell<ProcessEnvironment>>`, readdir session keying by tgid, bump-offset scratch allocator, exit_group interception, PTRACE_EVENT_EXEC cleanup, signal audit. |
| `done/VFS_OPTIMIZATIONS_TODO.md` | VFS perf phase 1 (ancestor cache, etc.) | **Complete** | Migrated to `done/`. All 3 optimizations done. |
| `SECCOMP_MIGRATION.md` | Seccomp-BPF filter integration | **Mostly Complete** | Phases 1-4a done. **Phase 4b (Android Validation) is OPEN.** PTRACE_CONT exit skip is deferred. |
| `done/VFS_SIDE_EFFECT_FREE.md` | Decouple path discovery from filesystem mutation | **Complete** | All 5 steps done. 1200+ gauntlet tests green. |
| `done/VFS_DIET_PLAN.md` | Break `vfs/mod.rs` into submodules | **Complete** | All 5 steps done. `mod.rs` is now ~150 lines. |
| `done/COLOCATE_SYSCALL_HANDLERS.md` | Break handlers out of `thread.rs` into `handle/` | **Complete** | All 18 steps implemented. `handle/` module tree exists with all planned submodules. Dispatcher uses explicit `match` instead of speculative `try_*` chain. |
| `GUEST_MOUNT_VIRTUALIZATION.md` | Dynamic runtime mount operations | **Open** | Allows guest to use `mount` and `umount2` to reconfigure the VFS stack at runtime. |
| `done/VFS_OVERLAY_REDESIGN.md` | VFS MountStack and reverse-lookup redesign | **Complete** | Migrated to `done/`. MountStack (`push_last`/`remove_last` + ancestor set) shipped in `vfs/mount.rs`. |
| `VFS_OPTIMIZATIONS_TODO_2.md` | VFS perf phase 2 | **Mostly Complete** | Optimizations 5-10 done. **Optimization 4 (Gauntlet cwd) is OPEN.** |
| `SYSCALL_KNOWLEDGE_REFACTOR.md` | TracedSyscall refactor | **Deferred / Superseded** | Auto-resolve DSL refactor addressed most goals. Enum-based dispatch remains a future idea. |
| `done/IDENTITY_VIRTUALIZATION.md` | Virtual UID/GID simulation (fakeroot) | **Complete** | Migrated to `done/`. Enables root/identity faking via `--uid`/`--gid`. |
| `PID_VIRTUALIZATION.md` | Coherent PID/signal namespace isolation | **Deferred** | Implementation of `--init`/`--rootfs` and PID virtualization deferred indefinitely to prioritize VFS redesign and validation. |
| `OUTSTANDING_VIRTUALIZATION.md` | Remaining syscall virtualization gaps | **Open** | See Syscall Coverage Gaps below. |
| `SYSCALL_COVERAGE.md` | Syscall coverage inventory | **Open** | Reference document; see gaps below. |
| `done/KERNEL_FIDELITY.md` | Kernel fidelity & coverage audit remediation (Steps 1–23) | **Complete** | Migrated to `done/`. All 23 steps (17 Actions, 6 Experiments) landed across identity/UTS, stat/readdir, AF_UNIX/EFAULT, threading/signals, path/FD/openat2, synthetic FDs, overlay whiteouts/rename/CoW/cache, scratch growth, bootstrap/execve, seccomp/xattrat/unshare/caps/rlimits/virtual chown, and per-hypervisor SIGCHLD wakeup pool. |
| `done/TOKIO_MULTITHREADED_HYPERVISOR.md` | Tokio multi-threaded hypervisor (Phases M1–M5) | **Complete** | Migrated to `done/`. All phases landed: `Shared<T>` → `Arc<Mutex>`, per-guest VFS, reactor wiring, `spawn_async`, scaling validation. |
| `done/PROCESS_API_AND_IPC.md` | Library process API & IPC (Phases 5–14) | **Complete** | Migrated to `done/`. Phases 5–12 and 14 landed; Phase 13 (`fork_guest`) closed as won't-do (analysis retained in the document). |
| `done/PHASE2_ACTION_PLAN.md` | Mount argument parser (`-m`/`--mount`) | **Complete** | Migrated to `done/`. Unified `FromStr`/`Display` mount syntax replaced `-b` and `MountSpec::parse()`; all callers migrated. |
| `done/HOSTNAME_VIRTUALIZATION.md` | `--hostname`/`--domainname` + `sethostname`/`setdomainname` | **Complete** | Migrated to `done/`. `IdentityConfig`/`ProcessEnvironment` carry `OsString` UTS names; `uname` rewrites `nodename` (always) and `domainname` (when set); `sethostname`/`setdomainname` virtualized with kernel-shaped `EPERM`/`EINVAL`/`EFAULT`; `$HOSTNAME` seeded from the virtual name. `/proc/sys/kernel/hostname` remains the tracked follow-up. |
| `done/LIBRARY_INTEGRATION_TESTING.md` | Library-integration testing (librunner) | **Superseded** | Migrated to `done/`. The librunner mechanism was deleted when the `posix_spawn` migration enabled direct in-process embedding (`Execution::Library`). Retained as historical record. |

---

## Codebase TODOs / FIXMEs

### Core Tracer

- [x] `src/app.rs:76` — Migrate `env_vars: Vec<String>` to `Vec<OsString>` all the way down: `Args.env_vars`, `Bootstrap::new`, `build_execv_arguments`, `ProcessEnvironment`, and all handler sites. Environment variable names/values are raw byte sequences on Linux and should not assume UTF-8.
- [x] `src/app.rs:99` — Migrate `cmd_and_args: Vec<String>` to `Vec<OsString>` all the way down: `Args.cmd_and_args`, `Bootstrap::new`, `build_execv_arguments`, and the `CString` conversion chain. Program names and arguments are raw byte sequences on Linux and should not assume UTF-8.
- [x] `src/tracer/bootstrap.rs` — Extract `Bootstrap::new`'s 11 parameters into a `BootstrapOptions` struct. `app.rs` constructs it from `Args` and moves it in. Eliminates the clone from `split_first` via `Vec::drain`.

- [x] `src/tracer/vfs/resolve.rs:128` — **Outdated TODO**: "Refactor `resolve` to be side-effect free. Currently, it performs CoW and resurrection". The VFS side-effect-free refactor is complete per `plan/VFS_SIDE_EFFECT_FREE.md`. This comment should be removed or updated.
- [x] **Virtualized `/proc/sys/kernel/hostname`**: Implemented in `plan/done/KERNEL_FIDELITY.md` Step 1 via `Shared<UtsState>` and temporary backing files for `/proc/sys/kernel/{hostname,domainname}` (reads reflect virtual UTS state; non-root writes return `EACCES`; virtual-root writes flush eagerly on `uname`/`open`/`close`/exit and share updates across `fork()`).
- [ ] **Mount Virtualization**: Implement safe guest-initiated `mount` and `umount2` virtualization. Currently suppressed with `EPERM`.
- [ ] **Mount Target Validation**: Enforce that the target path's parent directory (and the target itself) must exist in the VFS view prior to mounting, both for CLI-configured mounts (panic at startup) and dynamic guest `mount` syscalls (return `ENOENT`).
- [ ] **ResolutionResult `host_path` Typing**: Refactor `ResolutionResult.host_path` from `PathBuf` (which uses `PathBuf::new()` / empty string as a sentinel for purely virtual / non-existent host paths) to `Option<PathBuf>` (or a `HostBacking` enum). Eliminates in-band sentinel checks like `!= Path::new("")` and `!as_os_str().is_empty()` in favor of type-safe `Option` pattern matching.
- [ ] **Upper-to-Lower Layer Recycling & Marker Preservation**: Support taking a host directory that was previously used as an upper layer (containing whiteouts `.wh.<name>`, opaque markers `.wh..wh..opq`, and copy-up files) and "remounting" it as a lower read-only layer with a new "clean" upper layer above it. Add unit and integration tests verifying that all whiteout and opaque markers from the recycled layer are respected when serving reads and directory listings, and that copy-ups propagate correctly from both lower layers into the new upper layer.
- [ ] **Persistent Mount Ownership Metadata**: Persist virtual ownership data (and related virtual metadata such as `uid`/`gid` and `S_ISUID`/`S_ISGID` mode bits set via `chown`/`chmod`) of mounts between invocations (persistent mount state), building on the in-memory virtual metadata table in `plan/done/KERNEL_FIDELITY.md` Step 21.
- [x] **UTF-8 String Filename Flaw**: Refactor the execution engine and VFS to handle paths, arguments, and environment variables as raw byte sequences (`[u8]` / `OsString` / `PathBuf`) instead of UTF-8 `String`s. Linux allows arbitrary non-UTF-8 bytes in pathnames and arguments, so using `String` is technically a major correctness flaw that could lead to failures when executing binaries or scripts with invalid UTF-8 paths.
- [ ] **Default `keep_env` to on**: flip the default so the guest inherits the host environment — `BootstrapOptions.keep_env` defaults to `true`, and the CLI's `--keep-env` becomes the default behavior. Add the opposite flag (`--clean-env`) to opt out and start with a clean environment (only a default `PATH`). Update unit/e2e tests that assume a clean env, and see the note in `plan/PID_VIRTUALIZATION.md` — container/jail invocation (`--rootfs`/`--init`) must do the **opposite** (clean env) since a container must not inherit the host's environment.

### Gauntlet Harness

- [x] `test-harness/gauntlet/src/lib.rs:159-160` — ~~FIXME: relativize `tmp_dir.path()` for cleaner diagnostic output. Relative paths in mirage mount specs don't currently work.~~ **Resolved** — converted to a descriptive NOTE.
- [ ] `test-harness/gauntlet/TODO.md` — Panic context reporting for `Err` returns. When a test returns `Err(...)?`, the temp dir is cleaned up without printing the last stored `Report`. Need a wrapper macro or a "report consumed" flag.

### E2E Tests (`tests/e2e_gauntlet.rs`)

- [x] ~~Line 592 — FIXME: "O_RDWR = 2" — figure out meaning and possibly correct test conditions.~~ **Resolved** — clarified that `66 = O_RDWR (2) | O_CREAT (64)`.
- [x] ~~Line 862 — FIXME: Make this test actually validate something.~~ **Resolved** — added assertion verifying the directory was removed from the inner mount's upper layer.
- [x] ~~Lines 1847-1851 — FIXME: Cross-layer linking test is not actually cross-layer.~~ **Resolved** — test renamed to `test_symlink_overlay_to_lower` and FIXMEs removed; the test correctly verifies a symlink created in upper pointing to a lower-layer file.
- [x] ~~Lines 1886-1888 — FIXME: Unclear what this test is meant to verify.~~ **Resolved** — renamed to `test_shell_basic_execution` and clarified its purpose (basic shell execution + file I/O, not env propagation from harness).
- [x] ~~Lines 1947-1949 — FIXME: Actually test for exactly the output we expect.~~ **Resolved** — removed FIXME; the broad error-text check is intentional because host OS/shell wording varies.
- [x] ~~Lines 1968-1972 — FIXME: Rewrite test to correctly verify "logical empty" behavior.~~ **Resolved** — rewritten to pre-seed the lower layer with the directory + file, so `rm` creates a whiteout and `rmdir` exercises true logical-empty semantics.
- [x] ~~Line 2018 — FIXME: Add more verifications for actual exact state expected.~~ **Resolved** — added lower-layer setup and assertion verifying the directory no longer exists in the guest view.
- [x] ~~Line 2961 — TODO: "getpid should NOT trigger any ptrace stop (currently buggy)".~~ **Resolved** — verified behavior is correct (no seccomp event for getpid with filter active). Removed outdated TODO and tightened doc comment.
- [x] ~~Line 3030 — TODO: "Once the BPF filter correctly suppresses ptrace stops for ALLOW'd syscalls".~~ **Resolved** — BPF filter already works correctly; removed outdated TODO.

---

## Syscall Coverage Gaps

### Identity (High Priority — Phase 1 Done)

| Syscall | Status | Notes |
|---------|--------|-------|
| `getuid` / `geteuid` / `getgid` / `getegid` | **Done** | Configurable via `--uid`/`--gid`. Defaults to host UID/GID (transparent). |
| `getresuid` / `getresgid` | **Done** | Return virtualized IDs (ruid, euid, suid). Suppressed at entry stop, writes directly to tracee memory. |
| `getgroups` / `setgroups` | **Done** | Return / update virtualized groups list. Mutable via setgroups, stored on ProcessEnvironment. |
| `setuid` / `setgid` | **Mocked** | SECCOMP_RET_ERRNO(0). Will be made mutable in Phase 2. |
| `uname` | **Done** | `nodename` → "localhost" already implemented. |

### Process / PID Namespace (High Priority — DEFERRED)

| Syscall | Status | Notes |
|---------|--------|-------|
| `getpid` | **DEFERRED** | Unchanged on host. PID virtualization deferred. |
| `getppid` / `gettid` | **DEFERRED** | PID virtualization deferred. |
| `wait4` / `waitid` | **DEFERRED** | PID virtualization deferred. |

### Signals (High Priority — DEFERRED)

| Syscall | Status | Notes |
|---------|--------|-------|
| `kill` | **DEFERRED** | Signal virtualization deferred. |
| `tkill` / `tgkill` | **DEFERRED** | Signal virtualization deferred. |

### VFS / Filesystem (Medium Priority — Partially Started)

| Syscall | Status | Notes |
|---------|--------|-------|
| `futimens` | **Done** | Intercepted via `utimensat` with NULL path. Performs `ProcessEnvironment.fd_paths` lookup, RO mount check, and synthetic FD check (`EBUSY`). |
| `mount` / `umount2` | **Done** | Suppressed with `EPERM` via hypervisor handler. |
| `sync` / `fsync` / `fdatasync` / `syncfs` | **Not in BPF filter** | Currently pass through. Could be tracked in `ProgramStats` but not strictly required. |
| `fchmodat2` | **Done** | Included in seccomp filter and auto-resolve mapping. |
| `getdents` (legacy) | **Not in BPF filter** | Only `getdents64` is intercepted. Legacy 32-bit `getdents` is ignored. |

### Resources (Completed)

| Syscall | Status | Notes |
|---------|--------|-------|
| `getrlimit` | **Implemented** | Returns virtual limits from `ProcessEnvironment`. |
| `prlimit64` | **Implemented** | Handles both read and write modes for virtual limits. |
| `setrlimit` | **Implemented** | Updates virtual limits in `ProcessEnvironment`. |

### Memory (Low Priority — Not Started)

| Syscall | Status | Notes |
|---------|--------|-------|
| `mmap` / `mprotect` / `munmap` / `brk` | **Not in BPF filter** | Currently pass through. `mmap` with `MAP_FIXED` could collide with `TracerScratchArea`. Low priority unless observed bugs. |

### Network (Low Priority — Not Started)

| Syscall | Status | Notes |
|---------|--------|-------|
| `socket` / `bind` / `connect` / `listen` / `accept` | **`socket`/`connect` in x86_64 BPF filter as "debug", no handlers** | These cause unnecessary ptrace stops with no handler. Either remove from filter or implement basic isolation (e.g., `EAFNOSUPPORT` for non-local AFs). |
| `ioctl` | **In x86_64 BPF filter as "debug", no handler** | Same as above — wasted overhead. |

---

## Completed Features

- **Deep virtual existence** — mount ancestors appear as real directories for stat/readdir/access/chdir
- **Signal propagation** — SIGINT/SIGTSTP/SIGCONT/SIGSTOP with proper SEIZE-mode group-stop handling (PTRACE_LISTEN)
- **process_vm_readv/writev fallback** — automatic PTRACE_PEEKDATA/POKEDATA fallback on EPERM for Android hardened allocators
- **Cross-layer symlink virtualization** — symlink targets in lower layers resolved through VFS mount stack (absolute and relative)
- **Gauntlet redesign** — type-state → `Arc` pattern, `Command`, `Report`, `IntoArgs`, `Scout`
- **Threading support** — CLONE flag detection, shared `ProcessEnvironment`, readdir tgid keying, scratch bump allocator, exit_group, exec cleanup
- **VFS diet + side-effect-free resolution** — modularization and CoW planning/execution split
- **Seccomp-BPF migration** — PTRACE_SEIZE, BPF filter, lazy GETREGS
- **Raw byte sequence paths** — execution engine and VFS use raw byte slices/paths instead of UTF-8 Strings
