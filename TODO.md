# Mirage TODO

## Plan Document Status

| File | Topic | Status | Notes |
|------|-------|--------|-------|
| `done/GAUNTLET_REDESIGN.md` | Gauntlet type-state + Command refactor | **Complete** | Migrated to `done/`. Final design uses `Arc<GauntletTemp>` instead of type-state. |
| `done/THREADING_TODO.md` | Pthread tracing (CLONE event semantics, etc.) | **Complete** | Migrated to `done/`. All P0/P1/P2 items implemented: tgid tracking, `Arc<RefCell<ProcessEnvironment>>`, readdir session keying by tgid, bump-offset scratch allocator, exit_group interception, PTRACE_EVENT_EXEC cleanup, signal audit. |
| `done/VFS_OPTIMIZATIONS_TODO.md` | VFS perf phase 1 (ancestor cache, etc.) | **Complete** | Migrated to `done/`. All 3 optimizations done. |
| `SECCOMP_MIGRATION.md` | Seccomp-BPF filter integration | **Mostly Complete** | Phases 1-4a done. **Phase 4b (Android Validation) is OPEN.** PTRACE_CONT exit skip is deferred. |
| `VFS_SIDE_EFFECT_FREE.md` | Decouple path discovery from filesystem mutation | **Complete** | All 5 steps done. 1200+ gauntlet tests green. |
| `VFS_DIET_PLAN.md` | Break `vfs/mod.rs` into submodules | **Complete** | All 5 steps done. `mod.rs` is now ~150 lines. |
| `COLOCATE_SYSCALL_HANDLERS.md` | Break handlers out of `thread.rs` into `handle/` | **Complete** | All 18 steps implemented. `handle/` module tree exists with all planned submodules. Dispatcher uses explicit `match` instead of speculative `try_*` chain. |
| `VFS_OPTIMIZATIONS_TODO_2.md` | VFS perf phase 2 | **Mostly Complete** | Optimizations 5-10 done. **Optimization 4 (Gauntlet cwd) is OPEN.** |
| `SYSCALL_KNOWLEDGE_REFACTOR.md` | TracedSyscall refactor | **Deferred / Superseded** | Auto-resolve DSL refactor addressed most goals. Enum-based dispatch remains a future idea. |
| `OUTSTANDING_VIRTUALIZATION.md` | Remaining syscall virtualization gaps | **Open** | See Syscall Coverage Gaps below. |
| `SYSCALL_COVERAGE.md` | Syscall coverage inventory | **Open** | Reference document; see gaps below. |

---

## Codebase TODOs / FIXMEs

### Core Tracer

- [ ] `src/tracer/vfs/resolve.rs:128` — **Outdated TODO**: "Refactor `resolve` to be side-effect free. Currently, it performs CoW and resurrection". The VFS side-effect-free refactor is complete per `plan/VFS_SIDE_EFFECT_FREE.md`. This comment should be removed or updated.
- [ ] **Mount Virtualization**: Implement safe guest-initiated `mount` and `umount2` virtualization. Currently suppressed with `EPERM`. See `plans/GUEST_MOUNT_VIRTUALIZATION.md` for the analysis and proposed implementation strategy.
- [ ] **UTF-8 String Filename Flaw**: Refactor the execution engine and VFS to handle paths, arguments, and environment variables as raw byte sequences (`[u8]` / `OsString` / `PathBuf`) instead of UTF-8 `String`s. Linux allows arbitrary non-UTF-8 bytes in pathnames and arguments, so using `String` is technically a major correctness flaw that could lead to failures when executing binaries or scripts with invalid UTF-8 paths.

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
| `getresuid` / `getresgid` | **Not in BPF filter, no handler** | Return virtualized IDs (ruid, euid, suid). Needs scratch memory write. |
| `getgroups` / `setgroups` | **Not in BPF filter, no handler** | Return configured groups list. Mutable via setgroups. |
| `setuid` / `setgid` | **Mocked** | SECCOMP_RET_ERRNO(0). Will be made mutable in Phase 2. |
| `uname` | **Done** | `nodename` → "localhost" already implemented. |

### Process / PID Namespace (High Priority — Not Started)

| Syscall | Status | Notes |
|---------|--------|-------|
| `getpid` | **Not in BPF filter, no handler** | In seccomp mode it already passes through without stop. In non-seccomp mode it triggers a `PtraceSyscall` stop but is skipped by the handler. Should return virtual PID. |
| `getppid` / `gettid` | **Not in BPF filter, no handler** | Need `PidMap` in Hypervisor for bi-directional HostPID ↔ GuestPID mapping. |
| `wait4` / `waitid` | **Not in BPF filter, no handler** | Container-aware reaping. Entry: translate GuestPID → HostPID. Exit: translate HostPID → GuestPID. |

### Signals (High Priority — Not Started)

| Syscall | Status | Notes |
|---------|--------|-------|
| `kill` | **Not in BPF filter, no handler** | Exists in registry (x86_64 nr 62). Validate target against `PidMap`; return `ESRCH` for host PIDs. Rewrite GuestPID → HostPID for valid targets. |
| `tkill` / `tgkill` | **Not in BPF filter, no handler** | Similar to `kill` but thread-directed. |

### VFS / Filesystem (Medium Priority — Partially Started)

| Syscall | Status | Notes |
|---------|--------|-------|
| `futimens` | **Not in BPF filter, no handler** | `utimensat` is done. `futimens` is the fd-based variant. Needs `ProcessEnvironment.fd_paths` lookup + RO mount check + synthetic FD check (`EBUSY`/`EINVAL`). Note: `Sysnr::futimens` does not exist in the current registry; may need to use `futimesat` or add it. |
| `mount` / `umount2` | **Not in BPF filter, no handler** | Should be suppressed with `EPERM`. Mirage manages its own mount stack. |
| `sync` / `fsync` / `fdatasync` / `syncfs` | **Not in BPF filter** | Currently pass through. Could be tracked in `ProgramStats` but not strictly required. |
| `fchmodat2` | **Not in BPF filter, no auto-resolve rule** | Newer syscall (x86_64 nr 452). Exists in registry. Needs to be added to seccomp filter and auto_resolve mapping. |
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

## Recommended Plan of Attack

### Wave 1: Cleanup & Quick Wins

1. **~~Update `TODO.md` and prune outdated comments~~** — **Done**. Test-suite FIXMEs/TODOs cleared. Remaining: stale TODO in `src/tracer/vfs/resolve.rs`.
2. **Remove debug-only syscalls from BPF filter or add handlers** — `socket`, `connect`, and `ioctl` on x86_64 cause ptrace stops but do nothing. Removing them reduces overhead. Alternatively, implement a minimal `EPERM`/`EAFNOSUPPORT` guard.
3. **Add `fchmodat2` to the filter + auto-resolve** — It's a real syscall that programs use. Missing it means it bypasses virtualization.

### Wave 2: Identity Virtualization (High Impact, Low Complexity)

4. **~~Phase 1: Static identity (getuid/geteuid/getgid/getegid)~~** — **Done**. Configurable via `--uid`/`--gid`. Transparent default (host UID/GID). E2e tests pass.
5. **Phase 2: Extended identity (getresuid/getresgid/getgroups/setgroups)** — Add scratch-memory write handlers for multi-value identity syscalls. Implement mutable identity via setgroups/setfsuid/setfsgid.
6. **Phase 3: PID namespace (getpid/getppid/gettid)** — Introduce `PidMap` in Hypervisor. Assign guest PIDs at bootstrap/fork/clone.
7. **Phase 4: Signal & wait translation (kill/wait4)** — Bidirectional PID translation for correctness.

### Wave 3: Signal & Resource Guards

6. **Signal isolation** — Add `kill`, `tkill`, `tgkill` to the filter. Validate target PID against the Hypervisor's thread list. Return `ESRCH` for host PIDs; rewrite GuestPID → HostPID for in-jail targets.
7. **~~Resource limit mocking~~** — **Done**. `getrlimit`, `prlimit64`, and `setrlimit` are virtualized. E2E tests pass.

### Wave 4: VFS Hardening

8. **`futimens` / `mount` / `umount2`** — Add `mount`/`umount2` suppression (`EPERM`). Implement `futimens` using the existing fd-based infrastructure (check `synthetic_fds`, RO mounts).
9. **`wait4` / `waitid`** — Full PID namespace. Requires bi-directional `PidMap` and is the most complex of the high-priority items. Defer until after identity and signals are solid.

### Wave 5: Deferred / Low Priority

10. **Memory collision guard** — Only if we observe `mmap` colliding with the scratch area.
11. **Network namespace isolation** — Only if there's a concrete use case.
12. **Optimization 4 (Gauntlet cwd)** — Add cwd to Gauntlet and pass it to mirage via `--workdir`.
13. **Phase 4b (Android Validation)** — Build for `aarch64-linux-android` and test on Termux.

---

## Completed (from original TODO.md)

- **Deep virtual existence** — mount ancestors appear as real directories for stat/readdir/access/chdir
- **Signal propagation** — SIGINT/SIGTSTP/SIGCONT/SIGSTOP with proper SEIZE-mode group-stop handling (PTRACE_LISTEN)
- **process_vm_readv/writev fallback** — automatic PTRACE_PEEKDATA/POKEDATA fallback on EPERM for Android hardened allocators
- **Cross-layer symlink virtualization** — symlink targets in lower layers resolved through VFS mount stack (absolute and relative)
- **Gauntlet redesign** — type-state → `Arc` pattern, `Command`, `Report`, `IntoArgs`, `Scout`
- **Threading support** — CLONE flag detection, shared `ProcessEnvironment`, readdir tgid keying, scratch bump allocator, exit_group, exec cleanup
- **VFS diet + side-effect-free resolution** — modularization and CoW planning/execution split
- **Seccomp-BPF migration** — PTRACE_SEIZE, BPF filter, lazy GETREGS

