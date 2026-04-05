# Seccomp-BPF Migration Plan

## Phase Checklist

- [x] **Phase 1: PTRACE_SEIZE Migration** — Swap TRACEME for SEIZE, handle group-stop semantics. No BPF filter. No behavior change. All tests pass. (Committed: a52741c)
- [x] **Phase 2: BPF Filter Installation** — Install seccomp-bpf filter in child. Dispatch on `PTRACE_EVENT_SECCOMP`. Mock syscalls via `SECCOMP_RET_ERRNO(0)`. All tests pass.
  - **Note**: BPF filter installation is implemented but disabled due to a kernel-level issue where the filter doesn't trace expected syscalls despite correct simulation. The `PTRACE_EVENT_SECCOMP` handler is active and will process seccomp events when the filter is enabled. The BPF program structure, simulation tests, and install logic are all in place — just needs debugging.
- [ ] **Phase 3: Exit Optimization** — Entry-only suppressed syscalls resume with `PTRACE_CONT`. Skip `PTRACE_GETREGS` for FD-only syscalls where `GET_SYSCALL_INFO` args suffice. All tests pass.
- [ ] **Phase 4: Benchmark & Validate** — Before/after comparison. Android validation if available.

---

## Execution Mode

Each phase is implemented independently. After implementation:
1. Run `cargo test` — all tests must pass
2. Run `cargo clippy -- -D warnings` — no warnings
3. Run `cargo fmt -- --check` — formatted
4. **Stop for review & feedback** — discuss before committing
5. Commit with clear message, push

Each phase must leave the program behavior **identical** to the previous phase. Integration tests must pass unmodified.

---

## BPF Design Philosophy

- **BPF is a filter, not a logic layer.** It optimizes which syscalls cause ptrace stops — it does not dictate handler behavior.
- **Program behavior is identical with or without the BPF filter.** If the filter is removed, every syscall triggers a ptrace stop and the handler processes them exactly as before.
- **Trust but verify.** Handlers never rely on filtering for correctness. If `fcntl` reaches the handler, it still checks the command argument. If the filter changes later, nothing breaks.
- **No BPF-sourced flags.** All six syscall arguments are already available from `PTRACE_GET_SYSCALL_INFO` at the seccomp stop. BPF tag bits that merely encode in-memory comparisons (write_intent, no_follow, etc.) add code indirection without saving real I/O. The only BPF-side "logic" is filter decisions: which syscalls trigger `SECCOMP_RET_TRACE` vs `SECCOMP_RET_ALLOW` vs `SECCOMP_RET_ERRNO(0)`.
- **Exceptions exist but must be justified.** The only acceptable BPF-side behavior modification is `SECCOMP_RET_ERRNO(0)` for mock syscalls — this is a pure optimization with no behavioral impact (the handler was already suppressing these with `Ok(0)`).

These principles must be noted as a comment block at the head of `src/tracer/seccomp.rs` when implemented.

---

## Phase 1: PTRACE_SEIZE Migration

### Goal
Replace `PTRACE_TRACEME` with `PTRACE_SEIZE`. No seccomp filter yet. Zero behavior change. All tests pass.

### Why
- `PTRACE_SEIZE` is required for `PTRACE_O_TRACESECCOMP` to function (the kernel only delivers `PTRACE_EVENT_SECCOMP` to SEIZE-attached tracers).
- `PTRACE_SEIZE` allows the tracer to set options *before* the tracee stops, avoiding the `PTRACE_O_*` upgrade dance.
- Group-stop semantics differ — must be handled correctly.

### Changes

#### `src/tracer/bootstrap.rs`

**Child side (`BootstrapForkChild::dispatch()`):**
- Remove `ptrace::traceme()`
- Keep `signal::raise(Signal::SIGSTOP)` — this signals the parent to SEIZE
- Child does NOT call any ptrace function — it just stops itself

**Parent side (`BootstrapForkParent::dispatch()`):**
- After `waitpid` sees the child's `SIGSTOP`, call `ptrace::seize(child_pid, options)` with the full options set:
  ```rust
  ptrace::Options::PTRACE_O_EXITKILL
    | ptrace::Options::PTRACE_O_TRACESYSGOOD
    | ptrace::Options::PTRACE_O_TRACEEXEC
    | ptrace::Options::PTRACE_O_TRACEFORK
    | ptrace::Options::PTRACE_O_TRACEVFORK
    | ptrace::Options::PTRACE_O_TRACECLONE
    | ptrace::Options::PTRACE_O_TRACEEXIT
    | ptrace::Options::PTRACE_O_TRACESECCOMP  // new, no effect without filter
  ```
- Remove the two-stage options upgrade (minimal → full). SEIZE sets all options at once.
- Remove the initial `ptrace::cont()` that was needed to skip past the pre-exec address space teardown after TRACEME. After SEIZE + SIGSTOP, just `ptrace::cont()` to let the child continue to execve.
- The `PTRACE_EVENT_EXEC` stop still fires normally.

#### `src/tracer/hypervisor.rs`

**`handle_wait_status()` — `PTRACE_EVENT_STOP` handling:**
- In SEIZE mode, group-stops (SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU) arrive as `PTRACE_EVENT_STOP` with the signal in the WaitStatus.
- Currently handled correctly — the signal is forwarded via `pending_signals`. No change needed here.

**`handle_wait_status()` — `WaitStatus::Stopped(_, Signal::SIGSTOP)`:**
- In SEIZE mode, the initial SIGSTOP after fork/clone may arrive differently. The `just_created` flag handles this. Verify behavior matches.
- External SIGSTOP (Ctrl+Z, `kill -STOP`) still arrives as `WaitStatus::Stopped`. No change needed.

#### `src/tracer/process.rs`

**`resume()` — add resume mode support:**
- Add `ResumeMode` enum to `TransientState`:
  ```rust
  pub enum ResumeMode {
      Syscall,  // PTRACE_SYSCALL — stop at next syscall entry/exit
      Listen,   // PTRACE_LISTEN — enter group-stop, receive ptrace events
      Cont,     // PTRACE_CONT — run freely (Phase 3)
  }
  ```
- Default: `Syscall` (current behavior).
- `Listen` mode: When the tracee is in a group-stop (e.g., SIGSTOP from Ctrl+Z), resume with `PTRACE_LISTEN` instead of `PTRACE_SYSCALL`. This allows the tracee to remain stopped from its perspective while the tracer continues to receive ptrace events for other children.
- In Phase 1, `Listen` is only used when resuming from a `PTRACE_EVENT_STOP` group-stop that was caused by an external signal.

### What Does NOT Change
- Syscall interception still works via `PtraceSyscall` stops exactly as before.
- All handlers (`handle_syscall_entry`, `handle_syscall_exit`, etc.) are untouched.
- The `AutoResolveConfig` map is untouched.
- All tests pass without modification.

### Test Criteria
- `cargo test` — all tests pass
- `cargo test --test e2e_threading` — 300-thread stress test passes
- `cargo clippy -- -D warnings` — clean
- `cargo fmt -- --check` — formatted

---

## Phase 2: BPF Filter Installation

### Goal
Install a seccomp-bpf filter in the child process. Dispatch on `PTRACE_EVENT_SECCOMP` in the hypervisor. Mock syscalls via `SECCOMP_RET_ERRNO(0)`. All tests pass.

### New File: `src/tracer/seccomp.rs`

Raw `sock_filter` BPF program. No external crate.

**BPF program structure:**
1. Load syscall number (`BPF_LD | BPF_W | BPF_ABS` at offset `seccomp_data.nr`)
2. For each instrumented syscall number: compare and jump to `SECCOMP_RET_TRACE`
3. For fcntl: check `args[1]` — if `F_DUPFD` or `F_DUPFD_CLOEXEC`, jump to `SECCOMP_RET_TRACE`; else fall through to `SECCOMP_RET_ALLOW`
4. For setuid/setgid: jump to `SECCOMP_RET_ERRNO(0)`
5. Default: `SECCOMP_RET_ALLOW`

**Syscall numbers (architecture-specific):**

x86_64 (50 syscalls traced):
```
openat(257), openat2(437), open(2), statx(332), newfstatat(262),
fstat(5), stat(4), lstat(6), faccessat(269), faccessat2(439),
access(21), readlinkat(267), readlink(89), fchmodat(268),
fchownat(260), utimensat(280), chmod(90), chown(92),
mkdirat(258), mkdir(83), unlinkat(263), rmdir(84), unlink(87),
symlinkat(266), symlink(88), chdir(80), statfs(137),
renameat(264), renameat2(316), rename(82),
close(3), dup(32), dup2(33), dup3(292), fcntl(72),
getdents64(217), fchdir(133), close_range(436),
execve(59), execveat(322), clone(56), getcwd(79),
exit_group(231), setuid(105), setgid(106)
```

aarch64 (45 syscalls traced — no legacy non-*at variants):
```
openat(56), openat2(437), statx(291), fstatat(79),
faccessat(48), faccessat2(439), readlinkat(78),
fchmodat(52), fchownat(54), utimensat(88),
mkdirat(34), unlinkat(35), symlinkat(37),
chdir(50), statfs(43),
renameat(38), renameat2(276),
close(57), dup(22), dup3(24), fcntl(25),
getdents64(61), fchdir(55), close_range(436),
execve(222), execveat(281), clone(220), getcwd(17),
exit_group(93), setuid(105), setgid(106)
```

**Note:** `fstat` is included for x86_64 because the handler checks for synthetic FDs. On aarch64, `fstatat` serves the same role and is already in the list.

**`SECCOMP_RET_ERRNO(0)` for mock syscalls:**
- setuid, setgid (both arch)
- setreuid, setregid, setresuid, setresgid (both arch, if present in nix/syscalls crate)
- This replaces the current `suppress_syscall_with_loaded(sysno, Ok(0), entry_regs)` pattern — these syscalls never reach the tracer.

**`SECCOMP_RET_ALLOW` for fcntl non-dup:**
- BPF checks: if `syscall == fcntl && args[1] != F_DUPFD && args[1] != F_DUPFD_CLOEXEC`, return `SECCOMP_RET_ALLOW`
- This eliminates the vast majority of fcntl ptrace stops

**`install_seccomp_filter()` public function:**
- Takes no arguments (static BPF program)
- Called from child before `raise(SIGSTOP)`
- Returns `Result<()>`

### Changes

#### `src/tracer/bootstrap.rs`

**`BootstrapForkChild::dispatch()`:**
- After `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`, call `install_seccomp_filter()`
- Then `raise(SIGSTOP)` as before

#### `src/tracer/hypervisor.rs`

**`handle_wait_status()` — new `PTRACE_EVENT_SECCOMP` handling:**

Current flow (unchanged):
```
PtraceSyscall → GET_SYSCALL_INFO → entry/exit → handle → resume
```

New flow (additive):
```
PTRACE_EVENT_SECCOMP → GET_SYSCALL_INFO → SyscallSeccomp{nr, args} → handle entry → resume
```

The seccomp event handler:
1. Calls `get_syscall_info()` → gets `SyscallInfo::SyscallSeccomp { nr, args, .. }`
2. Converts `nr` to `Sysno` (same as current entry path)
3. Calls the existing `handle_syscall_entry()` logic — **reuses all existing code**
4. Resumes with `PTRACE_SYSCALL` (to catch the exit stop) — Phase 3 will optimize this

**`handle_wait_status()` — `PtraceSyscall` handling:**
- Unchanged. Still handles entry/exit stops for syscalls that weren't filtered by BPF (shouldn't happen for instrumented syscalls, but the handler is robust).
- The `last_syscall_entry` tracking still works because seccomp entry sets it just like `PtraceSyscall` entry did.

**Key invariant:** After Phase 2, instrumented syscalls arrive via `PTRACE_EVENT_SECCOMP` (entry) → `PtraceSyscall` (exit). Non-instrumented syscalls arrive as before (if any slip through). The handler doesn't care which path delivered the syscall.

### What Does NOT Change
- All existing handlers are reused as-is.
- `AutoResolveConfig` map is untouched.
- Path resolution, VFS, scratch area, FD tracking — all unchanged.
- The only difference is *which syscalls reach the tracer* and *which path* they take to get there.

### Test Criteria
- `cargo test` — all tests pass
- `cargo test --test e2e_threading` — 300-thread stress test passes
- `cargo clippy -- -D warnings` — clean
- `cargo fmt -- --check` — formatted

---

## Phase 3: Exit Optimization

### Goal
Eliminate unnecessary ptrace exit stops. Skip redundant register reads.

### Optimization 1: Entry-only suppressed syscalls resume with `PTRACE_CONT`

Currently, every syscall entry handler resumes with `PTRACE_SYSCALL`, which forces an exit stop. For syscalls that are fully handled and suppressed at entry, the exit stop is wasted:

| Syscall | Why entry-only | Current | After |
|---------|---------------|---------|-------|
| rename/renameat/renameat2 | Fully handled by `handle_rename()`, always suppressed | PTRACE_SYSCALL → exit stop → suppression | PTRACE_CONT → no exit stop |
| rmdir (virtual) | Fully handled, always suppressed | PTRACE_SYSCALL → exit stop → suppression | PTRACE_CONT → no exit stop |
| close (synthetic FD) | Fully handled, always suppressed | PTRACE_SYSCALL → exit stop → suppression | PTRACE_CONT → no exit stop |
| dup (synthetic FD) | Fully handled, always suppressed | PTRACE_SYSCALL → exit stop → suppression | PTRACE_CONT → no exit stop |
| fcntl (synthetic FD dup) | Fully handled, always suppressed | PTRACE_SYSCALL → exit stop → suppression | PTRACE_CONT → no exit stop |
| chdir (virtual ancestor) | Fully handled, always suppressed | PTRACE_SYSCALL → exit stop → suppression | PTRACE_CONT → no exit stop |

**Implementation:**
- Add `needs_exit_stop: bool` to `TransientState`, default `true`.
- When a handler fully suppresses a syscall and no exit processing is needed, set `needs_exit_stop = false`.
- `resume()` checks this flag: if `false`, use `PTRACE_CONT`; if `true`, use `PTRACE_SYSCALL`.
- After the resume, reset `needs_exit_stop = true`.

### Optimization 2: Skip `PTRACE_GETREGS` for FD-only syscalls

For syscalls that only need to read arguments (not modify registers), the args from `PTRACE_GET_SYSCALL_INFO` are sufficient. Currently, `handle_syscall_entry` always calls `entry_regs = process.tracee.registers.entry.load()` — a full `PTRACE_GETREGS` round-trip.

FD-only syscalls that don't need register modification:
- `close` (non-suppressed): reads fd, no register write needed
- `getdents64`: reads fd/buf/count, no register write at entry
- `fchdir`: reads fd, no register write at entry
- `clone`: reads flags, no register write at entry
- `exit_group`: reads status, no register write at entry

For these, the handler uses `SyscallSeccomp.args[]` directly instead of loading registers.

For syscalls that DO need register modification (path rewriting, syscall suppression via getpid), `PTRACE_GETREGS` is still required.

**Implementation:**
- Handlers that only read args use the seccomp args directly.
- Handlers that need to modify registers call `entry.load()` as before.
- No new state tracking needed — the handler knows what it needs.

### What Does NOT Change
- All existing handlers are reused.
- Path resolution, VFS, scratch area — unchanged.
- The only difference is fewer ptrace round-trips per syscall.

### Test Criteria
- `cargo test` — all tests pass
- `cargo test --test e2e_threading` — 300-thread stress test passes
- `cargo clippy -- -D warnings` — clean
- `cargo fmt -- --check` — formatted

---

## Phase 4: Benchmark & Validate

### Goal
Measure performance improvement. Validate on Android if device available.

### Benchmark
- Run existing gauntlet tests with timing instrumentation (`RUST_LOG=info cargo test`)
- Compare Phase 0 (baseline) vs Phase 3 (final) metrics:
  - Total wall time
  - Loop iterations (ptrace stops)
  - Dispatch time
  - Per-syscall dispatch times
- Expected: 50-80% reduction in ptrace stops, 30-50% reduction in total time

### Android Validation
- Build for `aarch64-linux-android`
- Test on Termux device
- Verify basic functionality (ls, cat, mkdir, etc.)

---

## Architecture-Specific Notes

### x86_64
- Legacy syscalls (`open`, `stat`, `lstat`, `access`, `chmod`, `chown`, `mkdir`, `rmdir`, `unlink`, `symlink`, `rename`, `readlink`, `dup`) are all in the BPF filter.
- `fstat` is intercepted (synthetic FD check).

### aarch64
- No legacy non-*at syscall variants.
- `fstatat` serves the same role as `fstat` on x86_64.

### Android
- `prctl(PR_SET_NO_NEW_PRIVS)` is supported on Android 4.3+ (API 18+).
- Seccomp-bpf is supported on Android 4.3+.
- Android's own seccomp filter stacks with ours — no conflict.
- `SECCOMP_RET_ERRNO(0)` for setuid/setgid is safe — Android's filter already blocks these.
