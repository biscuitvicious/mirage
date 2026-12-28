# Seccomp-BPF Migration Plan

## Phase Checklist

- [x] **Phase 1: PTRACE_SEIZE Migration** — Swap TRACEME for SEIZE, handle group-stop semantics. No BPF filter. No behavior change. All tests pass. (Committed: a52741c)
- [x] **Phase 2: BPF Filter Infrastructure** — BPF program generation, simulation tests, install logic, and `PTRACE_EVENT_SECCOMP` handler. Filter is enabled by default (disable with `MIRAGE_SECCOMP=0`). Seccomp event handler performs full entry dispatch (deduplication, `LastEntryStop` tracking, `handle_syscall_entry_stop()`). Resume logic uses `PTRACE_CONT` when seccomp is active and no entry stop is pending. Merged to mainline.
  - **Android**: Uses `PTRACE_TRACEME` when `MIRAGE_SECCOMP=0`. When seccomp is enabled (default), uses `PTRACE_SEIZE` via custom `ptrace_ext::seize()` (nix's built-in seize doesn't work on aarch64/musl/Android). If the kernel rejects seccomp filter installation, the child fails at the `Seccomp` startup stage.
- [x] **Phase 3a: Lazy PTRACE_GETREGS — Entry Stop** — Restructured `handle_syscall_entry_stop` into per-concern methods (`try_scratch_alloc`, `try_fstat_synthetic`, `try_close_synthetic`, etc.) with lazy register loading. `clone`/`exit_group` use `syscall.args` from `SyscallInfo` directly. ~200+ unhandled syscalls skip `PTRACE_GETREGS` entirely. All tests pass.
- [x] **Phase 3b: Lazy PTRACE_GETREGS — Exit Stop** — Restructured `handle_syscall_exit_stop` into per-concern methods. Most exit handlers (open tracking, chdir, close cleanup, dup tracking, stat inode rewrite, fcntl dup) are pure bookkeeping using `ret` and `syscall.args` — no registers needed. Only `try_suppression_injection`, `try_getcwd_rewrite`, `try_getdents64_merge`, and the rare `close_range` EINVAL path load `PTRACE_GETREGS`. All tests pass.
- [x] **Phase 4a: Benchmark & Validate** — Before/after comparison using bench test suite. VFS stats, syscall timing, tracer overhead all instrumented and reporting.
- [x] **Phase 4b: Android Validation** — Validated on `aarch64-linux-android` device via `scripts/android-test-all.sh` and on `x86_64-linux-android` KVM `aosp_atd` emulator in CI with seccomp both on and off.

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

These principles are noted as a comment block at the head of `src/tracer/seccomp.rs`.

---

## ptrace Resume Mechanics (Reference)

Understanding how `PTRACE_CONT` vs `PTRACE_SYSCALL` interact with seccomp is critical for optimization decisions.

### Without seccomp (`MIRAGE_SECCOMP=0`)
```
PtraceSyscall (entry) → resume PTRACE_SYSCALL → PtraceSyscall (exit) → resume PTRACE_SYSCALL → ...
```
- `PTRACE_SYSCALL` arranges a stop at the next syscall-entry or syscall-exit.
- `PTRACE_CONT` does NOT arrange a syscall stop. It continues until a signal or ptrace event fires.
- Using `PTRACE_CONT` after entry would cause the tracee to run freely until the next signal/event, losing all syscall tracing.

### With seccomp (default, BPF filter active)
```
PTRACE_EVENT_SECCOMP (entry, replaces PtraceSyscall entry)
  → resume PTRACE_SYSCALL → PtraceSyscall (exit)
  → resume PTRACE_CONT → next seccomp event (unfiltered syscalls run freely) ...
```
- The seccomp event replaces the regular entry stop. The kernel does NOT deliver both for the same syscall.
- After the exit stop is processed, `PTRACE_CONT` resumes the tracee until the next seccomp-traced syscall triggers `PTRACE_EVENT_SECCOMP`. Unfiltered syscalls run freely (desired behavior).
- **PTRACE_CONT is only safe when the BPF filter is active**, because the filter re-establishes stops for the next traced syscall. Without the filter, PTRACE_CONT loses syscall visibility.

### Actual Resume Logic

No `ResumeMode` enum exists. The resume logic is inline in `TracedThread::resume()` (`src/tracer/thread.rs`) with four paths:

1. **Seccomp disabled** → always `PTRACE_SYSCALL`
2. **Pending entry stop or mmap injection** → `PTRACE_SYSCALL` (to catch exit stop)
3. **Group-stop with no pending signals** → `PTRACE_LISTEN` (tracee stays stopped, tracer receives events for other children)
4. **Default (seccomp active, no pending work)** → `PTRACE_CONT` (next seccomp-traced syscall triggers `PTRACE_EVENT_SECCOMP`)

### Implications
- PTRACE_CONT optimization for suppressed syscalls requires an active seccomp filter.
- Without seccomp, all resumes must use `PTRACE_SYSCALL`.
- The exit handler must always run (to finalize suppression, write return values, etc.). The question is only whether we can skip the *stop* for syscalls that are fully suppressed at entry.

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
- After `waitpid` sees the child's `SIGSTOP`, call `ptrce::seize(child_pid, options)` with the full options set:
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

#### `src/tracer/thread.rs`

**`resume()` — inline resume mode logic:**
- No separate `ResumeMode` enum. Resume logic is inline in `TracedThread::resume()`:
  1. Seccomp disabled → `PTRACE_SYSCALL`
  2. Pending entry stop or mmap injection → `PTRACE_SYSCALL`
  3. Group-stop with no pending signals → `PTRACE_LISTEN`
  4. Default when seccomp active → `PTRACE_CONT`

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

## Phase 2: BPF Filter Infrastructure

### Goal
Create the BPF program generation, installation logic, simulation tests, and seccomp event handler. The filter is installed by default (disable with `MIRAGE_SECCOMP=0`).

### Status
**Complete and merged to mainline.**

The BPF program, simulation tests, install logic, and seccomp event handler are fully implemented and working. The filter is enabled by default.

**What was built:**
- `src/tracer/seccomp.rs` with architecture-specific BPF programs (43 x86_64, 29 aarch64 syscalls)
- Simulation tests verifying correct filter behavior
- `install_filter()` and `set_no_new_privs()` functions
- Dual bootstrap: SEIZE + filter (default) vs TRACEME (when `MIRAGE_SECCOMP=0`)
- Full `PTRACE_EVENT_SECCOMP` entry dispatch in `TracedThread::handle_seccomp_event_stop()`
- Deduplication via `LastEntryStop` tracking (prevents double-processing when both seccomp and PtraceSyscall stops arrive)
- Inline resume mode logic in `TracedThread::resume()` using `PTRACE_CONT` when seccomp is active and no entry stop is pending

### New File: `src/tracer/seccomp.rs`

Raw `sock_filter` BPF program. No external crate.

**BPF program structure:**
1. Load arch (`BPF_LD | BPF_W | BPF_ABS` at offset `seccomp_data.arch`), verify match, else `SECCOMP_RET_ALLOW`
2. Load syscall number (`BPF_LD | BPF_W | BPF_ABS` at offset `seccomp_data.nr`)
3. For setuid/setgid: compare and jump to `SECCOMP_RET_ERRNO(0)`
4. For each instrumented syscall number: compare and jump to `SECCOMP_RET_TRACE`
5. Default: `SECCOMP_RET_ALLOW`

**Syscall numbers (architecture-specific):**

x86_64 (43 syscalls traced):
```
access(21), chdir(80), chmod(90), chown(92), clone(56),
close(3), close_range(436), dup(32), dup2(33), dup3(292),
execve(59), execveat(322), exit_group(231), faccessat(269),
faccessat2(439), fchdir(133), fchmodat(268), fchownat(260),
fcntl(72), fstat(5), getcwd(79), getdents64(217), lstat(6),
mkdir(83), mkdirat(258), newfstatat(262), open(2), openat(257),
openat2(437), readlink(89), readlinkat(267), rename(82),
renameat(264), renameat2(316), rmdir(84), stat(4), statfs(137),
statx(332), symlink(88), symlinkat(266), unlink(87),
unlinkat(263), utimensat(280)
```

aarch64 (29 syscalls traced — no legacy non-*at variants):
```
chdir(50), clone(220), close(57), close_range(436), dup(22),
dup3(24), execve(222), execveat(281), exit_group(93),
faccessat(48), faccessat2(439), fchdir(55), fchmodat(52),
fchownat(54), fcntl(25), fstatat(79), getcwd(17),
getdents64(61), mkdirat(34), openat(56), openat2(437),
readlinkat(78), renameat(38), renameat2(276), statfs(43), 
statx(291), symlinkat(37), unlinkat(35), utimensat(88)
```

**`SECCOMP_RET_ERRNO(0)` for mock syscalls:**
- setuid, setgid (both arch)

**`install_filter()` and `set_no_new_privs()` public functions:**
- `set_no_new_privs()`: calls `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`
- `install_filter()`: calls `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)` with the BPF program
- Both called from child before execve
- Both return `Result<(), nix::errno::Errno>`

### Changes

#### `src/tracer/bootstrap.rs`

**Dual bootstrap path:**
- `seccomp` flag (default true, disabled via `MIRAGE_SECCOMP=0`)
- When `seccomp=true`: child installs BPF filter, parent uses `PTRACE_SEIZE` with `PTRACE_O_TRACESECCOMP`
- When `seccomp=false`: child uses `PTRACE_TRACEME` + `SIGSTOP`, parent uses `setoptions()` and upgrades after execve (no seccomp events)

**`BootstrapForkChild::dispatch()`:**
- If `seccomp`: call `set_no_new_privs()` then `install_filter()` before execve
- If not `seccomp`: call `ptrace::traceme()` + `signal::raise(SIGSTOP)`

**`BootstrapForkParent::dispatch()`:**
- If `seccomp`: SEIZE with full options including `PTRACE_O_TRACESECCOMP`, sync pipe barrier + interrupt, wait for execve stop
- If not `seccomp`: wait for child SIGSTOP, set minimal options, wait for execve, upgrade options (minus `PTRACE_O_TRACESECCOMP`)

#### `src/tracer/thread.rs`

**`handle_seccomp_event_stop()` — full entry dispatch:**
1. Call `get_syscall_info()` → extract `SyscallStage::Seccomp { sys, .. }`
2. Deduplication check: compare `syscall_info.state` against `last_entry_stop.state`. If they match, skip (return `Resume`) to avoid double-processing.
3. Create `LastEntryStop::new(sysno, sys.args, syscall_info.state)`
4. Call `handle_syscall_entry_stop()` — same handler used for regular `PtraceSyscall` entry stops
5. Store `last_entry_stop` for exit handler correlation

**`PtraceSyscall` handler:**
- When `SyscallStage::Seccomp` arrives via this path (fallback), routes to `handle_seccomp_event_stop()`
- When `SyscallStage::Entry` arrives but `last_entry_stop` is already set with the same state, skips processing

**`resume()` — inline mode dispatch:**
- When `seccomp=false`: always `PTRACE_SYSCALL`
- When `seccomp=true`: four-path logic as described in Resume Mechanics section

### Test Criteria
- `cargo test` — all tests pass
- `cargo test --test e2e_threading` — 300-thread stress test passes
- `cargo clippy -- -D warnings` — clean
- `cargo fmt -- --check` — formatted

---

## Phase 3: Register Read Optimization

### Goal
Skip redundant `PTRACE_GETREGS` for syscalls that only read arguments (no register modification needed).

### Current State
`handle_syscall_entry_stop()` unconditionally calls `registers.load::<EntryStop>()`. This is a full `PTRACE_GETREGS` round-trip on every syscall entry, even when the handler only reads args and never modifies registers.

The exit handler already short-circuits for suppressed syscalls: when `pending_suppression` is set, it writes the result via `registers.exit.with()` and returns immediately, skipping all VFS/FD work. This is already cheap.

### Optimization: Skip `PTRACE_GETREGS` for read-only syscalls

For syscalls that only need to read arguments (not modify registers), the args from `SyscallInfo::SyscallEntry` or `SyscallStage::Seccomp { sys.args }` (via `PTRACE_GET_SYSCALL_INFO`) are sufficient.

Syscalls that don't need register modification at entry:
- `close`: reads fd, no register write needed
- `getdents64`: reads fd/buf/count, no register write at entry
- `fchdir`: reads fd, no register write at entry
- `clone`: reads flags (already captured separately before the general `registers.load()`)
- `exit_group`: reads status (already captured separately before the general `registers.load()`)

**Note:** `clone` and `exit_group` already do their register reads *before* the general `registers.load()` call. They could be refactored to use `args[]` from `PTRACE_GET_SYSCALL_INFO` instead.

For syscalls that DO need register modification (path rewriting, syscall suppression via getpid, stat buffer writes), `PTRACE_GETREGS` is still required.

**Implementation:**
- `handle_syscall_entry_stop()` receives the args from `LastEntryStop` (which already has `sys.args` from `PTRACE_GET_SYSCALL_INFO`)
- For read-only syscalls, use those args directly instead of calling `registers.load()`
- For syscalls needing register modification, call `registers.load()` as before
- The handler decides which path to take based on the syscall number

### What Does NOT Change
- All existing handler logic is preserved.
- Path resolution, VFS, scratch area — unchanged.
- Exit handling — unchanged (already optimized for suppressed syscalls).

### Test Criteria
- `cargo test` — all tests pass
- `cargo test --test e2e_threading` — 300-thread stress test passes
- `cargo clippy -- -D warnings` — clean
- `cargo fmt -- --check` — formatted

---

## Phase 4a: Benchmark & Validate

### Goal
Measure performance improvement.

### Benchmark
- Run existing gauntlet tests with timing instrumentation (`RUST_LOG=info cargo test`)
- Compare Phase 0 (baseline) vs Phase 3 (final) metrics:
  - Total wall time
  - Loop iterations (ptrace stops)
  - Dispatch time
  - Per-syscall dispatch times

## Phase 4b: Android Validation

### Goal
Validate on Android (Termux).

### Steps
- Build for `aarch64-linux-android`
- Test on Termux device
- Verify basic functionality (ls, cat, mkdir, etc.)

---

## Future: PTRACE_CONT Exit Skip (Deferred)

### Goal
Eliminate exit stops for syscalls that are fully suppressed at entry by resuming with `PTRACE_CONT`.

### Why Deferred
Currently, `PTRACE_CONT` is used after the exit stop is processed (path 4 in resume logic). The "exit skip" optimization would use `PTRACE_CONT` *instead* of `PTRACE_SYSCALL` after a suppressed syscall's seccomp entry event — skipping the exit stop entirely.

This is deferred because it requires careful tracking of which suppressed syscalls need exit-side finalization (writing return values, clearing state) vs which are truly complete at entry. Getting this wrong would leak state.

### Implementation (when ready)
- After handling a fully-suppressed syscall at the seccomp entry event, clear `last_entry_stop` and resume with `PTRACE_CONT`
- The `PtraceSyscall` exit stop never arrives for these syscalls
- Only applies when `seccomp=true`
- Must ensure all exit-side side effects (return value writes, work state cleanup) are performed at entry

### Affected Syscalls
| Syscall | Why entry-only |
|---------|---------------|
| rename/renameat/renameat2 | Fully handled by `handle_rename()`, always suppressed |
| rmdir (virtual) | Fully handled, always suppressed |
| close (synthetic FD) | Fully handled, always suppressed |
| dup (synthetic FD) | Fully handled, always suppressed |
| fcntl (synthetic FD dup) | Fully handled, always suppressed |
| chdir (virtual ancestor) | Fully handled, always suppressed |

---

## Architecture-Specific Notes

### x86_64
- Legacy syscalls (`open`, `stat`, `lstat`, `access`, `chmod`, `chown`, `mkdir`, `rmdir`, `unlink`, `symlink`, `rename`, `readlink`, `dup`) are all in the BPF filter.
- `fstat` is intercepted (synthetic FD check).

### aarch64
- No legacy non-*at syscall variants.
- `fstatat` serves the same role as `fstat` on x86_64.

### Android
- When `MIRAGE_SECCOMP=0`: uses `PTRACE_TRACEME` + SIGSTOP. No seccomp filter. All syscalls via `PtraceSyscall`. `PTRACE_CONT` must never be used.
- When seccomp enabled (default): uses `PTRACE_SEIZE` via custom `ptrace_ext::seize()`. BPF filter installed. If kernel rejects filter installation, child fails at `Seccomp` startup stage.
