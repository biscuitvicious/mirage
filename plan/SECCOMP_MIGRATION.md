# Seccomp-BPF Migration Plan

## Phase Checklist

- [x] **Phase 1: PTRACE_SEIZE Migration** — Swap TRACEME for SEIZE, handle group-stop semantics. No BPF filter. No behavior change. All tests pass. (Committed: a52741c)
- [x] **Phase 2: BPF Filter Infrastructure** — BPF program generation, simulation tests, install logic, and `PTRACE_EVENT_SECCOMP` handler. Filter installation implemented and enabled by default (disable with `MIRAGE_SECCOMP=0`). Seccomp event handler is currently a passthrough; all handling goes through the regular `PtraceSyscall` path.
  - **Divergence from plan**: The seccomp event handler was originally intended to dispatch entry logic directly. In practice, when the filter is active, `PTRACE_EVENT_SECCOMP` replaces the regular syscall-entry stop (the kernel does not deliver both for the same syscall). The current passthrough handler works because the filter is disabled by default, so all syscalls arrive via `PtraceSyscall`. When the filter is re-enabled, the seccomp handler must be updated to perform entry handling (set `last_syscall_entry`, call `handle_syscall_entry`) so the exit handler can correlate correctly.
  - **Note**: Filter is enabled by default. The `PTRACE_EVENT_SECCOMP` handler is a passthrough because entry handling currently goes through `PtraceSyscall`. Once the filter is confirmed working (via `test_getpid_bpf_filter_passthrough`), the seccomp handler must be activated to dispatch entry logic.
  - **Android**: Uses `PTRACE_ATTACH` instead of `PTRACE_SEIZE`. No seccomp filter. All syscalls via `PtraceSyscall`.
- [ ] **Phase 3: Register Read Optimization** — Skip redundant `PTRACE_GETREGS` for syscalls that only read arguments. All tests pass.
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

These principles are noted as a comment block at the head of `src/tracer/seccomp.rs`.

---

## ptrace Resume Mechanics (Reference)

Understanding how `PTRACE_CONT` vs `PTRACE_SYSCALL` interact with seccomp is critical for optimization decisions.

### Without seccomp (current Android path)
```
PtraceSyscall (entry) → resume PTRACE_SYSCALL → PtraceSyscall (exit) → resume PTRACE_SYSCALL → ...
```
- `PTRACE_SYSCALL` arranges a stop at the next syscall-entry or syscall-exit.
- `PTRACE_CONT` does NOT arrange a syscall stop. It continues until a signal or ptrace event fires.
- Using `PTRACE_CONT` after entry would cause the tracee to run freely until the next signal/event, losing all syscall tracing. **This is why PTRACE_CONT caused integration test regressions.**

### With seccomp (when BPF filter is active)
```
PTRACE_EVENT_SECCOMP (entry, replaces PtraceSyscall entry)
  → resume PTRACE_SYSCALL → PtraceSyscall (exit)
  → resume PTRACE_SYSCALL → next seccomp event ...
```
- The seccomp event replaces the regular entry stop. The kernel does NOT deliver both for the same syscall.
- `PTRACE_CONT` after a seccomp event: the current syscall executes, then the next seccomp-traced syscall triggers `PTRACE_EVENT_SECCOMP`. Unfiltered syscalls run freely (desired behavior).
- **PTRACE_CONT is only safe when the BPF filter is active**, because the filter re-establishes stops for the next traced syscall. Without the filter, PTRACE_CONT loses syscall visibility.

### Implications
- PTRACE_CONT optimization for suppressed syscalls requires an active seccomp filter.
- Without seccomp (Android), all resumes must use `PTRACE_SYSCALL`.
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
      Cont,     // PTRACE_CONT — run freely (requires active seccomp filter)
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

## Phase 2: BPF Filter Infrastructure

### Goal
Create the BPF program generation, installation logic, simulation tests, and seccomp event handler skeleton. The filter is installed but can be disabled via `MIRAGE_SECCOMP=0`.

### Status
**Implemented but filter disabled by default.**

The BPF program, simulation tests, and install logic are complete in `src/tracer/seccomp.rs`. The seccomp event handler in the hypervisor is a passthrough. The `seccomp` flag controls whether the filter is installed and which bootstrap path is used (SEIZE vs ATTACH).

**What works:**
- `src/tracer/seccomp.rs` with architecture-specific BPF programs (43 x86_64, 29 aarch64 syscalls)
- Simulation tests verifying correct filter behavior
- `install_filter()` and `set_no_new_privs()` functions
- Conditional bootstrap: SEIZE + filter (Linux) vs ATTACH (Android)
- `PTRACE_EVENT_SECCOMP` handler skeleton in hypervisor

**What needs debugging:**
- When the filter is enabled, not all expected syscalls trigger seccomp events. The BPF program passes simulation tests but doesn't match kernel behavior. Needs investigation with `strace -e trace=seccomp` or BPF logging.

**Divergence from original plan:**
- Original plan: seccomp event handler performs entry logic, calls `handle_syscall_entry`.
- Current state: seccomp event handler is a passthrough. All handling via `PtraceSyscall`.
- When filter is re-enabled, the seccomp handler must be updated to set `last_syscall_entry` and call `handle_syscall_entry` (since the seccomp event replaces the regular entry stop).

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
- When `seccomp=false`: child skips filter, parent uses `PTRACE_ATTACH` (no SEIZE, no seccomp events)

**`BootstrapForkChild::dispatch()`:**
- If `seccomp`: call `set_no_new_privs()` then `install_filter()` before execve
- If not `seccomp`: skip filter installation

**`BootstrapForkParent::dispatch()`:**
- If `seccomp`: SEIZE with full options including `PTRACE_O_TRACESECCOMP`, interrupt, wait for stop
- If not `seccomp`: ATTACH, cont, wait for stop; upgrade options after execve

#### `src/tracer/hypervisor.rs`

**`handle_wait_status()` — `PTRACE_EVENT_SECCOMP` handling:**
- Currently a passthrough (returns `Ok(ProcessStatus::Alive)`)
- When filter is re-enabled, must be updated to:
  1. Call `get_syscall_info()` → `SyscallInfo::SyscallSeccomp { syscall, .. }`
  2. Set `last_syscall_entry = Some(syscall)`
  3. Set `boundary = Some(SyscallBoundary::Entry)`
  4. Call `handle_syscall_entry()`
  5. Resume with `PTRACE_SYSCALL` (to catch exit stop)

**`handle_wait_status()` — `PtraceSyscall` handling:**
- Unchanged. Handles entry/exit stops. When seccomp is active, only exit stops arrive via this path (entry is the seccomp event).

**`resume()` — conditional on `seccomp` flag:**
- When `seccomp=true`: dispatches on `ResumeMode` (Syscall/Listen/Cont)
- When `seccomp=false`: always uses `PTRACE_SYSCALL`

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
`handle_syscall_entry()` unconditionally calls `entry_regs = process.tracee.registers.entry.load()?` at line 734 of `hypervisor.rs`. This is a full `PTRACE_GETREGS` round-trip on every syscall entry, even when the handler only reads args and never modifies registers.

The exit handler already short-circuits for suppressed syscalls: when `pending_suppression` is set, it writes the result via `registers.exit.with()` and returns immediately (line 1157-1164), skipping all VFS/FD work. This is already cheap.

### Optimization: Skip `PTRACE_GETREGS` for read-only syscalls

For syscalls that only need to read arguments (not modify registers), the args from `SyscallInfo::SyscallEntry` (via `PTRACE_GET_SYSCALL_INFO`) are sufficient.

Syscalls that don't need register modification at entry:
- `close`: reads fd, no register write needed
- `getdents64`: reads fd/buf/count, no register write at entry
- `fchdir`: reads fd, no register write at entry
- `clone`: reads flags (already captured separately before the general `entry.load()`)
- `exit_group`: reads status (already captured separately before the general `entry.load()`)

**Note:** `clone` and `exit_group` already do their register reads *before* the general `entry.load()` call (lines 717-728). They could be refactored to use `SyscallEntry.args[]` instead.

For syscalls that DO need register modification (path rewriting, syscall suppression via getpid, stat buffer writes), `PTRACE_GETREGS` is still required.

**Implementation:**
- `handle_syscall_entry()` receives the `SyscallInfo::SyscallEntry` (already available from `get_syscall_info()`)
- For read-only syscalls, use `entry.args[]` directly instead of calling `entry.load()`
- For syscalls needing register modification, call `entry.load()` as before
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

### Android Validation
- Build for `aarch64-linux-android`
- Test on Termux device
- Verify basic functionality (ls, cat, mkdir, etc.)

---

## Future: PTRACE_CONT Exit Skip (Deferred)

### Goal
Eliminate exit stops for syscalls that are fully suppressed at entry by resuming with `PTRACE_CONT`.

### Why Deferred
PTRACE_CONT after a suppressed syscall entry only works when the BPF seccomp filter is active. Without the filter, `PTRACE_CONT` loses all syscall tracing until the next signal or ptrace event — the tracee runs completely unobserved. This caused integration test regressions when attempted.

With an active seccomp filter, `PTRACE_CONT` after a `PTRACE_EVENT_SECCOMP` works correctly:
- The current syscall executes (e.g., getpid after suppression)
- The next seccomp-traced syscall triggers `PTRACE_EVENT_SECCOMP`
- Unfiltered syscalls run freely (desired behavior — they don't need tracing)

**Prerequisite:** Phase 2 BPF filter must be working correctly (currently disabled pending kernel-level debugging).

### Implementation (when filter is working)
- After handling a suppressed syscall at the seccomp event, set `resume_mode = ResumeMode::Cont`
- `resume()` auto-resets to `Syscall` after each `Cont` resume
- Only applies when `seccomp=true`
- The `PtraceSyscall` exit handler becomes a no-op for these syscalls (the exit stop never arrives)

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
- Uses `PTRACE_ATTACH` (not SEIZE). No seccomp filter. All syscalls via `PtraceSyscall`.
- `PTRACE_CONT` must never be used — it would lose syscall tracing entirely.
- `ResumeMode` dispatch is gated behind the `seccomp` flag; Android always uses `PTRACE_SYSCALL`.
