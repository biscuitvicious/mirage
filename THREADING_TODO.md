# Pthread Tracing Support for Mirage

> **TODO:** Research best practices for ptrace-tracing multithreaded applications, specifically:
> - CLONE event semantics vs syscall entry/exit ordering (do clone flags arrive in the event?)
> - How does PTRACE_EVENT_CLONE relate to the clone syscall entry/exit stops?
> - For execve, the event fires after the entry/exit and the tracee is stopped at the first
>   instruction of the new binary. Does CLONE have similarly precise semantics?
> - Known ptrace gotchas with CLONE_THREAD, CLONE_VM, CLONE_FS, CLONE_FILES
> - How do established tools (strace, gdb) handle pthread tracing?

---

## TODO Checklist

- [x] **P0: Separate VFS parameter refactor**
- [x] **P0: Clone flag detection**
- [x] **P0: VirtualEnvironment sharing via Arc**
- [x] **P1: Readdir session keying by (tgid, fd)**
- [ ] **P1: Bump-offset allocator for shared scratch area**
- [x] **P1: `exit_group` interception and thread group cleanup**
- [x] **P1: `PTRACE_EVENT_EXEC` thread group cleanup**
- [x] **P2: Signal handling audit**

---

## Design Decisions

| Decision | Choice | Rationale |
|----------|--------|-----------|
| Clone flag detection | Read clone flags at syscall entry | More precise, works before child exists |
| VirtualEnvironment sharing | `Arc<RefCell<VirtualEnvironment>>` | Shared ownership, no locking overhead (single-threaded tracer) |
| Scratch area strategy | Bump-offset allocator in shared region | User-specified design, avoids extra mmap overhead per thread |
| Readdir session keying | `(tgid, fd)` | Explicit, matches Linux FD sharing semantics |
| Dispatch race mitigation | Separate VFS parameter | Eliminates remove-reinsert pattern entirely |

---

## Implementation Outlines

### P0: Separate VFS Parameter Refactor

Restructure `Hypervisor` so that `handle_wait_status` and all its callees take `&VFS` as a
separate parameter instead of accessing it through `&mut self`. The root cause of the current
remove-reinsert pattern is the borrow checker conflict between `&mut self.processes[pid]` and
`&self.vfs` -- both live on `self`. With VFS passed separately, `ProcessContext` can stay in
the `HashMap` for its entire lifetime via `entry()` API and is only removed on exit.

**Scope:** `src/tracer/hypervisor.rs` (19 `self.vfs` call sites), `src/tracer/bootstrap.rs` (1 call site).

**Changes:**
- Add `&vfs` parameter to: `handle_wait_status`, `handle_syscall_entry`, `handle_syscall_exit`,
  `handle_execve`, `handle_rename`, `handle_stat_exit`, `handle_statx_exit`,
  `auto_resolve_path_args`, `resolve_guest_path`, `resolve_fd`, `allocate_scratch_memory`.
- The `run()` method passes `&self.vfs` down through the call chain.
- Replace `self.processes.remove(&pid)` / `self.processes.insert(pid, ctx)` with
  `HashMap::entry()` for in-place mutation. Context is only removed on `ProcessStatus::Exited`.
- In `bootstrap.rs:454`, pass VFS explicitly if needed.

### P0: Clone Flag Detection

Intercept the `clone` syscall at entry to read `args[0]` (clone flags) and store them on
`ProcessContext`. The `PTRACE_EVENT_CLONE` handler then reads these flags to decide
thread-vs-fork semantics.

**Scope:** `src/tracer/hypervisor.rs`, `src/tracer/process.rs` (or wherever `ProcessContext` is
defined).

**Changes:**
- Add field to `ProcessContext`: `pending_clone_flags: Option<u64>`.
- Add field to `ProcessContext`: `tgid: i32` (thread group ID; for the initial process, tgid == pid).
- In `handle_syscall_entry`, when `sysno == clone`, read `args[0]` and store in
  `ctx.pending_clone_flags = Some(flags)`.
- In `handle_syscall_exit`, when `sysno == clone`, consume `pending_clone_flags`.
- In the `PTRACE_EVENT_FORK/CLONE` handler, check `pending_clone_flags` (or re-read from the
  child's `/proc/{pid}/status` as fallback):
  - If `CLONE_THREAD` is set: child gets same `tgid` as parent, shared `Arc<RefCell<VirtualEnvironment>>`.
  - If `CLONE_THREAD` is not set (plain fork): child gets `tgid == child_pid`, deep-copied env.
- Define constants: `CLONE_VM = 0x100`, `CLONE_THREAD = 0x10000`, `CLONE_FILES = 0x400`,
  `CLONE_FS = 0x200`.

### P0: VirtualEnvironment Sharing via Arc

Replace `env: VirtualEnvironment` on `ProcessContext` with `env: Arc<RefCell<VirtualEnvironment>>`.
For `CLONE_THREAD` clones, the child gets `Arc::clone(&parent.env)` (shared ownership). For
`fork()`, create a deep copy via `VirtualEnvironment::inherit_from()` wrapped in a new Arc.

**Scope:** `src/tracer/hypervisor.rs` -- all sites that access `ctx.env`.

**Changes:**
- Change `ProcessContext.env` type from `VirtualEnvironment` to `Arc<RefCell<VirtualEnvironment>>`.
- Update `ProcessContext::new()` to wrap in `Arc::new(RefCell::new(...))`.
- Update `VirtualEnvironment::inherit_from()` to return `Arc<RefCell<VirtualEnvironment>>`.
- All `ctx.env.cwd` become `ctx.env.borrow().cwd` (read) or `ctx.env.borrow_mut().cwd` (write).
- All `ctx.env.fd_paths` similarly become borrow/borrow_mut calls.
- Careful: never hold a `RefCell` borrow across an `await` or across a VFS call (which also
  borrows `RefCell`s internally). Use short-lived borrows -- read what you need into locals,
  drop the borrow, then proceed.

### P1: Readdir Session Keying by (tgid, fd)

Change `readdir_sessions` key from `(Pid, u64)` to `(i32, u64)` where the first element is the
thread group ID. All threads in the same process share readdir sessions for the same fd.

**Scope:** `src/tracer/vfs/mod.rs`, `src/tracer/vfs/tests/`.

**Changes:**
- Change `readdir_sessions: RefCell<HashMap<(Pid, u64), ReaddirSession>>` to
  `RefCell<HashMap<(i32, u64), ReaddirSession>>`.
- Rename `close_all_sessions_for_pid` to `close_all_sessions_for_tgid`.
- Update all session methods (`open_readdir_session`, `ensure_readdir_session`,
  `read_readdir_session`, `close_readdir_session`) to take `tgid: i32` instead of `pid: Pid`.
- Update all call sites in `hypervisor.rs` to pass `ctx.tgid` instead of `ctx.pid`.

### P1: Bump-Offset Allocator for Shared Scratch Area

For `CLONE_VM` threads, share the parent's scratch mmap but partition it into per-TID slots
via a bump allocator. Each thread claims an offset on first use. On thread exit, the slot is
released. This avoids per-thread mmap overhead while preventing concurrent corruption.

**Scope:** `src/tracer/memory/track.rs` (or new file), `src/tracer/hypervisor.rs`.

**Design (user-specified, to be detailed):**
- Add an allocator structure to `TracerScratchArea` (or as a separate field on `ProcessContext`)
  that tracks `(tid -> offset, size)` mappings.
- `allocate_scratch_memory(ctx, required_size)` returns a sub-region at the thread's slot.
- For `CLONE_VM` clones: child inherits the same `TracerScratchArea` (shared address) and the
  allocator gives it a fresh slot on first use.
- For fork (no `CLONE_VM`): continue current behavior -- re-create scratch area at the same
  address.
- Slots are released when a thread exits (its `ProcessContext` is dropped).
- Handle the case where the scratch region is exhausted (fall back to mmap injection for the
  requesting thread).

### P1: `exit_group` Interception and Thread Group Cleanup

Add `exit_group` to the list of intercepted syscalls. When a thread calls `exit_group(status)`,
the process is terminating. Mark all threads in the same tgid as exited and remove their
`ProcessContext` entries.

**Scope:** `src/tracer/hypervisor.rs`, `src/tracer/syscalls.rs`.

**Changes:**
- Add `exit_group` handling in `handle_syscall_entry`: suppress the syscall, record the exit
  status, then mark all threads with the same `tgid` as exited.
- Build a reverse index: `HashMap<i32 /* tgid */, Vec<Pid>>` on `Hypervisor` for O(1) thread
  group lookup.
- When processing `exit_group`: iterate all threads in the tgid, remove their contexts from
  `processes`, close their readdir sessions, and deliver `SIGKILL` via `ptrace::cont`.
- Handle the special case where `exit_group` is called by the thread group leader (maps to
  root_pid exit code tracking).

### P1: `PTRACE_EVENT_EXEC` Thread Group Cleanup

On `PTRACE_EVENT_EXEC`, the kernel kills all other threads in the thread group. Mirage should
clean up their `ProcessContext` entries.

**Scope:** `src/tracer/hypervisor.rs`.

**Changes:**
- In the `PTRACE_EVENT_EXEC` handler, after clearing scratch area and pending state, look up
  all threads in the same tgid (via the reverse index from exit_group item).
- Remove their `ProcessContext` entries from `self.processes`.
- Close their readdir sessions via VFS.

### P2: Signal Handling Audit

Review signal delivery for thread-directed signals (`tgkill`). Current per-thread signal
queuing is correct for `tgkill`. Verify that `SIGSTOP` swallowing doesn't miss process-wide
stops (since `CLONE_SIGHAND` means shared signal dispositions).

**Scope:** `src/tracer/hypervisor.rs:663-684`.

**Changes:**
- Audit `WaitStatus::Stopped` handler for correctness with shared signal dispositions.
- Verify `SIGSTOP` swallowing doesn't swallow process-group-wide `SIGSTOP` that should be
  forwarded.
- Consider whether `SIGSTOP` from `CLONE_EVENT` (initial thread stop) needs different
  handling than external `SIGSTOP`.
- No code changes expected -- this is primarily a correctness review.

---

## Detailed Analysis

### 1. CLONE_FLAG Detection (Critical)

**File:** `src/tracer/hypervisor.rs:562-644`

The `PTRACE_EVENT_CLONE` handler does not inspect clone flags:

```rust
match ptrace::getevent(ctx.pid) {
    Ok(child_raw) => {
        let child_pid = Pid::from_raw(child_raw as i32);
        // ... treats identically to fork
    }
}
```

**Problem:** `clone(CLONE_THREAD | CLONE_VM | CLONE_FILES | CLONE_FS)` creates a POSIX
thread, not a new process. The flags determine:
- `CLONE_VM` = shared address space (scratch area is already valid, no mmap needed)
- `CLONE_FILES` = shared FD table (opens/closes affect all threads)
- `CLONE_FS` = shared CWD (chdir in one thread affects all)
- `CLONE_THREAD` = same thread group (signals, `exit_group`, `getpid` all behave differently)

**Fix:** Intercept the `clone` syscall at entry to read `args[0]` (clone flags). Store the
flags so the `PTRACE_EVENT_CLONE` handler can distinguish threads from processes.
Alternatively, read `/proc/{child_pid}/status` and parse `Tgid` vs `Pid` to determine if
it's a thread.

---

### 2. VirtualEnvironment Sharing (Critical)

**File:** `src/tracer/hypervisor.rs:219-232`

`inherit_from()` creates a **deep copy** for every clone:

```rust
pub fn inherit_from(parent: &Self) -> Self {
    Self {
        cwd: parent.cwd.clone(),
        fd_paths: parent.fd_paths.clone(),
        synthetic_fds: parent.synthetic_fds.clone(),
        cwd_dirty: false,
        fd_dirty: HashSet::new(),
        fd_dirty_ranges: Vec::new(),
        ..Self::default()
    }
}
```

**Problems:**
- **CWD divergence:** Thread A does `chdir("/work")` -- Mirage updates only Thread A's
  `cwd`. Thread B still thinks CWD is "/". But on Linux with `CLONE_FS`, `chdir` is
  thread-wide.
- **FD table divergence:** Thread A opens `/work/file` and gets fd 5. Thread B calls
  `getdents(5)` -- Mirage can't resolve fd 5 because it was only recorded in Thread A's
  `fd_paths`.
- **synthetic_fds:** If Thread A creates a synthetic fd for a virtual ancestor, Thread B
  doesn't know about it. Closing the synthetic fd in Thread A won't exist in Thread B's set.

**Fix:** For `CLONE_THREAD` clones, threads should share a **reference-counted**
`VirtualEnvironment` via `Arc<RefCell<VirtualEnvironment>>`. Fork should still get a deep
copy wrapped in a new Arc. This means `ProcessContext` changes from
`env: VirtualEnvironment` to `env: Arc<RefCell<VirtualEnvironment>>`.

---

### 3. Scratch Area Corruption (High)

**File:** `src/tracer/hypervisor.rs:587-593`

For fork, the scratch area is correctly re-created at the same virtual address. For pthreads
(`CLONE_VM`), the scratch area already exists at the same address (shared address space):

```rust
if let Some(parent_scratch) = &ctx.scratch_area {
    child_ctx.scratch_area = Some(TracerScratchArea::new(
        child_ctx.tracee,
        parent_scratch.address,
        parent_scratch.size,
    ));
}
```

**Problem:** Since both threads share the same scratch region, concurrent scratch writes
will corrupt each other. Thread A writes a rewritten path to scratch, Thread B overwrites
it before Thread A's syscall exits. The `allocate_scratch_memory` function at line 2147
checks `can_accommodate(required_size)` but there's no locking.

**Fix:** Use a bump-offset allocator within the shared scratch mmap. Each thread claims a
slot on first use (keyed by tid). On thread exit, the slot is released. This avoids extra
mmap overhead while preventing corruption.

---

### 4. Readdir Sessions Per-TID vs Per-FD (High)

**File:** `src/tracer/vfs/mod.rs:71`

```rust
pub readdir_sessions: RefCell<HashMap<(Pid, u64), ReaddirSession>>,
```

**Problem:** Sessions are keyed by `(tid, fd)`. If Thread A opens directory fd 5 and starts
a readdir session, then Thread B calls `getdents(5)`, the lookup `(thread_b_pid, 5)` fails.
Additionally, `close_all_sessions_for_pid(pid)` only cleans up one thread's sessions.

**Fix:** Key readdir sessions by **thread-group ID** (tgid) instead of tid:
`HashMap<(i32, u64), ReaddirSession>` where the key is `(tgid, fd)`.

---

### 5. Race in dispatch_wait_status (Medium)

**File:** `src/tracer/hypervisor.rs:386-465`

The borrow-and-reinsert pattern removes the context, processes it, then re-inserts:

```rust
let mut ctx = match self.processes.remove(&pid) {
    Some(ctx) => ctx,
    None => { /* create bare context */ }
};
// ... process (VFS calls require &mut self) ...
self.processes.insert(pid, ctx);
```

**Problem:** While Thread A's context is removed (being processed), if Thread B's
`PTRACE_EVENT_CLONE` arrives and tries to merge state from Thread A (the parent), it won't
find Thread A in the map. The existing race for fork becomes more likely with pthreads due
to higher event frequency.

**Fix:** Separate the VFS from the Hypervisor struct so that `handle_wait_status` takes
`(&mut ProcessContext, &VFS)` as parameters. This allows the context to stay in the map
via `HashMap::entry()` while VFS methods are called independently. The context is only
removed from the map on actual exit.

---

### 6. Signal Handling Across Threads (Medium)

**File:** `src/tracer/hypervisor.rs:663-684`

```rust
WaitStatus::Stopped(_, sig) => {
    if sig != Signal::SIGTRAP && sig != Signal::SIGSTOP {
        ctx.pending_signals.push_back(sig);
    }
    Ok(ProcessStatus::Alive)
}
```

**Problems:**
- **`tgkill(tgid, tid, sig)`** sends a signal to a specific thread. Mirage queues it on
  that thread's context -- this is actually correct behavior.
- **`exit_group(status)`** terminates all threads in the thread group. Currently not
  intercepted. When Thread A calls `exit_group`, Mirage will receive `WaitStatus::Exited`
  for Thread A but continue processing other threads. The other threads will then fail with
  `ESRCH` on the next `ptrace::syscall()` call.
- **Signal disposition:** `CLONE_SIGHAND` means threads share signal handlers. Mirage
  doesn't need to track this, but it means a `SIGSTOP` sent to the process (not just one
  thread) stops all threads. Mirage swallows `SIGSTOP` per-thread, which could miss
  process-wide stops.

**Fix:** Intercept `exit_group` -- when seen, immediately mark all threads in the same
thread group as exited. Track `tgid` in `ProcessContext`.

---

### 7. get_virtual_cwd Fallback (Low-Medium)

**File:** `src/tracer/vfs/mod.rs:1140-1148`

```rust
pub fn get_virtual_cwd(&self, pid: Pid) -> PathBuf {
    let cwd_link = format!("/proc/{}/cwd", pid);
    if let Ok(real_cwd) = fs::read_link(cwd_link) { ... }
}
```

This is used as a fallback when a child's first events arrive before the parent's FORK
event. For threads, `/proc/{tid}/cwd` returns the thread group's CWD (correct), but if the
CWD was changed by another thread between the clone event and the fallback read, the value
may be stale.

**Fix:** Minor -- once VirtualEnvironment sharing is implemented (item 2), this fallback
becomes less important since all threads share the same env.

---

### 8. VFS Interior Mutability Under Shared Access (Low)

**File:** `src/tracer/vfs/mod.rs:67-75`

```rust
pub readdir_sessions: RefCell<HashMap<(Pid, u64), ReaddirSession>>,
pub inode_map: RefCell<LruCache<(u64, u64), u64>>,
pub next_inode: RefCell<u64>,
```

The VFS uses `RefCell` for interior mutability. This is fine because the tracer is
single-threaded (all events are processed sequentially in the `waitpid` loop). Even with
multithreaded tracees, the **tracer itself** is single-threaded, so there's no concurrent
access to the VFS.

**No change needed.** But worth noting that if the tracer ever becomes multi-threaded,
all `RefCell`s must become `Mutex`es.

---

### 9. Scratch Area Re-allocation After exec (Low)

**File:** `src/tracer/hypervisor.rs:551-556`

```rust
Some(Event::PTRACE_EVENT_EXEC) => {
    ctx.scratch_area = None;
    ctx.env.pending_mmap_injection = None;
}
```

After `execve`, the scratch area is cleared and will be re-allocated at the next syscall
entry (line 722). If Thread A does `execve` (which replaces the entire process image
including all other threads), the other threads are silently killed by the kernel. Mirage
should clean up the other threads' `ProcessContext` entries when this happens.

**Fix:** On `PTRACE_EVENT_EXEC`, find all threads in the same thread group and remove
their `ProcessContext` entries.
