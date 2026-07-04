# Colocate Syscall Handlers into `handle/` Module

## Goal

Break out all individual syscall handlers from `TracedThread` methods in `thread.rs`
into a new `src/tracer/handle/` module tree, grouped by syscall domain. The dispatcher
in `handle/mod.rs` will use an explicit `match syscall.no { ... }` to route to the
correct handler, replacing the current chain of speculative `try_*` calls.

## Why

- **Clarity**: The exact processing for each syscall becomes explicit in the match arms.
- **Encapsulation**: Each handler module owns its logic without cluttering `TracedThread`.
- **Maintainability**: Adding a new syscall = adding a match arm + a new module/function.
- **No magic**: No more speculative `try_*` calls that silently return `Continue`.

## Design Decisions

### Handler signature

Handlers take `&mut TracedThread` (or `&TracedThread` for read-only handlers) as their
first argument, plus `&mut LastEntryStop` (entry) or `&LastEntryStop` + `SyscallResult`
(exit). This avoids decomposing the struct into 6+ parameters for no real benefit.

```rust
pub fn entry_stop(thread: &mut TracedThread, syscall: &mut LastEntryStop) -> anyhow::Result<()>
pub fn exit_stop(thread: &mut TracedThread, syscall: &LastEntryStop, ret: SyscallResult) -> anyhow::Result<()>
```

### Module layout

```
src/tracer/handle/
├── mod.rs           — re-exports, entry/exit dispatch functions
├── scratch.rs       — scratch alloc (entry), mmap injection (exit), suppression injection (exit)
├── execve.rs        — execve/execveat entry + PT_INTERP rewrite + exec event stop
├── clone.rs         — clone flag capture (entry), clone fork event stop
├── identity.rs      — setuid/setgid mock (entry), uname nodename rewrite (exit), exit_group capture
├── chdir.rs         — chdir tracking + virtual ancestor (entry), chdir/fchdir exit
├── path.rs          — auto_resolve_path_arg + helpers (intent override, links override)
├── fd.rs            — auto_resolve_fd_arg
├── open.rs          — open path tracking (exit)
├── close.rs         — close synthetic (entry), close cleanup (exit), close_range cleanup (exit)
├── dup.rs           — dup virtualization (entry), dup tracking (exit), fcntl dup (entry), fcntl dup tracking (exit)
├── stat.rs          — fstat synthetic (entry), stat inode rewrite (exit), synthesize_stat_data
├── rename.rs        — rename entry + handle_rename
├── link.rs          — link entry + handle_link
├── rmdir.rs         — rmdir entry
├── mknod.rs         — mknod device guard (entry)
├── getcwd.rs        — getcwd rewrite (exit)
├── getdents64.rs    — getdents64 merge (exit)
```

### Dispatcher structure

The `handle/mod.rs` will export two functions:

```rust
pub fn syscall_entry_stop(thread: &mut TracedThread, syscall: &mut LastEntryStop) -> anyhow::Result<()>
pub fn syscall_exit_stop(thread: &mut TracedThread, syscall: &mut LastEntryStop, ret: SyscallResult) -> anyhow::Result<()>
```

Each contains a `match syscall.no { ... }` with explicit arms. Syscalls that share
handlers (e.g., `open | openat | openat2`) share a single arm.

### Pre-resolve vs Post-resolve

Some handlers must run **before** generic path resolution (they suppress the syscall
entirely or handle synthetic FDs that have no real paths). Others need the resolved
path from auto-resolve. The match dispatch makes this ordering explicit per-arm:

```rust
match syscall.no {
    // Pre-resolve: synthetic FD handlers
    fstat => stat::fstat_synthetic_entry(thread, syscall)?,
    close => close::synthetic_entry(thread, syscall)?,
    dup | dup2 | dup3 => dup::virtualize_entry(thread, syscall)?,
    fcntl => dup::fcntl_entry(thread, syscall)?,
    // Pre-resolve: device guard
    mknod | mknodat => mknod::device_guard_entry(thread, syscall)?,
    // Pre-resolve: identity mock
    setuid | setgid => identity::mock_suppress(thread, syscall)?,
    // Resolve + specialized post-processing
    chdir => { path::resolve(thread, syscall)?; chdir::entry(thread, syscall)?; }
    rename | renameat | renameat2 => { path::resolve(thread, syscall)?; rename::entry(thread, syscall)?; }
    link | linkat => { path::resolve(thread, syscall)?; link::entry(thread, syscall)?; }
    // Generic resolve-only (bulk of syscalls)
    openat | openat2 | open | stat | lstat | ... => path::resolve(thread, syscall)?,
    // No path resolution needed
    clone => identity::capture_clone_flags(thread, syscall),
    exit_group => identity::capture_exit_status(thread, syscall),
    _ => {}
}
```

### Helper methods that stay on TracedThread

These are not handlers — they are utility methods used by multiple handlers:

- `resolve_guest_path()` — path resolution from guest perspective
- `resolve_fd()` — FD to guest path resolution
- `allocate_scratch_memory()` — scratch area allocation
- `execute_mmap_injection()` — low-level mmap register manipulation
- `auto_resolve_path_arg()` — stays as a TracedThread method (used by path.rs)
- `auto_resolve_fd_arg()` — stays as a TracedThread method (used by fd.rs)
- `synthesize_stat_data()` — stays as a TracedThread method (used by stat.rs)
- `handle_rename()` — stays as a TracedThread method (used by rename.rs)
- `handle_link()` — stays as a TracedThread method (used by link.rs)
- `handle_stat_exit()` / `handle_statx_exit()` — stay as TracedThread methods (used by stat.rs)

These can be moved in a follow-up refactoring once the dispatcher is in place.

### Methods that are NOT handlers — they stay on TracedThread

- `new()` — constructor
- `resume()` — resume strategy
- `handle_syscall_stop()` — top-level ptrace event dispatch (calls into handle::)
- `handle_clone_fork_event_stop()` — ptrace event (not syscall entry/exit)
- `handle_exec_event_stop()` — ptrace event (moved to handle::execve)
- `handle_stop_event_stop()` — ptrace event (stays on TracedThread, signal handling)

## Implementation Steps

Each step is self-contained: after completing it, all tests should pass and the
change can be committed independently.

### Step 1: Create `handle/mod.rs` with pass-through dispatch

Create `src/tracer/handle/mod.rs` that re-exports two dispatch functions. Initially
these just call the existing `TracedThread` methods directly (pass-through). Wire
them into `handle_syscall_entry_stop` and `handle_syscall_exit_stop` in `thread.rs`.

**Files changed:**
- `src/tracer/handle/mod.rs` (new) — pass-through dispatcher
- `src/tracer/mod.rs` — add `pub mod handle;`
- `src/tracer/thread.rs` — replace handler body with calls to `handle::syscall_entry_stop` / `handle::syscall_exit_stop`

### Step 2: Move scratch/mmap handlers to `handle/scratch.rs`

Move `try_scratch_alloc`, `try_mmap_injection`, `try_suppression_injection` into
`handle/scratch.rs` as free functions taking `&mut TracedThread`. Wire them into
the dispatcher. Remove the methods from `TracedThread`.

**Files changed:**
- `src/tracer/handle/scratch.rs` (new)
- `src/tracer/handle/mod.rs` — update dispatcher to call scratch functions
- `src/tracer/thread.rs` — remove the three moved methods

### Step 3: Move identity handlers to `handle/identity.rs`

Move setuid/setgid mock suppression (entry), clone flag capture (entry),
exit_group status capture (entry), and uname nodename rewrite (exit) into
`handle/identity.rs`.

**Files changed:**
- `src/tracer/handle/identity.rs` (new)
- `src/tracer/handle/mod.rs` — add identity match arms
- `src/tracer/thread.rs` — remove moved methods

### Step 4: Move chdir handlers to `handle/chdir.rs`

Move `try_chdir_tracking` (entry), `try_chdir_virtual_ancestor` (entry),
`try_chdir_exit` (exit, including fchdir).

**Files changed:**
- `src/tracer/handle/chdir.rs` (new)
- `src/tracer/handle/mod.rs` — add chdir match arms
- `src/tracer/thread.rs` — remove moved methods

### Step 5: Move close handlers to `handle/close.rs`

Move `try_close_synthetic` (entry), `try_close_cleanup` (exit),
`try_close_range_cleanup` (exit).

**Files changed:**
- `src/tracer/handle/close.rs` (new)
- `src/tracer/handle/mod.rs` — add close match arms
- `src/tracer/thread.rs` — remove moved methods

### Step 6: Move dup/fcntl handlers to `handle/dup.rs`

Move `try_dup_virtualization` (entry), `try_dup_tracking` (exit),
`try_fcntl_dup` (entry), `try_fcntl_dup_tracking` (exit).

**Files changed:**
- `src/tracer/handle/dup.rs` (new)
- `src/tracer/handle/mod.rs` — add dup/fcntl match arms
- `src/tracer/thread.rs` — remove moved methods

### Step 7: Move stat handlers to `handle/stat.rs`

Move `try_fstat_synthetic` (entry), `try_stat_inode_rewrite` (exit),
`synthesize_stat_data`, `handle_stat_exit`, `handle_statx_exit`.

**Files changed:**
- `src/tracer/handle/stat.rs` (new)
- `src/tracer/handle/mod.rs` — add stat match arms
- `src/tracer/thread.rs` — remove moved methods

### Step 8: Move execve handlers to `handle/execve.rs`

Move `handle_execve_entry_stop` (entry), `handle_exec_event_stop` (ptrace event).
Note: `handle_exec_event_stop` takes `&mut HashMap<Pid, TracedThread>` — this stays
as a public function called from the hypervisor.

**Files changed:**
- `src/tracer/handle/execve.rs` (new)
- `src/tracer/handle/mod.rs` — add execve match arm, re-export exec event
- `src/tracer/hypervisor.rs` — update call to `handle::execve::exec_event_stop`
- `src/tracer/thread.rs` — remove moved methods

### Step 9: Move rename handlers to `handle/rename.rs`

Move `try_rename` (entry), `handle_rename`.

**Files changed:**
- `src/tracer/handle/rename.rs` (new)
- `src/tracer/handle/mod.rs` — add rename match arms
- `src/tracer/thread.rs` — remove moved methods

### Step 10: Move link handlers to `handle/link.rs`

Move `try_link` (entry), `handle_link`.

**Files changed:**
- `src/tracer/handle/link.rs` (new)
- `src/tracer/handle/mod.rs` — add link match arms
- `src/tracer/thread.rs` — remove moved methods

### Step 11: Move rmdir handler to `handle/rmdir.rs`

Move `try_rmdir` (entry).

**Files changed:**
- `src/tracer/handle/rmdir.rs` (new)
- `src/tracer/handle/mod.rs` — add rmdir match arm
- `src/tracer/thread.rs` — remove moved method

### Step 12: Move mknod handler to `handle/mknod.rs`

Move `try_mknod_device_guard` (entry).

**Files changed:**
- `src/tracer/handle/mknod.rs` (new)
- `src/tracer/handle/mod.rs` — add mknod match arm
- `src/tracer/thread.rs` — remove moved method

### Step 13: Move getcwd handler to `handle/getcwd.rs`

Move `try_getcwd_rewrite` (exit).

**Files changed:**
- `src/tracer/handle/getcwd.rs` (new)
- `src/tracer/handle/mod.rs` — add getcwd match arm
- `src/tracer/thread.rs` — remove moved method

### Step 14: Move getdents64 handler to `handle/getdents64.rs`

Move `try_getdents64_merge` (exit).

**Files changed:**
- `src/tracer/handle/getdents64.rs` (new)
- `src/tracer/handle/mod.rs` — add getdents64 match arm
- `src/tracer/thread.rs` — remove moved method

### Step 15: Move open path tracking to `handle/open.rs`

Move `try_open_path_tracking` (exit).

**Files changed:**
- `src/tracer/handle/open.rs` (new)
- `src/tracer/handle/mod.rs` — add open match arm in exit dispatcher
- `src/tracer/thread.rs` — remove moved method

### Step 16: Move path/fd auto-resolve to `handle/path.rs` and `handle/fd.rs`

Move `try_path_virtualization` (entry), `auto_resolve_path_arg` + helpers
(`get_intent_override`, `get_links_override`) to `handle/path.rs`.
Move `try_fd_virtualization` (entry), `auto_resolve_fd_arg` to `handle/fd.rs`.

These are the largest handlers. They stay as `TracedThread` methods for now but
are invoked from the handle module. The match arms for the bulk of syscalls
(openat, stat, chmod, etc.) route through path::resolve / fd::resolve.

**Files changed:**
- `src/tracer/handle/path.rs` (new)
- `src/tracer/handle/fd.rs` (new)
- `src/tracer/handle/mod.rs` — add generic path/fd resolution arms
- `src/tracer/thread.rs` — remove moved methods

### Step 17: Move clone fork event to `handle/clone.rs`

Move `handle_clone_fork_event_stop` (ptrace event).
Update hypervisor to call `handle::clone::clone_fork_event_stop`.

**Files changed:**
- `src/tracer/handle/clone.rs` (new)
- `src/tracer/handle/mod.rs` — re-export clone_fork_event_stop
- `src/tracer/hypervisor.rs` — update call
- `src/tracer/thread.rs` — remove moved method

### Step 18: Final cleanup

- Remove any remaining dead code in `thread.rs`.
- Ensure all `try_*` methods are gone from `TracedThread`.
- Verify the dispatcher has complete coverage of `SECCOMP_TRACE_SYSCALLS`.
- Run full test suite.

## Order within the dispatcher

### Entry dispatcher

```
1. scratch::alloc_entry()              — schedule mmap if no scratch area
2. seccomp shortcut fuse              — skip if not in filter
3. match syscall.no:
   clone         → identity::capture_clone_flags
   exit_group    → identity::capture_exit_status
   setuid|setgid → identity::mock_suppress
   execve|execveat → execve::entry_stop
   fstat         → stat::fstat_synthetic_entry
   chdir         → path::resolve → chdir::entry_stop
   close         → close::synthetic_entry
   dup|dup2|dup3 → dup::virtualize_entry
   fcntl         → dup::fcntl_entry
   mknod|mknodat → mknod::device_guard_entry
   rename|renameat|renameat2 → path::resolve → rename::entry_stop
   link|linkat   → path::resolve → link::entry_stop
   rmdir         → (handled by path::resolve → rmdir::entry if applicable)
   unlink|unlinkat → path::resolve → (rmdir::entry checks AT_REMOVEDIR)
   _ (any with AutoResolvePath) → path::resolve
   _ (any with AutoResolveFd)   → fd::resolve
```

### Exit dispatcher

```
1. scratch::mmap_injection_exit()      — inject mmap if pending
2. scratch::suppression_injection_exit() — write suppressed result
3. seccomp shortcut fuse              — skip if not in filter
4. match syscall.no:
   execve|execveat → return (handled by PTRACE_EVENT_EXEC)
   clone           → identity::clear_clone_flags
   open|openat|openat2 → open::track_exit
   getcwd          → getcwd::rewrite_exit
   getdents64      → getdents64::merge_exit
   chdir           → chdir::exit_stop
   fchdir          → chdir::exit_stop
   close           → close::cleanup_exit
   close_range     → close::range_cleanup_exit
   dup|dup2|dup3   → dup::track_exit
   fcntl           → dup::fcntl_track_exit
   uname           → identity::uname_nodename_exit
   stat|lstat|fstat|newfstatat|statx → stat::inode_rewrite_exit
   _               → {}
```

## Notes

- Each step is a standalone commit. Tests must pass after each step.
- `thread.rs` should shrink from ~2500 lines to ~500-600 lines after all steps.
- The `handle/` module tree totals ~2000 lines spread across 18 focused files.
- `pub` visibility on handler functions is needed since `handle/mod.rs` calls them.
- `TracedThread` fields remain `pub` so handler modules can access them freely.
