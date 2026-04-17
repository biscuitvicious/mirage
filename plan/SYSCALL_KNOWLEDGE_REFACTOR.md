# TracedSyscall Refactor Plan

## Status: Partially superseded by auto_resolve DSL refactor

The auto_resolve module (`src/tracer/auto_resolve.rs`) has been restructured with a declarative DSL (`[syscalls] * Rule + [syscalls] * Rule`) that addresses several of this plan's goals (single source of truth, testable in isolation, data-driven configuration). Handler logic has moved from `hypervisor.rs` to `TracedThread` in `thread.rs`. The remaining ideas in this plan (enum-based dispatch, unifying path/fd/special handlers under one `TracedSyscall` type) are still applicable but would build on top of the current DSL rather than replace it.

---

## Goal

Move all syscall-specific knowledge out of handler code into self-describing data structures. Each intercepted syscall should be fully described by its rule configuration, with handlers driven by that data rather than scattered `if sysno == X` branches.

---

## Current Problem

Handler code lives in `src/tracer/thread.rs` (on `TracedThread`). Syscall-specific knowledge is split across:
- `AutoResolveMapping` in `auto_resolve.rs` — declarative DSL mapping syscalls to path/fd rules (arg indices, dirfd, intent, symlink behavior)
- `handle_syscall_entry_stop()` in `thread.rs` — the `try_*` method chain dispatches to handlers
- `auto_resolve_path_arg()` in `thread.rs` — open flag checks, symlink handling overrides (via `get_intent_override()`, `get_links_override()`)
- `handle_syscall_exit_stop()` in `thread.rs` — FD tracking, stat buffer inode rewriting, getdents merging

Adding a new path/fd syscall now requires touching fewer locations (rule in `auto_resolve.rs` + BPF filter in `seccomp.rs` + handler if behavior is non-standard), but special-case syscalls (rename, chdir, getdents, execve, fstat) still have dedicated `try_*` methods with inline `sysno` checks.

---

## Proposed Design

### TracedSyscall Enum

```rust
#[derive(Clone, Copy, Debug)]
pub enum TracedSyscall {
    PathOp(PathOpSyscall),
    Rename,
    Chdir,
    Getcwd,
    FdOp(FdOpSyscall),
    FcntlDup,
    Fstat,
    CloseRange,
    Clone,
    ExitGroup,
    Execve,
}
```

### PathOpSyscall — Path-carrying syscalls

```rust
#[derive(Clone, Copy, Debug)]
pub struct PathOpSyscall {
    pub path_arg: usize,
    pub dirfd_arg: Option<usize>,
    pub default_access: FsOp,
    pub default_symlinks: Symlinks,
    pub needs_exit: bool,
    /// Whether open-flags should be checked for write intent upgrade
    pub check_write_intent: Option<WriteIntentCheck>,
}

#[derive(Clone, Copy, Debug)]
pub enum WriteIntentCheck {
    Direct { flags_arg: usize },
    Openat2 { how_ptr_arg: usize },
}
```

### FdOpSyscall — FD-carrying syscalls

Note: The current `AutoResolveFd` includes an `intent: FsOp` field used for mount-point EBUSY and read-only mount EROFS suppression. This plan's `FdOpSyscall` would need to include that field.

```rust
#[derive(Clone, Copy, Debug)]
pub struct FdOpSyscall {
    pub fd_arg: usize,
    pub intent: FsOp,
    pub needs_exit: bool,
}
```

### Syscall Table

```rust
pub struct SyscallEntry {
    pub sysno: Sysno,
    pub kind: TracedSyscall,
}

// Common to both architectures
pub const OPENAT: SyscallEntry = SyscallEntry {
    sysno: Sysno::openat,
    kind: TracedSyscall::PathOp(PathOpSyscall {
        path_arg: 1,
        dirfd_arg: Some(0),
        default_access: FsOp::Read,
        default_symlinks: Symlinks::Follow,
        needs_exit: true,
        check_write_intent: Some(WriteIntentCheck::Direct { flags_arg: 2 }),
    }),
};

pub const CLOSE: SyscallEntry = SyscallEntry {
    sysno: Sysno::close,
    kind: TracedSyscall::FdOp(FdOpSyscall { fd_arg: 0, intent: FsOp::Read, needs_exit: true }),
};

// ... etc for all ~45 syscalls

// Architecture-specific entries gated by cfg
#[cfg(target_arch = "x86_64")]
pub const OPEN: SyscallEntry = SyscallEntry { ... };
```

### Lookup

```rust
impl SyscallEntry {
    pub fn lookup(sysno: Sysno) -> Option<&'static SyscallEntry> {
        SYSCALL_TABLE.get(&sysno)
    }
}

use std::sync::LazyLock;
static SYSCALL_TABLE: LazyLock<HashMap<Sysno, &'static SyscallEntry>> = LazyLock::new(|| {
    let mut m = HashMap::new();
    for entry in ALL_SYSCALLS {
        m.insert(entry.sysno, entry);
    }
    m
});
```

### Handler Changes

The current handler chain in `thread.rs` uses a sequence of `try_*` methods:

```rust
if self.try_chdir_virtual_ancestor(syscall)?.is_break() { return Ok(()); }
if self.try_path_virtualization(syscall)?.is_break() { return Ok(()); }
if self.try_fd_virtualization(syscall)?.is_break() { return Ok(()); }
if self.try_rename(syscall)?.is_break() { return Ok(()); }
// ... etc
```

Under this plan, dispatch would be driven by the `TracedSyscall` enum:

```rust
let entry = match SyscallEntry::lookup(sysno) {
    Some(e) => e,
    None => return Ok(()), // not instrumented
};

match &entry.kind {
    TracedSyscall::PathOp(path_op) => {
        let access = path_op.resolve_access(&entry_regs.syscall.args);
        let symlinks = path_op.resolve_symlinks(&entry_regs.syscall.args);
        Self::handle_path_op(vfs, process, sysno, path_op, access, symlinks, &entry_regs)?;
    }
    TracedSyscall::Rename => Self::handle_rename(vfs, process, sysno, &entry_regs)?,
    TracedSyscall::Chdir => Self::handle_chdir(vfs, process, sysno, &entry_regs)?,
    // ... etc
}
```

The `PathOpSyscall` methods `resolve_access()` and `resolve_symlinks()` encapsulate the dynamic flag checks (O_WRONLY, AT_SYMLINK_NOFOLLOW) that currently live in `get_intent_override()` and `get_links_override()`.

---

## Benefits

1. **Single source of truth** for each syscall's structure
2. **Data-driven dispatch** replaces scattered `if sysno == X` branches
3. **Easy to add syscalls** — one const + one match arm
4. **Clear separation** between "what is this syscall" (data) and "how do we handle it" (handlers)
5. **Testable in isolation** — syscall table entries can be unit-tested
6. **BPF filter generation** — the same table can drive seccomp-bpf program generation

---

## What Gets Removed

- `AutoResolveMapping`, `AutoResolvePath` and `AutoResolveFd` structs (replaced by `TracedSyscall` variants)
- `get_links_override()` and `get_intent_override()` functions (absorbed into `PathOpSyscall` methods)
- All `if sysno == X` structural checks in handler code
- The two-stage (read flags → upgrade access) pattern in `auto_resolve_path_arg`

## What Stays

- All VFS resolution logic — unchanged
- All process state management — unchanged
- The `try_*` handler methods — but simplified by data-driven dispatch
