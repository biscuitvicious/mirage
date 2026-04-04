# TracedSyscall Refactor Plan

## Status: Deferred (post-seccomp migration)

This refactor is independent of the seccomp migration and will be implemented after all seccomp phases are complete. It may be pulled forward if it directly aids seccomp handler logic.

---

## Goal

Move all syscall-specific knowledge out of `src/tracer/hypervisor.rs` into self-describing structs/enums in `src/tracer/syscalls.rs`. Eliminate the `AutoResolveConfig` map. Each intercepted syscall is a `const` that fully describes its structure and behavior.

---

## Current Problem

`hypervisor.rs` is ~2400 lines. Syscall-specific knowledge is scattered across:
- `AutoResolveConfig` static map (arg indices, dirfd, access mode, symlink behavior)
- `handle_syscall_entry()` (open flag checks, symlink rule overrides, per-syscall conditional logic)
- `handle_syscall_exit()` (FD tracking, stat buffer pointers, getdents state)
- `determine_symlink_rule()` (AT_SYMLINK_NOFOLLOW flag checks)

Adding a new syscall requires touching 4+ locations. The handler code is full of `if sysno == X` branches that should be data-driven.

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

```rust
#[derive(Clone, Copy, Debug)]
pub struct FdOpSyscall {
    pub fd_arg: usize,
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
    kind: TracedSyscall::FdOp(FdOpSyscall { fd_arg: 0, needs_exit: true }),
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

Instead of:
```rust
if let Some(mut rule) = AutoResolveConfig::get(sysno) {
    // 20 lines of flag checking and access mode upgrading
    Self::auto_resolve_path_args(vfs, process, sysno, rule, &entry_regs)?;
}
```

The handler becomes:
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

The `PathOpSyscall` methods `resolve_access()` and `resolve_symlinks()` encapsulate the dynamic flag checks (O_WRONLY, AT_SYMLINK_NOFOLLOW) that currently live inline in the handler.

---

## Benefits

1. **Single source of truth** for each syscall's structure
2. **Data-driven dispatch** replaces scattered `if sysno == X` branches
3. **Easy to add syscalls** — one const + one match arm
4. **Clear separation** between "what is this syscall" (syscalls.rs) and "how do we handle it" (hypervisor.rs)
5. **Testable in isolation** — syscall table entries can be unit-tested
6. **BPF filter generation** — the same table can drive seccomp-bpf program generation

---

## What Gets Removed

- `AutoResolveConfig` and `AutoResolveRule` structs
- `AUTO_RESOLVE_RULES` static
- `determine_symlink_rule()` function
- All `if sysno == X` structural checks in hypervisor.rs
- The two-stage (read flags → upgrade access) pattern in `handle_syscall_entry`

## What Stays

- `handle_syscall_entry()` and `handle_syscall_exit()` — but significantly slimmer
- All VFS resolution logic — unchanged
- All process state management — unchanged
