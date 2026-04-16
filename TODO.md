# Mirage TODO

## plan/ — Design documents for in-progress work

| File | Topic | Status |
|------|-------|--------|
| `SECCOMP_MIGRATION.md` | Seccomp-BPF filter integration (phases) | In progress |
| `SYSCALL_KNOWLEDGE_REFACTOR.md` | TracedSyscall refactor (deferred post-seccomp) | Deferred |
| `THREADING_TODO.md` | Pthread tracing (CLONE event semantics, etc.) | In progress |
| ~~`VFS_OPTIMIZATIONS_TODO.md`~~ | VFS perf phase 1 (ancestor cache, etc.) | Complete |
| `VFS_OPTIMIZATIONS_TODO_2.md` | VFS perf phase 2 (register collapse, etc.) | Open |

---

## Future

### Signal Isolation
Signals are forwarded generically with no container boundary awareness. Need signal isolation between container processes and proper cross-tree propagation.

### Testing
- Android E2E on real device/emulator (GitHub Actions workflow)

### Platform
- ARM32 support for older Android devices
- Handle musl vs glibc behavioral differences

---

## Completed

- **Deep virtual existence** — mount ancestors appear as real directories for stat/readdir/access/chdir
- **Signal propagation** — SIGINT/SIGTSTP/SIGCONT/SIGSTOP with proper SEIZE-mode group-stop handling (PTRACE_LISTEN)
- **process_vm_readv/writev fallback** — automatic PTRACE_PEEKDATA/POKEDATA fallback on EPERM for Android hardened allocators
- **Cross-layer symlink virtualization** — symlink targets in lower layers resolved through VFS mount stack (absolute and relative)
