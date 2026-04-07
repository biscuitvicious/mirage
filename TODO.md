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

## Active

### Cross-Layer Symlink Virtualization
Symlink targets in read-only lower layers are resolved against the host directly, not through the overlay. Breaks Alpine-at-root (`/bin/sh -> /bin/busybox`). Needs symlink target rewriting through the VFS mount stack.

### process_vm_writev Fallback
`process_vm_readv`/`writev` are called directly with no fallback to `PTRACE_PEEKDATA`/`POKEDATA`. Will fail on Android devices with hardened allocators that restrict cross-process VM ops.

### Signal Isolation
Signals are forwarded generically with no container boundary awareness. Need signal isolation between container processes and proper cross-tree propagation.

---

## Syscall Coverage (Not Started)

### Filesystem
- `truncate`/`ftruncate` — CoW semantics, mount boundary enforcement
- `link`/`linkat` — path virtualization, cross-mount validation
- `mknod`/`mknodat` — device escape prevention

### Identity
- `uname` — hostname/kernel version virtualization
- `getuid`/`geteuid`/`getgid`/`getegid` — user/group identity
- `getpid`/`getppid`/`gettid` — PID namespace virtualization

### Process
- `wait4`/`waitpid`/`waitid` — container-aware reaping
- `kill`/`tkill`/`tgkill` — signal isolation
- `prlimit`/`getrlimit`/`setrlimit` — resource constraints

### Memory
- `mmap`/`mprotect`/`munmap` — memory isolation
- `brk`/`sbrk` — heap tracking

### Network
- `socket`/`bind`/`connect`/`listen`/`accept` — network namespace isolation (low priority)

### Partially Covered (path rewrite only, no boundary enforcement)
- `chmod`/`fchmod`/`fchmodat` — missing `fchmod`
- `chown`/`fchown`/`lchown`/`fchownat` — missing `fchown`, `lchown`
- `utimensat`/`futimens` — missing `futimens`

### Done
- `clone`/`fork`/`vfork` — full process tree tracking with VFS inheritance
- `open`/`openat`/`openat2`, `stat`/`lstat`/`fstatat`/`statx`, `mkdir`/`mkdirat`, `rmdir`, `unlink`/`unlinkat`, `rename`/`renameat`, `readdir`/`getdents`, `readlink`/`readlinkat`, `chdir`, `access`/`faccessat`, `close_range`, `setuid`/`setgid` (mocked), `execve` (linker redirect)

---

## Completed

- **mmap injection** for scratch area (replaces sp-1024 stack strategy)
- **Deep virtual existence** — mount ancestors appear as real directories for stat/readdir/access/chdir
- **Signal propagation** — SIGINT/SIGTSTP/SIGCONT/SIGSTOP with proper SEIZE-mode group-stop handling (PTRACE_LISTEN)

---

## Future

### CLI
- `--env KEY=VALUE` for granular environment passthrough
- Sane default environment when `--keep-env` is off

### Testing
- Android E2E on real device/emulator (GitHub Actions workflow)

### Platform
- ARM32 support for older Android devices
- Handle musl vs glibc behavioral differences
