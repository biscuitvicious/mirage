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

### Signal Isolation
Signals are forwarded generically with no container boundary awareness. Need signal isolation between container processes and proper cross-tree propagation.

---

## Syscall Coverage

### Done
- [x] `clone`/`fork`/`vfork` — full process tree tracking with VFS inheritance
- [x] `open`/`openat`/`openat2` — path rewrite, CoW, FD tracking, write-intent detection
- [x] `creat` (x86_64) — path rewrite with Write semantics
- [x] `stat`/`lstat` (x86_64) — path rewrite + inode virtualization
- [x] `fstat`/`newfstatat`/`fstatat` — synthetic stat for virtual FDs, inode virtualization
- [x] `statx` — path rewrite + inode virtualization
- [x] `mkdir`/`mkdirat` — path rewrite, virtual ancestor mkdir
- [x] `rmdir` — virtual rmdir with whiteout cleanup
- [x] `unlink`/`unlinkat` — path rewrite, whiteout creation, AT_REMOVEDIR
- [x] `rename`/`renameat`/`renameat2` — cross-mount EXDEV, mount-point EBUSY, whiteout
- [x] `readdir`/`getdents64` — overlay merge, inode remapping, whiteout filtering
- [x] `readlink`/`readlinkat` — path rewrite (Leave symlinks)
- [x] `chdir`/`fchdir` — CWD tracking, virtual ancestor suppress, FD-based CWD
- [x] `getcwd` — host→guest path masking
- [x] `access`/`faccessat`/`faccessat2` — path rewrite, CheckWrite for W_OK
- [x] `chmod` (x86_64)/`fchmodat` — path rewrite
- [x] `chown` (x86_64)/`fchownat` — path rewrite
- [x] `utimensat` — path rewrite, AT_SYMLINK_NOFOLLOW
- [x] `symlink` (x86_64)/`symlinkat` — link path rewrite
- [x] `statfs` — path rewrite
- [x] `close` — synthetic FD virtualization, FD/readdir cleanup
- [x] `close_range` — bulk FD cleanup, CLOEXEC flag handling
- [x] `dup`/`dup2` (x86_64)/`dup3` — synthetic FD virtualization, FD tracking
- [x] `fcntl` — F_DUPFD/F_DUPFD_CLOEXEC for synthetic FDs, FD tracking
- [x] `execve` — path resolve, PT_INTERP rewrite, loader injection
- [x] `setuid`/`setgid` — mocked (SECCOMP_RET_ERRNO(0))

### Partially Covered
- [ ] `execveat` — in BPF filter but no handler (should share execve logic)
- [ ] `fchmod` — missing fd-based variant (chmod/fchmodat done)
- [ ] `fchown` — missing fd-based variant (chown/fchownat done)
- [ ] `lchown` — missing entirely (would need Leave symlinks)
- [ ] `futimens` — missing fd-based variant (utimensat done)

### Filesystem (Not Started)
- [ ] `truncate`/`ftruncate` — CoW semantics, mount boundary enforcement
- [ ] `link`/`linkat` — path virtualization, cross-mount validation
- [ ] `mknod`/`mknodat` — device escape prevention

### Identity (Not Started)
- [ ] `uname` — hostname/kernel version virtualization
- [ ] `getuid`/`geteuid`/`getgid`/`getegid` — user/group identity
- [ ] `getpid`/`getppid`/`gettid` — PID namespace virtualization

### Process (Not Started)
- [ ] `wait4`/`waitid` — container-aware reaping
- [ ] `kill`/`tkill`/`tgkill` — signal isolation
- [ ] `prlimit`/`getrlimit`/`setrlimit` — resource constraints

### Memory (Not Started)
- [ ] `mmap`/`mprotect`/`munmap` — memory isolation (mmap used internally for scratch only)
- [ ] `brk` — heap tracking

### Network (Not Started, Low Priority)
- [ ] `socket`/`bind`/`connect`/`listen`/`accept` — network namespace isolation

---

## Completed

- **Deep virtual existence** — mount ancestors appear as real directories for stat/readdir/access/chdir
- **Signal propagation** — SIGINT/SIGTSTP/SIGCONT/SIGSTOP with proper SEIZE-mode group-stop handling (PTRACE_LISTEN)
- **process_vm_readv/writev fallback** — automatic PTRACE_PEEKDATA/POKEDATA fallback on EPERM for Android hardened allocators
- **Cross-layer symlink virtualization** — symlink targets in lower layers resolved through VFS mount stack (absolute and relative)

---

## Future

### Testing
- Android E2E on real device/emulator (GitHub Actions workflow)

### Platform
- ARM32 support for older Android devices
- Handle musl vs glibc behavioral differences
