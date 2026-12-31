# Syscall Coverage

## Done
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
- [x] `lchown` (x86_64) — path rewrite with Symlinks::Leave
- [x] `utimensat` — path rewrite, `AT_SYMLINK_NOFOLLOW`, and `futimens` (`utimensat(fd, NULL)`) with lower-FD CoW protection
- [x] `symlink` (x86_64)/`symlinkat` — link path rewrite
- [x] `statfs` — path rewrite
- [x] `close` — synthetic FD virtualization, FD/readdir cleanup
- [x] `close_range` — bulk FD cleanup, CLOEXEC flag handling
- [x] `dup`/`dup2` (x86_64)/`dup3` — synthetic FD virtualization, FD tracking
- [x] `fcntl` — F_DUPFD/F_DUPFD_CLOEXEC for synthetic FDs, FD tracking
- [x] `execve` — path resolve, PT_INTERP rewrite, loader injection
- [x] `setuid`/`setgid` — mocked (SECCOMP_RET_ERRNO(0))
- [x] `execveat` — full handler sharing `execve` logic (incl. `AT_EMPTY_PATH` & `AT_SYMLINK_NOFOLLOW`)
- [x] `fchmod` — fd-based, synthetic fd → EBUSY, real fd → passthrough to kernel
- [x] `fchown` — fd-based, synthetic fd → EBUSY, mount point → EBUSY, RO mount → EROFS
- [x] `ftruncate` — fd-based, synthetic fd → EBUSY, RO mount → EROFS, real fd → passthrough
- [x] `fallocate` — fd-based, synthetic fd → EBUSY, RO mount → EROFS, real fd → passthrough
- [x] `truncate` — path rewrite with Write intent, both architectures
- [x] `link` (x86_64)/`linkat` — two-path rewrite, EROFS on read-only mount
- [x] `mknod` (x86_64)/`mknodat` — path rewrite, device escape guard (S_IFCHR/S_IFBLK → EPERM)
- [x] `fchmodat2` — included in seccomp filter and auto-resolve mapping
- [x] `futimens` — handled via `utimensat(fd, NULL)` with FD lookup, RO mount check, synthetic FD `EBUSY`, and lower-FD CoW protection
- [x] `bind`/`connect`/dgram/`SCM_RIGHTS` (`AF_UNIX`) — Unix domain socket path virtualization and reverse-mapping

## Identity (Done)
- [x] `uname` — UTS virtualization (nodename from `--hostname`, default "localhost"; domainname from `--domainname` when set; rest passthrough)
- [x] `sethostname` / `setdomainname` — virtualized (kernel-shaped `EPERM`/`EINVAL`/`EFAULT`; visible to `uname` thereafter)
- [x] `getuid`/`geteuid`/`getgid`/`getegid` — virtual identity via `handle/identity.rs` (see `done/IDENTITY_VIRTUALIZATION.md`)
- [x] `getresuid`/`getresgid`/`getgroups`/`setgroups`/`setfsuid`/`setfsgid` — virtual identity getters/setters via `handle/identity.rs`

## Resources (Done)
- [x] `prlimit64`/`getrlimit`/`setrlimit` — virtual resource limits in `ProcessEnvironment`

## Process (Deferred)
- [ ] `getpid`/`getppid`/`gettid` — PID namespace virtualization (implemented in `--init` mode — see `done/PID_VIRTUALIZATION.md`)
- [ ] `wait4`/`waitid` — container-aware reaping (deferred — tied to PID virtualization)
- [ ] `kill`/`tkill`/`tgkill` — signal isolation (deferred — tied to PID virtualization)

## Memory (Not Started)
- [ ] `mmap`/`mprotect`/`munmap` — memory isolation (mmap used internally for scratch only)
- [ ] `brk` — heap tracking

## Network (Low Priority)
- [ ] Non-local network isolation (`socket`/`listen`/`accept`/non-`AF_UNIX`) — `AF_UNIX` path virtualization is done
