# Kernel Fidelity & Coverage Hardening

## Roadmap & Status

- [x] **Step 1 (Action)** — [Fix identity memory corruption, bounds checks, and UTS fidelity](#step-1-action--fix-identity-memory-corruption-bounds-checks-and-uts-fidelity)
- [x] **Step 2 (Action)** — [Fix statx inode offsets, readdir d_type/inodes, regular-file getdents, and statfs](#step-2-action--fix-statx-inode-offsets-readdir-d_typeinodes-regular-file-getdents-and-statfs)
- [x] **Step 3 (Action)** — [Register fchmodat2, harden guest EFAULT handling, and complete AF_UNIX coverage](#step-3-action--register-fchmodat2-harden-guest-efault-handling-and-complete-af_unix-coverage)
- [x] **Step 4 (Action)** — [Trace clone3, fix forked scratch aliasing, and handle non-leader thread execve](#step-4-action--trace-clone3-fix-forked-scratch-aliasing-and-handle-non-leader-thread-execve)
- [x] **Step 5 (Action)** — [Fix exit_group root status, error reaping, signals, and group-stop state machine](#step-5-action--fix-exit_group-root-status-error-reaping-signals-and-group-stop-state-machine)
- [x] **Step 6 (Action)** — [Fix O_NOFOLLOW, AT_SYMLINK_NOFOLLOW, AT_EMPTY_PATH, O_PATH, O_TMPFILE, and openat2](#step-6-action--fix-o_nofollow-at_symlink_nofollow-at_empty_path-o_path-o_tmpfile-and-openat2)
- [x] **Step 7 (Action)** — [Fix Linux path resolution, chdir/getcwd, and procfs magic links](#step-7-action--fix-linux-path-resolution-chdirgetcwd-and-procfs-magic-links)
- [x] **Step 8 (Experiment)** — [Compare kernel-backed vs. virtual synthetic FDs and O_CLOEXEC synchronization](#step-8-experiment--compare-kernel-backed-vs-virtual-synthetic-fds-and-o_cloexec-synchronization) *(promoted → Step 9)*
- [x] **Step 9 (Action)** — [Implement chosen synthetic FD and O_CLOEXEC architecture](#step-9-action--implement-chosen-synthetic-fd-and-o_cloexec-architecture)
- [x] **Step 10 (Experiment)** — [Compare overlay workdir staging and whiteout escaping for NAME_MAX and .wh. collisions](#step-10-experiment--compare-overlay-workdir-staging-and-whiteout-escaping-for-name_max-and-wh-collisions) *(promoted → Step 11)*
- [x] **Step 11 (Action)** — [Overhaul overlay whiteouts and unlink/unlinkat/rmdir semantics](#step-11-action--overhaul-overlay-whiteouts-and-unlinkunlinkatrmdir-semantics)
- [x] **Step 12 (Action)** — [Overhaul VFS::rename and renameat2 flag semantics](#step-12-action--overhaul-vfsrename-and-renameat2-flag-semantics)
- [x] **Step 13 (Action)** — [Overhaul CoW copy-up, hard-link preservation, inode stability, and mount-root/file-bind semantics](#step-13-action--overhaul-cow-copy-up-hard-link-preservation-inode-stability-and-mount-rootfile-bind-semantics)
- [x] **Step 14 (Experiment)** — [Compare CoW strategies for metadata mutations on O_RDONLY lower-layer FDs](#step-14-experiment--compare-cow-strategies-for-metadata-mutations-on-o_rdonly-lower-layer-fds) *(promoted → Step 15)*
- [x] **Step 15 (Action)** — [Implement lower-FD CoW protection and virtualized access/faccessat checks](#step-15-action--implement-lower-fd-cow-protection-and-virtualized-accessfaccessat-checks)
- [x] **Step 16 (Experiment)** — [Compare full fingerprinting vs. mutation-driven invalidation for VFS ResolutionCache](#step-16-experiment--compare-full-fingerprinting-vs-mutation-driven-invalidation-for-vfs-resolutioncache) *(promoted → Step 17)*
- [x] **Step 17 (Action)** — [Implement chosen VFS cache invalidation design](#step-17-action--implement-chosen-vfs-cache-invalidation-design)
- [x] **Step 18 (Action)** — [Harden TracerScratchArea growth, concurrency, signal safety, and register restoration](#step-18-action--harden-tracerscratcharea-growth-concurrency-signal-safety-and-register-restoration)
- [x] **Step 19 (Experiment)** — [Probe VirtualizedLoader argv0 preservation across glibc, Alpine musl, and Android](#step-19-experiment--probe-virtualizedloader-argv0-preservation-across-glibc-alpine-musl-and-android) *(promoted → Step 20)*
- [x] **Step 20 (Action)** — [Fix bootstrap, trampoline, in-guest closure env, and execve secondary fidelity](#step-20-action--fix-bootstrap-trampoline-in-guest-closure-env-and-execve-secondary-fidelity)
- [x] **Step 21 (Action)** — [Harden seccomp BPF, cover missing syscall families, and fix rlimit/stat/chown virtualization](#step-21-action--harden-seccomp-bpf-cover-missing-syscall-families-and-fix-rlimitstatchown-virtualization)
- [x] **Step 22 (Experiment)** — [Compare per-hypervisor SIGCHLD wakeup fan-out against shared pipe](#step-22-experiment--compare-per-hypervisor-sigchld-wakeup-fan-out-against-shared-pipe) *(promoted → Step 23)*
- [x] **Step 23 (Action)** — [Implement chosen SIGCHLD wakeup demuxing and legacy wait_next fix](#step-23-action--implement-chosen-sigchld-wakeup-demuxing-and-legacy-wait_next-fix)

---

## Executive Summary

This plan resolves the complete four-subsystem audit of Mirage's syscall interception (`seccomp.rs`, `registry/`), syscall handlers (`handle/`), VFS/CoW overlay (`vfs/`), and hypervisor/process/bootstrap lifecycle (`hypervisor.rs`, `thread.rs`, `memory/`, `bootstrap.rs`, `guest.rs`).

**Core problem:** While Mirage virtualizes common path operations, subtle divergences from Linux kernel semantics currently cause guest memory corruption (`identity.rs` 8-byte writes into 4-byte `uid_t`/`gid_t`), silent data loss (`VFS::rename` deleting targets before validating sources; `rmdir`/`unlink` wiping non-empty directories; merged-dir rename dropping lower files), CoW lower-layer escapes (`fchmod`/`fsetxattr`/`utimensat(fd, NULL)` on `O_RDONLY` lower FDs; `link` hard-linking directly to lower inodes), broken multithreading (`clone3` untraced; non-leader `execve` SIGKILL; forked scratch allocator aliasing), broken directory/stat metadata (`statx` reading `stx_mnt_id`; `readdir` returning `DT_REG` for all non-dirs and succeeding on regular files; `st_ino` changing on copy-up; `chown` not reflected in `stat`), and hypervisor crashes on recoverable guest errors (`EFAULT`, `setgroups(-1)`, large `execve`, >64 KiB bootstrap payloads).

**Governing invariants:**
1. **Linux kernel fidelity is paramount** (see [`DEV_GUIDELINES.md`](../DEV_GUIDELINES.md)): Mirage must produce the closest approximation of what the Linux kernel would actually do if the virtualized filesystem and identity view were real.
2. **Lower-layer immutability & no silent data loss:** No syscall — path-based or FD-based — may mutate a read-only mount or overlay lower layer, nor destroy existing entries when a syscall fails.
3. **Recoverable guest errors never kill guests or the tracer:** Bad pointers (`EFAULT`), invalid FDs (`EBADF`), invalid flags/counts (`EINVAL`), symlink loops (`ELOOP`), and malformed ELFs (`ENOEXEC`) must surface as kernel errnos.
4. **Test-first execution:** Every Action writes failing unit and Gauntlet E2E tests verifying the exact broken behavior before implementing the fix, and keeps the nearest `AGENTS.md` in sync.

---

## Living Truth Table

Concrete guest operations and their expected Linux kernel outcomes against Mirage's virtualized view:

| Category | Guest Operation | Expected Linux Outcome | Current Mirage Defect |
|---|---|---|---|
| Identity | `getresuid(&r, &e, &s)` (adjacent `u32`s on stack) | Writes exactly 4 bytes to each pointer | Writes 8 bytes (`write_word`), corrupting neighbors |
| Identity | `setgroups(-1, ptr)` / `getgroups(-1, ptr)` | `-EINVAL` | Tracer OOM panic / wraps to `usize::MAX` |
| Identity | `setfsuid(-1)` | Returns current `fsuid` without modifying `uid`/`euid` | Overwrites `uid = euid = u32::MAX` |
| Identity | `chown("/mnt/f", 1000, 2000); stat("/mnt/f")` | `st_uid == 1000`, `st_gid == 2000` | `chown` mocked no-op; `stat` still returns host uid/gid |
| Stat / Dir | `statx(AT_FDCWD, p, ...)` vs `stat(p)` | Identical `(dev, ino)` → identical virtual `st_ino` | `statx` reads offset 144 (`stx_mnt_id`) + wrong `makedev` |
| Stat / Dir | `getdents64(reg_file_fd, ...)` | `-ENOTDIR` | Overwrites result with fake `"."` and `".."` |
| Stat / Dir | `readdir` on dir containing symlink, FIFO, socket | `DT_LNK (10)`, `DT_FIFO (1)`, `DT_SOCK (12)` | All reported as `DT_REG (8)` |
| Path flags | `open(symlink, O_NOFOLLOW)` | `-ELOOP` | Follows symlink and succeeds |
| Path flags | `open(symlink, O_PATH \| O_NOFOLLOW)` | Opens symlink FD itself | Opens symlink target |
| Path flags | `fchmodat2(AT_FDCWD, "/mnt/f", 0600, 0)` | Virtualized on `/mnt/f` (CoW / `EROFS`) | Missing from `GLOBAL_REGISTRY`; hits raw host path |
| Path flags | `newfstatat(synth_fd, "", &st, AT_EMPTY_PATH)` | Succeeds with synthetic dir `stat` | Bypassed on empty path → `-EBADF` |
| Path flags | `mkdir("dangling_symlink", 0755)` | `-EEXIST` | Follows symlink and creates target dir |
| Path norm | `stat("/mnt/file/")`, `unlink("/mnt/file/")` | `-ENOTDIR` | Strips trailing `/` and succeeds |
| Path norm | `open("/mnt/link_to_a_b/../f", O_RDONLY)` | Resolves `/mnt/a/f` | Lexical collapse resolves `/mnt/f` |
| Path norm | `open("/mnt/nonexistent/../f", O_RDONLY)` | `-ENOENT` | Lexical collapse succeeds |
| Path norm | `rename("", "b")`, `link("", "b")` | `-ENOENT` | Maps `""` to `cwd` |
| Whiteout | `open("/ovl/deleted", O_CREAT \| O_EXCL \| O_WRONLY, 0644)` | Creates file (`0`) | Pre-commit `CreateFile` → `-EEXIST` |
| Whiteout | `open("/ovl/deleted", O_WRONLY)` (no `O_CREAT`) / `chmod` / `truncate` | `-ENOENT` | Silently resurrects 0-byte file and succeeds |
| Whiteout | `mkdir("/ovl/deleted_dir", 0755)` | Creates opaque dir (`0`) | Pre-commit `CreateDir` → `-EEXIST` |
| Delete | `unlink("/ovl/lower_dir")` / `rmdir("/ovl/lower_file")` | `-EISDIR` / `-ENOTDIR` | Creates whiteout and returns `0` |
| Delete | `rmdir("/ovl/nonempty_lower_dir")` | `-ENOTEMPTY` | Creates whiteout and wipes dir (`0`) |
| Delete | `unlink("/ovl/merged_dir")` (exists in upper+lower) | `-EISDIR`, dir still visible | Returns `-EISDIR` but leaves `.wh.merged_dir` hiding dir |
| Rename | `rename("/mnt/a", "/mnt/a")` | No-op (`0`), `a` intact | Deletes `a` and returns `-ENOENT` |
| Rename | `rename("/mnt/missing", "/mnt/existing")` | `-ENOENT`, `existing` intact | Deletes `existing`, then returns `-ENOENT` |
| Rename | `rename("/ovl/merged_dir", "/ovl/dir2")` | All lower+upper entries present in `dir2` | Lower-only entries vanish |
| Rename | `renameat2(a, b, RENAME_NOREPLACE)` when `b` exists | `-EEXIST` | Silently overwrites `b` |
| Rename | `renameat2(a, b, RENAME_EXCHANGE)` | Atomically swaps `a` and `b` | Destroys `b` |
| CoW | `fd = open("/ovl/lower", O_RDONLY); fchmod(fd, 0600)` | Lower file on host untouched | Mutates lower host file directly |
| CoW | `link("/ovl/lower", "/ovl/new"); write("/ovl/new")` | Lower file on host untouched (no `EXDEV`) | Hard-links directly to lower inode and mutates it |
| CoW | Pre-existing hard links `lower/a` & `lower/b`; write `a`, read `b` | `b` reflects write; `stat(a).st_ino == stat(b).st_ino` | Copy-up splits `a` and `b` into independent inodes |
| CoW | `ino1 = stat("/ovl/lower").st_ino; write("/ovl/lower"); ino2 = stat(...)` | `ino1 == ino2` (stable across copy-up) | Copy-up assigns a new `guest_ino` |
| CoW | `chmod("/ovl/lower_fifo", 0600)` | Copies up FIFO node cleanly | `fs::copy` opens FIFO and deadlocks hypervisor |
| CWD / FD | `chdir("/mnt/link_to_real"); getcwd()` + `open("../x")` | `"/mnt/real"` and `"/mnt/x"` | `"/mnt/link_to_real"` and wrong `..` |
| CWD / FD | `getcwd(buf, 16)` when `guest_cwd="/app"`, `host_cwd.len()=50` | Succeeds with `"/app"` | Kernel returns `-ERANGE`, Mirage propagates it |
| CWD / FD | `opendir("/virtual_ancestor")` (`O_CLOEXEC`) + `execve` | FD closed on exec | Ghost synthetic FD hijacks new real FD |
| Threads | `pthread_create()` on glibc ≥ 2.34 (`clone3`) | Shared TGID, `ProcessEnvironment`, FDs, CWD | Misclassified as forked process |
| Threads | Non-leader thread calls `execve()` | Succeeds; TID becomes TGID; siblings killed | `exec_event_stop` bails and SIGKILLs process |
| Exit/Sig | Child calls `exit_group(0)`, root dies of `SIGSEGV` | Root `ExitStatus` = signaled `SIGSEGV` | Child overwrites root `exit_status` to `0` |
| Exit/Sig | `kill(child, SIGSTOP)` in SEIZE mode | Child stops on `SIGSTOP` | First `SIGSTOP` silently swallowed |
| Bootstrap | Root script with `#!/bin/sh` or `argv+envp > 64 KiB` | Virtualized interpreter; spawns cleanly | Host interpreter used; pipe deadlocks >64 KiB |
| Closure | `Mirage::new().env("FOO=bar")` + in-guest closure | Closure sees `FOO=bar` + host env + `HOSTNAME` | Runs with empty `envp` (`NULL`) |
| Seccomp | Guest uses `io_uring_setup` or x32/compat syscall | Clean `-ENOSYS` fallback (no VFS bypass) | Allowed directly through BPF, bypassing VFS |

---

## Steps

### Step 1 (Action) — Fix identity memory corruption, bounds checks, and UTS fidelity

- **Affected files:** `src/tracer/handle/identity.rs`, `src/tracer/process_env.rs`, `src/tracer/handle/path.rs`, `src/config/`.
- **Changes:**
  1. Replace 8-byte `write_word` / `read_word` calls on 4-byte `uid_t`/`gid_t` in `getresuid_entry`, `getresgid_entry`, `getgroups_entry`, and `setgroups_entry` with 4-byte `write_bytes(&val.to_ne_bytes())` / `read_bytes` (`u32::from_ne_bytes`) — batching `getgroups`/`setgroups` into a single contiguous guest memory transfer rather than per-element syscalls.
  2. Fix `setgroups_entry`: reject `(count as i32) < 0` or `count > 65536` (`NGROUPS_MAX`) with `EINVAL` before allocating; enforce `euid == 0` (`EPERM`); reject `count > 0 && list_ptr == 0` with `EFAULT`.
  3. Fix `getgroups_entry`: reject `(size as i32) < 0` with `EINVAL`; return `EFAULT` when `count > 0 && group_count > 0 && buf_ptr == 0`.
  4. Add explicit `fsuid: u32` and `fsgid: u32` fields to `VirtualIdentity` (synchronized with `euid`/`egid` whenever `setuid`/`seteuid`/`setreuid`/`setresuid` or gid equivalents change `euid`/`egid`). Make `setfsuid`/`setfsgid` follow Linux rules: return the old `fsuid`/`fsgid`, leave it unchanged on `(u32::MAX)` or unauthorized values, and never overwrite `uid`/`euid`/`gid`/`egid`.
  5. Fix `setuid`/`setgid`: reject `(uid_t)-1` (`u32::MAX`) with `EINVAL`; when unprivileged (`euid != 0`), `setuid(ruid | euid | suid)` updates only `euid` and `fsuid` (not `uid`/`ruid`).
  6. Zero-pad the full 65-byte `utsname.nodename` / `utsname.domainname` field in `uname_exit` (`write_uts_field`) so no trailing host bytes leak.
  7. Virtualize `/proc/sys/kernel/hostname` and `/proc/sys/kernel/domainname` reads (via backing memfd/file in `path.rs` / `open.rs`) so they agree with `uname(2)` and `sethostname`/`setdomainname`.

---

### Step 2 (Action) — Fix statx inode offsets, readdir d_type/inodes, regular-file getdents, and statfs

- **Affected files:** `src/tracer/handle/stat.rs`, `src/tracer/handle/dir.rs`, `src/tracer/vfs/readdir.rs`, `src/tracer/vfs/filesystem.rs`, `src/tracer/handle/path.rs`, `src/registry/ffi.rs`.
- **Changes:**
  1. Fix `statx_exit`: read `stx_dev_major` at offset `136` (`mem::offset_of!(ffi::statx, stx_dev_major)`) and `stx_dev_minor` at offset `140`, combine them with `libc::makedev(major, minor) as u64` (matching `stat.st_dev`), and only rewrite `stx_ino` when `stx_mask & STATX_INO != 0`.
  2. Fix `try_getdents_merge`: inspect `regs.result` at exit stop first; if the kernel returned an error (e.g., `ENOTDIR` on a regular file FD, `EBADF`, `EACCES`), preserve that error instead of running `read_readdir_session` and returning fake `"."`/`".."`.
  3. Fix `d_type` in both `VFS::readdir` and `OverlayFilesystem::inject_readdir`: map `FileType` / `mode & S_IFMT` accurately to `DT_DIR (4)`, `DT_REG (8)`, `DT_LNK (10)`, `DT_FIFO (1)`, `DT_SOCK (12)`, `DT_CHR (2)`, `DT_BLK (6)`, `DT_UNKNOWN (0)`.
  4. Unify `readdir` and `stat` inode derivation:
     - Compute real `d_ino` for `.` (resolved directory's guest inode) and `..` (parent directory's guest inode, equal to `.` at `/`).
     - Use one deterministic hash helper (`virtual_dir_inode(full_guest_path)`) across `readdir.rs`, `path.rs::synthesize_stat_data`, and `stat.rs::fstat_synthetic_entry`; also align `fstat_synthetic_entry` mode (`0o40555`/`0o40777`) and timestamps with `synthesize_stat_data`, and return `EFAULT` on `fstat(synth_fd, NULL)`.
     - Sort merged `readdir` entries deterministically (`.`, `..`, then lexicographical by `OsString`) so `rewinddir` + saved `telldir` offsets remain stable on unmodified directories.
  5. Fix `readdir` whiteout/opaque check & symlink resolution: in `VFS::readdir`, if `resolve()` fails with `ENOENT`/`ENOTDIR`/`EACCES`, propagate the error (except for valid virtual ancestors); use `res.guest_path` after symlink resolution; make `OverlayFilesystem::inject_readdir` respect whiteouts and opaque markers on the target directory and its ancestors.
  6. Fix `lseek` on directories:
     - Handle `lseek` on tracked directory FDs even *before* the first `getdents`/`getdents64` (when `fd_paths` points to a directory).
     - On `SEEK_SET` / `SEEK_CUR` past EOF, keep the returned offset and stored position consistent so subsequent `SEEK_CUR(0)` agrees with the return value.
  7. Fix `statfs` / `fstatfs`: set `ST_RDONLY` (`0x0001`) in `f_flags` for read-only bind/overlay mounts (and synthetic RO ancestors), and populate sensible non-zero `f_blocks`/`f_bfree`/`f_bavail`/`f_files`/`f_ffree` on synthetic `statfs`.

---

### Step 3 (Action) — Register fchmodat2, harden guest EFAULT handling, and complete AF_UNIX coverage

- **Affected files:** `src/registry/extra.rs`, `src/tracer/handle/path.rs`, `src/tracer/handle/socket.rs`, `src/tracer/handle/chdir.rs`, `src/tracer/handle/execve.rs`, `src/tracer/handle/mod.rs`, `src/tracer/seccomp.rs`.
- **Changes:**
  1. Add `fchmodat2` (`SyscallDef`) to `src/registry/extra.rs` and wire `args[3]` (`AT_SYMLINK_NOFOLLOW` / `AT_EMPTY_PATH`) into `get_links_override` and empty-path handling.
  2. Convert all guest memory reads in syscall entry handlers (`GLOBAL_REGISTRY.paths(...)`, `openat2`'s `how` read, `chdir.rs`, `execve.rs`, `socket.rs`) to use `try_guest_entry` / explicit `EFAULT` suppression so unmapped pointers return `-EFAULT` instead of SIGKILLing the process group.
  3. Fix `socket.rs` bugs:
     - Reject partial reads (`bytes.len() < expected`) with `EFAULT` (eliminating the `family_bytes[1]` tracer panic and silent `sun_path` truncation).
     - Validate `(addrlen as i32) < 0` or `addrlen > sizeof(sockaddr_un)` (110) with `EINVAL` rather than clamping.
     - On `bind`, verify `sockfd` is a valid `AF_UNIX` socket (or avoid committing VFS mutations on already-existing targets / non-UNIX sockets) before mutating upper dirs.
  4. Extend `AF_UNIX` virtualization:
     - Trace and virtualize destination `sockaddr_un` in `sendto`, `sendmsg`, and `sendmmsg` (connectionless `SOCK_DGRAM` such as `/dev/log` and `$NOTIFY_SOCKET`).
     - Trace `getsockname`, `getpeername`, `accept`, `accept4`, `recvfrom`, `recvmsg`, and `recvmmsg` at exit stop to reverse-map returned host `sun_path` back to guest paths and track `SCM_RIGHTS` received FDs where resolvable.

---

### Step 4 (Action) — Trace clone3, fix forked scratch aliasing, and handle non-leader thread execve

- **Affected files:** `src/tracer/seccomp.rs`, `src/tracer/handle/mod.rs`, `src/tracer/handle/clone.rs`, `src/tracer/handle/execve.rs`, `src/tracer/handle/close.rs`, `src/tracer/process_env.rs`, `src/tracer/hypervisor.rs`.
- **Changes:**
  1. Add `Sysnr::clone3` (and `fork`/`vfork` on x86_64 so clone flags are always explicitly known) to `SECCOMP_TRACE_SYSCALLS` and `handle/mod.rs`. On `clone3` entry, read `clone_args.flags` (`u64` at offset `0` of `args[0]`, guarding bad pointer with `EFAULT` / letting kernel reject invalid `size`) into `thread.work.pending.clone_flags`.
  2. Fix `clone.rs:85-90` dead scratch-area code and decouple `CLONE_VM`, `CLONE_FS`, `CLONE_FILES`, and `CLONE_THREAD`:
     - Split `ProcessEnvironment` sub-resources into independently shareable `Shared<...>` pieces (share `scratch_area` iff `CLONE_VM` / `vfork`, `cwd` iff `CLONE_FS`, `fd_table` iff `CLONE_FILES`, and `tgid`/identity iff `CLONE_THREAD`), so:
       - Normal `fork()` gets a fresh `TracerScratchArea::new(orig)` (no cross-process allocator exhaustion).
       - `vfork()` / `clone(CLONE_VM)` without `CLONE_THREAD` shares `scratch_area` cleanly without duplicate `mmap` injection.
       - `clone(CLONE_FILES)` / `clone(CLONE_FS)` without `CLONE_THREAD` shares FD/CWD state properly.
       - `close_range(..., CLOSE_RANGE_UNSHARE)` clones the calling thread's `fd_table` into a fresh `Shared` instead of mutating sibling threads' FD tables.
  3. Fix `execve()` from a non-leader thread: in `hypervisor.rs` `PTRACE_EVENT_EXEC`, call `ptrace::getevent(pid)` to retrieve the former TID `old_tid`. If `old_tid != pid` (non-leader exec), move `old_tid`'s `TracedThread` (which holds `work.current_syscall` and `env`) onto `pid` (TGID), reap/remove all other threads with the same `tgid`, and proceed with `exec_event_stop`.

---

### Step 5 (Action) — Fix exit_group root status, error reaping, signals, and group-stop state machine

- **Affected files:** `src/tracer/hypervisor.rs`, `src/tracer/thread.rs`, `src/tracer/handle/clone.rs`.
- **Changes:**
  1. Fix `exit_group` status recording (`hypervisor.rs:965-972`): only record `roots[root_idx].exit_status` when `self.root_index.contains_key(&Pid::from_raw(thread.tgid))` (i.e. it is actually a root process, not a child process), and mask `((status & 0xff) as u32) << 8`.
  2. Fix `dispatch_wait_status` error paths (`hypervisor.rs:1002-1055`):
     - On `EIO`, re-insert `thread` into `self.threads` when `ptrace::syscall` succeeds so the tracee is never orphaned.
     - On fatal error kill, re-insert `pid` into `self.threads` after sending `SIGKILL` (or reap it) so no zombie leaks and `roots[idx].exit_status` accurately records `SIGKILL` instead of defaulting to `0`.
  3. Fix `sigstop_suppression`: only set `child_thread.work.pending.sigstop_suppression = true` when `!seccomp_mode` (legacy `PTRACE_TRACEME`). In SEIZE mode (`seccomp_mode == true`), new children stop with `PTRACE_EVENT_STOP` (`SIGTRAP`), so real `SIGSTOP` signals are delivered faithfully.
  4. Fix group-stop / `PTRACE_LISTEN` state machine (`thread.rs:95-131, 269-302`, `hypervisor.rs:1126-1188`):
     - On `PTRACE_EVENT_STOP` with `SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU`: set `in_group_stop = true` and return `ThreadAction::Resume` (not `ThreadAction::Signal(signal)`!) so `resume()` issues `PTRACE_LISTEN` without re-delivering the signal.
     - On `PTRACE_EVENT_STOP` with `SIGTRAP` (wake from group-stop on `SIGCONT`) or `Stopped(_, SIGCONT)`: clear `in_group_stop = false`.
  5. Stop unconditionally swallowing `Stopped(_, SIGTRAP)` and `Stopped(_, SIGSYS)`: queue them into `pending.signals` for guest delivery (Mirage uses `PTRACE_O_TRACESYSGOOD` for syscall traps and never uses `SECCOMP_RET_TRAP`, so both are real guest signals).
  6. Only call `close_readdir_sessions_for_tgid(thread.tgid)` when no other thread with `t.tgid == thread.tgid` remains in `self.threads`.
  7. Remove dead/unreachable `pending_children` or wire it properly if needed (and clean up unused `cwd_dirty` / `fd_dirty` / `fd_dirty_ranges`).

---

### Step 6 (Action) — Fix O_NOFOLLOW, AT_SYMLINK_NOFOLLOW, AT_EMPTY_PATH, O_PATH, O_TMPFILE, and openat2

- **Affected files:** `src/tracer/handle/path.rs`, `src/tracer/handle/auto_resolve.rs`, `src/tracer/handle/open.rs`, `src/tracer/handle/link.rs`, `src/tracer/handle/execve.rs`, `src/tracer/handle/stat.rs`, `src/tracer/handle/fd.rs`, `src/tracer/handle/mod.rs`.
- **Changes:**
  1. Check `O_NOFOLLOW` in `get_links_override` for `open`, `openat`, and `openat2` (`open_how.flags`): resolve with `Links::Stop` when `O_NOFOLLOW` is set so `open(symlink, O_NOFOLLOW)` yields `ELOOP` and `open(symlink, O_PATH | O_NOFOLLOW)` opens the symlink itself.
  2. Add `"at_flags"` (`fchownat`) and `"faccessat_flags"` (`faccessat2`) to `NOFOLLOW_COLLECTIONS` in `path.rs`.
  3. Change `mkdir` in `auto_resolve.rs` from `Links::Follow` to `Links::Stop` (matching `mkdirat` and Linux `EEXIST` on dangling symlinks).
  4. Fix `open` intent detection: when `flags & O_PATH != 0` or `flags & O_ACCMODE == 3`, force `Intent::Read` (never `EROFS` or CoW copy-up). For `O_CREAT | O_EXCL` on an existing lower-layer file, avoid copying up before returning `EEXIST`. For `O_WRONLY`/`O_RDWR` on a virtual ancestor directory, return `EISDIR` instead of `EROFS`/`EBUSY`.
  5. Fix `O_TMPFILE` FD tracking: do not record the directory path as the file's `fd_paths` entry (tag it as an unlinked tmpfile entry with its mount/RO bit) so `ftruncate`/`fchmod`/`fallocate` on an `O_TMPFILE` created in a mount root never return `EBUSY`.
  6. Handle `AT_EMPTY_PATH` consistently across `newfstatat`, `statx`, `fchownat`, `linkat`, and `execveat`:
     - For `newfstatat`/`statx` on synthetic FDs with `AT_EMPTY_PATH` and empty path, dispatch to the synthetic stat / statx helper instead of falling through to kernel `EBADF`.
     - For `fchownat(fd, "", uid, gid, AT_EMPTY_PATH)`, enforce RO/virtual checks and suppress/mock cleanly (returning `EBADF` for invalid FDs).
     - For `linkat(olddirfd, "", ..., AT_EMPTY_PATH)` and `execveat(dirfd, "", ..., AT_EMPTY_PATH)`, preserve the original FD when operating on `O_TMPFILE`/`memfd`/unlinked FDs (do not rewrite `dirfd` to `AT_FDCWD` with a non-existent path string); also honor `AT_SYMLINK_NOFOLLOW` in `execveat` (`ELOOP`).
  7. Implement `openat2` `open_how.resolve` semantics: read the full `open_how` struct (`flags`, `mode`, `resolve`) via `try_guest_entry`, enforce `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS`, `RESOLVE_NO_XDEV`, `RESOLVE_BENEATH`, and `RESOLVE_IN_ROOT` in VFS resolution, and clear/adjust the kernel-side `how.resolve` in scratch memory when rewriting a relative guest path to an absolute host path so the host kernel does not falsely reject valid calls with `EXDEV`/`ENOENT`.

---

### Step 7 (Action) — Fix Linux path resolution, chdir/getcwd, and procfs magic links

- **Affected files:** `src/tracer/vfs/mod.rs`, `src/tracer/vfs/resolve.rs`, `src/tracer/handle/path.rs`, `src/tracer/handle/chdir.rs`, `src/tracer/handle/getcwd.rs`, `src/tracer/handle/open.rs`.
- **Changes:**
  1. **Trailing slashes:** Track `has_trailing_slash` before normalization:
     - Require the resolved target to be a directory (`ENOTDIR` on regular files/non-dirs; `EISDIR` on `open("new/", O_CREAT)`).
     - Force symlink dereferencing on the final component even under `Links::Stop` (`lstat("sym_to_dir/")`, `readlink("sym/")` -> `EINVAL`).
     - Reject `unlink("file/")` (`ENOTDIR`) and `rmdir("dir/.")` (`EINVAL`).
  2. **Left-to-right `..` resolution:** Stop collapsing `x/..` lexically before component walking in `VFS::resolve` (and symlink expansion): walk components left-to-right, expanding symlinks *before* applying a following `..`, and validating that every intermediate component exists (`ENOENT`) and is a directory (`ENOTDIR`).
  3. **Symlink & path length limits:** Remove `MAX_DEPTH = 255` counted across symlink restarts (enforce Linux's `MAXSYMLINKS = 40` solely on symlink hops); validate raw syscall pathname length against `PATH_MAX` (4096) *before* joining with `cwd` rather than rejecting valid relative paths when `cwd + rel > 4096`.
  4. **Empty paths:** Return `ENOENT` on empty path `""` in `VFS::resolve`, `resolve_guest_path`, `rename`, `link`, and `execveat` whenever `AT_EMPTY_PATH` is not set.
  5. **`chdir`, `getcwd` & symlinked `cwd`/`dirfd`:**
     - Return the canonical resolved `guest_path` (with symlinks expanded) from `VFS::resolve` so `chdir("/mnt/link")` stores `"/mnt/real/dir"` in `env.cwd` (and `openat` stores canonical dir paths for dirfds), making `getcwd()` and relative `..` lookups match Linux.
     - Remove the raw-path `chdir::virtual_ancestor_entry` bypass that unconditionally suppressed `chdir("/")`; handle virtual ancestors after canonical VFS resolution. Also fix `path.rs:410` so `Intent::Mkdir` can never overwrite `env.cwd`.
     - Handle `getcwd` at **entry** (suppress with `env.cwd` after validating CWD still exists in VFS — returning `ENOENT` if the lower CWD was whiteouted!) so a guest-sized buffer never falsely fails with kernel `ERANGE` when `host_cwd` is longer than `guest_cwd`, and raw `host_cwd` bytes are never written to guest memory on `ERANGE`.
  6. **`/proc` magic links & `readlink`:**
     - Match `thread.tgid` (in addition to `thread.pid`), `/proc/thread-self/...`, and `/proc/<tgid>/task/<tid>/...` in `resolve_guest_path` and `proc_magic_link_guest_path`.
     - Normalize `.` segments before matching `/proc/<pid>/fd/N` so `/proc/self/./fd/N` cannot bypass magic-link translation.
     - Return guest path for `readlink("/proc/self/fd/<synthetic_fd>")` and `-EINVAL` (not `Ok(0)`) for `readlink`/`readlinkat` on virtual ancestor directories or empty-path synthetic FDs.

---

### Step 8 (Experiment) — Compare kernel-backed vs. virtual synthetic FDs and O_CLOEXEC synchronization

- **Hypothesis:** Backing virtual ancestor directory FDs with a real kernel FD opened on Mirage's read-only empty directory (instead of suppressing `openat` and fabricating a virtual FD number) eliminates FD number collisions with pipes/sockets/memfds, gives kernel-accurate `dup`/`dup2`/`dup3`/`fcntl`/`fchdir`/`close`/`close_range`/`O_CLOEXEC` semantics for free, and only requires keeping `fd_paths` + `synthetic_fds` in sync on `execve` (via `cloexec_fds` or `/proc/<pid>/fd` reconciliation).
- **Falsifier:** Kernel-backed empty-dir FDs fail or diverge on any of: `fchdir` + subsequent `getcwd`/relative `openat`, `openat(synth_fd, "child")` when kernel sees empty dir, `O_WRONLY` (`EISDIR`), `dup2(synth_fd, real_fd)` closing `real_fd`, `fcntl(F_GETFD/F_SETFD/F_GETFL/F_SETFL)`, `O_CLOEXEC` across `execve`, Android/Termux permissions, or `lseek` on `dup`'d dir FDs.
- **Competing Variants:**
  1. **Variant A (Kernel-backed empty-dir FD + `cloexec_fds` tracking):** Rewrite `open`/`openat`/`openat2` of virtual ancestors to Mirage's read-only empty directory so the kernel allocates and manages the real FD; track `synthetic_fds` + `cloexec_fds` (updated on `open`/`dup3`/`fcntl(F_SETFD)`/`close_range`, pruned on `execve`) and share readdir state via `Arc<Mutex<ReaddirSession>>` (open file description semantics across `dup`).
  2. **Variant B (Pure virtual synthetic FDs + `/proc/<pid>/fd` probing):** Keep suppressed synthetic FDs, probe `/proc/<pid>/fd` to find the lowest truly unused kernel FD starting from `0`, emulate `fcntl(F_GETFD/F_SETFD/F_GETFL/F_SETFL)` and `fchdir`, inject `close(real_fd)` on `dup2(synth, real)`, and track `cloexec_fds` in `ProcessEnvironment`.
- **Probe:** Prototype both variants on a small uncommitted branch against a targeted E2E matrix: `opendir("/virtual")` + `pipe()`/`socket()` FD collision test, `dup2(synth, pipe_fd)` EOF check, `fcntl(F_GETFD/F_SETFD)` + `execve` ghost-FD test, `fchdir(synth_fd)` + `openat(synth_fd, ...)`, and `dup(dirfd)` shared `readdir` offset.
- **Result (Variant A promoted → Step 9):** Empirical probe against Linux `open(0o555 EMPTY_MOUNT_DIR)` verified zero falsifiers: kernel allocates lowest unused FD from 0 (impossible to collide with `pipe()`/`socket()`/`memfd`, even under concurrent `CLONE_FILES` threads), `dup2(synth_fd, pipe_w)` atomically closes `pipe_w` and delivers EOF on `pipe_r`, `fcntl(F_GETFD/F_SETFD/F_GETFL/F_SETFL)` and `O_CLOEXEC` across `execve` work natively, `fchdir(synth_fd)` succeeds on `0o555` empty dir, double-`close` returns `EBADF`, and `/proc/self/fd/<synth>` exists natively for `readlink` rewriting. Variant B would still race with `CLONE_FILES` non-path FD allocations, require syscall injection for `dup2(synth, real)`, and emulate `fcntl`/`fchdir` flags in userspace. **Verdict:** Promote **Variant A** (kernel-backed `0o555` `EMPTY_MOUNT_DIR` FDs + `cloexec_fds` tracking + `/proc/<pid>/fd` execve reconciliation + `Arc<Mutex<Option<ReaddirSession>>>` shared open file descriptions in `FdTable`).

---

### Step 9 (Action) — Implement chosen synthetic FD and O_CLOEXEC architecture

- **Affected files:** `src/tracer/process_env.rs`, `src/tracer/work_state.rs`, `src/tracer/vfs/{mod,resolve,readdir}.rs`, `src/tracer/handle/{open,dup,close,chdir,execve,path,dir,stat,mod}.rs`.
- **Changes:** *(Promoted Variant A from Step 8 Experiment)*
  - Back virtual ancestor directory opens (`open`/`openat`/`openat2`) with a real kernel FD opened on Mirage's `0o555` `EMPTY_MOUNT_DIR` (rewriting the path argument instead of suppressing `open`), tagging the returned FD in `synthetic_fds` at `open::track_exit` — eliminating FD collisions with pipes/sockets/memfds and delegating FD allocation (from 0 up), `dup`/`dup2`/`dup3`, `fcntl(F_GETFD/F_SETFD/F_GETFL/F_SETFL)`, `fchdir`, `close`, and `O_CLOEXEC` to the kernel natively. Guard `O_TMPFILE` on virtual ancestors with `EROFS`.
  - Track `cloexec_fds: HashSet<u64>` in `FdTable` across `open`/`openat`/`openat2` (`O_CLOEXEC`), `dup3` (`O_CLOEXEC`), `fcntl(F_DUPFD_CLOEXEC | F_SETFD)`, and `close_range(CLOSE_RANGE_CLOEXEC)`, and prune all closed FDs from `fd_paths`, `synthetic_fds`, `cloexec_fds`, `dir_sessions`, and `uts` pending writes at `PTRACE_EVENT_EXEC` (with `/proc/<pid>/fd` belt-and-suspenders reconciliation when readable).
  - Replace `(tgid, fd)`-keyed `VFS.readdir_sessions` with per-FD `Arc<Mutex<Option<ReaddirSession>>>` open-file-description handles in `FdTable::dir_sessions`, cloned across `dup`/`dup2`/`dup3`/`F_DUPFD*` and `fork()` so duplicated directory FDs share read offset and seek position as POSIX requires (and automatically free on last close).
  - Clean up `fd_paths`/`synthetic_fds`/`cloexec_fds`/`dir_sessions`/`uts` in `close::cleanup_exit` whenever `syscall.result != Err(Errno::EBADF)` (including `EIO`/`EINTR`, where Linux still closes the FD).

---

### Step 10 (Experiment) — Compare overlay workdir staging and whiteout escaping for NAME_MAX and .wh. collisions

- **Hypothesis:** Moving atomic staging files into a dedicated per-overlay `workdir` (matching Linux kernel overlayfs) with short fixed names (`.s.<id>`) eliminates staging `ENAMETOOLONG` for 234–255 byte guest filenames with zero overhead, while either prefix-escaping or xattr-tagging resolves literal `.wh.*` guest filename collisions cleanly.
- **Falsifier:** Moving staging to a sibling `workdir` breaks atomic `rename` (`EXDEV` when `workdir` is on a different mount than `upper`), fails on Android/Termux FUSE filesystems, or `.wh.` escaping breaks existing overlay compatibility/tests or `NAME_MAX` for 252–255 byte names.
- **Competing Variants:**
  1. **Variant A (Same-FS `workdir` + short staging names + `.wh.` escaping):** Require/create `workdir` inside/alongside `upper` on the same filesystem for `.s.<id>` staging; escape literal guest `.wh.*` filenames (or encode with hash fallback for names > 251 bytes).
  2. **Variant B (In-directory short staging names `.m<hex>` + user xattr whiteouts where supported / `.wh.` fallback):** Use short 10-byte staging names directly in the target directory (never `EXDEV`, supports up to 255-byte final names); test whether `user.mirage.whiteout` / `user.mirage.opaque` xattrs work across ext4/tmpfs/Android FUSE vs. escaped `.wh.` markers.
- **Probe:** Benchmark and test both variants with 255-byte filenames (copy-up, rename, unlink, mkdir), literal `.wh.foo` and `.wh..wh..opq` guest files, and verify `xattr` support on tmpfs/ext4/musl.
- **Result (Hybrid Variant B promoted → Step 11):** Probed `tmpfs` (`/tmp`) and workspace FS: old staging `.mirage_staging.<240B>.<id>` and `.wh.<252B>` both fail `ENAMETOOLONG`, while fixed-length in-directory staging `.mirage_s.<16-hex>` (26 B) succeeds for full 255-byte `NAME_MAX` names with zero `EXDEV` risk even when `work: None` (no sibling workdir required). While `user.*` xattrs work on local ext4/tmpfs, they are unavailable (`EOPNOTSUPP`) on Android/Termux FUSE/sdcardfs and cannot attach to non-existent upper entries. **Verdict:** Promote **in-directory short staging `.mirage_s.<16-hex>`** + **hybrid whiteout/escaping**: standard `.wh.<name>` for `len <= 251` (100% OCI/test backward compatible), hash-indexed `.wh..wh.h.<16-hex>` (26 B, storing raw target name bytes inside the file) for `252..=255`-byte names or `.wh..opq`/`.wh.h.*` targets, and `.mirage_e.<name>` escaping in upper/frozen layers for literal guest filenames starting with `.wh.` or `.mirage_`.

---

### Step 11 (Action) — Overhaul overlay whiteouts and unlink/unlinkat/rmdir semantics

- **Affected files:** `src/tracer/vfs/{filesystem,ops,masking}.rs`, `src/tracer/handle/{path,rmdir,auto_resolve,mod}.rs`.
- **Changes:**
  1. **Fold in the staging/whiteout naming scheme promoted from Step 10 Experiment** (fixing `NAME_MAX` 234–255 byte names and literal `.wh.*`/`.mirage_*` guest filename collisions).
  2. **Eliminate pre-syscall whiteout resurrection (`filesystem.rs`, `ops.rs`, `path.rs`):**
     - Do **not** pre-create 0-byte files (`CreateFile`) or directories (`CreateDir`) before the kernel runs the syscall.
     - Distinguish **creating** intents (`open(O_CREAT)`, `mkdir`, `symlink`, `link`, `mknod`, `bind`) from **existing-target** write intents (`open(O_WRONLY)` without `O_CREAT`, `chmod`, `chown`, `truncate`, `utime*`, `*xattr`):
       - Non-creating writes on a whiteouted name return `ENOENT`.
       - Creating syscalls remove `.wh.<name>` (or convert it atomically — with `.wh..wh..opq` created atomically for `mkdir` resurrection) so `O_CREAT | O_EXCL`, `mkdir`, `symlink`, `link`, `mknod`, and `bind` all succeed cleanly on deleted names and fail `EEXIST` only when the entry logically exists.
  3. **Fix `unlink` / `unlinkat` / `rmdir` (`filesystem.rs`, `ops.rs`, `rmdir.rs`, `path.rs`, `handle/mod.rs`):**
     - Separate `DeleteFile` (`unlink`, `unlinkat` without `AT_REMOVEDIR`) from `DeleteDir` (`rmdir`, `unlinkat` with `AT_REMOVEDIR`) in `auto_resolve.rs` / `Intent`.
     - Validate file type (`unlink(dir) => EISDIR`, `rmdir(non-dir) => ENOTDIR`) and merged-directory emptiness (`rmdir(non-empty) => ENOTEMPTY`, honoring frozen-layer whiteouts/opaque markers in `lower_has_unwhiteouted_entry`) **before** committing any `.wh.<name>` or deleting inner whiteouts.
     - For upper+lower entries, commit `.wh.<name>` only *after* upper removal succeeds (never leave an orphaned whiteout on a failed `EISDIR`/`ENOTEMPTY`/`EINVAL`).
     - Fix `rmdir_virtual` to resolve with `Links::Stop` (never follow trailing symlink to dir -> `ENOTDIR`), preserve real OS errnos instead of `io::ErrorKind::Other`, commit parent dir mutations before creating whiteout, and ensure deep lower-only `unlink("/mnt/a/b/file")` creates all missing upper ancestors (and fix stacked multi-upper parent target).
     - Return `EROFS` (not `EACCES`) on RO overlay deletes; check `symlink_metadata().is_ok()` (not `.exists()`) when deciding whether deleting an upper entry shadows a lower dangling symlink; fix frozen-layer whiteout resurrection (`is_opaque: true`) and traversal floor blocking.

---

### Step 12 (Action) — Overhaul VFS::rename and renameat2 flag semantics

- **Affected files:** `src/tracer/vfs/ops.rs`, `src/tracer/handle/rename.rs`, `src/tracer/process_env.rs`.
- **Changes:**
  1. **Validate `renameat2` `flags` (`args[4]`):** Implement `RENAME_NOREPLACE` (`EEXIST` when target exists), `RENAME_EXCHANGE` (atomic swap across upper/lower layers, `ENOENT` if either missing), and `RENAME_WHITEOUT` / invalid-flag `EINVAL` (including invalid combinations like `RENAME_NOREPLACE | RENAME_EXCHANGE`).
  2. **Validate before mutating:** Check source existence (`ENOENT`), self-rename (`source == target` -> no-op `Ok(())`), mount equality (`EXDEV`), RO source (`EROFS`/`EXDEV`), file-vs-dir compatibility (`EISDIR`/`ENOTDIR`), target dir emptiness (`ENOTEMPTY`), and ancestor cycle (`EINVAL`) **before** removing or altering target.
  3. **Fix merged/lower directory rename:** Materialize all visible (non-whiteouted) lower+upper entries into the new upper directory, mark it opaque (`.wh..wh..opq`), preserve symlinks, FIFOs, sockets, permissions, xattrs, and timestamps (fixing `copy_dir_recursive`), remove the old upper dir, and whiteout the old name if it existed in lower.
  4. **Keep open FDs and `cwd` coherent:** Update `env.fd_paths` and `env.cwd` (including descendant paths under a renamed directory) after a successful rename.

---

### Step 13 (Action) — Overhaul CoW copy-up, hard-link preservation, inode stability, and mount-root/file-bind semantics

- **Affected files:** `src/tracer/vfs/{mod,ops,filesystem,mount,resolve,readdir}.rs`, `src/tracer/handle/{link,mknod,fd}.rs`.
- **Changes:**
  1. **Non-regular file copy-up (`ops.rs`):** Handle `S_IFIFO`, `S_IFSOCK`, and `S_IFCHR`/`S_IFBLK` via `mknod`/node creation without calling `fs::copy` (eliminating FIFO hypervisor deadlock, socket `ENXIO`, and device-node corruption).
  2. **Metadata-faithful copy-up (`ops.rs`):** Set `atime`/`mtime` *before* `fs::set_permissions` (so `0444`/`0400` lower files keep their timestamps), handle `0000` lower files cleanly, and copy up xattrs, symlink timestamps, and directory modes/timestamps/sticky/setgid bits (`CreateDir` carries source metadata when copying up an existing lower dir).
  3. **Hard-link preservation & CoW inode stability (`vfs/mod.rs`, `ops.rs`, `link.rs`):**
     - Copy up `src_guest` before `link`/`linkat` on an overlay lower file (preventing lower-layer corruption and spurious `EXDEV`), and enforce cross-mount `EXDEV` for `link`/`linkat`.
     - Track a lower-origin index `(lower_dev, lower_ino) -> upper_host_path` for `nlink > 1` lower files so pre-existing hard links in the lower layer (`lower/a` and `lower/b`) link to the same upper inode on copy-up (`overlayfs index=on` parity).
     - Alias `(upper_dev, upper_ino) -> existing_guest_ino` in `inode_map` on copy-up so a file's `st_ino` stays stable across first write.
  4. **Mount-root, `mknod`, and file-bind fixes (`filesystem.rs`, `resolve.rs`, `mount.rs`, `readdir.rs`, `fd.rs`):**
     - Enforce `AccessMode::ReadOnly` (`EROFS`) on RO overlay and `EmptyFilesystem` mount roots (`sub_components.is_empty()`); fix unmounted virtual ancestor write escape (`resolve.rs:337-374`).
     - Avoid pre-copying up lower files on `mknod` when the target already exists (`EEXIST`).
     - Fix file bind mounts: emit actual `d_type` (`DT_REG`/etc.) and bound file's `d_ino` in parent `readdir` (even when shadowing an existing host entry), fix `resolve_simple` `ENOTDIR` for non-dir bind mounts (FIFOs/sockets/devices), and allow `ftruncate`/`fchmod`/`fallocate`/`fsetxattr`/`futimens` on open FDs to RW file bind mounts (not `EBUSY`).
     - Ignore shadowed older mounts in `is_ancestor_of_mount`, `has_writable_mount_below`, and `readdir` mount-point injection, and gate `mkdir` on parent mount writability rather than `has_writable_mount_below`.

---

### Step 14 (Experiment) — Compare CoW strategies for metadata mutations on O_RDONLY lower-layer FDs

- **Hypothesis:** When a guest opens a lower-layer overlay file `O_RDONLY` and later invokes `fchmod`, `fsetxattr`, `fremovexattr`, `utimensat(fd, NULL, ...)`, or `futimesat(fd, NULL, ...)`, copying up the file to upper and redirecting the metadata operation to the upper copy preserves lower-layer immutability while matching Linux overlayfs behavior — including when the file was unlinked while open.
- **Falsifier:** Redirecting to upper fails on open-but-unlinked FDs (where `fd_paths[fd]` is now whiteouted/deleted), breaks `fstat(fd)` coherency on the already-open FD, or fails on `fchmod` with `O_PATH` FDs (`EBADF`).
- **Competing Variants:**
  1. **Variant A (Copy-up + rewrite syscall to path-based upper equivalent):** Copy up `lower -> upper`, rewrite `fchmod(fd, mode)` -> `fchmodat(AT_FDCWD, upper_path, mode)` (and similarly for `fsetxattr`/`fremovexattr`/`utimensat`), plus track per-FD "was opened on writable mount" state so open-but-unlinked FDs don't fail `is_read_only()` with `ENOENT`.
  2. **Variant B (Copy-up + tracer-side metadata apply & suppress):** Copy up `lower -> upper`, apply `chmod`/`setxattr`/`removexattr`/`utimensat` directly on `upper_path` from the tracer (returning exact kernel errno on failure), and suppress the guest syscall; handle open-but-unlinked lower FDs cleanly.
- **Probe:** Prototype Variants A and B against E2E tests covering: `open(lower, O_RDONLY)` + `fchmod`/`fsetxattr`/`fremovexattr`/`futimens` (verifying host lower untouched & guest `stat` reflects change), `open(upper, O_RDWR)` + `unlink` + `ftruncate`/`fchmod`, and `fchown(-1, 0, 0)` -> `EBADF`.
- **Result (Variant A promoted → Step 15):** Probed Linux FD metadata semantics directly on host: (1) `O_PATH` FDs return `EBADF` for `fchmod`, `fchown`, `fsetxattr`, and `utimensat(fd, NULL, ...)` (so tracking `opath_fds` in `FdTable` catches `O_PATH` in O(1) before copy-up); (2) `utimensat(fd, NULL, ..., flags)` rejects any non-zero `flags` (including `AT_SYMLINK_NOFOLLOW`) with `EINVAL`, so Variant A must validate `flags == 0` before rewriting to `utimensat(AT_FDCWD, upper_path, times, AT_SYMLINK_NOFOLLOW)`; (3) Variant A avoids tracer-side marshaling of guest `timespec`/`timeval`/64 KiB xattr buffers while letting the kernel enforce exact `EFAULT`/`EINVAL`/`E2BIG`/`ERANGE`/`ENODATA` semantics across both x86_64 and aarch64 (`fchmod`→`fchmodat`, `fsetxattr`→`lsetxattr`, `fremovexattr`→`lremovexattr`, `utimensat`→`utimensat`, `futimesat`→`futimesat`), and pairing it with `FdTable::copied_up_host` keeps `fstat`/`statx`/`fgetxattr`/`flistxattr` coherent with the copied-up upper inode, while `FdTable::writable_mount_fds` fixes open-but-unlinked upper FDs without `ENOENT`. **Verdict:** Promote **Variant A** (copy-up + rewrite to upper path syscall + `opath_fds`/`writable_mount_fds`/`lower_overlay_fds`/`copied_up_host` FD tracking).

---

### Step 15 (Action) — Implement lower-FD CoW protection and virtualized access/faccessat checks

- **Affected files:** `src/tracer/handle/fd.rs`, `src/tracer/handle/path.rs`, `src/tracer/process_env.rs`, `src/tracer/vfs/mount.rs`.
- **Changes:**
  1. Implement the lower-layer FD CoW strategy promoted from Step 14 Experiment so `fchmod`, `fsetxattr`, `fremovexattr`, `utimensat(fd, NULL, ...)`, and `futimesat(fd, NULL, ...)` never mutate a lower-layer host file.
  2. Fix open-but-unlinked FDs (`fd.rs:146-165`): record mount writability on the FD entry at `open` time so `ftruncate`/`fchmod`/`fallocate` on an unlinked writable-overlay FD succeed instead of failing `ENOENT`.
  3. Fix `fchown` (`fd.rs:155-159`): validate FD existence so `fchown(-1, 0, 0)` returns `EBADF` instead of `Ok(0)`.
  4. Fix `access` / `faccessat` / `faccessat2` (`path.rs:336-367`):
     - Evaluate permissions (`R_OK`/`W_OK`/`X_OK`) using `env.virtual_identity` (`ruid`/`rgid` by default, `euid`/`egid` when `AT_EACCESS` is set, respecting virtual root `uid == 0` semantics) and VFS mount writability (so `W_OK` on a writable overlay's host-RO lower file succeeds, `W_OK` on an RO mount returns `EROFS`, and virtual ancestors validate `mode` bits instead of returning `ENOENT`/`EBUSY` or accepting `0xFF`).

---

### Step 16 (Experiment) — Compare full fingerprinting vs. mutation-driven invalidation for VFS ResolutionCache

- **Hypothesis:** Fixing `ResolutionCache` to record complete non-empty fingerprints (including upper/whiteout/opaque non-existence and `(dev, ino, ctime, mtime, mode)` instead of the `(0, 0)` mtime sentinel) AND invalidating on every mutating VFS operation (including suppressed `rename`/`rmdir` and `push_mount`) eliminates all stale-cache bugs — and we should measure whether full fingerprinting is still faster than a simpler directory-mtime / mutation-driven cache on `tar_stress`.
- **Falsifier:** Full stat-based fingerprinting of upper + `.wh.*` + `.wh..wh..opq` + lower on every cache lookup costs more syscalls than uncached resolution on `tar_stress`, OR mutation-only invalidation misses external host modifications required by embedders.
- **Competing Variants:**
  1. **Variant A (Complete `ResolutionFingerprint` + complete mutation invalidation):** Replace `(sec, nsec)` `(0, 0)` sentinel with `Option<FileStamp { dev, ino, ctime, mtime, mode }>`, record every probed upper, whiteout, opaque, and lower path (never cache entries with empty fingerprints), and call `clear_cache()` unconditionally in `VFS::rename`, `VFS::rmdir_virtual`, `VFS::push_mount`, and on partial `VFS::commit` errors (plus fix `handle/mod.rs` exit hook).
  2. **Variant B (Directory-level `ctime`/`mtime` fingerprint + mutation invalidation):** Fingerprint only the parent directories touched along each layer (`upper_dir`, `lower_dir`) instead of every individual `.wh.*`/target probe, plus unconditional mutation invalidation.
- **Probe:** Run unit/E2E cache-coherency tests (negative lookup followed by external file/symlink creation, upper/whiteout creation over cached lower read, epoch `0.0` mtime file deletion, suppressed upper `rename` over lower/negative target) and benchmark both variants on `tar_stress`.
- **Result (Variant B promoted → Step 17):** Empirically benchmarked and verified on Linux: (1) `Option<FileStamp { dev, ino, ctime, ctime_nsec, mtime, mtime_nsec, mode }>` eliminates the `(0, 0)` epoch `0.0` sentinel collision and catches `chmod`/inode-swap mutations; (2) directory-level `ctime`/`mtime` stamps on touched layer directories (`upper_dir`/`lower_dir`, deduplicated) + target `Option<FileStamp>` detect 100% of external upper file, `.wh.*` whiteout, `.wh..wh..opq` opaque marker, and negative-lookup creations while cutting depth-4 overlay cache-hit `lstat` work by **4.30×** (6 `lstat`s / 98.0 ms vs. 24 `lstat`s / 421.3 ms per 10k validations); (3) refusing to insert/serve empty fingerprints plus unconditional `clear_cache()` on `push_mount`, partial `commit`/`commit_post` errors, `rename`, `rmdir_virtual`, and suppressed mutating syscalls closes all remaining invalidation holes. **Verdict:** Promote **Variant B** (directory-level `ctime`/`mtime` + target `Option<FileStamp>` + non-empty fingerprint requirement + complete mutation invalidation).

---

### Step 17 (Action) — Implement chosen VFS cache invalidation design

- **Affected files:** `src/tracer/vfs/{cache,resolve,filesystem,ops,mount}.rs`, `src/tracer/handle/mod.rs`.
- **Changes:** *(Promoted from Step 16 Experiment)*
  - Ensure suppressed mutating syscalls (`rename`, `renameat`, `renameat2`, `rmdir`) and `VFS::push_mount` / partial `VFS::commit` errors always invalidate affected cache entries.
  - Eliminate empty-fingerprint caching on negative lookups and virtual ancestors, eliminate epoch `0.0` sentinel collisions, and ensure overlay reads observe new upper/whiteout/opaque creations.

---

### Step 18 (Action) — Harden TracerScratchArea growth, concurrency, signal safety, and register restoration

- **Affected files:** `src/tracer/memory/scratch.rs`, `src/tracer/handle/scratch.rs`, `src/tracer/handle/{path,execve,mod}.rs`, `src/tracer/hypervisor.rs`.
- **Changes:**
  1. **Dynamic growth & anti-fragmentation (`memory/scratch.rs`):** Allow `TracerScratchArea` to grow (by injecting an additional `mmap` region sized to `max(DEFAULT_SIZE, aligned_req)` when an allocation doesn't fit, and coalescing/splitting freed spans instead of permanently locking 256-byte buckets) so large `execve` (`argv + envp` up to `ARG_MAX`) and 256+ concurrent blocked path syscalls never SIGKILL the process group.
  2. **Multi-thread `mmap_injection` synchronization (`handle/scratch.rs`, `hypervisor.rs`):**
     - When Thread B enters a path syscall while `env.pending_scratch_area == Some(thread_A.pid)`, do not fall into `ScratchAreaNotInitialized` (hold Thread B stopped until Thread A's injected `mmap` completes and resume it cleanly).
     - Clear `pending_scratch_area` if the injecting thread exits/dies (`Reap` / `EIO` / error kill).
  3. **Async-signal safety during `mmap_injection` (`handle/scratch.rs:161-195`):** Verify `syscall.nr == Sysnr::mmap` (and that PC matches the injected syscall site) before accepting the return value as the scratch base address; if an async signal handler ran first, let the signal handler's syscalls pass normally until `rt_sigreturn` returns to the injected `mmap`.
  4. **Restore rewritten syscall argument registers at syscall exit:** Save original argument register values in `CurrentSyscall` (or `PathRewrite`) and restore non-return argument registers at syscall exit so failed `execve` / path syscalls adhere strictly to the x86_64/aarch64 Linux syscall ABI.

---

### Step 19 (Experiment) — Probe VirtualizedLoader argv0 preservation across glibc, Alpine musl, and Android

- **Hypothesis:** Passing `--argv0 <orig_argv0>` to the virtualized dynamic linker (glibc `ld-linux` ≥ 2.33, musl `ld-musl` ≥ 1.2.3) preserves `argv[0]` for multi-call binaries (`busybox`, `sh`, `git`, `vim`, Python venvs) cleanly without touching guest stack memory, whereas loaders lacking `--argv0` (older musl / Android `linker64`) need either detection or an alternative mechanism.
- **Falsifier:** Alpine's `ld-musl` or host/Android loaders reject `--argv0` (failing with usage error / exit 127), or `--argv0` breaks `AT_EXECFN` / `/proc/self/exe` expectations of binaries like BusyBox or Python.
- **Competing Variants:**
  1. **Variant A (Loader `--argv0` probing/detection):** Inspect the loader binary or cache whether the resolved `PT_INTERP` supports `--argv0` (e.g., ELF string/version check or known glibc/musl loader rules), passing `[interp, "--argv0", orig_argv0, guest_bin, args...]` when supported and falling back gracefully otherwise.
  2. **Variant B (Post-`PTRACE_EVENT_EXEC` initial stack `argv[0]` rewrite):** Keep launching `[interp, guest_bin, args...]` and, when `orig_argv0 != guest_bin`, patch `argv[0]` on the new process's initial user stack (or auxv) at `PTRACE_EVENT_EXEC` before the first instruction of the loader runs — loader-agnostic across glibc, musl, and Android bionic.
- **Probe:** Test both variants against multi-call binaries (`busybox` invoked via `/bin/sh` / `ls` / custom symlink, and a test binary printing `argv[0]` and `/proc/self/exe`) on host glibc, Alpine minirootfs musl, and aarch64-musl QEMU.
- **Result (Variant A promoted → Step 20):** Empirically probed host glibc `ld-linux-x86-64.so.2` and Alpine minirootfs `ld-musl-x86_64.so.1` / `ld-musl-aarch64.so.1`: (1) both glibc and Alpine musl support `--argv0 <orig_argv0>` natively, including BusyBox multi-call applet dispatch (`ld-musl --argv0 sh busybox` → `argv0=sh`, `ld-musl --argv0 echo busybox hello` → `hello`); (2) binary marker inspection revealed a critical subtlety: glibc stores `b"\0--argv0\0"` while musl strips `--` before comparing `b"\0argv0\0"` (`dynlink.c`), whereas Android Bionic `linker64` carries neither. Caching `(dev, ino) -> supports_argv0` via `(contains(b"\0--argv0\0") || (contains(b"musl") && contains(b"\0argv0\0")))` detects glibc ≥ 2.33 and musl ≥ 1.2.3 cleanly without false positives on Android `linker64` and without fragile guest stack/auxv patching. **Verdict:** Promote **Variant A** (cached ELF marker detection passing `[loader, "--argv0", orig_argv0, guest_bin, args[1..]]` when supported, falling back to `[loader, guest_bin, args[1..]]` otherwise).

---

### Step 20 (Action) — Fix bootstrap, trampoline, in-guest closure env, and execve secondary fidelity

- **Affected files:** `src/tracer/bootstrap.rs`, `src/tracer/guest.rs`, `src/tracer/handle/execve.rs`, `src/tracer/work_state.rs`, `util/src/interp.rs`.
- **Changes:**
  1. **Eliminate >64 KiB trampoline payload pipe deadlock (`bootstrap.rs:1716-1790`):** Write the serialized payload to a `memfd_create` (with unlinked temp-file fallback, `lseek(0)` before spawn) instead of a blocking pipe, and propagate any write error cleanly instead of silently truncating.
  2. **Fix in-guest closure environment & FD safety (`bootstrap.rs`, `guest.rs`):**
     - Pass the constructed `envp` (from `Bootstrap::new_closure`: `keep_env`, `env_vars`, virtual `HOSTNAME`) to `posix_spawn` (and preserve `LD_LIBRARY_PATH` when spawning the guest trampoline) so in-guest closures see the configured environment instead of `envp = NULL`.
     - Create closure `env_fd`/`result_fd` with `O_CLOEXEC` and clear/restore `FD_CLOEXEC` inside `SPAWN_LOCK` alongside `inherit_fds` — fixing both the concurrent spawn FD leak and the broken temp-file fallback (`O_CLOEXEC` -> `EBADF`).
     - Apply `if mkdir && !host_workdir.exists() { create_dir_all }` in `Bootstrap::new_closure` (parity with `Bootstrap::new`).
  3. **Bootstrap hygiene (`bootstrap.rs`, `util/src/interp.rs`):**
     - Resolve `#!` shebangs through VFS in `Bootstrap::new` (matching `handle/execve.rs`) so root script commands use virtualized interpreters.
     - Replace `k.to_str().unwrap_or_else(|| panic!(...))` in `INFO` logging with `to_string_lossy()` (no host panic on non-UTF-8 env vars).
     - Fix `!self.seccomp` `sync_pipe_write` leak and add `WaitStatus::Exited` error reporting; wrap bootstrap pipe FDs in RAII `OwnedFd` guards so early `?` / `seize()` errors leak no FDs and kill/reap orphaned children.
     - Resolve `posix_spawn_file_actions_adddup2` 0/1/2 cycles/aliasing (dup conflicting sources to high scratch FDs first before dup2'ing onto 0/1/2).
     - Harden `read_elf_interp` (`util/src/interp.rs`): validate `phdr_entry_size >= 56`, cap `filesz` (`<= PATH_MAX`), and treat truncated/malformed ELFs as `Ok(None)` so the kernel returns `ENOEXEC` instead of crashing the tracer.
  4. **`execve` secondary fidelity (`handle/execve.rs`):**
     - Implement the `VirtualizedLoader` `argv[0]` preservation mechanism promoted from Step 19 Experiment.
     - Check execute permission (`+x` under virtual identity) on `#!` scripts and `VirtualizedLoader` ELF binaries before rewriting (`EACCES`).
     - Pass the original invoked symlink path as the script argument for `#!` scripts; fix 2+-hop symlink `final_bin_guest_path` tracking.
     - Do **not** fall back to host `PT_INTERP` (`ResolvedTarget::Direct`) when a guest `PT_INTERP` path fails VFS lookup with `ENOENT` (whiteouted/missing inside mounted rootfs -> return `ENOENT`).
     - Run `read_elf_interp` for `/proc/self/fd/N` exec too (not just shebang check).
     - Raise symlink hop cap to Linux's 40 returning `ResolvedTarget::Suppressed(Errno::ELOOP)` (never `bail!`), and clear `work.reified_proc_fds` on `execve` failure and on subsequent `execve` success.

---

### Step 21 (Action) — Harden seccomp BPF, cover missing syscall families, and fix rlimit/stat/chown virtualization

- **Affected files:** `src/tracer/seccomp.rs`, `src/registry/extra.rs`, `src/tracer/handle/{mod,auto_resolve,resource,stat,identity,fd,path}.rs`, `src/tracer/process_env.rs`, `src/tracer/vfs/mod.rs`.
- **Changes:**
  1. **Seccomp BPF hardening (`seccomp.rs`):**
     - Fail closed on non-native `AUDIT_ARCH` with `SECCOMP_RET_ERRNO | ENOSYS` (instead of `SECCOMP_RET_ALLOW`).
     - On x86_64, reject x32 ABI syscalls (`nr >= 0x4000_0000`) with `SECCOMP_RET_ERRNO | ENOSYS`.
     - Remove duplicate `mount`/`umount2` entries from `SECCOMP_TRACE_SYSCALLS` (already handled by prologue `RET_ERRNO(EPERM)`) and update the stale file header comment.
  2. **Block VFS-bypassing async/mount/LSM syscalls in BPF & trace `unshare`:**
     - Return `ENOSYS` for `io_uring_setup` (forces libuv/Node.js/RocksDB/liburing onto standard traced syscalls) and `landlock_create_ruleset` / `landlock_add_rule` / `landlock_restrict_self`.
     - Return `EPERM` (matching `mount`/`umount2`) for new mount/namespace syscalls (`open_tree`, `open_tree_attr`, `move_mount`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `mount_setattr`, `statmount`, `listmount`, `chroot`, `pivot_root`, `setns`).
     - Trace `unshare`: reject `CLONE_NEWNS` / `CLONE_NEWUSER` (and privileged namespaces) with `EPERM`, while honoring `CLONE_FILES` / `CLONE_FS` by detaching the corresponding `Shared` table on the calling thread.
  3. **Trace & virtualize missing path/xattr/handle/capability syscalls:**
     - Add Linux 6.13+/6.17+ `getxattrat`, `setxattrat`, `listxattrat`, `removexattrat`, `file_getattr`, `file_setattr` to `extra.rs`, `seccomp.rs`, and `auto_resolve.rs`.
     - Virtualize path arguments for `name_to_handle_at` and `uselib` (x86_64), and handle `open_by_handle_at`, `pidfd_open`, `pidfd_getfd` safely.
     - Virtualize `capget` / `capset`: when virtual `euid == 0`, report full effective/permitted capabilities consistent with root (and store mutable capability sets in `VirtualIdentity` on `capset`).
  4. **Fix `resource.rs` (`getrlimit`/`setrlimit`/`prlimit64`):**
     - Seed default rlimits in `ProcessEnvironment` from the host process's real `getrlimit` values (never `RLIM_INFINITY` for `RLIMIT_NOFILE`/`RLIMIT_STACK`).
     - Validate `resource < 0 || resource >= RLIM_NLIMITS` (`EINVAL`), `cur > max` (`EINVAL`), and unprivileged `max` increase (`euid != 0 => EPERM`).
     - In `prlimit64`, validate `pid < 0 => EINVAL`, allow `pid == 0 || pid == thread.pid || pid == thread.tgid` (fixing worker threads calling `prlimit64(getpid(), ...)`), and return `ESRCH` for nonexistent PIDs.
  5. **Virtual ownership/mode metadata & merged-dir `st_nlink` (`vfs/mod.rs`, `stat.rs`, `path.rs`, `fd.rs`):**
     - Add a lightweight in-memory virtual metadata table in `VFS` (keyed by canonical `guest_path` / `guest_ino`, updated on `rename`/`unlink`/`rmdir`) storing virtual `(uid, gid)` set via `chown`/`lchown`/`fchown`/`fchownat` (and virtual `S_ISUID`/`S_ISGID` mode bits stripped by unprivileged host writes/`chmod`), and apply it in `stat`/`lstat`/`fstat`/`newfstatat`/`statx` exit handlers alongside host-user-to-virtual-identity mapping when `--uid`/`--gid` is set.
     - Compute accurate `st_nlink` for merged overlay directories (counting merged subdirectories across layers + virtual mount children) so GNU `find`'s `nlink == 2` leaf optimization never skips subdirectories.

---

### Step 22 (Experiment) — Compare per-hypervisor SIGCHLD wakeup fan-out against shared pipe

- **Hypothesis:** Replacing the single shared `SIGCHLD_PIPE` (where concurrent `Hypervisor` instances steal each other's wakeup bytes and stall for 500ms) with a fixed-size lock-free table of per-hypervisor wakeup pipes poked by `sigchld_handler` eliminates 500ms stalls in `Bootstrap::spawn_async` and parallel test runs without touching embedder signal masks, while preserving `SIG_IGN` when the embedder explicitly set `SIGCHLD` to `SIG_IGN`.
- **Falsifier:** Iterating a fixed-size atomic fd slot table inside `sigchld_handler` introduces measurable overhead on single-hypervisor runs, races with fd reuse on hypervisor teardown (poke hitting a recycled fd), or still drops wakeups under high concurrency.
- **Competing Variants:**
  1. **Variant A (Lock-free active-loop wakeup pipe registry):** Keep a static array of `AtomicI32` write-end fds (e.g. 64 slots) with a safe deregistration protocol so `sigchld_handler` writes 1 byte to every active hypervisor's private pipe (each hypervisor only drains its own read end).
  2. **Variant B (Shared `eventfd` / semaphore vs. reduced safety timeout):** Compare Variant A against a shorter fallback timeout or per-loop pipe with `SIG_DFL`-only installation (never clobber `SIG_IGN`).
- **Probe:** Run 20 iterations of `test_spawn_async_mixed_vfs_io` and a 16-worker concurrent `spawn_async` benchmark comparing p50/p99 latency and verifying zero 500ms stalls and zero fd-reuse hazards under stress.
- **Result (Variant A promoted → Step 23):** Empirically benchmarked on Linux (`x86_64-unknown-linux-gnu`):
  - **Baseline (shared `SIGCHLD_PIPE`)** on 20 iterations of `test_spawn_async_mixed_vfs_io::case_6_host_overlay_lib` (8 concurrent workers): `min=47.0ms`, `p50=546.6ms`, `p95=1067.2ms`, `max=1550.1ms`, **`11/20` runs stalled ≥ 400ms** (1×–3× 500ms fallback timeouts from cross-hypervisor wakeup stealing).
  - **Variant A (permanent 128-slot lock-free wakeup pipe pool, `WAKEUP_HIGH_WATER`-bounded scan, `SIG_DFL`-only installation):**
    - `test_spawn_async_mixed_vfs_io::case_6_host_overlay_lib` (N=20): `min=36.3ms`, **`p50=44.9ms`** (**12.2× speedup**), **`p95=64.6ms`** (**16.5× speedup**), **`max=70.2ms`** (**22.1× speedup**), **`0/20` stalls**.
    - 16-worker concurrent `spawn_async` (`test_spawn_async_16_workers_no_sigchld_stalls`, N=20): `min=38.8ms`, **`p50=46.1ms`**, **`p95=59.5ms`**, **`max=62.4ms`**, **`0/20` stalls**.
  - Keeping slot pipe FDs permanently open (clearing only `AtomicBool active` on drop, draining stale bytes on re-acquisition) mathematically eliminates the `sigchld_handler` fd-reuse race without locks, while keeping the 500ms idle safety timeout (avoiding Variant B's 100Hz idle wakeups).
  - **Verdict:** Promote **Variant A** (permanent lock-free per-hypervisor wakeup pipe pool with `SIG_DFL`-only `SIGCHLD` installation).

---

### Step 23 (Action) — Implement chosen SIGCHLD wakeup demuxing and legacy wait_next fix

- **Affected files:** `src/tracer/hypervisor.rs`.
- **Changes:** *(Promoted from Step 22 Experiment)*
  - Eliminate cross-hypervisor `SIGCHLD` wakeup stealing and avoid clobbering an embedder's explicit `SIG_IGN` disposition for `SIGCHLD`.
  - Fix the `wait_next()` `ECHILD` livelock in `run_legacy_loop` (`hypervisor.rs:911-932`): take `&mut self` (or return dead PIDs to prune from `self.threads` / `self.pending_children`) so `wait_next()` never spins forever when all remaining PIDs return `ECHILD`.
