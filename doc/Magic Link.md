# Magic Links

## What Are Magic Links?

In the Linux kernel, entries under `/proc/[pid]/fd/` are special symbolic links
known as **magic links** (or "magic symlinks"). They are documented in `proc(5)`
and differ from ordinary symlinks in several important ways:

- **They reference open file descriptions, not paths.** A regular symlink stores
  a string like `/home/user/file.txt`. A magic link stores a reference to an open
  file description — closer to an FD number than a path. If the underlying file
  has no path (e.g. a `memfd`, an `O_TMPFILE`, or a deleted-but-still-open file),
  the magic link has no resolvable target.

- **Opening them re-opens the underlying file description.** `open(2)` on a magic
  link reopens the file using its original open flags, not the flags you pass to
  `open(2)`. This is intentional and is used to pass open files across process
  boundaries.

- **`readlink(2)` may return a non-existent or deleted path.** The string returned
  by `readlink(2)` is a best-effort hint (e.g. `/path/to/file (deleted)` for
  deleted files), not a reliable path.

Other `/proc` entries also behave as magic links: `/proc/[pid]/exe`,
`/proc/[pid]/cwd`, and `/proc/[pid]/root`.

## Why They Matter for Mirage

Mirage intercepts `execve`/`execveat` and path-based syscalls. When a tracee
executes a binary via a `/proc/[pid]/fd/<n>` path — common for `memfd`-based
execution, `O_TMPFILE` launchers, and Android's `app_process` flows — Mirage
must handle the magic link specially:

1. **The kernel would bypass the VFS overlay.** If Mirage passes the raw
   `/proc/[pid]/fd/<n>` path back to the kernel, the kernel resolves it directly
   through procfs, entirely bypassing Mirage's mount stack.

2. **Android SELinux blocks direct copies.** Android SELinux policy denies
   `open(2)` on `/proc/[pid]/fd/<n>` paths from a different process. A plain
   `fs::copy()` therefore fails with `EACCES`.

## How Mirage Handles Magic Links

Mirage uses a tiered strategy, implemented in `src/tracer/handle/proc_fd.rs`:

### Tier 1: `execveat(fd, "", AT_EMPTY_PATH)`
For non-script ELF executables, Mirage extracts the FD number from the magic
link path and rewrites the `execve` call into
`execveat(fd, "", [], [], AT_EMPTY_PATH)`. This passes the open file descriptor
directly to the kernel, bypassing all path resolution and SELinux restrictions.
Requires Linux 3.19+.

### Tier 2: `pidfd_getfd(2)`
For scripts (files with a `#!` shebang), Mirage must resolve the interpreter
through the VFS overlay, so it needs the file contents as a real path. Mirage
uses `pidfd_open(2)` + `pidfd_getfd(2)` to safely duplicate the tracee's FD
into the tracer's address space without opening the `/proc` path directly.
Requires Linux 5.6+. On older kernels Mirage falls back to Tier 3 below, so
script execution still works — the full e2e suite passes on kernel 5.4
(Android 11). See `README.md`.

### Tier 3: `readlink(2)` fallback
If `pidfd_getfd` fails (e.g. on older kernels), Mirage falls back to
`readlink(2)` on the magic link to obtain a best-effort target path and copies
from there.

In all cases where a physical file copy is needed, Mirage writes it into the
guest's `/tmp` as a `NamedTempFile` and executes that copy instead, tracking
the temp file for the lifetime of the thread (see `WorkState::reified_proc_fds`).

## Authoritative References

- [`proc(5)` man page](https://man7.org/linux/man-pages/man5/proc.5.html) —
  canonical description of magic links under `/proc/[pid]/fd`.
- [Linux kernel documentation: `proc.rst`](https://www.kernel.org/doc/html/latest/filesystems/proc.html) —
  `Documentation/filesystems/proc.rst`, section on `/proc/[pid]/fd`.
- [`pidfd_getfd(2)`](https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html) —
  duplicates an FD from another process; requires Linux 5.6.
- [`execveat(2)`](https://man7.org/linux/man-pages/man2/execveat.2.html) —
  `AT_EMPTY_PATH` flag; requires Linux 3.19.
- [`open(2)`](https://man7.org/linux/man-pages/man2/open.2.html) —
  discusses `O_PATH` and magic link open semantics.
