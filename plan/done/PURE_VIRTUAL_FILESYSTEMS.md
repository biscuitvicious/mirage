# Pure Virtual Filesystems & Syscall Emulation Plan

## Roadmap & Status

- [x] **Step 1 (Experiment)** — [Validate zero-disk kernel FD backing for virtual directories](#step-1-experiment--validate-zero-disk-kernel-fd-backing-for-virtual-directories) *(promoted Variant A → Step 4)*
- [x] **Step 2 (Action)** — [Introduce HostBacking and try_into_host_path on ResolutionResult](#step-2-action--introduce-hostbacking-and-try_into_host_path-on-resolutionresult)
- [x] **Step 3 (Action)** — [Add Filesystem virtual emulation hooks and unify handler dispatch](#step-3-action--add-filesystem-virtual-emulation-hooks-and-unify-handler-dispatch)
- [x] **Step 4 (Action)** — [Convert EmptyFilesystem, expose Mount::Empty (-m /path:empty), remove EMPTY_MOUNT_DIR](#step-4-action--convert-emptyfilesystem-expose-mountempty--m-pathempty-remove-empty_mount_dir)

---

## Executive Summary

**Goal:** Make host-less, purely virtual filesystems first-class in Mirage's VFS and syscall handlers — starting with `EmptyFilesystem` (eliminating `/tmp/mirage-empty-*` / `EMPTY_MOUNT_DIR` completely) and establishing the type-safe `HostBacking` + `Filesystem` emulation contract needed for future virtual `/proc`, `/sys`, and in-memory filesystems.

**Problem:** Today `ResolutionResult` carries `host_path: PathBuf` + `is_virtual: bool` + `suppress_syscall: bool`. Because every `Ok(ResolutionResult)` must supply a non-empty host path, `EmptyFilesystem` and virtual-dir `open*` fall back to a leaked `0o555` temp directory (`EMPTY_MOUNT_DIR`), and ad-hoc `if resolved.is_virtual` / `synthetic_fds` branches are scattered across `crates/mirage/src/tracer/handle/`.

**Governing Invariants:**
1. **Linux kernel fidelity first:** Keep kernel-managed FD allocation, `dup`/`dup2`/`dup3`, `fcntl`, `O_CLOEXEC` across `execve`, `fchdir`, `getdents64`, and `lseek` semantics faithful with zero `CLONE_FILES` FD races.
2. **Type-safe backing:** `HostBacking::Host(PathBuf)` always holds a non-empty host path; `HostBacking::Virtual(VirtualEntry)` has no host path at all (compile-time enforcement).
3. **Ergonomic extraction:** `ResolutionResult` provides `try_host_path()` / `try_into_host_path() -> io::Result<_>` (and `_or(errno)` for syscall-specific errnos, plus `Option` accessors for branching callers) so host-required call sites chain `vfs.resolve(...)?.try_into_host_path()?` without `Option` juggling.
4. **Zero seccomp regression:** `read`, `write`, and `mmap` stay out of the BPF filter (future virtual files materialize bytes into anonymous `memfd` FDs at `open` time).
5. **Zero overhead on host-backed mounts:** `BindFilesystem`, `IdentityFilesystem`, and `OverlayFilesystem` keep returning `HostBacking::Host(_)` with default no-op emulation hooks.

---

## Living Truth Table

| Operation on `/empty` (or nested `/empty/sub` RW bind mount) | Expected Linux-Fidelity Outcome |
|--------------------------------------------------------------|----------------------------------|
| `stat` / `lstat` / `newfstatat` / `statx` on `/empty` | `Ok(0)`, dir mode `0o555`, `nlink = 2 + child_mounts`, stable virtual inode |
| `stat` / `open` on `/empty/missing` | `ENOENT` |
| `open("/empty", O_RDONLY \| O_DIRECTORY)` | Valid kernel FD; no `/tmp/mirage-empty-*` directory created on host |
| `open("/empty", O_WRONLY)` / `O_RDWR` | `EISDIR` |
| `open("/empty", O_TMPFILE)` | `EROFS` |
| `open("/empty/new", O_CREAT \| O_WRONLY)` | `EROFS` |
| `mkdir` / `unlink` / `rmdir` / `rename` / `link` / `symlink` / `mknod` / `bind` under `/empty` | `EROFS` (or `ENOENT`/`EBUSY` per existing kernel rules) |
| `access("/empty", R_OK \| X_OK)` | `Ok(0)` |
| `access("/empty", W_OK)` | `EROFS` |
| `chdir("/empty")` + `getcwd()` | `Ok(0)`, `"/empty"` |
| `fchdir(empty_fd)` + `getcwd()` | `Ok(0)`, `"/empty"` |
| `getdents64(empty_fd)` | `.` and `..` plus any nested child mounts |
| `lseek(empty_fd, 0, SEEK_SET)` | Rewinds directory listing cleanly |
| `fstat(empty_fd)` / `fstatfs(empty_fd)` | Synthetic dir stat; `ST_RDONLY` when no writable child mount below |
| `dup` / `dup2` / `dup3` / `fcntl(F_GETFD\|F_SETFD\|F_GETFL)` / `O_CLOEXEC` across `execve` | Kernel-native FD semantics; `dup2(empty_fd, pipe_w)` delivers EOF |
| `readlink("/empty")` | `EINVAL` |
| `getxattr` / `listxattr` / `setxattr` on `/empty` | `ENODATA` / `0` / `EROFS` (read-only mount; `EOPNOTSUPP` on writable virtual ancestors) |
| `execve("/empty")` | `EACCES` |
| `--workdir /empty` | Succeeds (guest cwd is `/empty`) |
| `--workdir /empty/sub --mkdir` | Fails with `EROFS` |
| Nested RW mount `/empty/sub` inside `/empty` | `readdir("/empty")` shows `sub`; writes inside `/empty/sub` succeed; writes on `/empty` still fail `EROFS` |
| `-m /path:empty` CLI spec | Round-trips cleanly via `FromStr` / `Display` |

---

## Step 1 (Experiment) — Validate zero-disk kernel FD backing for virtual directories

- **Hypothesis:** Opening `/dev/null` as the kernel FD backing for virtual directories (stripping `O_DIRECTORY` on open, rejecting `O_WRONLY`/`O_RDWR` with `EISDIR` and `O_TMPFILE` with `EROFS` at entry, and suppressing `fchdir` on `synthetic_fds` to update `env.cwd`) eliminates `EMPTY_MOUNT_DIR` entirely with zero `/tmp` artifacts while preserving full kernel FD semantics.
- **Falsifier:** Any divergence on `open(O_DIRECTORY)`, `fcntl(F_GETFL)` (e.g. missing `O_DIRECTORY` or unexpected mode flags), `fchdir` + `getcwd` + relative `openat`, `getdents64`/`lseek`, `dup2` EOF, `O_CLOEXEC` across `execve`, `fstat`/`fstatfs`, or Android SELinux/bionic behavior.
- **Competing Variants:**
  1. **Variant A (`/dev/null` kernel FD):** Rewrite virtual-dir `open*` to `/dev/null` (masking off `O_DIRECTORY`, rejecting write/tmpfile flags at entry) and suppress `fchdir` on `synthetic_fds` to update `env.cwd`.
  2. **Variant B (Anonymous `memfd_create` / `/proc/self/fd`):** Back virtual dirs with an anonymous kernel FD created without touching disk (if viable without extra injected syscalls).
  3. **Baseline (`0o555` `EMPTY_MOUNT_DIR`):** Current lazily-created temp directory in `std::env::temp_dir()`.
- **Probe:** Prototype Variant A uncommitted against the existing synthetic-FD and virtual-ancestor tests in `e2e_gauntlet` and `e2e_process`, plus targeted checks for `fcntl(F_GETFL)`, `fchdir` + `getcwd` + relative `openat`, and `/tmp/mirage-empty-*` absence.
- **Result (`Promote Variant A → Step 4`):**
  - **Wins:** `e2e_gauntlet` `1,483 passed, 0 failed` (25.61s) and `e2e_process` `948 passed, 0 failed` (17.49s) on the first run; **0** new `/tmp/mirage-empty-*` dirs created (`before=2424`, `after=2424` — proving the old `EMPTY_MOUNT_DIR` had already leaked 2,424 temp directories in `/tmp`!). Full kernel FD allocation, `dup*`, `dup2` EOF, `O_CLOEXEC` across `execve`, `fstat`/`fstatfs`, and `getdents64`/`lseek` passed unchanged.
  - **Known kernel divergences (recorded, accepted for Step 4):**
    1. `fcntl(fd, F_GETFL)` returns `0x8000` (omits `O_DIRECTORY = 0x10000`) on `/dev/null` vs `0x18000` on a real directory FD. (Can be synthesized in `fcntl(F_GETFL)` later if ever observed in practice.)
    2. `read(dir_fd, n)` returns `0` (EOF) on `/dev/null` vs `EISDIR` on a real directory FD (`read` is outside the seccomp BPF filter by invariant).
    3. `getdents64(/dev/null)` returns `ENOTDIR`, which `dir::try_getdents_merge` already ignores for `synthetic_fds`.
  - **Invariant folded into Step 4:** Strip `O_DIRECTORY` on `open`, `openat`, and `openat2` (patching `open_how.flags` even when `use_openat2_resolve` is false), reject `is_dir_incompatible_write_open()` with `EISDIR` and `is_tmpfile()` with `EROFS` at entry, and suppress `fchdir` on `synthetic_fds` to update `env.cwd`.

---

## Step 2 (Action) — Introduce HostBacking and try_into_host_path on ResolutionResult

Replace `host_path: PathBuf` + `is_virtual: bool` on `ResolutionResult` in `crates/mirage/src/tracer/vfs.rs` with `pub backing: HostBacking`:

```rust
pub enum HostBacking {
    Host(PathBuf),
    Virtual(VirtualEntry),
}
```

Add ergonomic accessors directly on `ResolutionResult` (delegating to `HostBacking`):
- `try_host_path(&self) -> io::Result<&Path>` and `try_into_host_path(self) -> io::Result<PathBuf>` (return `io::Error::from_raw_os_error(libc::EOPNOTSUPP)` on `Virtual`).
- `try_host_path_or(&self, errno: i32) -> io::Result<&Path>` and `try_into_host_path_or(self, errno: i32) -> io::Result<PathBuf>` (for syscall handlers requiring a specific errno such as `EROFS`, `EINVAL`, or `EACCES`).
- `host_path(&self) -> Option<&Path>`, `into_host_path(self) -> Option<PathBuf>`, `virtual_entry(&self) -> Option<&VirtualEntry>`, and `is_virtual(&self) -> bool` for branching callers.

Additional changes:
- Fix `handle_virtual_ancestor` (`crates/mirage/src/tracer/vfs/filesystem.rs`) for `Intent::Mkdir` on a writable parent mount to return `HostBacking::Host(host_path)` (it materializes a real host directory via `VfsMutation::CreateDir`, eliminating the old `is_virtual: true` + `host_path` ambiguity).
- Remove the `debug_assert!(!res.host_path.as_os_str().is_empty())` in `resolve_prefix` or scope it strictly to `HostBacking::Host(ref p)`.
- Migrate all ~55 `.host_path` call sites across `crates/mirage/src/tracer/bootstrap.rs`, `vfs/{resolve,readdir,ops,masking,filesystem}.rs`, and `handle/{path,stat,dir,chdir,fd,getcwd,execve,link,rmdir,socket,proc_fd}.rs`.

---

## Step 3 (Action) — Add Filesystem virtual emulation hooks and unify handler dispatch

Design the minimal virtual-entry contract supporting directories today and files/symlinks for future `/proc` or in-memory filesystems:
- Define `VirtualEntry` and `VirtualKind` (`Dir`, `File`, `Symlink`) carrying file type, mode, inode, writable flag, and optional metadata (size, readlink target, statfs readonly flag).
- Add optional hooks to `trait Filesystem` (`crates/mirage/src/tracer/vfs/filesystem.rs`) with default `None` implementations so `BindFilesystem`, `IdentityFilesystem`, and `OverlayFilesystem` stay untouched:
  - `virtual_stat(&self, sub_path: &Path, entry: &VirtualEntry) -> Option<libc::stat>` (or internal `stat` struct)
  - `virtual_readdir(&self, sub_path: &Path) -> Option<Vec<DirEntry>>`
  - `virtual_readlink(&self, sub_path: &Path) -> Option<OsString>`
  - `virtual_open_content(&self, sub_path: &Path) -> Option<Vec<u8>>` (future `VirtualKind::File` opens materialize bytes into an anonymous `memfd`, with temp-file fallback on older kernels, keeping `read`/`pread64`/`mmap`/`lseek` out of the seccomp BPF filter)
- Route `handle/{path,stat,dir,chdir,fd}.rs` and `vfs/readdir.rs` through `HostBacking::Virtual(entry)` and the `Filesystem` hooks cleanly so future virtual filesystems plug in without further handler churn.

---

## Step 4 (Action) — Convert EmptyFilesystem, expose Mount::Empty (-m /path:empty), remove EMPTY_MOUNT_DIR

- Update `EmptyFilesystem::resolve` (`crates/mirage/src/tracer/vfs/filesystem.rs`) to return `HostBacking::Virtual(VirtualEntry::dir(...))`: RO `0o555` directory at the mount root, `ENOENT` on read sub-paths, `EROFS` on write sub-paths, and `origin()` returning `Some(&self.origin)`.
- Add `Mount::Empty { mount_point: PathBuf }` in `crates/mirage/src/tracer/vfs/mount.rs` with CLI parsing/formatting `-m /path:empty` (documenting and unit-testing the `FromStr` / `Display` round-trip contract).
- Wire `Mount::Empty` through `Mount::into_filesystem()` and `Bootstrap`: `resolve_host_workdir` accepts `--workdir /empty` cleanly and rejects `--workdir /empty/sub --mkdir` with `EROFS`.
- Fold in Step 1 Experiment's promoted FD-backing mechanism and delete `EMPTY_MOUNT_DIR` from `crates/mirage/src/tracer/vfs/resolve.rs` and `resolve_layer_stack` (ensuring zero `/tmp/mirage-empty-*` directories are ever created).
- Add Gauntlet E2E tests in `crates/mirage/tests/` covering every row of the Living Truth Table (plus complementary unit tests for remaining branches).
- Update `AGENTS.md`, `crates/mirage/src/tracer/vfs/AGENTS.md`, `crates/mirage/src/tracer/AGENTS.md`, `TODO.md`, `ROADMAP.md`, and `README.md`.
