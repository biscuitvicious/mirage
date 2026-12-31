# Rootfs Layout Macro & Pure Virtual /proc Plan

## Roadmap & Status

- [x] **Step 1 (Action)** — [Implement `--rootfs` layout macro](#step-1-action--implement---rootfs-layout-macro)
- [x] **Step 2 (Action)** — [Implement pure virtual `ProcFilesystem` (`Mount::Proc`, `-m /proc:proc`)](#step-2-action--implement-pure-virtual-procfilesystem-mountproc--m-procproc)

---

## Executive Summary

### Goal

Deliver two self-contained, immediately usable VFS Mode capabilities as a prerequisite to [`PID_VIRTUALIZATION.md`](PID_VIRTUALIZATION.md):

1. A `--rootfs SPEC` layout macro (and `Mirage::rootfs` library builder method) that stands up an isolated guest root filesystem in one flag with sensible `/proc`, `/sys`, `/dev`, and ephemeral `/tmp` mounts, `clear_env: true`, and default `workdir: /`.
2. A pure virtual `ProcFilesystem` (`Mount::Proc`, `-m /proc:proc`) built on `HostBacking::Virtual` that synthesizes `/proc/mounts`, `/proc/*/mountinfo`, `/proc/sys/kernel/{hostname,domainname}`, and `/proc/{self,thread-self}` accurately from Mirage's live state — without keeping `read()` in the seccomp filter.

### Foundations Already Landed

- **Pure virtual filesystems** (`plan/done/PURE_VIRTUAL_FILESYSTEMS.md`): `HostBacking::Virtual`, `Filesystem::{virtual_stat, virtual_readdir, virtual_readlink, virtual_open_content}`, `/dev/null` kernel FD backing for virtual directories, and `memfd` materialization at `open` time (temp-file fallback on Android).
- **Node hiding & root detachment** (`plan/done/HIDE_AND_MASKING.md`): `Filesystem::is_present()`, `Mount::Absent` (including `/:absent`), `Mount::Shadow`, and overlay `:absent` layers — letting `ProcFilesystem` omit non-present mounts from `/proc/mounts` and `/proc/self/mountinfo`.
- **Environment inversion**: `-i`/`--clear-env` defaults to `false` (host env inherited); `--rootfs` explicitly opts into `clear_env: true` so container roots never leak host environment variables.
- **Existing `/proc` building blocks in `crates/mirage/src/`**:
  - `tracer/handle/proc_fd.rs`: resolves `/proc/self/{fd,cwd,exe,root}` and `/proc/thread-self/...` in tracee PID context (never the tracer's).
  - `tracer/handle/identity.rs` + `Shared<UtsState>` in `tracer/process_env.rs`: virtualizes `/proc/sys/kernel/{hostname,domainname}` (currently temp-file backed on open; writable opens require virtual `euid == 0` and flush eagerly on `uname`/`open`/`sethostname`/`close`/exit).

### Governing Invariants

1. **Never trap `read()` in seccomp:** All synthesized `/proc` file contents are materialized at `open` time via `Filesystem::virtual_open_content` (`memfd`, with temp-file fallback on Android). `read`, `pread64`, `mmap`, and `lseek` stay permanently out of the seccomp BPF filter.
2. **Single source of truth for `/proc`:** `ProcFilesystem` consumes `MountStack::active_filesystems()` (skipping `!fs.is_present()`) and `Shared<UtsState>`. No duplicate tables or hard-coded mount strings.
3. **Clean extension seam for Init Mode:** `ProcFilesystem` carries an `Option<Shared<PidMap>>` slot (left `None` in VFS Mode) so [`PID_VIRTUALIZATION.md`](PID_VIRTUALIZATION.md) can add `/proc/<guest_pid>` filtering and synthesis cleanly without reshaping the filesystem.
4. **VFS Mode stays PID-transparent:** Until `--init` lands in [`PID_VIRTUALIZATION.md`](PID_VIRTUALIZATION.md), `--rootfs` and `Mount::Proc` expose real tracee host `(tgid, tid)` IDs with zero PID-syscall overhead.

---

## Living Truth Table

| Operation / Path | Expected Kernel-Fidelity Outcome |
|------------------|----------------------------------|
| `--rootfs SPEC` default environment | `clear_env: true` (only default `PATH` + virtual `HOSTNAME`); default `workdir: /`; user `-m` mounts apply after macro mounts |
| `--rootfs SPEC` `/sys` on host without `/sys` | `/sys:ro` omitted cleanly (no startup error) |
| `--rootfs SPEC` ephemeral `/tmp` | Fresh RW temp directory cleaned up on normal exit and error exit |
| `open("/proc/mounts")` / `open("/proc/self/mountinfo")` | Lists active, present mounts from `MountStack` in mount order; `Mount::Absent` / non-present mounts omitted; `read()` runs natively on `memfd` |
| `readlink("/proc/self")` / `readlink("/proc/thread-self")` | Real tracee `<tgid>` / `<tgid>/task/<tid>` string (guest IDs once Init Mode is wired) |
| `open("/proc/sys/kernel/hostname")` (RO/RW) | Reads/writes `Shared<UtsState>`; writable open requires virtual `euid == 0` (else `EACCES`); write visible immediately in `uname()` and subsequent opens |
| `open("/proc/cpuinfo")` / `/proc/meminfo` / `/proc/stat` | Safe non-PID passthrough to host `/proc` read-only |
| `getdents64("/proc")` with small buffer | Returns `EINVAL` when user buffer cannot hold a single entry |
| `getpid()` / `kill()` / `wait4()` | Untraced by seccomp; pure host PIDs, zero overhead |

---

### Step 1 (Action) — Implement `--rootfs` layout macro

Add a high-level `--rootfs SPEC` CLI option and `Mirage::rootfs` library builder method that expand into an ordered mount stack so users do not have to hand-assemble container mounts.

**Scope & files:**
- `crates/mirage/src/app.rs`: parse `--rootfs SPEC`, supporting either a plain host directory path (bind-mounted at `/`) or an overlay spec (mounted at `/`). User `-m` flags append *after* macro mounts so explicit overrides always win.
- `crates/mirage/src/tracer/bootstrap.rs` (and crate-root builder on `Mirage`): add `rootfs` builder method and expansion helper producing the ordered `Vec<Mount>`:
  1. Guest root at `/` (bind or overlay from `SPEC`).
  2. `/proc` (initially real bind until Step 2 switches it to `Mount::Proc`).
  3. `/sys:ro` if `/sys` exists on the host (omit cleanly otherwise).
  4. `/dev` bind mount (host `/dev`).
  5. Ephemeral RW `/tmp` (implemented via `Mount::Scratch`, `-m /tmp:scratch`, owning an `Arc<TempDir>` in `BindFilesystem`).
  6. All user-supplied `-m` mounts appended last so they override any macro mount.
- Defaults set by `--rootfs`:
  - `clear_env = true` (explicitly opts out of host env inheritance; user `--env` still overrides/adds).
  - `workdir = "/"` (when no explicit `--workdir` is provided).
- Runs in **VFS Mode** initially (auto-promotion to `--init` is handled in [`PID_VIRTUALIZATION.md`](PID_VIRTUALIZATION.md) Step 8).

**Invariants & edge cases:**
- Macro expansion must be deterministic and inspectable (e.g., via existing mount display/debug logging).
- Ephemeral `/tmp` must not leak directories on normal exit or error exit.
- Keep `OsString`/`PathBuf` as canonical carriers per repository API contract.

---

### Step 2 (Action) — Implement pure virtual `ProcFilesystem` (`Mount::Proc`, `-m /proc:proc`)

Create a pure virtual `/proc` filesystem on `HostBacking::Virtual` so mount tables, UTS knobs, and `/proc/{self,thread-self}` reflect Mirage's virtual view without touching `read()` in seccomp.

**Scope & files:**
- New `crates/mirage/src/tracer/vfs/procfs.rs` (private `mod procfs` wired from `crates/mirage/src/tracer/vfs/mod.rs` and `filesystem.rs`).
- `crates/mirage/src/tracer/vfs/mount.rs`: add `Mount::Proc` variant and `-m /proc:proc` CLI parse/display syntax (rejecting meaningless read-write options if unsupported, or gating writes strictly on `/proc/sys/kernel/*` checks).
- `crates/mirage/src/tracer/vfs/filesystem.rs`: implement `Filesystem` for `ProcFilesystem` using `HostBacking::Virtual`, `virtual_stat`, `virtual_readdir`, `virtual_readlink`, and `virtual_open_content`.
- `crates/mirage/src/tracer/bootstrap.rs` / `app.rs`: switch `--rootfs`'s `/proc` mount from bind to `Mount::Proc`.
- `crates/mirage/src/tracer/handle/identity.rs`: consolidate `/proc/sys/kernel/{hostname,domainname}` handling with `ProcFilesystem` over `Shared<UtsState>` (keeping writable-open `euid == 0` checks and immediate `uname`/`sethostname` visibility; eliminate duplicate temp-file logic where `virtual_open_content` supersedes it, while keeping the write-back flush path for writable opens).
- `crates/mirage/src/tracer/handle/proc_fd.rs`: coordinate `/proc/self` and `/proc/thread-self` symlink resolution with `ProcFilesystem::virtual_readlink` so callers always see the tracee's `(tgid, tid)`.

**State carried by `ProcFilesystem`:**
- Caller context: `(pid, tgid)` (resolved dynamically per calling thread, not baked to the bootstrap thread).
- `Shared<UtsState>` (shared with `ProcessEnvironment`).
- Access to `MountStack::active_filesystems()` (skipping mounts where `!fs.is_present()`).
- Optional `Shared<PidMap>` slot (left `None` in VFS Mode; populated by [`PID_VIRTUALIZATION.md`](PID_VIRTUALIZATION.md) Step 5).

**Synthesized paths:**
- `/proc/mounts`, `/proc/self/mounts`, `/proc/<pid>/mounts`: generated from `MountStack::active_filesystems()` filtered by `fs.is_present()`, formatted as valid Linux `fstab`/`proc_mounts` lines (`source target fstype options 0 0`).
- `/proc/self/mountinfo`, `/proc/<pid>/mountinfo`: generated from the same live mount list with deterministic synthetic mount IDs, parent IDs, `rw`/`ro` flags, and source/root fields.
- `/proc/sys/kernel/hostname`, `/proc/sys/kernel/domainname`: backed by `Shared<UtsState>` with trailing newline semantics matching Linux.
- `/proc/self` → `<tgid>`, `/proc/thread-self` → `<tgid>/task/<tid>` (host IDs in VFS Mode).
- Safe non-PID passthrough (e.g., `/proc/cpuinfo`, `/proc/meminfo`, `/proc/stat`, `/proc/version`, `/proc/filesystems`, `/proc/uptime`): forwarded to host `/proc` read-only so tools like `nproc`, `free`, and `top` work seamlessly.

**Constraints:**
- Never trap `read()` in seccomp; `virtual_open_content` materializes into a `memfd` (with temp-file fallback on Android).
- Ensure `virtual_open_content` returns fresh bytes on every `open()` (no stale cache of `/proc/mounts` after mount updates or `/proc/sys/kernel/hostname` after `sethostname`).
- Follow existing `HostBacking::Virtual` and `virtual_readdir` invariants (return `EINVAL` when user buffer cannot hold one entry).

---

## Risk Register & Explicit Non-Goals

### Risks

| Risk | Mitigation |
|------|------------|
| Android lacks `memfd_create` on older kernels | Reuse existing `memfd` + temp-file fallback path already established by `PURE_VIRTUAL_FILESYSTEMS.md` |
| Stale synthesized `/proc/mounts` or `/proc/sys/kernel/hostname` across opens | Generate bytes fresh inside `virtual_open_content` on every `open()`; never cache synthesized file contents |
| Ephemeral `/tmp` directory leaks on guest error or panic | Tie temp directory lifetime to `Bootstrap` / RAII guard dropped on both success and error paths |

### Explicit Non-Goals

- **PID / signal / wait / PGID / SID namespace isolation** and `/proc/<guest_pid>` filtering — tracked in [`PID_VIRTUALIZATION.md`](PID_VIRTUALIZATION.md).
- **`/proc/net/*`** network namespace virtualization (Mirage is not a network sandbox).
- **Cgroup path virtualization** (`/proc/<pid>/cgroup`, `/sys/fs/cgroup`).
- **Linux namespace symlinks** (`/proc/<pid>/ns/*`).
- **Replacing real security isolation** — Mirage provides virtualization convenience, not a security boundary.
