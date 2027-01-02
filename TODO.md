# Mirage TODO

## Plan Document Status

| File | Topic | Status | Notes |
|------|-------|--------|-------|
| `done/GAUNTLET_REDESIGN.md` | Gauntlet type-state + Command refactor | **Complete** | Migrated to `done/`. Final design uses `Arc<GauntletTemp>` instead of type-state. |
| `GAUNTLET_COMPOSABLE_HARNESS.md` | Composable Gauntlet harness redesign & incremental E2E migration (Steps 1–7) | **Open** | Collapses `Runner` into `Gauntlet`, adds `FsTree`, `MountSpec`, `gauntlet_lib_test`/`caps`, composable FS/output assertions, `gauntlet_probe!`, and CLI/process/async parity in 7 vertical slices. |
| `done/E2E_ANDROID.md` | Remote ADB E2E Testing Plan | **Complete** | Migrated to `done/`. All 4 phases implemented. |
| `done/THREADING_TODO.md` | Pthread tracing (CLONE event semantics, etc.) | **Complete** | Migrated to `done/`. All P0/P1/P2 items implemented: tgid tracking, `Arc<RefCell<ProcessEnvironment>>`, readdir session keying by tgid, bump-offset scratch allocator, exit_group interception, PTRACE_EVENT_EXEC cleanup, signal audit. |
| `done/VFS_OPTIMIZATIONS_TODO.md` | VFS perf phase 1 (ancestor cache, etc.) | **Complete** | Migrated to `done/`. All 3 optimizations done. |
| `done/SECCOMP_MIGRATION.md` | Seccomp-BPF filter integration | **Complete** | Migrated to `done/`. Phases 1–4b landed (Android seccomp validated on `aarch64` device and `x86_64` KVM CI). `PTRACE_CONT` exit skip deferred. |
| `done/VFS_SIDE_EFFECT_FREE.md` | Decouple path discovery from filesystem mutation | **Complete** | All 5 steps done. 1200+ gauntlet tests green. |
| `done/VFS_DIET_PLAN.md` | Break `vfs/mod.rs` into submodules | **Complete** | All 5 steps done. `mod.rs` is now ~150 lines. |
| `done/COLOCATE_SYSCALL_HANDLERS.md` | Break handlers out of `thread.rs` into `handle/` | **Complete** | All 18 steps implemented. `handle/` module tree exists with all planned submodules. Dispatcher uses explicit `match` instead of speculative `try_*` chain. |
| `done/GUEST_MOUNT_VIRTUALIZATION.md` | Dynamic runtime mount operations | **Complete** | Migrated to `done/`. `CAP_SYS_ADMIN`-gated `mount(2)`/`umount2(2)` virtualization, `ENOSYS` fd-mount fallback, cross-process `EBUSY`/`MNT_DETACH`, and `--init` sealed vs. non-`--init` Phase 4 passthrough landed. |
| `done/BOOTABLE_LINUX_ROOTFS.md` | Boot any Linux rootfs as PID 1 (Alpine, Ubuntu, Fedora, Arch, Void) | **Complete** | Migrated to `done/`. All 8 steps landed: `--console` PTY + `devpts`, `reboot(2)` + PID 1 signal immunity, `statfs` `f_type` + minimal `/dev`, `Mount::Cgroup2`, extended capabilities, `SCM_CREDENTIALS`, `/proc/*/loginuid`, and verified 5/5 distro boots (Alpine default CI; Ubuntu/Fedora/Arch/Void `#[ignore]`). |
| `done/VIRTUAL_MOUNT_NAMESPACES.md` | Virtual `CLONE_NEWNS`/`CLONE_NEWUTS`, systemd `CREDENTIALS`, and `container=mirage` | **Complete** | Migrated to `done/`. All 5 steps landed: empirical `container=mirage` probe, virtual `CLONE_NEWNS`/`CLONE_NEWUTS` (`unshare`/`clone`/`clone3`) + `/proc/<pid>/ns/{mnt,uts}`, writable mount-root metadata fix + virtualized fd-mount API (`fsopen`/`fsconfig`/`fsmount`/`move_mount`/`mount_setattr`) + live `/proc/*/mountinfo` refresh + virtual-file `MS_BIND`, `--boot` default flipped to `container=mirage` (verified across all 5 distros including masked `lxc` generators), and docs synced. |
| `ANDROID_FULL_DISTRO_BOOT.md` | Full 5-distro boot compatibility on unrooted Android (`AF_UNIX`, `NETLINK_ROUTE`, virtual FIFOs) | **Open** | Abstract `AF_UNIX` fallback for `EACCES`/`ENAMETOOLONG` (Arch/Fedora/Ubuntu), `NETLINK_ROUTE` shim experiment (Ubuntu `systemd 255`), and virtual FIFO experiment (Void `runit`). |
| `done/VFS_OVERLAY_REDESIGN.md` | VFS MountStack and reverse-lookup redesign | **Complete** | Migrated to `done/`. MountStack (`push_last`/`remove_last` + ancestor set) shipped in `vfs/mount.rs`. |
| `done/VFS_OPTIMIZATIONS_TODO_2.md` | VFS perf phase 2 | **Complete** | Migrated to `done/`. All optimizations 4–10 landed (including `Gauntlet::with_workdir` and `vfs::resolve_guest_workdir`). |
| `SYSCALL_KNOWLEDGE_REFACTOR.md` | TracedSyscall refactor | **Deferred / Superseded** | Auto-resolve DSL refactor addressed most goals. Enum-based dispatch remains a future idea. |
| `done/IDENTITY_VIRTUALIZATION.md` | Virtual UID/GID simulation (fakeroot) | **Complete** | Migrated to `done/`. Enables root/identity faking via `--uid`/`--gid`. |
| `done/ROOTFS_AND_PROCFS.md` | `--rootfs` layout macro and pure virtual `ProcFilesystem` (`Mount::Proc`) | **Complete** | Migrated to `done/`. Step 1 (`--rootfs` + `Mount::Scratch`) and Step 2 (`ProcFilesystem` / `Mount::Proc`, fallible `Filesystem::set_mode`, `VfsView<G>` / `VfsCaller`) landed; `read()` stays out of seccomp. |
| `done/PID_VIRTUALIZATION.md` | Coherent PID/signal/wait/PGID/SID/`/proc` namespace (`--init` Mode) | **Complete** | Migrated to `done/`. All 8 steps landed: mode-aware seccomp, monotonic `PidMap`, `kill`/`siginfo_t`, `wait4`/`waitid` + orphan reparenting, `/proc/<guest_pid>`, PGID/SID/`TIOCGPGRP`/`TIOCSPGRP`, `pidfd_open`, `SO_PEERCRED` (PID + virtual UID/GID), `fcntl` locks/owners, and `--rootfs` auto-promotion (with `--no-init` opt-out). |
| `done/PURE_VIRTUAL_FILESYSTEMS.md` | Pure virtual filesystems, `HostBacking`, and `EmptyFilesystem` emulation | **Complete** | Migrated to `done/`. All 4 steps landed: `/dev/null` kernel FD backing for virtual dirs, `HostBacking` + `try_into_host_path` on `ResolutionResult`, `Filesystem` virtual emulation hooks, `Mount::Empty` (`-m /path:empty`), and `EMPTY_MOUNT_DIR` removed. |
| `done/HIDE_AND_MASKING.md` | Node hiding & path masking (VFS encapsulation, `is_present`, `:absent`, `:shadow` binds, overlay `:absent` layers) | **Complete** | Migrated to `done/`. All 5 steps landed: encapsulated VFS internals behind `VFS`/`Filesystem` methods, added `is_present`/`has_dynamic_presence`/`allows_root_unlink` hooks, implemented `Mount::Absent` (`-m /path:absent` incl. `/:absent` root detachment), disk-backed `Mount::Shadow` (`:shadow`/`:rw,shadow`/`:ro,shadow`), and `OverlayLayer::Absent` (`:absent` overlay layers). |
| `OUTSTANDING_VIRTUALIZATION.md` | Remaining syscall virtualization gaps | **Open** | See Syscall Coverage Gaps below. |
| `SYSCALL_COVERAGE.md` | Syscall coverage inventory | **Open** | Reference document; see gaps below. |
| `done/KERNEL_FIDELITY.md` | Kernel fidelity & coverage audit remediation (Steps 1–23) | **Complete** | Migrated to `done/`. All 23 steps (17 Actions, 6 Experiments) landed across identity/UTS, stat/readdir, AF_UNIX/EFAULT, threading/signals, path/FD/openat2, synthetic FDs, overlay whiteouts/rename/CoW/cache, scratch growth, bootstrap/execve, seccomp/xattrat/unshare/caps/rlimits/virtual chown, and per-hypervisor SIGCHLD wakeup pool. |
| `done/TOKIO_MULTITHREADED_HYPERVISOR.md` | Tokio multi-threaded hypervisor (Phases M1–M5) | **Complete** | Migrated to `done/`. All phases landed: `Shared<T>` → `Arc<Mutex>`, per-guest VFS, reactor wiring, `spawn_async`, scaling validation. |
| `done/PROCESS_API_AND_IPC.md` | Library process API & IPC (Phases 5–14) | **Complete** | Migrated to `done/`. Phases 5–12 and 14 landed; Phase 13 (`fork_guest`) closed as won't-do (analysis retained in the document). |
| `done/PHASE2_ACTION_PLAN.md` | Mount argument parser (`-m`/`--mount`) | **Complete** | Migrated to `done/`. Unified `FromStr`/`Display` mount syntax replaced `-b` and `MountSpec::parse()`; all callers migrated. |
| `done/HOSTNAME_VIRTUALIZATION.md` | `--hostname`/`--domainname` + `sethostname`/`setdomainname` | **Complete** | Migrated to `done/`. `IdentityConfig`/`ProcessEnvironment` carry `OsString` UTS names; `uname` rewrites `nodename` (always) and `domainname` (when set); `sethostname`/`setdomainname` virtualized with kernel-shaped `EPERM`/`EINVAL`/`EFAULT`; `$HOSTNAME` seeded from the virtual name. `/proc/sys/kernel/hostname` remains the tracked follow-up. |
| `done/LIBRARY_INTEGRATION_TESTING.md` | Library-integration testing (librunner) | **Superseded** | Migrated to `done/`. The librunner mechanism was deleted when the `posix_spawn` migration enabled direct in-process embedding (`Execution::Library`). Retained as historical record. |

---

## Codebase TODOs / FIXMEs

### Core Tracer

- [x] **Mount Virtualization**: Implemented `CAP_SYS_ADMIN`-gated guest `mount(2)` and `umount2(2)` virtualization (`handle/mount.rs`), `ENOSYS` fd-mount fallback, cross-process `EBUSY`/`MNT_DETACH`, and `--init` sealed vs. non-`--init` Phase 4 host passthrough (see `plan/done/GUEST_MOUNT_VIRTUALIZATION.md`).
- [ ] **Mount Target Validation**: Enforce that the target path's parent directory (and the target itself) must exist in the VFS view prior to mounting for CLI-configured mounts (panic at startup). Dynamic guest `mount` syscalls already return `ENOENT`.
- [ ] **Upper-to-Lower Layer Recycling & Marker Preservation**: Support taking a host directory that was previously used as an upper layer (containing whiteouts `.wh.<name>`, opaque markers `.wh..wh..opq`, and copy-up files) and "remounting" it as a lower read-only layer with a new "clean" upper layer above it. Add unit and integration tests verifying that all whiteout and opaque markers from the recycled layer are respected when serving reads and directory listings, and that copy-ups propagate correctly from both lower layers into the new upper layer.
- [ ] **Persistent Mount Ownership Metadata**: Persist virtual ownership data (and related virtual metadata such as `uid`/`gid` and `S_ISUID`/`S_ISGID` mode bits set via `chown`/`chmod`) of mounts between invocations (persistent mount state), building on the in-memory virtual metadata table in `plan/done/KERNEL_FIDELITY.md` Step 21.
- [ ] **Archive-Backed Read-Only Filesystems (`TarFilesystem`)**: Add a read-only `Filesystem` / `OverlayLayer` backend backed directly by `.tar` / `.tar.gz` / seekable `.tar.zst` archives (extensible later to SquashFS/EROFS). Index archive headers on demand (preserving `uid`/`gid`, mode bits, symlinks, hardlinks, sizes, offsets, and OCI `.wh.*` / `.wh..wh..opq` whiteouts) to serve `VirtualStat`/`readdir`/metadata syscalls without unpacking; use deflate seek checkpoints (plus an optional `<archive>.midx` sidecar index) for random access in `.tar.gz`; lazily materialize regular files on first `openat`/`execve` into an LRU `memfd` cache backed by a disk spill cache (a natural place to reintroduce a configurable same-device work/cache layer on top of archive filesystems — keeping `read`/`mmap` untraced and routing writes via CoW into `:scratch`).
- [ ] **Overlay Writability with Non-Topmost Upper Layers (`L,U,L`)**: Stop assuming an overlay mount is writable whenever it contains *any* upper layer (e.g., `has_writable_layer()`). In stacks like `L,U,L`, a read-only lower layer above an upper layer can shadow files and make them read-only; filesystem-wide writability only holds when the *topmost* layer is writable, and per-path writability must be evaluated against the active layer stack rather than a blanket mount-level check.
- [ ] **Host Network Hiding (Cross-Platform, incl. Android)**: Hide host networking visibility as far as practical without a full userspace TCP/IP stack: mask/virtualize `/proc/net/*` and `/sys/class/net/*`, intercept `AF_NETLINK` (`NETLINK_ROUTE` — returning loopback-only `lo`, which also unblocks Ubuntu `systemd 255`'s `sd-netlink` abort on Android) and interface-discovery `ioctl`s (`SIOCGIFCONF`/`SIOCGIFADDR`/`SIOCGIFFLAGS`/`SIOCGIFHWADDR`), and optionally isolate/block abstract `AF_UNIX` sockets and host-loopback/LAN `connect()` targets. Note limits (~90–95%, not 100%): shared-netns port occupancy (`EADDRINUSE`), outbound `getsockname()` host IP unless rewritten, and host routing remain visible.
- [ ] **Linux-Only Network Namespace Isolation (`--net=none` / `--net=isolated`)**: Opt-in `CLONE_NEWUSER + CLONE_NEWNET` on Linux hosts where unprivileged user namespaces are available, paired with loopback-only (`--net=none` for airgapped builds/agent sandboxes) or a userspace TAP relay (`pasta` / `slirp4netns`) for outbound connectivity. Enables true port-space isolation (multiple sandboxes binding `:80`/`:8080` without host collisions) and ephemeral in-sandbox network mutations (`iptables`/`nftables`, `systemd-networkd`, transparent `tailscale0`/WireGuard) that vanish on exit. Arguable priority since it does not apply to unrooted Android/Termux.
- [ ] **Simulated Power-Cycle Reboot (`reboot(RESTART)` / `RESTART2`)**: Split `handle/reboot.rs` `RebootDecision::Shutdown` into `PowerOff` (`POWER_OFF`/`HALT` → exit `0`) and `Restart` (`RESTART`/`RESTART2`). On `Restart` (default-on or opt-in under `--boot` with a rapid-reboot rate limit), tear down the guest's process tree, reset the mount stack back to the seed `VFS` snapshot (preserving persistent seed `:scratch` overlay `TempDir`s and `virtual_meta` while discarding runtime tmpfs/cgroup/`CLONE_NEWNS` mounts, `virtual_unix_sockets`, and `readdir` sessions), and respawn PID 1 via `posix_spawn` + trampoline on the same live `ConsolePty` and `Child` handle with fresh `PidMap`/`ProcessEnvironment`/`FdTable`/`UtsState`.
- [ ] **Configurable / Overridable Systemd Boot Args & Unit Overrides**: Expose ergonomic CLI/builder options under `--boot` (and `--rootfs`) to configure or override systemd PID 1 arguments (e.g., `systemd.unit=`, `systemd.mask=`, `systemd.log_level=`, `systemd.log_target=`, or opting out of automatic unit masking) cleanly without requiring manual `-- /sbin/init ...` overrides or hand-crafted `-m` unit mounts.

### Gauntlet Harness

- [ ] `crates/gauntlet/TODO.md` — Panic context reporting for `Err` returns. When a test returns `Err(...)?`, the temp dir is cleaned up without printing the last stored `Report`. Need a wrapper macro or a "report consumed" flag.

---

## Syscall Coverage Gaps

### Identity (High Priority — Phase 1 Done)

| Syscall | Status | Notes |
|---------|--------|-------|
| `getuid` / `geteuid` / `getgid` / `getegid` | **Done** | Configurable via `--uid`/`--gid`. Defaults to host UID/GID (transparent). |
| `getresuid` / `getresgid` | **Done** | Return virtualized IDs (ruid, euid, suid). Suppressed at entry stop, writes directly to tracee memory. |
| `getgroups` / `setgroups` | **Done** | Return / update virtualized groups list. Mutable via setgroups, stored on ProcessEnvironment. |
| `setuid` / `setgid` | **Done** | Mutable virtual identity and capabilities (`bounding`/`ambient`/`securebits` + `prctl`/`execve`/`capget`/`capset`). |
| `uname` | **Done** | `nodename` → virtual hostname (default `localhost`). |

### Process / PID Namespace (`--init` Mode — Complete)

| Syscall | Status | Notes |
|---------|--------|-------|
| `getpid` | **Done** | Virtualized via `PidMap` in `--init` mode (root guest is PID 1). |
| `getppid` / `gettid` | **Done** | Virtualized via `PidMap` in `--init` mode. |
| `wait4` / `waitid` | **Done** | Virtualized via `PidMap` in `--init` mode with PID 1 orphan reparenting. |

### Signals (`--init` Mode — Complete)

| Syscall | Status | Notes |
|---------|--------|-------|
| `kill` | **Done** | Virtualized via `PidMap` with `siginfo_t.si_pid` translation and PID 1 immunity. |
| `tkill` / `tgkill` | **Done** | Virtualized via `PidMap` in `--init` mode. |

### VFS / Filesystem (Medium Priority — Partially Started)

| Syscall | Status | Notes |
|---------|--------|-------|
| `futimens` | **Done** | Intercepted via `utimensat` with NULL path. Performs `ProcessEnvironment.fd_paths` lookup, RO mount check, and synthetic FD check (`EBUSY`). |
| `mount` / `umount2` | **Done** | Virtualized in `handle/mount.rs` (including `fsopen`/`fsconfig`/`fsmount`/`move_mount`/`mount_setattr` with `ENOSYS` fallback for unimplemented fd-mount syscalls), `CAP_SYS_ADMIN` gating, cross-process `EBUSY`/`MNT_DETACH`, and `--init` sealed vs. non-`--init` Phase 4 passthrough. |
| `sync` / `fsync` / `fdatasync` / `syncfs` | **Not in BPF filter** | Currently pass through. Could be tracked in `ProgramStats` but not strictly required. |
| `fchmodat2` | **Done** | Included in seccomp filter and auto-resolve mapping. |
| `getdents` (legacy) | **Not in BPF filter** | Only `getdents64` is intercepted. Legacy 32-bit `getdents` is ignored. |

### Resources (Completed)

| Syscall | Status | Notes |
|---------|--------|-------|
| `getrlimit` | **Implemented** | Returns virtual limits from `ProcessEnvironment`. |
| `prlimit64` | **Implemented** | Handles both read and write modes for virtual limits. |
| `setrlimit` | **Implemented** | Updates virtual limits in `ProcessEnvironment`. |

### Memory (Low Priority — Not Started)

| Syscall | Status | Notes |
|---------|--------|-------|
| `mmap` / `mprotect` / `munmap` / `brk` | **Not in BPF filter** | Currently pass through. `mmap` with `MAP_FIXED` could collide with `TracerScratchArea`. Low priority unless observed bugs. |

### Network (Low Priority — Partial)

| Syscall | Status | Notes |
|---------|--------|-------|
| `bind` / `connect` / dgram / `SCM_RIGHTS` (`AF_UNIX`) | **Done** | Full Unix domain socket path virtualization and reverse-mapping. |
| `socket` / `ioctl` | **Not in BPF filter** | Removed from seccomp filter (pass through directly). |
| Non-local network isolation | **Not started** | Low priority. Tracked under *Host Network Hiding* and *Linux-Only Network Namespace Isolation* above. |

---

## Completed Features

- **Deep virtual existence** — mount ancestors appear as real directories for stat/readdir/access/chdir
- **Signal propagation** — SIGINT/SIGTSTP/SIGCONT/SIGSTOP with proper SEIZE-mode group-stop handling (PTRACE_LISTEN)
- **process_vm_readv/writev fallback** — automatic PTRACE_PEEKDATA/POKEDATA fallback on EPERM for Android hardened allocators
- **Cross-layer symlink virtualization** — symlink targets in lower layers resolved through VFS mount stack (absolute and relative)
- **Gauntlet redesign** — type-state → `Arc` pattern, `Command`, `Report`, `IntoArgs`, `Scout`
- **Threading support** — CLONE flag detection, shared `ProcessEnvironment`, readdir tgid keying, scratch bump allocator, exit_group, exec cleanup
- **VFS diet + side-effect-free resolution** — modularization and CoW planning/execution split
- **Seccomp-BPF migration** — PTRACE_SEIZE, BPF filter, lazy GETREGS
- **Raw byte sequence paths** — execution engine and VFS use raw byte slices/paths instead of UTF-8 Strings
- **Pure virtual filesystems & `Mount::Empty`** — `HostBacking` (`Host` | `Virtual`), `try_into_host_path`, `Filesystem` virtual emulation hooks, `/dev/null` kernel FD backing for virtual dirs, `-m /path:empty`, and zero-disk `EmptyFilesystem` (`EMPTY_MOUNT_DIR` deleted)
- **Node hiding & path masking** — VFS-internal encapsulation (`same_mount`, `is_lower_overlay_backing`, `needs_virtual_rmdir`), `Filesystem::is_present`/`allows_root_unlink` hooks, `Mount::Absent` (`-m /path:absent` incl. `/:absent` root detachment), disk-backed `Mount::Shadow` (`:shadow`, `:rw,shadow`, `:ro,shadow`), and `OverlayLayer::Absent` (`:absent` overlay layers)
- **Inherit host env by default (`-i` / `--clear-env`)** — flipped `BootstrapOptions.clear_env` / `Mirage::clear_env` to default `false` (replacing `keep_env`/`--keep-env`); `--clear-env` seeds only default `PATH` and virtual `HOSTNAME` (no `HOME`/`TERM`), and Gauntlet Alpine rootfs builders default to `clear_env = true`
- **Bootable Linux Rootfs (PID 1)** — `--console` virtual PTY bridge + `devpts`, `reboot(2)` clean shutdown + PID 1 signal immunity, `statfs`/`fstatfs` `f_type` synthesis + minimal `/dev`, virtual `cgroup2` (`Mount::Cgroup2` at `/sys/fs/cgroup`), extended capabilities (`prctl`/`execve`/`capget`/`capset`), `ioctl(PIDFD_GET_INFO)`, `SCM_CREDENTIALS` rewriting (`sd_notify`), and virtual `/proc/*/loginuid` (`pam_loginuid.so`), verified across Alpine (BusyBox `init`), Ubuntu Noble (`systemd 255`), Fedora 43 (`systemd 258`), Arch Linux (`systemd 263`), and Void Linux (`runit`)
- **Virtual Mount/UTS Namespaces & `container=mirage`** — virtual `CLONE_NEWNS`/`CLONE_NEWUTS` (`unshare`/`clone`/`clone3`) with independent `VFS`/`UtsState` cloning and `/proc/<pid>/ns/{mnt,uts}`, writable mount-root metadata updates, virtualized fd-mount API (`fsopen`/`fsconfig`/`fsmount`/`move_mount`/`mount_setattr`), live `/proc/*/mountinfo` `lseek` refresh, virtual-file `MS_BIND`, and `--boot` defaulting to `container=mirage` (verified across all 5 distros including masked `/etc/systemd/system-generators/lxc` on systemd distros)
