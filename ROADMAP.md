# Mirage: Implementation Roadmap

This document outlines the remaining prioritized stages of Mirage's development. Core VFS overlay redesign, seccomp-BPF migration, identity/UTS/rlimit virtualization, `AF_UNIX` path virtualization, `fchmodat2`, `futimens`, and Android validation (device + KVM CI) are complete — see [TODO.md](TODO.md) and `plan/done/`.

---

## Stage 1: VFS & Mount Polish (Active Focus)

*   **Safe Guest Mount Virtualization** (See [GUEST_MOUNT_VIRTUALIZATION.md](plan/GUEST_MOUNT_VIRTUALIZATION.md), Phases 2–4)
    *   Virtualize guest-initiated `mount` (`MS_BIND`, `proc`, `sysfs`, `tmpfs`) and `umount2` calls instead of suppressing with `EPERM`, while preventing host mount modifications.
*   **Mount Target Validation**
    *   Require the mount target (and its parent directory) to exist in the VFS view prior to mounting (startup panic for CLI mounts; `ENOENT` for dynamic guest `mount`).
*   **Upper-to-Lower Layer Recycling & Marker Preservation**
    *   Support remounting a prior upper layer (preserving `.wh.<name>` and `.wh..wh..opq` markers) as a read-only lower layer under a fresh upper layer, with unit and E2E tests.
*   **Persistent Mount Ownership Metadata**
    *   Persist virtual `uid`/`gid` and `S_ISUID`/`S_ISGID` bits across invocations (building on `plan/done/KERNEL_FIDELITY.md` Step 21's in-memory metadata table).
*   **Default `keep_env` to `true`**
    *   Flip `BootstrapOptions.keep_env` default to `true` with a `--clean-env` opt-out (container `--rootfs`/`--init` mode remains clean by default).

---

## Stage 2: Process Namespace Virtualization (Deferred)

Deferred indefinitely until prioritized. When implemented, it will only be enabled in **Init Mode** (via `--init` or `--rootfs`). See [PID_VIRTUALIZATION.md](plan/PID_VIRTUALIZATION.md).

*   **CLI Interface: `--init` & `--rootfs`**
    *   Expose `--init` to enable process space isolation, and `--rootfs <path>` to bind mount a guest rootfs, wire `/proc`, `/sys`, and `/dev`, and auto-promote to `--init`.
*   **Bi-directional `PidMap`**
    *   Map Host PIDs/TIDs to virtualized Guest PIDs/TIDs at bootstrap, fork, and thread clone stops.
*   **Signal Translation**
    *   Rewrite `siginfo_t.si_pid` on signal delivery and translate guest target PIDs on `kill`, `tkill`, and `tgkill`.
*   **`wait4` / `waitid` Translation**
    *   Translate target PID arguments on entry and returned child PIDs on exit.
*   **`/proc` Directory and Content Virtualization**
    *   Remap numeric directory names in `getdents64` on `/proc` and rewrite PIDs in `/proc/<pid>/status` and `/proc/<pid>/stat`.
*   **Pure Virtual Filesystems & Type-Safe `ResolutionResult.host_path`**
    *   Revisit `Option<PathBuf>` / `HostBacking` on `ResolutionResult` when introducing host-less virtual filesystems (starting with `/proc` emulation and emulated `EmptyFilesystem`).

---

## Stage 3: Low-Priority Hardening & Diagnostics

*   **Memory Collision Guard**
    *   Ensure tracee `mmap(MAP_FIXED)` calls cannot collide with `TracerScratchArea`.
*   **Gauntlet `Err` Return Diagnostics** (See [test-harness/gauntlet/TODO.md](test-harness/gauntlet/TODO.md))
    *   Print the last stored `Report` when a test returns `Err(...)?` instead of panicking.
*   **Minor Syscalls**
    *   Legacy 32-bit `getdents` and optional `sync`/`fsync`/`fdatasync`/`syncfs` pass-through stats tracking.
