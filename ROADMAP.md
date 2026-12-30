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

---

## Stage 2: Rootfs, Virtual `/proc`, & Process Namespace Virtualization

Split into two sequential plans — VFS Mode `--rootfs` + virtual `/proc` ships first, followed by opt-in Init Mode (`--init`).

*   **`--rootfs` Macro & Pure Virtual `ProcFilesystem` (VFS Mode)** (See [ROOTFS_AND_PROCFS.md](plan/ROOTFS_AND_PROCFS.md))
    *   `--rootfs <spec>` layout macro binding/overlaying `/`, mounting `/proc`, `/sys:ro` (if present), `/dev`, and ephemeral `/tmp`, with `clear_env: true` and default `workdir: /`.
    *   `Mount::Proc` (`-m /proc:proc`) on `HostBacking::Virtual` synthesizing `/proc/mounts`, `/proc/*/mountinfo`, `/proc/sys/kernel/{hostname,domainname}`, and `/proc/{self,thread-self}` via `memfd` at `open` time (keeping `read()` out of seccomp).
*   **`--init` Mode: Coherent PID/Signal/Wait/PGID/SID/`/proc` Namespace** (See [PID_VIRTUALIZATION.md](plan/PID_VIRTUALIZATION.md))
    *   Validate `PTRACE_SETSIGINFO` rewriting (Experiment), then add mode-aware seccomp BPF filter and monotonic bidirectional `PidMap` (`getpid`/`getppid`/`gettid`/`prlimit64`).
    *   Translate `kill`/`tkill`/`tgkill` and `siginfo_t.si_pid`, `wait4`/`waitid` with PID 1 orphan reparenting, `/proc/<guest_pid>` filtering & `status`/`stat` rewriting, and PGID/SID/`TIOCGPGRP`/`TIOCSPGRP` handling.
    *   Evaluate `pidfd_open`/`fcntl`/`SO_PEERCRED` on Alpine workloads, promote `--rootfs` to `--init` (with `--no-init` opt-out), and validate `tini`/`dumb-init`/`ps`/job control.

---

## Stage 3: Low-Priority Hardening & Diagnostics

*   **Memory Collision Guard**
    *   Ensure tracee `mmap(MAP_FIXED)` calls cannot collide with `TracerScratchArea`.
*   **Gauntlet `Err` Return Diagnostics** (See [crates/gauntlet/TODO.md](crates/gauntlet/TODO.md))
    *   Print the last stored `Report` when a test returns `Err(...)?` instead of panicking.
*   **Minor Syscalls**
    *   Legacy 32-bit `getdents` and optional `sync`/`fsync`/`fdatasync`/`syncfs` pass-through stats tracking.
