# Mirage: Implementation Roadmap

This document outlines the remaining prioritized stages of Mirage's development. Core VFS overlay redesign, seccomp-BPF migration, identity/UTS/rlimit virtualization, `AF_UNIX` path virtualization, `fchmodat2`, `futimens`, and Android validation (device + KVM CI) are complete — see [TODO.md](TODO.md) and `plan/done/`.

---

## Stage 1: VFS & Mount Polish (Active Focus)

*   **Safe Guest Mount Virtualization** *(Complete — see [done/GUEST_MOUNT_VIRTUALIZATION.md](plan/done/GUEST_MOUNT_VIRTUALIZATION.md))*
    *   `CAP_SYS_ADMIN`-gated guest `mount(2)` (`MS_BIND`/`MS_REC`, `MS_REMOUNT`, `MS_MOVE`, propagation, `tmpfs`/`ramfs`, `proc` with `--init` `PidMap`, `sysfs`, `devtmpfs`, `overlay`) and `umount2(2)` (cross-process `EBUSY`, `MNT_DETACH`, `UMOUNT_NOFOLLOW`), `ENOSYS` fd-mount fallback for `util-linux` `mount(8)`, and `--init` sealed (`ENODEV`/`EINVAL`) vs. non-`--init` Phase 4 host passthrough.
*   **Mount Target Validation**
    *   Require the mount target (and its parent directory) to exist in the VFS view prior to mounting (startup panic for CLI mounts; `ENOENT` for dynamic guest `mount`).
*   **Upper-to-Lower Layer Recycling & Marker Preservation**
    *   Support remounting a prior upper layer (preserving `.wh.<name>` and `.wh..wh..opq` markers) as a read-only lower layer under a fresh upper layer, with unit and E2E tests.
*   **Persistent Mount Ownership Metadata**
    *   Persist virtual `uid`/`gid` and `S_ISUID`/`S_ISGID` bits across invocations (building on `plan/done/KERNEL_FIDELITY.md` Step 21's in-memory metadata table).

---

## Stage 2: Rootfs, Virtual `/proc`, & Process Namespace Virtualization *(Complete)*

VFS Mode `--rootfs` + pure virtual `/proc` (`Mount::Proc`) ([done/ROOTFS_AND_PROCFS.md](plan/done/ROOTFS_AND_PROCFS.md)) and coherent Init Mode (`--init`, default for `--rootfs` with `--no-init` opt-out) ([done/PID_VIRTUALIZATION.md](plan/done/PID_VIRTUALIZATION.md)) are complete.

*   **`--init` Mode: Coherent PID/Signal/Wait/PGID/SID/`/proc` Namespace** (Complete — see [done/PID_VIRTUALIZATION.md](plan/done/PID_VIRTUALIZATION.md))
    *   All 8 steps landed: mode-aware seccomp BPF filter, monotonic bidirectional `PidMap`, `kill`/`tkill`/`tgkill` and `siginfo_t.si_pid`, `wait4`/`waitid` with PID 1 orphan reparenting, `/proc/<guest_pid>` filtering & `status`/`stat` rewriting, PGID/SID/`TIOCGPGRP`/`TIOCSPGRP`, `pidfd_open`, `getsockopt(SO_PEERCRED)` (with virtual UID/GID sync), `fcntl` locks/owners, and `--rootfs` auto-promotion to `--init` (`--no-init` opt-out).

---

## Stage 3: Bootable Linux Rootfs *(Complete)*

*   **Boot Any Linux Rootfs as PID 1** *(Complete — see [done/BOOTABLE_LINUX_ROOTFS.md](plan/done/BOOTABLE_LINUX_ROOTFS.md))*
    *   All 8 steps landed: virtual console PTY bridge (`--console`) + `devpts`, `reboot(2)` interception + PID 1 signal immunity, `statfs`/`fstatfs` `f_type` synthesis + minimal `/dev`, virtual `cgroup2` (`Mount::Cgroup2` at `/sys/fs/cgroup`), extended capabilities (`bounding`/`ambient`/`securebits` + `prctl` + `execve` caps + `capget`/`capset` PID translation), `ioctl(PIDFD_GET_INFO)`, `SCM_CREDENTIALS` rewriting (`sd_notify`), and virtual `/proc/*/loginuid` (`pam_loginuid.so`).
    *   Verified end-to-end across Alpine Linux (BusyBox `/sbin/init`, default CI E2E), Ubuntu Noble 24.04 (`systemd 255.4`), Fedora 43 (`systemd 258.11`), Arch Linux (`systemd 263`), and Void Linux (`runit-init`) with clean login, root shell, and `poweroff` (`rc=0`).
*   **Virtual Mount/UTS Namespaces & `container=mirage`** *(Complete — see [done/VIRTUAL_MOUNT_NAMESPACES.md](plan/done/VIRTUAL_MOUNT_NAMESPACES.md))*
    *   All 5 steps landed: virtual `CLONE_NEWNS` and `CLONE_NEWUTS` across `unshare`/`clone`/`clone3` with independent `VFS`/`UtsState` cloning and `/proc/<pid>/ns/{mnt,uts}`, writable mount-root metadata updates (fixing systemd `step CREDENTIALS` `EBUSY`), virtualized fd-mount API (`fsopen`/`fsconfig`/`fsmount`/`move_mount`/`mount_setattr`), live `/proc/*/mountinfo` `lseek(0, SEEK_SET)` refresh, virtual-file `MS_BIND` backing, and `--boot` defaulting to `container=mirage` verified across all 5 distros (including masked `/etc/systemd/system-generators/lxc` on Ubuntu, Fedora, and Arch).

---

## Stage 4: Low-Priority Hardening & Diagnostics

*   **Memory Collision Guard**
    *   Ensure tracee `mmap(MAP_FIXED)` calls cannot collide with `TracerScratchArea`.
*   **Gauntlet `Err` Return Diagnostics** (See [crates/gauntlet/TODO.md](crates/gauntlet/TODO.md))
    *   Print the last stored `Report` when a test returns `Err(...)?` instead of panicking.
*   **Minor Syscalls**
    *   Legacy 32-bit `getdents` and optional `sync`/`fsync`/`fdatasync`/`syncfs` pass-through stats tracking.
