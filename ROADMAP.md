# Mirage: Implementation Roadmap

This document outlines the sequential stages of Mirage's development. Our roadmap is prioritized by direct usability: **perfecting robust, out-of-the-box partial filesystem virtualization (VFS overlays) is our primary goal**. Full system-wide process namespace virtualization (replacing `proot`) is a secondary compatibility target.

---

## Stage 1: Filesystem (VFS) Correctness & Redesign (Active Focus)

Before adding further syscall compatibility layers, the core VFS overlay architecture must be made robust and correct.

*   **VFS Overlay Architecture Redesign** (See [VFS_OVERLAY_REDESIGN.md](plan/VFS_OVERLAY_REDESIGN.md))
    *   Replace flat `MountEntry` struct with self-describing `Mount` enum (`Identity`, `Bind`, `Overlay`).
    *   Introduce unified `-m` mount argument syntax with strict 1:1 round-trip serialization (one argument = one mount; overlay layers comma-separated within a single argument).
    *   Encapsulate mount tracking in `MountStack` with reverse-lookup first-match semantics for correct Linux shadowing.
    *   Restructure workdir/CWD resolution to use VFS path resolution instead of duplicate scanning logic.
    *   Add TOCTOU anchor protection for mount points (open file descriptors to prevent path races).
*   **Safe Guest Mount Virtualization** (See [GUEST_MOUNT_VIRTUALIZATION.md](plan/GUEST_MOUNT_VIRTUALIZATION.md))
    *   Virtualize guest-initiated `mount` and `umount2` calls. Mirage must prevent guest processes from modifying host mounts while allowing internal virtual mount-stack mutations.
*   ~~**Raw Byte Sequence Paths (Non-UTF-8 Correctness)**~~ (Completed)
    *   ~~Refactor the execution engine and VFS to handle pathnames, arguments, and environment variables as raw byte sequences (`[u8]` / `OsString` / `PathBuf`) instead of UTF-8 `String`s. Linux pathnames are arbitrary byte sequences; forcing UTF-8 is a core correctness flaw.~~

---

## Stage 2: Core Platform & Cleanups

Small, high-impact improvements to reduce ptrace overhead and expand basic coverage.

*   **Remove Debug-only Traps from BPF Filter**
    *   Remove `socket`, `connect`, and `ioctl` from the x86_64 BPF filter (or implement minimal `EAFNOSUPPORT` guards) to eliminate redundant ptrace context-switch overhead for non-virtualized operations.
*   **Trap `fchmodat2`**
    *   Add `fchmodat2` to the seccomp BPF filter and auto-resolve DSL rules to ensure chmod operations are correctly intercepted across all overlay layers.

---

## Stage 3: Identity & Resource Virtualization

Simulating root identity and environment limits for tool compatibility.

*   **Extended Identity Virtualization**
    *   Add scratch-memory write handlers for multi-value identity syscalls (`getresuid`, `getresgid`, `getgroups`, `setgroups`).
    *   Implement mutable identity mutation via `setgroups`, `setfsuid`, and `setfsgid`.
*   **Resource Limit Mocking**
    *   Mock `setrlimit` to report success while virtualizing read limits (`getrlimit`, `prlimit64`) within `ProcessEnvironment` to prevent tracees from exhausting host limits.

---

## Stage 4: VFS Hardening

*   **Virtualize `futimens`**
    *   Intercept `futimens` (via `utimensat` with NULL path). Verify against RO mount rules and synthetic directory file descriptors.

---

## Stage 5: Process Namespace Virtualization (Deferred)

This stage is deferred until the VFS overlay redesign is fully validated and stable. It will only be enabled when running in **Init Mode** (via `--init` or `--rootfs`).

*   **CLI Interface: `--init` & `--rootfs`**
    *   Expose the explicit `--init` flag to enable process space isolation.
    *   Implement the `--rootfs <path>` macro to automatically bind mount a guest rootfs, wire `/proc`, `/sys`, and `/dev` back to the host, and auto-promote the execution to `--init`.
*   **Bi-directional `PidMap`**
    *   Introduce `PidMap` in `Hypervisor` to map Host PIDs/TIDs to virtualized Guest PIDs/TIDs.
    *   Assign virtual PIDs at bootstrap, fork, and thread clone stops.
*   **Signal Translation**
    *   Intercept signal delivery (`PTRACE_GETSIGINFO` / `PTRACE_SETSIGINFO`) and rewrite `siginfo_t.si_pid` to virtual PIDs (crucial for `SIGCHLD` and `SIGIO`).
    *   Translate guest target PIDs to host PIDs on `kill`, `tkill`, and `tgkill` entries.
*   **`wait4` / `waitid` Translation**
    *   Translate target PID arguments on entry; translate returned child process PIDs on exit.
*   **`/proc` Directory and Content Virtualization**
    *   Intercept `getdents64` on `/proc` to remap numeric directory names to guest PIDs.
    *   Intercept `read` on `/proc/<pid>/status` and `/proc/<pid>/stat` to filter and rewrite host PIDs to guest PIDs in-flight.

---

## Stage 6: Diagnostics & Platform Integration

*   **Memory Collision Guard**
    *   Verify that tracee `mmap(MAP_FIXED)` calls do not collide with the `TracerScratchArea` space.
*   **Android Validation**
    *   Compile and validate the test suite on `aarch64-linux-android` under Termux environments.
*   **Gauntlet Working Directory**
    *   Update the Gauntlet test harness to support setting and verifying custom working directories.
