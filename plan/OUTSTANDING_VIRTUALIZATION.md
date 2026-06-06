# Outstanding Syscall Virtualization Analysis

This document outlines the requirements and strategies for virtualizing the remaining syscalls in Mirage to achieve full rootless container isolation.

## 1. Filesystem & VFS Extensions
**Syscalls:** `futimens`, `sync`, `fsync`, `fdatasync`, `mount`, `umount`.

*   **`futimens`:**
    *   **Objective:** Enforce Read-Only (RO) mount constraints and handle virtual file descriptors.
    *   **Implementation:** Look up the FD in `ProcessEnvironment.fd_paths`. 
        *   If the path resides on a `ReadOnly` mount, return `EROFS`.
        *   If the FD is in `synthetic_fds` (e.g., a virtual directory created for a missing ancestor), return `EBUSY` or `EINVAL`.
*   **`mount` / `umount`:**
    *   **Objective:** Prevent tracee escape and host filesystem modification.
    *   **Implementation:** Suppress these syscalls and return `EPERM`. Mirage manages its own internal mount stack; the tracee should not be able to influence host-level mounts.
*   **`sync` / `fsync` / `fdatasync`:**
    *   **Objective:** Passthrough with monitoring.
    *   **Implementation:** Allow these to pass to the host kernel. They should be tracked in `ProgramStats` to measure I/O impact.

## 2. Identity Virtualization — ✅ COMPLETED
**Syscalls:** `getuid`, `geteuid`, `getgid`, `getegid`, `getresuid`, `getresgid`, `getgroups`, `setgroups`, `setfsuid`, `setfsgid`.

*   **Objective:** Provide a consistent "root-like" identity for applications that require UID 0 to function (e.g., package managers).
*   **Implementation:** Suppress these syscalls to return virtualized IDs (defaulting to host UID/GID for transparency, configurable via `--uid`/`--gid`).
*   **Status:** Fully implemented. See `plan/IDENTITY_VIRTUALIZATION.md` for design details.

## 3. Process & PID Namespace — ⏸️ DEFERRED
**Syscalls:** `getpid`, `getppid`, `gettid`, `wait4`, `waitid`.

> **Superseded by `plan/PID_VIRTUALIZATION.md`.**
>
> Partial PID virtualization creates dangerous coherence gaps (e.g. `getpid()` returns a virtual value but `/proc/self/status`, `si_pid`, and `waitpid()` return host values). Deferred until the full coherent PID namespace can be implemented. See `plan/PID_VIRTUALIZATION.md` for the complete surface inventory, architecture, and phased roadmap (estimated 3–6 months).

## 4. Signal Isolation — ⏸️ DEFERRED
**Syscalls:** `kill`, `tkill`, `tgkill`.

> **Superseded by `plan/PID_VIRTUALIZATION.md`.**
>
> Depends on PID namespace foundation. Deferred alongside it.

## 5. Resource Constraints
**Syscalls:** `prlimit64`, `getrlimit`, `setrlimit`.

*   **Objective:** Mask host resource limits and prevent the tracee from exhausting host resources.
*   **Implementation:**
    *   **Read:** Suppress `getrlimit` and `prlimit` (read mode) to return virtual limits specified in the Mirage configuration.
    *   **Write:** Mock `setrlimit` to return success (0) while optionally tracking the requested changes without actually applying them to the host process.

## 6. Memory & Heap
**Syscalls:** `mmap`, `mprotect`, `munmap`, `brk`.

*   **Objective:** Prevent collisions with the tracer's management area and track memory usage.
*   **Implementation:**
    *   **Collision Guard:** For `mmap` with `MAP_FIXED`, verify that the requested address does not overlap with the `TracerScratchArea`.
    *   **Heap Tracking:** Track `brk` calls to maintain an accurate internal view of the tracee's memory layout for diagnostics and `wait` event handling.

## 7. Network Isolation (Low Priority)
**Syscalls:** `socket`, `bind`, `connect`, `listen`, `accept`.

*   **Objective:** Restrict network access to prevent port collisions and host network exposure.
*   **Implementation:**
    *   **Baseline:** Suppress and return `EAFNOSUPPORT` for non-local address families.
    *   **Port Rewriting:** For `bind`, optionally rewrite privileged ports (0-1023) to high-numbered ports on the host.

---

### Implementation Summary Table

| Category | Primary Strategy | Complexity | Priority | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Identity** | Static Mocking (Return 0) | Low | High | ✅ Implemented |
| **Process** | Bi-directional PID Mapping | Medium | — | ⏸️ Deferred (see PID_VIRTUALIZATION.md) |
| **Signals** | PID Translation + Boundary Check | Medium | — | ⏸️ Deferred (see PID_VIRTUALIZATION.md) |
| **VFS (futimens)** | FD Lookup + RO Check | Low | Medium | ✅ Implemented |
| **Resources** | Limit Masking | Low | Medium | ✅ Implemented |
| **Memory** | Passthrough + Collision Guard | Low | Low | 📋 Open |
| **Network** | Suppression / Port Rewriting | High | Low | 📋 Open |
