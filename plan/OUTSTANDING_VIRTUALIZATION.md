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

## 2. Identity Virtualization
**Syscalls:** `getuid`, `geteuid`, `getgid`, `getegid`, `getresuid`, `getresgid`, `getgroups`, `setgroups`.

*   **Objective:** Provide a consistent "root-like" identity for applications that require UID 0 to function (e.g., package managers).
*   **Implementation:** Suppress these syscalls to return virtualized IDs (defaulting to `0`). This ensures consistency with the existing `setuid`/`setgid` mocks and maintains the illusion of a privileged environment within the jail.

## 3. Process & PID Namespace
**Syscalls:** `getpid`, `getppid`, `gettid`, `wait4`, `waitid`.

*   **Objective:** Isolate the tracee from the host process tree and provide stable PID numbering.
*   **Implementation:**
    *   **State:** Introduce a `PidMap` in the `Hypervisor` to maintain mappings between `HostPID` and `GuestPID`.
    *   **Getters:** `getpid`, `getppid`, and `gettid` should be suppressed to return the mapped `GuestPID`.
    *   **Waiters:** `wait4` and `waitid` require bi-directional translation. 
        *   **Entry:** Translate `GuestPID` arguments to `HostPID`.
        *   **Exit:** Translate the returned `HostPID` back to the `GuestPID` for the tracee.

## 4. Signal Isolation
**Syscalls:** `kill`, `tkill`, `tgkill`.

*   **Objective:** Restrict signaling to processes within the virtualized process tree.
*   **Implementation:**
    *   The handler must validate the target PID against the `PidMap`.
    *   If the target is outside the mapping (host process), return `ESRCH`.
    *   If valid, rewrite the `GuestPID` argument to the corresponding `HostPID` before allowing the syscall to proceed.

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

| Category | Primary Strategy | Complexity | Priority |
| :--- | :--- | :--- | :--- |
| **Identity** | Static Mocking (Return 0) | Low | High |
| **Process** | Bi-directional PID Mapping | Medium | High |
| **Signals** | PID Translation + Boundary Check | Medium | High |
| **VFS (futimens)** | FD Lookup + RO Check | Low | Medium |
| **Resources** | Limit Masking | Low | Medium |
| **Memory** | Passthrough + Collision Guard | Low | Low |
| **Network** | Suppression / Port Rewriting | High | Low |
