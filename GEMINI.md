# Mirage Memory: Rootless Container Runtime

## Purpose
**Mirage** is a Rust-based, ptrace-powered container runtime designed primarily for **aarch64** (Termux/Android). It creates a "Jail" environment with a Copy-on-Write (CoW) filesystem without requiring root privileges, namespaces, or kernel-level overlayfs.

## Core Pillars

### 1. Modular "Service-Level" Architecture
The project is split into distinct components:
*   **Hardware Adapters (`adapter.rs`)**: Abstraction layer for CPU register manipulation. Supports `x86_64` (for debugging) and `aarch64` (primary target).
*   **Event Orchestrator (`mirage.rs`)**: The `ptrace` brain. Manages process attachment, wait loops, and dispatches syscall events to stateful `ProcessContext` runners.
*   **Virtual Filesystem (`vfs.rs`)**: Logical implementation of directory merging, CoW, and iterative symlink resolution.
*   **CLI Front-end (`main.rs`)**: Handles bootstrapping the jail and starting the initial process using advanced mount stacking syntax.

### 2. Virtualization Strategy
*   **Path Redirection**: Intercepts `openat`, `mkdirat`, etc. If a path resides in the virtual `/work` mount, it is translated into a physical path in the corresponding layer (Upper/Lower/System).
*   **Physical Anchoring**: All mount points are anchored with open file descriptors at startup to prevent race conditions.
*   **Ghost Stack Injection**: Strings (like translated paths) are injected into the guest's stack (`sp - 1024`) to avoid triggering Android's hardened allocator guards.
*   **Syscall Mocking**: `setuid`/`setgid` are transparently swapped for `getpid` and return `0` on exit to prevent Seccomp-triggered crashes.

### 3. Resilience & Graceful Failure
*   **Emergency Resume**: If any virtualization logic fails (e.g., memory peeking error), the orchestrator automatically resumes the child with `PTRACE_SYSCALL` to prevent hangs.
*   **Infinite Loop Prevention**: Readdir logic returns `EINVAL` if the provided buffer is too small to fit a single entry, preventing "Zero-Progress" CPU melt in standard Unix tools.
*   **Iterative Resolution**: Symlinks are resolved iteratively (limit: 40) to prevent escape-via-host-absolute-link and circular resolution hangs.
*   **Atomic State**: Uses "Plant-then-Reveal" and staging/rename strategies for all VFS mutations (Copy-up, Resurrection).

## Workspace Layout
* `workspace/jail/`: The physical root of the jailed environment (optional mount point).
* `workspace/lower/`: Read-only base layer.
* `workspace/upper/`: Read-write persistence layer.
* `/work`: The virtual guest-facing mount point for the VFS.

## Current Maturity
* [x] Fork-tree state tracking.
* [x] Multi-architecture support.
* [x] Whiteout persistence.
* [x] Modular, OOP-aligned codebase.
* [x] Opaque Directory Support (.wh..wh..opq).
* [x] Atomic Copy-Up (Staging).
* [x] Strict EXDEV boundaries.
