# LLM Context: Project "Mirage"

## Project Identity
Mirage is a **modular, Rust-based userspace container runtime** built for **Android (Termux)**.
It uses `ptrace` to virtualize the filesystem and intercept system calls, creating aconvincing jail without root access.

## Core Component Map

### 1. `adapter.rs` (Hardware Abstraction)
* **Purpose**: Encapsulates the heavy-lifting of register access and memory manipulation.
* **Mechanism**: Uses `libc::ptrace` with `GETREGS` (x86_64) or `GETREGSET` (AArch64).
* **Tribal Knowledge**: Never use `mmap` for injection; Android's hardened allocator will trigger a fatal error. Use the red-zone stack manipulation provided by the adapter.

### 2. `mirage.rs` (The Orchestrator)
* **Purpose**: The event loop. It waits for ptrace stops (`waitpid`) and dispatches syscalls.
* **Statefulness**: Manages a `HashMap<Pid, ProcessContext>`. 
* **Failure Grace**: If a system call handler returns an `Err`, the orchestrator performs an **emergency resume** (`PTRACE_SYSCALL`) to keep the guest alive.

### 3. `unionfs.rs` (Virtual Filesystem)
* **Purpose**: Logical path resolution and Copy-on-Write (CoW).
* **Strategy**: Implements a logical walk of paths component by component to respect whiteouts (`.wh.`) and iterative symlinks.
* **Infinite Loop Prevention**: `read_readdir_session` returns `EINVAL` if the provided buffer is too small for a single entry, preventing "Zero-Progress" CPU melt.

## Critical Invariants

1. **Path Isolation**: The child thinks it is at `/`, but it is physically at `workspace/jail`.
2. **Whitelist**: Paths like `/dev`, `/proc`, and `/sys` must be passed to the host kernel untouched.
3. **Signal Suppression**: `SIGSTOP` on fork/clone must be swallowed so the parent shell doesn't think the child is suspended.
4. **Syscall Mocking**: Root-like syscalls (`setuid`/`setgid`) are swapped for harmless `getpid` calls on entry to bypass Android Seccomp filters.

## Deployment Target
* **Primary**: AArch64 (Android/Termux).
* **Secondary**: x86_64 (Standard Linux, primarily for development and debugging).
