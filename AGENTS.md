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

### 3. `vfs.rs` (Virtual Filesystem)
* **Purpose**: Logical path resolution and Copy-on-Write (CoW).
* **Stacking**: Manages a generic `Vec<MountEntry>` stack allowing arbitrary layering (Lower, System, Upper, WorkDir).
* **Atomic Operations**:
    * **Opaque Directories**: Implements "Plant-then-Reveal". When resurrecting a deleted directory, it creates a staging directory with the `.wh..wh..opq` marker first, then renames it into place, before finally removing the whiteout.
    * **Atomic Copy-Up**: Upgrading a file from ReadOnly to ReadWrite is done via a staging file and atomic rename.
* **Infinite Loop Prevention**: 
    * `resolve` has a hard limit of **40 iterations**.
    * `readdir` returns `EINVAL` for tiny buffers to prevent "Zero-Progress" CPU melt.

### 4. `main.rs` (CLI & Bootstrap)
* **Purpose**: CLI parsing and physical anchoring.
* **Anchoring**: All mount points are opened as `Arc<File>` handles at startup to prevent TOCTOU attacks.
* **Mount Syntax**: supports complex Docker-like `-b host:guest:mode` syntax interleaved with `-s` system macros.

## Critical Invariants

1. **Path Isolation**: The child thinks it is at `/`, but it is physically at `workspace/jail`. (Or other mount points).
2. **Whitelist**: Paths like `/dev`, `/proc`, and `/sys` must be passed to the host kernel untouched.
3. **Signal Suppression**: `SIGSTOP` on fork/clone must be swallowed so the parent shell doesn't think the child is suspended.
4. **Syscall Mocking**: Root-like syscalls (`setuid`/`setgid`) are swapped for harmless `getpid` calls on entry to bypass Android Seccomp filters.
5. **Physical Consistency**: Never operate on paths blindly; always resolve against the active mount stack and valid open anchors.

## Deployment Target
* **Primary**: AArch64 (Android/Termux).
* **Secondary**: x86_64 (Standard Linux, primarily for development and debugging).
