# LLM Context: Project "Mirage"

## Project Identity
Mirage is a **modular, Rust-based userspace container runtime** built for **Android (Termux)**.
It uses `ptrace` to virtualize the filesystem and intercept system calls, creating a convincing jail without root access.

## Core Component Map

### 1. `src/tracee/` (The Adapter Layer)
* **Purpose**: Encapsulates low-level process control, register access, and memory manipulation.
* **Key Files**: `process.rs` (main interface), `registers.rs`, `memory.rs`.
* **Mechanism**: Uses `libc::ptrace` with `GETREGS` (x86_64) or `GETREGSET` (AArch64).
* **Tribal Knowledge**: Use `mmap` injection to allocate the tracer scratch area. Android's hardened allocator is sensitive, so ensure the injection is performed at a safe syscall boundary (Entry or Exit) and that registers are correctly backed up and restored.

### 2. `src/tracer/hypervisor.rs` (The Orchestrator)
* **Purpose**: The event loop. It waits for ptrace stops (`waitpid`) and dispatches syscalls.
* **Statefulness**: Manages a `HashMap<Pid, ProcessContext>`. 
* **Failure Grace**: If a system call handler returns an `Err`, the orchestrator performs an **emergency resume** (`PTRACE_SYSCALL`) to prevent the process from hanging as a zombie (often by delivering a `SIGKILL`).

### 3. `src/tracer/vfs/mod.rs` (Virtual Filesystem)
* **Purpose**: Logical path resolution and Copy-on-Write (CoW).
* **Stacking**: Manages a generic `Vec<MountEntry>` stack allowing arbitrary layering (Lower, System, Upper, WorkDir).
* **Atomic Operations**:
    * **Opaque Directories**: Implements "Plant-then-Reveal". When resurrecting a deleted directory, it creates a staging directory with the `.wh..wh..opq` marker first, then renames it into place, before finally removing the whiteout.
    * **Atomic Copy-Up**: Upgrading a file from ReadOnly to ReadWrite is done via a staging file and atomic rename.
* **Infinite Loop Prevention**: 
    * `resolve` has a hard limit of **20 symlinks** and **255 path components**.
    * `readdir` returns `EINVAL` for tiny buffers to prevent "Zero-Progress" CPU melt.

### 4. `src/tracer/bootstrap.rs` & `src/app.rs` (CLI & Bootstrap)
* **Purpose**: CLI parsing, physical anchoring, and initial process spawning.
* **Anchoring**: All mount points are opened as `Arc<File>` handles at startup to prevent TOCTOU attacks.
* **Mount Syntax**: supports complex Docker-like `-b host:guest:mode` syntax interleaved with `-s` system macros.
* **Ordering Matters**: Arguments are processed sequentially. A root mount (`-b /path:/`) will shadow any mounts defined *before* it. Always place `-s` or specific sub-mounts *after* the root mount.

## Critical Invariants

1. **Path Isolation**: The child thinks it is at `/`, but it is physically at `workspace/jail`. (Or other mount points).
2. **Whitelist**: Paths like `/dev`, `/proc`, and `/sys` must be passed to the host kernel untouched.
3. **Signal Suppression**: `SIGSTOP` on fork/clone must be swallowed so the parent shell doesn't think the child is suspended.
4. **Syscall Mocking**: Root-like syscalls (`setuid`/`setgid`) are swapped for harmless `getpid` calls on entry to bypass Android Seccomp filters.
5. **Physical Consistency**: Never operate on paths blindly; always resolve against the active mount stack and valid open anchors.

## Deployment Target
* **Primary**: AArch64 (Android/Termux).
* **Secondary**: x86_64 (Standard Linux, primarily for development and debugging).

---

# Build, Lint & Test Commands

## Building

```bash
# Build for current host (x86_64 Linux)
cargo build

# Build for Android (AArch64) - Requires NDK toolchain
# Use cargo-ndk if available, or ensure aarch64-linux-android-clang is in PATH
cargo ndk -t aarch64-linux-android build
# OR if cross-compilation is manually configured:
cargo build --target aarch64-linux-android

# Release build
cargo build --release
```

## Running

```bash
# Basic usage: run a command in the virtualized environment
cargo run -- -b /path/to/jail:/:rw -- /bin/ls -la

# With system mounts (/dev, /proc, /sys)
# IMPORTANT: -s must come AFTER the root mount to avoid being shadowed
cargo run -- -b /path/to/jail:/:rw -s -- /bin/ls

# Pass through environment variables (important for Termux)
cargo run -- --keep-env -b /path:/:rw -- command

# Specify working directory
cargo run -- -w /specific/work/dir -b /path:/:rw -- command
```

## Testing

```bash
# Run all tests
cargo test

# Run a specific test by name
cargo test test_gauntlet_cow_workflow

# Run tests matching a pattern
cargo test cow

# Run tests with output visible
cargo test -- --nocapture

# Run only e2e tests
cargo test --test e2e_gauntlet

# Run only unit tests (in src/)
cargo test --lib

# Run with logging enabled
RUST_LOG=debug cargo test
```

## Linting & Formatting

```bash
# Check formatting
cargo fmt -- --check

# Format code
cargo fmt

# Run clippy for linting
cargo clippy -- -D warnings

# Run clippy with Android target
cargo clippy --target aarch64-linux-android -- -D warnings
```

---

# Code Style Guidelines

## General Principles

- **Be explicit over implicit**: Clarity beats cleverness
- **Fail fast with clear errors**: Use `anyhow::Context` for rich error messages
- **Prefer `Result` over exceptions**: All fallible operations return `Result`
- **Use tracing for observability**: `tracing::debug!`, `info!`, `warn!`, `error!`

## Imports & Organization

### Standard Import Order (by category)
1. Standard library (`std::`, `core::`)
2. External crates (`crate::`, `anyhow::`, `nix::`, `tracing::`)
3. Local modules (`super::`, `self::`)

```rust
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use anyhow::{bail, Context, Result};
use nix::unistd::Pid;
use tracing::{debug, info, trace};

use crate::config::Config;
use crate::tracer::vfs::VFS;
```

### Use Full Paths for Clarity
Prefer `crate::tracer::vfs::VFS` over adding `use crate::tracer::vfs::*;`

## Naming Conventions

| Element | Convention | Example |
|---------|------------|---------|
| Variables | snake_case | `guest_path`, `mount_specs` |
| Functions | snake_case | `resolve_path()`, `add_mount()` |
| Structs/Enums | PascalCase | `MountEntry`, `FsOp::Read` |
| Constants | SCREAMING_SNAKE | `MAX_SYMLINKS = 20` |
| Types | PascalCase | `PathBuf`, `Result<T>` |
| Traits | PascalCase | `Service` (with Service! macro) |
| Private fields | snake_case | `pub guest_path: PathBuf` |

### Boolean Names
Use `is_`, `has_`, `can_` prefixes:
```rust
pub fn is_mount_point(&self, path: &Path) -> bool
pub fn has_pending_operations(&self) -> bool
```

## Error Handling

### Use `anyhow` for Application Code
```rust
use anyhow::{bail, Context, Result};

fn process_path(path: &Path) -> Result<PathBuf> {
    let canonical = path.canonicalize()
        .with_context(|| format!("Failed to canonicalize path: {:?}", path))?;
    Ok(canonical)
}
```

### Use `thiserror` for Library/Error Types
```rust
use thiserror::Error;

#[derive(Error, Debug)]
pub enum VfsError {
    #[error("Path not found: {0}")]
    NotFound(PathBuf),
    
    #[error("Mount point conflict at {0}")]
    MountConflict(PathBuf),
}
```

### Always Handle Errors at Call Site
```rust
// Bad: silently ignoring errors
let _ = some_fn();

// Good: explicit error handling
if let Err(e) = some_fn() {
    tracing::warn!("Operation failed: {}", e);
}
```

## Struct & Enum Design

### Structs: Use `pub` Fields When Simple
```rust
pub struct MountEntry {
    pub host_path: PathBuf,
    pub guest_path: PathBuf,
    pub mode: MountMode,
    pub anchor: Option<Arc<File>>,
}
```

### Enums: Derive Common Traits
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MountMode {
    ReadOnly,
    ReadWrite,
    WorkDir,
}
```

### Use Field Init Shorthand
```rust
// Preferred
Self {
    mounts: Vec::new(),
    readdir_sessions: RefCell::new(HashMap::new()),
}

// Avoid
let mut v = Vec::new();
let rs = RefCell::new(HashMap::new());
Self { mounts: v, readdir_sessions: rs }
```

## Pattern Matching

### Always Handle All Variants
```rust
match mode {
    MountMode::ReadOnly => { /* ... */ }
    MountMode::ReadWrite => { /* ... */ }
    MountMode::WorkDir => { /* ... */ }
}
```

### Use `..` for Partial Matches (with care)
```rust
match error.kind() {
    io::ErrorKind::NotFound => { /* ... */ }
    io::ErrorKind::PermissionDenied => { /* ... */ }
    _ => { /* fallback */ }
}
```

## Testing Conventions

### Unit Tests in Same File
```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_bind_mount_valid() {
        let result = parse_bind_mount("/etc::ro").unwrap();
        assert_eq!(result.len(), 1);
    }
}
```

### Integration Tests in `tests/`
```rust
// tests/e2e_gauntlet.rs
mod common;

use anyhow::Result;
use common::*;

#[test]
#[serial]
fn test_gauntlet_cow_workflow() -> Result<()> {
    let gauntlet = Gauntlet::new();
    // test logic
    Ok(())
}
```

### Test Helpers (Gauntlet Pattern)
See `tests/common/mod.rs` for the `Gauntlet` test harness that provides:
- Temporary directory setup with lower/upper/work layers
- Command execution via `mirage` CLI
- Assertions for file presence in overlay layers

## Performance Considerations

### Avoid Premature Optimization
- Profile first, optimize second
- Focus on algorithmic improvements (O(n) vs O(n²))

### Common Patterns
```rust
// Prefer RefCell over Mutex when single-threaded
pub readdir_sessions: RefCell<HashMap<(Pid, u64), ReaddirSession>>

// Use Arc for shared ownership across threads
pub anchor: Option<Arc<File>>

// Pre-allocate when size is known
let mut results = Vec::with_capacity(expected_size);
```

## Async & Concurrency

This codebase is **synchronous** with manual process management via `ptrace`.
- No `async`/`await`
- No tokio/runtime
- Process state managed via `HashMap<Pid, ProcessContext>`

## Documentation

### Public APIs Should Have Docs
```rust
/// Adds a mount entry to the VFS stack.
///
/// - `host_path`: Physical location on the host filesystem
/// - `guest_path`: Virtual location in the jail
/// - `mode`: ReadOnly, ReadWrite, or WorkDir
pub fn add_mount(
    &mut self,
    host_path: PathBuf,
    guest_path: PathBuf,
    mode: MountMode,
    anchor: Option<Arc<File>>,
)
```

### Use TODO/FIXME for Known Issues
```rust
// TODO(issue#123): This returns ENOENT for nonexistent ancestors
// should return EBUSY per mount point semantics
```

---

# Common Development Tasks

## Adding a New Syscall Handler

1. Add syscall to `src/tracer/syscalls.rs` rule definitions
2. Implement handler in `src/tracer/hypervisor.rs` matching `handle_<syscall_name>`
3. Add VFS resolution if path-based: use `self.vfs.resolve()` 
4. Add tests in appropriate test file

## Adding a New VFS Operation

1. Add to `FsOp` enum in `src/tracer/vfs/mod.rs`
2. Implement in relevant handler (mkdir, rmdir, rename, etc.)
3. Consider CoW semantics: does this need copy-up logic?

## Debugging with Tracing

```rust
// Add verbose logging
tracing::debug!(path = ?guest_path, "Resolving path");

// Conditional compilation for heavy debug
#[cfg(debug_assertions)]
tracing::trace!(registers = ?regs, "Register state");
```

## Running Against Android/Termux

```bash
# On host: build for Android
cargo ndk -t aarch64-linux-android build

# Push to device
adb push target/aarch64-linux-android/debug/mirage /data/local/tmp/

# Run on device (Termux)
termux-chroot /data/local/tmp/mirage -b /sdcard:/sdcard:rw -- /bin/ls
```
