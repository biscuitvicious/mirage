# Non-UTF-8 Path & String Refactoring Plan

Mirage currently decodes tracee pathnames, command arguments, and environment variables from tracee memory into standard UTF-8 Rust `String`s using `String::from_utf8_lossy`. While simple, this is a correctness flaw. Linux allows arbitrary non-null-terminated byte sequences (excluding `\0`) in paths and filenames. A container runtime must be completely transparent to these sequences to prevent path resolution and execution failures for files with invalid UTF-8 names.

This document outlines the proposed design and implementation strategy to transition the tracee memory reader, registry decoding, and syscall handler logic to use raw bytes (`Vec<u8>`), `OsString`, and `PathBuf` types.

---

## 1. Architectural Changes

The core transition replaces `String` decoding with byte-based `OsString`/`PathBuf` decoding:

```mermaid
graph TD
    subgraph Current
        raw_current[Raw Memory Bytes] -->|String::from_utf8_lossy| lossy_str[String]
        lossy_str -->|Into| path_current[PathBuf]
    end

    subgraph Proposed
        raw_prop[Raw Memory Bytes] -->|OsStringExt::from_vec| os_str[OsString]
        os_str -->|PathBuf::from| path_prop[PathBuf]
    end
```

### A. Tracee Memory Reader (`src/tracee/memory/read.rs`)
*   **Rename / Replace `read_string`:**
    *   Introduce `read_path(&self, address: u64) -> nix::Result<PathBuf>` which reads null-terminated raw bytes from tracee memory and maps them to `PathBuf` via `std::os::unix::ffi::OsStringExt::from_vec`.
    *   Introduce `read_bytes_to_null(&self, address: u64) -> nix::Result<Vec<u8>>` to read raw null-terminated bytes for low-level byte-oriented operations (e.g. shebang parsing).
*   **Refactor `read_string_array`:**
    *   Rewrite to `read_os_string_array(&self, address: u64) -> nix::Result<Vec<OsString>>` to read command-line arguments (`argv`) and environment variables (`envp`) as raw byte arrays.

### B. Registry Decoder (`src/registry/mod.rs`)
*   Update `Registry::paths` and `Registry::decode` to use `read_path` instead of `read_string` when decoding syscall parameters of kind `ArgKind::PathPtr`.
*   Note that `SyscallPath` in `src/registry/types.rs` already stores `path: Option<PathBuf>`, so it does not need type changes.

### C. VFS Layer (`src/tracer/vfs/`)
*   The VFS path resolution engine (`resolve.rs`, `ops.rs`, etc.) is already fully path-based (`&Path` and `PathBuf`), so it naturally supports non-UTF-8 sequences once the inputs are correct. No major type refactorings are needed in VFS resolution itself.

---

## 2. Syscall Handler Refactoring

### A. `execve` / `execveat` (`src/tracer/handle/execve.rs`)
*   **Paths:** Read the command path via `read_path` (returns `PathBuf` instead of `String`).
*   **Arguments & Envs:** Read `argv` and `envp` via `read_os_string_array` (returns `Vec<OsString>` instead of `Vec<String>`).
*   **Shebang Parsing:** Read script headers as bytes via `read_bytes_to_null`. Perform byte-oriented checking (`starts_with(b"#!")`) and split by whitespace bytes (e.g., using `split(|c| c.is_ascii_whitespace())`) to extract the interpreter path and arguments as `PathBuf`/`OsString` without string-level conversions.
*   **ELF PT_INTERP Parsing:** `read_elf_interp` must be updated to return `PathBuf` or raw bytes.

### B. `getcwd` (`src/tracer/handle/getcwd.rs`)
*   Read `host_path` via `read_path`.
*   Directly resolve guest path as `PathBuf` (avoids string conversions).
*   Convert guest path to `CString` using `guest_path.try_to_cstring()` and write back to tracee memory.

### C. `link` / `linkat` (`src/tracer/handle/link.rs`)
*   Read source and destination paths via `read_path` (returns `PathBuf`).
*   Check for empty path via `.as_os_str().is_empty()` instead of `.is_empty()`.
*   Resolve paths, map back to `CString` via `try_to_cstring()`, and write rewritten paths back to tracee scratch space.

### D. `rename` / `renameat` / `renameat2` (`src/tracer/handle/rename.rs`)
*   Read old and new paths via `read_path` and resolve them as `PathBuf`.

---

## 3. Implementation Checklist

- [ ] **Step 1: Refactor Tracee Memory Reader**
    - [ ] Implement `read_path(addr)` using `OsString::from_vec`.
    - [ ] Implement `read_bytes_to_null(addr)`.
    - [ ] Refactor `read_string_array(addr)` to `read_os_string_array(addr) -> nix::Result<Vec<OsString>>`.
    - [ ] Update memory reader unit tests in `src/tracee/memory/tests.rs` to assert correct behavior with invalid UTF-8 bytes (e.g. `[0xFF, 0xFE, 0x00]`).
- [ ] **Step 2: Update Registry Decoder**
    - [ ] Replace `read_string` with `read_path` in `src/registry/mod.rs`.
- [ ] **Step 3: Refactor Syscall Handlers**
    - [ ] Refactor `src/tracer/handle/getcwd.rs`.
    - [ ] Refactor `src/tracer/handle/link.rs`.
    - [ ] Refactor `src/tracer/handle/rename.rs`.
    - [ ] Refactor `src/tracer/handle/execve.rs` (paths, argv/envp, shebang split, ELF interpreter).
- [ ] **Step 4: Integration Verification**
    - [ ] Compile and verify via `cargo check --tests`.
    - [ ] Run fast verification tests via `./scripts/check-all-the-things`.
- [ ] **Step 5: E2E Test Case for Non-UTF-8 Paths**
    - [ ] Add an integration test in `tests/e2e_gauntlet.rs` that creates a file containing raw non-UTF-8 bytes in its filename (e.g. using `std::os::unix::ffi::OsStrExt`).
    - [ ] Verify that Mirage successfully copies up, virtualizes, and handles the non-UTF-8 file without panic or error.
