# Mirage Development Guidelines

## General

#### Import ordering
  1. `std`
  2. dependencies
  3. different workspace crates (e.g. `util::`)
  4. same crate (`crate::`)
  5. parent module (`super::`).

#### Method ordering
From most public at the top to most private at the bottom.

#### Error Handling
Use `Result`s and `?`-shortcuts whenever possible, avoiding `panic`s. `Result` type relevant to current context, but generally prefer `anyhow::Result` over `Box<dyn Error>` or manual `Result` types where context is needed. **Examples:**
  - Tracer: `anyhow::Result` + `.with_context()`.
  - VFS: `io::Result`.
  - Handlers + Tracee: `nix::Result`.
  - Utils/Libraries: `thiserror`.
    
#### Logging
`tracing`, configured in `src/logging.rs`. Use `#[instrument(...)]` on key methods. Use spans for key workflows. Use `debug` for debugging messages, `info` level for key state tracking, `warn` for recoverable errors, `error` for invalid state or critical errors.

#### Comments
Code should be self-documenting. No code comments unless explicitly asked. Use idiomatic doc-comments for APIs / libraries / public methods.

#### Emojis
May be used internally in comments / debug / tests. No emojis in user-facing/production messages.

#### Tests
  - `#[cfg(test)] mod tests` inline for unit tests.
  - E2E in `tests/e2e_*.rs` using rstest + gauntlet harness.

## Handler Architecture (handle/ module)

#### One module per syscall domain
Group tightly related syscalls (e.g., dup/dup2/dup3/fcntl dup).

#### Handlers are free functions
Taking `&mut TracedThread` as first arg.

#### Dispatcher in `handle/mod.rs`
Uses `match syscall.no { ... }` with explicit arms for handler delegation. Generally syscall nr should not need to be checked in handlers.

#### Syscall Suppression/Mocking
`Syscall::suppress()`: Generic entry-time suppression (load regs + suppress).

#### Pre-resolve vs Post-resolve
Handlers that suppress before path resolution go in the match arm before path/fd resolution; handlers that need resolved paths run after.

#### Helper Methods
(`resolve_guest_path`, `allocate_scratch_memory`, `auto_resolve_path_arg`, etc.) stay on `TracedThread` for now. Handlers call them via `thread.method()`.

## Ptrace Model

#### No async tracing
Single-threaded ptrace event loop, threads/async must not be used for ptrace handling. Background tasks or support libraries may use threading/async if it does not conflict with ptrace processing.

## VFS

#### Overlay stack
lower (RO) → upper (RW) → workdir. CoW on first write.

#### Atomic copy-up
Via staging file + rename. Opaque dirs via `.wh..wh..opq`.

#### Whiteout files
`.wh.<name>` in upper layer. Unlink checks ALL lower layers before creating whiteout.

#### `EXDEV`
Enforced for cross-virtual-mount renames.

## Seccomp

#### `SECCOMP_TRACE_SYSCALLS`
Single source of truth for which syscalls the BPF filter intercepts.

#### `is_seccomp_traced_syscall()`
Provides runtime shortcut fuse — skips handling for untraced syscalls.

#### Shortcut Fuse
Runs after mmap injection but before handler dispatch.

## Testing

#### Full CI "check everything" Script
`./check_all_the_things.sh`: fmt + clippy + check + build + test + e2e x all targets.

#### Unit Tests
`cargo test --workspace --lib`: Quick unit-only loop.

#### End-to-End Tests (e.g. Integration Tests)
  - `cargo test --tests --target x86_64-unknown-linux-gnu` (ptrace doesn't work under QEMU).
  - Logs are stored in the gauntlet tmp directory (see test output) under `run-xxx/mirage.log` -- turn on debug logging with `RUST_LOG=debug cargo test --test e2e_the_test`.

#### Gauntlet E2E Harness
Generates 10 variants per test (host_passthru, host_bind, host_overlay, alpine_bind, alpine_overlay x no seccomp variants).

#### Test Helper
Binary is force-optimized (`opt-level = 2`) — spawned as subprocess.

## Build

#### Linkers
X86_64 uses `clang` + `mold`. Aarch64-musl uses `aarch64-linux-gnu-gcc`. Android linker via env var.

#### mimalloc
Global allocator on x86_64 only (not Android/musl). Configured in `main.rs`.

#### `CARGO_WORKSPACE_DIR`
Set by `.cargo/config.toml`. E2E tests use `env!("CARGO_WORKSPACE_DIR")` and `env!("CARGO_BIN_EXE_mirage")`.

## Naming Conventions

#### Handler files
Named after syscall domain (`chdir.rs`, `dup.rs`, `rename.rs`).

#### Handler functions
`entry_stop` / `exit_stop` or descriptive (`track_entry`, `virtual_ancestor_entry`).

#### `LastEntryStop`
The syscall context passed between entry and exit handlers.
