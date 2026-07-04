# Mirage Development Guidelines

## Backwards Compatibility

**There are no external users of this codebase.** Backwards compatibility with existing CLI syntax, internal APIs, or type definitions is explicitly *not* a goal — maintaining it would be legacy burden with no benefit. All refactors and redesigns assume a clean break: old types are deleted, old syntax is removed, old shims are inlined and discarded.

## General

**Import ordering:** `std` → deps → workspace crates (`util::`) → same crate (`crate::`) → parent (`super::`).

**Method ordering:** Most public at the top, most private at the bottom.

**Error handling:** Use `Result` + `?`, avoid `panic`.
- Tracer: `anyhow::Result` + `.with_context()`.
- VFS: `io::Result`.
- Handlers + Tracee: `nix::Result`.
- Utils/Libraries: `thiserror`.

**Logging:** `tracing`. `#[instrument(...)]` on key methods, spans for workflows. `debug` for debugging, `info` for state, `warn` for recoverable, `error` for critical.

**Comments:** Self-documenting code. No inline comments unless asked. Doc-comments for public APIs — keep them simple, direct, and to the point. Every major API change or addition must include a doc-comment explaining what it does and why it exists.

**Idiomatic Rust:** Standard naming, structure, and conventions. Prefer `std`/`core` before bespoke.

**Design over hacks:** If in doubt of implementation choices, always prefer the cleanest design over quick fixes or hacks.

**Emojis:** OK in comments/debug/tests. Never in user-facing messages.

**Tests:** Inline `#[cfg(test)] mod tests` for unit. E2E in `tests/e2e_*.rs` via rstest + gauntlet.

### Design Preferences

- **AsRef conversions:** Prefer using `AsRef<Path>` instead of `&Path` to enable zero-cost conversions and readability shortcuts for paths. More generally, prefer `AsRef` generics (like `AsRef<[T]>`) for any slice or collection that implements similar intelligent `AsRef`-aware mapping.

## Handler Architecture

- **One module per domain** in `handle/`. Group related syscalls.
- **Handlers are free functions** taking `&mut TracedThread`.
- **Dispatcher** in `handle/mod.rs`: `match syscall.no { ... }`. Syscall nr not rechecked in handlers.
- **Pre-resolve** handlers go before path/FD resolution; **post-resolve** after.
- **Helpers** (`resolve_guest_path`, `allocate_scratch_memory`) stay on `TracedThread`.

## Ptrace Model

**No async tracing.** Single-threaded event loop. Background tasks OK if they don't conflict.

## VFS

See `src/tracer/AGENTS.md` for full VFS semantics. 

* **Overlay Stack:** lower (RO) → upper (RW) → workdir. CoW on first write. Atomic copy-up via staging + rename.
* **Mount Precedence & Resolution:** VFS path resolution employs a **reverse-lookup first-match** scan. Sub-mounts must thus be registered after parent mounts to be accessible. Allows mount shadowing semantics when adding later mounts. (Work in Progress)

## Seccomp

- `SECCOMP_TRACE_SYSCALLS`: single source of truth for BPF-filtered syscalls.
- `is_seccomp_traced_syscall()`: runtime shortcut fuse.
- Shortcut fuse runs after mmap injection, before handler dispatch.

## Testing

See [DEV_WORKFLOW.md](DEV_WORKFLOW.md) for the CI script flags, manual test commands,
and Android e2e testing guide.

### Coverage Requirements

**All new and changed code must achieve 100% branch coverage at the unit level.**
Unit tests are inline `#[cfg(test)] mod tests` in the same file as the code they test.
Every match arm, every `if`/`else` branch, every early-return path, and every error
path in the new code must be exercised. Tools like `cargo tarpaulin` or `llvm-cov`
should be run to verify before marking a phase complete.

### Test Pyramid

1. **Unit tests** (inline, in-source) — cover every branch of functions, struct methods,
   and type conversions. Fast, no external dependencies.
2. **Integration tests** (in `tests/e2e_*.rs`) — cover feature-level workflows via
   Gauntlet harness and rstest. Each feature gets a dedicated test file or set of tests.
   Model new files on `tests/e2e_gauntlet.rs`.
3. **Gauntlet suite** (1470+ tests, cross-compiled targets) — regression suite that
   must stay green across all refactors. Run via `./scripts/check-all-the-things --pre-commit`.

### Shared Test Infrastructure

- **Gauntlet harness** (`test-harness/gauntlet/`) — immutable builder for configuring
  and running Mirage in a subprocess. Used by both integration and unit tests.
- **Scout binary** (`test-harness/scout/`) — lightweight binary run inside the jail for raw
  syscall tests.
- **Temp directories** — Gauntlet creates and cleans up per-test temporary directories.
  Tests should never write to persistent locations.

### Property-Based Invariants

Types with paired serialization/deserialization (e.g. `FromStr` + `Display`) should
document their round-trip contract in doc-comments on the implementations. Unit tests
then verify the invariant for all variant/combination inputs. DEV_GUIDELINES does not
enumerate individual invariants — they belong in the type's documentation and the
relevant plan's test requirements.

### Gauntlet Harness

Immutable builder: `Gauntlet` (config) → `.runner()` → `Runner` (exec). Builder methods take `&self`, return new `Gauntlet`.

- **Config:** `with_basic_tmp_overlay_mount`, `with_bind_mount`, `bpf_off`, `with_env`
- **Exec:** `runner.sh("cmd")`, `runner.cmd("/bin/ls")`, `runner.scout(args)`
- **Inspect:** `overlay()`, `lower()`, `upper()`, `bind()`, `root()`
- **Validate:** `Command` is `#[must_use]`. Chain `.ok()` / `.err()` / `.exit(n)`. No `.run()` escape hatch.

`IntoArgs` for `Command`/`Runner::scout()`:
- `["a", "b"]` — array per arg
- `"a b".args()` — explicit split via `ArgsExt`
- `vec!["a", "b"]` — dynamic
- `NoArgs` — explicit zero

`Report` from `.ok()`/`.err()`/`.exit(n)`:
- `report.stdout(|o| o.contains("..."))`
- `report.contains("text")`
- `report.capture.stdout.single_match_single_capture(r"FD: (\d+)")`

### Debug

- Log level: `info` default. `RUST_LOG=debug` for debug, `trace` for syscall-level.
- Per-run logs: `run-NNN.log` / `stdout.txt` / `stderr.txt` in gauntlet tmp dir.
- `RUST_BACKTRACE=1` always set by harness.
- `MIRAGE_LOG_FILE=/tmp/mirage.log` for custom log path.
- `MIRAGE_SECCOMP=0` to disable seccomp.

## Build

- **Linkers:** x86_64: `clang` + `mold`. aarch64-musl: `aarch64-linux-gnu-gcc`. Android: env var.
- **mimalloc:** Global allocator on x86_64 only. Configured in `main.rs`.
- **`CARGO_WORKSPACE_DIR`:** Set by `.cargo/config.toml`. E2E tests use it.
- **Registry regen:** `cargo regen` after modifying `linux/registry/` or `linux/src/registry_gen.rs`.

## Naming

- **Handler files:** `chdir.rs`, `dup.rs`, etc.
- **Handler functions:** `entry_stop` / `exit_stop` / descriptive (`track_entry`).
- **`CurrentSyscall`:** Context passed between entry and exit handlers.

## Commit Messages

[Conventional Commits](https://www.conventionalcommits.org/):

```
type(scope): description

[optional body]
```

**Types:** `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `chore`.

**Rules:**
- Lowercase type and scope. No period at end.
- Imperative mood: "add" not "added".
- Breaking change: `feat(vfs)!: remove old API`.

**Examples:** `fix(android): reify linkat fd links`, `perf(vfs): skip copy-up for ro mounts`.

## Project Planning & Documentation

Mirage uses `TODO.md` and `ROADMAP.md` at the project root to manage pending tasks and strategic direction. Detailed technical designs are stored in the `plan/` directory. 

### Plan Creation & Execution Format

To create a plan document according to format, start with an idea or todo-list. Analyze the entire codebase and determine what changes would need to be made to implement the project, separated into logical steps. This is the "plan", the meat of the document. Based on the plan, construct a TODO-list of what would need to be done to implement the plan and place it at the top of the document. The plan is now ready to be executed. Check off each task on the TODO-list at the top of the document as they are completed. When completed, follow the strict lifecycle rules below to archive the document and update project indices.

### Plan Lifecycle

To maintain order and prevent old documents from cluttering active workspaces, adhere to the following strict lifecycle for plan documents:

1. **Active Plans:** Work-in-progress or deferred architectural plans reside directly in `plan/`.
2. **Completed Plans:** When all action items or phases in a plan document have been fully implemented, it must be migrated to `plan/done/` using `git mv`.
3. **Status Tracking:** Every document in `plan/` (active or done) must be explicitly listed in the **Plan Document Status** table inside `TODO.md`. When a plan is moved to `done/`, its path in the table must be updated to include the `done/` prefix, and any "dangling" references to the `plan/DOCUMENT.md` path in other `.md` files must also be updated to reflect the `done/` move.
