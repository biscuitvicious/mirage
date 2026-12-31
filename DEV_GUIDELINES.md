# Mirage Development Guidelines

## Kernel Fidelity

**Correctness in terms of fidelity with Linux kernel behavior is paramount and typically trumps any other concerns (performance, complexity, etc.).** Fidelity is measured as the closest approximation of what the Linux kernel would *actually* do *if the view Mirage presents to the guest were actually real*. There may be several correct answers to what the Linux kernel would do, and there may be cases where it is inherently correct to reply in a *different* way because of the nature of running in a virtualized environment, but those should be rare.

## Backwards Compatibility

**There are no external users of this codebase.** Backwards compatibility with existing CLI syntax, internal APIs, or type definitions is explicitly *not* a goal — maintaining it would be legacy burden with no benefit. All refactors and redesigns assume a clean break: old types are deleted, old syntax is removed, old shims are inlined and discarded.

## General

**Import ordering:** `std` → deps → workspace crates (`util::`) → same crate (`crate::`) → parent (`super::`).

**Method ordering:** Most public at the top, most private at the bottom.

**Module layout:** Prefer the Rust 2018+ `foo.rs` + `foo/` layout over `foo/mod.rs` for all production modules. Never add new `mod.rs` files in production crates.

**Test module layout:** Keep small module unit tests inline (`#[cfg(test)] mod tests { ... }`) in the module under test, up to around 400 lines. Once a module's unit tests exceed ~400 lines, split **all** unit tests for `x.rs` out into `x/tests.rs` (or `src/tests.rs` for crate roots `lib.rs`/`main.rs`) via `#[cfg(test)] mod tests;`. Never use `tests/mod.rs` — when a split test suite needs submodules, place them under `x/tests/` with `x/tests.rs` as the entry point.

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

**Tests:** Inline `#[cfg(test)] mod tests` for small unit suites (up to ~400 lines), or `x/tests.rs` when larger. E2E in `tests/e2e_*.rs` via rstest + gauntlet.

### Source File Layout (Top-Down Organization)

Structure components within a source file in strict top-down order of abstraction. The most externally facing contracts (public types and trait definitions) appear at the top. Internal implementation details and private helpers follow, with unit tests at the bottom.

1. **Module doc comment and imports**: `//!` module summary, followed by grouped `use` declarations.
2. **Public API types**: Primary public structs, enums, type aliases, and public constants.
3. **Public trait definitions**: Primary trait contracts exposed by the module.
4. **Primary inherent `impl` blocks**: Constructors (`new`, `with_*`) and high-level public methods (most public at the top, most private at the bottom).
5. **Trait implementation blocks**: Standard trait impls (`Display`, `From`, `Serialize`, etc.) implementing behavior for the primary types.
6. **Internal / private types**: Supporting data structures, internal state structs, and private enums.
7. **Internal / helper inherent `impl` blocks and private free functions**: Low-level helper functions and execution algorithms.
8. **Unit tests**: `#[cfg(test)] mod tests { use super::*; ... }` (inline up to ~400 lines) or `#[cfg(test)] mod tests;` (when split into `x/tests.rs`) at the very bottom of the file.

### Design Preferences

- **AsRef conversions:** Prefer using `AsRef<Path>` instead of `&Path` to enable zero-cost conversions and readability shortcuts for paths. More generally, prefer `AsRef` generics (like `AsRef<[T]>`) for any slice or collection that implements similar intelligent `AsRef`-aware mapping.

## Handler Architecture

- **One module per domain** in `handle/`. Group related syscalls.
- **Handlers are free functions** taking `&mut TracedThread`.
- **Dispatcher** in `handle.rs`: `match syscall.no { ... }`. Syscall nr not rechecked in handlers.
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

**The primary E2E integration test and complementary unit tests combined must achieve 100% branch coverage across all new and altered code paths** (see [AGENTS.md](AGENTS.md) for the test-first dual-tier methodology).
Unit tests live in `#[cfg(test)] mod tests` (inline up to ~400 lines, or split out to `x/tests.rs` once larger), written specifically to cover branches, match arms, early returns, and error paths not already exercised by the E2E integration test — avoiding duplicate unit tests that merely re-assert behaviors thoroughly guarded by E2E tests. Tools like `cargo tarpaulin` or `llvm-cov` can be run to verify before marking a phase complete.

### Test Pyramid

1. **Unit tests** (inline up to ~400 lines, or `x/tests.rs` when larger) — cover every branch of functions, struct methods,
   and type conversions. Fast, no external dependencies.
2. **Integration tests** (in `crates/mirage/tests/e2e_*.rs`) — cover feature-level workflows via
   Gauntlet harness and rstest. Each feature gets a dedicated test file or set of tests.
   Model new files on `crates/mirage/tests/e2e.rs`.
3. **Gauntlet suite** (1470+ tests, cross-compiled targets) — regression suite that
   must stay green across all refactors. Run via `./scripts/check.sh --pre-commit`.

### Shared Test Infrastructure

- **Gauntlet harness** (`crates/gauntlet/`) — immutable builder for configuring
  and running Mirage in a subprocess. Used by both integration and unit tests.
- **Scout binary** (`crates/scout/`) — lightweight binary run inside the jail for raw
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

- **Config:** `with_basic_tmp_overlay_mount`, `with_bind_mount`, `bpf_off`
- **Exec:** `gauntlet.run_sh("cmd")`, `gauntlet.run_cmd("/bin/ls")`, `gauntlet.run_scout(args)`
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
- **Registry regen:** `cargo regen` after modifying `crates/linux/registry/` or `crates/linux/src/registry_gen.rs`.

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

Mirage uses `TODO.md` and `ROADMAP.md` at the project root to manage pending tasks and strategic direction. Detailed engineering and architectural plans are stored in the `plan/` directory and follow [`plan/Plan Guidelines.md`](plan/Plan%20Guidelines.md) for plan structure, Action vs. Experiment steps, status markers (`[ ]`, `[·]`, `[x]`), checkoff discipline, and archiving to `plan/done/`.
