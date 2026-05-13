# Mirage Development Guidelines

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

## Handler Architecture

- **One module per domain** in `handle/`. Group related syscalls.
- **Handlers are free functions** taking `&mut TracedThread`.
- **Dispatcher** in `handle/mod.rs`: `match syscall.no { ... }`. Syscall nr not rechecked in handlers.
- **Pre-resolve** handlers go before path/FD resolution; **post-resolve** after.
- **Helpers** (`resolve_guest_path`, `allocate_scratch_memory`) stay on `TracedThread`.

## Ptrace Model

**No async tracing.** Single-threaded event loop. Background tasks OK if they don't conflict.

## VFS

See `src/tracer/AGENTS.md` for full VFS semantics. In short: lower (RO) → upper (RW) → workdir. CoW on first write. Atomic copy-up via staging + rename.

## Seccomp

- `SECCOMP_TRACE_SYSCALLS`: single source of truth for BPF-filtered syscalls.
- `is_seccomp_traced_syscall()`: runtime shortcut fuse.
- Shortcut fuse runs after mmap injection, before handler dispatch.

## Testing

```bash
./check_all_the_things.sh              # full CI
cargo test --workspace --lib           # unit tests only
cargo test --test e2e_gauntlet --target x86_64-unknown-linux-gnu  # e2e
```

Benchmarks: `tests/e2e_bench.rs`, run with `-- --ignored`.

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
- **Registry regen:** `cargo regen` after modifying `registry/` or `util/registry-gen/`.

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
