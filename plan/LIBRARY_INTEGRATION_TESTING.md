# Library-Integration Testing

> Run the full Gauntlet e2e suite against **both** execution backends — the CLI binary and the embedded library — while shrinking the current x10 variant matrix to a handful of combinations.

Status: **complete** · Owner: mirage

> [!IMPORTANT]
> **SUPERSEDED — the `librunner` helper mechanism described below no longer
> exists.** The Phase 3 `posix_spawn` migration (see
> [`plan/done/SPAWN_EMBEDDABILITY.md`](done/SPAWN_EMBEDDABILITY.md))
> eliminated `fork()` and enabled **direct in-process embedding**: the gauntlet
> `Execution::Library` backend now calls `mirage::Mirage::run(...)` in the test
> thread itself, with stdio wired through `posix_spawn_file_actions`
> (`test-harness/gauntlet/src/command.rs`). `src/bin/librunner.rs`,
> `MIRAGE_LIBRUNNER_PATH`, and the `$MIRAGE_STATUS_OUT` protocol were deleted.
> This document is retained as a historical record of the original design and
> its rationale; the shipped mechanism is documented in `AGENTS.md`.

## 1. Goal

The crate ships as both a binary and a library (`src/lib.rs` re-exports `Bootstrap`, `Mirage`, `Mount`, etc.). Today every Gauntlet e2e test exercises only the CLI path: `Command::execute()` spawns the `mirage` binary (`test-harness/gauntlet/src/command.rs:249-318`), which parses args in `app.rs` and only then constructs the VFS. The library seam — `Mirage::new().mount(..).env(..).run(cmd, args)` and `BootstrapOptions { mounts: Vec<Mount>, .. }` — is exercised only by `examples/run_command.rs`, never by the e2e suite.

This plan adds a **library backend** to Gauntlet so the full suite validates the embeddable API (what third-party embedders actually call), and offsets the doubled runtime by cutting the default variant matrix from 10 to 6 per test.

## 2. Current State

| Piece | Location | Notes |
|-------|----------|-------|
| Binary spawn | `command.rs:249-318` | `cmd(bin, &args)` → `CaptureSession` files → `pump` (timeout) → `wait` → `Report` |
| Arg construction | `command.rs:320-354` | `-m <spec>` per mount, `-w`, `--uid`, `--gid`, `--`, program, args |
| Env construction | `command.rs:356+` | RUST_LOG / MIRAGE_LOG_FILE / RUST_BACKTRACE / MIRAGE_SECCOMP |
| Mount spec → CLI | `mount.rs:cmd_mnt_arg_specs()` | round-trips through `mirage::Mount::FromStr` |
| Template matrix | `fixtures.rs:111-143` | `gauntlet_test` = 10 variants (5 mounts × 2 seccomp) |
| Alpine template | `fixtures.rs:160-171` | `alpine_test` = 4 variants |
| Library entry | `bootstrap.rs:312-330` | `Mirage::run` → `Result<ExitStatus>`; uid/gid via `Mirage::uid()/gid()` → `IdentityConfig` |

The library already covers every knob the CLI exposes: mounts (`Vec<Mount>`), workdir, uid/gid, env vars, `keep_env`, and now `ExitStatus` (post-`75aa831`). No CLI-only capability blocks a library backend.

## 3. Design Decisions

### 3.1 Execution backend enum

Add to gauntlet `Command` (`command.rs:32`):

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Execution {
    Binary,  // current: spawn the mirage CLI
    Library, // spawn the single-threaded librunner embedder helper
}
```

- `Gauntlet` gains `.via_library()` / `.via_binary()` builder methods (default `Binary`; backward compatible).
- `Invocation` (`output.rs:309`) gains a `backend: Execution` field so reports and test names distinguish the two paths.
- `Command::execute()` branches at the spawn site: `Execution::Binary` spawns `mirage_cmd_path`; `Execution::Library` spawns `librunner_cmd_path` plus a status-file env var. Everything after `wait()` is shared.

### 3.2 Library execution mechanism: single-threaded `librunner` helper (recommended)

`Execution::Library` does **not** spawn the CLI and does **not** fork from the test process. The mirage package ships a second `[[bin]]`, `src/bin/librunner.rs`, which embeds the library the way any downstream embedder does — `mirage::Mount::from_str`, the `Mirage` builder, `Mirage::run` — from a process that is single-threaded from birth:

```
test thread ──duct spawn──▶ librunner:
                                parse -m/-w/--uid/--gid/-- (same surface as the CLI)
                                mounts = specs.map(mirage::Mount::from_str)
                                status = Mirage::new().mounts(mounts).workdir(..)
                                                         .uid(..).gid(..)
                                                         .run(program, args)
                                write status.into_raw() to $MIRAGE_STATUS_OUT file
                                exit (guest code | 128+signal, mirroring app.rs)
              ──wait──▶ parent: pump(timeout) → SIGKILL librunner on timeout → wait
                                read status file → CommandStatus (true code/signal fidelity)
```

Rationale:
- **True embeddability test**: `librunner` is a foreign single-threaded process embedding the library — exactly what `examples/run_command.rs` and downstream embedders do. It exercises `mirage::Mount::from_str` → `Mirage` builder → `Mirage::run` → fork/seize/execve → `ExitStatus`, with no `app.rs`/clap parsing in between.
- **Why not a forked child**: the earlier fork-wrapper deadlocked under parallel rstest. Rust's `std::env` lock is *not* reset at `fork`, so any `std::env` call post-fork can hang when the parent test process is multithreaded — and `Mirage::run` itself calls `env::vars_os()`/`env::current_dir()` during bootstrap. Pre-forking construction cannot fix that. A separate single-threaded process (spawned via `exec`, clean heap) is the only robust answer, and it lets the host env be injected via `Command::full_env` (no `set_var` in the child at all).
- **Reuses the proven process lifecycle**: `librunner` is spawned through the exact same duct path as the CLI binary — same `CaptureSession`, same `pump()` timeout, same SIGKILL-on-timeout (the tracee dies via `PTRACE_O_EXITKILL`). Both backends share one supervision function (`spawn_and_pump`). No new timeout/kill machinery.
- **Parallel-test safety**: spawning a fresh process never touches the test process's locks; there is no fork from a multithreaded context.
- **Signal fidelity**: `librunner` writes the guest's raw wait status (`ExitStatus::into_raw()` as LE u32) to `$MIRAGE_STATUS_OUT`; the harness reads it and maps `code()` → `Exit(code)` / else `Signal`. Binary mode still sees signal-death as `Exit(128+sig)` (the CLI's own exit convention); library mode reports the true `Signal`.
- **Env parity**: the harness passes the same `full_env(&env_vars)` to both binaries, so `MIRAGE_SECCOMP` / `RUST_LOG` / `MIRAGE_LOG_FILE` reach the tracer identically (bootstrap reads them from its own process env). No `std::env::set_var` needed anywhere.
- **Arg parity**: `build_args()` produces the exact CLI surface for both backends (`-m` ×N, `-w`, `--uid`, `--gid`, `--`, program, args). The only difference is which binary consumes it — clap (`app.rs`) vs. librunner's manual parse. Mount specs are parsed by `mirage::Mount::from_str` in both, so mount handling is identical.

Notes/limitations to record in the plan:
- `librunner` is a product-shipped binary (`cargo build` builds it) whose only consumer is the test harness. This is acceptable — it doubles as a runnable embeddability example — but its existence must be documented in `AGENTS.md`.
- True *in-thread* `Mirage::run` (no wrapper process, `Mirage::output()` capture) is a later upgrade gated on `plan/done/PROCESS_API_AND_IPC.md` Phases 5-6 (`Stdio` + `start()`/`Child`; landed).

### 3.3 Mount conversion

Both backends parse mount specs through `mirage::Mount::from_str` (the CLI via clap's `MountValueParser`, librunner directly), so mount construction is inherently in parity. An early `to_lib_mount()` that built `mirage::Mount` enum variants directly was removed once librunner made it dead code — the direct-construction API is what embedders use, but it is not exercised by the harness.

### 3.4 Status mapping

`Mirage::run` returns `Result<std::process::ExitStatus>`. librunner writes `into_raw()` to `$MIRAGE_STATUS_OUT`; the harness reads it and maps to `CommandStatus` with true signal fidelity:

```rust
let status = match lib_status.code() {
    Some(code) => CommandStatus::Exit(code),
    None => CommandStatus::Signal, // .signal() available if we later want the number
};
```

Timeout path: `CommandStatus::Timeout(timeout)` unchanged. If librunner is SIGKILLed before it can report (timeout), the harness falls back to librunner's own exit status (`code()` → `Exit`, else `Signal`).

### 3.5 Env & stdio parity

- Reuse `build_env_vars()` and `build_args()` for both backends; `librunner` is spawned with the same `full_env(&env_vars)` as the CLI, so `MIRAGE_SECCOMP` / `RUST_LOG` / `MIRAGE_LOG_FILE` behave identically (bootstrap reads them from its own process env). Library mode needs no `.env(k, v)` / `.keep_env()` calls — env parity is inherited from the spawn.
- `stdin_path` (used by inherited-FD bootstrap tests, `command.rs:179-182`): handled by duct's `stdin_path` in the shared `spawn_and_pump` for both backends — the file lands on the traced command's fd 0 exactly as it does today. The librunner backend carries the same `.stdin_path()` path as binary mode.

## 4. Matrix Reduction

Current default: 10 variants/test (5 mounts × 2 seccomp). Adding a backend axis naively would double to 20. Instead, cut mounts and move seccomp off-axis.

**Seccomp policy: exactly 1 variant runs with seccomp disabled** — `alpine_overlay` with seccomp off, because overlay-on-Alpine-rootfs maximizes the code paths that run without a BPF filter (full overlay CoW stack + real rootfs/PT_INTERP bootstrapping + every syscall intercepted via pure ptrace). All other variants run with seccomp enabled.

### New templates (`fixtures.rs`)

| Template | Variants | For |
|----------|----------|-----|
| `gauntlet_test` | **9** (host): 3 mounts (`host_passthru`, `host_bind`, `host_overlay`) × 2 backends (`binary`, `lib`) seccomp ON, + `alpine_bind_lib` (Alpine minirootfs bind, lib backend), + `host_overlay_bpf_off` (binary) and `host_overlay_bpf_off_lib` (lib) seccomp OFF. On-device (`adb`): 7 alpine-only cases (bind/overlay × bpf on/off binary + `alpine_bind_lib`/`alpine_overlay_lib`/`alpine_overlay_bpf_off_lib`) | the majority of behavior tests + the process-API suite (`tests/e2e_process.rs`, which skips the binary-backend cases — the embedder API is in-process only) |
| `alpine_test` | 3: `alpine_bind_rw` (seccomp ON), `alpine_overlay` (seccomp ON), `alpine_overlay` **seccomp OFF** (the single seccomp-disabled variant) | real-rootfs / PT_INTERP bootstrapping tests + seccomp-off coverage (`e2e_real_world.rs`) |

Result: a typical test drops from **10 → 6 runs** while gaining library coverage. A typical alpine test drops from 4 → 3 and retains the seccomp-off path.

- `host_passthru` is the identity sanity baseline; `host_bind` covers prefix mapping; `host_overlay` covers the full CoW stack. Alpine's *rootfs* value is preserved for the tests that need it via `alpine_test`; it is dropped from the generic template (a host jail is sufficient for most behavior assertions).
- Seccomp `bpf_off` (no BPF filter → all syscalls intercepted via ptrace) is exercised exactly once, on the heaviest configuration (`alpine_overlay`), as requested.

### Migration rule of thumb

- Default: convert every `#[apply(gauntlet_test)]` and rely on the 9-variant expansion (no body changes needed — bodies only use `gauntlet.runner()`).
- Process-API tests (`tests/e2e_process.rs`, Phases 5-7): the embedder API is in-process only — guard with `if !gauntlet.is_library() { return Ok(()); }` so the binary-backend cases of the shared template skip cleanly.
- Alpine-rootfs tests: `alpine_test`.

## 5. Risks & Mitigations

- **fork-in-multithreaded-process (original wrapper child)**: empirically deadlocked under parallel rstest — Rust's `std::env` lock is not reset at fork, and `Mirage::run` calls `env::vars_os()`/`env::current_dir()` during bootstrap, so post-fork `std::env` calls hang whenever the parent is multithreaded. **Resolved** by the dedicated single-threaded `librunner` process (spawned, not forked); no `std::env` mutation in the child at all.
- **bpf_off coverage loss**: deliberately consolidated into the single `alpine_overlay` seccomp-off variant. Audit existing tests that call `.bpf_off()` and confirm none assert seccomp-specific behavior beyond exercising the no-filter path; those that do keep `alpine_overlay` seccomp-off.
- **stdin/inherited-FD tests**: handled by the shared duct `stdin_path`; Phase 3 test verifies fd-0 parity in library mode.
- **Matrix reduction hides alpine-only bugs**: the alpine-rootfs bootstrapping path stays covered by `alpine_test`; grep for tests that relied on `alpine_bind` variant specifically before dropping it.
- **Signal fidelity**: library mode maps `ExitStatus::code()`/`signal()` → `CommandStatus::Exit/Signal` via the `$MIRAGE_STATUS_OUT` file; binary mode still reports signal-death as `Exit(128+sig)` (the CLI's own convention). A lib-mode test asserts `kill -9 $$` reports `Signal` and `exit 7` reports `Exit(7)` (mirrors `examples/run_command.rs`).
- **librunner is a shipped binary**: `cargo build` now also produces `librunner`. It has no non-test consumer; documented in `AGENTS.md`. Alternative (an example target) can't be invoked by tests via `CARGO_BIN_EXE_*`, so a `[[bin]]` is required.

## 6. Phases

1. **Library backend scaffold** — add `src/bin/librunner.rs` (`[[bin]]` in the mirage package; resolved by e2e tests via `CARGO_BIN_EXE_librunner`). Add `Execution` enum, `Gauntlet::via_library()`, `Invocation.backend`, `GauntletEnv.librunner_cmd_path`. `Execution::Library` spawns librunner via the shared duct path + reads the `$MIRAGE_STATUS_OUT` status file; `CommandStatus`/`ExitStatus` mapping. No template changes yet — verify with 2-3 hand-picked tests.
2. **Parity validation** — pick a representative subset (CoW workflow, whiteout, threading, exit-status) and run each under both backends against identical assertions; fix any library-path divergence. Verify stdin/inherited-FD tests pass in lib mode.
3. **Parity validation** — pick a representative subset (CoW workflow, whiteout, threading, exit-status) and run each under both backends against identical assertions; fix any library-path divergence. Verify stdin/inherited-FD tests pass in lib mode.
4. **Matrix reduction** — rewrite `define_gauntlet_test_template!` to the 6-variant set; add `gauntlet_bin_test`, `gauntlet_lib_test` templates; migrate `tests/e2e_*.rs` per §4's rule of thumb; `alpine_test` becomes 3 variants with the single seccomp-off `alpine_overlay`. *(Superseded: the current default is the merged 9-variant host / 7-variant adb `gauntlet_test` matrix (alpine-bind lib + bpf-off lib cases included); `gauntlet_bin_test`/`gauntlet_lib_test` were never used and were removed; the process-API tests live in `tests/e2e_process.rs` and skip the binary-backend cases.)*
5. **Suite validation** — run full suite both backends; confirm variant counts (6/3/3/3) and zero tests silently lost coverage; `./scripts/check-all-the-things --pre-commit`; CI (clippy/fmt 4 targets, unit tests 3 targets — note e2e is x86_64-only). *(Superseded variant counts: 9/3 host — see phase 4 note.)*
6. **Stretch: true in-process mode** — after `plan/done/PROCESS_API_AND_IPC.md` Phases 5-6 (`Stdio` + `start()`/`Child` fields; landed), add `Execution::InProcess` calling `Mirage` in the test thread with capture via stdio fields; gives concurrency/embedding stress beyond librunner.

## 7. Docs to Update

- `test-harness/gauntlet/AGENTS.md` (Execution enum, new templates)
- `test-harness/gauntlet/TODO.md` (mark this plan's items)
- `tests/AGENTS.md` (matrix reduction note)
- `AGENTS.md` (workspace table note: `librunner` binary, `Execution::Library` backend)
