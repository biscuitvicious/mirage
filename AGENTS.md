# Mirage

> **What Mirage is:** Filesystem virtualization via ptrace + seccomp-bpf. Presents custom mount stacks and CoW overlays to unprivileged programs. Designed for Android (Termux) and restricted environments where real mounts are unavailable.
>
> **What Mirage is not:** A security sandbox. Does not isolate network, PIDs, signals, or UIDs. Goal is virtualization convenience, not security isolation.

See [DEV_GUIDELINES.md](DEV_GUIDELINES.md) for code conventions, [DEV_WORKFLOW.md](DEV_WORKFLOW.md) for common workflows, [plan/Plan Guidelines.md](plan/Plan%20Guidelines.md) for authoring and executing engineering plans (`[ ]` / `[·]` / `[x]` status markers, Actions vs. Experiments, lifecycle), [TODO.md](TODO.md) for current task lists, and [ROADMAP.md](ROADMAP.md) for the prioritized implementation stages.

## AGENTS.md Maintenance

When making a code change or structural change, update the AGENTS.md file(s) closest to the change. If you add a new syscall handler, update `crates/mirage/src/tracer/AGENTS.md`. If you change the test harness API, update `crates/gauntlet/AGENTS.md`. Keep docs and code in sync.

## Commit Policy

Do not commit changes without direct instruction. Instead, stop and present a summary of changes made and ask for a code review. The user will explicitly ask you to commit or commit themselves.

## Subdirectories

| Directory | Purpose | AGENTS.md |
|-----------|---------|-----------|
| `crates/mirage/src/tracer/` | Ptrace event loop, syscall handlers, VFS overlay | [crates/mirage/src/tracer/AGENTS.md](crates/mirage/src/tracer/AGENTS.md) |
| `crates/mirage/src/tracer/vfs/` | Path resolution, mount stack, CoW overlay, readdir | [crates/mirage/src/tracer/vfs/AGENTS.md](crates/mirage/src/tracer/vfs/AGENTS.md) |
| `crates/mirage/src/tracee/` | Low-level ptrace: registers, memory, architecture abstraction | [crates/mirage/src/tracee/AGENTS.md](crates/mirage/src/tracee/AGENTS.md) |
| `crates/gauntlet/` | E2E test harness (immutable builder pattern) | [crates/gauntlet/AGENTS.md](crates/gauntlet/AGENTS.md) |
| `crates/mirage/tests/` | E2E integration tests (CoW, whiteout, threading, stress) | [crates/mirage/tests/AGENTS.md](crates/mirage/tests/AGENTS.md) |

## Architecture

```
crates/mirage/src/main.rs → crates/mirage/src/app.rs (CLI: arg parsing, identity; the only consumer of config/)
             crates/mirage/src/tracer/bootstrap.rs (VFS construction + fork, seize, execve; the embeddable
               library entry point — takes BootstrapOptions { mounts, cmd, env, ... })
             crates/mirage/src/tracer/hypervisor.rs (ptrace event loop)
             crates/mirage/src/tracer/thread.rs (TracedThread, per-thread state)
             crates/mirage/src/tracer/work_state.rs (WorkState, pending syscalls)
             crates/mirage/src/tracer/process_env.rs (ProcessEnvironment, shared across threads)
             crates/mirage/src/tracer/vfs/ (path resolution, CoW overlay)
             crates/mirage/src/tracer/handle/auto_resolve.rs (auto-resolve rule table per Sysno)
             crates/mirage/src/tracer/seccomp.rs (BPF filter generation)
             crates/mirage/src/tracee/thread.rs (low-level ptrace: regs, memory)
             crates/mirage/src/tracee/memory/ (process_vm_readv/writev)
             crates/mirage/src/tracee/arch/ (x86_64, aarch64 register layouts)
             crates/mirage/src/config/ (Config, Verbose)
```

The crate ships as both a library and a binary (`src/lib.rs` re-exports the modules; `src/main.rs` is a thin wrapper). Process creation uses `posix_spawn` and an ELF `.init_array` trampoline (`__mirage_trampoline__`) to eliminate `fork()` entirely, enabling direct in-process embedding (`Mirage::run`) even within multithreaded applications. The **app.rs ↔ bootstrap.rs seam is the embeddability boundary**: `app.rs` is the CLI frontend, while everything needed to run a program under VFS from another application is reachable at the crate root — `mirage::{Mirage, Bootstrap, BootstrapOptions, Mount, VFS, Child, Stdio, Output, OutputStreams, LineStreams, LineReader, LineEvent, Pipeline, PipelineChild}`. `Mirage::run(cmd, args)` is the process-builder one-liner (fluent builder over `Bootstrap::run` = `start` + `wait`, returns `Result<std::process::ExitStatus>`, duct-style naming); `Mirage::start(cmd, args)` is the non-blocking variant returning a live `Child` handle (hypervisor on a background thread, `wait()`/`exit_code()` to collect the status, `stdin`/`stdout`/`stderr` pipe ends); `Mirage::output(cmd, args)` / `Child::output()` capture piped stdout/stderr + status (drained concurrently with the hypervisor, fail-fast on non-piped streams), `Child::stream_output()` streams chunks via `mpsc` receivers, and `Child::stream_lines()` lexes those chunks into lines (`LineEvent::Line` terminated, `LineEvent::Partial` incremental tail) with the final unterminated tail folded out at EOF via `next_line()`; `Mirage::pipe(self, right)` / `Pipeline::start`/`Pipeline::run` compose two guests over a shared pipe (`a | b`, both hypervisors on their own threads, kernel-driven EOF/SIGPIPE — the guest trampoline resets SIGPIPE to default for std parity); `Mirage::start_many(pairs)` / `Bootstrap::start_many(opts)` multiplex N guests onto **one** hypervisor loop (Phase 9: a SIGCHLD self-pipe wakes a `poll(2)` loop that sweeps the tracked pids and services the children's piped output itself — no thread per guest, per-child status channels); `Mirage::spawn_async(pairs)` / `spawn_async_one(cmd, args)` / `Child::wait_async()` (Phase M4) spawn concurrent guests running dedicated Tokio reactor-driven hypervisors under `SPAWN_LOCK` file-descriptor inheritance serialization; `Hypervisor::pump()`/`pump_async()`/`run_async()` + `Mirage::run_async` expose that loop for reactor embedding (Phase 11 / Phase M3: `AsyncFd` monitoring of wakeup fds drives `pump(ZERO)` under Tokio, with standalone `poll` fallback for non-Tokio executors); `register_guest_entry!` + `Mirage::run_in_guest`/`spawn_in_guest` run embedder-registered closures *inside* the VFS without `fork()` (Phase 10: a `mirage_entries` linker-section registry + memfd env/result channel via the trampoline re-entry — env in, typed `Result<R, _>` out, stdio wired per the builder); `crates/mirage/examples/run_command.rs` demonstrates `run`, `crates/mirage/examples/guest_closure.rs` the closures. The VFS is constructed *inside* `Bootstrap::new` from `BootstrapOptions.mounts: Vec<Mount>` — embedders describe mounts, not VFS internals.

## Key Types

| Type | File | Role |
|------|------|------|
| `Hypervisor` | `tracer/hypervisor.rs` | Event loop. `HashMap<Pid, TracedThread>`. |
| `TracedThread` | `tracer/thread.rs` | One per thread. Holds `TraceeThread`, `Shared<ProcessEnvironment>`, `Shared<VFS>`, `Shared<ProgramStats>`, `WorkState`. |
| `ProcessEnvironment` | `tracer/process_env.rs` | Per-process (shared across threads): cwd, fd table, scratch area. |
| `WorkState` | `tracer/work_state.rs` | Per-thread transient state: tracked rewrites, mmap injections, signals. |
| `TraceeThread` | `tracee/thread.rs` | Low-level: pid, registers, memory, syscall info. |
| `VFS` | `tracer/vfs.rs` | Path resolution, CoW, readdir. Holds `mount_stack: MountStack`. |
| `MountStack` | `tracer/vfs/mount.rs` | Encapsulates `Vec<Mount>` + ancestor `HashSet`. `push_last`, `remove_last`. |
| `Mount` | `tracer/vfs/mount.rs` | Enum carrying `Identity`, `Bind`, `Shadow`, `Overlay`, `Empty`, `Absent`, `Scratch`, or `Proc` mount definitions. |

## Ptrace Invariants

- **SEIZE mode** (not TRACEME). Options: `EXITKILL`, `TRACESYSGOOD`, `TRACEEXEC`, `TRACEFORK`, `TRACEVFORK`, `TRACECLONE`, `TRACEEXIT`, `TRACESECCOMP`.
- **Seccomp-BPF driven**: Syscalls are intercepted via `PTRACE_EVENT_SECCOMP` (not pure `PTRACE_SYSCALL` stepping); entry handling occurs primarily in `handle_seccomp_event_stop`.
- **`CurrentSyscall` state**: Pass entry→exit state via `CurrentSyscall` — do not shadow original register arguments into it (read `syscall.args` in exit handlers). Call `syscall.reset()` when the process image changes (e.g., `PTRACE_EVENT_EXEC`).
- **Data injection**: Never inject strings/data onto the tracee's stack (`sp - 1024`); use `TracerScratchArea` (remote `mmap`-backed scratch memory).
- **Syscall suppression**: To block or mock a syscall (e.g., `setuid`), use `syscall.suppress()` — it rewrites the syscall number to `-1` (`Sysnr::suppressed`) and injects the specified return value during the exit stop.
- `PTRACE_LISTEN` must never be called with tracked signals (guard in `resume()`).
- `ESRCH` on resume → silently ignore (process already exited).

## API Contract: String-Like Parameters

Path, argument, and environment inputs follow one rule: **`OsString`/`PathBuf`
are the canonical carriers — never `String`** (Unix paths/argv/env are raw
byte sequences).

**Owned = main contract, unmarked.** Methods that store the value take it by
value and move it in with no copy: `env(impl Into<OsString>)`,
`workdir(impl Into<OsString>)`, `start(OsString, Vec<OsString>)`,
`start_many(Vec<(OsString, Vec<OsString>)>)`, `arg(OsString)`, …
(`impl Into<…>` so `String` also moves in — the `String→OsString`/
`String→PathBuf` conversions are free on Unix).

**Borrowed = side contract, `_ref` suffix.** The convenience that accepts any
string-like by reference and copies is decorated: `env_ref(impl AsRef<OsStr>)`,
`start_ref(cmd, args)`, `cmd_ref(program)`, `sh_ref(script)`, … Each is a
one-line delegator to the owned form (`self.env(var.as_ref().to_os_string())`).
Prefer the owned form when the value is already owned — never pay a boundary
copy. (`std` has no `From<&str> for OsString`, which is why the split exists.)

**Paths need no `_ref`.** `impl Into<PathBuf>` already accepts `&str`/`&Path`
(blanket `From<&T> for PathBuf where T: AsRef<OsStr>`) *and* moves owned
values, so path-taking methods are single and unmarked:
`AnchoredPath::new(impl Into<PathBuf>)`.

**Bubble clones up, never down.** Internal callers that already own a value
call the owned form (e.g. `mirage.env(assignment)` with a fresh `OsString`,
`mirage.start_many(pairs)` with owned pairs, `execute()` moving
`self.program` into the `Report`). Borrowing callers use `_ref`.

**Boundary conveniences only.** A `&str`/`String`-taking helper is acceptable
only as a thin entry point that converts immediately and delegates to the
`OsString`/`PathBuf` internals — never as a storage type.

Applies to the mirage crate and the gauntlet harness (`Command`/`Runner`/
`Gauntlet` builders, `IntoArgs`).

## API Contract: In-Guest Closures

- **`GuestSerialize` is the serialization contract** for values crossing the
  in-guest boundary (the entry's input and its returned result): it is the
  `serialize`/`deserialize` trait, mechanism-agnostic. The blanket impl
  provides serde_json for every `Serialize + DeserializeOwned + Send` type;
  a custom encoding (bincode, packed layout) is a hand-written `GuestSerialize`
  impl for types that don't derive serde.
- **Errors are typed**: an entry declares `GuestResult<R, E>` and the embedder
  receives `GuestError<E>` — `Entry(E)` (the original type) or `Message(String)`
  (panic/transport). The envelope is bytes with three tags: `[0x00]` + Ok
  payload, `[0x01]` + serialized typed error, `[0x02]` + UTF-8 message
  (`envelope_ok`/`envelope_err_typed`/`envelope_err_str`/`decode_envelope` in
  `tracer/guest.rs`). Do not JSON-serialize `R` into the envelope — the
  mechanism is `GuestSerialize`'s.
- **Register on the `Mirage` instance, get a typed handle**:
  `let entry = register_guest_entrypoint!(&mirage, |payload| -> GuestResult<R, E> { ... });`
  — the macro places the entry in the `mirage_entrypoints` linker section
  (for the child's fresh exec to find) and calls `mirage.register(...)`, which
  records it in the instance's registry. The handle carries the mirage
  reference and the invoke/result/error types: `entry.run(payload)` /
  `entry.spawn(payload)` — no names, no registry lookups at the call site.
  A `fn` item registers identically (same method). No by-name API exists.

## VFS

- Overlay stack: lower (RO) → upper (RW). CoW on first write (in-directory atomic staging).
- Never operate on paths blindly — always resolve via VFS mount stack.
- Readdir: always return `EINVAL` if the user buffer is too small for a single entry (prevents infinite loops in standard tools).

## Workspace

```
crates/
  mirage/            # main crate (library + binary), examples/, tests/
  linux/             # low-level Linux/ptrace/signal utilities
  util/              # shared utilities (fmt, fs, mem)
  gauntlet/          # test harness
  scout/             # binary run inside the jail for raw syscall tests
unicat/              # unicode formatting, truncation, rope, and CString FFI utilities (submodule)
```

All crates use edition 2024; the Rust version is pinned in `rust-toolchain.toml`.

## Common Tasks

**Add syscall handler**: Rule in `handle/auto_resolve.rs` → handler in `handle/` → VFS resolve if path-based → tests.

**Add VFS op**: Variant in `FsOp` → implement in relevant handler → consider CoW semantics.

## Testing Methodology & Quality Invariants

Every modification, bug fix, or feature must expand the automated test suite under a strict test-first methodology using a dual-tier testing strategy:

1. **Primary reproducing / specification E2E test**:
   - For end-to-end features, syscall/VFS/CoW behaviors, hypervisor lifecycle changes, or defect reproductions, author a realistic integration test in `crates/mirage/tests/e2e_*.rs` using Gauntlet (`gauntlet_test`, `scout`, or in-guest closures) so the full tracer is exercised across mount modes, library/binary backends, Alpine, and seccomp-on/off variants.
2. **Complementary unit tests for remaining branches**:
   - Author inline `#[cfg(test)] mod tests` unit tests (split to `x/tests.rs` once > ~400 lines, per [DEV_GUIDELINES.md](DEV_GUIDELINES.md)) *strictly to cover code branches, match arms, and boundary edge cases* that are not naturally exercised by the E2E integration test (e.g. isolated error paths, internal state-machine transitions, boundary clamping, malformed inputs).
   - Avoid duplicate unit tests that merely re-assert behaviors already thoroughly guarded by the E2E integration test.
3. **Confirm initial failure**:
   - Run the new test(s) before changing production code and verify that the failure mode accurately identifies the missing capability or defect (failing for the expected reason, not an unrelated harness or setup issue).
4. **Implement the minimal, correct, well-designed solution**:
   - Make the minimal, correct, well-designed changes that maintain and/or improve the existing design while adhering to kernel fidelity (see [DEV_GUIDELINES.md](DEV_GUIDELINES.md)).
5. **Exhaustive branch coverage**:
   - The primary E2E integration test and complementary unit tests combined must achieve 100% branch coverage across all new and altered code paths.
6. **Keep tests fast and focused**:
   - Keep individual unit tests fast; tag long-running stress or external-dependency tests with `#[ignore = "..."]` where appropriate.

## Build & Test

See [DEV_WORKFLOW.md](DEV_WORKFLOW.md) for `scripts/check.sh` flags, manual test commands, and the Android e2e testing guide.

```bash
./scripts/check.sh              # fast: fmt + clippy (host + aarch64-android/musl) + host unit & integration tests
./scripts/check.sh --pre-commit # thorough: + probed cross-targets + Android e2e
cargo test test_cow_workflow -- --nocapture # single test

cargo fmt --all -- --check
```

### Standard Development Workflow

1. **Failing tests**: Author the reproducing/specification E2E test plus any complementary unit tests for uncovered branches, and confirm they fail for the expected reason.
2. **Implementation**: Make the minimal, correct, well-designed changes that maintain and/or improve the existing design; iterate quickly using `./scripts/check.sh` for fast validation feedback.
3. **Review, cleanup & coverage sweep**: When finished with a task, perform a code review and cleanup sweep of the entire change set, perform any refactorings motivated by the changes so code quality does not deteriorate, sync the nearest `AGENTS.md`, and add any missing branch tests.
4. **Pre-commit verification gate**: Run `./scripts/check.sh --pre-commit` (zero warnings across all targets). Prefer not to mask or pipe validation script output into `head`/`tail`/etc. — the scripts are written to be low-output, high signal.
5. **Sign-off**: Present the change summary and verification results, and pause for review before committing (never commit without explicit instruction).

CI (`.github/workflows/dist.yml`): fmt + clippy across 6 targets; native tests on x86_64-gnu, x86_64-musl, aarch64-gnu, aarch64-musl; Android (`x86_64-linux-android` unit + E2E tests on KVM `aosp_atd` API 34 emulator; `aarch64-linux-android` build); stripped release binary artifacts uploaded for all 6 targets with tiered pruning (`25 MB`/branch, `250 MB` repo cap, `5d` retention); pushing to `release/*` auto-publishes a GitHub Release (`v<version>`) with standalone binaries, `.tar.gz` bundles, and `SHA256SUMS`.
