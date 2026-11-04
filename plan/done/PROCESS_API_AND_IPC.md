# Library Process API & IPC Plan (Phases 5-11)

> **Goal:** Turn `Mirage` into a full `std::process::Command`/`duct`-grade process-management library: configurable stdio (inherit/null/piped), capture and logging, `start()`/`wait()` handles, guest↔guest pipelines, and finally an **event-driven multiplexing hypervisor** so many traced guests + their I/O can coexist in one thread.

> **Phases 1-4 landed** (spawn & embeddability hardening: env-safe builder init, Gauntlet Mount migration, `posix_spawn`, Android 11/15 validation) — see [`plan/done/SPAWN_EMBEDDABILITY.md`](SPAWN_EMBEDDABILITY.md).

> **Status (2026-11): complete — archived.** Phases 5–12 and 14 are landed (14 in [`done/TOKIO_MULTITHREADED_HYPERVISOR.md`](TOKIO_MULTITHREADED_HYPERVISOR.md)); Phase 13 is **closed — won't do** (analysis in its section).

**Remaining estimated scope (Phases 5-11):** ~1000-1500 lines across `src/tracer/bootstrap.rs`, `src/tracer/hypervisor.rs`, a new `src/tracer/process/` module, and `tests/`. Landed in 7 atomic phases.

---

## TODO List

> Phases 1-4 (env-safe builder init, Gauntlet Mount migration, `posix_spawn`, Android 11/15 validation) are landed and tracked in [`plan/done/SPAWN_EMBEDDABILITY.md`](SPAWN_EMBEDDABILITY.md). This list continues at Phase 5.

- [x] **Phase 5: `Stdio` redirection** — `Stdio { Inherit, Null, Piped }` enum, `.stdin/.stdout/.stderr()` builder methods, child-side fd wiring via `posix_spawn_file_actions_t`. `quiet()` becomes sugar for all-`Null`. No concurrency changes.
- [x] **Phase 6: `start()` + `Child` handle** — run the hypervisor on a background thread; `Child::wait()`/`exit_code()`; `run()` becomes `start()` + `wait()`. Verify `Hypervisor: Send`. This is the enabler for everything after. *(The hypervisor thread also performs the entire ptrace bootstrap — see the Phase 6 deviation note.)*
- [x] **Phase 7: Output capture + logging** — `Child::output()` returns captured stdout/stderr + exit code (reader threads drain pipes while the hypervisor thread runs — no pipe-buffer deadlock). Optional line-streaming/logging hook. *(Deviations: fail-fast on non-piped streams + `Mirage::output`/`Bootstrap::output` conveniences; the streaming hook is `Child::stream_output()` — chunk `mpsc` receivers, not a closure callback; no `verbose`/`tracing` wiring on the builder.)*
- [x] **Phase 8: Pipelines** — compose two guests (`a | b`) over a shared unix pipe, each hypervisor on its own thread, running concurrently (streaming, no deadlock). `Pipeline` builder type. *(Deviations: shared-pipe wiring uses the existing FD-override handover rather than a new pipe-owning path; a SIGPIPE disposition reset was added to the guest trampoline so pipe semantics match std; `Command::pipe` on the gauntlet harness.)*
- [x] **Phase 9: Event-driven multiplexing hypervisor** — replace the blocking `waitpid` loop with a `poll()`/`epoll()` loop over `pidfd`s (child-exit wakes) + a SIGCHLD self-pipe/signalfd + guest pipe fds. Single thread services N guests + their I/O. Thread-per-guest becomes optional. *(Deviations: pidfds were verified **not** to wake on ptrace stops → the wakeup is a SIGCHLD self-pipe handler + a tracked-pid `WNOHANG` sweep (never `waitpid(-1)`); loop-serviced pipes via a control channel, multiplexed mode only; `Mirage::start_many`/`Bootstrap::start_many`.)*
- [x] **Phase 10: In-guest closures** — run embedder-registered Rust closures inside the virtual filesystem with fork-like call/return ergonomics, but **without `fork()`**: `register_guest_entry!` + `Mirage::run_in_guest`/`spawn_in_guest`, shipping the closure's environment and result over a memfd via the existing `.init_array` trampoline re-entry (multithread-safe — the guest is a fresh `posix_spawn` of `/proc/self/exe`). A runtime-guarded `fork_guest` was the proposed escape hatch for genuine arbitrary captures — **closed as won't-do** (see Phase 13). *(Deviations: entries live in a linker section (`mirage_entries`, linkme pattern) instead of ctor-ordered constructors; the payload channel is a memfd with a temp-file fallback; the entry's call is a leaked `&'static dyn Fn` (closures that capture a fn pointer can't coerce to a plain `fn`); `fork_guest` closed without implementation; closure stdio/env follow the standard builder.)*
- [x] **Phase 11: Async integration** — expose the Phase 9 event loop as a `Future` so the hypervisor can be embedded in a tokio/async runtime. *(Landed as `Hypervisor::pump()`/`run_async()` + `Bootstrap::run_async`/`Mirage::run_async`; benchmarked honestly — no throughput win, the async path is marginally slower than the blocking loop in the same machine state; the value is the reactor hook, not performance.)*
- [x] **Phase 12: fd inheritance for in-guest closures** — pass live OS objects (already-open fds, buffers, sockets) into a closure from a **multithreaded** embedder without `fork()`: keep the fds non-CLOEXEC for the spawn, the closure reads them from its inherited table, and an `InheritedFd` env type validates them child-side. Serves the "initialize mirage → spawn threads → want live objects" pattern; thread-safe by construction. *(Landed as `Mirage::inherit_fd` + `InheritedFd`; validation is announced-set membership + open (a closed-before-spawn number may be reused by an internal fd — undetectable by number alone); the guest inherits **all** non-CLOEXEC fds, so stream-holding ends must be CLOEXEC.)*
- [x] **Phase 13 (closed — won't do, 2026-11): `fork_guest` escape hatch** — genuine arbitrary heap captures: a runtime single-thread check, otherwise `fork()` + seize + run the closure directly in the copied heap. Airtight window guard: pre-check `/proc/self/task` == 1, fork (the kernel serializes fork/clone on the mmap lock, so the child is never a torn snapshot), post-fork recheck — on growth, SIGKILL the child and error (conservative; never a corrupt child). The `ForkChild` machinery is the foundation. **Closed without implementation** — see the analysis in the Phase 13 section.
- [x] **Phase 14: tokio multi-threaded hypervisor** — **landed in its own plan: [done/TOKIO_MULTITHREADED_HYPERVISOR.md](done/TOKIO_MULTITHREADED_HYPERVISOR.md)**, a major rewrite (breaks the single-threaded-tracer contract: `Shared<T>` → `Arc<Mutex>`, `VfsRef` redesign, tokio task per guest). M1–M5 complete (2026-11).

---

## 1. Executive Summary

Mirage already exposes a fluent `Mirage::run(cmd, args) -> Result<ExitStatus>` (builder in `bootstrap.rs`). That API runs one guest to completion and blocks the caller for the guest's entire lifetime — the hypervisor (`hypervisor.rs:84`) is a single synchronous `waitpid` loop. Phases 1-4 (landed; see `plan/done/SPAWN_EMBEDDABILITY.md`) hardened the spawn path (env-safety, `posix_spawn`, Android validation). This plan turns the remaining gaps into a real process-management library.

The fundamental insight: **the VFS virtualizes path syscalls (open/stat/execve), not raw fd I/O.** `read`/`write` on an inherited pipe fd passes straight through the ptrace filter (there is no read/write handler in `handle/mod.rs` today). Therefore stdio redirection is mechanically just fd plumbing in the child — the same place `silence()` (bootstrap.rs:684) already dup2s `/dev/null` onto 0/1/2. The hard problems are *lifecycle* (returning a handle while the hypervisor runs) and *concurrency* (two guests feeding each other, or capturing output without deadlocking on a full pipe buffer).

Phases 5-8 are incremental and each one lands value on its own. Phase 6 (`start()`/`Child`) is the enabler for everything after (capture, pipelines). Phase 9 is the "scaling demands" payoff: an event-driven loop that multiplexes many traced processes and their pipes in one thread, which is what advanced use cases (fan-out pipelines, long-running daemon guests, embedding in async runtimes) require. Phase 10 (in-guest closures) turns the embedder itself into a guest: registered Rust closures run inside the VFS with fork-like call/return ergonomics, delivered through the same `.init_array` trampoline re-entry that already makes `Mirage::run` embeddable — so it is multithread-safe without ever calling `fork()`. The `posix_spawn` foundation and Android validation (Phases 1-4) already completed the embeddability safety matrix.

## 2. Core Design Points

* **`Stdio` enum (mirror `std::process::Stdio`):** `Inherit` (keep whatever fd N is), `Null` (dup2 `/dev/null`), `Piped` (parent creates a unix pipe; child end dup2'd onto the fd; parent end owned by the `Child` handle). `quiet: bool` is removed from `BootstrapOptions` in favor of `stdin/stdout/stderr: Stdio`, with `quiet()` as a convenience that sets all three to `Null`.
* **Child-side wiring point is `BootstrapForkChild`.** The child already inherits fds across `fork()` and re-wires stdio in `silence()`. Generalize: a `Stdio` per fd, applied *before* `execve` (and before seccomp filter install, or after — decide in Phase 1; note `PR_SET_NO_NEW_PRIVS` ordering).
* **`Child` handle = background hypervisor thread + parent pipe ends.** `Mirage::start()` performs the full bootstrap (fork → seize → execve → `Handover`), then runs `Hypervisor` on a `std::thread`. `wait()` joins and returns `Result<i32>`. `run()` is defined as `start()` + `wait()` so today's callers are unchanged.
* **Capture needs a reader thread.** A pipe holds ~64KB; if the guest fills it while the parent is blocked inside `hypervisor.run()`, the guest blocks forever. With the hypervisor on its own thread (Phase 6), a second thread drains the pipe into a `Vec` until EOF (which happens when the child exits and closes the write end). `output()` = join drain threads + join hypervisor thread.
* **Pipelines = shared fd + two hypervisor threads.** `a.stdout → pipe → b.stdin`: the pipe is created up front, both fds inherited through each guest's fork, both hypervisors run concurrently on separate threads. Ptrace is per-tracer-thread, so independent traced children on separate threads are fine.
* **Event-driven multiplexing (Phase 9) uses `pidfd` + `poll`.** `pidfd_open(pid)` yields a pollable fd for child exit; ptrace stops arrive as SIGCHLD, so a self-pipe or `signalfd` wakes the poll loop, which then drains `waitpid(WNOHANG)`. The loop's fd set = pidfds (one per traced process) ∪ signal wakeup fd ∪ guest pipe fds. Syscall-handling logic in `hypervisor.rs` is unchanged; only the blocking I/O points change.
* **In-guest closures (Phase 10) reuse the trampoline re-entry, not `fork`.** An *anonymous* call-site closure cannot cross an exec boundary — the child is a fresh exec (no heap), the closure is an anonymous symbol (unnameable across processes, and PIE/ASLR makes code pointers non-portable), and the trampoline intercepts before `main` ever runs. The closure is therefore a **registered entry** (`register_guest_entry!`); state flows through an explicit `Serialize` environment shipped over a memfd (inherited fd, same slot pattern as `TrampolinePayload`), and the result returns the same way. Call/return looks like a spawned task; multithread-safety is inherited from `posix_spawn`/exec. True arbitrary captures are only achievable via `fork` — provided as a runtime-guarded `fork_guest` (single-thread check), never as the default.
* **`Hypervisor: Send` is a hard prerequisite** for the thread-based phases (5–8). Audit `VFS`/`TracedThread`/`ProcessEnvironment` for `!Send` members (`Arc<RefCell<_>>` is Send when the inner type is Send). If something is `!Send`, the fallback is a channel-pumped hypervisor — but the thread model is strongly preferred and Phase 9 removes the dependency anyway.
* **API naming (settled):** duct-style. `run()` = execute to completion, return `Result<std::process::ExitStatus>` (preserves exit-vs-signal, has `.code()`/`.signal()`/`.success()`; a bare `i32` would collapse "exited 137" and "killed by SIGKILL"); `start()` = spawn without waiting; `output()` = capture; `pipe()` = compose. The binary boundary (`app.rs` → `main()`) reduces to a `u8` `ExitCode` (shell convention `128 + signal` on signal death).

---

## 3. Detailed Implementation Steps

### Phase 5: `Stdio` redirection

**Goal:** `Mirage` can redirect a guest's stdin/stdout/stderr to inherit, `/dev/null`, or a pipe held by the caller. No lifecycle changes.

**Status: landed.** Implementation notes and deviations from the plan below:

- `Stdio` lives in a new `src/tracer/process/` module (`process/mod.rs`), re-exported at the crate root (`mirage::Stdio`).
- Wiring happens in the **parent** via `posix_spawn_file_actions` (`addopen` for `Null` onto `/dev/null`, `adddup2` for `Piped`/FD overrides), not child-side `silence()`. `BootstrapForkChild::silence()` and `BootstrapForkChild.quiet` were removed entirely. No child-side fd surgery, so there is no interaction with the seccomp/`PR_SET_NO_NEW_PRIVS` path at all.
- Pipe creation (`pipe2(O_CLOEXEC)`) happens in `BootstrapInit::dispatch` (parent side) per `Piped` stream; the child end is dup2'd by `posix_spawn` (target 0/1/2 loses CLOEXEC as std expects), the parent keeps the other end open for the guest's lifetime so the guest never SIGPIPEs / never sees premature EOF. Those parent ends are held by the `Hypervisor` and closed on both normal and error exit via a `ParentPipes(Vec<RawFd>)` Drop guard.
- The VFS does **not** virtualize redirected pipe fds: a pipe isn't a mount backing, so `populate_initial_fds` skips it (no regression).
- `BootstrapOptions.quiet: bool` removed; `stdin/stdout/stderr: Stdio` added (default `Inherit`). `Mirage.quiet()` is now a no-arg sugar setting all three to `Null`. Existing `stdin_fd/stdout_fd/stderr_fd` overrides still win over `Stdio` when both are set; a `dup2` to the same target is skipped to avoid clearing `FD_CLOEXEC`.
- e2e coverage: `test_stdio_*` in `tests/e2e_gauntlet.rs` (12 tests × seccomp on/off): piped stdout/stderr never SIGPIPE the guest (parent end held open), piped stdin tolerated, `cat` of a bound file over a piped stdout, `Null` swallows 128KB output (no pipe-buffer deadlock) and presents EOF on stdin, `Null` stderr keeps the exit code, all three streams piped at once, `quiet()` is all-`Null`, and byte-level FD-override tests (stdout bytes captured, stdin bytes fed, override beats `Stdio::Piped`). Unit tests cover `Stdio::action()` precedence + `Mirage` builder wiring (`src/tracer/process/mod.rs`, `src/tracer/bootstrap.rs`).
- Byte-level read-back of the *parent-held* piped ends is deferred to Phase 6/7 (`start()`/`Child::output()`); Phase 5 asserts that path via exit codes.

1. **Define `Stdio`** in a new `src/tracer/process/` module (or `bootstrap.rs` if the module is premature):
   - `pub enum Stdio { Inherit, Null, Piped }` with `Stdio::null()`, `Stdio::inherit()`, `Stdio::piped()` constructors mirroring std.
2. **Plumb through `BootstrapOptions`:** replace `quiet: bool` with `stdin: Stdio, stdout: Stdio, stderr: Stdio`. Keep `quiet()` sugar on `Mirage` (sets all three to `Null`). Update the `BootstrapForkChild` struct to carry the three `Stdio` values. *(Deviated: `BootstrapForkChild` no longer carries `Stdio` — the parent wires fds before exec; the child struct keeps only seccomp.)*
3. **Child-side wiring in `BootstrapForkChild::dispatch`:** generalize `silence()`:
   - `Null` → dup2 `/dev/null` onto the fd (existing code).
   - `Piped` → the parent passes down the *child-end* fd (see step 4); dup2 it onto 0 (stdin) or 1/2 (stdout/stderr).
   - `Inherit` → leave untouched.
   - Ordering: wire stdio before `execve`. Verify against the seccomp path — seccomp filter install happens before execve; fd dup2 is not a path syscall so it isn't intercepted, but confirm no interaction with `PR_SET_NO_NEW_PRIVS`.
4. **Parent-side pipe creation:** in `Bootstrap::new` or `BootstrapInit::dispatch` (parent side), for each `Piped` stdio create a `pipe2(O_CLOEXEC)`. The child-end fd is passed to the child for dup2 (CLOEXEC on the original is fine — the dup2 target loses CLOEXEC); the parent-end fds must survive and be returned to the caller.
5. **`Mirage` builder:** add `.stdin(Stdio)`, `.stdout(Stdio)`, `.stderr(Stdio)`. Replace `.quiet(bool)` semantics.
6. **`populate_initial_fds` interplay:** inherited FDs that point into mount backings are still snapshotted/virtualized (bootstrap.rs:872). A redirected pipe fd points at a pipe, not a file, so it won't be virtualized — confirm no regression in the fd snapshot loop.
7. **Tests:** e2e in `tests/`: `stdout(Stdio::piped())` on a guest that `cat`s a bound file, read the bytes back; `stderr(Stdio::null())`; stdin from a pipe.
8. **Milestone:** `run_command.rs` example can now `echo | mirage.cmd(...)`-style redirection. (Phase 6 returns the pipe to the caller's hands.)

**Deliverable:** `Stdio` config honored end-to-end; `quiet` retained as sugar; existing tests green.

---

### Phase 6: `start()` + `Child` handle

**Goal:** return a live handle to a running traced guest so the caller can do things while it runs, and so later phases can pump I/O.

1. **Audit `Hypervisor: Send`.** `std::thread::spawn(move || hypervisor.run())` requires `Hypervisor: Send`. Check `VFS` (RefCell<HashMap>, LruCache, stats Arc), `TracedThread` (`Arc<RefCell<ProcessEnvironment>>` — Send iff `ProcessEnvironment: Send`), `WorkState`. Fix any `!Send` member (e.g. a raw pointer, `Rc`, or `MutexGuard` holder) or document the fallback.
2. **Add `Mirage::start`:** `pub fn start(self, cmd, args) -> Result<Child>`. Performs `Bootstrap::new(opts)?` then `std::thread::spawn` the hypervisor thread, passing it the `BootstrapInit` state. Return `Child { join: JoinHandle<Result<ExitStatus>>, stdin: Option<WritePipe>, stdout: Option<ReadPipe>, stderr: Option<ReadPipe> }`. (Parent pipe ends from Phase 5 move here.) *(Deviated — ptrace thread-binding: the ptrace relationship is bound to the thread that calls `PTRACE_SEIZE`; only that thread may issue further ptrace requests and `waitpid` it (others get `ESRCH`). The spawned thread therefore runs the **entire** `dispatch` — posix_spawn → seize → execve-stop wait → handover — before `Hypervisor::run`. The caller's `start()` returns after the guest is bootstrapped; pipe ends come back over a channel, the result over a second channel.)*
3. **`Child::wait(self) -> Result<ExitStatus>`:** join the thread. Panic-safety: if the hypervisor thread panicked, propagate as an error (`join().map_err`/`unwrap_or`).
4. **`Child::exit_code(&mut self)`:** non-blocking probe via `JoinHandle::is_finished()` (stable) or a channel that the thread feeds with the result. Return `Option<ExitStatus>`.
5. **Redefine `run()`:** `run(cmd, args) = start(...)?.wait()`. Existing behavior and tests unchanged.
6. **Pipe ends + `wait()`:** define the semantics — `wait()` consumes the handle; pipe ends are dropped when the child handle drops, which closes the parent ends and lets the child observe EOF on its stdin (if the caller never writes). Document that dropping a `Child` does NOT kill the guest (no `EXITKILL` surprise) — or decide whether `Drop` should signal it.
7. **Tests:** e2e `start` a slow guest, assert `exit_code()` is `None` before completion and `Some` after; `run` still returns the right status. *(Deviated — ptrace: e2e "assert `exit_code()` is `None` while running" is flaky on CI because the hypervisor thread may finish before the parent polls; a `sleep` in the guest makes the window deterministic.)*

**Deliverable:** `start()`/`wait()`/`exit_code()`; `run()` = start+wait; `Hypervisor` confirmed `Send`.

---

### Phase 7: Output capture + logging

**Goal:** `Command::output()` parity and a streaming/logging hook, without deadlock.

**Status: landed.** Implementation notes and deviations from the plan below:

- `Child::output(self) -> Result<Output>` where `Output { status: ExitStatus, stdout: Vec<u8>, stderr: Vec<u8> }` mirrors `std::process::Output`. **Deviated — fail-fast on non-piped streams:** the plan's "only populated for the fds configured Piped; others are empty" became an `Err` instead, per review — a non-piped stream is a caller bug (capture is only possible for pipes), and std's `wait_with_output` is equally strict (it panics; we return a proper error). The generic-capture path is served by the new `Mirage::output(cmd, args)` / `Bootstrap::output(opts)` conveniences (force `Piped` like `Command::output`; `Bootstrap::output` honors opts and fails fast).
- `Child::wait` was refactored into a private `finish()` (collect cached/delivered status + join the hypervisor thread) shared by `wait()` and `output()`; draining (drainer threads) strictly precedes status collection, which cannot deadlock because drainers finish only at EOF (guest exit).
- **Deviated — streaming hook:** instead of `Child::stdout_lines<F>(cb)`, `Child::stream_output(self) -> Result<OutputStreams>` returns `{ stdout, stderr: Option<mpsc::Receiver<Vec<u8>>> }` chunk channels + the child remainder, with `OutputStreams::wait()`/`exit_code()`. Chunks (≤8KiB), not lines — the pump stays chunk-based, and a consumer-side lexer (`Child::stream_lines()` → `LineStreams`/`LineReader`/`LineEvent`) adds line semantics on top: `LineEvent::Line` for newline-terminated lines (`\r\n`-stripped), incremental `LineEvent::Partial` for the still-`\n`-less tail (at most once per chunk + once at EOF), and `LineReader::next_line()` for terminated-lines-only consumption that still folds the final unterminated tail out at EOF (std `BufRead` parity — a `cargo test --quiet`-style producer never loses its last line, and an in-progress line is never hidden). The plan's "wire to `tracing::debug!` by default if `verbose`" is **deferred**: the builder has no `verbose` flag today (that's CLI config), so the receivers/readers are the hook; a consumer can forward events to `tracing` trivially.
- **Gauntlet integration (deviated — tests moved into the harness):** the plain `#[test]` Phase 5/6 embedder tests were replaced by harness cases on the **merged default `gauntlet_test` template** (`test-harness/gauntlet/src/fixtures.rs`; host: 9 cases — 3 host strategies × bin/lib, `alpine_bind_lib`, `host_overlay_bpf_off` bin + lib; on-device: 7 alpine cases — so both the mount/VFS suite and the process-API suite ride one matrix; the dead `gauntlet_bin_test`/`gauntlet_lib_test`/`embedder_test` templates were removed). New `Command::start()`/`Command::output()` embedder terminators + `Stdio`/`quiet`/`fd`-override builder methods (`command.rs::build_mirage` folds the runner's mounts/envs/workdir/uid/gid/seccomp into a `Mirage`). The process-API tests moved to a dedicated `tests/e2e_process.rs` (logical groups: `test_stdio_*`, `test_child_*`, `test_output_*`, `test_stream_*`) and skip the binary-backend cases (`if !gauntlet.is_library()`, added as `Gauntlet::is_library()`) — the embedder API is in-process only; the binary backend keeps full coverage via the report-terminator suites.

1. **`Child::output(self) -> Result<Output>`** where `Output { stdout: Vec<u8>, stderr: Vec<u8>, status: ExitStatus }` (only populated for the fds configured `Piped`; others are empty). *(Deviated — see above.)*
2. **Reader threads:** for each captured pipe, `std::thread::spawn` a drainer that `read()`s into a `Vec<u8>` until EOF. EOF fires when the child exits and closes the fd (inherited write end). Join order: drainers first, then the hypervisor thread — the drainers terminate on EOF which only happens after the child's write ends close. *(Landed as internal `drain()`/`join_drain()` helpers.)*
3. **No-deadlock invariant:** the drainer reads concurrently with the hypervisor thread, so a guest that writes >64KB never blocks on a full pipe. Add a stress test: guest writes several MB to stdout. *(e2e `test_output_mb_scale_no_deadlock` — 2MB via `head -c 2000000 /dev/zero | tr '\0' x`.)*
4. **Streaming/logging hook:** add `Child::stdout_lines<F>(cb: F)` (or a `mpsc` Receiver of lines) where `cb: FnMut(&[u8])` is invoked per chunk/line. Wire to `tracing::debug!` by default if `verbose`. Keep it out of the `Output` path. *(Deviated — `Child::stream_output()` chunk receivers; tracing wiring deferred.)*
5. **Tests:** e2e capture of stdout+stderr; verify exact bytes; logging hook receives expected lines; MB-scale stress test. *(Landed as `test_output_captures_stdout_stderr_and_status`, `test_output_fails_fast_non_piped`, `test_output_mb_scale_no_deadlock`, `test_stream_output_chunks_and_exit_code`, `test_stream_lines_incremental_partial_and_tail`, `test_stream_lines_next_line_folds_tail` — on the merged `gauntlet_test` matrix: 5 library cases run per test, the binary cases skip. Unit tests in `src/tracer/process/mod.rs`: `test_child_output_requires_piped`, `test_child_output_captures_piped_bytes_and_status`, `test_child_stream_output_requires_piped`, `test_child_stream_output_pumps_chunks`, plus the `test_line_reader_*` lexer suite and `test_child_stream_lines_*`.)*

**Deliverable:** `output()` with correct captured bytes + exit status; optional line-logging. *(Delivered: `Mirage::output`, `Bootstrap::output`, `Child::output` (fail-fast), `Child::stream_output` + `OutputStreams`, `Child::stream_lines` + `LineStreams`/`LineReader`/`LineEvent`; all `mirage::` crate-root re-exports updated.)*

---

### Phase 8: Pipelines

**Goal:** compose two traced guests with a streaming pipe between them (`duct::cmd(a).pipe(cmd(b))`-equivalent).

**Status: landed.** Implementation notes and deviations from the plan below:

- **Landed as** `mirage::{Pipeline, PipelineChild}` in `src/tracer/process/pipeline.rs` (re-exported at the crate root), `Mirage::pipe(self, right)` / `Pipeline::new`, `Pipeline::start(lcmd, largs, rcmd, rargs) -> PipelineChild` and `Pipeline::run(...) -> (ExitStatus, ExitStatus)`. `PipelineChild { pub left, pub right: Child }` keeps the outer streams reachable (`right.stdout` for the pipeline's output) and `wait()` collects the statuses **concurrently** (right on a helper thread) — a sequential wait can deadlock (left blocked writing a full pipe, right blocked reading stdin).
- **Shared-pipe wiring (deviated):** instead of "set `left.stdout = Piped`…", the ends are handed over as **FD overrides** — `left.stdout_fd(write_end)`, `right.stdin_fd(read_end)` — leveraging the Phase 5 handover contract (the parent's copies are closed after spawn). One `pipe2(O_CLOEXEC)`; the parent ends are consumed by the bootstraps, so EOF / SIGPIPE are kernel-driven with nobody in the parent holding the pipe. A failed left-side start closes the not-yet-handed-over end explicitly; a failed right-side start leaves the left guest running, whose writes then SIGPIPE (both ends are closed).
- **Bug found & fixed — fd-reuse race:** an earlier RAII guard closing both ends *after* `start()` double-closed the override fds (the bootstrap already closes them), and under a multithreaded embedder the second close could hit a **reused fd** owned by another thread's `OwnedFd` → "IO Safety violation" abort. Fix: never close what the bootstrap consumed; regression unit test `test_pipeline_left_start_failure_cleans_up`.
- **Bug found & fixed — SIGPIPE disposition (std parity):** ignored signal dispositions survive `execve`, so a guest spawned from a process that ignores SIGPIPE (e.g. the Rust test harness) never dies of SIGPIPE — a pipeline left-side writing to an early-closed pipe got `EPIPE` and exited 1 instead of dying by signal. `std::process::Command` resets SIGPIPE to `SIG_DFL` in the child; mirage has no child-side pre-exec hook with `posix_spawn`, so the reset lives in the guest's `.init_array` trampoline (before the re-exec; the disposition persists).
1. **`Pipeline` type:** as landed (above).
2. **Shared pipe wiring:** as landed (FD-override handover; parent ends consumed).
3. **Concurrency:** as landed — both hypervisors on their own threads; backpressure is the kernel's.
4. **Order of ops:** as landed — pipe first, left, then right; `start()` blocks until each guest is bootstrapped.
5. **Exit status:** as landed — `(left, right)` tuple; early-close ⇒ left dies of SIGPIPE (`signal() == Some(13)`), verified e2e.
6. **Tests:** landed as `test_pipeline_text_flow_and_statuses`, `test_pipeline_mb_streams_no_deadlock` (2MB through the pipe), `test_pipeline_early_close_sigpipes_left` (`yes | head -c 100`), `test_pipeline_eof_propagates_to_right` — all on the merged `gauntlet_test` matrix (5 lib cases each; binary cases skip), plus 2 unit tests in `pipeline.rs`. Harness gains `Command::pipe(other) -> mirage::Pipeline`.

**Deliverable:** two-guest pipelines; streaming with kernel backpressure. *(Delivered + SIGPIPE-reset parity fix; `Pipeline`/`PipelineChild` at the crate root.)*

---

### Phase 9: Event-driven multiplexing hypervisor

**Goal:** replace the blocking single-child `waitpid` loop with a single-threaded `poll()`/`epoll()` loop multiplexing N traced guests and their I/O. This is the "advanced use cases / scaling" payoff.

**Status: landed** (multiplexed mode). Implementation notes and deviations from the plan below:

- **Landed as** `Bootstrap::start_many(Vec<BootstrapOptions>) -> Vec<Child>` and `Mirage::start_many((cmd, args) pairs) -> Vec<Child>`: all guests are bootstrapped sequentially on **one** hypervisor thread (ptrace binds to the seizing thread — the same thread drives the loop), then run on a single `poll(2)` loop. Each returned `Child` has its own result channel (waiting one never blocks on the others) and no join handle (the shared thread is detached). `Hypervisor` is refactored to multi-root: per-root `VFS`/stats/seccomp/identity, with the root of any traced thread (including forked tree children) identified by its stats `Arc` pointer (inherited through the clone handlers).
- **Deviated — the wakeup is a SIGCHLD self-pipe, not pidfds:** the plan's `pidfd_open` assumption was tested empirically and **pidfds do not wake `poll()` on ptrace stops on current kernels** (only on exit — verified with a probe). Every ptrace stop *does* deliver SIGCHLD, so the loop polls a process-global wakeup pipe fed by a SIGCHLD handler (installed once, only when the embedder has no custom handler; otherwise the legacy waitpid loop is used). On wake it sweeps the **tracked** pids with `waitpid(pid, WNOHANG|__WALL)` — never `waitpid(-1)` — so the embedder's own children are never stolen, and unrelated SIGCHLDs (other threads' children) are harmless spurious wakes. The handler is async-signal-safe (one `write` per SIGCHLD; O_NONBLOCK pipe).
- **Deviated — loop-serviced pipes via a control channel:** `Child::stream_output()`/`stream_lines()` on a multiplexed child send a `WatchPipe { fd, tx }` message over a per-loop control channel (with a wake pipe so `poll` returns), and the loop forwards ≤8KiB chunks from its poll set — no pump threads, no thread per guest. Thread-per-guest children keep their pump threads.
- **Single children are unchanged:** the event loop is gated to multiplexed hypervisors (multiple roots or a control channel); `Mirage::start` keeps the original blocking-`waitpid` path. Thread-per-guest remains the default; `Pipeline` still uses two threads (migrating it onto a shared loop is future work).
- **Bugs found & fixed:** (1) the ctrl wake pipe must be `O_NONBLOCK` — a blocking drain `read` after the last byte deadlocks the loop; (2) streaming tests must register all streams before draining — a too-quick guest can finish the whole loop (and drop the control channel) before `stream_output()` wires its pipe, which fails fast with a clear error.
- **Tests:** `test_start_many_concurrent_statuses` (8 guests, per-child statuses), `test_start_many_stream_output_loop_pipes` (3 guests, loop-serviced pipes), `test_start_many_mb_output_no_deadlock` (2 × 1MB through the loop), `test_start_many_fails_cleanly_on_bad_command` (bootstrap failure kills the bootstrapped guests and fails the batch) — on the merged `gauntlet_test` matrix. Harness gains `Command::start_many(others)`.

1. **Wakeup primitive for ptrace stops.** A ptrace stop delivers SIGCHLD to the tracer. Two options:
   - `signalfd(SIGCHLD)` + `poll` — read the signalfd to drain, then `waitpid(-1, WNOHANG)` to reap all pending stops.
   - SIGCHLD self-pipe (write a byte in a SIGCHLD handler) — portable, no signalfd dependency.
   Pick based on target support (Android/Termux!). **Verify signalfd availability on Android** — if absent, fall back to the self-pipe.
2. **`pidfd_open(pid)` for child exit.** Each traced process gets a pidfd; `POLLIN` on it signals exit. (Alternative: rely on the SIGCHLD wakeup + `waitpid` reaping; pidfd gives per-process fidelity.) Note `pidfd_open` is Linux 5.3+; **check Android kernel availability** and gate with a fallback.
3. **Restructure `Hypervisor::run`** into an event loop:
   - Build the fd set: signal wakeup fd + pidfds for all traced pids + any guest pipe fds registered for parent-side I/O.
   - `poll()` with a timeout; on wakeup: drain SIGCHLD/signalfd → `waitpid(WNOHANG)` → dispatch each pending ptrace event through the *existing* `handle_syscall_entry`/`handle_syscall_exit`/`resume` machinery (this logic is unchanged; only the "which fd am I blocked on" part changes).
   - Dispatch pipe events (readable/writable) to the Phase 7 reader/writer machinery.
4. **Support multiple guests in one loop:** refactor `Hypervisor` to hold a set of root tracees (`HashMap<Pid, TracedThread>` already exists for the process tree; extend to multiple independent roots). Reuse `TRACEFORK`-style tracking for trees; each independent `Child` becomes another root in the same loop.
5. **Eliminate thread-per-guest:** `Mirage::start_many`/`Pipeline` can now share one loop. Keep the thread-per-guest path as a fallback for simplicity, or drop it.
6. **Fd accounting:** O(n) fd limits; document fd budget (guest count × (pidfd + pipes)). Close fds on reaping.
7. **Tests:** N concurrent guests (fan-out) in one thread; mixed I/O (some guests writing captured output while others run); stress with 8–16 concurrent traced processes.

**Deliverable:** single-threaded multiplexing hypervisor; N guests + I/O in one thread; thread-per-guest optional.

---

### Phase 10: In-guest closures — `run_in_guest`/`spawn_in_guest` (trampoline re-entry + memfd payload)

**Goal:** run embedder-registered Rust closures *inside* the virtual filesystem with fork-like call/return semantics — pass an environment in, get a typed result out — without ever calling `fork()`. The guest is a fresh `posix_spawn` of `/proc/self/exe`, so it is safe from multithreaded embedders by construction; the `.init_array` trampoline (`__mirage_trampoline__`, bootstrap.rs:855) already intercepts the child before `main`, which is exactly the hook this phase extends.

**Status: landed** (`fork_guest` deferred). Implementation notes and deviations from the plan below:

- **Landed as** `mirage::register_guest_entry!("name", |env: E| -> Result<R> { ... })` (non-capturing, fully annotated), `Mirage::run_in_guest(name, env) -> R` (blocking) and `Mirage::spawn_in_guest(name, env) -> GuestTask<R>` (`join() -> R`, `exit_code()`, `pub child` for piped stdio). `examples/guest_closure.rs` demonstrates both variants.
- **Deviated — registry:** instead of ctor-ordered constructors, `register_guest_entry!` places a `LazyLock<GuestEntry>` in the `mirage_entries` **linker section** (the linkme pattern: `__start_`/`__stop_` symbols; the section name must not contain a dot — mold/lld only synthesize the bounds symbols for C-identifier-like names, verified empirically). `build_registry()` scans the section idempotently, so constructor ordering is never load-bearing; the lib ships a `#[used]` dummy (kept alive via a `black_box` reference — codegen units can split the module) so the section exists in every binary. **Deviated — the entry's call is a leaked `&'static dyn Fn`:** closures that capture a fn pointer cannot coerce to a plain `fn` (verified), so `adapter` leaks one box per entry.
- **Payload channel:** the env is serialized (serde_json) into a memfd (`memfd_create`, temp-file fallback for old Android/Termux kernels), and a result memfd carries the serialized `Result<R, String>` envelope back; the exit status byte encodes success/failure so `wait()` always works. Both fds ride the existing trampoline payload pipe (new `__mirage_guest_closure__` marker; `ClosurePayload`).
- **Child routing:** `check_trampoline` gained the closure marker branch (the marker is read once and shared — the original code consumed `arg1` in the first branch, which would have compared the fd string against the closure marker). The child mirrors the guest bootstrap protocol (seize barrier / traceme, chdir, seccomp install), then **raises a post-setup SIGSTOP** — there is no re-exec, so no execve-stop fires; `ForkParent` waits for that clean stop instead (`wait_for_closure_setup_stop`). A panic inside the entry is caught (`catch_unwind`) and surfaced as an `Err` envelope.
- **Parity fix:** the closure branch also resets SIGPIPE to `SIG_DFL` (the Phase 8 std-parity reset was guest-branch-only).
- **Tests:** unit — registry scan filters the dummy / finds a macro-registered entry and runs it, adapter round-trip + decode error, memfd round-trip. e2e (`tests/e2e_process.rs`, 8 tests × the 9-case matrix): env→result round-trip, **read through a bind mount**, **CoW write through an overlay (lands in the upper layer)**, `println!` into a piped stdout, panic → clean `join` error, unknown entry fails fast, multithreaded-embedder safety, spawn/exit_code/join.

**Why not literal closures (the constraint):** a call-site *anonymous* closure cannot cross the exec boundary. The child is a fresh process (no heap, so no captures); the closure is an anonymous symbol the child cannot name (and PIE/ASLR means a code pointer can't be handed over); and the trampoline never runs `main`, so call-site code never executes in the child. "True" arbitrary cross-process closures have exactly two mechanisms in existence — **fork** (copies the heap) or **bytecode/WASM** (serializes code) — and neither fits the no-fork embeddability contract. So the closure ships as a **registered, non-capturing entry** whose state is an explicit `Serialize` environment. This is the intended deviation from "closure" naming; document it loudly.

1. **Entry registry.** `mirage::register_guest_entry!`-generated entries: a non-capturing closure coerces to a `fn` pointer (a plain data symbol present identically in the parent and any re-exec'd child), pushed into a process-global `static REGISTRY: OnceLock<Mutex<HashMap<&'static str, Entry>>>` by a constructor. Signature: `FnOnce(E) -> Result<R>`, `E: Serialize + DeserializeOwned + Send + 'static`, `R: Serialize + DeserializeOwned + Send + 'static`.
   - *Implementation note — constructor ordering:* the child's registry must be populated before the trampoline's closure branch looks it up. `.init_array` entries run in link order, which is observable but not ABI-guaranteed. Prefer a `ctor`-style constructor (source-order) and have the trampoline closure branch call an explicit `build_registry()` (idempotent) *before* lookup, so ordering is never load-bearing.
2. **Env in / result out via memfd.** Parent serializes `E`, writes it into a `memfd_create` region, and passes the fd to the child through `posix_spawn_file_actions` (dup2 onto a magic fd — the same slot pattern the current `TrampolinePayload` fd uses). Extend `TrampolinePayload` (or add a sibling struct) with the entry name + env memfd. The child writes the serialized `Result<R, String>` into a second memfd (or the same one, seeked) and `_exit`s with a status byte encoding success/failure, so `wait()` works even if deserialization fails. *(Android note: `memfd_create` is 3.17+/API 27; old Termux kernels may lack it — fall back to a `O_TMPFILE`/temp file; the fd channel itself is unchanged.)*
3. **Child routing.** In `check_trampoline`, recognize a new marker (`__mirage_guest_closure__`) and route to `dispatch_vfs_closure` instead of `BootstrapForkChild::dispatch`: read + deserialize `E`, look up the entry, call it **in place of the guest exec** — the child process *is* the traced guest now, and the hypervisor (parent side) virtualizes every path syscall the closure makes. Reuse the entire existing bootstrap protocol (posix_spawn → seize → sync-pipe barrier → seccomp install on the hypervisor's go → run); only the child's pre-main payload changes from "exec the guest binary" to "call the closure". The closure can `println!`/`eprintln!` and use the configured `Stdio` (inherit/null/piped) like any guest.
4. **API surface.**
   - `mirage::register_guest_entry!(name, |env: E| -> Result<R> { ... })` — macro, type-checks the `FnOnce(E) -> Result<R>` shape.
   - `Mirage::run_in_guest<E, R>(name, env: E) -> Result<R>` — blocking; `spawn_in_guest` + `join`.
   - `Mirage::spawn_in_guest<E, R>(name, env: E) -> Result<GuestTask<R>>` — non-blocking; `GuestTask` wraps the Phase 6 `Child` (owning the result memfd) and exposes `join(self) -> Result<R>` plus the piped stdio ends while running. Naming subject to review — could instead extend `Child` with an optional typed-result slot.
   - Shutdown: dropping the task reaps the guest via the existing EXITKILL path (tracer-thread exit); a graceful detach can ride the Phase 6 control-channel work later.
5. **Guarded `fork_guest` escape hatch.** For genuine capture semantics: `fork_guest(closure)` performs a runtime single-thread check (`/proc/self/task` count), panics with a clear message in a multithreaded embedder, otherwise `fork()`s, seizes, and runs the closure directly (captures live in the copied heap). The `ForkChild` machinery (bootstrap.rs:642) is the foundation. Documented as the power-tool; the trampoline path is the default.
6. **Fd-passing extension (out of v1).** Live OS objects (already-open fds, sockets) cross via **inheritance**, not serialization: the parent keeps them non-CLOEXEC for the spawn and the closure reads them from its inherited table. A future `InheritedFd(i32)` env type can validate them child-side. Note it in the docs; do not build it into v1.
7. **Tests.** e2e (`tests/e2e_gauntlet.rs`): entry reads a file through a bind/overlay mount and writes one back; env→result round-trip with non-trivial types; `println!` into a piped stdout read by the caller; blocking and non-blocking variants; **multithreaded-embedder safety** (spawn an entry while sibling threads run — the no-fork guarantee); entry panic → clean error surfaced via `join`; drop-task → guest reaped; `fork_guest` capture semantics + its single-thread guard. Unit tests for registry construction, memfd env/result round-trip, and trampoline marker routing.

**Deliverable:** `register_guest_entry!` + `run_in_guest`/`spawn_in_guest` + the memfd payload channel; embedder closures run under the VFS with fork-like call/return semantics, multithread-safe by construction; guarded `fork_guest` for true captures; `examples/` gains an in-guest closure demo.

---

### Phase 11: Async integration

**Goal:** make the Phase 9 event loop embeddable in a tokio/async runtime.

**Status: landed** (benchmarked honestly — see below).

1. **Landed as** `Hypervisor::pump(timeout) -> bool` (one event-loop iteration; the reactor hook — `run_event_loop` is `while !pump(None)? {}`, and a runtime can drive `pump(Duration::ZERO)` from its own fd set) and `Hypervisor::run_async() -> Future<Result<Vec<ExitStatus>>>` (drives the pump; `Bootstrap::run_async(opts)` / `Mirage::run_async(cmd, args)` wrap it for a single guest, forcing the event loop even for one root via a dummy control channel). The future blocks its driving thread (completes in one poll) so it is safe on any executor.
2. **Not landed** — `Child` Send/Sync work was unnecessary: `Child` is already `Send` (sufficient for `tokio::spawn`), and the plan's deeper tokio-multithreaded-tracer redesign (Shared→Mutex, VfsRef) stays shelved.
3. **Benchmark verdict — no win.** The motivating observation ("the async path is 17× faster than the blocking loop") was a machine artifact: this machine's idle/downclocked CPU state inflates the wakeup latency of a sleeping tracer thread to ~280µs/stop (verified: the same blocking run measures 3–10µs median with the CPU kept warm by spin burners, 280µs idle; both the wait4 and the pump paths pay it in the same state). Same-state e2e_bench comparison (io_loop, bpf_off): blocking 7.33–7.36s vs run_async 8.55–8.58s — the async path is marginally **slower**, matching the microbenchmark's wait4-wins-by-~2× (8.7 vs 16.4µs/stop; main/thread, dense/sparse, with/without SIGCHLD handler and noise threads — all configs). The pump's value is robustness-of-measurement only in some states, and the API (a pumpable loop for reactor embedding) — not throughput. Keep the blocking loop as the default path.

> **Note (shelved until this phase, decided 2026):** the ultimate goal is a **multi-threaded** hypervisor (tokio) for extreme-throughput embedding. That breaks the single-threaded-tracer contract that today's concurrency types are built on, so this phase must:
>
> * Replace `tracer::shared::Shared<T>` (`Arc<RefCell<T>>`, `unsafe impl Send + Sync`) with `Arc<Mutex<T>>`/`Arc<RwLock<T>>` for `ProcessEnvironment` and `ProgramStats`. `Shared` is deliberately explicit-`borrow()` (not auto-`DerefMut`) precisely so this swap is a panic-free, compiler-enforced migration rather than silent aliasing UB.
> * Resolve `VfsRef` (`*mut VFS`, re-pointed per-thread in `Hypervisor::run`). Deliberately **not** folded into `Shared` (auto-deref `&mut` from a `Send + Sync` type is an invisible UB source); revisit the VFS-shared design once the loop actually multiplexes.
>
> Do not reconsider the `Shared` vs `VfsRef` ergonomics question before this phase — the current asymmetry is the safety perimeter.

---

### Phase 12: fd inheritance for in-guest closures

**Goal:** pass live OS objects (already-open fds, buffers, sockets) into an
in-guest closure from a **multithreaded** embedder, without `fork()`. The
serialization bound of Phase 10 ("live objects cross via fd inheritance, not
serialization — documented extension, out of v1") is implemented here.

**Why it matters:** the "initialize mirage → spawn threads → want live
objects" pattern is the common real-world embedding shape. It cannot use
`fork_guest` (fork of a multithreaded heap is unsafe by definition) — this
phase is the fork-free answer.

1. **API:** `Mirage::inherit_fd(fd)`-style builder state — the fd is kept
   non-CLOEXEC for the spawn, so it survives the guest exec and lands in the
   closure's inherited table; the closure reads it directly. An `InheritedFd`
   env type validates child-side (fd number present, flags as expected).
2. **Wiring:** the Phase 10 payload channel already carries the env memfd;
   inherited fds ride the same `posix_spawn` without `O_CLOEXEC`. The guest's
   hygiene caveat (the inherited fd is visible in `/proc/self/fd` during the
   closure) is documented, matching the env/result memfds.
3. **Tests:** normal e2e (no fork gymnastics — the gauntlet lib process is
   multithreaded and that is fine here): closure reads an inherited pipe
   write end, an inherited file fd, and an inherited socket; the validating
   `InheritedFd` type rejects a missing/closed fd.

**Status: landed.** Implementation notes from the implementation:
- **`Mirage::inherit_fd(fd)`**: CLOEXEC is cleared on the fd for the spawn and
  restored after, on every path. The fd number is the same in the guest
  (inherited, not dup'd).
- **`InheritedFd`**: the number crosses in the serialized env; the child
  validates it against (a) the inherited set announced via the `ClosurePayload`
  and (b) that it is open. The membership check matters: a number closed
  **before** the spawn may be reused by an internal fd (the env memfd), which
  an open-only check would false-positive on — a closed-before-spawn fd is
  fundamentally undetectable by number alone, so the deterministic test covers
  the *not-announced* path instead.
- **The guest inherits every non-CLOEXEC fd at spawn** — a stream's write end
  held open by a producer thread would be inherited too and EOF would never
  fire; tests use CLOEXEC on the non-inherited ends.
- **Tests:** inherited pipe fd read to EOF, streaming from a producer thread
  (> pipe buffer, no deadlock), write-back through an inherited socket pair,
  and the not-announced rejection — ×9 matrix cases each.

---

### Phase 13 (deferred): `fork_guest` — true capture closures

**Goal:** run closures that capture arbitrary heap state inside the virtual
filesystem, without the exec-boundary restrictions of the Phase 10 trampoline
path. The only way to cross the exec boundary with a live heap is `fork()` —
valid for the many **single-threaded** tools; multithreaded embedders use
Phase 12 (fds) or Phase 10 (serialization) instead.

**Status: closed — won't do (2026-11).** Closed without implementation; the design below is retained as the blueprint should the decision ever be revisited. Analysis:

- **Unusable on multithreaded embedders — including the flagship platform.** Android app processes are multithreaded by definition (main looper + binder threads), so the single-thread guard would reject every call there. The addressable audience shrinks to strictly single-threaded host-side embedders.
- **Reintroduces `fork()`, which the architecture deliberately eliminated.** The posix_spawn + `.init_array` trampoline migration (embeddability Phases 3–4) made "no fork()" a guarantee. A live fork-based bootstrap path means every ptrace/seccomp/bootstrap change must re-validate two paths across GNU/musl/Android.
- **Phases 10 + 12 already serve the realistic demand.** Serializable captures cross the memfd channel (serialization cost is dwarfed by per-stop ptrace overhead); live fds cross via `Mirage::inherit_fd`/`InheritedFd`. A hypothetical bulk-payload need is cheaper to serve with a raw-bytes memfd mode than with fork-CoW.
- **Disproportionate test cost.** Capture tests need a dedicated single-threaded helper binary (the gauntlet lib process is multithreaded) plus deliberately racy fork/thread-recheck tests — flake-prone for a feature almost no embedder can call.

Revisit only if a real embedder needs non-serializable captures, is provably single-threaded, and Phases 10/12 demonstrably cannot serve it. The `BootstrapForkChild` machinery still exists in `bootstrap.rs`, so the design below would be days, not weeks.

The Phase 10 section's "Guarded `fork_in_vfs` escape
hatch" is unimplemented; this is its dedicated phase.

1. **API:** `Mirage::fork_guest(name) -> R` (blocking) / `spawn_guest` — the
   closure is still a registered entry, but instead of shipping a serialized
   env over a memfd, the guest is a `fork()`ed copy of the embedder with the
   capture state already in the copied heap (the registry is present too —
   the entries live in the copied image).
2. **Airtight window guard** (the check-then-fork race, solved): the kernel
   serializes `fork()`/`clone()` on the process memory lock, so the child is
   never a torn snapshot. The remaining hazard — a thread created between the
   check and the fork — is made *detectable*:
   - pre-check `/proc/self/task` count == 1, else panic (the contract: a
     single-threaded context);
   - `fork()` (the child immediately does the TRACEME + SIGSTOP dance, so it
     is stopped before running anything);
   - post-fork recheck: count still == 1 → release the child (a clean
     single-threaded snapshot); count grew → **SIGKILL the child, reap it,
     return a clean error** ("embedder became multithreaded during fork") —
     a corrupt child never executes. A thread completing just after the
     recheck yields a clean child (the snapshot predates it); the rare
     conservative error is retryable.
3. **Wiring:** reuse `BootstrapForkChild` (the tracee side) + the existing
   seize/execve-stop protocol; the closure runs in place of the guest exec.
   The child inherits the usual fork caveats (locks held by the calling
   thread, signal dispositions, the tracing subscriber) — documented, and
   the single-threaded contract keeps them benign.
4. **Tests:** the guard panics cleanly under a sibling thread; the
   post-fork recheck errors (spawn a thread racing the fork); capture
   semantics (closure reads a captured `Vec`) via a deliberately
   single-threaded helper process (the gauntlet lib process is
   multithreaded — spawn a dedicated helper binary/process for the capture
   test); exit-status parity with the trampoline path.

---

### Phase 14: tokio multi-threaded hypervisor

**Status: complete — landed in its own plan, [done/TOKIO_MULTITHREADED_HYPERVISOR.md](done/TOKIO_MULTITHREADED_HYPERVISOR.md).** A major rewrite (breaks the single-threaded-tracer contract: `Shared<T>` → `Arc<Mutex>`, `VfsRef` redesign, one tokio task per guest, the Phase 11 wait4+handler constraint documented). All migration phases (M1–M5) are landed (2026-11).

---

## 4. Risks & Open Questions

- **`Hypervisor: Send`** (Phase 6 prerequisite). Fallback: channel-pumped hypervisor; affects Phases 6–8 only, not 9.
- **`signalfd`/`pidfd` on Android/Termux** (Phase 9). Both may be unavailable or version-gated on old kernels; self-pipe fallback for SIGCHLD and pure-`waitpid` fallback for exit detection.
- **Trampoline constructor ordering** (Phase 10) — the entry registry must be populated in the re-exec'd child before the trampoline's closure branch looks it up; `.init_array` is link-order. Mitigation: `ctor`-style constructors + an explicit `build_registry()` call before lookup.
- **`memfd_create` on Android/Termux** (Phase 10) — 3.17+/API 27; `O_TMPFILE`/temp-file fallback keeps the fd channel portable.
- **Serialization bound** (Phase 10) — `Env`/`R` must be `Serialize`; live OS objects cross via fd inheritance, not serialization (documented extension, out of v1). Truly arbitrary capture closures are fork-only (`fork_guest`, single-thread-guarded).
- **Pipe-buffer deadlock** (Phases 7/8) — mitigated by reader threads (7) and concurrent hypervisors (8); Phase 9 must preserve concurrency within the single loop.
- **`quiet` vs `Stdio`** — `quiet: bool` is removed from `BootstrapOptions`; any external callers (embedders, tests) must migrate to `Stdio`.
- **Naming (settled)** — duct-style: `run()`/`start()`/`output()`/`pipe()`, with `run()`/`Child::wait()` returning `std::process::ExitStatus` (implemented for `run`; `Child::wait` inherits it in Phase 6).
- **Drop semantics** — whether dropping a `Child` should terminate the guest. Default recommendation: do not kill (guest runs to completion detached), unless a `.kill()` method is added in a later pass.
