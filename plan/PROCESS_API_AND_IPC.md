# Library Process API & IPC Plan

> **Goal:** Turn `Mirage` into a full `std::process::Command`/`duct`-grade process-management library: configurable stdio (inherit/null/piped), capture and logging, `start()`/`wait()` handles, guest↔guest pipelines, and finally an **event-driven multiplexing hypervisor** so many traced guests + their I/O can coexist in one thread.

**Estimated scope:** ~1500–2500 lines across `src/tracer/bootstrap.rs`, `src/tracer/hypervisor.rs`, a new `src/tracer/process/` module, and `tests/`. Landed in 10 atomic phases.

---

## TODO List

- [x] **Phase 1: Env-safe builder initialization (Zero `std::env` at run time)** — Snapshot `std::env::current_dir()` and `env::vars_os()` during `Mirage::new()`/`BootstrapOptions` builder construction on the calling thread. Replace `MIRAGE_SECCOMP` env lookup with an explicit `BootstrapOptions.seccomp: bool` parameter (defaulting to `true`), a `.seccomp(bool)` builder method on `Mirage`, and a `--no-seccomp` Clap CLI flag in `app.rs`. Perform ZERO `std::env` calls inside `Bootstrap::run()`, eliminating the `ENV_LOCK` deadlock hazard for multithreaded embedders.
- [x] **Phase 2: Migrate Gauntlet Mount types to tracer `Mount`** — Refactor Gauntlet's mount representation (`gauntlet::mount::Mount`) to directly wrap or use `mirage::vfs::Mount`, eliminating redundant conversion logic while preserving and enhancing test-specific ergonomics (inspectors, overlay helpers, root jail builders). Completely purged `MountMode` in favor of `impl Into<Option<AccessMode>>`.
- [x] **Phase 3: `posix_spawn` migration** — Replace raw `fork()` in `bootstrap.rs` with `posix_spawn` + an ELF `.init_array` trampoline (`__mirage_trampoline__`) that installs seccomp and execs the guest from the child. Eliminates `fork()` entirely in multithreaded embedder processes and enables direct in-process `Mirage::run` embedding.
- [x] **Phase 4: Android validation of `posix_spawn` (Android 11 & 15 emulators)** — Boot x86_64 Android emulators (API 35 / Android 15, kernel 6.6; API 30 / Android 11, kernel 5.4); build/run the mirage binaries for `x86_64-linux-android`; validate the `posix_spawn` + `.init_array` trampoline bootstrap (seccomp/ptrace interplay, `posix_spawn_file_actions` fd wiring) on the Android kernel without `fork()`; run the full gauntlet e2e suite on both emulators (608/608 each); drop the documented minimum to **Android 11 (API 30, kernel 5.4)**, gating kernel-gated syscall tests (`close_range` 5.9+, `openat2` 5.6+) via uname-based detection.
- [ ] **Phase 5: `Stdio` redirection** — `Stdio { Inherit, Null, Piped }` enum, `.stdin/.stdout/.stderr()` builder methods, child-side fd wiring via `posix_spawn_file_actions_t`. `quiet()` becomes sugar for all-`Null`. No concurrency changes.
- [ ] **Phase 6: `start()` + `Child` handle** — run the hypervisor on a background thread; `Child::wait()`/`exit_code()`; `run()` becomes `start()` + `wait()`. Verify `Hypervisor: Send`. This is the enabler for everything after.
- [ ] **Phase 7: Output capture + logging** — `Child::output()` returns captured stdout/stderr + exit code (reader threads drain pipes while the hypervisor thread runs — no pipe-buffer deadlock). Optional line-streaming/logging hook.
- [ ] **Phase 8: Pipelines** — compose two guests (`a | b`) over a shared unix pipe, each hypervisor on its own thread, running concurrently (streaming, no deadlock). `Pipeline` builder type.
- [ ] **Phase 9: Event-driven multiplexing hypervisor** — replace the blocking `waitpid` loop with a `poll()`/`epoll()` loop over `pidfd`s (child-exit wakes) + a SIGCHLD self-pipe/signalfd + guest pipe fds. Single thread services N guests + their I/O. Thread-per-guest becomes optional.
- [ ] **Phase 10 (deferred): Async integration** — expose the Phase 9 event loop as a `Future` so the hypervisor can be embedded in a tokio/async runtime. Stretch goal; only if the Phase 9 loop is structured with that in mind.

---

## 1. Executive Summary

Mirage already exposes a fluent `Mirage::run(cmd, args) -> Result<ExitStatus>` (builder in `bootstrap.rs`). That API runs one guest to completion and blocks the caller for the guest's entire lifetime — the hypervisor (`hypervisor.rs:84`) is a single synchronous `waitpid` loop. This plan turns that into a real process-management library.

The fundamental insight: **the VFS virtualizes path syscalls (open/stat/execve), not raw fd I/O.** `read`/`write` on an inherited pipe fd passes straight through the ptrace filter (there is no read/write handler in `handle/mod.rs` today). Therefore stdio redirection is mechanically just fd plumbing in the child — the same place `silence()` (bootstrap.rs:684) already dup2s `/dev/null` onto 0/1/2. The hard problems are *lifecycle* (returning a handle while the hypervisor runs) and *concurrency* (two guests feeding each other, or capturing output without deadlocking on a full pipe buffer).

Phases 1–8 are incremental and each one lands value on its own. Phase 4 validates the new spawn path on a real Android kernel (x86_64 emulator) before more API is layered on top of it. Phase 9 is the "scaling demands" payoff: an event-driven loop that multiplexes many traced processes and their pipes in one thread, which is what advanced use cases (fan-out pipelines, long-running daemon guests, embedding in async runtimes) require. Phase 3 completed the embeddability safety matrix by replacing `fork()` with `posix_spawn`.

## 2. Core Design Points

* **Zero `std::env` calls during execution (Phase 1):** Rust's `std::env` wraps `ENV_LOCK`, which is never reset across `fork()`. Any `std::env` read during `Bootstrap::run()` can deadlock if another thread in an embedder process mutates env at the moment of `fork()`. Resolving this requires capturing `env::current_dir()` and `env::vars_os()` during builder construction (`Mirage::new()` / `BootstrapOptions::default()`), and replacing `MIRAGE_SECCOMP` env lookup with a `BootstrapOptions.seccomp: bool` param (defaulting to `true`), a `.seccomp(bool)` builder method, and a `--no-seccomp` CLI flag.
* **`Stdio` enum (mirror `std::process::Stdio`):** `Inherit` (keep whatever fd N is), `Null` (dup2 `/dev/null`), `Piped` (parent creates a unix pipe; child end dup2'd onto the fd; parent end owned by the `Child` handle). `quiet: bool` is removed from `BootstrapOptions` in favor of `stdin/stdout/stderr: Stdio`, with `quiet()` as a convenience that sets all three to `Null`.
* **Child-side wiring point is `BootstrapForkChild`.** The child already inherits fds across `fork()` and re-wires stdio in `silence()`. Generalize: a `Stdio` per fd, applied *before* `execve` (and before seccomp filter install, or after — decide in Phase 1; note `PR_SET_NO_NEW_PRIVS` ordering).
* **`Child` handle = background hypervisor thread + parent pipe ends.** `Mirage::start()` performs the full bootstrap (fork → seize → execve → `Handover`), then runs `Hypervisor` on a `std::thread`. `wait()` joins and returns `Result<i32>`. `run()` is defined as `start()` + `wait()` so today's callers are unchanged.
* **Capture needs a reader thread.** A pipe holds ~64KB; if the guest fills it while the parent is blocked inside `hypervisor.run()`, the guest blocks forever. With the hypervisor on its own thread (Phase 6), a second thread drains the pipe into a `Vec` until EOF (which happens when the child exits and closes the write end). `output()` = join drain threads + join hypervisor thread.
* **Pipelines = shared fd + two hypervisor threads.** `a.stdout → pipe → b.stdin`: the pipe is created up front, both fds inherited through each guest's fork, both hypervisors run concurrently on separate threads. Ptrace is per-tracer-thread, so independent traced children on separate threads are fine.
* **Event-driven multiplexing (Phase 9) uses `pidfd` + `poll`.** `pidfd_open(pid)` yields a pollable fd for child exit; ptrace stops arrive as SIGCHLD, so a self-pipe or `signalfd` wakes the poll loop, which then drains `waitpid(WNOHANG)`. The loop's fd set = pidfds (one per traced process) ∪ signal wakeup fd ∪ guest pipe fds. Syscall-handling logic in `hypervisor.rs` is unchanged; only the blocking I/O points change.
* **`Hypervisor: Send` is a hard prerequisite** for the thread-based phases (5–8). Audit `VFS`/`TracedThread`/`ProcessEnvironment` for `!Send` members (`Arc<RefCell<_>>` is Send when the inner type is Send). If something is `!Send`, the fallback is a channel-pumped hypervisor — but the thread model is strongly preferred and Phase 9 removes the dependency anyway.
* **API naming (settled):** duct-style. `run()` = execute to completion, return `Result<std::process::ExitStatus>` (preserves exit-vs-signal, has `.code()`/`.signal()`/`.success()`; a bare `i32` would collapse "exited 137" and "killed by SIGKILL"); `start()` = spawn without waiting; `output()` = capture; `pipe()` = compose. The binary boundary (`app.rs` → `main()`) reduces to a `u8` `ExitCode` (shell convention `128 + signal` on signal death).

---

## 3. Detailed Implementation Steps

### Phase 1: Env-safe builder initialization (Zero `std::env` at run time)

**Goal:** Eliminate all `std::env::*` calls during `Bootstrap::run()` execution, ensuring that calling `Mirage::run()` in a multithreaded host embedder never deadlocks on Rust's internal `ENV_LOCK`.

1. **Snapshot host state during builder construction:**
   - In `BootstrapOptions::default()` / `Mirage::new()`, snapshot `std::env::current_dir()` on the caller thread.
   - When `keep_env: true` is set (or by default in `Mirage::new()`), snapshot `std::env::vars_os()` into an internal `env_vars: HashMap<OsString, OsString>` field on `BootstrapOptions` at builder configuration time.
   - Replace `MIRAGE_SECCOMP` env lookup with an explicit `BootstrapOptions.seccomp: bool` field (defaulting to `true`).
   - Add `.seccomp(bool)` builder method on `Mirage`.
   - Add `--no-seccomp` CLI flag to `app.rs` (clap), passing `seccomp: false` to `BootstrapOptions` when present.
2. **Audit and purge `std::env` from `bootstrap.rs` execution path:**
   - Verify that `bootstrap.rs` execution (`Bootstrap::new()`, `dispatch()`, `ForkChild`, `ForkParent`) contains ZERO calls to `std::env::var()`, `std::env::vars_os()`, or `std::env::current_dir()`.
3. **Tests:**
   - Unit tests verifying `BootstrapOptions` initialized on thread A can be transferred and run on thread B without reading host env.
   - Concurrent test spawning `Mirage::run` on multiple threads while another thread loops `std::env::set_var` / `std::env::var`.

**Deliverable:** `Bootstrap::run()` is completely `std::env`-free; zero risk of `ENV_LOCK` contention post-fork for embedders; seccomp is explicit via `BootstrapOptions.seccomp: bool` / `.seccomp()` builder method / `--no-seccomp` CLI flag (default `true`).

---

### Phase 2: Migrate Gauntlet Mount types

**Goal:** eliminate the redundant Gauntlet mount representation by making `gauntlet::mount::Mount` use `mirage::vfs::Mount` directly.

1. **Refactor `gauntlet::mount::Mount`** to wrap or use `mirage::vfs::Mount` directly, removing the duplicate conversion layer while preserving test-specific ergonomics (inspectors, overlay helpers, root-jail builders).
2. **Purge `MountMode`** in favor of `impl Into<Option<AccessMode>>`.

**Deliverable:** landed — Gauntlet mounts are tracer `Mount`s; no parallel conversion logic. (This phase is a test-harness refactor, hence its absence from the process-API deep-dives below.)

---

### Phase 3: `posix_spawn` migration

**Goal:** replace raw `fork()` in `bootstrap.rs` with `posix_spawn`/`posix_spawnp` (or libc-managed spawn primitives), placing process creation entirely under libc's thread-safe process-management APIs.

1. **Leverage `posix_spawn` file actions & attributes:**
   - Use `posix_spawn_file_actions_adddup2` / `posix_spawn_file_actions_addopen` for child stdio setup.
   - Use `POSIX_SPAWN_START_SUSPENDED` (or `PTRACE_TRACEME` wrapper / `ptrace` attach pre-execve) to ensure tracer seizes/attaches before guest execution begins.
2. **Eliminate post-fork libc hazards:**
   - `posix_spawn` handles heap, signal masks, and environment internal locks safely under libc supervision.
3. **Tests:**
   - Validate full e2e suite with `posix_spawn` execution path enabled.

**Deliverable:** Raw `fork()` replaced with `posix_spawn`; robust process spawn in complex multithreaded environments.

---

### Phase 4: Android validation of `posix_spawn` (Android 11 & 15 emulators)

**Goal:** prove the Phase 3 spawn path (`posix_spawn` + ELF `.init_array` trampoline, no `fork()`) works on real Android kernels and lower the documented minimum to Android 11.

**Landed:**

1. **Emulators:** x86_64 AVDs for API 35 (`mirage_api35`, Android 15, kernel 6.6.30) and API 30 (`mirage_api30`, Android 11, kernel 5.4.86). Launched headless with `-no-window -gpu swiftshader_indirect -no-snapshot`. On API 35, SELinux must be permissive (`sudo setenforce 0`) for the trampoline's exec; API 30 tolerates enforcing.
2. **Toolchain:** both `x86_64-linux-android` and `aarch64-linux-android` targets build via the NDK (`CARGO_TARGET_*_LINUX_ANDROID_LINKER` pointing at `<ndk>/toolchains/llvm/prebuilt/linux-x86_64/bin/<triple>35-clang`). `cargo build -p mirage` for the android target is delegated to the runner (`build_missing_binaries`).
3. **Remote-test-template root cause found:** `--cfg 'remote_exec="adb"'` is a **valued** cfg — the bare `#[cfg(remote_exec)]` gates in `fixtures.rs` never matched it, so the alpine test template was never selected on Android. All five gates now use `remote_exec = "adb"`; `gauntlet/build.rs` declares `cargo::rustc-check-cfg=cfg(remote_exec, values("adb"))` to keep both host and Android builds warning-free.
4. **Runner rewrite (`scripts/android-test-runner`):**
   - Device staging moved to `/data/local/tmp/mirage-test` (`/tmp` is read-only on Android 11).
   - Auto-detects **all** online devices whose ABI matches the target arch (`ro.product.cpu.abi`/`abilist`), runs the suite against them **in parallel**, failing if any device fails. `MIRAGE_DEVICE_SERIAL` still pins a single device. No-ABI-match is now a clear error (previously a wrong-arch fallback).
   - Per-device preserved-temp-dir sync back to `tests/tmp/android-<serial>-<ts>/`.
   - New `scripts/android-test-all` runs both `x86_64-linux-android` and `aarch64-linux-android` **in parallel**, skipping architectures with no matching device and skipping entirely (exit 0) when `adb` is missing on the target host — wired into `scripts/check-all-the-things --pre-commit` as the final step.
5. **Kernel-gated test gating:** Android 11's 5.4 kernel lacks `close_range` (5.9+) and `openat2` (5.6+) → ENOSYS. `tests/e2e_gauntlet.rs` probes the guest kernel once per process (`guest_kernel_release()` parsed from `get_host_uname()`, padded to `[major, minor, patch]`) and early-returns from those tests on old kernels. `test_seccomp_bpf_filter` was refactored to probe with `fstat` (universally available) instead of `close_range` — only tests *about* those syscalls use them.
6. **Portability fixes:** `test_mkdir_transparent_fallback` no longer touches the host `/tmp` (read-only on Android 11) — it uses `with_tmp_bind_mount("/hosttmp")` under the harness temp root.

**Results (all green):**

| Target | Result |
|--------|--------|
| Host (x86_64-gnu, kernel 7.1) | **1052/1052** |
| Android 11 / API 30 / kernel 5.4.86 | **608/608** (close_range/openat2 skipped) |
| Android 15 / API 35 / kernel 6.6.30 | **608/608** |
| Dual-device parallel (both emulators, one arch) | **608/608 each** |

Minimum supported platform dropped from **Android 12 (API 31, kernel 5.10+)** to **Android 11 (API 30, kernel 5.4)**. Remote host (SSH → adb) mode re-verified with `MIRAGE_REMOTE_HOST=<adb-host>` (passwordless localhost SSH).

---

### Phase 5: `Stdio` redirection

**Goal:** `Mirage` can redirect a guest's stdin/stdout/stderr to inherit, `/dev/null`, or a pipe held by the caller. No lifecycle changes.

1. **Define `Stdio`** in a new `src/tracer/process/` module (or `bootstrap.rs` if the module is premature):
   - `pub enum Stdio { Inherit, Null, Piped }` with `Stdio::null()`, `Stdio::inherit()`, `Stdio::piped()` constructors mirroring std.
2. **Plumb through `BootstrapOptions`:** replace `quiet: bool` with `stdin: Stdio, stdout: Stdio, stderr: Stdio`. Keep `quiet()` sugar on `Mirage` (sets all three to `Null`). Update the `BootstrapForkChild` struct to carry the three `Stdio` values.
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
2. **Add `Mirage::start`:** `pub fn start(self, cmd, args) -> Result<Child>`. Performs `Bootstrap::new(opts)?` → `dispatch()` → expect `Handover`, then `std::thread::spawn` the `Hypervisor::run`. Return `Child { join: JoinHandle<Result<ExitStatus>>, stdin: Option<WritePipe>, stdout: Option<ReadPipe>, stderr: Option<ReadPipe> }`. (Parent pipe ends from Phase 5 move here.)
3. **`Child::wait(self) -> Result<ExitStatus>`:** join the thread. Panic-safety: if the hypervisor thread panicked, propagate as an error (`join().map_err`/`unwrap_or`).
4. **`Child::exit_code(&mut self)`:** non-blocking probe via `JoinHandle::is_finished()` (stable) or a channel that the thread feeds with the result. Return `Option<ExitStatus>`.
5. **Redefine `run()`:** `run(cmd, args) = start(...)?.wait()`. Existing behavior and tests unchanged.
6. **Pipe ends + `wait()`:** define the semantics — `wait()` consumes the handle; pipe ends are dropped when the child handle drops, which closes the parent ends and lets the child observe EOF on its stdin (if the caller never writes). Document that dropping a `Child` does NOT kill the guest (no `EXITKILL` surprise) — or decide whether `Drop` should signal it.
7. **Tests:** e2e `start` a slow guest, assert `exit_code()` is `None` before completion and `Some` after; `run` still returns the right status.

**Deliverable:** `start()`/`wait()`/`exit_code()`; `run()` = start+wait; `Hypervisor` confirmed `Send`.

---

### Phase 7: Output capture + logging

**Goal:** `Command::output()` parity and a streaming/logging hook, without deadlock.

1. **`Child::output(self) -> Result<Output>`** where `Output { stdout: Vec<u8>, stderr: Vec<u8>, status: ExitStatus }` (only populated for the fds configured `Piped`; others are empty).
2. **Reader threads:** for each captured pipe, `std::thread::spawn` a drainer that `read()`s into a `Vec<u8>` until EOF. EOF fires when the child exits and closes the fd (inherited write end). Join order: drainers first, then the hypervisor thread — the drainers terminate on EOF which only happens after the child's write ends close.
3. **No-deadlock invariant:** the drainer reads concurrently with the hypervisor thread, so a guest that writes >64KB never blocks on a full pipe. Add a stress test: guest writes several MB to stdout.
4. **Streaming/logging hook:** add `Child::stdout_lines<F>(cb: F)` (or a `mpsc` Receiver of lines) where `cb: FnMut(&[u8])` is invoked per chunk/line. Wire to `tracing::debug!` by default if `verbose`. Keep it out of the `Output` path.
5. **Tests:** e2e capture of stdout+stderr; verify exact bytes; logging hook receives expected lines; MB-scale stress test.

**Deliverable:** `output()` with correct captured bytes + exit status; optional line-logging.

---

### Phase 8: Pipelines

**Goal:** compose two traced guests with a streaming pipe between them (`duct::cmd(a).pipe(cmd(b))`-equivalent).

1. **`Pipeline` type:** `pub struct Pipeline { left: Mirage, right: Mirage }`, built via `Mirage::pipe(self, other)` or a `Pipeline::new(left, right)`. `Pipeline::run()` / `Pipeline::start()`.
2. **Shared pipe wiring:** create one `pipe2(O_CLOEXEC)`; set `left.stdout = Piped` (child end) and `right.stdin = Piped` (child end) — the *same* pipe. Parent ends are dropped (nobody in the parent reads them); ownership lives in the two children.
3. **Concurrency:** start both `Child`es (each hypervisor on its own thread) and join both. Streaming is inherent — both children run concurrently, so backpressure flows naturally through the pipe without parent involvement.
4. **Order of ops:** build both bootstrap options *before* either starts (both need the shared fd). `start()` must not execve until both pipes are in place — so `Pipeline` constructs the pipe first, then starts left, then right.
5. **Exit status:** `Pipeline::run()` returns `(left_status, right_status)`; document pipe semantics (e.g., should left SIGPIPE if right exits early — the kernel handles it, since write to a closed pipe raises SIGPIPE in the guest).
6. **Tests:** `ls | grep`-style chain using two guests over bind mounts; verify streamed bytes; early-close (right exits, left gets SIGPIPE) case.

**Deliverable:** two-guest pipelines; streaming with kernel backpressure.

---

### Phase 9: Event-driven multiplexing hypervisor

**Goal:** replace the blocking single-child `waitpid` loop with a single-threaded `poll()`/`epoll()` loop multiplexing N traced guests and their I/O. This is the "advanced use cases / scaling" payoff.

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

### Phase 10 (deferred): Async integration

**Goal:** make the Phase 9 event loop embeddable in a tokio/async runtime.

1. **Expose a `Future` wrapper** over the poll loop (`Hypervisor::run_async()` returning a `Future<Output = Result<ExitStatus>>`), driving the poll fd-set from the runtime's reactor if the Phase 9 loop is structured to be poll-driven (e.g. exposes `poll_next` over its fd set).
2. **Thread-safe handle:** `Child` becomes `Send + Sync`-friendly via `mpsc`/shared state so `tokio::spawn` can drive it.
3. **Deferred** — do NOT start until Phase 9 is stable and an actual async embedding use case exists. The Phase 9 design should avoid burning bridges (keep the poll loop a pure, pumpable function), but do not add async-specific API now.

---

## 4. Risks & Open Questions

- **`Hypervisor: Send`** (Phase 6 prerequisite). Fallback: channel-pumped hypervisor; affects Phases 6–8 only, not 9.
- **`signalfd`/`pidfd` on Android/Termux** (Phase 9). Both may be unavailable or version-gated on old kernels; self-pipe fallback for SIGCHLD and pure-`waitpid` fallback for exit detection.
- **Pipe-buffer deadlock** (Phases 7/8) — mitigated by reader threads (7) and concurrent hypervisors (8); Phase 9 must preserve concurrency within the single loop.
- **`quiet` vs `Stdio`** — `quiet: bool` is removed from `BootstrapOptions`; any external callers (embedders, tests) must migrate to `Stdio`.
- **Naming (settled)** — duct-style: `run()`/`start()`/`output()`/`pipe()`, with `run()`/`Child::wait()` returning `std::process::ExitStatus` (implemented for `run`; `Child::wait` inherits it in Phase 6).
- **Drop semantics** — whether dropping a `Child` should terminate the guest. Default recommendation: do not kill (guest runs to completion detached), unless a `.kill()` method is added in a later pass.
