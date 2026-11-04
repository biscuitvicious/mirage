# Spawn & Embeddability Hardening (Phases 1-4, Landed)

> Landed phases 1-4 of the process-management library plan, covering the
> embeddability safety matrix: env-safe builder initialization, Gauntlet Mount
> migration, the `posix_spawn` migration, and Android 11/15 validation. The
> remaining phases (5-10: stdio, `Child` handles, capture, pipelines,
> event-driven hypervisor, async) continue in
> [`plan/done/PROCESS_API_AND_IPC.md`](PROCESS_API_AND_IPC.md).

## TODO List

- [x] **Phase 1: Env-safe builder initialization (Zero `std::env` at run time)** — Snapshot `std::env::current_dir()` and `env::vars_os()` during `Mirage::new()`/`BootstrapOptions` builder construction on the calling thread. Replace `MIRAGE_SECCOMP` env lookup with an explicit `BootstrapOptions.seccomp: bool` parameter (defaulting to `true`), a `.seccomp(bool)` builder method on `Mirage`, and a `--no-seccomp` Clap CLI flag in `app.rs`. Perform ZERO `std::env` calls inside `Bootstrap::run()`, eliminating the `ENV_LOCK` deadlock hazard for multithreaded embedders.
- [x] **Phase 2: Migrate Gauntlet Mount types to tracer `Mount`** — Refactor Gauntlet's mount representation (`gauntlet::mount::Mount`) to directly wrap or use `mirage::vfs::Mount`, eliminating redundant conversion logic while preserving and enhancing test-specific ergonomics (inspectors, overlay helpers, root jail builders). Completely purged `MountMode` in favor of `impl Into<Option<AccessMode>>`.
- [x] **Phase 3: `posix_spawn` migration** — Replace raw `fork()` in `bootstrap.rs` with `posix_spawn` + an ELF `.init_array` trampoline (`__mirage_trampoline__`) that installs seccomp and execs the guest from the child. Eliminates `fork()` entirely in multithreaded embedder processes and enables direct in-process `Mirage::run` embedding.
- [x] **Phase 4: Android validation of `posix_spawn` (Android 11 & 15 emulators)** — Boot x86_64 Android emulators (API 35 / Android 15, kernel 6.6; API 30 / Android 11, kernel 5.4); build/run the mirage binaries for `x86_64-linux-android`; validate the `posix_spawn` + `.init_array` trampoline bootstrap (seccomp/ptrace interplay, `posix_spawn_file_actions` fd wiring) on the Android kernel without `fork()`; run the full gauntlet e2e suite on both emulators (608/608 each); drop the documented minimum to **Android 11 (API 30, kernel 5.4)**, gating kernel-gated syscall tests (`close_range` 5.9+, `openat2` 5.6+) via uname-based detection.

> **Status (2026-08):** Phases 1-4 are complete and committed (`0a0cb7f` for
> Phase 4, `bb34db0` for Phase 3). The original 10-phase plan is split at this
> point; the remaining phases live in `plan/done/PROCESS_API_AND_IPC.md`.

---

## 1. Executive Summary

Mirage exposes a fluent `Mirage::run(cmd, args) -> Result<ExitStatus>` (builder in `bootstrap.rs`) that runs one guest to completion. The full process-management library plan (configurable stdio, `start()`/`wait()` handles, capture, pipelines, an event-driven multiplexing hypervisor) was to land in 10 atomic phases; **Phases 1-4 below completed the foundation**, with Phases 5-10 tracked in `plan/done/PROCESS_API_AND_IPC.md`.

The fundamental insight behind the broader plan: **the VFS virtualizes path syscalls (open/stat/execve), not raw fd I/O.** `read`/`write` on an inherited pipe fd passes straight through the ptrace filter. Therefore stdio redirection is mechanically just fd plumbing in the child — the same place `silence()` (bootstrap.rs:684) dup2s `/dev/null` onto 0/1/2. The hard problems are *lifecycle* and *concurrency*, which the later phases address.

The first four phases made the embeddability safety matrix complete:

- **Phase 1** removed all `std::env` reads from the `Bootstrap::run()` execution path, eliminating the `ENV_LOCK` deadlock hazard for multithreaded embedders (snapshot `current_dir`/`vars_os` at builder construction; `seccomp: bool` field + `--no-seccomp` flag instead of the `MIRAGE_SECCOMP` env lookup).
- **Phase 2** eliminated the parallel Gauntlet mount representation by making `gauntlet::mount::Mount` wrap `mirage::vfs::Mount` directly, purging `MountMode` in favor of `impl Into<Option<AccessMode>>`.
- **Phase 3** replaced raw `fork()` with `posix_spawn` + an ELF `.init_array` trampoline (`__mirage_trampoline__`), enabling direct in-process embedding (`Mirage::run`) even in multithreaded processes.
- **Phase 4** validated that spawn path on real Android kernels (API 35/6.6 and API 30/5.4 x86_64 emulators), fixing the `remote_exec = "adb"` valued-cfg bug, rewriting the device runner for parallel multi-device dispatch, and dropping the documented minimum to **Android 11 (API 30, kernel 5.4)**.

## 2. Core Design Points

* **Zero `std::env` calls during execution (Phase 1):** Rust's `std::env` wraps `ENV_LOCK`, which is never reset across `fork()`. Any `std::env` read during `Bootstrap::run()` can deadlock if another thread in an embedder process mutates env at the moment of `fork()`. Resolved by capturing `env::current_dir()` and `env::vars_os()` during builder construction (`Mirage::new()` / `BootstrapOptions::default()`), and replacing the `MIRAGE_SECCOMP` env lookup with a `BootstrapOptions.seccomp: bool` param (defaulting to `true`), a `.seccomp(bool)` builder method, and a `--no-seccomp` CLI flag.
* **Spawn without `fork()` (Phase 3):** process creation uses `posix_spawn`; a pre-exec `PTRACE_TRACEME`-equivalent (attach-before-exec via the ELF `.init_array` trampoline `__mirage_trampoline__`) seizes the child, installs seccomp, and execs the guest. `posix_spawn_file_actions` handle child fd/stdio wiring under libc supervision, safe in multithreaded embedder processes.
* **Kernel-gated tests are uname-based (Phase 4):** `tests/e2e_gauntlet.rs` parses the guest kernel release from `get_host_uname()` (the test process runs on the guest kernel for Android runs) once per process into `[major, minor, patch]`; `close_range` tests gate on kernel >= 5.9, `openat2` on >= 5.6. No runtime syscall probes (which caused temp-dir collisions under parallel test construction).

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

**Deliverable:** landed — Gauntlet mounts are tracer `Mount`s; no parallel conversion logic. (This phase is a test-harness refactor, hence its absence from the process-API deep-dives.)

---

### Phase 3: `posix_spawn` migration

**Goal:** replace raw `fork()` in `bootstrap.rs` with `posix_spawn`/`posix_spawnp` (or libc-managed spawn primitives), placing process creation entirely under libc's thread-safe process-management APIs.

1. **Leverage `posix_spawn` file actions & attributes:**
   - Use `posix_spawn_file_actions_adddup2` / `posix_spawn_file_actions_addopen` for child stdio setup.
   - Use `POSIX_SPAWN_START_SUSPENDED` (or `PTRACE_TRACEME` wrapper / `ptrace` attach pre-execve) to ensure tracer seizes/attaches before guest execution begins. Implemented via the ELF `.init_array` trampoline (`__mirage_trampoline__`): the child self-traces, installs seccomp, then execs the guest.
2. **Eliminate post-fork libc hazards:**
   - `posix_spawn` handles heap, signal masks, and environment internal locks safely under libc supervision.
3. **Tests:**
   - Validate full e2e suite with `posix_spawn` execution path enabled.

**Deliverable:** Raw `fork()` replaced with `posix_spawn`; robust process spawn in complex multithreaded environments; direct in-process `Mirage::run` embedding.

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
   - New `scripts/android-test-all` runs both `x86_64-linux-android` and `aarch64-linux-android` **in parallel**, skipping architectures with no matching device and skipping entirely (exit 0) when `adb` is missing on the target host — wired into `scripts/check-all-the-things --pre-commit` as the final step. Remote-host mode uses `MIRAGE_REMOTE_HOST` (verified with passwordless SSH to `<adb-host>`).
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

**Commits:** Phase 3 → `bb34db0`; Phase 4 → `0a0cb7f`.
