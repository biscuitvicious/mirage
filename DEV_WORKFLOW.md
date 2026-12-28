# Development Workflows

> Common tasks and test procedures. For code conventions see
> [DEV_GUIDELINES.md](DEV_GUIDELINES.md).

## scripts/check.sh

The main CI script. By default it runs nightly `rustfmt`, clippy on the host
plus a minimal cross-target lint matrix (`aarch64-linux-android` and
`aarch64-unknown-linux-musl`, covering `aarch64`, `android`, `musl`, and
`remote_exec="adb"`), and **unit and integration tests for the host target
only** (without passing `--target`, so Cargo shares `target/debug/` with manual
`cargo` commands). Use `--unit-only` to skip integration tests during tight
edit loops, and `--pre-commit` to add full cross-target verification across
all 5 CI targets based on the toolkits available on the build host (Android
targets are only linked when the Android NDK linker is present; otherwise they
fall back to clippy-only with an install tip).

### Flags

| Flag | Effect |
|------|--------|
| `--pre-commit` | Host unit + integration tests, probed non-host cross-targets, and Android device e2e (final sign-off) |
| `--no-fmt` | Skip `cargo +nightly fmt` |
| `--no-clippy` | Skip clippy (runs `cargo check` instead; `--fix` runs `cargo fix`) |
| `--fix` | With `--no-clippy`, run `cargo fix` instead of `cargo check` |
| `--no-build` / `--no-test` | Skip build + test phases (with `--pre-commit`, cross-targets are clippy-only) |
| `--unit-only` | Run unit tests only (`--lib --bins`), skipping integration tests |
| `--gauntlet` | Run unit tests + `e2e_gauntlet` on the primary target |
| `--integration-test` | Accepted for compatibility (host integration tests run by default) |
| `--benchmark-test` | Run ignored benchmarks (`e2e_bench`) |
| `--target <triple>` | Explicitly pass `--target <triple>` and verify only that target (also `TARGET` / `MIRAGE_TARGET`) |
| `--jobs <n\|auto\|all>` | Override `CARGO_BUILD_JOBS` (default: `auto` = 3/4 cores; also `MIRAGE_JOBS`) |

### Usage

```bash
# Fast loop for active coding (fmt + host & aarch64-android/musl clippy + host unit & integration tests)
./scripts/check.sh

# Unit tests only (tight edit loop)
./scripts/check.sh --unit-only

# Host unit tests + e2e_gauntlet
./scripts/check.sh --gauntlet

# Thorough pass before commit (+ probed cross-targets & Android e2e)
./scripts/check.sh --pre-commit

# Lint/format only
./scripts/check.sh --no-build

# Single explicit cross-target
./scripts/check.sh --target aarch64-linux-android

# Quick unit tests
cargo test --workspace --lib --bins

# E2E tests (x86_64 only — ptrace fails under QEMU)
cargo test --test e2e_gauntlet

# Single test
cargo test test_cow_workflow -- --nocapture

# Benchmarks
cargo test --workspace --test e2e_bench -- --ignored
```

### CI

Clippy/fmt across 5 targets (`x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`,
`aarch64-unknown-linux-musl`, `aarch64-linux-android`, `x86_64-linux-android`).
Host toolkits are probed automatically — missing cross-linkers or emulators
downgrade a target to clippy-only/build-only and print a generic install tip.

## Android e2e

Runs tests via SSH → adb. Pipeline: local build → `scp` to remote → `adb push`
to device → run → `adb pull` logs → `scp` back.

The runner (`scripts/android-test-runner.sh`) auto-detects **all** online devices
whose ABI matches the target arch and runs them **in parallel**, failing if any
device fails. `MIRAGE_REMOTE_HOST` (SSH target running adb) is optional —
unset means localhost. `MIRAGE_DEVICE_SERIAL` is only needed to pin a single
device when several match (e.g. two x86_64 emulators).

`scripts/android-test-all.sh` runs the e2e suite for **every** architecture in
parallel (x86_64 + aarch64), each fanning out to its matching devices. It is
wired into `scripts/check.sh --pre-commit` as the final step, and
skips gracefully (exit 0) when `adb` is missing or no device matches.

### Commands

```bash
# All apk_add_package tests (single device)
MIRAGE_REMOTE_HOST=<adb-host> MIRAGE_DEVICE_SERIAL=192.0.2.1:5555 \
  cargo test --test e2e_real_world apk_add_package \
  --target aarch64-linux-android -- --ignored

# Full dual-arch suite against every connected device
scripts/android-test-all.sh

# Local emulator only (both x86_64 AVDs, in parallel)
cargo test --test e2e_gauntlet --target x86_64-linux-android

# Single case with debug logging
# (large logs: ~250MB for apk_add_package)
MIRAGE_REMOTE_HOST=<adb-host> MIRAGE_DEVICE_SERIAL=192.0.2.1:5555 \
  RUST_LOG=debug GAUNTLET_TIMEOUT_SECONDS=300 KEEP_GAUNTLET_TMP=1 \
  cargo test --test e2e_real_world \
    "test_apk_add_package::case_2_alpine_overlay_bpf_on" \
  --target aarch64-linux-android -- --ignored
```

### Environment

| Variable | Required | Notes |
|----------|----------|-------|
| `MIRAGE_REMOTE_HOST` | No | SSH host running adb (e.g. `<adb-host>`). Unset = localhost |
| `MIRAGE_DEVICE_SERIAL` | No | Pin one device when several match (left column of `adb devices`) |
| `GAUNTLET_TIMEOUT_SECONDS` | No | Default 120. Bump for slow operations (npm install) |
| `KEEP_GAUNTLET_TMP=1` | No | Preserve temp dirs for log inspection on success |
| `GAUNTLET_CAPTURE_SUMMARY=1` | No | Print the end-of-run capture-size summary (suppressed by default) |

### Emulators

```bash
# Boot headless AVDs (mirage_api35 = Android 15/kernel 6.6, mirage_api30 = Android 11/kernel 5.4)
setsid nohup $ANDROID_SDK_ROOT/emulator/emulator -avd mirage_api35 \
  -no-window -no-audio -no-boot-anim -gpu swiftshader_indirect -no-snapshot \
  -memory 2048 -cores 4 > /tmp/emulator-api35.log 2>&1 < /dev/null & disown
```

Note: on API 35, SELinux must be permissive (`sudo setenforce 0`) for the
trampoline's exec; API 30 tolerates enforcing.

### Wireless debugging

`adb connect <ip>:<port>` per session. Port changes each time wireless
debugging is toggled on the phone. Pairing (`adb pair`) is one-time only.

### Debugging

Gauntlet temp dirs are synced back to `tests/tmp/` automatically on failure.
On success, only if `KEEP_GAUNTLET_TMP=1`. The compressed log is
`run-01.log.gz` — use `zcat | grep` to search without decompressing locally.
