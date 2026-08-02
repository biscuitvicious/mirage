# Development Workflows

> Common tasks and test procedures. For code conventions see
> [DEV_GUIDELINES.md](DEV_GUIDELINES.md).

## scripts/check-all-the-things

The main CI script. Run without arguments during active coding; use `--pre-commit`
for a thorough pass before committing.

### Flags

| Flag | Effect |
|------|--------|
| `--pre-commit` | Enable clippy + integration tests (final sign-off) |
| `--no-fmt` | Skip formatting |
| `--no-clippy` | Skip clippy (runs `cargo check` instead) |
| `--no-build` | Skip build + test phases |
| `--integration-test` | Include integration tests |
| `--benchmark-test` | Include benchmarks |

### Usage

```bash
# Fast loop for active coding / review
./scripts/check-all-the-things

# Thorough pass before commit
./scripts/check-all-the-things --pre-commit

# Lint/format only
./scripts/check-all-the-things --no-build

# Quick unit tests
cargo test --workspace --lib

# E2E tests (x86_64 only — ptrace fails under QEMU)
cargo test --test e2e_gauntlet --target x86_64-unknown-linux-gnu

# Single test
cargo test test_cow_workflow -- --nocapture

# Benchmarks
cargo test --workspace --test e2e_bench --target x86_64-unknown-linux-gnu -- --ignored
```

### CI

Clippy/fmt across 4 targets. Unit tests on x86_64-gnu, x86_64-musl,
aarch64-musl (QEMU). Android compiles only.

## Android e2e (aarch64)

Runs tests via SSH → adb. Pipeline: local build → `scp` to remote → `adb push`
to device → run → `adb pull` logs → `scp` back.

Both `MIRAGE_REMOTE_HOST` (SSH target running adb) and `MIRAGE_DEVICE_SERIAL`
(left column of `adb devices`) must be set on **every** invocation — they are
not stored in `.bashrc` because the host varies (e.g. `<adb-host>`).

### Commands

```bash
# All apk_add_package tests
MIRAGE_REMOTE_HOST=<adb-host> MIRAGE_DEVICE_SERIAL=192.0.2.1:5555 \
  cargo test --test e2e_real_world apk_add_package \
  --target aarch64-linux-android

# Single case with debug logging
# (large logs: ~250MB for apk_add_package)
MIRAGE_REMOTE_HOST=<adb-host> MIRAGE_DEVICE_SERIAL=192.0.2.1:5555 \
  RUST_LOG=debug GAUNTLET_TIMEOUT_SECONDS=300 KEEP_GAUNTLET_TMP=1 \
  cargo test --test e2e_real_world \
    "test_apk_add_package::case_2_alpine_overlay_bpf_on" \
  --target aarch64-linux-android
```

### Environment

| Variable | Required | Notes |
|----------|----------|-------|
| `MIRAGE_REMOTE_HOST` | Yes | SSH host running adb (e.g. `<adb-host>`) |
| `MIRAGE_DEVICE_SERIAL` | Yes | From `adb devices` on that host |
| `GAUNTLET_TIMEOUT_SECONDS` | No | Default 120. Bump for slow operations (npm install) |
| `KEEP_GAUNTLET_TMP=1` | No | Preserve temp dirs for log inspection on success |
| `GAUNTLET_CAPTURE_SUMMARY=1` | No | Print the end-of-run capture-size summary (suppressed by default) |

### Wireless debugging

`adb connect <ip>:<port>` per session. Port changes each time wireless
debugging is toggled on the phone. Pairing (`adb pair`) is one-time only.

### Debugging

Gauntlet temp dirs are synced back to `tests/tmp/` automatically on failure.
On success, only if `KEEP_GAUNTLET_TMP=1`. The compressed log is
`run-01.log.gz` — use `zcat | grep` to search without decompressing locally.
