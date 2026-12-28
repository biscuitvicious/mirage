#!/bin/bash
# Android Test Runner — Cargo custom runner for remote or local e2e testing.
#
# Usage (called by Cargo):
#   android-test-runner.sh <test-binary> [test-args...]
#
# Strategy: copy artifacts to the adb host, then run them via adb. The adb
# host is localhost by default; set MIRAGE_REMOTE_HOST to an SSH host running
# the emulator/device instead (which avoids emulator auth issues — adb root
# is blocked on production builds).
#
# When multiple online devices match the target architecture, the suite runs
# against ALL of them in parallel and the run fails if any device fails.
# This covers the case where an x86_64 emulator and an arm64 physical device
# are both connected (e.g. API-30 emulator + a modern phone). To restrict to
# a single device, set MIRAGE_DEVICE_SERIAL.
#
# After tests complete, preserved Gauntlet temp dirs are synced back
# to tests/tmp/ on the local machine for debugging.
#
# Environment variables:
#   MIRAGE_REMOTE_HOST      SSH host running adb (default: localhost)
#   MIRAGE_DEVICE_SERIAL    adb device serial to restrict to a single device
#                           (default: auto-detect all devices matching arch)
#   MIRAGE_REMOTE_SYNC_DIR  staging dir root on the adb host (default: /tmp/mirage-deploy)
#   KEEP_GAUNTLET_TMP       set to preserve all temp dirs (not just failed tests)

set -euo pipefail

TEST_BINARY="$1"
if [[ "$TEST_BINARY" != /* ]]; then
    TEST_BINARY="$PWD/$TEST_BINARY"
fi
shift
TEST_ARGS_RAW=("$@")

WORKSPACE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$WORKSPACE_ROOT"

# Extract target triple from path. The binary is at:
#   <workspace>/target/<triple>/<profile>/deps/<name>
TARGET=$(echo "$TEST_BINARY" | sed 's|.*/target/\([^/]*\)/.*|\1|')
# e.g. aarch64-linux-android, x86_64-linux-android

PROFILE=$(echo "$TEST_BINARY" | sed 's|.*/target/[^/]*/\([^/]*\)/.*|\1|')
# e.g. debug or release

TARGET_ARCH=$(echo "$TARGET" | cut -d'-' -f1)
# e.g. aarch64, x86_64

REMOTE_HOST="${MIRAGE_REMOTE_HOST:-}"
DEVICE_SERIAL="${MIRAGE_DEVICE_SERIAL:-}"
STAGING_ROOT="${MIRAGE_REMOTE_SYNC_DIR:-/tmp/mirage-deploy}"

# --- Host execution helpers: run a shell command / transfer files on the
# --- adb host (locally, or via SSH when MIRAGE_REMOTE_HOST is set). ---
run_host() {
    if [ -n "$REMOTE_HOST" ]; then
        ssh "$REMOTE_HOST" "$1"
    else
        bash -c "$1"
    fi
}

push_to_host() {  # push a local file to the adb host
    if [ -n "$REMOTE_HOST" ]; then
        scp -q "$1" "$REMOTE_HOST:$2"
    else
        cp -f "$1" "$2"
    fi
}

pull_from_host() {  # pull from the adb host to a local destination
    if [ -n "$REMOTE_HOST" ]; then
        scp -qr "$REMOTE_HOST:$1" "$2"
    else
        cp -rf "$1" "$2"
    fi
}

# --- Auto-detect all online devices whose ABI matches the target arch ---
arch_to_abi() {
    case "$1" in
        x86_64) echo x86_64 ;;
        aarch64|arm64) echo arm64-v8a ;;
        x86) echo x86 ;;
        arm*) echo armeabi-v7a ;;
        *) echo "$1" ;;
    esac
}

detect_serials() {
    local target_abi
    target_abi=$(arch_to_abi "$TARGET_ARCH")

    local devices dev abi abilist matches=""
    declare -A seen_serials=()
    devices=$(run_host "adb devices" | awk 'NR>1 && $2=="device" {print $1}' 2>/dev/null || true)
    for dev in $devices; do
        abi=$(run_host "adb -s $dev shell getprop ro.product.cpu.abi" 2>/dev/null | tr -d '\r\n' || true)
        abilist=$(run_host "adb -s $dev shell getprop ro.product.cpu.abilist" 2>/dev/null | tr -d '\r\n' || true)
        if [ "$abi" = "$target_abi" ] || [[ "$abilist" == *"$target_abi"* ]]; then
            # Deduplicate by hardware serial (USB + wireless = same device)
            local serialno
            serialno=$(run_host "adb -s $dev shell getprop ro.serialno" 2>/dev/null | tr -d '\r\n' || true)
            if [ -z "$serialno" ] || [ -z "${seen_serials[$serialno]:-}" ]; then
                [ -n "$serialno" ] && seen_serials[$serialno]="$dev"
                matches="$matches $dev"
            else
                echo "    (skipping $dev — same hardware as ${seen_serials[$serialno]})" >&2
            fi
        fi
    done

    echo "$matches"
}

# --- Determine source artifact paths ---
# --- Ensure required binaries are built ---
build_missing_binaries() {
    # mirage: ensure it's up-to-date via cargo's incremental compilation.
    # We always delegate to cargo build rather than checking file existence,
    # so that source changes trigger a rebuild of the binary (not just the
    # library, which cargo test handles silently).
    MIRAGE_SRC="target/$TARGET/$PROFILE/mirage"
    local build_args=(-p mirage --bin mirage --target "$TARGET")
    [ "$PROFILE" = "release" ] && build_args+=(--release)
    cargo build "${build_args[@]}"
    if [ ! -f "$MIRAGE_SRC" ]; then
        echo "ERROR: failed to build mirage (expected at $MIRAGE_SRC)"
        exit 1
    fi

    # scout: ensure it's up-to-date via cargo's incremental compilation.
    # Same rationale as mirage — file-existence checks let stale binaries
    # slip through when source files change.
    local SCOUT_ARCH=$(echo "$TARGET" | cut -d'-' -f1)
    local SCOUT_MUSL_TARGET="${SCOUT_ARCH}-unknown-linux-musl"
    SCOUT_SRC="target/scout-release/$SCOUT_MUSL_TARGET/release/scout"
    CARGO_TARGET_DIR="$PWD/target/scout-release" \
        cargo build -p scout --bin scout --target "$SCOUT_MUSL_TARGET" --release
    if [ ! -f "$SCOUT_SRC" ]; then
        echo "ERROR: failed to build scout (expected at $SCOUT_SRC)"
        exit 1
    fi
}
build_missing_binaries

# Source artifact paths are set by build_missing_binaries above.
# ALPINE_ARCH is still needed below for the rootfs path.
ALPINE_ARCH=$(echo "$TARGET" | cut -d'-' -f1)
ALPINE_SRC="test-harness/gauntlet/assets/alpine-minirootfs-3.23.4-${ALPINE_ARCH}.tar.gz"
"$WORKSPACE_ROOT/scripts/fetch-alpine.sh" "$ALPINE_ARCH"
if [ ! -f "$ALPINE_SRC" ]; then
    echo "ERROR: alpine rootfs not found at $ALPINE_SRC"
    exit 1
fi

# Device staging is world-writable. /tmp is read-only on older Android
# (API 30 / Android 11); /data/local/tmp is writable on every version.
DEVICE_BASE="/data/local/tmp/mirage-test"
DEVICE_TMP="$DEVICE_BASE/tmp"
DEVICE_TESTS="$DEVICE_BASE/tests"

# Skip artifact sync if the device file is already up-to-date (same or newer).
sync_if_newer() {
    local local_path="$1"
    local remote_path="$2"
    local label="$3"

    local local_ts
    local_ts=$(stat -c %Y "$local_path" 2>/dev/null || echo 0)

    local remote_ts
    remote_ts=$(run_host "$ADB shell 'stat -c %Y $remote_path 2>/dev/null || echo 0'" 2>/dev/null || echo 0)
    remote_ts=$(echo "$remote_ts" | tr -d '\r\n')

    if [ "$local_ts" -gt "$remote_ts" ]; then
        push_to_host "$local_path" "$STAGING/$(basename "$remote_path")"
        echo "    $label -> $STAGING/$(basename "$remote_path")"
    else
        echo "    $label: up-to-date, skipping"
    fi
}

# --- Run the full push → test → sync-back sequence against ONE device. ---
# Expects ADB and STAGING (device-scoped) set by the caller.
run_one_device() {
    local DEVICE_SERIAL="$1"
    ADB="adb -s $DEVICE_SERIAL"
    STAGING="$STAGING_ROOT/$DEVICE_SERIAL"

    echo ""
    echo "==> Running on device $DEVICE_SERIAL ($TARGET_ARCH)"

    # --- Pre-run cleanup: remove temp dirs from previous runs ---
    run_host "$ADB shell rm -rf $DEVICE_TMP/* $DEVICE_TESTS/*" 2>/dev/null || true

    # --- Sync artifacts to the adb host ---
    echo "==> Syncing artifacts for $DEVICE_SERIAL..."
    run_host "mkdir -p $STAGING"

    sync_if_newer "$MIRAGE_SRC" "$DEVICE_BASE/mirage" "mirage"
    sync_if_newer "$SCOUT_SRC" "$DEVICE_BASE/scout" "scout"
    sync_if_newer "$ALPINE_SRC" "$DEVICE_BASE/alpine-rootfs.tar.gz" "alpine rootfs"

    # Test binary always changes, always sync
    push_to_host "$TEST_BINARY" "$STAGING/test-binary"
    echo "    test binary -> $STAGING/test-binary"

    # --- Push artifacts to device via adb ---
    echo "==> Pushing artifacts to $DEVICE_SERIAL..."
    run_host "$ADB shell mkdir -p $DEVICE_TMP $DEVICE_TESTS"

    # Push artifacts from staging to device
    for artifact in mirage scout alpine-rootfs.tar.gz; do
        if run_host "test -f $STAGING/$artifact"; then
            run_host "$ADB push $STAGING/$artifact $DEVICE_BASE/$artifact" >/dev/null
            echo "    $artifact -> device"
        fi
    done

    # Test binary always pushed
    run_host "$ADB push $STAGING/test-binary $DEVICE_TESTS/test-binary"

    run_host "$ADB shell chmod 755 $DEVICE_BASE/mirage $DEVICE_BASE/scout $DEVICE_TESTS/test-binary"

    # --- Run tests on device ---
    echo ""
    echo "==> Running tests on $DEVICE_SERIAL..."
    echo ""

    TEST_ARGS="${TEST_ARGS_RAW[*]}"
    KEEP_ENV="${KEEP_GAUNTLET_TMP:+export KEEP_GAUNTLET_TMP=$KEEP_GAUNTLET_TMP}"
    RUST_LOG_ENV="${RUST_LOG:+export RUST_LOG=$RUST_LOG}"
    RUST_BACKTRACE_ENV="${RUST_BACKTRACE:+export RUST_BACKTRACE=$RUST_BACKTRACE}"
    SECCOMP_ENV="${MIRAGE_SECCOMP:+export MIRAGE_SECCOMP=$MIRAGE_SECCOMP}"
    LOG_FILE_ENV="${MIRAGE_LOG_FILE:+export MIRAGE_LOG_FILE=$MIRAGE_LOG_FILE}"
    GAUNTLET_TIMEOUT_ENV="${GAUNTLET_TIMEOUT_SECONDS:+export GAUNTLET_TIMEOUT_SECONDS=$GAUNTLET_TIMEOUT_SECONDS}"

    DEVICE_SCRIPT="export MIRAGE_BASE_DIR=$DEVICE_BASE
export MIRAGE_TMP_DIR=$DEVICE_TMP
export MIRAGE_BIN_PATH=$DEVICE_BASE/mirage
export MIRAGE_SCOUT_PATH=$DEVICE_BASE/scout
export MIRAGE_ALPINE_TAR_PATH=$DEVICE_BASE/alpine-rootfs.tar.gz
$KEEP_ENV $RUST_LOG_ENV $RUST_BACKTRACE_ENV $SECCOMP_ENV $LOG_FILE_ENV $GAUNTLET_TIMEOUT_ENV
cd /
$DEVICE_TESTS/test-binary $TEST_ARGS
exit \$?"

    set +e
    if [ -n "$REMOTE_HOST" ]; then
        ssh "$REMOTE_HOST" -tt "$ADB shell '$DEVICE_SCRIPT'"
    else
        adb -s "$DEVICE_SERIAL" shell "$DEVICE_SCRIPT"
    fi
    local run_code=$?
    set -e

    # --- Post-run sync: preserve Gauntlet temp dirs for diagnostics ---
    echo ""
    echo "==> Syncing preserved temp dirs from $DEVICE_SERIAL..."
    local GAUNTLET_DIRS
    GAUNTLET_DIRS=$(run_host "$ADB shell 'ls $DEVICE_TMP 2>/dev/null | grep ^e2e_ || true'")

    local LOCAL_SYNC=""
    if [ -n "$GAUNTLET_DIRS" ]; then
        LOCAL_SYNC="tests/tmp/android-${DEVICE_SERIAL}-$(date +%Y%m%d-%H%M%S)"
        mkdir -p "$LOCAL_SYNC"

        for dir in $GAUNTLET_DIRS; do
            echo "    pulling $dir..."
            # Pull from device to adb host staging dir, then to local
            run_host "$ADB pull $DEVICE_TMP/$dir $STAGING/$dir" >/dev/null 2>&1 || true
            pull_from_host "$STAGING/$dir" "$LOCAL_SYNC/" 2>/dev/null || true
        done

        echo "    synced to: $LOCAL_SYNC/"
    else
        echo "    (no preserved dirs)"
    fi

    # Clean up this device's staging dir on the adb host
    run_host "rm -rf $STAGING" 2>/dev/null || true

    echo ""
    if [ "$run_code" -ne 0 ]; then
        echo "ERROR: tests failed on $DEVICE_SERIAL (exit $run_code)"
        if [ -n "$LOCAL_SYNC" ] && [ -d "$LOCAL_SYNC" ]; then
            echo "Note: Check the synced directory '$LOCAL_SYNC/' for Gauntlet outputs of failed tests (logs, stdout/err, mounts & files)."
        fi
    else
        echo "==> Device $DEVICE_SERIAL passed"
    fi
    return "$run_code"
}

# --- Select devices to run against ---
SERIALS=()
if [ -n "$DEVICE_SERIAL" ]; then
    SERIALS+=("$DEVICE_SERIAL")
else
    detected=$(detect_serials)
    if [ -z "$detected" ]; then
        echo "ERROR: no Android device matches target ABI '$(arch_to_abi "$TARGET_ARCH")' (${REMOTE_HOST:-localhost})" >&2
        run_host "adb devices" || true
        exit 1
    fi
    SERIALS=($detected)
fi

echo "==> Android test runner"
echo "    Target:  $TARGET"
echo "    Host:    ${REMOTE_HOST:-localhost}"
echo "    Binary:  $(basename "$TEST_BINARY")"
if [ "${#SERIALS[@]}" -eq 1 ]; then
    echo "    Device:  ${SERIALS[0]} (arch $TARGET_ARCH)"
else
    echo "    Devices: ${SERIALS[*]} (arch $TARGET_ARCH, parallel)"
fi

# Clean up leftover background jobs and the staging root on exit.
TRACKED_PIDS=()
cleanup() {
    local pid
    for pid in "${TRACKED_PIDS[@]}"; do
        kill "$pid" 2>/dev/null || true
    done
    run_host "rm -rf $STAGING_ROOT" 2>/dev/null || true
}
trap cleanup EXIT

if [ "${#SERIALS[@]}" -eq 1 ]; then
    run_one_device "${SERIALS[0]}"
    exit $?
fi

# --- Run against every matching device in parallel; fail if any fail ---
status=0
i=0
for dev in "${SERIALS[@]}"; do
    run_one_device "$dev" &
    TRACKED_PIDS+=("$!")
    i=$((i + 1))
done
for pid in "${TRACKED_PIDS[@]}"; do
    if ! wait "$pid"; then
        status=1
    fi
done
TRACKED_PIDS=()

echo ""
if [ "$status" -eq 0 ]; then
    echo "==> All devices passed"
else
    echo "ERROR: one or more devices failed" >&2
fi
exit "$status"
