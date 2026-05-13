#!/bin/bash
# Android Test Helper — Cargo custom runner for remote e2e testing.
#
# Usage (called by Cargo):
#   android-test-helper.sh <test-binary> [test-args...]
#
# Strategy: copy artifacts to the remote host via scp, then run adb
# from the remote host via SSH. This avoids emulator auth issues
# (adb root blocked on production builds).
#
# After tests complete, preserved Gauntlet temp dirs are synced back
# to tests/tmp/ on the local machine for debugging.
#
# Environment variables:
#   MIRAGE_REMOTE_HOST      Host running the Android emulator (required)
#   MIRAGE_DEVICE_SERIAL    adb device serial on the remote host (optional)
#   MIRAGE_REMOTE_SYNC_DIR  staging dir on remote host (default: /tmp/mirage-deploy)
#   KEEP_GAUNTLET_TMP       set to preserve all temp dirs (not just failed tests)

set -euo pipefail

TEST_BINARY="$1"
shift

# Extract target triple from path. The binary is at:
#   <workspace>/target/<triple>/<profile>/deps/<name>
TARGET=$(echo "$TEST_BINARY" | sed 's|.*/target/\([^/]*\)/.*|\1|')
# e.g. aarch64-linux-android

PROFILE=$(echo "$TEST_BINARY" | sed 's|.*/target/[^/]*/\([^/]*\)/.*|\1|')
# e.g. debug or release

REMOTE_HOST="${MIRAGE_REMOTE_HOST:?MIRAGE_REMOTE_HOST must be set}"
DEVICE_SERIAL="${MIRAGE_DEVICE_SERIAL:-}"

# Auto-detect emulator serial on remote host if not specified
if [ -z "$DEVICE_SERIAL" ]; then
    DEVICE_SERIAL=$(ssh "$REMOTE_HOST" "adb devices" | awk '/emulator/ {print $1; exit}' 2>/dev/null || true)
    if [ -z "$DEVICE_SERIAL" ]; then
        echo "ERROR: No emulator found on $REMOTE_HOST"
        ssh "$REMOTE_HOST" "adb devices"
        exit 1
    fi
    echo "    Emulator: $DEVICE_SERIAL"
fi

ADB="adb -s $DEVICE_SERIAL"
STAGING="${MIRAGE_REMOTE_SYNC_DIR:-/tmp/mirage-deploy}"

# Use tmpfs for test files — the data partition is often near-full on emulators.
DEVICE_BASE="/tmp/mirage-test"
DEVICE_TMP="$DEVICE_BASE/tmp"
DEVICE_TESTS="$DEVICE_BASE/tests"

echo "==> Android test runner"
echo "    Target:  $TARGET"
echo "    Host:    $REMOTE_HOST"
echo "    Binary:  $(basename "$TEST_BINARY")"

# --- Determine source artifact paths ---
# --- Ensure required binaries are built ---
build_missing_binaries() {
    # mirage: built into the main target directory
    MIRAGE_SRC="target/$TARGET/$PROFILE/mirage"
    if [ ! -f "$MIRAGE_SRC" ]; then
        # Try the other profile before building from scratch
        local fallback_profile
        if [ "$PROFILE" = "debug" ]; then
            fallback_profile="release"
        else
            fallback_profile="debug"
        fi
        local fallback_src="target/$TARGET/$fallback_profile/mirage"
        if [ -f "$fallback_src" ]; then
            echo "==> using $fallback_profile mirage (not found in $PROFILE)"
            MIRAGE_SRC="$fallback_src"
        else
            echo "==> mirage not found, building for $TARGET..."
            local build_args=(--bin mirage --target "$TARGET")
            [ "$PROFILE" = "release" ] && build_args+=(--release)
            cargo build "${build_args[@]}"
            if [ ! -f "$MIRAGE_SRC" ]; then
                echo "ERROR: failed to build mirage (expected at $MIRAGE_SRC)"
                exit 1
            fi
        fi
    fi

    # scout: built into its own target dir (matches build.rs layout)
    local SCOUT_ARCH=$(echo "$TARGET" | cut -d'-' -f1)
    local SCOUT_MUSL_TARGET="${SCOUT_ARCH}-unknown-linux-musl"
    SCOUT_SRC="target/scout-release/$SCOUT_MUSL_TARGET/release/scout"
    if [ ! -f "$SCOUT_SRC" ]; then
        echo "==> scout not found, building for $SCOUT_MUSL_TARGET..."
        CARGO_TARGET_DIR="$PWD/target/scout-release" \
            cargo build -p scout --bin scout --target "$SCOUT_MUSL_TARGET" --release
        if [ ! -f "$SCOUT_SRC" ]; then
            echo "ERROR: failed to build scout (expected at $SCOUT_SRC)"
            exit 1
        fi
    fi
}
build_missing_binaries

# Source artifact paths are set by build_missing_binaries above.
# ALPINE_ARCH is still needed below for the rootfs path.
ALPINE_ARCH=$(echo "$TARGET" | cut -d'-' -f1)
ALPINE_SRC="test-harness/gauntlet/assets/alpine-minirootfs-3.23.2-${ALPINE_ARCH}.tar.gz"
if [ ! -f "$ALPINE_SRC" ]; then
    echo "ERROR: alpine rootfs not found at $ALPINE_SRC"
    exit 1
fi

# --- Post-run sync (always runs, even on failure) ---
# Note: temp dirs are NOT cleaned up after the run so they can be
# inspected for diagnostics on failed tests. Pre-run cleanup handles
# removal of old dirs from previous runs.
cleanup() {
    local exit_code=$?

    # Sync back any preserved Gauntlet temp dirs for diagnostics
    echo ""
    echo "==> Syncing preserved temp dirs from device..."

    # Find preserved e2e test dirs on the device (via remote adb)
    GAUNTLET_DIRS=$(ssh "$REMOTE_HOST" "$ADB shell 'ls $DEVICE_TMP 2>/dev/null | grep ^e2e_ || true'")

    if [ -n "$GAUNTLET_DIRS" ]; then
        LOCAL_SYNC="tests/tmp/android-$(date +%Y%m%d-%H%M%S)"
        mkdir -p "$LOCAL_SYNC"

        for dir in $GAUNTLET_DIRS; do
            echo "    pulling $dir..."
            # Pull from device to remote host staging dir, then scp to local
            ssh "$REMOTE_HOST" "$ADB pull $DEVICE_TMP/$dir $STAGING/$dir" >/dev/null 2>&1 || true
            scp -qr "$REMOTE_HOST:$STAGING/$dir" "$LOCAL_SYNC/" 2>/dev/null || true
        done

        echo "    synced to: $LOCAL_SYNC/"
    else
        echo "    (no preserved dirs)"
    fi

    # Clean up staging dir on remote host
    ssh "$REMOTE_HOST" "rm -rf $STAGING" 2>/dev/null || true

    if [ "$exit_code" -ne 0 ]; then
        echo ""
        echo "ERROR: Tests failed with exit code $exit_code"
    else
        echo ""
        echo "==> Test run complete"
    fi

    exit $exit_code
}
trap cleanup EXIT

# --- Pre-run cleanup: remove temp dirs from previous runs ---
echo "==> Cleaning up previous run temp dirs..."
ssh "$REMOTE_HOST" "$ADB shell rm -rf $DEVICE_TMP/* $DEVICE_TESTS/*" 2>/dev/null || true

# --- Sync artifacts to remote host ---
echo "==> Syncing artifacts to $REMOTE_HOST..."
ssh "$REMOTE_HOST" "mkdir -p $STAGING"

# Helper: skip sync if device file already up-to-date (same or newer).
sync_if_newer() {
    local local_path="$1"
    local remote_path="$2"
    local label="$3"

    local local_ts
    local_ts=$(stat -c %Y "$local_path" 2>/dev/null || echo 0)

    local remote_ts
    remote_ts=$(ssh "$REMOTE_HOST" "$ADB shell 'stat -c %Y $remote_path 2>/dev/null || echo 0'" 2>/dev/null || echo 0)
    remote_ts=$(echo "$remote_ts" | tr -d '
')

    if [ "$local_ts" -gt "$remote_ts" ]; then
        scp -q "$local_path" "$REMOTE_HOST:$STAGING/$(basename "$remote_path")"
        echo "    $label -> $STAGING/$(basename "$remote_path")"
    else
        echo "    $label: up-to-date, skipping"
    fi
}

sync_if_newer "$MIRAGE_SRC" "$DEVICE_BASE/mirage" "mirage"
sync_if_newer "$SCOUT_SRC" "$DEVICE_BASE/scout" "scout"
sync_if_newer "$ALPINE_SRC" "$DEVICE_BASE/alpine-rootfs.tar.gz" "alpine rootfs"

# Test binary always changes, always sync
scp -q "$TEST_BINARY" "$REMOTE_HOST:$STAGING/test-binary"
echo "    test binary -> $STAGING/test-binary"

# --- Push artifacts to device via remote adb ---
echo "==> Pushing artifacts to device..."
# Only clean test temp dirs, keep base artifacts
ssh "$REMOTE_HOST" "$ADB shell rm -rf $DEVICE_TMP/* $DEVICE_TESTS/*" 2>/dev/null || true
ssh "$REMOTE_HOST" "$ADB shell mkdir -p $DEVICE_TMP $DEVICE_TESTS"

# Push artifacts from remote staging to device
for artifact in mirage scout alpine-rootfs.tar.gz; do
    if ssh "$REMOTE_HOST" "test -f $STAGING/$artifact"; then
        ssh "$REMOTE_HOST" "$ADB push $STAGING/$artifact $DEVICE_BASE/$artifact" >/dev/null
        echo "    $artifact -> device"
    fi
done

# Test binary always pushed
ssh "$REMOTE_HOST" "$ADB push $STAGING/test-binary $DEVICE_TESTS/test-binary"

ssh "$REMOTE_HOST" "$ADB shell chmod 755 $DEVICE_BASE/mirage $DEVICE_BASE/scout $DEVICE_TESTS/test-binary"

# --- Run tests on device ---
echo ""
echo "==> Running tests on $REMOTE_HOST..."
echo ""

TEST_ARGS="$*"
KEEP_ENV="${KEEP_GAUNTLET_TMP:+export KEEP_GAUNTLET_TMP=$KEEP_GAUNTLET_TMP}"
RUST_LOG_ENV="${RUST_LOG:+export RUST_LOG=$RUST_LOG}"
RUST_BACKTRACE_ENV="${RUST_BACKTRACE:+export RUST_BACKTRACE=$RUST_BACKTRACE}"
SECCOMP_ENV="${MIRAGE_SECCOMP:+export MIRAGE_SECCOMP=$MIRAGE_SECCOMP}"
LOG_FILE_ENV="${MIRAGE_LOG_FILE:+export MIRAGE_LOG_FILE=$MIRAGE_LOG_FILE}"

ssh "$REMOTE_HOST" -tt "$ADB shell '
    export MIRAGE_BASE_DIR=$DEVICE_BASE
    export MIRAGE_TMP_DIR=$DEVICE_TMP
    export MIRAGE_BIN_PATH=$DEVICE_BASE/mirage
    export MIRAGE_SCOUT_PATH=$DEVICE_BASE/scout
    export MIRAGE_ALPINE_TAR_PATH=$DEVICE_BASE/alpine-rootfs.tar.gz
    '"$KEEP_ENV $RUST_LOG_ENV $RUST_BACKTRACE_ENV $SECCOMP_ENV $LOG_FILE_ENV"'
    cd $DEVICE_BASE
    ./tests/test-binary $TEST_ARGS
    exit \$?
'" || true
