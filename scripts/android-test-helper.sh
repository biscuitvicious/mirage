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
# Environment variables:
#   MIRAGE_REMOTE_HOST      Host running the Android emulator (required)
#   MIRAGE_DEVICE_SERIAL    adb device serial on the remote host (optional)
#   MIRAGE_REMOTE_SYNC_DIR  staging dir on remote host (default: /tmp/mirage-deploy)

set -euo pipefail

TEST_BINARY="$1"
shift

# Extract target triple from path. The binary is at:
#   <workspace>/target/<triple>/<profile>/deps/<name>
TARGET=$(echo "$TEST_BINARY" | sed 's|.*/target/\([^/]*\)/.*|\1|')
# e.g. aarch64-linux-android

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

DEVICE_BASE="/data/local/tmp/mirage-test"
DEVICE_TMP="$DEVICE_BASE/tmp"
DEVICE_TESTS="$DEVICE_BASE/tests"

echo "==> Android test runner"
echo "    Target:  $TARGET"
echo "    Host:    $REMOTE_HOST"
echo "    Binary:  $(basename "$TEST_BINARY")"

# --- Determine source artifact paths ---
MIRAGE_SRC="target/$TARGET/release/mirage"
if [ ! -f "$MIRAGE_SRC" ]; then
    echo "ERROR: mirage binary not found at $MIRAGE_SRC"
    exit 1
fi

SCOUT_ARCH=$(echo "$TARGET" | cut -d'-' -f1)
SCOUT_MUSL_TARGET="${SCOUT_ARCH}-unknown-linux-musl"
SCOUT_SRC="target/scout-release/$SCOUT_MUSL_TARGET/release/scout"
if [ ! -f "$SCOUT_SRC" ]; then
    echo "ERROR: scout binary not found at $SCOUT_SRC"
    exit 1
fi

ALPINE_ARCH=$(echo "$TARGET" | cut -d'-' -f1)
ALPINE_SRC="test-harness/gauntlet/assets/alpine-minirootfs-3.23.2-${ALPINE_ARCH}.tar.gz"
if [ ! -f "$ALPINE_SRC" ]; then
    echo "ERROR: alpine rootfs not found at $ALPINE_SRC"
    exit 1
fi

# --- Sync artifacts to remote host ---
echo "==> Syncing artifacts to $REMOTE_HOST..."
ssh "$REMOTE_HOST" "mkdir -p $STAGING"

scp -q "$MIRAGE_SRC" "$REMOTE_HOST:$STAGING/mirage"
echo "    mirage -> $STAGING/mirage"

scp -q "$SCOUT_SRC" "$REMOTE_HOST:$STAGING/scout"
echo "    scout -> $STAGING/scout"

scp -q "$ALPINE_SRC" "$REMOTE_HOST:$STAGING/alpine-rootfs.tar.gz"
echo "    alpine rootfs -> $STAGING/alpine-rootfs.tar.gz"

scp -q "$TEST_BINARY" "$REMOTE_HOST:$STAGING/test-binary"
echo "    test binary -> $STAGING/test-binary"

# --- Push artifacts to device via remote adb ---
echo "==> Pushing artifacts to device..."
ssh "$REMOTE_HOST" "$ADB shell mkdir -p $DEVICE_TMP $DEVICE_TESTS"

ssh "$REMOTE_HOST" "$ADB push $STAGING/mirage $DEVICE_BASE/mirage"
ssh "$REMOTE_HOST" "$ADB push $STAGING/scout $DEVICE_BASE/scout"
ssh "$REMOTE_HOST" "$ADB push $STAGING/alpine-rootfs.tar.gz $DEVICE_BASE/alpine-rootfs.tar.gz"
ssh "$REMOTE_HOST" "$ADB push $STAGING/test-binary $DEVICE_TESTS/test-binary"

ssh "$REMOTE_HOST" "$ADB shell chmod 755 $DEVICE_BASE/mirage $DEVICE_BASE/scout $DEVICE_TESTS/test-binary"

# --- Run tests on device ---
echo ""
echo "==> Running tests on $REMOTE_HOST..."
echo ""

TEST_ARGS="$*"
ssh "$REMOTE_HOST" -tt "$ADB shell '
    export MIRAGE_BASE_DIR=$DEVICE_BASE
    export MIRAGE_TMP_DIR=$DEVICE_TMP
    export MIRAGE_BIN_PATH=$DEVICE_BASE/mirage
    export MIRAGE_SCOUT_PATH=$DEVICE_BASE/scout
    export MIRAGE_ALPINE_TAR_PATH=$DEVICE_BASE/alpine-rootfs.tar.gz
    cd $DEVICE_BASE
    ./tests/test-binary $TEST_ARGS
    exit \$?
'" || {
    EXIT_CODE=$?
    # Cleanup staging dir on remote
    ssh "$REMOTE_HOST" "rm -rf $STAGING" 2>/dev/null || true
    echo ""
    echo "ERROR: Tests failed with exit code $EXIT_CODE"
    exit $EXIT_CODE
}

# --- Cleanup ---
echo ""
echo "==> Cleaning up..."
ssh "$REMOTE_HOST" "rm -rf $STAGING" 2>/dev/null || true
echo "==> Test run complete"
