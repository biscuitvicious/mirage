#!/bin/bash
# Android Test Helper — Cargo custom runner for remote e2e testing.
#
# Usage (called by Cargo):
#   android-test-helper.sh <test-binary> [test-args...]
#
# Environment variables:
#   MIRAGE_REMOTE_HOST      SSH host to tunnel adb through (optional)
#   MIRAGE_DEVICE_SERIAL    adb device serial (optional)
#
# The script syncs test artifacts to the Android device, sets up the
# environment, runs the test binary, and forwards the exit code.

set -euo pipefail

TEST_BINARY="$1"
shift

TARGET=$(basename "$(dirname "$(dirname "$TEST_BINARY")")")
# e.g. aarch64-linux-android

DEVICE="${MIRAGE_DEVICE_SERIAL:-}"
REMOTE_HOST="${MIRAGE_REMOTE_HOST:-}"
ADB="adb ${DEVICE:+-s $DEVICE}"

# If remote host is specified, tunnel adb through ssh
if [ -n "$REMOTE_HOST" ]; then
    ADB="ssh $REMOTE_HOST $ADB"
fi

# Device-side paths
DEVICE_BASE="/data/local/tmp/mirage-test"
DEVICE_TMP="$DEVICE_BASE/tmp"
DEVICE_TESTS="$DEVICE_BASE/tests"

echo "==> Android test runner"
echo "    Target: $TARGET"
echo "    Binary: $(basename "$TEST_BINARY")"

# 1. Create directory structure on device
echo "==> Creating device directories..."
$ADB shell "mkdir -p $DEVICE_TMP $DEVICE_TESTS"

# 2. Determine source artifact paths
# For mirage, use the target-specific release binary
MIRAGE_SRC="target/$TARGET/release/mirage"
if [ ! -f "$MIRAGE_SRC" ]; then
    echo "ERROR: mirage binary not found at $MIRAGE_SRC"
    echo "Build it first: cargo build --release --target $TARGET --bin mirage"
    exit 1
fi

# Scout is built by gauntlet/build.rs to a predictable path
SCOUT_SRC="target/scout-release/$TARGET/release/scout"
if [ ! -f "$SCOUT_SRC" ]; then
    # Fallback: try the musl variant (scout is always built for musl)
    HOST_ARCH=$(uname -m)
    SCOUT_MUSL_TARGET="${HOST_ARCH}-unknown-linux-musl"
    SCOUT_SRC="target/scout-release/$SCOUT_MUSL_TARGET/release/scout"
fi
if [ ! -f "$SCOUT_SRC" ]; then
    echo "ERROR: scout binary not found"
    echo "Build it first: the gauntlet build script should build it automatically"
    exit 1
fi

# Alpine rootfs (arch matches the test binary target)
ALPINE_ARCH="aarch64"  # Both android and musl targets are aarch64
ALPINE_SRC="test-harness/gauntlet/assets/alpine-minirootfs-3.23.2-${ALPINE_ARCH}.tar.gz"
if [ ! -f "$ALPINE_SRC" ]; then
    echo "ERROR: alpine rootfs not found at $ALPINE_SRC"
    exit 1
fi

# 3. Sync artifacts to device
echo "==> Syncing artifacts..."

sync_file() {
    local src="$1" dest="$2"
    # MVP: always push. Phase 6 adds checksum-based lazy sync.
    $ADB push "$src" "$dest" >/dev/null 2>&1
}

echo "    mirage -> $DEVICE_BASE/"
sync_file "$MIRAGE_SRC" "$DEVICE_BASE/mirage"

echo "    scout -> $DEVICE_BASE/"
sync_file "$SCOUT_SRC" "$DEVICE_BASE/scout"

echo "    alpine rootfs -> $DEVICE_BASE/"
sync_file "$ALPINE_SRC" "$DEVICE_BASE/alpine-rootfs.tar.gz"

echo "    test binary -> $DEVICE_TESTS/"
sync_file "$TEST_BINARY" "$DEVICE_TESTS/$(basename "$TEST_BINARY")"

# 4. Make binaries executable
echo "==> Setting executable permissions..."
$ADB shell "chmod 755 $DEVICE_BASE/mirage $DEVICE_BASE/scout $DEVICE_TESTS/$(basename "$TEST_BINARY")"

# 5. Run tests on device
echo "==> Running tests on device..."
echo ""

# Use adb shell with explicit exit code forwarding.
# The 'exit $?' at the end ensures the remote exit code is returned.
$ADB shell "
    export MIRAGE_BASE_DIR=$DEVICE_BASE
    export MIRAGE_TMP_DIR=$DEVICE_TMP
    export MIRAGE_BIN_PATH=$DEVICE_BASE/mirage
    export MIRAGE_SCOUT_PATH=$DEVICE_BASE/scout
    export MIRAGE_ALPINE_TAR_PATH=$DEVICE_BASE/alpine-rootfs.tar.gz
    cd $DEVICE_BASE
    ./tests/$(basename "$TEST_BINARY") $@
    exit \$?
" || {
    EXIT_CODE=$?
    echo ""
    echo "ERROR: Tests failed with exit code $EXIT_CODE"
    exit $EXIT_CODE
}

# 6. Post-run cleanup (Phase 6: sync back kept dirs)
echo ""
echo "==> Test run complete"
