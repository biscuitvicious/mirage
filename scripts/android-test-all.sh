#!/bin/bash
# Android All-Device Test Runner — run the full workspace unit + e2e suite
# (`--workspace --tests`, matching `scripts/check.sh`) against every connected
# Android device of every supported architecture, in parallel.
#
# One cargo invocation per architecture; each invocation fans out to all
# online devices whose ABI matches that target (see android-test-runner.sh).
# This covers an x86_64 emulator + an arm64 physical device connected at the
# same time: the x86_64 suite runs on the emulator(s) while the aarch64
# suite runs on the phone(s).
#
# Architectures with no matching online device are skipped with a note.
# Set MIRAGE_DEVICE_SERIAL to force both architectures onto one device.
#
# Usage:
#   android-test-all.sh [--distros <list|all>] [cargo-test-args...]
#
# Example:
#   scripts/android-test-all.sh --test e2e test_close_range
#   scripts/android-test-all.sh --distros voidlinux --test e2e -- --ignored
#
# Environment variables:
#   MIRAGE_REMOTE_HOST        SSH host running adb (default: localhost)
#   MIRAGE_DEVICE_SERIAL      adb device serial for both architectures
#   MIRAGE_ANDROID_DISTROS    optional external distros to cache and push
#   MIRAGE_REMOTE_ASSET_CACHE persistent asset cache on REMOTE_HOST
#   ANDROID_NDK_HOME          NDK root (default: $HOME/android-ndk-r27c)
#   CARGO_TARGET_*_LINUX_ANDROID_LINKER
#                             per-arch linkers (default: NDK <api>-clang)

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

if [ "${1:-}" = "--distros" ] && [ "$#" -ge 2 ]; then
    export MIRAGE_ANDROID_DISTROS="$2"
    shift 2
fi

# --- Auto-connect to known wireless ADB hosts before device detection ---
#
# Hosts are read from two optional sources (both are non-fatal if absent):
#   1. MIRAGE_ADB_CONNECT env var — space-separated list of host:port entries.
#   2. scripts/.android-connect  — local gitignored file, one host:port per line.
#      (create with: echo "192.0.2.1:5555" > scripts/.android-connect)
#
# A failed connect is a warning, not an error — the device-detection below will
# simply find no matching device and skip gracefully.
auto_connect_adb() {
    local hosts=()

    # Collect from env var
    if [ -n "${MIRAGE_ADB_CONNECT:-}" ]; then
        read -ra _env_hosts <<< "$MIRAGE_ADB_CONNECT"
        hosts+=("${_env_hosts[@]}")
    fi

    # Collect from local config file
    local connect_file
    connect_file="$(dirname "${BASH_SOURCE[0]}")/.android-connect"
    if [ -f "$connect_file" ]; then
        while IFS= read -r line || [ -n "$line" ]; do
            line="${line%%#*}"   # strip inline comments
            line="${line//[[:space:]]/}"  # strip whitespace
            [ -n "$line" ] && hosts+=("$line")
        done < "$connect_file"
    fi

    if [ "${#hosts[@]}" -eq 0 ]; then
        return 0
    fi

    echo "==> Auto-connecting to known ADB hosts..."
    for host in "${hosts[@]}"; do
        if adb_host_cmd adb connect "$host" 2>&1 | grep -qE "connected|already"; then
            echo "    $host: connected"
        else
            echo "    $host: could not connect (skipping — device will be absent from detection)"
        fi
    done
}

NDK_LLVM="${ANDROID_NDK_HOME:-$HOME/android-ndk-r27c}/toolchains/llvm/prebuilt/linux-x86_64/bin"
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="${CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER:-$NDK_LLVM/x86_64-linux-android35-clang}"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="${CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER:-$NDK_LLVM/aarch64-linux-android35-clang}"

for f in "$CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER" "$CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"; do
    [ -x "$f" ] || { echo "ERROR: linker not found: $f (set CARGO_TARGET_*_LINUX_ANDROID_LINKER or ANDROID_NDK_HOME)" >&2; exit 1; }
done

adb_host_cmd() {
    if [ -n "${MIRAGE_REMOTE_HOST:-}" ]; then
        ssh "$MIRAGE_REMOTE_HOST" "$@"
    else
        "$@"
    fi
}

# Skip gracefully when there is no adb on the target host — e.g. a CI box
# that never runs Android e2e. Pre-commit must not fail in that case.
if ! adb_host_cmd command -v adb >/dev/null 2>&1; then
    echo "Skipping Android e2e: adb not found on ${MIRAGE_REMOTE_HOST:-localhost}"
    exit 0
fi

auto_connect_adb

arch_to_abi() {
    case "$1" in
        x86_64*) echo x86_64 ;;
        aarch64*) echo arm64-v8a ;;
        x86*) echo x86 ;;
        arm*) echo armeabi-v7a ;;
        *) echo "$1" ;;
    esac
}

# Deduplicate ADB devices by hardware serial number (ro.serialno) so that a
# phone connected over both USB and wireless ADB doesn't appear twice and cause
# parallel runs to stomp on each other's on-device temp dirs.
dedup_devices() {
    local dev serialno
    declare -A seen_serials=()
    while read -r dev; do
        [ -z "$dev" ] && continue
        serialno=$(adb_host_cmd adb -s "$dev" shell getprop ro.serialno 2>/dev/null | tr -d '\r\n' || true)
        if [ -z "$serialno" ]; then
            # Can't get serial — include conservatively (may duplicate but won't miss)
            echo "$dev"
        elif [ -z "${seen_serials[$serialno]:-}" ]; then
            seen_serials[$serialno]="$dev"
            echo "$dev"
        else
            echo "    (skipping $dev — same hardware as ${seen_serials[$serialno]})" >&2
        fi
    done < <(adb_host_cmd adb devices | awk 'NR>1 && $2=="device" {print $1}')
}

# True if any online device (or the forced serial) matches the ABI.
have_matching_device() {
    local target_abi="$1"
    if [ -n "${MIRAGE_DEVICE_SERIAL:-}" ]; then
        return 0
    fi
    local dev abi abilist
    while read -r dev; do
        [ -z "$dev" ] && continue
        abi=$(adb_host_cmd adb -s "$dev" shell getprop ro.product.cpu.abi 2>/dev/null | tr -d '\r\n' || true)
        abilist=$(adb_host_cmd adb -s "$dev" shell getprop ro.product.cpu.abilist 2>/dev/null | tr -d '\r\n' || true)
        if [ "$abi" = "$target_abi" ] || [[ "$abilist" == *"$target_abi"* ]]; then
            return 0
        fi
    done < <(dedup_devices)
    return 1
}

ARCHS=(x86_64-linux-android aarch64-linux-android)
RUN=()
for arch in "${ARCHS[@]}"; do
    abi=$(arch_to_abi "$arch")
    if have_matching_device "$abi"; then
        RUN+=("$arch")
    else
        echo "Skipping $arch: no online device with ABI '$abi'"
    fi
done

if [ "${#RUN[@]}" -eq 0 ]; then
    echo "Skipping Android e2e: no online devices match any target ABI"
    adb_host_cmd adb devices || true
    exit 0
fi

CARGO_PRE_ARGS=()
CARGO_POST_ARGS=()
seen_sep=false
for arg in "$@"; do
    if [ "$seen_sep" = false ] && [ "$arg" = "--" ]; then
        seen_sep=true
        continue
    fi
    if [ "$seen_sep" = false ]; then
        CARGO_PRE_ARGS+=("$arg")
    else
        CARGO_POST_ARGS+=("$arg")
    fi
done
if [ "${#CARGO_PRE_ARGS[@]}" -eq 0 ]; then
    CARGO_PRE_ARGS=(--workspace --tests)
fi

echo "==> Running e2e suite against: ${RUN[*]} (parallel)"
pids=()
for arch in "${RUN[@]}"; do
    echo "==> Starting $arch"
    if [ "${#CARGO_POST_ARGS[@]}" -gt 0 ]; then
        cargo test "${CARGO_PRE_ARGS[@]}" --target "$arch" -- "${CARGO_POST_ARGS[@]}" &
    else
        cargo test "${CARGO_PRE_ARGS[@]}" --target "$arch" &
    fi
    pids+=($!)
done

status=0
i=0
for pid in "${pids[@]}"; do
    if ! wait "$pid"; then
        echo "ERROR: ${RUN[$i]} failed" >&2
        status=1
    fi
    i=$((i + 1))
done

echo ""
if [ "$status" -eq 0 ]; then
    echo "==> All architectures passed"
else
    echo "ERROR: one or more architectures failed" >&2
fi
exit "$status"
