#!/usr/bin/env bash
# Fetch and SHA-256-verify pinned Alpine minirootfs tarballs for e2e tests.
#
# Usage:
#   scripts/fetch-alpine.sh [x86_64|aarch64|all]
#
# Defaults to the host architecture (`uname -m`). Idempotent: if the target
# tarball already exists and matches the pinned SHA-256, no network request is
# made.

set -euo pipefail

ALPINE_BRANCH="v3.23"
ALPINE_VERSION="3.23.4"
SHA256_X86_64="85498865362aa7ebececa0d725a2f2e4db7ac4e4b2850b8df21645afa0d03ee3"
SHA256_AARCH64="9250667a8affac8f1e98086392f80f43f086626701e9bce33398eb9b6c0bd64c"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ASSETS_DIR="$ROOT_DIR/test-harness/gauntlet/assets"

verify_sha256() {
    local file="$1"
    local expected="$2"
    local actual
    actual="$(sha256sum "$file" | awk '{print $1}')"
    [ "$actual" = "$expected" ]
}

fetch_one() {
    local arch="$1"
    local expected
    case "$arch" in
        x86_64) expected="$SHA256_X86_64" ;;
        aarch64 | arm64)
            arch="aarch64"
            expected="$SHA256_AARCH64"
            ;;
        *)
            echo "ERROR: unsupported Alpine arch '$arch' (expected x86_64, aarch64, or all)" >&2
            exit 1
            ;;
    esac

    local filename="alpine-minirootfs-${ALPINE_VERSION}-${arch}.tar.gz"
    local dest="$ASSETS_DIR/$filename"
    local url="https://dl-cdn.alpinelinux.org/alpine/${ALPINE_BRANCH}/releases/${arch}/${filename}"

    if [ -f "$dest" ] && verify_sha256 "$dest" "$expected"; then
        return 0
    fi

    mkdir -p "$ASSETS_DIR"
    local tmp="$dest.tmp.$$"
    trap 'rm -f "$tmp"' RETURN

    echo "==> Fetching $filename..."
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$tmp"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$tmp" "$url"
    else
        echo "ERROR: neither curl nor wget is available to fetch $url" >&2
        exit 1
    fi

    if ! verify_sha256 "$tmp" "$expected"; then
        echo "ERROR: SHA-256 mismatch for $filename (expected $expected)" >&2
        exit 1
    fi

    mv -f "$tmp" "$dest"
    echo "==> Verified $dest"
}

TARGET="${1:-$(uname -m)}"
case "$TARGET" in
    all)
        fetch_one x86_64
        fetch_one aarch64
        ;;
    *)
        fetch_one "$TARGET"
        ;;
esac
