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

ALPINE_BRANCH="v3.25"
ALPINE_VERSION="3.25.1"
SHA256_X86_64="b1382140c8e6c1b83d2aa7a1e2f1ea96d049110e9e75f79ea64af63ec0fa5a53"
SHA256_AARCH64="ec3045bc27d4fdb0a6f4405f7f8a71058477832225c03f853f062e949d442964"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ASSETS_DIR="${MIRAGE_ASSETS_DIR:-$ROOT_DIR/assets}/rootfs"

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
    trap 'rm -f "${tmp:-}"' RETURN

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
    trap - RETURN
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
