#!/usr/bin/env bash
# Fetch and SHA-256-verify rootfs tarballs into workspace root assets/rootfs/.
#
# Usage:
#   scripts/fetch-rootfs.sh <distro|all> [x86_64|aarch64|all]
#
# Supported distros:
#   alpine, ubuntu-noble, fedora-43, archlinux, voidlinux, or <distro>/<release>
#   (resolved via images.linuxcontainers.org/meta/1.0/index-system).
#
# Defaults to the host architecture (`uname -m`). Idempotent: if the target
# tarball already exists locally, no network request is made.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ASSETS_DIR="${MIRAGE_ASSETS_DIR:-$ROOT_DIR/assets}"
ROOTFS_DIR="${MIRAGE_ROOTFS_DIR:-$ASSETS_DIR/rootfs}"
INCUS_IMAGES_BASE="https://images.linuxcontainers.org"
INCUS_INDEX_URL="${INCUS_IMAGES_BASE}/meta/1.0/index-system"

fetch_text() {
    local url="$1"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO- "$url"
    else
        echo "ERROR: neither curl nor wget is available to fetch $url" >&2
        exit 1
    fi
}

download_file() {
    local url="$1"
    local dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dest" "$url"
    else
        echo "ERROR: neither curl nor wget is available to fetch $url" >&2
        exit 1
    fi
}

verify_sha256() {
    local file="$1"
    local expected="$2"
    local actual
    actual="$(sha256sum "$file" | awk '{print $1}')"
    [ "${actual,,}" = "${expected,,}" ]
}

map_incus_arch() {
    case "$1" in
        x86_64 | amd64) echo "amd64" ;;
        aarch64 | arm64) echo "arm64" ;;
        *)
            echo "ERROR: unsupported Incus arch '$1' (expected x86_64 or aarch64)" >&2
            exit 1
            ;;
    esac
}

norm_arch() {
    case "$1" in
        x86_64 | amd64) echo "x86_64" ;;
        aarch64 | arm64) echo "aarch64" ;;
        *)
            echo "ERROR: unsupported arch '$1' (expected x86_64, aarch64, or all)" >&2
            exit 1
            ;;
    esac
}

resolve_spec() {
    local name="$1"
    case "$name" in
        ubuntu-noble) echo "ubuntu-noble ubuntu noble default" ;;
        fedora-43)    echo "fedora-43 fedora 43 default" ;;
        archlinux)    echo "archlinux archlinux current default" ;;
        voidlinux)    echo "voidlinux voidlinux current default" ;;
        */*)
            local distro="${name%%/*}"
            local release="${name#*/}"
            if [ -z "$distro" ] || [ -z "$release" ] || [[ "$release" == */* ]]; then
                echo "ERROR: invalid rootfs spec '$name' (expected <distro>/<release>)" >&2
                exit 1
            fi
            echo "${distro}-${release} ${distro} ${release} default"
            ;;
        *)
            echo "ERROR: unknown rootfs distro '$name'" >&2
            exit 1
            ;;
    esac
}

fetch_incus_one() {
    local spec="$1"
    local arch
    arch="$(norm_arch "$2")"
    local incus_arch
    incus_arch="$(map_incus_arch "$arch")"

    local local_name distro release variant
    read -r local_name distro release variant <<<"$(resolve_spec "$spec")"

    local filename="${local_name}-${arch}.tar.xz"
    local dest="$ROOTFS_DIR/$filename"
    if [ -f "$dest" ]; then
        return 0
    fi

    mkdir -p "$ROOTFS_DIR"
    local rel_dir
    rel_dir="$(
        fetch_text "$INCUS_INDEX_URL" | awk -F';' -v d="$distro" -v r="$release" -v a="$incus_arch" -v v="$variant" '
            $1 == d && $2 == r && $3 == a && $4 == v {
                if (!found || $5 >= best_build) {
                    found = 1
                    best_build = $5
                    best_path = $6
                }
            }
            END { if (found) print best_path }
        '
    )"
    if [ -z "$rel_dir" ]; then
        echo "ERROR: no Incus image found for $distro/$release/$incus_arch/$variant" >&2
        exit 1
    fi
    rel_dir="${rel_dir%/}"

    local sums_url="${INCUS_IMAGES_BASE}${rel_dir}/SHA256SUMS"
    local expected
    expected="$(
        fetch_text "$sums_url" | awk '
            {
                d = $1
                f = $2
                sub(/^\*/, "", f)
                sub(/^\.\//, "", f)
                if (f == "rootfs.tar.xz") { print d; exit }
            }
        '
    )"
    if [ -z "$expected" ]; then
        echo "ERROR: rootfs.tar.xz not found in $sums_url" >&2
        exit 1
    fi

    local url="${INCUS_IMAGES_BASE}${rel_dir}/rootfs.tar.xz"
    local tmp="$dest.tmp.$$"
    trap 'rm -f "${tmp:-}"' RETURN

    echo "==> Fetching $filename..."
    download_file "$url" "$tmp"
    if ! verify_sha256 "$tmp" "$expected"; then
        echo "ERROR: SHA-256 mismatch for $filename (expected $expected)" >&2
        exit 1
    fi
    mv -f "$tmp" "$dest"
    trap - RETURN
    echo "==> Verified $dest"
}

fetch_distro() {
    local distro="$1"
    local arch="$2"
    if [ "$distro" = "alpine" ]; then
        MIRAGE_ASSETS_DIR="$ASSETS_DIR" "$ROOT_DIR/scripts/fetch-alpine.sh" "$arch"
        return 0
    fi
    if [ "$arch" = "all" ]; then
        fetch_incus_one "$distro" x86_64
        fetch_incus_one "$distro" aarch64
    else
        fetch_incus_one "$distro" "$arch"
    fi
}

if [ "$#" -lt 1 ]; then
    echo "Usage: $0 <distro|all> [x86_64|aarch64|all]" >&2
    exit 1
fi

DISTRO="$1"
ARCH="${2:-$(uname -m)}"

if [ "$DISTRO" = "all" ]; then
    for d in alpine ubuntu-noble fedora-43 archlinux voidlinux; do
        fetch_distro "$d" "$ARCH"
    done
else
    fetch_distro "$DISTRO" "$ARCH"
fi
