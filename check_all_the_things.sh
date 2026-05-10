#!/bin/bash

# Exit on error
set -e

# Default modes: "apply" (show preview, fix, verify), "no" (skip)
fmt_mode="apply"
clippy_mode="apply"
no_build=false

# Option parsing loop
while [[ $# -gt 0 ]]; do
    case "$1" in
        --fix-fmt)
            fmt_mode="apply"
            shift
            ;;
        --no-fmt)
            fmt_mode="no"
            shift
            ;;
        --fix-clippy)
            clippy_mode="apply"
            shift
            ;;
        --no-clippy)
            clippy_mode="no"
            shift
            ;;
        --no-build)
            no_build=true
            shift
            ;;
        *)
            echo "Unknown flag: $1" >&2
            exit 1
            ;;
    esac
done


# Targets we build against (must be installed on both stable and nightly).
TARGETS=(
    x86_64-unknown-linux-gnu
    aarch64-unknown-linux-musl
    x86_64-unknown-linux-musl
    aarch64-linux-android
    x86_64-linux-android
)

# Helper to ensure all targets are installed for a given toolchain.
check_and_install_targets() {
    local toolchain=$1
    local installed=$(rustup target list --installed --toolchain "$toolchain")
    for target in "${TARGETS[@]}"; do
        if ! echo "$installed" | grep -q "$target"; then
            echo "Installing missing $toolchain targets..."
            rustup target add "${TARGETS[@]}" --toolchain "$toolchain"
            break
        fi
    done
}

# Ensure stable toolchain has all targets and components.
check_and_install_targets stable

# Ensure nightly toolchain is available with rustfmt, clippy, and all targets.
if ! rustup run nightly rustfmt --version &>/dev/null; then
    echo "Nightly rustfmt not found. Installing..."
    rustup toolchain install nightly --component rustfmt
fi
if ! rustup run nightly cargo clippy -- --version &>/dev/null; then
    echo "Nightly clippy not found. Installing..."
    rustup toolchain install nightly --component clippy
fi
check_and_install_targets nightly

# 1. Format checking / applying
if [ "$fmt_mode" != "no" ]; then
    echo "============> FORMAT <============"

    echo "--> Applying formatting fixes..."
    cargo +nightly fmt --all

    echo "--> Verifying formatting is clean..."
    cargo +nightly fmt --all -- --check

    echo "============> FORMAT: DONE! <============"
fi


# 2. Clippy checking / fixing
if [ "$clippy_mode" != "no" ]; then
    echo "============> CLIPPY (ALL TARGETS) <============"

    # Clippy target flags (with --target prefix for cargo)
    CLIPPY_TARGETS=(
        --target x86_64-unknown-linux-gnu
        --target aarch64-unknown-linux-musl
        --target x86_64-unknown-linux-musl
        --target aarch64-linux-android
        --target x86_64-linux-android
    )

    # Single pass: apply auto-fixes and verify cleanliness
    echo "--> Applying clippy fixes and verifying (all targets)..."
    # We run without --no-deps to ensure a full check, but use --fix to
    # handle what we can automatically.
    cargo +nightly clippy --fix --allow-dirty \
        --all-targets \
        --workspace \
        "${CLIPPY_TARGETS[@]}" \
        -- -D warnings

    echo "============> CLIPPY: OK! <============"
fi


if [ "$no_build" = true ]; then
    exit 0
fi


# 3. Standard check, build and test suite (always fatal on error) -- per target
echo "============> CHECK / BUILD / TEST <============"

echo "============> X86_64_LINUX_GNU <============"
cargo check --workspace --target x86_64-unknown-linux-gnu
cargo build --workspace --target x86_64-unknown-linux-gnu
cargo test --workspace --lib --bins --target x86_64-unknown-linux-gnu
cargo test --workspace --tests --target x86_64-unknown-linux-gnu

echo "============> AARCH64_LINUX_MUSL <============"
cargo check --workspace --target aarch64-unknown-linux-musl
cargo build --workspace --target aarch64-unknown-linux-musl
# Single-threaded under QEMU user-mode emulation to avoid thread-spawning bugs.
cargo test --workspace --lib --bins --target aarch64-unknown-linux-musl -- --test-threads=1

echo "============> AARCH64_LINUX_ANDROID <============"
cargo check --workspace --target aarch64-linux-android
cargo build --workspace --target aarch64-linux-android
cargo test --workspace --no-run --target aarch64-linux-android

echo "============> X86_64_LINUX_ANDROID <============"
cargo check --workspace --target x86_64-linux-android
cargo build --workspace --target x86_64-linux-android
cargo test --workspace --no-run --target x86_64-linux-android

echo "============> X86_64_LINUX_MUSL <============"
cargo check --workspace --target x86_64-unknown-linux-musl
cargo build --workspace --target x86_64-unknown-linux-musl
cargo test --workspace --lib --bins --target x86_64-unknown-linux-musl
cargo test --workspace --tests --target x86_64-unknown-linux-musl


# All clear!
echo "============> DONE (ALL CLEAR!) <============"
