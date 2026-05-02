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
    x86_64-unknown-linux-musl
    aarch64-unknown-linux-musl
    aarch64-linux-android
)

# Ensure stable toolchain has all targets and components.
if ! rustup target list --installed --toolchain stable | grep -q "aarch64-linux-android"; then
    echo "Installing stable targets..."
    rustup target add "${TARGETS[@]}" --toolchain stable
fi

# Ensure nightly toolchain is available with rustfmt, clippy, and all targets.
if ! rustup run nightly rustfmt --version &>/dev/null; then
    echo "Nightly rustfmt not found. Installing..."
    rustup toolchain install nightly --component rustfmt
fi
if ! rustup run nightly cargo clippy -- --version &>/dev/null; then
    echo "Nightly clippy not found. Installing..."
    rustup toolchain install nightly --component clippy
fi
if ! rustup target list --installed --toolchain nightly | grep -q "aarch64-linux-android"; then
    echo "Installing nightly targets..."
    rustup target add "${TARGETS[@]}" --toolchain nightly
fi

# 1. Format checking / applying
if [ "$fmt_mode" != "no" ]; then
    echo "============> FORMAT <============"

    # First pass: show what would change (non-fatal)
    echo "--> Checking formatting (diff preview)..."
    cargo +nightly fmt --all -- --check || true

    # Second pass: apply the fixes
    echo "--> Applying formatting fixes..."
    cargo +nightly fmt --all

    echo "============> FORMAT: DONE! <============"
fi


# 2. Clippy checking / fixing
if [ "$clippy_mode" != "no" ]; then
    echo "============> CLIPPY (ALL TARGETS) <============"

    # Clippy target flags (with --target prefix for cargo)
    CLIPPY_TARGETS=(
        --target x86_64-unknown-linux-gnu
        --target x86_64-unknown-linux-musl
        --target aarch64-unknown-linux-musl
        --target aarch64-linux-android
    )

    # First pass: show what issues exist (non-fatal)
    echo "--> Checking clippy (preview)..."
    cargo +nightly clippy --no-deps \
        --all-targets \
        --workspace \
        "${CLIPPY_TARGETS[@]}" \
        || true

    # Second pass: apply auto-fixes
    echo "--> Applying clippy fixes..."
    cargo +nightly clippy --fix --allow-dirty \
        --all-targets \
        --workspace \
        "${CLIPPY_TARGETS[@]}" \
        || true

    # Third pass: verify everything is clean (fatal)
    echo "--> Verifying clippy is clean..."
    cargo +nightly clippy --no-deps \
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

echo "============> X86_64_LINUX_MUSL <============"
cargo check --workspace --target x86_64-unknown-linux-musl
cargo build --workspace --target x86_64-unknown-linux-musl
cargo test --workspace --lib --bins --target x86_64-unknown-linux-musl
cargo test --workspace --tests --target x86_64-unknown-linux-musl


# All clear!
echo "============> DONE (ALL CLEAR!) <============"
