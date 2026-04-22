#!/bin/bash

# Exit on error
set -e

# Default modes: "check" (fail on error), "fix" (apply changes), "no" (run but don't fail)
fmt_mode="check"
clippy_mode="check"
no_build=false

# Option parsing loop
while [[ $# -gt 0 ]]; do
    case "$1" in
        --fix-fmt)
            fmt_mode="fix"
            shift
            ;;
        --no-fmt)
            fmt_mode="no"
            shift
            ;;
        --fix-clippy)
            clippy_mode="fix"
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
            # Ignore unknown flags or legacy positional args
            shift
            ;;
    esac
done


# 1. Format handling
echo "============> FORMAT <============"

if [ "$fmt_mode" == "fix" ]; then
    cargo fmt --all
fi

if [ "$fmt_mode" == "no" ]; then
    cargo fmt --all -- --check || true
else
    cargo fmt --all -- --check
fi

echo "============> FORMAT: OK! <============"


# 2. Clippy handling
echo "============> CLIPPY (ALL TARGETS) <============"

# Shared target list for clippy checks
TARGETS=(
    --target x86_64-unknown-linux-gnu
    --target x86_64-unknown-linux-musl
    --target aarch64-unknown-linux-musl
    --target aarch64-linux-android
)

if [ "$clippy_mode" == "fix" ]; then
    cargo clippy --fix --allow-dirty \
        --workspace \
        "${TARGETS[@]}" \
        -- -D warnings
fi

if [ "$clippy_mode" == "no" ]; then
    # Run without -D warnings and use || true so it doesn't halt the script
    cargo clippy --no-deps \
        --all-targets \
        --workspace \
        "${TARGETS[@]}" || true
else
    # Default: check and fail on warnings
    cargo clippy --no-deps \
        --all-targets \
        --workspace \
        "${TARGETS[@]}" \
        -- -D warnings
fi

echo "============> CLIPPY: OK! <============"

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
cargo test --workspace --lib --bins --target aarch64-unknown-linux-musl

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
