#!/bin/bash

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

# Exit on error and print commands
set -ev

# 1. Format handling
if [ "$fmt_mode" == "fix" ]; then
    cargo fmt --all
elif [ "$fmt_mode" == "no" ]; then
    cargo fmt --all -- --check || true
else
    cargo fmt --all -- --check
fi

# Shared target list for cross-compilation checks
TARGETS=(
    --target x86_64-unknown-linux-gnu
    --target x86_64-unknown-linux-musl
    --target aarch64-unknown-linux-musl
    --target aarch64-linux-android
)

# 2. Clippy handling
if [ "$clippy_mode" == "fix" ]; then
    cargo clippy --fix --allow-dirty \
        --workspace \
        "${TARGETS[@]}" \
        -- -D warnings
elif [ "$clippy_mode" == "no" ]; then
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

if [ "$no_build" = true ]; then
    exit 0
fi

# 3. Standard check, build and test suite (always fatal on error)
cargo check --workspace "${TARGETS[@]}"

cargo build --workspace "${TARGETS[@]}"

cargo test --timings --quiet --workspace --lib --bins \
    --target x86_64-unknown-linux-gnu \
    --target x86_64-unknown-linux-musl \
    --target aarch64-unknown-linux-musl

# Best effort Android "tests"; compile and link the test suite but don't actually run it (only possible on Android device or emulator)
cargo test --timings --quiet --workspace --lib --bins --no-run --target aarch64-linux-android

# 4a. Primary end-to-end test suite (x86_64-gnu)
cargo test --timings --quiet --workspace --tests --target x86_64-unknown-linux-gnu

# 4b. Secondary end-to-end test suite (x86_64-musl)
cargo test --timings --quiet --workspace --tests --target x86_64-unknown-linux-musl
