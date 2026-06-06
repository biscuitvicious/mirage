#!/bin/bash

# Exit on error
set -e
set -o pipefail

# Default modes: "apply" (show preview, fix, verify), "no" (skip)
fmt_mode=apply
clippy_mode=
no_build=false
integration_test=
benchmark_test=
pre_commit=

# Option parsing loop
while [[ $# -gt 0 ]]; do
    case "$1" in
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
        --integration-test)
            integration_test=true
            shift
            ;;
        --benchmark-test)
            benchmark_test=true
            shift
            ;;
        --pre-commit)
            pre_commit=true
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

# Prepend --target to each entry in TARGETS for cargo.
TARGET_ARGUMENTS=()
for t in "${TARGETS[@]}"; do
    TARGET_ARGUMENTS+=(--target "$t")
done

# Helper to ensure all targets are installed for a given toolchain.
check_and_install_targets() {
    local toolchain=$1
    local installed=$(rustup target list --installed --toolchain "$toolchain")
    for target in "${TARGETS[@]}"; do
        if ! echo "$installed" | grep -q "$target"; then
            echo "-----{ Installing $toolchain target: $target }-----"
            rustup target add "${TARGETS[@]}" --toolchain "$toolchain"
            break
        fi
    done
}


# Ensure stable toolchain has all targets and components.
check_and_install_targets stable
check_and_install_targets nightly

# Ensure nightly toolchain is available with rustfmt, clippy, and all targets.
if ! rustup run nightly rustfmt --version &>/dev/null; then
    echo "-----{ Installing +nightly component: rustfmt }-----"
    rustup toolchain install nightly --component rustfmt
fi
if ! rustup run nightly cargo clippy -- --version &>/dev/null; then
    echo "-----{ Installing +nightly component: clippy }-----"
    rustup toolchain install nightly --component clippy
fi


echo "-----{ STARTING }-----"


# 1. Format checking / applying
if [ "$fmt_mode" != "no" ]; then
    echo
    echo "-----{ FORMAT: APPLY }-----"

    cargo +nightly fmt --all

    echo "-----{ FORMAT: DONE! }-----"
fi


# 2. Clippy checking / fixing
if [[ "$clippy_mode" == "apply" || "$clippy_mode" == "" && "$pre_commit" == true ]]; then
    echo
    echo "-----{ CLIPPY: CHECK & FIX (ALL TARGETS) }-----"

    # Single pass: apply auto-fixes and verify cleanliness.
    # --fix implies --no-deps and --all-targets, so both are explicit here.
    cargo +nightly clippy --quiet --fix --allow-dirty --no-deps --all-targets \
        --workspace \
        "${TARGET_ARGUMENTS[@]}" \
        -- -D warnings

    echo "-----{ CLIPPY: DONE, ALL CLEAR! }-----"
else
    echo
    echo "-----{ CHECK (ALL TARGETS) }-----"

    # Single pass: apply auto-fixes and verify cleanliness.
    # --fix implies --no-deps and --all-targets, so both are explicit here.
    cargo check --quiet --all-targets --workspace "${TARGET_ARGUMENTS[@]}"

    echo "-----{ CHECK: DONE, ALL CLEAR! }-----"
fi


if [ "$no_build" = true ]; then
    echo
    echo "-----{ DONE: BUILD & TEST SKIPPED }-----"

    exit 0
fi


# 3. Standard build and test suite (always fatal on error) -- per target
echo
echo "-----{ BUILD (ALL TARGETS) }-----"

cargo build --quiet --workspace "${TARGET_ARGUMENTS[@]}"

if [[ "$benchmark_test" != "true" ]]; then
    echo
    echo "-----{ TEST (PER TARGET STRATEGY) }-----"

    echo "-----{ TARGET: X86_64-UNKNOWN-LINUX-GNU/MUSL }-----"
    cargo test --quiet --workspace --lib --bins --target x86_64-unknown-linux-gnu --target x86_64-unknown-linux-musl

    echo "-----{ TARGET: AARCH64-UNKNOWN-LINUX-MUSL }-----"
    # Single-threaded under QEMU user-mode emulation to avoid thread-spawning bugs.
    cargo test --quiet --workspace --lib --bins --target aarch64-unknown-linux-musl -- --test-threads=1

    echo "-----{ TARGETS: AARCH64-LINUX-ANDROID & X86_64-LINUX-ANDROID }-----"
    cargo test --quiet --workspace --no-run --target aarch64-linux-android --target x86_64-linux-android


    if [[ "$integration_test" == "true" || "$integration_test" == "" && "$pre_commit" == true ]]; then
        echo
        echo "-----{ INTEGRATION TEST (X86_64-UNKNOWN-LINUX-GNU/MUSL TARGETS ONLY) }-----"

        cargo test --quiet --workspace --tests --target x86_64-unknown-linux-gnu --target x86_64-unknown-linux-musl
    fi
fi


if [[ "$benchmark_test" == "true" ]]; then
    echo
    echo "-----{ BENCHMARK TEST (X86_64-UNKNOWN-LINUX-GNU/MUSL TARGETS ONLY) }-----"

    cargo test --workspace --test e2e_bench --target x86_64-unknown-linux-gnu --target x86_64-unknown-linux-musl -- --ignored --no-capture
fi


# All clear!
echo
echo "-----{ DONE: ALL CLEAR! }-----"
