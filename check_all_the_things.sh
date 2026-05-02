#!/bin/bash

# Exit on error
set -e

# Default modes: "apply" (show diff then format), "no" (skip)
fmt_mode="apply"
clippy_mode="check"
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
            echo "Unknown flag: $1" >&2
            exit 1
            ;;
    esac
done


# Ensure nightly rustfmt is available (required for imports_granularity,
# wrap_comments, format_code_in_doc_comments, blank_lines_upper_bound).
if ! rustup run nightly rustfmt --version &>/dev/null; then
    echo "Nightly rustfmt not found. Installing..."
    rustup toolchain install nightly --component rustfmt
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


# 2. Clippy checking
echo "============> CLIPPY (ALL TARGETS) <============"

# Shared target list for clippy checks
TARGETS=(
    --target x86_64-unknown-linux-gnu
    --target x86_64-unknown-linux-musl
    --target aarch64-unknown-linux-musl
    --target aarch64-linux-android
)

check_clippy() {
    cargo clippy --no-deps \
        --all-targets \
        --workspace \
        "${TARGETS[@]}" \
        -- -D warnings
}

if [ "$clippy_mode" == "fix" ]; then
    check_clippy || cargo clippy --fix --allow-dirty --workspace && check_clippy
elif [ "$clippy_mode" == "no" ]; then
    # Run with || true so failures don't halt the script
    check_clippy || true
else
    # Default: check and fail on warnings
    check_clippy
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
