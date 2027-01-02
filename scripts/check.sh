#!/usr/bin/env bash

# Exit on error
set -euo pipefail

# Option parsing consumes "$@"; capture original args verbatim for the
# low-priority `nice` re-exec below.
ORIGINAL_ARGS=("$@")

# Default modes
fmt_mode=apply
clippy_mode=apply
doc_mode=check
fix_mode=false
no_build=false
unit_only=false
gauntlet_test=false
integration_test=false
benchmark_test=false
pre_commit=false
TARGET_EXPLICIT=false
if [ -n "${TARGET:-}" ] || [ -n "${MIRAGE_TARGET:-}" ]; then
    TARGET_EXPLICIT=true
fi
TARGET="${TARGET:-${MIRAGE_TARGET:-}}"

usage() {
    cat <<'EOF'
Usage: ./scripts/check.sh [OPTIONS]

Options:
  --pre-commit         Full validation: host unit + integration tests, probed
                       non-host cross-targets, and Android device e2e (if NDK present)
  --no-fmt             Skip cargo fmt
  --no-clippy          Skip clippy (runs cargo check instead)
  --no-doc             Skip rustdoc check (RUSTDOCFLAGS="-D warnings" cargo doc)
  --fix                With --no-clippy, run cargo fix instead of cargo check
  --fix-clippy         Accepted for compatibility (check-first auto-fix is default)
  --no-build           Skip build and test phases (alias: --no-test)
  --no-test            Skip build and test phases (alias: --no-build)
  --unit-only          Run unit tests only (--lib --bins), skipping integration tests
  --gauntlet           Run unit tests + e2e on the primary target
  --integration-test   Accepted for compatibility (host integration tests run by default)
  --benchmark-test     Run ignored benchmark suite (e2e::bench)
  --target <triple>    Explicitly pass --target <triple> and verify only that target
  --jobs <n|auto|all>  Override CARGO_BUILD_JOBS (default: auto = 3/4 cores)
  -h, --help           Show this help message

Environment:
  TARGET / MIRAGE_TARGET  Same as --target
  MIRAGE_JOBS             Same as --jobs
  MIRAGE_NICE             Nice level for re-exec (default: 10; empty disables)
  CARGO_BUILD_JOBS        When set, overrides computed job budget
EOF
}

# Option parsing loop
while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-fmt)
            fmt_mode="no"
            shift
            ;;
        --fix)
            fix_mode=true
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
        --no-doc)
            doc_mode="no"
            shift
            ;;
        --no-build | --no-test)
            no_build=true
            shift
            ;;
        --unit-only)
            unit_only=true
            shift
            ;;
        --gauntlet)
            gauntlet_test=true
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
        --target)
            if [[ $# -lt 2 ]]; then
                echo "Missing value for --target" >&2
                exit 1
            fi
            TARGET="$2"
            TARGET_EXPLICIT=true
            shift 2
            ;;
        --target=*)
            TARGET="${1#*=}"
            TARGET_EXPLICIT=true
            shift
            ;;
        --jobs)
            if [[ $# -lt 2 ]]; then
                echo "Missing value for --jobs" >&2
                exit 1
            fi
            MIRAGE_JOBS="$2"
            export MIRAGE_JOBS
            shift 2
            ;;
        --jobs=*)
            MIRAGE_JOBS="${1#*=}"
            export MIRAGE_JOBS
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown flag: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PINNED_TOOLCHAIN="$(sed -n 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$WORKSPACE_ROOT/rust-toolchain.toml" 2>/dev/null || echo "")"

CI_TARGETS=(
    x86_64-unknown-linux-gnu
    x86_64-unknown-linux-musl
    aarch64-unknown-linux-musl
    aarch64-linux-android
    x86_64-linux-android
)

# Minimal cross-target lint matrix run on the default fast path: covers
# target_arch=aarch64, target_os=android, target_env=musl, and
# remote_exec="adb" while reusing target dirs already kept for local builds.
FAST_CROSS_CLIPPY_TARGETS=(
    aarch64-linux-android
    aarch64-unknown-linux-musl
)

# ── Resource shaping ────────────────────────────────────────────────────────

reexec_low_priority() {
    if [ -n "${MIRAGE_LOW_PRIORITY:-}" ]; then
        return 0
    fi
    if [ -z "${MIRAGE_NICE-10}" ]; then
        return 0
    fi
    if ! command -v nice >/dev/null 2>&1; then
        return 0
    fi
    export MIRAGE_LOW_PRIORITY=1
    exec nice -n "${MIRAGE_NICE-10}" "$0" ${ORIGINAL_ARGS[@]+"${ORIGINAL_ARGS[@]}"}
}

# Bound Cargo compilation parallelism to three quarters of the cores by default.
# Intentionally do NOT export RUST_TEST_THREADS so .cargo/config.toml stays in
# control (4 default, 1 for aarch64-unknown-linux-musl under QEMU).
shape_build_resources() {
    local cores jobs niceness
    cores=$(getconf _NPROCESSORS_ONLN 2>/dev/null || nproc 2>/dev/null || echo 1)
    if [ -z "${CARGO_BUILD_JOBS:-}" ]; then
        case "${MIRAGE_JOBS:-auto}" in
            all)
                jobs=$cores
                ;;
            auto)
                jobs=$((cores * 3 / 4))
                if [ "$jobs" -lt 1 ]; then
                    jobs=1
                fi
                ;;
            *)
                case "$MIRAGE_JOBS" in
                    *[!0-9]* | "")
                        echo "Invalid MIRAGE_JOBS='$MIRAGE_JOBS' (expected a positive integer, 'auto', or 'all')" >&2
                        return 1
                        ;;
                esac
                if [ "$MIRAGE_JOBS" -lt 1 ]; then
                    echo "Invalid MIRAGE_JOBS='$MIRAGE_JOBS' (expected >= 1)" >&2
                    return 1
                fi
                jobs=$MIRAGE_JOBS
                ;;
        esac
        export CARGO_BUILD_JOBS=$jobs
    fi
    niceness=$(ps -o ni= -p $$ 2>/dev/null | tr -d '[:space:]' || echo "?")
    echo "Build resources: $CARGO_BUILD_JOBS build job(s), niceness ${niceness:-?} (MIRAGE_JOBS=<n|auto|all> to override)"
}

# ── Timing & tips ───────────────────────────────────────────────────────────

time_diff_sec() {
    local start="$1"
    local end="$2"
    awk "BEGIN {printf \"%.2f\", ($end - $start)/1000000000}"
}

SKIPPED_TIPS=()
add_tip() {
    local tip="$1"
    [ -z "$tip" ] && return 0
    local existing
    for existing in ${SKIPPED_TIPS[@]+"${SKIPPED_TIPS[@]}"}; do
        if [ "$existing" = "$tip" ]; then
            return 0
        fi
    done
    SKIPPED_TIPS+=("$tip")
}

# ── Host, toolchain & toolkit probing ───────────────────────────────────────

detect_host_target() {
    local host=""
    if command -v rustc >/dev/null 2>&1; then
        host=$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')
    fi
    if [ -n "$host" ]; then
        echo "$host"
        return 0
    fi
    local os arch
    os=$(uname -s | tr '[:upper:]' '[:lower:]')
    arch=$(uname -m)
    case "$os" in
        linux*)
            case "$arch" in
                x86_64 | amd64) echo "x86_64-unknown-linux-gnu" ;;
                aarch64 | arm64) echo "aarch64-unknown-linux-gnu" ;;
                *) echo "${arch}-unknown-linux-gnu" ;;
            esac
            ;;
        *) echo "${arch}-unknown-${os}" ;;
    esac
}

# Install rustup target only on the pinned toolchain (never stable or nightly).
ensure_rustup_target() {
    local target="$1"
    [ -z "$target" ] && return 0
    if ! command -v rustup >/dev/null 2>&1; then
        return 0
    fi
    if [ -z "$PINNED_TOOLCHAIN" ]; then
        return 0
    fi
    local installed
    installed=$(rustup target list --installed --toolchain "$PINNED_TOOLCHAIN" 2>/dev/null || true)
    if ! grep -Fxq "$target" <<<"$installed"; then
        echo "-----{ Installing $PINNED_TOOLCHAIN target: $target }-----"
        rustup target add "$target" --toolchain "$PINNED_TOOLCHAIN"
    fi
}

ensure_companion_musl_target() {
    local target="$1"
    local arch="${target%%-*}"
    case "$arch" in
        x86_64 | aarch64)
            # crates/gauntlet/build.rs compiles scout for <arch>-unknown-linux-musl.
            ensure_rustup_target "${arch}-unknown-linux-musl"
            ;;
    esac
}

# Resolve an executable Android NDK clang linker for the given arch (aarch64 | x86_64).
find_android_linker() {
    local arch="$1"
    local env_var=""
    case "$arch" in
        aarch64) env_var="CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER" ;;
        x86_64) env_var="CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER" ;;
        *) return 1 ;;
    esac

    local explicit="${!env_var:-}"
    if [ -n "$explicit" ] && [ -x "$explicit" ]; then
        echo "$explicit"
        return 0
    fi

    local ndk="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-${NDK_HOME:-}}}"
    if [ -z "$ndk" ] || [ ! -d "$ndk" ]; then
        return 1
    fi

    local preferred
    for preferred in "$ndk"/toolchains/llvm/prebuilt/*/bin/"${arch}"-linux-android35-clang; do
        if [ -x "$preferred" ]; then
            echo "$preferred"
            return 0
        fi
    done

    local best=""
    best=$(
        find "$ndk"/toolchains/llvm/prebuilt/*/bin -maxdepth 1 -type f -executable \
            -name "${arch}-linux-android[0-9]*-clang" 2>/dev/null \
            | sort -V | tail -n 1 || true
    )
    if [ -n "$best" ] && [ -x "$best" ]; then
        echo "$best"
        return 0
    fi

    return 1
}

ANDROID_AARCH64_LINKER=""
ANDROID_X86_64_LINKER=""
detect_android_linkers() {
    if ANDROID_AARCH64_LINKER="$(find_android_linker aarch64)"; then
        if [ -z "${CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER:-}" ]; then
            export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$ANDROID_AARCH64_LINKER"
        fi
    else
        ANDROID_AARCH64_LINKER=""
    fi

    if ANDROID_X86_64_LINKER="$(find_android_linker x86_64)"; then
        if [ -z "${CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER:-}" ]; then
            export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$ANDROID_X86_64_LINKER"
        fi
    else
        ANDROID_X86_64_LINKER=""
    fi
}

# Print "tier|detail|tip" using `|` as delimiter so empty trailing fields do not
# collapse under bash `read`.
probe_target_plan() {
    local target="$1"
    local has_clang=false has_mold=false has_aarch64_gcc=false has_qemu_aarch64=false
    command -v clang >/dev/null 2>&1 && has_clang=true
    command -v mold >/dev/null 2>&1 && has_mold=true
    command -v aarch64-linux-gnu-gcc >/dev/null 2>&1 && has_aarch64_gcc=true
    (command -v qemu-aarch64-static >/dev/null 2>&1 || command -v qemu-aarch64 >/dev/null 2>&1) && has_qemu_aarch64=true

    case "$target" in
        x86_64-unknown-linux-gnu | x86_64-unknown-linux-musl)
            if [ "$HOST_ARCH" = "x86_64" ] && [ "$has_clang" = true ] && [ "$has_mold" = true ]; then
                echo "test-full|native (clang + mold)|"
            elif [ "$HOST_ARCH" = "x86_64" ]; then
                echo "clippy-lib|clippy-only (missing clang/mold)|Install clang and the mold linker to build and test ${target}."
            else
                echo "clippy-lib|clippy-only (non-x86_64 host)|Run on an x86_64 Linux host (or configure an x86_64 cross-linker) to build and test ${target}."
            fi
            ;;
        aarch64-unknown-linux-musl)
            if [ "$has_aarch64_gcc" = true ] && [ "$has_qemu_aarch64" = true ]; then
                echo "test-unit|cross-build + QEMU unit tests|"
            elif [ "$has_aarch64_gcc" = true ]; then
                echo "build-unit|cross-build only (missing qemu-aarch64-static/qemu-aarch64)|Install QEMU user-mode emulation (qemu-aarch64-static or qemu-aarch64) to run aarch64-unknown-linux-musl unit tests."
            else
                echo "clippy-lib|clippy-only (missing aarch64-linux-gnu-gcc)|Install an aarch64 Linux cross-compiler (aarch64-linux-gnu-gcc) and QEMU user-mode emulation (qemu-aarch64-static or qemu-aarch64) to build and test aarch64-unknown-linux-musl."
            fi
            ;;
        aarch64-linux-android)
            if [ -n "$ANDROID_AARCH64_LINKER" ] && [ "$has_aarch64_gcc" = true ]; then
                echo "build|clippy + link tests (Android NDK + aarch64-linux-gnu-gcc)|"
            elif [ -n "$ANDROID_AARCH64_LINKER" ]; then
                echo "build-lib|clippy + link workspace without gauntlet (missing aarch64-linux-gnu-gcc)|Install an aarch64 Linux cross-compiler (aarch64-linux-gnu-gcc) to also build gauntlet/scout tests for aarch64-linux-android."
            elif [ "$has_aarch64_gcc" = true ]; then
                echo "clippy|clippy-only (Android NDK linker not found)|Install the Android NDK and set ANDROID_NDK_HOME or CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER to link aarch64-linux-android binaries."
            else
                echo "clippy-lib|clippy-only without gauntlet (Android NDK linker and aarch64-linux-gnu-gcc not found)|Install the Android NDK (set ANDROID_NDK_HOME or CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER) and an aarch64 cross-compiler (aarch64-linux-gnu-gcc) to build aarch64-linux-android."
            fi
            ;;
        x86_64-linux-android)
            if [ -n "$ANDROID_X86_64_LINKER" ] && [ "$has_clang" = true ] && [ "$has_mold" = true ]; then
                echo "build|clippy + link tests (Android NDK + clang/mold)|"
            elif [ -n "$ANDROID_X86_64_LINKER" ]; then
                echo "build-lib|clippy + link workspace without gauntlet (missing clang/mold)|Install clang and the mold linker to also build gauntlet/scout tests for x86_64-linux-android."
            elif [ "$has_clang" = true ] && [ "$has_mold" = true ]; then
                echo "clippy|clippy-only (Android NDK linker not found)|Install the Android NDK and set ANDROID_NDK_HOME or CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER to link x86_64-linux-android binaries."
            else
                echo "clippy-lib|clippy-only without gauntlet (Android NDK linker and clang/mold not found)|Install the Android NDK (set ANDROID_NDK_HOME or CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER) plus clang and mold to build x86_64-linux-android."
            fi
            ;;
        *)
            echo "build-unit|custom target|"
            ;;
    esac
}

# ── Cargo helpers ───────────────────────────────────────────────────────────

# Check-first clippy: quiet when clean; auto-fix + re-check only on failure.
# Usage: run_clippy_check_first [--exclude-gauntlet] [--target <triple>]
run_clippy_check_first() {
    local exclude_gauntlet=false
    local target_args=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --exclude-gauntlet)
                exclude_gauntlet=true
                shift
                ;;
            --target)
                target_args=(--target "$2")
                shift 2
                ;;
            *)
                echo "Internal error: unknown arg to run_clippy_check_first: $1" >&2
                return 1
                ;;
        esac
    done

    local scope_args=(--all-targets)
    if [ "$exclude_gauntlet" = true ]; then
        scope_args=(--exclude gauntlet --lib --bins)
    fi

    local clippy_cmd=(
        cargo clippy --quiet --no-deps --workspace
        "${scope_args[@]}"
        ${target_args[@]+"${target_args[@]}"}
        -- -D warnings
    )
    local clippy_out=""
    if ! clippy_out=$("${clippy_cmd[@]}" 2>&1); then
        echo "-----{ CLIPPY: WARNINGS DETECTED, APPLYING FIXES }-----"
        # Omit `-- -D warnings` during `--fix`: Cargo caps lints while fixing,
        # and passing `-D warnings` here caches that downgraded artifact under
        # the same fingerprint as the strict re-check below (making unfixable
        # `dead_code` lints exit 0).
        cargo clippy --fix --allow-dirty --allow-staged --no-deps --workspace \
            "${scope_args[@]}" \
            ${target_args[@]+"${target_args[@]}"} 2>&1 \
            | grep -vE '^[[:space:]]*(Checking|Compiling|Finished)[[:space:]]' || true
        echo "-----{ CLIPPY: RE-CHECKING AFTER FIX }-----"
        "${clippy_cmd[@]}"
    fi
}

run_lint_phase() {
    local exclude_gauntlet="$1"
    local target="${2:-}"
    local target_args=()
    local clippy_args=()
    if [ -n "$target" ]; then
        target_args=(--target "$target")
        clippy_args=(--target "$target")
    fi
    if [ "$exclude_gauntlet" = true ]; then
        clippy_args=(--exclude-gauntlet ${clippy_args[@]+"${clippy_args[@]}"})
    fi

    local scope_args=(--all-targets)
    if [ "$exclude_gauntlet" = true ]; then
        scope_args=(--exclude gauntlet --lib --bins)
    fi

    if [ "$clippy_mode" != "no" ]; then
        run_clippy_check_first ${clippy_args[@]+"${clippy_args[@]}"}
    elif [ "$fix_mode" = true ]; then
        cargo fix --workspace "${scope_args[@]}" --allow-dirty --allow-staged \
            ${target_args[@]+"${target_args[@]}"}
    else
        cargo check --quiet --workspace "${scope_args[@]}" \
            ${target_args[@]+"${target_args[@]}"}
    fi
}

run_host_tests() {
    local target="${1:-}"
    local target_args=()
    if [ -n "$target" ]; then
        target_args=(--target "$target")
    fi

    if [ "$benchmark_test" = true ]; then
        echo "-----{ BENCHMARK TEST }-----"
        cargo test --workspace --test e2e \
            ${target_args[@]+"${target_args[@]}"} \
            -- bench:: --ignored --no-capture
    elif [ "$unit_only" = true ]; then
        echo "-----{ BUILD TESTS: UNIT (--no-run) }-----"
        cargo test --quiet --workspace --no-run --lib --bins \
            ${target_args[@]+"${target_args[@]}"}
        echo "-----{ TEST: UNIT (WARM) }-----"
        cargo test --quiet --workspace --lib --bins \
            ${target_args[@]+"${target_args[@]}"}
    elif [ "$gauntlet_test" = true ]; then
        echo "-----{ BUILD TESTS: UNIT + E2E (--no-run) }-----"
        cargo test --quiet --workspace --no-run --lib --bins --test e2e \
            ${target_args[@]+"${target_args[@]}"}
        echo "-----{ TEST: UNIT (WARM) }-----"
        cargo test --quiet --workspace --lib --bins \
            ${target_args[@]+"${target_args[@]}"}
        echo "-----{ TEST: E2E (WARM) }-----"
        cargo test --quiet --workspace --test e2e \
            ${target_args[@]+"${target_args[@]}"}
    else
        echo "-----{ BUILD TESTS: UNIT + INTEGRATION (--no-run) }-----"
        cargo test --quiet --workspace --no-run --all-targets \
            ${target_args[@]+"${target_args[@]}"}
        echo "-----{ TEST: UNIT + INTEGRATION (WARM) }-----"
        cargo test --quiet --workspace --tests \
            ${target_args[@]+"${target_args[@]}"}
    fi
}

run_tier_build_or_test() {
    local target="$1"
    local tier="$2"
    case "$tier" in
        test-full)
            cargo test --quiet --workspace --no-run --all-targets --target "$target"
            cargo test --quiet --workspace --tests --target "$target"
            ;;
        test-unit)
            cargo test --quiet --workspace --no-run --lib --bins --target "$target"
            # Single-threaded under QEMU user-mode emulation to avoid thread-spawning bugs.
            cargo test --quiet --workspace --lib --bins --target "$target" -- --test-threads=1
            ;;
        build)
            cargo test --quiet --workspace --no-run --target "$target"
            ;;
        build-unit)
            cargo test --quiet --workspace --no-run --lib --bins --target "$target"
            ;;
        build-lib)
            cargo build --quiet --workspace --exclude gauntlet --target "$target"
            ;;
        clippy | clippy-lib)
            # Lint-only tier (no linking).
            ;;
        *)
            echo "Internal error: unknown tier '$tier'" >&2
            return 1
            ;;
    esac
}

# ── Main ────────────────────────────────────────────────────────────────────

reexec_low_priority
shape_build_resources

HOST_TARGET="$(detect_host_target)"
HOST_ARCH="${HOST_TARGET%%-*}"
detect_android_linkers

total_start=$(date +%s%N)
echo "-----{ mirage: CHECK, FIX & VERIFY }-----"
if [ "$TARGET_EXPLICIT" = true ] && [ -n "$TARGET" ]; then
    echo "Target platform: $TARGET (host: $HOST_TARGET)"
else
    echo "Target platform: $HOST_TARGET (cargo default; shared target/debug cache)"
fi
if [ -n "$PINNED_TOOLCHAIN" ]; then
    echo "Toolchain: $PINNED_TOOLCHAIN"
fi

# 1. Format (apply directly in a single pass; unchanged files are left untouched)
if [ "$fmt_mode" != "no" ]; then
    echo
    echo "-----{ FORMAT: APPLY }-----"
    t_start=$(date +%s%N)
    cargo fmt --all
    t_end=$(date +%s%N)
    echo "-----{ FORMAT: ALL CLEAR ($(time_diff_sec "$t_start" "$t_end")s) }-----"
fi

# 2. Primary target lint, build & test
if [ "$TARGET_EXPLICIT" != true ] || [ -z "$TARGET" ]; then
    # Default: host target only, no --target flag (shares Cargo's target/debug cache).
    ensure_companion_musl_target "$HOST_TARGET"

    echo
    if [ "$clippy_mode" != "no" ]; then
        echo "-----{ CLIPPY: CHECK & FIX (HOST) }-----"
    elif [ "$fix_mode" = true ]; then
        echo "-----{ CHECK & FIX (HOST) }-----"
    else
        echo "-----{ CHECK (HOST) }-----"
    fi
    t_start=$(date +%s%N)
    run_lint_phase false ""
    t_end=$(date +%s%N)
    echo "-----{ LINT: ALL CLEAR ($(time_diff_sec "$t_start" "$t_end")s) }-----"

    if [ "$doc_mode" != "no" ]; then
        echo
        echo "-----{ DOC: CHECK (RUSTDOC -D WARNINGS) }-----"
        t_start=$(date +%s%N)
        RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
        t_end=$(date +%s%N)
        echo "-----{ DOC: ALL CLEAR ($(time_diff_sec "$t_start" "$t_end")s) }-----"
    fi

    # Fast-path cross-target lint (skipped under --pre-commit, which already
    # lints all non-host CI_TARGETS in the cross-target verify phase below).
    if [ "$pre_commit" != true ]; then
        echo
        echo "-----{ CROSS-LINT (FAST MATRIX) }-----"
        t_start=$(date +%s%N)
        for cross_target in "${FAST_CROSS_CLIPPY_TARGETS[@]}"; do
            if [ "$cross_target" = "$HOST_TARGET" ]; then
                continue
            fi
            IFS='|' read -r tier detail tip < <(probe_target_plan "$cross_target")
            exclude_gauntlet=false
            if [ "$tier" = "clippy-lib" ] || [ "$tier" = "build-lib" ]; then
                exclude_gauntlet=true
                add_tip "$tip"
            else
                ensure_companion_musl_target "$cross_target"
            fi
            step_start=$(date +%s%N)
            ensure_rustup_target "$cross_target"
            if [ "$exclude_gauntlet" = true ]; then
                echo "  [$cross_target] linting (without gauntlet)..."
            else
                echo "  [$cross_target] linting..."
            fi
            run_lint_phase "$exclude_gauntlet" "$cross_target"
            step_end=$(date +%s%N)
            echo "  [$cross_target] ok ($(time_diff_sec "$step_start" "$step_end")s)"
        done
        t_end=$(date +%s%N)
        echo "-----{ CROSS-LINT: ALL CLEAR ($(time_diff_sec "$t_start" "$t_end")s) }-----"
    fi

    if [ "$no_build" != true ]; then
        echo
        t_start=$(date +%s%N)
        run_host_tests ""
        t_end=$(date +%s%N)
        echo "-----{ TEST: ALL CLEAR ($(time_diff_sec "$t_start" "$t_end")s) }-----"
    else
        echo
        echo "-----{ BUILD & TEST: SKIPPED (--no-build) }-----"
    fi
else
    # Explicit --target: probe host toolkits for that single target.
    ensure_rustup_target "$TARGET"
    IFS='|' read -r target_tier target_detail target_tip < <(probe_target_plan "$TARGET")
    add_tip "$target_tip"

    exclude_gauntlet=false
    if [ "$target_tier" = "clippy-lib" ] || [ "$target_tier" = "build-lib" ]; then
        exclude_gauntlet=true
    else
        ensure_companion_musl_target "$TARGET"
    fi

    echo
    echo "-----{ TARGET ($TARGET): $target_tier ($target_detail) }-----"
    t_start=$(date +%s%N)
    run_lint_phase "$exclude_gauntlet" "$TARGET"

    if [ "$no_build" != true ]; then
        if [ "$target_tier" = "test-full" ]; then
            run_host_tests "$TARGET"
        else
            run_tier_build_or_test "$TARGET" "$target_tier"
        fi
    else
        echo "-----{ BUILD & TEST: SKIPPED (--no-build) }-----"
    fi
    t_end=$(date +%s%N)
    echo "-----{ TARGET ($TARGET): ALL CLEAR ($target_tier, $(time_diff_sec "$t_start" "$t_end")s) }-----"
fi

# 3. Non-host cross-target verification (--pre-commit only, unless --target was explicit)
if [ "$pre_commit" = true ] && [ "$TARGET_EXPLICIT" != true ]; then
    echo
    echo "-----{ CROSS-TARGET VERIFY (HOST: $HOST_TARGET) }-----"
    t_start=$(date +%s%N)

    cross_targets=()
    cross_tiers=()
    cross_details=()

    echo "Cross-target plan:"
    for cross_target in "${CI_TARGETS[@]}"; do
        if [ "$cross_target" = "$HOST_TARGET" ]; then
            continue
        fi
        IFS='|' read -r tier detail tip < <(probe_target_plan "$cross_target")
        if [ "$no_build" = true ]; then
            case "$tier" in
                build-lib | clippy-lib) tier="clippy-lib" ;;
                *) tier="clippy" ;;
            esac
            detail="${detail} [--no-build -> clippy-only]"
        else
            add_tip "$tip"
        fi
        printf '  %-28s %-11s (%s)\n' "$cross_target" "$tier" "$detail"
        cross_targets+=("$cross_target")
        cross_tiers+=("$tier")
        cross_details+=("$detail")
    done

    tested_count=0
    built_count=0
    clippy_count=0

    for i in "${!cross_targets[@]}"; do
        cross_target="${cross_targets[$i]}"
        tier="${cross_tiers[$i]}"
        detail="${cross_details[$i]}"

        exclude_gauntlet=false
        if [ "$tier" = "clippy-lib" ] || [ "$tier" = "build-lib" ]; then
            exclude_gauntlet=true
        fi

        echo
        echo "[$cross_target] running $tier ($detail)..."
        step_start=$(date +%s%N)
        ensure_rustup_target "$cross_target"
        if [ "$exclude_gauntlet" = false ]; then
            ensure_companion_musl_target "$cross_target"
        fi
        run_lint_phase "$exclude_gauntlet" "$cross_target"
        if [ "$no_build" != true ]; then
            run_tier_build_or_test "$cross_target" "$tier"
        fi
        step_end=$(date +%s%N)
        echo "[$cross_target] $tier passed ($(time_diff_sec "$step_start" "$step_end")s)"

        case "$tier" in
            test-full | test-unit) tested_count=$((tested_count + 1)) ;;
            build | build-unit | build-lib) built_count=$((built_count + 1)) ;;
            clippy | clippy-lib) clippy_count=$((clippy_count + 1)) ;;
        esac
    done

    t_end=$(date +%s%N)
    echo
    echo "-----{ CROSS-TARGET VERIFY: ALL CLEAR (${tested_count} tested, ${built_count} built-only, ${clippy_count} clippy-only, $(time_diff_sec "$t_start" "$t_end")s) }-----"
fi

# 4. Android e2e against connected devices (only when at least one NDK linker exists).
if [ "$pre_commit" = true ] && [ "$TARGET_EXPLICIT" != true ] && [ "$no_build" != true ]; then
    if [ -n "$ANDROID_AARCH64_LINKER" ] || [ -n "$ANDROID_X86_64_LINKER" ]; then
        echo
        echo "-----{ ANDROID E2E (CONNECTED DEVICES, PARALLEL DUAL-ARCH) }-----"
        t_start=$(date +%s%N)
        "$WORKSPACE_ROOT/scripts/android-test-all.sh"
        t_end=$(date +%s%N)
        echo "-----{ ANDROID E2E: DONE ($(time_diff_sec "$t_start" "$t_end")s) }-----"
    else
        echo
        echo "-----{ ANDROID E2E: SKIPPED (no Android NDK linker found) }-----"
    fi
fi

# Toolkit installation tips (when any target was downgraded/skipped)
if [ ${#SKIPPED_TIPS[@]} -gt 0 ]; then
    echo
    echo "-----{ TOOLKIT TIPS }-----"
    for tip in "${SKIPPED_TIPS[@]}"; do
        echo "  - $tip"
    done
fi

# All clear!
total_end=$(date +%s%N)
echo
echo "-----{ DONE: ALL CLEAR! ($(time_diff_sec "$total_start" "$total_end")s) }-----"

if [ "$pre_commit" != true ]; then
    echo
    echo "Tip: Run with --pre-commit to also verify probed cross-targets and Android e2e."
fi
