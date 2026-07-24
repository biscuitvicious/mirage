# Developer Requirements

This document lists the system packages, cross-compilation toolchains, and emulation tools required to build and test all targets in the Mirage project.

---

## Required Packages

To compile the workspace binaries, cross-compile to target platforms (e.g., `aarch64-musl`), run user-space tests under emulation, and link with the optimized linker, the following system tools are required:

| Package / Tool | Purpose |
|----------------|---------|
| **`clang`** | Used as the host and cross-linker for the targets. |
| **`mold`** | High-performance linker used to accelerate build and test cycles (configured via `-fuse-ld=mold`). |
| **`musl` toolchain** | Headers, libraries, and compiler wrappers (`musl-gcc`) required for building static target binaries (`target-feature=+crt-static`). |
| **`gcc-aarch64-linux-gnu`** | Cross-compilation GCC compiler target for AArch64 systems. |
| **`qemu-user-static`** | User-space QEMU emulation wrapper to execute cross-compiled AArch64 test binaries. |
| **`cmake`** | Required to build certain C/C++ dependencies of dependency crates. |
| **Android NDK r27c** | Android cross-compilation toolchain for `aarch64-linux-android` and `x86_64-linux-android` targets. |

---

## Installation Instructions

### Fedora

Install the required packages using `dnf`:

```bash
sudo dnf install -y \
    clang \
    mold \
    musl-devel \
    gcc-aarch64-linux-gnu \
    qemu-user-static \
    cmake
```

### Ubuntu / Debian

Install the required packages using `apt`:

```bash
sudo apt update && sudo apt install -y \
    clang \
    mold \
    musl-tools \
    gcc-aarch64-linux-gnu \
    qemu-user-static \
    cmake
```

---

## Rust Targets Setup

Make sure the Rust toolchain has the required target triples installed:

```bash
rustup target add \
    x86_64-unknown-linux-gnu \
    x86_64-unknown-linux-musl \
    aarch64-unknown-linux-musl
```

---

## Android NDK Setup

The Android NDK is required for cross-compiling to Android targets. The project targets API level 35.

### Download and Install

Download NDK r27c and extract to your home directory:

```bash
# Download (约 634MB)
wget -O /tmp/android-ndk-r27c-linux.zip \
    https://dl.google.com/android/repository/android-ndk-r27c-linux.zip

# Extract to home directory (约 2GB)
unzip -q /tmp/android-ndk-r27c-linux.zip -d ~

# Clean up
rm /tmp/android-ndk-r27c-linux.zip
```

### Environment Variables

Add the following to your `~/.bashrc` (or equivalent shell profile):

```bash
export ANDROID_NDK_HOME=~/android-ndk-r27c
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android35-clang
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android35-clang
```

Reload your shell or run `source ~/.bashrc` to apply.

### Verification

Verify the setup by building for Android targets:

```bash
cargo build --workspace --target aarch64-linux-android
cargo build --workspace --target x86_64-linux-android
```
