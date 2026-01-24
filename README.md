# Mirage: Rootless Userspace Container Runtime for Android

**Mirage** is a lightweight, `ptrace`-based container runtime designed to run standard Linux distributions (like Alpine) on Android devices (via Termux) without requiring `root` access or kernel-level namespaces.

It creates a convincing illusion of a root filesystem for jailed processes, merging remote directories into a unified view and handling architecture-specific translation in real-time.

## 🚀 Key Features

* **Rootless Execution:** Runs entirely in userspace using `ptrace` (no kernel modules or root required).
* **Modular Architecture:** Strictly separated concerns between low-level register manipulation (`adapter.rs`), event orchestration (`mirage.rs`), and filesystem policy (`vfs.rs`).
* **Virtual Copy-on-Write (CoW) Filesystem:**
    * **Transparent Merging:** Combines read-only "lower" layers with a writable "upper" layer.
    * **Atomic Operations:** Uses "Staging & Commit" patterns for file copy-ups and directory resurrection to prevent data corruption.
    * **Opaque Directories:** Implements "Plant-then-Reveal" opacity to prevent "zombie files" from re-appearing after deletion.
* **Resilient Interception:** Built-in safeguards:
    * **Iterative Resolution:** Max 40 loops for symlinks to prevent infinite recursion.
    * **Strict EXDEV:** Correctly emulates cross-device move errors when crossing virtual mount boundaries.
    * **Zero-Progress Guard:** Prevents "CPU melt" loops in `readdir` by validating buffer progress.
* **Dynamic Loader Shim:** Automatically redirects `execve` calls to use the correct userspace dynamic linker (`ld-musl`), bypassing Android's bionic linker constraints.
* **Process Tree Tracking:** Stateful management of entire process trees including `fork`/`clone` support.

## 🛠 Architecture

Mirage is built for modularity and performance:

1.  **`adapter.rs`**: The hardware abstraction layer. Handles register manipulation for `AArch64` (primary) and `x86_64` (debug) targets.
2.  **`mirage.rs`**: The brain. Manages the `ptrace` lifecycle and dispatches system calls to a stateful `ProcessContext`.
3.  **`vfs.rs`**: The virtual filesystem layer. Implements the CoW logic, mount stack resolution, and directory merging.
4.  **`main.rs`**: The CLI handler, responsible for parsing advanced mount syntaxes and ensuring physical anchoring of mount points.

## 📦 Installation & Usage

### Prerequisites
* Android Device with Termux installed.
* Rust toolchain (`rustc`, `cargo`).
* A rootfs (e.g., Alpine Linux) extract.

### CLI Syntax
Mirage features a powerful mount syntax similar to Docker/Podman:

```bash
# Basic Usage: Run a shell in the jail
cargo run -- /bin/ash

# Mount usage:
# -b <host>:<guest>:<mode>  (Bind mount)
# -s                        (Auto-mount /dev, /proc, /sys)

cargo run -- \
  -b ./alpine:/ \
  -b ./my_data:/data:rw \
  -s \
  -- /bin/ls -la /data
```

## 🛡️ Robustness & Safety

Mirage is designed to fail gracefully. If the virtualization logic encounters an internal error or system pressure, the orchestrator performs an **emergency resume**, ensuring the guest process is never left hanging. 

Recent hardening includes:
* **"Destructo" Test Suite**: Continuous regression testing against known userspace virtualization attacks (symlink wormholes, buffer torture, depth charges).
* **Physical Anchoring**: All mount points are open-handle anchored at startup to prevent TOCTOU attacks.

## 📄 Development Status

See **[TODO.md](TODO.md)** for current development priorities and roadmap.

## 📄 License

MIT
