# Mirage: Rootless Userspace Container Runtime for Android

**Mirage** is a lightweight, `ptrace`-based container runtime designed to run standard Linux distributions (like Alpine) on Android devices (via Termux) without requiring `root` access or kernel-level namespaces.

It creates a convincing illusion of a root filesystem for jailed processes, merging remote directories into a unified view and handling architecture-specific translation in real-time.

## 🚀 Key Features

* **Rootless Execution:** Runs entirely in userspace using `ptrace` (no kernel modules or root required).
* **Modular Architecture:** Strictly separated concerns between low-level register manipulation, event orchestration, and filesystem policy.
* **Virtual Copy-on-Write (CoW) Filesystem:**
    * **Transparent Merging:** Combines a read-only "lower" image with a writable "upper" layer.
    * **Logical Whiteouts:** Persists file deletions without modifying the base image.
* **Resilient Interception:** Built-in safeguards against "Zero-Progress" infinite loops, memory alignment issues, and path-resolution cycles.
* **Dynamic Loader Shim:** Automatically redirects `execve` calls to use the correct userspace dynamic linker (`ld-musl`), bypassing Android's bionic linker constraints.
* **Multi-Process Tracking:** Stateful management of entire process trees (`fork`/`clone` support).

## 🛠 Architecture

Mirage is built for modularity and performance:

1.  **`adapter.rs`**: The hardware abstraction layer. Handles register manipulation for `AArch64` and `x86_64` targets.
2.  **`mirage.rs`**: The brain. Manages the `ptrace` lifecycle and dispatches system calls to a stateful `ProcessContext`.
3.  **`unionfs.rs`**: The policy layer. Implements the CoW logic, iterative symlink resolution, and directory merging for `getdents64`.
4.  **`main.rs`**: The lean entry point and CLI handler.

## 📦 Installation & Usage

### Prerequisites
* Android Device with Termux installed.
* Rust toolchain (`rustc`, `cargo`).
* An extracted rootfs (e.g., Alpine Linux) in `./workspace/lower`.

### Setup
```bash
# 1. Clone the repo
git clone https://github.com/yourusername/mirage
cd mirage

# 2. Setup the Workspace
mkdir -p workspace/jail workspace/lower workspace/upper
```

### Running a Command
Mirage currently defaults to using `busybox` and its internal applets:

```bash
# Run a shell inside the jail
cargo run -- /bin/ash

# Run a specific command with the /work overlay
cargo run -- /bin/ls -l /work
```

## 🛡️ Robustness & Safety

Mirage is designed to fail gracefully. If the virtualization logic encounters an internal error or system pressure, the orchestrator performs an **emergency resume**, ensuring the guest process is never left hanging. It also identifies and prevents common userspace virtualization pitfalls like buffer-size "CPU melt" loops.

## 📄 License

MIT
