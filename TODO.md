# Mirage TODO List

## Cross-Layer Symlink Virtualization (NEW)

### Problem
When Alpine Linux is mounted as a read-only base layer at `/` with an overlay on top, directory reads fail. This breaks:
- `ls` commands (reading directories)
- `which` and command PATH resolution  
- Any functionality that requires reading directory contents

### Root Cause
Alpine uses busybox symlinks (e.g., `/bin/sh -> /bin/busybox`, `/bin/ls -> /bin/busybox`). When the base is read-only and overlaid:
- Direct file access works (`/bin/touch file` works)
- Directory reads fail
- PATH-based command resolution fails

### Requirements
Symlinks MUST be deeply virtualized by Mirage and rewritten "on the fly" so they "land" in the correct layer. This requires:
1. Intercepting symlink resolution in the VFS
2. Rewriting symlink targets to point to the correct overlay layer
3. Ensuring cross-layer symlink resolution works correctly with read-only bases

### Status
**Not started** - This is a fundamental virtualization issue that needs to be addressed before Alpine-at-root can be used as the default test environment.

---

## High Priority (Existing)

(Resurrected from having been removed during a possibly overly diligent code review):
// ================================================================================================
// TODO: Deep Virtual Existence - Mount Points and Their Ancestors Should Appear to Exist
// ================================================================================================
// Currently, operations like stat() on mount points/ancestors that don't exist on the host
// return ENOENT. However, from the guest's perspective, these paths SHOULD exist as normal
// directories - they just happen to be mount points or ancestors of mount points.
//
// This affects multiple syscalls beyond rename/rmdir:
// - stat/lstat/newfstatat: Should return struct stat for virtual directories
// - readdir: Should enumerate virtual mount ancestors as empty directories
// - access/faccessat: Should return 0 for R_OK|W_OK|X_OK on virtual ancestors
// - etc.
//
// The fix requires making is_ancestor_of_mount (and is_path_mount_point) "transparent" for
// read operations - returning virtual success instead of ENOENT. This is a deeper architectural
// change that touches resolve(), getdents, and all stat-like operations.
// ================================================================================================

### Robust Stack Memory Injection
* [x] Address reliability issues with current sp - 1024 injection strategy
* [x] Research alternative injection methods (e.g., mmap trapdoor)
* [x] Implement stack-independent injection for AArch64 and x86_64
* Add process_vm_writev fallback for Android hardened allocators

### Signal Propagation
* Correctly handle Ctrl-C (SIGINT) and Ctrl-Z (SIGTSTP)
* Ensure signals unrelated to ptrace are forwarded to child process
* Implement comprehensive signal forwarding for all process trees

## High Priority (NEW - Comprehensive Syscall Instrumentation)

### File System Operations
* **File Size & Content Modification**
  * `truncate`, `ftruncate` (x86_64: 76, 45; AArch64: 45, 46)
  * Must respect container mount boundaries and CoW semantics

* **Permission & Ownership Changes**
  * `chmod`, `fchmod`, `fchmodat` (x86_64: 57, 90; AArch64: 132, 52, 53)
  * `chown`, `fchown`, `lchown`, `fchownat` (x86_64: 92, 93, 94, 260; AArch64: 102, 103, 104, 55)
  * Critical for security boundary enforcement

* **Timestamp Management**
  * `utimensat`, `futimens` (x86_64: 280, 320; AArch64: 88, 106)
  * `utimes`, `lutimes` (x86_64: 30, 132; AArch64: 132, -)
  * Must ensure timestamp isolation between layers

* **Link Creation**
  * `link`, `linkat` (x86_64: 9, 265; AArch64: 37, 33)
  * `symlink`, `symlinkat` (x86_64: 88, 266; AArch64: 88, 34)
  * Need path virtualization and cross-mount boundary validation

* **Device File Creation**
  * `mknod`, `mknodat` (x86_64: 14, 259; AArch64: 133, 33)
  * Security-critical - must prevent device escapes from container

### Process Management & IPC
* **Process Creation**
  * `clone` (x86_64: 56; AArch64: 220)
  * `fork`, `vfork` (x86_64: 57, 58; AArch64: 107, -)
  * Need proper process context tracking and VFS inheritance

* **Process Reaping & Signaling**
  * `wait4`, `waitpid`, `waitid` (x86_64: 61, 114, 247; AArch64: 61, 113, 95)
  * `kill`, `tkill`, `tgkill` (x86_64: 62, 200, 234; AArch64: 129, 200, 131)
  * Must enforce signal isolation and proper cleanup

* **Resource Limits**
  * `prlimit`, `getrlimit`, `setrlimit` (x86_64: 309, 76, 160; AArch64: 261, 163, 164)
  * Enforce container resource constraints

### Memory Management
* **Memory Mapping**
  * `mmap`, `mmap2` (x86_64: 9, 192; AArch64: 222, -)
  * `mprotect` (x86_64: 125; AArch64: 226)
  * `munmap` (x86_64: 11; AArch64: 215)
  * Critical for memory isolation and security boundaries

* **Heap Management**
  * `brk`, `sbrk` (x86_64: 12, 214; AArch64: 214, -)
  * Need container-aware heap tracking

### Network Operations (Priority: Medium)
* **Socket Operations**
  * `socket`, `bind`, `connect`, `listen`, `accept`
  * (x86_64: 41, 49, 42, 50, 43; AArch64: 198, 199, 203, 200, 202)
  * Implement network namespace isolation if needed

### System Information & Identity
* **System Identity**
  * `uname`, `newuname` (x86_64: 63, 102; AArch64: 160, -)
  * Virtualize hostname, kernel version for container identity

* **Process Identity**
  * `getuid`, `geteuid`, `getgid`, `getegid` (x86_64: 102, 107, 104, 108; AArch64: 146, 148, 147, 149)
  * Virtualize user/group identity for container context

* **Process Identification**
  * `getpid`, `getppid`, `gettid` (x86_64: 39, 110, 186; AArch64: 172, 173, 178)
  * May need PID namespace virtualization

## Architecture-Specific Considerations

### x86_64 vs AArch64 Differences
* **Syscall Number Variations**: Many syscalls have different numbers or don't exist on one architecture
* **Argument Register Usage**: Different register conventions for syscall arguments
* **Atomic Operation Differences**: Different memory ordering requirements
* **Red Zone Sizes**: Both have 128-byte red zones but implementation differs
* **Page Size Variations**: x86_64 typically 4KB, AArch64 can be 4KB, 16KB, or 64KB

### Implementation Strategy
1. **Add missing syscall constants** to `adapter.rs` for both architectures
2. **Implement cross-architecture syscall handling** in `mirage.rs`
3. **Add path virtualization** for all filesystem-related syscalls
4. **Implement process tree tracking** for clone/fork operations
5. **Add memory region tracking** for mmap/mprotect operations
6. **Create syscall category handlers** for organized implementation

## Medium Priority

### CLI & Usability
* [ ] Implement `--env KEY=VALUE` for granular environment variable passthrough.
* [ ] Define a "Minimal Sane" default environment when `--keep-env` is false (e.g., standard `PATH`, `HOME`, `TERM`, `container=mirage`).

### Advanced Features
* **Namespace Virtualization**: Limited namespace emulation for better isolation
* **Performance Optimization**: Reduce syscall interception overhead
* **Enhanced Error Handling**: Better recovery from injection failures
### Testing Infrastructure
* **Android E2E Infrastructure**
  * [ ] Implement full E2E Gauntlet tests on a real Android emulator/device.
  * [ ] Draft GitHub Action (`.github/workflows/android-e2e.yml`):
    ```yaml
    name: Android E2E
    on: workflow_dispatch
    jobs:
      android-test:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@v4
          - name: Setup Android SDK
            uses: android-actions/setup-android@v3
          - name: Build Mirage & Helper (Android)
            run: |
              cargo build --target aarch64-linux-android --release
              cargo build -p test-helper --target aarch64-linux-android --release
          - name: Run Android Emulator
            uses: reactivecircus/android-emulator-runner@v2
            with:
              api-level: 34
              arch: arm64-v8a
              script: |
                adb push target/aarch64-linux-android/release/mirage /data/local/tmp/
                adb push target/aarch64-linux-android/release/test-helper /data/local/tmp/
                adb shell "cd /data/local/tmp && chmod +x mirage test-helper && ./mirage ..."
    ```
* **Namespace Virtualization**: Limited namespace emulation for better isolation

### Cross-Platform Compatibility
* **ARM32 Support**: Extend to 32-bit ARM for older Android devices
* **Musl vs Glibc**: Handle different C library behaviors
* **Kernel Version Compatibility**: Handle syscall variations across kernel versions

## Low Priority

### Monitoring & Debugging
* **Syscall Statistics**: Track interception rates and performance
* **Debug Logging**: Detailed syscall tracing for debugging
* **Container Metrics**: Resource usage and isolation metrics

### Documentation & Examples
* **Usage Examples**: Real-world containerization scenarios
* **Performance Benchmarks**: Compare with native execution
* **Security Documentation**: Detailed security model and boundaries
