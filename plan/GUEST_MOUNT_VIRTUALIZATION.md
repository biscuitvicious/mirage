# Guest Mount Virtualization Plan

## TODO List
- [x] **Phase 1: Dynamic VFS Mount Stack Mutations & MountStack Encapsulation** — Shipped in `src/tracer/vfs/mount.rs` via `plan/done/VFS_OVERLAY_REDESIGN.md`.
- [ ] **Phase 2: `mount` Syscall Interception** — Parse `MS_BIND`, `proc`, `sysfs`, and `tmpfs` requests and mutate the stack.
- [ ] **Phase 3: `umount2` Syscall Interception** — Resolve target and pop the corresponding `MountEntry`.
- [ ] **Phase 4: Host Passthrough for Raw Mounts** — Implement target/source path translation and raw syscall passthrough for unsupported filesystems.

---

## 1. Executive Summary
Mirage intercepts guest `mount` and `umount2` syscalls to allow the child system (e.g., a setup script or shell) to dynamically reconfigure the virtual mount stack at runtime. 

Because the hypervisor processes tracee events synchronously in a single-threaded loop, the `VFS` state can be mutated directly without atomic locks or concurrency primitives. The only synchronization required across threads is flushing the VFS path resolution cache.

### 1.1 Mount Precedence & Shadowing Semantics
VFS path resolution follows a strict **reverse-lookup first-match** rule:
* The resolution engine scans the mount list from most-recently mounted (the end of the list) to least-recently mounted (the beginning of the list).
* The first mount point in reverse traversal that matches as a prefix to the guest path is selected as the winning mount.
* This is semantically superior to a simple "longest prefix wins" model because it enables a newer parent mount (e.g., a temporary root pivot at `/`) to correctly overlay and shadow all pre-existing sub-mounts beneath it (such as `/usr`), aligning precisely with Linux filesystem mount behavior.

## 2. Analysis of Virtualizable Mount Types
Not all mount operations can or should be virtualized by Mirage. The mount spectrum breaks down into three categories:

### A. Fully Virtualizable (Supported)
1. **Bind Mounts (`MS_BIND`)**: `mount("/tmp", "/var/tmp", NULL, MS_BIND, NULL)`
   - *Action:* Resolve the source to a host path, then push a new `MountEntry` to `vfs.mounts`.
2. **`proc`**: `mount("proc", "/proc", "proc", ...)`
   - *Action:* Push a `MountEntry` mapping the guest `/proc` to the host `/proc` (or our virtualized proc).
3. **`sysfs` / `devtmpfs`**: `mount("sys", "/sys", "sysfs", ...)`
   - *Action:* Map directly to the host `/sys` or `/dev`.
4. **`tmpfs`**: `mount("tmpfs", "/tmp", "tmpfs", ...)`
   - *Action:* Create a real temporary directory on the host (e.g., `/tmp/mirage-tmpfs-<uuid>`) and push a new `MountEntry` binding it to the guest path. This correctly simulates an in-memory ephemeral filesystem to the guest.

### B. The Breaking Point: Block Devices
- **Raw Filesystems (`ext4`, `fat32`, etc.)**: `mount("/dev/sda1", "/mnt", "ext4", ...)`
  - *Abstraction Break:* Mirage operates purely on path strings and VFS nodes in userspace. It cannot interpret raw block devices or parse `ext4` filesystem superblocks.
  - *Impact:* Is this prohibitive? **No.** It is entirely standard for unprivileged container runtimes (like `proot`, or rootless `Docker` without `--privileged`) to reject block device mounts. 
  - *Action:* Mirage will simply return `-EPERM` or `-EINVAL` if a filesystem type other than `proc`, `sysfs`, `tmpfs`, `devtmpfs`, or `bind` is requested.

## 3. Implementation Plan

### Phase 1: Dynamic VFS Mount Stack Mutations & MountStack Encapsulation
Refactor VFS mount tracking into a dedicated `MountStack` struct to delegate mount management and keep `VFS` modular:
1. Introduce the `MountStack` struct in `src/tracer/vfs/mount.rs` to encapsulate the list of mounts (`Vec<MountEntry>`) and the ancestor cache (`HashSet<PathBuf>`).
2. Implement operations on `MountStack`:
   - `push_last(entry)`: Appends a `MountEntry` to the stack and inserts its parent directories into the ancestor cache.
   - `remove_last(guest_mount_point: AsRef<Path>)`: Walks the stack in reverse to locate the most recently added mount targeting `guest_mount_point`, removes it, and rebuilds the ancestor cache from the remaining entries.
3. Expose `pub mount_stack: MountStack` on the `VFS` struct (replacing `mounts` and `mount_ancestors`).
4. Delegate path-matching functions (like `find_mount_stack`, `is_path_mount_point`, and `is_ancestor_of_mount` taking `AsRef<Path>`) to `MountStack`.
5. Ensure any mutations on `VFS.mount_stack` trigger a VFS-level `self.resolution_cache.clear()` to invalidate stale path resolution lookups.

### Phase 2: `mount` Syscall Interception
1. Update `src/tracer/handle/mod.rs` to route `mount` to a new `handle_mount` module.
2. Read the 5 arguments: `source`, `target`, `fstype`, `mountflags`, `data` from tracee memory.
3. Validate that the target path's parent directory exists in the guest VFS view (and standard Linux strictness: the target directory itself must also exist). If either is missing, return `-ENOENT`.
4. If `mountflags & MS_BIND`:
   - Resolve `source` via `thread.vfs.resolve()`.
   - Call `thread.vfs.push_mount(target, resolved_host_path)`.
5. If `fstype` == `tmpfs`, `proc`, `sysfs`, or `devtmpfs`:
   - Handle synthetic mounting (e.g., creating a host tmp dir for `tmpfs`).
6. Else (unsupported/raw filesystems like `ext4` or `xfs`):
   - Do NOT reject with `EPERM`. Instead, resolve `source` and `target` to their host paths.
   - Rewrite the register arguments in the tracee using `TracerScratchArea` to pass the resolved host paths.
   - Allow the syscall to pass through to the host kernel, letting the kernel determine if the process has native permissions to execute the mount.

### Phase 3: `umount2` Syscall Interception
1. Read `target` string.
2. Find the last matching mount in `vfs.mounts` where `guest_mount_point_path == target`.
3. If found:
   - Remove it and clear the cache.
4. If not found:
   - Resolve `target` to its host path.
   - Rewrite the register argument in the tracee using `TracerScratchArea`.
   - Allow the `umount2` syscall to pass through to the host kernel.

### Phase 4: Host Passthrough for Raw Mounts
- Implement path rewriting (source and target) for passthrough mounts to ensure that any kernel-level mounts are correctly anchored inside the host jail.
- Implement path rewriting (target) for `umount2` passthrough to ensure host mounts can be cleanly unmounted by privileged tracees.
- Note: Since dynamic mounts change runtime state, tools like `df` or `findmnt` will expect to see them in `/proc/mounts`. This relies entirely on the `done/PID_VIRTUALIZATION.md` content-filtering phase. Until `/proc` virtualization is implemented, dynamic mounts will work correctly logically but remain invisible to `df`.
