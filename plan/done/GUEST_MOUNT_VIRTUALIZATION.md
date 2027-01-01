# Guest Mount Virtualization Plan

## Roadmap & Status

- [x] **Step 1 (Action)** — [Dynamic VFS MountStack Encapsulation](#step-1-action--dynamic-vfs-mountstack-encapsulation) *(shipped via `plan/done/VFS_OVERLAY_REDESIGN.md`)*
- [x] **Step 2 (Action)** — [VFS Dynamic Mount Primitives, Seccomp Routing & Core `mount(2)` Virtualization](#step-2-action--vfs-dynamic-mount-primitives-seccomp-routing--core-mount2-virtualization)
- [x] **Step 3 (Action)** — [`umount2(2)` Virtualization & Cross-Process Busy Detection](#step-3-action--umount22-virtualization--cross-process-busy-detection)
- [x] **Step 4 (Action)** — [Host Passthrough for Unsupported Mounts/Unmounts & Comprehensive Verification](#step-4-action--host-passthrough-for-unsupported-mountsunmounts--comprehensive-verification)

---

## Executive Summary

Mirage intercepts guest `mount(2)` and `umount2(2)` syscalls so privileged guest processes can dynamically reconfigure the virtual mount stack at runtime without host kernel privileges.

Key governing invariants:
- **Linux `CAP_SYS_ADMIN` gating (`fs/namespace.c: may_mount()`):** Both `mount(2)` and `umount2(2)` require bit `21` (`CAP_SYS_ADMIN`) in the caller's virtual effective capability set (granted automatically under `--uid 0`, empty for non-root, droppable via `capset`), returning `EPERM` otherwise.
- **`ENOSYS` fallback for modern fd-mount API:** `open_tree`, `open_tree_attr`, `move_mount`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `mount_setattr`, `statmount`, and `listmount` return `ENOSYS` so modern `util-linux` `mount(8)` (≥ 2.39) falls back cleanly to `mount(2)` instead of aborting on `EPERM`. `chroot`, `pivot_root`, `setns`, and `open_by_handle_at` remain `EPERM`.
- **Reverse-lookup mount precedence:** `MountStack` scans from most-recently pushed mount to oldest, matching Linux shadowing semantics where a newer parent mount shadows earlier sub-mounts beneath it. Every mutation clears `VFS::resolution_cache`.
- **Live `/proc` coherence:** `ProcFilesystem` synthesizes `/proc/mounts` and `/proc/*/mountinfo` directly from `MountStack`, using `Filesystem::fstype_override` so dynamically mounted `ramfs`, `sysfs`, and `devtmpfs` at custom mount points report accurate filesystem types.
- **Mode-split host passthrough (`--init` vs. non-`--init`):** In `--init` mode (self-contained container, implied by `--rootfs`), unsupported `fstype`s return `ENODEV` and non-virtual `umount2` targets return `EINVAL` — even under real host root, mounts never leak into or touch the host mount namespace. In non-`--init` mode (transparent VFS overlay), unsupported `fstype`s and non-virtual `umount2` targets translate source/target paths into `TracerScratchArea` and pass through to the host kernel, letting the kernel enforce native permissions and errors.

---

## Living Truth Table

| Operation | Inputs / State | Expected Outcome |
|-----------|---------------|------------------|
| `mount` / `umount2` | Caller lacks `CAP_SYS_ADMIN` (non-root or dropped via `capset`) | `EPERM` |
| `mount` | `NULL`/unreadable `target`, `source`, `fstype`, or `data` | `EFAULT` |
| `mount` | Empty `target` or missing `target`/`source` | `ENOENT` |
| `mount` | `MS_MGC_VAL` legacy prefix in `mountflags` | Stripped before flag dispatch |
| `mount` | `MS_PRIVATE` / `MS_SHARED` / `MS_SLAVE` / `MS_UNBINDABLE` (`\| MS_REC`) on mount point | `0` (no-op); non-mount → `EINVAL` |
| `mount` | Multiple propagation bits, or propagation combined with `MS_BIND` / `MS_MOVE` / `MS_REMOUNT` | `EINVAL` |
| `mount` | `MS_REMOUNT` (`\| MS_BIND`) with/without `MS_RDONLY` on mount point | Updates `AccessMode`, clears cache; non-mount → `EINVAL` |
| `mount` | `MS_BIND` dir→dir or file→file (`MS_RDONLY` ignored per Linux) | Clones mount/overlay-subpath/host bind inheriting source RO/RW; dir↔file mismatch → `ENOTDIR` |
| `mount` | `MS_BIND \| MS_REC` on mount with sub-mounts | Clones mount plus all active sub-mounts beneath source |
| `mount` | `MS_MOVE` valid mount to another matching node | Moves subtree (re-anchoring sub-mounts); `/` or self/descendant or non-mount → `EINVAL` |
| `mount` | `fstype = "tmpfs"` / `"ramfs"` with optional `ro`, `mode=NNNN` | `ScratchFilesystem` (with `fstype_override = Some("ramfs")` for `ramfs`) |
| `mount` | `fstype = "proc"` | `ProcFilesystem` with shared `PidMap` attached in `--init` mode |
| `mount` | `fstype = "sysfs"` / `"devtmpfs"` | `IdentityFilesystem` at `/sys`/`/dev` or `BindFilesystem` with `fstype_override` elsewhere |
| `mount` | `fstype = "overlay"` with `lowerdir=a:b[,upperdir=u,workdir=w][,ro\|rw]` | `Mount::Overlay` with Linux `lowerdir` precedence (`a` over `b`); `upperdir` without `workdir` → `EINVAL`; RO `upperdir` → `EROFS` |
| `mount` | Unsupported `fstype` (e.g. `ext4`) | `--init`: `ENODEV` (never leaks to host); non-`--init`: translates path-like `source` & `target` via scratch memory and passes through to host kernel (`EINVAL` if `target` is purely virtual) |
| `umount2` | Unknown flag bit or `MNT_EXPIRE \| (MNT_FORCE \| MNT_DETACH)` | `EINVAL` |
| `umount2` | `UMOUNT_NOFOLLOW` on symlink to mount point | `EINVAL` (without flag, follows symlink and unmounts) |
| `umount2` | Active virtual mount with sub-mounts, open FD, or any live thread's `cwd` inside target | `EBUSY` (unless `MNT_DETACH`) |
| `umount2` | `MNT_DETACH` on busy virtual mount / subtree | `0`; detaches mount and active sub-mounts |
| `umount2` | Sole `/` mount | `EBUSY` |
| `umount2` | Non-virtual target path | `--init`: `EINVAL` (never touches host mounts); non-`--init`: translates `target` via scratch memory and passes through to host kernel (`EINVAL` if purely virtual) |

---

## Step 1 (Action) — Dynamic VFS MountStack Encapsulation

Completed via `plan/done/VFS_OVERLAY_REDESIGN.md`: `MountStack` encapsulates `filesystems: Vec<Box<dyn Filesystem>>` and `ancestors: HashSet<PathBuf>` in `crates/mirage/src/tracer/vfs/mount.rs` with `push_last`, `remove_last`, and reverse-first-match lookup.

## Step 2 (Action) — VFS Dynamic Mount Primitives, Seccomp Routing & Core `mount(2)` Virtualization

- Add `Filesystem::clone_at(&self, new_mount_point: PathBuf)` and `Filesystem::fstype_override(&self) -> Option<&'static str>` across all 8 backends (`bind`, `identity`, `scratch`, `proc`, `overlay`, `shadow`, `empty`, `absent`).
- Add `OverlayFilesystem::bind_subpath` and `ScratchFilesystem::set_root_mode`.
- Add `MountStack::{has_submounts, active_submounts, remove_subtree, is_sole_root_mount}` and `VFS::{push_prepared_mount, exact_mount}`.
- Update `ProcFilesystem::describe_fs` to respect `fstype_override`.
- Route `mount` and `umount2` through `SECCOMP_TRACE_SYSCALLS` (x86_64 and aarch64); move fd-mount syscalls to `SECCOMP_ENOSYS_SYSCALLS`.
- Implement `crates/mirage/src/tracer/handle/mount.rs` handling `CAP_SYS_ADMIN`, `MS_MGC_VAL`, propagation no-ops, `MS_REMOUNT`, `MS_BIND` / `MS_REC`, `MS_MOVE`, `tmpfs` / `ramfs`, `proc`, `sysfs`, `devtmpfs`, and `overlay`.

## Step 3 (Action) — `umount2(2)` Virtualization & Cross-Process Busy Detection

- Add `ThreadAction::CompleteUmount { target, detach }` so `Hypervisor` checks busyness across *all* live threads sharing the same `VFS` (`SharedId`) before removing a mount or subtree.
- Validate `umount2` flags, `UMOUNT_NOFOLLOW`, sole-`/` protection, sub-mount/cwd/fd busyness (`EBUSY`), and `MNT_DETACH` subtree detachment.

## Step 4 (Action) — Host Passthrough for Unsupported Mounts/Unmounts & Comprehensive Verification

- In non-`--init` mode, translate path-like `source` and `target` arguments through `TracerScratchArea` for unsupported `mount(2)` `fstype`s and non-virtual `umount2(2)` targets, clearing `VFS::resolution_cache` on successful exit.
- In `--init` mode, reject unsupported `mount(2)` `fstype`s with `ENODEV` and non-virtual `umount2(2)` targets with `EINVAL` so containers never leak into host mount space.
- Add `crates/mirage/tests/e2e/mount.rs` covering `CAP_SYS_ADMIN`/`capset`, `tmpfs`/`ramfs`/`MS_BIND`/`MS_REC`/`MS_REMOUNT`/`MS_MOVE`/propagation, `proc` (`--init`)/`sysfs`/`devtmpfs`/`overlay`, `umount2` busy/detach/nofollow/passthrough, and Alpine BusyBox + host `util-linux` `mount(8)`/`umount(8)`.
- Add focused unit tests for mount option/flag parsing, `clone_at`, `MountStack` subtree helpers, `describe_fs`, and `seccomp.rs`.
