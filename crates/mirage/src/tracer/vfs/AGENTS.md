# VFS (Virtual Filesystem)

> Mirage's virtual filesystem implementation: ptrace/seccomp path resolution, mount stack shadowing, Copy-on-Write (CoW) overlays, whiteouts, and readdir remapping.

## Structure

```
vfs.rs                 # VFS struct entrypoint, FsOp, VfsMutation, ResolutionResult
vfs/
├── mount.rs           # Mount enum (Identity, Bind, Shadow, Overlay, Empty, Absent, Scratch, Proc, Cgroup2), AnchoredPath, MountStack, OverlayLayer, AccessMode
├── filesystem.rs      # Filesystem trait, VirtualOpenContext, Mount::into_filesystem, shared helpers (resolve_simple, handle_virtual_ancestor)
├── filesystem/        # Concrete Filesystem backends (one file per backend)
│   ├── absent.rs      # AbsentFilesystem (Mount::Absent, -m /path:absent)
│   ├── bind.rs        # BindFilesystem (Mount::Bind, Mount::Shadow, Mount::Scratch)
│   ├── cgroup2.rs     # Pure virtual Cgroup2Filesystem (Mount::Cgroup2, -m /sys/fs/cgroup:cgroup2)
│   ├── empty.rs       # EmptyFilesystem (Mount::Empty, -m /path:empty)
│   ├── identity.rs    # IdentityFilesystem (Mount::Identity)
│   ├── overlay.rs     # OverlayFilesystem + ResolvedOverlayLayer + resolve_layer_stack
│   ├── proc.rs        # Pure virtual ProcFilesystem (Mount::Proc, -m /proc:proc)
│   ├── scratch.rs     # ScratchFilesystem (Mount::Scratch, ephemeral RW dir)
│   └── shadow.rs      # ShadowFilesystem (Mount::Shadow, dynamic presence)
├── resolve.rs         # Path resolution logic, symlink traversal, lower/upper layer matching
├── view.rs            # VfsView<G> and VfsCaller scoped per-call wrapper over VFS
├── masking.rs         # ⚠️ Bootstrap-only backwards host→guest mapping ("here be dragons" — see module docs)
├── ops.rs             # VFS operations (CoW copy-up, rename, rmdir_virtual, commit)
├── readdir.rs         # Virtual directory reading, session tracking, inode remapping
├── cache.rs           # Resolution LRU cache and fingerprinting
├── tests.rs           # VFS unit test suite entry point (incl. overlay name encoding tests)
└── tests/             # Submodules for VFS unit and integration test suites
    ├── assault.rs     # Extreme path, depth, shadowing, and stress tests
    ├── general.rs     # Core VFS operation tests
    ├── idempotency.rs # Stat and path resolution idempotency tests
    ├── mount.rs       # MountStack and argument parsing tests
    ├── overlay.rs     # OverlayFS CoW and whiteout tests
    ├── overlay_layers.rs # Layer stack permutation tests (L, H, LL, LH, LLH, LLLLLLH, LLHLH)
    ├── resurrection.rs # Whiteout resurrection tests
    └── security.rs    # Jailbreak prevention and path traversal security tests
```

## Key Types

| Type | File | Role |
|------|------|------|
| `VFS` | `vfs.rs` | Main VFS container. Holds `mount_stack: MountStack`, resolution cache, and readdir sessions (no mutable per-caller thread state). Exposes semantic encapsulation queries (`same_mount`, `is_lower_overlay_backing`, `needs_virtual_rmdir`, `mount_id_for`, `has_cgroup2_mount`, `cgroup2_info_for`, `cgroup2_host_roots`) so callers outside `vfs/` never inspect internal markers or downcast backends. |
| `VfsView<G>` / `VfsCaller` | `view.rs` | Thin scoped wrapper (`Deref`/`DerefMut` to `VFS`) binding a `VFS` reference or guard (`&VFS`, `MutexGuard<'_, VFS>`) to per-call execution context (`VfsCaller { pid, tgid }`). Tracer handlers lock via `TracedThread::vfs_view()`; standalone/test methods on `VFS` delegate via `VfsCaller::current()`. |
| `MountStack` | `mount.rs` | Encapsulates `Vec<Mount>` and `ancestors: HashSet<PathBuf>`. Implements `push_last`, `remove_last`, `has_submounts`, `active_submounts`, `remove_subtree`, `is_sole_root_mount`, `find_mount`, and ancestor caching. |
| `Mount` | `mount.rs` | Enum representing a mount specification (`Identity`, `Bind`, `Shadow`, `Overlay`, `Empty`, `Absent`, `Scratch`, `Proc`, `Cgroup2`). Used for CLI parsing, round-trip serialization, and as the `origin` embedded in each `Filesystem`. |
| `AnchoredPath` | `mount.rs` | A host `PathBuf` paired with an optional `Arc<fs::File>` anchor for TOCTOU protection. Implements `Deref<Target=Path>`. |
| `OverlayLayer` | `mount.rs` | Individual layer in an `Overlay` mount (`Lower` = read-only, `Upper` = read-write, `Absent` = virtual whiteout barrier masking a relative sub-path in all layers below; recreatable below an `Upper`, hard-no `EROFS` above all `Upper` layers). |
| `AccessMode` | `mount.rs` | Explicit read/write permissions (`ReadOnly`, `ReadWrite`). Stored as `Option<AccessMode>` in `Mount` (`None` = default `ReadWrite`). |
| `Filesystem` | `filesystem.rs` | Trait for mountable filesystem backends. Exposes `clone_box`, `clone_at`, `fstype_override`, `statfs_f_type` (mapping `fstype_override`/backend origins via `fstype_magic` to Linux `*_MAGIC` constants), `mount_point`, `origin`, `has_writable_layer`, `resolve`, `to_os_string`, `prepare`, semantic layer queries (`has_merged_layers`, `is_lower_layer_host`, `needs_virtual_rmdir`), presence/root-unlink hooks (`is_present`, `has_dynamic_presence`, `allows_root_unlink`), plus optional virtual emulation hooks (`virtual_stat`, `virtual_readdir`, `virtual_readlink`, `virtual_open_content`, all defaulting to `None`). |
| `IdentityFilesystem` | `filesystem/identity.rs` | Wraps a `Mount::Identity` origin. Host path == guest path. |
| `BindFilesystem` | `filesystem/bind.rs` | Wraps a `Mount::Bind` origin. Maps guest prefix to a different host prefix. |
| `ScratchFilesystem` | `filesystem/scratch.rs` | Wraps a `Mount::Scratch` origin (`-m /path:scratch`). Lazily allocates an ephemeral `Arc<TempDir>` (`mirage-scratch-*` in `$TMPDIR`) in `prepare()` and deletes it when the last `VFS` clone drops. |
| `ShadowFilesystem` | `filesystem/shadow.rs` | Wraps a `Mount::Shadow` origin. Anchors on the parent dir, enables dynamic `is_present()` and `allows_root_unlink()`, and returns `ENOENT` while the host target is absent. |
| `OverlayFilesystem` | `filesystem/overlay.rs` | Wraps a `Mount::Overlay` origin. Multi-layer CoW stack using `OverlayLayerKind` natively; exposes `bind_subpath` for dynamic `MS_BIND` of interior overlay directories. |
| `EmptyFilesystem` | `filesystem/empty.rs` | Wraps a `Mount::Empty` origin (`-m /path:empty`). Purely virtual read-only empty directory with zero host backing dir (`HostBacking::Virtual`). |
| `AbsentFilesystem` | `filesystem/absent.rs` | Wraps a `Mount::Absent` origin (`-m /path:absent`, including `/:absent` root detachment). Always `is_present() == false`; returns `ENOENT` unless a present descendant activates it as a read-only virtual ancestor directory, and `EROFS` on exact-root create. |
| `Cgroup2Filesystem` | `filesystem/cgroup2.rs` | Wraps a `Mount::Cgroup2` origin (`-m /sys/fs/cgroup:cgroup2`, `CGROUP2_SUPER_MAGIC`). Backed by an ephemeral `Arc<TempDir>` (`mirage-cgroup2-*`) with seeded `cgroup.*` control files (`seed_cgroup_dir`, `collect_cgroup_control_files_for_rmdir`, `remove_cgroup_control_files`, `canonical_cgroup_rel_path`). Syncs `cgroup.procs`/`cgroup.events` via `PidMap::sync_cgroup_dir_files` (inotify-safe `write_file_if_changed`, triggered on attach/move/exit) so `systemd` scopes/slices work without touching host cgroups. |
| `ProcFilesystem` | `filesystem/proc.rs` | Wraps a `Mount::Proc` origin (`-m /proc:proc`). Purely virtual read-only `/proc` synthesizing `/proc/mounts`, `/proc/*/mountinfo` (from live `MountStack::active_filesystems()` skipping `!is_present()`), `/proc/sys/kernel/{hostname,domainname}` (via `VirtualOpenContext`), and `/proc/{self,thread-self}` (via `VfsCaller` passed through `VfsView`); safe non-PID files pass through read-only and `/proc/<pid>/fd/<n>` and `/proc/<pid>[/task/<tid>]/oom_score_adj` forward writable. When `VFS::attach_pid_map` attaches a `Shared<PidMap>` in `--init` mode, `/proc` and `/proc/<guest_pid>/task` filter out host PIDs/TIDs (keeping unreaped zombies visible), unmapped/leading-zero numeric lookups fail with `ENOENT`, and `status` (including virtual `Uid:`, `Gid:`, and `Cap*` lines), `stat`, `comm`, `cmdline`, `cgroup` (`0::<path>\n`), `fdinfo/*` (`Pid:`/`NSpid:` translation), `loginuid`, and `loadavg` are synthesized with virtual guest state at `open` time (flushing pending writable `/proc/*/comm` and `/proc/*/loginuid` opens first). Sets `ResolveContext::no_cache = true`. |
| `ResolutionResult` | `vfs.rs` | Resolved backing (`backing: HostBacking` — `Host(PathBuf)` or `Virtual(VirtualEntry)`), planned mutations, and syscall suppression flags returned by `vfs.resolve()`. Provides `try_host_path`/`try_into_host_path` (`_or(errno)`) and `Option` accessors (`host_path`, `into_host_path`, `virtual_entry`, `is_virtual`). |
| `HostBacking` | `vfs.rs` | Enum distinguishing concrete non-empty host paths (`Host(PathBuf)`) from purely logical entries with no host path (`Virtual(VirtualEntry)`). |
| `VirtualEntry` / `VirtualKind` / `VirtualStat` | `vfs.rs` | Metadata describing a host-less virtual VFS entry (`Dir`, `File`, `Symlink { target }`, mode, writable flag, optional size/inode) and its synthesized `stat`/`statx` attributes (`resolve_virtual_stat`, `resolve_virtual_readlink`, `resolve_virtual_open_content` taking `VirtualOpenContext`). |
| `VfsMutation` | `vfs.rs` | Planned host filesystem modifications (`CopyUp`, `CreateDir`, `RemoveWhiteout`). |

## Mount vs Filesystem

`Mount` is the **CLI/serialization type**: it is parsed from command-line arguments via `FromStr`, round-tripped via `to_os_string()`, and stored in `MountStack`. It owns host paths and TOCTOU anchors.

`Filesystem` is the **runtime dispatch type**: `Mount::into_filesystem()` converts a `Mount` into a `Box<dyn Filesystem>`, embedding the original `Mount` as `origin`. All concrete implementations (including `EmptyFilesystem` via `Mount::Empty`) delegate their methods to `origin`, so `origin()` reflects the post-`prepare()` canonical state.

`mount.rs` is intentionally separate from `filesystem.rs` to keep CLI-level concerns (parsing, serialization) apart from runtime-dispatch concerns (path resolution, layer enumeration).

**Encapsulation boundary:** `mod filesystem` and all concrete `*Filesystem` structs are private/internal to `vfs/`. Code outside `vfs/` (including `tracer/handle/`) only sees `Filesystem` and queries `VFS::same_mount`, `VFS::is_lower_overlay_backing`, and `VFS::needs_virtual_rmdir` — never inspecting `.wh.*` markers, downcasting concrete backends, or comparing raw trait-object pointers.

## Critical Invariants

1. **Reverse-Lookup Priority**: Mount stack lookup (`find_mount`) scans the `MountStack` from newest to oldest (`.iter().rev()`). Most recently pushed mounts shadow older ones. Backwards host→guest mapping (`vfs::masking`, bootstrap-only) scans the same way; see `masking.rs` for its "here be dragons" invariants (static mount table, round-trip closure).
2. **Side-Effect Free Resolution**: `vfs.resolve()` computes planned mutations (`VfsMutation`) without modifying disk state. Host state mutations are applied via `vfs.commit(&res.mutations)`.
3. **Symlink & Path Resolution Fidelity**: Symlinks are followed iteratively left-to-right (limit: 40 hops, no artificial component-depth cap) before applying subsequent `..` components, enforcing intermediate directory checks (`ENOTDIR`/`ENOENT`), trailing-slash directory requirements (`requires_dir` in `CacheKey`), empty-path `ENOENT`, and raw `PATH_MAX` (4096) before `cwd` joining. Terminal host `/proc/.../fd/<n>` magic links (`is_proc_fd_magic_link` on the resolved `host_path`) are never expanded via `readlink` (avoiding pseudo-targets like `pipe:[...]`); `needs_upgrade` re-resolves them with the true `op` for mount-writability checks and `resolve_with_flags` enforces `RESOLVE_NO_MAGICLINKS`. `ResolutionResult.guest_path` is always the canonical resolved guest path. Symlinks must never escape mount roots or break out of virtualized paths (`ELOOP` / `EPERM`).
4. **Symlink Payloads Are Guest-Namespace**: `symlink`/`symlinkat` stores the target payload verbatim (guest path). VFS resolution and `readlink` therefore interpret payloads as guest-namespace strings (relative targets resolve against the link's guest parent; absolute targets are guest paths) — never backwards-resolved from host paths. `vfs::masking` (bootstrap-only backwards mapping: guest cwd, inherited FDs) lives in `masking.rs`, re-exported as `pub(in crate::tracer)` free functions; everywhere else guest paths are tracked forward (`fd_paths` at open/dup/creat, `exe_guest_path` at exec).
5. **Whiteout, Opaque Directory, & Staging Semantics**: Lower layer deletion creates `.wh.<name>` (or hashed `.wh..wh.h.<16-hex>` containing the raw name bytes for 252–255 byte `NAME_MAX` names or `.wh..opq`/`.wh.h.*`) in upper; literal guest filenames starting with `.wh.` or `.mirage_` are escaped as `.mirage_e.<name>` in overlay layers. Atomic upper operations stage in-directory via fixed-length `.mirage_s.<16-hex>` (never `ENAMETOOLONG`, never `EXDEV`). Non-creating writes (`Intent::Write`) on whiteouted names return `ENOENT`; creating syscalls (`Intent::Create`, `Intent::Mkdir`) never pre-create files/dirs before the kernel runs and instead apply `PostSyscallMutation` (`MarkOpaque`, `RemoveWhiteout`, `CreateWhiteout`) only after the host syscall succeeds. `DeleteFile` vs `DeleteDir` validate file type and merged emptiness (honoring frozen-layer whiteouts/opaque markers) before deleting inner whiteouts or writing any whiteout. Markers are honored at **any depth**, including frozen layers from previous sessions. `VFS::rename_with_flags` validates flags (`RENAME_NOREPLACE`, `RENAME_EXCHANGE`, rejecting `RENAME_WHITEOUT`/invalid combos with `EINVAL`), source existence, self/same-inode no-ops, RO mounts (`EROFS`), mount boundaries (`EXDEV`), file-vs-dir compatibility (`ENOTDIR`/`EISDIR`), merged target emptiness (`ENOTEMPTY`), and ancestor cycles (`EINVAL`) strictly before any disk mutation, materializes merged overlay directories preserving symlinks/FIFOs/sockets/modes/timestamps/xattrs with `.wh..wh..opq`, and returns canonical `(old, new)` paths so `handle::rename` updates tracked `cwd` and `fd_paths`.
6. **Segment Rule (all overlay precedence)**: Each upper captures the contiguous run of read-only layers directly beneath it until the next upper (0+ lowers) and is the CoW (copy-up) target for that segment. Reads shadow top-down across *all* layers — including **non-top uppers** (a file in a live non-top upper is writable in place; the resolve walk checks the top upper's subtree first, then every other layer top→bottom). A read-only layer with no live upper above it is *uncaptured*: writes EROFS. See `doc/Overlay Filesystem.md` for the full layer-combination table.
7. **Access mode = layer kind**: `freeze`/`thaw`/`mode` reclassify `Upper↔Lower` — nothing else changes, so the kind-driven resolve composes with any layer combination. Setting the mode a layer/mount already has is a no-op. Mode flips change no host mtimes: cached resolutions (incl. copy-up plans) go stale — use `VFS::freeze_mount`/`thaw_mount`/`set_mount_mode` (cache-safe) or clear the cache after raw `Filesystem::mode` calls.
8. **TOCTOU Anchor Protection**: Every `AnchoredPath` opens an `O_PATH | O_CLOEXEC` file descriptor at `prepare()` time (safe on FIFOs, sockets, and `0000` files without blocking). `validate_anchor()` compares `fstat(anchor_fd)` `(dev, ino)` against current `symlink_metadata(host_path)` to detect host path substitution between registration and use.
9. **`Filesystem::mount_point` is immutable**: A filesystem's mount point is fixed at construction time. Relative-path resolution during `push_mount` uses `Mount::set_mount_point` (internal, `pub(super)`) before `into_filesystem()` is called; the trait exposes no setter.
10. **CoW Copy-Up Fidelity, Hard-Link Index, Inode Stability & Shadowed Mounts**: `VfsMutation::CopyUp` handles regular files (including 0-byte `0000`), symlinks, FIFOs, sockets, and device nodes, preserving xattrs and timestamps before tightening permissions; `CreateDir` preserves lower directory modes (incl. `0555`, sticky, setgid), timestamps, and xattrs (`with_writable_dir` relaxes restrictive copied-up parent dirs momentarily during atomic staging). Copy-up aliases `(upper_dev, upper_ino) -> guest_ino` in `inode_map` for `st_ino` stability and tracks `(upper_root, lower_dev, lower_ino) -> upper_host` in `lower_copyup_index` for `nlink > 1` hard-link preservation (`overlayfs index=on` parity). `MountStack::active_filesystems` filters shadowed older mounts from `ancestors`, `is_ancestor_of_mount`, `has_writable_mount_below`, and `readdir` (which emits real `d_type`/`d_ino` for direct child file bind mounts). Unmounted virtual ancestors never synthesize host paths outside mounts (`EROFS` on writes, `EEXIST` on `mkdir`, `EBUSY` on deletes), and virtual-ancestor `mkdir` inside a mount is gated on the capturing parent mount's writability.
11. **ResolutionCache Coherency**: `ResolutionFingerprint` stores deduplicated directory-level and target `Option<FileStamp { dev, ino, size, nlink, ctime, ctime_nsec, mtime, mtime_nsec, mode }>` entries (so non-existence is `None`, never colliding with Unix epoch `0.0`), records negative (`None`) stamps for absent upper candidates, whiteouts, and opaque markers (catching external creation even within a single coarse-tick FS timestamp window), rejects empty fingerprints (never caching un-fingerprinted lookups/virtual ancestors), and invalidates unconditionally via epoch bump on `push_mount`, `commit`/`commit_post` (even on partial failure), `rename_with_flags`, `rmdir_virtual`, and suppressed mutating syscalls.
12. **Readdir Buffer Floor**: Always return `EINVAL` if the user buffer is too small to fit a single directory entry (prevents infinite loops in standard tools).
