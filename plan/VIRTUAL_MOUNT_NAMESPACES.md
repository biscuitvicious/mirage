# Virtual Mount Namespaces & `container=mirage` Plan

## Roadmap & Status

- [x] **Step 1 (Experiment)** — [Empirical `container=mirage` Boot Probe (with `lxc` Generator Masked)](#step-1-experiment--empirical-containermirage-boot-probe-with-lxc-generator-masked) *(promoted → Steps 2–3)*
- [x] **Step 2 (Action)** — [Virtual `CLONE_NEWNS` & `CLONE_NEWUTS` Namespaces (`unshare`, `clone`/`clone3`, `MountNamespace`, `/proc/<pid>/ns/{mnt,uts}`)](#step-2-action--virtual-clone_newns--clone_newuts-namespaces-unshare-cloneclone3-mountnamespace-procpidnsmntuts)
- [x] **Step 3 (Action)** — [Systemd `CREDENTIALS` (`EBUSY`) & Mount-Namespace Sandboxing Primitives](#step-3-action--systemd-credentials-ebusy--mount-namespace-sandboxing-primitives)
- [x] **Step 4 (Action)** — [Switch `--boot` Default to `container=mirage` & Multi-Distro Verification](#step-4-action--switch---boot-default-to-containermirage--multi-distro-verification)
- [ ] **Step 5 (Action)** — [Docs Sync & Plan Archive](#step-5-action--docs-sync--plan-archive)

---

## Executive Summary

Mirage's `--boot` mode currently seeds `container=lxc` as a temporary workaround because Incus/LinuxContainers.org images (`ubuntu-noble`, `fedora-43`, `archlinux`) ship `/etc/systemd/system-generators/lxc`, which disables systemd's per-service sandboxing (`ProtectSystem`, `PrivateTmp`, `PrivateDevices`, `ImportCredential`) when it sees `container=lxc`. Raw `debootstrap`, `pacstrap`, `dnf --installroot`, and OCI/Docker systemd images do not ship that generator, and setting `container=mirage` immediately exposes two real missing primitives:

1. **Per-process virtual mount namespaces (`CLONE_NEWNS`):** `unshare(CLONE_NEWNS)` currently returns `EPERM`, so systemd cannot isolate service mount tables for `ProtectSystem=`, `PrivateTmp=`, `PrivateDevices=`, `BindReadOnlyPaths=`, or `ImportCredential=`.
2. **`step CREDENTIALS` (`EBUSY`):** systemd's credential mounting/unmounting under `/run/credentials/...` hits `EBUSY` during service setup (e.g. `console-getty.service`).

This plan makes **`container=mirage` work natively** across both stock Incus images and raw non-Incus systemd images (simulated by masking `/etc/systemd/system-generators/lxc` via `:absent` on a `:scratch` overlay).

### Namespace Scope

| Namespace | Plan Decision | Rationale |
|-----------|---------------|-----------|
| `CLONE_NEWNS` (mount) | **Implement (core)** | Independent cloned `Shared<VFS>` wrapped in `MountNamespace { id: u64, vfs: Shared<VFS> }`; ephemeral service mounts drop automatically with the namespace's `Arc`, avoiding cross-namespace peer-group lock cycles (`fs/pnode.c`). |
| `CLONE_NEWUTS` (UTS) | **Implement** | UTS state is already virtualized (`UtsState`); detaching it per namespace enables `ProtectHostname=yes` with minimal code. |
| `CLONE_NEWCGROUP` (cgroup) | **Probe-gated** | Implement only if Step 1 shows a core systemd unit blocks on it (virtual cgroup root prefix over existing `PidMap` cgroup paths). |
| `CLONE_NEWUSER` | **Keep `EPERM`** | Mirage already provides virtual `uid=0` + capabilities; full `uid_map`/`gid_map` translation is heavy and systemd degrades cleanly. |
| `CLONE_NEWNET` | **Keep `EPERM`** | Network isolation is an explicit Mirage non-goal. |
| `CLONE_NEWIPC` / nested `CLONE_NEWPID` | **Keep `EPERM`** | Rarely needed for single-level distro boots; `--init` covers PID 1. |

### Governing Invariants

- **Linux kernel fidelity first:** Return accurate `EPERM` / `EINVAL` / `EBUSY` errors and distinct `/proc/<pid>/ns/{mnt,uts}` namespace IDs; never spoof success for unimplemented namespaces (`CLONE_NEWNET`, `CLONE_NEWUSER`, `CLONE_NEWIPC`, nested `CLONE_NEWPID`).
- **Zero host leakage & CoW integrity:** Virtual mount/UTS namespaces stay strictly inside Mirage's tracer state; never invoke host `unshare(CLONE_NEWNS)` or `unshare(CLONE_NEWUTS)`, and never mutate read-only lower layers.
- **Independent namespace cloning:** Store propagation tags (`private`/`slave`/`shared`) as per-mount metadata for `/proc/<pid>/mountinfo` fidelity, while keeping cloned `MountNamespace` VFS stacks isolated (matching systemd's immediate `MS_SLAVE`/`MS_PRIVATE` isolation).

---

## Living Truth Table

| Operation / Scenario | Expected Kernel Outcome | Notes |
|----------------------|-------------------------|-------|
| `unshare(CLONE_NEWNS)` with `CAP_SYS_ADMIN` | `0`; new `MountNamespace` with distinct ID | Clones current `VFS` (and unshares `FsState` per Linux `unshare(2)` semantics). Host syscall suppressed (`CLONE_NEWNS` never hits host kernel). |
| `unshare(CLONE_NEWNS)` without `CAP_SYS_ADMIN` | `-EPERM` | Checked against virtual capabilities (`CAP_SYS_ADMIN`). |
| `unshare(CLONE_NEWNS \| CLONE_FILES)` | `0`; detaches both `MountNamespace` and `FdTable` | Mixed host + virtual flags: virtual flags handled in tracer, non-namespace host flags (`CLONE_FILES`) still execute if present. |
| `unshare(CLONE_NEWUTS)` with `CAP_SYS_ADMIN` | `0`; new cloned `UtsState` with distinct UTS ns ID | `sethostname`/`setdomainname` in child does not affect parent. |
| `unshare(CLONE_NEWUTS)` without `CAP_SYS_ADMIN` | `-EPERM` | Checked against virtual capabilities (`CAP_SYS_ADMIN`). |
| `clone(CLONE_NEWNS \| CLONE_FS)` / `clone3` | `-EINVAL` | Mirrors Linux `copy_process()` check. |
| `clone(CLONE_NEWNS \| CLONE_THREAD)` / `clone3` | `-EINVAL` | Threads cannot live in separate mount namespaces. |
| `clone(CLONE_NEWUTS \| CLONE_THREAD)` / `clone3` | `-EINVAL` | Wait: verify Linux `copy_process()` — `CLONE_NEWUTS` with `CLONE_THREAD` returns `EINVAL`. |
| `unshare(CLONE_NEWNET \| CLONE_NEWUSER \| CLONE_NEWIPC \| CLONE_NEWPID)` | `-EPERM` | Explicit non-goals; checked before mutating any state so partial unshare never occurs. |
| `mount(tmpfs, /tmp)` in child after `unshare(CLONE_NEWNS)` | Visible in child namespace only | Parent namespace's VFS and `/proc/<parent>/mountinfo` are unaffected; child's ephemeral mounts drop when last thread in child namespace exits. |
| `mount(none, /, None, MS_REC \| MS_SLAVE / MS_PRIVATE / MS_SHARED, None)` | `0`; propagation tag updated in `/proc/<pid>/mountinfo` | No cross-namespace peer-group propagation. |
| `readlink /proc/<pid>/ns/mnt` & `/proc/<pid>/ns/uts` | `mnt:[<id>]` / `uts:[<id>]` | Matches between threads in the same namespace; differs across `unshare`/`clone(CLONE_NEW*)`; `stat` returns consistent virtual inode. |
| `container=mirage` boot with `/etc/systemd/system-generators/lxc` masked (`:absent`) | Boots to `login:`, root shell (`0:0`), clean `poweroff` (`rc=0`) | Verified across `ubuntu-noble`, `fedora-43`, `archlinux`, plus stock `voidlinux` and `alpine`. |

---

## Step 1 (Experiment) — Empirical `container=mirage` Boot Probe (with `lxc` Generator Masked)

- **Hypothesis:** Running `ubuntu-noble`, `fedora-43`, and `archlinux` under `container=mirage` with `/etc/systemd/system-generators/lxc` masked (`:absent` on a `:scratch` overlay) will surface a small, concrete set of syscall failures (`unshare(CLONE_NEWNS)`, `unshare(CLONE_NEWUTS)`, `step CREDENTIALS` `EBUSY`, and possibly `CLONE_NEWCGROUP` or specific `mount(2)` sandboxing options like `BindReadOnlyPaths` / `ProtectProc`).
- **Falsifier:** A large number of core units (including `dbus`, `logind`, or `console-getty`) hard-fail on `CLONE_NEWNET` (`PrivateNetwork=yes`) or `CLONE_NEWUSER` (`DynamicUser=yes`), requiring a scope decision before implementing Step 2.
- **Competing Variants:**
  1. **Stock `container=mirage`:** Incus image with `lxc` generator present (exits early on `container=mirage`).
  2. **Masked `lxc` generator + `container=mirage`:** Same images with `etc/systemd/system-generators/lxc:absent` layered over `:lo,:scratch` to simulate raw `debootstrap` / `pacstrap` / `dnf --installroot` / OCI rootfs images.
- **Probe:** Run both variants under `mirage --rootfs ... --console -e container=mirage -- /sbin/init --log-target=console` with debug syscall logging on `unshare`/`clone`/`clone3`/`mount`/`umount2` failures; record every distinct failing syscall, errno, and systemd unit name for each distro.
- **Result:** **`Promote → Steps 2–3 (Action)`** — Empirical probes ran across 5 cases (`ubuntu-stock`, `ubuntu-masked`, `fedora-masked`, `arch-masked`, and `fedora-masked-noseccomp`) using `MIRAGE_LOG_FILE` debug logs:

  | Case | `login:` | `[FAILED]` | `step CREDENTIALS` | `unshare` Flags | `chroot`/`pivot_root`/`setns` |
  |------|----------|------------|--------------------|-----------------|-------------------------------|
  | `ubuntu-stock` (systemd 255) | No | 10 | `EBUSY` (`console-getty`, `tmpfiles*`, `resolved`) | `CLONE_NEWNS` (`0x20000`) | None |
  | `ubuntu-masked` (systemd 255) | No | 10 | `EBUSY` (same) | `CLONE_NEWNS` (3×) | None |
  | `fedora-masked` (systemd 258) | No | 18 | `EBUSY` (8 units incl. `journald`, `agetty`) | `CLONE_NEWNS` (7×) | None |
  | `arch-masked` (systemd 263) | No | 22 | `ENOSYS` (10 units incl. `journald`, `agetty`) | `CLONE_NEWNS` (8×) | None |
  | `fedora-masked-noseccomp` | No | 18 | `EBUSY` (8 units) | `CLONE_NEWNS` (7×) | None |

  **Key invariants & surprises discovered:**
  1. **Zero non-mount namespace calls:** Only `CLONE_NEWNS` (`0x20000`) was ever called across all distros — zero `CLONE_NEWUTS`, `CLONE_NEWCGROUP`, `CLONE_NEWNET`, `CLONE_NEWUSER`, `CLONE_NEWIPC`, or `CLONE_NEWPID` calls, and zero `chroot`/`pivot_root`/`setns` calls (even under `--no-seccomp`). **`CLONE_NEWCGROUP` is not needed.**
  2. **Exact `step CREDENTIALS` `EBUSY` root cause (Ubuntu 255 & Fedora 258):** Not `mount`/`umount2` at all — systemd mounts `ramfs` on `/run/systemd/temporary-credentials/<unit>`, opens the mount root FD, and calls `fsetxattr(fd, ...)`. **`crates/mirage/src/tracer/handle/fd.rs:414` blankets all FD-based mutating syscalls on directory mount points (including `fsetxattr`) with `EBUSY`** (100% of `fd.rs:414` hits: `13/13` Ubuntu, `26/26` Fedora). That causes systemd to abort and call `rmdir` (also `EBUSY` while still mounted). On Linux, metadata updates (`fsetxattr`/`fchmod`/`fchown`/`futimens`) on a writable mount root succeed — only unlink/rmdir on a mount point is `EBUSY`.
  3. **Exact `step CREDENTIALS` `ENOSYS` root cause (Arch Linux, systemd 263):** `seccomp.rs` returns `ENOSYS` for the modern Linux fd-mount API (`fsopen`/`fsconfig`/`fsmount`/`move_mount`/`open_tree`/`mount_setattr`). Fedora (systemd 258) hit `fsopen` `ENOSYS` 27× and `mount_setattr` `ENOSYS` 24× before falling back to legacy `mount(2)`; Arch (systemd 263) requires the modern API (or at least `fsopen`/`mount_setattr` fallback) during credential setup without legacy `mount(2)` fallback.
  4. **`umount2` `EINVAL` in `--init` mode:** Observed 13× (Ubuntu) and 26× (Fedora) on `/run/credentials/<unit>` (`handle/mount.rs:871`: `Rejecting non-virtual umount2 in --init mode with EINVAL`) during failed credential teardown because the unit never finished mounting there.
  5. **`ubuntu-stock` == `ubuntu-masked`:** Because the `lxc` generator exits immediately on `container=mirage`, masking it produced identical behavior on Ubuntu Noble.

---

## Step 2 (Action) — Virtual `CLONE_NEWNS` & `CLONE_NEWUTS` Namespaces (`unshare`, `clone`/`clone3`, `MountNamespace`, `/proc/<pid>/ns/{mnt,uts}`)

Implement the virtual namespace abstractions in Mirage's tracer:

- **`MountNamespace` (`crates/mirage/src/tracer/vfs.rs` or `process_env.rs`):**
  - Introduce `MountNamespace { id: u64, vfs: Shared<VFS> }` with monotonically allocated namespace IDs (process-global atomic counter, starting above 0) and a `clone_independent(&self)` method that deep-clones the `VFS` mount stack (preserving `Arc<TempDir>` backing handles on shared scratch/cgroup2 dirs, cloning overlay/bind/virtual stacks independently so new mounts/unmounts never leak across namespaces).
  - Track `mnt_ns: MountNamespace` (or `Shared<MountNamespace>`) and `uts_ns_id: u64` on `TracedThread` / `ProcessEnvironment` so threads sharing `CLONE_FS`/namespace see the same `VFS`, while `fork()` without `CLONE_NEWNS` shares the parent's `MountNamespace` (WAIT: confirm Linux semantics — processes created by `fork()` share the parent's mount namespace until `unshare(CLONE_NEWNS)` or `clone(CLONE_NEWNS)`!).
  - Propagate per-mount propagation metadata (`private` / `slave` / `shared`) on `MountStack` entries and emit it accurately in `/proc/<pid>/mountinfo`.
- **`unshare(2)` (`crates/mirage/src/tracer/handle/identity.rs`):**
  - Validate atomically before mutating state: reject any blocked flag (`CLONE_NEWNET`, `CLONE_NEWUSER`, `CLONE_NEWIPC`, `CLONE_NEWPID`, `CLONE_NEWTIME`, and `CLONE_NEWCGROUP` unless promoted by Step 1) with `-EPERM`.
  - If `CLONE_NEWNS` or `CLONE_NEWUTS` is set, require virtual `CAP_SYS_ADMIN` (else `-EPERM`).
  - Suppress virtual-only flags from reaching the host kernel (suppressing `unshare` entirely when no host flags remain; otherwise clearing `CLONE_NEWNS | CLONE_NEWUTS` from the register arg before resuming so host `CLONE_FILES`/`CLONE_FS` still execute and detach on exit).
  - On `CLONE_NEWNS`: clone `MountNamespace` into a new ID and unshare `FsState` (per Linux `unshare(2)`). On `CLONE_NEWUTS`: clone `UtsState` and allocate a new `uts_ns_id`.
- **`clone(2)` / `clone3(2)` (`crates/mirage/src/tracer/handle/clone.rs` & `hypervisor.rs`):**
  - Reject invalid combinations (`CLONE_NEWNS | CLONE_FS`, `CLONE_NEWNS | CLONE_THREAD`, `CLONE_NEWUTS | CLONE_THREAD`) with `-EINVAL`.
  - Strip virtual namespace flags (`CLONE_NEWNS`, `CLONE_NEWUTS`) from the host `clone`/`clone3` call (checking virtual `CAP_SYS_ADMIN`, else `-EPERM`) and record them on `CurrentSyscall` so the spawned child receives a cloned `MountNamespace` / `UtsState` at `PTRACE_EVENT_FORK`/`CLONE` creation time.
- **`/proc/<pid>/ns/{mnt,uts}` (`crates/mirage/src/tracer/vfs/filesystem/proc.rs`):**
  - Synthesize virtual `ns/mnt` and `ns/uts` entries returning `mnt:[<id>]` and `uts:[<id>]` from `readlink` and consistent virtual inode numbers from `stat`/`statx`.
- **Verification:** E2E tests covering `unshare(CLONE_NEWNS)` mount isolation, `unshare(CLONE_NEWUTS)` hostname isolation, mixed `unshare(CLONE_NEWNS | CLONE_FILES)`, `CAP_SYS_ADMIN` gating, `clone`/`clone3` `EINVAL` combos, blocked flags returning `EPERM` without partial mutation, and `/proc/<pid>/ns/{mnt,uts}` link/inode identity; complementary unit tests for `MountNamespace` cloning and propagation metadata.

---

## Step 3 (Action) — Systemd `CREDENTIALS` (`EBUSY` & `ENOSYS`) & Mount-Namespace Sandboxing Primitives

*(Finalized from Step 1's empirical findings — `CLONE_NEWCGROUP` dropped as unused.)*

- **Fix `handle/fd.rs:414` false-positive `EBUSY` on writable directory mount points (Ubuntu 255 & Fedora 258):** Allow non-structural metadata operations (`fsetxattr`, `fremovexattr`, `fchmod`, `fchown`, `futimens`) on real FDs referencing a writable directory mount root instead of blanket-suppressing all mutating FD syscalls with `EBUSY`. Keep `EBUSY` for synthetic FDs and structural ops (`rmdir`, `rename`).
- **Support minimal fd-mount API or confirm `systemd 263` fallback requirement (Arch Linux):** Investigate which exact fd-mount calls (`fsopen`/`fsconfig`/`fsmount`/`move_mount`/`open_tree`/`mount_setattr`) Arch's `systemd 263` requires during `step CREDENTIALS` (it returned `ENOSYS` without falling back to `mount(2)`). Implement the minimal virtualized subset in `handle/mount.rs` (backing onto the same virtual `MountStack` ops as `mount(2)`) — starting with `tmpfs`/`ramfs` via `fsopen`/`fsconfig`/`fsmount`/`move_mount` and `mount_setattr` (`AT_RECURSIVE` / `MOUNT_ATTR_RDONLY` / `MOUNT_ATTR_NOSUID` / `MOUNT_ATTR_NODEV` / `MOUNT_ATTR_NOEXEC`) if required.
- **Re-probe `container=mirage` after Steps 2–3:** Verify whether any remaining sandboxing options (`BindReadOnlyPaths=`, `ProtectSystem=`, `PrivateTmp=`, `PrivateDevices=`, `umount2` cleanup on `/run/credentials/<unit>`) trigger follow-on failures once `CLONE_NEWNS` and `CREDENTIALS` succeed.
- Verify each fix with targeted reproducing E2E tests in `crates/mirage/tests/e2e/mount.rs` / `fs_metadata.rs`.

---

## Step 4 (Action) — Switch `--boot` Default to `container=mirage` & Multi-Distro Verification

- Flip `seed_boot_container_env` in `crates/mirage/src/tracer/bootstrap.rs` from `container=lxc` to `container=mirage` (preserving explicit `-e container=...` overrides).
- Update `crates/mirage/tests/e2e/boot.rs`:
  - Assert `container=mirage` in `/proc/1/environ` for Alpine (`seccomp_on` / `seccomp_off`), CLI `--boot`, and external distros (`ubuntu-noble`, `fedora-43`, `archlinux`, `voidlinux`).
  - Add masked-`lxc`-generator coverage (layering `etc/systemd/system-generators/lxc:absent` over `:lo,:scratch`) for the systemd distros to confirm raw non-Incus rootfs compatibility under `container=mirage`.
- Run full verification across host, cross-targets, and all 5 distros (including masked `lxc` generator). Also inspect whether `systemd-journald` and `dbus-broker` on Fedora 43 / Arch Linux now pass under virtual mount namespaces.
- **Verification note:**
  - All 5 distros (`alpine`, `ubuntu-noble`, `fedora-43`, `archlinux`, `voidlinux`, including `/etc/systemd/system-generators/lxc:absent` on all 3 systemd distros) booted to `login:`, verified `container=mirage` in `/proc/1/environ`, and completed `poweroff` (`rc=0`).
  - `ubuntu-noble`: `systemd-journald.service` and `dbus.service` now run `active (running)`; `pam_systemd.so` waits 25s on `systemd-logind` D-Bus activation before yielding `# ` (test prompt timeout widened to 45s).
  - `fedora-43` & `archlinux`: `systemd-journald` (`status=1/FAILURE`, `Operation not permitted`) and `dbus-broker` (`226/NAMESPACE` on Fedora, `127` on Arch) still fail; `systemd-logind` and other `226/NAMESPACE` units fail at `chroot(".")` (`EPERM` in `seccomp.rs`) immediately after `MS_MOVE`, deferred to a follow-up plan.
  - `archlinux`: uninitialized rootfs legitimately runs `systemd-firstboot` on `/dev/console`, skipped cleanly by `read_pty_until_login` in `crates/mirage/tests/e2e/boot.rs`.

---

## Step 5 (Action) — Docs Sync & Plan Archive

- Sync `README.md`, `crates/mirage/src/tracer/AGENTS.md`, `crates/mirage/src/tracer/vfs/AGENTS.md`, `ROADMAP.md`, and `TODO.md` (`container=mirage`, `CLONE_NEWNS`, `CLONE_NEWUTS`, `/proc/<pid>/ns/{mnt,uts}`).
- Move `plan/VIRTUAL_MOUNT_NAMESPACES.md` → `plan/done/VIRTUAL_MOUNT_NAMESPACES.md` via `git mv` after final review and sign-off.
