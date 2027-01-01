# Bootable Linux Rootfs Plan

## Roadmap & Status

- [x] **Step 1 (Action)** — [Virtual Console / PTY Bridge, `devpts` Mount & Library PTY API](#step-1-action--virtual-console--pty-bridge-devpts-mount--library-pty-api)
- [x] **Step 2 (Action)** — [`reboot(2)` Interception, Clean Shutdown & PID 1 Signal Immunity](#step-2-action--reboot2-interception-clean-shutdown--pid-1-signal-immunity)
- [x] **Step 3 (Action)** — [`statfs`/`fstatfs` `f_type` Synthesis & Minimal Container `/dev` Layout](#step-3-action--statfsfstatfs-f_type-synthesis--minimal-container-dev-layout)
- [x] **Step 4 (Experiment)** — [Boot Real Alpine Linux (OpenRC + BusyBox `/sbin/init`) into Root Login Shell](#step-4-experiment--boot-real-alpine-linux-openrc--busybox-sbininit-into-root-login-shell)
- [x] **Step 5 (Action)** — [Alpine/OpenRC Boot Hardening & Automated PTY Boot E2E Suite](#step-5-action--alpineopenrc-boot-hardening--automated-pty-boot-e2e-suite)
- [x] **Step 6 (Experiment)** — [Empirical `systemd` Boot Probe Across Ubuntu/Debian, Fedora & Arch Rootfs](#step-6-experiment--empirical-systemd-boot-probe-across-ubuntudebian-fedora--arch-rootfs)
- [ ] **Step 7 (Action)** — [`systemd` & glibc-Distro Primitives (`cgroup2` VFS, `chroot(2)`, `SCM_CREDENTIALS`, PAM/Audit)](#step-7-action--systemd--glibc-distro-primitives-cgroup2-vfs-chroot2-scm_credentials-pamaudit)
- [ ] **Step 8 (Action)** — [Multi-Distro Boot Verification, Docs & Plan Archive](#step-8-action--multi-distro-boot-verification-docs--plan-archive)

---

## Executive Summary

Mirage already provides the core building blocks for an unprivileged Linux container: `--init` PID/signal/wait/PGID/SID/`/proc` virtualization (`plan/done/PID_VIRTUALIZATION.md`), virtual UID/GID/capabilities/UTS (`plan/done/IDENTITY_VIRTUALIZATION.md`, `plan/done/HOSTNAME_VIRTUALIZATION.md`), and `CAP_SYS_ADMIN`-gated dynamic `mount(2)`/`umount2(2)` (`plan/done/GUEST_MOUNT_VIRTUALIZATION.md`).

This plan closes the remaining gaps required to **boot any Linux rootfs as PID 1** — starting with **Alpine Linux** (BusyBox `/sbin/init` + OpenRC) and then scaling empirically to **Ubuntu/Debian, Fedora, and Arch** (`systemd`, plus simpler inits such as `runit`/`s6`/`sysvinit`):
1. Supervise real daemons under PID 1 inside an isolated container view with zero host privileges and zero host mount/state leakage.
2. Provide an interactive root `login:` shell over a virtual console PTY (`/dev/console`, `/dev/tty1`) with full job control (`Ctrl+C`, `Ctrl+Z`, `SIGWINCH`, raw-mode restore).
3. Shut down cleanly via `poweroff`, `halt`, or `reboot` instead of failing with host `EPERM`.

Governing principles:
- **Linux kernel fidelity first:** Return accurate `f_type`, `errno`, signal dispositions, and `/proc` views rather than distro-specific hacks.
- **Zero host leakage in `--init` mode:** Console PTYs, `reboot(2)`, mounts, and `chroot(2)` stay strictly inside Mirage's virtual container state.
- **Empirical probes before speculative work:** Steps 4 and 6 boot real distro rootfs images and measure exact syscall/runtime blockers before committing to production code in Steps 5 and 7.

---

## Living Truth Table

| Subsystem / Call | Input / State | Expected Linux Kernel Outcome |
|------------------|---------------|-------------------------------|
| `--console` PTY bridge | Host TTY or pipe attached to `--console` | Host `openpty()` allocates slave bound to `/dev/console` (and `/dev/tty1`); `TIOCSCTTY`, `TIOCGPGRP`/`TIOCSPGRP`, `SIGWINCH` work; host termios always restored on exit/panic |
| `mount -t devpts` | `mount("devpts", "/dev/pts", "devpts", ...)` under `--uid 0` | Mounts host `/dev/pts` with `fstype_override = "devpts"` (or synthetic `ptmx` note); appears in `/proc/mounts` as `devpts`; `--init` never leaks to host |
| `reboot(2)` | Caller lacks `CAP_SYS_BOOT` | `EPERM` |
| `reboot(2)` | Invalid `magic1` / `magic2` | `EINVAL` |
| `reboot(2)` | `LINUX_REBOOT_CMD_CAD_ON` / `CAD_OFF` | `0` (no-op in container) |
| `reboot(2)` | `LINUX_REBOOT_CMD_POWER_OFF` / `HALT` in `--init` mode | Cleanly tears down guest tree and exits Mirage with status `0` (never calls host `reboot(2)`) |
| `reboot(2)` | `LINUX_REBOOT_CMD_RESTART` / `RESTART2` in `--init` mode | Never calls host `reboot(2)`; exits cleanly (or restarts PID 1 if opted in by Step 5/7) |
| `reboot(2)` | Non-`--init` mode | Suppressed with `EPERM` (never reaches host kernel) |
| PID 1 signals | Direct `kill(1, SIGTERM)` / `kill(1, SIGKILL)` with `SIG_DFL` | Silently ignored (`SIGNAL_UNKILLABLE`), unless PID 1 installed an explicit handler (matching Linux `kernel/signal.c`) |
| `statfs` / `fstatfs` | Path/FD on virtual or `fstype_override` mount | Accurate `f_type`: `PROC_SUPER_MAGIC` (`0x9fa0`), `TMPFS_MAGIC` (`0x01021994`), `RAMFS_MAGIC` (`0x858458f6`), `SYSFS_MAGIC` (`0x62656572`), `DEVPTS_SUPER_MAGIC` (`0x1cd1`), `OVERLAYFS_SUPER_MAGIC` (`0x794c7630`), `CGROUP2_SUPER_MAGIC` (`0x63677270`) |
| Minimal `/dev` | `--rootfs` container | Exposes `/dev/{null,zero,full,random,urandom,tty,pts,ptmx,shm,fd,stdin,stdout,stderr}` plus virtual `/dev/{console,tty1}` when `--console` is active (no privileged host block devices required) |
| `chroot(2)` | `CAP_SYS_ADMIN` caller in `--init` mode *(Step 7)* | Updates `FsState.root` without changing `cwd`; updates `/proc/<pid>/root` and subsequent absolute path/symlink lookups; unprivileged → `EPERM` |
| `cgroup2` VFS | `mount -t cgroup2` & `/sys/fs/cgroup/*` *(Step 7)* | Pure virtual read/write tree supporting `cgroup.controllers`, `cgroup.subtree_control`, `cgroup.procs`, `cgroup.events`, and matching `/proc/<pid>/cgroup` |
| `SCM_CREDENTIALS` | `sendmsg`/`recvmsg` `cmsg_level == SOL_SOCKET, cmsg_type == SCM_CREDENTIALS` *(Step 7)* | Rewrites `ucred.{pid, uid, gid}` through `PidMap` and virtual identity (out-of-tree sender PID → `0`) |

---

## Step 1 (Action) — Virtual Console / PTY Bridge, `devpts` Mount & Library PTY API

- **CLI & library surface** (`crates/mirage/src/app.rs`, `crates/mirage/src/tracer/bootstrap.rs`, `crates/mirage/src/lib.rs`):
  - Add `--console` flag (auto-wires host `openpty()` slave to `/dev/console` and `/dev/tty1` inside the guest mount stack when running `--rootfs` / `--init`, puts a TTY stdin into raw mode with a drop guard that always restores termios, and relays stdin/stdout plus `SIGWINCH` → `TIOCSWINSZ`).
  - Expose a programmatic PTY handle in the library API so Gauntlet E2E tests and embedders can drive interactive `login:` shells without needing a real controlling terminal.
  - Ensure the console slave stays valid across `setsid`/`TIOCSCTTY` and `vhangup`/reopen cycles used by `getty` and `login`.
- **`devpts` mount support** (`crates/mirage/src/tracer/handle/mount.rs`, `crates/mirage/src/tracer/vfs/filesystem/proc.rs`):
  - Handle `fstype = "devpts"` in `mount_entry` by binding host `/dev/pts` (or a safe container-scoped bind) with `fstype_override = Some("devpts")` so OpenRC/`systemd` `mount -t devpts devpts /dev/pts` succeeds and renders accurately in `/proc/mounts` and `/proc/*/mountinfo`.
- Keep all PTY allocations owned by the Mirage process and cleaned up on drop.

## Step 2 (Action) — `reboot(2)` Interception, Clean Shutdown & PID 1 Signal Immunity

- **`reboot(2)` handler** (`crates/mirage/src/tracer/seccomp.rs`, `crates/mirage/src/tracer/handle/pid.rs` or `handle/reboot.rs`, `crates/mirage/src/tracer/handle.rs`, `crates/mirage/src/tracer/hypervisor.rs`):
  - Route `Sysnr::reboot` through `SECCOMP_TRACE_SYSCALLS` (both `x86_64` and `aarch64`); never allow it to reach the host kernel in any mode.
  - Gate on virtual `CAP_SYS_BOOT` (bit 22, matching Linux `kernel/reboot.c`, `EPERM` otherwise), validate `magic1 == LINUX_REBOOT_MAGIC1` and accepted `magic2` values (`EINVAL` otherwise).
  - Return `0` for `LINUX_REBOOT_CMD_CAD_ON` / `CAD_OFF`.
  - In `--init` mode, handle `LINUX_REBOOT_CMD_POWER_OFF` and `LINUX_REBOOT_CMD_HALT` (and `RESTART`/`RESTART2` cleanly for now) by initiating a clean guest-tree shutdown (`ThreadAction` / hypervisor shutdown path) so Mirage exits with status `0` once processes are reaped.
  - In non-`--init` mode, reject with `EPERM`.
- **PID 1 signal immunity (`SIGNAL_UNKILLABLE`)** (`crates/mirage/src/tracer/handle/signal.rs`, `crates/mirage/src/tracer/pid_map.rs`):
  - Verify and enforce Linux's PID 1 rule on direct `kill(1, sig)` (and `tkill`/`tgkill` targeting PID 1): fatal `SIG_DFL` signals such as `SIGTERM` and `SIGKILL` are silently ignored unless PID 1 explicitly installed a handler (while signals sent with an installed handler — such as BusyBox `init`'s shutdown signals — are delivered normally).

## Step 3 (Action) — `statfs`/`fstatfs` `f_type` Synthesis & Minimal Container `/dev` Layout

- **`statfs` / `fstatfs` `f_type` fidelity** (`crates/mirage/src/tracer/handle/stat.rs`, `crates/mirage/src/tracer/vfs/filesystem.rs`):
  - Synthesize accurate Linux `f_type` magic values for virtual and `fstype_override` mounts (`proc`, `tmpfs`, `ramfs`, `sysfs`, `devtmpfs`, `devpts`, `overlay`, `empty`) because `openrc`, `mount(8)`, `systemd`, and `findmnt` inspect `f_type` to decide whether a filesystem is already mounted or supports container semantics.
  - Preserve existing `ST_RDONLY` flag handling and host `statfs` fields for non-overridden host mounts.
- **Minimal container `/dev` layout** (`crates/mirage/src/tracer/bootstrap.rs`):
  - Avoid exposing arbitrary privileged host `/dev` nodes under `--rootfs` by providing a minimal `/dev` overlay/bind baseline containing `/dev/{null,zero,full,random,urandom,tty,pts,ptmx,shm,fd,stdin,stdout,stderr}` plus virtual `/dev/{console,tty1}` when `--console` is enabled.

## Step 4 (Experiment) — Boot Real Alpine Linux (OpenRC + BusyBox `/sbin/init`) into Root Login Shell

- **Hypothesis:** With Steps 1–3 (`--console` PTY, `devpts`, `reboot(2)`, PID 1 signal immunity, `statfs` `f_type`, and minimal `/dev`), an unmodified Alpine rootfs running BusyBox `/sbin/init` + OpenRC (`container=lxc`) will boot into a working `login:` prompt, supervise daemons, accept root login, and power off cleanly with zero fatal syscall failures.
- **Falsifier:** Any boot hang, `getty`/`login` loop, OpenRC service abort caused by a missing/mismatched syscall or `/proc`/`/sys`/`/dev` file, or non-zero/unclean `poweroff`.
- **Competing Variants:**
  - Variant A: Stock Alpine `/etc/inittab` with BusyBox `init` + `openrc` (`rc_sys="lxc"`).
  - Variant B: Minimal custom `/etc/inittab` invoking `getty` directly on `/dev/console` (isolating `init`/`getty`/`login` from OpenRC service failures).
  - Variant C: `openrc` with `console`/`syslog`/`crond`/`dbus` enabled to surface daemon-level gaps.
- **Probe:** Boot a freshly unpacked Alpine rootfs via an uncommitted scratch harness driving the Step 1 library PTY handle with tracing logs enabled (`RUST_LOG=debug`); record every failed syscall, missing `/dev`/`/sys`/`/proc` node, errno, and boot timing. Fold concrete findings into Step 5.

### Step 4 Empirical Findings (Alpine 3.25.1 `x86_64` + OpenRC 0.64.3)

All probes ran `target/debug/mirage` (built at `b161257`) with `--rootfs <dir> --uid 0 --hostname alpine-mirage --console -- /sbin/init` and `root::0:::::` in `etc/shadow` (stock minirootfs ships `root:*::0:::::` locked).

| Variant | Setup | Outcome | Timing |
|---------|-------|---------|--------|
| **Variant B** (seccomp on & off) | Offline minirootfs, minimal `inittab` (`syslogd` + `getty 38400 tty1`) | Blocked at `getty: tty1: TIOCSCTTY: Operation not permitted` (identical with `--no-seccomp`) | timed out (20s) |
| **Variant B** (`::askfirst:/bin/sh`) | Minimal `inittab` | Reached `Please press Enter to activate this console.` cleanly | < 1s |
| **Variant A** (stock OpenRC) | `apk add --no-cache openrc` (worked inside Mirage in < 10s!), stock `inittab`, default `rc_sys=""` | OpenRC booted cleanly (`* /proc is already mounted`, `* Mounting /run ... [ ok ]`, `* Caching service dependencies ... [ ok ]`); blocked at `getty: tty1: TIOCSCTTY: Operation not permitted` + respawn spam `can't open /dev/tty2..tty6` | timed out (20s) |
| **Variant C** (OpenRC + daemons) | `apk add busybox-openrc`, `rc_sys="lxc"`, `container=lxc`, services `devfs`, `sysfs`, `cgroups`, `bootmisc`, `hostname`, `syslog`, `localmount`, `crond`, `killprocs`, `mount-ro`, `savecache`, `::respawn:` using `/bin/login` on `/dev/console` | **Full boot to root login shell + daemons + clean `poweroff` (`rc=0`)**; `ps` showed PID 1 `/sbin/init`, `/sbin/syslogd -t -n`, `/usr/sbin/crond -c /etc/crontabs -f`, `/bin/login`, `-sh`; `stat -f` matched all expected magics (`/proc` `0x9fa0`, `/dev`/`/dev/shm`/`/tmp`/`/run` `0x1021994`, `/dev/pts` `0x1cd1`) | `login:` **2.618s**, root shell **2.639s**, `poweroff` shutdown **2.323s**, total **8.911s** |

**Exact blockers & observations cataloged from `RUST_LOG=debug`:**
1. **Controlling TTY collision (primary blocker — hits ALL `getty` variants):** `attach_console_ctty()` called `setsid()` + `ioctl(STDIN_FILENO, TIOCSCTTY, 0)` on **PID 1**, making the console PTY slave the controlling TTY of PID 1's session. When BusyBox `init` forks `getty 38400 tty1`, `getty` calls `setsid()` (new session) then `ioctl(fd, TIOCSCTTY, 0)` and fails with **`EPERM`** because PID 1 already owns the PTY slave. For the same reason, Variant C printed `-sh: can't access tty; job control turned off`, recorded 3x `open(/dev/tty) -> ENXIO`, and **`Ctrl+C` (`\x03`) delivered `SIGINT` to PID 1's session** (triggering OpenRC shutdown early instead of only interrupting `sleep 30`).
2. **`/sys/fs/cgroup` & `mqueue` (non-fatal OpenRC noise):** `mount(cgroup2)` and `mount(mqueue)` returned `ENODEV` (`3x`), `mkdir /sys/fs/` returned `EROFS` (`1x`), and `open /sys/fs/cgroup/cgroup.subtree_control` returned `EROFS` (`9x`). `cgroup2` belongs to Step 7; `mqueue` only caused `Mounting /dev/mqueue ... [ !! ]` in `devfs`.
3. **Stock `/etc/inittab` `tty2..tty6` respawn spam:** Benign `can't open /dev/tty2..6: No such file or directory` because stock Alpine configures 6 hardware VTs.
4. **Already working cleanly (no Step 5 changes needed):** `mount -t tmpfs /run`, `mount` table rendering, `stat -f` `f_type` magics, `syslogd`, `crond`, `/bin/login`, `/etc/hostname`, `openrc shutdown`, `killprocs`, `savecache`, and `poweroff` → `reboot(POWER_OFF)` (`rc=0`).
5. **Log-level noise:** `handle/open.rs:36` logs ordinary guest `ENOENT` (2,187x in Variant C) and `ENXIO` opens at `ERROR` level.

## Step 5 (Action) — Alpine/OpenRC Boot Hardening & Automated PTY Boot E2E Suite

Scoped strictly from Step 4's empirical findings:
- **Fix PID 1 vs. `getty` controlling TTY handoff** (`crates/mirage/src/tracer/bootstrap.rs`, `crates/mirage/src/tracer/console.rs`, `crates/mirage/src/tracer/handle/pgid.rs` if needed):
  - Ensure `attach_console_ctty()` detaches from any host controlling terminal (`setsid()`) **without** permanently locking the console PTY slave onto PID 1 when booting an init/multi-session process (so `getty 38400 tty1` succeeds on `setsid()` + `TIOCSCTTY(0)`, `-sh` gets full job control with `/dev/tty`, and `Ctrl+C` interrupts only foreground `sleep 30` instead of signaling `/sbin/init`), while keeping direct interactive `/bin/sh` (`test_console_pty_interactive_shell_winsize_and_ctrl_c`) working identically.
- **Demote routine guest `open` failures** (`crates/mirage/src/tracer/handle/open.rs`): log `ENOENT`/`ENXIO` at `debug!` instead of `error!` so `RUST_LOG=debug` boot traces remain readable.
- *(Note: `cgroup2` stays in Step 7; `tty2..tty6` are documented as stock VT entries rather than fabricating fake VTs; `mqueue` is optional unless needed by Step 6/7.)*
- **Add automated Gauntlet PTY boot E2E tests** in `crates/mirage/tests/e2e/boot.rs` (using `ConsolePty`, no network required for CI):
  - Boot Alpine minirootfs with BusyBox `/sbin/init` + `syslogd` + `getty 38400 tty1` + `login`, wait for `login:`, log in as `root`, verify `id`, `ps` (PID 1 `/sbin/init` + `syslogd`), `mount`, `stat -f` magics, **job control & `Ctrl+C` interrupts `sleep 30` without killing `/sbin/init`**, execute `poweroff`, and assert clean exit status `0` with zero leaked host mounts.
  - Keep existing `test_console_pty_interactive_shell_winsize_and_ctrl_c` green alongside the new `/sbin/init` → `getty` test.

## Step 6 (Experiment) — Empirical `systemd` Boot Probe Across Ubuntu/Debian, Fedora & Arch Rootfs

- **Hypothesis:** Booting `systemd` as PID 1 on glibc-based distros (Ubuntu/Debian, Fedora, Arch) will fail cleanly on a small, enumerable set of container primitives — primarily `cgroup2`, `chroot(2)` (for `sshd`/service sandboxing), `SCM_CREDENTIALS` (`journald`/`dbus`), `CAP_AUDIT_WRITE`/netlink audit (PAM/`login`), and `f_type`/`/run`/`/sys` expectations — rather than requiring full namespace emulation.
- **Falsifier:** `systemd` requires unemulatable kernel subsystems (e.g., real cgroup resource enforcement, BPF LSM, or real mount propagation) that cannot be faithfully mocked in userspace without excessive divergence from Linux semantics.
- **Competing Variants:**
  - Variant A: Unmodified `systemd --system` (`container=mirage`) with `systemd.unit=multi-user.target`.
  - Variant B: `systemd` with `--no-seccomp` vs seccomp-on (to spot any untraced syscalls returning unexpected host errors).
  - Variant C: One representative rootfs each from Debian/Ubuntu, Fedora, and Arch (plus a minimal `runit` or `s6` rootfs as a control).
- **Probe:** Run each rootfs inside a scratch probe script (gated/local, never committed as heavy fixtures) using `--console` + `--rootfs` + `--uid 0`; catalog every fatal/blocking syscall, errno, and log message per distro, and rewrite Step 7 to promote only the empirically required primitives (deferring or dropping speculative ones).

### Step 6 Empirical Findings (Ubuntu Noble, Fedora 43, Arch Linux & Void Control)

All images were pulled sequentially from `images.linuxcontainers.org` (`amd64;default`, deleted immediately after summarizing to stay within the ~4 GiB free disk budget) and booted with `target/debug/mirage` (built at `6fa3237`) using `--rootfs <dir> --uid 0 --hostname <distro> --console -e container=lxc -- /sbin/init --log-level=debug --log-target=console systemd.unit=multi-user.target` (both seccomp-on and `--no-seccomp`).

| Distro | Init / `machine-id` | Seccomp On | Seccomp Off | First Fatal Blocker(s) |
|--------|---------------------|------------|-------------|------------------------|
| **Ubuntu Noble** | `../lib/systemd/systemd` (`uninitialized`) | `rc=255` (`0.58s`) | `rc=255` (`0.66s`) | `mount(devtmpfs\|tmpfs, /dev\|/dev/shm\|/run\|/run/lock) -> ENOTDIR` (`4x`), `mount(cgroup, /sys/fs/cgroup/systemd) -> ENOENT` |
| **Fedora 43** | `../lib/systemd/systemd` (`uninitialized`) | `rc=255` (`0.53s`) | `rc=255` (`0.57s`) | `mount(devtmpfs\|tmpfs, /dev\|/dev/shm\|/run) -> ENOTDIR` (`3x`) |
| **Arch Linux** | `../lib/systemd/systemd` (`uninitialized`) | `rc=255` (`0.14s`) | `rc=255` (`0.09s`) | `Failed to determine whether /proc is a mount point: Protocol driver not attached` (`EUNATCH`), plus `mount(devtmpfs\|tmpfs, /dev\|/dev/shm\|/run) -> ENOTDIR` (`3x`) |
| **Void Linux** *(control)* | `runit-init` (missing) | **`login:` + root shell** (`11.78s`) | *(not needed)* | **Booted cleanly!** `runit`, `runsvdir`, `agetty-console`, `cronie`, `socklog`, `udevd`, `login`, `-sh` all ran; `poweroff` hit `EACCES` creating `/run/runit/stopit` |

**Exact blockers & observations cataloged:**
1. **Blocker #1 (ALL 3 `systemd` distros — immediate fatal stop in `handle/mount.rs`):**
   `resolved_exists_and_is_dir` in `crates/mirage/src/tracer/handle/mount.rs` calls `hp.symlink_metadata().map(|m| m.is_dir())`. `systemd` opens an `O_PATH` dirfd and passes `"/proc/self/fd/N"` to `mount(2)` to avoid TOCTOU races; because `/proc/self/fd/N` is a terminal magic link in `VFS::resolve`, `symlink_metadata()` sees a symlink (not a directory) and returns **`ENOTDIR`** on `/dev`, `/dev/shm`, `/run`, and `/run/lock`, aborting PID 1 with `[!!!!!!] Failed to mount API filesystems.` before reaching `journald`, `chroot`, or services.
2. **Blocker #2 (Arch Linux newer `systemd`):**
   `Failed to determine whether /proc is a mount point: Protocol driver not attached` (`EUNATCH`) when probing virtual `/proc` (via `name_to_handle_at()` / `statx` mount-ID checks).
3. **Blocker #3 (Ubuntu Noble `systemd`):**
   `mount("cgroup", "/sys/fs/cgroup/systemd", ...)` returned `ENOENT` (needs virtual `cgroup2` / `/sys/fs/cgroup` hierarchy).
4. **Confirmed working / non-fatal:**
   - All 3 `systemd` distros called `fsopen -> ENOSYS` (`1x–2x` in seccomp-off) and fell back cleanly to `mount(2)` as designed.
   - `statfs("/sys/fs/selinux")` and `statfs("/selinux")` → `ENOENT` (harmless).
   - `Void Linux` (`runit` + glibc) booted directly to `login:` and root shell with zero code changes! Non-fatal `mount(securityfs|efivarfs|cgroup2) -> ENODEV`; `dhclient` `RTNETLINK`/`LPF` `EPERM` expected without host net caps. One minor Void issue: `poweroff` hit `EACCES` on `/run/runit/stopit`.
5. **Not yet reached on `systemd` (defer until Blockers #1–#3 are fixed and re-probed!):**
   `chroot(2)`, `SCM_CREDENTIALS`, `NETLINK_AUDIT` / PAM, and `systemd-journald` were never executed because `systemd` aborted during API filesystem mounting.

## Step 7 (Action) — `systemd` & glibc-Distro Primitives (Empirically Prioritized)

Strictly ordered from Step 6's findings (re-probe Ubuntu Noble, Fedora 43, and Arch Linux right after items 1–3 before implementing speculative follow-ups):
1. **Fix `mount(2)` `/proc/<me>/fd/<n>` magic-link targets** (`crates/mirage/src/tracer/handle/mount.rs`):
   - Expand `/proc/<me>/fd/<n>` target paths via `FdTable::fd_paths` in `mount_entry` (and follow symlink targets safely in `resolved_exists_and_is_dir` when inspecting magic links), eliminating the `ENOTDIR` abort on `/dev`, `/dev/shm`, `/run`, and `/run/lock` across Ubuntu, Fedora, and Arch.
2. **Fix virtual `/proc` mount-point detection for newer `systemd`** (`crates/mirage/src/tracer/handle/path.rs`, `handle/stat.rs`):
   - Inspect why Arch Linux reported `EUNATCH` ("Protocol driver not attached") on `/proc` (`name_to_handle_at` / `statx` on `Mount::Proc`); return `EOPNOTSUPP` (matching Linux virtual filesystems) or synthesize accurate virtual mount-point identity so `path_is_mount_point("/proc")` succeeds cleanly.
3. **Pure virtual `cgroup2` filesystem** (`Mount::Cgroup2`, `handle/mount.rs`, `vfs/filesystem/cgroup2.rs`, `proc.rs`):
   - Synthesize `/sys/fs/cgroup` hierarchy (`cgroup.controllers`, `cgroup.subtree_control`, `cgroup.procs`, `cgroup.events`, `cgroup.type`, `CGROUP2_SUPER_MAGIC`) and matching `/proc/<pid>/cgroup` lines so `systemd` (and OpenRC `cgroups`) mount `/sys/fs/cgroup` cleanly without touching host cgroups.
4. **Re-probe Ubuntu Noble, Fedora 43, Arch Linux (and Void `runit` `stopit` `EACCES`)**:
   - Promote only the **second-wave** blockers empirically revealed after `systemd` passes API filesystem mounting (likely `chroot(2)`, `SCM_CREDENTIALS`, `/dev/kmsg`, `mqueue`, or PAM/`NETLINK_AUDIT`).

## Step 8 (Action) — Multi-Distro Boot Verification, Docs & Plan Archive

- Add targeted unit tests and E2E tests (tagging large external-rootfs tests `#[ignore = "..."]` per `AGENTS.md` so default CI stays fast).
- Verify Alpine (default CI E2E) plus at least one `systemd` distro (Ubuntu/Debian, Fedora, or Arch, per Step 6 availability) boot into a root shell, run core daemons, and shut down cleanly.
- Sync `crates/mirage/src/tracer/AGENTS.md`, `crates/mirage/src/tracer/vfs/AGENTS.md`, `crates/gauntlet/AGENTS.md`, `README.md`, `ROADMAP.md`, and `TODO.md`.
- Move `plan/BOOTABLE_LINUX_ROOTFS.md` → `plan/done/BOOTABLE_LINUX_ROOTFS.md` after final review and sign-off.
