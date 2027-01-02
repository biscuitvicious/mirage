# Android Full-Distro Boot Compatibility (`AF_UNIX`, `NETLINK_ROUTE`, Virtual FIFOs)

## Roadmap & Status

- [x] **Step 1 (Action)** — [Abstract `AF_UNIX` socket virtualization fallback](#step-1-action--abstract-af_unix-socket-virtualization-fallback)
- [ ] **Step 2 (Experiment)** — [Minimal `NETLINK_ROUTE` shim for Ubuntu `systemd 255` on Android](#step-2-experiment--minimal-netlink_route-shim-for-ubuntu-systemd-255-on-android)
- [ ] **Step 3 (Action)** — [Productionize winning `NETLINK_ROUTE` strategy](#step-3-action--productionize-winning-netlink_route-strategy)
- [ ] **Step 4 (Experiment)** — [Virtual FIFOs for SELinux-restricted Android](#step-4-experiment--virtual-fifos-for-selinux-restricted-android)
- [ ] **Step 5 (Action)** — [Productionize winning virtual FIFO strategy](#step-5-action--productionize-winning-virtual-fifo-strategy)
- [ ] **Step 6 (Action)** — [5-distro Android boot verification and plan archive](#step-6-action--5-distro-android-boot-verification-and-plan-archive)

---

## Executive Summary

Mirage already boots all 5 reference Linux distributions (Alpine, Ubuntu Noble `systemd 255`, Fedora 43 `systemd 258`, Arch Linux `systemd 263`, and Void Linux `runit`) as PID 1 on standard Linux hosts. On unrooted `aarch64-linux-android` (`/data/local/tmp`, `shell` UID), Alpine and all `reboot::` tests pass, while the 4 external distros hit three Android SELinux / kernel restrictions (plus Fedora's `0o000` `etc/shadow` archive permissions, fixed separately alongside this plan):

1. **Pathname `AF_UNIX` `bind()` denied (`EACCES`)** — Arch `systemd 263` fails `bind(AF_UNIX, "/run/systemd/notify")` and exits `255` (and Fedora/Ubuntu will hit the same denial). Empirical probe on the physical phone confirms **abstract `AF_UNIX` (`\0...`) sockets work (`OK`)**.
2. **`NETLINK_ROUTE` `RTM_NEWADDR` denied (`EACCES`)** — Ubuntu `systemd 255` succeeds on `socket(AF_NETLINK, NETLINK_ROUTE)` and `bind()`, then hits `EACCES` on `sendmsg(RTM_NEWADDR)` and trips upstream assertion `Assertion 's->floating' failed at src/libsystemd/sd-netlink/sd-netlink.c:128`.
3. **`mkfifo` / `mknodat(S_IFIFO)` denied (`EACCES`)** — Void Linux `runit` boots cleanly through stage 1 into stage 2 (`runsvchdir: default: current.`), then `runsv` fails to create `supervise/ok` and `supervise/control` FIFOs.

### Governing Principles
- **Linux kernel fidelity first:** Guest-visible `stat`/`getdents64`, socket addressing, errno semantics, and POSIX FIFO rendezvous must match Linux behavior for the virtualized view.
- **CoW & VFS integrity:** Never mutate read-only lower layers, never clobber existing guest files on `bind`/`mkfifo`, and keep cross-process / `CLONE_NEWNS` identity anchored on `(host_dev, host_ino)`.
- **Zero overhead on unrestricted Linux hosts:** Fallbacks activate only when the host kernel actually denies pathname `AF_UNIX` (`EACCES`/`ENAMETOOLONG`), `mkfifo` (`EACCES`), or when running under Android `NETLINK_ROUTE` restrictions — normal Linux paths keep native kernel objects untouched.

---

## Living Truth Table

| Operation / Input | Expected Linux Kernel Outcome | Notes / Android Fallback |
|---|---|---|
| `bind(AF_UNIX, path)` when host allows and `host_path.len() <= 108` | Creates real `S_IFSOCK` inode; binds pathname socket | No fallback triggered on normal Linux. |
| `bind(AF_UNIX, path)` when host returns `EACCES` (SELinux) or `ENAMETOOLONG` (`guest_path.len() <= 108`) | Succeeds; `stat`/`lstat`/`fstat`/`statx` reports `S_IFSOCK`, `getdents64` reports `DT_SOCK` | Creates `O_CREAT \| O_EXCL` regular placeholder at `host_path`, records `S_IFSOCK` in `VirtualFileMeta`, binds abstract `\0mirage-sock:<dev>:<ino>`. |
| `bind(AF_UNIX, path)` when placeholder or regular file already exists | `EADDRINUSE` | `O_CREAT \| O_EXCL` prevents clobbering existing files. |
| `connect`/`sendto`/`sendmsg`/`sendmmsg` to live virtual socket | Connects/delivers datagram to the bound peer | Resolves target `(host_dev, host_ino)` and rewrites `sockaddr_un` to `\0mirage-sock:<dev>:<ino>`. |
| `connect` to stale/unlinked virtual socket placeholder | `ECONNREFUSED` | Bound abstract socket disappears on close/unlink; target resolves to placeholder without active listener (or missing file → `ENOENT`). |
| `getsockname`/`getpeername`/`recvfrom`/`recvmsg`/`recvmmsg` on virtual socket | Returns original guest pathname | Reverse-maps `\0mirage-sock:<dev>:<ino>` back to guest path via socket registry / `PendingUnixBind`. |
| `unlink`/`rename` of virtual socket placeholder | Removes/renames placeholder; keeps `(dev, ino)` consistent | `unlink` removes placeholder and clears stale `VirtualFileMeta` entry; `rename` preserves `(dev, ino)` so existing abstract target stays valid. |
| `bind(AF_UNIX, path)` across processes or `CLONE_NEWNS` | Same socket visible via VFS path | Keyed by `(host_dev, host_ino)` so cross-process lookup matches even under virtual mount namespaces. |
| `socket(AF_NETLINK, _, NETLINK_ROUTE)` + `bind` + `sendmsg(RTM_NEWADDR lo)` on Android | Does not trip `systemd 255` `sd-netlink.c:128` assertion | Exact errno/synthetic-reply contract determined by Step 2 Experiment. |
| `mknodat(S_IFIFO)` / `mkfifo` when host returns `EACCES` | Creates FIFO visible as `S_IFIFO` (`stat`/`statx`) and `DT_FIFO` (`getdents64`) | Mechanism determined by Step 4 Experiment. |
| `open(fifo, O_RDONLY)` (no writer) / `open(fifo, O_WRONLY \| O_NONBLOCK)` (no reader) / `open(fifo, O_RDWR)` | Blocks until writer / `ENXIO` / succeeds immediately | POSIX FIFO rendezvous contract. |
| FIFO last writer closed / last reader closed / writes `<= PIPE_BUF` | Reader gets `EOF` / writer gets `EPIPE` + `SIGPIPE` / atomic writes | Preserved identically whether kernel `pipe2` or broker backs the FIFO. |
| `unlink(fifo)` while open | Unlinks directory entry; open readers/writers keep communicating | Matches POSIX inode lifetime. |

---

## Step 1 (Action) — Abstract `AF_UNIX` socket virtualization fallback

### Scope & Files
- **`crates/mirage/src/tracer/vfs.rs`**
  - Extend `VirtualFileMeta` with an optional virtual file-type override (e.g., `mode_type: Option<u32>` supporting `S_IFSOCK`, and later `S_IFIFO` in Step 5).
  - Track virtual-socket placeholder mappings keyed by `(host_dev, host_ino)` (storing the abstract socket name `\0mirage-sock:<dev>:<ino>` and guest display path) shared across processes accessing the same backing filesystem.
- **`crates/mirage/src/tracer/handle/socket.rs`**
  - On `bind(AF_UNIX, pathname)` returning `EACCES` (Android SELinux `sock_file:create` denial) or `ENAMETOOLONG` when the *guest* path fits within `UNIX_PATH_MAX` (`108`):
    1. Create a placeholder file at `host_path` with `O_CREAT | O_EXCL | O_RDWR` (mode from process umask / `0o777`). Return `EADDRINUSE` if the target already exists so user files are never clobbered.
    2. Stat the placeholder to obtain `(host_dev, host_ino)` and record `S_IFSOCK` in `VFS::virtual_meta` plus the abstract binding `\0mirage-sock:<dev>:<ino>`.
    3. Reschedule `bind()` using the abstract `sockaddr_un` `\0mirage-sock:<dev>:<ino>`.
    4. If the rescheduled `bind()` fails, unlink the placeholder and clean up metadata before returning the kernel errno.
  - On `connect`, `sendto`, `sendmsg`, and `sendmmsg` targeting an `AF_UNIX` pathname: if the resolved host file is marked as a virtual-socket placeholder in `virtual_meta`, rewrite `sockaddr_un` to `\0mirage-sock:<dev>:<ino>` (returning `ECONNREFUSED` if the abstract address is not bound).
  - On `getsockname`, `getpeername`, `recvfrom`, `recvmsg`, and `recvmmsg`: reverse-map `\0mirage-sock:<dev>:<ino>` back to the guest pathname using the registry / `PendingUnixBind`.
  - Clean up `virtual_meta` / registry entries on `unlink` (while preserving `(host_dev, host_ino)` mappings across `rename`).
- **`crates/mirage/src/tracer/handle/stat.rs` & `crates/mirage/src/tracer/handle/dir.rs`**
  - Apply `VirtualFileMeta`'s file-type override in `stat`/`lstat`/`fstat`/`statx` (`S_IFSOCK`) and `getdents64` (`DT_SOCK`).

### Non-Obvious Constraints
- Abstract socket lifetime is tied to open socket FDs in the Linux kernel, which matches pathname socket connection behavior once the placeholder exists; handle stale placeholders cleanly so `connect` returns `ECONNREFUSED` and re-`bind` returns `EADDRINUSE` until `unlink`.
- Ensure both `SOCK_STREAM` and `SOCK_DGRAM` (used by `/run/systemd/notify` and `journald`) work across `bind`/`connect`/`sendto`/`sendmsg`/`SCM_RIGHTS`/`SCM_CREDENTIALS`.
- Add unit tests for address encoding/reverse-mapping and `EADDRINUSE`/cleanup branches, plus a Gauntlet E2E test exercising `bind`/`connect`/`sendto`/`stat`/`getdents64`/`unlink`/`rename` with long host paths (`> 108` bytes) and simulated `EACCES` fallback.

---

## Step 2 (Experiment) — Minimal `NETLINK_ROUTE` shim for Ubuntu `systemd 255` on Android

- **Hypothesis:** Intercepting Android SELinux `NETLINK_ROUTE` `EACCES` failures — without implementing a full virtual TCP/IP stack — prevents Ubuntu Noble's `systemd 255` from hitting `Assertion 's->floating' failed at sd-netlink.c:128` and allows PID 1 to reach `login:`.
- **Falsifier:** Ubuntu `systemd 255` continues aborting in `sd-netlink`, stalls waiting on a missing netlink event, or breaks `apk`/`apt`/`curl` outbound networking on Android.
- **Competing Variants:**
  - **Variant A (Deny socket creation):** Return `EPROTONOSUPPORT` (or `EPERM`) on `socket(AF_NETLINK, _, NETLINK_ROUTE)` when Android SELinux blocks `NETLINK_ROUTE` mutation.
  - **Variant B (Loopback-only netlink responder):** Replace `AF_NETLINK`/`NETLINK_ROUTE` sockets with a hypervisor-backed `AF_UNIX` `socketpair`, replying `NLMSG_ERROR(0)` ACK for loopback `RTM_NEWADDR`/`RTM_NEWLINK` and minimal loopback-only `RTM_GETLINK`/`RTM_GETADDR` dumps (also doubles as the foundation for the *Host Network Hiding* item in `TODO.md`).
  - **Variant C (Errno translation on `sendmsg`):** Leave `NETLINK_ROUTE` passing through to the kernel and rewrite `EACCES` → `EPERM` on `sendmsg` exit stops.
- **Probe:** Run uncommitted prototypes of Variants A, B, and C against Ubuntu Noble `systemd 255` on `aarch64-linux-android` via `carbon` (after Step 1 is in place), comparing boot progression past `sd-netlink.c:128`, unit failure noise, `login:` reachability, and minimal code/syscall-overhead footprint.

---

## Step 3 (Action) — Productionize winning `NETLINK_ROUTE` strategy

Promote the winning variant from Step 2 into production code with:
- Clear scope gating (no regressions on Linux hosts where real `NETLINK_ROUTE` is needed or unaffected).
- Failing-first Gauntlet E2E and unit tests covering the exact `NETLINK_ROUTE` message/errno paths.
- Synced `crates/mirage/src/tracer/AGENTS.md`.
- Empirical confirmation that Ubuntu Noble `systemd 255` reaches `login:` and root shell on `aarch64-linux-android`.

---

## Step 4 (Experiment) — Virtual FIFOs for SELinux-restricted Android

- **Hypothesis:** When Android SELinux denies `mknodat(S_IFIFO)` with `EACCES`, representing the FIFO as a `VirtualFileMeta` `S_IFIFO` placeholder backed by a real kernel `pipe2` inode preserves full POSIX FIFO semantics (`O_RDONLY`/`O_WRONLY`/`O_NONBLOCK`/`ENXIO`, `PIPE_BUF`, `epoll`/`poll`, `splice`, `EOF`/`EPIPE`/`SIGPIPE`) so Void Linux `runit`/`runsv` boots to `login:`.
- **Falsifier:** Android SELinux blocks guest re-opening of the tracer's `/proc/<tracer_pid>/fd/<n>` pipe fd, or `runsv` deadlocks/misbehaves on `supervise/ok`/`supervise/control` open/close edge cases.
- **Competing Variants:**
  - **Variant A (`/proc/<tracer_pid>/fd/<n>` pipe re-open):** Hold one kernel `pipe2` per active virtual FIFO in the hypervisor and rewrite guest `openat` of the placeholder to `/proc/<tracer_pid>/fd/<pipe_fd>` so Linux's own `fifo_open()` handles rendezvous, blocking, `ENXIO`, and reader/writer refcounting natively.
  - **Variant B (`SCM_RIGHTS` FD-passing channel):** If Android SELinux blocks `/proc/<tracer_pid>/fd/<n>` across same-UID processes, pass real `pipe2` read/write ends to the guest via `SCM_RIGHTS` while tracking reader/writer open counts in the hypervisor to enforce `ENXIO`/blocking.
  - **Variant C (Abstract `AF_UNIX` broker):** Fallback userspace FIFO broker over abstract `SOCK_STREAM` sockets if neither Variant A nor Variant B works under Android SELinux.
- **Probe:** Run a focused on-device probe on `aarch64-linux-android` testing `openat("/proc/<tracer_pid>/fd/<n>")` on a `pipe2` fd and `SCM_RIGHTS` FD passing under `shell` UID, then validate the viable variant against `mkfifo` + `runsv /etc/sv/agetty-console` from the cached Void Linux rootfs.

---

## Step 5 (Action) — Productionize winning virtual FIFO strategy

Promote the winning variant from Step 4 into production code with:
- Placeholder creation via `O_CREAT | O_EXCL` on `mknod`/`mknodat(S_IFIFO)` `EACCES` (never clobbering existing files).
- `S_IFIFO` reporting in `stat`/`lstat`/`fstat`/`statx` and `DT_FIFO` in `getdents64`.
- Full POSIX FIFO rendezvous tests (`O_RDONLY`, `O_WRONLY`, `O_WRONLY | O_NONBLOCK` → `ENXIO`, `O_RDWR`, `EOF`, `EPIPE`/`SIGPIPE`, `PIPE_BUF`, `unlink` while open).
- Synced `AGENTS.md` files and Void Linux `runit` boot verification on `aarch64-linux-android`.

---

## Step 6 (Action) — 5-distro Android boot verification and plan archive

- Run `MIRAGE_REMOTE_HOST=carbon ./scripts/android-test-all.sh --distros all -p mirage --test e2e -- boot:: --include-ignored --nocapture --test-threads=1` and confirm all 20 tests pass (Alpine 4/4, Ubuntu Noble 2/2, Fedora 43 2/2, Arch Linux 2/2, Void Linux 1/1, `reboot::` 9/9).
- Run `./scripts/check.sh --pre-commit` (zero warnings across all targets).
- Update `TODO.md` (and `crates/mirage/src/tracer/AGENTS.md` if needed) and `git mv plan/ANDROID_FULL_DISTRO_BOOT.md plan/done/ANDROID_FULL_DISTRO_BOOT.md`.
