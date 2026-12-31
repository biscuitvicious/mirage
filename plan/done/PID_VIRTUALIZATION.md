# Coherent PID Virtualization Plan (--init Mode)

## Roadmap & Status

- [x] **Step 1 (Experiment)** — [Validate `PTRACE_SETSIGINFO` and `siginfo_t` rewriting on Linux and Android](#step-1-experiment--validate-ptrace_setsiginfo-and-siginfo_t-rewriting-on-linux-and-android) *(promoted → Step 3)*
- [x] **Step 2 (Action)** — [Add `--init` mode, mode-aware seccomp filter, `PidMap`, and basic PID getters](#step-2-action--add---init-mode-mode-aware-seccomp-filter-pidmap-and-basic-pid-getters)
- [x] **Step 3 (Action)** — [Virtualize `kill`/`tkill`/`tgkill` and `siginfo_t.si_pid` signal delivery](#step-3-action--virtualize-killtkilltgkill-and-siginfo_tsi_pid-signal-delivery)
- [x] **Step 4 (Action)** — [Bidirectional `wait4`/`waitid` translation and PID 1 orphan reparenting](#step-4-action--bidirectional-wait4waitid-translation-and-pid-1-orphan-reparenting)
- [x] **Step 5 (Action)** — [Extend `ProcFilesystem` for Init Mode (`/proc/<guest_pid>` filtering and synthesis)](#step-5-action--extend-procfilesystem-for-init-mode-procguest_pid-filtering-and-synthesis)
- [x] **Step 6 (Action)** — [Virtualize process groups, sessions, and controlling-terminal queries](#step-6-action--virtualize-process-groups-sessions-and-controlling-terminal-queries)
- [x] **Step 7 (Experiment)** — [Evaluate advanced PID consumers (`pidfd_open`, `fcntl`, `SO_PEERCRED`) on real Alpine workloads](#step-7-experiment--evaluate-advanced-pid-consumers-pidfd_open-fcntl-so_peercred-on-real-alpine-workloads) *(selective → Step 8)*
- [x] **Step 8 (Action)** — [Land promoted PID consumers, promote `--rootfs` to `--init`, and validate Alpine init workloads](#step-8-action--land-promoted-pid-consumers-promote---rootfs-to---init-and-validate-alpine-init-workloads)

---

## Executive Summary

### Goal

Deliver an opt-in `--init` mode providing a coherent, all-or-nothing virtual PID namespace where the root guest process is PID 1 and `getpid`/`getppid`/`gettid`, `kill`/`tkill`/`tgkill`, `siginfo_t.si_pid`, `wait4`/`waitid`, orphan reparenting, PGIDs/SIDs, `prlimit64`, and `/proc/<guest_pid>` all agree.

### Prerequisites & Foundations

- **Prerequisite plan:** [`ROOTFS_AND_PROCFS.md`](ROOTFS_AND_PROCFS.md) delivers the `--rootfs` layout macro and pure virtual `ProcFilesystem` (`Mount::Proc`, `-m /proc:proc`) on `HostBacking::Virtual`, including the `Option<Shared<PidMap>>` extension hook consumed by Step 5 below.
- **Already landed:**
  - Pure virtual filesystems (`plan/done/PURE_VIRTUAL_FILESYSTEMS.md`): `memfd` materialization at `open` time (temp-file fallback on Android) — eliminating any need to trap `read()` in seccomp.
  - Node hiding & root detachment (`plan/done/HIDE_AND_MASKING.md`).
  - `tracer/handle/proc_fd.rs`: tracee-context `/proc/self/{fd,cwd,exe,root}` and `/proc/thread-self/...` rewriting.
  - `tracer/handle/resource.rs`: `prlimit64` already checks `/proc/{pid}` existence.
  - `tracer/seccomp.rs`: `getpid` is explicitly verified **not** to be in the BPF filter (`assert!(!is_seccomp_traced_syscall(getpid))`).

### Governing Invariants

1. **Coherence over partial isolation:** Never lie about PIDs partially. In VFS Mode (default), PIDs/signals/wait/PGIDs remain completely host-transparent. In Init Mode (`--init`), *every* PID-bearing syscall, signal delivery, wait return, and `/proc` view translates through the same `PidMap`.
2. **Never trap `read()` in seccomp:** All synthesized `/proc` file contents are materialized at `open` time via `Filesystem::virtual_open_content` (`memfd`, with temp-file fallback on Android). `read`, `pread64`, `mmap`, and `lseek` stay permanently out of the seccomp BPF filter.
3. **Host PIDs never leak in Init Mode:** Any host PID outside the tracked guest tree is invisible in `/proc` readdir, returns `ENOENT` on `/proc/<host_pid>`, and returns `ESRCH` on `kill`/`tkill`/`tgkill`/`prlimit64`. If a signal arrives from outside the tree, `si_pid` is rewritten to `0` (mirroring kernel behavior for cross-namespace senders).
4. **Monotonic, non-reused guest PIDs:** `PidMap` starts at `1` for the root guest and increments monotonically (`AtomicU32`/counter). Skipping host PID reuse guarantees no ABA races on delayed signals, `wait4`, or stale `/proc` opens.
5. **Single source of truth for `/proc`:** `ProcFilesystem` consumes `Shared<PidMap>` directly alongside `MountStack::active_filesystems()` and `Shared<UtsState>`.

---

## Living Truth Table

| Mode | Operation / Path | Expected Kernel-Fidelity Outcome |
|------|------------------|----------------------------------|
| VFS | `getpid()` / `kill()` / `wait4()` | Untraced by seccomp; pure host PIDs, zero overhead |
| Init (`--init`) | Root guest `getpid()` / `getppid()` / `gettid()` | `1` / `0` / `1` |
| Init (`--init`) | Child spawned by PID 1: `getppid()` | `1` |
| Init (`--init`) | Thread spawned by guest PID `G`: `getpid()` / `gettid()` | `G` / unique guest TID `T` (shares TGID `G`) |
| Init (`--init`) | `kill(host_out_of_tree_pid, 0)` | `-ESRCH` |
| Init (`--init`) | `kill(guest_pid, sig)` from inside tree | Translates `guest_pid -> host_pid`; signal's `si_pid` rewritten to sender's guest PID |
| Init (`--init`) | Signal arriving from host outside guest tree | Delivered with `si_pid = 0` (or preserved for `SI_KERNEL`) |
| Init (`--init`) | `wait4(-1, ...)` / `waitid(P_ALL, ...)` | Returns guest PID of reaped child; `WNOHANG` returns `0` when children remain |
| Init (`--init`) | Grandchild orphaned after parent exits | Reparented to guest PID `1` (`getppid() == 1`); PID 1 reaps it |
| Init (`--init`) | `getdents64("/proc")` | Emits only guest PIDs + standard non-numeric `/proc` entries; host PIDs and kernel threads hidden |
| Init (`--init`) | `open("/proc/<host_pid>/status")` | `-ENOENT` (when `host_pid` is not mapped to any guest PID) |
| Init (`--init`) | `open("/proc/<guest_pid>/status")` | `Pid:`, `Tgid:`, `PPid:`, `TracerPid:` (`0` or virtualized) all use guest PIDs |
| Init (`--init`) | `open("/proc/<guest_pid>/stat")` | Fields `pid`, `ppid`, `pgrp`, `session`, `tpgid` all use guest IDs |
| Init (`--init`) | `readlink("/proc/self")` / `readlink("/proc/thread-self")` | Guest `<guest_tgid>` / `<guest_tgid>/task/<guest_tid>` |
| Init (`--init`) | `setsid()` / `setpgid(0, 0)` / `kill(-guest_pgid, sig)` | Updates virtual PGID/SID tables; negative PID signals all members matching virtual PGID |
| Init (`--init`) | `prlimit64(guest_pid, ...)` / `prlimit64(out_of_tree_pid, ...)` | Translates `guest_pid -> host_pid` (or `-ESRCH` if out of tree) |
| Init (`--init`) | `pidfd_open(guest_pid, flags)` / `pidfd_open(out_of_tree_pid, flags)` | Translates `guest_pid -> host_tgid` (or `-ESRCH` if out of tree); `pidfd_send_signal`/`pidfd_getfd` inherit correctness |
| Init (`--init`) | `getsockopt(fd, SOL_SOCKET, SO_PEERCRED, ...)` | Rewrites `ucred.pid` via `PidMap` (`0` if out of tree); note `dbus-daemon` under `--uid 0` also needs `ucred.uid`/`ucred.gid` consistency |
| Init (`--init`) | `fcntl(F_GETLK/F_OFD_GETLK)` / `fcntl(F_SETOWN/F_GETOWN/F_SETOWN_EX/F_GETOWN_EX)` | Translates `l_pid` and owner PID/PGID bidirectionally (musl lowers `F_GETOWN` to `F_GETOWN_EX`) |

---

### Step 1 (Experiment) — Validate `PTRACE_SETSIGINFO` and `siginfo_t` rewriting on Linux and Android

1. **Hypothesis:** Intercepting signal-delivery stops in `hypervisor.rs` and rewriting `siginfo_t.si_pid` via `PTRACE_GETSIGINFO` + `PTRACE_SETSIGINFO` before injecting the signal delivers the spoofed sender PID intact to `SA_SIGINFO` handlers across Linux (`x86_64`, `aarch64`) and Android seccomp/ptrace environments — including kernel-generated `SIGCHLD` and `SIGIO`.
2. **Falsifier:** `PTRACE_SETSIGINFO` fails with `EINVAL`/`EPERM`, Android SELinux/seccomp blocks it, or `SIGCHLD`/`SIGIO` ignore rewritten `si_pid` / `si_code` fields or fail to trigger for the target guest.
3. **Competing Variants:**
   - **Variant A (`PTRACE_SETSIGINFO` in-place rewrite):** On every signal-delivery stop carrying a PID-bearing `si_code` (`SI_USER`, `SI_QUEUE`, `SI_TKILL`, `CLD_*`, `POLL_*`), read `siginfo_t`, translate `si_pid` (or zero it if out-of-tree), write back with `PTRACE_SETSIGINFO`, and resume with the signal.
   - **Variant B (Suppress + re-queue via `rt_sigqueueinfo` / `pidfd_send_signal`):** Suppress the original signal and re-inject a forged `siginfo_t` from tracer or tracee context (only if Variant A fails on a specific kernel/signal class).
4. **Probe:** Uncommitted minimal prototype in `hypervisor.rs` exercised by a small `SA_SIGINFO` probe test covering `kill`, `sigqueue`, `tgkill`, `SIGCHLD` (exit + stop), and out-of-tree host sender, run on host Linux and Android target (aarch64 device or x86_64 emulator).

**Result (`Promote → Step 3 (Action)` — Variant A selected; Variant B unnecessary):**

| Case | `si_code` | Host Linux (`x86_64`) | Android (`aarch64` device) | Notes |
|------|-----------|-----------------------|------------------------------|-------|
| `kill(self, SIGUSR1)` | `SI_USER` (`0`) | `Ok(())` → `si_pid=42` | `Ok(())` → `si_pid=42` | In-tree sender rewritten |
| `rt_sigqueueinfo` (`sival_int=0x1234`) | `SI_QUEUE` (`-1`) | `Ok(())` → `si_pid=42`, `val=4660` | `Ok(())` → `si_pid=42`, `val=4660` | `si_value` preserved intact |
| `tgkill(me, tid, SIGUSR1)` | `SI_TKILL` (`-6`) | `Ok(())` → `si_pid=42` | `Ok(())` → `si_pid=42` | In-tree sender rewritten |
| Child `exit(7)` | `CLD_EXITED` (`1`) | `Ok(())` → `si_pid=99`, `status=7` | `Ok(())` → `si_pid=99`, `status=7` | `si_status` preserved |
| Child `SIGSTOP` / `SIGCONT` | `CLD_STOPPED` (`5`) / `CLD_CONTINUED` (`6`) | `Ok(())` → `(99, 99)` | `Ok(())` → `(99, 99)` | Rewritten cleanly (also `CLD_KILLED=2` observed on cleanup) |
| Out-of-tree host `kill(guest, SIGUSR2)` | `SI_USER` (`0`) | `Ok(())` → `si_pid=0` | `Ok(())` → `si_pid=0` | Cross-namespace sender zeroed |
| Pipe `SIGIO` (`F_SETOWN` + `O_ASYNC`) | `SI_KERNEL` (`128`) | `Ok(())` (passthrough, `si_pid_raw=0`) | `Ok(())` (passthrough, `si_pid_raw=0`) | **Not PID-bearing** — never rewrite offset 16 |

- **Invariants learned:**
  - `PTRACE_GETSIGINFO` (`0x4202`) + `PTRACE_SETSIGINFO` (`0x4203`) work identically on glibc `x86_64` (`u32` request) and Android bionic `aarch64` (`i32` request) with zero SELinux/seccomp blocking.
  - On 64-bit Linux (`x86_64` and `aarch64`), `si_pid` sits at byte offset `16` of `libc::siginfo_t` for `_kill`, `_rt`, and `_sigchld` (`debug_assert_eq!` verified against `info.si_pid()`).
  - Restrict rewriting to the explicit PID-bearing `si_code` allowlist: `SI_USER` (`0`), `SI_QUEUE` (`-1`), `SI_TKILL` (`-6`), and for `SIGCHLD`: `CLD_EXITED` (`1`), `CLD_KILLED` (`2`), `CLD_DUMPED` (`3`), `CLD_STOPPED` (`5`), `CLD_CONTINUED` (`6`). Never rewrite `SI_KERNEL` (`128`) or `POLL_*` (`SIGIO` uses `_sigpoll.si_band` at offset 16, not `si_pid`).
  - Note: Android `SIGRTMIN` is a function (`libc::SIGRTMIN()`), returning `42` on the tested device vs `34` on Linux `x86_64`.

---

### Step 2 (Action) — Add `--init` mode, mode-aware seccomp filter, `PidMap`, and basic PID getters

Introduce `--init` as an opt-in mode that enables full PID namespace virtualization without imposing any seccomp or tracer overhead on default VFS Mode runs.

**Scope & files:**
- `crates/mirage/src/app.rs` & `crates/mirage/src/tracer/bootstrap.rs`: add `--init` flag and `init_mode: bool` on `BootstrapOptions` / `Mirage::init(bool)`.
- `crates/mirage/src/tracer/seccomp.rs`: make BPF filter construction mode-aware (`init_mode: bool`).
  - When `init_mode == false`: **keep existing filter unchanged** (`getpid` remains untraced; preserve existing assertion).
  - When `init_mode == true`: add PID/signal/wait/PGID/SID syscalls (`getpid`, `getppid`, `gettid`, `kill`, `tkill`, `tgkill`, `wait4`, `waitid`, `getpgrp`, `getpgid`, `getsid`, `setpgid`, `setsid`).
  - **Hard invariant:** `read`, `pread64`, `mmap`, and `lseek` are **never** added to the BPF filter in either mode.
- New `crates/mirage/src/tracer/pid_map.rs`: bidirectional `PidMap` shared across the hypervisor's guest tree:
  - Maps `host_tid <-> guest_tid` and tracks `guest_tgid` (thread group leader), `guest_ppid`, `guest_pgid`, `guest_sid`, and alive/zombie state.
  - Root guest process registered at bootstrap with `guest_pid = 1`, `guest_tgid = 1`, `guest_ppid = 0`, `guest_pgid = 1`, `guest_sid = 1`.
  - Monotonic counter starting at `2` (never reusing freed guest IDs).
  - Updated on `PTRACE_EVENT_FORK`, `PTRACE_EVENT_VFORK`, `PTRACE_EVENT_CLONE`, `PTRACE_EVENT_EXEC`, and `PTRACE_EVENT_EXIT`.
- Basic PID getter handlers (in `tracer/handle/`):
  - `getpid` → `guest_tgid`
  - `getppid` → `guest_ppid`
  - `gettid` → `guest_tid`
- `crates/mirage/src/tracer/handle/resource.rs`: translate `prlimit64`'s `pid` argument through `PidMap` when `init_mode == true` (returning `ESRCH` for non-zero out-of-tree PIDs) and check `/proc/<host_pid>` existence using the translated host PID.

**Edge cases:**
- `CLONE_THREAD` shares caller's `guest_tgid` and `guest_ppid`, receives a new unique `guest_tid`.
- `fork`/`vfork` creates a new `guest_tgid == guest_tid`, inherits caller's `guest_pgid`/`guest_sid`, sets `guest_ppid = caller.guest_tgid`.
- `0` PID argument in `prlimit64` always refers to the calling thread.

---

### Step 3 (Action) — Virtualize `kill`/`tkill`/`tgkill` and `siginfo_t.si_pid` signal delivery

Ensure every signal sent *or* received within an `--init` guest tree uses guest PIDs consistently.

**Scope & files:**
- New `crates/mirage/src/tracer/handle/signal.rs` (wired into dispatcher and `auto_resolve.rs` when `init_mode == true`):
  - `kill(pid, sig)`:
    - `pid > 0`: translate `guest_pid -> host_tgid`; if unmapped/out-of-tree, return `-ESRCH`.
    - `pid == 0`: target caller's virtual process group (full negative/group fan-out rules completed in Step 6, or `kill(0, sig)` over `PidMap` PGID members here).
    - `pid == -1`: fan out to every live guest process except PID 1 (and caller per Linux rules) — never execute a real host `kill(-1, sig)`!
    - `pid < -1`: translate `-guest_pgid` (Step 6 handles full PGID/SID semantics; fail safe with `-ESRCH` until Step 6 lands, never forwarding a negative guest PID to the host kernel).
  - `tkill(tid, sig)`: translate `guest_tid -> host_tid` (or `-ESRCH`).
  - `tgkill(tgid, tid, sig)`: translate both `guest_tgid -> host_tgid` and `guest_tid -> host_tid`, verifying `tid` belongs to `tgid` (else `-ESRCH`).
- `crates/mirage/src/tracer/hypervisor.rs`: apply the winning signal-delivery rewriting mechanism from **Step 1** on signal-delivery stops when `init_mode == true`:
  - Map `si_pid` through `PidMap::host_to_guest`.
  - If sender is outside the guest tree, rewrite `si_pid = 0`.
  - Preserve `si_pid` rewriting strictly for the validated PID-bearing `si_code` allowlist from Step 1: `SI_USER`, `SI_QUEUE`, `SI_TKILL`, and `SIGCHLD` (`CLD_EXITED`, `CLD_KILLED`, `CLD_DUMPED`, `CLD_STOPPED`, `CLD_CONTINUED`). Leave `SI_KERNEL` and `POLL_*` (`SIGIO`) untouched (offset 16 holds `_sigpoll.si_band`, not `si_pid`).

**Safety invariant:**
- A guest in `--init` mode must **never** be able to pass a raw `-1` or negative guest PGID through to the host `kill(2)` syscall.

---

### Step 4 (Action) — Bidirectional `wait4`/`waitid` + `fork`/`clone` return-value translation and PID 1 orphan reparenting

Keep process creation and lifecycle waits coherent with guest PID 1.

**Scope & files:**
- `crates/mirage/src/tracer/handle/` (`clone.rs` / `handle.rs`):
  - Translate `fork`/`vfork`/`clone`/`clone3` exit return values (`host_child_tid -> guest_tid` via `PidMap::host_to_guest`) so `let pid = fork(); ... kill(pid, ...); waitpid(pid, ...);` stays 100% coherent for shells (`sh`), `std::process::Command`, and tests.
  - Rewrite 4-byte `CLONE_PARENT_SETTID` / `CLONE_CHILD_SETTID` outputs at `PTRACE_EVENT_CLONE`/`FORK`/`VFORK` while the child is still frozen (handling arch-specific `clone` arg indices: `x86_64` `args[3]` vs `aarch64` `args[4]` for `child_tid`, and `clone3` `clone_args` offsets 16/24) so glibc/musl/bionic `pthread_create`/`pthread_kill`/`pthread_join` and `fork()` TLS TIDs all carry `guest_tid`.
- `crates/mirage/src/tracer/handle/` (new `wait.rs` or inside `signal.rs` / `process.rs` handler):
  - `wait4(pid, wstatus, options, rusage)`:
    - Entry: translate `pid > 0` from `guest_pid -> host_pid` (return `-ECHILD` if unmapped or not a child of caller). Handle `pid == -1` (any child), `pid == 0` (caller's virtual PGID), and `pid < -1` (virtual PGID `-pid`, completed in Step 6).
    - Exit: if return value `> 0`, translate returned `host_pid -> guest_pid` before returning to tracee.
  - `waitid(idtype, id, infop, options, rusage)`:
    - Entry: translate `P_PID` (`id -> host_pid`), handle `P_ALL`, and defer/complete `P_PGID` with Step 6.
    - Exit: rewrite `siginfo_t.si_pid` written to `infop` from `host_pid -> guest_pid` (preserving `si_code`, `si_status`, `si_uid`).
  - Handle `WNOHANG` cleanly (return `0`, leaving `infop` zeroed as Linux specifies for `waitid`).
- Orphan reparenting in `PidMap` + `hypervisor.rs` / `bootstrap.rs`:
  - Evaluate `PR_SET_CHILD_SUBREAPER` on the guest PID 1 process at bootstrap vs. tracer-side logical reparenting in `PidMap`.
  - **Prefer `PR_SET_CHILD_SUBREAPER` on PID 1** when available so the kernel itself re-parents orphans to PID 1 (making `wait4(-1)`/`waitid(P_ALL)` work natively without synthetic wait queues), with `PidMap` updating `guest_ppid = 1` when a parent exits. Validate behavior on both Linux and Android; fall back to logical reparenting only if `PR_SET_CHILD_SUBREAPER` is restricted.

---

### Step 5 (Action) — Extend `ProcFilesystem` for Init Mode (`/proc/<guest_pid>` filtering and synthesis)

Wire `Shared<PidMap>` into the `ProcFilesystem` introduced by [`ROOTFS_AND_PROCFS.md`](ROOTFS_AND_PROCFS.md) so `/proc` presents a complete, leak-free PID namespace when `init_mode == true`.

**Scope & files:**
- `crates/mirage/src/tracer/vfs/procfs.rs`:
  - In Init Mode, `virtual_readdir("/proc")` emits non-numeric `/proc` entries plus **only** live guest PIDs from `PidMap` (hiding all host PIDs and kernel threads).
  - Accessing `/proc/<numeric>` checks `PidMap`:
    - Unmapped host PID → `-ENOENT`.
    - Valid guest PID → maps internally to the corresponding host `/proc/<host_pid>` for reading raw metadata, synthesizing rewritten views via `virtual_open_content` (`memfd`).
  - Rewrite PID-bearing files at `open()` time:
    - `/proc/<guest_pid>/status` and `/proc/<guest_pid>/task/<guest_tid>/status`: rewrite `Pid:`, `Tgid:`, `PPid:`, `TracerPid:` (`0` or virtualized), `NSpgid:`/`NStgid:`/`NSpid:`/`NSsid:` if present.
    - `/proc/<guest_pid>/stat` and `/proc/<guest_pid>/task/<guest_tid>/stat`: carefully preserve parenthesized `comm` (which may contain spaces and `)` — parse from `rfind(')')`), then rewrite `pid`, `ppid`, `pgrp`, `session`, `tpgid`.
    - `/proc/<guest_pid>/statm`, `cmdline`, `environ`, `maps`, `fd/`, `cwd`, `exe`, `root`: forward cleanly from the mapped host `/proc/<host_pid>/...` (with `cwd`/`exe`/`root`/`fd/` masked through the VFS as today).
    - `/proc/loadavg`: rewrite the last-created-PID field (field 5) to the latest guest PID (or `0` if none mapped).
  - `/proc/self` → `<guest_tgid>`, `/proc/thread-self` → `<guest_tgid>/task/<guest_tid>`.
- `crates/mirage/src/tracer/handle/proc_fd.rs`: recognize guest PIDs (and guest TIDs) via `PidMap` when resolving `/proc/<pid>/{fd,cwd,exe,root}` and `/proc/<pid>/task/<tid>/...`.

**Invariants:**
- Never pass a raw guest PID to host `/proc/<guest_pid>` (would inspect an unrelated host process!).
- `read()` stays out of the seccomp BPF filter.

---

### Step 6 (Action) — Virtualize process groups, sessions, and controlling-terminal queries

Complete job-control and daemonization coherence inside `--init` mode so shells (`sh`/`bash`/`ash`), `tini`, and `dumb-init` behave accurately.

**Scope & files:**
- `crates/mirage/src/tracer/pid_map.rs`: maintain virtual `guest_pgid` and `guest_sid` per process, enforcing POSIX/Linux rules (`setsid()` fails with `EPERM` if caller is already a process group leader; `setpgid()` rejects cross-session moves, post-`exec` child changes with `EACCES`, and unknown/non-child targets with `ESRCH`).
- `crates/mirage/src/tracer/handle/signal.rs` (and `wait.rs`):
  - `getpgrp()` → caller's `guest_pgid`.
  - `getpgid(pid)` → `0` means caller; else look up `guest_pid` (or `-ESRCH`).
  - `getsid(pid)` → `0` means caller; else look up `guest_pid` (or `-ESRCH`).
  - `setpgid(pid, pgid)` → validate and update virtual `guest_pgid` in `PidMap`.
  - `setsid()` → if not already a process group leader, assign `guest_pgid = guest_sid = caller.guest_tgid` and return it.
  - Complete `kill(-guest_pgid, sig)`, `kill(0, sig)`, `wait4(-guest_pgid, ...)`, `wait4(0, ...)`, and `waitid(P_PGID, guest_pgid, ...)`.
- `ioctl(TIOCGPGRP)` / `ioctl(TIOCSPGRP)` (add targeted `ioctl` handling only when `init_mode == true`):
  - Translate terminal foreground process group IDs bidirectionally between virtual `guest_pgid` and host PGID (or store virtual foreground PGID per tty).
  - Verify whether `ioctl` should be filtered via seccomp BPF `arg1` match (only trapping `TIOCGPGRP`/`TIOCSPGRP`) to avoid overhead on unrelated `ioctl`s.

---

### Step 7 (Experiment) — Evaluate advanced PID consumers (`pidfd_open`, `fcntl`, `SO_PEERCRED`) on real Alpine workloads

1. **Hypothesis:** Real Alpine init/shell/service workloads (e.g., `tini`, `dumb-init`, `busybox ash`, `apk`, `sshd`/`dbus` smoke tests) primarily hit PID APIs covered by Steps 2–6; only a small subset of `pidfd_open`, `fcntl(F_GETLK/F_SETOWN)`, or `getsockopt(SO_PEERCRED)` actually appear in practice and matter for fidelity.
2. **Falsifier:** Workloads either fail loudly due to untranslated PIDs in `pidfd_open`/`fcntl`/`SO_PEERCRED` (showing they are required for Step 8) or never invoke them / work cleanly without them (showing they should remain deferred).
3. **Competing Variants:**
   - **Variant A (Full translation):** Intercept and translate `pidfd_open` (host PID translation), `fcntl(F_GETLK/F_SETLK/F_SETOWN/F_GETOWN)` (`l_pid` and owner PID translation), and `getsockopt(SO_PEERCRED)` (`ucred.pid` rewrite).
   - **Variant B (Minimal / selective):** Translate only the specific syscalls/commands observed in failing Alpine workloads; leave unused ones untraced or document them as known limits.
4. **Probe:** Run an uncommitted Alpine workload suite under `--init` with seccomp logging/tracing on `pidfd_open`, `pidfd_send_signal`, `fcntl`, and `getsockopt(SO_PEERCRED)`, recording every hit and every failure.

**Result (`Promote → Step 8 (Action)` — Variant B selective):**

Promoted to Step 8:
- **`pidfd_open(pid, flags)`** (live hit in `dbus-daemon` and Python probe; translating it makes `pidfd_send_signal`/`pidfd_getfd` target the right guest process).
- **`getsockopt(fd, SOL_SOCKET, SO_PEERCRED)`** (live hit in `dbus-daemon` and Python probe; leaks host PID, and under `--uid 0` breaks `dbus-daemon` peer auth due to host UID mismatch).
- **`fcntl` (`F_GETLK`, `F_OFD_GETLK`, `F_SETOWN`, `F_GETOWN`, `F_SETOWN_EX`, `F_GETOWN_EX`)** (zero Alpine workload hits, but `fcntl` is already in `SECCOMP_TRACE_SYSCALLS`, so fixing confirmed `l_pid` leaks and `F_SETOWN` misdirection adds zero extra BPF overhead).

Deferred (0 hits across all real Alpine workloads): `SO_PEERPIDFD`, `SO_PASSCRED`/`SCM_CREDENTIALS`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, `getpriority`/`setpriority`, `sched_*`, `ioprio_*`, `kcmp`, `process_vm_readv`/`process_vm_writev`.

| Workload | Result | `[pid-probe]` Hits | Leaks / Failures Observed |
|----------|--------|--------------------|---------------------------|
| A: Busybox `ash` (`ps`, `pidof`, job control, `setsid`, `flock`, `/proc`) | `RC=0` | 0 | None for PID consumers. Unrelated quirk: `comm` is `ld-musl-x86_64.` under virtualized loader, so `pidof sh` returned empty. |
| B (offline): `apk info`, `apk list --installed`, `apk audit` | `RC=0` | 0 | None (`apk audit` reports usermode unsupported as expected). |
| B (online): `apk update && apk add` (24 pkgs: `tini`, `dumb-init`, `dbus`, `openssh-server`, `python3`) | `RC=0` | 0 | None. |
| C1: `tini` (0.19.0-r3) as PID 1 (child kill + orphan reaping) | `RC=0` | 0 | None (`tini_ok`). |
| C2: `dumb-init` (1.2.5-r4) as PID 1 (child kill + orphan reaping) | `RC=0` | 0 | None (`dumb_init_ok`). |
| C3: `tini` `SIGTERM` forwarding (`kill -TERM 1`) | `RC=0` | 0 | None (`got_sigterm`). |
| D1: `dbus-daemon` + `dbus-send` (`--uid 0 --gid 0`) | `RC=0` (bus call failed) | `pidfd_open(3)` → `Ok(4)`; `getsockopt(SO_PEERCRED)` ×2 → `Ok(0)` | Opened host PID 3; `dbus-send` failed with *"Did not receive a reply"* (peer `ucred.uid` was host UID `1000`, not virtual UID `0`). |
| D1: `dbus-daemon` + `dbus-send` (host UID `1000`) | `RC=0` | `pidfd_open(2)` → `Ok(4)`, `pidfd_open(3)` → `Ok(11)`; `getsockopt(SO_PEERCRED)` ×2 → `Ok(0)` | `GetConnectionCredentials` returned a real `ProcessFD` pointing to **host PID 3** via untranslated `pidfd_open`. |
| D2: `ssh-keygen -A && /usr/sbin/sshd -t` (`--uid 0 --gid 0`) | `RC=0` | 0 | None (`sshd_ok`). |
| E: Python 3 micro-probes (`pidfd_open`, `pidfd_send_signal`, `F_SETLK`/`F_GETLK`, `F_SETOWN`/`F_GETOWN`, `SO_PEERCRED`) | `RC=0` | All probed syscalls | `pidfd_open(2)` opened host PID 2 (`pidfd_send_signal` → `EPERM`); `F_GETLK` leaked `l_pid=3864933` (vs guest `2`); `F_SETOWN(1)` succeeded targeting host PID 1; `SO_PEERCRED` leaked `ucred=(3864932, 1000, 1000)` (vs guest `1`). |

- **Invariants / surprises learned:**
  - **musl lowers `fcntl(fd, F_GETOWN)` to `F_GETOWN_EX` (cmd `16`)**, not `F_GETOWN` (`9`) — Step 8 must handle both `F_GETOWN`/`F_SETOWN` and `F_GETOWN_EX`/`F_SETOWN_EX`.
  - **`dbus-daemon` uses `pidfd_open` + `SO_PEERCRED` unconditionally**; without translating `pidfd_open`, guests can open host kernel threads and pass them as `ProcessFD`.
  - **Virtual identity interacts with `SO_PEERCRED`**: when `--uid`/`--gid` is set, `ucred.uid`/`ucred.gid` should also reflect virtual identity so local AF_UNIX peers (like `dbus-daemon` under `--uid 0`) don't fail authentication.
  - **Out-of-scope discovery:** Alpine binaries invoked via Mirage's virtualized `ld-musl-x86_64.so.1` loader display `comm = ld-musl-x86_64.` in `/proc/<pid>/{status,stat}`, breaking `pidof sh` — track separately from PID consumer translation.

---

### Step 8 (Action) — Land promoted PID consumers, promote `--rootfs` to `--init`, and validate Alpine init workloads

Close out `--init` Mode and make `--rootfs` provide a full container-like environment by default.

**Scope & files:**
- Implement the promoted PID consumers from Step 7:
  - **`pidfd_open(pid, flags)`** (add to `SECCOMP_INIT_TRACE_SYSCALLS`): translate `guest_pid -> host_tgid` (or `-ESRCH` for unmapped/out-of-tree PIDs). `pidfd_send_signal` and `pidfd_getfd` operate on the opened `pidfd` and inherit correctness.
  - **`getsockopt(fd, SOL_SOCKET, SO_PEERCRED)`** (filter via seccomp BPF `arg1 == SOL_SOCKET && arg2 == SO_PEERCRED` in `--init` mode, or trace selectively): rewrite `ucred.pid` via `PidMap` (`0` if out of tree), and rewrite `ucred.uid`/`ucred.gid` when virtual identity is active so `dbus-daemon` under `--uid 0` works coherently.
  - **`fcntl` (`F_GETLK`, `F_OFD_GETLK`, `F_SETOWN`, `F_GETOWN`, `F_SETOWN_EX`, `F_GETOWN_EX`)** (already in `SECCOMP_TRACE_SYSCALLS`): translate `flock.l_pid` on `F_GETLK`/`F_OFD_GETLK` exit and owner PID/PGID bidirectionally on `F_SETOWN`/`F_GETOWN`/`F_SETOWN_EX`/`F_GETOWN_EX` (remember musl lowers `F_GETOWN` to `F_GETOWN_EX`).
  - Explicitly deferred (0 hits in Step 7): `SO_PEERPIDFD`, `SO_PASSCRED`/`SCM_CREDENTIALS`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, `getpriority`/`setpriority`, `sched_*`, `ioprio_*`, `kcmp`, `process_vm_readv`/`process_vm_writev`.
- `crates/mirage/src/app.rs` & `crates/mirage/src/tracer/bootstrap.rs`: promote `--rootfs` to enable `--init` by default (providing an explicit `--no-init` opt-out for callers that want only the mount layout with host PIDs).
- Add Gauntlet E2E tests (`crates/mirage/tests/e2e_pid_namespace.rs` or matching naming convention) covering:
  - `--rootfs` + `Mount::Proc` truth table (VFS Mode with `--no-init` and full Init Mode default).
  - Alpine `tini`/`dumb-init` PID 1 behavior: signal forwarding, zombie reaping, orphan reparenting.
  - `ps` / `/proc` listing seeing only guest PIDs and accurate `PPid`/`PGID`/`SID`.
  - Busybox `ash` job control (`setpgid`, `setsid`, `kill -PGID`, `wait`).
  - Cross-namespace safety: host PID invisible in `/proc`, `kill(host_pid, 0) == ESRCH`, `prlimit64(host_pid, ...) == ESRCH`, out-of-tree signal delivers `si_pid == 0`.
- Update closest `AGENTS.md` files (`crates/mirage/src/tracer/AGENTS.md`, `crates/mirage/src/tracer/vfs/AGENTS.md`) and `README.md` / `TODO.md` / `ROADMAP.md`, then archive this plan to `plan/done/PID_VIRTUALIZATION.md`.

---

## Risk Register & Explicit Non-Goals

### Risks

| Risk | Mitigation |
|------|------------|
| `PTRACE_SETSIGINFO` restrictions on Android kernels or specific signals (`SIGCHLD`, `SIGIO`) | Isolated in Step 1 Experiment with Variant B fallback before committing handler design |
| `PR_SET_CHILD_SUBREAPER` unavailable or blocked in restricted environments | Verified in Step 4; fall back to tracer-side logical orphan reparenting if needed |
| `ioctl` trapping overhead in Init Mode | Use seccomp BPF `arg1` filtering for `TIOCGPGRP`/`TIOCSPGRP` only; never trap in VFS Mode |
| Parsing `/proc/<pid>/stat` with spaces or `)` in `comm` | Always split after `rfind(')')` rather than naive whitespace splitting |
| Accidentally forwarding negative guest PGID or `-1` to host `kill(2)` | Step 3 safety invariant rejects/fans out all `pid <= 0` in tracer; never passes raw value to host |
| Android lacks `memfd_create` on older kernels | Reuse existing `memfd` + temp-file fallback path already established by `PURE_VIRTUAL_FILESYSTEMS.md` |

### Explicit Non-Goals

- **`/proc/net/*`** network namespace virtualization (Mirage is not a network sandbox).
- **Cgroup path virtualization** (`/proc/<pid>/cgroup`, `/sys/fs/cgroup`).
- **Linux namespace symlinks** (`/proc/<pid>/ns/*`).
- **`audit` subsystem** / netlink audit messages.
- **Robust futex list / mutex owner TID memory inspection** (`set_robust_list` / `FUTEX_WAITERS` owner TIDs in shared memory).
- **Replacing real security isolation** — Mirage provides virtualization convenience, not a security boundary.
