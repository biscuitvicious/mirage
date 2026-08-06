# Coherent PID Namespace Virtualization Plan

> **Status:** **DEFERRED (Project Decision)**  
> **Last updated:** 2026-06-27  
> **Owner:** mirage maintainers  
> **Estimated effort:** 3–6 months of focused work (full-time equivalent).  

> [!IMPORTANT]
> **Project Deferral Notice:**  
> Implementation of this plan—including the `--init` flag and process namespace virtualization—is **deferred indefinitely**.  
> The project's immediate next focus is a subtle but complete redesign of the **VFS overlay mechanisms**, which do not currently work as required. Replicating `proot`'s container capabilities is a secondary goal; Mirage's primary value is providing robust, out-of-the-box partial filesystem virtualization. Process/namespace isolation will not be implemented until VFS correctness is thoroughly validated.

## 1. Design Directive: VFS Mode vs. Init Mode

Mirage supports two distinct, orthogonal operating modes. PID and process namespace virtualization is **strictly opt-in** and does not apply globally:

1.  **VFS Mode (Default):**
    *   Optimized for partial filesystem virtualization (bind mounts, CoW overlays).
    *   No process, thread, signal, or `/proc` namespace virtualization is active.
    *   Processes operate using host-transparent identifiers with native BPF filter execution speed.
2.  **Init Mode (System Isolation):**
    *   Explicitly enabled via the **`--init`** flag or implicitly triggered by the **`--rootfs`** macro.
    *   Triggers the full process, signal, and `/proc` virtualization described in this document.
    *   Designed for running isolated guest OS distributions (like Alpine or Debian) that expect a clean, independent init-process environment starting at PID 1/2.

Low-level layout controls (`-b`, `--mount`) and identity controls (`--uid`, `--gid`) are strictly layout and security boundaries; they do not automatically trigger PID virtualization.

### 1.1 The `--rootfs` Layout Macro

To simplify booting guest distributions and containers, Mirage exposes a high-level **`--rootfs`** CLI parameter. It acts as an integration macro combining VFS layout, system infrastructure, and process virtualization.

#### A. Mount Specification
`--rootfs` accepts as a minimum example a simple directory path that becomes the new root, and should ideally support for a mount specification format that exposes the full VFS configuration capabilities through the macro in a transparent way that "builds" from a simple directory path.

#### B. System Infrastructure Automation
Specifying `--rootfs` automatically mounts key kernel filesystems and virtual devices from the host to the guest context:
*   Redirection of `/proc` and `/sys` to the host endpoints (subject to content-filtering and path-rewriting when `--init` mode is active).
*   Passthrough of `/dev` to provide access to pseudo-terminals (`/dev/pts`), loop devices, and host hardware.
*   As of yet undecided handling of /tmp, but at the very least we should ensure that /tmp is mounted as a rw folder in the guest view.

#### C. Implicit Namespace Promotion
Using `--rootfs` implicitly enables `--init`. Because the user has explicitly requested to pivot the entire process view to a custom guest distribution root, Mirage automatically activates the PID, signal, and `/proc` compatibility layers to ensure standard distribution utilities execute cleanly.

> **Environment note:** once `keep_env` defaults to on (see `TODO.md`), container/jail invocation via `--rootfs`/`--init` must do the **opposite** — start with a **clean** environment (only a default `PATH`), because a container must not inherit the host's environment. The container macro should explicitly opt out (e.g. pass the clean-env flag) rather than rely on the inherit-by-default behavior.

## 2. Executive Summary

When running in **Init Mode** (triggered by `--init` or `--rootfs`), Mirage's long-term goal is to let users "boot" into a guest Linux distribution (Alpine, CoreOS, etc.) on Android without root — the same use-case `proot` serves today, but with a mount-stack filesystem model instead of chroot. For this to work transparently in this mode, the guest OS must see a coherent process tree where `getpid()` returns a stable virtual PID, signals reach the right process, `waitpid()` reports the right child, and `/proc` reflects the guest's view of the world.

**Partial PID virtualization is worse than no PID virtualization.** If `getpid()` returns `2` but `/proc/self/status` shows `441092`, and `SIGCHLD` carries `441092` in `siginfo_t.si_pid`, programs that cross-check these values will misbehave or crash. The coherence contract is simple but absolute:

> **Coherence Invariant:** For any tracee process, every kernel interface that exposes a process identifier must return the *same* guest identifier. Every interface that consumes a process identifier must accept the *same* guest identifier.

This document inventories every surface that participates in that contract, proposes an implementation architecture, and breaks the work into phased milestones when **Init Mode** is active.

## 3. Coherence Contract — The Complete Surface Inventory

### 3.1 Syscalls that *return* a PID/TID/PGID/SID

| Syscall | Returns | Current Status | Guest Impact |
|---|---|---|---|
| `getpid` | Guest PID | **Not virtualized** (host PID) | Required for init detection, self-identification |
| `getppid` | Parent guest PID | **Not virtualized** | Required for process-tree tools (`pstree`, `ps`) |
| `gettid` | Guest TID | **Not virtualized** | Required for thread-aware programs (`htop`, thread pools) |
| `getpgrp` / `getpgid` | Process group ID | **Not virtualized** | Required for job control, `kill` by group |
| `getsid` | Session ID | **Not virtualized** | Required for session leaders, terminal allocation |
| `wait4` / `waitid` | Child PID in status | **Not virtualized** | Parent must see child's guest PID, not host PID |
| `get_robust_list` | TID in list head | **Not virtualized** | Thread cancellation, `pthread_mutex` robustness |

### 3.2 Syscalls that *take* a PID/TID/PGID/SID as argument

| Syscall | Argument | Translation Direction | Guest Impact |
|---|---|---|---|
| `kill` | `pid` (target) | Guest → Host | Signal routing within the guest tree |
| `tkill` | `tid` (target) | Guest → Host | Per-thread signal delivery |
| `tgkill` | `tid` (target) | Guest → Host | Thread-group signal delivery |
| `wait4` / `waitid` | `pid` (target) | Guest → Host | Waiting on specific child |
| `setpgid` | `pid`, `pgid` | Guest → Host (both) | Job control setup |
| `setsid` | (implicit) | N/A — creates new session | Session isolation |
| `process_vm_readv` / `writev` | `pid` (target) | Guest → Host | Cross-process memory access |
| `ptrace` | `pid` (target) | Guest → Host | Tracee→tracee debugging |
| `pidfd_open` | `pid` (target) | Guest → Host | Modern PID file descriptor API |
| `pidfd_send_signal` | `pidfd` | N/A (fd-based) | Requires pidfd_open translation first |
| `pidfd_getfd` | `pidfd` | N/A (fd-based) | FD duplication across processes |
| `timer_create(SIGEV_THREAD_ID)` | `tid` (target) | Guest → Host | POSIX timers targeting threads |
| `fcntl(F_SETOWN)` / `F_GETOWN` | PID for SIGIO | Guest ↔ Host | Async I/O ownership |
| `fcntl(F_GETLK)` | PID of lock holder | Host → Guest | File locking visibility |
| `ioctl(TIOCGPGRP)` / `TIOCSPGRP` | Foreground PGID | Guest ↔ Host | Terminal foreground process group |

### 3.3 Signals — `siginfo_t` PID fields

| Signal / Mechanism | Field | Translation Direction | Guest Impact |
|---|---|---|---|
| Any signal sent by tracee | `si_pid` (sender) | Host → Guest | Signal handler sees sender's identity |
| `SIGCHLD` | `si_pid` (child) | Host → Guest | Parent's signal handler sees child's guest PID |
| `SIGIO` | `si_pid` (owner) | Host → Guest | Async I/O signal routing |
| `signalfd` reads | `ssi_pid` | Host → Guest | `signalfd` consumer sees guest PIDs |

**Critical insight:** `si_pid` is populated by the *kernel* at signal delivery time. The tracer cannot rewrite it at `kill()` time because the target hasn't been chosen yet. We must intercept the signal at the *target* side and rewrite `siginfo_t` in the tracee's signal handler frame before the handler runs. This requires inspecting the signal-delivery state via ptrace (`PTRACE_GETSIGINFO` / `PTRACE_SETSIGINFO`) or rewriting the signal frame memory directly.

### 3.4 `/proc` filesystem — the elephant in the room

`/proc` is a pseudo-filesystem where every directory name is a PID. Programs read it aggressively:

| Path Pattern | Content | Virtualization Strategy |
|---|---|---|
| `/proc/<pid>` | Directory per process | **Rewrite path** at openat: guest PID → host PID |
| `/proc/self` | Symlink to own PID | **Rewrite** to `/proc/<host_pid>` at resolution time |
| `/proc/thread-self` | Symlink to own TID | **Rewrite** to `/proc/<host_tid>` at resolution time |
| `/proc/<pid>/status` | `Pid:`, `PPid:`, `Tgid:`, etc. | **Filter content** on read; replace host IDs with guest IDs |
| `/proc/<pid>/stat` | PID, PPID, PGID, SID fields | **Filter content** on read |
| `/proc/<pid>/task/<tid>` | Per-thread directory | **Rewrite path + filter content** |
| `/proc/<pid>/cmdline`, `environ`, `exe`, `cwd`, `fd` | Process metadata | **Pass through** after path rewrite (content is correct) |
| `/proc/<pid>/maps`, `smaps`, `numa_maps` | Memory maps | **Pass through** after path rewrite |
| `/proc/<pid>/fdinfo/<fd>` | FD metadata | **Pass through** after path rewrite |
| `/proc/sys` | Kernel parameters | **Pass through** (no PIDs) |
| `/proc/net` | Network state | **Pass through** (no PIDs, but see risk below) |
| `/proc/loadavg` | System load | **Pass through** or **filter** (contains "last PID") |
| `/proc/stat` | Global process stats | **Filter** (contains per-CPU process counts) |
| `/proc/cpuinfo`, `/proc/meminfo` | Hardware info | **Pass through** (no PIDs) |

**The `/proc` problem has three sub-problems:**

1. **Path rewriting:** `/proc/1234` where `1234` is a guest PID must resolve to the host PID's directory. This is feasible with VFS path interception.
2. **Content filtering:** Files like `/proc/self/status` contain multiple PID fields (`Pid:`, `PPid:`, `Tgid:`, `NStgid:`, etc.) that must be rewritten line-by-line as the tracee reads them. This requires intercepting `read()`/`getdents64()` on `/proc` FDs and doing in-flight text replacement.
3. **Consistency window:** Between fork and the tracer setting up the guest PID mapping, `/proc/<host_pid>` already exists but `/proc/<guest_pid>` does not yet. A fast `ps` scan could see a host PID with no guest mapping. We must either delay fork completion until `/proc` is consistent, or accept a tiny race.

### 3.5 Exit status and zombie reaping

| Mechanism | Host PID exposure | Strategy |
|---|---|---|
| `wait4` / `waitid` status | `rusage` / `siginfo_t` contains child PID | Translate host PID → guest PID in returned status |
| `waitpid(WNOHANG)` | Returns child PID | Translate before returning to tracee |
| `prctl(PR_SET_CHILD_SUBREAPER)` | Subreaper semantics | Pass through (affects host kernel, not guest-visible) |

### 3.6 Unix domain sockets — `SO_PEERCRED`

When two tracee processes communicate via Unix domain socket, `getsockopt(SO_PEERCRED)` returns the *real* UID, GID, and PID of the peer. This leaks the host PID across the coherence boundary.

**Mitigation options:**
- **Short-term:** Document as known limitation. Most programs don't use `SO_PEERCRED` for PID-sensitive logic.
- **Long-term:** Intercept `socketpair()` and `accept()` to wrap Unix sockets in a shim that intercepts `getsockopt` and rewrites the returned `ucred`. This is extremely invasive.

### 3.7 File locking — `fcntl(F_GETLK)`

`struct flock` contains `l_pid`, the PID of the process holding the lock. If process A holds a lock and process B calls `F_GETLK`, B sees A's *host* PID.

**Mitigation:** Rewrite `l_pid` in the returned `flock` structure. This requires intercepting the `fcntl` exit stop when the command is `F_GETLK` or `F_OFD_GETLK`.

### 3.8 Robust mutex lists — `get_robust_list` / `set_robust_list`

The robust futex list head contains a TID. If a thread dies while holding a robust mutex, the kernel uses this TID to wake the next waiter. The TID in the list must be the *host* TID for the kernel to work, but if another tracee reads it (e.g., via `process_vm_readv`), it should see the guest TID.

**Mitigation:** This is a read-only leak from tracee→tracee. The kernel operates on host TIDs internally, which is correct. If tracees inspect each other's robust lists, they'll see host TIDs. Document as known limitation unless a real-world breakage is observed.

## 4. Implementation Architecture

### 4.1 Core data structures

```rust
/// Bidirectional host↔guest PID mapping.
/// Guest PIDs start at 2 (avoiding PID 1 init semantics).
pub struct PidMap {
    host_to_guest: HashMap<Pid, i32>,
    guest_to_host: HashMap<i32, Pid>,
    next_guest_pid: i32,
    dead_guest_pids: HashSet<i32>,   // Never reuse
}

/// Per-thread state extensions.
pub struct TracedThread {
    // ... existing fields ...
    guest_pid: i32,
    guest_tid: i32,
}

/// Per-process environment extensions.
pub struct ProcessEnvironment {
    // ... existing fields ...
    parent_guest_pid: i32,
    guest_pgid: i32,
    guest_sid: i32,
}
```

### 4.2 Assignment rules

| Event | Guest PID | Guest TID | Guest PGID | Guest SID | Parent Guest PID |
|---|---|---|---|---|---|
| Root tracee bootstrap | `PidMap::assign()` | Same as PID | Host PGID (or 0) | Host SID (or 0) | Tracer host PID |
| `fork()` / `clone()` (new process) | `PidMap::assign()` | Same as PID | Inherit parent PGID | Inherit parent SID | Parent's guest PID |
| `clone(CLONE_THREAD)` | Inherit parent PID | `PidMap::assign()` | Inherit | Inherit | Parent's guest PID |
| `setsid()` | Unchanged | Unchanged | Becomes own PGID | Becomes own SID | Unchanged |
| `setpgid(pid, pgid)` | Unchanged | Unchanged | Updated per args | Unchanged | Unchanged |

### 4.3 Signal rewriting architecture

Signal rewriting is the hardest part of PID virtualization because it happens at delivery time, not at send time.

```
Tracee A (host PID 100, guest PID 2) sends SIGUSR1 to Tracee B (host PID 200, guest PID 3)

1. A calls kill(3, SIGUSR1)  →  Tracer translates 3 → 200, allows syscall
2. Kernel delivers SIGUSR1 to B
3. Tracer sees B stopped with SIGUSR1
4. Tracer reads B's signal frame (via PTRACE_GETSIGINFO or memory inspection)
5. Tracer rewrites si_pid from 100 (host) to 2 (guest)
6. Tracer resumes B with SIGUSR1
7. B's signal handler sees si_pid == 2  ✓
```

**SIGCHLD is even more critical:** When a child exits, the kernel sends `SIGCHLD` to the parent with `si_pid` set to the *child's host PID*. The tracer must intercept this and rewrite `si_pid` to the child's guest PID before the parent's handler runs.

**Implementation approach:**
- Use `PTRACE_GETSIGINFO` to read `siginfo_t` at signal-delivery stop.
- If `si_pid` is non-zero and maps to a known guest PID, rewrite with `PTRACE_SETSIGINFO`.
- If `si_pid` is zero (kernel-generated) or outside the mapping, leave it alone.
- **Risk:** `PTRACE_SETSIGINFO` support varies across kernels and architectures. Must be tested on Android kernels.

### 4.4 `/proc` virtualization architecture

`/proc` is the hardest surface to virtualize because it mixes path-based identity (`/proc/<pid>`), symlink indirection (`/proc/self`), and file content (`Pid:` lines in `status`). There is no single technique that handles all of it well. Mirage's core competency is composing VFS mount stacks that are "real enough that programs never question them" — we should lean on that rather than building a monolithic `/proc` interceptor.

We propose a **three-layer hybrid** where each layer handles the cases it is best suited for:

#### 4.4.1 Layer 1 — VFS path rewriting (directory structure & symlinks)

The existing VFS path resolution intercepts `openat`, `stat`, `readlink`, etc. We extend it to understand `/proc`:

- `/proc/<guest_pid>` → `/proc/<host_pid>` (if mapped)
- `/proc/<unmapped_pid>` → `ENOENT` (even if it's a valid host PID outside the guest tree)
- `/proc/self` → `/proc/<host_pid_of_current_thread>`
- `/proc/thread-self` → `/proc/<host_tid_of_current_thread>`

This handles directory traversal, `stat`, and `readlink` correctly with zero ongoing overhead.

#### 4.4.2 Layer 2 — Static synthetic overlay files (deterministic content)

For files whose content is small, deterministic, and changes slowly, we pre-generate them in a temp directory and present them via a **synthetic mount entry** in the VFS mount stack:

| File | Strategy | Rationale |
|---|---|---|
| `/proc/loadavg` | Static rewrite of the "last PID" field | One line, rewritten whenever the guest tree's max PID changes |
| `/proc/stat` | Static rewrite of process counters | Kernel-dependent format but stable; we can parse and regenerate |
| `/proc/sys/kernel/pid_max` | Static value (e.g., `32768`) | No real PID dependency; guest can have its own limit |
| `/proc/uptime`, `/proc/version` | Passthrough or static override | No PIDs; may be overridden for guest OS branding |
| `/proc/cpuinfo`, `/proc/meminfo` | Passthrough | No PIDs |
| `/proc/mounts` | Symlink to `/proc/self/mounts` | Already handled by path rewrite |

These are mounted as a **read-only bind mount** or **identity mount** at `/proc` in the VFS stack, shadowing the host files. Because Mirage's VFS already supports overlay semantics, this is a natural fit — we don't need new machinery, just a generator that refreshes these files when the PID mapping changes.

#### 4.4.3 Layer 3 — Runtime content filtering (dynamic process state)

Some files are too large or too volatile to pre-generate. For these, we intercept `read()` on the FD and rewrite content in flight:

**Path rewrite + content filter:**
- `/proc/<pid>/status` — `Pid:`, `PPid:`, `Tgid:`, `NStgid:`, `NSpid:`, `NSpgid:`, `NSsid:`
- `/proc/<pid>/stat` — fields 1 (PID), 4 (PPID), 8 (PGID), 9 (SID)
- `/proc/<pid>/task/<tid>/status` — same as `status` per-thread
- `/proc/<pid>/task/<tid>/stat` — same as `stat` per-thread

**Path rewrite only (content has no PIDs):**
- `cmdline`, `environ`, `exe`, `cwd`, `root`, `fd/*`, `fdinfo/*`
- `maps`, `smaps`, `numa_maps`, `pagemap`
- `limits`, `cgroup`, `mountinfo`, `mounts`
- `net/*`, `tty`, `loginuid`

**FD interception mechanism:**
- When `openat()` resolves to a path that needs content filtering, the VFS marks the returned FD with a `ProcFdFilter` tag.
- On `read()`, if the FD is tagged, the tracer reads the real buffer, applies a lightweight line-oriented rewrite, and returns the modified bytes.
- This is similar to the existing `getdents64` merge logic — we already intercept and mutate buffer content for VFS directory merging.

#### 4.4.4 Layer 4 — `getdents64` directory entry remapping

`ls /proc` must show guest PIDs, not host PIDs. The existing `getdents64` handler merges directory entries for overlay mounts. We generalize it:

- When reading `/proc` or `/proc/<pid>/task/`, iterate host entries.
- For numeric directory names, check `PidMap::lookup_guest()`.
- If mapped, emit the directory with the guest PID as the name.
- If not mapped, suppress the entry entirely.
- Non-numeric entries (`sys`, `net`, `self`, etc.) pass through unchanged.

This is the same merge logic already used for CoW whiteouts and overlay directory unioning.

#### 4.4.5 Why a hybrid stack beats a monolithic approach

| Approach | Pros | Cons | Best for |
|---|---|---|---|
| Pure path rewrite | Zero runtime overhead | Can't fix file content | Symlinks, directory traversal, `cmdline` |
| Static synthetic files | Fast, simple, testable | Only works for small/deterministic content | `loadavg`, `stat`, `pid_max` |
| Runtime content filter | Handles dynamic state | Per-read overhead, fragile parsing | `status`, `stat` |
| FUSE / kernel namespace | Perfect fidelity | Requires root or kernel module; impossible on Android | Not applicable to Mirage |

Mirage's VFS mount stack lets us compose all three applicable techniques. The guest sees a unified `/proc` that is internally stitched together from rewritten paths, static overlays, and filtered reads — exactly the same way Mirage already stitches together bind mounts and overlay layers for the rest of the filesystem.

### 4.5 `wait` status translation

`wait4` and `waitid` return the child's PID in the status structure. The tracer must translate this at the exit stop:

- For `wait4`: The kernel returns the child's host PID as the syscall result. The tracer rewrites the result register to the guest PID.
- For `waitid`: The kernel writes `siginfo_t` to the tracee-provided pointer. The tracer reads it, rewrites `si_pid`, and writes it back.

**Edge case:** `waitpid(-1, ...)` waits for any child. The kernel returns whichever child exits first. The tracer must translate the returned PID regardless of which child it was.

### 4.6 `setpgid` and `setsid` virtualization

These syscalls modify process-group and session state. The guest PGID/SID must be tracked independently of the host:

- `setsid()`: The tracee's `guest_sid` and `guest_pgid` become its own `guest_pid`. The host `setsid()` is allowed to proceed normally (host kernel needs correct sessions for signal routing and terminal control).
- `setpgid(pid, pgid)`: If `pid == 0`, target is current process. If `pgid == 0`, new PGID equals target's PID. The tracer must translate guest PIDs to host PIDs for the syscall, then update `guest_pgid` in the target's `ProcessEnvironment`.

**Important:** Host PGID/SID and guest PGID/SID will diverge. The host kernel uses host PGIDs for signal delivery and terminal control. The guest sees guest PGIDs. This is acceptable as long as:
1. Signals sent via guest PGIDs are translated correctly (`kill(-pgid, sig)`).
2. Terminal ioctl (`TIOCGPGRP`, `TIOCSPGRP`) translates between guest and host PGIDs.

## 5. Phased Roadmap

### Phase 0: Foundation (prerequisite)
**Deliverable:** PidMap, guest_pid/tid assignment, basic handler wiring.  
**Depends on:** Nothing.  
**Effort:** 1 week.

- Add `PidMap` to `Hypervisor`.
- Add `guest_pid`, `guest_tid` to `TracedThread`.
- Assign guest PIDs at bootstrap, fork, and thread creation.
- Add `getpid`/`getppid`/`gettid` to BPF filter.
- Implement basic `getpid`/`getppid`/`gettid` handlers (return virtual values).
- Add e2e tests verifying virtual PIDs are returned.

**Known limitation at this phase:** Everything else leaks host PIDs. This is *intentionally* incomplete — it lets us validate the foundation before building the coherence layer.

### Phase 1: Signal sender translation
**Deliverable:** `siginfo_t.si_pid` rewritten for all tracee-generated signals.  
**Depends on:** Phase 0.  
**Effort:** 2–3 weeks.

- Intercept signal delivery stops (`PTRACE_GETSIGINFO` / `PTRACE_SETSIGINFO`).
- Rewrite `si_pid` from host → guest when the sender is a known tracee.
- Handle `SIGCHLD` specially (child PID translation).
- Handle `SIGIO` (async IIO ownership PID translation).
- Add unit tests for `siginfo_t` rewriting.
- Add e2e tests: parent forks child, child exits, parent receives `SIGCHLD` with correct guest PID.

**Risk:** `PTRACE_SETSIGINFO` may not work on all Android kernels. Need fallback strategy (rewrite signal frame in memory directly).

### Phase 2: `kill` / `tkill` / `tgkill` argument translation
**Deliverable:** Guest PIDs in signal arguments translated to host PIDs.  
**Depends on:** Phase 0.  
**Effort:** 1 week.

- Add `kill`/`tkill`/`tgkill` to BPF filter.
- Implement entry-stop handlers that translate guest PID/TID → host PID/TID.
- Reject signals to PIDs outside the guest tree with `ESRCH`.
- Add e2e tests: tracee A signals tracee B by guest PID.

**Note:** Even though Mirage is not a security sandbox, restricting `kill` to the guest tree prevents accidental host process disruption.

### Phase 3: `wait4` / `waitid` bidirectional translation
**Deliverable:** Guest PIDs in arguments translated to host; host PIDs in status translated to guest.  
**Depends on:** Phase 0.  
**Effort:** 1–2 weeks.

- Add `wait4`/`waitid` to BPF filter.
- Entry stop: translate guest PID argument → host PID.
- Exit stop: translate returned host PID → guest PID (result register for `wait4`; `siginfo_t` for `waitid`).
- Handle `waitpid(-1, ...)` (any child).
- Handle `WNOHANG` correctly.
- Add e2e tests: parent waits on child by guest PID, receives guest PID in status.

### Phase 4: `/proc` path rewriting
**Deliverable:** `/proc/<guest_pid>` paths resolve to host PID directories.  
**Depends on:** Phase 0.  
**Effort:** 2–3 weeks.

- Extend VFS path resolution to intercept `/proc` paths.
- Rewrite `/proc/<guest_pid>` → `/proc/<host_pid>`.
- Rewrite `/proc/self` → `/proc/<host_pid>`.
- Rewrite `/proc/thread-self` → `/proc/<host_tid>`.
- Hide `/proc/<host_pid>` entries that don't map to a guest PID.
- Add e2e tests: `ls /proc`, `cat /proc/self/status` (path rewrite only, content still raw).

**Known limitation at this phase:** Content of `/proc/*/status` and `/proc/*/stat` still shows host PIDs. Programs that parse these files will see mismatches.

### Phase 5: `/proc` content filtering
**Deliverable:** PID fields in `/proc/*/status`, `/proc/*/stat`, and `task/` subtree are rewritten.  
**Depends on:** Phase 4.  
**Effort:** 3–4 weeks.

- Implement FD-based content filtering for known `/proc` files.
- Filter `status`: rewrite `Pid:`, `PPid:`, `Tgid:`, `NStgid:`, `NSpid:`, `NSpgid:`, `NSsid:` lines.
- Filter `stat`: rewrite fields 1, 4, 8, 9.
- Filter `task/*/status` and `task/*/stat`.
- Implement `getdents64` filtering for `/proc` to show guest PIDs.
- Add e2e tests: `ps` inside the guest shows guest PIDs; `cat /proc/self/status` shows consistent values.

**Risk:** Content filtering is fragile. Kernel `/proc` formats change between versions. Must parse defensively and fall back to passthrough if format is unrecognized.

### Phase 6: Process group and session virtualization
**Deliverable:** `getpgrp`, `getpgid`, `getsid`, `setpgid`, `setsid` return and accept guest IDs.  
**Depends on:** Phase 0, Phase 2 (for `kill` by PGID).  
**Effort:** 2–3 weeks.

- Add `getpgrp`/`getpgid`/`getsid` to BPF filter; implement handlers returning guest IDs.
- Add `setpgid`/`setsid` to BPF filter; implement handlers translating guest→host for syscall, then updating guest state.
- Add `kill` PGID support: negative PID arguments are PGIDs; translate guest PGID → host PGID.
- Add terminal ioctl translation: `TIOCGPGRP`/`TIOCSPGRP` translate guest↔host PGID.
- Add e2e tests: shell job control (`Ctrl+Z`, `fg`, `bg`) works with guest PGIDs.

### Phase 7: Advanced PID consumers
**Deliverable:** `process_vm_readv`/`writev`, `pidfd_*`, `timer_create`, `fcntl` lock ownership, `SO_PEERCRED`.  
**Depends on:** Phase 0–3.  
**Effort:** 4–6 weeks (each sub-item is independent).

- `process_vm_readv`/`writev`: translate target PID argument.
- `pidfd_open`: translate target PID argument. `pidfd_send_signal` and `pidfd_getfd` are FD-based and don't need PID translation once `pidfd_open` is correct.
- `timer_create(SIGEV_THREAD_ID)`: translate target TID argument.
- `fcntl(F_SETOWN/F_GETOWN)`: translate PID argument/result.
- `fcntl(F_GETLK)`: rewrite `l_pid` in returned `flock`.
- `SO_PEERCRED`: intercept `getsockopt` on Unix sockets and rewrite `ucred.pid`. This is extremely invasive; may be deferred.

### Phase 8: Polish and edge cases
**Deliverable:** Handle `prctl(PR_SET_CHILD_SUBREAPER)`, `CLONE_PIDFD`, `waitid` extended info, and other edge cases.  
**Depends on:** All prior phases.  
**Effort:** 2–3 weeks.

- `prctl(PR_SET_CHILD_SUBREAPER)`: Host kernel handles this; guest-visible effects are minimal. Document behavior.
- `CLONE_PIDFD`: The kernel returns a pidfd tied to the host PID. The tracee doesn't see a PID value, so this is transparent. Document as working.
- `waitid` with `P_PIDFD`: Requires `pidfd_open` translation first (Phase 7).
- `/proc/loadavg` "last PID" field: Filter or document.
- `/proc/stat` process counters: Filter or document.

## 6. Testing Strategy

### 6.1 Unit tests

- `PidMap` assignment, lookup, dead-PID handling.
- Guest PID assignment rules (fork vs thread vs setsid).
- `siginfo_t` rewriting logic (mock signal frame).
- `/proc` content filtering (inject fake `/proc/status` text, verify output).

### 6.2 E2E tests (Gauntlet)

| Test | Phase | Assertion |
|---|---|---|
| `getpid` returns guest PID | 0 | `scout getpid` outputs guest PID (starts at 2) |
| `getppid` returns parent guest PID | 0 | Child sees parent's guest PID |
| `gettid` returns unique guest TID | 0 | Thread sees unique TID |
| Parent signals child by guest PID | 2 | Child receives signal, handler sees correct `si_pid` |
| `SIGCHLD` carries guest PID | 1 | Parent's `SIGCHLD` handler sees child's guest PID |
| Parent waits on child by guest PID | 3 | `waitpid` returns child's guest PID |
| `ls /proc` shows guest PIDs | 4 | No host PIDs visible; guest PID directories exist |
| `cat /proc/self/status` consistent | 5 | `Pid:` line matches `getpid()` result |
| Shell job control | 6 | `sleep 10 &`, `Ctrl+Z`, `fg`, `bg` work |
| `ps` output consistent | 5 | `ps` shows guest PIDs matching `getpid()` |

### 6.3 Real-world workload tests

- Run `tini` or `dumb-init` as PID 1 inside Mirage.
- Run `openrc-init` or `s6-svscan` (Alpine init systems).
- Run a shell script that forks, signals, and waits on children.
- Run `htop` or `ps aux` and verify PID display.

## 7. Risk Register

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| `PTRACE_SETSIGINFO` unsupported on Android | Medium | High | Implement memory-based signal frame rewriting as fallback. Test early on target devices. |
| `/proc` format changes across kernel versions | High | Medium | Parse defensively; unknown formats → passthrough with warning. |
| Performance degradation from `/proc` content filtering | Medium | Medium | Only filter known files; use buffered reads; benchmark `ps` and `htop`. |
| Host PID namespace exhaustion on fork-heavy workloads | Low | Medium | Guest PIDs start at 2 and grow monotonically. 32-bit `i32` limit is ~2 billion — effectively unlimited for real workloads. |
| `SO_PEERCRED` leak breaks real application | Low | Medium | Defer to Phase 7; monitor for bug reports. |
| Terminal ioctl divergence (host PGID vs guest PGID) | Medium | High | Thoroughly test shell job control on Phase 6. |
| ptrace race: signal arrives before guest PID is assigned | Low | High | Ensure fork/clone event stop fully sets up guest mapping before child resumes. |

## 8. Deferral Decisions

The following items are explicitly **deferred** and will not be addressed in the initial implementation:

1. **Network namespace PIDs:** `/proc/net/tcp` and similar files contain inode numbers, not PIDs. No action needed.
2. **Kernel thread visibility:** Host kernel threads (PID < 300 on most systems) are visible in `/proc` unless filtered. We filter all unmapped host PIDs, so kernel threads are hidden automatically.
3. **Cgroup PIDs:** `/proc/<pid>/cgroup` may contain cgroup paths with host PIDs. These are paths, not process identifiers. No action needed unless a real-world program parses them.
4. **`/proc/<pid>/ns/`:** Namespace links contain inode numbers. No PID translation needed.
5. **`audit` subsystem:** `auditctl` and kernel audit logs use host PIDs. Mirage does not virtualize the audit subsystem.

## 9. Decision Log

| Date | Decision | Rationale |
|---|---|---|
| 2026-04-27 | Do NOT implement PID virtualization now | Partial virtualization creates dangerous coherence gaps. Full implementation requires 3–6 months. Identity virtualization (Phases 1–2) is sufficient for immediate use cases. |
| 2026-04-27 | Guest PIDs start at 2 | Avoids PID 1 init semantics unless explicitly requested. Linux treats PID 1 specially (reparenting, signal defaults). |
| 2026-04-27 | Signal rewriting via `PTRACE_SETSIGINFO` | Cleanest approach, but requires kernel support. Fallback to memory rewriting if needed. |
| 2026-04-27 | `/proc` virtualization = path rewrite + content filter | Path rewrite alone is insufficient (file content contains PIDs). FUSE is too heavy for Android. Content filtering on known files is the pragmatic middle ground. |
| 2026-04-27 | Host PGID/SID allowed to diverge from guest PGID/SID | The host kernel needs real PGIDs for signal routing and terminal control. Guest PGIDs are purely for tracee-visible consistency. |
| 2026-06-27 | PID Virtualization is opt-in via `--init` | Rather than auto-detecting root jails or forcing namespaces globally, PID/proc/signal virtualization is restricted strictly to an opt-in `--init` mode (or `--rootfs` macro) to preserve native speed and complete host transparency in standard VFS overlay mode. |

---

> *"If you don't know where you're going, any road will get you there."* — Lewis Carroll  
> This document exists so that when we do start down the PID virtualization road, we know exactly where we're going.
