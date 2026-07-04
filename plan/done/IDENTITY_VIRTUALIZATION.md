# Identity Virtualization Design

## Goal

Intercept identity and PID-related syscalls so that programs inside the jail see a consistent, configurable virtual identity and PID namespace. This is for *compatibility* (e.g. package managers that refuse to run unless `getuid() == 0`), not for security isolation.

## Non-Goal

- **Not a security boundary.** The host kernel still knows the real UID/GID/PID. A malicious tracee can break out of this virtualization trivially (e.g. via `write()` to `/proc/self/uid_map`, or by not using the libc wrapper). This is acceptable because Mirage is a filesystem tool, not a jail.
- **Not full user namespaces.** We do not attempt `unshare(CLONE_NEWUSER)` or real capability dropping.

## Configurable Virtual Identity

### CLI

Add `--identity <uid>:<gid>` (or separate `--uid` / `--gid`):

```bash
mirage -b /:/ --uid 0 --gid 0 -- /bin/sh -c 'whoami'   # prints "root"
mirage -b /:/ --uid 1000 --gid 1000 -- /bin/sh -c 'id' # prints "uid=1000"
```

Default: host's real UID/GID (obtained via `nix::unistd::getuid()` / `getgid()` at startup). This means "transparent" by default — no behavior change for existing users.

### Data Model

Add to `Config` (`src/config.rs`):

```rust
pub struct IdentityConfig {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,           // default: vec![gid]
    pub euid: u32,                  // default: uid
    pub egid: u32,                  // default: gid
    pub ruid: u32,                  // default: uid
    pub rgid: u32,                  // default: gid
}
```

Stored on `Hypervisor` (shared, read-only) and accessed by handlers via `thread.vfs.identity` or similar.

### Intercepted Syscalls — Identity

| Syscall | Entry | Exit | Notes |
|---------|-------|------|-------|
| `getuid` | suppress, return `identity.uid` | — | |
| `geteuid` | suppress, return `identity.euid` | — | |
| `getgid` | suppress, return `identity.gid` | — | |
| `getegid` | suppress, return `identity.egid` | — | |
| `getresuid` | scratch alloc, inject 3 u32s | — | Write `[ruid, euid, suid]` to tracee buffer. `suid = uid`. |
| `getresgid` | scratch alloc, inject 3 u32s | — | Write `[rgid, egid, sgid]` to tracee buffer. `sgid = gid`. |
| `getgroups` | scratch alloc, inject gid list | — | Write `groups` vec to tracee buffer. Return count. |
| `setuid` | already mocked (SECCOMP_RET_ERRNO(0)) | — | Keep existing mock; if new uid == virtual uid, it's a no-op. If different, we could reject or silently accept — since it's not a real security boundary, accepting is fine. |
| `setgid` | already mocked | — | Same as setuid. |
| `setgroups` | suppress, return 0 | — | Accept the call but do not apply to host. Store the requested groups on `ProcessEnvironment` so future `getgroups` returns the virtualized list. |
| `setfsgid` | suppress, return old fsgid | — | Return `identity.gid` as old value. Accept new value into `ProcessEnvironment`. |
| `setfsuid` | suppress, return old fsuid | — | Return `identity.uid` as old value. Accept new value into `ProcessEnvironment`. |

### Implementation Strategy

The current `setuid`/`setgid` mock uses `SECCOMP_RET_ERRNO(0)` at the BPF level. For `getuid`/`geteuid`/`getgid`/`getegid`, we need `SECCOMP_RET_TRACE` so the handler can inject the virtual value.

For `getresuid`/`getresgid`/`getgroups`, the tracee passes a pointer argument. The handler must:
1. Allocate scratch memory (or use the existing scratch area)
2. Write the virtual identity data to tracee memory
3. Suppress the syscall with return value 0 (success)

This is similar to how `getcwd` rewrite works (exit handler writes to tracee buffer), except it's at entry time with full suppression.

### Per-Process Mutable Identity

Some programs call `setgroups`, `setfsuid`, `setfsgid` to change their effective identity. Since we mock these, we should store the "current virtual identity" on `ProcessEnvironment` so that:
- `getuid` returns the *current* virtual UID, not the startup default
- `getgroups` returns the *current* virtual groups

`ProcessEnvironment` addition:

```rust
pub struct VirtualIdentity {
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub egid: u32,
    pub groups: Vec<u32>,
}
```

Initialized from `Hypervisor.identity_config`. Mutable via `setuid`/`setgid`/`setgroups`/etc. handlers.

---

## PID Namespace Virtualization

### Scope

| Syscall | Approach | Complexity |
|---------|----------|------------|
| `getpid` | suppress, return virtual PID | Low |
| `getppid` | suppress, return virtual PID of parent | Medium |
| `gettid` | suppress, return virtual TID | Medium |
| `wait4` | translate GuestPID → HostPID at entry; translate HostPID → GuestPID at exit | High |
| `waitid` | same as wait4 | High |
| `kill` | translate GuestPID → HostPID at entry | Medium |
| `tkill` | translate TID → HostTID at entry | Medium |
| `tgkill` | translate GuestPID + TID → HostPID + HostTID at entry | Medium |

### Data Model: PidMap

Stored on `Hypervisor`:

```rust
pub struct PidMap {
    /// host_pid -> guest_pid
    host_to_guest: HashMap<Pid, i32>,
    /// guest_pid -> host_pid
    guest_to_host: HashMap<i32, Pid>,
    /// Next guest PID to assign (starts at 2, or 1 for init-like behavior)
    next_guest_pid: i32,
}
```

When a new tracee process is created (bootstrap, fork, clone without `CLONE_THREAD`):
1. Assign a new guest PID from `next_guest_pid`
2. Register both directions in the maps
3. Store `guest_pid` on `TracedThread` (new field)

When a thread is created (`CLONE_THREAD`):
1. Assign a new guest TID
2. Share the same guest PID as the parent thread group
3. Store `guest_tid` on `TracedThread`

### Per-Thread State

Add to `TracedThread`:

```rust
pub guest_pid: i32,
pub guest_tid: i32,
```

### Parent Tracking

For `getppid`, we need to know the parent of each process. The `PTRACE_EVENT_FORK`/`CLONE`/`VFORK` events already give us the parent→child relationship. Store `parent_guest_pid` on the child `TracedThread`.

### Signal Isolation (kill/tkill/tgkill)

This is about *correctness*, not security. A tracee should not be able to accidentally signal host processes outside the jail.

- `kill(guest_pid, sig)`: look up `guest_pid` in `PidMap`. If found, rewrite to host PID and allow. If not found, suppress with `ESRCH`.
- `tkill(tid, sig)`: look up `tid` (which is `guest_tid`). Same logic.
- `tgkill(tgid, tid, sig)`: look up both. Same logic.

### Wait Translation (wait4/waitid)

This is the most complex part because it involves bidirectional translation and the `wait4` return semantics (returns PID of the reaped child).

- **Entry**: translate `pid` argument from guest to host. Special values: `-1` (any child), `-pgid` (process group), `0` (same process group). Only positive PIDs need translation.
- **Exit**: if the syscall succeeded and returned a host PID, translate it back to a guest PID before the tracee sees it.

This requires storing the original guest PID request somewhere (on `CurrentSyscall` or `WorkState`) so the exit handler can perform the reverse translation.

### Open Questions

1. **Init-like behavior**: Should the root tracee have guest PID 1? Some tools check `getpid() == 1` to detect if they're running as init. Default to 2 to avoid confusion, but make it configurable (`--pid-start 1`).
2. **PID recycling**: When a tracee exits, its guest PID should not be reused immediately to avoid races with `wait4`/`kill` from siblings. Track a "dead" set and only reuse after a configurable delay, or never reuse.
3. **getpid in non-seccomp mode**: Without the BPF filter, *every* syscall triggers a ptrace stop. `getpid` would be intercepted and return the virtual PID. This is fine, but adds overhead. We could add a fast-path in the non-seccomp handler that checks if the syscall is in the identity list and skips `PTRACE_GETREGS`.
4. **setuid/setgid semantics**: If a program calls `setuid(0)` and we've configured `--uid 0`, it's a no-op. If it calls `setuid(1234)`, do we accept it (update `ProcessEnvironment.virtual_identity.uid = 1234`) or reject it? Accepting is more compatible with programs that try to drop privileges.
5. **getgroups buffer sizing**: `getgroups(0, NULL)` returns the count. Our handler needs to handle this correctly (return `groups.len()` without writing). Then `getgroups(count, buf)` writes the actual list.

---

## Implementation Order

### Phase 1: Static Identity (getuid/geteuid/getgid/getegid) — ✅ COMPLETED

- Add `--uid`/`--gid` CLI args
- Add `IdentityConfig` to `Config`
- Add `getuid`/`geteuid`/`getgid`/`getegid` to BPF filter
- Implement handlers in `handle/identity.rs`
- Add gauntlet tests verifying `id` / `whoami` output

### Phase 2: Extended Identity (getresuid/getresgid/getgroups/setgroups/setfsuid/setfsgid) — ✅ COMPLETED

- Add `VirtualIdentity` to `ProcessEnvironment`
- Implement scratch-memory write for multi-value identity syscalls
- Add handlers for `getresuid`/`getresgid`/`getgroups`
- Add `setgroups`/`setfsgid`/`setfsuid` handlers that mutate `VirtualIdentity`
- Test with `getent group` / `id -G`

### Phase 3: PID Namespace (getpid/getppid/gettid) — ⏸️ DEFERRED

> **Superseded by `plan/PID_VIRTUALIZATION.md`.**
>
> Partial PID virtualization (getpid without /proc, signals, and wait translation) creates dangerous coherence gaps where `getpid()` returns a virtual value but `/proc/self/status`, `si_pid`, and `waitpid()` return host values. This breaks any program that cross-checks these surfaces.
>
> Decision: defer until we can implement the full coherent PID namespace (estimated 3–6 months). See `plan/PID_VIRTUALIZATION.md` for the complete surface inventory and phased roadmap.

### Phase 4: Signal & Wait Translation — ⏸️ DEFERRED

> **Superseded by `plan/PID_VIRTUALIZATION.md`.**
>
> Depends on Phase 3. Deferred alongside it.

---

## Risks & Mitigations

| Risk | Mitigation |
|------|------------|
| `getpid` performance in non-seccomp mode | Add fast-path skipping `PTRACE_GETREGS` for identity syscalls (they only need `sysno`, already in `syscall_info`) |
| Scratch exhaustion for `getgroups`/`getresuid` | Reuse existing scratch area (already handles multiple allocations per thread) |
| `wait4` translation races | Store original guest PID in `CurrentSyscall` state, translate at exit before tracee resumes |
| `setuid` to arbitrary UID accepted | Document that this is expected behavior (virtualization convenience, not security). The host kernel still enforces real caps. |
| Android compatibility | `getuid`/`getgid` handlers are simple register writes, no Android-specific concerns. `getgroups` scratch write uses `process_vm_writev` which already has Android fallback. |

