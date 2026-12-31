# Tracer

> The tracer is Mirage's core: ptrace event loop, syscall interception, VFS overlay, and per-thread state management.

## Structure

```
tracer/
├── bootstrap.rs    # Embeddable entry point: VFS construction from mounts + fork → seize → execve
├── handle/         # Per-syscall handlers (free functions taking &mut TracedThread)
│   └── proc_fd.rs     # Magic link (/proc/<pid>/fd/<n>) handling: parse, copy, reify
├── hypervisor.rs   # Event loop: HashMap<Pid, TracedThread>
├── memory/         # Scratch memory allocation (pack.rs, scratch.rs)
├── process/        # Process API: Stdio, ParentPipes, Child, Output, OutputStreams, LineStreams, Pipeline
├── guest.rs        # Phase 10: registered in-guest closures (linker-section registry, memfd env/result channel)
├── pid_map.rs      # Bidirectional host↔guest PID/TID/PGID/SID map for --init mode
├── process_env.rs  # Per-process shared state: cwd, fd table, scratch area, optional PidMap
├── ptrace_ext.rs   # Ptrace convenience extensions
├── shared.rs       # Shared<T>: Arc<Mutex<T>> (Phase M1)
├── seccomp.rs      # BPF filter generation
├── stats.rs        # Per-program syscall statistics
├── thread.rs       # TracedThread: per-thread state + ptrace helpers
├── vfs/            # Virtual filesystem: mounts, CoW, resolution
└── work_state.rs   # Per-thread transient state: rewrites, mmap injections, signals
```

## Key Types

| Type | File | Role |
|------|------|------|
| `Mirage` | `bootstrap.rs` | Fluent embeddable entry point. `Mirage::new().mount(..).env(..).stdin(Stdio).run(cmd, args)` builds a `BootstrapOptions` and returns `Result<std::process::ExitStatus>`; `Mirage::rootfs(host)` / `Mirage::rootfs_mount(root)` configure the `--rootfs` layout macro (defaulting `workdir` to `/` and `clear_env` to `true` unless overridden); `Mirage::start(cmd, args)` is the non-blocking variant returning a live `Child`; `Mirage::output(cmd, args)` captures piped stdout/stderr + status (auto-pipes both, `Command::output`-style); `Mirage::spawn_async(pairs)` / `spawn_async_one(cmd, args)` (Phase M4) spawn guests driven by dedicated Tokio runtime tasks with reactor-integrated hypervisors. Duct-style naming (`run`/`start`/`output`; `pipe` later). Re-exported at the crate root. |
| `Bootstrap` / `BootstrapOptions` | `bootstrap.rs` | Embeddable entry point. `Bootstrap::new(BootstrapOptions)` (and `new_closure`) expands `rootfs: Option<Mount>` via `expand_rootfs_mounts` (root + `Mount::Proc` at `/proc`, `/sys:ro` if present, `/dev`, `Mount::Scratch` at `/tmp` unless overridden, then user `mounts`), builds the VFS from the resulting mount list, resolves the guest workdir, resolves `#!` shebangs iteratively (up to 40 hops) and virtualized `PT_INTERP` (with cached `--argv0` detection), then posix_spawn/seize/execve via the Init/ForkChild/ForkParent/Handover state machine using a `MFD_CLOEXEC` memfd payload (eliminating >64 KiB pipe deadlocks), RAII `OwnedFd` / child-cleanup guards, 0/1/2 `adddup2` cycle resolution, and `SPAWN_LOCK`-scoped CLOEXEC clear/restore for trampoline/closure/inherited FDs (passing `self.envp` to closures and preserving `LD_LIBRARY_PATH` for trampolines). `Bootstrap::run(opts)` wraps new+start+`Child::wait` into a lower-level one-liner returning `Result<std::process::ExitStatus>`; `Bootstrap::start(opts)` spawns the hypervisor thread and returns a `Child`; `Bootstrap::spawn_async(opts)` (Phase M4) spawns concurrent Tokio tracer tasks using `SPAWN_LOCK` serialization to eliminate non-CLOEXEC pipe inheritance races; `Bootstrap::output(opts)` returns captured bytes + status (does **not** force `Piped` — `Child::output` fails fast). `BootstrapOptions` implements `Default` (fresh stats, `env::current_dir()`, host identity). `stdin/stdout/stderr: Stdio` default `Inherit`; `quiet()` on `Mirage` is sugar for all-`Null`. |
| `Stdio` | `process.rs` | `enum Stdio { Inherit, Null, Piped }` mirroring `std::process::Stdio`. Redirected via parent-side `posix_spawn_file_actions` (`addopen` `/dev/null`, `adddup2` pipe child-end); the parent-held `Piped` peer end stays open for the guest's lifetime (no SIGPIPE / premature EOF), owned by `ParentPipes` in the `Child` handle and closed when it drops. Re-exported at the crate root. |
| `Child` / `ParentPipes` | `process.rs` | `Mirage::start` handle to a guest running on a background hypervisor thread. `wait()`/`wait_async()`/`exit_code()` collect the status (channel-driven); `stdin`/`stdout`/`stderr` hold the `Piped` ends. `output()` captures both piped streams to `Output` (fail-fast error on non-piped streams; drained concurrently with the hypervisor — no pipe-buffer deadlock); `stream_output()` returns `OutputStreams` (chunk `mpsc` receivers + `wait()`/`exit_code()`; loop-registered `WatchPipe` falls back to a direct pump thread when the hypervisor loop already exited — fast-running guests); `stream_lines()` returns `LineStreams` (line-lexed streaming with incremental partials). Dropping a `Child` does **not** kill the guest. Re-exported at the crate root. |
| `Output` / `OutputStreams` | `process.rs` | `Output { status, stdout, stderr }` mirrors `std::process::Output`; `OutputStreams` holds per-stream `mpsc::Receiver<Vec<u8>>` chunk channels plus the child remainder for status collection. |
| `LineStreams` / `LineReader` / `LineEvent` | `process.rs` | Line layer over the chunk pump: `LineStreams` mirrors `OutputStreams` with per-stream `LineReader`s. The lexer (consumer-side, bounded by line length) emits `LineEvent::Line` (terminated, `\r\n`-stripped) and incremental `LineEvent::Partial` (the still-`\n`-less tail, at most once per chunk + once at EOF). `LineReader::next_event()` = full event stream; `next_line()` = terminated lines with the final unterminated tail folded in at EOF (std `BufRead` parity). Both `OutputStreams` and `LineStreams` delegate `wait()`/`exit_code()` to the child remainder. |
| `guest` / `GuestTask` | `guest.rs` | Phase 10: `register_guest_entrypoint!` puts `LazyLock<GuestEntrypoint>` entries in the `mirage_entrypoints` linker section (linkme pattern — no ctor ordering); `build_registry` scans it (lib dummy keeps the section alive). `Mirage::run_in_guest`/`spawn_in_guest` serialize the env into a memfd (temp-file fallback) and route the child via the `__mirage_guest_closure__` trampoline marker (on Android, deferred from `.init_array` to `__libc_init`'s `slingshot` callback in `bootstrap.rs` so Bionic's `linker64` has released `g_dl_mutex` before threads/unwinding run); the entry runs as the traced guest (seccomp barrier + post-setup SIGSTOP replaces the execve-stop — there is no re-exec) and the typed result/error (`GuestResult<R, E>`, `GuestError<E>`) comes back through a result memfd (tagged envelope: `[0x00]` Ok bytes, `[0x01]` typed error bytes, `[0x02]` message). `GuestTask<R, E>` carries the error type, so `join()` is unqualified; `spawn_in_guest` is the untyped (`String` error) form, `spawn_in_guest_typed` the typed one. |
| `Pipeline` / `PipelineChild` | `process/pipeline.rs` | Two-guest composition (`a | b`, Phase 8): one `pipe2(O_CLOEXEC)` shared via the FD-override handover (`left.stdout_fd(write)` / `right.stdin_fd(read)` — the bootstraps consume the parent copies, so EOF/SIGPIPE are kernel-driven). `Mirage::pipe(self, right)` / `Pipeline::new`; `start()` blocks until both guests are bootstrapped; `PipelineChild::wait()` collects `(left, right)` statuses concurrently (a sequential wait can deadlock). A failed left start closes the unhanded-over end; a failed right start leaves the left guest SIGPIPE-ing on both closed ends. The guest trampoline resets SIGPIPE to `SIG_DFL` (std `Command` parity — ignored dispositions survive exec). |
| `Hypervisor` | `hypervisor.rs` | Event loop. `HashMap<Pid, TracedThread>`. Owned by the `Child`'s background thread. Multi-root (Phase 9): per-root `VFS`/stats/seccomp/identity, root identified via `SharedId` (the stats `Arc`'s stable identity). Multiplexed mode (`start_many`) runs a `poll(2)` loop woken by a lock-free 128-slot per-hypervisor SIGCHLD wakeup pipe pool (installed only when `SIGCHLD` is `SIG_DFL` — never clobbering `SIG_IGN` or custom handlers; slot pipe FDs stay permanently open so `sigchld_handler` fan-out has zero fd-reuse hazard and sibling hypervisors never steal each other's wakeups), sweeping the **tracked** pids with `WNOHANG` (never `waitpid(-1)` — no child stealing) and servicing guest pipes registered via the atomically closeable `CtrlQueue` (`LoopControl::channel()`). `drain_ctrl()` clears `ctrl_wake` before draining the queue (no lost wakeups), and `finish_pipes()` atomically closes the queue and flushes all registered pipes to EOF on loop exit / `Drop` (and `new_many` closes + hands off pending pipes if falling back to the legacy loop), eliminating the TOCTOU window with `Child::stream_output()`. Single children keep the blocking-`waitpid` loop (`wait_next(&mut self)` prunes tracked PIDs returning `ECHILD` so the legacy loop never livelocks; `pump()`/`run_async()` are the Phase 11 reactor hooks). Phase M3 adds reactor wiring: `AsyncFd` monitoring of wakeup fds (`wake_read`, `ctrl_wake`, serviced pipes), `wait_wakeup()`, `pump_async()`, and Tokio runtime detection in `run_async()`. `ctrl_wake`'s `OwnedFd` stays alive across `POLLHUP` (`ctrl_closed` flag) so `AsyncFd` never deregisters a closed fd. |
| `TracedThread` | `thread.rs` | One per thread. Holds `TraceeThread`, `ProcessEnvironment` (whose sub-resources are independently `Shared<...>`), `Shared<VFS>`, `Shared<ProgramStats>`, `WorkState`. |
| `Shared<T>` | `shared.rs` | `Arc<Mutex<T>>` thread-safe interior mutability container for `ProcessEnvironment` sub-resources (`FsState`, `FdTable`, `MmState`, `VirtualIdentity`, `VirtualResourceLimits`, `UtsState`) and per-root (`VFS`, `ProgramStats`) state. |
| `ProcessEnvironment` | `process_env.rs` | Per-thread handle to independently shareable sub-resources mirroring Linux `clone(2)`/`clone3(2)` flags: `fs: Shared<FsState>` (`CLONE_FS`), `files: Shared<FdTable>` (`CLONE_FILES`, unshared on `CLOSE_RANGE_UNSHARE`; holds `fd_paths`, kernel-backed synthetic FDs (`/dev/null` for virtual dirs, `memfd`/temp file for virtual files) in `synthetic_fds`, `cloexec_fds` pruned at `PTRACE_EVENT_EXEC`, `dir_sessions` shared `ReaddirSessionHandle` open file descriptions cloned across `dup*`/`fork`, `opath_fds` for `O_PATH` `EBADF` checks, `writable_mount_fds` for open-but-unlinked writable FDs, and `lower_overlay_fds`/`copied_up_host` for `O_RDONLY` lower-layer FD CoW redirection & `fstat`/`fgetxattr` coherency), `mm: Shared<MmState>` (`CLONE_VM`/`vfork`, multi-region coalescing/splitting `TracerScratchArea` with dynamic `mmap` growth, sibling-thread `HoldForScratch` synchronization, async-signal-safe `mmap_injection`, fresh free-list across all regions on `fork()`, replaced on `execve`), `identity: Shared<VirtualIdentity>` / `rlimits: Shared<VirtualResourceLimits>` (`CLONE_THREAD`), `uts: Shared<UtsState>` (shared across `fork()`/`clone()`), and `pid_map: Option<Shared<PidMap>>` (shared across the entire `--init` guest tree; `None` in default VFS mode). |
| `PidMap` | `pid_map.rs` | Bidirectional host↔guest PID/TID/TGID/PPID/PGID/SID table for `--init` mode (`--init` / `Mirage::init(true)`): root starts at guest PID `1`, monotonic non-reused IDs from `2`, updated on `clone`/`fork`/`exec`/`PTRACE_EVENT_EXIT`/`Reap`, reparents orphaned children (both alive and zombie) to PID `1` when the last thread of a non-PID-1 TGID exits, provides child/PGID lookup helpers for `wait4`/`waitid`, and is attached to `ProcFilesystem` via `VFS::attach_pid_map` for `/proc/<guest_pid>` filtering and synthesis. |
| `WorkState` | `work_state.rs` | Per-thread transient state: tracked rewrites, mmap injections, signals, group-stop/tracing flags. |
| `VFS` | `vfs.rs` | Path resolution, CoW, readdir, in-memory `virtual_meta` (`chown`/`lchown`/`fchown`/`fchownat` + `S_ISUID`/`S_ISGID` + host-to-virtual UID/GID mapping) and `merged_dir_nlink`. Holds `mount_stack: MountStack`. |
| `MountStack` | `vfs/mount.rs` | Encapsulates `Vec<Mount>` + ancestor `HashSet`. `push_last`, `remove_last`. |
| `Mount` | `vfs/mount.rs` | Enum carrying `Identity`, `Bind`, or `Overlay` mount definitions. |
| `FsOp` | `vfs.rs` | Read/Write/Delete/Mkdir/CopyUp/CheckWrite. |

## Where to Look

| Task | Location | Notes |
|------|----------|-------|
| Add syscall handler | `handle/` + `hypervisor.rs` dispatch | One module per domain (e.g. `socket.rs` for `AF_UNIX` `bind`/`connect`/`sendto`/`sendmsg`/`sendmmsg` path virtualization, `getsockname`/`getpeername`/`accept`/`accept4`/`recvfrom`/`recvmsg`/`recvmmsg` reverse-mapping, and `SCM_RIGHTS` FD tracking; `identity.rs` for UID/GID/groups/UTS/`capget`/`capset`/`unshare`/`pidfd_getfd`; `resource.rs` for host-seeded `getrlimit`/`setrlimit`/`prlimit64` with full validation and `tgid`/`ESRCH` support). Free functions taking `&mut TracedThread`. Supplemental `SyscallDef` entries and struct refinements (e.g., `*xattr`, `*xattrat`, `file_getattr`, `file_setattr`, `inotify_add_watch`, `fanotify_mark`, `fchmodat2`, `bind`, `connect`, `statfs`, `fstatfs`, `openat2`, `execve`/`execveat`) live in `crates/linux/registry/overrides.txt` (folded in from the removed `extra.rs`). Run `cargo regen` to regenerate both `crates/mirage/src/registry/generated.rs` (`Sysnr` + `SyscallDef`) and `crates/mirage/src/registry/generated_sys.rs` (290 polymorphic 1:1 typed syscall wrappers re-exported via `mirage::registry::sys` and `gauntlet::sys`). Guest memory reads at entry use `try_guest_entry`/`try_read_paths_entry` + `read_exact_into`/`read_bytes_exact` so faults return `-EFAULT` cleanly. |
| Fix path resolution | `vfs/resolve.rs`, `vfs.rs` | Check `AutoResolvePath` config first. `VFS::resolve` walks components iteratively left-to-right (expanding symlinks before `..`, enforcing trailing-slash directory requirements, `MAXSYMLINKS = 40` with no artificial total-depth cap, raw `PATH_MAX` before `cwd` join, and empty-path `ENOENT`), returning canonical resolved `guest_path` for `chdir` and dirfds. `openat2` `open_how.resolve` flags (`RESOLVE_NO_XDEV`, `RESOLVE_NO_MAGICLINKS`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_BENEATH`, `RESOLVE_IN_ROOT`) are enforced via `VFS::resolve_with_flags`; `getcwd` is handled completely at entry (with VFS existence check); `/proc` magic links (`self`, `thread-self`, `tgid`, `task/<tid>`, normalized `.` segments, synthetic FD readlink) are parsed via `proc_fd::parse_self_proc_link` using `proc_fd::proc_self_ids` (virtual guest `(tid, tgid)` on `Mount::Proc` in `--init` mode). |
| Fix CoW / overlay | `vfs/ops.rs` | Atomic copy-up via staging + rename. Opaque dirs via `.wh..wh..opq`. |
| Fix seccomp filter | `seccomp.rs` | BPF generation (`bpf_program(init_mode)` / `install_filter(init_mode)`): fails closed with `ENOSYS` on non-native `AUDIT_ARCH` and x86_64 x32 (`nr >= 0x4000_0000`), blocks `SECCOMP_ENOSYS_SYSCALLS` (`io_uring_setup`, `landlock_*`) with `ENOSYS` and `SECCOMP_EPERM_SYSCALLS` (mount/ns/`open_by_handle_at`) with `EPERM` (mirrored in `handle.rs` for seccomp-off parity), routes `SECCOMP_TRACE_SYSCALLS` to `SECCOMP_RET_TRACE`, and appends `SECCOMP_INIT_TRACE_SYSCALLS` (`getpid`/`getppid`/`gettid`/`kill`/`tkill`/`tgkill`/`wait4`/`waitid`/`getpgrp`/`getpgid`/`getsid`/`setpgid`/`setsid`/`set_tid_address`) only in `--init` mode (`read`/`pread64`/`mmap`/`lseek` stay permanently untraced). |
| Add/fix PID getters & lifecycle | `handle/pid.rs`, `handle/clone.rs`, `handle/wait.rs`, `handle/resource.rs`, `handle/signal.rs`, `handle.rs`, `guest.rs` | In `--init` mode, `get_pid_entry` returns virtual `guest_tgid`/`guest_ppid`/`guest_tid` from `PidMap`; `clone_return_exit` translates `clone`/`clone3`/`fork`/`vfork` return values and `set_tid_address_exit` translates `set_tid_address` (`host_tid -> guest_tid`, needed for musl `_Fork()`/`raise()`); `clone_fork_event_stop` rewrites `CLONE_PARENT_SETTID` immediately and defers `CLONE_CHILD_SETTID` to the child's initial `PTRACE_EVENT_STOP` (holding `CLONE_VM` parents via `ThreadAction::HoldForChildInit` to prevent SMP overwrite races); `wait_entry`/`wait_exit` translate `wait4`/`waitid` targets and outputs (`si_pid`, `WNOHANG`, never forwarding raw negative guest PGIDs); `Aarch64RestartArg0` in `handle.rs` restores rewritten `arg0` when an `aarch64` syscall returns `-ERESTARTSYS`..`-ERESTART_RESTARTBLOCK`; `refresh_bionic_cached_pid_after_init` updates Android Bionic's `pthread_internal_t::{tid, cached_pid_}` for non-re-exec'd `--init` closures; `enable_child_subreaper` sets `PR_SET_CHILD_SUBREAPER` on PID 1 at bootstrap (`bootstrap.rs`/`guest.rs`); `prlimit64_entry` translates non-zero guest PIDs via `guest_to_host_alive` (`ESRCH` for out-of-tree host PIDs); `signal_entry` translates `kill`/`tkill`/`tgkill` (fanning out `kill(0 | -1 | -pgid, sig)` in-tracer via `PidMap::pending_fanout_senders`, never forwarding `-1` or negative guest PGIDs to the host; `TrackedSyscallState::args_rewritten` restores ABI registers at exit); and `Hypervisor::rewrite_stopped_siginfo` rewrites PID-bearing `siginfo_t.si_pid` via `PTRACE_GETSIGINFO`/`PTRACE_SETSIGINFO` (mapping out-of-tree senders to `0`, leaving `SI_KERNEL`/`POLL_*` untouched). |
| Fix UTS/host name | `identity.rs` | `uname` zero-pads the full 65-byte `nodename` (always) and `domainname` (when configured) from `Shared<UtsState>`; `sethostname`/`setdomainname` are suppressed at entry (`EPERM` unless virtual `euid == 0`, `EINVAL` on length, `EFAULT` on unreadable pointer); `open*` on `/proc/sys/kernel/{hostname,domainname}` redirects to a temporary backing file (unlinked at open exit; writable opens require virtual `euid == 0` and flush eagerly on `uname`/`open`/`sethostname`/`close`/exit). `$HOSTNAME` is seeded from the virtual name in `bootstrap.rs`. |
| Fix bootstrap hang | `bootstrap.rs` | Check sync pipe, seize options, execve stop. |
| Add readdir support | `vfs/readdir.rs` | Shared open-file-description handles (`ReaddirSessionHandle = Shared<Option<ReaddirSession>>`) stored per FD in `FdTable::dir_sessions` (cloned across `dup*`/`F_DUPFD*`/`fork()` for POSIX shared offset/seek semantics, freed on close/exec prune), with LRU inode remapping, full `DT_*` type mapping, deterministic entry sorting, real `.`/`..` and unified `virtual_dir_inode` across `stat`/`fstat`/`statx`/`readdir`, and `lseek` virtualization (`rewinddir`/`seekdir`/`telldir`/pre-read & past-EOF seeks). `getdents`/`getdents64` preserve kernel errors (e.g., `ENOTDIR`) on non-synthetic FDs. |
| Fix magic link / proc fd exec | `handle/proc_fd.rs` | Tiered strategy: AT_EMPTY_PATH → pidfd_getfd → readlink. See `doc/Magic Link.md`. |
| Fix scratch data injection | `memory/scratch.rs`, `thread.rs` | `TracerScratchArea` via injected `mmap` (never inject on tracee stack `sp - 1024`). |

## Handler Architecture

- **One module per syscall domain** in `handle/`. Group related syscalls (e.g., `dup`/`dup2`/`dup3`/`fcntl dup`).
- **Handlers are free functions** taking `&mut TracedThread` as first arg.
- **Dispatcher in `handle.rs`** uses `match syscall.no { ... }` with explicit arms.
- **Pre-resolve vs Post-resolve**: Suppress-before-resolution handlers go before path/fd resolution; resolved-path handlers go after.
- **Helper methods** (`resolve_guest_path`, `allocate_scratch_memory`, `auto_resolve_path_arg`) stay on `TracedThread`.

## Critical Invariants

1. `PTRACE_LISTEN` must never be called with tracked signals — guard exists in `resume()` (thread.rs).
2. `ESRCH` from ptrace handling/resume must keep the thread tracked in `self.threads` (a sibling's `exit_group` `SIGKILL` can race it into `PTRACE_EVENT_EXIT` before `exit_files()`); `wait_next()`'s `WNOHANG` sweep resumes `PTRACE_EVENT_EXIT`, reaps its exit, or prunes it once `waitpid` returns `ECHILD`. Also clear `in_group_stop` on `PTRACE_EVENT_EXIT` so `resume()` never calls `PTRACE_LISTEN` outside group-stop.
3. Never operate on paths blindly — always resolve via VFS mount stack.
4. Mount ordering matters: args processed sequentially. `-m /:/path` shadows everything before it.
5. Both seccomp-on and seccomp-off modes attach via `PTRACE_SEIZE` (gating only `PTRACE_O_TRACESECCOMP` and the BPF filter on `seccomp`), so newly cloned children stop with `PTRACE_EVENT_STOP(SIGTRAP)` rather than `SIGSTOP`, and real guest `SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU`/`SIGCONT`/`SIGTRAP`/`SIGSYS` signals are delivered faithfully.
6. **Seccomp-BPF entry path**: Syscalls are intercepted via `PTRACE_EVENT_SECCOMP` (when seccomp is enabled); entry handling occurs primarily in `handle_seccomp_event_stop`.
7. **`CurrentSyscall` discipline**: Store entry→exit state in `CurrentSyscall`, never shadow original register args (read `syscall.args` in exit handlers), and call `syscall.reset()` when the process image changes (e.g., `PTRACE_EVENT_EXEC`).
8. **No stack injection**: Never write strings/data to the tracee stack (`sp - 1024`); allocate remote memory via `TracerScratchArea`.
9. **Syscall suppression**: Block or mock syscalls via `syscall.suppress()` (rewrites syscall nr to `-1` / `Sysnr::suppressed` and injects the return value at exit).

## Ptrace Model

- **SEIZE mode** (always, both with and without seccomp-BPF). Options: `EXITKILL`, `TRACESYSGOOD`, `TRACEEXEC`, `TRACEFORK`, `TRACEVFORK`, `TRACECLONE`, `TRACEEXIT`, plus `TRACESECCOMP` when seccomp is enabled.
- Group-stops (`SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU`) arrive as `PTRACE_EVENT_STOP` → set `in_group_stop = true`, return `Resume` (never re-deliver the signal), and resume with `PTRACE_LISTEN`.
- Wakeup from group-stop arrives as `PTRACE_EVENT_STOP(SIGTRAP)` (or `Stopped(_, SIGCONT)`) → clears `in_group_stop`, resumes normally.

## VFS Semantics

- Overlay stack: lower (RO) → upper (RW). CoW on first write (in-directory atomic staging).
- Atomic copy-up via staging file + rename.
- Resolution limits: 40 symlink hops (`ELOOP`), raw syscall pathname `PATH_MAX` = 4096 (`ENAMETOOLONG`), left-to-right component walking with trailing-slash enforcement.
- Whiteout files: `.wh.<name>` in upper layer. Unlink checks ALL lower layers before creating whiteout.
- `EXDEV` enforced for cross-virtual-mount renames.
- `/dev`, `/proc`, `/sys` pass through to host untouched.
- Paths and directory entry names are handled as `OsString`/`&OsStr` to perfectly preserve raw byte-sequences, preventing file lookup failures when a guest operates on non-UTF8 filenames.
- Guest paths are tracked **forward**, never backwards-resolved: `env.fd_paths` (set at open/dup/creat/bootstrap), `env.exe_guest_path` (set at exec), symlink payloads (guest-namespace, stored verbatim). `/proc/self/fd/N`, `cwd`, `exe`, `root` readlinks are synthesized from this state. The only backwards mapping is `vfs::masking` (`mask_host_path`, `resolve_guest_workdir`), which is bootstrap-only (guest cwd, inherited FDs) and re-exported as `pub(in crate::tracer)` free functions — see its "here be dragons" module docs.

## Conventions

- Error handling: `anyhow::Result` + `.with_context()` for tracer; `io::Result` for VFS; `nix::Result` for handlers/tracee.
- No async in ptrace handling. Single-threaded event loop.
- `#[instrument(...)]` on key methods. Spans for workflows.

## Commands

```bash
# Add a new syscall handler
# 1. Add rule in crates/mirage/src/tracer/handle/auto_resolve.rs (auto-resolve config)
# 2. Add handler in crates/mirage/src/tracer/handle/<domain>.rs
# 3. Wire dispatch in crates/mirage/src/tracer/handle.rs
# 4. Add test in crates/mirage/tests/e2e/<category>.rs

# Run e2e tests (x86_64 only — ptrace fails under QEMU)
cargo test --workspace --target x86_64-unknown-linux-gnu

# Single test with output
cargo test test_cow_workflow -- --nocapture
```
