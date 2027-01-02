use std::{
    collections::{HashSet, VecDeque},
    fmt::{Debug, Formatter},
    os::fd::OwnedFd,
    path::PathBuf,
};

use tempfile::{NamedTempFile, TempPath};
use tracing::{Level, instrument};

use linux::signal::Signal;
use util::fmt::Hex;

use crate::tracee::{
    SyscallResult,
    native::NativeRegistersBackup,
    registers::{EntryStop, Registers},
    syscall_info::{ProgramState, Syscall},
};

use super::{
    memory::scratch::ScratchAllocation,
    process_env::{DetachedMountState, FsContextState, UtsField},
    shared::Shared,
};

/// Temporary backing file held across an `open*` syscall targeting
/// `/proc/sys/kernel/{hostname,domainname}` until the exit stop unlinks the
/// path and (for writable opens) hands the `File` handle to `UtsState`.
#[derive(Debug)]
pub struct PendingProcUtsOpen {
    /// Which UTS field (`hostname` or `domainname`) the opened path targets.
    pub field: UtsField,
    /// Backing temporary file unlinked on exit (and transferred to `UtsState` if writable).
    pub temp_file: NamedTempFile,
    /// `true` if opened for writing (`O_WRONLY` or `O_RDWR`), so the backing
    /// handle must be registered in `UtsState::pending_writes`.
    pub is_write: bool,
    /// Seed bytes originally written to `temp_file` before the guest opened it.
    pub initial_bytes: Vec<u8>,
}

/// Temporary backing file held across an `open*` syscall targeting a
/// writable `/proc/{self,thread-self,<pid>}[/task/<tid>]/comm` in `--init`
/// mode until `open::track_exit` hands the `File` handle to `PidMap`.
#[derive(Debug)]
pub struct PendingProcCommOpen {
    /// Target host TID whose virtual `comm` receives writes.
    pub target_host_tid: i32,
    /// Backing temporary file unlinked on open exit.
    pub temp_file: NamedTempFile,
    /// Seed bytes originally written to `temp_file` before the guest opened it.
    pub initial_bytes: Vec<u8>,
}

/// Temporary backing file for an in-flight writable `open*` of
/// `/proc/{self,thread-self,<pid>}[/task/<tid>]/loginuid` in `--init` mode.
#[derive(Debug)]
pub struct PendingProcLoginUidOpen {
    /// Real host TGID whose virtual `loginuid` receives writes to `temp_file`.
    pub target_host_tgid: i32,
    /// Backing temporary file unlinked on open exit.
    pub temp_file: NamedTempFile,
    /// Seed bytes originally written to `temp_file` before the guest opened it.
    pub initial_bytes: Vec<u8>,
}

/// Temporary backing file held across an `open*` syscall targeting a
/// writable `cgroup.{procs,threads}` inside a `Cgroup2Filesystem` until
/// `open::track_exit` hands the `File` handle to `PidMap`.
#[derive(Debug)]
pub struct PendingCgroupOpen {
    /// Host root directory of the `Cgroup2Filesystem` mount.
    pub host_cgroup_root: PathBuf,
    /// Canonical relative cgroup path (leading `/`).
    pub cgroup_rel_path: PathBuf,
    /// Caller's `host_tgid` (used when guest writes `"0"`).
    pub caller_host_tgid: i32,
    /// Backing temporary file unlinked on open exit.
    pub temp_file: NamedTempFile,
    /// Seed bytes originally written to `temp_file` before the guest opened it.
    pub initial_bytes: Vec<u8>,
}

/// Pending state held across a rewritten `fsopen(2)` or `fsmount(2)` syscall
/// until `mount::mount_api_open_exit` binds the returned FD in `FdTable`.
#[derive(Debug)]
pub enum PendingMountApiOpen {
    /// Register the opened FD as a `MountApiFd::FsContext`.
    FsContext {
        /// Shared filesystem context state.
        state: Shared<FsContextState>,
        /// Whether `FSOPEN_CLOEXEC` was requested.
        cloexec: bool,
    },
    /// Register the opened FD as a `MountApiFd::DetachedMount`.
    DetachedMount {
        /// Shared detached mount state.
        state: Shared<DetachedMountState>,
        /// Whether `FSMOUNT_CLOEXEC` was requested.
        cloexec: bool,
    },
}

/// Ephemeral backing object held across an `open*` syscall targeting a purely
/// virtual file until `open::track_exit` closes/removes the tracer's handle.
#[derive(Debug)]
pub enum PendingVirtualFileOpen {
    Memfd(OwnedFd),
    TempFile(NamedTempFile),
}

/// Per-thread working state for the hypervisor's event loop.
///
/// Holds short-lived, thread-local data that bridges ptrace stops — mostly
/// between a syscall entry and its exit handler. Never shared across threads.
///
/// Fields fall into two categories:
/// - **Per-syscall** (entry → exit): cleared at the start of each `handle_syscall_entry`.
/// - **Cross-stop** (signal queues, resume mode): persist across ptrace stops until consumed.
#[derive(Default, Debug)]
pub struct WorkState {
    /// The syscall currently being processed.
    /// Consumed via `.take()` at syscall exit.
    pub current_syscall: Option<CurrentSyscall>,

    /// Temporary host-side copies of proc fd link targets (`/proc/PID/fd/N`)
    /// created during execve so the kernel has a real path to execute. Kept
    /// for the lifetime of the thread: ELF binaries are already mapped by
    /// `PTRACE_EVENT_EXEC`, but script interpreters open the file *after*
    /// exec returns, so there is no safe earlier drop point.
    pub reified_proc_fds: Vec<TempPath>,

    /// Whether this thread has been put in a group-stop
    /// (SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU) and needs to resume via
    /// PTRACE_LISTEN. Per-thread because each thread receives its
    /// own PTRACE_EVENT_STOP independently, and resume decisions must be based
    /// on what this specific thread has experienced.
    pub in_group_stop: bool,

    /// Temporary backing file for an in-flight `open*` of
    /// `/proc/sys/kernel/{hostname,domainname}`, consumed in `open::track_exit`.
    pub pending_uts_open: Option<PendingProcUtsOpen>,

    /// Temporary backing file for an in-flight writable `open*` of
    /// `/proc/*/comm` in `--init` mode, consumed in `open::track_exit`.
    pub pending_comm_open: Option<PendingProcCommOpen>,

    /// Temporary backing file for an in-flight writable `open*` of
    /// `/proc/*/loginuid` in `--init` mode, consumed in `open::track_exit`.
    pub pending_loginuid_open: Option<PendingProcLoginUidOpen>,

    /// Temporary backing file for an in-flight writable `open*` of
    /// `cgroup.{procs,threads}`, consumed in `open::track_exit`.
    pub pending_cgroup_open: Option<PendingCgroupOpen>,

    /// Ephemeral `memfd` or temp file backing an in-flight `open*` of a purely
    /// virtual regular file, dropped in `open::track_exit` (or promoted into
    /// `FdTable::refreshable_virtual_files` when `pending_virtual_file_refreshable`
    /// is `true`).
    pub pending_virtual_file_open: Option<PendingVirtualFileOpen>,

    /// Whether `pending_virtual_file_open` should be kept open in
    /// `FdTable::refreshable_virtual_files` for live `lseek(fd, 0, SEEK_SET)`
    /// refresh (used for `/proc/mounts` and `/proc/*/mountinfo`).
    pub pending_virtual_file_refreshable: bool,

    /// Pending `fsopen(2)` / `fsmount(2)` registration consumed in
    /// `mount::mount_api_open_exit`.
    pub pending_mount_api_open: Option<PendingMountApiOpen>,

    /// Pending sub-FD opened relative to an unattached detached mount FD:
    /// `(mount, clamped_rel_path, is_cloexec)`. Consumed in `open::track_exit`.
    pub pending_detached_subfd: Option<(Shared<DetachedMountState>, PathBuf, bool)>,

    /// Cross-stop pending actions (mmap injection, queued signals, clone flags,
    /// and captured `exit_group` status).
    pub pending: PendingWorkState,
}

/// Saved mapping for an `aarch64` syscall whose rewritten `arg0` (`x0`) was
/// interrupted by a kernel restart return (`-ERESTARTSYS`..`-ERESTART_RESTARTBLOCK`).
///
/// Modern `arm64` kernels sync `pt_regs.orig_x0 = regs[0]` after entry stop and
/// do not expose `orig_x0` to `PTRACE_SETREGSET`, so `do_signal()` restarts the
/// syscall with `x0 = rewritten_arg0`. Because a signal handler and
/// `rt_sigreturn` may run intervening syscalls before the restart re-enters,
/// entries are kept on a bounded per-thread stack until a subsequent entry stop
/// matches `(nr, state, rewritten_arg0)` (restoring `original_arg0` and
/// truncating inner frames), hits the same `(nr, state)` with a different
/// `arg0` (pruning the stale entry), or `execve` clears the stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Aarch64RestartArg0 {
    /// Syscall number whose `arg0` was rewritten.
    pub nr: Sysnr,
    /// Tracee program state (`pc`, `sp`) of the interrupted syscall.
    pub state: ProgramState,
    /// Rewritten `arg0` value expected if the kernel restarts from `orig_x0`.
    pub rewritten_arg0: u64,
    /// Original guest `arg0` value to restore on restart re-entry.
    pub original_arg0: u64,
}

/// Per-thread pending actions that persist across ptrace stops until consumed.
#[derive(Default, Debug)]
pub struct PendingWorkState {
    /// Pending mmap injection. Set when registers are overwritten with mmap,
    /// cleared at exit.
    pub mmap_injection: Option<MmapInjection>,

    // --- Cross-stop (persists until consumed) ---
    /// Signal queue for delivery on resume. Drained one-at-a-time.
    pub signals: VecDeque<Signal>,

    /// Clone flags captured at clone() entry. Used at PTRACE_EVENT_CLONE.
    pub clone_flags: Option<u64>,

    /// `parent_tidptr` captured at `clone`/`clone3` entry for
    /// `CLONE_PARENT_SETTID` rewriting in `--init` mode.
    pub clone_parent_tidptr: Option<u64>,

    /// `child_tidptr` captured at `clone`/`clone3` entry for
    /// `CLONE_CHILD_SETTID` rewriting in `--init` mode.
    pub clone_child_tidptr: Option<u64>,

    /// Virtual `(host_cgroup_root, canonical_cg_rel_path)` captured when
    /// `clone3(CLONE_INTO_CGROUP)` targets a `Cgroup2Filesystem` FD.
    pub clone_cgroup_target: Option<(PathBuf, PathBuf)>,

    /// Deferred `(child_tidptr, guest_tid)` rewrite applied on a newly cloned
    /// child's initial `PTRACE_EVENT_STOP` (guaranteed to run after kernel
    /// `schedule_tail()` wrote `host_tid`, before any child user instruction).
    pub child_settid: Option<(u64, i32)>,

    /// Bounded stack of saved `arg0` recovery entries for `aarch64` syscalls
    /// returning a kernel restart errno (`-ERESTARTSYS`..`-ERESTART_RESTARTBLOCK`).
    /// Preserved across intervening signal-handler syscalls and `rt_sigreturn`,
    /// pruned on same-`(nr, state)` mismatches, and cleared on `execve`.
    pub aarch64_restart_arg0s: Vec<Aarch64RestartArg0>,

    /// Virtual namespace flags (`CLONE_NEWNS` | `CLONE_NEWUTS`) stripped from
    /// a mixed `unshare(2)` call to apply on successful exit.
    pub unshare_virtual_ns_flags: u64,

    /// Exit status captured when exit_group() is called.
    pub exit_group_status: Option<i32>,
}

use crate::registry::{DecodedArg, generated::Sysnr};

/// State captured for an in-flight syscall between its entry stop and exit stop.
#[derive(Clone)]
pub struct CurrentSyscall {
    /// Syscall number captured at entry.
    pub nr: Sysnr,
    /// Original raw syscall arguments (`arg0..arg5`) captured at entry.
    pub args: [u64; 6],
    /// Tracee program state (`pc`, `sp`) at syscall entry.
    pub state: ProgramState,
    /// Syscall return value (populated at exit; initialized to `Ok(0)` at entry).
    pub result: SyscallResult,
    /// Per-syscall transient metadata carried from entry to exit.
    pub tracked: TrackedSyscallState,
    /// Registry-decoded argument descriptors captured at entry (for logging/handlers).
    pub decoded: Vec<DecodedArg>,
}

impl CurrentSyscall {
    /// Creates a new `CurrentSyscall` with default (empty) tracked state.
    pub fn new(nr: Sysnr, args: [u64; 6], state: ProgramState) -> Self {
        Self {
            nr,
            args,
            state,
            result: Ok(0), // will get overwritten by actual syscall result
            tracked: TrackedSyscallState::default(),
            decoded: Vec::new(),
        }
    }

    /// Resets all per-syscall tracked state.
    /// Useful when the process image changes (execve) and old
    /// allocations/pointers are invalid.
    pub fn reset(&mut self) {
        self.tracked = TrackedSyscallState::default();
    }

    #[instrument(level = Level::DEBUG, skip(self, entry_regs), fields(%self.nr), err)]
    pub fn suppress(
        &mut self,
        inject_result: SyscallResult,
        entry_regs: &Registers<EntryStop>,
    ) -> nix::Result<()> {
        entry_regs.with(|r| {
            r.syscall.nr = Sysnr::suppressed;
        })?;

        self.tracked.suppression = Some(SyscallSuppression { inject_result });

        Ok(())
    }

    pub fn is_suppressed(&self) -> bool {
        self.tracked.suppression.is_some()
    }
}

impl Debug for CurrentSyscall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CurrentSyscall")
            .field(
                "syscall",
                &Syscall {
                    nr: self.nr,
                    args: self.args,
                },
            )
            .field("decoded", &self.decoded)
            .field("program_state", &self.state)
            .field("result", &self.result)
            .field("tracked", &self.tracked)
            .finish()
    }
}

// --- Per-syscall tracked state (entry → exit, released at exit) ---
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TrackedSyscallState {
    /// Set when the syscall was rewritten to `Sysnr::suppressed` at entry so
    /// the exit stop injects the recorded synthetic return value.
    pub suppression: Option<SyscallSuppression>,

    /// True when one or more non-path syscall argument registers were rewritten
    /// at entry (e.g. `kill`/`tkill`/`tgkill` PID translation) and must be
    /// restored to `syscall.args` at exit to preserve the Linux syscall ABI.
    pub args_rewritten: bool,

    /// Rewritten `arg0` value when a non-path entry handler replaced `arg0`
    /// (used on `aarch64` to recover from kernel `orig_x0` syscall restarts).
    pub rewritten_arg0: Option<u64>,

    /// Records path argument rewrites from syscall entry for use by exit
    /// handlers.
    pub path_rewrites: Vec<PathRewrite>,

    /// Scratch allocations made for the current syscall, kept alive until exit.
    pub scratch_allocations: HashSet<ScratchAllocation>,

    /// Tracked open guest path for fd tracking at exit.
    pub open_guest_path: Option<PathBuf>,

    /// True when the current `open*` syscall carried `O_TMPFILE`: the target
    /// path is a directory, not the unnamed tmpfile, so `open::track_exit`
    /// must not insert it into `fd_paths`.
    pub open_is_tmpfile: bool,

    /// True when the current `open*` targets a purely virtual entry backed by
    /// a kernel FD (`/dev/null` for dirs, `memfd`/temp file for files).
    pub open_is_synthetic: bool,

    /// True when the current `open*` carried `O_CLOEXEC`.
    pub open_is_cloexec: bool,

    /// True when the current `open*` carried `O_PATH`.
    pub open_is_opath: bool,

    /// True when the current `open*` resolved onto a writable mount (or
    /// passthrough), recorded at `open` exit so open-but-unlinked writable FDs
    /// keep working after their path is whiteouted.
    pub open_is_writable_mount: bool,

    /// True when the current `open*` opened a file on a read-only lower layer
    /// of a writable overlay (requiring CoW protection on metadata-mutating FD
    /// syscalls).
    pub open_is_lower_overlay: bool,

    /// Original `(host_path, mode)` saved when virtual `CAP_DAC_OVERRIDE`
    /// temporarily widens owner read/write bits across a host `open*` syscall;
    /// restored unconditionally on syscall exit stop.
    pub temp_chmod_restore: Option<(PathBuf, u32)>,

    /// Guest path saved at entry time for chdir, used at exit to update CWD.
    pub chdir_guest_path: Option<PathBuf>,

    /// Set at `statfs` entry when the resolved target lies on a read-only mount
    /// so the exit handler can OR `ST_RDONLY` into `f_flags`.
    pub statfs_is_ro: bool,

    /// Set at `statfs` entry when the resolved target's mount specifies a
    /// synthesized Linux `f_type` magic value (preserving host `f_type` when
    /// `None`).
    pub statfs_f_type: Option<i64>,

    /// Guest path of the binary being exec'd, saved at execve entry. Moved to
    /// `MmState::exe_guest_path` at the PTRACE_EVENT_EXEC stop.
    pub exec_guest_path: Option<PathBuf>,

    /// Original guest command basename (before shebang/loader rewriting),
    /// committed into `PidMap` at `PTRACE_EVENT_EXEC` for virtual `comm`.
    pub exec_comm: Option<Vec<u8>>,

    /// Encoded NUL-delimited guest `argv` (after shebang expansion, before
    /// `PT_INTERP` loader rewriting), committed into `PidMap` at
    /// `PTRACE_EVENT_EXEC` for `/proc/<pid>/cmdline`.
    pub exec_cmdline: Option<Vec<u8>>,

    /// Length of `thread.work.reified_proc_fds` before this `execve`/`execveat`
    /// entry stop. On failure, entries from this index onward are dropped; on
    /// `PTRACE_EVENT_EXEC`, older entries (`0..base`) are dropped.
    pub reified_proc_fd_base: Option<usize>,

    /// Saved `AF_UNIX` `bind(2)` mapping so exit stop can register
    /// `wire_path`/`host_path -> original_guest_path` on `Ok(0)`.
    pub unix_bind: Option<PendingUnixBind>,

    /// Placeholder `(host_dev, host_ino)` of a virtualized `AF_UNIX` socket
    /// being removed by an in-flight `unlink`/`unlinkat`, cleared from
    /// `VFS::virtual_unix_sockets` only when the syscall succeeds.
    pub unlinked_virtual_sock: Option<(u64, u64)>,

    /// Saved initial output `socklen_t` buffer capacity for `getsockname`,
    /// `getpeername`, `accept`, `accept4`, `recvfrom`, and `recvmsg`.
    pub sock_out_cap: Option<u32>,

    /// Saved per-message initial `msg_namelen` capacities for `recvmmsg`.
    pub recvmmsg_caps: Option<Vec<u32>>,

    /// Saved scratch `mmsghdr` vector metadata for `sendmmsg` so exit stop
    /// copies kernel-written `msg_len` fields back into the guest's vector.
    pub sendmmsg_rewrite: Option<SendmmsgRewrite>,

    /// Saved `(tty_key, guest_pgid)` for an in-flight `TIOCSPGRP` ioctl in
    /// `--init` mode so exit stop records the virtual foreground PGID once
    /// the host kernel validates `fd`.
    pub tiocspgrp: Option<((u64, u64), i32)>,

    /// Saved virtual PGID owner update for an in-flight `fcntl(F_SETOWN |
    /// F_SETOWN_EX)` in `--init` mode (`Some(Some(pgid))` sets a PGID owner;
    /// `Some(None)` clears any prior PGID owner).
    pub fcntl_pgrp_owner: Option<Option<i32>>,

    /// Tracks whether this syscall had a mutating/write intent.
    pub is_write: bool,

    /// Overlay metadata mutations to commit ONLY after the host syscall
    /// completes with `Ok(_)` (e.g., whiteout removal on resurrection,
    /// `.wh..wh..opq` on resurrected `mkdir`, post-unlink whiteout creation).
    pub post_mutations: Vec<super::vfs::PostSyscallMutation>,
}

/// Metadata for an in-flight virtualized `AF_UNIX` `bind(2)` using a regular
/// placeholder file and an abstract namespace socket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingVirtualUnixSocket {
    /// Host device ID of the created placeholder file.
    pub host_dev: u64,
    /// Host inode number of the created placeholder file.
    pub host_ino: u64,
    /// Abstract socket name bytes (without the leading `\0`).
    pub abstract_name: Vec<u8>,
}

/// Mapping recorded at `AF_UNIX` `bind(2)` entry so the exit stop can
/// register `wire_path`/`host_path -> guest_path` once the bind succeeds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingUnixBind {
    /// Socket path passed to the kernel (may differ from `host_path` for long-path shims).
    pub wire_path: PathBuf,
    /// Resolved host filesystem path for the bound socket.
    pub host_path: PathBuf,
    /// Original guest `sun_path` passed to `bind(2)`.
    pub guest_path: PathBuf,
    /// Present when `bind(2)` fell back to a placeholder + abstract socket.
    pub virtual_socket: Option<PendingVirtualUnixSocket>,
}

/// Scratch `mmsghdr` vector metadata saved at `sendmmsg(2)` entry so the exit
/// stop copies kernel-written `msg_len` counts back into guest memory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SendmmsgRewrite {
    /// Guest address of the caller's original `struct mmsghdr` array.
    pub orig_msgvec_ptr: u64,
    /// Scratch address holding the rewritten `struct mmsghdr` array.
    pub scratch_msgvec_ptr: u64,
    /// Number of `mmsghdr` elements in the vector.
    pub vlen: usize,
}

/// Synthetic result to inject at syscall exit for a suppressed syscall.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SyscallSuppression {
    /// Return value (or negative errno) written to the tracee at exit.
    pub inject_result: SyscallResult,
}

/// Metadata for an injected mmap syscall used to allocate tracer scratch space.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum MmapInjection {
    /// Signals that a scratch area is required and should be scheduled for
    /// injection at the next syscall entry stop.
    Required,
    /// The triggering syscall was suppressed and registers are staged to inject
    /// the scratch `mmap` once control reaches the exit stop.
    PreparedForInjectAtExit {
        /// Byte size requested for the scratch `mmap`.
        size: usize,
        /// Saved tracee registers to restore after the injected `mmap` completes.
        original_registers: NativeRegistersBackup,
        /// Instruction pointer where the tracee should stop after the injected `mmap`.
        expected_exit_pc: u64,
    },
    /// The tracee is currently executing the injected `mmap` syscall; the
    /// tracer is waiting for its exit stop to record the mapped address.
    InjectedWaitingForResult {
        /// Byte size requested for the scratch `mmap`.
        size: usize,
        /// Saved tracee registers to restore after the injected `mmap` completes.
        original_registers: NativeRegistersBackup,
        /// Instruction pointer where the tracee should stop after the injected `mmap`.
        expected_exit_pc: u64,
    },
}

/// Records a path argument rewrite performed during syscall entry.
///
/// This allows exit handlers to know exactly what was changed without
/// making assumptions about memory locations or argument indices.
#[derive(Clone, Eq, PartialEq)]
pub struct PathRewrite {
    /// Which syscall argument index was rewritten (0-5)
    pub arg_idx: usize,
    /// The original guest path before rewriting (as passed by the guest)
    pub original_guest_path: PathBuf,
    /// The resolved guest path (after CWD resolution, symlink handling, etc.)
    pub resolved_guest_path: PathBuf,
    /// The host path written to scratch memory
    pub host_path: PathBuf,
    /// Address in tracee memory where host path is stored
    pub scratch_address: u64,
    /// Whether the path was transformed by the VFS (in a mount) or passed
    /// through unchanged. Entry handler knows this definitively - record it
    /// explicitly for exit handlers.
    pub is_virtualized: bool,
}

impl Debug for PathRewrite {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PathRewrite")
            .field("arg_idx", &self.arg_idx)
            .field("original_guest_path", &self.original_guest_path)
            .field("resolved_guest_path", &self.resolved_guest_path)
            .field("host_path", &self.host_path)
            .field("scratch_address", &Hex(self.scratch_address))
            .field("is_virtualized", &self.is_virtualized)
            .finish()
    }
}
