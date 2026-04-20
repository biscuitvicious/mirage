use std::{
    collections::{HashSet, VecDeque},
    fmt::{Debug, Formatter},
    path::PathBuf,
};

use nix::sys::signal::Signal;
use syscalls::Sysno;
use tempfile::TempPath;
use tracing::{Level, instrument};
use util::fmt::Hex;

use crate::tracee::{
    SyscallResult,
    native::NativeRegistersBackup,
    registers::{EntryStop, Registers},
    syscall_info::{ProgramState, SyscallDef},
};

use super::memory::scratch::ScratchAllocation;

/// Per-thread working state for the hypervisor's event loop.
///
/// Holds short-lived, thread-local data that bridges ptrace stops — mostly between
/// a syscall entry and its exit handler. Never shared across threads.
///
/// Fields fall into two categories:
/// - **Per-syscall** (entry → exit): cleared at the start of each `handle_syscall_entry`.
/// - **Cross-stop** (signal queues, resume mode): persist across ptrace stops until consumed.
#[derive(Default, Debug)]
pub struct WorkState {
    /// The syscall currently being processed.
    /// Consumed via `.take()` at syscall exit.
    pub last_entry_stop: Option<LastEntryStop>,

    /// Temporary host-side copies of magic-link targets (e.g. `/proc/PID/fd/N`) created
    /// during execve so the kernel has a real path to execute. Kept for the lifetime of the
    /// thread: ELF binaries are already mapped by `PTRACE_EVENT_EXEC`, but script interpreters
    /// open the file *after* exec returns, so there is no safe earlier drop point.
    pub pending_reified_paths: Vec<TempPath>,

    /// Pending mmap injection. Set when registers are overwritten with mmap, cleared at exit.
    pub pending_mmap_injection: Option<MmapInjection>,

    /// Clone flags captured at clone() entry. Used at PTRACE_EVENT_CLONE.
    pub pending_clone_flags: Option<u64>,
    /// Exit status captured when exit_group() is called.
    pub pending_exit_group_status: Option<i32>,

    // --- Cross-stop (persists until consumed) ---
    /// Signal queue for delivery on resume. Drained one-at-a-time.
    pub pending_signals: VecDeque<Signal>,
    /// Set when a new fork/clone child is created. Cleared when its SIGSTOP is swallowed.
    pub pending_sigstop_suppression: bool,

    /// Whether this thread has been put in a group-stop (SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU)
    /// and needs to resume via PTRACE_LISTEN. Per-thread because each thread receives its
    /// own PTRACE_EVENT_STOP independently, and resume decisions must be based on what
    /// this specific thread has experienced.
    pub in_group_stop: bool,
}

#[derive(Clone)]
pub struct LastEntryStop {
    pub no: Sysno,
    pub args: [u64; 6],
    pub state: ProgramState,
    // --- Per-syscall (entry → exit, released after exit) ---
    pub pending_suppression: Option<SyscallSuppression>,
    /// Records path argument rewrites from syscall entry for use by exit handlers.
    pub pending_path_rewrite: Option<PathRewrite>,
    /// Scratch allocations made for the current syscall, kept alive until exit.
    pub scratch_allocations: HashSet<ScratchAllocation>,
    /// Pending open guest path for fd tracking at exit.
    pub pending_open_path: Option<PathBuf>,
    /// Guest path saved at entry time for chdir, used at exit to update CWD.
    pub pending_chdir_path: Option<PathBuf>,
}

impl LastEntryStop {
    /// Creates a new `LastEntryStop` with default (empty) pending state.
    pub fn new(no: Sysno, args: [u64; 6], state: ProgramState) -> Self {
        Self {
            no,
            args,
            state,
            pending_suppression: None,
            pending_path_rewrite: None,
            scratch_allocations: HashSet::new(),
            pending_open_path: None,
            pending_chdir_path: None,
        }
    }

    /// Resets all per-syscall pending state.
    /// Useful when the process image changes (execve) and old allocations/pointers are invalid.
    pub fn reset(&mut self) {
        self.scratch_allocations.clear();
        self.pending_suppression = None;
        self.pending_path_rewrite = None;
        self.pending_open_path = None;
        self.pending_chdir_path = None;
    }

    #[instrument(level = Level::DEBUG, skip(self, entry_regs), fields(%self.no), err)]
    pub fn suppress(
        &mut self,
        inject_result: SyscallResult,
        entry_regs: &Registers<EntryStop>,
    ) -> nix::Result<()> {
        entry_regs.with(|r| {
            r.syscall.nr = -1_i64 as u64;
        })?;

        self.pending_suppression = Some(SyscallSuppression { inject_result });

        Ok(())
    }

    pub fn is_suppressed(&self) -> bool {
        self.pending_suppression.is_some()
    }
}

impl Debug for LastEntryStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LastEntryStop")
            .field(
                "syscall",
                &SyscallDef {
                    nr: self.no as u64,
                    args: self.args,
                },
            )
            .field("program_state", &self.state)
            .field("pending_suppression", &self.pending_suppression)
            .field("pending_path_rewrite", &self.pending_path_rewrite)
            .field("scratch_allocations", &self.scratch_allocations)
            .field("pending_open_path", &self.pending_open_path)
            .field("pending_chdir_path", &self.pending_chdir_path)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct SyscallSuppression {
    pub inject_result: SyscallResult,
}

/// Metadata for an injected mmap syscall used to allocate tracer scratch space.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum MmapInjection {
    /// Signals that a scratch area is required and should be scheduled for injection
    /// at the next syscall entry stop.
    Required,
    PendingAtExit {
        size: usize,
        original_registers: NativeRegistersBackup,
    },
    WaitingForResult {
        size: usize,
        original_registers: NativeRegistersBackup,
    },
}

/// Records a path argument rewrite performed during syscall entry.
///
/// This allows exit handlers to know exactly what was changed without
/// making assumptions about memory locations or argument indices.
#[derive(Clone)]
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
    /// Whether the path was transformed by the VFS (in a mount) or passed through unchanged.
    /// Entry handler knows this definitively - record it explicitly for exit handlers.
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
