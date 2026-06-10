use std::{cell::RefCell, fmt::Debug, sync::Arc, time::Instant};

use crate::registry::generated::{Sysnr, Sysnr::*};
use anyhow::{Context, Result, anyhow, bail};
use linux::ptrace::{listen, resume_cont, resume_syscall};
use nix::{
    sys::signal::Signal::{self as NixSignal, SIGCONT, SIGSTOP, SIGTRAP},
    unistd::Pid,
};
use tracing::{Level, debug, debug_span, field::Empty, instrument, trace, warn};

use crate::{
    config::IdentityConfig,
    tracee::{
        syscall_info::{SyscallInfo, SyscallStage},
        thread::TraceeThread,
    },
};

use super::{
    ThreadAction,
    process_env::ProcessEnvironment,
    stats::ProgramStats,
    vfs::{VFS, VfsRef},
    work_state::{CurrentSyscall, WorkState},
};

// ==========================================
// State & Context Management
// ==========================================

/// A thread being supervised by the hypervisor.
///
/// Each entry in the hypervisor's `threads` HashMap is one `TracedThread`.
///
/// - **`env: Arc<ProcessEnvironment>`** — Shared, persistent state (CWD, FDs,
///   scratch area). Cloned via `Arc::clone()` for threads, deep-copied for
///   forks.
/// - **`work: WorkState`** — Per-thread working state (pending syscall data,
///   signal queues). Never shared. Fresh `Default` for threads.
#[derive(Debug)]
pub struct TracedThread {
    /// Process ID as seen by ptrace.
    pub pid: Pid,
    /// Thread group ID. For the initial thread, `tgid == pid`. For threads
    /// created with `CLONE_THREAD`, the child inherits the parent's tgid.
    pub tgid: i32,
    /// Low-level ptrace interface for register and memory access.
    pub tracee: TraceeThread,
    /// Shared process environment (CWD, FDs, scratch area).
    /// Shared across threads via `Arc::clone()` for `CLONE_THREAD` clones.
    pub env: Arc<RefCell<ProcessEnvironment>>,
    /// Per-thread working state (pending syscall data, signals).
    /// Never shared — each thread has its own copy.
    pub work: WorkState,
    /// Direct mutable reference to the shared VFS mount stack.
    /// Safe because the tracer is single-threaded and the hypervisor owns the
    /// `VFS`.
    pub vfs: VfsRef,
    /// Shared syscall timing accumulator. One instance shared across all
    /// threads.
    pub stats: Arc<RefCell<ProgramStats>>,
}

impl TracedThread {
    /// Creates a new `TracedThread` for the given tracee.
    ///
    /// # Safety Note
    ///
    /// The `env` field uses `Arc<RefCell<ProcessEnvironment>>`. This is not
    /// `Send + Sync` because `RefCell` is not thread-safe. This is
    /// intentional: the **tracer** runs single-threaded, so `RefCell` is
    /// sufficient. The `Arc` enables shared ownership between parent and
    /// child threads of the *tracee* (via `CLONE_THREAD`), not across
    /// tracer threads.
    #[allow(clippy::arc_with_non_send_sync)]
    pub fn new(
        tracee: TraceeThread,
        vfs: &mut VFS,
        syscall_time: Arc<RefCell<ProgramStats>>,
        identity: &IdentityConfig,
    ) -> Self {
        Self {
            pid: tracee.pid,
            tgid: tracee.pid.as_raw(),
            tracee,
            env: Arc::new(RefCell::new(ProcessEnvironment::new(identity))),
            work: WorkState::default(),
            vfs: VfsRef::new(vfs),
            stats: syscall_time,
        }
    }

    /// Returns the current virtual identity of this thread.
    ///
    /// For threads (`CLONE_THREAD`), this reflects the shared process identity.
    /// For forked children, it reflects the identity at the time of fork.
    pub fn virtual_identity(&self) -> crate::tracer::process_env::VirtualIdentity {
        self.env.borrow().virtual_identity.clone()
    }

    /// Resumes the tracee, delivering the first of any pending signals (FIFO
    /// order).
    ///
    /// Resume strategy priority:
    /// 1. `in_syscall_tracing` → `PTRACE_SYSCALL` (kernel demands it, overrides
    ///    everything)
    /// 2. No pending signals && `in_group_stop` → `PTRACE_LISTEN` (enter
    ///    group-stop)
    /// 3. Otherwise → `PTRACE_CONT` (deliver signal if pending, or continue
    ///    normally)
    pub fn resume(&mut self, seccomp_mode: bool, action: ThreadAction) -> Result<()> {
        if let ThreadAction::Signal(new_signal) = action {
            self.work.pending.signals.push_back(new_signal);
        }

        let pending_signal = self.work.pending.signals.pop_front();

        if !seccomp_mode {
            return resume_syscall(self.pid, pending_signal).with_context(|| {
                format!(
                    "Failed to resume {:?} with PTRACE_SYSCALL (signal delivery: {:?})",
                    self.pid, pending_signal
                )
            });
        }

        if self.work.current_syscall.is_some() || self.work.pending.mmap_injection.is_some() {
            return resume_syscall(self.pid, pending_signal).with_context(|| {
                format!(
                    "Failed to resume {:?} with PTRACE_SYSCALL (signal delivery: {:?})",
                    self.pid, pending_signal
                )
            });
        }

        if pending_signal.is_none() && self.work.in_group_stop {
            return listen(self.pid, None)
                .with_context(|| format!("Failed to PTRACE_LISTEN {:?}", self.pid));
        }

        resume_cont(self.pid, pending_signal).with_context(|| {
            format!(
                "Failed to resume {:?} with PTRACE_CONT (signal delivery: {:?})",
                self.pid, pending_signal
            )
        })
    }

    #[instrument(level = Level::DEBUG, skip(self), fields(%self.pid), err)]
    pub fn handle_syscall_stop(&mut self) -> anyhow::Result<ThreadAction> {
        let span = debug_span!("syscall stop", sysnr = Empty);
        let _ = span.enter();

        let start_time = Instant::now();

        let syscall_info = self.tracee.syscall_info.load()?;
        debug!(?syscall_info, current_syscall = ?self.work.current_syscall, "Syscall stop triggered");
        span.record("sysnr", syscall_info.sysnr().name());

        let mut sysnr = Sysnr::undefined;

        let ret = match syscall_info.stage {
            SyscallStage::Entry { sys } => {
                if let Some(current_syscall) = self.work.current_syscall.as_ref() {
                    if syscall_info.state != current_syscall.state {
                        Err(anyhow!(
                            "Syscall entry state has diverged from current systemm state: expected: {:?}, but was: {:?}",
                            current_syscall.state,
                            syscall_info.state
                        ))
                    } else {
                        debug!(
                            ?current_syscall,
                            "Syscall entry already recorded at this state, skipping syscall entry stop."
                        );

                        Ok(ThreadAction::Resume)
                    }
                } else {
                    let mut syscall = CurrentSyscall::new(sys.nr, sys.args, syscall_info.state);
                    super::handle::syscall_entry_stop(self, &mut syscall)?;
                    self.work.current_syscall = Some(syscall);

                    Ok(ThreadAction::Resume)
                }
            }
            SyscallStage::Exit { ret } => match self.work.current_syscall.take() {
                Some(mut current_syscall) => {
                    sysnr = current_syscall.nr;

                    current_syscall.result = ret;

                    let sysnr = current_syscall.nr;

                    if sysnr != execve
                        && sysnr != execveat
                        && sysnr != rt_sigreturn
                        && syscall_info.state != current_syscall.state
                    {
                        Err(anyhow!(
                            "Syscall exit stop state has diverged from syscall entry stop state: expected: {:?}, but was: {:?}",
                            current_syscall.state,
                            syscall_info.state
                        ))
                    } else {
                        super::handle::syscall_exit_stop(self, current_syscall)
                            .map(|_| ThreadAction::Resume)
                    }
                }
                None => Err(anyhow!(
                    "Syscall exit stop triggered without current systemm set: {:?}",
                    syscall_info
                )),
            },
            SyscallStage::Seccomp { .. } => {
                debug!(
                    ?syscall_info,
                    "Syscall stop triggered with Seccomp SyscallInfo, routing to seccomp handler"
                );

                self.handle_seccomp_event_stop(&syscall_info)
            }
            _ => {
                warn!(?syscall_info, "Non-entry/exit syscall stop, ignoring");
                Ok(ThreadAction::Resume)
            }
        };

        self.stats.borrow_mut().record(sysnr, ret, start_time)
    }

    #[instrument(level = Level::DEBUG, skip(self), fields(%self.pid), err)]
    pub fn handle_seccomp_event_stop(
        &mut self,
        syscall_info: &SyscallInfo,
    ) -> anyhow::Result<ThreadAction> {
        let span = debug_span!("seccomp event stop", sysnr = syscall_info.sysnr().name());
        let _ = span.enter();

        if let Some(current_syscall) = &self.work.current_syscall {
            if syscall_info.state != current_syscall.state {
                bail!(
                    "Seccomp event state has diverged from current systemm state: expected: {:?}, but was: {:?}",
                    current_syscall.state,
                    syscall_info.state
                );
            }

            debug!(
                ?current_syscall,
                "Syscall entry already recorded at this program state, skipping seccomp event stop handler",
            );
            return Ok(ThreadAction::Resume);
        }

        let SyscallInfo {
            stage: SyscallStage::Seccomp { sys, .. },
            ..
        } = syscall_info
        else {
            bail!(
                "Non-seccomp syscall info received in seccomp event stop handler: {:?}",
                syscall_info
            );
        };

        let mut syscall = CurrentSyscall::new(sys.nr, sys.args, syscall_info.state);
        super::handle::syscall_entry_stop(self, &mut syscall)?;
        self.work.current_syscall = Some(syscall);

        Ok(ThreadAction::Resume)
    }

    /// Handle a `PTRACE_EVENT_STOP` stop.
    ///
    /// `signal` here comes from the `PtraceEvent` wait status, which always
    /// carries a `nix::Signal` (SIGTRAP for group-stops).  We convert to our
    /// `Signal` type before queuing so downstream code is uniform.
    #[instrument(level = Level::TRACE, skip(self, seccomp_mode), fields(%self.pid), err)]
    pub fn handle_stop_event_stop(
        &mut self,
        signal: NixSignal,
        seccomp_mode: bool,
    ) -> Result<ThreadAction> {
        if signal == SIGTRAP {
            trace!("Swallowing ptrace-internal SIGTRAP");
            return Ok(ThreadAction::Resume);
        }

        if signal == SIGCONT {
            self.work.in_group_stop = false;
            debug!("Tracee received SIGCONT, leaving group-stop");
            return Ok(ThreadAction::Signal(signal.into()));
        }

        if signal == SIGSTOP && self.work.pending.sigstop_suppression {
            debug!("Suppressing initial kernel SIGSTOP for new fork/clone child");
            self.work.pending.sigstop_suppression = false;
            return Ok(ThreadAction::Resume);
        }

        let process_retention = if signal == SIGSTOP {
            ThreadAction::Resume
        } else {
            ThreadAction::Signal(signal.into())
        };

        if seccomp_mode {
            self.work.in_group_stop = true;
            debug!(?signal, "Group-stop signal, resuming with PTRACE_LISTEN");
            Ok(process_retention)
        } else {
            debug!(?signal, "Group-stop signal received in PTRACE_EVENT_STOP");
            Ok(process_retention)
        }
    }
}
