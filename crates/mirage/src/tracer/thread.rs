use std::{fmt::Debug, time::Instant};

use crate::registry::generated::{Sysnr, Sysnr::*};
use anyhow::{Context, Result, anyhow, bail};
use linux::ptrace::{listen, resume_cont, resume_syscall};
use nix::{
    sys::signal::Signal::{
        self as NixSignal, SIGCONT, SIGSTOP, SIGTRAP, SIGTSTP, SIGTTIN, SIGTTOU,
    },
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
    shared::Shared,
    stats::ProgramStats,
    vfs::VFS,
    work_state::{CurrentSyscall, WorkState},
};

// ==========================================
// State & Context Management
// ==========================================

/// A thread being supervised by the hypervisor.
///
/// Each entry in the hypervisor's `threads` HashMap is one `TracedThread`.
///
/// - **`env: ProcessEnvironment`** — Handle to independently shareable process
///   sub-resources (`fs`, `files`, `mm`, `identity`, `rlimits`, `uts`), mirroring
///   Linux `clone(2)` sharing flags.
/// - **`work: WorkState`** — Per-thread working state (pending syscall data, signal queues). Never
///   shared. Fresh `Default` for threads.
/// - **`vfs: Shared<VFS>`** — Shared VFS mount stack, per-guest ownership.
#[derive(Debug)]
pub struct TracedThread {
    /// Process ID as seen by ptrace.
    pub pid: Pid,
    /// Thread group ID. For the initial thread, `tgid == pid`. For threads
    /// created with `CLONE_THREAD`, the child inherits the parent's tgid.
    pub tgid: i32,
    /// Low-level ptrace interface for register and memory access.
    pub tracee: TraceeThread,
    /// Independently shareable process environment (`fs`, `files`, `mm`,
    /// `identity`, `rlimits`, `uts`) mirroring Linux `clone(2)` sharing flags.
    pub env: ProcessEnvironment,
    /// Per-thread working state (pending syscall data, signals).
    /// Never shared — each thread has its own copy.
    pub work: WorkState,
    /// Shared VFS mount stack for this guest tree.
    pub vfs: Shared<VFS>,
    /// Shared syscall timing accumulator. One instance shared across all
    /// threads.
    pub stats: Shared<ProgramStats>,
}

impl TracedThread {
    /// Creates a new `TracedThread` for the given tracee.
    pub fn new(
        tracee: TraceeThread,
        vfs: Shared<VFS>,
        syscall_time: Shared<ProgramStats>,
        identity: &IdentityConfig,
    ) -> Self {
        Self {
            pid: tracee.pid,
            tgid: tracee.pid.as_raw(),
            tracee,
            env: ProcessEnvironment::new(identity),
            work: WorkState::default(),
            vfs,
            stats: syscall_time,
        }
    }

    /// Returns the current virtual identity of this thread.
    ///
    /// For threads (`CLONE_THREAD`), this reflects the shared process identity.
    /// For forked children, it reflects the identity at the time of fork.
    pub fn virtual_identity(&self) -> crate::tracer::process_env::VirtualIdentity {
        self.env.identity.lock().clone()
    }

    /// Caller identity (`pid`, `tgid`, `uts_ns_id`) of this traced thread for [`VfsView`](crate::tracer::vfs::VfsView).
    pub fn vfs_caller(&self) -> crate::tracer::vfs::VfsCaller {
        let uts_ns_id = self.env.uts_ns_id();
        crate::tracer::vfs::VfsCaller::with_uts_ns(self.pid.as_raw(), self.tgid, uts_ns_id)
    }

    /// Acquires the shared VFS lock wrapped in a [`VfsView`](crate::tracer::vfs::VfsView) bound to this
    /// thread's `(pid, tgid)` and virtual `chroot` root.
    pub fn vfs_view(&self) -> crate::tracer::vfs::VfsView<std::sync::MutexGuard<'_, VFS>> {
        crate::tracer::vfs::VfsView::with_root(self.vfs.lock(), self.vfs_caller(), self.env.root())
    }

    /// Resumes the tracee, delivering the first of any pending signals (FIFO
    /// order).
    ///
    /// Resume strategy priority:
    /// 1. `current_syscall.is_some() || pending.mmap_injection.is_some()` → `PTRACE_SYSCALL` (kernel demands it, overrides everything)
    /// 2. No pending signals && `in_group_stop` → `PTRACE_LISTEN` (enter group-stop)
    /// 3. `!seccomp_mode` → `PTRACE_SYSCALL`
    /// 4. Otherwise → `PTRACE_CONT` (deliver signal if pending, or continue normally)
    pub fn resume(&mut self, seccomp_mode: bool, action: ThreadAction) -> Result<()> {
        if let ThreadAction::Signal(new_signal) = action {
            self.work.pending.signals.push_back(new_signal);
        }

        let pending_signal = self.work.pending.signals.pop_front();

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

        if !seccomp_mode {
            return resume_syscall(self.pid, pending_signal).with_context(|| {
                format!(
                    "Failed to resume {:?} with PTRACE_SYSCALL (signal delivery: {:?})",
                    self.pid, pending_signal
                )
            });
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
                    let action = super::handle::syscall_entry_stop(self, &mut syscall)?;
                    if !action.holds_thread() {
                        self.work.current_syscall = Some(syscall);
                    }

                    Ok(action)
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

        self.stats.lock().record(sysnr, ret, start_time)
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
        let action = super::handle::syscall_entry_stop(self, &mut syscall)?;
        if !action.holds_thread() {
            self.work.current_syscall = Some(syscall);
        }

        Ok(action)
    }

    /// Handle a `PTRACE_EVENT_STOP` stop (SEIZE mode).
    ///
    /// Per Linux `ptrace(2)`:
    /// - `SIGTRAP`: initial stop on attach/clone OR wakeup from group-stop on `SIGCONT` → clear
    ///   `in_group_stop` and resume normally.
    /// - `SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU`: tracee has entered group-stop → set
    ///   `in_group_stop = true` and return `ThreadAction::Resume` (never re-deliver the signal) so
    ///   `resume()` issues `PTRACE_LISTEN`.
    /// - `SIGCONT`: clear `in_group_stop` and resume.
    #[instrument(level = Level::TRACE, skip(self, _seccomp_mode), fields(%self.pid), err)]
    pub fn handle_stop_event_stop(
        &mut self,
        signal: NixSignal,
        _seccomp_mode: bool,
    ) -> Result<ThreadAction> {
        match signal {
            SIGTRAP | SIGCONT => {
                if let Some((addr, guest_tid)) = self.work.pending.child_settid.take()
                    && let Err(e) = self
                        .tracee
                        .memory
                        .write_bytes(addr, &guest_tid.to_ne_bytes())
                {
                    // Linux ignores `put_user` faults for CLONE_CHILD_SETTID.
                    debug!(
                        ?e,
                        addr, guest_tid, "Failed to rewrite CLONE_CHILD_SETTID at initial stop"
                    );
                }
                self.work.in_group_stop = false;
                trace!(?signal, "PTRACE_EVENT_STOP non-group-stop/wakeup, resuming");
                Ok(ThreadAction::Resume)
            }
            SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU => {
                self.work.in_group_stop = true;
                debug!(?signal, "Group-stop signal, resuming with PTRACE_LISTEN");
                Ok(ThreadAction::Resume)
            }
            other => {
                debug!(?other, "Unexpected signal in PTRACE_EVENT_STOP, resuming");
                Ok(ThreadAction::Resume)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_thread() -> TracedThread {
        let stats = Shared::new(ProgramStats::default());
        let vfs = Shared::new(VFS::new(stats.clone()));
        let id = IdentityConfig::from_host();
        TracedThread::new(TraceeThread::new(Pid::from_raw(42)), vfs, stats, &id)
    }

    #[test]
    fn test_handle_stop_event_stop_group_stop_state_machine() {
        let mut t = test_thread();

        // Each group-stop signal sets in_group_stop=true and returns Resume (NOT Signal).
        for sig in [SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU] {
            t.work.in_group_stop = false;
            let action = t.handle_stop_event_stop(sig, true).unwrap();
            assert!(
                matches!(action, ThreadAction::Resume),
                "group-stop on {sig:?} must return Resume so PTRACE_LISTEN is issued"
            );
            assert!(t.work.in_group_stop);
            assert!(t.work.pending.signals.is_empty());

            // Waking via SIGTRAP PTRACE_EVENT_STOP clears in_group_stop.
            let wake = t.handle_stop_event_stop(SIGTRAP, true).unwrap();
            assert!(matches!(wake, ThreadAction::Resume));
            assert!(!t.work.in_group_stop);
        }

        // SIGCONT PTRACE_EVENT_STOP also clears in_group_stop.
        t.work.in_group_stop = true;
        let cont = t.handle_stop_event_stop(SIGCONT, true).unwrap();
        assert!(matches!(cont, ThreadAction::Resume));
        assert!(!t.work.in_group_stop);
    }
}
