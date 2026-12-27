use std::{fmt, ops::ControlFlow};

use crate::registry::generated::Sysnr;
use anyhow::{Result, anyhow, bail};
use tracing::{debug, info};

use crate::tracee::{
    memory::RemoteBuffer,
    native::{InstructionPointer, NativeRegistersBackup},
    registers::EntryStop,
};

use crate::tracer::{
    memory::scratch::{ScratchAllocation, ScratchAllocationError, TracerScratchArea},
    thread::TracedThread,
    work_state::{CurrentSyscall, MmapInjection},
};

/// Sentinel control-flow error returned from `allocate_scratch_memory` /
/// `scratch_alloc` and caught at the top of `syscall_entry_stop` so any
/// handler can transparently trigger dynamic scratch growth or wait for a
/// sibling thread's in-flight `mmap` injection without killing the guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ScratchControl {
    /// Another thread sharing `MmState` is currently running `mmap` injection;
    /// hold this thread stopped until it finishes, then re-dispatch.
    HoldForScratch,
    /// This thread just suppressed its current syscall (rewound) and scheduled
    /// an `mmap` injection at exit to allocate or grow `TracerScratchArea`.
    GrowthScheduled,
}

impl fmt::Display for ScratchControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HoldForScratch => write!(f, "holding thread for sibling scratch mmap"),
            Self::GrowthScheduled => write!(f, "scheduled dynamic scratch mmap growth"),
        }
    }
}

impl std::error::Error for ScratchControl {}

fn align_page(size: usize) -> usize {
    const PAGE: usize = 4096;
    size.max(TracerScratchArea::DEFAULT_SIZE).div_ceil(PAGE) * PAGE
}

/// Captures a pristine rewound register backup restoring the original
/// pre-handler `syscall.nr` and `syscall.args`, suppresses the current syscall,
/// and schedules an `mmap(size)` injection at syscall exit.
fn schedule_mmap_injection(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    size: usize,
) -> Result<()> {
    let regs = thread.tracee.registers.load::<EntryStop>()?;
    let mut backup = regs.backup(InstructionPointer::Rewind);

    // Ensure `backup.snapshot` carries the pristine original syscall number
    // and argument registers even if an earlier step in this handler already
    // mutated a register before a second allocation requested growth.
    #[cfg(target_arch = "x86_64")]
    {
        backup.snapshot.rax = syscall.nr.id();
        backup.snapshot.orig_rax = syscall.nr.id();
        [
            backup.snapshot.rdi,
            backup.snapshot.rsi,
            backup.snapshot.rdx,
            backup.snapshot.r10,
            backup.snapshot.r8,
            backup.snapshot.r9,
        ] = syscall.args;
    }
    #[cfg(target_arch = "aarch64")]
    {
        backup.snapshot.regs[8] = syscall.nr.id();
        backup.snapshot.regs[0..6].copy_from_slice(&syscall.args);
        backup.snapshot.orig_x0 = syscall.args[0];
    }

    // Release any partial scratch allocations held by the aborted attempt so
    // they return to the free-list immediately.
    syscall.tracked.scratch_allocations.clear();
    syscall.tracked.path_rewrites.clear();

    let aligned = align_page(size);
    thread.work.pending.mmap_injection = Some(MmapInjection::PreparedForInjectAtExit {
        size: aligned,
        original_registers: backup,
        expected_exit_pc: syscall.state.pc,
    });
    thread.env.mm.lock().pending_scratch_area = Some(thread.pid);

    syscall.suppress(Ok(0), &regs)?;
    Ok(())
}

pub fn execute_mmap_injection(
    thread: &mut TracedThread,
    backup: NativeRegistersBackup,
    size: usize,
) -> Result<()> {
    let mut native = backup.snapshot;

    let args = [
        0,
        size as u64,
        (libc::PROT_READ | libc::PROT_WRITE) as u64,
        (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
        !0u64,
        0,
    ];

    #[cfg(target_arch = "x86_64")]
    {
        use crate::registry::generated::Sysnr::*;
        native.rax = mmap.id();
        native.orig_rax = mmap.id();
        [
            native.rdi, native.rsi, native.rdx, native.r10, native.r8, native.r9,
        ] = args;
    }

    #[cfg(target_arch = "aarch64")]
    {
        use crate::registry::generated::Sysnr::*;
        native.regs[8] = mmap.id();
        native.regs[0..6].copy_from_slice(&args);
        native.orig_x0 = 0;
    }

    thread.tracee.registers.native.save(native)?;

    Ok(())
}

pub fn allocate_scratch_memory(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    required_size: usize,
) -> Result<ScratchAllocation> {
    let (alloc_result, pending_owner) = {
        let mm = thread.env.mm.lock();
        let res = match mm.scratch_area.as_ref() {
            Some(area) => area.allocate(required_size),
            None => Err(ScratchAllocationError::ScratchAreaNotInitialized),
        };
        (res, mm.pending_scratch_area)
    };

    match alloc_result {
        Ok(allocation) => {
            syscall
                .tracked
                .scratch_allocations
                .insert(allocation.clone());
            Ok(allocation)
        }
        Err(ScratchAllocationError::ScratchAreaNotInitialized) => {
            if pending_owner.is_some() && pending_owner != Some(thread.pid) {
                debug!(
                    pid = %thread.pid,
                    ?pending_owner,
                    "Scratch area pending on sibling thread; holding thread"
                );
                return Err(anyhow!(ScratchControl::HoldForScratch));
            }
            info!(
                %syscall.nr,
                required_size,
                "Scratch area not initialized; scheduling initial mmap injection"
            );
            schedule_mmap_injection(thread, syscall, required_size)?;
            Err(anyhow!(ScratchControl::GrowthScheduled))
        }
        Err(ScratchAllocationError::InsufficientAllocationSize { required, .. }) => {
            if pending_owner.is_some() && pending_owner != Some(thread.pid) {
                debug!(
                    pid = %thread.pid,
                    ?pending_owner,
                    required,
                    "Scratch growth pending on sibling thread; holding thread"
                );
                return Err(anyhow!(ScratchControl::HoldForScratch));
            }
            info!(
                %syscall.nr,
                required,
                "Scratch area exhausted; scheduling dynamic mmap growth"
            );
            schedule_mmap_injection(thread, syscall, required)?;
            Err(anyhow!(ScratchControl::GrowthScheduled))
        }
        Err(e) => Err(e.into()),
    }
}

pub fn scratch_alloc(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    const INJECT_MMAP_SYSCALL_BLACKLIST: &[Sysnr] = &[
        /* execve, execveat, */ Sysnr::exit,
        Sysnr::exit_group,
        Sysnr::rt_sigreturn,
    ];

    if INJECT_MMAP_SYSCALL_BLACKLIST.contains(&syscall.nr) {
        return Ok(ControlFlow::Continue(()));
    }

    let tracked_mmap_injection = thread
        .work
        .pending
        .mmap_injection
        .filter(|&mmap_injection| mmap_injection != MmapInjection::Required);

    if tracked_mmap_injection.is_some() {
        return Ok(ControlFlow::Continue(()));
    }

    let (has_scratch, pending_owner) = {
        let mm = thread.env.mm.lock();
        (mm.scratch_area.is_some(), mm.pending_scratch_area)
    };

    if has_scratch {
        return Ok(ControlFlow::Continue(()));
    }

    if let Some(owner) = pending_owner
        && owner != thread.pid
    {
        debug!(
            pid = %thread.pid,
            ?owner,
            %syscall.nr,
            "Sibling thread is injecting initial scratch mmap; holding thread"
        );
        return Err(anyhow!(ScratchControl::HoldForScratch));
    }

    info!(%syscall.nr, "No scratch area allocated yet, scheduling mmap injection for exit stop");
    schedule_mmap_injection(thread, syscall, TracerScratchArea::DEFAULT_SIZE)?;
    Ok(ControlFlow::Break(()))
}

pub fn mmap_injection(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    let mmap_injection = thread.work.pending.mmap_injection.take();

    if let Some(MmapInjection::PreparedForInjectAtExit {
        size,
        original_registers,
        expected_exit_pc,
    }) = mmap_injection
    {
        let pending_scratch_area = thread.env.mm.lock().pending_scratch_area;
        if pending_scratch_area != Some(thread.pid) {
            bail!(
                "MMAP injection is active in thread work state ({:?}) but pending_scratch_area ({:?}) is not set to this thread's PID in shared environment ({:?})",
                thread.work.pending.mmap_injection,
                pending_scratch_area,
                thread.pid
            )
        }

        execute_mmap_injection(thread, original_registers, size)?;

        thread.work.pending.mmap_injection = Some(MmapInjection::InjectedWaitingForResult {
            size,
            original_registers,
            expected_exit_pc,
        });

        return Ok(ControlFlow::Break(()));
    }

    if let Some(MmapInjection::InjectedWaitingForResult {
        size,
        original_registers,
        expected_exit_pc,
    }) = mmap_injection
    {
        // Async-signal safety: if a signal handler ran before our injected
        // `mmap`, its syscalls will have a different `nr` or `pc`. Re-arm
        // `InjectedWaitingForResult` and let the signal handler's syscall run
        // normally until `rt_sigreturn` returns to our injected `mmap`.
        if syscall.nr != Sysnr::mmap || syscall.state.pc != expected_exit_pc {
            debug!(
                pid = %thread.pid,
                sysnr = %syscall.nr,
                pc = %util::fmt::Hex(syscall.state.pc),
                expected_exit_pc = %util::fmt::Hex(expected_exit_pc),
                "Async signal syscall intercepted during mmap injection; deferring"
            );
            thread.work.pending.mmap_injection = Some(MmapInjection::InjectedWaitingForResult {
                size,
                original_registers,
                expected_exit_pc,
            });
            return Ok(ControlFlow::Continue(()));
        }

        let pending_scratch_area = thread.env.mm.lock().pending_scratch_area;
        if pending_scratch_area != Some(thread.pid) {
            bail!(
                "MMAP injection is active in thread work state ({:?}) but pending_scratch_area ({:?}) is not set to this thread's PID in shared environment ({:?})",
                thread.work.pending.mmap_injection,
                pending_scratch_area,
                thread.pid
            )
        }

        original_registers.restore(InstructionPointer::Retain)?;

        match syscall.result {
            Ok(mmap_address) => {
                let region = RemoteBuffer::new(mmap_address, size);
                let mut mm = thread.env.mm.lock();
                if let Some(ref existing) = mm.scratch_area {
                    existing.add_region(region);
                    info!(
                        scratch_area = ?existing,
                        "mmap growth injection succeeded, rescheduling original syscall"
                    );
                } else {
                    let scratch_area = TracerScratchArea::new(region);
                    info!(
                        ?scratch_area,
                        "mmap injection succeeded, rescheduling original syscall"
                    );
                    mm.scratch_area = Some(scratch_area);
                }
                mm.pending_scratch_area = None;
                return Ok(ControlFlow::Break(()));
            }
            Err(error_code) => {
                thread.env.mm.lock().pending_scratch_area = None;
                bail!("mmap injection failed: {:?}", error_code);
            }
        }
    }

    Ok(ControlFlow::Continue(()))
}
