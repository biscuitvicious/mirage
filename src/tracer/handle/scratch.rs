use std::ops::ControlFlow;

use crate::registry::generated::Sysnr;
use anyhow::{Context, Result, bail, format_err};
use tracing::info;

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
    thread: &TracedThread,
    syscall: &mut CurrentSyscall,
    required_size: usize,
) -> Result<ScratchAllocation> {
    let mm = thread.env.mm.lock();

    let scratch_area = mm.scratch_area.as_ref().ok_or(format_err!(
        ScratchAllocationError::ScratchAreaNotInitialized
    ))?;

    let allocation = scratch_area.allocate(required_size).with_context(|| {
        format!(
            "Failed to allocate {} bytes from scratch area",
            required_size
        )
    })?;
    drop(mm);

    syscall
        .tracked
        .scratch_allocations
        .insert(allocation.clone());

    Ok(allocation)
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

    let mm = thread.env.mm.lock();
    if mm.scratch_area.is_some()
        || mm.pending_scratch_area.is_some()
        || tracked_mmap_injection.is_some()
    {
        return Ok(ControlFlow::Continue(()));
    }
    drop(mm);

    let regs = thread.tracee.registers.load::<EntryStop>()?;

    info!(%syscall.nr, "No scratch area allocated yet, scheduling mmap injection for exit stop");

    let backup = regs.backup(InstructionPointer::Rewind);

    thread.work.pending.mmap_injection = Some(MmapInjection::PreparedForInjectAtExit {
        size: TracerScratchArea::DEFAULT_SIZE,
        original_registers: backup,
    });

    thread.env.mm.lock().pending_scratch_area = Some(thread.pid);

    syscall.suppress(Ok(0), &regs)?;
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
        });

        return Ok(ControlFlow::Break(()));
    }

    if let Some(MmapInjection::InjectedWaitingForResult {
        size,
        original_registers,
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

        original_registers.restore(InstructionPointer::Retain)?;

        match syscall.result {
            Ok(mmap_address) => {
                let scratch_area = TracerScratchArea::new(RemoteBuffer::new(mmap_address, size));

                info!(
                    ?scratch_area,
                    "mmap injection succeeded, rescheduling original syscall"
                );

                let mut mm = thread.env.mm.lock();
                mm.scratch_area = Some(scratch_area);
                mm.pending_scratch_area = None;
                return Ok(ControlFlow::Break(()));
            }
            Err(error_code) => {
                bail!("mmap injection failed: {:?}", error_code);
            }
        }
    }

    Ok(ControlFlow::Continue(()))
}
