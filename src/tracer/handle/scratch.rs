use std::ops::ControlFlow;

use anyhow::{Context, Result, bail, format_err};
use syscalls::Sysno;
use tracing::info;

use crate::tracee::{
    SyscallResult,
    memory::RemoteBuffer,
    native::{InstructionPointer, NativeRegistersBackup},
    registers::EntryStop,
};
use crate::tracer::thread::TracedThread;
use crate::tracer::{
    memory::scratch::{ScratchAllocation, ScratchAllocationError, TracerScratchArea},
    work_state::{LastEntryStop, MmapInjection},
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
        use syscalls::Sysno::*;
        native.rax = mmap as u64;
        native.orig_rax = mmap as u64;
        [
            native.rdi, native.rsi, native.rdx, native.r10, native.r8, native.r9,
        ] = args;
    }

    #[cfg(target_arch = "aarch64")]
    {
        use syscalls::Sysno::*;
        native.regs[8] = mmap as u64;
        native.regs[0..6].copy_from_slice(&args);
        native.orig_x0 = 0;
    }

    thread.tracee.registers.native.save(native)?;

    Ok(())
}

pub fn allocate_scratch_memory(
    thread: &TracedThread,
    syscall: &mut LastEntryStop,
    required_size: usize,
) -> Result<ScratchAllocation> {
    let env = thread.env.borrow();

    let scratch_area = env.scratch_area.as_ref().ok_or(format_err!(
        ScratchAllocationError::ScratchAreaNotInitialized
    ))?;

    let allocation = scratch_area.allocate(required_size).with_context(|| {
        format!(
            "Failed to allocate {} bytes from scratch area",
            required_size
        )
    })?;

    syscall.scratch_allocations.insert(allocation.clone());

    Ok(allocation)
}

pub fn scratch_alloc(
    thread: &mut TracedThread,
    syscall: &mut LastEntryStop,
) -> Result<ControlFlow<()>> {
    const INJECT_MMAP_SYSCALL_BLACKLIST: &[Sysno] = &[
        /* execve, execveat, */ Sysno::exit,
        Sysno::exit_group,
        Sysno::rt_sigreturn,
    ];

    if INJECT_MMAP_SYSCALL_BLACKLIST.contains(&syscall.no) {
        return Ok(ControlFlow::Continue(()));
    }

    let pending_mmap_injection = thread
        .work
        .pending_mmap_injection
        .filter(|&pending| pending != MmapInjection::Required);

    let env = thread.env.borrow();
    if env.scratch_area.is_some()
        || env.pending_scratch_area.is_some()
        || pending_mmap_injection.is_some()
    {
        return Ok(ControlFlow::Continue(()));
    }
    drop(env);

    let regs = thread.tracee.registers.load::<EntryStop>()?;

    info!(%syscall.no, "No scratch area allocated yet, scheduling mmap injection for exit stop");

    thread.work.pending_mmap_injection = Some(MmapInjection::PendingAtExit {
        size: TracerScratchArea::DEFAULT_SIZE,
        original_registers: regs.backup(InstructionPointer::Rewind),
    });

    thread.env.borrow_mut().pending_scratch_area = Some(thread.pid);

    syscall.suppress(Ok(0), &regs)?;
    Ok(ControlFlow::Break(()))
}

pub fn mmap_injection(
    thread: &mut TracedThread,
    _syscall: &mut LastEntryStop,
    ret: SyscallResult,
) -> Result<ControlFlow<()>> {
    let mmap_injection = thread.work.pending_mmap_injection.take();

    if let Some(MmapInjection::PendingAtExit {
        size,
        original_registers,
    }) = mmap_injection
    {
        let pending_scratch_area = thread.env.borrow().pending_scratch_area;
        if pending_scratch_area != Some(thread.pid) {
            bail!(
                "MMAP injection is active in thread work state ({:?}) but pending_scratch_area ({:?}) is not set to this thread's PID in shared environment ({:?})",
                thread.work.pending_mmap_injection,
                pending_scratch_area,
                thread.pid
            )
        }

        execute_mmap_injection(thread, original_registers, size)?;

        thread.work.pending_mmap_injection = Some(MmapInjection::WaitingForResult {
            size,
            original_registers,
        });

        return Ok(ControlFlow::Break(()));
    }

    if let Some(MmapInjection::WaitingForResult {
        size,
        original_registers,
    }) = mmap_injection
    {
        let pending_scratch_area = thread.env.borrow().pending_scratch_area;
        if pending_scratch_area != Some(thread.pid) {
            bail!(
                "MMAP injection is active in thread work state ({:?}) but pending_scratch_area ({:?}) is not set to this thread's PID in shared environment ({:?})",
                thread.work.pending_mmap_injection,
                pending_scratch_area,
                thread.pid
            )
        }

        original_registers.restore(InstructionPointer::Retain)?;

        match ret {
            Ok(mmap_address) => {
                let scratch_area = TracerScratchArea::new(RemoteBuffer::new(mmap_address, size));

                info!(
                    ?scratch_area,
                    "mmap injection succeeded, rescheduling original syscall"
                );

                let mut env = thread.env.borrow_mut();
                env.scratch_area = Some(scratch_area);
                env.pending_scratch_area = None;
                return Ok(ControlFlow::Break(()));
            }
            Err(error_code) => {
                bail!("mmap injection failed: {:?}", error_code);
            }
        }
    }

    Ok(ControlFlow::Continue(()))
}
