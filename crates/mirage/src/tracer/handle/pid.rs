//! Handlers for basic virtual PID getters (`getpid`, `getppid`, `gettid`) in
//! `--init` mode.

use anyhow::Result;
use nix::errno::Errno;
use tracing::trace;

use crate::{
    registry::generated::Sysnr,
    tracee::registers::EntryStop,
    tracer::{thread::TracedThread, work_state::CurrentSyscall},
};

/// Suppresses `getpid`, `getppid`, or `gettid` at syscall entry and returns
/// the calling thread's virtual guest ID from `PidMap`.
pub fn get_pid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let Some(pid_map) = &thread.env.pid_map else {
        return Ok(());
    };
    let host_tid = thread.pid.as_raw();
    let guest_id = {
        let map = pid_map.lock();
        match syscall.nr {
            Sysnr::getpid => map.guest_tgid_of_host(host_tid),
            Sysnr::getppid => map.guest_ppid_of_host(host_tid),
            Sysnr::gettid => map.guest_tid_of_host(host_tid),
            other => {
                debug_assert!(false, "unexpected syscall in get_pid_entry: {other:?}");
                return Ok(());
            }
        }
    };

    let result = match guest_id {
        Some(id) => Ok(id as u64),
        None => Err(Errno::ESRCH),
    };
    let regs = thread.tracee.registers.load::<EntryStop>()?;
    syscall.suppress(result, &regs)?;
    trace!(host_tid, sysnr = %syscall.nr, ?result, "Injected virtual PID getter");
    Ok(())
}

/// Translates a host TID/PID syscall return value (`Ok(host_id)` with
/// `host_id > 0`) to its virtual `guest_tid` via `PidMap::host_to_guest`.
fn translate_tid_return_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    let Some(pid_map) = &thread.env.pid_map else {
        return Ok(());
    };
    let Ok(host_tid) = syscall.result else {
        return Ok(());
    };
    if host_tid == 0 {
        return Ok(());
    }
    if let Some(guest_tid) = pid_map.lock().host_to_guest(host_tid as i32) {
        let regs = thread
            .tracee
            .registers
            .load::<crate::tracee::registers::ExitStop>()?;
        regs.with(|r| r.result = Ok(guest_tid as u64))?;
        trace!(
            host_tid,
            guest_tid,
            sysnr = %syscall.nr,
            "Translated TID exit return value"
        );
    }
    Ok(())
}

/// Translates the return value of `clone`/`clone3`/`fork`/`vfork` from the
/// kernel-allocated `host_child_tid` to the virtual `guest_tid` in `--init`
/// mode.
pub fn clone_return_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    translate_tid_return_exit(thread, syscall)
}

/// Translates the return value of `set_tid_address` from `host_tid` to
/// `guest_tid` in `--init` mode so musl's `_Fork()` stores the virtual TID in
/// `self->tid` (used by `raise()` -> `tkill`).
pub fn set_tid_address_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    translate_tid_return_exit(thread, syscall)
}
