use anyhow::{Context, Result};
use tracing::trace;

use crate::tracee::SyscallResult;
use crate::tracee::registers::ExitStop;
use crate::tracer::thread::TracedThread;
use crate::tracer::work_state::LastEntryStop;
use nix::errno::Errno;

const UTSNAME_NODENAME_OFFSET: usize = 65;
const VIRTUAL_HOSTNAME: &str = "localhost";

pub fn capture_clone_flags(thread: &mut TracedThread, syscall: &LastEntryStop) {
    thread.work.pending_clone_flags = Some(syscall.args[0]);
    trace!(flags = syscall.args[0], "Captured clone flags at entry");
}

pub fn capture_exit_status(thread: &mut TracedThread, syscall: &LastEntryStop) {
    thread.work.pending_exit_group_status = Some(syscall.args[0] as i32);
    trace!(
        status = syscall.args[0],
        "Captured exit_group status at entry"
    );
}

pub fn clear_clone_flags(thread: &mut TracedThread) {
    thread.work.pending_clone_flags = None;
}

pub fn uname_nodename_rewrite(
    thread: &mut TracedThread,
    syscall: &LastEntryStop,
    ret: SyscallResult,
) -> Result<()> {
    let Ok(_) = ret else {
        return Ok(());
    };

    let buf_addr = syscall.args[0];
    if buf_addr == 0 {
        let regs = thread.tracee.registers.load::<ExitStop>()?;
        regs.with(|r| r.result = Err(Errno::EINVAL))?;
        return Ok(());
    }

    let nodename_addr = buf_addr + UTSNAME_NODENAME_OFFSET as u64;

    thread
        .tracee
        .memory
        .write_string(nodename_addr, VIRTUAL_HOSTNAME)
        .with_context(|| format!("UNAME: Failed to write nodename at {:#x}", nodename_addr))?;

    Ok(())
}
