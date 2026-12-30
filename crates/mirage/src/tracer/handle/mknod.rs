use std::ops::ControlFlow;

use crate::registry::generated::Sysnr::*;
use anyhow::Result;
use nix::errno::Errno;
use tracing::info;

use crate::{
    tracee::registers::EntryStop,
    tracer::{thread::TracedThread, work_state::CurrentSyscall},
};

pub fn device_guard(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    let mode_arg_idx = if syscall.nr == mknodat { 2 } else { 1 };
    let mode = syscall.args[mode_arg_idx] as u32;
    let file_type = mode & libc::S_IFMT;

    if file_type == libc::S_IFCHR || file_type == libc::S_IFBLK {
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        info!(
            syscall = %syscall.nr,
            mode = %format_args!("{:#o}", mode),
            "mknod device creation blocked (EPERM)"
        );
        syscall.suppress(Err(Errno::EPERM), &regs)?;
        return Ok(ControlFlow::Break(()));
    }

    Ok(ControlFlow::Continue(()))
}
