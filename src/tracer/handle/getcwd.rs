use std::ops::ControlFlow;

use anyhow::Result;
use nix::errno::Errno;
use tracing::debug;

use unicat::ffi::{CStringResultExt, TryToCRope};

use crate::tracee::registers::ExitStop;

use crate::tracer::{thread::TracedThread, work_state::CurrentSyscall};

pub fn try_getcwd_rewrite(
    thread: &mut TracedThread,
    syscall: &CurrentSyscall,
) -> Result<ControlFlow<()>> {
    let Ok(_) = syscall.result else {
        return Ok(ControlFlow::Continue(()));
    };

    let buf_addr = syscall.args[0];
    let max_size = syscall.args[1];

    let guest_path = thread.env.lock().cwd.clone();
    let crope = guest_path.try_to_crope().nix()?;
    let required_size = crope.len() as u64;

    let regs = thread.tracee.registers.load::<ExitStop>()?;

    // Logical error: reported to the user per getcwd(2) spec.
    if required_size > max_size {
        regs.with(|r| r.result = Err(Errno::ERANGE))?;
        return Ok(ControlFlow::Break(()));
    }

    match thread.tracee.memory.write_rope(buf_addr, crope) {
        Ok(()) => {
            regs.with(|r| r.result = Ok(required_size))?;
        }
        Err(Errno::EFAULT) => {
            debug!(
                buf_addr = %util::fmt::Hex(buf_addr),
                "getcwd: guest buffer fault at exit, returning EFAULT from syscall"
            );
            regs.with(|r| r.result = Err(Errno::EFAULT))?;
        }
        Err(e) => return Err(e.into()),
    }
    Ok(ControlFlow::Break(()))
}
