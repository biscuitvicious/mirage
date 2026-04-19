use std::ops::ControlFlow;
use std::path::Path;

use anyhow::Result;
use nix::errno::Errno;
use util::ffi::{CStringResultExt, TryToCString};

use crate::tracee::{SyscallResult, registers::ExitStop};
use crate::tracer::{thread::TracedThread, work_state::LastEntryStop};

pub fn try_getcwd_rewrite(
    thread: &mut TracedThread,
    syscall: &LastEntryStop,
    ret: SyscallResult,
) -> Result<ControlFlow<()>> {
    let Ok(_) = ret else {
        return Ok(ControlFlow::Continue(()));
    };

    let buf_addr = syscall.args[0];
    let max_size = syscall.args[1];

    let host_path = thread.tracee.memory.read_string(buf_addr)?;

    let guest_path = thread.vfs.mask_host_path(Path::new(&host_path));
    let cstr = guest_path.try_to_c_string().nix()?;
    let required_size = (cstr.count_bytes() + 1) as u64;

    let regs = thread.tracee.registers.load::<ExitStop>()?;

    // Logical error: reported to the user per getcwd(2) spec.
    if required_size > max_size {
        regs.with(|r| r.result = Err(Errno::ERANGE))?;
        return Ok(ControlFlow::Break(()));
    }

    thread.tracee.memory.write_cstring(buf_addr, &cstr)?;

    regs.with(|r| r.result = Ok(required_size))?;
    Ok(ControlFlow::Break(()))
}
