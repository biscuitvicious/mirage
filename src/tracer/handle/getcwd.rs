use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use anyhow::Result;
use nix::errno::Errno;
use tracing::error;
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

    let host_path = match thread.tracee.memory.read_string(buf_addr) {
        Ok(p) => p,
        Err(e) => {
            error!(?e, "GETCWD: Failed to read path from tracee memory");
            let regs = thread.tracee.registers.load::<ExitStop>()?;
            regs.with(|r| r.result = Err(Errno::EPROTO))?;
            return Ok(ControlFlow::Break(()));
        }
    };

    let guest_path = thread
        .vfs
        .mask_path(Path::new(&host_path))
        .unwrap_or_else(|| PathBuf::from(&host_path));

    let cstr = guest_path.try_to_c_string().nix()?;
    thread.tracee.memory.write_cstring(buf_addr, &cstr)?;

    let regs = thread.tracee.registers.load::<ExitStop>()?;
    regs.with(|r| r.result = Ok((cstr.count_bytes() + 1) as u64))?;
    Ok(ControlFlow::Break(()))
}
