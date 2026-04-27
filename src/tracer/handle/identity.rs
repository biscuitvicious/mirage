use anyhow::{Context, Result};
use nix::errno::Errno;
use tracing::trace;

use crate::registry::generated::Sysnr;
use crate::tracee::registers::{EntryStop, ExitStop};

use crate::tracer::{thread::TracedThread, work_state::CurrentSyscall};

const UTSNAME_NODENAME_OFFSET: usize = 65;
const VIRTUAL_HOSTNAME: &str = "localhost";

pub fn capture_clone_flags(thread: &mut TracedThread, syscall: &CurrentSyscall) {
    thread.work.pending.clone_flags = Some(syscall.args[0]);
    trace!(flags = syscall.args[0], "Captured clone flags at entry");
}

pub fn capture_exit_status(thread: &mut TracedThread, syscall: &CurrentSyscall) {
    thread.work.pending.exit_group_status = Some(syscall.args[0] as i32);
    trace!(
        status = syscall.args[0],
        "Captured exit_group status at entry"
    );
}

pub fn clear_clone_flags(thread: &mut TracedThread) {
    thread.work.pending.clone_flags = None;
}

/// Intercept getuid/geteuid/getgid/getegid and return the virtual identity.
///
/// These syscalls take no arguments and return a single integer in the result
/// register. We suppress the syscall entirely and inject the virtual value at
/// the entry stop, so the kernel never sees the real call.
pub fn get_identity_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let env = thread.env.borrow();
    let id = &env.virtual_identity;
    let value = match syscall.nr {
        Sysnr::getuid => id.uid,
        Sysnr::geteuid => id.euid,
        Sysnr::getgid => id.gid,
        Sysnr::getegid => id.egid,
        _ => unreachable!(
            "get_identity_entry called with non-identity syscall: {}",
            syscall.nr
        ),
    };
    drop(env);

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    syscall.suppress(Ok(value as u64), &regs)?;
    trace!(syscall = %syscall.nr, value, "Injected virtual identity");
    Ok(())
}

pub fn uname_nodename_rewrite(thread: &mut TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    let Ok(_) = syscall.result else {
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
