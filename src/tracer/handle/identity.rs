use anyhow::{Context, Result};
use nix::errno::Errno;
use tracing::trace;

use crate::{
    registry::generated::Sysnr,
    tracee::registers::{EntryStop, ExitStop},
};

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

/// Intercept getresuid and write the virtual identity triple to tracee memory.
///
/// The tracee provides three pointers: ruid_ptr, euid_ptr, suid_ptr.
/// We write the current virtual identity values directly to those addresses.
pub fn getresuid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let env = thread.env.borrow();
    let id = &env.virtual_identity;
    let (ruid, euid, suid) = (id.ruid, id.euid, id.suid);
    drop(env);

    let mem = &thread.tracee.memory;
    mem.write_word(syscall.args[0], ruid as u64)?;
    mem.write_word(syscall.args[1], euid as u64)?;
    mem.write_word(syscall.args[2], suid as u64)?;

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    syscall.suppress(Ok(0), &regs)?;
    trace!(ruid, euid, suid, "Injected virtual getresuid");
    Ok(())
}

/// Intercept getresgid and write the virtual identity triple to tracee memory.
pub fn getresgid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let env = thread.env.borrow();
    let id = &env.virtual_identity;
    let (rgid, egid, sgid) = (id.rgid, id.egid, id.sgid);
    drop(env);

    let mem = &thread.tracee.memory;
    mem.write_word(syscall.args[0], rgid as u64)?;
    mem.write_word(syscall.args[1], egid as u64)?;
    mem.write_word(syscall.args[2], sgid as u64)?;

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    syscall.suppress(Ok(0), &regs)?;
    trace!(rgid, egid, sgid, "Injected virtual getresgid");
    Ok(())
}

/// Intercept getgroups and return the virtual group list.
///
/// Behavior:
/// - `count == 0`: return the number of groups without writing
/// - `count >= len`: write all groups, return count written
/// - `count < len`: return -1 with EINVAL (Linux behavior for small buffer)
pub fn getgroups_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let count = syscall.args[0] as usize;
    let buf_ptr = syscall.args[1];

    let group_count = thread.env.borrow().virtual_identity.groups.len();

    if count == 0 {
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(Ok(group_count as u64), &regs)?;
        trace!(count = group_count, "getgroups(0) -> count");
        return Ok(());
    }

    if count < group_count {
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(Err(Errno::EINVAL), &regs)?;
        trace!(
            requested = count,
            actual = group_count,
            "getgroups buffer too small"
        );
        return Ok(());
    }

    if buf_ptr != 0 {
        let env = thread.env.borrow();
        let mem = &thread.tracee.memory;
        for (i, &gid) in env.virtual_identity.groups.iter().enumerate() {
            mem.write_word(
                buf_ptr + (i * std::mem::size_of::<u32>()) as u64,
                gid as u64,
            )?;
        }
    }

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    syscall.suppress(Ok(group_count as u64), &regs)?;
    trace!(count = group_count, "Injected virtual getgroups");
    Ok(())
}

/// Intercept setgroups and update the virtual group list.
///
/// We accept the call (return 0) but only update our virtual identity state,
/// not the host kernel. This is consistent with the virtualization convenience
/// philosophy: programs that try to drop privileges should succeed.
pub fn setgroups_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let count = syscall.args[0] as usize;
    let list_ptr = syscall.args[1];

    let new_groups = if count == 0 || list_ptr == 0 {
        Vec::new()
    } else {
        let mem = &thread.tracee.memory;
        let mut groups = Vec::with_capacity(count);
        for i in 0..count {
            let gid = mem.read_word(list_ptr + (i * std::mem::size_of::<u32>()) as u64)?;
            groups.push(gid as u32);
        }
        groups
    };

    thread.env.borrow_mut().virtual_identity.groups = new_groups;

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    syscall.suppress(Ok(0), &regs)?;
    trace!("Accepted virtual setgroups");
    Ok(())
}

/// Intercept setfsuid and update the virtual fsuid.
///
/// Returns the *old* fsuid (Linux behavior). The new value is stored in
/// ProcessEnvironment so future getuid/geteuid calls reflect it.
pub fn setfsuid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let mut env = thread.env.borrow_mut();
    let old_fsuid = env.virtual_identity.uid;
    let new_fsuid = syscall.args[0] as u32;
    env.virtual_identity.uid = new_fsuid;
    env.virtual_identity.euid = new_fsuid;
    drop(env);

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    syscall.suppress(Ok(old_fsuid as u64), &regs)?;
    trace!(old_fsuid, new_fsuid, "Accepted virtual setfsuid");
    Ok(())
}

/// Intercept setfsgid and update the virtual fsgid.
pub fn setfsgid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let mut env = thread.env.borrow_mut();
    let old_fsgid = env.virtual_identity.gid;
    let new_fsgid = syscall.args[0] as u32;
    env.virtual_identity.gid = new_fsgid;
    env.virtual_identity.egid = new_fsgid;
    drop(env);

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    syscall.suppress(Ok(old_fsgid as u64), &regs)?;
    trace!(old_fsgid, new_fsgid, "Accepted virtual setfsgid");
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
