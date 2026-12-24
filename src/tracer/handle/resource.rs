use anyhow::Result;
use nix::errno::Errno;
use tracing::trace;

use crate::tracee::registers::EntryStop;

use crate::tracer::{
    process_env::VirtualResourceLimit, thread::TracedThread, work_state::CurrentSyscall,
};

/// Intercept getrlimit and return the virtual resource limit.
pub fn getrlimit_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let resource = syscall.args[0] as i32;
    let rlim_ptr = syscall.args[1];

    let limit = get_virtual_limit(thread, resource);

    if super::try_guest_entry(thread, syscall, |mem| {
        mem.write_word(rlim_ptr, limit.cur)?;
        mem.write_word(rlim_ptr + 8, limit.max)
    })?
    .is_none()
    {
        return Ok(());
    }

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    syscall.suppress(Ok(0), &regs)?;
    trace!(
        resource,
        cur = limit.cur,
        max = limit.max,
        "Injected virtual getrlimit"
    );
    Ok(())
}

/// Intercept setrlimit and update the virtual resource limit.
pub fn setrlimit_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let resource = syscall.args[0] as i32;
    let rlim_ptr = syscall.args[1];

    let Some((cur, max)) = super::try_guest_entry(thread, syscall, |mem| {
        Ok((mem.read_word(rlim_ptr)?, mem.read_word(rlim_ptr + 8)?))
    })?
    else {
        return Ok(());
    };

    set_virtual_limit(thread, resource, VirtualResourceLimit { cur, max });

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    syscall.suppress(Ok(0), &regs)?;
    trace!(resource, cur, max, "Accepted virtual setrlimit");
    Ok(())
}

/// Intercept prlimit64 and return/update the virtual resource limit.
pub fn prlimit64_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let pid = syscall.args[0] as i32;
    let resource = syscall.args[1] as i32;
    let new_limit_ptr = syscall.args[2];
    let old_limit_ptr = syscall.args[3];

    // For now, only support self (pid == 0) or current thread's pid.
    // If we want to support other pids, we need the PidMap.
    if pid != 0 && pid != thread.pid.as_raw() {
        // Return EPERM to avoid leaking host state if it's not us.
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(Err(Errno::EPERM), &regs)?;
        trace!(pid, "prlimit64 targeting other PID, suppressed with EPERM");
        return Ok(());
    }

    // Read old limit before potentially updating it if old_limit_ptr is provided.
    let old_limit = if old_limit_ptr != 0 {
        Some(get_virtual_limit(thread, resource))
    } else {
        None
    };

    let new_limit = if new_limit_ptr != 0 {
        let Some((cur, max)) = super::try_guest_entry(thread, syscall, |mem| {
            Ok((
                mem.read_word(new_limit_ptr)?,
                mem.read_word(new_limit_ptr + 8)?,
            ))
        })?
        else {
            return Ok(());
        };
        Some(VirtualResourceLimit { cur, max })
    } else {
        None
    };

    if let Some(limit) = old_limit {
        if super::try_guest_entry(thread, syscall, |mem| {
            mem.write_word(old_limit_ptr, limit.cur)?;
            mem.write_word(old_limit_ptr + 8, limit.max)
        })?
        .is_none()
        {
            return Ok(());
        }
        trace!(
            resource,
            cur = limit.cur,
            max = limit.max,
            "Injected virtual prlimit64 (get)"
        );
    }

    if let Some(limit) = new_limit {
        let (cur, max) = (limit.cur, limit.max);
        set_virtual_limit(thread, resource, limit);
        trace!(resource, cur, max, "Accepted virtual prlimit64 (set)");
    }

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    syscall.suppress(Ok(0), &regs)?;
    Ok(())
}

fn get_virtual_limit(thread: &TracedThread, resource: i32) -> VirtualResourceLimit {
    let env = thread.env.lock();
    env.virtual_resource_limits.get(resource)
}

fn set_virtual_limit(thread: &TracedThread, resource: i32, limit: VirtualResourceLimit) {
    let mut env = thread.env.lock();
    env.virtual_resource_limits.set(resource, limit);
}
