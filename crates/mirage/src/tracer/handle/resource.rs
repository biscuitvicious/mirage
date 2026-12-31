use std::path::Path;

use anyhow::Result;
use nix::errno::Errno;
use tracing::trace;

use crate::tracee::registers::EntryStop;

use crate::tracer::{
    process_env::{LINUX_RLIM_NLIMITS, VirtualResourceLimit},
    thread::TracedThread,
    work_state::CurrentSyscall,
};

/// Linux `CAP_SYS_RESOURCE` capability bit (24).
const CAP_SYS_RESOURCE_BIT: u64 = 1u64 << 24;

fn validate_resource(resource: i32) -> std::result::Result<(), Errno> {
    if (0..LINUX_RLIM_NLIMITS).contains(&resource) {
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}

fn validate_new_limit(
    thread: &TracedThread,
    resource: i32,
    new_limit: &VirtualResourceLimit,
) -> std::result::Result<(), Errno> {
    if new_limit.cur > new_limit.max {
        return Err(Errno::EINVAL);
    }
    let old = get_virtual_limit(thread, resource);
    if new_limit.max > old.max {
        let id = thread.env.identity.lock();
        let can_raise = id.euid == 0 || (id.caps.effective & CAP_SYS_RESOURCE_BIT) != 0;
        if !can_raise {
            return Err(Errno::EPERM);
        }
    }
    Ok(())
}

/// Intercept getrlimit and return the virtual resource limit.
pub fn getrlimit_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let resource = syscall.args[0] as i32;
    let rlim_ptr = syscall.args[1];

    if let Err(errno) = validate_resource(resource) {
        return super::suppress(thread, syscall, Err(errno));
    }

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

    if let Err(errno) = validate_resource(resource) {
        return super::suppress(thread, syscall, Err(errno));
    }

    let Some((cur, max)) = super::try_guest_entry(thread, syscall, |mem| {
        Ok((mem.read_word(rlim_ptr)?, mem.read_word(rlim_ptr + 8)?))
    })?
    else {
        return Ok(());
    };

    let new_limit = VirtualResourceLimit { cur, max };
    if let Err(errno) = validate_new_limit(thread, resource, &new_limit) {
        return super::suppress(thread, syscall, Err(errno));
    }

    set_virtual_limit(thread, resource, new_limit);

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

    if pid < 0 {
        return super::suppress(thread, syscall, Err(Errno::EINVAL));
    }
    if let Err(errno) = validate_resource(resource) {
        return super::suppress(thread, syscall, Err(errno));
    }

    // Support self (`pid == 0`), current thread TID, or thread-group leader
    // TGID (`getpid()` from a worker thread). In `--init` mode, translate the
    // guest PID through `PidMap` first so out-of-tree host PIDs return `ESRCH`.
    if let Some(pid_map) = &thread.env.pid_map {
        if pid != 0 {
            let Some(target_host_tid) = pid_map.lock().guest_to_host_alive(pid) else {
                trace!(pid, "prlimit64 targeting unmapped/exited guest PID");
                return super::suppress(thread, syscall, Err(Errno::ESRCH));
            };
            if target_host_tid != thread.pid.as_raw() && target_host_tid != thread.tgid {
                let errno = if Path::new(&format!("/proc/{target_host_tid}")).exists() {
                    Errno::EPERM
                } else {
                    Errno::ESRCH
                };
                trace!(
                    pid,
                    target_host_tid,
                    ?errno,
                    "prlimit64 targeting other guest PID, suppressing"
                );
                return super::suppress(thread, syscall, Err(errno));
            }
        }
    } else if pid != 0 && pid != thread.pid.as_raw() && pid != thread.tgid {
        let errno = if Path::new(&format!("/proc/{pid}")).exists() {
            Errno::EPERM
        } else {
            Errno::ESRCH
        };
        trace!(pid, ?errno, "prlimit64 targeting other PID, suppressing");
        return super::suppress(thread, syscall, Err(errno));
    }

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
        let limit = VirtualResourceLimit { cur, max };
        if let Err(errno) = validate_new_limit(thread, resource, &limit) {
            return super::suppress(thread, syscall, Err(errno));
        }
        Some(limit)
    } else {
        None
    };

    // Read old limit before potentially updating it if old_limit_ptr is provided.
    let old_limit = if old_limit_ptr != 0 {
        Some(get_virtual_limit(thread, resource))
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
    thread.env.rlimits.lock().get(resource)
}

fn set_virtual_limit(thread: &TracedThread, resource: i32, limit: VirtualResourceLimit) {
    thread.env.rlimits.lock().set(resource, limit);
}
