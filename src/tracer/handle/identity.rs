use std::ffi::CString;

use anyhow::{Context, Result, bail};
use nix::errno::Errno;
use tracing::{info, trace};

use crate::{
    registry::generated::Sysnr,
    tracee::registers::{EntryStop, ExitStop},
};

use crate::tracer::{thread::TracedThread, work_state::CurrentSyscall};

/// `__NEW_UTS_LEN + 1`: the byte width of every `struct utsname` string field
/// (`sysname`, `nodename`, `release`, …), NUL terminator included.
const UTS_FIELD_LEN: usize = 65;
const UTSNAME_NODENAME_OFFSET: usize = UTS_FIELD_LEN;

const MAX_HOSTNAME_LEN: usize = UTS_FIELD_LEN - 1;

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
    let env = thread.env.lock();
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
    let env = thread.env.lock();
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
    let env = thread.env.lock();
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

    let group_count = thread.env.lock().virtual_identity.groups.len();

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
        let env = thread.env.lock();
        let mem = &thread.tracee.memory;
        for (i, &gid) in env.virtual_identity.groups.iter().enumerate() {
            mem.write_word(
                buf_ptr + (i * std::mem::size_of::<u32>()) as u64,
                gid as u64,
            )?;
        }
        drop(env);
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

    thread.env.lock().virtual_identity.groups = new_groups;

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
    let mut env = thread.env.lock();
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
    let mut env = thread.env.lock();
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

/// Intercept setuid and update the virtual user identity.
pub fn setuid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let new_uid = syscall.args[0] as u32;
    let mut env = thread.env.lock();
    let id = &mut env.virtual_identity;

    let success = if id.euid == 0 {
        // Privileged (simulated via virtual euid == 0): change real, effective, saved,
        // and default UIDs
        id.ruid = new_uid;
        id.euid = new_uid;
        id.suid = new_uid;
        id.uid = new_uid;
        true
    } else if new_uid == id.ruid || new_uid == id.suid {
        // Unprivileged: can only change effective UID to real or saved UID
        id.euid = new_uid;
        id.uid = new_uid;
        true
    } else {
        false
    };

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    if success {
        syscall.suppress(Ok(0), &regs)?;
        info!(new_uid, "Accepted virtual setuid");
    } else {
        syscall.suppress(Err(Errno::EPERM), &regs)?;
        info!(new_uid, "Rejected virtual setuid (EPERM)");
    }
    Ok(())
}

/// Intercept setgid and update the virtual group identity.
pub fn setgid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let new_gid = syscall.args[0] as u32;
    let mut env = thread.env.lock();
    let id = &mut env.virtual_identity;

    let success = if id.euid == 0 {
        // Privileged (simulated via virtual euid == 0): change real, effective, saved,
        // and default GIDs
        id.rgid = new_gid;
        id.egid = new_gid;
        id.sgid = new_gid;
        id.gid = new_gid;
        true
    } else if new_gid == id.rgid || new_gid == id.sgid {
        // Unprivileged: can only change effective GID to real or saved GID
        id.egid = new_gid;
        id.gid = new_gid;
        true
    } else {
        false
    };

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    if success {
        syscall.suppress(Ok(0), &regs)?;
        info!(new_gid, "Accepted virtual setgid");
    } else {
        syscall.suppress(Err(Errno::EPERM), &regs)?;
        info!(new_gid, "Rejected virtual setgid (EPERM)");
    }
    Ok(())
}

pub fn uname_nodename_rewrite(
    thread: &mut TracedThread,
    syscall: &CurrentSyscall,
    hostname: CString,
) -> Result<()> {
    let Ok(_) = syscall.result else {
        return Ok(());
    };

    let buf_addr = syscall.args[0];
    if buf_addr == 0 {
        let regs = thread.tracee.registers.load::<ExitStop>()?;
        regs.with(|r| r.result = Err(Errno::EINVAL))?;
        return Ok(());
    }

    // A `utsname` field holds 65 bytes *including* the NUL terminator. If the
    // virtual name ever outgrows that budget, fail the syscall instead of
    // spilling into `release`.
    let len = hostname.count_bytes();
    if len > MAX_HOSTNAME_LEN {
        bail!(
            "UNAME: provided hostname ('{}', len {}) exceeds the utsname nodename field budget ({})",
            hostname.to_string_lossy(),
            len,
            MAX_HOSTNAME_LEN,
        );
    }

    let nodename_addr = buf_addr + UTSNAME_NODENAME_OFFSET as u64;

    // The name is already a `CString`, so the write carries its NUL terminator;
    // the field's remaining bytes are left as the kernel wrote them.
    thread
        .tracee
        .memory
        .write_cstring(nodename_addr, hostname)
        .with_context(|| format!("UNAME: Failed to write nodename at {:#x}", nodename_addr))?;

    Ok(())
}

/// Intercept setresuid and update the virtual user identity.
pub fn setresuid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let ruid_arg = syscall.args[0] as i32;
    let euid_arg = syscall.args[1] as i32;
    let suid_arg = syscall.args[2] as i32;

    let mut env = thread.env.lock();
    let id = &mut env.virtual_identity;

    let mut success = true;

    // Helper to check if a value is valid for setresuid/setresgid
    // An unprivileged process can only set its UIDs to one of:
    // the current real UID, the current effective UID, or the current saved UID.
    let is_valid = |val: u32, id: &crate::tracer::process_env::VirtualIdentity| {
        id.euid == 0 || val == id.ruid || val == id.euid || val == id.suid
    };

    if ruid_arg != -1 && !is_valid(ruid_arg as u32, id) {
        success = false;
    }
    if euid_arg != -1 && !is_valid(euid_arg as u32, id) {
        success = false;
    }
    if suid_arg != -1 && !is_valid(suid_arg as u32, id) {
        success = false;
    }

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    if success {
        if ruid_arg != -1 {
            id.ruid = ruid_arg as u32;
            id.uid = ruid_arg as u32;
        }
        if euid_arg != -1 {
            id.euid = euid_arg as u32;
        }
        if suid_arg != -1 {
            id.suid = suid_arg as u32;
        }
        syscall.suppress(Ok(0), &regs)?;
        trace!(ruid_arg, euid_arg, suid_arg, "Accepted virtual setresuid");
    } else {
        syscall.suppress(Err(Errno::EPERM), &regs)?;
        trace!(
            ruid_arg,
            euid_arg, suid_arg, "Rejected virtual setresuid (EPERM)"
        );
    }
    Ok(())
}

/// Intercept setresgid and update the virtual group identity.
pub fn setresgid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let rgid_arg = syscall.args[0] as i32;
    let egid_arg = syscall.args[1] as i32;
    let sgid_arg = syscall.args[2] as i32;

    let mut env = thread.env.lock();
    let id = &mut env.virtual_identity;

    let mut success = true;

    // Helper to check if a value is valid for setresgid
    // An unprivileged process can only set its GIDs to one of:
    // the current real GID, the current effective GID, or the current saved GID.
    let is_valid = |val: u32, id: &crate::tracer::process_env::VirtualIdentity| {
        id.euid == 0 || val == id.rgid || val == id.egid || val == id.sgid
    };

    if rgid_arg != -1 && !is_valid(rgid_arg as u32, id) {
        success = false;
    }
    if egid_arg != -1 && !is_valid(egid_arg as u32, id) {
        success = false;
    }
    if sgid_arg != -1 && !is_valid(sgid_arg as u32, id) {
        success = false;
    }

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    if success {
        if rgid_arg != -1 {
            id.rgid = rgid_arg as u32;
            id.gid = rgid_arg as u32;
        }
        if egid_arg != -1 {
            id.egid = egid_arg as u32;
        }
        if sgid_arg != -1 {
            id.sgid = sgid_arg as u32;
        }
        syscall.suppress(Ok(0), &regs)?;
        trace!(rgid_arg, egid_arg, sgid_arg, "Accepted virtual setresgid");
    } else {
        syscall.suppress(Err(Errno::EPERM), &regs)?;
        trace!(
            rgid_arg,
            egid_arg, sgid_arg, "Rejected virtual setresgid (EPERM)"
        );
    }
    Ok(())
}

/// Intercept setreuid and update the virtual user identity.
pub fn setreuid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let ruid_arg = syscall.args[0] as i32;
    let euid_arg = syscall.args[1] as i32;

    let mut env = thread.env.lock();
    let id = &mut env.virtual_identity;

    let mut success = true;

    // Unprivileged processes may only set the effective user ID to the real user ID
    // or the effective user ID, or the saved user ID.
    // Unprivileged processes may only set the real user ID to the real user ID
    // or the effective user ID.
    if ruid_arg != -1 && id.euid != 0 && (ruid_arg as u32 != id.ruid && ruid_arg as u32 != id.euid)
    {
        success = false;
    }
    if euid_arg != -1
        && id.euid != 0
        && (euid_arg as u32 != id.ruid && euid_arg as u32 != id.euid && euid_arg as u32 != id.suid)
    {
        success = false;
    }

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    if success {
        let prev_ruid = id.ruid;
        let mut changed_ruid = false;

        if ruid_arg != -1 {
            id.ruid = ruid_arg as u32;
            id.uid = ruid_arg as u32;
            changed_ruid = true;
        }
        if euid_arg != -1 {
            id.euid = euid_arg as u32;
        }

        // If the real user ID is set, or the effective user ID is set to a value
        // not equal to the previous real user ID, the saved set-user-ID will be
        // set to the new effective user ID.
        if changed_ruid || (euid_arg != -1 && euid_arg as u32 != prev_ruid) {
            id.suid = id.euid;
        }

        syscall.suppress(Ok(0), &regs)?;
        trace!(ruid_arg, euid_arg, "Accepted virtual setreuid");
    } else {
        syscall.suppress(Err(Errno::EPERM), &regs)?;
        trace!(ruid_arg, euid_arg, "Rejected virtual setreuid (EPERM)");
    }
    Ok(())
}

/// Intercept setregid and update the virtual group identity.
pub fn setregid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let rgid_arg = syscall.args[0] as i32;
    let egid_arg = syscall.args[1] as i32;

    let mut env = thread.env.lock();
    let id = &mut env.virtual_identity;

    let mut success = true;

    // Unprivileged processes may only set the effective group ID to the real group
    // ID or the effective group ID, or the saved group ID.
    // Unprivileged processes may only set the real group ID to the real group ID
    // or the effective group ID.
    if rgid_arg != -1 && id.euid != 0 && (rgid_arg as u32 != id.rgid && rgid_arg as u32 != id.egid)
    {
        success = false;
    }
    if egid_arg != -1
        && id.euid != 0
        && (egid_arg as u32 != id.rgid && egid_arg as u32 != id.egid && egid_arg as u32 != id.sgid)
    {
        success = false;
    }

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    if success {
        let prev_rgid = id.rgid;
        let mut changed_rgid = false;

        if rgid_arg != -1 {
            id.rgid = rgid_arg as u32;
            id.gid = rgid_arg as u32;
            changed_rgid = true;
        }
        if egid_arg != -1 {
            id.egid = egid_arg as u32;
        }

        // If the real group ID is set, or the effective group ID is set to a value
        // not equal to the previous real group ID, the saved set-group-ID will be
        // set to the new effective group ID.
        if changed_rgid || (egid_arg != -1 && egid_arg as u32 != prev_rgid) {
            id.sgid = id.egid;
        }

        syscall.suppress(Ok(0), &regs)?;
        trace!(rgid_arg, egid_arg, "Accepted virtual setregid");
    } else {
        syscall.suppress(Err(Errno::EPERM), &regs)?;
        trace!(rgid_arg, egid_arg, "Rejected virtual setregid (EPERM)");
    }
    Ok(())
}
