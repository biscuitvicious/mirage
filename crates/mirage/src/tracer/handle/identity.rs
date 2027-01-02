use std::{
    ffi::{OsStr, OsString},
    io::{Seek, SeekFrom, Write},
    ops::ControlFlow,
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::Path,
};

use anyhow::{Result, bail};
use nix::errno::Errno;
use tempfile::NamedTempFile;
use tracing::{debug, info, trace};
use unicat::ffi::{CStringResultExt, TryToCRope};

use crate::{
    config::MAX_UTS_NAME_LEN,
    registry::{SyscallDef, generated::Sysnr},
    tracee::{
        SyscallResult,
        registers::{EntryStop, ExitStop},
    },
};

use crate::tracer::{
    process_env::{
        CAP_LAST_CAP, CAP_SETPCAP, FULL_LINUX_CAPS, SECBIT_KEEP_CAPS, SECBIT_KEEP_CAPS_LOCKED,
        SECBIT_NO_CAP_AMBIENT_RAISE, SECBIT_NO_SETUID_FIXUP, SECBIT_NOROOT, SECURE_ALL_BITS,
        SECURE_ALL_LOCKS, UtsField, VirtualCapabilities, VirtualIdentity,
    },
    thread::TracedThread,
    work_state::{CurrentSyscall, PendingProcUtsOpen},
};

/// Linux kernel `NGROUPS_MAX` (`include/uapi/linux/limits.h`).
const NGROUPS_MAX: usize = 65536;

/// `__NEW_UTS_LEN + 1`: the byte width of every `struct utsname` string field
/// (`sysname`, `nodename`, `release`, …), NUL terminator included.
const UTS_FIELD_LEN: usize = 65;
const UTSNAME_NODENAME_OFFSET: usize = UTS_FIELD_LEN;

const UTSNAME_DOMAINNAME_OFFSET: usize = 5 * UTS_FIELD_LEN;

pub fn capture_clone_flags(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    let flags = syscall.args[0];
    let parent_tidptr = syscall.args[2];
    #[cfg(target_arch = "x86_64")]
    let child_tidptr = syscall.args[3];
    #[cfg(target_arch = "aarch64")]
    let child_tidptr = syscall.args[4];

    let strip_virt_ns = match validate_clone_ns_flags(thread, flags) {
        Ok(strip) => strip,
        Err(errno) => {
            clear_clone_flags(thread);
            super::suppress(thread, syscall, Err(errno))?;
            return Ok(ControlFlow::Break(()));
        }
    };
    if strip_virt_ns {
        let stripped = flags & !UNSHARE_VIRTUAL_NS_FLAGS;
        super::rewrite_entry_args(thread, syscall, |args| args[0] = stripped)?;
    }

    thread.work.pending.clone_flags = Some(flags);
    thread.work.pending.clone_parent_tidptr = (parent_tidptr != 0).then_some(parent_tidptr);
    thread.work.pending.clone_child_tidptr = (child_tidptr != 0).then_some(child_tidptr);
    trace!(
        flags,
        parent_tidptr, child_tidptr, "Captured clone flags at entry"
    );
    Ok(ControlFlow::Continue(()))
}

/// Captures `clone_args.flags`, `child_tid`, and `parent_tid` (first 32 bytes
/// of `args[0]`) for `clone3(2)`.
///
/// Linux validates `size < CLONE_ARGS_SIZE_VER0 (64)` (`EINVAL`) before
/// copying `cl_args`, so undersized or null calls pass through to the kernel.
/// Unreadable pointers are suppressed with `EFAULT`.
pub fn capture_clone3_flags(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    const CLONE_ARGS_SIZE_VER0: u64 = 64;
    const CLONE_ARGS_SIZE_VER2: u64 = 88;
    const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;
    thread.work.pending.clone_cgroup_target = None;
    let cl_args_ptr = syscall.args[0];
    let size = syscall.args[1];
    if cl_args_ptr == 0 || size < CLONE_ARGS_SIZE_VER0 {
        clear_clone_flags(thread);
        return Ok(ControlFlow::Continue(()));
    }

    let Some(bytes) = super::try_guest_entry(thread, syscall, |mem| {
        let raw = mem.read_bytes(cl_args_ptr, 32)?;
        if raw.len() != 32 {
            return Err(Errno::EFAULT);
        }
        Ok(raw)
    })?
    else {
        return Ok(ControlFlow::Break(()));
    };

    let flags = u64::from_ne_bytes(bytes[0..8].try_into().unwrap());
    let child_tidptr = u64::from_ne_bytes(bytes[16..24].try_into().unwrap());
    let parent_tidptr = u64::from_ne_bytes(bytes[24..32].try_into().unwrap());

    let strip_virt_ns = match validate_clone_ns_flags(thread, flags) {
        Ok(strip) => strip,
        Err(errno) => {
            clear_clone_flags(thread);
            super::suppress(thread, syscall, Err(errno))?;
            return Ok(ControlFlow::Break(()));
        }
    };

    let needs_cg_patch =
        (flags & CLONE_INTO_CGROUP) != 0 && (CLONE_ARGS_SIZE_VER2..=4096).contains(&size);
    let needs_ns_patch = strip_virt_ns && (CLONE_ARGS_SIZE_VER0..=4096).contains(&size);

    if needs_cg_patch || needs_ns_patch {
        let read_len = size as usize;
        let Some(full) = super::try_guest_entry(thread, syscall, |mem| {
            let raw = mem.read_bytes(cl_args_ptr, read_len)?;
            if raw.len() != read_len {
                return Err(Errno::EFAULT);
            }
            Ok(raw)
        })?
        else {
            return Ok(ControlFlow::Break(()));
        };
        let mut patched = full;
        let mut patched_flags = flags;
        let mut changed = false;

        if strip_virt_ns {
            patched_flags &= !UNSHARE_VIRTUAL_NS_FLAGS;
            changed = true;
        }

        if needs_cg_patch {
            let cgroup_fd = u64::from_ne_bytes(patched[80..88].try_into().unwrap());
            let cg_guest = thread.env.files.lock().fd_paths.get(&cgroup_fd).cloned();
            let cg_info = cg_guest
                .as_deref()
                .and_then(|p| thread.vfs_view().cgroup2_info_for(p));
            if let Some((_mp, host_root, rel)) = cg_info {
                patched_flags &= !CLONE_INTO_CGROUP;
                patched[80..88].copy_from_slice(&0u64.to_ne_bytes());
                changed = true;
                let cg_rel = crate::tracer::vfs::canonical_cgroup_rel_path(&rel);
                thread.work.pending.clone_cgroup_target = Some((host_root, cg_rel));
                trace!(
                    cgroup_fd,
                    cg_path = ?cg_guest,
                    "Virtualizing clone3(CLONE_INTO_CGROUP)"
                );
            }
        }

        if changed {
            patched[0..8].copy_from_slice(&patched_flags.to_ne_bytes());
            let alloc = super::scratch::allocate_scratch_memory(thread, syscall, patched.len())?;
            thread.tracee.memory.write_bytes(*alloc, &patched)?;
            let patched_ptr = *alloc;
            super::rewrite_entry_args(thread, syscall, |args| args[0] = patched_ptr)?;
        }
    }

    thread.work.pending.clone_flags = Some(flags);
    thread.work.pending.clone_parent_tidptr = (parent_tidptr != 0).then_some(parent_tidptr);
    thread.work.pending.clone_child_tidptr = (child_tidptr != 0).then_some(child_tidptr);
    trace!(
        flags,
        parent_tidptr, child_tidptr, "Captured clone3 flags at entry"
    );
    Ok(ControlFlow::Continue(()))
}

pub fn capture_fork_flags(thread: &mut TracedThread, flags: u64) {
    thread.work.pending.clone_flags = Some(flags);
    thread.work.pending.clone_parent_tidptr = None;
    thread.work.pending.clone_child_tidptr = None;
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
    thread.work.pending.clone_parent_tidptr = None;
    thread.work.pending.clone_child_tidptr = None;
    thread.work.pending.clone_cgroup_target = None;
}

/// Intercept getuid/geteuid/getgid/getegid and return the virtual identity.
///
/// These syscalls take no arguments and return a single integer in the result
/// register. We suppress the syscall entirely and inject the virtual value at
/// the entry stop, so the kernel never sees the real call.
pub fn get_identity_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let id = thread.env.identity.lock();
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
    drop(id);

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
    let id = thread.env.identity.lock();
    let (ruid, euid, suid) = (id.ruid, id.euid, id.suid);
    drop(id);

    let [ruid_ptr, euid_ptr, suid_ptr] = [syscall.args[0], syscall.args[1], syscall.args[2]];
    if super::try_guest_entry(thread, syscall, |mem| {
        mem.write_bytes(ruid_ptr, &ruid.to_ne_bytes())?;
        mem.write_bytes(euid_ptr, &euid.to_ne_bytes())?;
        mem.write_bytes(suid_ptr, &suid.to_ne_bytes())
    })?
    .is_none()
    {
        return Ok(());
    }

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    syscall.suppress(Ok(0), &regs)?;
    trace!(ruid, euid, suid, "Injected virtual getresuid");
    Ok(())
}

/// Intercept getresgid and write the virtual identity triple to tracee memory.
pub fn getresgid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let id = thread.env.identity.lock();
    let (rgid, egid, sgid) = (id.rgid, id.egid, id.sgid);
    drop(id);

    let [rgid_ptr, egid_ptr, sgid_ptr] = [syscall.args[0], syscall.args[1], syscall.args[2]];
    if super::try_guest_entry(thread, syscall, |mem| {
        mem.write_bytes(rgid_ptr, &rgid.to_ne_bytes())?;
        mem.write_bytes(egid_ptr, &egid.to_ne_bytes())?;
        mem.write_bytes(sgid_ptr, &sgid.to_ne_bytes())
    })?
    .is_none()
    {
        return Ok(());
    }

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    syscall.suppress(Ok(0), &regs)?;
    trace!(rgid, egid, sgid, "Injected virtual getresgid");
    Ok(())
}

/// Intercept getgroups and return the virtual group list.
///
/// Mirrors Linux `kernel/groups.c`:
/// - `size < 0`: return `-EINVAL`
/// - `size == 0`: return the number of groups without touching `list`
/// - `size < len`: return `-EINVAL`
/// - `len > 0 && list == NULL`: return `-EFAULT`
/// - otherwise: write exact 4-byte `gid_t` values and return `len`
pub fn getgroups_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let size = syscall.args[0] as i32;
    let buf_ptr = syscall.args[1];

    if size < 0 {
        return suppress_entry(thread, syscall, Err(Errno::EINVAL));
    }

    let groups = thread.env.identity.lock().groups.clone();
    let group_count = groups.len();

    if size == 0 {
        trace!(count = group_count, "getgroups(0) -> count");
        return suppress_entry(thread, syscall, Ok(group_count as u64));
    }

    if (size as usize) < group_count {
        trace!(
            requested = size,
            actual = group_count,
            "getgroups buffer too small"
        );
        return suppress_entry(thread, syscall, Err(Errno::EINVAL));
    }

    if group_count > 0 {
        if buf_ptr == 0 {
            return suppress_entry(thread, syscall, Err(Errno::EFAULT));
        }
        let mut raw = Vec::with_capacity(group_count * std::mem::size_of::<u32>());
        for gid in &groups {
            raw.extend_from_slice(&gid.to_ne_bytes());
        }
        if super::try_guest_entry(thread, syscall, |mem| mem.write_bytes(buf_ptr, &raw))?.is_none()
        {
            return Ok(());
        }
    }

    trace!(count = group_count, "Injected virtual getgroups");
    suppress_entry(thread, syscall, Ok(group_count as u64))
}

/// Intercept setgroups and update the virtual group list.
///
/// Mirrors Linux `kernel/groups.c`:
/// 1. Requires virtual `euid == 0` (`CAP_SETGID`), else `-EPERM`.
/// 2. Rejects `size < 0` or `size > NGROUPS_MAX` (`65536`) with `-EINVAL`.
/// 3. For `size > 0`, reads exact `4 * size` bytes (`gid_t`), returning `-EFAULT` on NULL or
///    unreadable/partial guest memory.
pub fn setgroups_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    if thread.env.identity.lock().euid != 0 {
        return suppress_entry(thread, syscall, Err(Errno::EPERM));
    }

    let size = syscall.args[0] as i32;
    let list_ptr = syscall.args[1];

    if size < 0 || (size as usize) > NGROUPS_MAX {
        return suppress_entry(thread, syscall, Err(Errno::EINVAL));
    }
    let count = size as usize;

    let new_groups = if count == 0 {
        Vec::new()
    } else {
        if list_ptr == 0 {
            return suppress_entry(thread, syscall, Err(Errno::EFAULT));
        }
        let byte_len = count * std::mem::size_of::<u32>();
        let Some(groups) = super::try_guest_entry(thread, syscall, |mem| {
            let bytes = mem.read_bytes(list_ptr, byte_len)?;
            if bytes.len() != byte_len {
                return Err(Errno::EFAULT);
            }
            Ok(bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_ne_bytes([c[0], c[1], c[2], c[3]]))
                .collect::<Vec<u32>>())
        })?
        else {
            return Ok(());
        };
        groups
    };

    thread.env.identity.lock().groups = new_groups;

    trace!("Accepted virtual setgroups");
    suppress_entry(thread, syscall, Ok(0))
}

/// Intercept setfsuid and update the virtual `fsuid`.
///
/// Mirrors Linux `kernel/sys.c` (`__sys_setfsuid`): always returns the previous
/// `fsuid`; ignores `(uid_t)-1` (query idiom) and unauthorized values without
/// touching `uid`/`euid`/`ruid`/`suid`.
pub fn setfsuid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let mut id = thread.env.identity.lock();
    let old_fsuid = id.fsuid;
    let new_fsuid = syscall.args[0] as u32;
    let changed = new_fsuid != u32::MAX
        && (id.euid == 0
            || new_fsuid == id.ruid
            || new_fsuid == id.euid
            || new_fsuid == id.suid
            || new_fsuid == id.fsuid);
    let snapshot = if changed {
        id.fsuid = new_fsuid;
        Some(id.clone())
    } else {
        None
    };
    drop(id);

    if let Some(ref snap) = snapshot {
        sync_pid_map_identity(thread, snap);
    }

    trace!(old_fsuid, new_fsuid, "Handled virtual setfsuid");
    suppress_entry(thread, syscall, Ok(old_fsuid as u64))
}

/// Intercept setfsgid and update the virtual `fsgid`.
///
/// Mirrors Linux `kernel/sys.c` (`__sys_setfsgid`): always returns the previous
/// `fsgid`; ignores `(gid_t)-1` (query idiom) and unauthorized values without
/// touching `gid`/`egid`/`rgid`/`sgid`.
pub fn setfsgid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let mut id = thread.env.identity.lock();
    let old_fsgid = id.fsgid;
    let new_fsgid = syscall.args[0] as u32;
    let changed = new_fsgid != u32::MAX
        && (id.euid == 0
            || new_fsgid == id.rgid
            || new_fsgid == id.egid
            || new_fsgid == id.sgid
            || new_fsgid == id.fsgid);
    let snapshot = if changed {
        id.fsgid = new_fsgid;
        Some(id.clone())
    } else {
        None
    };
    drop(id);

    if let Some(ref snap) = snapshot {
        sync_pid_map_identity(thread, snap);
    }

    trace!(old_fsgid, new_fsgid, "Handled virtual setfsgid");
    suppress_entry(thread, syscall, Ok(old_fsgid as u64))
}

fn sync_caps_on_uid_change(
    id: &mut VirtualIdentity,
    prev_ruid: u32,
    prev_euid: u32,
    prev_suid: u32,
) {
    if (id.caps.securebits & SECBIT_NO_SETUID_FIXUP) != 0 {
        return;
    }
    let was_any_root = prev_ruid == 0 || prev_euid == 0 || prev_suid == 0;
    if was_any_root && id.ruid != 0 && id.euid != 0 && id.suid != 0 {
        if (id.caps.securebits & SECBIT_KEEP_CAPS) == 0 {
            id.caps.permitted = 0;
        }
        id.caps.effective = 0;
        id.caps.ambient = 0;
    } else if prev_euid == 0 && id.euid != 0 {
        id.caps.effective = 0;
        id.caps.ambient = 0;
    } else if prev_euid != 0 && id.euid == 0 {
        id.caps.effective = id.caps.permitted;
    }
}

fn sync_pid_map_identity(thread: &TracedThread, id: &VirtualIdentity) {
    if let Some(pid_map) = &thread.env.pid_map {
        pid_map.lock().update_identity(thread.tgid, id);
    }
}

/// Applies Linux `security/commoncap.c` execve capability transitions to the
/// calling process's virtual capabilities and syncs `PidMap`.
pub fn apply_exec_capabilities(thread: &TracedThread) {
    let mut id = thread.env.identity.lock();
    if (id.caps.securebits & SECBIT_KEEP_CAPS_LOCKED) == 0 {
        id.caps.securebits &= !SECBIT_KEEP_CAPS;
    }
    if (id.ruid == 0 || id.euid == 0) && (id.caps.securebits & SECBIT_NOROOT) == 0 {
        id.caps.permitted = (id.caps.bounding | id.caps.inheritable) & FULL_LINUX_CAPS;
        id.caps.effective = if id.euid == 0 {
            id.caps.permitted
        } else {
            id.caps.ambient
        };
        id.caps.ambient &= id.caps.permitted & id.caps.inheritable;
    } else {
        id.caps.permitted = id.caps.ambient;
        id.caps.effective = id.caps.ambient;
    }
    let snapshot = id.clone();
    drop(id);
    sync_pid_map_identity(thread, &snapshot);
}

/// Intercept setuid and update the virtual user identity.
pub fn setuid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let new_uid = syscall.args[0] as u32;
    if new_uid == u32::MAX {
        return suppress_entry(thread, syscall, Err(Errno::EINVAL));
    }

    let mut id = thread.env.identity.lock();
    let (prev_ruid, prev_euid, prev_suid) = (id.ruid, id.euid, id.suid);

    let success = if id.euid == 0 {
        // Privileged (simulated via virtual euid == 0): change real, effective,
        // saved, and filesystem UIDs.
        id.ruid = new_uid;
        id.euid = new_uid;
        id.suid = new_uid;
        id.uid = new_uid;
        id.fsuid = new_uid;
        true
    } else if new_uid == id.ruid || new_uid == id.suid {
        // Unprivileged: Linux changes only euid (and fsuid), never ruid/uid.
        id.euid = new_uid;
        id.fsuid = new_uid;
        true
    } else {
        false
    };
    let snapshot = if success {
        sync_caps_on_uid_change(&mut id, prev_ruid, prev_euid, prev_suid);
        Some(id.clone())
    } else {
        None
    };
    drop(id);

    if let Some(ref snap) = snapshot {
        sync_pid_map_identity(thread, snap);
        info!(new_uid, "Accepted virtual setuid");
        suppress_entry(thread, syscall, Ok(0))
    } else {
        info!(new_uid, "Rejected virtual setuid (EPERM)");
        suppress_entry(thread, syscall, Err(Errno::EPERM))
    }
}

/// Intercept setgid and update the virtual group identity.
pub fn setgid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let new_gid = syscall.args[0] as u32;
    if new_gid == u32::MAX {
        return suppress_entry(thread, syscall, Err(Errno::EINVAL));
    }

    let mut id = thread.env.identity.lock();

    let success = if id.euid == 0 {
        // Privileged (simulated via virtual euid == 0): change real, effective,
        // saved, and filesystem GIDs.
        id.rgid = new_gid;
        id.egid = new_gid;
        id.sgid = new_gid;
        id.gid = new_gid;
        id.fsgid = new_gid;
        true
    } else if new_gid == id.rgid || new_gid == id.sgid {
        // Unprivileged: Linux changes only egid (and fsgid), never rgid/gid.
        id.egid = new_gid;
        id.fsgid = new_gid;
        true
    } else {
        false
    };
    let snapshot = success.then(|| id.clone());
    drop(id);

    if let Some(ref snap) = snapshot {
        sync_pid_map_identity(thread, snap);
        info!(new_gid, "Accepted virtual setgid");
        suppress_entry(thread, syscall, Ok(0))
    } else {
        info!(new_gid, "Rejected virtual setgid (EPERM)");
        suppress_entry(thread, syscall, Err(Errno::EPERM))
    }
}

/// Intercept `uname` and rewrite the virtualized UTS fields: `nodename`
/// (always) and `domainname` (only when a virtual domain name is configured).
///
/// The kernel has already filled the whole `struct utsname`; we overwrite the
/// virtual fields in place, leaving every other byte exactly as written.
pub fn uname_utsname_rewrite(thread: &mut TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    let Ok(_) = syscall.result else {
        return Ok(());
    };

    let buf_addr = syscall.args[0];
    if buf_addr == 0 {
        let regs = thread.tracee.registers.load::<ExitStop>()?;
        regs.with(|r| r.result = Err(Errno::EINVAL))?;
        return Ok(());
    }

    let (hostname, domainname) = thread.env.uts.lock().uts_snapshot();

    if write_uts_field(
        thread,
        syscall,
        buf_addr,
        UTSNAME_NODENAME_OFFSET,
        &hostname,
    )?
    .is_break()
    {
        return Ok(());
    }
    if let Some(domainname) = domainname.as_deref() {
        let _ = write_uts_field(
            thread,
            syscall,
            buf_addr,
            UTSNAME_DOMAINNAME_OFFSET,
            domainname,
        )?;
    }

    Ok(())
}

/// Write `value` zero-padded to the full 65-byte `utsname` string field,
/// matching Linux `kernel/sys.c` (no trailing host bytes remain after the NUL).
fn write_uts_field(
    thread: &mut TracedThread,
    syscall: &CurrentSyscall,
    buf_addr: u64,
    offset: usize,
    value: &OsStr,
) -> Result<ControlFlow<()>> {
    // A `utsname` field holds 65 bytes *including* the NUL terminator. If the
    // virtual name ever outgrows that budget, bail instead of spilling into the
    // next field.
    let bytes = value.as_bytes();
    let len = bytes.len();
    if len > MAX_UTS_NAME_LEN {
        bail!(
            "UNAME: virtual UTS name ('{}', len {}) exceeds the {MAX_UTS_NAME_LEN}-byte utsname field budget",
            value.to_string_lossy(),
            len,
        );
    }

    if bytes.contains(&0) {
        bail!(
            "UNAME: virtual UTS name ('{}') contains an interior NUL byte",
            value.to_string_lossy(),
        );
    }

    let addr = buf_addr + offset as u64;
    let mut field = [0u8; UTS_FIELD_LEN];
    field[..len].copy_from_slice(bytes);

    if super::try_guest_exit(thread, syscall, |mem| mem.write_bytes(addr, &field))?.is_none() {
        return Ok(ControlFlow::Break(()));
    }

    Ok(ControlFlow::Continue(()))
}

/// Virtualize `open`/`openat`/`openat2`/`creat` targeting
/// `/proc/sys/kernel/hostname` or `/proc/sys/kernel/domainname` via a temporary
/// backing file so reads reflect virtual UTS state and virtual-root writes
/// update the shared UTS namespace (even before `close(fd)`).
pub(super) fn try_proc_uts_open_entry(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    guest_path: &Path,
    path_idx: usize,
    def: &SyscallDef,
) -> Result<ControlFlow<()>> {
    let field = if guest_path == Path::new("/proc/sys/kernel/hostname") {
        UtsField::Hostname
    } else if guest_path == Path::new("/proc/sys/kernel/domainname") {
        UtsField::Domainname
    } else {
        return Ok(ControlFlow::Continue(()));
    };

    // Respect bind mounts shadowing `/proc/sys/kernel/{hostname,domainname}`
    // (e.g. systemd's `ProtectHostname=yes` read-only self-bind mount).
    if thread.vfs.lock().is_path_mount_point(guest_path) {
        return Ok(ControlFlow::Continue(()));
    }

    // Determine open flags across open / openat / openat2 / creat.
    let flags = if syscall.nr == Sysnr::creat {
        (libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC) as u64
    } else if let Some((idx, _)) = def.flags_arg_find("open_flags") {
        syscall.args[idx]
    } else if let Some((idx, _)) = def.struct_arg_find("open_how") {
        let how_ptr = syscall.args[idx];
        let Some(f) = super::try_guest_entry(thread, syscall, |mem| mem.read_word(how_ptr))? else {
            return Ok(ControlFlow::Break(()));
        };
        f
    } else {
        0
    };

    let is_opath = (flags & libc::O_PATH as u64) != 0;
    let accmode = (flags as i32) & libc::O_ACCMODE;
    let is_trunc = (flags & libc::O_TRUNC as u64) != 0;
    let is_write = !is_opath && (accmode == libc::O_WRONLY || accmode == libc::O_RDWR || is_trunc);

    if is_write && thread.env.identity.lock().euid != 0 {
        debug!(
            ?guest_path,
            "Rejecting non-root write open on /proc UTS file"
        );
        suppress_entry(thread, syscall, Err(Errno::EACCES))?;
        return Ok(ControlFlow::Break(()));
    }

    // Under `Mount::Proc`, read-only opens flow into `ProcFilesystem::virtual_open_content`
    // (`memfd` materialization); writable opens continue using the temp-file
    // backing + eager flush path below.
    if !is_write && thread.vfs_view().is_proc_mount(guest_path) {
        return Ok(ControlFlow::Continue(()));
    }

    let (hostname, domainname) = thread.env.uts.lock().uts_snapshot();

    // When `domainname` is unset (`None`), read-only opens pass through to the
    // real `/proc/sys/kernel/domainname` so they agree with `uname(2)`.
    if !is_write && field == UtsField::Domainname && domainname.is_none() {
        return Ok(ControlFlow::Continue(()));
    }

    let initial_bytes = if is_write && (accmode == libc::O_WRONLY || is_trunc) {
        Vec::new()
    } else {
        let raw: &[u8] = match field {
            UtsField::Hostname => hostname.as_bytes(),
            UtsField::Domainname => domainname.as_deref().map_or(b"(none)", OsStr::as_bytes),
        };
        let mut content = Vec::with_capacity(raw.len() + 1);
        content.extend_from_slice(raw);
        content.push(b'\n');
        content
    };

    let mut temp_file = NamedTempFile::new()?;
    if !initial_bytes.is_empty() {
        temp_file.write_all(&initial_bytes)?;
        temp_file.flush()?;
        temp_file.as_file_mut().seek(SeekFrom::Start(0))?;
    }

    let crope = temp_file.path().try_to_crope().nix()?;
    let allocation = super::scratch::allocate_scratch_memory(thread, syscall, crope.len())?;
    thread.tracee.memory.write_rope(&allocation, crope)?;

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    regs.with(|r| r.syscall.args[path_idx] = *allocation)?;

    syscall.tracked.open_guest_path = Some(guest_path.to_path_buf());
    syscall.tracked.is_write = is_write;
    thread.work.pending_uts_open = Some(PendingProcUtsOpen {
        field,
        temp_file,
        is_write,
        initial_bytes,
    });

    debug!(
        ?guest_path,
        is_write, "Redirected /proc UTS open to temporary backing file"
    );
    Ok(ControlFlow::Break(()))
}

/// Intercept `sethostname` and record the name virtually.
pub fn sethostname_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    set_uts_name(thread, syscall, UtsField::Hostname)
}

/// Intercept `setdomainname` and record the domain name virtually.
pub fn setdomainname_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    set_uts_name(thread, syscall, UtsField::Domainname)
}

/// Shared `sethostname`/`setdomainname` handler, mirroring Linux `kernel/sys.c`
/// (`__sys_sethostname`/`__sys_setdomainname`):
///
/// 1. virtual `euid != 0` → `EPERM` (the kernel checks `CAP_SYS_ADMIN` before validating `len`; we
///    approximate it with the virtual identity, like the `setuid` family)
/// 2. `len` outside `0..=__NEW_UTS_LEN` → `EINVAL`
/// 3. an unreadable name pointer → `EFAULT`
///
/// The stored name is truncated at the first NUL: the kernel copies the bytes
/// verbatim, but every reader treats the field as a C string.
fn set_uts_name(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    field: UtsField,
) -> Result<()> {
    let name_ptr = syscall.args[0];
    // The kernel takes an `int len`.
    let len = syscall.args[1] as u32 as i32;

    if thread.env.identity.lock().euid != 0 {
        return suppress_entry(thread, syscall, Err(Errno::EPERM));
    }

    if !(0..=MAX_UTS_NAME_LEN as i32).contains(&len) {
        return suppress_entry(thread, syscall, Err(Errno::EINVAL));
    }

    let bytes = if len == 0 {
        // `sethostname(NULL, 0)` is legal: the kernel never touches the
        // pointer when the length is zero.
        Vec::new()
    } else {
        match thread.tracee.memory.read_bytes(name_ptr, len as usize) {
            Ok(bytes) if bytes.len() == len as usize => bytes,
            Ok(_) | Err(_) => return suppress_entry(thread, syscall, Err(Errno::EFAULT)),
        }
    };

    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let name = OsString::from_vec(bytes[..end].to_vec());

    trace!(
        ?field,
        name = %name.to_string_lossy(),
        "Accepted virtual UTS name change"
    );

    {
        let mut uts = thread.env.uts.lock();
        match field {
            UtsField::Hostname => uts.set_hostname(name),
            UtsField::Domainname => uts.set_domainname(name),
        }
    }

    suppress_entry(thread, syscall, Ok(0))
}

/// Suppress the current syscall at its entry stop with `result`.
fn suppress_entry(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    result: SyscallResult,
) -> Result<()> {
    let regs = thread.tracee.registers.load::<EntryStop>()?;
    syscall.suppress(result, &regs)?;
    Ok(())
}

/// Intercept setresuid and update the virtual user identity.
pub fn setresuid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let ruid_arg = syscall.args[0] as i32;
    let euid_arg = syscall.args[1] as i32;
    let suid_arg = syscall.args[2] as i32;

    let mut id = thread.env.identity.lock();

    let mut success = true;

    // Helper to check if a value is valid for setresuid/setresgid
    // An unprivileged process can only set its UIDs to one of:
    // the current real UID, the current effective UID, or the current saved UID.
    let is_valid = |val: u32, id: &crate::tracer::process_env::VirtualIdentity| {
        id.euid == 0 || val == id.ruid || val == id.euid || val == id.suid
    };

    if ruid_arg != -1 && !is_valid(ruid_arg as u32, &id) {
        success = false;
    }
    if euid_arg != -1 && !is_valid(euid_arg as u32, &id) {
        success = false;
    }
    if suid_arg != -1 && !is_valid(suid_arg as u32, &id) {
        success = false;
    }

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    if success {
        let (prev_ruid, prev_euid, prev_suid) = (id.ruid, id.euid, id.suid);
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
        id.fsuid = id.euid;
        sync_caps_on_uid_change(&mut id, prev_ruid, prev_euid, prev_suid);
        let snapshot = id.clone();
        drop(id);
        sync_pid_map_identity(thread, &snapshot);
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

    let mut id = thread.env.identity.lock();

    let mut success = true;

    // Helper to check if a value is valid for setresgid
    // An unprivileged process can only set its GIDs to one of:
    // the current real GID, the current effective GID, or the current saved GID.
    let is_valid = |val: u32, id: &crate::tracer::process_env::VirtualIdentity| {
        id.euid == 0 || val == id.rgid || val == id.egid || val == id.sgid
    };

    if rgid_arg != -1 && !is_valid(rgid_arg as u32, &id) {
        success = false;
    }
    if egid_arg != -1 && !is_valid(egid_arg as u32, &id) {
        success = false;
    }
    if sgid_arg != -1 && !is_valid(sgid_arg as u32, &id) {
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
        id.fsgid = id.egid;
        let snapshot = id.clone();
        drop(id);
        sync_pid_map_identity(thread, &snapshot);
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

    let mut id = thread.env.identity.lock();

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
        let (prev_ruid, prev_euid, prev_suid) = (id.ruid, id.euid, id.suid);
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
        id.fsuid = id.euid;
        sync_caps_on_uid_change(&mut id, prev_ruid, prev_euid, prev_suid);
        let snapshot = id.clone();
        drop(id);
        sync_pid_map_identity(thread, &snapshot);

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

    let mut id = thread.env.identity.lock();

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
        id.fsgid = id.egid;
        let snapshot = id.clone();
        drop(id);
        sync_pid_map_identity(thread, &snapshot);

        syscall.suppress(Ok(0), &regs)?;
        trace!(rgid_arg, egid_arg, "Accepted virtual setregid");
    } else {
        syscall.suppress(Err(Errno::EPERM), &regs)?;
        trace!(rgid_arg, egid_arg, "Rejected virtual setregid (EPERM)");
    }
    Ok(())
}

// --- Linux capabilities virtualization (capget / capset) ---

const LINUX_CAPABILITY_VERSION_1: u32 = 0x1998_0330;
const LINUX_CAPABILITY_VERSION_2: u32 = 0x2007_1026;
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

fn cap_u32s_for_version(version: u32) -> Option<usize> {
    match version {
        LINUX_CAPABILITY_VERSION_1 => Some(1),
        LINUX_CAPABILITY_VERSION_2 | LINUX_CAPABILITY_VERSION_3 => Some(2),
        _ => None,
    }
}

/// Virtualizes `capget(hdrp, datap)` against `VirtualIdentity::caps`.
///
/// Mirrors Linux `kernel/capability.c`:
/// - Unrecognized `hdrp->version` writes `_LINUX_CAPABILITY_VERSION_3` back to `hdrp->version` and
///   returns `0` if `datap == NULL` (version probe) or `-EINVAL` otherwise.
/// - `datap == NULL` with a valid version returns `0`.
/// - `pid < 0` returns `-EINVAL`.
/// - `pid == 0`, `pid == thread.pid`, or `pid == thread.tgid` fills `datap` from the process's
///   `VirtualCapabilities`.
pub fn capget_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let hdr_ptr = syscall.args[0];
    let data_ptr = syscall.args[1];

    if hdr_ptr == 0 {
        return suppress_entry(thread, syscall, Err(Errno::EFAULT));
    }

    let Some(hdr_bytes) = super::try_guest_entry(thread, syscall, |mem| {
        let mut buf = [0u8; 8];
        mem.read_exact_into(hdr_ptr, &mut buf)?;
        Ok(buf)
    })?
    else {
        return Ok(());
    };

    let version = u32::from_ne_bytes(hdr_bytes[0..4].try_into().unwrap());
    let pid = i32::from_ne_bytes(hdr_bytes[4..8].try_into().unwrap());

    let Some(tocopy) = cap_u32s_for_version(version) else {
        // Legacy / version-probe protocol: inform caller of V3.
        if super::try_guest_entry(thread, syscall, |mem| {
            mem.write_bytes(hdr_ptr, &LINUX_CAPABILITY_VERSION_3.to_ne_bytes())
        })?
        .is_none()
        {
            return Ok(());
        }
        let res = if data_ptr == 0 {
            Ok(0)
        } else {
            Err(Errno::EINVAL)
        };
        return suppress_entry(thread, syscall, res);
    };

    if data_ptr == 0 {
        return suppress_entry(thread, syscall, Ok(0));
    }
    if pid < 0 {
        return suppress_entry(thread, syscall, Err(Errno::EINVAL));
    }

    let caps = if let Some(pid_map) = &thread.env.pid_map {
        if pid == 0 {
            thread.env.identity.lock().caps
        } else {
            let entry = pid_map.lock().get_by_guest(pid);
            let Some(entry) =
                entry.filter(|e| e.state != crate::tracer::pid_map::ThreadState::Reaped)
            else {
                return suppress_entry(thread, syscall, Err(Errno::ESRCH));
            };
            if entry.host_tid == thread.pid.as_raw() || entry.host_tgid == thread.tgid {
                thread.env.identity.lock().caps
            } else {
                entry.creds.caps
            }
        }
    } else {
        if pid != 0 && pid != thread.pid.as_raw() && pid != thread.tgid {
            // Non-self PID: return ESRCH if nonexistent, otherwise let kernel
            // answer read-only query.
            if !Path::new(&format!("/proc/{pid}")).exists() {
                return suppress_entry(thread, syscall, Err(Errno::ESRCH));
            }
            return Ok(());
        }
        thread.env.identity.lock().caps
    };
    let mut out = [0u8; 24];
    let write_word = |dst: &mut [u8], val: u32| dst.copy_from_slice(&val.to_ne_bytes());
    write_word(&mut out[0..4], caps.effective as u32);
    write_word(&mut out[4..8], caps.permitted as u32);
    write_word(&mut out[8..12], caps.inheritable as u32);
    if tocopy == 2 {
        write_word(&mut out[12..16], (caps.effective >> 32) as u32);
        write_word(&mut out[16..20], (caps.permitted >> 32) as u32);
        write_word(&mut out[20..24], (caps.inheritable >> 32) as u32);
    }

    let byte_len = tocopy * 12;
    if super::try_guest_entry(thread, syscall, |mem| {
        mem.write_bytes(data_ptr, &out[..byte_len])
    })?
    .is_none()
    {
        return Ok(());
    }

    trace!(?caps, "Injected virtual capget");
    suppress_entry(thread, syscall, Ok(0))
}

/// Virtualizes `capset(hdrp, datap)` against `VirtualIdentity::caps`.
pub fn capset_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let hdr_ptr = syscall.args[0];
    let data_ptr = syscall.args[1];

    if hdr_ptr == 0 || data_ptr == 0 {
        return suppress_entry(thread, syscall, Err(Errno::EFAULT));
    }

    let Some(hdr_bytes) = super::try_guest_entry(thread, syscall, |mem| {
        let mut buf = [0u8; 8];
        mem.read_exact_into(hdr_ptr, &mut buf)?;
        Ok(buf)
    })?
    else {
        return Ok(());
    };

    let version = u32::from_ne_bytes(hdr_bytes[0..4].try_into().unwrap());
    let pid = i32::from_ne_bytes(hdr_bytes[4..8].try_into().unwrap());

    let Some(tocopy) = cap_u32s_for_version(version) else {
        if super::try_guest_entry(thread, syscall, |mem| {
            mem.write_bytes(hdr_ptr, &LINUX_CAPABILITY_VERSION_3.to_ne_bytes())
        })?
        .is_none()
        {
            return Ok(());
        }
        return suppress_entry(thread, syscall, Err(Errno::EINVAL));
    };

    let is_self = if let Some(pid_map) = &thread.env.pid_map {
        pid == 0 || pid_map.lock().guest_tid_of_host(thread.pid.as_raw()) == Some(pid)
    } else {
        pid == 0 || pid == thread.pid.as_raw()
    };
    if !is_self {
        return suppress_entry(thread, syscall, Err(Errno::EPERM));
    }

    let byte_len = tocopy * 12;
    let Some(raw) = super::try_guest_entry(thread, syscall, |mem| {
        let mut buf = [0u8; 24];
        mem.read_exact_into(data_ptr, &mut buf[..byte_len])?;
        Ok(buf)
    })?
    else {
        return Ok(());
    };

    let read_u32 = |s: &[u8]| u32::from_ne_bytes(s.try_into().unwrap()) as u64;
    let mut eff = read_u32(&raw[0..4]);
    let mut perm = read_u32(&raw[4..8]);
    let mut inh = read_u32(&raw[8..12]);
    if tocopy == 2 {
        eff |= read_u32(&raw[12..16]) << 32;
        perm |= read_u32(&raw[16..20]) << 32;
        inh |= read_u32(&raw[20..24]) << 32;
    }

    eff &= FULL_LINUX_CAPS;
    perm &= FULL_LINUX_CAPS;
    inh &= FULL_LINUX_CAPS;

    let mut id = thread.env.identity.lock();
    let old = id.caps;

    // Linux `cap_capset`:
    // - new permitted must be a subset of old permitted
    // - new effective must be a subset of new permitted
    // - new inheritable must be a subset of (old inheritable | old permitted)
    if (perm & !old.permitted) != 0
        || (eff & !perm) != 0
        || (inh & !(old.inheritable | old.permitted)) != 0
    {
        drop(id);
        return suppress_entry(thread, syscall, Err(Errno::EPERM));
    }

    id.caps = VirtualCapabilities {
        effective: eff,
        permitted: perm,
        inheritable: inh,
        bounding: old.bounding,
        ambient: old.ambient & perm & inh,
        securebits: old.securebits,
    };
    let snapshot = id.clone();
    drop(id);
    sync_pid_map_identity(thread, &snapshot);

    trace!(eff, perm, inh, "Accepted virtual capset");
    suppress_entry(thread, syscall, Ok(0))
}

// --- Capability prctl(2) virtualization ---

pub const PR_GET_KEEPCAPS_U64: u64 = 7;
pub const PR_SET_KEEPCAPS_U64: u64 = 8;
pub const PR_CAPBSET_READ_U64: u64 = 23;
pub const PR_CAPBSET_DROP_U64: u64 = 24;
pub const PR_GET_SECUREBITS_U64: u64 = 27;
pub const PR_SET_SECUREBITS_U64: u64 = 28;
pub const PR_CAP_AMBIENT_U64: u64 = 47;

const PR_CAP_AMBIENT_IS_SET: u64 = 1;
const PR_CAP_AMBIENT_RAISE: u64 = 2;
const PR_CAP_AMBIENT_LOWER: u64 = 3;
const PR_CAP_AMBIENT_CLEAR_ALL: u64 = 4;

/// Returns `true` when `opt` is a capability/securebits `prctl(2)` option
/// virtualized by [`prctl_caps_entry`].
pub fn is_cap_prctl_option(opt: u64) -> bool {
    matches!(
        opt,
        PR_GET_KEEPCAPS_U64
            | PR_SET_KEEPCAPS_U64
            | PR_CAPBSET_READ_U64
            | PR_CAPBSET_DROP_U64
            | PR_GET_SECUREBITS_U64
            | PR_SET_SECUREBITS_U64
            | PR_CAP_AMBIENT_U64
    )
}

/// Virtualizes capability-related `prctl(2)` operations against
/// `VirtualIdentity::caps`, mirroring Linux `security/commoncap.c`.
pub fn prctl_caps_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let opt = syscall.args[0];
    let arg1 = syscall.args[1];
    let arg2 = syscall.args[2];
    let arg3 = syscall.args[3];
    let arg4 = syscall.args[4];
    let cap_valid = |c: u64| c <= CAP_LAST_CAP as u64;

    let mut id = thread.env.identity.lock();
    let mut mutated = false;
    let res: SyscallResult = match opt {
        PR_CAPBSET_READ_U64 => {
            if !cap_valid(arg1) {
                Err(Errno::EINVAL)
            } else {
                Ok((id.caps.bounding >> arg1) & 1)
            }
        }
        PR_CAPBSET_DROP_U64 => {
            if (id.caps.effective & (1u64 << CAP_SETPCAP)) == 0 {
                Err(Errno::EPERM)
            } else if !cap_valid(arg1) {
                Err(Errno::EINVAL)
            } else {
                id.caps.bounding &= !(1u64 << arg1);
                mutated = true;
                Ok(0)
            }
        }
        PR_GET_KEEPCAPS_U64 => Ok(u64::from((id.caps.securebits & SECBIT_KEEP_CAPS) != 0)),
        PR_SET_KEEPCAPS_U64 => {
            if arg1 > 1 {
                Err(Errno::EINVAL)
            } else if (id.caps.securebits & SECBIT_KEEP_CAPS_LOCKED) != 0 {
                Err(Errno::EPERM)
            } else {
                if arg1 != 0 {
                    id.caps.securebits |= SECBIT_KEEP_CAPS;
                } else {
                    id.caps.securebits &= !SECBIT_KEEP_CAPS;
                }
                mutated = true;
                Ok(0)
            }
        }
        PR_GET_SECUREBITS_U64 => Ok(id.caps.securebits as u64),
        PR_SET_SECUREBITS_U64 => {
            let allowed = (SECURE_ALL_BITS | SECURE_ALL_LOCKS) as u64;
            if (id.caps.effective & (1u64 << CAP_SETPCAP)) == 0 || (arg1 & !allowed) != 0 {
                Err(Errno::EPERM)
            } else {
                let new_sb = arg1 as u32;
                let old_sb = id.caps.securebits;
                let old_locks = old_sb & SECURE_ALL_LOCKS;
                let new_locks = new_sb & SECURE_ALL_LOCKS;
                if (old_locks & !new_locks) != 0 || ((old_locks >> 1) & (old_sb ^ new_sb)) != 0 {
                    Err(Errno::EPERM)
                } else {
                    id.caps.securebits = new_sb;
                    mutated = true;
                    Ok(0)
                }
            }
        }
        PR_CAP_AMBIENT_U64 => {
            if arg3 != 0 || arg4 != 0 {
                Err(Errno::EINVAL)
            } else {
                match arg1 {
                    PR_CAP_AMBIENT_IS_SET => {
                        if !cap_valid(arg2) {
                            Err(Errno::EINVAL)
                        } else {
                            Ok((id.caps.ambient >> arg2) & 1)
                        }
                    }
                    PR_CAP_AMBIENT_RAISE => {
                        if !cap_valid(arg2) {
                            Err(Errno::EINVAL)
                        } else if (id.caps.securebits & SECBIT_NO_CAP_AMBIENT_RAISE) != 0 {
                            Err(Errno::EPERM)
                        } else {
                            let bit = 1u64 << arg2;
                            if (id.caps.permitted & bit) == 0 || (id.caps.inheritable & bit) == 0 {
                                Err(Errno::EPERM)
                            } else {
                                id.caps.ambient |= bit;
                                mutated = true;
                                Ok(0)
                            }
                        }
                    }
                    PR_CAP_AMBIENT_LOWER => {
                        if !cap_valid(arg2) {
                            Err(Errno::EINVAL)
                        } else {
                            id.caps.ambient &= !(1u64 << arg2);
                            mutated = true;
                            Ok(0)
                        }
                    }
                    PR_CAP_AMBIENT_CLEAR_ALL => {
                        if arg2 != 0 {
                            Err(Errno::EINVAL)
                        } else {
                            id.caps.ambient = 0;
                            mutated = true;
                            Ok(0)
                        }
                    }
                    _ => Err(Errno::EINVAL),
                }
            }
        }
        _ => unreachable!("prctl_caps_entry called with non-cap option: {opt}"),
    };
    let snapshot = mutated.then(|| id.clone());
    drop(id);

    if let Some(ref snap) = snapshot {
        sync_pid_map_identity(thread, snap);
    }
    trace!(opt, arg1, arg2, ?res, "Handled virtual capability prctl");
    suppress_entry(thread, syscall, res)
}

// --- unshare(2) / clone(2) virtual mount & UTS namespaces + blocking ---

// Linux kernel ABI `CLONE_NEW*` namespace flags (defined explicitly so Android
// Bionic builds do not depend on missing libc bindings like `CLONE_NEWCGROUP`).
pub(super) const CLONE_NEWNS: u64 = 0x0002_0000;
pub(super) const CLONE_NEWUTS: u64 = 0x0400_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;
const CLONE_NEWPID: u64 = 0x2000_0000;
const UNSHARE_VIRTUAL_NS_FLAGS: u64 = CLONE_NEWNS | CLONE_NEWUTS;
const UNSHARE_BLOCKED_NS_FLAGS: u64 = CLONE_NEWUSER
    | 0x0800_0000 // CLONE_NEWIPC
    | CLONE_NEWPID
    | 0x4000_0000 // CLONE_NEWNET
    | 0x0200_0000 // CLONE_NEWCGROUP
    | 0x0000_0080; // CLONE_NEWTIME

const CAP_SYS_ADMIN_BIT: u32 = 21;

fn has_cap_sys_admin(thread: &TracedThread) -> bool {
    (thread.virtual_identity().caps.effective & (1u64 << CAP_SYS_ADMIN_BIT)) != 0
}

/// Validates `CLONE_NEW*` flags for `clone(2)` / `clone3(2)` and reports
/// whether virtual namespace flags (`CLONE_NEWNS | CLONE_NEWUTS`) must be
/// stripped before the syscall hits the host kernel.
fn validate_clone_ns_flags(thread: &TracedThread, flags: u64) -> Result<bool, Errno> {
    let clone_fs = libc::CLONE_FS as u64;
    let clone_thread = libc::CLONE_THREAD as u64;
    // Linux `copy_process()` rejects invalid flag combinations before CAP_SYS_ADMIN.
    if (flags & (CLONE_NEWNS | clone_fs)) == (CLONE_NEWNS | clone_fs) {
        return Err(Errno::EINVAL);
    }
    if (flags & clone_thread) != 0 && (flags & (CLONE_NEWNS | CLONE_NEWUTS)) != 0 {
        return Err(Errno::EINVAL);
    }
    if (flags & UNSHARE_BLOCKED_NS_FLAGS) != 0 {
        if (flags & clone_thread) != 0 && (flags & (CLONE_NEWUSER | CLONE_NEWPID)) != 0 {
            return Err(Errno::EINVAL);
        }
        return Err(Errno::EPERM);
    }
    if (flags & UNSHARE_VIRTUAL_NS_FLAGS) != 0 {
        if !has_cap_sys_admin(thread) {
            return Err(Errno::EPERM);
        }
        return Ok(true);
    }
    Ok(false)
}

fn apply_virtual_unshare(thread: &mut TracedThread, virt_flags: u64) {
    if (virt_flags & CLONE_NEWNS) != 0 {
        let new_vfs = thread.vfs.lock().clone_for_new_namespace();
        let new_id = new_vfs.mnt_ns_id();
        thread.vfs = crate::tracer::shared::Shared::new(new_vfs);
        thread.env.unshare_fs();
        if let Some(pm) = &thread.env.pid_map {
            pm.lock().set_mnt_ns_id(thread.pid.as_raw(), new_id);
        }
        debug!(new_mnt_ns_id = new_id, "Unshared virtual mount namespace");
    }
    if (virt_flags & CLONE_NEWUTS) != 0 {
        thread.env.unshare_uts();
        let new_id = thread.env.uts_ns_id();
        if let Some(pm) = &thread.env.pid_map {
            pm.lock().set_uts_ns_id(thread.pid.as_raw(), new_id);
        }
        debug!(new_uts_ns_id = new_id, "Unshared virtual UTS namespace");
    }
}

/// Intercepts `unshare(flags)`: rejects unsupported namespaces with `EPERM`,
/// virtualizes `CLONE_NEWNS` and `CLONE_NEWUTS` (gated on virtual
/// `CAP_SYS_ADMIN`), and lets remaining host flags (`CLONE_FILES`/`CLONE_FS`)
/// proceed so `unshare_exit` can detach tables on success.
pub fn unshare_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    thread.work.pending.unshare_virtual_ns_flags = 0;
    let flags = syscall.args[0];
    if (flags & UNSHARE_BLOCKED_NS_FLAGS) != 0 {
        debug!(flags, "Rejecting unshare namespace creation with EPERM");
        return suppress_entry(thread, syscall, Err(Errno::EPERM));
    }
    let virt = flags & UNSHARE_VIRTUAL_NS_FLAGS;
    if virt == 0 {
        return Ok(());
    }
    if !has_cap_sys_admin(thread) {
        debug!(flags, "Rejecting unshare without CAP_SYS_ADMIN");
        return suppress_entry(thread, syscall, Err(Errno::EPERM));
    }
    let host_flags = flags & !UNSHARE_VIRTUAL_NS_FLAGS;
    if host_flags == 0 {
        apply_virtual_unshare(thread, virt);
        return suppress_entry(thread, syscall, Ok(0));
    }
    // `unshare(CLONE_NEWNS)` implicitly unshares `CLONE_FS` on Linux.
    let kernel_flags = if (virt & CLONE_NEWNS) != 0 {
        host_flags | libc::CLONE_FS as u64
    } else {
        host_flags
    };
    super::rewrite_entry_args(thread, syscall, |args| args[0] = kernel_flags)?;
    thread.work.pending.unshare_virtual_ns_flags = virt;
    Ok(())
}

/// Applies `CLONE_FILES`, `CLONE_FS`, and deferred virtual `CLONE_NEWNS`/
/// `CLONE_NEWUTS` unsharing on a successful `unshare(2)` exit.
pub fn unshare_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) {
    let virt = std::mem::take(&mut thread.work.pending.unshare_virtual_ns_flags);
    if syscall.result != Ok(0) {
        return;
    }
    let flags = syscall.args[0];
    if (flags & libc::CLONE_FILES as u64) != 0 {
        thread.env.unshare_files();
        debug!("Unshared FdTable after unshare(CLONE_FILES)");
    }
    if (flags & libc::CLONE_FS as u64) != 0 {
        thread.env.unshare_fs();
        debug!("Unshared FsState after unshare(CLONE_FS)");
    }
    if virt != 0 {
        apply_virtual_unshare(thread, virt);
    }
}

/// Tracks the newly duplicated `O_CLOEXEC` FD returned by `pidfd_getfd(2)`.
pub fn pidfd_getfd_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) {
    let Ok(new_fd) = syscall.result else {
        return;
    };
    let mut files = thread.env.files.lock();
    files.set_cloexec(new_fd, true);
    let proc_link = format!("/proc/{}/fd/{}", thread.pid.as_raw(), new_fd);
    if let Ok(target) = std::fs::read_link(&proc_link)
        && target.is_absolute()
        && target.exists()
    {
        let guest_path = crate::tracer::vfs::mask_host_path(&thread.vfs_view(), &target);
        files.fd_paths.insert(new_fd, guest_path);
    }
}
