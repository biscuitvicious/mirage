//! Handlers for virtual PID getters (`getpid`, `getppid`, `gettid`), clone/TID
//! returns, `pidfd_open`, `getsockopt(SOL_SOCKET, SO_PEERCRED)`, and `fcntl`
//! PID/owner operations in `--init` mode.

use std::mem::offset_of;

use anyhow::Result;
use nix::errno::Errno;
use tracing::trace;

use crate::{
    registry::generated::Sysnr,
    tracee::registers::{EntryStop, ExitStop},
    tracer::{thread::TracedThread, work_state::CurrentSyscall},
};

/// `SOL_SOCKET` level (`u64` form matching `syscall.args[1]`).
pub const SOL_SOCKET_U64: u64 = 1;

/// `SO_PEERCRED` socket option (`u64` form matching `syscall.args[2]`).
pub const SO_PEERCRED_U64: u64 = 17;

// Linux UAPI `fcntl(2)` command and owner-type constants (portable across glibc/musl/Bionic).
const F_GETLK_CMD: i32 = 5;
const F_SETOWN_CMD: i32 = 8;
const F_GETOWN_CMD: i32 = 9;
const F_SETOWN_EX_CMD: i32 = 15;
const F_GETOWN_EX_CMD: i32 = 16;
const F_OFD_GETLK_CMD: i32 = 36;

const F_OWNER_TID: i32 = 0;
const F_OWNER_PID: i32 = 1;
const F_OWNER_PGRP: i32 = 2;

const OFF_FLOCK_TYPE: usize = offset_of!(libc::flock, l_type);
const OFF_FLOCK_PID: usize = offset_of!(libc::flock, l_pid);

/// Suppresses `getpid`, `getppid`, or `gettid` at syscall entry and returns
/// the calling thread's virtual guest ID from `PidMap`.
pub fn get_pid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let Some(pid_map) = &thread.env.pid_map else {
        return Ok(());
    };
    let host_tid = thread.pid.as_raw();
    let guest_id = {
        let map = pid_map.lock();
        match syscall.nr {
            Sysnr::getpid => map.guest_tgid_of_host(host_tid),
            Sysnr::getppid => map.guest_ppid_of_host(host_tid),
            Sysnr::gettid => map.guest_tid_of_host(host_tid),
            other => {
                debug_assert!(false, "unexpected syscall in get_pid_entry: {other:?}");
                return Ok(());
            }
        }
    };

    let result = match guest_id {
        Some(id) => Ok(id as u64),
        None => Err(Errno::ESRCH),
    };
    let regs = thread.tracee.registers.load::<EntryStop>()?;
    syscall.suppress(result, &regs)?;
    trace!(host_tid, sysnr = %syscall.nr, ?result, "Injected virtual PID getter");
    Ok(())
}

/// Translates a host TID/PID syscall return value (`Ok(host_id)` with
/// `host_id > 0`) to its virtual `guest_tid` via `PidMap::host_to_guest`.
fn translate_tid_return_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    let Some(pid_map) = &thread.env.pid_map else {
        return Ok(());
    };
    let Ok(host_tid) = syscall.result else {
        return Ok(());
    };
    if host_tid == 0 {
        return Ok(());
    }
    if let Some(guest_tid) = pid_map.lock().host_to_guest(host_tid as i32) {
        let regs = thread.tracee.registers.load::<ExitStop>()?;
        regs.with(|r| r.result = Ok(guest_tid as u64))?;
        trace!(
            host_tid,
            guest_tid,
            sysnr = %syscall.nr,
            "Translated TID exit return value"
        );
    }
    Ok(())
}

/// Translates the return value of `clone`/`clone3`/`fork`/`vfork` from the
/// kernel-allocated `host_child_tid` to the virtual `guest_tid` in `--init`
/// mode.
pub fn clone_return_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    translate_tid_return_exit(thread, syscall)
}

/// Translates the return value of `set_tid_address` from `host_tid` to
/// `guest_tid` in `--init` mode so musl's `_Fork()` stores the virtual TID in
/// `self->tid` (used by `raise()` -> `tkill`).
pub fn set_tid_address_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    translate_tid_return_exit(thread, syscall)
}

/// Translates `pidfd_open(pid, flags)` in `--init` mode so guests never open
/// host processes by raw numeric PID; `pidfd_send_signal` and `pidfd_getfd`
/// inherit correctness from the resulting pidfd.
pub fn pidfd_open_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let Some(pid_map) = thread.env.pid_map.clone() else {
        return Ok(());
    };
    let pid = syscall.args[0] as i32;
    let flags = syscall.args[1] as u32;
    let valid_flags = (libc::O_NONBLOCK | libc::O_EXCL) as u32;
    if (flags & !valid_flags) != 0 {
        return super::suppress(thread, syscall, Err(Errno::EINVAL));
    }
    let is_thread = (flags & libc::O_EXCL as u32) != 0;
    let host_tid = match pid_map.lock().pidfd_target_host_tid(pid, is_thread) {
        Ok(id) => id,
        Err(e) => return super::suppress(thread, syscall, Err(e)),
    };
    trace!(
        guest_pid = pid,
        host_tid, is_thread, "Translating pidfd_open target"
    );
    super::rewrite_entry_args(thread, syscall, |args| args[0] = host_tid as u64)
}

/// Rewrites `getsockopt(fd, SOL_SOCKET, SO_PEERCRED, optval, optlen)` output
/// in `--init` mode so `ucred.{pid, uid, gid}` reflect `PidMap` virtual PIDs
/// and virtual effective identity (zeroing out-of-tree peer PIDs).
pub fn getsockopt_peercred_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    let Some(pid_map) = thread.env.pid_map.clone() else {
        return Ok(());
    };
    if syscall.result != Ok(0) {
        return Ok(());
    }
    let optval = syscall.args[3];
    let optlen = syscall.args[4];
    if optval == 0 || optlen == 0 {
        return Ok(());
    }
    let Some(len_bytes) = super::try_guest_exit(thread, syscall, |mem| {
        let raw = mem.read_bytes(optlen, 4)?;
        if raw.len() != 4 {
            return Err(Errno::EFAULT);
        }
        Ok(raw)
    })?
    else {
        return Ok(());
    };
    let len = u32::from_ne_bytes(len_bytes.try_into().unwrap());
    if len < 12 {
        return Ok(());
    }
    let Some(cred_bytes) = super::try_guest_exit(thread, syscall, |mem| {
        let raw = mem.read_bytes(optval, 12)?;
        if raw.len() != 12 {
            return Err(Errno::EFAULT);
        }
        Ok(raw)
    })?
    else {
        return Ok(());
    };
    let host_pid = i32::from_ne_bytes(cred_bytes[0..4].try_into().unwrap());
    if host_pid <= 0 {
        return Ok(());
    }
    let mapped = pid_map.lock().peer_cred_for_host_tgid(host_pid);
    match mapped {
        Some((guest_tgid, euid, egid)) => {
            let mut out = [0u8; 12];
            out[0..4].copy_from_slice(&guest_tgid.to_ne_bytes());
            out[4..8].copy_from_slice(&euid.to_ne_bytes());
            out[8..12].copy_from_slice(&egid.to_ne_bytes());
            let _ = super::try_guest_exit(thread, syscall, |mem| mem.write_bytes(optval, &out))?;
            trace!(
                host_pid,
                guest_tgid, euid, egid, "Rewrote SO_PEERCRED ucred"
            );
        }
        None => {
            let _ = super::try_guest_exit(thread, syscall, |mem| {
                mem.write_bytes(optval, &0i32.to_ne_bytes())
            })?;
            trace!(host_pid, "Zeroed out-of-tree SO_PEERCRED ucred.pid");
        }
    }
    Ok(())
}

/// Translates `fcntl(F_SETOWN | F_SETOWN_EX)` targets at entry in `--init`
/// mode so guests cannot assign host PIDs/PGIDs as async-IO owners.
pub fn fcntl_pid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let Some(pid_map) = thread.env.pid_map.clone() else {
        return Ok(());
    };
    let cmd = syscall.args[1] as i32;
    match cmd {
        F_SETOWN_CMD => {
            let arg = syscall.args[2] as i32;
            if arg == 0 {
                syscall.tracked.fcntl_pgrp_owner = Some(None);
                return Ok(());
            }
            if arg > 0 {
                let Some(host_tgid) = pid_map.lock().alive_host_tgid_for_guest(arg) else {
                    return super::suppress(thread, syscall, Err(Errno::ESRCH));
                };
                syscall.tracked.fcntl_pgrp_owner = Some(None);
                return super::rewrite_entry_args(thread, syscall, |args| {
                    args[2] = host_tgid as u64;
                });
            }
            let Some(guest_pgid) = arg.checked_neg() else {
                return super::suppress(thread, syscall, Err(Errno::ESRCH));
            };
            let Some(host_tgid) = pid_map.lock().pgid_representative_host_tgid(guest_pgid) else {
                return super::suppress(thread, syscall, Err(Errno::ESRCH));
            };
            syscall.tracked.fcntl_pgrp_owner = Some(Some(guest_pgid));
            super::rewrite_entry_args(thread, syscall, |args| args[2] = host_tgid as u64)
        }
        F_SETOWN_EX_CMD => {
            let argp = syscall.args[2];
            let Some(bytes) = super::try_guest_entry(thread, syscall, |mem| {
                let raw = mem.read_bytes(argp, 8)?;
                if raw.len() != 8 {
                    return Err(Errno::EFAULT);
                }
                Ok(raw)
            })?
            else {
                return Ok(());
            };
            let owner_type = i32::from_ne_bytes(bytes[0..4].try_into().unwrap());
            let pid = i32::from_ne_bytes(bytes[4..8].try_into().unwrap());
            if !matches!(owner_type, F_OWNER_TID | F_OWNER_PID | F_OWNER_PGRP) {
                return super::suppress(thread, syscall, Err(Errno::EINVAL));
            }
            if pid == 0 {
                syscall.tracked.fcntl_pgrp_owner = Some(None);
                return Ok(());
            }
            if pid < 0 {
                return super::suppress(thread, syscall, Err(Errno::ESRCH));
            }
            let (kernel_type, host_id, pgrp_owner) = match owner_type {
                F_OWNER_TID => {
                    let Some(h) = pid_map.lock().guest_to_host_alive(pid) else {
                        return super::suppress(thread, syscall, Err(Errno::ESRCH));
                    };
                    (F_OWNER_TID, h, None)
                }
                F_OWNER_PID => {
                    let Some(h) = pid_map.lock().alive_host_tgid_for_guest(pid) else {
                        return super::suppress(thread, syscall, Err(Errno::ESRCH));
                    };
                    (F_OWNER_PID, h, None)
                }
                F_OWNER_PGRP => {
                    let Some(h) = pid_map.lock().pgid_representative_host_tgid(pid) else {
                        return super::suppress(thread, syscall, Err(Errno::ESRCH));
                    };
                    (F_OWNER_PID, h, Some(pid))
                }
                _ => unreachable!(),
            };
            let scratch = super::scratch::allocate_scratch_memory(thread, syscall, 8)?;
            let mut buf = [0u8; 8];
            buf[0..4].copy_from_slice(&kernel_type.to_ne_bytes());
            buf[4..8].copy_from_slice(&host_id.to_ne_bytes());
            thread.tracee.memory.write_bytes(scratch.addr(), &buf)?;
            syscall.tracked.fcntl_pgrp_owner = Some(pgrp_owner);
            super::rewrite_entry_args(thread, syscall, |args| args[2] = scratch.addr())
        }
        _ => Ok(()),
    }
}

/// Completes `fcntl` PID/owner virtualization at syscall exit in `--init` mode
/// (`F_SETOWN`, `F_SETOWN_EX`, `F_GETLK`, `F_OFD_GETLK`, `F_GETOWN`, and
/// `F_GETOWN_EX`).
pub fn fcntl_pid_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    let Some(pid_map) = thread.env.pid_map.clone() else {
        return Ok(());
    };
    let fd = syscall.args[0];
    let cmd = syscall.args[1] as i32;
    match cmd {
        F_SETOWN_CMD | F_SETOWN_EX_CMD => {
            if syscall.result == Ok(0)
                && let Some(owner) = syscall.tracked.fcntl_pgrp_owner
            {
                thread.env.files.lock().set_fd_pgrp_owner(fd, owner);
            }
            Ok(())
        }
        F_GETLK_CMD | F_OFD_GETLK_CMD => {
            let argp = syscall.args[2];
            if syscall.result != Ok(0) || argp == 0 {
                return Ok(());
            }
            let Some(bytes) = super::try_guest_exit(thread, syscall, |mem| {
                let raw = mem.read_bytes(argp, OFF_FLOCK_PID + 4)?;
                if raw.len() != OFF_FLOCK_PID + 4 {
                    return Err(Errno::EFAULT);
                }
                Ok(raw)
            })?
            else {
                return Ok(());
            };
            let l_type = i16::from_ne_bytes(
                bytes[OFF_FLOCK_TYPE..OFF_FLOCK_TYPE + 2]
                    .try_into()
                    .unwrap(),
            );
            let l_pid =
                i32::from_ne_bytes(bytes[OFF_FLOCK_PID..OFF_FLOCK_PID + 4].try_into().unwrap());
            if l_type != libc::F_UNLCK as i16 && l_pid > 0 {
                let guest_pid = pid_map.lock().host_to_guest_tgid(l_pid).unwrap_or(0);
                if guest_pid != l_pid {
                    let _ = super::try_guest_exit(thread, syscall, |mem| {
                        mem.write_bytes(argp + OFF_FLOCK_PID as u64, &guest_pid.to_ne_bytes())
                    })?;
                    trace!(host_pid = l_pid, guest_pid, "Translated fcntl flock.l_pid");
                }
            }
            Ok(())
        }
        F_GETOWN_CMD => {
            let Ok(ret) = syscall.result else {
                return Ok(());
            };
            let new_ret = if let Some(pgid) = thread.env.files.lock().fd_pgrp_owner(fd) {
                (-pgid) as i64 as u64
            } else {
                let raw = ret as i32;
                if raw > 0 {
                    pid_map.lock().host_to_guest_tgid(raw).unwrap_or(0) as u64
                } else if raw < 0 {
                    raw.checked_neg()
                        .and_then(|hp| pid_map.lock().guest_pgid_for_host_pgid(hp))
                        .map(|gp| (-gp) as i64 as u64)
                        .unwrap_or(0)
                } else {
                    0
                }
            };
            if new_ret != ret {
                let regs = thread.tracee.registers.load::<ExitStop>()?;
                regs.with(|r| r.result = Ok(new_ret))?;
            }
            Ok(())
        }
        F_GETOWN_EX_CMD => {
            let argp = syscall.args[2];
            if syscall.result != Ok(0) || argp == 0 {
                return Ok(());
            }
            let stored_pgid = thread.env.files.lock().fd_pgrp_owner(fd);
            if let Some(pgid) = stored_pgid {
                let mut out = [0u8; 8];
                out[0..4].copy_from_slice(&F_OWNER_PGRP.to_ne_bytes());
                out[4..8].copy_from_slice(&pgid.to_ne_bytes());
                let _ = super::try_guest_exit(thread, syscall, |mem| mem.write_bytes(argp, &out))?;
                return Ok(());
            }
            let Some(bytes) = super::try_guest_exit(thread, syscall, |mem| {
                let raw = mem.read_bytes(argp, 8)?;
                if raw.len() != 8 {
                    return Err(Errno::EFAULT);
                }
                Ok(raw)
            })?
            else {
                return Ok(());
            };
            let owner_type = i32::from_ne_bytes(bytes[0..4].try_into().unwrap());
            let host_id = i32::from_ne_bytes(bytes[4..8].try_into().unwrap());
            if host_id > 0 {
                let guest_id = {
                    let map = pid_map.lock();
                    match owner_type {
                        F_OWNER_TID => map.host_to_guest(host_id).unwrap_or(0),
                        F_OWNER_PID => map.host_to_guest_tgid(host_id).unwrap_or(0),
                        F_OWNER_PGRP => map.guest_pgid_for_host_pgid(host_id).unwrap_or(0),
                        _ => 0,
                    }
                };
                if guest_id != host_id {
                    let _ = super::try_guest_exit(thread, syscall, |mem| {
                        mem.write_bytes(argp + 4, &guest_id.to_ne_bytes())
                    })?;
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}
