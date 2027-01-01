//! Handlers for virtual PID getters (`getpid`, `getppid`, `gettid`), clone/TID
//! returns, `pidfd_open`, `getsockopt(SOL_SOCKET, SO_PEERCRED)`, and `fcntl`
//! PID/owner operations in `--init` mode.

use std::{
    io::{Seek, SeekFrom, Write},
    mem::offset_of,
    ops::ControlFlow,
    path::{Component, Path},
};

use anyhow::Result;
use nix::errno::Errno;
use tempfile::NamedTempFile;
use tracing::trace;
use unicat::ffi::{CStringResultExt, TryToCRope};

use crate::{
    registry::{SyscallDef, generated::Sysnr},
    tracee::{
        memory::TraceeMemory,
        registers::{EntryStop, ExitStop},
    },
    tracer::{
        pid_map::TASK_COMM_LEN,
        thread::TracedThread,
        work_state::{CurrentSyscall, PendingProcCommOpen, PendingProcLoginUidOpen},
    },
};

/// `SOL_SOCKET` level (`u64` form matching `syscall.args[1]`).
pub const SOL_SOCKET_U64: u64 = 1;

/// `SO_PEERCRED` socket option (`u64` form matching `syscall.args[2]`).
pub const SO_PEERCRED_U64: u64 = 17;

/// `prctl(PR_SET_NAME, ...)` option (`u64` form matching `syscall.args[0]`).
pub const PR_SET_NAME_U64: u64 = 15;

/// `prctl(PR_GET_NAME, ...)` option (`u64` form matching `syscall.args[0]`).
pub const PR_GET_NAME_U64: u64 = 16;

/// Mask and base for Linux `PIDFD_GET_INFO` (`_IOWR(0xFF, 11, struct pidfd_info)`),
/// matching any struct size (64-byte VER0, 88-byte Linux 6.16+, or larger future ABIs).
pub const PIDFD_GET_INFO_MASK: u32 = 0xC000_FFFF;
pub const PIDFD_GET_INFO_BASE: u32 = 0xC000_FF0B;

/// Returns `true` when `cmd` is a `PIDFD_GET_INFO` ioctl request code
/// (accepting musl's 32-bit sign-extension `0xFFFF_FFFF` in the upper word).
pub fn is_pidfd_get_info_ioctl(cmd: u64) -> bool {
    matches!(cmd >> 32, 0 | 0xFFFF_FFFF)
        && ((cmd as u32) & PIDFD_GET_INFO_MASK) == PIDFD_GET_INFO_BASE
}

/// Rewrites `ioctl(pidfd, PIDFD_GET_INFO, argp)` output in `--init` mode so
/// `pid`/`tgid`/`ppid` and `ruid..fsgid` reflect `PidMap` virtual state.
pub fn ioctl_pidfd_get_info_exit(
    thread: &mut TracedThread,
    syscall: &CurrentSyscall,
) -> Result<()> {
    const PIDFD_INFO_PID: u64 = 1 << 0;
    const PIDFD_INFO_CREDS: u64 = 1 << 1;

    let Some(pid_map) = thread.env.pid_map.clone() else {
        return Ok(());
    };
    if syscall.result != Ok(0) {
        return Ok(());
    }
    let cmd = syscall.args[1];
    let ioc_size = (cmd >> 16) & 0x3FFF;
    let argp = syscall.args[2];
    if argp == 0 || ioc_size < 64 {
        return Ok(());
    }
    let Some(mut raw) = super::try_guest_exit(thread, syscall, |mem| {
        let mut buf = [0u8; 60];
        mem.read_exact_into(argp, &mut buf)?;
        Ok(buf)
    })?
    else {
        return Ok(());
    };

    let mask = u64::from_ne_bytes(raw[0..8].try_into().unwrap());
    let host_pid = u32::from_ne_bytes(raw[16..20].try_into().unwrap()) as i32;
    let host_tgid = u32::from_ne_bytes(raw[20..24].try_into().unwrap()) as i32;

    let entry = {
        let map = pid_map.lock();
        map.get_by_host(host_pid)
            .or_else(|| map.get_by_host(host_tgid))
    };

    if (mask & PIDFD_INFO_PID) != 0 {
        if let Some(e) = entry {
            raw[16..20].copy_from_slice(&(e.guest_tid as u32).to_ne_bytes());
            raw[20..24].copy_from_slice(&(e.guest_tgid as u32).to_ne_bytes());
            raw[24..28].copy_from_slice(&(e.guest_ppid as u32).to_ne_bytes());
        } else {
            raw[16..28].fill(0);
        }
    }
    if (mask & PIDFD_INFO_CREDS) != 0
        && let Some(e) = entry
    {
        let c = e.creds;
        raw[28..32].copy_from_slice(&c.ruid.to_ne_bytes());
        raw[32..36].copy_from_slice(&c.rgid.to_ne_bytes());
        raw[36..40].copy_from_slice(&c.euid.to_ne_bytes());
        raw[40..44].copy_from_slice(&c.egid.to_ne_bytes());
        raw[44..48].copy_from_slice(&c.suid.to_ne_bytes());
        raw[48..52].copy_from_slice(&c.sgid.to_ne_bytes());
        raw[52..56].copy_from_slice(&c.fsuid.to_ne_bytes());
        raw[56..60].copy_from_slice(&c.fsgid.to_ne_bytes());
    }

    let _ = super::try_guest_exit(thread, syscall, |mem| {
        mem.write_bytes(argp + 16, &raw[16..60])
    })?;
    trace!(
        host_pid,
        host_tgid,
        mapped = ?entry.map(|e| (e.guest_tid, e.guest_tgid, e.guest_ppid)),
        "Rewrote PIDFD_GET_INFO output"
    );
    Ok(())
}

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

/// Reads up to `TASK_COMM_LEN - 1` (15) bytes from `addr`, stopping at the
/// first NUL byte so short buffers near an unmapped page boundary never fault.
fn read_comm_bytes(mem: &TraceeMemory, addr: u64) -> nix::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(TASK_COMM_LEN - 1);
    for i in 0..(TASK_COMM_LEN - 1) {
        let b = mem.read_bytes(addr + i as u64, 1)?;
        if b.is_empty() || b[0] == 0 {
            break;
        }
        out.push(b[0]);
    }
    Ok(out)
}

/// Mirrors `prctl(PR_SET_NAME | PR_GET_NAME)` against `PidMap`'s virtual `comm`
/// in `--init` mode so thread names set via `prctl`/`pthread_setname_np` stay
/// coherent with `/proc/*/comm`, `status`, and `stat`.
pub fn prctl_name_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    let Some(pid_map) = thread.env.pid_map.clone() else {
        return Ok(());
    };
    if syscall.result != Ok(0) {
        return Ok(());
    }
    let addr = syscall.args[1];
    if addr == 0 {
        return Ok(());
    }
    match syscall.args[0] {
        PR_SET_NAME_U64 => {
            let Some(bytes) =
                super::try_guest_exit(thread, syscall, |mem| read_comm_bytes(mem, addr))?
            else {
                return Ok(());
            };
            pid_map.lock().set_comm(thread.pid.as_raw(), &bytes);
            trace!(
                host_tid = thread.pid.as_raw(),
                "Updated virtual comm via PR_SET_NAME"
            );
            Ok(())
        }
        PR_GET_NAME_U64 => {
            let Some(comm) = pid_map.lock().comm_of_host(thread.pid.as_raw()) else {
                return Ok(());
            };
            let len = comm
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(TASK_COMM_LEN - 1);
            let _ =
                super::try_guest_exit(thread, syscall, |mem| mem.write_bytes(addr, &comm[..=len]))?;
            trace!(
                host_tid = thread.pid.as_raw(),
                "Served virtual comm via PR_GET_NAME"
            );
            Ok(())
        }
        _ => Ok(()),
    }
}

fn parse_strict_positive_pid_bytes(bytes: &[u8]) -> Option<i32> {
    if bytes.is_empty() || bytes.starts_with(b"0") || !bytes.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val = std::str::from_utf8(bytes).ok()?.parse::<i32>().ok()?;
    (val > 0).then_some(val)
}

/// Intercepts writable `open*` calls on
/// `/proc/{self,thread-self,<pid>}[/task/<tid>]/comm` in `--init` mode using
/// an unlinked temporary backing file flushed eagerly into `PidMap` (mirroring
/// `identity::try_proc_uts_open_entry`).
///
/// Cross-process writable opens return `EINVAL` (matching Linux kernel
/// `comm_write` / thread-group ownership semantics). Read-only opens fall
/// through to `ProcFilesystem::virtual_open_content`.
pub(super) fn try_proc_comm_open_entry(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    guest_path: &Path,
    path_idx: usize,
    def: &SyscallDef,
) -> Result<ControlFlow<()>> {
    let Some(pid_map) = thread.env.pid_map.clone() else {
        return Ok(ControlFlow::Continue(()));
    };
    let Some(sub_path) = thread.vfs_view().proc_subpath(guest_path) else {
        return Ok(ControlFlow::Continue(()));
    };

    let parts: Vec<&[u8]> = sub_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.as_encoded_bytes()),
            _ => None,
        })
        .collect();

    let (target_pid_opt, target_tid_opt): (Option<i32>, Option<i32>) = match parts.as_slice() {
        [b"self", b"comm"] => {
            let Some(tgid) = pid_map.lock().guest_tgid_of_host(thread.pid.as_raw()) else {
                return Ok(ControlFlow::Continue(()));
            };
            (Some(tgid), None)
        }
        [b"thread-self", b"comm"] => {
            let Some(e) = pid_map.lock().get_by_host(thread.pid.as_raw()) else {
                return Ok(ControlFlow::Continue(()));
            };
            (Some(e.guest_tgid), Some(e.guest_tid))
        }
        [b"self", b"task", tid_b, b"comm"] => {
            let Some(tgid) = pid_map.lock().guest_tgid_of_host(thread.pid.as_raw()) else {
                return Ok(ControlFlow::Continue(()));
            };
            (Some(tgid), parse_strict_positive_pid_bytes(tid_b))
        }
        [pid_b, b"comm"] => (parse_strict_positive_pid_bytes(pid_b), None),
        [pid_b, b"task", tid_b, b"comm"] => (
            parse_strict_positive_pid_bytes(pid_b),
            parse_strict_positive_pid_bytes(tid_b),
        ),
        _ => return Ok(ControlFlow::Continue(())),
    };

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
    if !is_write {
        return Ok(ControlFlow::Continue(()));
    }

    let (target_host_tid, existing_comm) = {
        let mut pm = pid_map.lock();
        pm.flush_pending_comm_writes();
        let Some(caller) = pm.get_by_host(thread.pid.as_raw()) else {
            drop(pm);
            super::suppress(thread, syscall, Err(Errno::ENOENT))?;
            return Ok(ControlFlow::Break(()));
        };
        let Some(target_pid) = target_pid_opt else {
            drop(pm);
            super::suppress(thread, syscall, Err(Errno::ENOENT))?;
            return Ok(ControlFlow::Break(()));
        };
        let target_entry = match target_tid_opt {
            Some(tid) => pm.lookup_proc_task_entry(target_pid, tid),
            None if parts.first() == Some(&&b"self"[..])
                || parts.first() == Some(&&b"thread-self"[..]) =>
            {
                pm.lookup_proc_entry(target_pid)
            }
            None => {
                if matches!(parts.as_slice(), [_, b"task", _, b"comm"]) {
                    None
                } else {
                    pm.lookup_proc_entry(target_pid)
                }
            }
        };
        let Some(target) = target_entry else {
            drop(pm);
            super::suppress(thread, syscall, Err(Errno::ENOENT))?;
            return Ok(ControlFlow::Break(()));
        };
        if target.guest_tgid != caller.guest_tgid {
            drop(pm);
            super::suppress(thread, syscall, Err(Errno::EINVAL))?;
            return Ok(ControlFlow::Break(()));
        }
        let comm = if target.has_comm() {
            let mut v = target.comm_bytes().to_vec();
            v.push(b'\n');
            v
        } else {
            std::fs::read(format!("/proc/{}/comm", target.host_tid)).unwrap_or_default()
        };
        (target.host_tid, comm)
    };

    let initial_bytes = if accmode == libc::O_WRONLY || is_trunc {
        Vec::new()
    } else {
        existing_comm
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
    syscall.tracked.is_write = true;
    thread.work.pending_comm_open = Some(PendingProcCommOpen {
        target_host_tid,
        temp_file,
        initial_bytes,
    });
    Ok(ControlFlow::Break(()))
}

/// Intercepts writable `open*` calls on
/// `/proc/{self,thread-self,<pid>}[/task/<tid>]/loginuid` in `--init` mode
/// (used by `pam_loginuid.so` on Ubuntu Noble and Fedora 43) via an unlinked
/// temporary backing file flushed eagerly into `PidMap`.
pub(super) fn try_proc_loginuid_open_entry(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    guest_path: &Path,
    path_idx: usize,
    def: &SyscallDef,
) -> Result<ControlFlow<()>> {
    const CAP_AUDIT_CONTROL: u32 = 30;
    let Some(pid_map) = thread.env.pid_map.clone() else {
        return Ok(ControlFlow::Continue(()));
    };
    let Some(sub_path) = thread.vfs_view().proc_subpath(guest_path) else {
        return Ok(ControlFlow::Continue(()));
    };

    let parts: Vec<&[u8]> = sub_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.as_encoded_bytes()),
            _ => None,
        })
        .collect();

    let (target_pid_opt, target_tid_opt): (Option<i32>, Option<i32>) = match parts.as_slice() {
        [b"self", b"loginuid"] => {
            let Some(tgid) = pid_map.lock().guest_tgid_of_host(thread.pid.as_raw()) else {
                return Ok(ControlFlow::Continue(()));
            };
            (Some(tgid), None)
        }
        [b"thread-self", b"loginuid"] => {
            let Some(e) = pid_map.lock().get_by_host(thread.pid.as_raw()) else {
                return Ok(ControlFlow::Continue(()));
            };
            (Some(e.guest_tgid), Some(e.guest_tid))
        }
        [b"self", b"task", tid_b, b"loginuid"] => {
            let Some(tgid) = pid_map.lock().guest_tgid_of_host(thread.pid.as_raw()) else {
                return Ok(ControlFlow::Continue(()));
            };
            (Some(tgid), parse_strict_positive_pid_bytes(tid_b))
        }
        [pid_b, b"loginuid"] => (parse_strict_positive_pid_bytes(pid_b), None),
        [pid_b, b"task", tid_b, b"loginuid"] => (
            parse_strict_positive_pid_bytes(pid_b),
            parse_strict_positive_pid_bytes(tid_b),
        ),
        _ => return Ok(ControlFlow::Continue(())),
    };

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
    if !is_write {
        return Ok(ControlFlow::Continue(()));
    }

    let can_set_loginuid = {
        let id = thread.env.identity.lock();
        id.euid == 0 || (id.caps.effective & (1u64 << CAP_AUDIT_CONTROL)) != 0
    };
    if !can_set_loginuid {
        super::suppress(thread, syscall, Err(Errno::EPERM))?;
        return Ok(ControlFlow::Break(()));
    }

    let (target_host_tgid, existing_loginuid) = {
        let mut pm = pid_map.lock();
        pm.flush_pending_loginuid_writes();
        let Some(caller) = pm.get_by_host(thread.pid.as_raw()) else {
            drop(pm);
            super::suppress(thread, syscall, Err(Errno::ENOENT))?;
            return Ok(ControlFlow::Break(()));
        };
        let Some(target_pid) = target_pid_opt else {
            drop(pm);
            super::suppress(thread, syscall, Err(Errno::ENOENT))?;
            return Ok(ControlFlow::Break(()));
        };
        let target_entry = match target_tid_opt {
            Some(tid) => pm.lookup_proc_task_entry(target_pid, tid),
            None => pm.lookup_proc_entry(target_pid),
        };
        let Some(target) = target_entry else {
            drop(pm);
            super::suppress(thread, syscall, Err(Errno::ENOENT))?;
            return Ok(ControlFlow::Break(()));
        };
        if target.guest_tgid != caller.guest_tgid {
            drop(pm);
            super::suppress(thread, syscall, Err(Errno::EPERM))?;
            return Ok(ControlFlow::Break(()));
        }
        (target.host_tgid, target.loginuid.to_string().into_bytes())
    };

    let initial_bytes = if accmode == libc::O_WRONLY || is_trunc {
        Vec::new()
    } else {
        existing_loginuid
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
    syscall.tracked.is_write = true;
    thread.work.pending_loginuid_open = Some(PendingProcLoginUidOpen {
        target_host_tgid,
        temp_file,
        initial_bytes,
    });
    Ok(ControlFlow::Break(()))
}
