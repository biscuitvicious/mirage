//! Virtualized process-group, session, and controlling-terminal foreground
//! PGID (`TIOCGPGRP`/`TIOCSPGRP`) handlers for `--init` mode.

use std::os::unix::fs::MetadataExt;

use anyhow::Result;
use nix::errno::Errno;
use tracing::trace;

use crate::{
    registry::generated::Sysnr,
    tracee::registers::ExitStop,
    tracer::{thread::TracedThread, work_state::CurrentSyscall},
};

/// `TIOCGPGRP` request code (`u64` form matching `syscall.args[1]`).
pub const TIOCGPGRP_U64: u64 = 0x540F;

/// `TIOCSPGRP` request code (`u64` form matching `syscall.args[1]`).
pub const TIOCSPGRP_U64: u64 = 0x5410;

/// Resolves a tracee's open file descriptor to its `(st_dev, st_rdev)` device
/// key via `/proc/<host_tid>/fd/<fd>`.
fn tty_key_for_fd(host_tid: i32, fd: i32) -> Option<(u64, u64)> {
    if fd < 0 {
        return None;
    }
    let meta = std::fs::metadata(format!("/proc/{host_tid}/fd/{fd}")).ok()?;
    Some((meta.dev(), meta.rdev()))
}

/// Returns `true` when `host_tgid` runs in its own session distinct from the
/// tracer's session (e.g. created by `--console` `setsid()`), meaning real
/// `setpgid` and `TIOCSPGRP` updates cannot affect the host terminal.
fn is_detached_guest_session(host_tgid: i32) -> bool {
    // SAFETY: `getsid` is a side-effect-free query.
    let guest_sid = unsafe { libc::getsid(host_tgid) };
    let tracer_sid = unsafe { libc::getsid(0) };
    guest_sid > 0 && tracer_sid > 0 && guest_sid != tracer_sid
}

/// Handles `getpgrp`, `getpgid`, `getsid`, `setpgid`, and `setsid` entry in
/// `--init` mode.
///
/// `setsid` validates preconditions via `PidMap::can_setsid`; when allowed, the
/// real host `setsid()` executes so `openpty`/`TIOCSCTTY` continues to work, and
/// [`setsid_exit`] updates `PidMap` and returns the virtual session ID.
pub fn pgid_sid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let Some(pid_map) = thread.env.pid_map.clone() else {
        return Ok(());
    };
    let host_tid = thread.pid.as_raw();
    match syscall.nr {
        #[cfg(target_arch = "x86_64")]
        Sysnr::getpgrp => {
            let res = pid_map.lock().getpgid(host_tid, 0).map(|pgid| pgid as u64);
            super::suppress(thread, syscall, res)
        }
        Sysnr::getpgid => {
            let pid = syscall.args[0] as i32;
            let res = pid_map
                .lock()
                .getpgid(host_tid, pid)
                .map(|pgid| pgid as u64);
            super::suppress(thread, syscall, res)
        }
        Sysnr::getsid => {
            let pid = syscall.args[0] as i32;
            let res = pid_map.lock().getsid(host_tid, pid).map(|sid| sid as u64);
            super::suppress(thread, syscall, res)
        }
        Sysnr::setpgid => {
            let pid = syscall.args[0] as i32;
            let pgid = syscall.args[1] as i32;
            let (res, forward_target) = {
                let mut map = pid_map.lock();
                // Compute host target IDs BEFORE `map.setpgid` updates `guest_pgid`.
                let forward_target = map.get_by_host(host_tid).and_then(|caller| {
                    let target_guest_pid = if pid == 0 { caller.guest_tgid } else { pid };
                    let target_host_tgid = map.alive_host_tgid_for_guest(target_guest_pid)?;
                    let new_guest_pgid = if pgid == 0 { target_guest_pid } else { pgid };
                    let target_host_pgid = if new_guest_pgid == target_guest_pid {
                        target_host_tgid
                    } else {
                        map.host_pgid_for_guest_pgid(new_guest_pgid)?
                    };
                    Some((target_host_tgid, target_host_pgid))
                });
                let res = map.setpgid(host_tid, pid, pgid).map(|()| 0u64);
                (res, forward_target)
            };
            trace!(host_tid, pid, pgid, ?res, "Handled virtual setpgid");
            if res.is_ok()
                && is_detached_guest_session(thread.tgid)
                && let Some((ht, hp)) = forward_target
            {
                super::rewrite_entry_args(thread, syscall, |args| {
                    args[0] = ht as u64;
                    args[1] = hp as u64;
                })
            } else {
                super::suppress(thread, syscall, res)
            }
        }
        Sysnr::setsid => {
            let check = pid_map.lock().can_setsid(host_tid);
            match check {
                Ok(_) => Ok(()),
                Err(e) => super::suppress(thread, syscall, Err(e)),
            }
        }
        other => {
            debug_assert!(false, "unexpected syscall in pgid_sid_entry: {other:?}");
            Ok(())
        }
    }
}

/// Applies virtual `setsid()` state to `PidMap` after the host `setsid()`
/// succeeds and returns the virtual `guest_sid` to the tracee.
pub fn setsid_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    let Some(pid_map) = &thread.env.pid_map else {
        return Ok(());
    };
    if syscall.result.is_err() {
        return Ok(());
    }
    if let Some(guest_sid) = pid_map.lock().apply_setsid(thread.pid.as_raw()) {
        let regs = thread.tracee.registers.load::<ExitStop>()?;
        regs.with(|r| r.result = Ok(guest_sid as u64))?;
        trace!(
            host_tid = thread.pid.as_raw(),
            guest_sid, "Applied virtual setsid"
        );
    }
    Ok(())
}

/// Handles `ioctl(fd, TIOCGPGRP | TIOCSPGRP, argp)` entry in `--init` mode.
///
/// For `TIOCSPGRP`, validates `guest_pgid` in `PidMap`, then rewrites the
/// kernel call to `TIOCGPGRP` targeting a 4-byte `TracerScratchArea` buffer so
/// the host kernel validates `fd` (`EBADF`/`ENOTTY`) without clobbering the
/// host terminal's foreground PGID or the guest's input pointer.
pub fn ioctl_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let Some(pid_map) = thread.env.pid_map.clone() else {
        return Ok(());
    };
    match syscall.args[1] {
        TIOCGPGRP_U64 => Ok(()),
        TIOCSPGRP_U64 => {
            let fd = syscall.args[0] as i32;
            let argp = syscall.args[2];
            let Some(bytes) = super::try_guest_entry(thread, syscall, |mem| {
                let raw = mem.read_bytes(argp, 4)?;
                if raw.len() != 4 {
                    return Err(Errno::EFAULT);
                }
                Ok(raw)
            })?
            else {
                return Ok(());
            };
            let guest_pgid = i32::from_ne_bytes(bytes.try_into().unwrap());
            let detached = is_detached_guest_session(thread.tgid);
            let host_pgid = {
                let map = pid_map.lock();
                if let Err(e) = map.validate_tiocspgrp(thread.pid.as_raw(), guest_pgid) {
                    return super::suppress(thread, syscall, Err(e));
                }
                detached
                    .then(|| map.host_pgid_for_guest_pgid(guest_pgid))
                    .flatten()
            };
            let scratch = super::scratch::allocate_scratch_memory(thread, syscall, 4)?;
            syscall.tracked.tiocspgrp =
                tty_key_for_fd(thread.pid.as_raw(), fd).map(|key| (key, guest_pgid));
            if detached && let Some(hpgid) = host_pgid {
                thread
                    .tracee
                    .memory
                    .write_bytes(scratch.addr(), &hpgid.to_ne_bytes())?;
                super::rewrite_entry_args(thread, syscall, |args| {
                    args[2] = scratch.addr();
                })
            } else {
                super::rewrite_entry_args(thread, syscall, |args| {
                    args[1] = TIOCGPGRP_U64;
                    args[2] = scratch.addr();
                })
            }
        }
        _ => Ok(()),
    }
}

/// Handles `ioctl(fd, TIOCGPGRP | TIOCSPGRP, argp)` exit in `--init` mode.
pub fn ioctl_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    let Some(pid_map) = thread.env.pid_map.clone() else {
        return Ok(());
    };
    if syscall.result != Ok(0) {
        return Ok(());
    }
    match syscall.args[1] {
        TIOCSPGRP_U64 => {
            if let Some((key, guest_pgid)) = syscall.tracked.tiocspgrp {
                pid_map.lock().set_tty_fg_pgid(key, guest_pgid);
                trace!(?key, guest_pgid, "Recorded virtual TTY foreground PGID");
            }
            Ok(())
        }
        TIOCGPGRP_U64 => {
            let fd = syscall.args[0] as i32;
            let argp = syscall.args[2];
            let stored = tty_key_for_fd(thread.pid.as_raw(), fd)
                .and_then(|key| pid_map.lock().tty_fg_pgid(key));
            let guest_pgid = match stored {
                Some(pgid) => pgid,
                None => {
                    let Some(bytes) = super::try_guest_exit(thread, syscall, |mem| {
                        let raw = mem.read_bytes(argp, 4)?;
                        if raw.len() != 4 {
                            return Err(Errno::EFAULT);
                        }
                        Ok(raw)
                    })?
                    else {
                        return Ok(());
                    };
                    let host_pgid = i32::from_ne_bytes(bytes.try_into().unwrap());
                    pid_map
                        .lock()
                        .guest_pgid_for_host_pgid(host_pgid)
                        .unwrap_or(0)
                }
            };
            let _ = super::try_guest_exit(thread, syscall, |mem| {
                mem.write_bytes(argp, &guest_pgid.to_ne_bytes())
            })?;
            trace!(fd, guest_pgid, "Translated TIOCGPGRP foreground PGID");
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tty_key_for_fd_negative_and_invalid() {
        assert_eq!(tty_key_for_fd(std::process::id() as i32, -1), None);
        assert_eq!(tty_key_for_fd(std::process::id() as i32, 99999), None);
    }

    #[test]
    fn test_is_detached_guest_session_self_and_invalid() {
        assert!(!is_detached_guest_session(std::process::id() as i32));
        assert!(!is_detached_guest_session(-1));
    }
}
