//! Virtualized `wait4`/`waitid` handlers for `--init` mode.
//!
//! Safety invariant: a guest in `--init` mode must **never** forward a raw
//! negative guest PGID (or unmapped/out-of-tree PID) to the host `wait4(2)` or
//! `waitid(2)` syscalls.

use anyhow::Result;
use linux::ptrace::SIGINFO_SI_PID_OFFSET;
use nix::errno::Errno;
use tracing::trace;

use crate::{
    registry::generated::Sysnr,
    tracee::registers::ExitStop,
    tracer::{thread::TracedThread, work_state::CurrentSyscall},
};

/// Linux UAPI `wait4(2)` valid option flags (`WNOHANG | WUNTRACED | WCONTINUED
/// | __WNOTHREAD | __WCLONE | __WALL`).
const WAIT4_VALID_OPTIONS: u32 =
    0x0000_0001 | 0x0000_0002 | 0x0000_0008 | 0x2000_0000 | 0x4000_0000 | 0x8000_0000;

/// Linux UAPI `waitid(2)` valid option flags (`WNOHANG | WSTOPPED | WEXITED |
/// WCONTINUED | WNOWAIT | __WNOTHREAD | __WCLONE | __WALL`).
const WAITID_VALID_OPTIONS: u32 = 0x0000_0001
    | 0x0000_0002
    | 0x0000_0004
    | 0x0000_0008
    | 0x0100_0000
    | 0x2000_0000
    | 0x4000_0000
    | 0x8000_0000;

/// Linux UAPI `waitid(2)` requires at least one of `WSTOPPED | WEXITED |
/// WCONTINUED`.
const WAITID_REQUIRED_MASK: u32 = 0x0000_0002 | 0x0000_0004 | 0x0000_0008;

const P_ALL: u32 = 0;
const P_PID: u32 = 1;
const P_PGID: u32 = 2;

fn valid_wait4_options(options: u32) -> bool {
    (options & !WAIT4_VALID_OPTIONS) == 0
}

fn valid_waitid_options(options: u32) -> bool {
    (options & !WAITID_VALID_OPTIONS) == 0 && (options & WAITID_REQUIRED_MASK) != 0
}

/// Resolution of a PGID-scoped wait (`wait4(0 | -pgid)` or `waitid(P_PGID)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PgidWaitTarget {
    /// No direct children match the target virtual PGID (`-ECHILD`).
    None,
    /// Exactly one direct child matches; wait on that specific `host_tid`.
    SingleChild(i32),
    /// Multiple children match (and/or all share the PGID until Step 6 adds
    /// full multi-PGID tracking); wait on any child (`-1` / `P_ALL`).
    AnyChild,
}

fn resolve_pgid_wait_target(matching: &[i32], _all_match: bool) -> PgidWaitTarget {
    match matching {
        [] => PgidWaitTarget::None,
        [only] => PgidWaitTarget::SingleChild(*only),
        _ => PgidWaitTarget::AnyChild,
    }
}

/// Dispatches `wait4` or `waitid` entry handling in `--init` mode.
pub fn wait_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    match syscall.nr {
        Sysnr::wait4 => wait4_entry(thread, syscall),
        Sysnr::waitid => waitid_entry(thread, syscall),
        other => {
            debug_assert!(false, "unexpected syscall in wait_entry: {other:?}");
            Ok(())
        }
    }
}

/// Dispatches `wait4` or `waitid` exit translation in `--init` mode.
pub fn wait_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    match syscall.nr {
        Sysnr::wait4 => wait4_exit(thread, syscall),
        Sysnr::waitid => waitid_exit(thread, syscall),
        other => {
            debug_assert!(false, "unexpected syscall in wait_exit: {other:?}");
            Ok(())
        }
    }
}

fn wait4_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let Some(pid_map) = thread.env.pid_map.clone() else {
        return Ok(());
    };
    let pid = syscall.args[0] as i32;
    let options = syscall.args[2] as u32;

    if !valid_wait4_options(options) {
        return super::suppress(thread, syscall, Err(Errno::EINVAL));
    }

    if pid == -1 {
        return Ok(());
    }

    if pid > 0 {
        let Some(host_tid) = pid_map.lock().wait_child_host_tid(thread.pid.as_raw(), pid) else {
            trace!(pid, "wait4 target not a child in PidMap -> ECHILD");
            return super::suppress(thread, syscall, Err(Errno::ECHILD));
        };
        trace!(guest_pid = pid, host_tid, "Translating wait4 target");
        return super::rewrite_entry_args(thread, syscall, |args| args[0] = host_tid as u64);
    }

    // pid == 0 (caller's virtual PGID) or pid < -1 (virtual PGID -pid).
    let (matching, all_match) = {
        let map = pid_map.lock();
        let target_pgid = if pid == 0 {
            let Some(caller) = map.get_by_host(thread.pid.as_raw()) else {
                return super::suppress(thread, syscall, Err(Errno::ECHILD));
            };
            caller.guest_pgid
        } else {
            let Some(pgid) = pid.checked_neg() else {
                return super::suppress(thread, syscall, Err(Errno::ECHILD));
            };
            pgid
        };
        map.wait_children_in_pgid(thread.pid.as_raw(), target_pgid)
    };

    match resolve_pgid_wait_target(&matching, all_match) {
        PgidWaitTarget::None => super::suppress(thread, syscall, Err(Errno::ECHILD)),
        PgidWaitTarget::SingleChild(host_tid) => {
            super::rewrite_entry_args(thread, syscall, |args| args[0] = host_tid as u64)
        }
        PgidWaitTarget::AnyChild => {
            super::rewrite_entry_args(thread, syscall, |args| args[0] = (-1i64) as u64)
        }
    }
}

fn waitid_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let Some(pid_map) = thread.env.pid_map.clone() else {
        return Ok(());
    };
    let idtype = syscall.args[0] as u32;
    let id = syscall.args[1] as i32;
    let options = syscall.args[3] as u32;

    if !valid_waitid_options(options) {
        return super::suppress(thread, syscall, Err(Errno::EINVAL));
    }

    match idtype {
        P_ALL => Ok(()),
        P_PID => {
            if id <= 0 {
                return super::suppress(thread, syscall, Err(Errno::EINVAL));
            }
            let Some(host_tid) = pid_map.lock().wait_child_host_tid(thread.pid.as_raw(), id) else {
                trace!(id, "waitid(P_PID) target not a child in PidMap -> ECHILD");
                return super::suppress(thread, syscall, Err(Errno::ECHILD));
            };
            trace!(guest_pid = id, host_tid, "Translating waitid(P_PID) target");
            super::rewrite_entry_args(thread, syscall, |args| args[1] = host_tid as u64)
        }
        P_PGID => {
            if id < 0 {
                return super::suppress(thread, syscall, Err(Errno::EINVAL));
            }
            let (matching, all_match) = {
                let map = pid_map.lock();
                let target_pgid = if id == 0 {
                    let Some(caller) = map.get_by_host(thread.pid.as_raw()) else {
                        return super::suppress(thread, syscall, Err(Errno::ECHILD));
                    };
                    caller.guest_pgid
                } else {
                    id
                };
                map.wait_children_in_pgid(thread.pid.as_raw(), target_pgid)
            };

            match resolve_pgid_wait_target(&matching, all_match) {
                PgidWaitTarget::None => super::suppress(thread, syscall, Err(Errno::ECHILD)),
                PgidWaitTarget::SingleChild(host_tid) => {
                    super::rewrite_entry_args(thread, syscall, |args| {
                        args[0] = P_PID as u64;
                        args[1] = host_tid as u64;
                    })
                }
                PgidWaitTarget::AnyChild => super::rewrite_entry_args(thread, syscall, |args| {
                    args[0] = P_ALL as u64;
                    args[1] = 0;
                }),
            }
        }
        _ => Ok(()),
    }
}

fn wait4_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    let Some(pid_map) = &thread.env.pid_map else {
        return Ok(());
    };
    let Ok(ret) = syscall.result else {
        return Ok(());
    };
    if ret == 0 {
        return Ok(());
    }
    let host_pid = ret as i32;
    let guest_pid = {
        let map = pid_map.lock();
        map.host_to_guest(host_pid)
            .or_else(|| map.host_to_guest_tgid(host_pid))
    };
    if let Some(guest_pid) = guest_pid {
        let regs = thread.tracee.registers.load::<ExitStop>()?;
        regs.with(|r| r.result = Ok(guest_pid as u64))?;
        trace!(host_pid, guest_pid, "Translated wait4 exit return value");
    }
    Ok(())
}

fn waitid_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    let Some(pid_map) = thread.env.pid_map.clone() else {
        return Ok(());
    };
    if syscall.result != Ok(0) {
        return Ok(());
    }
    let infop = syscall.args[2];
    if infop == 0 {
        return Ok(());
    }
    let pid_addr = infop.wrapping_add(SIGINFO_SI_PID_OFFSET as u64);
    let Some(bytes) = super::try_guest_exit(thread, syscall, |mem| {
        let raw = mem.read_bytes(pid_addr, 4)?;
        if raw.len() != 4 {
            return Err(Errno::EFAULT);
        }
        Ok(raw)
    })?
    else {
        return Ok(());
    };
    let host_pid = i32::from_ne_bytes(bytes.try_into().unwrap());
    if host_pid > 0 {
        let guest_pid = pid_map.lock().host_to_guest_tgid(host_pid).unwrap_or(0);
        let _ = super::try_guest_exit(thread, syscall, |mem| {
            mem.write_bytes(pid_addr, &guest_pid.to_ne_bytes())
        })?;
        trace!(host_pid, guest_pid, "Translated waitid siginfo_t.si_pid");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wait_option_validation() {
        assert!(valid_wait4_options(0));
        assert!(valid_wait4_options(
            libc::WNOHANG as u32 | libc::WUNTRACED as u32 | libc::WCONTINUED as u32
        ));
        assert!(valid_wait4_options(0x4000_0000)); // __WALL
        assert!(!valid_wait4_options(0x1234_5678));

        assert!(!valid_waitid_options(0));
        assert!(!valid_waitid_options(libc::WNOHANG as u32));
        assert!(valid_waitid_options(libc::WEXITED as u32));
        assert!(valid_waitid_options(
            libc::WEXITED as u32 | libc::WNOHANG as u32 | libc::WNOWAIT as u32
        ));
        assert!(!valid_waitid_options(libc::WEXITED as u32 | 0x0010_0000));
    }

    #[test]
    fn test_resolve_pgid_wait_target() {
        assert_eq!(resolve_pgid_wait_target(&[], false), PgidWaitTarget::None);
        assert_eq!(
            resolve_pgid_wait_target(&[200], false),
            PgidWaitTarget::SingleChild(200)
        );
        assert_eq!(
            resolve_pgid_wait_target(&[200, 300], true),
            PgidWaitTarget::AnyChild
        );
        assert_eq!(
            resolve_pgid_wait_target(&[200, 300], false),
            PgidWaitTarget::AnyChild
        );
    }
}
