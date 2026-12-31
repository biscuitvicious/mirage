//! Virtualized `kill`/`tkill`/`tgkill` handlers for `--init` mode.
//!
//! Safety invariant: a guest in `--init` mode must **never** forward a raw
//! `-1` or negative guest PGID to the host `kill(2)` syscall.

use anyhow::Result;
use nix::errno::Errno;
use tracing::trace;

use crate::{
    registry::generated::Sysnr,
    tracee::registers::EntryStop,
    tracer::{thread::TracedThread, work_state::CurrentSyscall},
};

/// Returns `true` for valid Linux signal numbers (`0` probe through `SIGRTMAX = 64`).
fn valid_signal(sig: i32) -> bool {
    (0..=64).contains(&sig)
}

/// Dispatches `kill`, `tkill`, or `tgkill` in `--init` mode.
pub fn signal_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    match syscall.nr {
        Sysnr::kill => kill_entry(thread, syscall),
        Sysnr::tkill => tkill_entry(thread, syscall),
        Sysnr::tgkill => tgkill_entry(thread, syscall),
        other => {
            debug_assert!(false, "unexpected syscall in signal_entry: {other:?}");
            Ok(())
        }
    }
}

fn rewrite_entry_args(
    thread: &TracedThread,
    syscall: &mut CurrentSyscall,
    mut updates: impl FnMut(&mut [u64; 6]),
) -> Result<()> {
    let regs = thread.tracee.registers.load::<EntryStop>()?;
    regs.with(|r| updates(&mut r.syscall.args))?;
    syscall.tracked.args_rewritten = true;
    Ok(())
}

fn kill_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let Some(pid_map) = thread.env.pid_map.clone() else {
        return Ok(());
    };
    let pid = syscall.args[0] as i32;
    let sig = syscall.args[1] as i32;

    if !valid_signal(sig) {
        return super::suppress(thread, syscall, Err(Errno::EINVAL));
    }

    if pid > 0 {
        let Some(host_tgid) = pid_map.lock().alive_host_tgid_for_guest(pid) else {
            trace!(pid, sig, "kill target not found/alive in PidMap -> ESRCH");
            return super::suppress(thread, syscall, Err(Errno::ESRCH));
        };
        trace!(guest_pid = pid, host_tgid, sig, "Translating kill target");
        return rewrite_entry_args(thread, syscall, |args| args[0] = host_tgid as u64);
    }

    let (sender_guest_tgid, targets) = {
        let map = pid_map.lock();
        let Some(caller) = map.get_by_host(thread.pid.as_raw()) else {
            return super::suppress(thread, syscall, Err(Errno::ESRCH));
        };
        let targets = if pid == 0 {
            map.alive_host_tgids_in_pgid(caller.guest_pgid)
        } else if pid == -1 {
            map.alive_host_tgids_for_broadcast(caller.guest_tgid)
        } else {
            let Some(pgid) = pid.checked_neg() else {
                // i32::MIN cannot be negated; no valid guest PGID matches it.
                return super::suppress(thread, syscall, Err(Errno::ESRCH));
            };
            map.alive_host_tgids_in_pgid(pgid)
        };
        (caller.guest_tgid, targets)
    };

    dispatch_fanout(thread, syscall, targets, sig, sender_guest_tgid)
}

fn dispatch_fanout(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    targets: Vec<i32>,
    sig: i32,
    sender_guest_tgid: i32,
) -> Result<()> {
    let Some(pid_map) = thread.env.pid_map.clone() else {
        return Ok(());
    };
    if targets.is_empty() {
        return super::suppress(thread, syscall, Err(Errno::ESRCH));
    }

    if targets.len() == 1 {
        let target = targets[0];
        trace!(
            target,
            sig, "Translating single-target group/broadcast kill"
        );
        return rewrite_entry_args(thread, syscall, |args| args[0] = target as u64);
    }

    let includes_self = targets.contains(&thread.tgid);
    let mut any_ok = false;
    let mut last_err = Errno::ESRCH;
    for target in targets {
        if includes_self && target == thread.tgid {
            continue;
        }
        if sig != 0 {
            pid_map
                .lock()
                .push_fanout_sender(target, sig, sender_guest_tgid);
        }
        // SAFETY: `target` is a positive tracked host TGID from `PidMap`.
        let rc = unsafe { libc::kill(target, sig) };
        if rc == 0 {
            any_ok = true;
        } else {
            last_err = Errno::last();
            if sig != 0 {
                pid_map.lock().revert_fanout_sender(target, sig);
            }
        }
    }

    if includes_self {
        // Let the kernel deliver the self-signal synchronously with the guest
        // caller's own PID so `si_pid` stays accurate without queueing a fake
        // tracer sender entry.
        return rewrite_entry_args(thread, syscall, |args| args[0] = thread.tgid as u64);
    }

    if any_ok {
        super::suppress(thread, syscall, Ok(0))
    } else {
        super::suppress(thread, syscall, Err(last_err))
    }
}

fn tkill_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let Some(pid_map) = thread.env.pid_map.clone() else {
        return Ok(());
    };
    let tid = syscall.args[0] as i32;
    let sig = syscall.args[1] as i32;

    if tid <= 0 || !valid_signal(sig) {
        return super::suppress(thread, syscall, Err(Errno::EINVAL));
    }

    let Some(host_tid) = pid_map.lock().guest_to_host_alive(tid) else {
        trace!(tid, sig, "tkill target not found/alive in PidMap -> ESRCH");
        return super::suppress(thread, syscall, Err(Errno::ESRCH));
    };

    trace!(guest_tid = tid, host_tid, sig, "Translating tkill target");
    rewrite_entry_args(thread, syscall, |args| args[0] = host_tid as u64)
}

fn tgkill_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let Some(pid_map) = thread.env.pid_map.clone() else {
        return Ok(());
    };
    let tgid = syscall.args[0] as i32;
    let tid = syscall.args[1] as i32;
    let sig = syscall.args[2] as i32;

    if tgid <= 0 || tid <= 0 || !valid_signal(sig) {
        return super::suppress(thread, syscall, Err(Errno::EINVAL));
    }

    let entry = pid_map.lock().get_by_guest(tid);
    let Some(entry) = entry
        .filter(|e| e.state == crate::tracer::pid_map::ThreadState::Alive && e.guest_tgid == tgid)
    else {
        trace!(
            tgid,
            tid, sig, "tgkill target not found/mismatched in PidMap -> ESRCH"
        );
        return super::suppress(thread, syscall, Err(Errno::ESRCH));
    };

    trace!(
        guest_tgid = tgid,
        guest_tid = tid,
        host_tgid = entry.host_tgid,
        host_tid = entry.host_tid,
        sig,
        "Translating tgkill target"
    );
    rewrite_entry_args(thread, syscall, |args| {
        args[0] = entry.host_tgid as u64;
        args[1] = entry.host_tid as u64;
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_signal_bounds() {
        assert!(valid_signal(0));
        assert!(valid_signal(libc::SIGUSR1));
        assert!(valid_signal(64));
        assert!(!valid_signal(-1));
        assert!(!valid_signal(65));
        assert!(!valid_signal(i32::MIN));
    }
}
