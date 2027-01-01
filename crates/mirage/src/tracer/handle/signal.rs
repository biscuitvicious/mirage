//! Virtualized `kill`/`tkill`/`tgkill` handlers for `--init` mode.
//!
//! Safety invariant: a guest in `--init` mode must **never** forward a raw
//! `-1` or negative guest PGID to the host `kill(2)` syscall.

use anyhow::Result;
use linux::signal::Signal;
use nix::{errno::Errno, unistd::Pid};
use tracing::trace;

use crate::{
    registry::generated::Sysnr,
    tracer::{pid_map::PidMap, thread::TracedThread, work_state::CurrentSyscall},
};

/// Signal bitmasks parsed from `/proc/<tid>/status` (`SigBlk`, `SigIgn`, `SigCgt`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProcSigMasks {
    pub blocked: u64,
    pub ignored: u64,
    pub caught: u64,
}

impl ProcSigMasks {
    fn bit(sig: i32) -> u64 {
        if (1..=64).contains(&sig) {
            1u64 << (sig - 1)
        } else {
            0
        }
    }

    pub(crate) fn is_blocked(self, sig: i32) -> bool {
        (self.blocked & Self::bit(sig)) != 0
    }

    pub(crate) fn is_caught(self, sig: i32) -> bool {
        (self.caught & Self::bit(sig)) != 0
    }
}

pub(crate) fn parse_proc_status_sig_masks(contents: &str) -> Option<ProcSigMasks> {
    let mut blocked = None;
    let mut ignored = None;
    let mut caught = None;
    for line in contents.lines() {
        if let Some(rest) = line.strip_prefix("SigBlk:") {
            blocked = u64::from_str_radix(rest.trim(), 16).ok();
        } else if let Some(rest) = line.strip_prefix("SigIgn:") {
            ignored = u64::from_str_radix(rest.trim(), 16).ok();
        } else if let Some(rest) = line.strip_prefix("SigCgt:") {
            caught = u64::from_str_radix(rest.trim(), 16).ok();
        }
    }
    Some(ProcSigMasks {
        blocked: blocked?,
        ignored: ignored?,
        caught: caught?,
    })
}

fn read_proc_sig_masks(host_tid: i32) -> Option<ProcSigMasks> {
    let contents = std::fs::read_to_string(format!("/proc/{host_tid}/status")).ok()?;
    parse_proc_status_sig_masks(&contents)
}

fn parse_proc_syscall_sigtimedwait_ptr(contents: &str) -> Option<u64> {
    let mut parts = contents.split_whitespace();
    let nr: i64 = parts.next()?.parse().ok()?;
    if nr != Sysnr::rt_sigtimedwait.id() as i64 {
        return None;
    }
    let arg0_hex = parts.next()?.strip_prefix("0x")?;
    u64::from_str_radix(arg0_hex, 16).ok()
}

/// Returns `true` when `host_tid` is currently blocked inside
/// `rt_sigtimedwait(these, ...)` waiting on a sigset that includes `sig`
/// (BusyBox 1.38 `/sbin/init` receives `SIGUSR1`/`SIGUSR2`/`SIGTERM` this way
/// without installing `rt_sigaction` handlers or leaving `SigBlk` set).
fn is_waiting_for_sig_in_sigtimedwait(host_tid: i32, sig: i32) -> bool {
    if !(1..=64).contains(&sig) {
        return false;
    }
    let Ok(contents) = std::fs::read_to_string(format!("/proc/{host_tid}/syscall")) else {
        return false;
    };
    let Some(arg0) = parse_proc_syscall_sigtimedwait_ptr(&contents) else {
        return false;
    };
    let mut buf = [0u8; 8];
    let n = nix::sys::uio::process_vm_readv(
        Pid::from_raw(host_tid),
        &mut [std::io::IoSliceMut::new(&mut buf)],
        &[nix::sys::uio::RemoteIoVec {
            base: arg0 as usize,
            len: 8,
        }],
    );
    if !matches!(n, Ok(8)) {
        return false;
    }
    let mask = u64::from_ne_bytes(buf);
    (mask & (1u64 << (sig - 1))) != 0
}

fn is_harmless_default_signal(sig: i32) -> bool {
    matches!(
        sig,
        libc::SIGCHLD | libc::SIGURG | libc::SIGWINCH | libc::SIGCONT
    )
}

fn is_sync_fault_signal(sig: i32) -> bool {
    matches!(
        sig,
        libc::SIGSEGV | libc::SIGBUS | libc::SIGILL | libc::SIGFPE | libc::SIGTRAP | libc::SIGSYS
    )
}

/// Returns `true` when Linux `SIGNAL_UNKILLABLE` should silently suppress a
/// signal targeting guest PID 1 at `kill`/`tkill`/`tgkill` entry.
///
/// Blocked non-`SIGKILL`/non-`SIGSTOP` signals are intentionally allowed to
/// queue so `sigwait`/`signalfd` inside PID 1 still observe them; if later
/// unblocked while still `SIG_DFL`, [`should_drop_stopped_pid1_signal`] drops
/// them at the delivery stop.
fn should_suppress_pid1_kill(
    pid_map: &PidMap,
    target_host_tgid: i32,
    specific_host_tid: Option<i32>,
    sig: i32,
) -> bool {
    if sig <= 0 || is_harmless_default_signal(sig) {
        return false;
    }
    if pid_map.host_to_guest_tgid(target_host_tgid) != Some(1) {
        return false;
    }
    if sig == libc::SIGKILL || sig == libc::SIGSTOP {
        return true;
    }
    let query_tid = specific_host_tid.unwrap_or(target_host_tgid);
    let Some(masks) = read_proc_sig_masks(query_tid) else {
        return false;
    };
    if masks.is_caught(sig) {
        return false;
    }
    if specific_host_tid.is_some() {
        return !masks.is_blocked(sig) && !is_waiting_for_sig_in_sigtimedwait(query_tid, sig);
    }
    // Process-directed kill(1, sig): if any alive thread in PID 1 has `sig`
    // blocked or is waiting for `sig` in `rt_sigtimedwait(2)`, let the kernel
    // queue/deliver it for sigwait/signalfd (including BusyBox `/sbin/init`).
    for tid in pid_map.alive_host_tids_for_guest_tgid(1) {
        if read_proc_sig_masks(tid).is_some_and(|m| m.is_blocked(sig))
            || is_waiting_for_sig_in_sigtimedwait(tid, sig)
        {
            return false;
        }
    }
    true
}

fn should_drop_stopped_pid1_inner(
    signo: i32,
    si_code: Option<i32>,
    masks: Option<ProcSigMasks>,
) -> bool {
    if signo <= 0 || is_harmless_default_signal(signo) {
        return false;
    }
    if signo == libc::SIGKILL || signo == libc::SIGSTOP {
        return true;
    }
    if is_sync_fault_signal(signo) && si_code.is_some_and(|code| code > 0) {
        return false;
    }
    masks.is_some_and(|m| !m.is_caught(signo))
}

/// Returns `true` when an uncaught signal stopped at PID 1 delivery should be
/// dropped under Linux `SIGNAL_UNKILLABLE` semantics.
pub(crate) fn should_drop_stopped_pid1_signal(pid: Pid, sig: Signal) -> bool {
    let signo = sig.raw();
    if signo <= 0 || is_harmless_default_signal(signo) {
        return false;
    }
    if signo == libc::SIGKILL || signo == libc::SIGSTOP {
        return true;
    }
    let si_code = if is_sync_fault_signal(signo) {
        linux::ptrace::getsiginfo(pid).ok().map(|info| info.si_code)
    } else {
        None
    };
    let masks = read_proc_sig_masks(pid.as_raw());
    should_drop_stopped_pid1_inner(signo, si_code, masks)
}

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
        let map = pid_map.lock();
        let Some(host_tgid) = map.alive_host_tgid_for_guest(pid) else {
            trace!(pid, sig, "kill target not found/alive in PidMap -> ESRCH");
            return super::suppress(thread, syscall, Err(Errno::ESRCH));
        };
        if should_suppress_pid1_kill(&map, host_tgid, None, sig) {
            trace!(
                pid,
                host_tgid, sig, "Suppressing uncaught signal to PID 1 (SIGNAL_UNKILLABLE)"
            );
            return super::suppress(thread, syscall, Ok(0));
        }
        trace!(guest_pid = pid, host_tgid, sig, "Translating kill target");
        return super::rewrite_entry_args(thread, syscall, |args| args[0] = host_tgid as u64);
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
    mut targets: Vec<i32>,
    sig: i32,
    sender_guest_tgid: i32,
) -> Result<()> {
    let Some(pid_map) = thread.env.pid_map.clone() else {
        return Ok(());
    };
    let mut suppressed_pid1 = false;
    {
        let map = pid_map.lock();
        targets.retain(|&t| {
            if should_suppress_pid1_kill(&map, t, None, sig) {
                suppressed_pid1 = true;
                false
            } else {
                true
            }
        });
    }
    if targets.is_empty() {
        return if suppressed_pid1 {
            super::suppress(thread, syscall, Ok(0))
        } else {
            super::suppress(thread, syscall, Err(Errno::ESRCH))
        };
    }

    if targets.len() == 1 && !suppressed_pid1 {
        let target = targets[0];
        trace!(
            target,
            sig, "Translating single-target group/broadcast kill"
        );
        return super::rewrite_entry_args(thread, syscall, |args| args[0] = target as u64);
    }

    let includes_self = targets.contains(&thread.tgid);
    let mut any_ok = suppressed_pid1;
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
        return super::rewrite_entry_args(thread, syscall, |args| args[0] = thread.tgid as u64);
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

    let map = pid_map.lock();
    let Some(entry) = map
        .get_by_guest(tid)
        .filter(|e| e.state == crate::tracer::pid_map::ThreadState::Alive)
    else {
        trace!(tid, sig, "tkill target not found/alive in PidMap -> ESRCH");
        return super::suppress(thread, syscall, Err(Errno::ESRCH));
    };
    if entry.guest_tgid == 1
        && should_suppress_pid1_kill(&map, entry.host_tgid, Some(entry.host_tid), sig)
    {
        trace!(
            tid,
            host_tid = entry.host_tid,
            sig,
            "Suppressing uncaught tkill signal to PID 1 (SIGNAL_UNKILLABLE)"
        );
        return super::suppress(thread, syscall, Ok(0));
    }

    trace!(
        guest_tid = tid,
        host_tid = entry.host_tid,
        sig,
        "Translating tkill target"
    );
    super::rewrite_entry_args(thread, syscall, |args| args[0] = entry.host_tid as u64)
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

    let map = pid_map.lock();
    let entry = map.get_by_guest(tid);
    let Some(entry) = entry
        .filter(|e| e.state == crate::tracer::pid_map::ThreadState::Alive && e.guest_tgid == tgid)
    else {
        trace!(
            tgid,
            tid, sig, "tgkill target not found/mismatched in PidMap -> ESRCH"
        );
        return super::suppress(thread, syscall, Err(Errno::ESRCH));
    };
    if entry.guest_tgid == 1
        && should_suppress_pid1_kill(&map, entry.host_tgid, Some(entry.host_tid), sig)
    {
        trace!(
            tgid,
            tid,
            host_tid = entry.host_tid,
            sig,
            "Suppressing uncaught tgkill signal to PID 1 (SIGNAL_UNKILLABLE)"
        );
        return super::suppress(thread, syscall, Ok(0));
    }

    trace!(
        guest_tgid = tgid,
        guest_tid = tid,
        host_tgid = entry.host_tgid,
        host_tid = entry.host_tid,
        sig,
        "Translating tgkill target"
    );
    super::rewrite_entry_args(thread, syscall, |args| {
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

    #[test]
    fn test_parse_proc_status_sig_masks() {
        let sample = "\
Name:\tinit
SigQ:\t1/30969
SigBlk:\t0000000000000001
SigIgn:\t0000000000000002
SigCgt:\t8000000000000004
";
        let m = parse_proc_status_sig_masks(sample).unwrap();
        assert_eq!(
            m,
            ProcSigMasks {
                blocked: 0x1,
                ignored: 0x2,
                caught: 0x8000_0000_0000_0004,
            }
        );
        assert!(m.is_blocked(1));
        assert!(!m.is_blocked(2));
        assert!(m.is_caught(3));
        assert!(m.is_caught(64));
        assert!(!m.is_caught(0));
        assert!(!m.is_caught(65));

        assert_eq!(
            parse_proc_status_sig_masks("SigBlk:\t0\nSigIgn:\t0\n"),
            None
        );
        assert_eq!(
            parse_proc_status_sig_masks("SigBlk:\tzz\nSigIgn:\t0\nSigCgt:\t0\n"),
            None
        );
    }

    #[test]
    fn test_should_drop_stopped_pid1_inner_all_branches() {
        let default_masks = ProcSigMasks::default();
        let caught_term = ProcSigMasks {
            caught: 1u64 << (libc::SIGTERM - 1),
            ..Default::default()
        };
        let caught_segv = ProcSigMasks {
            caught: 1u64 << (libc::SIGSEGV - 1),
            ..Default::default()
        };

        assert!(!should_drop_stopped_pid1_inner(
            0,
            None,
            Some(default_masks)
        ));
        assert!(!should_drop_stopped_pid1_inner(
            libc::SIGCHLD,
            None,
            Some(default_masks)
        ));
        assert!(!should_drop_stopped_pid1_inner(
            libc::SIGCONT,
            None,
            Some(default_masks)
        ));
        assert!(should_drop_stopped_pid1_inner(
            libc::SIGKILL,
            None,
            Some(default_masks)
        ));
        assert!(should_drop_stopped_pid1_inner(libc::SIGSTOP, None, None));

        // Sync fault: si_code > 0 (hardware fault) must be delivered; si_code <= 0 dropped if uncaught.
        assert!(!should_drop_stopped_pid1_inner(
            libc::SIGSEGV,
            Some(1),
            Some(default_masks)
        ));
        assert!(should_drop_stopped_pid1_inner(
            libc::SIGSEGV,
            Some(0),
            Some(default_masks)
        ));
        assert!(!should_drop_stopped_pid1_inner(
            libc::SIGSEGV,
            Some(0),
            Some(caught_segv)
        ));

        // Caught vs uncaught vs missing /proc masks.
        assert!(should_drop_stopped_pid1_inner(
            libc::SIGTERM,
            None,
            Some(default_masks)
        ));
        assert!(!should_drop_stopped_pid1_inner(
            libc::SIGTERM,
            None,
            Some(caught_term)
        ));
        assert!(!should_drop_stopped_pid1_inner(libc::SIGTERM, None, None));
    }

    #[test]
    fn test_parse_proc_syscall_sigtimedwait_ptr() {
        let nr = Sysnr::rt_sigtimedwait.id();
        assert_eq!(
            parse_proc_syscall_sigtimedwait_ptr(&format!("{nr} 0x7f439f897628 0x0 0x0 0x8")),
            Some(0x7f43_9f89_7628)
        );
        assert_eq!(
            parse_proc_syscall_sigtimedwait_ptr(&format!("{} 0x1000 0x0", nr + 1)),
            None
        );
        assert_eq!(parse_proc_syscall_sigtimedwait_ptr("running"), None);
        assert_eq!(
            parse_proc_syscall_sigtimedwait_ptr(&format!("{nr} not_hex")),
            None
        );
    }
}
