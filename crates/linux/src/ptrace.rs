//! Low-level ptrace utilities.
//!
//! # Why this module exists
//!
//! `nix` is excellent for most ptrace work, but it has two gaps that matter
//! for a ptrace tracer that handles multithreaded programs:
//!
//! ## Real-time signals in `waitpid`
//!
//! `nix::sys::wait::waitpid` converts the raw kernel status through
//! `nix::Signal::try_from`, which only covers named POSIX signals 1–31. When
//! a child stops due to a real-time signal (e.g. musl sends `SIGRT_2` to
//! every thread when `setuid` is called in a multithreaded program), the
//! conversion fails with `EINVAL`, crashing the tracer.
//!
//! [`wait`] and [`waitpid`] call `libc::wait4` directly and parse the raw
//! status with our own parser, producing a [`WaitStatus`] that uses
//! [`crate::signal::Signal`] instead — which correctly represents real-time
//! signals as [`Signal::Realtime(n)`].
//!
//! ## Signal delivery in `ptrace_cont` / `ptrace_syscall`
//!
//! `nix::sys::ptrace::cont` and `ptrace::syscall` also take
//! `Option<nix::Signal>`, so they cannot forward real-time signals to the
//! tracee. [`resume_cont`] and [`resume_syscall`] call `libc::ptrace` directly
//! with a raw `i32` signal number.

use libc::{WEXITSTATUS, WIFEXITED, WIFSIGNALED, WIFSTOPPED, WSTOPSIG, WTERMSIG};
use nix::{
    self,
    errno::Errno,
    sys::{
        signal::Signal::{self as NixSignal, SIGTRAP},
        wait::{WaitPidFlag, WaitStatus as NixWaitStatus},
    },
    unistd::Pid,
};

use crate::signal::Signal;

// ==========================================
// WaitStatus
// ==========================================

/// The status returned by a [`wait`] or [`waitpid`] call.
///
/// Mirrors `nix::sys::wait::WaitStatus` but uses [`Signal`] for stop-signal
/// fields, so real-time signals are represented correctly instead of causing
/// an `EINVAL` error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitStatus {
    /// The process exited normally with the given exit code.
    Exited(Pid, i32),
    /// The process was killed by the given signal, optionally leaving a core
    /// dump.
    Signaled(Pid, Signal, bool),
    /// The process stopped due to a signal (including real-time signals).
    Stopped(Pid, Signal),
    /// A ptrace syscall stop (`SIGTRAP | 0x80`).
    PtraceSyscall(Pid),
    /// A ptrace event stop (fork, clone, exec, exit, seccomp, …).
    PtraceEvent(Pid, NixSignal, i32),
    /// `WNOHANG` was passed and no state change was available.
    StillAlive,
}

impl WaitStatus {
    /// Returns the pid associated with this wait status, if any.
    pub fn pid(&self) -> Option<Pid> {
        match self {
            Self::Exited(pid, _)
            | Self::Signaled(pid, _, _)
            | Self::Stopped(pid, _)
            | Self::PtraceSyscall(pid)
            | Self::PtraceEvent(pid, _, _) => Some(*pid),
            Self::StillAlive => None,
        }
    }
}

// ==========================================
// Raw status parsing
// ==========================================

/// Parse a raw `wait4` status integer into [`WaitStatus`].
///
/// The encoding follows the Linux ABI:
/// - exited: low byte == 0, second byte == exit code
/// - killed: low 7 bits == signal, bit 7 == core dump
/// - stopped: low byte == 0x7f, second byte == stop signal
///
/// For stopped processes, ptrace encodes additional information in the upper
/// bytes of the stop-signal field:
/// - `SIGTRAP | 0x80` → [`WaitStatus::PtraceSyscall`]
/// - any other stop with `status >> 16 != 0` → [`WaitStatus::PtraceEvent`]
fn parse_raw_status(pid: Pid, raw: i32) -> nix::Result<WaitStatus> {
    if WIFEXITED(raw) {
        let code = WEXITSTATUS(raw);
        return Ok(WaitStatus::Exited(pid, code));
    }

    if WIFSIGNALED(raw) {
        let signum = WTERMSIG(raw);
        let core = (raw & 0x80) != 0;
        let sig = Signal::try_from(signum).map_err(|_| Errno::EINVAL)?;
        return Ok(WaitStatus::Signaled(pid, sig, core));
    }

    if WIFSTOPPED(raw) {
        // The stop signal occupies bits 8-15; bits 16-23 carry the
        // PTRACE_EVENT_* code.
        let stopsig_raw = WSTOPSIG(raw);
        let event = (raw >> 16) & 0xff;

        // Ptrace syscall stop: SIGTRAP | 0x80
        if stopsig_raw == (libc::SIGTRAP | 0x80) {
            return Ok(WaitStatus::PtraceSyscall(pid));
        }

        // Ptrace event stop.
        if event != 0 {
            let sig = NixSignal::try_from(stopsig_raw).unwrap_or(SIGTRAP);
            return Ok(WaitStatus::PtraceEvent(pid, sig, event));
        }

        // Plain signal stop — may be any signal including real-time.
        let sig = Signal::try_from(stopsig_raw).map_err(|_| Errno::EINVAL)?;
        return Ok(WaitStatus::Stopped(pid, sig));
    }

    // WIFCONTINUED — we don't request WCONTINUED so this shouldn't appear.
    Ok(WaitStatus::StillAlive)
}

// ==========================================
// wait / waitpid
// ==========================================

/// Wait for any child process to change state, using `__WALL` so that both
/// clone-threads and plain child processes are waited for.
///
/// Returns `Err(ECHILD)` when there are no more children.
pub fn wait() -> nix::Result<WaitStatus> {
    let mut raw_status: libc::c_int = 0;

    let ret = unsafe { libc::wait4(-1, &mut raw_status, libc::__WALL, std::ptr::null_mut()) };
    let pid_val = Errno::result(ret)?;

    parse_raw_status(Pid::from_raw(pid_val), raw_status)
}

/// Wait for a specific child, with explicit options.  Used during bootstrap.
pub fn waitpid(pid: Pid, options: Option<WaitPidFlag>) -> nix::Result<WaitStatus> {
    let mut raw_status: libc::c_int = 0;

    let ret = unsafe {
        libc::wait4(
            pid.as_raw(),
            &mut raw_status,
            options.map(|o| o.bits()).unwrap_or(0),
            std::ptr::null_mut(),
        )
    };

    let pid_val = Errno::result(ret)?;

    if pid_val == 0 {
        return Ok(WaitStatus::StillAlive);
    }

    parse_raw_status(Pid::from_raw(pid_val), raw_status)
}

// ==========================================
// ptrace resume helpers
// ==========================================

/// Resume a ptrace-stopped process with `PTRACE_SYSCALL`, delivering an
/// optional process signal.
///
/// Unlike `nix::sys::ptrace::syscall`, this accepts any signal including
/// real-time signals which `nix::Signal` cannot represent.
pub fn resume_syscall(pid: Pid, signal: Option<Signal>) -> nix::Result<()> {
    let ret = unsafe {
        libc::ptrace(
            libc::PTRACE_SYSCALL,
            pid.as_raw() as libc::pid_t,
            std::ptr::null::<libc::c_void>(),
            signal.map(|s| s.raw()).unwrap_or(0) as libc::c_long,
        )
    };
    Errno::result(ret)?;
    Ok(())
}

/// Resume a ptrace-stopped process with `PTRACE_CONT`, delivering an optional
/// process signal.
///
/// Unlike `nix::sys::ptrace::cont`, this accepts any signal including
/// real-time signals which `nix::Signal` cannot represent.
pub fn resume_cont(pid: Pid, signal: Option<Signal>) -> nix::Result<()> {
    let ret = unsafe {
        libc::ptrace(
            libc::PTRACE_CONT,
            pid.as_raw() as libc::pid_t,
            std::ptr::null::<libc::c_void>(),
            signal.map(|s| s.raw()).unwrap_or(0) as libc::c_long,
        )
    };
    Errno::result(ret)?;
    Ok(())
}

// ==========================================
// Conversion from nix::WaitStatus
// ==========================================

impl From<NixWaitStatus> for WaitStatus {
    /// Convert from a `nix` `WaitStatus`.
    ///
    /// Used in bootstrap code that calls `nix::waitpid` directly (before
    /// real-time signals can appear). Named POSIX signals convert losslessly;
    /// unknown variants map to [`WaitStatus::StillAlive`].
    fn from(s: NixWaitStatus) -> Self {
        match s {
            NixWaitStatus::Exited(pid, code) => Self::Exited(pid, code),
            NixWaitStatus::Signaled(pid, sig, core) => Self::Signaled(pid, sig.into(), core),
            NixWaitStatus::Stopped(pid, sig) => Self::Stopped(pid, sig.into()),
            NixWaitStatus::PtraceSyscall(pid) => Self::PtraceSyscall(pid),
            NixWaitStatus::PtraceEvent(pid, sig, ev) => Self::PtraceEvent(pid, sig, ev),
            NixWaitStatus::Continued(_pid) => Self::StillAlive,
            NixWaitStatus::StillAlive => Self::StillAlive,
        }
    }
}

// ==========================================
// Ptrace extensions (Android/aarch64 compatibility)
// ==========================================

#[cfg(all(target_arch = "x86_64", not(target_os = "android")))]
pub use nix::sys::ptrace::{interrupt, seize};

#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_os = "android")
))]
mod custom_ptrace {
    use super::*;
    use std::ptr;

    // Musl and Android use i32 (c_int) for the request, while glibc x86_64 uses u32
    // (c_uint).
    #[cfg(any(target_os = "android", target_env = "musl"))]
    type PtraceRequest = i32;
    #[cfg(all(not(target_os = "android"), not(target_env = "musl")))]
    type PtraceRequest = u32;

    const PTRACE_SEIZE: PtraceRequest = 0x4206;
    const PTRACE_INTERRUPT: PtraceRequest = 0x4207;

    /// Attach to a running process, as with `ptrace(PTRACE_SEIZE, ...)`
    ///
    /// Drop-in replacement for nix::sys::ptrace::seize for aarch64/Android.
    pub fn seize(pid: Pid, options: nix::sys::ptrace::Options) -> nix::Result<()> {
        let ret = unsafe {
            libc::ptrace(
                PTRACE_SEIZE,
                pid.as_raw() as libc::pid_t,
                ptr::null_mut::<libc::c_void>(),
                options.bits() as *mut libc::c_void,
            )
        };
        if ret < 0 { Err(Errno::last()) } else { Ok(()) }
    }

    /// Stop a tracee, as with `ptrace(PTRACE_INTERRUPT, ...)`
    ///
    /// Drop-in replacement for nix::sys::ptrace::interrupt for aarch64/Android.
    pub fn interrupt(pid: Pid) -> nix::Result<()> {
        let ret = unsafe {
            libc::ptrace(
                PTRACE_INTERRUPT,
                pid.as_raw() as libc::pid_t,
                ptr::null_mut::<libc::c_void>(),
                ptr::null_mut::<libc::c_void>(),
            )
        };
        if ret < 0 { Err(Errno::last()) } else { Ok(()) }
    }
}

#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_os = "android")
))]
pub use custom_ptrace::*;

#[cfg(target_os = "android")]
const PTRACE_LISTEN: libc::c_int = 0x4208;

#[cfg(not(target_os = "android"))]
use libc::PTRACE_LISTEN;

/// Issues `PTRACE_LISTEN` to put the tracee into a group-stop.
///
/// The `signal` parameter is accepted for API compatibility with the raw
/// `ptrace` call, but should **always** be `None`. The caller guarantees
/// (via guards in `resume()`) that no signals are pending when
/// `PTRACE_LISTEN` is issued — delivering signals during group-stop is
/// unnecessary and can produce subtle kernel-dependent behavior.
pub fn listen(pid: Pid, signal: Option<NixSignal>) -> nix::Result<()> {
    let sig = signal.map_or(0, |s| s as i32);
    Errno::result(unsafe {
        libc::ptrace(
            PTRACE_LISTEN,
            pid.as_raw() as libc::c_ulong,
            std::ptr::null_mut::<libc::c_void>(),
            sig as libc::c_ulong,
        )
    })
    .map(|_| ())
}

// ==========================================
// Tests
// ==========================================

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::signal::Signal::SIGSTOP;

    fn pid() -> Pid {
        Pid::from_raw(1234)
    }

    fn stopped_raw(signum: i32) -> i32 {
        0x7f | (signum << 8)
    }

    fn exited_raw(code: i32) -> i32 {
        code << 8
    }

    fn ptrace_event_raw(event: i32) -> i32 {
        0x7f | (libc::SIGTRAP << 8) | (event << 16)
    }

    #[test]
    fn test_parse_exited() {
        let s = parse_raw_status(pid(), exited_raw(42)).unwrap();
        assert_eq!(s, WaitStatus::Exited(pid(), 42));
    }

    #[test]
    fn test_parse_stopped_posix() {
        let s = parse_raw_status(pid(), stopped_raw(libc::SIGSTOP)).unwrap();
        assert_eq!(s, WaitStatus::Stopped(pid(), Signal::Posix(SIGSTOP)));
    }

    #[test]
    fn test_parse_stopped_realtime() {
        // Signal 34 = SIGRTMIN on Linux, used by musl for setxid sync.
        let s = parse_raw_status(pid(), stopped_raw(34)).unwrap();
        assert_eq!(s, WaitStatus::Stopped(pid(), Signal::Realtime(34)));
    }

    #[test]
    fn test_parse_ptrace_syscall() {
        let raw = 0x7f | ((libc::SIGTRAP | 0x80) << 8);
        let s = parse_raw_status(pid(), raw).unwrap();
        assert_eq!(s, WaitStatus::PtraceSyscall(pid()));
    }

    #[test]
    fn test_parse_ptrace_event() {
        let s = parse_raw_status(pid(), ptrace_event_raw(libc::PTRACE_EVENT_CLONE)).unwrap();
        assert!(matches!(s, WaitStatus::PtraceEvent(_, _, _)));
    }

    #[test]
    fn test_parse_exited_zero() {
        let s = parse_raw_status(pid(), 0).unwrap();
        assert_eq!(s, WaitStatus::Exited(pid(), 0));
    }
}
