//! Process signals, covering both POSIX-named signals and POSIX real-time
//! signals.
//!
//! The Linux kernel allows signal numbers from 1 to `SIGRTMAX` (typically 64).
//! The `nix` crate's `Signal` enum only covers the named POSIX signals (1-31),
//! so a ptrace tracer using `nix::sys::wait::waitpid` will receive `EINVAL`
//! when a child stops due to a real-time signal (e.g. musl's `setxid` dance
//! sends `SIGRT_2` across threads when `setuid` is called in a multithreaded
//! program).
//!
//! `Signal` here covers the full range:
//! - `Posix(nix::Signal)` — a named signal; can be matched precisely
//! - `Realtime(i32)`     — a raw real-time signal number; just forward it

use std::fmt;

use nix::{self, sys::signal::Signal as NixSignal};

/// A process signal, covering both POSIX-named signals and real-time signals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Signal {
    /// A named POSIX signal (signal numbers 1–31).
    Posix(NixSignal),
    /// A real-time signal (signal numbers SIGRTMIN–SIGRTMAX, typically 34–64).
    Realtime(i32),
}

impl Signal {
    /// Returns the raw signal number as understood by the kernel and libc.
    pub fn raw(self) -> i32 {
        match self {
            Self::Posix(sig) => sig as i32,
            Self::Realtime(n) => n,
        }
    }

    /// Returns `true` if this is the named POSIX signal `sig`.
    pub fn is(self, sig: NixSignal) -> bool {
        self == Self::Posix(sig)
    }
}

/// Convert a raw signal number into a `Signal`.
///
/// Succeeds for any positive signal number. Named signals are returned as
/// `Signal::Posix`; anything `nix` doesn't recognise (i.e. real-time signals)
/// is returned as `Signal::Realtime`.
///
/// Returns an error only for non-positive numbers, which are never valid signal
/// numbers.
impl TryFrom<i32> for Signal {
    type Error = nix::Error;

    fn try_from(n: i32) -> Result<Self, Self::Error> {
        if n <= 0 {
            return Err(nix::Error::EINVAL);
        }
        match NixSignal::try_from(n) {
            Ok(sig) => Ok(Self::Posix(sig)),
            Err(_) => Ok(Self::Realtime(n)),
        }
    }
}

impl From<NixSignal> for Signal {
    fn from(sig: NixSignal) -> Self {
        Self::Posix(sig)
    }
}

impl fmt::Display for Signal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Posix(sig) => write!(f, "{sig:?}"),
            Self::Realtime(n) => write!(f, "SIGRT({n})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::signal::Signal::{SIGKILL, SIGSTOP, SIGTRAP};
    #[test]
    fn test_posix_signals() {
        let sig = Signal::try_from(libc::SIGTRAP).unwrap();
        assert_eq!(sig, Signal::Posix(SIGTRAP));
        assert_eq!(sig.raw(), libc::SIGTRAP);
        assert!(sig.is(SIGTRAP));
    }

    #[test]
    fn test_realtime_signal() {
        // Signal 34 = SIGRTMIN on Linux = musl's setxid signal
        let sig = Signal::try_from(34).unwrap();
        assert_eq!(sig, Signal::Realtime(34));
        assert_eq!(sig.raw(), 34);
        assert!(!sig.is(SIGTRAP));
    }

    #[test]
    fn test_from_nix_signal() {
        let sig: Signal = SIGSTOP.into();
        assert_eq!(sig, Signal::Posix(SIGSTOP));
    }

    #[test]
    fn test_invalid_signal() {
        assert!(Signal::try_from(0).is_err());
        assert!(Signal::try_from(-1).is_err());
    }

    #[test]
    fn test_display() {
        assert_eq!(format!("{}", Signal::Posix(SIGKILL)), "SIGKILL");
        assert_eq!(format!("{}", Signal::Realtime(34)), "SIGRT(34)");
    }
}
