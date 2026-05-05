use std::ptr;

use libc::c_void;
use nix::{errno::Errno, sys::signal::Signal, unistd::Pid};

#[cfg(all(target_arch = "x86_64", not(target_os = "android")))]
pub use nix::sys::ptrace::{interrupt, seize};

#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_os = "android")
))]
mod custom_ptrace {
    use super::*;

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
                pid,
                ptr::null_mut::<c_void>(),
                options.bits() as *mut c_void,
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
                pid,
                ptr::null_mut::<c_void>(),
                ptr::null_mut::<c_void>(),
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
pub fn listen(pid: Pid, signal: Option<Signal>) -> nix::Result<()> {
    let sig = signal.map_or(0, |s| s as i32);
    Errno::result(unsafe {
        libc::ptrace(
            PTRACE_LISTEN,
            pid.as_raw() as libc::c_ulong,
            ptr::null_mut::<c_void>(),
            sig as libc::c_ulong,
        )
    })
    .map(|_| ())
}
