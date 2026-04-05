#[cfg(target_arch = "x86_64")]
pub use nix::sys::ptrace::{interrupt, seize};

#[cfg(target_arch = "aarch64")]
mod aarch64_ext {
    use std::ptr;

    use libc::c_void;
    use nix::{errno::Errno, sys::ptrace, unistd::Pid};

    // Musl and Android use i32 (c_int) for the request, while glibc x86_64 uses u32 (c_uint).
    #[cfg(any(target_os = "android", target_env = "musl"))]
    type PtraceRequest = i32;
    #[cfg(all(not(target_os = "android"), not(target_env = "musl")))]
    type PtraceRequest = u32;

    const PTRACE_SEIZE: PtraceRequest = 0x4206;
    const PTRACE_INTERRUPT: PtraceRequest = 0x4207;

    /// Attach to a running process, as with `ptrace(PTRACE_SEIZE, ...)`
    ///
    /// Drop-in replacement for nix::sys::ptrace::seize for aarch64/Android.
    pub fn seize(pid: Pid, options: ptrace::Options) -> nix::Result<()> {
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

#[cfg(target_arch = "aarch64")]
pub use aarch64_ext::*;
