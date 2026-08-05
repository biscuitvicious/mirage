use linux::signal::Signal;

pub mod bootstrap;
pub mod handle;
pub mod hypervisor;
pub mod in_vfs;
pub mod memory;
pub mod process;
pub mod process_env;
pub mod seccomp;
pub mod shared;
pub mod stats;
pub mod thread;
pub mod vfs;
pub mod work_state;

/// Lifecycle state of a supervised process as seen by the hypervisor.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ThreadAction {
    Resume,
    Signal(Signal),
    Reap,
}

/// Which part of a syscall stop we're currently processing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallStopKind {
    Seccomp,
    Entry,
    Exit,
}
