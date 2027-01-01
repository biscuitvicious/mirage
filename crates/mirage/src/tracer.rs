use linux::signal::Signal;

pub mod bootstrap;
pub mod console;
pub mod guest;
pub mod handle;
pub mod hypervisor;
pub mod memory;
pub mod pid_map;
pub mod process;
pub mod process_env;
pub mod seccomp;
pub mod shared;
pub mod stats;
pub mod thread;
pub mod vfs;
pub mod work_state;

/// Lifecycle state of a supervised process as seen by the hypervisor.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum ThreadAction {
    Resume,
    Signal(Signal),
    Reap,
    /// Hold this thread stopped without resuming until another thread sharing
    /// the same `MmState` finishes its in-flight scratch `mmap` injection.
    HoldForScratch,
    /// Hold the cloning parent stopped at `PTRACE_EVENT_CLONE`/`FORK`/`VFORK`
    /// until `child_pid` reaches its initial `PTRACE_EVENT_STOP` and finishes
    /// rewriting `CLONE_CHILD_SETTID` (prevents SMP overwrite races when
    /// `CLONE_VM` shares memory between parent and child).
    HoldForChildInit(nix::unistd::Pid),
    /// Hold a thread stopped at `wait4(-pgid)` / `waitid(P_PGID)` entry when
    /// multiple children match `target_pgid` alongside children in other PGIDs
    /// and no matching zombie is ready yet.
    HoldForPgidWait {
        target_pgid: i32,
        options: u32,
    },
    /// Complete a virtual `umount2(2)` inside the hypervisor where all live
    /// threads sharing this `VFS` can be checked for `EBUSY` (`cwd` / open FD).
    CompleteUmount {
        target: std::path::PathBuf,
        detach: bool,
    },
    /// Tear down the calling thread's guest root tree cleanly with exit
    /// status `0` (virtualized `reboot(2)` in `--init` mode).
    RebootGuest,
}

impl ThreadAction {
    /// Returns `true` when this action leaves the thread stopped at its
    /// current syscall entry rather than resuming into the kernel.
    pub fn holds_thread(&self) -> bool {
        matches!(
            self,
            Self::HoldForScratch | Self::HoldForChildInit(_) | Self::HoldForPgidWait { .. }
        )
    }
}

/// Which part of a syscall stop we're currently processing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallStopKind {
    Seccomp,
    Entry,
    Exit,
}
