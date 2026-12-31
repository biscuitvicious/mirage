pub mod auto_resolve;
mod chdir;
pub(super) mod clone;
mod close;
mod dir;
mod dup;
pub(super) mod execve;
mod fd;
mod getcwd;
mod identity;
mod link;
mod mknod;
mod open;
mod path;
mod pid;
pub(super) mod proc_fd;
mod rename;
mod resource;
mod rmdir;
mod scratch;
mod signal;
mod socket;
mod stat;
mod wait;

use std::ops::ControlFlow;

use crate::registry::generated::Sysnr::*;
use anyhow::Result;
use nix::errno::Errno;
use tracing::{debug, debug_span};

use crate::tracee::{
    SyscallResult,
    memory::TraceeMemory,
    registers::{EntryStop, ExitStop},
};

use super::{
    ThreadAction,
    seccomp::is_seccomp_traced_syscall_for_mode,
    thread::TracedThread,
    work_state::{CurrentSyscall, SyscallSuppression},
};

pub fn syscall_entry_stop(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ThreadAction> {
    match syscall_entry_stop_inner(thread, syscall) {
        Ok(()) => Ok(ThreadAction::Resume),
        Err(e) => match e.downcast_ref::<scratch::ScratchControl>() {
            Some(scratch::ScratchControl::HoldForScratch) => Ok(ThreadAction::HoldForScratch),
            Some(scratch::ScratchControl::GrowthScheduled) => Ok(ThreadAction::Resume),
            None => Err(e),
        },
    }
}

fn syscall_entry_stop_inner(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let span = debug_span!("entry stop", pid = %thread.pid, sysnr = %syscall.nr);
    let _ = span.enter();

    // Perform universal decoding (uses syscall.args from PTRACE_GET_SYSCALL_INFO)
    if let Ok(decoded) =
        crate::registry::GLOBAL_REGISTRY.decode(syscall.nr, &syscall.args, &thread.tracee)
    {
        syscall.decoded = decoded;
    }

    if scratch::scratch_alloc(thread, syscall)?.is_break() {
        return Ok(());
    }

    // Seccomp-off parity: enforce the same ENOSYS / EPERM rejections that the
    // BPF filter performs directly when seccomp is enabled.
    if super::seccomp::SECCOMP_ENOSYS_SYSCALLS.contains(&syscall.nr) {
        return suppress(thread, syscall, Err(Errno::ENOSYS));
    }
    if super::seccomp::SECCOMP_EPERM_SYSCALLS.contains(&syscall.nr) {
        return suppress(thread, syscall, Err(Errno::EPERM));
    }

    let init_mode = thread.env.pid_map.is_some();
    if !is_seccomp_traced_syscall_for_mode(syscall.nr, init_mode) {
        return Ok(());
    }

    let nr = syscall.nr;
    match nr {
        getpid | getppid | gettid if init_mode => return pid::get_pid_entry(thread, syscall),
        kill | tkill | tgkill if init_mode => return signal::signal_entry(thread, syscall),
        wait4 | waitid if init_mode => return wait::wait_entry(thread, syscall),
        clone => identity::capture_clone_flags(thread, syscall),
        clone3 if identity::capture_clone3_flags(thread, syscall)?.is_break() => return Ok(()),
        clone3 => {}
        fork => identity::capture_fork_flags(thread, 0),
        vfork => identity::capture_fork_flags(thread, (libc::CLONE_VM | libc::CLONE_VFORK) as u64),
        exit_group => identity::capture_exit_status(thread, syscall),
        unshare => return identity::unshare_entry(thread, syscall),
        capget => return identity::capget_entry(thread, syscall),
        capset => return identity::capset_entry(thread, syscall),
        setuid => return identity::setuid_entry(thread, syscall),
        setgid => return identity::setgid_entry(thread, syscall),
        setreuid => return identity::setreuid_entry(thread, syscall),
        setregid => return identity::setregid_entry(thread, syscall),
        setresuid => return identity::setresuid_entry(thread, syscall),
        setresgid => return identity::setresgid_entry(thread, syscall),
        getuid | geteuid | getgid | getegid => {
            return identity::get_identity_entry(thread, syscall);
        }
        getresuid => return identity::getresuid_entry(thread, syscall),
        getresgid => return identity::getresgid_entry(thread, syscall),
        getgroups => return identity::getgroups_entry(thread, syscall),
        setgroups => return identity::setgroups_entry(thread, syscall),
        sethostname => return identity::sethostname_entry(thread, syscall),
        setdomainname => return identity::setdomainname_entry(thread, syscall),
        setfsuid => return identity::setfsuid_entry(thread, syscall),
        setfsgid => return identity::setfsgid_entry(thread, syscall),
        getrlimit => return resource::getrlimit_entry(thread, syscall),
        setrlimit => return resource::setrlimit_entry(thread, syscall),
        prlimit64 => return resource::prlimit64_entry(thread, syscall),
        execve | execveat => {
            let regs = thread.tracee.registers.load::<EntryStop>()?;
            return execve::entry_stop(thread, syscall, &regs);
        }
        getcwd => return getcwd::getcwd_entry(thread, syscall),
        fchdir if chdir::fchdir_synthetic_entry(thread, syscall)?.is_break() => return Ok(()),
        fstat if stat::fstat_synthetic_entry(thread, syscall)?.is_break() => return Ok(()),
        fstatfs if stat::fstatfs_synthetic_entry(thread, syscall)?.is_break() => return Ok(()),
        lseek if dir::lseek_dir_entry(thread, syscall)?.is_break() => return Ok(()),
        rename | renameat | renameat2 => return rename::handle_rename(thread, syscall),
        link | linkat => return link::handle_link(thread, syscall),
        rmdir if rmdir::handle_rmdir(thread, syscall)?.is_break() => return Ok(()),
        unlinkat
            if (syscall.args[2] & libc::AT_REMOVEDIR as u64) != 0
                && rmdir::handle_rmdir(thread, syscall)?.is_break() =>
        {
            return Ok(());
        }
        mknod | mknodat if mknod::device_guard(thread, syscall)?.is_break() => {
            return Ok(());
        }
        bind | connect | sendto if socket::af_unix_entry(thread, syscall)?.is_break() => {
            return Ok(());
        }
        sendmsg if socket::sendmsg_entry(thread, syscall)?.is_break() => {
            return Ok(());
        }
        sendmmsg if socket::sendmmsg_entry(thread, syscall)?.is_break() => {
            return Ok(());
        }
        getsockname | getpeername | accept | accept4 | recvfrom | recvmsg | recvmmsg => {
            socket::sock_out_entry(thread, syscall)?;
            return Ok(());
        }
        _ => {}
    }

    if path::try_path_virtualization(thread, syscall)?.is_break() {
        return Ok(());
    }

    if fd::try_fd_virtualization(thread, syscall)?.is_break() {
        return Ok(());
    }

    Ok(())
}

pub fn syscall_exit_stop(thread: &mut TracedThread, mut syscall: CurrentSyscall) -> Result<()> {
    let span = debug_span!("exit stop", pid = %thread.pid, sysnr = %syscall.nr);
    let _ = span.enter();

    if scratch::mmap_injection(thread, &mut syscall)?.is_break() {
        return Ok(());
    }

    if inject_suppression(thread, &mut syscall)?.is_break() {
        if syscall.result.is_ok() {
            let should_clear = match syscall.nr {
                mkdir | mkdirat | rmdir | unlink | unlinkat | rename | renameat | renameat2
                | link | linkat | symlink | symlinkat | mknod | mknodat | creat | bind => true,
                open | openat | openat2 => syscall.tracked.is_write,
                _ => false,
            };
            if should_clear {
                thread.vfs_view().clear_cache();
            }
        }
        return Ok(());
    }

    let init_mode = thread.env.pid_map.is_some();
    if !is_seccomp_traced_syscall_for_mode(syscall.nr, init_mode) {
        return Ok(());
    }

    match syscall.nr {
        execve | execveat => {
            if syscall.result.is_err() {
                if let Some(base) = syscall.tracked.reified_proc_fd_base {
                    thread.work.reified_proc_fds.truncate(base);
                }
                restore_syscall_arg_registers(thread, &syscall)?;
            }
            return Ok(());
        }
        clone | clone3 | fork | vfork => {
            identity::clear_clone_flags(thread);
            if init_mode {
                pid::clone_return_exit(thread, &syscall)?;
            }
        }
        wait4 | waitid if init_mode => wait::wait_exit(thread, &syscall)?,
        unshare => identity::unshare_exit(thread, &syscall),
        pidfd_getfd => identity::pidfd_getfd_exit(thread, &syscall),
        chmod | fchmod | fchmodat | fchmodat2 => {
            stat::chmod_record_exit(thread, &syscall);
        }
        uname => return identity::uname_utsname_rewrite(thread, &syscall),
        bind => {
            socket::bind_exit(thread, &mut syscall);
        }
        sendmmsg => {
            socket::sendmmsg_exit(thread, &mut syscall)?;
            restore_syscall_arg_registers(thread, &syscall)?;
            return Ok(());
        }
        getsockname | getpeername | accept | accept4 | recvfrom | recvmsg | recvmmsg => {
            socket::sock_out_exit(thread, &mut syscall)?;
            restore_syscall_arg_registers(thread, &syscall)?;
            return Ok(());
        }
        chdir => {
            chdir::chdir_exit(thread, &mut syscall)?;
        }
        fchdir => {
            chdir::fchdir_exit(thread, &syscall)?;
        }
        close => {
            close::cleanup_exit(thread, &syscall);
        }
        close_range => {
            close::range_cleanup_exit(thread, &mut syscall)?;
        }
        dup | dup2 | dup3 => {
            dup::track_exit(thread, &syscall);
        }
        fcntl => {
            dup::fcntl_track_exit(thread, &syscall);
        }

        stat | lstat | fstat | newfstatat | statx => {
            stat::inode_rewrite_exit(thread, &syscall);
        }
        statfs | fstatfs => {
            stat::statfs_flags_rewrite_exit(thread, &syscall);
        }
        readlink | readlinkat => {
            path::readlink_rewrite_exit(thread, &syscall)?;
        }
        getdents64 => {
            dir::try_getdents_merge(thread, &syscall, super::vfs::DirentFormat::Dirent64)?;
            return Ok(());
        }
        getdents => {
            dir::try_getdents_merge(thread, &syscall, super::vfs::DirentFormat::Dirent)?;
            return Ok(());
        }
        _ => {}
    }

    // Commit deferred overlay metadata mutations (e.g. post-create whiteout
    // removal, resurrected mkdir `.wh..wh..opq`, post-unlink whiteout creation)
    // and invalidate VFS resolution cache ONLY when the host syscall succeeded.
    if let Ok(regs) = thread.tracee.registers.load::<ExitStop>()
        && regs.result.is_ok()
    {
        if !syscall.tracked.post_mutations.is_empty() {
            thread
                .vfs_view()
                .commit_post(&syscall.tracked.post_mutations)?;
        }

        let should_clear = match syscall.nr {
            mkdir | mkdirat | rmdir | unlink | unlinkat | rename | renameat | renameat2 | link
            | linkat | symlink | symlinkat | mknod | mknodat | creat | bind => true,
            open | openat | openat2 => syscall.tracked.is_write,
            _ => false,
        };
        if should_clear {
            thread.vfs_view().clear_cache();
        }
    }

    open::track_exit(thread, &mut syscall);
    restore_syscall_arg_registers(thread, &syscall)?;

    Ok(())
}

/// Restores syscall argument registers that Mirage rewrote at syscall entry
/// (e.g. path/struct pointers into `TracerScratchArea`) back to the guest's
/// original values so every traced syscall (including failed `execve`) adheres
/// strictly to the x86_64/aarch64 Linux syscall ABI.
fn restore_syscall_arg_registers(thread: &TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    if syscall.tracked.scratch_allocations.is_empty()
        && syscall.tracked.path_rewrites.is_empty()
        && !syscall.tracked.args_rewritten
    {
        return Ok(());
    }

    let mut native = thread.tracee.registers.native.load::<ExitStop>()?;
    #[cfg(target_arch = "x86_64")]
    {
        [
            native.rdi, native.rsi, native.rdx, native.r10, native.r8, native.r9,
        ] = syscall.args;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // On aarch64, x0 carries the syscall return value and MUST NOT be
        // overwritten; x1..x5 are callee-preserved across syscalls.
        native.regs[1..6].copy_from_slice(&syscall.args[1..6]);
    }
    thread.tracee.registers.native.save(native)?;
    Ok(())
}

pub(super) fn rewrite_entry_args(
    thread: &TracedThread,
    syscall: &mut CurrentSyscall,
    mut updates: impl FnMut(&mut [u64; 6]),
) -> Result<()> {
    let regs = thread.tracee.registers.load::<EntryStop>()?;
    regs.with(|r| updates(&mut r.syscall.args))?;
    syscall.tracked.args_rewritten = true;
    Ok(())
}

pub(super) fn suppress(
    thread: &TracedThread,
    syscall: &mut CurrentSyscall,
    result: SyscallResult,
) -> Result<()> {
    let regs = thread.tracee.registers.load::<EntryStop>()?;
    syscall.suppress(result, &regs)?;
    Ok(())
}

/// Runs a guest-memory operation at syscall entry. On `EFAULT`, suppresses
/// the syscall with `-EFAULT` and returns `Ok(None)`; other errors propagate
/// to the hypervisor.
pub(super) fn try_guest_entry<T>(
    thread: &TracedThread,
    syscall: &mut CurrentSyscall,
    op: impl FnOnce(&TraceeMemory) -> nix::Result<T>,
) -> Result<Option<T>> {
    match op(&thread.tracee.memory) {
        Ok(v) => Ok(Some(v)),
        Err(Errno::EFAULT) => {
            debug!(syscall = %syscall.nr, "Guest memory fault at entry, suppressing syscall with EFAULT");
            suppress(thread, syscall, Err(Errno::EFAULT))?;
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

/// Reads the syscall's path argument(s) via `GLOBAL_REGISTRY.paths`. On guest
/// `EFAULT`, suppresses the syscall with `-EFAULT` and returns `Ok(None)`.
pub(super) fn try_read_paths_entry(
    thread: &TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<Option<crate::registry::SyscallPaths>> {
    match crate::registry::GLOBAL_REGISTRY.paths(syscall.nr, &syscall.args, &thread.tracee) {
        Ok(paths) => Ok(Some(paths)),
        Err(e) if e.downcast_ref::<Errno>() == Some(&Errno::EFAULT) => {
            debug!(
                syscall = %syscall.nr,
                "Guest memory fault reading syscall paths at entry, suppressing with EFAULT"
            );
            suppress(thread, syscall, Err(Errno::EFAULT))?;
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Runs a guest-memory operation at syscall exit. On `EFAULT`, sets the
/// syscall return value to `-EFAULT` and returns `Ok(None)`; other errors
/// propagate to the hypervisor.
pub(super) fn try_guest_exit<T>(
    thread: &mut TracedThread,
    syscall: &CurrentSyscall,
    op: impl FnOnce(&TraceeMemory) -> nix::Result<T>,
) -> Result<Option<T>> {
    match op(&thread.tracee.memory) {
        Ok(v) => Ok(Some(v)),
        Err(Errno::EFAULT) => {
            debug!(syscall = %syscall.nr, "Guest memory fault at exit, returning EFAULT from syscall");
            let regs = thread.tracee.registers.load::<ExitStop>()?;
            regs.with(|r| r.result = Err(Errno::EFAULT))?;
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

fn inject_suppression(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    let Some(SyscallSuppression { inject_result }) = syscall.tracked.suppression.take() else {
        return Ok(ControlFlow::Continue(()));
    };

    if let Err(e) = &inject_result {
        debug!(syscall = %syscall.nr, errno = ?e, "Syscall suppressed with error");
    }

    let regs = thread.tracee.registers.load::<ExitStop>()?;
    regs.with(|r| {
        r.result = inject_result;
        r.syscall.nr = syscall.nr;
    })?;

    Ok(ControlFlow::Break(()))
}
