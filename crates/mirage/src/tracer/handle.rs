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
mod mount;
mod open;
mod path;
mod pgid;
mod pid;
pub(super) mod proc_fd;
mod reboot;
mod rename;
mod resource;
mod rmdir;
mod scratch;
pub(super) mod signal;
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
        Err(e) => {
            if let Some(ctrl) = e.downcast_ref::<scratch::ScratchControl>() {
                return Ok(match ctrl {
                    scratch::ScratchControl::HoldForScratch => ThreadAction::HoldForScratch,
                    scratch::ScratchControl::GrowthScheduled => ThreadAction::Resume,
                });
            }
            if let Some(hold) = e.downcast_ref::<wait::PgidWaitHold>() {
                return Ok(ThreadAction::HoldForPgidWait {
                    target_pgid: hold.target_pgid,
                    options: hold.options,
                });
            }
            if let Some(um) = e.downcast_ref::<mount::UmountPending>() {
                return Ok(ThreadAction::CompleteUmount {
                    target: um.target.clone(),
                    detach: um.detach,
                });
            }
            if e.downcast_ref::<reboot::RebootPending>().is_some() {
                return Ok(ThreadAction::RebootGuest);
            }
            Err(e)
        }
    }
}

fn syscall_entry_stop_inner(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let span = debug_span!("entry stop", pid = %thread.pid, sysnr = %syscall.nr);
    let _ = span.enter();

    if let Some(restored_arg0) =
        apply_aarch64_restart_arg0(&mut thread.work.pending.aarch64_restart_arg0s, syscall)
    {
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        regs.with(|r| r.syscall.args[0] = restored_arg0)?;
    }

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
    let is_init_ioctl = init_mode
        && syscall.nr == ioctl
        && (matches!(syscall.args[1], pgid::TIOCGPGRP_U64 | pgid::TIOCSPGRP_U64)
            || pid::is_pidfd_get_info_ioctl(syscall.args[1]));
    let is_init_peercred = init_mode
        && syscall.nr == getsockopt
        && syscall.args[1] == pid::SOL_SOCKET_U64
        && syscall.args[2] == pid::SO_PEERCRED_U64;
    let is_init_prctl_name = init_mode
        && syscall.nr == prctl
        && matches!(syscall.args[0], pid::PR_SET_NAME_U64 | pid::PR_GET_NAME_U64);
    let is_cap_prctl = syscall.nr == prctl && identity::is_cap_prctl_option(syscall.args[0]);
    if !is_seccomp_traced_syscall_for_mode(syscall.nr, init_mode)
        && !is_init_ioctl
        && !is_init_peercred
        && !is_init_prctl_name
        && !is_cap_prctl
    {
        return Ok(());
    }

    let nr = syscall.nr;
    match nr {
        getpid | getppid | gettid if init_mode => return pid::get_pid_entry(thread, syscall),
        kill | tkill | tgkill if init_mode => return signal::signal_entry(thread, syscall),
        wait4 | waitid if init_mode => return wait::wait_entry(thread, syscall),
        pidfd_open if init_mode => return pid::pidfd_open_entry(thread, syscall),
        fcntl if init_mode => return pid::fcntl_pid_entry(thread, syscall),
        getsockopt if is_init_peercred => return Ok(()),
        prctl if is_cap_prctl => return identity::prctl_caps_entry(thread, syscall),
        prctl if is_init_prctl_name => return Ok(()),
        #[cfg(target_arch = "x86_64")]
        getpgrp if init_mode => return pgid::pgid_sid_entry(thread, syscall),
        getpgid | getsid | setpgid | setsid if init_mode => {
            return pgid::pgid_sid_entry(thread, syscall);
        }
        ioctl if is_init_ioctl => {
            if pid::is_pidfd_get_info_ioctl(syscall.args[1]) {
                return Ok(());
            }
            return pgid::ioctl_entry(thread, syscall);
        }
        clone if identity::capture_clone_flags(thread, syscall)?.is_break() => return Ok(()),
        clone => {}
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
        chroot => return chdir::chroot_entry(thread, syscall),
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
        mount => return mount::mount_entry(thread, syscall),
        fsopen => return mount::fsopen_entry(thread, syscall),
        fsconfig => return mount::fsconfig_entry(thread, syscall),
        fsmount => return mount::fsmount_entry(thread, syscall),
        move_mount => return mount::move_mount_entry(thread, syscall),
        mount_setattr => return mount::mount_setattr_entry(thread, syscall),
        umount2 => return mount::umount2_entry(thread, syscall),
        reboot => return reboot::reboot_entry(thread, syscall),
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
                | link | linkat | symlink | symlinkat | mknod | mknodat | creat | bind | mount
                | umount2 => true,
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
    let is_init_ioctl = init_mode
        && syscall.nr == ioctl
        && (matches!(syscall.args[1], pgid::TIOCGPGRP_U64 | pgid::TIOCSPGRP_U64)
            || pid::is_pidfd_get_info_ioctl(syscall.args[1]));
    let is_init_peercred = init_mode
        && syscall.nr == getsockopt
        && syscall.args[1] == pid::SOL_SOCKET_U64
        && syscall.args[2] == pid::SO_PEERCRED_U64;
    let is_init_prctl_name = init_mode
        && syscall.nr == prctl
        && matches!(syscall.args[0], pid::PR_SET_NAME_U64 | pid::PR_GET_NAME_U64);
    let is_cap_prctl = syscall.nr == prctl && identity::is_cap_prctl_option(syscall.args[0]);
    if !is_seccomp_traced_syscall_for_mode(syscall.nr, init_mode)
        && !is_init_ioctl
        && !is_init_peercred
        && !is_init_prctl_name
        && !is_cap_prctl
    {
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
        set_tid_address if init_mode => pid::set_tid_address_exit(thread, &syscall)?,
        wait4 | waitid if init_mode => wait::wait_exit(thread, &syscall)?,
        getsockopt if is_init_peercred => pid::getsockopt_peercred_exit(thread, &syscall)?,
        prctl if is_init_prctl_name => pid::prctl_name_exit(thread, &syscall)?,
        setsid if init_mode => pgid::setsid_exit(thread, &syscall)?,
        ioctl if is_init_ioctl => {
            if pid::is_pidfd_get_info_ioctl(syscall.args[1]) {
                pid::ioctl_pidfd_get_info_exit(thread, &syscall)?;
            } else {
                pgid::ioctl_exit(thread, &syscall)?;
            }
        }
        unshare => identity::unshare_exit(thread, &syscall),
        pidfd_getfd => identity::pidfd_getfd_exit(thread, &syscall),
        mount | umount2 if syscall.result.is_ok() => thread.vfs_view().clear_cache(),
        fsopen | fsmount => mount::mount_api_open_exit(thread, &syscall),
        move_mount | mount_setattr if syscall.result.is_ok() => thread.vfs_view().clear_cache(),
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
        epoll_ctl => {
            fd::epoll_ctl_exit(thread, &mut syscall)?;
        }
        fcntl => {
            dup::fcntl_track_exit(thread, &syscall);
            if init_mode {
                pid::fcntl_pid_exit(thread, &syscall)?;
            }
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
    if let Some((host_path, orig_mode)) = syscall.tracked.temp_chmod_restore.take() {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&host_path, std::fs::Permissions::from_mode(orig_mode));
    }
    if let Ok(regs) = thread.tracee.registers.load::<ExitStop>()
        && regs.result.is_ok()
    {
        if !syscall.tracked.post_mutations.is_empty() {
            thread
                .vfs_view()
                .commit_post(&syscall.tracked.post_mutations)?;
        }

        if let Some((dev, ino)) = syscall.tracked.unlinked_virtual_sock.take() {
            thread.vfs_view().remove_virtual_unix_socket_inode(dev, ino);
        }

        if matches!(syscall.nr, mkdir | mkdirat)
            && let Some(rw) = syscall.tracked.path_rewrites.first()
            && let Some((_mp, host_root, rel)) =
                thread.vfs_view().cgroup2_info_for(&rw.resolved_guest_path)
        {
            if let Err(e) = super::vfs::seed_cgroup_dir(&rw.host_path) {
                tracing::warn!(?e, path = ?rw.host_path, "Failed to seed cgroup2 control files");
            }
            if let Some(pid_map) = &thread.env.pid_map {
                let cg_rel = super::vfs::canonical_cgroup_rel_path(&rel);
                pid_map.lock().sync_cgroup_dir_files(&host_root, &cg_rel);
            }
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

/// Returns `true` if a raw kernel syscall return value is one of Linux's
/// internal restart codes (`-ERESTARTSYS` = `-512` through
/// `-ERESTART_RESTARTBLOCK` = `-516`).
#[cfg(any(target_arch = "aarch64", test))]
fn is_kernel_restart_rval(rval: i64) -> bool {
    (-516..=-512).contains(&rval)
}

/// Returns the rewritten `arg0` recorded on `syscall`, if any (either from
/// [`rewrite_entry_args`] or from a `path_rewrites` entry targeting `arg_idx 0`).
#[cfg(any(target_arch = "aarch64", test))]
fn rewritten_arg0_of(syscall: &CurrentSyscall) -> Option<u64> {
    syscall.tracked.rewritten_arg0.or_else(|| {
        syscall
            .tracked
            .path_rewrites
            .iter()
            .find(|r| r.arg_idx == 0)
            .map(|r| r.scratch_address)
    })
}

/// Maximum number of pending `aarch64` restart `arg0` recovery entries kept
/// per thread. Prevents unbounded growth if non-`SA_RESTART` `EINTR`s or
/// `siglongjmp`s leave entries unmatched across many distinct call sites.
#[cfg(any(target_arch = "aarch64", test))]
const MAX_AARCH64_RESTART_ARG0S: usize = 1024;

/// Pushes an `aarch64` restart `arg0` recovery entry onto the per-thread stack,
/// deduplicating any existing entry for the same `(nr, state)` and evicting the
/// oldest entry when the stack reaches [`MAX_AARCH64_RESTART_ARG0S`].
#[cfg(any(target_arch = "aarch64", test))]
fn record_aarch64_restart_arg0(
    pending: &mut Vec<super::work_state::Aarch64RestartArg0>,
    entry: super::work_state::Aarch64RestartArg0,
) {
    pending.retain(|e| !(e.nr == entry.nr && e.state == entry.state));
    if pending.len() >= MAX_AARCH64_RESTART_ARG0S {
        pending.remove(0);
    }
    pending.push(entry);
}

/// Checks the pending `aarch64` restart `arg0` stack from top to bottom for a
/// matching `(nr, state)`:
/// - If `rewritten_arg0` matches `syscall.args[0]`, restores `original_arg0`,
///   truncates that entry and any inner entries above it, and returns
///   `Some(original_arg0)` so `EntryStop` registers are updated too.
/// - If `syscall.args[0]` differs, the interrupted syscall did not restart
///   (e.g. non-`SA_RESTART` `EINTR` or `siglongjmp`), so truncates the stale
///   entry (and any inner entries above it) without mutating `syscall.args[0]`.
/// - If no entry matches `(nr, state)`, leaves the stack untouched so
///   intervening signal-handler syscalls and `rt_sigreturn` cannot discard an
///   outer restart entry.
fn apply_aarch64_restart_arg0(
    pending: &mut Vec<super::work_state::Aarch64RestartArg0>,
    syscall: &mut CurrentSyscall,
) -> Option<u64> {
    if pending.is_empty() {
        return None;
    }
    let idx = pending
        .iter()
        .rposition(|e| e.nr == syscall.nr && e.state == syscall.state)?;
    if pending[idx].rewritten_arg0 == syscall.args[0] {
        let original = pending[idx].original_arg0;
        syscall.args[0] = original;
        pending.truncate(idx);
        Some(original)
    } else {
        pending.truncate(idx);
        None
    }
}

/// Restores syscall argument registers that Mirage rewrote at syscall entry
/// (e.g. path/struct pointers into `TracerScratchArea`) back to the guest's
/// original values so every traced syscall (including failed `execve`) adheres
/// strictly to the x86_64/aarch64 Linux syscall ABI.
fn restore_syscall_arg_registers(
    thread: &mut TracedThread,
    syscall: &CurrentSyscall,
) -> Result<()> {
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
        // On aarch64, modern kernels copy `x0` into `orig_x0` after entry stop
        // and do not allow resetting `orig_x0` via `PTRACE_SETREGSET`, so a
        // syscall interrupted by `-ERESTARTSYS`..`-ERESTART_RESTARTBLOCK` will
        // re-enter with the rewritten `x0`. Save the mapping so the next entry
        // stop restores the guest's original `arg0`.
        if is_kernel_restart_rval(native.regs[0] as i64)
            && let Some(rewritten_arg0) = rewritten_arg0_of(syscall)
        {
            record_aarch64_restart_arg0(
                &mut thread.work.pending.aarch64_restart_arg0s,
                super::work_state::Aarch64RestartArg0 {
                    nr: syscall.nr,
                    state: syscall.state,
                    rewritten_arg0,
                    original_arg0: syscall.args[0],
                },
            );
        }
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
    let saved = regs.with(|r| updates(&mut r.syscall.args))?;
    if saved.syscall.args[0] != syscall.args[0] {
        syscall.tracked.rewritten_arg0 = Some(saved.syscall.args[0]);
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tracee::syscall_info::ProgramState;
    use crate::tracer::work_state::{Aarch64RestartArg0, PathRewrite};
    use std::path::PathBuf;

    #[test]
    fn test_is_kernel_restart_rval() {
        assert!(!is_kernel_restart_rval(-511));
        for code in -516..=-512 {
            assert!(is_kernel_restart_rval(code));
        }
        assert!(!is_kernel_restart_rval(-517));
        assert!(!is_kernel_restart_rval(-(Errno::EINTR as i64)));
        assert!(!is_kernel_restart_rval(0));
    }

    #[test]
    fn test_rewritten_arg0_of() {
        let state = ProgramState {
            pc: 0x100,
            sp: 0x200,
        };
        let mut sc = CurrentSyscall::new(wait4, [4, 0, 0, 0, 0, 0], state);
        assert_eq!(rewritten_arg0_of(&sc), None);

        sc.tracked.path_rewrites.push(PathRewrite {
            arg_idx: 0,
            original_guest_path: PathBuf::from("/a"),
            resolved_guest_path: PathBuf::from("/a"),
            host_path: PathBuf::from("/h/a"),
            scratch_address: 0x7000,
            is_virtualized: true,
        });
        assert_eq!(rewritten_arg0_of(&sc), Some(0x7000));

        // Explicit `rewritten_arg0` takes precedence.
        sc.tracked.rewritten_arg0 = Some(9999);
        assert_eq!(rewritten_arg0_of(&sc), Some(9999));
    }

    #[test]
    fn test_apply_aarch64_restart_arg0_matches_and_mismatches() {
        let state = ProgramState {
            pc: 0x100,
            sp: 0x200,
        };
        let other_state = ProgramState {
            pc: 0x104,
            sp: 0x200,
        };
        let outer = Aarch64RestartArg0 {
            nr: wait4,
            state,
            rewritten_arg0: 12345,
            original_arg0: 4,
        };
        let inner = Aarch64RestartArg0 {
            nr: openat,
            state: ProgramState {
                pc: 0x300,
                sp: 0x180,
            },
            rewritten_arg0: 0x7000,
            original_arg0: 0x4000,
        };

        // Empty stack fast path.
        let mut pending = Vec::new();
        let mut sc = CurrentSyscall::new(wait4, [12345, 0, 0, 0, 0, 0], state);
        assert_eq!(apply_aarch64_restart_arg0(&mut pending, &mut sc), None);
        assert_eq!(sc.args[0], 12345);

        // Intervening rt_sigreturn and unrelated syscalls (or same nr at a
        // different call site) preserve the outer restart entry until wait4
        // actually re-enters.
        let mut pending = vec![outer];
        for (nr, st, a0) in [
            (rt_sigreturn, other_state, 0),
            (getpid, other_state, 0),
            (waitid, state, 12345),
            (wait4, other_state, 12345),
        ] {
            let mut sc = CurrentSyscall::new(nr, [a0, 0, 0, 0, 0, 0], st);
            assert_eq!(apply_aarch64_restart_arg0(&mut pending, &mut sc), None);
            assert_eq!(sc.args[0], a0);
            assert_eq!(pending, vec![outer]);
        }
        let mut sc = CurrentSyscall::new(wait4, [12345, 0, 0, 0, 0, 0], state);
        assert_eq!(apply_aarch64_restart_arg0(&mut pending, &mut sc), Some(4));
        assert_eq!(sc.args[0], 4);
        assert!(pending.is_empty());

        // Nested signal restarts: inner pops first, outer survives and pops second.
        let mut pending = vec![outer, inner];
        let mut sc_inner = CurrentSyscall::new(openat, [0x7000, 0, 0, 0, 0, 0], inner.state);
        assert_eq!(
            apply_aarch64_restart_arg0(&mut pending, &mut sc_inner),
            Some(0x4000)
        );
        assert_eq!(pending, vec![outer]);
        let mut sc_outer = CurrentSyscall::new(wait4, [12345, 0, 0, 0, 0, 0], state);
        assert_eq!(
            apply_aarch64_restart_arg0(&mut pending, &mut sc_outer),
            Some(4)
        );
        assert!(pending.is_empty());

        // Outer match after inner frame unwind (e.g. siglongjmp) truncates inner.
        let mut pending = vec![outer, inner];
        let mut sc_outer = CurrentSyscall::new(wait4, [12345, 0, 0, 0, 0, 0], state);
        assert_eq!(
            apply_aarch64_restart_arg0(&mut pending, &mut sc_outer),
            Some(4)
        );
        assert!(pending.is_empty());

        // Same (nr, state) with a fresh arg0 prunes the stale entry (and any
        // inner entries above it) without mutating args[0].
        let mut pending = vec![outer, inner];
        let mut sc_fresh = CurrentSyscall::new(wait4, [777, 0, 0, 0, 0, 0], state);
        assert_eq!(
            apply_aarch64_restart_arg0(&mut pending, &mut sc_fresh),
            None
        );
        assert_eq!(sc_fresh.args[0], 777);
        assert!(pending.is_empty());
    }

    #[test]
    fn test_record_aarch64_restart_arg0_dedups_and_caps() {
        let mut pending = Vec::new();
        let make = |i: u64| Aarch64RestartArg0 {
            nr: wait4,
            state: ProgramState {
                pc: 0x100 + i * 4,
                sp: 0x200,
            },
            rewritten_arg0: 10_000 + i,
            original_arg0: i,
        };

        // Deduplicates an existing (nr, state) entry and moves it to the top.
        let e0 = make(0);
        let e1 = make(1);
        let mut e0_new = e0;
        e0_new.rewritten_arg0 = 99_999;
        e0_new.original_arg0 = 42;
        record_aarch64_restart_arg0(&mut pending, e0);
        record_aarch64_restart_arg0(&mut pending, e1);
        record_aarch64_restart_arg0(&mut pending, e0_new);
        assert_eq!(pending, vec![e1, e0_new]);

        // Enforces MAX_AARCH64_RESTART_ARG0S by evicting the oldest entry.
        pending.clear();
        for i in 0..=(MAX_AARCH64_RESTART_ARG0S as u64) {
            record_aarch64_restart_arg0(&mut pending, make(i));
        }
        assert_eq!(pending.len(), MAX_AARCH64_RESTART_ARG0S);
        assert_eq!(pending[0].original_arg0, 1);
        assert_eq!(
            pending.last().unwrap().original_arg0,
            MAX_AARCH64_RESTART_ARG0S as u64
        );
    }
}
