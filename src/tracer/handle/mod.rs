pub mod auto_resolve;
mod chdir;
pub(super) mod clone;
mod close;
mod dup;
pub(super) mod execve;
mod fd;
mod getcwd;
mod getdents64;
mod identity;
mod link;
mod mknod;
mod open;
mod path;
mod rename;
mod rmdir;
mod scratch;
mod stat;

use std::ops::ControlFlow;

use crate::registry::generated::Sysnr::*;
use anyhow::Result;
use tracing::{debug, debug_span};

use crate::tracee::{
    SyscallResult,
    registers::{EntryStop, ExitStop},
};

use super::{
    seccomp::is_seccomp_traced_syscall,
    thread::TracedThread,
    work_state::{CurrentSyscall, SyscallSuppression},
};

pub fn syscall_entry_stop(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let span = debug_span!("entry stop", pid = %thread.pid, sysno = %syscall.no);
    let _ = span.enter();

    // TODO: re-enable once registry-based path resolution is wired up incrementally
    // Perform universal decoding
    // if let Ok(decoded) =
    //     crate::registry::GLOBAL_REGISTRY.decode(syscall.no, &syscall.args, &thread.tracee)
    // {
    //     syscall.decoded = decoded;
    // }

    if scratch::scratch_alloc(thread, syscall)?.is_break() {
        return Ok(());
    }

    if !is_seccomp_traced_syscall(syscall.no) {
        return Ok(());
    }

    match syscall.no {
        clone => identity::capture_clone_flags(thread, syscall),
        exit_group => identity::capture_exit_status(thread, syscall),
        setuid | setgid => return suppress(thread, syscall, Ok(0)),
        execve | execveat => {
            let regs = thread.tracee.registers.load::<EntryStop>()?;
            return execve::entry_stop(thread, syscall, &regs);
        }
        chdir => {
            chdir::track_entry(thread, syscall);
            if chdir::virtual_ancestor_entry(thread, syscall)?.is_break() {
                return Ok(());
            }
        }
        fstat => {
            if stat::fstat_synthetic_entry(thread, syscall)?.is_break() {
                return Ok(());
            }
        }
        close => {
            if close::synthetic_entry(thread, syscall)?.is_break() {
                return Ok(());
            }
        }
        #[cfg(target_arch = "x86_64")]
        dup | dup2 | dup3 => {
            if dup::virtualize_entry(thread, syscall)?.is_break() {
                return Ok(());
            }
        }
        #[cfg(target_arch = "aarch64")]
        dup | dup3 => {
            if dup::virtualize_entry(thread, syscall)?.is_break() {
                return Ok(());
            }
        }
        fcntl => {
            if dup::fcntl_entry(thread, syscall)?.is_break() {
                return Ok(());
            }
        }
        #[cfg(target_arch = "x86_64")]
        rename | renameat | renameat2 => return rename::handle_rename(thread, syscall),
        #[cfg(target_arch = "aarch64")]
        renameat | renameat2 => return rename::handle_rename(thread, syscall),
        #[cfg(target_arch = "x86_64")]
        link | linkat => return link::handle_link(thread, syscall),
        #[cfg(target_arch = "aarch64")]
        linkat => return link::handle_link(thread, syscall),
        #[cfg(target_arch = "x86_64")]
        mknod | mknodat => {
            if mknod::device_guard(thread, syscall)?.is_break() {
                return Ok(());
            }
        }
        #[cfg(target_arch = "aarch64")]
        mknodat => {
            if mknod::device_guard(thread, syscall)?.is_break() {
                return Ok(());
            }
        }
        _ => {}
    }

    if path::try_path_virtualization(thread, syscall)?.is_break() {
        return Ok(());
    }

    if fd::try_fd_virtualization(thread, syscall)?.is_break() {
        return Ok(());
    }

    match syscall.no {
        #[cfg(target_arch = "x86_64")]
        rmdir => rmdir::handle_rmdir(thread, syscall)?,
        unlinkat if (syscall.args[2] & libc::AT_REMOVEDIR as u64) != 0 => {
            rmdir::handle_rmdir(thread, syscall)?;
        }
        _ => {}
    }

    Ok(())
}

pub fn syscall_exit_stop(thread: &mut TracedThread, mut syscall: CurrentSyscall) -> Result<()> {
    let span = debug_span!("exit stop", pid = %thread.pid, sysno = %syscall.no);
    let _ = span.enter();

    if scratch::mmap_injection(thread, &mut syscall)?.is_break() {
        return Ok(());
    }

    if inject_suppression(thread, &mut syscall)?.is_break() {
        return Ok(());
    }

    if !is_seccomp_traced_syscall(syscall.no) {
        return Ok(());
    }

    match syscall.no {
        execve | execveat => return Ok(()),
        clone => identity::clear_clone_flags(thread),
        uname => return identity::uname_nodename_rewrite(thread, &syscall),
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
        #[cfg(target_arch = "x86_64")]
        dup | dup2 | dup3 => {
            dup::track_exit(thread, &syscall)?;
        }
        #[cfg(target_arch = "aarch64")]
        dup | dup3 => {
            dup::track_exit(thread, &syscall)?;
        }
        fcntl => {
            dup::fcntl_track_exit(thread, &syscall)?;
        }

        #[cfg(target_arch = "x86_64")]
        stat | lstat | fstat | newfstatat | statx => {
            stat::inode_rewrite_exit(thread, &syscall);
        }
        #[cfg(target_arch = "aarch64")]
        fstat | newfstatat | statx => {
            stat::inode_rewrite_exit(thread, &syscall);
        }
        getcwd => {
            if getcwd::try_getcwd_rewrite(thread, &syscall)?.is_break() {
                return Ok(());
            }
        }
        #[cfg(target_arch = "x86_64")]
        readlink | readlinkat => {
            path::readlink_rewrite_exit(thread, &syscall)?;
        }
        #[cfg(target_arch = "aarch64")]
        readlinkat => {
            path::readlink_rewrite_exit(thread, &syscall)?;
        }
        getdents64 => {
            getdents64::try_getdents64_merge(thread)?;
            return Ok(());
        }
        _ => {}
    }

    open::track_exit(thread, &mut syscall);

    Ok(())
}

pub(super) fn suppress(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    result: SyscallResult,
) -> Result<()> {
    let regs = thread.tracee.registers.load::<EntryStop>()?;
    syscall.suppress(result, &regs)?;
    Ok(())
}

fn inject_suppression(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    let Some(SyscallSuppression { inject_result }) = syscall.tracked.suppression.take() else {
        return Ok(ControlFlow::Continue(()));
    };

    if let Err(e) = &inject_result {
        debug!(syscall = %syscall.no, errno = ?e, "Syscall suppressed with error");
    }

    let regs = thread.tracee.registers.load::<ExitStop>()?;
    regs.with(|r| {
        r.result = inject_result;
        r.syscall.nr = syscall.no;
    })?;

    Ok(ControlFlow::Break(()))
}
