mod scratch;

use std::ops::ControlFlow;

use anyhow::Result;
use syscalls::Sysno;
use tracing::{trace, trace_span};

use super::{
    seccomp::is_seccomp_traced_syscall,
    thread::TracedThread,
    work_state::{LastEntryStop, SyscallSuppression},
};
use crate::tracee::{
    SyscallResult,
    registers::{EntryStop, ExitStop},
};

pub fn syscall_entry_stop(thread: &mut TracedThread, syscall: &mut LastEntryStop) -> Result<()> {
    let span = trace_span!("entry stop", sysno = syscall.no.name());
    let _ = span.enter();

    if scratch::scratch_alloc(thread, syscall)?.is_break() {
        return Ok(());
    }

    if !is_seccomp_traced_syscall(syscall.no) {
        return Ok(());
    }

    if syscall.no == Sysno::clone {
        thread.work.pending_clone_flags = Some(syscall.args[0]);
        trace!(flags = syscall.args[0], "Captured clone flags at entry");
    }

    if syscall.no == Sysno::exit_group {
        thread.work.pending_exit_group_status = Some(syscall.args[0] as i32);
        trace!(
            status = syscall.args[0],
            "Captured exit_group status at entry"
        );
    }

    if syscall.no == Sysno::setgid || syscall.no == Sysno::setuid {
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(Ok(0), &regs)?;
        return Ok(());
    }

    if syscall.no == Sysno::execve || syscall.no == Sysno::execveat {
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        return thread.handle_execve_entry_stop(syscall, &regs);
    }

    thread.try_chdir_tracking(syscall);

    if thread.try_fstat_synthetic(syscall)?.is_break() {
        return Ok(());
    }

    if thread.try_chdir_virtual_ancestor(syscall)?.is_break() {
        return Ok(());
    }

    if thread.try_mknod_device_guard(syscall)?.is_break() {
        return Ok(());
    }

    if thread.try_path_virtualization(syscall)?.is_break() {
        return Ok(());
    }

    if thread.try_fd_virtualization(syscall)?.is_break() {
        return Ok(());
    }

    if thread.try_rename(syscall)?.is_break() {
        return Ok(());
    }

    if thread.try_link(syscall)?.is_break() {
        return Ok(());
    }

    if thread.try_rmdir(syscall)?.is_break() {
        return Ok(());
    }

    if thread.try_dup_virtualization(syscall)?.is_break() {
        return Ok(());
    }

    if thread.try_fcntl_dup(syscall)?.is_break() {
        return Ok(());
    }

    if thread.try_close_synthetic(syscall)?.is_break() {
        return Ok(());
    }

    Ok(())
}

pub fn syscall_exit_stop(
    thread: &mut TracedThread,
    mut syscall: LastEntryStop,
    ret: SyscallResult,
) -> Result<()> {
    let span = trace_span!("exit stop", sysno = syscall.no.name());
    let _ = span.enter();

    if scratch::mmap_injection(thread, &mut syscall, ret)?.is_break() {
        return Ok(());
    }

    if suppression_injection(thread, &mut syscall)?.is_break() {
        return Ok(());
    }

    if !is_seccomp_traced_syscall(syscall.no) {
        return Ok(());
    }

    if syscall.no == Sysno::execve || syscall.no == Sysno::execveat {
        return Ok(());
    }

    if syscall.no == Sysno::clone {
        thread.work.pending_clone_flags = None;
    }

    thread.try_open_path_tracking(&mut syscall, ret);

    if thread.try_getcwd_rewrite(&syscall, ret)?.is_break() {
        return Ok(());
    }

    if thread.try_getdents64_merge(&syscall)?.is_break() {
        return Ok(());
    }

    thread.try_chdir_exit(&mut syscall, ret);
    thread.try_close_cleanup(&syscall, ret);
    thread.try_close_range_cleanup(&mut syscall, ret)?;
    thread.try_dup_tracking(&syscall, ret);
    thread.try_stat_inode_rewrite(&syscall, ret);
    thread.try_fcntl_dup_tracking(&syscall, ret);
    thread.try_uname_nodename_rewrite(&syscall, ret)?;

    Ok(())
}

fn suppression_injection(
    thread: &mut TracedThread,
    syscall: &mut LastEntryStop,
) -> Result<ControlFlow<()>> {
    let Some(SyscallSuppression { injected_result }) = syscall.pending_suppression.take() else {
        return Ok(ControlFlow::Continue(()));
    };

    let regs = thread.tracee.registers.load::<ExitStop>()?;
    regs.with(|r| {
        r.result = injected_result;
        r.syscall.set_sysno(syscall.no);
    })?;

    Ok(ControlFlow::Break(()))
}
