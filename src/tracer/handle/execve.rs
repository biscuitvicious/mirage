use std::collections::{HashMap, HashSet};

use anyhow::{Result, anyhow, bail};
use nix::{errno::Errno, unistd::Pid};
use syscalls::Sysno::*;
use tracing::{debug, info, info_span, warn};
use util::ffi::{CStringResultExt, TryToCString};

use crate::tracee::registers::{EntryStop, Registers};

use crate::tracer::{
    ThreadAction,
    elf::read_elf_interp,
    memory::pack::CommandInvocationPacker,
    thread::TracedThread,
    vfs::{FsOp, Symlinks, map_to_nix_errno},
    work_state::MmapInjection,
};

pub fn entry_stop(
    thread: &TracedThread,
    syscall: &mut crate::tracer::work_state::LastEntryStop,
    entry_regs: &Registers<EntryStop>,
) -> Result<()> {
    let span = info_span!("execve entry stop", pid = %thread.pid);
    let _enter = span.enter();

    let is_execveat = syscall.no == execveat;
    let path_idx = if is_execveat { 1 } else { 0 };
    let argv_idx = if is_execveat { 2 } else { 1 };
    let envp_idx = if is_execveat { 3 } else { 2 };

    let command_path_ptr = entry_regs.syscall.args[path_idx];
    let argv_ptr = entry_regs.syscall.args[argv_idx];
    let envp_ptr = entry_regs.syscall.args[envp_idx];

    let command_path = thread.tracee.memory.read_string(command_path_ptr)?;
    info!(%command_path, is_execveat, "Original execve/execveat command path");

    if is_execveat && command_path.is_empty() {
        let flags = entry_regs.syscall.args[4] as u32;
        if flags & libc::AT_EMPTY_PATH as u32 != 0 {
            info!("execveat with AT_EMPTY_PATH — passthrough (fd-based exec)");
            return Ok(());
        }
    }

    let cwd = thread.env.borrow().cwd.clone();
    let resolved_command_path = match thread.vfs.resolve(
        std::path::Path::new(&command_path),
        FsOp::Read,
        Symlinks::Follow,
        &cwd,
    ) {
        Ok(p) => p,
        Err(e) => {
            let errno = map_to_nix_errno(&e);
            debug!(
                ?command_path,
                ?errno,
                "Failed to resolve execve/execveat path"
            );
            syscall.suppress(Err(errno), entry_regs)?;
            return Ok(());
        }
    };
    info!(
        ?resolved_command_path,
        "Resolved execve/execveat command path"
    );

    if resolved_command_path.suppress_syscall {
        info!("execve/execveat path suppressed by VFS (virtual ancestor/directory)");
        syscall.suppress(Err(Errno::EACCES), entry_regs)?;
        return Ok(());
    }

    let host_binary_path = &resolved_command_path.host_path;

    let needs_interp_rewrite = if resolved_command_path.is_mount_transformed {
        if let Some(interp_path) = read_elf_interp(host_binary_path)? {
            info!(?interp_path, "Found PT_INTERP in virtualized ELF binary");

            let resolved_interp = thread.vfs.resolve(
                std::path::Path::new(&interp_path),
                FsOp::Read,
                Symlinks::Follow,
                &cwd,
            );

            match resolved_interp {
                Ok(interp_res) => {
                    if interp_res.is_mount_transformed {
                        info!(
                            guest_interp = %interp_path,
                            host_interp = %interp_res.host_path.display(),
                            "Interpreter is virtualized, rewriting execve/execveat"
                        );
                        Some((
                            interp_res.host_path.to_string_lossy().to_string(),
                            interp_path,
                            command_path,
                        ))
                    } else {
                        info!(
                            "Interpreter exists on host, transparently available, no rewrite needed"
                        );
                        None
                    }
                }
                Err(_) => {
                    info!("Interpreter not found, letting execve/execveat fail naturally");
                    None
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    if let Some((loader_host_path, loader_guest_path, original_binary_guest_path)) =
        needs_interp_rewrite
    {
        let original_argv = thread.tracee.memory.read_string_array(argv_ptr)?;
        let original_envp = thread.tracee.memory.read_string_array(envp_ptr)?;

        info!(
            ?original_argv,
            ?original_envp,
            "Original execve/execveat arguments"
        );

        let mut new_argv = vec![loader_guest_path.clone(), original_binary_guest_path];
        new_argv.extend(original_argv.iter().skip(1).cloned());

        info!(
            ?loader_guest_path,
            ?new_argv,
            "Rewriting execve/execveat for loader"
        );

        let packer = CommandInvocationPacker::new(loader_host_path, new_argv, original_envp)?;

        let required_size = packer.required_size();
        let alloc = super::scratch::allocate_scratch_memory(thread, syscall, required_size)?;

        let packed = packer.pack_into(alloc.addr(), thread.tracee.memory)?;

        entry_regs.with(|regs| {
            if is_execveat {
                regs.syscall.args[0] = libc::AT_FDCWD as u64;
                regs.syscall.args[1] = packed.cmd_addr;
                regs.syscall.args[2] = packed.args_table_addr;
                regs.syscall.args[3] = packed.env_table_addr;
                regs.syscall.args[4] = 0;
            } else {
                regs.syscall.args[0] = packed.cmd_addr;
                regs.syscall.args[1] = packed.args_table_addr;
                regs.syscall.args[2] = packed.env_table_addr;
            }
        })?;

        info!("execve/execveat rewritten to use virtualized loader");
    } else {
        let cstr = host_binary_path.try_to_c_string().nix()?;

        let alloc =
            super::scratch::allocate_scratch_memory(thread, syscall, cstr.count_bytes() + 1)?;

        thread.tracee.memory.write_cstring(&alloc, &cstr)?;

        if is_execveat {
            entry_regs.with(|regs| {
                regs.syscall.args[0] = libc::AT_FDCWD as u64;
                regs.syscall.args[1] = *alloc;
            })?;
        } else {
            entry_regs.with(|regs| regs.syscall.args[0] = *alloc)?;
        }

        info!("execve/execveat path rewritten (no loader needed)");
    }

    Ok(())
}

pub fn exec_event_stop(
    thread: &mut TracedThread,
    threads: &mut HashMap<Pid, TracedThread>,
) -> Result<ThreadAction> {
    info!("Exec event stop triggered, resetting process state");

    let mut env = thread.env.borrow_mut();
    env.scratch_area = None;
    env.pending_scratch_area = None;

    if thread.work.pending_mmap_injection.is_some() {
        warn!(
            "Exec event stop triggered, but pending_mmap_injection is still set: {:?}",
            thread.work.pending_mmap_injection
        );
    }

    thread.work.pending_mmap_injection = Some(MmapInjection::Required);

    let syscall = thread.work.last_entry_stop.as_mut().ok_or_else(|| {
        anyhow!("PTRACE_EVENT_EXEC triggered without a preceding execve() entry stop")
    })?;

    if syscall.no != execve && syscall.no != execveat {
        bail!(
            "PTRACE_EVENT_EXEC triggered, but last recorded syscall was {:?}",
            syscall.no
        );
    }

    syscall.reset();

    let sibling_pids: HashSet<Pid> = threads
        .iter()
        .filter(|(_, c)| c.tgid == thread.tgid && c.pid != thread.pid)
        .map(|(pid, _)| *pid)
        .collect();

    info!(
        tgid = ?thread.tgid,
        pid = ?thread.pid,
        ?sibling_pids,
        "Removing now defunkt sibling threads at exec event stop"
    );

    threads.retain(|pid, _| !sibling_pids.contains(pid));

    thread.vfs.close_readdir_sessions_for_tgid(thread.tgid);

    Ok(ThreadAction::Resume)
}
