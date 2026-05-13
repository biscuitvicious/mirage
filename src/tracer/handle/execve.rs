use std::{
    collections::{HashMap, HashSet},
    fs::{self},
    path::{Path, PathBuf},
};

use crate::registry::generated::Sysnr::*;
use anyhow::{Result, anyhow, bail};
use nix::{errno::Errno, unistd::Pid};
use tempfile::NamedTempFile;
use tracing::{debug, info, info_span, warn};

use crate::tracee::registers::{EntryStop, Registers};

use util::{
    err::IntoNixErrno,
    ffi::{CStringResultExt, TryToCString},
    interp::{read_elf_interp, read_shebang},
};

use crate::tracer::{
    ThreadAction,
    memory::pack::CommandInvocationPacker,
    thread::TracedThread,
    vfs::{Intent, Links, normalize_path},
    work_state::MmapInjection,
};

fn reify_magic_link(thread: &mut TracedThread, magic_path: &Path) -> Result<PathBuf> {
    // Resolve the guest /tmp to find where to create a temp file on the host.
    // We use Write intent to ensure it goes to an upper layer.
    let resolved_guest_tmp = thread.vfs.resolve(
        Path::new("/tmp"),
        Intent::Write,
        Links::Follow,
        Path::new("/"),
    )?;
    thread.vfs.commit(&resolved_guest_tmp.mutations)?;

    let temp_file = NamedTempFile::new_in(resolved_guest_tmp.host_path)?;

    // /proc/<pid>/fd/<n> is a magic symlink to the real file. On Linux,
    // fs::copy works because the kernel serves the open fd. On Android
    // (SELinux), open() on /proc/<pid>/fd/<n> returns EACCES.
    let source_path = match fs::copy(magic_path, temp_file.path()) {
        Ok(_) => magic_path.to_path_buf(),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            // On Android, fall back to reading the symlink target
            let target = fs::read_link(magic_path)
                .map_err(|e| anyhow::anyhow!("Failed to readlink magic link {:?}: {}", magic_path, e))?;
            fs::copy(&target, temp_file.path())?;
            target
        }
        Err(e) => return Err(anyhow::anyhow!("Failed to copy magic link {:?}: {}", magic_path, e)),
    };

    let temp_path = temp_file.into_temp_path();
    let reified_host_path = temp_path.to_path_buf();
    let reified_guest_path = thread.vfs.mask_host_path(&reified_host_path);

    // Track for cleanup
    thread.work.tracked_reified_magic_links.push(temp_path);

    // Ensure it's executable
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&reified_host_path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&reified_host_path, perms)?;
    }

    debug!(
        ?magic_path,
        ?source_path,
        ?reified_guest_path,
        ?reified_host_path,
        "Reified magic link for execution"
    );
    Ok(reified_guest_path)
}



pub fn entry_stop(
    thread: &mut TracedThread,
    syscall: &mut crate::tracer::work_state::CurrentSyscall,
    entry_regs: &Registers<EntryStop>,
) -> Result<()> {
    let span = info_span!("execve entry stop", pid = %thread.pid);
    let _enter = span.enter();

    let is_execveat = syscall.nr == execveat;
    let path_idx = if is_execveat { 1 } else { 0 };
    let argv_idx = if is_execveat { 2 } else { 1 };
    let envp_idx = if is_execveat { 3 } else { 2 };

    let command_path_ptr = entry_regs.syscall.args[path_idx];
    let argv_ptr = entry_regs.syscall.args[argv_idx];
    let envp_ptr = entry_regs.syscall.args[envp_idx];

    let command_path_str = thread.tracee.memory.read_string(command_path_ptr)?;
    info!(%command_path_str, is_execveat, "Original execve/execveat command path");

    let cmd_guest = if is_execveat && command_path_str.is_empty() {
        let flags = entry_regs.syscall.args[4] as u32;
        if flags & libc::AT_EMPTY_PATH as u32 != 0 {
            let dirfd = entry_regs.syscall.args[0] as i32;
            super::path::resolve_guest_path(thread, "", Some(dirfd))?
        } else {
            super::path::resolve_guest_path(thread, &command_path_str, None)?
        }
    } else if is_execveat {
        let dirfd = entry_regs.syscall.args[0] as i32;
        super::path::resolve_guest_path(thread, &command_path_str, Some(dirfd))?
    } else {
        super::path::resolve_guest_path(thread, &command_path_str, None)?
    };

    let mut current_cmd_guest = cmd_guest;
    let mut current_argv = thread.tracee.memory.read_string_array(argv_ptr)?;
    let original_envp = thread.tracee.memory.read_string_array(envp_ptr)?;
    let cwd = thread.env.borrow().cwd.clone();

    let mut loader_host_path: Option<String> = None;
    let mut loader_guest_path: Option<String> = None;
    let mut final_bin_guest_path: PathBuf = current_cmd_guest.clone();
    let final_bin_host_path: PathBuf;

    let mut iterations = 0;
    const MAX_EXEC_ITERATIONS: usize = 10;

    loop {
        iterations += 1;
        if iterations > MAX_EXEC_ITERATIONS {
            bail!("Too many levels of symbolic links or interpreters");
        }

        let is_magic_link = current_cmd_guest.starts_with("/proc/")
            && current_cmd_guest.to_string_lossy().contains("/fd/");

        let res = match thread
            .vfs
            .resolve(&current_cmd_guest, Intent::Read, Links::Remain, &cwd)
        {
            Ok(p) => p,
            Err(e) => {
                let errno = e.into_nix();
                debug!(
                    ?current_cmd_guest,
                    ?errno,
                    "Failed to resolve execve/execveat path"
                );
                syscall.suppress(Err(errno), entry_regs)?;
                return Ok(());
            }
        };

        if res.suppress_syscall {
            info!("execve/execveat path suppressed by VFS (virtual ancestor/directory)");
            syscall.suppress(Err(Errno::EACCES), entry_regs)?;
            return Ok(());
        }

        let host_path = res.host_path;
        let file_type = res.file_type.or_else(|| {
            fs::symlink_metadata(&host_path)
                .ok()
                .map(|m: fs::Metadata| m.file_type())
        });

        if let Some(ft) = file_type
            && ft.is_symlink()
        {
            if is_magic_link {
                current_cmd_guest = reify_magic_link(thread, &host_path)?;
                final_bin_guest_path = current_cmd_guest.clone();

                // Resolution loop continues to check content of reified file
                continue;
            }

            let target = fs::read_link(&host_path)?;
            let new_cmd_guest = if target.is_absolute() {
                normalize_path(&target)
            } else {
                let mut new_prefix = current_cmd_guest
                    .parent()
                    .unwrap_or(Path::new("/"))
                    .to_path_buf();
                new_prefix.push(target);
                normalize_path(&new_prefix)
            };

            final_bin_guest_path = current_cmd_guest.clone();
            current_cmd_guest = new_cmd_guest;

            continue;
        }

        if let Some(shebang) = read_shebang(&host_path)? {
            info!(?shebang, "Found shebang in script");
            let mut parts = shebang.split_whitespace();
            let interp_path: String = parts.next().unwrap().to_string();
            let interp_args: Vec<String> = parts.map(|s: &str| s.to_string()).collect();

            let mut new_argv = vec![interp_path.clone()];
            new_argv.extend(interp_args);
            new_argv.push(current_cmd_guest.to_string_lossy().to_string());
            new_argv.extend(current_argv.iter().skip(1).cloned());
            current_argv = new_argv;
            current_cmd_guest = PathBuf::from(interp_path);
            final_bin_guest_path = current_cmd_guest.clone();
            continue;
        }

        if let Some(interp_path) = read_elf_interp(&host_path)? {
            info!(?interp_path, "Found PT_INTERP in ELF binary");
            let resolved_interp =
                thread
                    .vfs
                    .resolve(Path::new(&interp_path), Intent::Read, Links::Follow, &cwd);

            match resolved_interp {
                Ok(interp_res) => {
                    if interp_res.is_mount_transformed {
                        info!(
                            guest_interp = %interp_path,
                            host_interp = %interp_res.host_path.display(),
                            "Interpreter is virtualized, rewriting execve/execveat"
                        );
                        loader_host_path = Some(interp_res.host_path.to_string_lossy().to_string());
                        loader_guest_path = Some(interp_path);
                        final_bin_host_path = host_path;
                        break;
                    } else {
                        info!(
                            "Interpreter exists on host, transparently available, no rewrite needed"
                        );
                        final_bin_host_path = host_path;
                        final_bin_guest_path = current_cmd_guest;
                        break;
                    }
                }
                Err(_) => {
                    info!("Interpreter not found, letting execve/execveat fail naturally");
                    final_bin_host_path = host_path;
                    final_bin_guest_path = current_cmd_guest;
                    break;
                }
            }
        }

        final_bin_host_path = host_path;
        final_bin_guest_path = current_cmd_guest;
        break;
    }

    if let (Some(l_host), Some(l_guest)) = (loader_host_path, loader_guest_path) {
        // Rewrite using virtualized loader
        let mut final_argv = vec![l_guest];
        final_argv.push(final_bin_guest_path.to_string_lossy().to_string());
        final_argv.extend(current_argv.iter().skip(1).cloned());

        info!(
            ?l_host,
            ?final_argv,
            "Rewriting execve/execveat for virtualized loader"
        );

        let packer = CommandInvocationPacker::new(l_host, final_argv, original_envp)?;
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
    } else {
        let cstr = final_bin_host_path.try_to_cstring().nix()?;
        let alloc =
            super::scratch::allocate_scratch_memory(thread, syscall, cstr.count_bytes() + 1)?;
        thread.tracee.memory.write_cstring(&alloc, &cstr)?;

        let packer = CommandInvocationPacker::new(
            final_bin_host_path.to_string_lossy().to_string(),
            current_argv,
            original_envp,
        )?;
        let required_size = packer.required_size();
        let alloc_argv = super::scratch::allocate_scratch_memory(thread, syscall, required_size)?;
        let packed = packer.pack_into(alloc_argv.addr(), thread.tracee.memory)?;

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

    if thread.work.pending.mmap_injection.is_some() {
        warn!(
            "Exec event stop triggered, but work.tracked.mmap_injection is still set: {:?}",
            thread.work.pending.mmap_injection
        );
    }
    thread.work.pending.mmap_injection = Some(MmapInjection::Required);

    let syscall = thread.work.current_syscall.as_mut().ok_or_else(|| {
        anyhow!("PTRACE_EVENT_EXEC triggered without a preceding execve() entry stop")
    })?;

    if syscall.nr != execve && syscall.nr != execveat {
        bail!(
            "PTRACE_EVENT_EXEC triggered, but last recorded syscall was {:?}",
            syscall.nr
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
