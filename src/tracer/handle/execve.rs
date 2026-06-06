use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Result, anyhow, bail};
use nix::{errno::Errno, unistd::Pid};
use tracing::{debug, info, info_span, warn};

use util::{
    err::IntoNixErrno,
    ffi::{CStringResultExt, TryToCString},
    interp::read_elf_interp,
};

use crate::{
    registry::generated::Sysnr::*,
    tracee::registers::{EntryStop, Registers},
    tracer::{
        ThreadAction,
        memory::pack::CommandInvocationPacker,
        thread::TracedThread,
        vfs::{Intent, Links, normalize_path},
        work_state::MmapInjection,
    },
};

use super::proc_fd::{parse_proc_fd_path, read_shebang_via_proc_fd, reify_proc_fd};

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
    let mut final_bin_host_path: Option<PathBuf> = None;
    let mut use_execveat_with_fd: Option<i32> = None;

    let mut iterations = 0;
    const MAX_EXEC_ITERATIONS: usize = 10;

    loop {
        iterations += 1;
        if iterations > MAX_EXEC_ITERATIONS {
            bail!("Too many levels of symbolic links or interpreters");
        }

        let is_proc_fd_link = current_cmd_guest.starts_with("/proc/")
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
            if is_proc_fd_link {
                if let Some(fd) = parse_proc_fd_path(&host_path, thread.pid) {
                    // Check for shebang before using the FD bypass. The
                    // kernel's internal shebang resolution loads the
                    // interpreter from the HOST filesystem, bypassing VFS.
                    // For scripts we must fall through to reify_proc_fd
                    // so our shebang handler can resolve the interpreter
                    // through the jail's VFS.
                    let has_shebang = read_shebang_via_proc_fd(&host_path, thread.pid)?.is_some();
                    if !has_shebang {
                        info!(
                            ?current_cmd_guest,
                            ?host_path,
                            fd,
                            "Proc fd link detected: extracting FD for execveat bypass"
                        );
                        use_execveat_with_fd = Some(fd);
                        break;
                    }

                    info!(
                        ?current_cmd_guest,
                        ?host_path,
                        fd,
                        "Proc fd link has shebang, reifying instead of FD bypass"
                    );
                } else {
                    info!(
                        ?current_cmd_guest,
                        ?host_path,
                        "Reifying proc fd link for execve (no usable FD)"
                    );
                }
                current_cmd_guest = reify_proc_fd(thread, &host_path)?;
                final_bin_guest_path = current_cmd_guest.clone();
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

        if let Some(shebang) = read_shebang_via_proc_fd(&host_path, thread.pid)? {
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
                        final_bin_host_path = Some(host_path);
                        break;
                    } else {
                        info!(
                            "Interpreter exists on host, transparently available, no rewrite needed"
                        );
                        final_bin_host_path = Some(host_path);
                        final_bin_guest_path = current_cmd_guest.clone();
                        break;
                    }
                }
                Err(_) => {
                    info!("Interpreter not found, letting execve/execveat fail naturally");
                    final_bin_host_path = Some(host_path);
                    final_bin_guest_path = current_cmd_guest.clone();
                    break;
                }
            }
        }

        final_bin_host_path = Some(host_path);
        final_bin_guest_path = current_cmd_guest.clone();
        break;
    }

    // Handle proc fd links via execveat(fd, "", AT_EMPTY_PATH) on Android.
    // This bypasses SELinux restrictions on /proc/self/fd/N paths and
    // works for memfds that don't exist on any filesystem path.
    if let Some(fd_num) = use_execveat_with_fd {
        let packer = CommandInvocationPacker::new("".to_string(), current_argv, original_envp)?;
        let required_size = packer.required_size();
        let alloc = super::scratch::allocate_scratch_memory(thread, syscall, required_size)?;
        let packed = packer.pack_into(alloc.addr(), thread.tracee.memory)?;

        info!(fd_num, "Rewriting execve to execveat with AT_EMPTY_PATH");

        entry_regs.with(|regs| {
            regs.syscall.nr = execveat;
            regs.syscall.args[0] = fd_num as u64;
            regs.syscall.args[1] = packed.cmd_addr;
            regs.syscall.args[2] = packed.args_table_addr;
            regs.syscall.args[3] = packed.env_table_addr;
            regs.syscall.args[4] = libc::AT_EMPTY_PATH as u64;
        })?;

        return Ok(());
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
        let final_bin_host_path = final_bin_host_path
            .expect("final_bin_host_path must be set unless the FD bypass path was taken");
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

        info!(
            ?final_bin_host_path,
            is_execveat, "Rewriting path for direct host execution"
        );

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
