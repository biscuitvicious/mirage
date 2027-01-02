use std::{
    collections::{HashMap, HashSet},
    ffi::OsString,
    fs,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
};

use anyhow::{Result, anyhow, bail};
use nix::{errno::Errno, unistd::Pid};
use tracing::{debug, info, info_span, warn};

use unicat::{
    CRope,
    ffi::{CStringResultExt, TryToCRope},
};
use util::{
    err::IntoNixErrno,
    interp::{loader_supports_argv0, parse_shebang_line, read_elf_interp},
};

use crate::{
    registry::generated::Sysnr::*,
    tracee::registers::{EntryStop, Registers},
    tracer::{
        ThreadAction,
        memory::pack::CommandInvocationPacker,
        thread::TracedThread,
        vfs::{Intent, Links, VFS, normalize_path},
        work_state::{CurrentSyscall, MmapInjection},
    },
};

use super::proc_fd::{parse_proc_fd_path, read_shebang_via_proc_fd, reify_proc_fd};

enum ResolvedTarget {
    Suppressed(Errno),
    ExecveatWithFd {
        fd: i32,
        argv: Vec<OsString>,
    },
    VirtualizedLoader {
        loader_host_path: PathBuf,
        loader_guest_path: PathBuf,
        /// Canonical resolved binary path (used for `/proc/self/exe` and as the
        /// target passed to `--argv0`-capable loaders).
        final_bin_guest_path: PathBuf,
        /// Originally invoked guest path before symlink dereference (used as a
        /// fallback binary argument for loaders that lack `--argv0`).
        invoked_guest_path: PathBuf,
        argv: Vec<OsString>,
    },
    Direct {
        final_bin_host_path: PathBuf,
        final_bin_guest_path: PathBuf,
        argv: Vec<OsString>,
    },
}

enum ProcFdResolution {
    BypassWithFd { fd: i32 },
    Reified(PathBuf),
    Suppressed(Errno),
}

fn check_exec_permission(
    thread: &TracedThread,
    host_path: &Path,
) -> std::result::Result<(), Errno> {
    let meta = fs::metadata(host_path).map_err(|e| e.into_nix())?;
    if !meta.is_file() {
        return Err(Errno::EACCES);
    }
    let id = thread.env.identity.lock().clone();
    super::path::evaluate_access_permissions(
        libc::X_OK,
        super::path::LINUX_AT_EACCESS,
        false,
        false,
        meta.mode(),
        meta.uid(),
        meta.gid(),
        &id,
    )
}

fn resolve_proc_fd_link(
    thread: &mut TracedThread,
    host_path: &Path,
    current_cmd_guest: &Path,
) -> Result<ProcFdResolution> {
    if let Some(fd) = parse_proc_fd_path(host_path, thread.pid) {
        // Check for shebang before using the FD bypass. The
        // kernel's internal shebang resolution loads the
        // interpreter from the HOST filesystem, bypassing VFS.
        // For scripts we must fall through to reify_proc_fd
        // so our shebang handler can resolve the interpreter
        // through the jail's VFS.
        let has_shebang = read_shebang_via_proc_fd(host_path, thread.pid)?.is_some();
        if has_shebang {
            info!(
                ?current_cmd_guest,
                ?host_path,
                fd,
                "Proc fd link has shebang, reifying instead of FD bypass"
            );
        } else if let Some(interp_path) = read_elf_interp(host_path)? {
            let cwd = thread.env.cwd();
            let root = thread.env.root();
            let interp_joined =
                super::path::join_guest_path_with_root(Path::new(&interp_path), &cwd, &root);
            let interp_res =
                thread
                    .vfs_view()
                    .resolve(&interp_joined, Intent::Read, Links::Follow, &cwd);
            match interp_res {
                Ok(r) if r.is_mount_transformed => {
                    info!(
                        ?current_cmd_guest,
                        ?host_path,
                        ?interp_path,
                        fd,
                        "Proc fd link has virtualized PT_INTERP, reifying instead of FD bypass"
                    );
                }
                Ok(_) => {
                    info!(
                        ?current_cmd_guest,
                        ?host_path,
                        fd,
                        "Proc fd link detected: extracting FD for execveat bypass"
                    );
                    return Ok(ProcFdResolution::BypassWithFd { fd });
                }
                Err(e) => {
                    let errno = e.into_nix();
                    debug!(
                        ?current_cmd_guest,
                        ?interp_path,
                        ?errno,
                        "Proc fd link PT_INTERP failed VFS lookup, suppressing execve"
                    );
                    return Ok(ProcFdResolution::Suppressed(errno));
                }
            }
        } else {
            info!(
                ?current_cmd_guest,
                ?host_path,
                fd,
                "Proc fd link detected: extracting FD for execveat bypass"
            );
            return Ok(ProcFdResolution::BypassWithFd { fd });
        }
    } else {
        info!(
            ?current_cmd_guest,
            ?host_path,
            "Reifying proc fd link for execve (no usable FD)"
        );
    }

    let reified = reify_proc_fd(thread, host_path)?;
    Ok(ProcFdResolution::Reified(reified))
}

fn resolve_symlink_target(
    host_path: &Path,
    current_cmd_guest: &Path,
    root: &Path,
) -> std::io::Result<PathBuf> {
    let target = fs::read_link(host_path)?;
    let new_cmd_guest = if target.is_absolute() {
        let joined = super::path::join_guest_path_with_root(&target, root, root);
        normalize_path(&joined)
    } else {
        let mut new_prefix = current_cmd_guest
            .parent()
            .unwrap_or(Path::new("/"))
            .to_path_buf();
        new_prefix.push(target);
        let norm = normalize_path(&new_prefix);
        if root != Path::new("/") && !norm.starts_with(root) {
            root.to_path_buf()
        } else {
            norm
        }
    };
    Ok(new_cmd_guest)
}

fn parse_shebang_and_build_argv(
    tracee_pid: Pid,
    host_path: &Path,
    invoked_script_guest: &Path,
    argv: &[OsString],
) -> Result<Option<(PathBuf, Vec<OsString>)>> {
    if let Some(shebang) = read_shebang_via_proc_fd(host_path, tracee_pid)? {
        info!(?shebang, "Found shebang in script");
        let (interp_path, interp_arg) =
            parse_shebang_line(&shebang).ok_or_else(|| anyhow!("empty shebang"))?;

        let mut new_argv = vec![interp_path.clone()];
        new_argv.extend(interp_arg);
        new_argv.push(invoked_script_guest.to_path_buf().into_os_string());
        new_argv.extend(argv.iter().skip(1).cloned());

        return Ok(Some((PathBuf::from(interp_path), new_argv)));
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn resolve_elf_interpreter(
    vfs: &crate::tracer::vfs::VfsView<std::sync::MutexGuard<'_, VFS>>,
    cwd: &Path,
    root: &Path,
    host_path: &Path,
    interp_path: OsString,
    final_bin_guest_path: PathBuf,
    invoked_guest_path: PathBuf,
    argv: Vec<OsString>,
) -> Result<ResolvedTarget> {
    info!(?interp_path, "Found PT_INTERP in ELF binary");

    let interp_joined = super::path::join_guest_path_with_root(Path::new(&interp_path), cwd, root);
    let resolved_interp = vfs.resolve(&interp_joined, Intent::Read, Links::Follow, cwd);

    match resolved_interp {
        Ok(interp_res) => {
            if interp_res.suppress_syscall {
                return Ok(ResolvedTarget::Suppressed(Errno::EACCES));
            }
            if interp_res.is_mount_transformed {
                let interp_file_type = interp_res.file_type;
                let Ok(interp_host) = interp_res.try_into_host_path() else {
                    return Ok(ResolvedTarget::Suppressed(Errno::EACCES));
                };
                if interp_file_type.is_none() {
                    debug!(
                        guest_interp = ?interp_path,
                        host_interp = %interp_host.display(),
                        "Virtualized PT_INTERP does not exist in mount, suppressing with ENOENT"
                    );
                    return Ok(ResolvedTarget::Suppressed(Errno::ENOENT));
                }
                info!(
                    guest_interp = ?interp_path,
                    host_interp = %interp_host.display(),
                    "Interpreter is virtualized, rewriting execve/execveat"
                );
                Ok(ResolvedTarget::VirtualizedLoader {
                    loader_host_path: interp_host,
                    loader_guest_path: PathBuf::from(interp_path),
                    final_bin_guest_path,
                    invoked_guest_path,
                    argv,
                })
            } else {
                info!("Interpreter exists on host, transparently available, no rewrite needed");
                Ok(ResolvedTarget::Direct {
                    final_bin_host_path: host_path.to_path_buf(),
                    final_bin_guest_path,
                    argv,
                })
            }
        }
        Err(e) => {
            let errno = e.into_nix();
            debug!(
                guest_interp = ?interp_path,
                ?errno,
                "PT_INTERP failed VFS lookup, suppressing execve instead of falling back to host"
            );
            Ok(ResolvedTarget::Suppressed(errno))
        }
    }
}

fn resolve_exec_target(
    thread: &mut TracedThread,
    cmd_guest: PathBuf,
    argv: Vec<OsString>,
    nofollow: bool,
) -> Result<ResolvedTarget> {
    let invoked = cmd_guest.clone();
    resolve_exec_target_rec(thread, cmd_guest, invoked, argv, 0, nofollow)
}

fn resolve_exec_target_rec(
    thread: &mut TracedThread,
    current_cmd_guest: PathBuf,
    invoked_guest_path: PathBuf,
    argv: Vec<OsString>,
    iterations: usize,
    nofollow: bool,
) -> Result<ResolvedTarget> {
    const MAX_EXEC_ITERATIONS: usize = 40;
    if iterations >= MAX_EXEC_ITERATIONS {
        debug!(
            ?current_cmd_guest,
            iterations, "Too many levels of symbolic links or interpreters, suppressing with ELOOP"
        );
        return Ok(ResolvedTarget::Suppressed(Errno::ELOOP));
    }

    let cwd = thread.env.cwd();
    let resolved =
        match thread
            .vfs_view()
            .resolve(&current_cmd_guest, Intent::Read, Links::Stop, &cwd)
        {
            Ok(p) => p,
            Err(e) => {
                let errno = e.into_nix();
                debug!(
                    ?current_cmd_guest,
                    ?errno,
                    "Failed to resolve execve/execveat path"
                );
                return Ok(ResolvedTarget::Suppressed(errno));
            }
        };

    if resolved.suppress_syscall {
        info!("execve/execveat path suppressed by VFS (virtual ancestor/directory)");
        return Ok(ResolvedTarget::Suppressed(Errno::EACCES));
    }

    let resolved_file_type = resolved.file_type;
    let resolved_host = match resolved.try_into_host_path_or(libc::EACCES) {
        Ok(hp) => hp,
        Err(e) => return Ok(ResolvedTarget::Suppressed(e.into_nix())),
    };

    if let Some(ft) = resolved_file_type
        && ft.is_symlink()
    {
        if iterations == 0 && nofollow {
            debug!(
                ?current_cmd_guest,
                "execveat AT_SYMLINK_NOFOLLOW hit symlink, suppressing with ELOOP"
            );
            return Ok(ResolvedTarget::Suppressed(Errno::ELOOP));
        }

        let is_proc_fd_link = current_cmd_guest.starts_with("/proc/")
            && current_cmd_guest
                .as_os_str()
                .as_bytes()
                .windows(4)
                .any(|w| w == b"/fd/");

        if is_proc_fd_link {
            match resolve_proc_fd_link(thread, &resolved_host, &current_cmd_guest)? {
                ProcFdResolution::BypassWithFd { fd } => {
                    return Ok(ResolvedTarget::ExecveatWithFd { fd, argv });
                }
                ProcFdResolution::Reified(reified_path) => {
                    return resolve_exec_target_rec(
                        thread,
                        reified_path.clone(),
                        reified_path,
                        argv,
                        iterations + 1,
                        false,
                    );
                }
                ProcFdResolution::Suppressed(errno) => {
                    return Ok(ResolvedTarget::Suppressed(errno));
                }
            }
        }

        let root = thread.env.root();
        let new_cmd_guest = match resolve_symlink_target(&resolved_host, &current_cmd_guest, &root)
        {
            Ok(p) => p,
            Err(e) => return Ok(ResolvedTarget::Suppressed(e.into_nix())),
        };
        return resolve_exec_target_rec(
            thread,
            new_cmd_guest,
            invoked_guest_path,
            argv,
            iterations + 1,
            false,
        );
    }

    if let Some((interp, new_argv)) =
        parse_shebang_and_build_argv(thread.pid, &resolved_host, &invoked_guest_path, &argv)?
    {
        if let Err(errno) = check_exec_permission(thread, &resolved_host) {
            debug!(
                ?current_cmd_guest,
                ?errno,
                "Shebang script lacks execute permission, suppressing execve"
            );
            return Ok(ResolvedTarget::Suppressed(errno));
        }
        let interp_resolved =
            super::path::join_guest_path_with_root(&interp, &cwd, &thread.env.root());
        return resolve_exec_target_rec(
            thread,
            interp_resolved,
            interp,
            new_argv,
            iterations + 1,
            false,
        );
    }

    if let Some(interp_path) = read_elf_interp(&resolved_host)? {
        let cwd = thread.env.cwd();
        let root = thread.env.root();
        let target = resolve_elf_interpreter(
            &thread.vfs_view(),
            &cwd,
            &root,
            &resolved_host,
            interp_path,
            current_cmd_guest,
            invoked_guest_path,
            argv,
        )?;
        if matches!(target, ResolvedTarget::VirtualizedLoader { .. })
            && let Err(errno) = check_exec_permission(thread, &resolved_host)
        {
            debug!(
                host_path = ?resolved_host,
                ?errno,
                "Virtualized ELF target lacks execute permission, suppressing execve"
            );
            return Ok(ResolvedTarget::Suppressed(errno));
        }
        return Ok(target);
    }

    Ok(ResolvedTarget::Direct {
        final_bin_host_path: resolved_host,
        final_bin_guest_path: current_cmd_guest,
        argv,
    })
}

pub fn entry_stop(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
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

    let Some(command_path) =
        super::try_guest_entry(thread, syscall, |mem| mem.read_path(command_path_ptr))?
    else {
        return Ok(());
    };
    info!(
        ?command_path,
        is_execveat, "Original execve/execveat command path"
    );

    let Some(argv) =
        super::try_guest_entry(thread, syscall, |mem| mem.read_os_string_array(argv_ptr))?
    else {
        return Ok(());
    };
    let Some(original_envp) =
        super::try_guest_entry(thread, syscall, |mem| mem.read_os_string_array(envp_ptr))?
    else {
        return Ok(());
    };

    let execveat_flags = if is_execveat {
        entry_regs.syscall.args[4] as u32
    } else {
        0
    };
    let nofollow = is_execveat && (execveat_flags & libc::AT_SYMLINK_NOFOLLOW as u32) != 0;

    let reified_base = thread.work.reified_proc_fds.len();
    syscall.tracked.reified_proc_fd_base = Some(reified_base);

    let mut orig_comm_path: Option<PathBuf> = None;
    let resolved = if is_execveat
        && command_path.as_os_str().is_empty()
        && (execveat_flags & libc::AT_EMPTY_PATH as u32) != 0
    {
        let dirfd = entry_regs.syscall.args[0] as i32;
        if dirfd == libc::AT_FDCWD {
            ResolvedTarget::Suppressed(Errno::EACCES)
        } else if dirfd < 0 {
            ResolvedTarget::Suppressed(Errno::EBADF)
        } else if thread
            .env
            .files
            .lock()
            .synthetic_fds
            .contains(&(dirfd as u64))
        {
            ResolvedTarget::Suppressed(Errno::EACCES)
        } else {
            let proc_fd = PathBuf::from(format!("/proc/{}/fd/{}", thread.pid.as_raw(), dirfd));
            if fs::symlink_metadata(&proc_fd).is_err() {
                ResolvedTarget::Suppressed(Errno::EBADF)
            } else {
                match resolve_proc_fd_link(thread, &proc_fd, &proc_fd)? {
                    ProcFdResolution::BypassWithFd { fd } => {
                        ResolvedTarget::ExecveatWithFd { fd, argv }
                    }
                    ProcFdResolution::Reified(reified_path) => resolve_exec_target_rec(
                        thread,
                        reified_path.clone(),
                        reified_path,
                        argv,
                        0,
                        false,
                    )?,
                    ProcFdResolution::Suppressed(errno) => ResolvedTarget::Suppressed(errno),
                }
            }
        }
    } else {
        let cmd_guest_res = if is_execveat {
            let dirfd = entry_regs.syscall.args[0] as i32;
            super::path::resolve_guest_path(thread, command_path, Some(dirfd))
        } else {
            super::path::resolve_guest_path(thread, command_path, None)
        };
        let cmd_guest = match cmd_guest_res {
            Ok(p) => p,
            Err(errno) => {
                debug!(?errno, "Failed to resolve guest path for execve/execveat");
                syscall.suppress(Err(errno), entry_regs)?;
                return Ok(());
            }
        };
        orig_comm_path = Some(cmd_guest.clone());
        resolve_exec_target(thread, cmd_guest, argv, nofollow)?
    };

    match resolved {
        ResolvedTarget::Suppressed(errno) => {
            thread.work.reified_proc_fds.truncate(reified_base);
            syscall.suppress(Err(errno), entry_regs)?;
        }
        ResolvedTarget::ExecveatWithFd { fd, argv } => {
            // Best-effort: the guest path behind a proc-fd exec is whatever
            // the FD was opened with (tracked at open/dup time).
            let guest_path = thread.env.files.lock().fd_paths.get(&(fd as u64)).cloned();
            syscall.tracked.exec_comm = guest_path
                .as_ref()
                .and_then(|p| p.file_name())
                .map(|s| s.as_bytes().to_vec());
            syscall.tracked.exec_cmdline = Some(crate::tracer::pid_map::encode_cmdline(&argv));
            syscall.tracked.exec_guest_path = guest_path;

            let c_argv = os_strings_to_cropes(&argv)?;
            let c_envp = os_strings_to_cropes(&original_envp)?;
            let packer = CommandInvocationPacker::new(CRope::from_bytes(b""), c_argv, c_envp);
            let required_size = packer.required_size();
            let alloc = super::scratch::allocate_scratch_memory(thread, syscall, required_size)?;
            let packed = packer.pack_into(alloc.addr(), thread.tracee.memory)?;

            info!(fd, "Rewriting execve to execveat with AT_EMPTY_PATH");

            entry_regs.with(|regs| {
                regs.syscall.nr = execveat;
                regs.syscall.args[0] = fd as u64;
                regs.syscall.args[1] = packed.cmd_addr;
                regs.syscall.args[2] = packed.args_table_addr;
                regs.syscall.args[3] = packed.env_table_addr;
                regs.syscall.args[4] = libc::AT_EMPTY_PATH as u64;
            })?;
        }
        ResolvedTarget::VirtualizedLoader {
            loader_host_path,
            loader_guest_path,
            final_bin_guest_path,
            invoked_guest_path,
            argv,
        } => {
            syscall.tracked.exec_guest_path = Some(final_bin_guest_path.clone());
            syscall.tracked.exec_comm = orig_comm_path
                .as_deref()
                .unwrap_or(&invoked_guest_path)
                .file_name()
                .map(|s| s.as_bytes().to_vec());
            syscall.tracked.exec_cmdline = Some(crate::tracer::pid_map::encode_cmdline(&argv));

            let orig_argv0 = argv.first().map(|s| s.as_os_str());
            let use_argv0 = orig_argv0.is_some() && loader_supports_argv0(&loader_host_path);
            let mut c_argv = Vec::with_capacity(argv.len() + if use_argv0 { 3 } else { 1 });
            c_argv.push(loader_guest_path.try_to_crope().nix()?);
            if let Some(a0) = orig_argv0.filter(|_| use_argv0) {
                c_argv.push(CRope::from_bytes(b"--argv0"));
                c_argv.push(a0.try_to_crope().nix()?);
                c_argv.push(final_bin_guest_path.try_to_crope().nix()?);
            } else {
                c_argv.push(invoked_guest_path.try_to_crope().nix()?);
            }
            for arg in argv.iter().skip(1) {
                c_argv.push(arg.try_to_crope().nix()?);
            }

            info!(
                ?loader_host_path,
                ?loader_guest_path,
                ?final_bin_guest_path,
                argc = c_argv.len(),
                "Rewriting execve/execveat for virtualized loader"
            );

            let c_envp = os_strings_to_cropes(&original_envp)?;
            let c_l_host = loader_host_path.try_to_crope().nix()?;

            let packer = CommandInvocationPacker::new(c_l_host, c_argv, c_envp);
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
        }
        ResolvedTarget::Direct {
            final_bin_host_path,
            final_bin_guest_path,
            argv,
        } => {
            syscall.tracked.exec_comm = orig_comm_path
                .as_deref()
                .unwrap_or(&final_bin_guest_path)
                .file_name()
                .map(|s| s.as_bytes().to_vec());
            syscall.tracked.exec_cmdline = Some(crate::tracer::pid_map::encode_cmdline(&argv));
            syscall.tracked.exec_guest_path = Some(final_bin_guest_path);

            let c_cmd = final_bin_host_path.try_to_crope().nix()?;
            let c_argv = os_strings_to_cropes(&argv)?;
            let c_envp = os_strings_to_cropes(&original_envp)?;
            let packer = CommandInvocationPacker::new(c_cmd, c_argv, c_envp);
            let required_size = packer.required_size();
            let alloc_argv =
                super::scratch::allocate_scratch_memory(thread, syscall, required_size)?;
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
    }

    Ok(())
}

fn os_strings_to_cropes(items: &[OsString]) -> nix::Result<Vec<CRope<'_>>> {
    items.iter().map(|s| s.try_to_crope().nix()).collect()
}

pub fn exec_event_stop(
    thread: &mut TracedThread,
    threads: &mut HashMap<Pid, TracedThread>,
) -> Result<ThreadAction> {
    info!("Exec event stop triggered, resetting process state");

    thread.env.reset_mm_for_exec();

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

    // Persist the guest path, virtual comm, and virtual cmdline (must happen
    // before reset() clears tracked state).
    if let Some(exe_path) = syscall.tracked.exec_guest_path.take() {
        thread.env.mm.lock().exe_guest_path = Some(exe_path);
    }
    let exec_comm = syscall.tracked.exec_comm.take();
    let exec_cmdline = syscall.tracked.exec_cmdline.take();

    // Reclaim any reified proc-fd temp files from previous process images while
    // keeping those created for this newly exec'd image alive.
    let reified_base = syscall.tracked.reified_proc_fd_base.take();

    syscall.reset();
    thread.work.pending.aarch64_restart_arg0s.clear();

    if let Some(base) = reified_base {
        let drop_len = base.min(thread.work.reified_proc_fds.len());
        thread.work.reified_proc_fds.drain(..drop_len);
    }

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

    if let Some(pid_map) = &thread.env.pid_map {
        pid_map
            .lock()
            .on_exec(thread.tgid, exec_comm.as_deref(), exec_cmdline);
    }
    super::identity::apply_exec_capabilities(thread);

    // Prune all FDs closed by execve (`O_CLOEXEC` / `FD_CLOEXEC`, reconciled
    // with `/proc/<pid>/fd`) so closed synthetic or real FDs can never shadow
    // newly opened FDs in the exec'd program.
    let pruned_fds = thread.env.files.lock().prune_on_exec(thread.pid);
    if !pruned_fds.is_empty() {
        let mut uts = thread.env.uts.lock();
        for &fd in &pruned_fds {
            uts.close_pending_fd(thread.tgid, fd);
        }
        drop(uts);
        if let Some(pid_map) = &thread.env.pid_map {
            let mut pm = pid_map.lock();
            for fd in pruned_fds {
                pm.close_pending_comm_fd(thread.tgid, fd);
                pm.close_pending_loginuid_fd(thread.tgid, fd);
                pm.close_pending_cgroup_fd(thread.tgid, fd);
            }
        }
    }

    Ok(ThreadAction::Resume)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn test_resolve_symlink_target_absolute() -> Result<()> {
        let temp_dir = TempDir::new()?;
        let target_path = temp_dir.path().join("target");
        fs::File::create(&target_path)?;

        let symlink_path = temp_dir.path().join("link");
        std::os::unix::fs::symlink("/absolute/guest/target", &symlink_path)?;

        let resolved =
            resolve_symlink_target(&symlink_path, &PathBuf::from("/guest/link"), Path::new("/"))?;
        assert_eq!(resolved, PathBuf::from("/absolute/guest/target"));
        let chrooted = resolve_symlink_target(
            &symlink_path,
            &PathBuf::from("/jail/guest/link"),
            Path::new("/jail"),
        )?;
        assert_eq!(chrooted, PathBuf::from("/jail/absolute/guest/target"));

        Ok(())
    }

    #[test]
    fn test_resolve_symlink_target_relative() -> Result<()> {
        let temp_dir = TempDir::new()?;
        let target_path = temp_dir.path().join("target");
        fs::File::create(&target_path)?;

        let symlink_path = temp_dir.path().join("link");
        std::os::unix::fs::symlink("target", &symlink_path)?;

        let resolved =
            resolve_symlink_target(&symlink_path, &PathBuf::from("/guest/link"), Path::new("/"))?;
        assert_eq!(resolved, PathBuf::from("/guest/target"));
        let esc = temp_dir.path().join("esc");
        std::os::unix::fs::symlink("../../outside", &esc)?;
        let clamped =
            resolve_symlink_target(&esc, &PathBuf::from("/jail/link"), Path::new("/jail"))?;
        assert_eq!(clamped, PathBuf::from("/jail"));

        Ok(())
    }

    #[test]
    fn test_parse_shebang_and_build_argv_simple() -> Result<()> {
        let temp_dir = TempDir::new()?;
        let script_path = temp_dir.path().join("script.sh");
        fs::write(&script_path, "#!/bin/sh -x\necho hello\n")?;

        let tracee_pid = Pid::from_raw(1234);
        let current_cmd_guest = Path::new("/guest/script.sh");
        let argv = vec![OsString::from("/guest/script.sh"), OsString::from("hello")];

        let res = parse_shebang_and_build_argv(tracee_pid, &script_path, current_cmd_guest, &argv)?;
        assert!(res.is_some());
        let (interp, new_argv) = res.unwrap();
        assert_eq!(interp, PathBuf::from("/bin/sh"));
        assert_eq!(
            new_argv,
            vec![
                OsString::from("/bin/sh"),
                OsString::from("-x"),
                OsString::from("/guest/script.sh"),
                OsString::from("hello")
            ]
        );

        Ok(())
    }

    #[test]
    fn test_parse_shebang_and_build_argv_no_shebang() -> Result<()> {
        let temp_dir = TempDir::new()?;
        let script_path = temp_dir.path().join("script.sh");
        fs::write(&script_path, "echo hello\n")?;

        let tracee_pid = Pid::from_raw(1234);
        let current_cmd_guest = Path::new("/guest/script.sh");
        let argv = vec![OsString::from("/guest/script.sh"), OsString::from("hello")];

        let res = parse_shebang_and_build_argv(tracee_pid, &script_path, current_cmd_guest, &argv)?;
        assert!(res.is_none());

        Ok(())
    }
}
