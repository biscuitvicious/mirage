use std::{
    collections::hash_map::DefaultHasher,
    fs,
    hash::{Hash, Hasher},
    path::{Component, Path, PathBuf},
};

use crate::registry::generated::Sysnr::*;
use anyhow::{Result, bail};
use nix::errno::Errno;
use tracing::{debug, info};

use util::{
    err::IntoNixErrno,
    ffi::{CStringResultExt, TryToCString},
};

use crate::tracee::registers::{EntryStop, ExitStop, Registers};

use crate::tracer::{
    handle::auto_resolve::AutoResolvePath,
    thread::TracedThread,
    vfs::{self, Intent, Links},
    work_state::{CurrentSyscall, PathRewrite},
};

use super::fd;

pub fn resolve_guest_path(
    thread: &TracedThread,
    path: impl AsRef<Path>,
    dirfd: Option<i32>,
) -> Result<PathBuf> {
    let path = path.as_ref();

    let path = if path.is_absolute()
        && let Ok(relative) = path.strip_prefix("/proc/self")
    {
        let mut proc_path = PathBuf::from("/proc");
        proc_path.push(thread.pid.as_raw().to_string());
        proc_path.push(relative);
        proc_path
    } else {
        path.to_path_buf()
    };

    let base = match dirfd {
        Some(libc::AT_FDCWD) | None => thread.env.borrow().cwd.clone(),
        Some(fd) => fd::resolve_fd(thread, fd as u64)?,
    };

    if path.is_absolute() {
        if !path.starts_with("/proc/") {
            return Ok(vfs::normalize_path(path));
        }

        let mut components = path.components();
        let _root = components.next(); // /
        let _proc = components.next(); // proc
        let pid_comp = components.next(); // <pid>
        let fd_comp = components.next(); // fd
        if let Some(Component::Normal(pid_os)) = pid_comp
            && let Ok(pid) = pid_os.to_string_lossy().parse::<i32>()
            && pid == thread.pid.as_raw()
            && let Some(Component::Normal(fd_str)) = fd_comp
            && fd_str == "fd"
            && let Some(Component::Normal(fd_os)) = components.next()
            && let Ok(fd) = fd_os.to_string_lossy().parse::<u64>()
        {
            // If it's a synthetic Mirage FD, we MUST resolve it to a guest path.
            if thread.env.borrow().synthetic_fds.contains(&fd) {
                let mut resolved_fd_path = fd::resolve_fd(thread, fd)?;
                for comp in components {
                    resolved_fd_path.push(comp);
                }
                debug!(
                    ?path,
                    ?resolved_fd_path,
                    "Resolved synthetic /proc/self/fd path"
                );
                return Ok(vfs::normalize_path(resolved_fd_path));
            }

            // If it's a real host FD, we MUST NOT resolve it to a path string
            // for syscalls that support magic links (like linkat). We return
            // the magic path as-is, and the VFS resolution will handle it.
            debug!(?path, "Preserving real /proc/self/fd magic link");
            return Ok(path.to_path_buf());
        }
        return Ok(vfs::normalize_path(path));
    }

    if path.as_os_str().is_empty() {
        return Ok(base);
    }

    Ok(vfs::normalize_path(base.join(path)))
}

pub fn try_path_virtualization(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> anyhow::Result<std::ops::ControlFlow<()>> {
    let Some(mut auto_resolve) = AutoResolvePath::of(syscall.no) else {
        return Ok(std::ops::ControlFlow::Continue(()));
    };

    if let Some(intent) = get_intent_override(thread, syscall, &auto_resolve)? {
        auto_resolve.intent = intent;
    }

    if let Some(symlinks) = get_links_override(syscall) {
        auto_resolve.links = symlinks;
    }

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    auto_resolve_path_arg(thread, syscall, auto_resolve, &regs)?;
    Ok(std::ops::ControlFlow::Continue(()))
}

fn get_intent_override(
    thread: &TracedThread,
    syscall: &CurrentSyscall,
    auto_resolve: &AutoResolvePath,
) -> nix::Result<Option<Intent>> {
    if auto_resolve.intent != Intent::Read {
        return Ok(None);
    }

    let flags = if syscall.no == openat2 {
        let how_ptr = syscall.args[2];
        Some(thread.tracee.memory.read_word(how_ptr)?)
    } else {
        let flags_arg_at = match syscall.no {
            openat => Some(2),
            #[cfg(target_arch = "x86_64")]
            open => Some(1),
            _ => None,
        };

        flags_arg_at.map(|i| syscall.args[i])
    };

    Ok(flags.and_then(|f| {
        let write_intent =
            f & (libc::O_WRONLY | libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC) as u64;
        if write_intent != 0 {
            Some(Intent::Write)
        } else {
            None
        }
    }))
}

pub fn get_links_override(syscall: &CurrentSyscall) -> Option<Links> {
    let flags_arg_at = match syscall.no {
        #[cfg(target_arch = "aarch64")]
        newfstatat => Some(3),
        #[cfg(target_arch = "x86_64")]
        newfstatat => Some(3),
        statx => Some(2),
        utimensat => Some(3),
        _ => None,
    };

    flags_arg_at.map(|i| {
        if (syscall.args[i] & libc::AT_SYMLINK_NOFOLLOW as u64) == 0 {
            Links::Follow
        } else {
            Links::Stay
        }
    })
}

#[allow(dead_code)]
fn auto_resolve_path_arg_new(
    thread: &TracedThread,
    syscall: &mut CurrentSyscall,
    path_idx: usize,
    dirfd: Option<i32>,
    intent: Intent,
    links: Links,
    regs: &Registers<EntryStop>,
) -> anyhow::Result<()> {
    let original_path = if let crate::registry::DecodedArg::Path(p) = &syscall.decoded[path_idx] {
        p.clone()
    } else {
        return Ok(());
    };

    info!(
        ?original_path,
        ?intent,
        ?links,
        "Auto-resolving path via registry"
    );

    let guest_path = match resolve_guest_path(thread, &original_path, dirfd) {
        Ok(p) => p,
        Err(e) => {
            debug!(
                ?original_path,
                ?dirfd,
                "Failed to resolve guest path: {}",
                e
            );
            syscall.suppress(Err(Errno::EBADF), regs)?;
            return Ok(());
        }
    };

    if intent == Intent::Delete
        && (thread.vfs.is_path_mount_point(&guest_path)
            || thread.vfs.is_ancestor_of_mount(&guest_path))
    {
        debug!(
            ?guest_path,
            "Blocking delete operation on mount point or ancestor (EBUSY)"
        );
        syscall.suppress(Err(Errno::EBUSY), regs)?;
        return Ok(());
    }

    let resolved = thread
        .vfs
        .resolve(&guest_path, intent, links, &thread.env.borrow().cwd);

    let resolved = match resolved {
        Ok(r) => r,
        Err(e) => {
            debug!(?guest_path, error = ?e, "VFS resolve error, suppressing with errno");
            syscall.suppress(Err(e.into_nix()), regs)?;
            return Ok(());
        }
    };

    if intent == Intent::CheckWrite {
        #[cfg(target_arch = "x86_64")]
        let mode = if syscall.no == access {
            syscall.args[1]
        } else {
            syscall.args[2]
        } as i32;
        #[cfg(target_arch = "aarch64")]
        let mode = syscall.args[2] as i32;

        if (mode & !0x7) != 0 {
            debug!(
                ?mode,
                "faccessat called with invalid mode bits, suppressing with EINVAL"
            );
            syscall.suppress(Err(Errno::EINVAL), regs)?;
            return Ok(());
        }

        #[cfg(target_arch = "x86_64")]
        let flags = if syscall.no == faccessat || syscall.no == faccessat2 {
            syscall.args[3] as i32
        } else {
            0
        };
        #[cfg(target_arch = "aarch64")]
        let flags = if syscall.no == faccessat || syscall.no == faccessat2 {
            syscall.args[3] as i32
        } else {
            0
        };

        let c_path = resolved.host_path.try_to_c_string().nix()?;

        let result = unsafe { libc::faccessat(libc::AT_FDCWD, c_path.as_ptr(), mode, flags) };
        if result == 0 {
            syscall.suppress(Ok(0), regs)?;
        } else {
            syscall.suppress(Err(Errno::last()), regs)?;
        }
        return Ok(());
    }

    // Apply planned mutations (Copy-Up, Whiteout, etc.)
    thread.vfs.commit(&resolved.mutations)?;

    info!(syscall = %syscall.no, ?resolved, "Path resolved and committed (Registry)");

    if resolved.suppress_syscall {
        #[cfg(target_arch = "x86_64")]
        let is_stat = matches!(syscall.no, stat | lstat | fstat | newfstatat | statx);
        #[cfg(target_arch = "aarch64")]
        let is_stat = matches!(syscall.no, fstat | newfstatat | statx);

        if is_stat {
            synthesize_stat_data(thread, syscall, &guest_path, &resolved, regs)?;
            return Ok(());
        }

        #[cfg(target_arch = "x86_64")]
        let is_open = matches!(syscall.no, open | openat | openat2);
        #[cfg(target_arch = "aarch64")]
        let is_open = matches!(syscall.no, openat | openat2);

        if is_open {
            let mut env = thread.env.borrow_mut();
            let new_fd = (3..)
                .find(|&fd| !env.fd_paths.contains_key(&(fd as u64)))
                .unwrap_or(3) as u64;

            debug!(guest_path = ?guest_path, new_fd = new_fd, "Allocating synthetic FD for virtual directory");

            env.fd_paths.insert(new_fd, guest_path.clone());
            env.synthetic_fds.insert(new_fd);
            drop(env);

            syscall.suppress(Ok(new_fd), regs)?;
            return Ok(());
        }

        #[cfg(target_arch = "x86_64")]
        let is_mkdir = syscall.no == mkdir;
        #[cfg(target_arch = "aarch64")]
        let is_mkdir = syscall.no == mkdirat;

        if (is_mkdir || syscall.no == chdir) && resolved.is_virtual {
            let mut env = thread.env.borrow_mut();
            env.cwd = resolved.guest_path.clone();
            env.cwd_dirty = true;
            drop(env);
            info!(guest_path = ?resolved.guest_path, "Virtual: Updating CWD for virtual ancestor");
        }

        info!(?original_path, "Path suppressed by registry auto-resolve");
        syscall.suppress(Ok(0), regs)?;
    } else {
        let is_virtualized = resolved.is_mount_transformed;

        if is_virtualized || resolved.host_path != original_path {
            let cstr = resolved.host_path.try_to_c_string().nix()?;

            let allocation =
                super::scratch::allocate_scratch_memory(thread, syscall, cstr.count_bytes() + 1)?;

            thread.tracee.memory.write_cstring(&allocation, &cstr)?;
            regs.with(|r| r.syscall.args[path_idx] = *allocation)?;

            syscall.tracked.path_rewrite = Some(PathRewrite {
                arg_idx: path_idx,
                original_guest_path: original_path.clone(),
                resolved_guest_path: guest_path.clone(),
                host_path: resolved.host_path.clone(),
                scratch_address: *allocation,
                is_virtualized,
            });

            debug!(
                syscall = %syscall.no,
                resolved_path = ?resolved.host_path,
                address = %util::fmt::Hex(*allocation),
                "Path at args[{}] auto-rewritten (Registry)",
                path_idx
            );
        }

        let is_chown = match syscall.no {
            fchownat => true,
            #[cfg(target_arch = "x86_64")]
            chown | lchown => true,
            _ => false,
        };

        if is_chown {
            if !resolved.is_virtual && fs::symlink_metadata(&resolved.host_path).is_err() {
                // Let it proceed to kernel for ENOENT
            } else {
                debug!(
                    syscall = %syscall.no,
                    ?guest_path,
                    "Mocking ownership change in rootless mode"
                );
                syscall.suppress(Ok(0), regs)?;
                return Ok(());
            }
        }

        #[cfg(target_arch = "aarch64")]
        let relevant = syscall.no == openat || syscall.no == openat2;

        #[cfg(target_arch = "x86_64")]
        let relevant = syscall.no == open || syscall.no == openat || syscall.no == openat2;

        if relevant {
            syscall.tracked.open_guest_path = Some(resolved.guest_path.clone());
        }
    }
    Ok(())
}

#[tracing::instrument(level = tracing::Level::DEBUG, skip(thread, syscall, regs))]
fn auto_resolve_path_arg(
    thread: &TracedThread,
    syscall: &mut CurrentSyscall,
    mut auto_resolve: AutoResolvePath,
    regs: &Registers<EntryStop>,
) -> anyhow::Result<()> {
    let path_ptr = regs.syscall.args[auto_resolve.path];
    if path_ptr == 0 {
        debug!(
            auto_resolve.path,
            "Null path ptr for auto-resolve; skipping injection"
        );

        return Ok(());
    }

    let original_path = thread.tracee.memory.read_string(path_ptr)?;
    if original_path.is_empty() {
        debug!(
            auto_resolve.path,
            "Empty path ptr for auto-resolve; skipping injection"
        );

        return Ok(());
    }

    #[cfg(target_arch = "x86_64")]
    let is_faccessat = syscall.no == faccessat || syscall.no == faccessat2 || syscall.no == access;
    #[cfg(target_arch = "aarch64")]
    let is_faccessat = syscall.no == faccessat || syscall.no == faccessat2;

    if is_faccessat {
        #[cfg(target_arch = "x86_64")]
        let mode = if syscall.no == access {
            regs.syscall.args[1]
        } else {
            regs.syscall.args[2]
        };
        #[cfg(target_arch = "aarch64")]
        let mode = regs.syscall.args[2];
        if (mode & libc::W_OK as u64) != 0 {
            debug!("Using CheckWrite for {} W_OK check", syscall.no);
            auto_resolve.intent = Intent::CheckWrite;
        }
    }

    info!(
        ?original_path,
        "Rewriting path of arg[{}]", auto_resolve.path
    );

    let dirfd = auto_resolve.dirfd.map(|idx| regs.syscall.args[idx] as i32);

    let guest_path = match resolve_guest_path(thread, &original_path, dirfd) {
        Ok(p) => p,
        Err(e) => {
            debug!(
                ?original_path,
                ?dirfd,
                "Failed to resolve guest path: {}",
                e
            );
            syscall.suppress(Err(Errno::EBADF), regs)?;
            return Ok(());
        }
    };

    if auto_resolve.intent == Intent::Delete
        && (thread.vfs.is_path_mount_point(&guest_path)
            || thread.vfs.is_ancestor_of_mount(&guest_path))
    {
        debug!(
            ?guest_path,
            "Blocking delete operation on mount point or ancestor (EBUSY)"
        );
        syscall.suppress(Err(Errno::EBUSY), regs)?;
        return Ok(());
    }

    let resolved = thread.vfs.resolve(
        &guest_path,
        auto_resolve.intent,
        auto_resolve.links,
        &thread.env.borrow().cwd,
    );

    let resolved = match resolved {
        Ok(r) => r,
        Err(e) => {
            debug!(?guest_path, error = ?e, "VFS resolve error, suppressing with errno");
            syscall.suppress(Err(e.into_nix()), regs)?;
            return Ok(());
        }
    };

    if auto_resolve.intent == Intent::CheckWrite {
        #[cfg(target_arch = "x86_64")]
        let mode = if syscall.no == access {
            regs.syscall.args[1]
        } else {
            regs.syscall.args[2]
        } as i32;
        #[cfg(target_arch = "aarch64")]
        let mode = regs.syscall.args[2] as i32;

        if (mode & !0x7) != 0 {
            debug!(
                ?mode,
                "faccessat called with invalid mode bits, suppressing with EINVAL"
            );
            syscall.suppress(Err(Errno::EINVAL), regs)?;
            return Ok(());
        }

        #[cfg(target_arch = "x86_64")]
        let flags = if syscall.no == faccessat || syscall.no == faccessat2 {
            regs.syscall.args[3] as i32
        } else {
            0
        };
        #[cfg(target_arch = "aarch64")]
        let flags = if syscall.no == faccessat || syscall.no == faccessat2 {
            regs.syscall.args[3] as i32
        } else {
            0
        };

        let c_path = resolved.host_path.try_to_c_string().nix()?;

        let result = unsafe { libc::faccessat(libc::AT_FDCWD, c_path.as_ptr(), mode, flags) };
        if result == 0 {
            syscall.suppress(Ok(0), regs)?;
        } else {
            syscall.suppress(Err(Errno::last()), regs)?;
        }
        return Ok(());
    }

    // Apply planned mutations (Copy-Up, Whiteout, etc.)
    thread.vfs.commit(&resolved.mutations)?;

    info!(syscall = %syscall.no, ?resolved, "Path resolved and committed");

    if resolved.suppress_syscall {
        #[cfg(target_arch = "x86_64")]
        let is_stat = matches!(syscall.no, stat | lstat | fstat | newfstatat | statx);
        #[cfg(target_arch = "aarch64")]
        let is_stat = matches!(syscall.no, fstat | newfstatat | statx);

        if is_stat {
            synthesize_stat_data(thread, syscall, &guest_path, &resolved, regs)?;
            return Ok(());
        }

        #[cfg(target_arch = "x86_64")]
        let is_open = matches!(syscall.no, open | openat | openat2);
        #[cfg(target_arch = "aarch64")]
        let is_open = matches!(syscall.no, openat | openat2);

        if is_open {
            let mut env = thread.env.borrow_mut();
            let new_fd = (3..)
                .find(|&fd| !env.fd_paths.contains_key(&(fd as u64)))
                .unwrap_or(3) as u64;

            debug!(guest_path = ?guest_path, new_fd = new_fd, "Allocating synthetic FD for virtual directory");

            env.fd_paths.insert(new_fd, guest_path.clone());
            env.synthetic_fds.insert(new_fd);
            drop(env);

            syscall.suppress(Ok(new_fd), regs)?;
            return Ok(());
        }

        #[cfg(target_arch = "x86_64")]
        let is_mkdir = syscall.no == mkdir;
        #[cfg(target_arch = "aarch64")]
        let is_mkdir = syscall.no == mkdirat;

        if (is_mkdir || syscall.no == chdir) && resolved.is_virtual {
            let mut env = thread.env.borrow_mut();
            env.cwd = resolved.guest_path.clone();
            env.cwd_dirty = true;
            drop(env);
            info!(guest_path = ?resolved.guest_path, "Virtual: Updating CWD for virtual ancestor");
        }

        info!(?original_path, "Path suppressed by auto-resolve");
        syscall.suppress(Ok(0), regs)?;
    } else {
        let is_virtualized = resolved.is_mount_transformed;

        if is_virtualized || resolved.host_path != original_path {
            let cstr = resolved.host_path.try_to_c_string().nix()?;

            let allocation =
                super::scratch::allocate_scratch_memory(thread, syscall, cstr.count_bytes() + 1)?;

            thread.tracee.memory.write_cstring(&allocation, &cstr)?;
            regs.with(|r| r.syscall.args[auto_resolve.path] = *allocation)?;

            syscall.tracked.path_rewrite = Some(PathRewrite {
                arg_idx: auto_resolve.path,
                original_guest_path: original_path.clone().into(),
                resolved_guest_path: guest_path.clone(),
                host_path: resolved.host_path.clone(),
                scratch_address: *allocation,
                is_virtualized,
            });

            debug!(
                syscall = %syscall.no,
                resolved_path = ?resolved.host_path,
                address = %util::fmt::Hex(*allocation),
                "Path at args[{}] auto-rewritten",
                auto_resolve.path
            );
        }

        let is_chown = match syscall.no {
            fchownat => true,
            #[cfg(target_arch = "x86_64")]
            chown | lchown => true,
            _ => false,
        };

        if is_chown {
            if !resolved.is_virtual && fs::symlink_metadata(&resolved.host_path).is_err() {
                // Let it proceed to kernel for ENOENT
            } else {
                debug!(
                    syscall = %syscall.no,
                    ?guest_path,
                    "Mocking ownership change in rootless mode"
                );
                syscall.suppress(Ok(0), regs)?;
                return Ok(());
            }
        }

        #[cfg(target_arch = "aarch64")]
        let relevant = syscall.no == openat || syscall.no == openat2;

        #[cfg(target_arch = "x86_64")]
        let relevant = syscall.no == open || syscall.no == openat || syscall.no == openat2;

        if relevant {
            syscall.tracked.open_guest_path = Some(resolved.guest_path.clone());
        }
    }
    Ok(())
}

#[tracing::instrument(level = tracing::Level::DEBUG, skip(thread, syscall, entry_regs))]
fn synthesize_stat_data(
    thread: &TracedThread,
    syscall: &mut CurrentSyscall,
    guest_path: &PathBuf,
    resolved_path: &vfs::ResolutionResult,
    entry_regs: &Registers<EntryStop>,
) -> anyhow::Result<()> {
    let stat_buf_ptr_arg_idx = match syscall.no {
        statx => 4,
        #[cfg(target_arch = "x86_64")]
        newfstatat => 2,
        #[cfg(target_arch = "x86_64")]
        stat | lstat | fstat => 1,
        #[cfg(target_arch = "aarch64")]
        newfstatat => 2,
        #[cfg(target_arch = "aarch64")]
        fstat => 1,
        _ => bail!("Invalid stat syscall: {}", syscall.no),
    };

    let stat_buf_ptr = entry_regs.syscall.args[stat_buf_ptr_arg_idx];
    if stat_buf_ptr != 0 {
        let mut hasher = DefaultHasher::new();
        guest_path.hash(&mut hasher);
        let ino = (hasher.finish() % 0xFFFFFFFFFFFFF) | 0x80000000000;

        let mode = if resolved_path.is_virtual {
            if thread
                .vfs
                .has_writable_mount_below(&PathBuf::from(guest_path))
            {
                0o40777u32
            } else {
                0o40555u32
            }
        } else {
            0o40755u32
        };

        #[cfg(target_arch = "x86_64")]
        let stat_data: Vec<u8> = match syscall.no {
            statx => {
                let mut data = vec![0u8; 256];
                data[0..4].copy_from_slice(&0x07FFu32.to_le_bytes());
                data[4..8].copy_from_slice(&4096u32.to_le_bytes());
                data[16..20].copy_from_slice(&2u32.to_le_bytes());
                data[28..30].copy_from_slice(&(mode as u16).to_le_bytes());
                data[32..40].copy_from_slice(&ino.to_le_bytes());
                data[40..48].copy_from_slice(&4096i64.to_le_bytes());
                data[48..56].copy_from_slice(&8i64.to_le_bytes());

                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                let sec = now.as_secs() as i64;
                let nsec = now.subsec_nanos() as i32;

                for &offset in &[72, 88, 104] {
                    data[offset..offset + 8].copy_from_slice(&sec.to_le_bytes());
                    data[offset + 8..offset + 12].copy_from_slice(&nsec.to_le_bytes());
                }
                data
            }
            stat | lstat | fstat | newfstatat => {
                let mut data = vec![0u8; 144];
                data[8..16].copy_from_slice(&ino.to_le_bytes());
                data[16..24].copy_from_slice(&2u64.to_le_bytes());
                data[24..28].copy_from_slice(&mode.to_le_bytes());
                data[48..56].copy_from_slice(&4096i64.to_le_bytes());
                data[56..64].copy_from_slice(&4096i64.to_le_bytes());
                data[64..72].copy_from_slice(&8i64.to_le_bytes());
                data
            }
            _ => bail!("Invalid stat syscall for x86_64: {}", syscall.no),
        };

        #[cfg(target_arch = "aarch64")]
        let stat_data: Vec<u8> = match syscall.no {
            statx => {
                let mut data = vec![0u8; 256];
                data[0..4].copy_from_slice(&0x07FFu32.to_le_bytes());
                data[4..8].copy_from_slice(&4096u32.to_le_bytes());
                data[16..20].copy_from_slice(&2u32.to_le_bytes());
                data[28..30].copy_from_slice(&(mode as u16).to_le_bytes());
                data[32..40].copy_from_slice(&ino.to_le_bytes());
                data[40..48].copy_from_slice(&4096i64.to_le_bytes());
                data[48..56].copy_from_slice(&8i64.to_le_bytes());

                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                let sec = now.as_secs() as i64;
                let nsec = now.subsec_nanos() as i32;

                for &offset in &[72, 88, 104] {
                    data[offset..offset + 8].copy_from_slice(&sec.to_le_bytes());
                    data[offset + 8..offset + 12].copy_from_slice(&nsec.to_le_bytes());
                }
                data
            }
            newfstatat | fstat => {
                let mut data = vec![0u8; 128];
                data[8..16].copy_from_slice(&ino.to_le_bytes());
                data[16..20].copy_from_slice(&mode.to_le_bytes());
                data[20..24].copy_from_slice(&2u32.to_le_bytes());
                data[48..56].copy_from_slice(&4096i64.to_le_bytes());
                data[56..60].copy_from_slice(&4096u32.to_le_bytes());
                data[64..72].copy_from_slice(&8i64.to_le_bytes());
                data
            }
            _ => bail!("Invalid stat syscall for aarch64: {}", syscall.no),
        };

        thread.tracee.memory.write_bytes(stat_buf_ptr, &stat_data)?;

        debug!(
            stat_buf_ptr = %util::fmt::Hex(stat_buf_ptr),
            ino,
            mode = format!("{:o}", mode),
            "Injected fake stat for virtual directory"
        );
    }

    syscall.suppress(Ok(0), entry_regs)?;

    Ok(())
}

pub fn readlink_rewrite_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    let Ok(len) = syscall.result else {
        return Ok(());
    };

    let len = len as usize;
    if len == 0 {
        return Ok(());
    }

    #[cfg(target_arch = "aarch64")]
    let buf_ptr = syscall.args[2];
    #[cfg(target_arch = "x86_64")]
    let buf_ptr = if syscall.no == readlink {
        syscall.args[1]
    } else {
        syscall.args[2]
    };

    let host_path_bytes = thread.tracee.memory.read_bytes(buf_ptr, len)?;
    let host_path_str = String::from_utf8_lossy(&host_path_bytes);
    let host_path = Path::new(host_path_str.as_ref());

    if !host_path.is_absolute() {
        return Ok(());
    }

    let guest_path = thread.vfs.mask_host_path(host_path);
    let guest_path_str = guest_path.to_string_lossy();
    let guest_bytes = guest_path_str.as_bytes();

    if guest_bytes != host_path_bytes {
        let write_len = std::cmp::min(guest_bytes.len(), len);
        thread
            .tracee
            .memory
            .write_bytes(buf_ptr, &guest_bytes[..write_len])?;

        let regs = thread.tracee.registers.load::<ExitStop>()?;
        regs.with(|r| r.result = Ok(write_len as u64))?;

        debug!(
            ?host_path,
            ?guest_path,
            write_len,
            "READLINK: Masked host path in result"
        );
    }

    Ok(())
}
