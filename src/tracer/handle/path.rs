use std::{
    ffi::OsStr,
    fs,
    os::unix::ffi::OsStrExt,
    path::{Component, Path, PathBuf},
    str,
};

use anyhow::{Result, anyhow, bail};
use nix::errno::Errno;
use tracing::{Level, debug, info, warn};

use unicat::ffi::{CStringResultExt, TryToCRope, TryToCString};
use util::err::IntoNixErrno;

use crate::{
    registry::{
        ffi::{stat, statx},
        types::SyscallDef,
    },
    tracee::registers::{EntryStop, ExitStop, Registers},
};

use crate::registry::{ArgKind, Direction, SyscallPath, SyscallPaths};

use crate::tracer::{
    handle::auto_resolve::{AutoResolvePath, PathArgPolicy},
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

    let base = match dirfd {
        Some(libc::AT_FDCWD) | None => thread.env.cwd(),
        Some(fd) => fd::resolve_fd(thread, fd as u64)?,
    };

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
            && let Some(Ok(pid)) = pid_os.to_str().map(str::parse::<i32>)
            && pid == thread.pid.as_raw()
            && let Some(Component::Normal(fd_str)) = fd_comp
            && fd_str == "fd"
            && let Some(Component::Normal(fd_os)) = components.next()
            && let Some(Ok(fd)) = fd_os.to_str().map(str::parse::<u64>)
        {
            // If it's a synthetic Mirage FD, we MUST resolve it to a guest path.
            let files = thread.env.files.lock();
            if files.synthetic_fds.contains(&fd) {
                let mut resolved_fd_path = files
                    .fd_paths
                    .get(&fd)
                    .cloned()
                    .expect("synthetic_fds must always be present in fd_paths");
                drop(files);

                resolved_fd_path.extend(components);

                debug!(
                    ?path,
                    ?resolved_fd_path,
                    "Resolved synthetic /proc/self/fd path"
                );
                return Ok(vfs::normalize_path(resolved_fd_path));
            }

            // If it's a real host FD, we MUST NOT resolve it to a path string
            // for syscalls that support proc fd links (like linkat). We return
            // the proc fd path as-is, and the VFS resolution will handle it.
            debug!(?path, "Preserving /proc/self/fd proc fd link");
            return Ok(path.to_path_buf());
        }
        return Ok(vfs::normalize_path(path));
    }

    if path.is_empty() {
        return Ok(base);
    }

    Ok(vfs::normalize_path(base.join(path)))
}

pub fn try_path_virtualization(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> anyhow::Result<std::ops::ControlFlow<()>> {
    let Some(mut policy) = AutoResolvePath::of(syscall.nr) else {
        return Ok(std::ops::ControlFlow::Continue(()));
    };

    debug!(syscall = %syscall.nr, "try_path_virtualization: policy={:?}", policy);

    let def = match crate::registry::GLOBAL_REGISTRY.lookup(syscall.nr) {
        Some(d) => d,
        None => return Ok(std::ops::ControlFlow::Continue(())),
    };

    let Some(intent_override) = get_intent_override(thread, syscall, &policy, def)? else {
        return Ok(std::ops::ControlFlow::Break(()));
    };
    if let Some(intent) = intent_override {
        policy = policy.with_intent(intent);
    }

    if let Some(links) = get_links_override(syscall.nr, def, &syscall.args) {
        policy = policy.with_links(links);
    }

    let Some(paths) = super::try_read_paths_entry(thread, syscall)? else {
        return Ok(std::ops::ControlFlow::Break(()));
    };

    debug!(syscall = %syscall.nr, "try_path_virtualization: paths={:?}", paths);

    match (paths, policy) {
        (SyscallPaths::Single(path), AutoResolvePath::Single(p)) => {
            auto_resolve_path_arg(thread, syscall, path, p, def)?;
        }
        (SyscallPaths::SourceTarget { dst, .. }, AutoResolvePath::Single(p)) => {
            // For syscalls like symlink/symlinkat, the "src" is a literal string payload
            // while the "dst" is the actual host path to be resolved. We apply the single
            // configured policy to the destination path.
            auto_resolve_path_arg(thread, syscall, dst, p, def)?;
        }
        (SyscallPaths::None, _) => {}
        (paths, policy) => {
            warn!(
                "Policy mismatch for {}: Policy was {:?}, but registry found {:?}",
                syscall.nr, policy, paths
            );
        }
    }

    Ok(std::ops::ControlFlow::Continue(()))
}

/// Returns `Ok(None)` if reading guest memory (e.g. `openat2`'s `open_how`)
/// faulted and the syscall was suppressed with `EFAULT`.
fn get_intent_override(
    thread: &TracedThread,
    syscall: &mut CurrentSyscall,
    policy: &AutoResolvePath,
    def: &SyscallDef,
) -> anyhow::Result<Option<Option<Intent>>> {
    if policy.intent() != Some(Intent::Read) {
        return Ok(Some(None));
    }

    let flags = if let Some((idx, _)) = def.flags_arg_find("open_flags") {
        Some(syscall.args[idx])
    } else if let Some((idx, _)) = def.struct_arg_find("open_how") {
        // Linux `openat2(dirfd, path, how, size)` checks `size < 24` (`EINVAL`)
        // before copying `open_how` from userspace.
        if syscall.args[3] < 24 {
            None
        } else {
            let how_ptr = syscall.args[idx];
            let Some(f) = super::try_guest_entry(thread, syscall, |mem| mem.read_word(how_ptr))?
            else {
                return Ok(None);
            };
            Some(f)
        }
    } else {
        None
    };

    Ok(Some(flags.and_then(|f| {
        let write_intent =
            f & (libc::O_WRONLY | libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC) as u64;
        if write_intent != 0 {
            Some(Intent::Write)
        } else {
            None
        }
    })))
}

const NOFOLLOW_COLLECTIONS: &[&str] = &[
    "statx_flags",
    "utimensat_flags",
    "linkat_flags",
    "fchmodat2_flags",
];

fn get_links_override(
    nr: crate::registry::generated::Sysnr,
    def: &SyscallDef,
    args: &[u64; 6],
) -> Option<Links> {
    use crate::registry::generated::Sysnr::*;
    const IN_DONT_FOLLOW: u64 = 0x0200_0000;
    const FAN_MARK_DONT_FOLLOW: u64 = 0x0000_0004;

    match nr {
        inotify_add_watch => {
            return Some(if args[2] & IN_DONT_FOLLOW == 0 {
                Links::Follow
            } else {
                Links::Stop
            });
        }
        fanotify_mark => {
            return Some(if args[1] & FAN_MARK_DONT_FOLLOW == 0 {
                Links::Follow
            } else {
                Links::Stop
            });
        }
        _ => {}
    }

    for &collection in NOFOLLOW_COLLECTIONS {
        if let Some((idx, _)) = def.flags_arg_find(collection) {
            return Some(if args[idx] & libc::AT_SYMLINK_NOFOLLOW as u64 == 0 {
                Links::Follow
            } else {
                Links::Stop
            });
        }
    }
    None
}

#[tracing::instrument(level = Level::DEBUG, skip(thread, syscall, def), err)]
fn auto_resolve_path_arg(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    path_info: SyscallPath,
    policy: PathArgPolicy,
    def: &SyscallDef,
) -> anyhow::Result<()> {
    let (intent, links) = match policy {
        PathArgPolicy::Resolve { intent, links } => (intent, links),
        PathArgPolicy::Ignore => return Ok(()),
    };

    let path_idx = path_info.arg_idx;

    let original_path = match path_info.path {
        Some(p) => p,
        None => {
            debug!(
                syscall = %syscall.nr,
                arg_idx = path_idx,
                "Null path ptr for auto-resolve; skipping injection"
            );

            return Ok(());
        }
    };

    if original_path.as_os_str().is_empty() {
        if syscall.nr == crate::registry::generated::Sysnr::fchmodat2
            && (syscall.args[3] & libc::AT_EMPTY_PATH as u64) != 0
        {
            let _ = fd::enforce_fd_write_policy(thread, syscall, syscall.args[0], Intent::Write)?;
            return Ok(());
        }
        debug!(
            path_idx,
            "Empty path ptr for auto-resolve; skipping injection"
        );

        return Ok(());
    }

    let mut effective_intent = intent;
    if intent == Intent::Read
        && def.is_access()
        && let Some((mode_idx, _)) = def.flags_arg_find("open_mode")
    {
        let mode = syscall.args[mode_idx];
        if (mode & libc::W_OK as u64) != 0 {
            debug!("Using CheckWrite for {} W_OK check", syscall.nr);
            effective_intent = Intent::CheckWrite;
        }
    }

    if effective_intent.is_write() && effective_intent != Intent::CheckWrite {
        syscall.tracked.is_write = true;
    }

    info!(?original_path, "Rewriting path of arg[{}]", path_idx);

    let guest_path = match resolve_guest_path(thread, &original_path, path_info.dirfd) {
        Ok(p) => p,
        Err(e) => {
            debug!(
                ?original_path,
                dirfd = ?path_info.dirfd,
                "Failed to resolve guest path: {}",
                e
            );
            let regs = thread.tracee.registers.load::<EntryStop>()?;
            syscall.suppress(Err(Errno::EBADF), &regs)?;
            return Ok(());
        }
    };

    if def.is_open()
        && super::identity::try_proc_uts_open_entry(thread, syscall, &guest_path, path_idx, def)?
            .is_break()
    {
        return Ok(());
    }

    let is_busy = {
        let vfs = thread.vfs.lock();
        vfs.is_path_mount_point(&guest_path) || vfs.is_ancestor_of_mount(&guest_path)
    };
    if effective_intent == Intent::Delete && is_busy {
        debug!(
            ?guest_path,
            "Blocking delete operation on mount point or ancestor (EBUSY)"
        );
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(Err(Errno::EBUSY), &regs)?;
        return Ok(());
    }

    let cwd = thread.env.cwd();
    let resolved = thread
        .vfs
        .lock()
        .resolve(&guest_path, effective_intent, links, &cwd);

    let resolved = match resolved {
        Ok(r) => r,
        Err(e) => {
            debug!(?guest_path, error = ?e, "VFS resolve error, suppressing with errno");
            let regs = thread.tracee.registers.load::<EntryStop>()?;
            syscall.suppress(Err(e.into_nix()), &regs)?;
            return Ok(());
        }
    };

    if effective_intent == Intent::CheckWrite {
        let (mode_idx, _) = def
            .flags_arg_find("open_mode")
            .expect("CheckWrite intent requires open_mode flags in registry");
        let mode = syscall.args[mode_idx] as i32;

        if (mode & !0x7) != 0 {
            debug!(
                ?mode,
                "faccessat called with invalid mode bits, suppressing with EINVAL"
            );
            let regs = thread.tracee.registers.load::<EntryStop>()?;
            syscall.suppress(Err(Errno::EINVAL), &regs)?;
            return Ok(());
        }

        let flags = def
            .flags_arg_find("faccessat_flags")
            .map(|(i, _)| syscall.args[i] as i32)
            .unwrap_or(0);

        let c_path = resolved.host_path.try_to_cstring().nix()?;

        let result = unsafe { libc::faccessat(libc::AT_FDCWD, c_path.as_ptr(), mode, flags) };
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        if result == 0 {
            syscall.suppress(Ok(0), &regs)?;
        } else {
            syscall.suppress(Err(Errno::last()), &regs)?;
        }
        return Ok(());
    }

    // Apply planned mutations (Copy-Up, Whiteout, etc.)
    thread.vfs.lock().commit(&resolved.mutations)?;

    info!(syscall = %syscall.nr, ?resolved, "Path resolved and committed");

    if resolved.suppress_syscall {
        let regs = thread.tracee.registers.load::<EntryStop>()?;

        if def.is_stat() {
            synthesize_stat_data(thread, syscall, &guest_path, &resolved, &regs, def)?;
            return Ok(());
        }

        if def.is_open() {
            let mut files = thread.env.files.lock();
            let new_fd = (3..)
                .find(|&fd| !files.fd_paths.contains_key(&(fd as u64)))
                .unwrap_or(3) as u64;

            debug!(guest_path = ?guest_path, new_fd = new_fd, "Allocating synthetic FD for virtual directory");

            files.fd_paths.insert(new_fd, guest_path.clone());
            files.synthetic_fds.insert(new_fd);
            drop(files);

            syscall.suppress(Ok(new_fd), &regs)?;
            return Ok(());
        }

        {
            use crate::registry::generated::Sysnr::*;
            match syscall.nr {
                getxattr | lgetxattr => {
                    syscall.suppress(Err(Errno::ENODATA), &regs)?;
                    return Ok(());
                }
                listxattr | llistxattr => {
                    syscall.suppress(Ok(0), &regs)?;
                    return Ok(());
                }
                setxattr | lsetxattr | removexattr | lremovexattr | inotify_add_watch
                | fanotify_mark => {
                    syscall.suppress(Err(Errno::EOPNOTSUPP), &regs)?;
                    return Ok(());
                }
                statfs => {
                    let is_ro = !thread.vfs.lock().has_writable_mount_below(&guest_path);
                    super::stat::write_synthetic_statfs_entry(
                        thread,
                        syscall,
                        syscall.args[1],
                        is_ro,
                    )?;
                    return Ok(());
                }
                _ => {}
            }
        }

        if (intent == Intent::Mkdir || def.name == "chdir") && resolved.is_virtual {
            let mut fs = thread.env.fs.lock();
            fs.cwd = resolved.guest_path.clone();
            fs.cwd_dirty = true;
            drop(fs);
            info!(guest_path = ?resolved.guest_path, "Virtual: Updating CWD for virtual ancestor");
        }

        info!(?original_path, "Path suppressed by auto-resolve");
        syscall.suppress(Ok(0), &regs)?;
    } else {
        let is_virtualized = resolved.is_mount_transformed;

        if is_virtualized || resolved.host_path != original_path {
            let crope = resolved.host_path.try_to_crope().nix()?;

            let allocation = super::scratch::allocate_scratch_memory(thread, syscall, crope.len())?;

            thread.tracee.memory.write_rope(&allocation, crope)?;

            let regs = thread.tracee.registers.load::<EntryStop>()?;
            regs.with(|r| r.syscall.args[path_idx] = *allocation)?;

            syscall.tracked.path_rewrites.push(PathRewrite {
                arg_idx: path_idx,
                original_guest_path: original_path.clone(),
                resolved_guest_path: guest_path.clone(),
                host_path: resolved.host_path.clone(),
                scratch_address: *allocation,
                is_virtualized,
            });

            debug!(
                syscall = %syscall.nr,
                resolved_path = ?resolved.host_path,
                address = %util::fmt::Hex(*allocation),
                "Path at args[{}] auto-rewritten",
                path_idx
            );
        }

        if def.is_chown() {
            if !resolved.is_virtual && fs::symlink_metadata(&resolved.host_path).is_err() {
                // Let it proceed to kernel for ENOENT
            } else {
                debug!(
                    syscall = %syscall.nr,
                    ?guest_path,
                    "Mocking ownership change in rootless mode"
                );
                let regs = thread.tracee.registers.load::<EntryStop>()?;
                syscall.suppress(Ok(0), &regs)?;
                return Ok(());
            }
        }

        if syscall.nr == crate::registry::generated::Sysnr::statfs {
            syscall.tracked.statfs_is_ro = thread
                .vfs
                .lock()
                .is_read_only(&guest_path, &cwd)
                .unwrap_or(false);
        }

        if def.creates_path_fd() {
            syscall.tracked.open_guest_path = Some(resolved.guest_path.clone());
        }
    }
    Ok(())
}

#[tracing::instrument(level = Level::DEBUG, skip(thread, syscall, entry_regs, def), err)]
fn synthesize_stat_data(
    thread: &TracedThread,
    syscall: &mut CurrentSyscall,
    guest_path: &PathBuf,
    resolved_path: &vfs::ResolutionResult,
    entry_regs: &Registers<EntryStop>,
    def: &SyscallDef,
) -> anyhow::Result<()> {
    let (stat_buf_ptr_arg_idx, _) = def
        .args
        .iter()
        .enumerate()
        .find(|(_, arg)| {
            if let ArgKind::StructPtr {
                direction: Direction::Out,
                struct_name,
            } = &arg.kind
            {
                matches!(*struct_name, "stat" | "statx" | "stat64")
            } else {
                false
            }
        })
        .ok_or_else(|| anyhow!("Stat syscall must have an output stat struct in registry"))?;

    let stat_buf_ptr = entry_regs.syscall.args[stat_buf_ptr_arg_idx];
    if stat_buf_ptr != 0 {
        let ino = vfs::VFS::virtual_dir_inode(guest_path);

        let mode = if resolved_path.is_virtual {
            if thread
                .vfs
                .lock()
                .has_writable_mount_below(&PathBuf::from(guest_path))
            {
                0o40777u32
            } else {
                0o40555u32
            }
        } else {
            0o40755u32
        };

        let write_res = match def.args[stat_buf_ptr_arg_idx].kind {
            ArgKind::StructPtr {
                struct_name: "statx",
                ..
            } => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();

                let timestamp = crate::registry::ffi::statx_timestamp {
                    tv_sec: now.as_secs() as i64,
                    tv_nsec: now.subsec_nanos(),
                    __reserved: 0,
                };

                let stx = statx {
                    stx_mask: 0x07FF, // Basic stats
                    stx_blksize: 4096,
                    stx_nlink: 2,
                    stx_mode: mode as u16,
                    stx_ino: ino,
                    stx_size: 4096,
                    stx_blocks: 8,
                    stx_atime: timestamp,
                    stx_btime: timestamp,
                    stx_ctime: timestamp,
                    stx_mtime: timestamp,
                    ..Default::default()
                };

                thread
                    .tracee
                    .memory
                    .write_bytes(stat_buf_ptr, stx.as_bytes())
            }
            ArgKind::StructPtr {
                struct_name: "stat",
                ..
            } => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();

                let st = stat {
                    st_dev: 0, // Mocked
                    st_ino: ino,
                    st_nlink: 2,
                    st_mode: mode,
                    st_size: 4096,
                    st_blksize: 4096,
                    st_blocks: 8,
                    st_atime: now.as_secs(),
                    st_atime_nsec: now.subsec_nanos() as u64,
                    st_mtime: now.as_secs(),
                    st_mtime_nsec: now.subsec_nanos() as u64,
                    st_ctime: now.as_secs(),
                    st_ctime_nsec: now.subsec_nanos() as u64,
                    ..Default::default()
                };

                thread
                    .tracee
                    .memory
                    .write_bytes(stat_buf_ptr, st.as_bytes())
            }
            _ => bail!(
                "Unsupported stat struct for synthesize: {:?}",
                def.args[stat_buf_ptr_arg_idx].kind
            ),
        };

        match write_res {
            Ok(()) => {}
            Err(Errno::EFAULT) => {
                debug!(
                    syscall = %syscall.nr,
                    stat_buf_ptr = %util::fmt::Hex(stat_buf_ptr),
                    "Guest stat buffer fault at entry, suppressing syscall with EFAULT"
                );
                syscall.suppress(Err(Errno::EFAULT), entry_regs)?;
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        }

        debug!(
            stat_buf_ptr = %util::fmt::Hex(stat_buf_ptr),
            ino,
            mode = %format_args!("{:o}", mode),
            "Injected fake stat for virtual directory"
        );
    }

    syscall.suppress(Ok(0), entry_regs)?;

    Ok(())
}

#[tracing::instrument(level = Level::DEBUG, skip(thread, syscall), err)]
pub fn readlink_rewrite_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) -> Result<()> {
    let Ok(len) = syscall.result else {
        return Ok(());
    };

    let len = len as usize;
    if len == 0 {
        return Ok(());
    }

    let def = crate::registry::GLOBAL_REGISTRY
        .lookup(syscall.nr)
        .ok_or_else(|| anyhow!("Missing syscall def for {}", syscall.nr))?;

    let (buf_idx, _) = def
        .args
        .iter()
        .enumerate()
        .find(|(_, arg)| {
            matches!(
                arg.kind,
                ArgKind::Buffer {
                    direction: Direction::Out,
                    ..
                }
            )
        })
        .ok_or_else(|| anyhow!("readlink syscall must have output buffer in registry"))?;
    let buf_ptr = syscall.args[buf_idx];

    let Some(host_path_bytes) =
        super::try_guest_exit(thread, syscall, |mem| mem.read_bytes(buf_ptr, len))?
    else {
        return Ok(());
    };

    debug!(
        target = ?Path::new(OsStr::from_bytes(&host_path_bytes)),
        "READLINK: Original target from host"
    );

    // Symlink payloads are guest-namespace strings (symlink/symlinkat passes
    // the payload verbatim) and are returned unchanged. The only exception:
    // /proc magic links (/proc/self/fd/N, cwd, exe, root) are resolved by the
    // kernel to HOST paths — synthesize those from tracked guest state
    // instead of backwards-resolving.
    let Some(guest_path) = proc_magic_link_guest_path(thread, syscall) else {
        return Ok(());
    };
    let guest_bytes = guest_path.as_os_str().as_bytes();

    if guest_bytes != host_path_bytes {
        // Find the bufsiz argument index
        let bufsiz_idx = def
            .args
            .iter()
            .find_map(|arg| {
                if let ArgKind::Buffer {
                    len_arg_idx: Some(idx),
                    ..
                } = arg.kind
                {
                    Some(idx)
                } else {
                    None
                }
            })
            .unwrap_or(2); // Fallback to 2 for readlink

        let buf_size = syscall.args[bufsiz_idx] as usize;
        let write_len = std::cmp::min(guest_bytes.len(), buf_size);

        if super::try_guest_exit(thread, syscall, |mem| {
            mem.write_bytes(buf_ptr, &guest_bytes[..write_len])
        })?
        .is_none()
        {
            return Ok(());
        }

        let regs = thread.tracee.registers.load::<ExitStop>()?;
        regs.with(|r| r.result = Ok(write_len as u64))?;

        debug!(
            guest_target = ?Path::new(OsStr::from_bytes(&guest_bytes[..write_len])),
            write_len,
            "READLINK: Rewrote target in result"
        );
    }

    Ok(())
}

/// If the readlink'd path is a `/proc` magic link seen by the tracee
/// (`/proc/self/...` or `/proc/<own-pid>/...`), synthesize the guest target
/// from tracked state: fd table, cwd, exe path. Returns `None` for regular
/// symlinks (payload returned verbatim) and for genuinely virtualized
/// `/proc` paths (a real mount redirecting `/proc` content to different host
/// storage means the returned bytes are a genuine guest payload, not a
/// kernel magic link).
///
/// Note: an *identity* mount over `/proc` (used to explicitly allowlist
/// passthrough, as the gauntlet harness does) still has `host_path ==
/// guest_path` — that's transparent, not redirection, so it's still treated
/// as a real magic link here.
///
/// `/proc/<other-pid>/...` cannot be synthesized (fd tables are per-process)
/// and falls back to the kernel's verbatim result.
fn proc_magic_link_guest_path(
    thread: &mut TracedThread,
    syscall: &CurrentSyscall,
) -> Option<PathBuf> {
    let rewrite = syscall
        .tracked
        .path_rewrites
        .iter()
        .find(|r| r.arg_idx == 0 || r.arg_idx == 1);

    let guest_path = match rewrite {
        // Redirected to different host storage — a genuine mount, not a
        // transparent /proc magic link.
        Some(r) if r.host_path != r.resolved_guest_path => return None,
        Some(r) => r.resolved_guest_path.clone(),
        None => {
            let path_info = crate::registry::GLOBAL_REGISTRY
                .paths(syscall.nr, &syscall.args, &thread.tracee)
                .ok()
                .and_then(|p| p.source_or_single())?;
            resolve_guest_path(thread, path_info.path?, path_info.dirfd).ok()?
        }
    };

    let after_proc = guest_path.as_os_str().as_bytes().strip_prefix(b"/proc/")?;
    let slash = after_proc.iter().position(|&b| b == b'/')?;
    let who = &after_proc[..slash];
    let rest = &after_proc[slash + 1..];
    if who != b"self" && !super::proc_fd::is_pid_bytes(who, thread.pid) {
        return None;
    }

    if rest == b"cwd" {
        Some(thread.env.cwd())
    } else if rest == b"root" {
        Some(PathBuf::from("/"))
    } else if rest == b"exe" {
        thread.env.mm.lock().exe_guest_path.clone()
    } else if let Some(fd_str) = rest.strip_prefix(b"fd/") {
        str::from_utf8(fd_str)
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .and_then(|fd| thread.env.files.lock().fd_paths.get(&fd).cloned())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::IdentityConfig,
        tracee::thread::TraceeThread,
        tracer::{
            stats::ProgramStats,
            vfs::{AccessMode, Mount, VFS},
        },
    };
    use nix::unistd::Pid;
    use std::path::PathBuf;

    use crate::tracer::shared::Shared;

    fn make_test_thread(mounts: Vec<Mount>) -> (Shared<VFS>, TracedThread) {
        let stats = Shared::new(ProgramStats::default());
        let mut vfs = VFS::new(stats.clone());
        for m in mounts {
            vfs.mount_stack.push_last(m);
        }
        let identity = IdentityConfig::from_host();
        let tracee = TraceeThread::new(Pid::from_raw(1234));
        let shared_vfs = Shared::new(vfs);

        let thread = TracedThread::new(tracee, shared_vfs.clone(), stats, &identity);
        (shared_vfs, thread)
    }

    #[test]
    fn test_resolve_guest_path_cwd_default() -> Result<()> {
        let (_vfs, thread) = make_test_thread(vec![]);
        thread.env.fs.lock().cwd = PathBuf::from("/home/user");

        // Relative path uses cwd as base
        let res = resolve_guest_path(&thread, "foo/bar", None)?;
        assert_eq!(res, PathBuf::from("/home/user/foo/bar"));

        // AT_FDCWD uses cwd as base
        let res = resolve_guest_path(&thread, "foo/bar", Some(libc::AT_FDCWD))?;
        assert_eq!(res, PathBuf::from("/home/user/foo/bar"));

        // Empty relative path returns cwd
        let res = resolve_guest_path(&thread, "", None)?;
        assert_eq!(res, PathBuf::from("/home/user"));

        // Absolute path ignores cwd
        let res = resolve_guest_path(&thread, "/etc/passwd", None)?;
        assert_eq!(res, PathBuf::from("/etc/passwd"));

        Ok(())
    }

    #[test]
    fn test_resolve_guest_path_dirfd_no_double_conversion() -> Result<()> {
        // Setup a bind mount where host_path is /guest_a
        let mount = Mount::Bind {
            mount_point: PathBuf::from("/guest_b"),
            host: PathBuf::from("/guest_a"),
            mode: Some(AccessMode::ReadOnly),
        };
        let (_vfs, thread) = make_test_thread(vec![mount]);

        // Register dirfd 10 pointing to guest path /guest_a/sub
        thread
            .env
            .files
            .lock()
            .fd_paths
            .insert(10, PathBuf::from("/guest_a/sub"));

        // Prior to the fix, mask_host_path("/guest_a/sub") was called on the
        // already-guest path "/guest_a/sub", which stripped host prefix
        // "/guest_a" and returned "/guest_b/sub". With the fix,
        // resolve_guest_path preserves the guest path "/guest_a/sub" directly as base.
        let res = resolve_guest_path(&thread, "file.txt", Some(10))?;
        assert_eq!(res, PathBuf::from("/guest_a/sub/file.txt"));

        // Empty relative path under dirfd 10 returns dirfd guest path directly
        let res = resolve_guest_path(&thread, "", Some(10))?;
        assert_eq!(res, PathBuf::from("/guest_a/sub"));

        Ok(())
    }
}
