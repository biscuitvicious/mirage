use std::{
    ffi::OsStr,
    fs,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use anyhow::{Result, anyhow, bail};
use nix::errno::Errno;
use tracing::{Level, debug, info, warn};

use unicat::ffi::{CStringResultExt, TryToCRope};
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

use super::{fd, proc_fd};

pub fn resolve_guest_path(
    thread: &TracedThread,
    path: impl AsRef<Path>,
    dirfd: Option<i32>,
) -> nix::Result<PathBuf> {
    let path = path.as_ref();

    if path.as_os_str().is_empty() {
        return Err(Errno::ENOENT);
    }

    if path.as_os_str().as_bytes().len() + 1 > 4096 {
        return Err(Errno::ENAMETOOLONG);
    }

    let base = match dirfd {
        Some(libc::AT_FDCWD) | None => thread.env.cwd(),
        Some(fd) => fd::resolve_fd(thread, fd as u64).map_err(|_| Errno::EBADF)?,
    };

    let trailing_slash = vfs::resolve::has_trailing_slash(path);
    let abs_raw = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    };

    if let Some(proc_fd::SelfProcLink::Fd { fd, rest }) =
        proc_fd::parse_self_proc_link(&abs_raw, thread.pid, thread.tgid)
    {
        let files = thread.env.files.lock();
        if files.synthetic_fds.contains(&fd) {
            let mut resolved_fd_path = files
                .fd_paths
                .get(&fd)
                .cloned()
                .expect("synthetic_fds must always be present in fd_paths");
            drop(files);

            for comp in rest {
                resolved_fd_path.push(comp.as_os_str());
            }
            if trailing_slash && resolved_fd_path != Path::new("/") {
                let mut os = resolved_fd_path.into_os_string();
                os.push("/");
                resolved_fd_path = PathBuf::from(os);
            }

            debug!(
                ?abs_raw,
                ?resolved_fd_path,
                "Resolved synthetic /proc/.../fd path"
            );
            return Ok(resolved_fd_path);
        }

        if !rest.is_empty()
            && let Some(mut tracked_path) = files.fd_paths.get(&fd).cloned()
        {
            drop(files);
            for comp in rest {
                tracked_path.push(comp.as_os_str());
            }
            if trailing_slash && tracked_path != Path::new("/") {
                let mut os = tracked_path.into_os_string();
                os.push("/");
                tracked_path = PathBuf::from(os);
            }
            return Ok(tracked_path);
        }
        drop(files);

        // Preserve bare `/proc/<pid>/fd/<n>` magic links for syscalls like
        // `linkat` / `O_TMPFILE` reification, rewriting `self`/`thread-self`
        // to explicit tracee PID/TID so VFS never resolves them in tracer context.
        if let Some(rewritten) =
            proc_fd::rewrite_proc_self_prefix(&abs_raw, thread.pid, thread.tgid)
        {
            return Ok(rewritten);
        }
        return Ok(abs_raw);
    }

    if let Some(rewritten) = proc_fd::rewrite_proc_self_prefix(&abs_raw, thread.pid, thread.tgid) {
        return Ok(rewritten);
    }

    Ok(abs_raw)
}

/// Portable Linux `O_TMPFILE` mask (`O_DIRECTORY | __O_TMPFILE`).
const O_TMPFILE_MASK: u64 = (libc::O_DIRECTORY as u64) | 0o2000_0000;

/// Parsed `struct open_how` for `openat2(2)`.
#[derive(Clone, Copy, Debug)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Extracted open flags (and optional `open_how` for `openat2`) for the
/// current syscall.
#[derive(Clone, Copy, Debug, Default)]
struct OpenInfo {
    flags: Option<u64>,
    how: Option<OpenHow>,
}

impl OpenInfo {
    fn is_opath(self) -> bool {
        self.flags.is_some_and(|f| (f & libc::O_PATH as u64) != 0)
    }

    fn is_accmode_3(self) -> bool {
        self.flags
            .is_some_and(|f| ((f as i32) & libc::O_ACCMODE) == 3)
    }

    fn is_tmpfile(self) -> bool {
        self.flags
            .is_some_and(|f| (f & O_TMPFILE_MASK) == O_TMPFILE_MASK)
    }

    fn has_creat(self) -> bool {
        self.flags.is_some_and(|f| (f & libc::O_CREAT as u64) != 0)
    }

    fn is_creat_excl(self) -> bool {
        self.flags
            .is_some_and(|f| (f & libc::O_CREAT as u64) != 0 && (f & libc::O_EXCL as u64) != 0)
    }

    fn is_nofollow(self) -> bool {
        self.flags
            .is_some_and(|f| (f & libc::O_NOFOLLOW as u64) != 0)
    }

    fn is_cloexec(self) -> bool {
        self.flags
            .is_some_and(|f| (f & libc::O_CLOEXEC as u64) != 0)
    }

    fn wants_write_open(self) -> bool {
        if self.is_opath() || self.is_accmode_3() {
            return false;
        }
        self.flags.is_some_and(|f| {
            let accmode = (f as i32) & libc::O_ACCMODE;
            accmode == libc::O_WRONLY
                || accmode == libc::O_RDWR
                || (f & (libc::O_CREAT | libc::O_TRUNC) as u64) != 0
                || self.is_tmpfile()
        })
    }

    fn is_dir_incompatible_write_open(self) -> bool {
        if self.is_opath() || self.is_accmode_3() || self.is_tmpfile() {
            return false;
        }
        self.flags.is_some_and(|f| {
            let accmode = (f as i32) & libc::O_ACCMODE;
            accmode == libc::O_WRONLY || accmode == libc::O_RDWR || (f & libc::O_TRUNC as u64) != 0
        })
    }
}

/// Reads open flags (and full 24-byte `open_how` for `openat2`). Returns
/// `Ok(None)` if guest memory faulted and the syscall was suppressed with
/// `EFAULT`.
fn read_open_info(
    thread: &TracedThread,
    syscall: &mut CurrentSyscall,
    def: &SyscallDef,
) -> anyhow::Result<Option<OpenInfo>> {
    if let Some((idx, _)) = def.flags_arg_find("open_flags") {
        Ok(Some(OpenInfo {
            flags: Some(syscall.args[idx]),
            how: None,
        }))
    } else if let Some((idx, _)) = def.struct_arg_find("open_how") {
        // Linux `openat2(dirfd, path, how, size)` checks `size < 24` (`EINVAL`)
        // before copying `open_how` from userspace.
        if syscall.args[3] < 24 {
            Ok(Some(OpenInfo::default()))
        } else {
            let how_ptr = syscall.args[idx];
            let Some(raw) = super::try_guest_entry(thread, syscall, |mem| {
                let mut buf = [0u8; 24];
                mem.read_exact_into(how_ptr, &mut buf)?;
                Ok(buf)
            })?
            else {
                return Ok(None);
            };
            let how = OpenHow {
                flags: u64::from_ne_bytes(raw[0..8].try_into().unwrap()),
                mode: u64::from_ne_bytes(raw[8..16].try_into().unwrap()),
                resolve: u64::from_ne_bytes(raw[16..24].try_into().unwrap()),
            };
            Ok(Some(OpenInfo {
                flags: Some(how.flags),
                how: Some(how),
            }))
        }
    } else {
        Ok(Some(OpenInfo::default()))
    }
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

    let Some(open_info) = read_open_info(thread, syscall, def)? else {
        return Ok(std::ops::ControlFlow::Break(()));
    };

    if policy.intent() == Some(Intent::Read) && open_info.wants_write_open() {
        let next_intent = if open_info.has_creat() {
            Intent::Create
        } else {
            Intent::Write
        };
        policy = policy.with_intent(next_intent);
    }
    if syscall.nr == crate::registry::generated::Sysnr::unlinkat
        && (syscall.args[2] & libc::AT_REMOVEDIR as u64) != 0
    {
        policy = policy.with_intent(Intent::DeleteDir);
    }

    if let Some(links) = get_links_override(syscall.nr, def, &syscall.args, open_info) {
        policy = policy.with_links(links);
    }

    let Some(paths) = super::try_read_paths_entry(thread, syscall)? else {
        return Ok(std::ops::ControlFlow::Break(()));
    };

    debug!(syscall = %syscall.nr, "try_path_virtualization: paths={:?}", paths);

    match (paths, policy) {
        (SyscallPaths::Single(path), AutoResolvePath::Single(p)) => {
            auto_resolve_path_arg(thread, syscall, path, p, def, open_info)?;
        }
        (SyscallPaths::SourceTarget { dst, .. }, AutoResolvePath::Single(p)) => {
            // For syscalls like symlink/symlinkat, the "src" is a literal string payload
            // while the "dst" is the actual host path to be resolved. We apply the single
            // configured policy to the destination path.
            auto_resolve_path_arg(thread, syscall, dst, p, def, open_info)?;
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

const NOFOLLOW_COLLECTIONS: &[&str] = &[
    "statx_flags",
    "utimensat_flags",
    "linkat_flags",
    "fchmodat2_flags",
    "at_flags",
    "faccessat_flags",
];

fn get_links_override(
    nr: crate::registry::generated::Sysnr,
    def: &SyscallDef,
    args: &[u64; 6],
    open_info: OpenInfo,
) -> Option<Links> {
    use crate::registry::generated::Sysnr::*;
    const IN_DONT_FOLLOW: u64 = 0x0200_0000;
    const FAN_MARK_DONT_FOLLOW: u64 = 0x0000_0004;

    if open_info.is_nofollow() {
        return Some(Links::Stop);
    }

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
        name_to_handle_at => {
            return Some(if args[4] & libc::AT_SYMLINK_FOLLOW as u64 != 0 {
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

/// Handles `AT_EMPTY_PATH` empty-string calls for `fchmodat2`, `newfstatat`,
/// `statx`, and `fchownat`.
fn handle_empty_path_at(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    def: &SyscallDef,
) -> anyhow::Result<()> {
    use crate::registry::generated::Sysnr::*;
    let at_empty = libc::AT_EMPTY_PATH as u64;
    match syscall.nr {
        fchmodat2 if (syscall.args[3] & at_empty) != 0 => {
            let fd = syscall.args[0];
            if fd::enforce_fd_write_policy(thread, syscall, fd, Intent::Write)?.is_break() {
                return Ok(());
            }
            let _ = fd::try_redirect_lower_fd_metadata(thread, syscall, fd)?;
        }
        newfstatat if (syscall.args[3] & at_empty) != 0 => {
            handle_empty_path_stat(thread, syscall, def)?;
        }
        statx if (syscall.args[2] & at_empty) != 0 => {
            handle_empty_path_stat(thread, syscall, def)?;
        }
        fchownat if (syscall.args[4] & at_empty) != 0 => {
            let raw_fd = syscall.args[0] as i32;
            if raw_fd == libc::AT_FDCWD {
                let cwd = thread.env.cwd();
                let vfs = thread.vfs.lock();
                if vfs.is_path_mount_point(&cwd) || vfs.is_ancestor_of_mount(&cwd) {
                    drop(vfs);
                    super::suppress(thread, syscall, Err(Errno::EBUSY))?;
                } else if vfs.is_read_only(&cwd, &cwd).unwrap_or(false) {
                    drop(vfs);
                    super::suppress(thread, syscall, Err(Errno::EROFS))?;
                } else {
                    if let Ok(r) = vfs.resolve(&cwd, Intent::Read, Links::Follow, &cwd) {
                        let owner = syscall.args[2] as u32;
                        let group = syscall.args[3] as u32;
                        super::stat::record_virtual_owner_for_host_path(
                            &vfs,
                            &r.host_path,
                            owner,
                            group,
                        );
                    }
                    drop(vfs);
                    super::suppress(thread, syscall, Ok(0))?;
                }
            } else if raw_fd < 0 {
                super::suppress(thread, syscall, Err(Errno::EBADF))?;
            } else {
                let fd = raw_fd as u64;
                if fd::enforce_fd_write_policy(thread, syscall, fd, Intent::Write)?.is_break() {
                    return Ok(());
                }
                let (is_tracked, copied_upper) = {
                    let files = thread.env.files.lock();
                    (
                        files.fd_paths.contains_key(&fd),
                        files.copied_up_host.get(&fd).cloned(),
                    )
                };
                let proc_fd = PathBuf::from(format!("/proc/{}/fd/{}", thread.pid.as_raw(), fd));
                let is_open = is_tracked || fs::symlink_metadata(&proc_fd).is_ok();
                if !is_open {
                    super::suppress(thread, syscall, Err(Errno::EBADF))?;
                } else {
                    let owner = syscall.args[2] as u32;
                    let group = syscall.args[3] as u32;
                    let target_meta = copied_upper
                        .as_deref()
                        .and_then(|p| fs::symlink_metadata(p).ok())
                        .or_else(|| fs::metadata(&proc_fd).ok());
                    if let Some(m) = target_meta {
                        use std::os::unix::fs::MetadataExt;
                        let vfs = thread.vfs.lock();
                        let guest_ino = vfs.get_guest_inode(m.dev(), m.ino());
                        vfs.set_virtual_owner(
                            guest_ino,
                            (owner != u32::MAX).then_some(owner),
                            (group != u32::MAX).then_some(group),
                        );
                    }
                    super::suppress(thread, syscall, Ok(0))?;
                }
            }
        }
        readlinkat => {
            let fd = syscall.args[0];
            if thread.env.files.lock().synthetic_fds.contains(&fd) {
                super::suppress(thread, syscall, Err(Errno::EINVAL))?;
            }
        }
        _ => {
            debug!(syscall = %syscall.nr, "Empty path ptr for auto-resolve; skipping injection");
        }
    }
    Ok(())
}

fn handle_empty_path_stat(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    def: &SyscallDef,
) -> anyhow::Result<()> {
    let fd = syscall.args[0];
    let (is_synthetic, virtual_path, copied_upper) = {
        let files = thread.env.files.lock();
        (
            files.synthetic_fds.contains(&fd),
            files.fd_paths.get(&fd).cloned(),
            files.copied_up_host.get(&fd).cloned(),
        )
    };
    if !is_synthetic {
        if let Some(upper_path) = copied_upper
            && upper_path.symlink_metadata().is_ok()
        {
            let crope = upper_path.try_to_crope().nix()?;
            let alloc = super::scratch::allocate_scratch_memory(thread, syscall, crope.len())?;
            thread.tracee.memory.write_rope(&alloc, crope)?;
            let regs = thread.tracee.registers.load::<EntryStop>()?;
            if syscall.nr == crate::registry::generated::Sysnr::statx {
                regs.with(|r| {
                    r.syscall.args[0] = libc::AT_FDCWD as u64;
                    r.syscall.args[1] = *alloc;
                    r.syscall.args[2] = (r.syscall.args[2] & !(libc::AT_EMPTY_PATH as u64))
                        | (libc::AT_SYMLINK_NOFOLLOW as u64);
                })?;
            } else {
                regs.with(|r| {
                    r.syscall.args[0] = libc::AT_FDCWD as u64;
                    r.syscall.args[1] = *alloc;
                    r.syscall.args[3] = (r.syscall.args[3] & !(libc::AT_EMPTY_PATH as u64))
                        | (libc::AT_SYMLINK_NOFOLLOW as u64);
                })?;
            }
        }
        return Ok(());
    }
    let Some(virtual_path) = virtual_path else {
        return Ok(());
    };
    let synth_res = vfs::ResolutionResult {
        guest_path: virtual_path.clone(),
        host_path: virtual_path.clone(),
        suppress_syscall: true,
        is_virtual: true,
        is_mount_transformed: true,
        file_type: None,
        mutations: Vec::new(),
        post_mutations: Vec::new(),
    };
    let regs = thread.tracee.registers.load::<EntryStop>()?;
    synthesize_stat_data(thread, syscall, &virtual_path, &synth_res, &regs, def)
}

#[tracing::instrument(level = Level::DEBUG, skip(thread, syscall, def), err)]
fn auto_resolve_path_arg(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    path_info: SyscallPath,
    policy: PathArgPolicy,
    def: &SyscallDef,
    open_info: OpenInfo,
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
        return handle_empty_path_at(thread, syscall, def);
    }

    let effective_intent = intent;
    if def.is_access() {
        let (mode_idx, _) = def
            .flags_arg_find("open_mode")
            .expect("access syscall must have open_mode flags in registry");
        let mode = syscall.args[mode_idx] as i32;
        if (mode & !0x7) != 0 {
            let regs = thread.tracee.registers.load::<EntryStop>()?;
            syscall.suppress(Err(Errno::EINVAL), &regs)?;
            return Ok(());
        }
        if syscall.nr == crate::registry::generated::Sysnr::faccessat2 {
            let flags = syscall.args[3] as i32;
            let known = LINUX_AT_EACCESS | libc::AT_SYMLINK_NOFOLLOW | libc::AT_EMPTY_PATH;
            if (flags & !known) != 0 {
                let regs = thread.tracee.registers.load::<EntryStop>()?;
                syscall.suppress(Err(Errno::EINVAL), &regs)?;
                return Ok(());
            }
        }
    }

    if effective_intent.is_write() && effective_intent != Intent::CheckWrite {
        syscall.tracked.is_write = true;
    }

    info!(?original_path, "Rewriting path of arg[{}]", path_idx);

    let use_openat2_resolve = syscall.nr == crate::registry::generated::Sysnr::openat2
        && open_info.how.is_some_and(|h| h.resolve != 0);

    let base_dir = match path_info.dirfd {
        Some(libc::AT_FDCWD) | None => thread.env.cwd(),
        Some(dirfd) => match fd::resolve_fd(thread, dirfd as u64) {
            Ok(p) => p,
            Err(e) => {
                debug!(
                    ?original_path,
                    dirfd, "Failed to resolve dirfd base path: {}", e
                );
                let regs = thread.tracee.registers.load::<EntryStop>()?;
                syscall.suppress(Err(Errno::EBADF), &regs)?;
                return Ok(());
            }
        },
    };

    // Handle `readlink` / `readlinkat` directly on `/proc/<me>/fd/<synth_fd>`
    // before translating the synthetic FD into its virtual directory path
    // (which would otherwise fail as a directory with `EINVAL`).
    if matches!(
        syscall.nr,
        crate::registry::generated::Sysnr::readlink | crate::registry::generated::Sysnr::readlinkat
    ) {
        let candidate = if original_path.is_absolute() {
            original_path.clone()
        } else {
            base_dir.join(&original_path)
        };
        if let Some(proc_fd::SelfProcLink::Fd { fd, rest }) =
            proc_fd::parse_self_proc_link(&candidate, thread.pid, thread.tgid)
            && rest.is_empty()
        {
            let synth_target = {
                let files = thread.env.files.lock();
                if files.synthetic_fds.contains(&fd) {
                    files.fd_paths.get(&fd).cloned()
                } else {
                    None
                }
            };
            if let Some(target_path) = synth_target {
                return write_synthetic_readlink_entry(thread, syscall, def, &target_path);
            }
        }
    }

    // Determine the `(resolve_input, resolve_base)` pair for `VFS::resolve`.
    // For non-`/proc` relative paths, keep `original_path` separate from
    // `base_dir` so `VFS::resolve` enforces `PATH_MAX` on the raw syscall
    // pathname rather than the joined `cwd + rel` string.
    let is_direct_relative =
        !use_openat2_resolve && !original_path.is_absolute() && !base_dir.starts_with("/proc");

    let guest_path_input = if use_openat2_resolve {
        base_dir.join(&original_path)
    } else if is_direct_relative {
        original_path.clone()
    } else {
        match resolve_guest_path(thread, &original_path, path_info.dirfd) {
            Ok(p) => p,
            Err(errno) => {
                debug!(
                    ?original_path,
                    dirfd = ?path_info.dirfd,
                    ?errno,
                    "Failed to resolve guest path"
                );
                let regs = thread.tracee.registers.load::<EntryStop>()?;
                syscall.suppress(Err(errno), &regs)?;
                return Ok(());
            }
        }
    };
    let resolve_base = if is_direct_relative {
        base_dir.clone()
    } else {
        thread.env.cwd()
    };

    if def.is_open() && !use_openat2_resolve && {
        let uts_candidate = if is_direct_relative {
            vfs::normalize_path(resolve_base.join(&guest_path_input))
        } else {
            vfs::normalize_path(&guest_path_input)
        };
        super::identity::try_proc_uts_open_entry(thread, syscall, &uts_candidate, path_idx, def)?
            .is_break()
    } {
        return Ok(());
    }

    let cwd = thread.env.cwd();
    let has_trailing_slash = vfs::resolve::has_trailing_slash(&original_path);
    let requires_dir = vfs::resolve::path_requires_dir(&original_path);

    // Linux `open(..., O_CREAT)` on a pathname ending in `/` (non-`O_TMPFILE`)
    // fails with `EISDIR` (after validating intermediate path components).
    if def.is_open() && open_info.has_creat() && !open_info.is_tmpfile() && has_trailing_slash {
        let trimmed_bytes = original_path
            .as_os_str()
            .as_bytes()
            .iter()
            .rposition(|&b| b != b'/')
            .map(|i| &original_path.as_os_str().as_bytes()[..=i])
            .unwrap_or(b"/");
        let trimmed_path = Path::new(OsStr::from_bytes(trimmed_bytes));
        if let Some(parent) = trimmed_path.parent()
            && !parent.as_os_str().is_empty()
        {
            let parent_res = if use_openat2_resolve {
                let how = open_info.how.unwrap();
                thread.vfs.lock().resolve_with_flags(
                    parent,
                    &base_dir,
                    Intent::Read,
                    Links::Follow,
                    how.resolve,
                )
            } else {
                thread
                    .vfs
                    .lock()
                    .resolve(parent, Intent::Read, Links::Follow, &resolve_base)
            };
            match parent_res {
                Ok(p) if !p.is_virtual && fs::symlink_metadata(&p.host_path).is_err() => {
                    let regs = thread.tracee.registers.load::<EntryStop>()?;
                    syscall.suppress(Err(Errno::ENOENT), &regs)?;
                    return Ok(());
                }
                Ok(p)
                    if !p.is_virtual
                        && fs::symlink_metadata(&p.host_path).is_ok_and(|m| !m.is_dir()) =>
                {
                    let regs = thread.tracee.registers.load::<EntryStop>()?;
                    syscall.suppress(Err(Errno::ENOTDIR), &regs)?;
                    return Ok(());
                }
                Err(e) => {
                    let regs = thread.tracee.registers.load::<EntryStop>()?;
                    syscall.suppress(Err(e.into_nix()), &regs)?;
                    return Ok(());
                }
                Ok(_) => {}
            }
        }
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(Err(Errno::EISDIR), &regs)?;
        return Ok(());
    }

    if !use_openat2_resolve {
        // Resolve read-only first when needed for pre-mutation checks (delete
        // mount/ancestor busy guard, virtual ancestor write open `EISDIR`,
        // `O_CREAT|O_EXCL` no-copy-up check) so canonical paths after `..` and
        // symlink expansion are used accurately.
        if effective_intent.is_delete() {
            let busy_path = {
                let vfs = thread.vfs.lock();
                vfs.resolve(&guest_path_input, Intent::Read, Links::Stop, &resolve_base)
                    .ok()
                    .filter(|r| {
                        vfs.is_path_mount_point(&r.guest_path)
                            || vfs.is_ancestor_of_mount(&r.guest_path)
                    })
                    .map(|r| r.guest_path)
            };
            if let Some(busy_path) = busy_path {
                debug!(
                    guest_path = ?busy_path,
                    "Blocking delete operation on mount point or ancestor (EBUSY)"
                );
                let regs = thread.tracee.registers.load::<EntryStop>()?;
                syscall.suppress(Err(Errno::EBUSY), &regs)?;
                return Ok(());
            }
        }

        // Opening a virtual ancestor directory with O_WRONLY / O_RDWR / O_TRUNC
        // (and not O_PATH/accmode 3/O_TMPFILE) must return EISDIR per Linux.
        if def.is_open() && open_info.is_dir_incompatible_write_open() {
            let virtual_ancestor = {
                let vfs = thread.vfs.lock();
                vfs.resolve(&guest_path_input, Intent::Read, links, &resolve_base)
                    .ok()
                    .filter(|r| vfs.is_ancestor_of_mount(&r.guest_path))
                    .map(|r| r.guest_path)
            };
            if let Some(ancestor) = virtual_ancestor {
                debug!(
                    guest_path = ?ancestor,
                    "open write on virtual ancestor -> EISDIR"
                );
                let regs = thread.tracee.registers.load::<EntryStop>()?;
                syscall.suppress(Err(Errno::EISDIR), &regs)?;
                return Ok(());
            }
        }

        // For exclusive-creation syscalls (`open(O_CREAT|O_EXCL)`, `mknod*`,
        // `symlink*`), check existence read-only first so an existing
        // lower-layer entry returns `EEXIST` without triggering a spurious
        // copy-up. Per Linux `open_last_lookups`, `mnt_want_write` precedes
        // `O_EXCL`, so read-only mounts fall through to `EROFS`.
        let is_exclusive_create =
            (def.is_open() && open_info.is_creat_excl() && !open_info.is_opath())
                || matches!(
                    syscall.nr,
                    crate::registry::generated::Sysnr::mknod
                        | crate::registry::generated::Sysnr::mknodat
                        | crate::registry::generated::Sysnr::symlink
                        | crate::registry::generated::Sysnr::symlinkat
                );
        if is_exclusive_create {
            let exists_writable = {
                let vfs = thread.vfs.lock();
                vfs.resolve(&guest_path_input, Intent::Read, Links::Stop, &resolve_base)
                    .is_ok_and(|existing| {
                        !vfs.is_read_only(&existing.guest_path, &cwd)
                            .unwrap_or(false)
                            && (existing.suppress_syscall
                                || fs::symlink_metadata(&existing.host_path).is_ok())
                    })
            };
            if exists_writable {
                debug!(
                    syscall = %syscall.nr,
                    ?guest_path_input,
                    "exclusive create on existing entry -> EEXIST without copy-up"
                );
                let regs = thread.tracee.registers.load::<EntryStop>()?;
                syscall.suppress(Err(Errno::EEXIST), &regs)?;
                return Ok(());
            }
        }
    } else if def.is_open()
        && open_info.is_creat_excl()
        && !open_info.is_opath()
        && let Some(how) = open_info.how
    {
        let exists_writable = {
            let vfs = thread.vfs.lock();
            vfs.resolve_with_flags(
                &original_path,
                &base_dir,
                Intent::Read,
                Links::Stop,
                how.resolve,
            )
            .is_ok_and(|existing| {
                !vfs.is_read_only(&existing.guest_path, &cwd)
                    .unwrap_or(false)
                    && (existing.suppress_syscall
                        || fs::symlink_metadata(&existing.host_path).is_ok())
            })
        };
        if exists_writable {
            let regs = thread.tracee.registers.load::<EntryStop>()?;
            syscall.suppress(Err(Errno::EEXIST), &regs)?;
            return Ok(());
        }
    }

    let resolved = if use_openat2_resolve {
        let how = open_info.how.unwrap();
        thread.vfs.lock().resolve_with_flags(
            &original_path,
            &base_dir,
            effective_intent,
            links,
            how.resolve,
        )
    } else {
        thread
            .vfs
            .lock()
            .resolve(&guest_path_input, effective_intent, links, &resolve_base)
    };

    let resolved = match resolved {
        Ok(r) => r,
        Err(e) => {
            debug!(?guest_path_input, error = ?e, "VFS resolve error, suppressing with errno");
            let regs = thread.tracee.registers.load::<EntryStop>()?;
            syscall.suppress(Err(e.into_nix()), &regs)?;
            return Ok(());
        }
    };
    let guest_path = resolved.guest_path.clone();

    if use_openat2_resolve
        && def.is_open()
        && open_info.is_dir_incompatible_write_open()
        && thread.vfs.lock().is_ancestor_of_mount(&guest_path)
    {
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(Err(Errno::EISDIR), &regs)?;
        return Ok(());
    }

    // `unlink("dir/")` / `unlinkat(..., "dir/", 0)` on a directory must fail
    // with `EISDIR` before committing any overlay whiteout.
    if has_trailing_slash
        && matches!(
            syscall.nr,
            crate::registry::generated::Sysnr::unlink | crate::registry::generated::Sysnr::unlinkat
        )
        && (syscall.nr == crate::registry::generated::Sysnr::unlink
            || (syscall.args[2] & libc::AT_REMOVEDIR as u64) == 0)
        && (resolved.is_virtual
            || resolved
                .file_type
                .or_else(|| {
                    fs::symlink_metadata(&resolved.host_path)
                        .ok()
                        .map(|m| m.file_type())
                })
                .is_some_and(|ft| ft.is_dir()))
    {
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(Err(Errno::EISDIR), &regs)?;
        return Ok(());
    }

    // `open(..., O_NOFOLLOW)` without `O_PATH` and without a trailing `/` or
    // `/.` on a symlink must fail with `ELOOP` before committing any copy-up
    // mutations. (When a trailing `/` is present, Linux follows the symlink to
    // require a directory.)
    if def.is_open()
        && links == Links::Stop
        && !open_info.is_opath()
        && !requires_dir
        && !resolved.is_virtual
        && resolved
            .file_type
            .or_else(|| {
                fs::symlink_metadata(&resolved.host_path)
                    .ok()
                    .map(|m| m.file_type())
            })
            .is_some_and(|ft| ft.is_symlink())
    {
        debug!(?guest_path, "open(O_NOFOLLOW) hit symlink -> ELOOP");
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(Err(Errno::ELOOP), &regs)?;
        return Ok(());
    }

    if def.is_access() {
        let (mode_idx, _) = def
            .flags_arg_find("open_mode")
            .expect("access syscall must have open_mode flags in registry");
        let mode = syscall.args[mode_idx] as i32;
        let flags = if syscall.nr == crate::registry::generated::Sysnr::faccessat2 {
            syscall.args[3] as i32
        } else {
            0
        };

        let result: std::result::Result<(), Errno> = if resolved.is_virtual {
            let (is_ro, file_mode) = {
                let vfs = thread.vfs.lock();
                let parent_writable = vfs
                    .find_mount(&guest_path)
                    .is_some_and(|m| m.has_writable_layer());
                let has_writable = parent_writable && vfs.has_writable_mount_below(&guest_path);
                if has_writable {
                    (false, 0o777u32)
                } else {
                    (true, 0o555u32)
                }
            };
            let id = thread.env.identity.lock().clone();
            evaluate_access_permissions(mode, flags, true, is_ro, file_mode, 0, 0, &id)
        } else {
            let meta_res = if links == Links::Stop {
                fs::symlink_metadata(&resolved.host_path)
            } else {
                fs::metadata(&resolved.host_path)
            };
            match meta_res {
                Err(e) => Err(e.into_nix()),
                Ok(meta) => {
                    use std::os::unix::fs::MetadataExt;
                    let is_ro = thread
                        .vfs
                        .lock()
                        .is_read_only(&guest_path, &cwd)
                        .unwrap_or(false);
                    let id = thread.env.identity.lock().clone();
                    evaluate_access_permissions(
                        mode,
                        flags,
                        meta.is_dir(),
                        is_ro,
                        meta.mode(),
                        meta.uid(),
                        meta.gid(),
                        &id,
                    )
                }
            }
        };

        let regs = thread.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(result.map(|()| 0), &regs)?;
        return Ok(());
    }

    // Apply planned mutations (Copy-Up, Whiteout, etc.). Surface recoverable
    // filesystem errors (ENOSPC, ENAMETOOLONG, etc.) as syscall errnos rather
    // than crashing the hypervisor.
    if let Err(e) = thread.vfs.lock().commit(&resolved.mutations) {
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(Err(e.into_nix()), &regs)?;
        return Ok(());
    }

    info!(syscall = %syscall.nr, ?resolved, "Path resolved and committed");

    // Virtual ancestor opens are backed by a real kernel FD opened on Mirage's
    // `0o555` `EMPTY_MOUNT_DIR` rather than suppressing `open`: the kernel
    // allocates the FD natively (zero collision with pipes/sockets/memfds) and
    // handles `dup*`, `fcntl`, `fchdir`, `close`, and `O_CLOEXEC` directly.
    let virtual_open_backing = resolved.suppress_syscall && def.is_open();
    if virtual_open_backing && open_info.is_tmpfile() {
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(Err(Errno::EROFS), &regs)?;
        return Ok(());
    }

    if resolved.suppress_syscall && !virtual_open_backing {
        let regs = thread.tracee.registers.load::<EntryStop>()?;

        if def.is_stat() {
            synthesize_stat_data(thread, syscall, &guest_path, &resolved, &regs, def)?;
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
                readlink | readlinkat => {
                    // Virtual ancestor directories are directories, not symlinks.
                    syscall.suppress(Err(Errno::EINVAL), &regs)?;
                    return Ok(());
                }
                _ => {}
            }
        }

        if def.name == "chdir" && resolved.is_virtual {
            thread.env.fs.lock().cwd = resolved.guest_path.clone();
            info!(guest_path = ?resolved.guest_path, "Virtual: Updating CWD for virtual ancestor");
        }

        info!(?original_path, "Path suppressed by auto-resolve");
        syscall.suppress(Ok(0), &regs)?;
    } else {
        let effective_host_path = if virtual_open_backing {
            vfs::resolve::EMPTY_MOUNT_DIR.as_path()
        } else {
            resolved.host_path.as_path()
        };
        let is_virtualized = virtual_open_backing || resolved.is_mount_transformed;
        let path_rewritten = is_virtualized || effective_host_path != original_path;

        if path_rewritten {
            let crope = effective_host_path.try_to_crope().nix()?;

            let allocation = super::scratch::allocate_scratch_memory(thread, syscall, crope.len())?;

            thread.tracee.memory.write_rope(&allocation, crope)?;

            let regs = thread.tracee.registers.load::<EntryStop>()?;
            regs.with(|r| r.syscall.args[path_idx] = *allocation)?;

            syscall.tracked.path_rewrites.push(PathRewrite {
                arg_idx: path_idx,
                original_guest_path: original_path.clone(),
                resolved_guest_path: guest_path.clone(),
                host_path: effective_host_path.to_path_buf(),
                scratch_address: *allocation,
                is_virtualized,
            });

            debug!(
                syscall = %syscall.nr,
                resolved_path = ?effective_host_path,
                address = %util::fmt::Hex(*allocation),
                "Path at args[{}] auto-rewritten",
                path_idx
            );
        }

        // When `openat2` had VFS-enforced `open_how.resolve` flags and the path
        // was rewritten to an absolute host path, clear those path-resolution
        // flags in a scratch copy of `open_how` (and set dirfd = AT_FDCWD) so
        // the host kernel does not falsely reject the rewritten path with
        // EXDEV / ENOENT.
        if use_openat2_resolve
            && path_rewritten
            && let Some(how) = open_info.how
        {
            let how_size = (syscall.args[3] as usize).clamp(24, 256);
            let mut how_buf = vec![0u8; how_size];
            if how_size > 24 {
                let _ = thread
                    .tracee
                    .memory
                    .read_exact_into(syscall.args[2], &mut how_buf);
            }
            let patched_resolve = how.resolve & vfs::resolve::RESOLVE_CACHED;
            how_buf[0..8].copy_from_slice(&how.flags.to_ne_bytes());
            how_buf[8..16].copy_from_slice(&how.mode.to_ne_bytes());
            how_buf[16..24].copy_from_slice(&patched_resolve.to_ne_bytes());

            let how_alloc = super::scratch::allocate_scratch_memory(thread, syscall, how_size)?;
            thread.tracee.memory.write_bytes(*how_alloc, &how_buf)?;

            let regs = thread.tracee.registers.load::<EntryStop>()?;
            regs.with(|r| {
                r.syscall.args[0] = libc::AT_FDCWD as u64;
                r.syscall.args[2] = *how_alloc;
            })?;
        }

        if def.is_chown() {
            if !resolved.is_virtual && fs::symlink_metadata(&resolved.host_path).is_err() {
                // Let it proceed to kernel for ENOENT
            } else {
                let (owner, group) = if syscall.nr == crate::registry::generated::Sysnr::fchownat {
                    (syscall.args[2] as u32, syscall.args[3] as u32)
                } else {
                    (syscall.args[1] as u32, syscall.args[2] as u32)
                };
                if resolved.is_virtual {
                    let guest_ino = vfs::VFS::virtual_dir_inode(&guest_path);
                    thread.vfs.lock().set_virtual_owner(
                        guest_ino,
                        (owner != u32::MAX).then_some(owner),
                        (group != u32::MAX).then_some(group),
                    );
                } else {
                    let vfs = thread.vfs.lock();
                    super::stat::record_virtual_owner_for_host_path(
                        &vfs,
                        &resolved.host_path,
                        owner,
                        group,
                    );
                }
                debug!(
                    syscall = %syscall.nr,
                    ?guest_path,
                    owner,
                    group,
                    "Recorded virtual ownership change in rootless mode"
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

        if !resolved.post_mutations.is_empty() {
            syscall.tracked.post_mutations = resolved.post_mutations.clone();
        }

        if def.name == "chdir" {
            syscall.tracked.chdir_guest_path = Some(resolved.guest_path.clone());
        }

        if def.creates_path_fd() {
            syscall.tracked.open_is_cloexec = open_info.is_cloexec();
            syscall.tracked.open_is_opath = open_info.is_opath();
            let (is_writable_mount, is_lower_overlay) = if virtual_open_backing {
                (false, false)
            } else {
                let vfs = thread.vfs.lock();
                let writable = !vfs.is_read_only(&guest_path, &cwd).unwrap_or(false);
                let is_lower = writable
                    && vfs.find_mount(&guest_path).is_some_and(|m| {
                        m.as_any().is::<vfs::OverlayFilesystem>()
                            && m.writable_host_for(Path::new(""))
                                .is_some_and(|uh| !resolved.host_path.starts_with(&uh))
                    });
                (writable, is_lower)
            };
            syscall.tracked.open_is_writable_mount = is_writable_mount;
            syscall.tracked.open_is_lower_overlay = is_lower_overlay;
            if open_info.is_tmpfile() {
                syscall.tracked.open_is_tmpfile = true;
            } else {
                syscall.tracked.open_guest_path = Some(guest_path);
                syscall.tracked.open_is_synthetic = virtual_open_backing;
            }
        }
    }
    Ok(())
}

/// Portable Linux `AT_EACCESS` (`0x200`, absent from Android Bionic `libc`).
pub(super) const LINUX_AT_EACCESS: i32 = 0x200;

/// Evaluates Linux `access(2)` / `faccessat(2)` / `faccessat2(2)` permission
/// checks against `VirtualIdentity` (`ruid`/`rgid` by default, `euid`/`egid`
/// when `AT_EACCESS` is set) and VFS mount writability (`EROFS` for `W_OK` on
/// read-only mounts, Linux root `uid == 0` `CAP_DAC_OVERRIDE` rules including
/// requiring at least one execute bit for `X_OK` on non-directories).
#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_access_permissions(
    mode: i32,
    flags: i32,
    is_dir: bool,
    is_ro: bool,
    file_mode: u32,
    file_uid: u32,
    file_gid: u32,
    id: &crate::tracer::process_env::VirtualIdentity,
) -> std::result::Result<(), Errno> {
    if mode == libc::F_OK {
        return Ok(());
    }
    if (mode & libc::W_OK) != 0 && is_ro {
        return Err(Errno::EROFS);
    }

    let use_effective = (flags & LINUX_AT_EACCESS) != 0;
    let (uid, gid) = if use_effective {
        (id.euid, id.egid)
    } else {
        (id.uid, id.gid)
    };

    if uid == 0 {
        if (mode & libc::X_OK) != 0 && !is_dir && (file_mode & 0o111) == 0 {
            return Err(Errno::EACCES);
        }
        return Ok(());
    }

    let perm_bits = if uid == file_uid {
        (file_mode >> 6) & 0o7
    } else if gid == file_gid || id.groups.contains(&file_gid) {
        (file_mode >> 3) & 0o7
    } else {
        file_mode & 0o7
    };

    let mut needed = 0u32;
    if (mode & libc::R_OK) != 0 {
        needed |= 0o4;
    }
    if (mode & libc::W_OK) != 0 {
        needed |= 0o2;
    }
    if (mode & libc::X_OK) != 0 {
        needed |= 0o1;
    }
    if (perm_bits & needed) == needed {
        Ok(())
    } else {
        Err(Errno::EACCES)
    }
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
    if stat_buf_ptr == 0 {
        syscall.suppress(Err(Errno::EFAULT), entry_regs)?;
        return Ok(());
    }
    {
        let ino = vfs::VFS::virtual_dir_inode(guest_path);
        let cwd = thread.env.cwd();
        let (base_uid, base_gid) = {
            let id = thread.env.identity.lock();
            (id.base_uid, id.base_gid)
        };
        let (mode, nlink, uid, gid) = {
            let vfs = thread.vfs.lock();
            let mode = if resolved_path.is_virtual {
                if vfs.has_writable_mount_below(&PathBuf::from(guest_path)) {
                    0o40777u32
                } else {
                    0o40555u32
                }
            } else {
                0o40755u32
            };
            let nlink = vfs.merged_dir_nlink(guest_path, &cwd).unwrap_or(2);
            let (uid, gid) = vfs.effective_uid_gid(ino, 0, 0, base_uid, base_gid);
            (mode, nlink, uid, gid)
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
                    stx_nlink: nlink,
                    stx_uid: uid,
                    stx_gid: gid,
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
                    st_nlink: nlink as _,
                    st_mode: mode,
                    st_uid: uid,
                    st_gid: gid,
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

    match proc_fd::parse_self_proc_link(&guest_path, thread.pid, thread.tgid)? {
        proc_fd::SelfProcLink::Cwd => Some(thread.env.cwd()),
        proc_fd::SelfProcLink::Root => Some(PathBuf::from("/")),
        proc_fd::SelfProcLink::Exe => thread.env.mm.lock().exe_guest_path.clone(),
        proc_fd::SelfProcLink::Fd { fd, rest } if rest.is_empty() => {
            thread.env.files.lock().fd_paths.get(&fd).cloned()
        }
        proc_fd::SelfProcLink::Fd { .. } => None,
    }
}

/// Synthesizes the result of `readlink`/`readlinkat` targeting
/// `/proc/<me>/fd/<synthetic_fd>` at syscall entry.
fn write_synthetic_readlink_entry(
    thread: &TracedThread,
    syscall: &mut CurrentSyscall,
    def: &SyscallDef,
    target_path: &Path,
) -> Result<()> {
    let (buf_idx, bufsiz_idx) = def
        .args
        .iter()
        .enumerate()
        .find_map(|(idx, arg)| {
            if let ArgKind::Buffer {
                direction: Direction::Out,
                len_arg_idx,
            } = arg.kind
            {
                Some((idx, len_arg_idx.unwrap_or(idx + 1)))
            } else {
                None
            }
        })
        .ok_or_else(|| anyhow!("readlink syscall must have output buffer in registry"))?;

    let buf_ptr = syscall.args[buf_idx];
    let raw_bufsiz = syscall.args[bufsiz_idx] as isize;
    if raw_bufsiz <= 0 {
        super::suppress(thread, syscall, Err(Errno::EINVAL))?;
        return Ok(());
    }

    let bytes = target_path.as_os_str().as_bytes();
    let write_len = std::cmp::min(bytes.len(), raw_bufsiz as usize);
    if super::try_guest_entry(thread, syscall, |mem| {
        mem.write_bytes(buf_ptr, &bytes[..write_len])
    })?
    .is_none()
    {
        return Ok(());
    }

    super::suppress(thread, syscall, Ok(write_len as u64))?;
    Ok(())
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

        // Empty relative path returns ENOENT (matching Linux without AT_EMPTY_PATH)
        assert_eq!(resolve_guest_path(&thread, "", None), Err(Errno::ENOENT));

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

        // Empty relative path under dirfd 10 returns ENOENT without AT_EMPTY_PATH
        assert_eq!(
            resolve_guest_path(&thread, "", Some(10)),
            Err(Errno::ENOENT)
        );

        Ok(())
    }

    #[test]
    fn test_evaluate_access_permissions_dac_branches() {
        use crate::tracer::process_env::{VirtualCapabilities, VirtualIdentity};

        let id = VirtualIdentity {
            uid: 1000,
            ruid: 1000,
            euid: 0,
            suid: 0,
            fsuid: 0,
            gid: 1000,
            rgid: 1000,
            egid: 0,
            sgid: 0,
            fsgid: 0,
            groups: vec![2000],
            caps: VirtualCapabilities::for_euid(0),
            base_uid: 1000,
            base_gid: 1000,
        };

        // F_OK always succeeds regardless of mode bits or RO.
        assert_eq!(
            evaluate_access_permissions(libc::F_OK, 0, false, true, 0o000, 9999, 9999, &id),
            Ok(())
        );
        // W_OK on RO fails EROFS even for root (AT_EACCESS -> euid=0).
        assert_eq!(
            evaluate_access_permissions(
                libc::W_OK,
                LINUX_AT_EACCESS,
                false,
                true,
                0o777,
                0,
                0,
                &id
            ),
            Err(Errno::EROFS)
        );
        // Root X_OK: allowed on 0000 dir, denied on 0644 file, allowed on 0100 file.
        assert_eq!(
            evaluate_access_permissions(
                libc::X_OK,
                LINUX_AT_EACCESS,
                true,
                false,
                0o000,
                9999,
                9999,
                &id
            ),
            Ok(())
        );
        assert_eq!(
            evaluate_access_permissions(
                libc::X_OK,
                LINUX_AT_EACCESS,
                false,
                false,
                0o644,
                0,
                0,
                &id
            ),
            Err(Errno::EACCES)
        );
        assert_eq!(
            evaluate_access_permissions(
                libc::X_OK,
                LINUX_AT_EACCESS,
                false,
                false,
                0o001,
                9999,
                9999,
                &id
            ),
            Ok(())
        );
        // Owner, supplementary group, and other permission triplets (ruid=1000, groups=[2000]).
        assert_eq!(
            evaluate_access_permissions(
                libc::R_OK | libc::W_OK,
                0,
                false,
                false,
                0o600,
                1000,
                9999,
                &id
            ),
            Ok(())
        );
        assert_eq!(
            evaluate_access_permissions(libc::R_OK, 0, false, false, 0o040, 9999, 2000, &id),
            Ok(())
        );
        assert_eq!(
            evaluate_access_permissions(libc::W_OK, 0, false, false, 0o040, 9999, 2000, &id),
            Err(Errno::EACCES)
        );
        assert_eq!(
            evaluate_access_permissions(libc::R_OK, 0, false, false, 0o004, 9999, 9999, &id),
            Ok(())
        );
        assert_eq!(
            evaluate_access_permissions(libc::X_OK, 0, false, false, 0o004, 9999, 9999, &id),
            Err(Errno::EACCES)
        );
    }
}
