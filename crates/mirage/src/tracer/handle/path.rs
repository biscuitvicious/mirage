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
    registry::types::SyscallDef,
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

/// Resolves `path` against `base` (for relative paths) or virtual `root` (for
/// absolute paths), preserving any trailing slash so directory requirements
/// remain intact.
pub(crate) fn join_guest_path_with_root(path: &Path, base: &Path, root: &Path) -> PathBuf {
    if path.is_absolute() {
        if root == Path::new("/") {
            return path.to_path_buf();
        }
        let bytes = path.as_os_str().as_bytes();
        let stripped = bytes
            .iter()
            .position(|&b| b != b'/')
            .map(|i| &bytes[i..])
            .unwrap_or(b"");
        if stripped.is_empty() {
            let mut os = root.as_os_str().to_os_string();
            if !os.as_bytes().ends_with(b"/") {
                os.push("/");
            }
            return PathBuf::from(os);
        }
        return root.join(OsStr::from_bytes(stripped));
    }
    base.join(path)
}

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
    let abs_raw = join_guest_path_with_root(path, &base, &thread.env.root());

    let (self_pid, self_tgid) = proc_fd::proc_self_ids(thread, &abs_raw);
    if let Some(proc_fd::SelfProcLink::Fd { fd, rest }) =
        proc_fd::parse_self_proc_link(&abs_raw, self_pid, self_tgid)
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
        if let Some(rewritten) = proc_fd::rewrite_proc_self_prefix(&abs_raw, self_pid, self_tgid) {
            return Ok(rewritten);
        }
        return Ok(abs_raw);
    }

    if let Some(rewritten) = proc_fd::rewrite_proc_self_prefix(&abs_raw, self_pid, self_tgid) {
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
                let vfs = thread.vfs_view();
                if vfs
                    .resolve(&cwd, Intent::Read, Links::Follow, &cwd)
                    .is_ok_and(|r| r.is_virtual())
                {
                    drop(vfs);
                    super::suppress(thread, syscall, Err(Errno::EBUSY))?;
                } else if vfs.is_read_only(&cwd, &cwd).unwrap_or(false) {
                    drop(vfs);
                    super::suppress(thread, syscall, Err(Errno::EROFS))?;
                } else {
                    if let Ok(r) = vfs.resolve(&cwd, Intent::Read, Links::Follow, &cwd)
                        && let Some(hp) = r.host_path()
                    {
                        let owner = syscall.args[2] as u32;
                        let group = syscall.args[3] as u32;
                        super::stat::record_virtual_owner_for_host_path(&vfs, hp, owner, group);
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
                        let vfs = thread.vfs_view();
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
        name_to_handle_at if (syscall.args[4] & at_empty) != 0 => {
            let raw_fd = syscall.args[0] as i32;
            if raw_fd >= 0 {
                let fd = raw_fd as u64;
                let (is_synthetic, tracked_path) = {
                    let files = thread.env.files.lock();
                    (
                        files.synthetic_fds.contains(&fd),
                        files.fd_paths.get(&fd).cloned(),
                    )
                };
                let cwd = thread.env.cwd();
                let is_virtualized_fd = is_synthetic
                    || tracked_path
                        .as_deref()
                        .is_some_and(|p| thread.vfs_view().mount_id_for(p, &cwd).is_some());
                if is_virtualized_fd {
                    super::suppress(thread, syscall, Err(Errno::EOPNOTSUPP))?;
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
        backing: vfs::HostBacking::Virtual(vfs::VirtualEntry::dir(false)),
        suppress_syscall: true,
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

    // Unattached detached mounts created by `fsmount(2)` have no guest path
    // yet; resolve relative `*at` operations directly against their clamped
    // host backing root (ignoring `dirfd` via an absolute rewritten path).
    if let Some(dirfd) = path_info.dirfd
        && dirfd != libc::AT_FDCWD
        && !original_path.is_absolute()
    {
        let detached = {
            let files = thread.env.files.lock();
            match files.mount_api_fds.get(&(dirfd as u64)) {
                Some(crate::tracer::process_env::MountApiFd::DetachedMount(m))
                    if m.lock().attached_at.is_none() =>
                {
                    Some((m.clone(), PathBuf::new()))
                }
                Some(crate::tracer::process_env::MountApiFd::DetachedSubFd { mount, rel_path })
                    if mount.lock().attached_at.is_none() =>
                {
                    Some((mount.clone(), rel_path.clone()))
                }
                _ => None,
            }
        };
        if let Some((mount_state, base_rel)) = detached {
            let (read_only, host_root) = {
                let st = mount_state.lock();
                (st.read_only, st.host_root.clone())
            };
            if read_only && effective_intent.is_write() {
                let regs = thread.tracee.registers.load::<EntryStop>()?;
                syscall.suppress(Err(Errno::EROFS), &regs)?;
                return Ok(());
            }
            let Some(host_root) = host_root else {
                let regs = thread.tracee.registers.load::<EntryStop>()?;
                syscall.suppress(Err(Errno::EINVAL), &regs)?;
                return Ok(());
            };
            let clamped_rel = super::mount::clamp_detached_rel_path(&base_rel, &original_path);
            let target_host = if clamped_rel.as_os_str().is_empty() {
                host_root
            } else {
                host_root.join(&clamped_rel)
            };
            let crope = target_host
                .try_to_crope()
                .map_err(|_| anyhow!("NUL in detached mount path"))?;
            let alloc = super::scratch::allocate_scratch_memory(thread, syscall, crope.len())?;
            thread.tracee.memory.write_rope(&alloc, crope)?;
            let addr = *alloc;
            super::rewrite_entry_args(thread, syscall, |args| args[path_idx] = addr)?;
            if def.is_open() {
                let is_tmpfile = open_info
                    .flags
                    .is_some_and(|f| (f & 0o2000_0000) != 0 && (f & libc::O_DIRECTORY as u64) != 0);
                if !is_tmpfile {
                    thread.work.pending_detached_subfd =
                        Some((mount_state, clamped_rel, open_info.is_cloexec()));
                }
            }
            return Ok(());
        }
    }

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
        let (self_pid, self_tgid) = proc_fd::proc_self_ids(thread, &candidate);
        if let Some(proc_fd::SelfProcLink::Fd { fd, rest }) =
            proc_fd::parse_self_proc_link(&candidate, self_pid, self_tgid)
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
        let candidate = if is_direct_relative {
            vfs::normalize_path(resolve_base.join(&guest_path_input))
        } else {
            vfs::normalize_path(&guest_path_input)
        };
        super::identity::try_proc_uts_open_entry(thread, syscall, &candidate, path_idx, def)?
            .is_break()
            || super::pid::try_proc_comm_open_entry(thread, syscall, &candidate, path_idx, def)?
                .is_break()
            || super::pid::try_proc_loginuid_open_entry(thread, syscall, &candidate, path_idx, def)?
                .is_break()
            || try_cgroup_control_open_entry(thread, syscall, &candidate, path_idx, def)?.is_break()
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
                thread.vfs_view().resolve_with_flags(
                    parent,
                    &base_dir,
                    Intent::Read,
                    Links::Follow,
                    how.resolve,
                )
            } else {
                thread
                    .vfs_view()
                    .resolve(parent, Intent::Read, Links::Follow, &resolve_base)
            };
            match parent_res {
                Ok(p)
                    if p.host_path()
                        .is_some_and(|hp| fs::symlink_metadata(hp).is_err()) =>
                {
                    let regs = thread.tracee.registers.load::<EntryStop>()?;
                    syscall.suppress(Err(Errno::ENOENT), &regs)?;
                    return Ok(());
                }
                Ok(p)
                    if p.host_path()
                        .is_some_and(|hp| fs::symlink_metadata(hp).is_ok_and(|m| !m.is_dir())) =>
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
                let vfs = thread.vfs_view();
                vfs.resolve(&guest_path_input, Intent::Read, Links::Stop, &resolve_base)
                    .ok()
                    .filter(|r| {
                        vfs.is_protected_mount_point(&r.guest_path)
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

        // Opening a virtual ancestor or virtual directory (e.g. EmptyFilesystem)
        // with O_WRONLY / O_RDWR / O_TRUNC (and not O_PATH/accmode 3/O_TMPFILE)
        // must return EISDIR per Linux `may_open()`.
        if def.is_open() && open_info.is_dir_incompatible_write_open() {
            let virtual_dir = {
                let vfs = thread.vfs_view();
                vfs.resolve(&guest_path_input, Intent::Read, links, &resolve_base)
                    .ok()
                    .filter(|r| {
                        vfs.is_ancestor_of_mount(&r.guest_path)
                            || r.virtual_entry().is_some_and(|v| v.is_dir())
                    })
                    .map(|r| r.guest_path)
            };
            if let Some(dir) = virtual_dir {
                debug!(
                    guest_path = ?dir,
                    "open write on virtual directory -> EISDIR"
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
                let vfs = thread.vfs_view();
                vfs.resolve(&guest_path_input, Intent::Read, Links::Stop, &resolve_base)
                    .is_ok_and(|existing| {
                        !vfs.is_read_only(&existing.guest_path, &cwd)
                            .unwrap_or(false)
                            && (existing.suppress_syscall
                                || existing
                                    .host_path()
                                    .is_some_and(|hp| fs::symlink_metadata(hp).is_ok()))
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
            let vfs = thread.vfs_view();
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
                        || existing
                            .host_path()
                            .is_some_and(|hp| fs::symlink_metadata(hp).is_ok()))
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
        thread.vfs_view().resolve_with_flags(
            &original_path,
            &base_dir,
            effective_intent,
            links,
            how.resolve,
        )
    } else {
        thread
            .vfs_view()
            .resolve(&guest_path_input, effective_intent, links, &resolve_base)
    };

    let resolved = match resolved {
        Ok(r) => r,
        Err(e)
            if e.kind() == std::io::ErrorKind::ReadOnlyFilesystem
                && def.is_open()
                && matches!(effective_intent, Intent::Write | Intent::Create)
                && !open_info.is_tmpfile() =>
        {
            // Linux `may_open`/`inode_permission` allows opening existing special
            // files (`S_IFCHR`/`S_IFBLK`/`S_IFIFO`/`S_IFSOCK`, e.g. `/dev/null`)
            // for writing even on a read-only mount.
            let read_res = if use_openat2_resolve {
                let how = open_info.how.unwrap();
                thread.vfs_view().resolve_with_flags(
                    &original_path,
                    &base_dir,
                    Intent::Read,
                    links,
                    how.resolve,
                )
            } else {
                thread
                    .vfs_view()
                    .resolve(&guest_path_input, Intent::Read, links, &resolve_base)
            };
            let special_ok = read_res
                .as_ref()
                .ok()
                .filter(|r| !r.is_virtual())
                .and_then(|r| {
                    let hp = r.host_path()?;
                    let meta = if links == Links::Stop {
                        fs::symlink_metadata(hp).ok()?
                    } else {
                        fs::metadata(hp).ok()?
                    };
                    use std::os::unix::fs::MetadataExt;
                    let vfs = thread.vfs_view();
                    if is_special_file_mode(meta.mode())
                        || (vfs.has_virtual_unix_sockets()
                            && vfs.is_virtual_unix_socket(meta.dev(), meta.ino()))
                    {
                        Some(())
                    } else {
                        None
                    }
                });
            if special_ok.is_some() {
                read_res.unwrap()
            } else {
                debug!(?guest_path_input, error = ?e, "VFS resolve error, suppressing with errno");
                let regs = thread.tracee.registers.load::<EntryStop>()?;
                syscall.suppress(Err(e.into_nix()), &regs)?;
                return Ok(());
            }
        }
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
        && thread.vfs_view().is_ancestor_of_mount(&guest_path)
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
        && (resolved.is_virtual()
            || resolved
                .file_type
                .or_else(|| {
                    resolved
                        .host_path()
                        .and_then(|hp| fs::symlink_metadata(hp).ok())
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
        && !resolved.is_virtual()
        && resolved
            .file_type
            .or_else(|| {
                resolved
                    .host_path()
                    .and_then(|hp| fs::symlink_metadata(hp).ok())
                    .map(|m| m.file_type())
            })
            .is_some_and(|ft| ft.is_symlink())
    {
        debug!(?guest_path, "open(O_NOFOLLOW) hit symlink -> ELOOP");
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(Err(Errno::ELOOP), &regs)?;
        return Ok(());
    }

    // Opening a virtualized `AF_UNIX` socket placeholder (without `O_PATH`)
    // must fail with `ENXIO` just like Linux `sock_no_open`.
    if def.is_open()
        && !open_info.is_opath()
        && !resolved.is_virtual()
        && thread.vfs_view().has_virtual_unix_sockets()
        && let Some(hp) = resolved.host_path()
        && fs::symlink_metadata(hp).is_ok_and(|m| {
            use std::os::unix::fs::MetadataExt;
            thread.vfs_view().is_virtual_unix_socket(m.dev(), m.ino())
        })
    {
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(Err(Errno::ENXIO), &regs)?;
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

        let result: std::result::Result<(), Errno> = if let Some(entry) = resolved.virtual_entry() {
            let (is_ro, file_mode) = if entry.writable {
                (false, entry.mode & 0o7777)
            } else {
                let vfs = thread.vfs_view();
                let parent_writable = vfs
                    .find_mount(&guest_path)
                    .is_some_and(|m| m.has_writable_layer());
                let has_writable = parent_writable && vfs.has_writable_mount_below(&guest_path);
                if has_writable && entry.is_dir() {
                    (false, 0o777u32)
                } else {
                    (true, entry.mode & 0o7777)
                }
            };
            let id = thread.env.identity.lock().clone();
            evaluate_access_permissions(mode, flags, entry.is_dir(), is_ro, file_mode, 0, 0, &id)
        } else {
            let meta_res = resolved.try_host_path().and_then(|hp| {
                if links == Links::Stop {
                    fs::symlink_metadata(hp)
                } else {
                    fs::metadata(hp)
                }
            });
            match meta_res {
                Err(e) => Err(e.into_nix()),
                Ok(meta) => {
                    use std::os::unix::fs::MetadataExt;
                    let vfs = thread.vfs_view();
                    let is_ro = vfs.is_read_only(&guest_path, &cwd).unwrap_or(false);
                    let file_mode = if vfs.has_virtual_unix_sockets()
                        && vfs.is_virtual_unix_socket(meta.dev(), meta.ino())
                    {
                        (meta.mode() & 0o7777) | libc::S_IFSOCK
                    } else {
                        meta.mode()
                    };
                    drop(vfs);
                    let id = thread.env.identity.lock().clone();
                    evaluate_access_permissions(
                        mode,
                        flags,
                        meta.is_dir(),
                        is_ro,
                        file_mode,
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
    if let Err(e) = thread.vfs_view().commit(&resolved.mutations) {
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(Err(e.into_nix()), &regs)?;
        return Ok(());
    }

    info!(syscall = %syscall.nr, ?resolved, "Path resolved and committed");

    // Virtual directory opens are backed by a real kernel FD opened on
    // `/dev/null` (zero temp dir on disk; `O_DIRECTORY` stripped, `fchdir`
    // suppressed on `synthetic_fds`), while virtual regular files are backed
    // by an ephemeral `memfd` (or temp file on Android). Both delegate FD
    // allocation, `dup*`, `fcntl`, `close`, and `O_CLOEXEC` to the kernel.
    let virtual_open_backing = resolved.suppress_syscall && def.is_open();
    if virtual_open_backing && open_info.is_tmpfile() {
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(Err(Errno::EROFS), &regs)?;
        return Ok(());
    }
    let is_virtual_file = resolved.virtual_entry().is_some_and(|v| v.is_file());
    if virtual_open_backing && is_virtual_file {
        let flags = open_info.flags.unwrap_or(0);
        if (flags & libc::O_DIRECTORY as u64) != 0 {
            let regs = thread.tracee.registers.load::<EntryStop>()?;
            syscall.suppress(Err(Errno::ENOTDIR), &regs)?;
            return Ok(());
        }
        if open_info.wants_write_open() && !resolved.virtual_entry().is_some_and(|v| v.writable) {
            let regs = thread.tracee.registers.load::<EntryStop>()?;
            syscall.suppress(Err(Errno::EROFS), &regs)?;
            return Ok(());
        }
        if !open_info.is_opath()
            && !open_info.wants_write_open()
            && let Some(entry) = resolved.virtual_entry()
        {
            let id = thread.env.identity.lock().clone();
            if let Err(errno) = evaluate_access_permissions(
                libc::R_OK,
                LINUX_AT_EACCESS,
                false,
                false,
                entry.mode,
                0,
                0,
                &id,
            ) {
                let regs = thread.tracee.registers.load::<EntryStop>()?;
                syscall.suppress(Err(errno), &regs)?;
                return Ok(());
            }
        }
    } else if virtual_open_backing && open_info.is_dir_incompatible_write_open() {
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(Err(Errno::EISDIR), &regs)?;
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
                | fanotify_mark | name_to_handle_at => {
                    syscall.suppress(Err(Errno::EOPNOTSUPP), &regs)?;
                    return Ok(());
                }
                statfs => {
                    let (is_ro, f_type) = {
                        let vfs = thread.vfs_view();
                        let entry_writable = resolved.virtual_entry().is_some_and(|v| v.writable);
                        let is_ro = !entry_writable && !vfs.has_writable_mount_below(&guest_path);
                        let f_type = vfs.synthetic_statfs_f_type(&resolved.guest_path, &cwd);
                        (is_ro, f_type)
                    };
                    super::stat::write_synthetic_statfs_entry(
                        thread,
                        syscall,
                        syscall.args[1],
                        is_ro,
                        f_type,
                    )?;
                    return Ok(());
                }
                readlink | readlinkat => {
                    if let Some(entry) = resolved.virtual_entry()
                        && let Some(target) = thread
                            .vfs_view()
                            .resolve_virtual_readlink(&guest_path, entry)
                    {
                        write_synthetic_readlink_entry(thread, syscall, def, Path::new(&target))?;
                        return Ok(());
                    }
                    // Virtual directories and regular files are not symlinks.
                    syscall.suppress(Err(Errno::EINVAL), &regs)?;
                    return Ok(());
                }
                _ => {}
            }
        }

        if def.name == "chdir" && resolved.is_virtual() {
            thread.env.fs.lock().cwd = resolved.guest_path.clone();
            info!(guest_path = ?resolved.guest_path, "Virtual: Updating CWD for virtual ancestor");
        }

        info!(?original_path, "Path suppressed by auto-resolve");
        syscall.suppress(Ok(0), &regs)?;
    } else {
        let virtual_file_backing_path = if virtual_open_backing
            && resolved.virtual_entry().is_some_and(|v| v.is_file())
        {
            let (hostname, domainname) = thread.env.uts.lock().uts_snapshot();
            let rlimits = Some(thread.env.rlimits.lock().clone());
            let open_ctx = vfs::VirtualOpenContext {
                hostname: Some(hostname),
                domainname,
                rlimits,
            };
            let content = thread
                .vfs_view()
                .resolve_virtual_open_content(&guest_path, &open_ctx)
                .unwrap_or_default();
            match materialize_virtual_file_backing(&content) {
                Ok((path, pending)) => {
                    let refreshable = guest_path == Path::new("/proc/mounts")
                        || (guest_path.starts_with("/proc")
                            && guest_path.file_name() == Some(std::ffi::OsStr::new("mountinfo")));
                    thread.work.pending_virtual_file_open = Some(pending);
                    thread.work.pending_virtual_file_refreshable = refreshable;
                    Some(path)
                }
                Err(e) => {
                    let regs = thread.tracee.registers.load::<EntryStop>()?;
                    syscall.suppress(Err(e.into_nix()), &regs)?;
                    return Ok(());
                }
            }
        } else {
            None
        };
        let is_virtual_file_open = virtual_file_backing_path.is_some();
        let effective_host_path = if let Some(ref p) = virtual_file_backing_path {
            p.as_path()
        } else if virtual_open_backing {
            Path::new("/dev/null")
        } else {
            match resolved.try_host_path() {
                Ok(hp) => hp,
                Err(e) => {
                    let regs = thread.tracee.registers.load::<EntryStop>()?;
                    syscall.suppress(Err(e.into_nix()), &regs)?;
                    return Ok(());
                }
            }
        };
        let is_virtualized = virtual_open_backing || resolved.is_mount_transformed;
        if syscall.nr == crate::registry::generated::Sysnr::name_to_handle_at && is_virtualized {
            let regs = thread.tracee.registers.load::<EntryStop>()?;
            syscall.suppress(Err(Errno::EOPNOTSUPP), &regs)?;
            return Ok(());
        }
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

        // Patch `open`/`openat`/`openat2` flags and/or `open_how.resolve` in a
        // single scratch copy when needed:
        // - virtual file open: strip `O_NOFOLLOW` for `/proc/<tracer_pid>/fd/<n>` / temp file
        // - virtual dir open: strip `O_DIRECTORY` for `/dev/null`
        // - `openat2` with rewritten path + VFS-enforced resolve flags: clear resolve flags and set `AT_FDCWD`
        let strip_flag = if is_virtual_file_open {
            libc::O_NOFOLLOW as u64
        } else if virtual_open_backing {
            libc::O_DIRECTORY as u64
        } else {
            0
        };
        let clear_openat2_resolve = use_openat2_resolve && path_rewritten;
        let need_openat2_patch = clear_openat2_resolve
            || (strip_flag != 0 && open_info.how.is_some_and(|h| (h.flags & strip_flag) != 0));
        if need_openat2_patch && let Some(how) = open_info.how {
            let how_size = (syscall.args[3] as usize).clamp(24, 256);
            let mut how_buf = vec![0u8; how_size];
            if how_size > 24 {
                let _ = thread
                    .tracee
                    .memory
                    .read_exact_into(syscall.args[2], &mut how_buf);
            }
            let patched_flags = how.flags & !strip_flag;
            let patched_resolve = if clear_openat2_resolve {
                how.resolve & vfs::resolve::RESOLVE_CACHED
            } else {
                how.resolve
            };
            how_buf[0..8].copy_from_slice(&patched_flags.to_ne_bytes());
            how_buf[8..16].copy_from_slice(&how.mode.to_ne_bytes());
            how_buf[16..24].copy_from_slice(&patched_resolve.to_ne_bytes());

            let how_alloc = super::scratch::allocate_scratch_memory(thread, syscall, how_size)?;
            thread.tracee.memory.write_bytes(*how_alloc, &how_buf)?;

            let regs = thread.tracee.registers.load::<EntryStop>()?;
            regs.with(|r| {
                if clear_openat2_resolve {
                    r.syscall.args[0] = libc::AT_FDCWD as u64;
                }
                r.syscall.args[2] = *how_alloc;
            })?;
        } else if strip_flag != 0 {
            use crate::registry::generated::Sysnr::*;
            let regs = thread.tracee.registers.load::<EntryStop>()?;
            match syscall.nr {
                #[cfg(target_arch = "x86_64")]
                open => {
                    regs.with(|r| r.syscall.args[1] &= !strip_flag)?;
                }
                openat => {
                    regs.with(|r| r.syscall.args[2] &= !strip_flag)?;
                }
                _ => {}
            }
        }

        if def.is_chown() {
            if resolved
                .host_path()
                .is_some_and(|hp| fs::symlink_metadata(hp).is_err())
            {
                // Let it proceed to kernel for ENOENT
            } else {
                let (owner, group) = if syscall.nr == crate::registry::generated::Sysnr::fchownat {
                    (syscall.args[2] as u32, syscall.args[3] as u32)
                } else {
                    (syscall.args[1] as u32, syscall.args[2] as u32)
                };
                if let Some(hp) = resolved.host_path() {
                    let vfs = thread.vfs_view();
                    super::stat::record_virtual_owner_for_host_path(&vfs, hp, owner, group);
                } else {
                    let guest_ino = vfs::VFS::virtual_dir_inode(&guest_path);
                    thread.vfs_view().set_virtual_owner(
                        guest_ino,
                        (owner != u32::MAX).then_some(owner),
                        (group != u32::MAX).then_some(group),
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
            let vfs = thread.vfs_view();
            syscall.tracked.statfs_is_ro = vfs
                .is_read_only(&resolved.guest_path, &cwd)
                .unwrap_or(false);
            syscall.tracked.statfs_f_type = vfs.statfs_f_type(&resolved.guest_path, &cwd);
        }

        if !resolved.post_mutations.is_empty() {
            syscall.tracked.post_mutations = resolved.post_mutations.clone();
        }

        if matches!(
            syscall.nr,
            crate::registry::generated::Sysnr::unlink | crate::registry::generated::Sysnr::unlinkat
        ) && (syscall.nr == crate::registry::generated::Sysnr::unlink
            || (syscall.args[2] & libc::AT_REMOVEDIR as u64) == 0)
            && thread.vfs_view().has_virtual_unix_sockets()
            && let Some(hp) = resolved.host_path()
        {
            use std::os::unix::fs::MetadataExt;
            let vfs = thread.vfs_view();
            syscall.tracked.unlinked_virtual_sock = fs::symlink_metadata(hp)
                .ok()
                .map(|m| (m.dev(), m.ino()))
                .filter(|&(dev, ino)| vfs.is_virtual_unix_socket(dev, ino));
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
                let vfs = thread.vfs_view();
                let writable = !vfs.is_read_only(&guest_path, &cwd).unwrap_or(false);
                let is_lower = writable
                    && resolved
                        .host_path()
                        .is_some_and(|hp| vfs.is_lower_overlay_backing(&guest_path, hp));
                (writable, is_lower)
            };
            syscall.tracked.open_is_writable_mount = is_writable_mount;
            syscall.tracked.open_is_lower_overlay = is_lower_overlay;
            if def.is_open()
                && !virtual_open_backing
                && !is_virtual_file_open
                && !open_info.is_opath()
                && is_writable_mount
                && !is_lower_overlay
            {
                const CAP_DAC_OVERRIDE_BIT: u32 = 1;
                let has_dac_override = (thread.env.identity.lock().caps.effective
                    & (1u64 << CAP_DAC_OVERRIDE_BIT))
                    != 0;
                if has_dac_override && let Some(flags) = open_info.flags {
                    let needed_owner_bits: u32 = match (flags as i32) & libc::O_ACCMODE {
                        libc::O_RDONLY => 0o400,
                        libc::O_WRONLY => 0o200,
                        libc::O_RDWR => 0o600,
                        _ => 0,
                    };
                    if needed_owner_bits != 0
                        && let Ok(meta) = effective_host_path.symlink_metadata()
                    {
                        use std::os::unix::fs::{MetadataExt, PermissionsExt};
                        // SAFETY: side-effect-free host effective UID query.
                        let host_euid = unsafe { libc::geteuid() };
                        let orig_mode = meta.mode() & 0o7777;
                        if meta.is_file()
                            && meta.uid() == host_euid
                            && (orig_mode & needed_owner_bits) != needed_owner_bits
                            && fs::set_permissions(
                                effective_host_path,
                                fs::Permissions::from_mode(orig_mode | needed_owner_bits),
                            )
                            .is_ok()
                        {
                            syscall.tracked.temp_chmod_restore =
                                Some((effective_host_path.to_path_buf(), orig_mode));
                        }
                    }
                }
            }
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

/// Returns `true` for special inode types (`S_IFCHR`, `S_IFBLK`, `S_IFIFO`,
/// `S_IFSOCK`) where Linux `may_open`/`inode_permission` permits write opens
/// and `access(W_OK)` even on a read-only mount.
#[allow(clippy::unnecessary_cast)]
fn is_special_file_mode(file_mode: u32) -> bool {
    let fmt = file_mode & libc::S_IFMT as u32;
    fmt == libc::S_IFCHR as u32
        || fmt == libc::S_IFBLK as u32
        || fmt == libc::S_IFIFO as u32
        || fmt == libc::S_IFSOCK as u32
}

/// Evaluates Linux `access(2)` / `faccessat(2)` / `faccessat2(2)` permission
/// checks against `VirtualIdentity` (`ruid`/`rgid` by default, `euid`/`egid`
/// when `AT_EACCESS` is set) and VFS mount writability (`EROFS` for `W_OK` on
/// read-only mounts except special inodes matching `is_special_file_mode`, and
/// Linux root `uid == 0` `CAP_DAC_OVERRIDE` rules including requiring at least
/// one execute bit for `X_OK` on non-directories).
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
    if (mode & libc::W_OK) != 0 && is_ro && !is_special_file_mode(file_mode) {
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
    guest_path: &Path,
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
    let is_statx = match def.args[stat_buf_ptr_arg_idx].kind {
        ArgKind::StructPtr {
            struct_name: "statx",
            ..
        } => true,
        ArgKind::StructPtr {
            struct_name: "stat",
            ..
        } => false,
        _ => bail!(
            "Unsupported stat struct for synthesize: {:?}",
            def.args[stat_buf_ptr_arg_idx].kind
        ),
    };

    let cwd = thread.env.cwd();
    let (base_uid, base_gid) = {
        let id = thread.env.identity.lock();
        (id.base_uid, id.base_gid)
    };
    let (vstat, mount_id, is_mount_root) = {
        let vfs = thread.vfs_view();
        let entry = resolved_path
            .virtual_entry()
            .cloned()
            .unwrap_or_else(|| vfs::VirtualEntry::dir(vfs.has_writable_mount_below(guest_path)));
        (
            vfs.resolve_virtual_stat(guest_path, &entry, &cwd, base_uid, base_gid),
            vfs.mount_id_for(guest_path, &cwd),
            vfs.is_path_mount_point(guest_path) || guest_path == Path::new("/"),
        )
    };

    debug!(
        stat_buf_ptr = %util::fmt::Hex(stat_buf_ptr),
        ?vstat,
        ?mount_id,
        is_mount_root,
        "Injected synthesized stat for virtual entry"
    );
    super::stat::write_virtual_stat(
        thread,
        syscall,
        stat_buf_ptr,
        is_statx,
        &vstat,
        mount_id,
        is_mount_root,
    )
}

/// Intercepts `open*` calls on `cgroup.{procs,threads,events}` inside a
/// `Cgroup2Filesystem`: flushes pending writes and syncs `cgroup.procs`/
/// `cgroup.events` before reads, and redirects writable `cgroup.{procs,threads}`
/// opens to an unlinked staging file tracked by `PidMap::pending_cgroup_writes`.
fn try_cgroup_control_open_entry(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    guest_path: &Path,
    path_idx: usize,
    def: &SyscallDef,
) -> anyhow::Result<std::ops::ControlFlow<()>> {
    use std::io::Write;
    let Some(pid_map) = thread.env.pid_map.clone() else {
        return Ok(std::ops::ControlFlow::Continue(()));
    };
    let Some((_mp, host_root, rel)) = thread.vfs_view().cgroup2_info_for(guest_path) else {
        return Ok(std::ops::ControlFlow::Continue(()));
    };
    let Some(file_name) = rel.file_name().and_then(|n| n.to_str()) else {
        return Ok(std::ops::ControlFlow::Continue(()));
    };
    if !matches!(
        file_name,
        "cgroup.procs" | "cgroup.threads" | "cgroup.events"
    ) {
        return Ok(std::ops::ControlFlow::Continue(()));
    }
    let rel_dir = rel.parent().unwrap_or(Path::new(""));
    let cg_rel_path = vfs::canonical_cgroup_rel_path(rel_dir);

    let flags = if syscall.nr == crate::registry::generated::Sysnr::creat {
        (libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC) as u64
    } else if let Some((idx, _)) = def.flags_arg_find("open_flags") {
        syscall.args[idx]
    } else if let Some((idx, _)) = def.struct_arg_find("open_how") {
        let how_ptr = syscall.args[idx];
        let Some(f) = super::try_guest_entry(thread, syscall, |mem| mem.read_word(how_ptr))? else {
            return Ok(std::ops::ControlFlow::Break(()));
        };
        f
    } else {
        0
    };

    let is_opath = (flags & libc::O_PATH as u64) != 0;
    let accmode = (flags as i32) & libc::O_ACCMODE;
    let is_trunc = (flags & libc::O_TRUNC as u64) != 0;
    let is_write = !is_opath && (accmode == libc::O_WRONLY || accmode == libc::O_RDWR || is_trunc);

    if !is_write {
        let mut pm = pid_map.lock();
        pm.flush_pending_cgroup_writes();
        pm.sync_cgroup_dir_files(&host_root, &cg_rel_path);
        return Ok(std::ops::ControlFlow::Continue(()));
    }

    if file_name == "cgroup.events" {
        return Ok(std::ops::ControlFlow::Continue(()));
    }

    // Read-only cgroup2 mount rejects writes with EROFS.
    let cwd = thread.env.cwd();
    if thread
        .vfs_view()
        .is_read_only(guest_path, &cwd)
        .unwrap_or(false)
    {
        let regs = thread.tracee.registers.load::<EntryStop>()?;
        syscall.suppress(Err(Errno::EROFS), &regs)?;
        return Ok(std::ops::ControlFlow::Break(()));
    }

    // Ensure the parent cgroup directory exists before staging the write.
    let host_file = host_root.join(&rel);
    if host_file.symlink_metadata().is_err() {
        return Ok(std::ops::ControlFlow::Continue(()));
    }

    let mut temp_file = tempfile::NamedTempFile::new()?;
    temp_file.write_all(b"")?;
    temp_file.flush()?;
    let temp_path = temp_file.path().to_path_buf();
    let crope = temp_path.try_to_crope().nix()?;
    let allocation = super::scratch::allocate_scratch_memory(thread, syscall, crope.len())?;
    thread.tracee.memory.write_rope(&allocation, crope)?;

    let regs = thread.tracee.registers.load::<EntryStop>()?;
    regs.with(|r| r.syscall.args[path_idx] = *allocation)?;

    syscall.tracked.open_guest_path = Some(guest_path.to_path_buf());
    syscall.tracked.open_is_cloexec = (flags & libc::O_CLOEXEC as u64) != 0;
    syscall.tracked.open_is_writable_mount = true;
    syscall.tracked.is_write = true;
    thread.work.pending_cgroup_open = Some(crate::tracer::work_state::PendingCgroupOpen {
        host_cgroup_root: host_root,
        cgroup_rel_path: cg_rel_path,
        caller_host_tgid: thread.tgid,
        temp_file,
        initial_bytes: Vec::new(),
    });
    Ok(std::ops::ControlFlow::Break(()))
}

/// Materialize a purely virtual file's bytes into an anonymous `memfd`
/// (preferred on non-Android Linux so nothing hits disk) or a `NamedTempFile`
/// fallback (Android SELinux / older kernels), returning the path to pass to
/// the kernel `open*` syscall and the handle kept alive until exit stop.
fn materialize_virtual_file_backing(
    content: &[u8],
) -> std::io::Result<(PathBuf, crate::tracer::work_state::PendingVirtualFileOpen)> {
    use std::io::{Seek, SeekFrom, Write};

    #[cfg(not(target_os = "android"))]
    {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let name = c"mirage-vfile";
        let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
        if fd >= 0 {
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            let mut file = std::fs::File::from(owned);
            if !content.is_empty() {
                file.write_all(content)?;
                file.seek(SeekFrom::Start(0))?;
            }
            let proc_path = PathBuf::from(format!(
                "/proc/{}/fd/{}",
                std::process::id(),
                file.as_raw_fd()
            ));
            return Ok((
                proc_path,
                crate::tracer::work_state::PendingVirtualFileOpen::Memfd(OwnedFd::from(file)),
            ));
        }
    }

    let mut temp_file = tempfile::NamedTempFile::new()?;
    if !content.is_empty() {
        temp_file.write_all(content)?;
        temp_file.flush()?;
        temp_file.as_file_mut().seek(SeekFrom::Start(0))?;
    }
    let path = temp_file.path().to_path_buf();
    Ok((
        path,
        crate::tracer::work_state::PendingVirtualFileOpen::TempFile(temp_file),
    ))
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
        // transparent /proc magic link (except `Mount::Proc`, which maps
        // `/proc/<guest_pid>/...` to `/proc/<host_pid>/...`).
        Some(r)
            if r.host_path != r.resolved_guest_path
                && !thread.vfs_view().is_proc_mount(&r.resolved_guest_path) =>
        {
            return None;
        }
        Some(r) => r.resolved_guest_path.clone(),
        None => {
            let path_info = crate::registry::GLOBAL_REGISTRY
                .paths(syscall.nr, &syscall.args, &thread.tracee)
                .ok()
                .and_then(|p| p.source_or_single())?;
            resolve_guest_path(thread, path_info.path?, path_info.dirfd).ok()?
        }
    };

    let (self_pid, self_tgid) = proc_fd::proc_self_ids(thread, &guest_path);
    match proc_fd::parse_self_proc_link(&guest_path, self_pid, self_tgid)? {
        proc_fd::SelfProcLink::Cwd => {
            let cwd = thread.env.cwd();
            let root = thread.env.root();
            if root == Path::new("/") {
                Some(cwd)
            } else if let Ok(rel) = cwd.strip_prefix(&root) {
                Some(if rel.as_os_str().is_empty() {
                    PathBuf::from("/")
                } else {
                    Path::new("/").join(rel)
                })
            } else {
                Some(cwd)
            }
        }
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
    fn test_join_guest_path_with_root() {
        let base = Path::new("/jail/sub");
        let root = Path::new("/jail");
        assert_eq!(
            join_guest_path_with_root(Path::new("/"), base, Path::new("/")),
            PathBuf::from("/")
        );
        assert_eq!(
            join_guest_path_with_root(Path::new("/etc/hosts"), base, Path::new("/")),
            PathBuf::from("/etc/hosts")
        );
        assert_eq!(
            join_guest_path_with_root(Path::new("/"), base, root),
            PathBuf::from("/jail/")
        );
        assert_eq!(
            join_guest_path_with_root(Path::new("///"), base, root),
            PathBuf::from("/jail/")
        );
        assert_eq!(
            join_guest_path_with_root(Path::new("/etc/hosts"), base, root),
            PathBuf::from("/jail/etc/hosts")
        );
        assert_eq!(
            join_guest_path_with_root(Path::new("/../etc"), base, root),
            PathBuf::from("/jail/../etc")
        );
        assert_eq!(
            join_guest_path_with_root(Path::new("/sub/"), base, root),
            PathBuf::from("/jail/sub/")
        );
        assert_eq!(
            join_guest_path_with_root(Path::new("rel/file"), base, root),
            PathBuf::from("/jail/sub/rel/file")
        );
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
        // Special files bypass EROFS for W_OK on read-only mounts (subject to DAC).
        #[allow(clippy::unnecessary_cast)]
        for special_fmt in [
            libc::S_IFCHR as u32,
            libc::S_IFBLK as u32,
            libc::S_IFIFO as u32,
            libc::S_IFSOCK as u32,
        ] {
            assert_eq!(
                evaluate_access_permissions(
                    libc::W_OK,
                    0,
                    false,
                    true,
                    special_fmt | 0o666,
                    9999,
                    9999,
                    &id
                ),
                Ok(())
            );
            assert_eq!(
                evaluate_access_permissions(
                    libc::W_OK,
                    0,
                    false,
                    true,
                    special_fmt | 0o444,
                    9999,
                    9999,
                    &id
                ),
                Err(Errno::EACCES)
            );
        }
        #[allow(clippy::unnecessary_cast)]
        for ro_fmt in [libc::S_IFREG as u32, libc::S_IFDIR as u32] {
            assert_eq!(
                evaluate_access_permissions(
                    libc::W_OK,
                    0,
                    ro_fmt == libc::S_IFDIR as u32,
                    true,
                    ro_fmt | 0o777,
                    1000,
                    1000,
                    &id
                ),
                Err(Errno::EROFS)
            );
        }
    }
}
