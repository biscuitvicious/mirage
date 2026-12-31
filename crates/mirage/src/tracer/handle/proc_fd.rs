use std::{
    ffi::OsString,
    fs::{self, File},
    io::{self, SeekFrom, prelude::Seek},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::fs::PermissionsExt,
    },
    path::{Component, Path, PathBuf},
};

use anyhow::Result;
use nix::unistd::Pid;
use tempfile::NamedTempFile;
use tracing::{debug, error, info, warn};

use Component::{Normal, RootDir};

use crate::tracer::{
    thread::TracedThread,
    vfs::{Intent, Links},
};

/// Returns the `(pid, tgid)` pair used when interpreting `/proc/<who>/...`
/// magic links for `thread`: virtual guest `(guest_tid, guest_tgid)` when
/// `--init` mode is active on a `Mount::Proc` mount, otherwise host
/// `(thread.pid, thread.tgid)`.
pub(crate) fn proc_self_ids(thread: &TracedThread, path: &Path) -> (Pid, i32) {
    if let Some(pid_map) = &thread.env.pid_map
        && thread.vfs_view().is_proc_mount(path)
        && let Some(entry) = pid_map.lock().get_by_host(thread.pid.as_raw())
    {
        return (Pid::from_raw(entry.guest_tid), entry.guest_tgid);
    }
    (thread.pid, thread.tgid)
}

/// Returns `true` if `bytes` is the exact decimal representation of `pid`,
/// matching `pid.as_raw().to_string()` without allocating.
pub(crate) fn is_pid_bytes(bytes: &[u8], pid: Pid) -> bool {
    is_i32_bytes(bytes, pid.as_raw())
}

fn is_i32_bytes(bytes: &[u8], val: i32) -> bool {
    use std::io::Write;
    let mut buf = [0u8; 16];
    let mut cursor = io::Cursor::new(&mut buf[..]);
    write!(cursor, "{val}").expect("i32 decimal fits in 16 bytes");
    let len = cursor.position() as usize;
    bytes == &buf[..len]
}

/// Parsed `/proc` magic link belonging to the current traced thread or its
/// thread group (`self`, `thread-self`, `<pid>`, `<tgid>`, or
/// `<self|thread-self|pid|tgid>/task/<pid>`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SelfProcLink<'a> {
    Cwd,
    Root,
    Exe,
    Fd {
        fd: u64,
        /// Remaining path components after `/proc/.../fd/<N>` (if any).
        rest: Vec<Component<'a>>,
    },
}

/// Parses an absolute `/proc/...` magic link path belonging to `(pid, tgid)`,
/// normalizing `.` and repeated `/` segments via `Path::components()`.
pub(crate) fn parse_self_proc_link<'a>(
    path: &'a Path,
    pid: Pid,
    tgid: i32,
) -> Option<SelfProcLink<'a>> {
    use std::os::unix::ffi::OsStrExt;
    if !path.is_absolute() {
        return None;
    }

    let mut comps = path.components();
    if comps.next() != Some(RootDir) {
        return None;
    }
    match comps.next() {
        Some(Normal(p)) if p == "proc" => {}
        _ => return None,
    }

    let who = match comps.next() {
        Some(Normal(w)) => w.as_bytes(),
        _ => return None,
    };
    let matches_self = who == b"self"
        || who == b"thread-self"
        || is_pid_bytes(who, pid)
        || is_i32_bytes(who, tgid);
    if !matches_self {
        return None;
    }

    let next = match comps.next() {
        Some(Normal(n)) => n.as_bytes(),
        _ => return None,
    };
    let target = if next == b"task" {
        let tid = match comps.next() {
            Some(Normal(t)) => t.as_bytes(),
            _ => return None,
        };
        if !is_pid_bytes(tid, pid) && !is_i32_bytes(tid, tgid) {
            return None;
        }
        match comps.next() {
            Some(Normal(t)) => t.as_bytes(),
            _ => return None,
        }
    } else {
        next
    };

    match target {
        b"cwd" if comps.next().is_none() => Some(SelfProcLink::Cwd),
        b"root" if comps.next().is_none() => Some(SelfProcLink::Root),
        b"exe" if comps.next().is_none() => Some(SelfProcLink::Exe),
        b"fd" => {
            let fd_os = match comps.next() {
                Some(Normal(n)) => n,
                _ => return None,
            };
            let fd = fd_os.to_str()?.parse::<u64>().ok()?;
            let rest: Vec<Component<'a>> = comps.collect();
            Some(SelfProcLink::Fd { fd, rest })
        }
        _ => None,
    }
}

/// Rewrites `/proc/self/<rest>` to `/proc/<tgid>/<rest>` and
/// `/proc/thread-self/<rest>` to `/proc/<tgid>/task/<pid>/<rest>` (normalizing
/// `.` segments) whenever there is at least one component after `self` or
/// `thread-self`, so VFS symlink resolution never resolves `/proc/self` or
/// `/proc/thread-self` in the tracer's own PID context.
pub(crate) fn rewrite_proc_self_prefix(path: &Path, pid: Pid, tgid: i32) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    if !path.is_absolute() {
        return None;
    }
    let trailing_slash = crate::tracer::vfs::resolve::has_trailing_slash(path);
    let mut comps = path.components();
    if comps.next() != Some(RootDir) {
        return None;
    }
    match comps.next() {
        Some(Normal(p)) if p == "proc" => {}
        _ => return None,
    }
    let who = match comps.next() {
        Some(Normal(w)) => w.as_bytes(),
        _ => return None,
    };
    let mut out = if who == b"self" {
        PathBuf::from(format!("/proc/{tgid}"))
    } else if who == b"thread-self" {
        PathBuf::from(format!("/proc/{tgid}/task/{}", pid.as_raw()))
    } else {
        return None;
    };

    let rest: Vec<Component<'_>> = comps.collect();
    if rest.is_empty() {
        // Leave bare `/proc/self` and `/proc/thread-self` untouched so
        // `readlink("/proc/self")` returns `<tgid>` from the kernel.
        return None;
    }
    for c in rest {
        out.push(c.as_os_str());
    }
    if trailing_slash {
        let mut os = out.into_os_string();
        os.push("/");
        out = PathBuf::from(os);
    }
    Some(out)
}

/// Parse a `/proc/<pid>/fd/<n>` or `/proc/self/fd/<n>` path and return the raw
/// FD number.
///
/// These paths are Linux *magic links* — special `/proc` symlinks that refer to
/// open file descriptions rather than filesystem paths. See `doc/Magic Link.md`
/// for background.
///
/// `/proc/self` is treated as `tracee_pid` since these paths are interpreted
/// from the guest's perspective, where "self" means the tracee, not the tracer.
pub(crate) fn parse_proc_fd_path(path: &Path, tracee_pid: Pid) -> Option<RawFd> {
    match parse_self_proc_link(path, tracee_pid, tracee_pid.as_raw()) {
        Some(SelfProcLink::Fd { fd, rest }) if rest.is_empty() => RawFd::try_from(fd).ok(),
        _ => None,
    }
}

fn copy_proc_fd_to_temp(fd: RawFd, pid: Pid, temp_file: &NamedTempFile) -> Result<bool> {
    let mut file = match open_proc_fd(fd, pid) {
        Ok(f) => f,
        Err(e) => {
            warn!(%pid, %fd, %e, "Failed to open tracee FD for copy");
            return Ok(false);
        }
    };

    let result = io::copy(&mut file, &mut temp_file.as_file());
    match result {
        Ok(num_bytes) => {
            info!(%pid, %fd, %num_bytes, "pidfd_getfd copy succeeded");
            Ok(true)
        }
        Err(e) => {
            warn!(%pid, %fd, %e, "pidfd_getfd copy failed");
            Ok(false)
        }
    }
}

fn open_proc_fd(tracee_fd: RawFd, tracee_pid: Pid) -> io::Result<File> {
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, tracee_pid.as_raw(), 0) };
    if pidfd < 0 {
        return Err(io::Error::last_os_error());
    }
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd as RawFd) };

    let local_fd = unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd.as_raw_fd(), tracee_fd, 0) };
    if local_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let local_fd = local_fd as RawFd;

    let mut file = unsafe { File::from_raw_fd(local_fd) };

    file.seek(SeekFrom::Start(0))?;

    Ok(file)
}

/// Read the shebang interpreter line from a file, with a fallback for magic
/// links.
///
/// First tries to open `host_path` directly. If that fails (e.g. Android
/// SELinux blocks `open(2)` on `/proc/<pid>/fd/<n>` magic links — see
/// `doc/Magic Link.md`), falls back to duplicating the tracee's FD via
/// `pidfd_getfd(2)` (requires Linux 5.6+).
pub(crate) fn read_shebang_via_proc_fd(
    host_path: &Path,
    tracee_pid: Pid,
) -> Result<Option<OsString>> {
    match File::open(host_path) {
        Ok(file) => {
            if let Some(interp) = util::interp::read_script_interpreter(file)? {
                return Ok(Some(interp));
            }
        }
        Err(e) => {
            debug!(?host_path, %e, "Failed to open host script for shebang reading");
        }
    }
    read_shebang_from_proc_fd(host_path, tracee_pid)
}

fn read_shebang_from_proc_fd(host_path: &Path, tracee_pid: Pid) -> Result<Option<OsString>> {
    let Some(fd) = parse_proc_fd_path(host_path, tracee_pid) else {
        return Ok(None);
    };

    let file = match open_proc_fd(fd, tracee_pid) {
        Ok(f) => f,
        Err(e) => {
            debug!(pid = %tracee_pid, %fd, %e, "Failed to open tracee FD for shebang reading");
            return Ok(None);
        }
    };

    util::interp::read_script_interpreter(file)
}

/// Copy the readlink target of a proc fd path into `temp_file`, returning the
/// path copied from.
///
/// Calls `fs::read_link` on `proc_fd_path`, then tries `fs::copy` to
/// `temp_file`. If the target is relative and the direct copy fails, retries
/// joined to `tracee_cwd`.
fn copy_via_readlink(
    proc_fd_path: &Path,
    tracee_cwd: &Path,
    temp_file: &NamedTempFile,
) -> Result<PathBuf> {
    let target = fs::read_link(proc_fd_path).map_err(|e| {
        anyhow::anyhow!("Failed to readlink proc fd path {:?}: {}", proc_fd_path, e)
    })?;
    let target_is_absolute = target.is_absolute();
    let target_str = target.to_string_lossy().to_string();
    let target_exists = target.try_exists().unwrap_or(false);
    let target_metadata = fs::symlink_metadata(&target);

    info!(
        ?proc_fd_path,
        ?target,
        target_str,
        target_is_absolute,
        target_exists,
        ?target_metadata,
        ?tracee_cwd,
        "read_link fallback details"
    );

    match fs::copy(&target, temp_file.path()) {
        Ok(_) => Ok(target),
        Err(copy_err) => {
            let copy_err_kind = copy_err.kind();
            let copy_err_raw = copy_err.raw_os_error();

            if !target_is_absolute {
                let resolved = tracee_cwd.join(&target);
                info!(
                    ?target,
                    ?resolved,
                    ?tracee_cwd,
                    "Attempting CWD-relative resolution"
                );
                match fs::copy(&resolved, temp_file.path()) {
                    Ok(_) => Ok(resolved),
                    Err(cwd_err) => {
                        error!(
                            ?proc_fd_path,
                            ?target,
                            ?resolved,
                            ?copy_err,
                            copy_err_kind = ?copy_err_kind,
                            copy_err_raw = ?copy_err_raw,
                            ?cwd_err,
                            ?tracee_cwd,
                            "Both absolute and CWD-relative copy failed"
                        );
                        Err(anyhow::anyhow!(
                            "Failed to copy proc fd path {:?} (target {:?}, resolved {:?}): original={:?}, cwd_relative={:?}",
                            proc_fd_path,
                            target,
                            resolved,
                            copy_err,
                            cwd_err
                        ))
                    }
                }
            } else {
                error!(
                    ?proc_fd_path,
                    ?target,
                    ?copy_err,
                    copy_err_kind = ?copy_err_kind,
                    copy_err_raw = ?copy_err_raw,
                    ?tracee_cwd,
                    "Copy of readlink target failed"
                );
                Err(anyhow::anyhow!(
                    "Failed to copy proc fd path {:?} (target {:?}): {:?}",
                    proc_fd_path,
                    target,
                    copy_err
                ))
            }
        }
    }
}

/// Copy a magic link target to a temporary file, returning its guest-visible
/// path.
///
/// Magic links (`/proc/<pid>/fd/<n>`) cannot be copied or executed directly on
/// Android because SELinux denies `open(2)` on them from a different process.
/// This function produces a real, executable file that can be passed to the
/// kernel. See `doc/Magic Link.md` for full background.
///
/// Strategy (in order):
/// 1. Direct `fs::copy` (works on Linux, fails with EACCES on Android).
/// 2. `pidfd_getfd(2)` to duplicate the tracee's FD (requires Linux 5.6+).
/// 3. `readlink(2)` on the magic link as a last resort.
pub(crate) fn reify_proc_fd(thread: &mut TracedThread, proc_fd_path: &Path) -> Result<PathBuf> {
    // Resolve the guest /tmp to find where to create a temp file on the host.
    // We use Write intent to ensure it goes to an upper layer.
    let guest_tmp = Path::new("/tmp");
    let resolved_guest_tmp =
        thread
            .vfs_view()
            .resolve(guest_tmp, Intent::Write, Links::Follow, Path::new("/"))?;
    thread.vfs_view().commit(&resolved_guest_tmp.mutations)?;

    let temp_file = NamedTempFile::new_in(resolved_guest_tmp.try_into_host_path()?)?;

    // /proc/<pid>|self/fd/<n> is a magic symlink to the real file. On Linux,
    // fs::copy works because the kernel serves the open fd. On Android
    // (SELinux), open() on /proc/<pid>/fd/<n> returns EACCES.
    let source_path = match fs::copy(proc_fd_path, temp_file.path()) {
        Ok(_) => proc_fd_path.to_path_buf(),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            let cwd = thread.env.cwd();
            info!(
                ?proc_fd_path,
                ?cwd,
                "Direct copy of proc fd link failed with EACCES, trying pidfd_getfd"
            );

            if let Some(fd) = parse_proc_fd_path(proc_fd_path, thread.pid) {
                match copy_proc_fd_to_temp(fd, thread.pid, &temp_file) {
                    Ok(true) => proc_fd_path.to_path_buf(),
                    Ok(false) => {
                        info!(
                            ?proc_fd_path,
                            "pidfd_getfd failed, falling back to readlink"
                        );
                        copy_via_readlink(proc_fd_path, &cwd, &temp_file)?
                    }
                    Err(e) => {
                        error!(?proc_fd_path, %e, "pidfd_getfd error");
                        return Err(e);
                    }
                }
            } else {
                copy_via_readlink(proc_fd_path, &cwd, &temp_file)?
            }
        }
        Err(e) => {
            return Err(anyhow::anyhow!(
                "Failed to copy proc fd path {:?}: {}",
                proc_fd_path,
                e
            ));
        }
    };

    let temp_path = temp_file.into_temp_path();
    let reified_host_path = temp_path.to_path_buf();
    let reified_guest_path = guest_tmp.join(
        temp_path
            .file_name()
            .expect("temp file must have a filename"),
    );

    // Track for cleanup
    thread.work.reified_proc_fds.push(temp_path);

    // Ensure it's executable
    {
        let mut perms = fs::metadata(&reified_host_path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&reified_host_path, perms)?;
    }

    debug!(
        ?proc_fd_path,
        ?source_path,
        ?reified_guest_path,
        ?reified_host_path,
        "Reified proc fd link for execution"
    );
    Ok(reified_guest_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn test_parse_proc_fd_path_basic() {
        let pid = Pid::from_raw(1234);
        assert_eq!(
            parse_proc_fd_path(Path::new("/proc/1234/fd/7"), pid),
            Some(7)
        );
    }

    #[test]
    fn test_parse_proc_fd_path_self() {
        let pid = Pid::from_raw(1234);
        assert_eq!(
            parse_proc_fd_path(Path::new("/proc/self/fd/7"), pid),
            Some(7)
        );
    }

    #[test]
    fn test_parse_proc_fd_path_wrong_pid() {
        let pid = Pid::from_raw(1234);
        assert_eq!(parse_proc_fd_path(Path::new("/proc/5678/fd/7"), pid), None);
    }

    #[test]
    fn test_parse_proc_fd_path_too_short() {
        let pid = Pid::from_raw(1234);
        assert_eq!(parse_proc_fd_path(Path::new("/proc/1234/fd"), pid), None);
    }

    #[test]
    fn test_parse_proc_fd_path_too_long() {
        let pid = Pid::from_raw(1234);
        assert_eq!(
            parse_proc_fd_path(Path::new("/proc/1234/fd/7/extra"), pid),
            None
        );
    }

    #[test]
    fn test_parse_proc_fd_path_not_proc() {
        let pid = Pid::from_raw(1234);
        assert_eq!(parse_proc_fd_path(Path::new("/sys/1234/fd/7"), pid), None);
    }

    #[test]
    fn test_parse_proc_fd_path_not_fd() {
        let pid = Pid::from_raw(1234);
        assert_eq!(parse_proc_fd_path(Path::new("/proc/1234/exe/7"), pid), None);
    }

    #[test]
    fn test_parse_proc_fd_path_invalid_fd() {
        let pid = Pid::from_raw(1234);
        assert_eq!(
            parse_proc_fd_path(Path::new("/proc/1234/fd/abc"), pid),
            None
        );
    }

    #[test]
    fn test_parse_proc_fd_path_large_fd() {
        let pid = Pid::from_raw(1234);
        assert_eq!(
            parse_proc_fd_path(Path::new("/proc/1234/fd/999"), pid),
            Some(999)
        );
    }

    #[test]
    fn test_is_pid_bytes() {
        assert!(is_pid_bytes(b"1234", Pid::from_raw(1234)));
        assert!(is_pid_bytes(b"0", Pid::from_raw(0)));
        assert!(is_pid_bytes(b"2147483647", Pid::from_raw(i32::MAX)));
        assert!(!is_pid_bytes(b"01234", Pid::from_raw(1234)));
        assert!(!is_pid_bytes(b"+1234", Pid::from_raw(1234)));
        assert!(!is_pid_bytes(b"1235", Pid::from_raw(1234)));
        assert!(!is_pid_bytes(b"self", Pid::from_raw(1234)));
        assert!(!is_pid_bytes(b"", Pid::from_raw(0)));
    }

    #[test]
    fn test_parse_self_proc_link_variants() {
        let tid = Pid::from_raw(2002);
        let tgid = 2000;

        assert_eq!(
            parse_self_proc_link(Path::new("/proc/self/cwd"), tid, tgid),
            Some(SelfProcLink::Cwd)
        );
        assert_eq!(
            parse_self_proc_link(Path::new("/proc/thread-self/./cwd"), tid, tgid),
            Some(SelfProcLink::Cwd)
        );
        assert_eq!(
            parse_self_proc_link(Path::new("/proc/2000/task/2002/root"), tid, tgid),
            Some(SelfProcLink::Root)
        );
        assert_eq!(
            parse_self_proc_link(Path::new("/proc/2000/exe"), tid, tgid),
            Some(SelfProcLink::Exe)
        );
        assert_eq!(
            parse_self_proc_link(Path::new("/proc/self/./fd/./7"), tid, tgid),
            Some(SelfProcLink::Fd {
                fd: 7,
                rest: vec![]
            })
        );
        assert_eq!(
            parse_self_proc_link(Path::new("/proc/2000/task/2002/fd/9/sub"), tid, tgid),
            Some(SelfProcLink::Fd {
                fd: 9,
                rest: vec![Component::Normal(std::ffi::OsStr::new("sub"))]
            })
        );
        assert_eq!(
            parse_self_proc_link(Path::new("/proc/9999/cwd"), tid, tgid),
            None
        );
        assert_eq!(
            parse_self_proc_link(Path::new("/proc/2000/task/9999/cwd"), tid, tgid),
            None
        );
        assert_eq!(
            parse_self_proc_link(Path::new("/proc/self/fd/../status"), tid, tgid),
            None
        );
    }

    #[test]
    fn test_rewrite_proc_self_prefix() {
        let tid = Pid::from_raw(2002);
        let tgid = 2000;
        assert_eq!(
            rewrite_proc_self_prefix(Path::new("/proc/self/./fd/3"), tid, tgid),
            Some(PathBuf::from("/proc/2000/fd/3"))
        );
        assert_eq!(
            rewrite_proc_self_prefix(Path::new("/proc/thread-self/cwd"), tid, tgid),
            Some(PathBuf::from("/proc/2000/task/2002/cwd"))
        );
        assert_eq!(
            rewrite_proc_self_prefix(Path::new("/proc/self"), tid, tgid),
            None
        );
        assert_eq!(
            rewrite_proc_self_prefix(Path::new("/proc/thread-self"), tid, tgid),
            None
        );
    }
}
