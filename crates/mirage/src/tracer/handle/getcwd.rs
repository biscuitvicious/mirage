use std::{
    fs, io,
    path::{Path, PathBuf},
};

use anyhow::Result;
use nix::errno::Errno;

use unicat::ffi::{CStringResultExt, TryToCRope};

use crate::tracer::{
    thread::TracedThread,
    vfs::{Intent, Links},
    work_state::CurrentSyscall,
};

/// Handles `getcwd(2)` completely at syscall entry:
/// 1. Validates that the tracked guest CWD still exists in the VFS (returning `ENOENT` if the
///    directory was unlinked or whiteouted in an overlay).
/// 2. Maps `cwd` relative to the effective virtual `chroot` root (returning `ENOENT` when `cwd`
///    is outside `root`, matching Linux `getcwd(2)`).
/// 3. Checks `required_size > max_size` (`ERANGE`) before touching guest memory, avoiding false
///    `ERANGE` when `host_cwd` is longer than `guest_cwd` and never leaking host path bytes on
///    `ERANGE`.
/// 4. Writes the NUL-terminated guest CWD via `try_guest_entry` (`EFAULT` on bad buffer) and
///    suppresses with `Ok(required_size)`.
pub fn getcwd_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let buf_addr = syscall.args[0];
    let max_size = syscall.args[1];

    let guest_path = thread.env.cwd();
    let root = thread.env.root();

    // Validate that the current working directory still exists logically in the
    // VFS (matching Linux `getcwd(2)` returning `ENOENT` for an unlinked CWD).
    let exists =
        match thread
            .vfs_view()
            .resolve(&guest_path, Intent::Read, Links::Stop, &guest_path)
        {
            Ok(res) => res
                .host_path()
                .is_none_or(|hp| fs::symlink_metadata(hp).is_ok()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(_) => true,
        };
    if !exists {
        super::suppress(thread, syscall, Err(Errno::ENOENT))?;
        return Ok(());
    }

    let visible_path = if root == Path::new("/") {
        guest_path
    } else if let Ok(rel) = guest_path.strip_prefix(&root) {
        if rel.as_os_str().is_empty() {
            PathBuf::from("/")
        } else {
            Path::new("/").join(rel)
        }
    } else {
        super::suppress(thread, syscall, Err(Errno::ENOENT))?;
        return Ok(());
    };

    let crope = visible_path.try_to_crope().nix()?;
    let required_size = crope.len() as u64;

    if required_size > max_size {
        super::suppress(thread, syscall, Err(Errno::ERANGE))?;
        return Ok(());
    }

    if super::try_guest_entry(thread, syscall, |mem| mem.write_rope(buf_addr, crope))?.is_none() {
        return Ok(());
    }

    super::suppress(thread, syscall, Ok(required_size))?;
    Ok(())
}
