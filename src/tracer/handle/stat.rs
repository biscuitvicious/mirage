use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
};

use crate::registry::{
    ffi::{stat, statfs},
    generated::Sysnr::*,
};
use anyhow::Result;

use tracing::{debug, warn};

use crate::tracer::{thread::TracedThread, work_state::CurrentSyscall};

use std::{mem, ops::ControlFlow};

pub fn fstat_synthetic_entry(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    let fd = syscall.args[0];
    if !thread.env.lock().synthetic_fds.contains(&fd) {
        return Ok(ControlFlow::Continue(()));
    }

    let Some(virtual_path) = thread.env.lock().fd_paths.get(&fd).cloned() else {
        return Ok(ControlFlow::Continue(()));
    };

    let buf_ptr = syscall.args[1];
    if buf_ptr == 0 {
        return Ok(ControlFlow::Continue(()));
    }

    let mut hasher = DefaultHasher::new();
    virtual_path.hash(&mut hasher);
    let ino = (hasher.finish() % 0xFFFFFFFFFFFFF) | 0x80000000000;

    let mode = 0o40777u32;

    let st = stat {
        st_ino: ino,
        st_nlink: 2,
        st_mode: mode,
        st_size: 4096,
        st_blksize: 4096,
        st_blocks: 8,
        ..Default::default()
    };

    if super::try_guest_entry(thread, syscall, |mem| {
        mem.write_bytes(buf_ptr, st.as_bytes())
    })?
    .is_none()
    {
        return Ok(ControlFlow::Break(()));
    }

    debug!(
        fd,
        virtual_path = ?virtual_path,
        ino,
        stat = ?st,
        "FSTAT: Returning synthetic stat for virtual fd"
    );

    super::suppress(thread, syscall, Ok(0))?;
    Ok(ControlFlow::Break(()))
}

/// Writes a synthetic `tmpfs` `struct statfs` to `buf_ptr` and suppresses the
/// syscall with `Ok(0)` (or `Err(EFAULT)` if `buf_ptr` is unmapped/null).
pub(super) fn write_synthetic_statfs_entry(
    thread: &TracedThread,
    syscall: &mut CurrentSyscall,
    buf_ptr: u64,
) -> Result<()> {
    let sfs = statfs {
        f_type: 0x0102_1994, // TMPFS_MAGIC
        f_bsize: 4096,
        f_namelen: 255,
        f_frsize: 4096,
        f_flags: 0x0020, // ST_VALID
        ..Default::default()
    };

    if super::try_guest_entry(thread, syscall, |mem| {
        mem.write_bytes(buf_ptr, sfs.as_bytes())
    })?
    .is_none()
    {
        return Ok(());
    }

    debug!(
        syscall = %syscall.nr,
        buf_ptr = %util::fmt::Hex(buf_ptr),
        "STATFS: Returning synthetic tmpfs statfs"
    );
    super::suppress(thread, syscall, Ok(0))?;
    Ok(())
}

pub fn fstatfs_synthetic_entry(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
    let fd = syscall.args[0];
    if !thread.env.lock().synthetic_fds.contains(&fd) {
        return Ok(ControlFlow::Continue(()));
    }

    write_synthetic_statfs_entry(thread, syscall, syscall.args[1])?;
    Ok(ControlFlow::Break(()))
}

pub fn inode_rewrite_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) {
    let (is_stat, fstatat_nr) = (
        syscall.nr == stat
            || syscall.nr == lstat
            || syscall.nr == fstat
            || syscall.nr == newfstatat,
        newfstatat,
    );

    if is_stat && let Ok(0) = syscall.result {
        let buf_ptr = if syscall.nr == fstatat_nr {
            syscall.args[2]
        } else {
            syscall.args[1]
        };
        if let Err(e) = stat_exit(thread, buf_ptr) {
            warn!(?e, "stat inode rewrite failed");
        }
    }

    if syscall.nr == statx
        && let Ok(0) = syscall.result
    {
        let buf_ptr = syscall.args[4];
        if let Err(e) = statx_exit(thread, buf_ptr) {
            warn!(?e, "statx inode rewrite failed");
        }
    }
}

fn stat_exit(thread: &mut TracedThread, buf_ptr: u64) -> nix::Result<()> {
    let (dev_offset, ino_offset) = {
        let st: libc::stat = unsafe { mem::zeroed() };
        let base = &st as *const _ as usize;
        let dev = (&st.st_dev as *const _ as usize) - base;
        let ino = (&st.st_ino as *const _ as usize) - base;
        debug!(dev, ino, "STAT: Calculated offsets");
        (dev as u64, ino as u64)
    };

    let host_dev = thread.tracee.memory.read_word(buf_ptr + dev_offset)?;
    let host_ino = thread.tracee.memory.read_word(buf_ptr + ino_offset)?;

    let guest_ino = thread.vfs.lock().get_guest_inode(host_dev, host_ino);

    thread
        .tracee
        .memory
        .write_word(buf_ptr + ino_offset, guest_ino)?;
    debug!(host_ino, guest_ino, "Virtualized stat inode");

    Ok(())
}

fn statx_exit(thread: &mut TracedThread, buf_ptr: u64) -> nix::Result<()> {
    let dev_combined = thread.tracee.memory.read_word(buf_ptr + 144)?;
    let major = (dev_combined & 0xFFFFFFFF) as u32;
    let minor = (dev_combined >> 32) as u32;

    let host_ino = thread.tracee.memory.read_word(buf_ptr + 32)?;

    let host_dev = (major as u64) << 32 | (minor as u64);

    let guest_ino = thread.vfs.lock().get_guest_inode(host_dev, host_ino);

    thread.tracee.memory.write_word(buf_ptr + 32, guest_ino)?;
    debug!(host_ino, guest_ino, "Virtualized statx inode");

    Ok(())
}
