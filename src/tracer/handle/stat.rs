use std::{mem, ops::ControlFlow};

use anyhow::Result;
use nix::errno::Errno;
use tracing::{debug, warn};
use unicat::ffi::{CStringResultExt, TryToCRope};

use crate::{
    registry::{
        ffi::{stat, statfs, statx},
        generated::Sysnr::*,
    },
    tracee::registers::EntryStop,
    tracer::{thread::TracedThread, vfs::VFS, work_state::CurrentSyscall},
};

const ST_RDONLY: i64 = 0x0001;
const ST_VALID: i64 = 0x0020;
const STATX_INO: u32 = 0x0000_0100;

/// Encodes `(major, minor)` using Linux's `st_dev` (`makedev`) bit layout so
/// `statx` `(stx_dev_major, stx_dev_minor)` matches `stat.st_dev` across
/// glibc, musl, and bionic.
pub(crate) fn linux_makedev(major: u32, minor: u32) -> u64 {
    let maj = major as u64;
    let min = minor as u64;
    ((maj & 0xffff_f000) << 32)
        | ((maj & 0x0000_0fff) << 8)
        | ((min & 0xffff_ff00) << 12)
        | (min & 0x0000_00ff)
}

pub fn fstat_synthetic_entry(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
) -> Result<ControlFlow<()>> {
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
            let buf_ptr = syscall.args[1];
            let regs = thread.tracee.registers.load::<EntryStop>()?;
            regs.with(|r| {
                r.syscall.nr = newfstatat;
                r.syscall.args[0] = libc::AT_FDCWD as u64;
                r.syscall.args[1] = *alloc;
                r.syscall.args[2] = buf_ptr;
                r.syscall.args[3] = libc::AT_SYMLINK_NOFOLLOW as u64;
            })?;
            return Ok(ControlFlow::Break(()));
        }
        return Ok(ControlFlow::Continue(()));
    }
    let Some(virtual_path) = virtual_path else {
        return Ok(ControlFlow::Continue(()));
    };

    let buf_ptr = syscall.args[1];
    if buf_ptr == 0 {
        super::suppress(thread, syscall, Err(Errno::EFAULT))?;
        return Ok(ControlFlow::Break(()));
    }

    let ino = VFS::virtual_dir_inode(&virtual_path);
    let mode = if thread.vfs.lock().has_writable_mount_below(&virtual_path) {
        0o40777u32
    } else {
        0o40555u32
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();

    let st = stat {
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
    is_read_only: bool,
) -> Result<()> {
    let f_flags = ST_VALID | if is_read_only { ST_RDONLY } else { 0 };
    let sfs = statfs {
        f_type: 0x0102_1994, // TMPFS_MAGIC
        f_bsize: 4096,
        f_blocks: 1_048_576,
        f_bfree: 1_048_576,
        f_bavail: 1_048_576,
        f_files: 65_536,
        f_ffree: 65_536,
        f_namelen: 255,
        f_frsize: 4096,
        f_flags,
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
        is_read_only,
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
    let (is_synthetic, virtual_path) = {
        let files = thread.env.files.lock();
        (
            files.synthetic_fds.contains(&fd),
            files.fd_paths.get(&fd).cloned(),
        )
    };
    if !is_synthetic {
        return Ok(ControlFlow::Continue(()));
    }

    let is_read_only = virtual_path
        .as_deref()
        .is_none_or(|p| !thread.vfs.lock().has_writable_mount_below(p));
    write_synthetic_statfs_entry(thread, syscall, syscall.args[1], is_read_only)?;
    Ok(ControlFlow::Break(()))
}

/// Ensures `ST_RDONLY` is set in `struct statfs.f_flags` for `statfs`/`fstatfs`
/// calls targeting read-only virtual mounts.
pub fn statfs_flags_rewrite_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) {
    let Ok(0) = syscall.result else {
        return;
    };

    let is_ro = match syscall.nr {
        statfs => syscall.tracked.statfs_is_ro,
        fstatfs => {
            let fd = syscall.args[0];
            let files = thread.env.files.lock();
            match files.fd_paths.get(&fd) {
                Some(path) => {
                    let cwd = thread.env.cwd();
                    thread.vfs.lock().is_read_only(path, &cwd).unwrap_or(false)
                }
                None => false,
            }
        }
        _ => false,
    };

    if !is_ro {
        return;
    }

    let buf_ptr = syscall.args[1];
    let flags_addr = buf_ptr + mem::offset_of!(statfs, f_flags) as u64;
    match thread.tracee.memory.read_word(flags_addr) {
        Ok(flags) => {
            let updated = flags | (ST_RDONLY | ST_VALID) as u64;
            if let Err(e) = thread.tracee.memory.write_word(flags_addr, updated) {
                warn!(?e, "statfs ST_RDONLY rewrite failed");
            }
        }
        Err(e) => warn!(?e, "statfs f_flags read failed"),
    }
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
    let dev_offset = mem::offset_of!(stat, st_dev) as u64;
    let ino_offset = mem::offset_of!(stat, st_ino) as u64;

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
    let mask_bytes = thread
        .tracee
        .memory
        .read_bytes(buf_ptr + mem::offset_of!(statx, stx_mask) as u64, 4)?;
    if mask_bytes.len() < 4 {
        return Err(Errno::EFAULT);
    }
    let stx_mask = u32::from_ne_bytes([mask_bytes[0], mask_bytes[1], mask_bytes[2], mask_bytes[3]]);
    if stx_mask & STATX_INO == 0 {
        return Ok(());
    }

    let dev_offset = mem::offset_of!(statx, stx_dev_major) as u64;
    let dev_bytes = thread.tracee.memory.read_bytes(buf_ptr + dev_offset, 8)?;
    if dev_bytes.len() < 8 {
        return Err(Errno::EFAULT);
    }
    let major = u32::from_ne_bytes([dev_bytes[0], dev_bytes[1], dev_bytes[2], dev_bytes[3]]);
    let minor = u32::from_ne_bytes([dev_bytes[4], dev_bytes[5], dev_bytes[6], dev_bytes[7]]);
    let host_dev = linux_makedev(major, minor);

    let ino_offset = mem::offset_of!(statx, stx_ino) as u64;
    let host_ino = thread.tracee.memory.read_word(buf_ptr + ino_offset)?;
    let guest_ino = thread.vfs.lock().get_guest_inode(host_dev, host_ino);

    thread
        .tracee
        .memory
        .write_word(buf_ptr + ino_offset, guest_ino)?;
    debug!(
        major,
        minor, host_dev, host_ino, guest_ino, "Virtualized statx inode"
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_linux_makedev_matches_libc() {
        for (maj, min) in [(0, 0), (0, 42), (8, 1), (259, 3), (4096, 1024)] {
            assert_eq!(
                linux_makedev(maj, min),
                libc::makedev(maj, min) as u64,
                "makedev({maj}, {min}) mismatch"
            );
        }
    }

    #[test]
    fn test_statx_field_offsets() {
        assert_eq!(mem::offset_of!(statx, stx_mask), 0);
        assert_eq!(mem::offset_of!(statx, stx_ino), 32);
        assert_eq!(mem::offset_of!(statx, stx_dev_major), 136);
        assert_eq!(mem::offset_of!(statx, stx_dev_minor), 140);
    }
}
