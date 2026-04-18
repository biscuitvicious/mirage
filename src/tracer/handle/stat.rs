use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use anyhow::Result;
use nix::Result as NixResult;
use syscalls::Sysno::*;
use tracing::{debug, warn};

use crate::tracee::SyscallResult;
use crate::tracer::thread::TracedThread;
use crate::tracer::work_state::LastEntryStop;

use std::mem;
use std::ops::ControlFlow;

pub fn fstat_synthetic_entry(
    thread: &mut TracedThread,
    syscall: &mut LastEntryStop,
) -> Result<ControlFlow<()>> {
    let fd = syscall.args[0];
    if !thread.env.borrow().synthetic_fds.contains(&fd) {
        return Ok(ControlFlow::Continue(()));
    }

    let Some(virtual_path) = thread.env.borrow().fd_paths.get(&fd).cloned() else {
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

    #[cfg(target_arch = "x86_64")]
    let stat_data: Vec<u8> = {
        let mut data = vec![0u8; 144];
        data[8..16].copy_from_slice(&ino.to_le_bytes());
        data[16..24].copy_from_slice(&2u64.to_le_bytes());
        data[24..28].copy_from_slice(&mode.to_le_bytes());
        data[48..56].copy_from_slice(&4096i64.to_le_bytes());
        data[56..64].copy_from_slice(&4096i64.to_le_bytes());
        data[64..72].copy_from_slice(&8i64.to_le_bytes());
        data
    };

    #[cfg(target_arch = "aarch64")]
    let stat_data: Vec<u8> = {
        let mut data = vec![0u8; 128];
        data[0..8].copy_from_slice(&ino.to_le_bytes());
        data[8..16].copy_from_slice(&2u64.to_le_bytes());
        data[16..20].copy_from_slice(&mode.to_le_bytes());
        data[32..40].copy_from_slice(&4096i64.to_le_bytes());
        data[48..56].copy_from_slice(&8i64.to_le_bytes());
        data
    };

    thread.tracee.memory.write_bytes(buf_ptr, &stat_data)?;

    debug!(
        fd,
        virtual_path = ?virtual_path,
        ino,
        stat_hex = %stat_data.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "FSTAT: Returning synthetic stat for virtual fd"
    );

    super::suppress(thread, syscall, Ok(0))?;
    Ok(ControlFlow::Break(()))
}

pub fn inode_rewrite_exit(thread: &mut TracedThread, syscall: &LastEntryStop, ret: SyscallResult) {
    #[cfg(target_arch = "x86_64")]
    let (is_stat, fstatat_nr) = (
        syscall.no == stat
            || syscall.no == lstat
            || syscall.no == fstat
            || syscall.no == newfstatat,
        newfstatat,
    );
    #[cfg(target_arch = "aarch64")]
    let (is_stat, fstatat_nr) = (syscall.no == fstat || syscall.no == fstatat, fstatat);

    if is_stat && let Ok(0) = ret {
        let buf_ptr = if syscall.no == fstatat_nr {
            syscall.args[2]
        } else {
            syscall.args[1]
        };
        if let Err(e) = stat_exit(thread, buf_ptr) {
            warn!(?e, "stat inode rewrite failed");
        }
    }

    if syscall.no == statx
        && let Ok(0) = ret
    {
        let buf_ptr = syscall.args[4];
        if let Err(e) = statx_exit(thread, buf_ptr) {
            warn!(?e, "statx inode rewrite failed");
        }
    }
}

fn stat_exit(thread: &mut TracedThread, buf_ptr: u64) -> NixResult<()> {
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

    let guest_ino = thread.vfs.get_guest_inode(host_dev, host_ino);

    thread
        .tracee
        .memory
        .write_word(buf_ptr + ino_offset, guest_ino)?;
    debug!(host_ino, guest_ino, "Virtualized stat inode");

    Ok(())
}

fn statx_exit(thread: &mut TracedThread, buf_ptr: u64) -> NixResult<()> {
    let dev_combined = thread.tracee.memory.read_word(buf_ptr + 144)?;
    let major = (dev_combined & 0xFFFFFFFF) as u32;
    let minor = (dev_combined >> 32) as u32;

    let host_ino = thread.tracee.memory.read_word(buf_ptr + 32)?;

    let host_dev = (major as u64) << 32 | (minor as u64);

    let guest_ino = thread.vfs.get_guest_inode(host_dev, host_ino);

    thread.tracee.memory.write_word(buf_ptr + 32, guest_ino)?;
    debug!(host_ino, guest_ino, "Virtualized statx inode");

    Ok(())
}
