use std::{
    fs, mem,
    ops::ControlFlow,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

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
const STATX_MODE: u32 = 0x0000_0002;
const STATX_NLINK: u32 = 0x0000_0004;
const STATX_UID: u32 = 0x0000_0008;
const STATX_GID: u32 = 0x0000_0010;
const STATX_INO: u32 = 0x0000_0100;
const STATX_MNT_ID: u32 = 0x0000_1000;
const STATX_MNT_ID_UNIQUE: u32 = 0x0000_4000;
const STATX_ATTR_MOUNT_ROOT: u64 = 0x0000_2000;
const S_IFMT_U32: u32 = 0o170000;
const S_IFDIR_U32: u32 = 0o040000;
const S_IFREG_U32: u32 = 0o100000;
const S_IFSOCK_U32: u32 = 0o140000;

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

/// Writes a synthesized `stat` or `statx` struct from `vstat` to `buf_ptr` and
/// suppresses the syscall with `Ok(0)` (or `Err(EFAULT)` on null/unmapped buf).
pub(super) fn write_virtual_stat(
    thread: &TracedThread,
    syscall: &mut CurrentSyscall,
    buf_ptr: u64,
    is_statx: bool,
    vstat: &crate::tracer::vfs::VirtualStat,
    mount_id: Option<u32>,
    is_mount_root: bool,
) -> Result<()> {
    if buf_ptr == 0 {
        super::suppress(thread, syscall, Err(Errno::EFAULT))?;
        return Ok(());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();

    let write_res = if is_statx {
        let timestamp = crate::registry::ffi::statx_timestamp {
            tv_sec: now.as_secs() as i64,
            tv_nsec: now.subsec_nanos(),
            __reserved: 0,
        };
        let req_mask = syscall.args[3] as u32;
        let mut stx_mask = 0x07FFu32;
        let mut stx_mnt_id = 0u64;
        if let Some(id) = mount_id {
            if (req_mask & STATX_MNT_ID_UNIQUE) != 0 {
                stx_mask |= STATX_MNT_ID_UNIQUE;
                stx_mnt_id = id as u64;
            } else if (req_mask & STATX_MNT_ID) != 0 {
                stx_mask |= STATX_MNT_ID;
                stx_mnt_id = id as u64;
            }
        }
        let stx = statx {
            stx_mask,
            stx_blksize: vstat.blksize,
            stx_attributes: if is_mount_root {
                STATX_ATTR_MOUNT_ROOT
            } else {
                0
            },
            stx_nlink: vstat.nlink,
            stx_uid: vstat.uid,
            stx_gid: vstat.gid,
            stx_mode: vstat.mode as u16,
            stx_ino: vstat.ino,
            stx_size: vstat.size,
            stx_blocks: vstat.blocks,
            stx_attributes_mask: STATX_ATTR_MOUNT_ROOT,
            stx_atime: timestamp,
            stx_btime: timestamp,
            stx_ctime: timestamp,
            stx_mtime: timestamp,
            stx_dev_major: 0,
            stx_dev_minor: mount_id.unwrap_or(0),
            stx_mnt_id,
            ..Default::default()
        };
        super::try_guest_entry(thread, syscall, |mem| {
            mem.write_bytes(buf_ptr, stx.as_bytes())
        })?
    } else {
        let st = stat {
            st_dev: mount_id.map(|id| linux_makedev(0, id)).unwrap_or(0),
            st_ino: vstat.ino,
            st_nlink: vstat.nlink as _,
            st_mode: vstat.mode,
            st_uid: vstat.uid,
            st_gid: vstat.gid,
            st_size: vstat.size as _,
            st_blksize: vstat.blksize as _,
            st_blocks: vstat.blocks as _,
            st_atime: now.as_secs(),
            st_atime_nsec: now.subsec_nanos() as u64,
            st_mtime: now.as_secs(),
            st_mtime_nsec: now.subsec_nanos() as u64,
            st_ctime: now.as_secs(),
            st_ctime_nsec: now.subsec_nanos() as u64,
            ..Default::default()
        };
        super::try_guest_entry(thread, syscall, |mem| {
            mem.write_bytes(buf_ptr, st.as_bytes())
        })?
    };

    if write_res.is_none() {
        return Ok(());
    }
    super::suppress(thread, syscall, Ok(0))?;
    Ok(())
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
    let cwd = thread.env.cwd();
    let (base_uid, base_gid) = {
        let id = thread.env.identity.lock();
        (id.base_uid, id.base_gid)
    };
    let (vstat, mount_id, is_mount_root) = {
        let vfs = thread.vfs_view();
        let entry = vfs
            .resolve(
                &virtual_path,
                crate::tracer::vfs::Intent::Read,
                crate::tracer::vfs::Links::Stop,
                &cwd,
            )
            .ok()
            .and_then(|r| r.virtual_entry().cloned())
            .unwrap_or_else(|| {
                crate::tracer::vfs::VirtualEntry::dir(vfs.has_writable_mount_below(&virtual_path))
            });
        (
            vfs.resolve_virtual_stat(&virtual_path, &entry, &cwd, base_uid, base_gid),
            vfs.mount_id_for(&virtual_path, &cwd),
            vfs.is_path_mount_point(&virtual_path) || virtual_path == Path::new("/"),
        )
    };

    debug!(
        fd,
        virtual_path = ?virtual_path,
        ?vstat,
        ?mount_id,
        is_mount_root,
        "FSTAT: Returning synthetic stat for virtual fd"
    );
    write_virtual_stat(
        thread,
        syscall,
        buf_ptr,
        false,
        &vstat,
        mount_id,
        is_mount_root,
    )?;
    Ok(ControlFlow::Break(()))
}

/// Writes a synthetic `struct statfs` with the given `f_type` magic to
/// `buf_ptr` and suppresses the syscall with `Ok(0)` (or `Err(EFAULT)` if
/// `buf_ptr` is unmapped/null).
pub(super) fn write_synthetic_statfs_entry(
    thread: &TracedThread,
    syscall: &mut CurrentSyscall,
    buf_ptr: u64,
    is_read_only: bool,
    f_type: i64,
) -> Result<()> {
    let f_flags = ST_VALID | if is_read_only { ST_RDONLY } else { 0 };
    let sfs = statfs {
        f_type,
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
        f_type = %util::fmt::Hex(f_type as u64),
        "STATFS: Returning synthetic statfs"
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

    let cwd = thread.env.cwd();
    let (is_read_only, f_type) = match virtual_path.as_deref() {
        Some(p) => {
            let vfs = thread.vfs_view();
            let entry_writable = vfs
                .resolve(
                    p,
                    crate::tracer::vfs::Intent::Read,
                    crate::tracer::vfs::Links::Stop,
                    &cwd,
                )
                .ok()
                .and_then(|r| r.virtual_entry().map(|v| v.writable))
                .unwrap_or(false);
            (
                !entry_writable && !vfs.has_writable_mount_below(p),
                vfs.synthetic_statfs_f_type(p, &cwd),
            )
        }
        None => (true, crate::tracer::vfs::TMPFS_MAGIC),
    };
    write_synthetic_statfs_entry(thread, syscall, syscall.args[1], is_read_only, f_type)?;
    Ok(ControlFlow::Break(()))
}

/// Ensures `f_type` reflects virtual/`fstype_override` mount semantics and
/// `ST_RDONLY` is set in `struct statfs.f_flags` for `statfs`/`fstatfs` calls
/// targeting read-only virtual mounts.
pub fn statfs_flags_rewrite_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) {
    let Ok(0) = syscall.result else {
        return;
    };

    let (is_ro, f_type) = match syscall.nr {
        statfs => (syscall.tracked.statfs_is_ro, syscall.tracked.statfs_f_type),
        fstatfs => {
            let fd = syscall.args[0];
            let files = thread.env.files.lock();
            match files.fd_paths.get(&fd) {
                Some(path) => {
                    let cwd = thread.env.cwd();
                    let vfs = thread.vfs_view();
                    (
                        vfs.is_read_only(path, &cwd).unwrap_or(false),
                        vfs.statfs_f_type(path, &cwd),
                    )
                }
                None => match files.mount_api_fds.get(&fd) {
                    Some(crate::tracer::process_env::MountApiFd::DetachedMount(m))
                    | Some(crate::tracer::process_env::MountApiFd::DetachedSubFd {
                        mount: m,
                        ..
                    }) => {
                        let st = m.lock();
                        (st.read_only, st.fs.statfs_f_type())
                    }
                    _ => (false, None),
                },
            }
        }
        _ => (false, None),
    };

    if !is_ro && f_type.is_none() {
        return;
    }

    let buf_ptr = syscall.args[1];
    if let Some(magic) = f_type {
        let type_addr = buf_ptr + mem::offset_of!(statfs, f_type) as u64;
        if let Err(e) = thread.tracee.memory.write_word(type_addr, magic as u64) {
            warn!(?e, "statfs f_type rewrite failed");
        }
    }
    if is_ro {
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
}

/// Records virtual `S_ISUID`/`S_ISGID` mode bits on a successful `chmod`/
/// `fchmod`/`fchmodat`/`fchmodat2` so rootless filesystems stripping special
/// bits still round-trip through `stat`/`statx`.
pub fn chmod_record_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) {
    let Ok(0) = syscall.result else {
        return;
    };
    let mode = match syscall.nr {
        chmod | fchmod => syscall.args[1] as u32,
        fchmodat | fchmodat2 => syscall.args[2] as u32,
        _ => return,
    };

    let meta = if let Some(rw) = syscall.tracked.path_rewrites.first() {
        fs::symlink_metadata(&rw.host_path).ok()
    } else if syscall.nr == fchmod || syscall.nr == fchmodat2 {
        let fd = syscall.args[0];
        let copied = thread.env.files.lock().copied_up_host.get(&fd).cloned();
        if let Some(p) = copied {
            fs::symlink_metadata(&p).ok()
        } else {
            fs::metadata(format!("/proc/{}/fd/{}", thread.pid.as_raw(), fd)).ok()
        }
    } else {
        None
    };

    if let Some(m) = meta {
        let vfs = thread.vfs_view();
        let guest_ino = vfs.get_guest_inode(m.dev(), m.ino());
        vfs.set_virtual_special_mode(guest_ino, mode);
    }
}

fn stat_target_guest_path(thread: &TracedThread, syscall: &CurrentSyscall) -> Option<PathBuf> {
    if let Some(rw) = syscall.tracked.path_rewrites.first() {
        return Some(rw.resolved_guest_path.clone());
    }
    if syscall.nr == fstat {
        let fd = syscall.args[0];
        return thread.env.files.lock().fd_paths.get(&fd).cloned();
    }
    if (syscall.nr == newfstatat && (syscall.args[3] & libc::AT_EMPTY_PATH as u64) != 0)
        || (syscall.nr == statx && (syscall.args[2] & libc::AT_EMPTY_PATH as u64) != 0)
    {
        let raw_fd = syscall.args[0] as i32;
        if raw_fd == libc::AT_FDCWD {
            return Some(thread.env.cwd());
        } else if raw_fd >= 0 {
            return thread
                .env
                .files
                .lock()
                .fd_paths
                .get(&(raw_fd as u64))
                .cloned();
        }
    }
    None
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
        if let Err(e) = stat_exit(thread, syscall, buf_ptr) {
            warn!(?e, "stat metadata rewrite failed");
        }
    }

    if syscall.nr == statx
        && let Ok(0) = syscall.result
    {
        let buf_ptr = syscall.args[4];
        if let Err(e) = statx_exit(thread, syscall, buf_ptr) {
            warn!(?e, "statx metadata rewrite failed");
        }
    }
}

fn read_u32_mem(thread: &TracedThread, addr: u64) -> nix::Result<u32> {
    let mut buf = [0u8; 4];
    thread.tracee.memory.read_exact_into(addr, &mut buf)?;
    Ok(u32::from_ne_bytes(buf))
}

fn read_u16_mem(thread: &TracedThread, addr: u64) -> nix::Result<u16> {
    let mut buf = [0u8; 2];
    thread.tracee.memory.read_exact_into(addr, &mut buf)?;
    Ok(u16::from_ne_bytes(buf))
}

fn stat_exit(thread: &mut TracedThread, syscall: &CurrentSyscall, buf_ptr: u64) -> nix::Result<()> {
    let dev_offset = mem::offset_of!(stat, st_dev) as u64;
    let ino_offset = mem::offset_of!(stat, st_ino) as u64;
    let mode_offset = mem::offset_of!(stat, st_mode) as u64;
    let uid_offset = mem::offset_of!(stat, st_uid) as u64;
    let gid_offset = mem::offset_of!(stat, st_gid) as u64;
    let nlink_offset = mem::offset_of!(stat, st_nlink) as u64;

    let host_dev = thread.tracee.memory.read_word(buf_ptr + dev_offset)?;
    let host_ino = thread.tracee.memory.read_word(buf_ptr + ino_offset)?;
    let orig_mode = read_u32_mem(thread, buf_ptr + mode_offset)?;
    let orig_uid = read_u32_mem(thread, buf_ptr + uid_offset)?;
    let orig_gid = read_u32_mem(thread, buf_ptr + gid_offset)?;

    let (base_uid, base_gid) = {
        let id = thread.env.identity.lock();
        (id.base_uid, id.base_gid)
    };
    let target_guest_path = stat_target_guest_path(thread, syscall);
    let cwd = thread.env.cwd();
    let is_dir = (orig_mode & S_IFMT_U32) == S_IFDIR_U32;

    let (guest_ino, new_uid, new_gid, new_mode, merged_nlink, mount_id) = {
        let vfs = thread.vfs_view();
        let guest_ino = vfs.get_guest_inode(host_dev, host_ino);
        let (uid, gid) = vfs.effective_uid_gid(guest_ino, orig_uid, orig_gid, base_uid, base_gid);
        let mut new_mode = match vfs
            .virtual_meta_for(guest_ino)
            .and_then(|m| m.special_mode_bits)
        {
            Some(bits) => (orig_mode & !0o6000) | (bits & 0o6000),
            None => orig_mode,
        };
        if (new_mode & S_IFMT_U32) == S_IFREG_U32 && vfs.is_virtual_unix_socket(host_dev, host_ino)
        {
            new_mode = (new_mode & !S_IFMT_U32) | S_IFSOCK_U32;
        }
        let merged_nlink = if is_dir {
            target_guest_path
                .as_deref()
                .and_then(|p| vfs.merged_dir_nlink(p, &cwd))
        } else {
            None
        };
        let mount_id = target_guest_path
            .as_deref()
            .and_then(|p| vfs.mount_id_for(p, &cwd));
        (guest_ino, uid, gid, new_mode, merged_nlink, mount_id)
    };

    if let Some(id) = mount_id {
        let guest_dev = linux_makedev(0, id);
        thread
            .tracee
            .memory
            .write_word(buf_ptr + dev_offset, guest_dev)?;
    }
    thread
        .tracee
        .memory
        .write_word(buf_ptr + ino_offset, guest_ino)?;
    if new_uid != orig_uid {
        thread
            .tracee
            .memory
            .write_bytes(buf_ptr + uid_offset, &new_uid.to_ne_bytes())?;
    }
    if new_gid != orig_gid {
        thread
            .tracee
            .memory
            .write_bytes(buf_ptr + gid_offset, &new_gid.to_ne_bytes())?;
    }
    if new_mode != orig_mode {
        thread
            .tracee
            .memory
            .write_bytes(buf_ptr + mode_offset, &new_mode.to_ne_bytes())?;
    }
    if let Some(nlink) = merged_nlink {
        #[cfg(target_arch = "x86_64")]
        thread
            .tracee
            .memory
            .write_word(buf_ptr + nlink_offset, nlink as u64)?;
        #[cfg(target_arch = "aarch64")]
        thread
            .tracee
            .memory
            .write_bytes(buf_ptr + nlink_offset, &nlink.to_ne_bytes())?;
    }
    debug!(
        host_ino,
        guest_ino, new_uid, new_gid, merged_nlink, "Virtualized stat metadata"
    );

    Ok(())
}

fn statx_exit(
    thread: &mut TracedThread,
    syscall: &CurrentSyscall,
    buf_ptr: u64,
) -> nix::Result<()> {
    let stx_mask = read_u32_mem(thread, buf_ptr + mem::offset_of!(statx, stx_mask) as u64)?;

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
    let mode_offset = mem::offset_of!(statx, stx_mode) as u64;
    let uid_offset = mem::offset_of!(statx, stx_uid) as u64;
    let gid_offset = mem::offset_of!(statx, stx_gid) as u64;
    let nlink_offset = mem::offset_of!(statx, stx_nlink) as u64;

    let orig_mode = read_u16_mem(thread, buf_ptr + mode_offset)? as u32;
    let orig_uid = read_u32_mem(thread, buf_ptr + uid_offset)?;
    let orig_gid = read_u32_mem(thread, buf_ptr + gid_offset)?;

    let (base_uid, base_gid) = {
        let id = thread.env.identity.lock();
        (id.base_uid, id.base_gid)
    };
    let target_guest_path = stat_target_guest_path(thread, syscall);
    let cwd = thread.env.cwd();
    let want_nlink = (stx_mask & STATX_NLINK) != 0 && (orig_mode & S_IFMT_U32) == S_IFDIR_U32;

    let (guest_ino, new_uid, new_gid, new_mode, merged_nlink, mount_id, is_mount_root) = {
        let vfs = thread.vfs_view();
        let guest_ino = vfs.get_guest_inode(host_dev, host_ino);
        let (uid, gid) = vfs.effective_uid_gid(guest_ino, orig_uid, orig_gid, base_uid, base_gid);
        let mut new_mode = match vfs
            .virtual_meta_for(guest_ino)
            .and_then(|m| m.special_mode_bits)
        {
            Some(bits) => (orig_mode & !0o6000) | (bits & 0o6000),
            None => orig_mode,
        };
        if (new_mode & S_IFMT_U32) == S_IFREG_U32 && vfs.is_virtual_unix_socket(host_dev, host_ino)
        {
            new_mode = (new_mode & !S_IFMT_U32) | S_IFSOCK_U32;
        }
        let merged_nlink = if want_nlink {
            target_guest_path
                .as_deref()
                .and_then(|p| vfs.merged_dir_nlink(p, &cwd))
        } else {
            None
        };
        let mount_id = target_guest_path
            .as_deref()
            .and_then(|p| vfs.mount_id_for(p, &cwd));
        let is_mount_root = mount_id.is_some()
            && target_guest_path
                .as_deref()
                .is_some_and(|p| vfs.is_path_mount_point(p) || p == Path::new("/"));
        (
            guest_ino,
            uid,
            gid,
            new_mode,
            merged_nlink,
            mount_id,
            is_mount_root,
        )
    };

    if let Some(id) = mount_id {
        let mut dev_out = [0u8; 8];
        dev_out[4..8].copy_from_slice(&id.to_ne_bytes());
        thread
            .tracee
            .memory
            .write_bytes(buf_ptr + dev_offset, &dev_out)?;

        let attrs_offset = mem::offset_of!(statx, stx_attributes) as u64;
        let attrs_mask_offset = mem::offset_of!(statx, stx_attributes_mask) as u64;
        let orig_attrs = thread.tracee.memory.read_word(buf_ptr + attrs_offset)?;
        let orig_attrs_mask = thread
            .tracee
            .memory
            .read_word(buf_ptr + attrs_mask_offset)?;
        let new_attrs = if is_mount_root {
            orig_attrs | STATX_ATTR_MOUNT_ROOT
        } else {
            orig_attrs & !STATX_ATTR_MOUNT_ROOT
        };
        let new_attrs_mask = orig_attrs_mask | STATX_ATTR_MOUNT_ROOT;
        thread
            .tracee
            .memory
            .write_word(buf_ptr + attrs_offset, new_attrs)?;
        thread
            .tracee
            .memory
            .write_word(buf_ptr + attrs_mask_offset, new_attrs_mask)?;

        let req_mask = syscall.args[3] as u32;
        let mnt_id_offset = mem::offset_of!(statx, stx_mnt_id) as u64;
        let mask_offset = mem::offset_of!(statx, stx_mask) as u64;
        if (req_mask & STATX_MNT_ID_UNIQUE) != 0 {
            let new_mask = (stx_mask & !STATX_MNT_ID) | STATX_MNT_ID_UNIQUE;
            thread
                .tracee
                .memory
                .write_bytes(buf_ptr + mask_offset, &new_mask.to_ne_bytes())?;
            thread
                .tracee
                .memory
                .write_word(buf_ptr + mnt_id_offset, id as u64)?;
        } else if (req_mask & STATX_MNT_ID) != 0
            || (stx_mask & (STATX_MNT_ID | STATX_MNT_ID_UNIQUE)) != 0
        {
            let new_mask = (stx_mask & !STATX_MNT_ID_UNIQUE) | STATX_MNT_ID;
            thread
                .tracee
                .memory
                .write_bytes(buf_ptr + mask_offset, &new_mask.to_ne_bytes())?;
            thread
                .tracee
                .memory
                .write_word(buf_ptr + mnt_id_offset, id as u64)?;
        }
    }

    if (stx_mask & STATX_INO) != 0 {
        thread
            .tracee
            .memory
            .write_word(buf_ptr + ino_offset, guest_ino)?;
    }
    if (stx_mask & STATX_UID) != 0 && new_uid != orig_uid {
        thread
            .tracee
            .memory
            .write_bytes(buf_ptr + uid_offset, &new_uid.to_ne_bytes())?;
    }
    if (stx_mask & STATX_GID) != 0 && new_gid != orig_gid {
        thread
            .tracee
            .memory
            .write_bytes(buf_ptr + gid_offset, &new_gid.to_ne_bytes())?;
    }
    if (stx_mask & STATX_MODE) != 0 && new_mode != orig_mode {
        thread
            .tracee
            .memory
            .write_bytes(buf_ptr + mode_offset, &(new_mode as u16).to_ne_bytes())?;
    }
    if let Some(nlink) = merged_nlink {
        thread
            .tracee
            .memory
            .write_bytes(buf_ptr + nlink_offset, &nlink.to_ne_bytes())?;
    }
    debug!(
        major,
        minor,
        host_dev,
        host_ino,
        guest_ino,
        new_uid,
        new_gid,
        merged_nlink,
        "Virtualized statx metadata"
    );

    Ok(())
}

/// Helper to record virtual ownership for a real host path (used by `chown`/
/// `lchown`/`fchown`/`fchownat`).
pub(super) fn record_virtual_owner_for_host_path(
    vfs: &VFS,
    host_path: &Path,
    owner: u32,
    group: u32,
) {
    let uid = (owner != u32::MAX).then_some(owner);
    let gid = (group != u32::MAX).then_some(group);
    if uid.is_none() && gid.is_none() {
        return;
    }
    if let Ok(meta) = fs::symlink_metadata(host_path) {
        let guest_ino = vfs.get_guest_inode(meta.dev(), meta.ino());
        vfs.set_virtual_owner(guest_ino, uid, gid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_linux_makedev_matches_libc() {
        for (maj, min) in [(0, 0), (0, 42), (8, 1), (259, 3)] {
            assert_eq!(
                linux_makedev(maj, min),
                libc::makedev(maj, min) as u64,
                "makedev({maj}, {min}) mismatch"
            );
        }
        // High 20-bit major (bits 44..63 in Linux's 64-bit dev_t layout).
        assert_eq!(linux_makedev(4096, 1024), 0x0000_1000_0040_0000);
        // Bionic's `libc::makedev` only implements the legacy 12-bit major mask.
        #[cfg(not(target_os = "android"))]
        assert_eq!(
            linux_makedev(4096, 1024),
            libc::makedev(4096, 1024) as u64,
            "makedev(4096, 1024) mismatch"
        );
    }

    #[test]
    fn test_statx_field_offsets() {
        assert_eq!(mem::offset_of!(statx, stx_mask), 0);
        assert_eq!(mem::offset_of!(statx, stx_attributes), 8);
        assert_eq!(mem::offset_of!(statx, stx_nlink), 16);
        assert_eq!(mem::offset_of!(statx, stx_uid), 20);
        assert_eq!(mem::offset_of!(statx, stx_gid), 24);
        assert_eq!(mem::offset_of!(statx, stx_mode), 28);
        assert_eq!(mem::offset_of!(statx, stx_ino), 32);
        assert_eq!(mem::offset_of!(statx, stx_attributes_mask), 56);
        assert_eq!(mem::offset_of!(statx, stx_dev_major), 136);
        assert_eq!(mem::offset_of!(statx, stx_dev_minor), 140);
        assert_eq!(mem::offset_of!(statx, stx_mnt_id), 144);
    }
}
