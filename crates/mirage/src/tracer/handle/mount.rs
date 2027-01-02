//! Guest `mount(2)` and `umount2(2)` syscall virtualization plus Phase 4 host
//! passthrough for unsupported filesystems and non-virtual unmount targets.

use std::{
    ffi::OsStr,
    fmt,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use anyhow::{Result, anyhow};
use nix::errno::Errno;
use tracing::{debug, trace};
use unicat::TryToCRope;
use util::err::IntoNixErrno;

use crate::tracer::{
    thread::TracedThread,
    vfs::{AccessMode, Intent, Links, OverlayLayer, VFS},
    work_state::CurrentSyscall,
};

// Linux UAPI mount(2) flags (identical on x86_64/aarch64 across glibc/musl/Android).
const MS_RDONLY: u64 = 1;
const MS_REMOUNT: u64 = 32;
const MS_BIND: u64 = 4096;
const MS_MOVE: u64 = 8192;
const MS_REC: u64 = 16384;
const MS_UNBINDABLE: u64 = 1 << 17;
const MS_PRIVATE: u64 = 1 << 18;
const MS_SLAVE: u64 = 1 << 19;
const MS_SHARED: u64 = 1 << 20;
const MS_MGC_MSK: u64 = 0xffff_0000;
const MS_MGC_VAL: u64 = 0xc0ed_0000;

const MS_PROPAGATION_MASK: u64 = MS_SHARED | MS_PRIVATE | MS_SLAVE | MS_UNBINDABLE;

// Linux UAPI fd-mount API constants (identical on x86_64/aarch64).
const FSOPEN_CLOEXEC: u64 = 0x0000_0001;
const FSMOUNT_CLOEXEC: u64 = 0x0000_0001;

const FSCONFIG_SET_FLAG: u64 = 0;
const FSCONFIG_SET_STRING: u64 = 1;
const FSCONFIG_SET_BINARY: u64 = 2;
const FSCONFIG_SET_PATH: u64 = 3;
const FSCONFIG_SET_PATH_EMPTY: u64 = 4;
const FSCONFIG_SET_FD: u64 = 5;
const FSCONFIG_CMD_CREATE: u64 = 6;
const FSCONFIG_CMD_RECONFIGURE: u64 = 7;
const FSCONFIG_CMD_CREATE_EXCL: u64 = 8;

const MOUNT_ATTR_RDONLY: u64 = 0x0000_0001;
const MOUNT_ATTR_NOSUID: u64 = 0x0000_0002;
const MOUNT_ATTR_NODEV: u64 = 0x0000_0004;
const MOUNT_ATTR_NOEXEC: u64 = 0x0000_0008;
const MOUNT_ATTR__ATIME: u64 = 0x0000_0070;
const MOUNT_ATTR_NODIRATIME: u64 = 0x0000_0080;
const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;
const MOUNT_ATTR_NOSYMFOLLOW: u64 = 0x0020_0000;
const MOUNT_ATTR_VALID_MASK: u64 = MOUNT_ATTR_RDONLY
    | MOUNT_ATTR_NOSUID
    | MOUNT_ATTR_NODEV
    | MOUNT_ATTR_NOEXEC
    | MOUNT_ATTR__ATIME
    | MOUNT_ATTR_NODIRATIME
    | MOUNT_ATTR_NOSYMFOLLOW;
const MOUNT_ATTR_SIZE_VER0: usize = 32;
const MOUNT_ATTR_MAX_SIZE: usize = 4096;

const AT_EMPTY_PATH_U64: u64 = 0x1000;
const AT_SYMLINK_NOFOLLOW_U64: u64 = 0x0100;
const AT_NO_AUTOMOUNT_U64: u64 = 0x0800;
const AT_RECURSIVE_U64: u64 = 0x8000;
const MOUNT_SETATTR_VALID_FLAGS: u64 =
    AT_EMPTY_PATH_U64 | AT_SYMLINK_NOFOLLOW_U64 | AT_NO_AUTOMOUNT_U64 | AT_RECURSIVE_U64;

const MOVE_MOUNT_F_SYMLINKS: u64 = 0x01;
const MOVE_MOUNT_F_AUTOMOUNTS: u64 = 0x02;
const MOVE_MOUNT_F_EMPTY_PATH: u64 = 0x04;
const MOVE_MOUNT_T_SYMLINKS: u64 = 0x10;
const MOVE_MOUNT_T_AUTOMOUNTS: u64 = 0x20;
const MOVE_MOUNT_T_EMPTY_PATH: u64 = 0x40;
const MOVE_MOUNT_SET_GROUP: u64 = 0x100;
const MOVE_MOUNT_BENEATH: u64 = 0x200;
const MOVE_MOUNT_VALID_FLAGS: u64 = MOVE_MOUNT_F_SYMLINKS
    | MOVE_MOUNT_F_AUTOMOUNTS
    | MOVE_MOUNT_F_EMPTY_PATH
    | MOVE_MOUNT_T_SYMLINKS
    | MOVE_MOUNT_T_AUTOMOUNTS
    | MOVE_MOUNT_T_EMPTY_PATH
    | MOVE_MOUNT_SET_GROUP
    | MOVE_MOUNT_BENEATH;

// Linux UAPI umount2(2) flags.
const MNT_FORCE: u64 = 1;
const MNT_DETACH: u64 = 2;
const MNT_EXPIRE: u64 = 4;
const UMOUNT_NOFOLLOW: u64 = 8;
const UMOUNT_VALID_FLAGS: u64 = MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW;

const CAP_SYS_ADMIN_BIT: u32 = 21;
const MAX_MOUNT_DATA_LEN: usize = 4096;

/// Control-flow sentinel bubbled from `umount2_entry` to `Hypervisor` so the
/// hypervisor can inspect *all* live threads sharing the same `VFS` for `EBUSY`
/// (`cwd` or open FD inside the mount).
#[derive(Debug)]
pub(super) struct UmountPending {
    pub target: PathBuf,
    pub detach: bool,
}

impl fmt::Display for UmountPending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "pending umount2({}, detach={})",
            self.target.display(),
            self.detach
        )
    }
}

impl std::error::Error for UmountPending {}

fn has_cap_sys_admin(thread: &TracedThread) -> bool {
    (thread.env.identity.lock().caps.effective & (1u64 << CAP_SYS_ADMIN_BIT)) != 0
}

fn strip_legacy_magic(flags: u64) -> u64 {
    if (flags & MS_MGC_MSK) == MS_MGC_VAL {
        flags & !MS_MGC_MSK
    } else {
        flags
    }
}

fn validate_propagation_flags(flags: u64) -> bool {
    let prop = flags & MS_PROPAGATION_MASK;
    prop.count_ones() == 1 && (flags & (MS_REMOUNT | MS_BIND | MS_MOVE)) == 0
}

fn validate_umount_flags(flags: u64) -> bool {
    if (flags & !UMOUNT_VALID_FLAGS) != 0 {
        return false;
    }
    if (flags & MNT_EXPIRE) != 0 && (flags & (MNT_FORCE | MNT_DETACH)) != 0 {
        return false;
    }
    true
}

fn read_bounded_cstring_bytes(
    mem: &crate::tracee::memory::TraceeMemory,
    address: u64,
    max_len: usize,
) -> nix::Result<Vec<u8>> {
    const CHUNK: usize = 256;
    let mut out = Vec::new();
    let mut addr = address;
    let mut buf = [0u8; CHUNK];
    while out.len() < max_len {
        let to_read = CHUNK.min(max_len - out.len());
        let n = mem.read_bytes_into(addr, &mut buf[..to_read])?;
        if n == 0 {
            return Err(Errno::EFAULT);
        }
        if let Some(pos) = buf[..n].iter().position(|&b| b == 0) {
            out.extend_from_slice(&buf[..pos]);
            return Ok(out);
        }
        out.extend_from_slice(&buf[..n]);
        addr += n as u64;
    }
    Err(Errno::ENAMETOOLONG)
}

fn read_opt_cstring_bytes(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    ptr: u64,
    max_len: usize,
) -> Result<Option<Option<Vec<u8>>>> {
    if ptr == 0 {
        return Ok(Some(None));
    }
    let res = super::try_guest_entry(thread, syscall, |mem| {
        read_bounded_cstring_bytes(mem, ptr, max_len)
    })?;
    Ok(res.map(Some))
}

/// Checks that a guest-resolved entry exists and returns whether it is a
/// directory (`Err(ENOENT)` when a host-backed path does not exist).
fn resolved_exists_and_is_dir(
    res: &crate::tracer::vfs::ResolutionResult,
) -> std::result::Result<bool, Errno> {
    if let Some(ft) = res.file_type {
        return Ok(ft.is_dir());
    }
    match &res.backing {
        crate::tracer::vfs::HostBacking::Virtual(v) => Ok(v.is_dir()),
        crate::tracer::vfs::HostBacking::Host(hp) => hp
            .symlink_metadata()
            .map(|m| m.is_dir())
            .map_err(|e| e.into_nix()),
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct TmpfsOptions {
    read_only: bool,
    mode: Option<u32>,
}

fn parse_tmpfs_options(data: &[u8]) -> std::result::Result<TmpfsOptions, Errno> {
    let mut opts = TmpfsOptions::default();
    for raw in data.split(|&b| b == b',') {
        if raw.is_empty() {
            continue;
        }
        if raw == b"ro" {
            opts.read_only = true;
        } else if raw == b"rw" {
            opts.read_only = false;
        } else if let Some(val) = raw.strip_prefix(b"mode=") {
            let s = std::str::from_utf8(val).map_err(|_| Errno::EINVAL)?;
            let parsed = u32::from_str_radix(s, 8).map_err(|_| Errno::EINVAL)?;
            opts.mode = Some(parsed & 0o7777);
        }
    }
    Ok(opts)
}

#[derive(Debug, Default, PartialEq, Eq)]
struct OverlayOptions {
    lowerdirs: Vec<Vec<u8>>,
    upperdir: Option<Vec<u8>>,
    workdir: Option<Vec<u8>>,
    read_only: bool,
}

/// Splits an `overlay` `lowerdir=` value on unescaped `:` separators (supporting
/// `\:` and `\\` escapes matching Linux `fs/overlayfs/super.c`).
fn split_overlay_lowerdirs(val: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut i = 0;
    while i < val.len() {
        if val[i] == b'\\' && i + 1 < val.len() {
            cur.push(val[i + 1]);
            i += 2;
        } else if val[i] == b':' {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            i += 1;
        } else {
            cur.push(val[i]);
            i += 1;
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn parse_overlay_options(data: &[u8]) -> std::result::Result<OverlayOptions, Errno> {
    let mut opts = OverlayOptions::default();
    let mut i = 0;
    while i < data.len() {
        let mut tok = Vec::new();
        while i < data.len() {
            if data[i] == b'\\' && i + 1 < data.len() && data[i + 1] == b',' {
                tok.push(b',');
                i += 2;
            } else if data[i] == b',' {
                i += 1;
                break;
            } else {
                tok.push(data[i]);
                i += 1;
            }
        }
        if tok.is_empty() {
            continue;
        }
        if tok == b"ro" {
            opts.read_only = true;
        } else if tok == b"rw" {
            opts.read_only = false;
        } else if let Some(val) = tok.strip_prefix(b"lowerdir=") {
            opts.lowerdirs = split_overlay_lowerdirs(val);
        } else if let Some(val) = tok.strip_prefix(b"upperdir=") {
            if val.is_empty() {
                return Err(Errno::EINVAL);
            }
            opts.upperdir = Some(val.to_vec());
        } else if let Some(val) = tok.strip_prefix(b"workdir=") {
            if val.is_empty() {
                return Err(Errno::EINVAL);
            }
            opts.workdir = Some(val.to_vec());
        }
    }
    if opts.lowerdirs.is_empty() {
        return Err(Errno::EINVAL);
    }
    if opts.upperdir.is_some() != opts.workdir.is_some() {
        return Err(Errno::EINVAL);
    }
    Ok(opts)
}

/// Expands `/proc/<self|thread-self|pid|tgid>[/task/<tid>]/fd/<n>[/rest]`,
/// `cwd`, `root`, and `exe` magic links into their canonical guest path using
/// `FdTable::fd_paths` before `VFS::resolve` inspects them.
///
/// Linux's `mount(2)` and `umount2(2)` (without `UMOUNT_NOFOLLOW`) resolve
/// `/proc/self/fd/<n>` directly to the open directory inode, whereas
/// `VFS::resolve` leaves `/proc/self/fd/<n>` as a terminal magic symlink.
fn expand_self_proc_link_path(
    thread: &TracedThread,
    raw: &Path,
    cwd: &Path,
) -> std::result::Result<PathBuf, Errno> {
    let candidate = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        cwd.join(raw)
    };
    let (self_pid, self_tgid) = super::proc_fd::proc_self_ids(thread, &candidate);
    match super::proc_fd::parse_self_proc_link(&candidate, self_pid, self_tgid) {
        Some(super::proc_fd::SelfProcLink::Fd { fd, rest }) => {
            let tracked = thread.env.files.lock().fd_paths.get(&fd).cloned();
            let base = match tracked {
                Some(p) => p,
                None => super::fd::resolve_fd(thread, fd).map_err(|_| Errno::ENOENT)?,
            };
            let mut expanded = base;
            for comp in rest {
                expanded.push(comp);
            }
            Ok(expanded)
        }
        Some(super::proc_fd::SelfProcLink::Cwd) => Ok(cwd.to_path_buf()),
        Some(super::proc_fd::SelfProcLink::Root) => Ok(thread.env.root()),
        Some(super::proc_fd::SelfProcLink::Exe) => Ok(thread
            .env
            .mm
            .lock()
            .exe_guest_path
            .clone()
            .unwrap_or_else(|| raw.to_path_buf())),
        None => {
            if raw.is_absolute() {
                Ok(super::path::join_guest_path_with_root(
                    raw,
                    cwd,
                    &thread.env.root(),
                ))
            } else {
                Ok(raw.to_path_buf())
            }
        }
    }
}

pub fn mount_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    if !has_cap_sys_admin(thread) {
        return super::suppress(thread, syscall, Err(Errno::EPERM));
    }

    let source_ptr = syscall.args[0];
    let target_ptr = syscall.args[1];
    let fstype_ptr = syscall.args[2];
    let flags = strip_legacy_magic(syscall.args[3]);
    let data_ptr = syscall.args[4];

    let Some(Some(target_bytes)) =
        read_opt_cstring_bytes(thread, syscall, target_ptr, libc::PATH_MAX as usize)?
    else {
        return super::suppress(thread, syscall, Err(Errno::EFAULT));
    };
    if target_bytes.is_empty() {
        return super::suppress(thread, syscall, Err(Errno::ENOENT));
    }
    let Some(source_opt) =
        read_opt_cstring_bytes(thread, syscall, source_ptr, libc::PATH_MAX as usize)?
    else {
        return Ok(());
    };
    let Some(fstype_opt) =
        read_opt_cstring_bytes(thread, syscall, fstype_ptr, libc::PATH_MAX as usize)?
    else {
        return Ok(());
    };
    let Some(data_opt) = read_opt_cstring_bytes(thread, syscall, data_ptr, MAX_MOUNT_DATA_LEN)?
    else {
        return Ok(());
    };
    let data = data_opt.as_deref().unwrap_or(b"");

    let cwd = thread.env.cwd();
    let target_raw = Path::new(OsStr::from_bytes(&target_bytes));
    let target_expanded = match expand_self_proc_link_path(thread, target_raw, &cwd) {
        Ok(p) => p,
        Err(e) => return super::suppress(thread, syscall, Err(e)),
    };
    let target_res =
        match thread
            .vfs_view()
            .resolve(&target_expanded, Intent::Read, Links::Follow, &cwd)
        {
            Ok(res) => res,
            Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
        };
    let target_guest = target_res.guest_path.clone();
    let target_is_dir = match resolved_exists_and_is_dir(&target_res) {
        Ok(is_dir) => is_dir,
        Err(e) => return super::suppress(thread, syscall, Err(e)),
    };

    // 1. Propagation flags (MS_SHARED | MS_PRIVATE | MS_SLAVE | MS_UNBINDABLE).
    if (flags & MS_PROPAGATION_MASK) != 0 {
        if !validate_propagation_flags(flags) {
            return super::suppress(thread, syscall, Err(Errno::EINVAL));
        }
        let mut vfs = thread.vfs.lock();
        let is_mp = vfs.is_path_mount_point(&target_guest)
            || (target_guest == Path::new("/") && !vfs.is_virtualized(Path::new("/")));
        if !is_mp {
            return super::suppress(thread, syscall, Err(Errno::EINVAL));
        }
        let prop = if (flags & MS_SHARED) != 0 {
            crate::tracer::vfs::mount::MountPropagation::Shared
        } else if (flags & MS_SLAVE) != 0 {
            crate::tracer::vfs::mount::MountPropagation::Slave
        } else if (flags & MS_UNBINDABLE) != 0 {
            crate::tracer::vfs::mount::MountPropagation::Unbindable
        } else {
            crate::tracer::vfs::mount::MountPropagation::Private
        };
        vfs.mount_stack
            .set_propagation(&target_guest, prop, (flags & MS_REC) != 0);
        trace!(target = ?target_guest, flags, ?prop, "Updated virtual mount propagation");
        return super::suppress(thread, syscall, Ok(0));
    }

    // 2. MS_REMOUNT.
    if (flags & MS_REMOUNT) != 0 {
        let mode = if (flags & MS_RDONLY) != 0 {
            AccessMode::ReadOnly
        } else {
            AccessMode::ReadWrite
        };
        let mut vfs = thread.vfs.lock();
        if !vfs.is_path_mount_point(&target_guest) {
            return super::suppress(thread, syscall, Err(Errno::EINVAL));
        }
        return match vfs.set_mount_mode(&target_guest, mode) {
            Ok(()) => {
                debug!(target = ?target_guest, ?mode, "Remounted virtual mount");
                super::suppress(thread, syscall, Ok(0))
            }
            Err(e) => super::suppress(thread, syscall, Err(e.into_nix())),
        };
    }

    // 3. MS_BIND (with optional MS_REC).
    if (flags & MS_BIND) != 0 {
        let Some(source_bytes) = source_opt.filter(|b| !b.is_empty()) else {
            return super::suppress(thread, syscall, Err(Errno::ENOENT));
        };
        let source_raw = Path::new(OsStr::from_bytes(&source_bytes));
        let source_expanded = match expand_self_proc_link_path(thread, source_raw, &cwd) {
            Ok(p) => p,
            Err(e) => return super::suppress(thread, syscall, Err(e)),
        };
        let source_res =
            match thread
                .vfs_view()
                .resolve(&source_expanded, Intent::Read, Links::Follow, &cwd)
            {
                Ok(res) => res,
                Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
            };
        let source_is_dir = match resolved_exists_and_is_dir(&source_res) {
            Ok(is_dir) => is_dir,
            Err(e) => return super::suppress(thread, syscall, Err(e)),
        };
        if source_is_dir != target_is_dir {
            return super::suppress(thread, syscall, Err(Errno::ENOTDIR));
        }
        let source_guest = source_res.guest_path.clone();
        let host_cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));

        let mut vfs = thread.vfs.lock();
        let source_ro = vfs.is_read_only(&source_guest, &cwd).unwrap_or(false);
        let new_fs = if let Some(exact) = vfs.exact_mount(&source_guest) {
            exact.clone_at(target_guest.clone())
        } else if target_is_dir
            && let Some(ovl_fs) =
                match vfs.make_overlay_bind_subpath(&source_guest, target_guest.clone(), &host_cwd)
                {
                    Ok(opt) => opt,
                    Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
                }
        {
            ovl_fs
        } else if let Some(host_path) = source_res.host_path() {
            let mode = if source_ro {
                AccessMode::ReadOnly
            } else {
                AccessMode::ReadWrite
            };
            match VFS::make_host_bind_mount(
                target_guest.clone(),
                host_path.to_path_buf(),
                mode,
                &host_cwd,
            ) {
                Ok(fs) => fs,
                Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
            }
        } else if !target_is_dir && source_res.virtual_entry().is_some_and(|v| v.is_file()) {
            let (hostname, domainname) = thread.env.uts.lock().uts_snapshot();
            let open_ctx = crate::tracer::vfs::VirtualOpenContext {
                hostname: Some(hostname),
                domainname,
                ..Default::default()
            };
            let content = vfs
                .resolve_virtual_open_content(&source_guest, &open_ctx)
                .unwrap_or_default();
            let mode = if source_ro {
                AccessMode::ReadOnly
            } else {
                AccessMode::ReadWrite
            };
            match VFS::make_ephemeral_file_bind_mount(
                target_guest.clone(),
                &content,
                mode,
                &host_cwd,
            ) {
                Ok(fs) => fs,
                Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
            }
        } else {
            return super::suppress(thread, syscall, Err(Errno::EINVAL));
        };

        let submounts = if (flags & MS_REC) != 0 {
            vfs.mount_stack.active_submounts(&source_guest)
        } else {
            Vec::new()
        };
        vfs.push_prepared_mount(new_fs);
        for (rel, sub_fs) in submounts {
            vfs.push_prepared_mount(sub_fs.clone_at(target_guest.join(rel)));
        }
        debug!(source = ?source_guest, target = ?target_guest, rec = (flags & MS_REC) != 0, "Created virtual bind mount");
        return super::suppress(thread, syscall, Ok(0));
    }

    // 4. MS_MOVE.
    if (flags & MS_MOVE) != 0 {
        let Some(source_bytes) = source_opt.filter(|b| !b.is_empty()) else {
            return super::suppress(thread, syscall, Err(Errno::ENOENT));
        };
        let source_raw = Path::new(OsStr::from_bytes(&source_bytes));
        let source_expanded = match expand_self_proc_link_path(thread, source_raw, &cwd) {
            Ok(p) => p,
            Err(e) => return super::suppress(thread, syscall, Err(e)),
        };
        let source_res =
            match thread
                .vfs_view()
                .resolve(&source_expanded, Intent::Read, Links::Follow, &cwd)
            {
                Ok(res) => res,
                Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
            };
        let source_guest = source_res.guest_path.clone();
        let source_is_dir = match resolved_exists_and_is_dir(&source_res) {
            Ok(is_dir) => is_dir,
            Err(e) => return super::suppress(thread, syscall, Err(e)),
        };
        if source_guest == Path::new("/") || target_guest.starts_with(&source_guest) {
            return super::suppress(thread, syscall, Err(Errno::EINVAL));
        }
        if source_is_dir != target_is_dir {
            return super::suppress(thread, syscall, Err(Errno::ENOTDIR));
        }
        let mut vfs = thread.vfs.lock();
        if let Err(e) = move_virtual_mount_subtree(&mut vfs, &source_guest, &target_guest) {
            return super::suppress(thread, syscall, Err(e));
        }
        drop(vfs);
        thread
            .env
            .fs
            .lock()
            .apply_rename(&source_guest, &target_guest, false);
        thread
            .env
            .files
            .lock()
            .apply_rename(&source_guest, &target_guest, false);
        debug!(source = ?source_guest, target = ?target_guest, "Moved virtual mount subtree");
        return super::suppress(thread, syscall, Ok(0));
    }

    // 5. New filesystem mount by fstype.
    if !target_is_dir {
        return super::suppress(thread, syscall, Err(Errno::ENOTDIR));
    }
    let Some(fstype_bytes) = fstype_opt.filter(|b| !b.is_empty()) else {
        return super::suppress(thread, syscall, Err(Errno::EINVAL));
    };
    let host_cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));

    match fstype_bytes.as_slice() {
        b"tmpfs" | b"ramfs" => {
            let opts = match parse_tmpfs_options(data) {
                Ok(o) => o,
                Err(e) => return super::suppress(thread, syscall, Err(e)),
            };
            let ft_override = (fstype_bytes.as_slice() == b"ramfs").then_some("ramfs");
            let ro = (flags & MS_RDONLY) != 0 || opts.read_only;
            let fs = match VFS::make_tmpfs_mount(
                target_guest.clone(),
                ft_override,
                opts.mode,
                ro,
                &host_cwd,
            ) {
                Ok(fs) => fs,
                Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
            };
            thread.vfs.lock().push_prepared_mount(fs);
            debug!(target = ?target_guest, fstype = ?OsStr::from_bytes(&fstype_bytes), ro, "Mounted virtual tmpfs/ramfs");
            super::suppress(thread, syscall, Ok(0))
        }
        b"proc" => {
            let fs = VFS::make_proc_mount(target_guest.clone(), thread.env.pid_map.clone());
            thread.vfs.lock().push_prepared_mount(fs);
            debug!(target = ?target_guest, "Mounted virtual proc");
            super::suppress(thread, syscall, Ok(0))
        }
        b"cgroup2" => {
            let ro = (flags & MS_RDONLY) != 0;
            let fs = match VFS::make_cgroup2_mount(target_guest.clone(), ro, &host_cwd) {
                Ok(fs) => fs,
                Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
            };
            {
                let mut vfs = thread.vfs.lock();
                vfs.push_prepared_mount(fs);
                if let Some(pid_map) = &thread.env.pid_map
                    && let Some((_, host_root, _)) = vfs.cgroup2_info_for(&target_guest)
                {
                    pid_map
                        .lock()
                        .sync_cgroup_dir_files(&host_root, Path::new("/"));
                }
            }
            debug!(target = ?target_guest, ro, "Mounted virtual cgroup2");
            super::suppress(thread, syscall, Ok(0))
        }
        b"sysfs" | b"devtmpfs" | b"devpts" => {
            // In `--init` mode, Mirage already seeds a minimal `/dev` scratch
            // mount (plus `/dev/console` and `/dev/tty1`). Do not overwrite it
            // with raw host `/dev` when `systemd` calls `mount(devtmpfs, /dev)`.
            if fstype_bytes.as_slice() == b"devtmpfs"
                && thread.env.pid_map.is_some()
                && target_guest == Path::new("/dev")
                && thread.vfs.lock().is_path_mount_point(&target_guest)
            {
                debug!("Preserving minimal /dev mount in --init mode on devtmpfs mount");
                return super::suppress(thread, syscall, Ok(0));
            }
            let opts = match parse_tmpfs_options(data) {
                Ok(o) => o,
                Err(e) => return super::suppress(thread, syscall, Err(e)),
            };
            let mode = if (flags & MS_RDONLY) != 0 || opts.read_only {
                AccessMode::ReadOnly
            } else {
                AccessMode::ReadWrite
            };
            let (canonical, fstype_name) = match fstype_bytes.as_slice() {
                b"sysfs" => ("/sys", "sysfs"),
                b"devtmpfs" => ("/dev", "devtmpfs"),
                b"devpts" => ("/dev/pts", "devpts"),
                _ => unreachable!(),
            };
            let fs = match VFS::make_special_host_mount(
                target_guest.clone(),
                canonical,
                fstype_name,
                mode,
                &host_cwd,
            ) {
                Ok(fs) => fs,
                Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
            };
            thread.vfs.lock().push_prepared_mount(fs);
            debug!(target = ?target_guest, fstype = fstype_name, ?mode, "Mounted virtual special fs");
            super::suppress(thread, syscall, Ok(0))
        }
        b"overlay" => {
            let opts = match parse_overlay_options(data) {
                Ok(o) => o,
                Err(e) => return super::suppress(thread, syscall, Err(e)),
            };
            let mut layers = Vec::with_capacity(opts.lowerdirs.len() + 1);
            // Linux lowerdir=a:b gives `a` higher precedence than `b`; Mirage
            // stores layers bottom-to-top, so push in reverse order.
            for raw_lo in opts.lowerdirs.iter().rev() {
                let lo_raw = Path::new(OsStr::from_bytes(raw_lo));
                let lo_expanded = match expand_self_proc_link_path(thread, lo_raw, &cwd) {
                    Ok(p) => p,
                    Err(e) => return super::suppress(thread, syscall, Err(e)),
                };
                let res =
                    match thread
                        .vfs_view()
                        .resolve(&lo_expanded, Intent::Read, Links::Follow, &cwd)
                    {
                        Ok(r) => r,
                        Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
                    };
                let lo_is_dir = match resolved_exists_and_is_dir(&res) {
                    Ok(is_dir) => is_dir,
                    Err(e) => return super::suppress(thread, syscall, Err(e)),
                };
                if !lo_is_dir {
                    return super::suppress(thread, syscall, Err(Errno::ENOTDIR));
                }
                let Some(hp) = res.host_path() else {
                    return super::suppress(thread, syscall, Err(Errno::EINVAL));
                };
                layers.push(OverlayLayer::Lower {
                    path: hp.to_path_buf(),
                });
            }
            if let (Some(raw_up), Some(raw_wk)) = (&opts.upperdir, &opts.workdir) {
                let up_raw = Path::new(OsStr::from_bytes(raw_up));
                let wk_raw = Path::new(OsStr::from_bytes(raw_wk));
                let up_expanded = match expand_self_proc_link_path(thread, up_raw, &cwd) {
                    Ok(p) => p,
                    Err(e) => return super::suppress(thread, syscall, Err(e)),
                };
                let wk_expanded = match expand_self_proc_link_path(thread, wk_raw, &cwd) {
                    Ok(p) => p,
                    Err(e) => return super::suppress(thread, syscall, Err(e)),
                };
                let up_res = match thread.vfs_view().resolve(
                    &up_expanded,
                    Intent::Write,
                    Links::Follow,
                    &cwd,
                ) {
                    Ok(r) => r,
                    Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
                };
                let wk_res = match thread.vfs_view().resolve(
                    &wk_expanded,
                    Intent::Write,
                    Links::Follow,
                    &cwd,
                ) {
                    Ok(r) => r,
                    Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
                };
                if up_res.is_virtual() || wk_res.is_virtual() {
                    return super::suppress(thread, syscall, Err(Errno::EINVAL));
                }
                let exists_or_copyup = |r: &crate::tracer::vfs::ResolutionResult| {
                    r.file_type.is_some()
                        || !r.mutations.is_empty()
                        || r.host_path()
                            .is_some_and(|hp| hp.symlink_metadata().is_ok())
                };
                if !exists_or_copyup(&up_res) || !exists_or_copyup(&wk_res) {
                    return super::suppress(thread, syscall, Err(Errno::ENOENT));
                }
                {
                    let vfs = thread.vfs.lock();
                    if let Err(e) = vfs
                        .commit(&up_res.mutations)
                        .and_then(|()| vfs.commit(&wk_res.mutations))
                    {
                        return super::suppress(thread, syscall, Err(e.into_nix()));
                    }
                }
                let up_is_dir = match resolved_exists_and_is_dir(&up_res) {
                    Ok(is_dir) => is_dir,
                    Err(e) => return super::suppress(thread, syscall, Err(e)),
                };
                let wk_is_dir = match resolved_exists_and_is_dir(&wk_res) {
                    Ok(is_dir) => is_dir,
                    Err(e) => return super::suppress(thread, syscall, Err(e)),
                };
                if !up_is_dir || !wk_is_dir {
                    return super::suppress(thread, syscall, Err(Errno::ENOTDIR));
                }
                let Some(up_hp) = up_res.host_path() else {
                    return super::suppress(thread, syscall, Err(Errno::EINVAL));
                };
                if wk_res.host_path().is_none() {
                    return super::suppress(thread, syscall, Err(Errno::EINVAL));
                }
                layers.push(OverlayLayer::Upper {
                    path: up_hp.to_path_buf(),
                });
            }
            let ro = (flags & MS_RDONLY) != 0 || opts.read_only;
            let fs = match VFS::make_overlay_mount(target_guest.clone(), layers, ro, &host_cwd) {
                Ok(fs) => fs,
                Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
            };
            thread.vfs.lock().push_prepared_mount(fs);
            debug!(target = ?target_guest, ro, "Mounted virtual overlay");
            super::suppress(thread, syscall, Ok(0))
        }
        _ => {
            // In `--init` mode (self-contained container), never leak mounts
            // into the host mount namespace.
            if thread.env.pid_map.is_some() {
                debug!(
                    target = ?target_guest,
                    fstype = ?OsStr::from_bytes(&fstype_bytes),
                    "Rejecting unsupported mount in --init mode with ENODEV"
                );
                return super::suppress(thread, syscall, Err(Errno::ENODEV));
            }
            // Phase 4 (non-`--init` mode): Host passthrough for unsupported/raw filesystems.
            let Some(host_target) = target_res.host_path().map(Path::to_path_buf) else {
                return super::suppress(thread, syscall, Err(Errno::EINVAL));
            };
            let mut src_addr: Option<u64> = None;
            if let Some(src_bytes) = source_opt.as_deref()
                && src_bytes.contains(&b'/')
            {
                let host_src = {
                    let src_path = Path::new(OsStr::from_bytes(src_bytes));
                    thread
                        .vfs_view()
                        .resolve(src_path, Intent::Read, Links::Follow, &cwd)
                        .ok()
                        .and_then(|r| r.host_path().map(Path::to_path_buf))
                };
                if let Some(host_src) = host_src {
                    let crope = host_src
                        .try_to_crope()
                        .map_err(|_| anyhow!("NUL in source"))?;
                    let alloc =
                        super::scratch::allocate_scratch_memory(thread, syscall, crope.len())?;
                    thread.tracee.memory.write_rope(&alloc, crope)?;
                    src_addr = Some(*alloc);
                }
            }
            let tgt_crope = host_target
                .try_to_crope()
                .map_err(|_| anyhow!("NUL in target"))?;
            let tgt_alloc =
                super::scratch::allocate_scratch_memory(thread, syscall, tgt_crope.len())?;
            thread.tracee.memory.write_rope(&tgt_alloc, tgt_crope)?;
            let tgt_addr = *tgt_alloc;
            super::rewrite_entry_args(thread, syscall, |args| {
                if let Some(s) = src_addr {
                    args[0] = s;
                }
                args[1] = tgt_addr;
            })?;
            debug!(target = ?target_guest, fstype = ?OsStr::from_bytes(&fstype_bytes), "Passing unsupported mount through to host kernel");
            Ok(())
        }
    }
}

pub fn umount2_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    if !has_cap_sys_admin(thread) {
        return super::suppress(thread, syscall, Err(Errno::EPERM));
    }

    let target_ptr = syscall.args[0];
    let flags = syscall.args[1];
    if !validate_umount_flags(flags) {
        return super::suppress(thread, syscall, Err(Errno::EINVAL));
    }

    let Some(Some(target_bytes)) =
        read_opt_cstring_bytes(thread, syscall, target_ptr, libc::PATH_MAX as usize)?
    else {
        return super::suppress(thread, syscall, Err(Errno::EFAULT));
    };
    if target_bytes.is_empty() {
        return super::suppress(thread, syscall, Err(Errno::ENOENT));
    }

    let cwd = thread.env.cwd();
    let target_raw = Path::new(OsStr::from_bytes(&target_bytes));
    let nofollow = (flags & UMOUNT_NOFOLLOW) != 0;
    let target_expanded = if nofollow {
        target_raw.to_path_buf()
    } else {
        match expand_self_proc_link_path(thread, target_raw, &cwd) {
            Ok(p) => p,
            Err(e) => return super::suppress(thread, syscall, Err(e)),
        }
    };
    let links = if nofollow { Links::Stop } else { Links::Follow };
    let target_res = match thread
        .vfs_view()
        .resolve(&target_expanded, Intent::Read, links, &cwd)
    {
        Ok(res) => res,
        Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
    };
    if let Err(e) = resolved_exists_and_is_dir(&target_res) {
        return super::suppress(thread, syscall, Err(e));
    }
    if nofollow {
        let is_symlink = target_res
            .file_type
            .map(|ft| ft.is_symlink())
            .or_else(|| target_res.virtual_entry().map(|v| v.is_symlink()))
            .or_else(|| {
                target_res
                    .host_path()
                    .and_then(|hp| hp.symlink_metadata().ok().map(|m| m.is_symlink()))
            })
            .unwrap_or(false);
        if is_symlink {
            return super::suppress(thread, syscall, Err(Errno::EINVAL));
        }
    }

    let target_guest = target_res.guest_path.clone();
    let (is_mp, is_sole_root) = {
        let vfs = thread.vfs.lock();
        (
            vfs.is_path_mount_point(&target_guest),
            vfs.mount_stack.is_sole_root_mount(&target_guest),
        )
    };
    if is_mp {
        if is_sole_root {
            return super::suppress(thread, syscall, Err(Errno::EBUSY));
        }
        return Err(anyhow!(UmountPending {
            target: target_guest,
            detach: (flags & MNT_DETACH) != 0,
        }));
    }

    // In `--init` mode (self-contained container), never forward unmounts to
    // the host mount namespace.
    if thread.env.pid_map.is_some() {
        debug!(target = ?target_guest, "Rejecting non-virtual umount2 in --init mode with EINVAL");
        return super::suppress(thread, syscall, Err(Errno::EINVAL));
    }

    // Phase 4 (non-`--init` mode): Host passthrough for non-virtual unmount targets.
    let Some(host_target) = target_res.host_path().map(Path::to_path_buf) else {
        return super::suppress(thread, syscall, Err(Errno::EINVAL));
    };
    let tgt_crope = host_target
        .try_to_crope()
        .map_err(|_| anyhow!("NUL in umount2 target"))?;
    let tgt_alloc = super::scratch::allocate_scratch_memory(thread, syscall, tgt_crope.len())?;
    thread.tracee.memory.write_rope(&tgt_alloc, tgt_crope)?;
    let tgt_addr = *tgt_alloc;
    super::rewrite_entry_args(thread, syscall, |args| args[0] = tgt_addr)?;
    debug!(target = ?target_guest, "Passing non-virtual umount2 through to host kernel");
    Ok(())
}

/// Clamps a relative path resolved against an unattached detached mount FD so
/// `..` segments can never escape above the detached mount root.
pub(super) fn clamp_detached_rel_path(base_rel: &Path, input: &Path) -> PathBuf {
    use std::path::Component;
    let mut parts: Vec<&OsStr> = Vec::new();
    for comp in base_rel.components().chain(input.components()) {
        match comp {
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                let _ = parts.pop();
            }
            Component::Normal(s) => parts.push(s),
        }
    }
    let mut out = PathBuf::new();
    for p in parts {
        out.push(p);
    }
    out
}

fn propagation_from_flag(flag: u64) -> Option<crate::tracer::vfs::mount::MountPropagation> {
    use crate::tracer::vfs::mount::MountPropagation;
    match flag {
        MS_PRIVATE => Some(MountPropagation::Private),
        MS_SHARED => Some(MountPropagation::Shared),
        MS_SLAVE => Some(MountPropagation::Slave),
        MS_UNBINDABLE => Some(MountPropagation::Unbindable),
        _ => None,
    }
}

fn validate_mount_attr_flags(attr_flags: u64) -> std::result::Result<(), Errno> {
    if (attr_flags & MOUNT_ATTR_IDMAP) != 0 {
        return Err(Errno::EPERM);
    }
    if (attr_flags & !MOUNT_ATTR_VALID_MASK) != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

fn validate_mount_attr(
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
) -> std::result::Result<(), Errno> {
    validate_mount_attr_flags(attr_set)?;
    validate_mount_attr_flags(attr_clr)?;
    if ((attr_set & attr_clr) & !MOUNT_ATTR__ATIME) != 0 {
        return Err(Errno::EINVAL);
    }
    if propagation != 0 && propagation_from_flag(propagation).is_none() {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

fn apply_fsconfig_option(
    ctx: &mut crate::tracer::process_env::FsContextState,
    key: &[u8],
    val: Option<&[u8]>,
) -> std::result::Result<(), Errno> {
    match key {
        b"mode" => {
            let raw = val.ok_or(Errno::EINVAL)?;
            let s = std::str::from_utf8(raw).map_err(|_| Errno::EINVAL)?;
            let parsed = u32::from_str_radix(s, 8).map_err(|_| Errno::EINVAL)?;
            ctx.mode = Some(parsed & 0o7777);
        }
        b"ro" => ctx.read_only = true,
        b"rw" => ctx.read_only = false,
        b"source" => ctx.source = val.map(|v| v.to_vec()),
        b"lowerdir" => {
            let raw = val.ok_or(Errno::EINVAL)?;
            ctx.lowerdirs = split_overlay_lowerdirs(raw);
        }
        b"lowerdir+" => {
            let raw = val.ok_or(Errno::EINVAL)?;
            ctx.lowerdirs.extend(split_overlay_lowerdirs(raw));
        }
        b"upperdir" => {
            let raw = val.ok_or(Errno::EINVAL)?;
            if raw.is_empty() {
                return Err(Errno::EINVAL);
            }
            ctx.upperdir = Some(raw.to_vec());
        }
        b"workdir" => {
            let raw = val.ok_or(Errno::EINVAL)?;
            if raw.is_empty() {
                return Err(Errno::EINVAL);
            }
            ctx.workdir = Some(raw.to_vec());
        }
        b"size" | b"nr_inodes" | b"nr_blocks" | b"uid" | b"gid" | b"noswap" | b"strictatime"
        | b"relatime" | b"noatime" | b"nodiratime" | b"huge" | b"mpol" | b"casefold"
        | b"nosuid" | b"nodev" | b"noexec" | b"hidepid" | b"gid_map" => {}
        _ => {
            trace!(key = ?OsStr::from_bytes(key), "Ignoring unknown fsconfig option");
        }
    }
    Ok(())
}

fn is_supported_fd_mount_fstype(fstype: &[u8]) -> bool {
    matches!(
        fstype,
        b"tmpfs"
            | b"ramfs"
            | b"proc"
            | b"cgroup2"
            | b"overlay"
            | b"sysfs"
            | b"devtmpfs"
            | b"devpts"
    )
}

fn move_virtual_mount_subtree(
    vfs: &mut VFS,
    source_guest: &Path,
    target_guest: &Path,
) -> std::result::Result<(), Errno> {
    if !vfs.is_path_mount_point(source_guest) {
        return Err(Errno::EINVAL);
    }
    let Some(removed) = vfs.mount_stack.remove_subtree(source_guest) else {
        return Err(Errno::EINVAL);
    };
    for fs in removed {
        let rel = fs
            .mount_point()
            .strip_prefix(source_guest)
            .unwrap_or(Path::new(""));
        let new_mp = if rel.as_os_str().is_empty() {
            target_guest.to_path_buf()
        } else {
            target_guest.join(rel)
        };
        vfs.mount_stack.push_last(fs.clone_at(new_mp));
    }
    vfs.clear_cache();
    Ok(())
}

fn rewrite_to_openat(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    path: &Path,
    open_flags: i32,
) -> Result<()> {
    use crate::tracee::registers::EntryStop;
    let crope = path
        .try_to_crope()
        .map_err(|_| anyhow!("NUL in fd-mount backing path"))?;
    let alloc = super::scratch::allocate_scratch_memory(thread, syscall, crope.len())?;
    thread.tracee.memory.write_rope(&alloc, crope)?;
    let path_addr = *alloc;
    let regs = thread.tracee.registers.load::<EntryStop>()?;
    regs.with(|r| {
        r.syscall.nr = crate::registry::generated::Sysnr::openat;
        r.syscall.args[0] = libc::AT_FDCWD as u64;
        r.syscall.args[1] = path_addr;
        r.syscall.args[2] = open_flags as u64;
        r.syscall.args[3] = 0;
        r.syscall.args[4] = 0;
        r.syscall.args[5] = 0;
    })?;
    syscall.tracked.rewritten_arg0 = Some(libc::AT_FDCWD as u64);
    syscall.tracked.args_rewritten = true;
    Ok(())
}

fn is_fd_open(thread: &TracedThread, fd: u64) -> bool {
    let files = thread.env.files.lock();
    if files.fd_paths.contains_key(&fd)
        || files.mount_api_fds.contains_key(&fd)
        || files.synthetic_fds.contains(&fd)
    {
        return true;
    }
    drop(files);
    std::fs::symlink_metadata(format!("/proc/{}/fd/{}", thread.pid.as_raw(), fd)).is_ok()
}

fn resolve_dirfd_path_arg(
    thread: &mut TracedThread,
    syscall: &mut CurrentSyscall,
    dirfd_raw: i32,
    path_ptr: u64,
    empty_path_ok: bool,
    follow_links: bool,
) -> Result<Option<std::result::Result<crate::tracer::vfs::ResolutionResult, Errno>>> {
    let Some(path_opt) =
        read_opt_cstring_bytes(thread, syscall, path_ptr, libc::PATH_MAX as usize)?
    else {
        return Ok(None);
    };
    let path_bytes = path_opt.unwrap_or_default();
    let cwd = thread.env.cwd();
    let links = if follow_links {
        Links::Follow
    } else {
        Links::Stop
    };

    if path_bytes.is_empty() {
        if !empty_path_ok {
            return Ok(Some(Err(Errno::ENOENT)));
        }
        let target_path = if dirfd_raw == libc::AT_FDCWD {
            cwd.clone()
        } else if dirfd_raw < 0 {
            return Ok(Some(Err(Errno::EBADF)));
        } else {
            match super::fd::resolve_fd(thread, dirfd_raw as u64) {
                Ok(p) => p,
                Err(_) => return Ok(Some(Err(Errno::EBADF))),
            }
        };
        let res = thread
            .vfs_view()
            .resolve(&target_path, Intent::Read, Links::Follow, &cwd)
            .map_err(|e| e.into_nix());
        return Ok(Some(res));
    }

    let raw = Path::new(OsStr::from_bytes(&path_bytes));
    let base = if raw.is_absolute() || dirfd_raw == libc::AT_FDCWD {
        cwd.clone()
    } else if dirfd_raw < 0 {
        return Ok(Some(Err(Errno::EBADF)));
    } else {
        match super::fd::resolve_fd(thread, dirfd_raw as u64) {
            Ok(p) => p,
            Err(_) => return Ok(Some(Err(Errno::EBADF))),
        }
    };
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base.join(raw)
    };
    let expanded = if follow_links {
        match expand_self_proc_link_path(thread, &joined, &cwd) {
            Ok(p) => p,
            Err(e) => return Ok(Some(Err(e))),
        }
    } else {
        joined
    };
    let res = thread
        .vfs_view()
        .resolve(&expanded, Intent::Read, links, &cwd)
        .map_err(|e| e.into_nix());
    Ok(Some(res))
}

pub fn fsopen_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    if !has_cap_sys_admin(thread) {
        return super::suppress(thread, syscall, Err(Errno::EPERM));
    }
    let fsname_ptr = syscall.args[0];
    let flags = syscall.args[1];
    if (flags & !FSOPEN_CLOEXEC) != 0 {
        return super::suppress(thread, syscall, Err(Errno::EINVAL));
    }
    let Some(Some(fstype_bytes)) =
        read_opt_cstring_bytes(thread, syscall, fsname_ptr, libc::PATH_MAX as usize)?
    else {
        return super::suppress(thread, syscall, Err(Errno::EFAULT));
    };
    if fstype_bytes.is_empty() {
        return super::suppress(thread, syscall, Err(Errno::EINVAL));
    }
    if !is_supported_fd_mount_fstype(&fstype_bytes) {
        let err = if thread.env.pid_map.is_some() {
            Errno::ENODEV
        } else {
            Errno::ENOSYS
        };
        return super::suppress(thread, syscall, Err(err));
    }
    let cloexec = (flags & FSOPEN_CLOEXEC) != 0;
    let state = crate::tracer::shared::Shared::new(crate::tracer::process_env::FsContextState {
        fstype: fstype_bytes,
        source: None,
        mode: None,
        read_only: false,
        lowerdirs: Vec::new(),
        upperdir: None,
        workdir: None,
        created: false,
        mounted: false,
    });
    // Open /dev/null write-only so `read(fs_fd)` returns -1 (EBADF) rather
    // than 0 (EOF), matching Linux's fsopen log-buffer drain termination and
    // preventing util-linux libmount's drain_messages() from looping forever.
    let open_flags = libc::O_WRONLY | if cloexec { libc::O_CLOEXEC } else { 0 };
    rewrite_to_openat(thread, syscall, Path::new("/dev/null"), open_flags)?;
    thread.work.pending_mount_api_open =
        Some(crate::tracer::work_state::PendingMountApiOpen::FsContext { state, cloexec });
    Ok(())
}

pub fn fsconfig_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    if !has_cap_sys_admin(thread) {
        return super::suppress(thread, syscall, Err(Errno::EPERM));
    }
    let fs_fd = syscall.args[0];
    let cmd = syscall.args[1];
    let key_ptr = syscall.args[2];
    let val_ptr = syscall.args[3];
    let _aux = syscall.args[4];

    if (fs_fd as i32) < 0 {
        return super::suppress(thread, syscall, Err(Errno::EBADF));
    }
    let ctx_shared = {
        let files = thread.env.files.lock();
        match files.mount_api_fds.get(&fs_fd) {
            Some(crate::tracer::process_env::MountApiFd::FsContext(c)) => Some(c.clone()),
            Some(_) => {
                drop(files);
                return super::suppress(thread, syscall, Err(Errno::EINVAL));
            }
            None => None,
        }
    };
    let Some(ctx_shared) = ctx_shared else {
        let err = if is_fd_open(thread, fs_fd) {
            Errno::EINVAL
        } else {
            Errno::EBADF
        };
        return super::suppress(thread, syscall, Err(err));
    };

    match cmd {
        FSCONFIG_CMD_CREATE | FSCONFIG_CMD_CREATE_EXCL => {
            let mut ctx = ctx_shared.lock();
            if ctx.created {
                return super::suppress(thread, syscall, Err(Errno::EBUSY));
            }
            ctx.created = true;
            super::suppress(thread, syscall, Ok(0))
        }
        FSCONFIG_CMD_RECONFIGURE => {
            let ctx = ctx_shared.lock();
            if !ctx.created {
                return super::suppress(thread, syscall, Err(Errno::EINVAL));
            }
            super::suppress(thread, syscall, Ok(0))
        }
        FSCONFIG_SET_FLAG | FSCONFIG_SET_STRING | FSCONFIG_SET_PATH | FSCONFIG_SET_PATH_EMPTY => {
            let Some(Some(key_bytes)) =
                read_opt_cstring_bytes(thread, syscall, key_ptr, MAX_MOUNT_DATA_LEN)?
            else {
                return super::suppress(thread, syscall, Err(Errno::EINVAL));
            };
            let val_opt = if cmd == FSCONFIG_SET_FLAG {
                None
            } else {
                let Some(v) = read_opt_cstring_bytes(thread, syscall, val_ptr, MAX_MOUNT_DATA_LEN)?
                else {
                    return Ok(());
                };
                v
            };
            let mut ctx = ctx_shared.lock();
            match apply_fsconfig_option(&mut ctx, &key_bytes, val_opt.as_deref()) {
                Ok(()) => super::suppress(thread, syscall, Ok(0)),
                Err(e) => super::suppress(thread, syscall, Err(e)),
            }
        }
        FSCONFIG_SET_BINARY | FSCONFIG_SET_FD => super::suppress(thread, syscall, Ok(0)),
        _ => super::suppress(thread, syscall, Err(Errno::EINVAL)),
    }
}

pub fn fsmount_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    if !has_cap_sys_admin(thread) {
        return super::suppress(thread, syscall, Err(Errno::EPERM));
    }
    let fs_fd = syscall.args[0];
    let flags = syscall.args[1];
    let attr_flags = syscall.args[2];
    if (flags & !FSMOUNT_CLOEXEC) != 0 {
        return super::suppress(thread, syscall, Err(Errno::EINVAL));
    }
    if let Err(e) = validate_mount_attr_flags(attr_flags) {
        return super::suppress(thread, syscall, Err(e));
    }
    if (fs_fd as i32) < 0 {
        return super::suppress(thread, syscall, Err(Errno::EBADF));
    }

    let ctx_shared = {
        let files = thread.env.files.lock();
        match files.mount_api_fds.get(&fs_fd) {
            Some(crate::tracer::process_env::MountApiFd::FsContext(c)) => Some(c.clone()),
            Some(_) => {
                drop(files);
                return super::suppress(thread, syscall, Err(Errno::EINVAL));
            }
            None => None,
        }
    };
    let Some(ctx_shared) = ctx_shared else {
        let err = if is_fd_open(thread, fs_fd) {
            Errno::EINVAL
        } else {
            Errno::EBADF
        };
        return super::suppress(thread, syscall, Err(err));
    };

    let ctx_snap = {
        let ctx = ctx_shared.lock();
        if !ctx.created {
            return super::suppress(thread, syscall, Err(Errno::EINVAL));
        }
        if ctx.mounted {
            return super::suppress(thread, syscall, Err(Errno::EBUSY));
        }
        ctx.clone()
    };

    let ro = ctx_snap.read_only || (attr_flags & MOUNT_ATTR_RDONLY) != 0;
    let host_cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let cwd = thread.env.cwd();
    let placeholder_mp = PathBuf::from("/");
    let mut is_cgroup2 = false;

    let fs: Box<dyn crate::tracer::vfs::Filesystem> = match ctx_snap.fstype.as_slice() {
        b"tmpfs" | b"ramfs" => {
            let ft_override = (ctx_snap.fstype.as_slice() == b"ramfs").then_some("ramfs");
            match VFS::make_tmpfs_mount(placeholder_mp, ft_override, ctx_snap.mode, ro, &host_cwd) {
                Ok(fs) => fs,
                Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
            }
        }
        b"proc" => VFS::make_proc_mount(placeholder_mp, thread.env.pid_map.clone()),
        b"cgroup2" => {
            is_cgroup2 = true;
            match VFS::make_cgroup2_mount(placeholder_mp, ro, &host_cwd) {
                Ok(fs) => fs,
                Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
            }
        }
        b"sysfs" | b"devtmpfs" | b"devpts" => {
            let (canonical, fstype_name) = match ctx_snap.fstype.as_slice() {
                b"sysfs" => ("/sys", "sysfs"),
                b"devtmpfs" => ("/dev", "devtmpfs"),
                b"devpts" => ("/dev/pts", "devpts"),
                _ => unreachable!(),
            };
            let mode = if ro {
                AccessMode::ReadOnly
            } else {
                AccessMode::ReadWrite
            };
            match VFS::make_special_host_mount(
                placeholder_mp,
                canonical,
                fstype_name,
                mode,
                &host_cwd,
            ) {
                Ok(fs) => fs,
                Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
            }
        }
        b"overlay" => {
            if ctx_snap.lowerdirs.is_empty()
                || ctx_snap.upperdir.is_some() != ctx_snap.workdir.is_some()
            {
                return super::suppress(thread, syscall, Err(Errno::EINVAL));
            }
            let mut layers = Vec::with_capacity(ctx_snap.lowerdirs.len() + 1);
            for raw_lo in ctx_snap.lowerdirs.iter().rev() {
                let lo_raw = Path::new(OsStr::from_bytes(raw_lo));
                let lo_expanded = match expand_self_proc_link_path(thread, lo_raw, &cwd) {
                    Ok(p) => p,
                    Err(e) => return super::suppress(thread, syscall, Err(e)),
                };
                let res =
                    match thread
                        .vfs_view()
                        .resolve(&lo_expanded, Intent::Read, Links::Follow, &cwd)
                    {
                        Ok(r) => r,
                        Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
                    };
                match resolved_exists_and_is_dir(&res) {
                    Ok(true) => {}
                    Ok(false) => return super::suppress(thread, syscall, Err(Errno::ENOTDIR)),
                    Err(e) => return super::suppress(thread, syscall, Err(e)),
                }
                let Some(hp) = res.host_path() else {
                    return super::suppress(thread, syscall, Err(Errno::EINVAL));
                };
                layers.push(OverlayLayer::Lower {
                    path: hp.to_path_buf(),
                });
            }
            if let (Some(raw_up), Some(raw_wk)) = (&ctx_snap.upperdir, &ctx_snap.workdir) {
                let up_raw = Path::new(OsStr::from_bytes(raw_up));
                let wk_raw = Path::new(OsStr::from_bytes(raw_wk));
                let up_expanded = match expand_self_proc_link_path(thread, up_raw, &cwd) {
                    Ok(p) => p,
                    Err(e) => return super::suppress(thread, syscall, Err(e)),
                };
                let wk_expanded = match expand_self_proc_link_path(thread, wk_raw, &cwd) {
                    Ok(p) => p,
                    Err(e) => return super::suppress(thread, syscall, Err(e)),
                };
                let up_res = match thread.vfs_view().resolve(
                    &up_expanded,
                    Intent::Write,
                    Links::Follow,
                    &cwd,
                ) {
                    Ok(r) => r,
                    Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
                };
                let wk_res = match thread.vfs_view().resolve(
                    &wk_expanded,
                    Intent::Write,
                    Links::Follow,
                    &cwd,
                ) {
                    Ok(r) => r,
                    Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
                };
                let Some(up_hp) = up_res.host_path() else {
                    return super::suppress(thread, syscall, Err(Errno::EINVAL));
                };
                if wk_res.host_path().is_none() {
                    return super::suppress(thread, syscall, Err(Errno::EINVAL));
                }
                layers.push(OverlayLayer::Upper {
                    path: up_hp.to_path_buf(),
                });
            }
            match VFS::make_overlay_mount(placeholder_mp, layers, ro, &host_cwd) {
                Ok(fs) => fs,
                Err(e) => return super::suppress(thread, syscall, Err(e.into_nix())),
            }
        }
        _ => return super::suppress(thread, syscall, Err(Errno::ENODEV)),
    };

    ctx_shared.lock().mounted = true;
    let host_root = thread.vfs.lock().fs_root_host_path(fs.as_ref());
    let cloexec = (flags & FSMOUNT_CLOEXEC) != 0;
    let (open_path, open_flags) = if let Some(ref hr) = host_root {
        (
            hr.clone(),
            libc::O_RDONLY | libc::O_DIRECTORY | if cloexec { libc::O_CLOEXEC } else { 0 },
        )
    } else {
        (
            PathBuf::from("/dev/null"),
            libc::O_RDONLY | if cloexec { libc::O_CLOEXEC } else { 0 },
        )
    };
    let state =
        crate::tracer::shared::Shared::new(crate::tracer::process_env::DetachedMountState {
            fs,
            host_root,
            read_only: ro,
            propagation: None,
            attached_at: None,
            is_cgroup2,
        });
    rewrite_to_openat(thread, syscall, &open_path, open_flags)?;
    thread.work.pending_mount_api_open =
        Some(crate::tracer::work_state::PendingMountApiOpen::DetachedMount { state, cloexec });
    Ok(())
}

pub fn mount_api_open_exit(thread: &mut TracedThread, syscall: &CurrentSyscall) {
    let Some(pending) = thread.work.pending_mount_api_open.take() else {
        return;
    };
    let Ok(fd) = syscall.result else {
        return;
    };
    let mut files = thread.env.files.lock();
    files.close_fd(fd);
    match pending {
        crate::tracer::work_state::PendingMountApiOpen::FsContext { state, cloexec } => {
            files
                .mount_api_fds
                .insert(fd, crate::tracer::process_env::MountApiFd::FsContext(state));
            files.set_cloexec(fd, cloexec);
        }
        crate::tracer::work_state::PendingMountApiOpen::DetachedMount { state, cloexec } => {
            files.mount_api_fds.insert(
                fd,
                crate::tracer::process_env::MountApiFd::DetachedMount(state),
            );
            files.set_cloexec(fd, cloexec);
        }
    }
}

pub fn move_mount_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    if !has_cap_sys_admin(thread) {
        return super::suppress(thread, syscall, Err(Errno::EPERM));
    }
    let from_dirfd = syscall.args[0] as i32;
    let from_path_ptr = syscall.args[1];
    let to_dirfd = syscall.args[2] as i32;
    let to_path_ptr = syscall.args[3];
    let flags = syscall.args[4];
    if (flags & !MOVE_MOUNT_VALID_FLAGS) != 0 {
        return super::suppress(thread, syscall, Err(Errno::EINVAL));
    }

    let to_empty = (flags & MOVE_MOUNT_T_EMPTY_PATH) != 0;
    let to_follow = (flags & MOVE_MOUNT_T_SYMLINKS) != 0;
    let Some(to_resolved) =
        resolve_dirfd_path_arg(thread, syscall, to_dirfd, to_path_ptr, to_empty, to_follow)?
    else {
        return Ok(());
    };
    let to_res = match to_resolved {
        Ok(r) => r,
        Err(e) => return super::suppress(thread, syscall, Err(e)),
    };
    let to_guest = to_res.guest_path.clone();
    let to_is_dir = match resolved_exists_and_is_dir(&to_res) {
        Ok(d) => d,
        Err(e) => return super::suppress(thread, syscall, Err(e)),
    };

    let from_empty = (flags & MOVE_MOUNT_F_EMPTY_PATH) != 0;
    let Some(from_path_opt) =
        read_opt_cstring_bytes(thread, syscall, from_path_ptr, libc::PATH_MAX as usize)?
    else {
        return Ok(());
    };
    let from_bytes = from_path_opt.unwrap_or_default();

    // Case 1: attach a detached mount FD created by `fsmount(2)`.
    if from_empty && from_bytes.is_empty() && from_dirfd >= 0 {
        let detached = {
            let files = thread.env.files.lock();
            match files.mount_api_fds.get(&(from_dirfd as u64)) {
                Some(crate::tracer::process_env::MountApiFd::DetachedMount(m)) => Some(m.clone()),
                _ => None,
            }
        };
        if let Some(state_shared) = detached {
            if !to_is_dir {
                return super::suppress(thread, syscall, Err(Errno::ENOTDIR));
            }
            let mut st = state_shared.lock();
            if st.attached_at.is_some() {
                return super::suppress(thread, syscall, Err(Errno::EINVAL));
            }
            if st.fs.fstype_override() == Some("devtmpfs")
                && thread.env.pid_map.is_some()
                && to_guest == Path::new("/dev")
                && thread.vfs.lock().is_path_mount_point(&to_guest)
            {
                st.attached_at = Some(to_guest);
                return super::suppress(thread, syscall, Ok(0));
            }
            let mut fs = st.fs.clone_at(to_guest.clone());
            let desired_mode = if st.read_only {
                AccessMode::ReadOnly
            } else {
                AccessMode::ReadWrite
            };
            if st.read_only
                && fs.mode() != desired_mode
                && let Err(e) = fs.set_mode(desired_mode)
            {
                return super::suppress(thread, syscall, Err(e.into_nix()));
            }
            let prop = st.propagation;
            let is_cgroup2 = st.is_cgroup2;
            {
                let mut vfs = thread.vfs.lock();
                vfs.push_prepared_mount(fs);
                if let Some(p) = prop {
                    vfs.mount_stack.set_propagation(&to_guest, p, false);
                }
                if is_cgroup2
                    && let Some(pid_map) = &thread.env.pid_map
                    && let Some((_, host_root, _)) = vfs.cgroup2_info_for(&to_guest)
                {
                    pid_map
                        .lock()
                        .sync_cgroup_dir_files(&host_root, Path::new("/"));
                }
            }
            st.attached_at = Some(to_guest.clone());
            drop(st);
            thread
                .env
                .files
                .lock()
                .fd_paths
                .insert(from_dirfd as u64, to_guest.clone());
            debug!(target = ?to_guest, "Attached detached virtual mount via move_mount");
            return super::suppress(thread, syscall, Ok(0));
        }
    }

    // Case 2: move an already-attached virtual mount subtree (`MS_MOVE` parity).
    let from_follow = (flags & MOVE_MOUNT_F_SYMLINKS) != 0;
    let Some(from_resolved) = resolve_dirfd_path_arg(
        thread,
        syscall,
        from_dirfd,
        from_path_ptr,
        from_empty,
        from_follow,
    )?
    else {
        return Ok(());
    };
    let from_res = match from_resolved {
        Ok(r) => r,
        Err(e) => return super::suppress(thread, syscall, Err(e)),
    };
    let from_guest = from_res.guest_path.clone();
    let from_is_dir = match resolved_exists_and_is_dir(&from_res) {
        Ok(d) => d,
        Err(e) => return super::suppress(thread, syscall, Err(e)),
    };
    if from_guest == Path::new("/") || to_guest.starts_with(&from_guest) {
        return super::suppress(thread, syscall, Err(Errno::EINVAL));
    }
    if from_is_dir != to_is_dir {
        return super::suppress(thread, syscall, Err(Errno::ENOTDIR));
    }
    let mut vfs = thread.vfs.lock();
    if let Err(e) = move_virtual_mount_subtree(&mut vfs, &from_guest, &to_guest) {
        return super::suppress(thread, syscall, Err(e));
    }
    drop(vfs);
    thread
        .env
        .fs
        .lock()
        .apply_rename(&from_guest, &to_guest, false);
    thread
        .env
        .files
        .lock()
        .apply_rename(&from_guest, &to_guest, false);
    debug!(source = ?from_guest, target = ?to_guest, "Moved virtual mount subtree via move_mount");
    super::suppress(thread, syscall, Ok(0))
}

pub fn mount_setattr_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    if !has_cap_sys_admin(thread) {
        return super::suppress(thread, syscall, Err(Errno::EPERM));
    }
    let dfd = syscall.args[0] as i32;
    let path_ptr = syscall.args[1];
    let flags = syscall.args[2];
    let uattr_ptr = syscall.args[3];
    let usize_arg = syscall.args[4] as usize;

    if (flags & !MOUNT_SETATTR_VALID_FLAGS) != 0 {
        return super::suppress(thread, syscall, Err(Errno::EINVAL));
    }
    if !(MOUNT_ATTR_SIZE_VER0..=MOUNT_ATTR_MAX_SIZE).contains(&usize_arg) {
        return super::suppress(thread, syscall, Err(Errno::EINVAL));
    }
    if uattr_ptr == 0 {
        return super::suppress(thread, syscall, Err(Errno::EFAULT));
    }
    let mut raw_attr = [0u8; MOUNT_ATTR_SIZE_VER0];
    let Some(()) = super::try_guest_entry(thread, syscall, |mem| {
        let n = mem.read_bytes_into(uattr_ptr, &mut raw_attr)?;
        if n != MOUNT_ATTR_SIZE_VER0 {
            return Err(Errno::EFAULT);
        }
        Ok(())
    })?
    else {
        return Ok(());
    };
    let attr_set = u64::from_ne_bytes(raw_attr[0..8].try_into().unwrap());
    let attr_clr = u64::from_ne_bytes(raw_attr[8..16].try_into().unwrap());
    let propagation = u64::from_ne_bytes(raw_attr[16..24].try_into().unwrap());
    if let Err(e) = validate_mount_attr(attr_set, attr_clr, propagation) {
        return super::suppress(thread, syscall, Err(e));
    }

    let empty_path_ok = (flags & AT_EMPTY_PATH_U64) != 0;
    let Some(path_opt) =
        read_opt_cstring_bytes(thread, syscall, path_ptr, libc::PATH_MAX as usize)?
    else {
        return Ok(());
    };
    let path_bytes = path_opt.unwrap_or_default();

    // Unattached detached mount FD via AT_EMPTY_PATH.
    if empty_path_ok && path_bytes.is_empty() && dfd >= 0 {
        let detached = {
            let files = thread.env.files.lock();
            match files.mount_api_fds.get(&(dfd as u64)) {
                Some(crate::tracer::process_env::MountApiFd::DetachedMount(m))
                    if m.lock().attached_at.is_none() =>
                {
                    Some(m.clone())
                }
                _ => None,
            }
        };
        if let Some(state_shared) = detached {
            let mut st = state_shared.lock();
            let mode_change = if (attr_set & MOUNT_ATTR_RDONLY) != 0 {
                st.read_only = true;
                Some(AccessMode::ReadOnly)
            } else if (attr_clr & MOUNT_ATTR_RDONLY) != 0 {
                st.read_only = false;
                Some(AccessMode::ReadWrite)
            } else {
                None
            };
            if let Some(desired_mode) = mode_change
                && st.fs.mode() != desired_mode
                && let Err(e) = st.fs.set_mode(desired_mode)
            {
                return super::suppress(thread, syscall, Err(e.into_nix()));
            }
            if let Some(prop) = propagation_from_flag(propagation) {
                st.propagation = Some(prop);
            }
            return super::suppress(thread, syscall, Ok(0));
        }
    }

    let follow_links = (flags & AT_SYMLINK_NOFOLLOW_U64) == 0;
    let Some(resolved) =
        resolve_dirfd_path_arg(thread, syscall, dfd, path_ptr, empty_path_ok, follow_links)?
    else {
        return Ok(());
    };
    let res = match resolved {
        Ok(r) => r,
        Err(e) => return super::suppress(thread, syscall, Err(e)),
    };
    let target_guest = res.guest_path.clone();
    let recursive = (flags & AT_RECURSIVE_U64) != 0;

    let mut vfs = thread.vfs.lock();
    let is_mp = vfs.is_path_mount_point(&target_guest)
        || (target_guest == Path::new("/") && !vfs.is_virtualized(Path::new("/")));
    if !is_mp {
        return super::suppress(thread, syscall, Err(Errno::EINVAL));
    }
    let new_mode = if (attr_set & MOUNT_ATTR_RDONLY) != 0 {
        Some(AccessMode::ReadOnly)
    } else if (attr_clr & MOUNT_ATTR_RDONLY) != 0 {
        Some(AccessMode::ReadWrite)
    } else {
        None
    };
    if let Some(mode) = new_mode {
        if vfs.is_path_mount_point(&target_guest)
            && let Err(e) = vfs.set_mount_mode(&target_guest, mode)
        {
            return super::suppress(thread, syscall, Err(e.into_nix()));
        }
        if recursive {
            let sub_mps: Vec<PathBuf> = vfs
                .mount_stack
                .active_submounts(&target_guest)
                .into_iter()
                .map(|(rel, _)| target_guest.join(rel))
                .collect();
            for sub_mp in sub_mps {
                let _ = vfs.set_mount_mode(&sub_mp, mode);
            }
        }
    }
    if let Some(prop) = propagation_from_flag(propagation) {
        vfs.mount_stack
            .set_propagation(&target_guest, prop, recursive);
    }
    debug!(target = ?target_guest, attr_set, attr_clr, propagation, recursive, "Updated virtual mount attributes via mount_setattr");
    super::suppress(thread, syscall, Ok(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_flag_helpers() {
        assert_eq!(strip_legacy_magic(MS_MGC_VAL | MS_RDONLY), MS_RDONLY);
        assert_eq!(strip_legacy_magic(MS_BIND | MS_REC), MS_BIND | MS_REC);

        assert!(validate_propagation_flags(MS_PRIVATE));
        assert!(validate_propagation_flags(MS_SHARED | MS_REC));
        assert!(!validate_propagation_flags(MS_PRIVATE | MS_SHARED));
        assert!(!validate_propagation_flags(MS_PRIVATE | MS_BIND));
        assert!(!validate_propagation_flags(MS_SLAVE | MS_REMOUNT));
        assert!(!validate_propagation_flags(MS_UNBINDABLE | MS_MOVE));

        assert!(validate_umount_flags(0));
        assert!(validate_umount_flags(MNT_DETACH | UMOUNT_NOFOLLOW));
        assert!(validate_umount_flags(MNT_EXPIRE));
        assert!(!validate_umount_flags(0x100));
        assert!(!validate_umount_flags(MNT_EXPIRE | MNT_DETACH));
        assert!(!validate_umount_flags(MNT_EXPIRE | MNT_FORCE));
    }

    #[test]
    fn test_parse_tmpfs_options() {
        assert_eq!(
            parse_tmpfs_options(b"ro,mode=0755,,rw,mode=1777").unwrap(),
            TmpfsOptions {
                read_only: false,
                mode: Some(0o1777),
            }
        );
        assert_eq!(parse_tmpfs_options(b"mode=notoctal"), Err(Errno::EINVAL));
    }

    #[test]
    fn test_parse_overlay_options() {
        let opts =
            parse_overlay_options(br"lowerdir=/a\:1:/b\\2,upperdir=/up,workdir=/wk,ro").unwrap();
        assert_eq!(opts.lowerdirs, vec![b"/a:1".to_vec(), br"/b\2".to_vec()]);
        assert_eq!(opts.upperdir, Some(b"/up".to_vec()));
        assert_eq!(opts.workdir, Some(b"/wk".to_vec()));
        assert!(opts.read_only);

        assert_eq!(parse_overlay_options(b""), Err(Errno::EINVAL));
        assert_eq!(
            parse_overlay_options(b"lowerdir=/lo,upperdir=/up"),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            parse_overlay_options(b"lowerdir=/lo,workdir=/wk"),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            parse_overlay_options(b"lowerdir=/lo,upperdir=,workdir=/wk"),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn test_clamp_detached_rel_path() {
        assert_eq!(
            clamp_detached_rel_path(Path::new(""), Path::new("secret")),
            PathBuf::from("secret")
        );
        assert_eq!(
            clamp_detached_rel_path(Path::new(""), Path::new("../../etc/passwd")),
            PathBuf::from("etc/passwd")
        );
        assert_eq!(
            clamp_detached_rel_path(Path::new("a/b"), Path::new("../c/./d")),
            PathBuf::from("a/c/d")
        );
        assert_eq!(
            clamp_detached_rel_path(Path::new("a"), Path::new("../../..")),
            PathBuf::new()
        );
    }

    #[test]
    fn test_fd_mount_validation_and_fsconfig() {
        use crate::tracer::process_env::FsContextState;
        let mut ctx = FsContextState {
            fstype: b"overlay".to_vec(),
            source: None,
            mode: None,
            read_only: false,
            lowerdirs: Vec::new(),
            upperdir: None,
            workdir: None,
            created: false,
            mounted: false,
        };
        apply_fsconfig_option(&mut ctx, b"mode", Some(b"0700")).unwrap();
        assert_eq!(ctx.mode, Some(0o700));
        assert_eq!(
            apply_fsconfig_option(&mut ctx, b"mode", Some(b"bad")),
            Err(Errno::EINVAL)
        );
        apply_fsconfig_option(&mut ctx, b"ro", None).unwrap();
        assert!(ctx.read_only);
        apply_fsconfig_option(&mut ctx, b"rw", None).unwrap();
        assert!(!ctx.read_only);
        apply_fsconfig_option(&mut ctx, b"lowerdir", Some(b"/a:/b")).unwrap();
        apply_fsconfig_option(&mut ctx, b"lowerdir+", Some(b"/c")).unwrap();
        assert_eq!(
            ctx.lowerdirs,
            vec![b"/a".to_vec(), b"/b".to_vec(), b"/c".to_vec()]
        );
        apply_fsconfig_option(&mut ctx, b"upperdir", Some(b"/up")).unwrap();
        apply_fsconfig_option(&mut ctx, b"workdir", Some(b"/wk")).unwrap();
        assert_eq!(
            apply_fsconfig_option(&mut ctx, b"upperdir", Some(b"")),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            apply_fsconfig_option(&mut ctx, b"workdir", Some(b"")),
            Err(Errno::EINVAL)
        );
        apply_fsconfig_option(&mut ctx, b"size", Some(b"1m")).unwrap();
        apply_fsconfig_option(&mut ctx, b"noswap", None).unwrap();

        assert_eq!(validate_mount_attr(MOUNT_ATTR_RDONLY, 0, MS_SHARED), Ok(()));
        assert_eq!(validate_mount_attr(0x20, MOUNT_ATTR__ATIME, 0), Ok(()));
        assert_eq!(
            validate_mount_attr(MOUNT_ATTR_RDONLY, MOUNT_ATTR_RDONLY, 0),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            validate_mount_attr(MOUNT_ATTR_IDMAP, 0, 0),
            Err(Errno::EPERM)
        );
        assert_eq!(validate_mount_attr(1 << 40, 0, 0), Err(Errno::EINVAL));
        assert_eq!(
            validate_mount_attr(0, 0, MS_SHARED | MS_SLAVE),
            Err(Errno::EINVAL)
        );
    }
}
