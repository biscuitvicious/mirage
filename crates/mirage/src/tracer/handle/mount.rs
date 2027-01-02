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
        Some(super::proc_fd::SelfProcLink::Root) => Ok(PathBuf::from("/")),
        Some(super::proc_fd::SelfProcLink::Exe) => Ok(thread
            .env
            .mm
            .lock()
            .exe_guest_path
            .clone()
            .unwrap_or_else(|| raw.to_path_buf())),
        None => Ok(raw.to_path_buf()),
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
        if !vfs.is_path_mount_point(&source_guest) {
            return super::suppress(thread, syscall, Err(Errno::EINVAL));
        }
        let Some(removed) = vfs.mount_stack.remove_subtree(&source_guest) else {
            return super::suppress(thread, syscall, Err(Errno::EINVAL));
        };
        for fs in removed {
            let rel = fs
                .mount_point()
                .strip_prefix(&source_guest)
                .unwrap_or(Path::new(""));
            let new_mp = if rel.as_os_str().is_empty() {
                target_guest.clone()
            } else {
                target_guest.join(rel)
            };
            vfs.mount_stack.push_last(fs.clone_at(new_mp));
        }
        vfs.clear_cache();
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
}
