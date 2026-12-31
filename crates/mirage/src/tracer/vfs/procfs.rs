//! Pure virtual `/proc` filesystem (`Mount::Proc`, `-m /proc:proc`).
//!
//! Synthesizes `/proc/mounts`, `/proc/*/mountinfo`, `/proc/sys/kernel/{hostname,domainname}`,
//! and `/proc/{self,thread-self}` symlinks directly from Mirage's live `MountStack`,
//! caller `(pid, tgid)`, and `Shared<UtsState>` snapshot. Safe non-PID files
//! (such as `/proc/cpuinfo` and `/proc/version`) pass through read-only to host
//! `/proc`. All synthesized file contents are materialized at `open` time via
//! `memfd` (temp-file fallback on Android), keeping `read()` permanently out of
//! the seccomp BPF filter.
//!
//! Extension seam for `plan/PID_VIRTUALIZATION.md` Step 5 (`--init` Mode):
//! add an `Option<Shared<PidMap>>` field here to filter `/proc/<guest_pid>` in
//! `virtual_readdir`, rewrite `status`/`stat`/`loadavg`, and translate
//! `self`/`thread-self` and `<guest_pid>` lookups through `PidMap`.

use std::{
    collections::HashMap,
    ffi::OsString,
    fs, io,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Component, Path, PathBuf},
};

use super::{
    DirEntry, HostBacking, Intent, ResolutionResult, VFS, VirtualEntry, VirtualKind, VirtualStat,
    filesystem::{Filesystem, VirtualOpenContext, resolve_simple},
    mount::{AccessMode, Mount},
    resolve::ResolveContext,
};

/// A purely virtual `/proc` mount (`Mount::Proc`, `-m /proc:proc`).
#[derive(Clone, Debug)]
pub(super) struct ProcFilesystem {
    /// Immutable `Mount::Proc` origin.
    origin: Mount,
    /// Host `/proc` path used for safe read-only passthrough and PID checks.
    host_proc: PathBuf,
}

impl ProcFilesystem {
    pub(super) fn new(mount_point: impl Into<PathBuf>) -> Self {
        Self {
            origin: Mount::Proc {
                mount_point: mount_point.into(),
            },
            host_proc: PathBuf::from("/proc"),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ProcNode<'a> {
    RootDir,
    MountsLink,
    SelfLink,
    ThreadSelfLink,
    MountsFile { pid: &'a [u8] },
    MountInfoFile { pid: &'a [u8] },
    UtsHostname,
    UtsDomainname,
    ProcFdPassthrough,
    HostPassthrough,
}

fn is_ascii_digits(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|b| b.is_ascii_digit())
}

fn classify_proc_subpath(sub_path: &Path) -> ProcNode<'_> {
    let parts: Vec<&[u8]> = sub_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.as_bytes()),
            _ => None,
        })
        .collect();

    match parts.as_slice() {
        [] => ProcNode::RootDir,
        [b"mounts"] => ProcNode::MountsLink,
        [b"self"] => ProcNode::SelfLink,
        [b"thread-self"] => ProcNode::ThreadSelfLink,
        [b"sys", b"kernel", b"hostname"] => ProcNode::UtsHostname,
        [b"sys", b"kernel", b"domainname"] => ProcNode::UtsDomainname,
        [b"self", b"mounts"] | [b"thread-self", b"mounts"] => ProcNode::MountsFile { pid: b"self" },
        [b"self", b"mountinfo"] | [b"thread-self", b"mountinfo"] => {
            ProcNode::MountInfoFile { pid: b"self" }
        }
        [pid, b"mounts"] if is_ascii_digits(pid) => ProcNode::MountsFile { pid },
        [pid, b"task", tid, b"mounts"] if is_ascii_digits(pid) && is_ascii_digits(tid) => {
            ProcNode::MountsFile { pid }
        }
        [pid, b"mountinfo"] if is_ascii_digits(pid) => ProcNode::MountInfoFile { pid },
        [pid, b"task", tid, b"mountinfo"] if is_ascii_digits(pid) && is_ascii_digits(tid) => {
            ProcNode::MountInfoFile { pid }
        }
        [pid, b"fd", fd] if is_ascii_digits(pid) && is_ascii_digits(fd) => {
            ProcNode::ProcFdPassthrough
        }
        [pid, b"task", tid, b"fd", fd]
            if is_ascii_digits(pid) && is_ascii_digits(tid) && is_ascii_digits(fd) =>
        {
            ProcNode::ProcFdPassthrough
        }
        _ => ProcNode::HostPassthrough,
    }
}

fn pid_exists_in_host_proc(host_proc: &Path, pid: &[u8]) -> bool {
    if pid == b"self" {
        return true;
    }
    let Ok(s) = std::str::from_utf8(pid) else {
        return false;
    };
    host_proc.join(s).is_dir()
}

fn virtual_entry_for_node(node: &ProcNode<'_>) -> Option<VirtualEntry> {
    match node {
        ProcNode::RootDir => Some(VirtualEntry {
            kind: VirtualKind::Dir,
            mode: 0o040555,
            writable: false,
            size: Some(0),
            ino: None,
        }),
        ProcNode::MountsLink => Some(VirtualEntry::symlink("self/mounts")),
        ProcNode::SelfLink | ProcNode::ThreadSelfLink => Some(VirtualEntry::symlink("")),
        ProcNode::MountsFile { .. } | ProcNode::MountInfoFile { .. } => Some(VirtualEntry {
            kind: VirtualKind::File,
            mode: 0o100444,
            writable: false,
            size: Some(0),
            ino: None,
        }),
        ProcNode::UtsHostname | ProcNode::UtsDomainname => Some(VirtualEntry {
            kind: VirtualKind::File,
            mode: 0o100644,
            writable: false,
            size: Some(0),
            ino: None,
        }),
        ProcNode::ProcFdPassthrough | ProcNode::HostPassthrough => None,
    }
}

fn virtual_result(guest_path: &Path, entry: VirtualEntry) -> ResolutionResult {
    ResolutionResult {
        guest_path: guest_path.to_path_buf(),
        backing: HostBacking::Virtual(entry),
        suppress_syscall: true,
        is_mount_transformed: true,
        file_type: None,
        mutations: Vec::new(),
        post_mutations: Vec::new(),
    }
}

fn escape_proc_field(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw {
        match b {
            b' ' => out.push_str("\\040"),
            b'\t' => out.push_str("\\011"),
            b'\n' => out.push_str("\\012"),
            b'\\' => out.push_str("\\134"),
            0x21..=0x5b | 0x5d..=0x7e => out.push(b as char),
            other => {
                use std::fmt::Write;
                let _ = write!(out, "\\{other:03o}");
            }
        }
    }
    out
}

struct MountTableRow {
    source: String,
    target: PathBuf,
    fstype: &'static str,
    opts: &'static str,
    is_rw: bool,
}

fn describe_fs(fs: &dyn Filesystem) -> Option<MountTableRow> {
    if !fs.is_present() {
        return None;
    }
    let target = fs.mount_point().to_path_buf();
    let is_rw = fs.has_writable_layer();
    let origin = fs.origin()?;
    let (source, fstype, opts) = match origin {
        Mount::Proc { .. } => (
            "proc".to_string(),
            "proc",
            "rw,nosuid,nodev,noexec,relatime",
        ),
        Mount::Scratch { .. } => (
            "scratch".to_string(),
            "tmpfs",
            if is_rw {
                "rw,nosuid,nodev,relatime"
            } else {
                "ro,nosuid,nodev,relatime"
            },
        ),
        Mount::Empty { .. } => ("empty".to_string(), "tmpfs", "ro,nosuid,nodev,relatime"),
        Mount::Overlay { .. } => (
            "overlay".to_string(),
            "overlay",
            if is_rw { "rw,relatime" } else { "ro,relatime" },
        ),
        Mount::Identity {
            mount_point, host, ..
        } => match mount_point.as_os_str().as_bytes() {
            b"/proc" => (
                "proc".to_string(),
                "proc",
                "rw,nosuid,nodev,noexec,relatime",
            ),
            b"/sys" => (
                "sysfs".to_string(),
                "sysfs",
                if is_rw {
                    "rw,nosuid,nodev,noexec,relatime"
                } else {
                    "ro,nosuid,nodev,noexec,relatime"
                },
            ),
            b"/dev" => (
                "devtmpfs".to_string(),
                "devtmpfs",
                if is_rw {
                    "rw,nosuid,relatime"
                } else {
                    "ro,nosuid,relatime"
                },
            ),
            _ => (
                host.as_os_str().to_string_lossy().into_owned(),
                "bind",
                if is_rw { "rw,relatime" } else { "ro,relatime" },
            ),
        },
        Mount::Bind { host, .. } | Mount::Shadow { host, .. } => (
            host.as_os_str().to_string_lossy().into_owned(),
            "bind",
            if is_rw { "rw,relatime" } else { "ro,relatime" },
        ),
        Mount::Absent { .. } => return None,
    };

    Some(MountTableRow {
        source,
        target,
        fstype,
        opts,
        is_rw,
    })
}

fn collect_mount_rows(vfs: &VFS) -> Vec<MountTableRow> {
    let mut rows: Vec<MountTableRow> = vfs
        .mount_stack
        .active_filesystems()
        .filter_map(|fs| describe_fs(fs.as_ref()))
        .collect();

    if !rows.iter().any(|r| r.target == Path::new("/")) {
        rows.insert(
            0,
            MountTableRow {
                source: "root".to_string(),
                target: PathBuf::from("/"),
                fstype: "none",
                opts: "rw,relatime",
                is_rw: true,
            },
        );
    }
    rows
}

fn format_proc_mounts(vfs: &VFS) -> Vec<u8> {
    use std::fmt::Write;
    let mut out = String::new();
    for row in collect_mount_rows(vfs) {
        let src = escape_proc_field(row.source.as_bytes());
        let tgt = escape_proc_field(row.target.as_os_str().as_bytes());
        let _ = writeln!(out, "{src} {tgt} {} {} 0 0", row.fstype, row.opts);
    }
    out.into_bytes()
}

fn format_proc_mountinfo(vfs: &VFS) -> Vec<u8> {
    use std::fmt::Write;
    let rows = collect_mount_rows(vfs);
    let mut assigned: Vec<(PathBuf, u64)> = Vec::with_capacity(rows.len());
    let mut out = String::new();

    for (idx, row) in rows.iter().enumerate() {
        let mount_id = (idx + 1) as u64;
        let parent_id = if row.target == Path::new("/") {
            0
        } else {
            assigned
                .iter()
                .rev()
                .filter(|(p, _)| *p != row.target && row.target.starts_with(p))
                .max_by_key(|(p, _)| p.components().count())
                .map(|(_, id)| *id)
                .unwrap_or(1)
        };
        assigned.push((row.target.clone(), mount_id));

        let src = escape_proc_field(row.source.as_bytes());
        let tgt = escape_proc_field(row.target.as_os_str().as_bytes());
        let super_opts = if row.is_rw { "rw" } else { "ro" };
        let _ = writeln!(
            out,
            "{mount_id} {parent_id} 0:{mount_id} / {tgt} {} - {} {src} {super_opts}",
            row.opts, row.fstype
        );
    }
    out.into_bytes()
}

fn synthesize_uts_bytes(value: Option<&OsString>, fallback_path: &Path) -> Vec<u8> {
    if let Some(val) = value {
        let mut out = Vec::with_capacity(val.as_bytes().len() + 1);
        out.extend_from_slice(val.as_bytes());
        out.push(b'\n');
        return out;
    }
    if let Ok(mut bytes) = fs::read(fallback_path) {
        if !bytes.ends_with(b"\n") {
            bytes.push(b'\n');
        }
        return bytes;
    }
    b"(none)\n".to_vec()
}

fn file_type_to_d_type(ft: fs::FileType) -> u8 {
    use std::os::unix::fs::FileTypeExt;
    if ft.is_dir() {
        libc::DT_DIR
    } else if ft.is_file() {
        libc::DT_REG
    } else if ft.is_symlink() {
        libc::DT_LNK
    } else if ft.is_char_device() {
        libc::DT_CHR
    } else if ft.is_block_device() {
        libc::DT_BLK
    } else if ft.is_fifo() {
        libc::DT_FIFO
    } else if ft.is_socket() {
        libc::DT_SOCK
    } else {
        libc::DT_UNKNOWN
    }
}

impl Filesystem for ProcFilesystem {
    fn clone_box(&self) -> Box<dyn Filesystem> {
        Box::new(self.clone())
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }

    fn origin(&self) -> Option<&Mount> {
        Some(&self.origin)
    }

    fn try_unmap_host_path(&self, _host_path: &Path) -> Option<PathBuf> {
        None
    }

    fn mount_point(&self) -> &Path {
        self.origin.mount_point()
    }

    fn has_writable_layer(&self) -> bool {
        false
    }

    fn set_mode(&mut self, mode: AccessMode) -> io::Result<()> {
        match mode {
            AccessMode::ReadOnly => Ok(()),
            AccessMode::ReadWrite => Err(io::Error::from_raw_os_error(libc::EROFS)),
        }
    }

    fn mode(&self) -> AccessMode {
        AccessMode::ReadOnly
    }

    fn to_os_string(&self) -> OsString {
        self.origin.to_os_string()
    }

    fn prepare(&mut self, _host_cwd: &Path, _mkdir: bool) -> io::Result<()> {
        Ok(())
    }

    fn resolve(
        &self,
        vfs: &VFS,
        guest_path: &Path,
        mount_point: &Path,
        sub_path: &Path,
        original_path: &Path,
        op: Intent,
        ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        // Never cache `/proc` resolutions: `self`/`thread-self` depend on the
        // calling thread, and mount/UTS views change dynamically.
        ctx.no_cache = true;

        let node = classify_proc_subpath(sub_path);
        match node {
            ProcNode::RootDir => match op {
                Intent::Read => Ok(virtual_result(
                    guest_path,
                    virtual_entry_for_node(&node).unwrap(),
                )),
                Intent::Mkdir => Err(io::Error::from_raw_os_error(libc::EEXIST)),
                Intent::DeleteFile | Intent::DeleteDir => {
                    Err(io::Error::from_raw_os_error(libc::EBUSY))
                }
                Intent::Write | Intent::Create | Intent::CopyUp | Intent::CheckWrite => {
                    Err(io::Error::from_raw_os_error(libc::EROFS))
                }
            },
            ProcNode::MountsLink | ProcNode::SelfLink | ProcNode::ThreadSelfLink => match op {
                Intent::Read => Ok(virtual_result(
                    guest_path,
                    virtual_entry_for_node(&node).unwrap(),
                )),
                _ => Err(io::Error::from_raw_os_error(libc::EROFS)),
            },
            ProcNode::MountsFile { pid } | ProcNode::MountInfoFile { pid } => {
                if !pid_exists_in_host_proc(&self.host_proc, pid) {
                    return Err(io::Error::from_raw_os_error(libc::ENOENT));
                }
                match op {
                    Intent::Read => Ok(virtual_result(
                        guest_path,
                        virtual_entry_for_node(&node).unwrap(),
                    )),
                    _ => Err(io::Error::from_raw_os_error(libc::EROFS)),
                }
            }
            ProcNode::UtsHostname | ProcNode::UtsDomainname => match op {
                Intent::Read => Ok(virtual_result(
                    guest_path,
                    virtual_entry_for_node(&node).unwrap(),
                )),
                // Writable opens on `/proc/sys/kernel/{hostname,domainname}` are
                // intercepted by `handle::identity::try_proc_uts_open_entry`.
                _ => Err(io::Error::from_raw_os_error(libc::EROFS)),
            },
            ProcNode::ProcFdPassthrough => resolve_simple(
                vfs,
                &self.host_proc,
                mount_point,
                sub_path,
                original_path,
                op,
                true,
                ctx,
            ),
            ProcNode::HostPassthrough => resolve_simple(
                vfs,
                &self.host_proc,
                mount_point,
                sub_path,
                original_path,
                op,
                false,
                ctx,
            ),
        }
    }

    fn writable_host_for(&self, _sub_path: &Path) -> Option<PathBuf> {
        None
    }

    fn dir_exists_at(&self, sub_path: &Path) -> bool {
        sub_path.as_os_str().is_empty() || self.host_proc.join(sub_path).is_dir()
    }

    fn virtual_stat(&self, sub_path: &Path, entry: &VirtualEntry) -> Option<VirtualStat> {
        let node = classify_proc_subpath(sub_path);
        let guest_path = self.mount_point().join(sub_path);
        let ino = VFS::virtual_dir_inode(&guest_path);
        let (mode, nlink, size) = match node {
            ProcNode::RootDir => (0o040555, 2, 0),
            ProcNode::MountsLink => (0o120777, 1, "self/mounts".len() as u64),
            ProcNode::SelfLink | ProcNode::ThreadSelfLink => (0o120777, 1, 0),
            ProcNode::MountsFile { .. } | ProcNode::MountInfoFile { .. } => (0o100444, 1, 0),
            ProcNode::UtsHostname | ProcNode::UtsDomainname => (0o100644, 1, 0),
            ProcNode::ProcFdPassthrough | ProcNode::HostPassthrough => {
                return Some(VirtualStat {
                    ino,
                    mode: entry.mode,
                    nlink: 1,
                    uid: 0,
                    gid: 0,
                    size: entry.size.unwrap_or(0),
                    blksize: 4096,
                    blocks: 0,
                });
            }
        };
        Some(VirtualStat {
            ino,
            mode,
            nlink,
            uid: 0,
            gid: 0,
            size,
            blksize: 4096,
            blocks: 0,
        })
    }

    fn virtual_readdir(&self, sub_path: &Path) -> Option<Vec<DirEntry>> {
        if !sub_path.as_os_str().is_empty() {
            return None;
        }
        let mut by_name: HashMap<OsString, DirEntry> = HashMap::new();
        if let Ok(rd) = fs::read_dir(&self.host_proc) {
            for ent in rd.flatten() {
                let name = ent.file_name();
                let (d_type, host_dev, host_ino) = match ent.metadata() {
                    Ok(meta) => (
                        file_type_to_d_type(meta.file_type()),
                        meta.dev(),
                        meta.ino(),
                    ),
                    Err(_) => continue,
                };
                let guest_ino = VFS::virtual_dir_inode(&self.mount_point().join(&name));
                by_name.insert(
                    name.clone(),
                    DirEntry {
                        name,
                        d_type,
                        host_dev,
                        host_ino,
                        guest_ino,
                    },
                );
            }
        }
        for (name, d_type) in [
            ("mounts", libc::DT_LNK),
            ("self", libc::DT_LNK),
            ("thread-self", libc::DT_LNK),
            ("sys", libc::DT_DIR),
        ] {
            let os_name = OsString::from(name);
            by_name.entry(os_name.clone()).or_insert_with(|| {
                let guest_ino = VFS::virtual_dir_inode(&self.mount_point().join(&os_name));
                DirEntry {
                    name: os_name,
                    d_type,
                    host_dev: 0,
                    host_ino: guest_ino,
                    guest_ino,
                }
            });
        }
        Some(by_name.into_values().collect())
    }

    fn virtual_readlink(
        &self,
        _vfs: &VFS,
        sub_path: &Path,
        caller: super::VfsCaller,
    ) -> Option<OsString> {
        match classify_proc_subpath(sub_path) {
            ProcNode::MountsLink => Some(OsString::from("self/mounts")),
            ProcNode::SelfLink => Some(OsString::from(caller.tgid.to_string())),
            ProcNode::ThreadSelfLink => Some(OsString::from(format!(
                "{}/task/{}",
                caller.tgid, caller.pid
            ))),
            _ => None,
        }
    }

    fn virtual_open_content(
        &self,
        vfs: &VFS,
        sub_path: &Path,
        ctx: &VirtualOpenContext,
    ) -> Option<Vec<u8>> {
        match classify_proc_subpath(sub_path) {
            ProcNode::MountsFile { .. } => Some(format_proc_mounts(vfs)),
            ProcNode::MountInfoFile { .. } => Some(format_proc_mountinfo(vfs)),
            ProcNode::UtsHostname => Some(synthesize_uts_bytes(
                ctx.hostname.as_ref(),
                Path::new("/proc/sys/kernel/hostname"),
            )),
            ProcNode::UtsDomainname => Some(synthesize_uts_bytes(
                ctx.domainname.as_ref(),
                Path::new("/proc/sys/kernel/domainname"),
            )),
            _ => None,
        }
    }
}
