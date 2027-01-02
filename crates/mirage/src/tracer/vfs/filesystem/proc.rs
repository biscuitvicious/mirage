//! Pure virtual `/proc` filesystem (`Mount::Proc`, `-m /proc:proc`).
//!
//! Synthesizes `/proc/mounts`, `/proc/*/mountinfo`, `/proc/sys/kernel/{hostname,domainname}`,
//! and `/proc/{self,thread-self}` symlinks directly from Mirage's live `MountStack`,
//! caller `(pid, tgid)`, and `Shared<UtsState>` snapshot. When `--init` mode
//! attaches a `Shared<PidMap>`, `/proc` and `/proc/<guest_pid>/task` filter out
//! host PIDs/TIDs, unmapped numeric lookups fail with `ENOENT`, and `status`,
//! `stat`, and `loadavg` are synthesized with virtual guest IDs at `open` time.
//! Safe non-PID files (such as `/proc/cpuinfo` and `/proc/version`) pass through
//! read-only to host `/proc`. All synthesized file contents are materialized at
//! `open` time via `memfd` (temp-file fallback on Android), keeping `read()`
//! permanently out of the seccomp BPF filter.

use std::{
    collections::{HashMap, HashSet},
    ffi::OsString,
    fs, io,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use crate::tracer::{
    pid_map::{PidEntry, PidMap},
    process_env::VirtualResourceLimits,
    shared::Shared,
};

use super::super::{
    DirEntry, HostBacking, Intent, Links, ResolutionResult, VFS, VirtualEntry, VirtualKind,
    VirtualStat,
    mount::{AccessMode, Mount},
    resolve::ResolveContext,
};
use super::{Filesystem, VirtualOpenContext, resolve_simple};

/// A purely virtual `/proc` mount (`Mount::Proc`, `-m /proc:proc`).
#[derive(Clone, Debug)]
pub(in crate::tracer::vfs) struct ProcFilesystem {
    /// Immutable `Mount::Proc` origin.
    origin: Mount,
    /// Host `/proc` path used for safe read-only passthrough and PID checks.
    host_proc: PathBuf,
    /// Optional shared [`PidMap`] attached in `--init` mode to filter `/proc`
    /// and synthesize guest-PID views. `None` keeps default host-transparent
    /// VFS mode behavior.
    pid_map: Option<Shared<PidMap>>,
    /// Monotonic boot timestamp for `/proc/uptime`.
    boot_instant: Instant,
    /// Wall-clock boot epoch (seconds) for `/proc/stat`'s `btime` field.
    boot_epoch_secs: u64,
    /// Per-boot random RFC 4122 v4 UUID for `/proc/sys/kernel/random/boot_id`.
    boot_id: String,
}

impl ProcFilesystem {
    pub(in crate::tracer::vfs) fn new(mount_point: impl Into<PathBuf>) -> Self {
        let boot_epoch_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        Self {
            origin: Mount::Proc {
                mount_point: mount_point.into(),
            },
            host_proc: PathBuf::from("/proc"),
            pid_map: None,
            boot_instant: Instant::now(),
            boot_epoch_secs,
            boot_id: generate_uuid_v4(),
        }
    }

    /// Attaches the guest tree's shared [`PidMap`] so this `/proc` mount
    /// operates in `--init` mode.
    pub(in crate::tracer::vfs) fn set_pid_map(&mut self, pid_map: Shared<PidMap>) {
        self.pid_map = Some(pid_map);
    }
}

static FALLBACK_UUID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generates a lowercase RFC 4122 version 4 UUID string, reading entropy from
/// `/dev/urandom` with a monotonic-time/PID fallback.
fn generate_uuid_v4() -> String {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    let got_urandom = fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .is_ok();
    if !got_urandom {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        let seq = FALLBACK_UUID_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = u64::from(std::process::id());
        let lo = nanos ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let hi = (pid << 32) ^ nanos.rotate_left(17) ^ seq.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        bytes[..8].copy_from_slice(&lo.to_ne_bytes());
        bytes[8..].copy_from_slice(&hi.to_ne_bytes());
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    )
}

fn format_proc_uptime(boot_instant: Instant) -> Vec<u8> {
    let up = boot_instant.elapsed().as_secs_f64();
    format!("{up:.2} {up:.2}\n").into_bytes()
}

fn format_proc_filesystems(host_raw: Option<&str>) -> Vec<u8> {
    const VIRTUALIZED_FSTYPES: &[&str] = &[
        "tmpfs", "ramfs", "proc", "cgroup2", "overlay", "devpts", "sysfs", "devtmpfs",
    ];
    let mut seen = HashSet::new();
    let mut out = String::new();
    if let Some(raw) = host_raw {
        for line in raw.lines() {
            if let Some(name) = line.split_whitespace().last() {
                seen.insert(name.to_string());
            }
            out.push_str(line);
            out.push('\n');
        }
    }
    for &ft in VIRTUALIZED_FSTYPES {
        if !seen.contains(ft) {
            out.push_str("nodev\t");
            out.push_str(ft);
            out.push('\n');
        }
    }
    out.into_bytes()
}

fn format_proc_global_stat(
    host_raw: Option<&str>,
    boot_epoch_secs: u64,
    processes: u64,
    procs_running: u64,
) -> Vec<u8> {
    use std::fmt::Write;
    let mut out = String::new();
    let (mut saw_btime, mut saw_procs, mut saw_running, mut saw_blocked) =
        (false, false, false, false);
    if let Some(raw) = host_raw {
        for line in raw.lines() {
            if line.starts_with("btime ") {
                let _ = writeln!(out, "btime {boot_epoch_secs}");
                saw_btime = true;
            } else if line.starts_with("processes ") {
                let _ = writeln!(out, "processes {processes}");
                saw_procs = true;
            } else if line.starts_with("procs_running ") {
                let _ = writeln!(out, "procs_running {procs_running}");
                saw_running = true;
            } else if line.starts_with("procs_blocked ") {
                let _ = writeln!(out, "procs_blocked 0");
                saw_blocked = true;
            } else {
                out.push_str(line);
                out.push('\n');
            }
        }
    } else {
        out.push_str("cpu  0 0 0 0 0 0 0 0 0 0\n");
        out.push_str("cpu0 0 0 0 0 0 0 0 0 0 0\n");
        out.push_str("intr 0\n");
        out.push_str("ctxt 0\n");
        out.push_str("softirq 0 0 0 0 0 0 0 0 0 0 0\n");
    }
    if !saw_btime {
        let _ = writeln!(out, "btime {boot_epoch_secs}");
    }
    if !saw_procs {
        let _ = writeln!(out, "processes {processes}");
    }
    if !saw_running {
        let _ = writeln!(out, "procs_running {procs_running}");
    }
    if !saw_blocked {
        let _ = writeln!(out, "procs_blocked 0");
    }
    out.into_bytes()
}

fn format_proc_limits(limits: &VirtualResourceLimits) -> Vec<u8> {
    use std::fmt::Write;
    // Android Bionic's `libc` omits `RLIMIT_RTTIME` (universal Linux UAPI = 15).
    const LINUX_RLIMIT_RTTIME: i32 = 15;
    #[allow(clippy::unnecessary_cast)]
    const ROWS: &[(i32, &str, &str)] = &[
        (libc::RLIMIT_CPU as i32, "Max cpu time", "seconds"),
        (libc::RLIMIT_FSIZE as i32, "Max file size", "bytes"),
        (libc::RLIMIT_DATA as i32, "Max data size", "bytes"),
        (libc::RLIMIT_STACK as i32, "Max stack size", "bytes"),
        (libc::RLIMIT_CORE as i32, "Max core file size", "bytes"),
        (libc::RLIMIT_RSS as i32, "Max resident set", "bytes"),
        (libc::RLIMIT_NPROC as i32, "Max processes", "processes"),
        (libc::RLIMIT_NOFILE as i32, "Max open files", "files"),
        (libc::RLIMIT_MEMLOCK as i32, "Max locked memory", "bytes"),
        (libc::RLIMIT_AS as i32, "Max address space", "bytes"),
        (libc::RLIMIT_LOCKS as i32, "Max file locks", "locks"),
        (
            libc::RLIMIT_SIGPENDING as i32,
            "Max pending signals",
            "signals",
        ),
        (libc::RLIMIT_MSGQUEUE as i32, "Max msgqueue size", "bytes"),
        (libc::RLIMIT_NICE as i32, "Max nice priority", ""),
        (libc::RLIMIT_RTPRIO as i32, "Max realtime priority", ""),
        (LINUX_RLIMIT_RTTIME, "Max realtime timeout", "us"),
    ];
    let mut out = String::with_capacity(16 * 80);
    let _ = writeln!(
        out,
        "{:<25} {:<20} {:<20} {:<10}",
        "Limit", "Soft Limit", "Hard Limit", "Units"
    );
    let fmt_val = |v: u64| {
        if v == libc::RLIM_INFINITY {
            "unlimited".to_string()
        } else {
            v.to_string()
        }
    };
    for &(res, label, unit) in ROWS {
        let lim = limits.get(res);
        let soft = fmt_val(lim.cur);
        let hard = fmt_val(lim.max);
        let _ = writeln!(out, "{label:<25} {soft:<20} {hard:<20} {unit:<10}");
    }
    out.into_bytes()
}

/// Wraps `resolve_simple` for host `/proc` passthrough so SELinux `EACCES`
/// denials on unreadable host entries surface as `ENOENT` (allowing systemd
/// sandboxing to ignore them instead of failing with `226/NAMESPACE`).
fn resolve_proc_passthrough(
    vfs: &VFS,
    host_root: &Path,
    guest_root: &Path,
    guest_path: &Path,
    op: Intent,
    writable: bool,
    ctx: &mut ResolveContext,
) -> io::Result<ResolutionResult> {
    let res = resolve_simple(vfs, host_root, guest_root, guest_path, op, writable, ctx);
    match res {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            Err(io::Error::from_raw_os_error(libc::ENOENT))
        }
        Ok(r) => {
            if !writable
                && let Some(hp) = r.host_path()
                && let Err(e) = fs::symlink_metadata(hp)
                && e.kind() == io::ErrorKind::PermissionDenied
            {
                return Err(io::Error::from_raw_os_error(libc::ENOENT));
            }
            Ok(r)
        }
        other => other,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcNsKind {
    Mnt,
    Uts,
}

impl ProcNsKind {
    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        match bytes {
            b"mnt" => Some(Self::Mnt),
            b"uts" => Some(Self::Uts),
            _ => None,
        }
    }

    fn prefix(self) -> &'static str {
        match self {
            Self::Mnt => "mnt",
            Self::Uts => "uts",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ProcNode<'a> {
    RootDir,
    MountsLink,
    SelfLink,
    ThreadSelfLink,
    LoadAvg,
    Uptime,
    BootId,
    Filesystems,
    GlobalStat,
    SysFsNrOpen,
    SysFsFileMax,
    Kmsg,
    Kallsyms,
    Modules,
    LimitsFile {
        pid: &'a [u8],
        tid: Option<&'a [u8]>,
    },
    MountsFile {
        pid: &'a [u8],
    },
    MountInfoFile {
        pid: &'a [u8],
    },
    StatusFile {
        pid: &'a [u8],
        tid: Option<&'a [u8]>,
    },
    StatFile {
        pid: &'a [u8],
        tid: Option<&'a [u8]>,
    },
    CommFile {
        pid: &'a [u8],
        tid: Option<&'a [u8]>,
    },
    LoginUidFile {
        pid: &'a [u8],
        tid: Option<&'a [u8]>,
    },
    CmdlineFile {
        pid: &'a [u8],
        tid: Option<&'a [u8]>,
    },
    CgroupFile {
        pid: &'a [u8],
        tid: Option<&'a [u8]>,
    },
    FdInfoFile {
        pid: &'a [u8],
        tid: Option<&'a [u8]>,
        fd: &'a [u8],
    },
    TaskDir {
        pid: &'a [u8],
    },
    NsDir {
        pid: &'a [u8],
        tid: Option<&'a [u8]>,
    },
    NsLink {
        pid: &'a [u8],
        tid: Option<&'a [u8]>,
        kind: ProcNsKind,
    },
    UtsHostname,
    UtsDomainname,
    WritableHostPassthrough,
    HostPassthrough,
}

fn is_ascii_digits(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|b| b.is_ascii_digit())
}

/// Parses a strictly canonical positive decimal PID (no leading zeros,
/// non-empty, ASCII digits only, `>= 1`, fits in `i32`).
fn parse_strict_positive_pid(bytes: &[u8]) -> Option<i32> {
    if !is_ascii_digits(bytes) || bytes.starts_with(b"0") {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    let val = s.parse::<i32>().ok()?;
    (val > 0).then_some(val)
}

fn subpath_parts(sub_path: &Path) -> Vec<&[u8]> {
    sub_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.as_bytes()),
            _ => None,
        })
        .collect()
}

fn classify_proc_subpath(sub_path: &Path) -> ProcNode<'_> {
    let parts = subpath_parts(sub_path);

    match parts.as_slice() {
        [] => ProcNode::RootDir,
        [b"mounts"] => ProcNode::MountsLink,
        [b"self"] => ProcNode::SelfLink,
        [b"thread-self"] => ProcNode::ThreadSelfLink,
        [b"loadavg"] => ProcNode::LoadAvg,
        [b"uptime"] => ProcNode::Uptime,
        [b"filesystems"] => ProcNode::Filesystems,
        [b"stat"] => ProcNode::GlobalStat,
        [b"kmsg"] => ProcNode::Kmsg,
        [b"kallsyms"] => ProcNode::Kallsyms,
        [b"modules"] => ProcNode::Modules,
        [b"sys", b"kernel", b"hostname"] => ProcNode::UtsHostname,
        [b"sys", b"kernel", b"domainname"] => ProcNode::UtsDomainname,
        [b"sys", b"kernel", b"random", b"boot_id"] => ProcNode::BootId,
        [b"sys", b"fs", b"nr_open"] => ProcNode::SysFsNrOpen,
        [b"sys", b"fs", b"file-max"] => ProcNode::SysFsFileMax,
        [b"self", b"limits"] | [b"thread-self", b"limits"] => ProcNode::LimitsFile {
            pid: b"self",
            tid: None,
        },
        [pid, b"limits"] if is_ascii_digits(pid) => ProcNode::LimitsFile { pid, tid: None },
        [pid, b"task", tid, b"limits"] if is_ascii_digits(pid) && is_ascii_digits(tid) => {
            ProcNode::LimitsFile {
                pid,
                tid: Some(tid),
            }
        }
        [b"self", b"mounts"] | [b"thread-self", b"mounts"] => ProcNode::MountsFile { pid: b"self" },
        [b"self", b"mountinfo"] | [b"thread-self", b"mountinfo"] => {
            ProcNode::MountInfoFile { pid: b"self" }
        }
        [b"self", b"cgroup"] | [b"thread-self", b"cgroup"] => ProcNode::CgroupFile {
            pid: b"self",
            tid: None,
        },
        [pid, b"cgroup"] if is_ascii_digits(pid) => ProcNode::CgroupFile { pid, tid: None },
        [pid, b"task", tid, b"cgroup"] if is_ascii_digits(pid) && is_ascii_digits(tid) => {
            ProcNode::CgroupFile {
                pid,
                tid: Some(tid),
            }
        }
        [pid, b"mounts"] if is_ascii_digits(pid) => ProcNode::MountsFile { pid },
        [pid, b"task", tid, b"mounts"] if is_ascii_digits(pid) && is_ascii_digits(tid) => {
            ProcNode::MountsFile { pid }
        }
        [pid, b"mountinfo"] if is_ascii_digits(pid) => ProcNode::MountInfoFile { pid },
        [pid, b"task", tid, b"mountinfo"] if is_ascii_digits(pid) && is_ascii_digits(tid) => {
            ProcNode::MountInfoFile { pid }
        }
        [pid, b"status"] if is_ascii_digits(pid) => ProcNode::StatusFile { pid, tid: None },
        [pid, b"task", tid, b"status"] if is_ascii_digits(pid) && is_ascii_digits(tid) => {
            ProcNode::StatusFile {
                pid,
                tid: Some(tid),
            }
        }
        [pid, b"stat"] if is_ascii_digits(pid) => ProcNode::StatFile { pid, tid: None },
        [pid, b"task", tid, b"stat"] if is_ascii_digits(pid) && is_ascii_digits(tid) => {
            ProcNode::StatFile {
                pid,
                tid: Some(tid),
            }
        }
        [pid, b"comm"] if is_ascii_digits(pid) => ProcNode::CommFile { pid, tid: None },
        [pid, b"task", tid, b"comm"] if is_ascii_digits(pid) && is_ascii_digits(tid) => {
            ProcNode::CommFile {
                pid,
                tid: Some(tid),
            }
        }
        [pid, b"loginuid"] if is_ascii_digits(pid) => ProcNode::LoginUidFile { pid, tid: None },
        [pid, b"task", tid, b"loginuid"] if is_ascii_digits(pid) && is_ascii_digits(tid) => {
            ProcNode::LoginUidFile {
                pid,
                tid: Some(tid),
            }
        }
        [pid, b"cmdline"] if is_ascii_digits(pid) => ProcNode::CmdlineFile { pid, tid: None },
        [pid, b"task", tid, b"cmdline"] if is_ascii_digits(pid) && is_ascii_digits(tid) => {
            ProcNode::CmdlineFile {
                pid,
                tid: Some(tid),
            }
        }
        [pid, b"task"] if is_ascii_digits(pid) => ProcNode::TaskDir { pid },
        [b"self", b"ns"] | [b"thread-self", b"ns"] => ProcNode::NsDir {
            pid: b"self",
            tid: None,
        },
        [pid, b"ns"] if is_ascii_digits(pid) => ProcNode::NsDir { pid, tid: None },
        [pid, b"task", tid, b"ns"] if is_ascii_digits(pid) && is_ascii_digits(tid) => {
            ProcNode::NsDir {
                pid,
                tid: Some(tid),
            }
        }
        [b"self", b"ns", name] | [b"thread-self", b"ns", name] => {
            if let Some(kind) = ProcNsKind::from_bytes(name) {
                ProcNode::NsLink {
                    pid: b"self",
                    tid: None,
                    kind,
                }
            } else {
                ProcNode::HostPassthrough
            }
        }
        [pid, b"ns", name] if is_ascii_digits(pid) => {
            if let Some(kind) = ProcNsKind::from_bytes(name) {
                ProcNode::NsLink {
                    pid,
                    tid: None,
                    kind,
                }
            } else {
                ProcNode::HostPassthrough
            }
        }
        [pid, b"task", tid, b"ns", name] if is_ascii_digits(pid) && is_ascii_digits(tid) => {
            if let Some(kind) = ProcNsKind::from_bytes(name) {
                ProcNode::NsLink {
                    pid,
                    tid: Some(tid),
                    kind,
                }
            } else {
                ProcNode::HostPassthrough
            }
        }
        [pid, b"fd", fd] if is_ascii_digits(pid) && is_ascii_digits(fd) => {
            ProcNode::WritableHostPassthrough
        }
        [pid, b"oom_score_adj"] if is_ascii_digits(pid) => ProcNode::WritableHostPassthrough,
        [pid, b"task", tid, b"fd", fd]
            if is_ascii_digits(pid) && is_ascii_digits(tid) && is_ascii_digits(fd) =>
        {
            ProcNode::WritableHostPassthrough
        }
        [pid, b"fdinfo", fd] if is_ascii_digits(pid) && is_ascii_digits(fd) => {
            ProcNode::FdInfoFile { pid, tid: None, fd }
        }
        [pid, b"task", tid, b"fdinfo", fd]
            if is_ascii_digits(pid) && is_ascii_digits(tid) && is_ascii_digits(fd) =>
        {
            ProcNode::FdInfoFile {
                pid,
                tid: Some(tid),
                fd,
            }
        }
        [pid, b"task", tid, b"oom_score_adj"] if is_ascii_digits(pid) && is_ascii_digits(tid) => {
            ProcNode::WritableHostPassthrough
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
        ProcNode::RootDir | ProcNode::TaskDir { .. } => Some(VirtualEntry {
            kind: VirtualKind::Dir,
            mode: 0o040555,
            writable: false,
            size: Some(0),
            ino: None,
        }),
        ProcNode::MountsLink => Some(VirtualEntry::symlink("self/mounts")),
        ProcNode::SelfLink | ProcNode::ThreadSelfLink => Some(VirtualEntry::symlink("")),
        ProcNode::Kmsg => Some(VirtualEntry {
            kind: VirtualKind::File,
            mode: 0o100400,
            writable: false,
            size: Some(0),
            ino: None,
        }),
        ProcNode::LoadAvg
        | ProcNode::Uptime
        | ProcNode::BootId
        | ProcNode::Filesystems
        | ProcNode::GlobalStat
        | ProcNode::Kallsyms
        | ProcNode::Modules
        | ProcNode::LimitsFile { .. }
        | ProcNode::MountsFile { .. }
        | ProcNode::MountInfoFile { .. }
        | ProcNode::StatusFile { .. }
        | ProcNode::StatFile { .. }
        | ProcNode::CmdlineFile { .. }
        | ProcNode::CgroupFile { .. }
        | ProcNode::FdInfoFile { .. } => Some(VirtualEntry {
            kind: VirtualKind::File,
            mode: 0o100444,
            writable: false,
            size: Some(0),
            ino: None,
        }),
        ProcNode::CommFile { .. }
        | ProcNode::LoginUidFile { .. }
        | ProcNode::UtsHostname
        | ProcNode::UtsDomainname
        | ProcNode::SysFsNrOpen
        | ProcNode::SysFsFileMax => Some(VirtualEntry {
            kind: VirtualKind::File,
            mode: 0o100644,
            writable: false,
            size: Some(0),
            ino: None,
        }),
        ProcNode::WritableHostPassthrough
        | ProcNode::HostPassthrough
        | ProcNode::NsDir { .. }
        | ProcNode::NsLink { .. } => None,
    }
}

fn rewrite_proc_status(raw: &str, entry: PidEntry, pid_map: &PidMap) -> String {
    let mut out = String::with_capacity(raw.len());
    for chunk in raw.split_inclusive('\n') {
        let (line, nl) = match chunk.strip_suffix('\n') {
            Some(l) => (l, "\n"),
            None => (chunk, ""),
        };
        if let Some(rest) = line.strip_prefix("TracerPid:") {
            let host_tracer = rest.trim().parse::<i32>().unwrap_or(0);
            let guest_tracer = if host_tracer > 0 {
                pid_map.host_to_guest_tgid(host_tracer).unwrap_or(0)
            } else {
                0
            };
            out.push_str(&format!("TracerPid:\t{guest_tracer}{nl}"));
        } else if line.starts_with("Name:") && entry.has_comm() {
            out.push_str(&format!("Name:\t{}{nl}", entry.comm_lossy()));
        } else if line.starts_with("Pid:") {
            out.push_str(&format!("Pid:\t{}{nl}", entry.guest_tid));
        } else if line.starts_with("Tgid:") {
            out.push_str(&format!("Tgid:\t{}{nl}", entry.guest_tgid));
        } else if line.starts_with("PPid:") {
            out.push_str(&format!("PPid:\t{}{nl}", entry.guest_ppid));
        } else if line.starts_with("NStgid:") {
            out.push_str(&format!("NStgid:\t{}{nl}", entry.guest_tgid));
        } else if line.starts_with("NSpid:") {
            out.push_str(&format!("NSpid:\t{}{nl}", entry.guest_tid));
        } else if line.starts_with("NSpgid:") {
            out.push_str(&format!("NSpgid:\t{}{nl}", entry.guest_pgid));
        } else if line.starts_with("NSsid:") {
            out.push_str(&format!("NSsid:\t{}{nl}", entry.guest_sid));
        } else if line.starts_with("Uid:") {
            let c = entry.creds;
            out.push_str(&format!(
                "Uid:\t{}\t{}\t{}\t{}{nl}",
                c.ruid, c.euid, c.suid, c.fsuid
            ));
        } else if line.starts_with("Gid:") {
            let c = entry.creds;
            out.push_str(&format!(
                "Gid:\t{}\t{}\t{}\t{}{nl}",
                c.rgid, c.egid, c.sgid, c.fsgid
            ));
        } else if line.starts_with("CapInh:") {
            out.push_str(&format!(
                "CapInh:\t{:016x}{nl}",
                entry.creds.caps.inheritable
            ));
        } else if line.starts_with("CapPrm:") {
            out.push_str(&format!("CapPrm:\t{:016x}{nl}", entry.creds.caps.permitted));
        } else if line.starts_with("CapEff:") {
            out.push_str(&format!("CapEff:\t{:016x}{nl}", entry.creds.caps.effective));
        } else if line.starts_with("CapBnd:") {
            out.push_str(&format!("CapBnd:\t{:016x}{nl}", entry.creds.caps.bounding));
        } else if line.starts_with("CapAmb:") {
            out.push_str(&format!("CapAmb:\t{:016x}{nl}", entry.creds.caps.ambient));
        } else {
            out.push_str(chunk);
        }
    }
    out
}

fn rewrite_proc_stat(raw: &str, entry: PidEntry, pid_map: &PidMap) -> String {
    let Some(lparen) = raw.find('(') else {
        return raw.to_string();
    };
    let Some(rparen) = raw.rfind(')') else {
        return raw.to_string();
    };
    if rparen < lparen {
        return raw.to_string();
    }
    let comm_owned;
    let comm_with_parens: &str = if entry.has_comm() {
        comm_owned = format!("({})", entry.comm_lossy());
        &comm_owned
    } else {
        &raw[lparen..=rparen]
    };
    let after = &raw[rparen + 1..];
    let trimmed = after.trim_start();
    let fields: Vec<&str> = trimmed.split_whitespace().collect();
    // Fields after `(comm)`: 0=state, 1=ppid, 2=pgrp, 3=session, 4=tty_nr, 5=tpgid, ...
    if fields.len() < 6 {
        return raw.to_string();
    }
    let state = fields[0];
    let host_pgrp = fields[2].parse::<i32>().unwrap_or(0);
    let tty_nr = fields[4];
    let raw_tpgid = fields[5].parse::<i32>().unwrap_or(-1);
    let guest_tpgid = if raw_tpgid <= 0 {
        raw_tpgid
    } else if raw_tpgid == host_pgrp {
        entry.guest_pgid
    } else {
        pid_map.guest_pgid_for_host_pgid(raw_tpgid).unwrap_or(0)
    };

    let mut out = String::with_capacity(raw.len());
    use std::fmt::Write;
    let _ = write!(
        out,
        "{} {comm_with_parens} {state} {} {} {} {tty_nr} {guest_tpgid}",
        entry.guest_tid, entry.guest_ppid, entry.guest_pgid, entry.guest_sid
    );
    for rest in &fields[6..] {
        out.push(' ');
        out.push_str(rest);
    }
    if raw.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn rewrite_proc_fdinfo(raw: &str, pid_map: &PidMap) -> String {
    let mut out = String::with_capacity(raw.len());
    for chunk in raw.split_inclusive('\n') {
        let (line, nl) = match chunk.strip_suffix('\n') {
            Some(l) => (l, "\n"),
            None => (chunk, ""),
        };
        if let Some(rest) = line.strip_prefix("Pid:")
            && let Ok(raw_pid) = rest.trim().parse::<i32>()
        {
            let guest_pid = if raw_pid <= 0 {
                raw_pid
            } else {
                pid_map.host_to_guest_tgid(raw_pid).unwrap_or(0)
            };
            out.push_str(&format!("Pid:\t{guest_pid}{nl}"));
        } else if let Some(rest) = line.strip_prefix("NSpid:")
            && let Some(first) = rest.split_whitespace().next()
            && let Ok(raw_pid) = first.parse::<i32>()
        {
            let guest_pid = if raw_pid <= 0 {
                raw_pid
            } else {
                pid_map.host_to_guest_tgid(raw_pid).unwrap_or(0)
            };
            out.push_str(&format!("NSpid:\t{guest_pid}{nl}"));
        } else {
            out.push_str(chunk);
        }
    }
    out
}

fn rewrite_proc_loadavg(raw: &str, last_guest_pid: i32) -> String {
    let fields: Vec<&str> = raw.split_whitespace().collect();
    if fields.len() < 5 {
        return raw.to_string();
    }
    let nl = if raw.ends_with('\n') { "\n" } else { "" };
    format!(
        "{} {} {} {} {last_guest_pid}{nl}",
        fields[0], fields[1], fields[2], fields[3]
    )
}

fn ns_virtual_entry(kind: ProcNsKind, ns_id: u64, links: Links) -> VirtualEntry {
    match links {
        Links::Stop => {
            let mut e = VirtualEntry::symlink(format!("{}:[{ns_id}]", kind.prefix()));
            e.ino = Some(ns_id);
            e
        }
        Links::Follow => {
            let mut e = VirtualEntry::file(0, false);
            e.ino = Some(ns_id);
            e
        }
    }
}

fn ns_id_for_entry(kind: ProcNsKind, entry: &PidEntry) -> u64 {
    match kind {
        ProcNsKind::Mnt => entry.mnt_ns_id,
        ProcNsKind::Uts => entry.uts_ns_id,
    }
}

fn resolve_init_numeric_proc(
    fs: &ProcFilesystem,
    pid_map: &Shared<PidMap>,
    vfs: &VFS,
    guest_path: &Path,
    parts: &[&[u8]],
    op: Intent,
    ctx: &mut ResolveContext,
) -> io::Result<ResolutionResult> {
    let Some(guest_pid) = parse_strict_positive_pid(parts[0]) else {
        return Err(io::Error::from_raw_os_error(libc::ENOENT));
    };
    let Some(proc_entry) = pid_map.lock().lookup_proc_entry(guest_pid) else {
        return Err(io::Error::from_raw_os_error(libc::ENOENT));
    };

    let read_only_file = |op: Intent, kind: VirtualEntry| match op {
        Intent::Read => Ok(virtual_result(guest_path, kind)),
        _ => Err(io::Error::from_raw_os_error(libc::EROFS)),
    };

    match &parts[1..] {
        [b"mounts"]
        | [b"mountinfo"]
        | [b"status"]
        | [b"stat"]
        | [b"cmdline"]
        | [b"cgroup"]
        | [b"limits"] => read_only_file(
            op,
            VirtualEntry {
                kind: VirtualKind::File,
                mode: 0o100444,
                writable: false,
                size: Some(0),
                ino: None,
            },
        ),
        [b"comm"] | [b"loginuid"] => read_only_file(
            op,
            VirtualEntry {
                kind: VirtualKind::File,
                mode: 0o100644,
                writable: false,
                size: Some(0),
                ino: None,
            },
        ),
        [b"ns"] => match op {
            Intent::Read => Ok(virtual_result(
                guest_path,
                VirtualEntry {
                    kind: VirtualKind::Dir,
                    mode: 0o040511,
                    writable: false,
                    size: Some(0),
                    ino: None,
                },
            )),
            Intent::Mkdir => Err(io::Error::from_raw_os_error(libc::EEXIST)),
            Intent::DeleteFile | Intent::DeleteDir => {
                Err(io::Error::from_raw_os_error(libc::EBUSY))
            }
            _ => Err(io::Error::from_raw_os_error(libc::EROFS)),
        },
        [b"ns", name] if ProcNsKind::from_bytes(name).is_some() => {
            let kind = ProcNsKind::from_bytes(name).unwrap();
            let ns_id = ns_id_for_entry(kind, &proc_entry);
            let ns_id = if ns_id != 0 {
                ns_id
            } else if kind == ProcNsKind::Mnt {
                vfs.mnt_ns_id()
            } else {
                ctx.caller.uts_ns_id
            };
            match op {
                Intent::Read => Ok(virtual_result(
                    guest_path,
                    ns_virtual_entry(kind, ns_id, ctx.links),
                )),
                _ => Err(io::Error::from_raw_os_error(libc::EROFS)),
            }
        }
        [b"task"] => match op {
            Intent::Read => Ok(virtual_result(
                guest_path,
                VirtualEntry {
                    kind: VirtualKind::Dir,
                    mode: 0o040555,
                    writable: false,
                    size: Some(0),
                    ino: None,
                },
            )),
            Intent::Mkdir => Err(io::Error::from_raw_os_error(libc::EEXIST)),
            Intent::DeleteFile | Intent::DeleteDir => {
                Err(io::Error::from_raw_os_error(libc::EBUSY))
            }
            _ => Err(io::Error::from_raw_os_error(libc::EROFS)),
        },
        [b"task", tid_bytes, rest @ ..] => {
            let Some(guest_tid) = parse_strict_positive_pid(tid_bytes) else {
                return Err(io::Error::from_raw_os_error(libc::ENOENT));
            };
            let Some(task_entry) = pid_map.lock().lookup_proc_task_entry(guest_pid, guest_tid)
            else {
                return Err(io::Error::from_raw_os_error(libc::ENOENT));
            };
            match rest {
                [b"ns"] => match op {
                    Intent::Read => Ok(virtual_result(
                        guest_path,
                        VirtualEntry {
                            kind: VirtualKind::Dir,
                            mode: 0o040511,
                            writable: false,
                            size: Some(0),
                            ino: None,
                        },
                    )),
                    Intent::Mkdir => Err(io::Error::from_raw_os_error(libc::EEXIST)),
                    Intent::DeleteFile | Intent::DeleteDir => {
                        Err(io::Error::from_raw_os_error(libc::EBUSY))
                    }
                    _ => Err(io::Error::from_raw_os_error(libc::EROFS)),
                },
                [b"ns", name] if ProcNsKind::from_bytes(name).is_some() => {
                    let kind = ProcNsKind::from_bytes(name).unwrap();
                    let ns_id = ns_id_for_entry(kind, &task_entry);
                    let ns_id = if ns_id != 0 {
                        ns_id
                    } else if kind == ProcNsKind::Mnt {
                        vfs.mnt_ns_id()
                    } else {
                        ctx.caller.uts_ns_id
                    };
                    match op {
                        Intent::Read => Ok(virtual_result(
                            guest_path,
                            ns_virtual_entry(kind, ns_id, ctx.links),
                        )),
                        _ => Err(io::Error::from_raw_os_error(libc::EROFS)),
                    }
                }
                [b"mounts"]
                | [b"mountinfo"]
                | [b"status"]
                | [b"stat"]
                | [b"cmdline"]
                | [b"cgroup"]
                | [b"limits"] => read_only_file(
                    op,
                    VirtualEntry {
                        kind: VirtualKind::File,
                        mode: 0o100444,
                        writable: false,
                        size: Some(0),
                        ino: None,
                    },
                ),
                [b"comm"] | [b"loginuid"] => read_only_file(
                    op,
                    VirtualEntry {
                        kind: VirtualKind::File,
                        mode: 0o100644,
                        writable: false,
                        size: Some(0),
                        ino: None,
                    },
                ),
                [b"fdinfo", fd_bytes] if is_ascii_digits(fd_bytes) => {
                    let host_file = fs
                        .host_proc
                        .join(task_entry.host_tgid.to_string())
                        .join("task")
                        .join(task_entry.host_tid.to_string())
                        .join("fdinfo")
                        .join(std::ffi::OsStr::from_bytes(fd_bytes));
                    if host_file.symlink_metadata().is_err() {
                        return Err(io::Error::from_raw_os_error(libc::ENOENT));
                    }
                    read_only_file(
                        op,
                        VirtualEntry {
                            kind: VirtualKind::File,
                            mode: 0o100444,
                            writable: false,
                            size: Some(0),
                            ino: None,
                        },
                    )
                }
                other => {
                    let writable = matches!(
                        other,
                        [b"fd", fd_bytes] if is_ascii_digits(fd_bytes)
                    ) || matches!(other, [b"oom_score_adj"]);
                    let host_root = fs
                        .host_proc
                        .join(task_entry.host_tgid.to_string())
                        .join("task")
                        .join(task_entry.host_tid.to_string());
                    let guest_root = fs
                        .mount_point()
                        .join(guest_pid.to_string())
                        .join("task")
                        .join(guest_tid.to_string());
                    resolve_proc_passthrough(
                        vfs,
                        &host_root,
                        &guest_root,
                        guest_path,
                        op,
                        writable,
                        ctx,
                    )
                }
            }
        }
        [b"fdinfo", fd_bytes] if is_ascii_digits(fd_bytes) => {
            let host_file = fs
                .host_proc
                .join(proc_entry.host_tid.to_string())
                .join("fdinfo")
                .join(std::ffi::OsStr::from_bytes(fd_bytes));
            if host_file.symlink_metadata().is_err() {
                return Err(io::Error::from_raw_os_error(libc::ENOENT));
            }
            read_only_file(
                op,
                VirtualEntry {
                    kind: VirtualKind::File,
                    mode: 0o100444,
                    writable: false,
                    size: Some(0),
                    ino: None,
                },
            )
        }
        other => {
            let writable = matches!(
                other,
                [b"fd", fd_bytes] if is_ascii_digits(fd_bytes)
            ) || matches!(other, [b"oom_score_adj"]);
            let host_root = fs.host_proc.join(proc_entry.host_tid.to_string());
            let guest_root = fs.mount_point().join(guest_pid.to_string());
            resolve_proc_passthrough(vfs, &host_root, &guest_root, guest_path, op, writable, ctx)
        }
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
    let (source, fstype, opts) = if let Some(ft) = fs.fstype_override() {
        let opts = match ft {
            "sysfs" => {
                if is_rw {
                    "rw,nosuid,nodev,noexec,relatime"
                } else {
                    "ro,nosuid,nodev,noexec,relatime"
                }
            }
            "devtmpfs" => {
                if is_rw {
                    "rw,nosuid,relatime"
                } else {
                    "ro,nosuid,relatime"
                }
            }
            "devpts" => {
                if is_rw {
                    "rw,nosuid,noexec,relatime"
                } else {
                    "ro,nosuid,noexec,relatime"
                }
            }
            _ => {
                if is_rw {
                    "rw,nosuid,nodev,relatime"
                } else {
                    "ro,nosuid,nodev,relatime"
                }
            }
        };
        (ft.to_string(), ft, opts)
    } else {
        match origin {
            Mount::Proc { .. } => (
                "proc".to_string(),
                "proc",
                "rw,nosuid,nodev,noexec,relatime",
            ),
            Mount::Cgroup2 { .. } => (
                "cgroup2".to_string(),
                "cgroup2",
                if is_rw {
                    "rw,nosuid,nodev,noexec,relatime"
                } else {
                    "ro,nosuid,nodev,noexec,relatime"
                },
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
                b"/dev/pts" => (
                    "devpts".to_string(),
                    "devpts",
                    if is_rw {
                        "rw,nosuid,noexec,relatime"
                    } else {
                        "ro,nosuid,noexec,relatime"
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
        }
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
        let prop_field = match vfs.mount_propagation(&row.target) {
            super::super::mount::MountPropagation::Private => "",
            super::super::mount::MountPropagation::Shared => " shared:1",
            super::super::mount::MountPropagation::Slave => " master:1",
            super::super::mount::MountPropagation::Unbindable => " unbindable",
        };
        let _ = writeln!(
            out,
            "{mount_id} {parent_id} 0:{mount_id} / {tgt} {}{prop_field} - {} {src} {super_opts}",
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

    fn clone_at(&self, new_mount_point: PathBuf) -> Box<dyn Filesystem> {
        Box::new(Self {
            origin: Mount::Proc {
                mount_point: new_mount_point,
            },
            host_proc: self.host_proc.clone(),
            pid_map: self.pid_map.clone(),
            boot_instant: self.boot_instant,
            boot_epoch_secs: self.boot_epoch_secs,
            boot_id: self.boot_id.clone(),
        })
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
        sub_path: &Path,
        op: Intent,
        ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        // Never cache `/proc` resolutions: `self`/`thread-self` depend on the
        // calling thread, and mount/UTS/PID views change dynamically.
        ctx.no_cache = true;

        if let Some(pid_map) = &self.pid_map {
            let parts = subpath_parts(sub_path);
            if let Some(first) = parts.first()
                && is_ascii_digits(first)
            {
                return resolve_init_numeric_proc(self, pid_map, vfs, guest_path, &parts, op, ctx);
            }
        }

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
            ProcNode::Uptime
            | ProcNode::BootId
            | ProcNode::Filesystems
            | ProcNode::GlobalStat
            | ProcNode::SysFsNrOpen
            | ProcNode::SysFsFileMax
            | ProcNode::Kmsg
            | ProcNode::Kallsyms
            | ProcNode::Modules => match op {
                Intent::Read => Ok(virtual_result(
                    guest_path,
                    virtual_entry_for_node(&node).unwrap(),
                )),
                _ => Err(io::Error::from_raw_os_error(libc::EROFS)),
            },
            ProcNode::LimitsFile { pid, .. } => {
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
            ProcNode::LoadAvg if self.pid_map.is_some() => match op {
                Intent::Read => Ok(virtual_result(
                    guest_path,
                    virtual_entry_for_node(&node).unwrap(),
                )),
                _ => Err(io::Error::from_raw_os_error(libc::EROFS)),
            },
            ProcNode::MountsFile { pid }
            | ProcNode::MountInfoFile { pid }
            | ProcNode::CgroupFile { pid, .. } => {
                if !pid_exists_in_host_proc(&self.host_proc, pid) {
                    return Err(io::Error::from_raw_os_error(libc::ENOENT));
                }
                if matches!(node, ProcNode::CgroupFile { .. })
                    && self.pid_map.is_none()
                    && !vfs.has_cgroup2_mount()
                {
                    return resolve_simple(
                        vfs,
                        &self.host_proc,
                        self.mount_point(),
                        guest_path,
                        op,
                        false,
                        ctx,
                    );
                }
                match op {
                    Intent::Read => Ok(virtual_result(
                        guest_path,
                        virtual_entry_for_node(&node).unwrap(),
                    )),
                    _ => Err(io::Error::from_raw_os_error(libc::EROFS)),
                }
            }
            ProcNode::NsDir { pid, .. } => {
                if !pid_exists_in_host_proc(&self.host_proc, pid) {
                    return Err(io::Error::from_raw_os_error(libc::ENOENT));
                }
                match op {
                    Intent::Read => Ok(virtual_result(
                        guest_path,
                        VirtualEntry {
                            kind: VirtualKind::Dir,
                            mode: 0o040511,
                            writable: false,
                            size: Some(0),
                            ino: None,
                        },
                    )),
                    _ => Err(io::Error::from_raw_os_error(libc::EROFS)),
                }
            }
            ProcNode::NsLink { pid, kind, .. } => {
                let is_self_or_me = pid == b"self"
                    || parse_strict_positive_pid(pid)
                        .is_some_and(|p| p == ctx.caller.pid || p == ctx.caller.tgid);
                if self.pid_map.is_none() && !is_self_or_me {
                    return resolve_simple(
                        vfs,
                        &self.host_proc,
                        self.mount_point(),
                        guest_path,
                        op,
                        false,
                        ctx,
                    );
                }
                let ns_id = match kind {
                    ProcNsKind::Mnt => vfs.mnt_ns_id(),
                    ProcNsKind::Uts => ctx.caller.uts_ns_id,
                };
                match op {
                    Intent::Read => Ok(virtual_result(
                        guest_path,
                        ns_virtual_entry(kind, ns_id, ctx.links),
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
            ProcNode::WritableHostPassthrough => resolve_simple(
                vfs,
                &self.host_proc,
                self.mount_point(),
                guest_path,
                op,
                true,
                ctx,
            ),
            ProcNode::LoadAvg
            | ProcNode::StatusFile { .. }
            | ProcNode::StatFile { .. }
            | ProcNode::CommFile { .. }
            | ProcNode::LoginUidFile { .. }
            | ProcNode::CmdlineFile { .. }
            | ProcNode::FdInfoFile { .. }
            | ProcNode::TaskDir { .. }
            | ProcNode::HostPassthrough => resolve_proc_passthrough(
                vfs,
                &self.host_proc,
                self.mount_point(),
                guest_path,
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
        if sub_path.as_os_str().is_empty() {
            return true;
        }
        if let Some(pid_map) = &self.pid_map {
            let parts = subpath_parts(sub_path);
            if let Some(first) = parts.first()
                && is_ascii_digits(first)
            {
                let Some(guest_pid) = parse_strict_positive_pid(first) else {
                    return false;
                };
                let Some(proc_entry) = pid_map.lock().lookup_proc_entry(guest_pid) else {
                    return false;
                };
                return match &parts[1..] {
                    [] | [b"task"] | [b"ns"] => true,
                    [b"task", tid_bytes, rest @ ..] => {
                        let Some(guest_tid) = parse_strict_positive_pid(tid_bytes) else {
                            return false;
                        };
                        let Some(task_entry) =
                            pid_map.lock().lookup_proc_task_entry(guest_pid, guest_tid)
                        else {
                            return false;
                        };
                        if matches!(rest, [b"ns"]) {
                            return true;
                        }
                        let mut host = self
                            .host_proc
                            .join(task_entry.host_tgid.to_string())
                            .join("task")
                            .join(task_entry.host_tid.to_string());
                        for c in rest {
                            host.push(std::ffi::OsStr::from_bytes(c));
                        }
                        host.is_dir()
                    }
                    rest => {
                        let mut host = self.host_proc.join(proc_entry.host_tid.to_string());
                        for c in rest {
                            host.push(std::ffi::OsStr::from_bytes(c));
                        }
                        host.is_dir()
                    }
                };
            }
        }
        self.host_proc.join(sub_path).is_dir()
    }

    fn virtual_stat(&self, sub_path: &Path, entry: &VirtualEntry) -> Option<VirtualStat> {
        let node = classify_proc_subpath(sub_path);
        let guest_path = self.mount_point().join(sub_path);
        let ino = entry
            .ino
            .unwrap_or_else(|| VFS::virtual_dir_inode(&guest_path));
        let (mode, nlink, size) = match node {
            ProcNode::RootDir | ProcNode::TaskDir { .. } | ProcNode::NsDir { .. } => {
                (0o040555, 2, 0)
            }
            ProcNode::MountsLink => (0o120777, 1, "self/mounts".len() as u64),
            ProcNode::SelfLink | ProcNode::ThreadSelfLink => (0o120777, 1, 0),
            ProcNode::NsLink { .. } => (entry.mode, 1, 0),
            ProcNode::Kmsg => (0o100400, 1, 0),
            ProcNode::LoadAvg
            | ProcNode::Uptime
            | ProcNode::BootId
            | ProcNode::Filesystems
            | ProcNode::GlobalStat
            | ProcNode::Kallsyms
            | ProcNode::Modules
            | ProcNode::LimitsFile { .. }
            | ProcNode::MountsFile { .. }
            | ProcNode::MountInfoFile { .. }
            | ProcNode::StatusFile { .. }
            | ProcNode::StatFile { .. }
            | ProcNode::CmdlineFile { .. }
            | ProcNode::CgroupFile { .. }
            | ProcNode::FdInfoFile { .. } => (0o100444, 1, 0),
            ProcNode::CommFile { .. }
            | ProcNode::LoginUidFile { .. }
            | ProcNode::UtsHostname
            | ProcNode::UtsDomainname
            | ProcNode::SysFsNrOpen
            | ProcNode::SysFsFileMax => (0o100644, 1, 0),
            ProcNode::WritableHostPassthrough | ProcNode::HostPassthrough => {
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
            let pid_map = self.pid_map.as_ref()?;
            let parts = subpath_parts(sub_path);
            let [pid_bytes, b"task"] = parts.as_slice() else {
                return None;
            };
            let guest_pid = parse_strict_positive_pid(pid_bytes)?;
            let proc_entry = pid_map.lock().lookup_proc_entry(guest_pid)?;
            let tids = pid_map
                .lock()
                .live_guest_tids_in_tgid(proc_entry.guest_tgid);
            let entries = tids
                .into_iter()
                .map(|tid| {
                    let os_name = OsString::from(tid.to_string());
                    let guest_ino =
                        VFS::virtual_dir_inode(&self.mount_point().join(sub_path).join(&os_name));
                    DirEntry {
                        name: os_name,
                        d_type: libc::DT_DIR,
                        host_dev: 0,
                        host_ino: guest_ino,
                        guest_ino,
                    }
                })
                .collect();
            return Some(entries);
        }
        let mut by_name: HashMap<OsString, DirEntry> = HashMap::new();
        if let Ok(rd) = fs::read_dir(&self.host_proc) {
            for ent in rd.flatten() {
                let name = ent.file_name();
                if self.pid_map.is_some() && is_ascii_digits(name.as_bytes()) {
                    continue;
                }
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
        if let Some(pid_map) = &self.pid_map {
            for gpid in pid_map.lock().live_guest_tgids() {
                let os_name = OsString::from(gpid.to_string());
                let guest_ino = VFS::virtual_dir_inode(&self.mount_point().join(&os_name));
                by_name.insert(
                    os_name.clone(),
                    DirEntry {
                        name: os_name,
                        d_type: libc::DT_DIR,
                        host_dev: 0,
                        host_ino: guest_ino,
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
            ("loadavg", libc::DT_REG),
            ("uptime", libc::DT_REG),
            ("stat", libc::DT_REG),
            ("filesystems", libc::DT_REG),
            ("kmsg", libc::DT_REG),
            ("kallsyms", libc::DT_REG),
            ("modules", libc::DT_REG),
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
        caller: super::super::VfsCaller,
    ) -> Option<OsString> {
        match classify_proc_subpath(sub_path) {
            ProcNode::MountsLink => Some(OsString::from("self/mounts")),
            ProcNode::SelfLink => {
                let tgid = self
                    .pid_map
                    .as_ref()
                    .and_then(|pm| pm.lock().guest_tgid_of_host(caller.pid))
                    .unwrap_or(caller.tgid);
                Some(OsString::from(tgid.to_string()))
            }
            ProcNode::ThreadSelfLink => {
                let (tgid, tid) = self
                    .pid_map
                    .as_ref()
                    .and_then(|pm| {
                        pm.lock()
                            .get_by_host(caller.pid)
                            .map(|e| (e.guest_tgid, e.guest_tid))
                    })
                    .unwrap_or((caller.tgid, caller.pid));
                Some(OsString::from(format!("{tgid}/task/{tid}")))
            }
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
            ProcNode::FdInfoFile { pid, tid, fd } => {
                let pid_map = self.pid_map.as_ref()?;
                let guest_pid = parse_strict_positive_pid(pid)?;
                let fd_os = std::ffi::OsStr::from_bytes(fd);
                let host_file = {
                    let pm = pid_map.lock();
                    if let Some(tid_bytes) = tid {
                        let guest_tid = parse_strict_positive_pid(tid_bytes)?;
                        let e = pm.lookup_proc_task_entry(guest_pid, guest_tid)?;
                        self.host_proc
                            .join(e.host_tgid.to_string())
                            .join("task")
                            .join(e.host_tid.to_string())
                            .join("fdinfo")
                            .join(fd_os)
                    } else {
                        let e = pm.lookup_proc_entry(guest_pid)?;
                        self.host_proc
                            .join(e.host_tid.to_string())
                            .join("fdinfo")
                            .join(fd_os)
                    }
                };
                let raw = fs::read_to_string(host_file).ok()?;
                Some(rewrite_proc_fdinfo(&raw, &pid_map.lock()).into_bytes())
            }
            ProcNode::MountsFile { .. } => Some(format_proc_mounts(vfs)),
            ProcNode::MountInfoFile { .. } => Some(format_proc_mountinfo(vfs)),
            ProcNode::CgroupFile { pid, tid } => {
                if let Some(pid_map) = &self.pid_map {
                    let mut pm = pid_map.lock();
                    pm.flush_pending_cgroup_writes();
                    let host_tgid = if pid == b"self" {
                        // Resolved through `proc_fd::rewrite_proc_self_prefix` before open.
                        pm.lookup_proc_entry(1).map(|e| e.host_tgid)
                    } else {
                        let guest_pid = parse_strict_positive_pid(pid)?;
                        if let Some(tid_bytes) = tid {
                            let guest_tid = parse_strict_positive_pid(tid_bytes)?;
                            pm.lookup_proc_task_entry(guest_pid, guest_tid)
                                .map(|e| e.host_tgid)
                        } else {
                            pm.lookup_proc_entry(guest_pid).map(|e| e.host_tgid)
                        }
                    }?;
                    let rel = pm.cgroup_path_of_host_tgid(host_tgid);
                    Some(format!("0::{}\n", rel.display()).into_bytes())
                } else {
                    Some(b"0::/\n".to_vec())
                }
            }
            ProcNode::LoadAvg => {
                let pid_map = self.pid_map.as_ref()?;
                let raw = fs::read_to_string(self.host_proc.join("loadavg")).ok()?;
                let last_pid = pid_map.lock().last_allocated_guest_pid();
                Some(rewrite_proc_loadavg(&raw, last_pid).into_bytes())
            }
            ProcNode::StatusFile { pid, tid } => {
                let pid_map = self.pid_map.as_ref()?;
                let guest_pid = parse_strict_positive_pid(pid)?;
                let (entry, host_file) = {
                    let mut pm = pid_map.lock();
                    pm.flush_pending_comm_writes();
                    if let Some(tid_bytes) = tid {
                        let guest_tid = parse_strict_positive_pid(tid_bytes)?;
                        let e = pm.lookup_proc_task_entry(guest_pid, guest_tid)?;
                        let p = self
                            .host_proc
                            .join(e.host_tgid.to_string())
                            .join("task")
                            .join(e.host_tid.to_string())
                            .join("status");
                        (e, p)
                    } else {
                        let e = pm.lookup_proc_entry(guest_pid)?;
                        let p = self.host_proc.join(e.host_tid.to_string()).join("status");
                        (e, p)
                    }
                };
                let raw = fs::read_to_string(host_file).ok()?;
                let rewritten = rewrite_proc_status(&raw, entry, &pid_map.lock());
                Some(rewritten.into_bytes())
            }
            ProcNode::StatFile { pid, tid } => {
                let pid_map = self.pid_map.as_ref()?;
                let guest_pid = parse_strict_positive_pid(pid)?;
                let (entry, host_file) = {
                    let mut pm = pid_map.lock();
                    pm.flush_pending_comm_writes();
                    if let Some(tid_bytes) = tid {
                        let guest_tid = parse_strict_positive_pid(tid_bytes)?;
                        let e = pm.lookup_proc_task_entry(guest_pid, guest_tid)?;
                        let p = self
                            .host_proc
                            .join(e.host_tgid.to_string())
                            .join("task")
                            .join(e.host_tid.to_string())
                            .join("stat");
                        (e, p)
                    } else {
                        let e = pm.lookup_proc_entry(guest_pid)?;
                        let p = self.host_proc.join(e.host_tid.to_string()).join("stat");
                        (e, p)
                    }
                };
                let raw = fs::read_to_string(host_file).ok()?;
                let rewritten = rewrite_proc_stat(&raw, entry, &pid_map.lock());
                Some(rewritten.into_bytes())
            }
            ProcNode::CommFile { pid, tid } => {
                let pid_map = self.pid_map.as_ref()?;
                let guest_pid = parse_strict_positive_pid(pid)?;
                let (entry, host_file) = {
                    let mut pm = pid_map.lock();
                    pm.flush_pending_comm_writes();
                    if let Some(tid_bytes) = tid {
                        let guest_tid = parse_strict_positive_pid(tid_bytes)?;
                        let e = pm.lookup_proc_task_entry(guest_pid, guest_tid)?;
                        let p = self
                            .host_proc
                            .join(e.host_tgid.to_string())
                            .join("task")
                            .join(e.host_tid.to_string())
                            .join("comm");
                        (e, p)
                    } else {
                        let e = pm.lookup_proc_entry(guest_pid)?;
                        let p = self.host_proc.join(e.host_tid.to_string()).join("comm");
                        (e, p)
                    }
                };
                if entry.has_comm() {
                    let bytes = entry.comm_bytes();
                    let mut out = Vec::with_capacity(bytes.len() + 1);
                    out.extend_from_slice(bytes);
                    out.push(b'\n');
                    Some(out)
                } else {
                    fs::read(host_file).ok()
                }
            }
            ProcNode::LoginUidFile { pid, tid } => {
                let pid_map = self.pid_map.as_ref()?;
                let guest_pid = parse_strict_positive_pid(pid)?;
                let mut pm = pid_map.lock();
                pm.flush_pending_loginuid_writes();
                let entry = if let Some(tid_bytes) = tid {
                    let guest_tid = parse_strict_positive_pid(tid_bytes)?;
                    pm.lookup_proc_task_entry(guest_pid, guest_tid)?
                } else {
                    pm.lookup_proc_entry(guest_pid)?
                };
                Some(entry.loginuid.to_string().into_bytes())
            }
            ProcNode::CmdlineFile { pid, tid } => {
                let pid_map = self.pid_map.as_ref()?;
                let guest_pid = parse_strict_positive_pid(pid)?;
                let (cmdline, host_file) = {
                    let pm = pid_map.lock();
                    if let Some(tid_bytes) = tid {
                        let guest_tid = parse_strict_positive_pid(tid_bytes)?;
                        let e = pm.lookup_proc_task_entry(guest_pid, guest_tid)?;
                        let p = self
                            .host_proc
                            .join(e.host_tgid.to_string())
                            .join("task")
                            .join(e.host_tid.to_string())
                            .join("cmdline");
                        (pm.cmdline_of_host_tgid(e.host_tgid).map(|b| b.to_vec()), p)
                    } else {
                        let e = pm.lookup_proc_entry(guest_pid)?;
                        let p = self.host_proc.join(e.host_tid.to_string()).join("cmdline");
                        (pm.cmdline_of_host_tgid(e.host_tgid).map(|b| b.to_vec()), p)
                    }
                };
                cmdline.or_else(|| fs::read(host_file).ok())
            }
            ProcNode::Uptime => Some(format_proc_uptime(self.boot_instant)),
            ProcNode::BootId => Some(format!("{}\n", self.boot_id).into_bytes()),
            ProcNode::Filesystems => {
                let raw = fs::read_to_string(self.host_proc.join("filesystems")).ok();
                Some(format_proc_filesystems(raw.as_deref()))
            }
            ProcNode::GlobalStat => {
                let raw = fs::read_to_string(self.host_proc.join("stat")).ok();
                let (processes, procs_running) = if let Some(pid_map) = &self.pid_map {
                    let pm = pid_map.lock();
                    (
                        pm.last_allocated_guest_pid().max(1) as u64,
                        pm.alive_thread_count().max(1) as u64,
                    )
                } else {
                    (1, 1)
                };
                Some(format_proc_global_stat(
                    raw.as_deref(),
                    self.boot_epoch_secs,
                    processes,
                    procs_running,
                ))
            }
            ProcNode::SysFsNrOpen => fs::read(self.host_proc.join("sys/fs/nr_open"))
                .ok()
                .or_else(|| Some(b"1048576\n".to_vec())),
            ProcNode::SysFsFileMax => fs::read(self.host_proc.join("sys/fs/file-max"))
                .ok()
                .or_else(|| Some(b"9223372036854775807\n".to_vec())),
            ProcNode::Kmsg | ProcNode::Kallsyms | ProcNode::Modules => Some(Vec::new()),
            ProcNode::LimitsFile { pid, tid } => {
                if let Some(pid_map) = &self.pid_map
                    && let Some(guest_pid) = parse_strict_positive_pid(pid)
                {
                    let pm = pid_map.lock();
                    let entry = if let Some(tid_bytes) = tid {
                        let guest_tid = parse_strict_positive_pid(tid_bytes)?;
                        pm.lookup_proc_task_entry(guest_pid, guest_tid)?
                    } else {
                        pm.lookup_proc_entry(guest_pid)?
                    };
                    if let Some(shared) = pm.rlimits_of_host_tgid(entry.host_tgid) {
                        let limits = shared.lock().clone();
                        return Some(format_proc_limits(&limits));
                    }
                }
                ctx.rlimits.as_ref().map(format_proc_limits)
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_strict_positive_pid() {
        assert_eq!(parse_strict_positive_pid(b"1"), Some(1));
        assert_eq!(parse_strict_positive_pid(b"42"), Some(42));
        assert_eq!(parse_strict_positive_pid(b"0"), None);
        assert_eq!(parse_strict_positive_pid(b"01"), None);
        assert_eq!(parse_strict_positive_pid(b""), None);
        assert_eq!(parse_strict_positive_pid(b"abc"), None);
        assert_eq!(parse_strict_positive_pid(b"99999999999999"), None);
    }

    #[test]
    fn test_rewrite_proc_status_fields_and_tracer_zeroing() {
        let mut map = PidMap::new(500);
        let child = map.register_clone(500, 600, false);
        let raw = "\
Name:\ttest
Pid:\t600
Tgid:\t600
PPid:\t500
TracerPid:\t9999
NStgid:\t600
NSpid:\t600
NSpgid:\t500
NSsid:\t500
State:\tS (sleeping)
";
        let out = rewrite_proc_status(raw, child, &map);
        assert!(out.contains("Name:\ttest\n"));
        assert!(out.contains(&format!("Pid:\t{}\n", child.guest_tid)));
        assert!(out.contains(&format!("Tgid:\t{}\n", child.guest_tgid)));
        assert!(out.contains("PPid:\t1\n"));
        assert!(out.contains("TracerPid:\t0\n"));
        assert!(out.contains(&format!("NStgid:\t{}\n", child.guest_tgid)));
        assert!(out.contains(&format!("NSpid:\t{}\n", child.guest_tid)));
        assert!(out.contains("NSpgid:\t1\n"));
        assert!(out.contains("NSsid:\t1\n"));
        assert!(out.contains("State:\tS (sleeping)\n"));

        // In-tree tracer PID translates to guest TGID.
        let traced = raw.replace("TracerPid:\t9999", "TracerPid:\t500");
        assert!(rewrite_proc_status(&traced, child, &map).contains("TracerPid:\t1\n"));

        // Explicit virtual comm overrides Name: line.
        map.set_comm(600, b"mybin");
        let named = map.get_by_host(600).unwrap();
        assert!(rewrite_proc_status(raw, named, &map).contains("Name:\tmybin\n"));
        assert!(
            rewrite_proc_stat("600 (ld-musl-x86_64.) S 500 500 500 0 -1 0\n", named, &map)
                .starts_with(&format!("{} (mybin) S 1 1 1 0 -1 0\n", child.guest_tid))
        );
    }

    #[test]
    fn test_rewrite_proc_stat_preserves_tricky_comm_and_tpgid_branches() {
        let mut map = PidMap::new(500);
        let child = map.register_clone(500, 600, false);

        // `comm` containing spaces and `))`, matching host_pgrp -> guest_pgid.
        let raw = "600 (my (weird)) proc) S 500 500 500 1234 500 4194304 10 0\n";
        let out = rewrite_proc_stat(raw, child, &map);
        assert_eq!(
            out,
            format!(
                "{} (my (weird)) proc) S 1 1 1 1234 1 4194304 10 0\n",
                child.guest_tid
            )
        );

        // tpgid == -1 preserved.
        let raw_neg = "600 (cmd) R 500 500 500 0 -1 4194304\n";
        assert!(rewrite_proc_stat(raw_neg, child, &map).contains(" 0 -1 4194304\n"));

        // Unrelated host tpgid zeroed.
        let raw_ext = "600 (cmd) R 500 500 500 0 8888 4194304\n";
        assert!(rewrite_proc_stat(raw_ext, child, &map).contains(" 0 0 4194304\n"));

        // In-tree tpgid mapped through PidMap.
        let other = map.register_clone(500, 700, false);
        let raw_in = "600 (cmd) R 500 500 500 0 700 4194304\n";
        assert!(
            rewrite_proc_stat(raw_in, child, &map)
                .contains(&format!(" 0 {} 4194304\n", other.guest_pgid))
        );

        // Malformed inputs returned verbatim.
        assert_eq!(rewrite_proc_stat("malformed", child, &map), "malformed");
        assert_eq!(rewrite_proc_stat("1 (x) S 0", child, &map), "1 (x) S 0");
        assert_eq!(rewrite_proc_stat("1 )x( S 0", child, &map), "1 )x( S 0");
    }

    #[test]
    fn test_rewrite_proc_loadavg() {
        assert_eq!(
            rewrite_proc_loadavg("0.10 0.20 0.30 1/200 12345\n", 7),
            "0.10 0.20 0.30 1/200 7\n"
        );
        assert_eq!(
            rewrite_proc_loadavg("0.10 0.20 0.30 1/200 12345", 7),
            "0.10 0.20 0.30 1/200 7"
        );
        assert_eq!(rewrite_proc_loadavg("short", 7), "short");
    }

    #[test]
    fn test_rewrite_proc_fdinfo() {
        let mut map = PidMap::new(500);
        let child = map.register_clone(500, 600, false);

        // Active pidfd translates Pid and NSpid and preserves unrelated fields.
        let raw = "pos:\t0\nflags:\t02004002\nmnt_id:\t15\nPid:\t600\nNSpid:\t600\t12\n";
        assert_eq!(
            rewrite_proc_fdinfo(raw, &map),
            format!(
                "pos:\t0\nflags:\t02004002\nmnt_id:\t15\nPid:\t{}\nNSpid:\t{}\n",
                child.guest_tgid, child.guest_tgid
            )
        );

        // Reaped pidfd (-1) preserved verbatim.
        assert_eq!(
            rewrite_proc_fdinfo("Pid:\t-1\nNSpid:\t-1\n", &map),
            "Pid:\t-1\nNSpid:\t-1\n"
        );

        // Out-of-tree host PID zeroed.
        assert_eq!(
            rewrite_proc_fdinfo("Pid:\t99999\nNSpid:\t99999", &map),
            "Pid:\t0\nNSpid:\t0"
        );

        // Non-pidfd fdinfo passed through untouched.
        let plain = "pos:\t0\nflags:\t02100000\nmnt_id:\t23\nino:\t42\n";
        assert_eq!(rewrite_proc_fdinfo(plain, &map), plain);
    }

    #[test]
    fn test_rewrite_proc_status_creds_and_caps() {
        use crate::tracer::process_env::{PidCreds, VirtualCapabilities};

        let mut map = PidMap::new_with_creds(500, 0, 0);
        let child = map.register_clone(500, 600, false);
        let creds = PidCreds {
            ruid: 1000,
            euid: 1001,
            suid: 1002,
            fsuid: 1003,
            rgid: 2000,
            egid: 2001,
            sgid: 2002,
            fsgid: 2003,
            caps: VirtualCapabilities {
                effective: 0x0010,
                permitted: 0x0030,
                inheritable: 0x0040,
                bounding: 0x01ff_ffff_ffdf_ffff,
                ambient: 0x0004,
                securebits: 0,
            },
        };
        map.update_creds_full(child.host_tgid, creds);
        let updated = map.get_by_host(600).unwrap();

        let raw = "\
Name:\ttest
Uid:\t999\t999\t999\t999
Gid:\t888\t888\t888\t888
CapInh:\t0000000000000000
CapPrm:\t0000000000000000
CapEff:\t0000000000000000
CapBnd:\t000001ffffffffff
CapAmb:\t0000000000000000
";
        let out = rewrite_proc_status(raw, updated, &map);
        assert!(out.contains("Uid:\t1000\t1001\t1002\t1003\n"), "{out}");
        assert!(out.contains("Gid:\t2000\t2001\t2002\t2003\n"), "{out}");
        assert!(out.contains("CapInh:\t0000000000000040\n"), "{out}");
        assert!(out.contains("CapPrm:\t0000000000000030\n"), "{out}");
        assert!(out.contains("CapEff:\t0000000000000010\n"), "{out}");
        assert!(out.contains("CapBnd:\t01ffffffffdfffff\n"), "{out}");
        assert!(out.contains("CapAmb:\t0000000000000004\n"), "{out}");
    }

    #[test]
    fn test_generate_uuid_v4_and_proc_formatters() {
        let u1 = generate_uuid_v4();
        let u2 = generate_uuid_v4();
        assert_ne!(u1, u2);
        for u in [&u1, &u2] {
            let b = u.as_bytes();
            assert_eq!(b.len(), 36, "{u}");
            assert_eq!(b[8], b'-');
            assert_eq!(b[13], b'-');
            assert_eq!(b[14], b'4');
            assert_eq!(b[18], b'-');
            assert!(matches!(b[19], b'8' | b'9' | b'a' | b'b'), "{u}");
            assert_eq!(b[23], b'-');
        }

        // format_proc_limits renders header, finite values, and unlimited.
        let mut limits = VirtualResourceLimits::default();
        #[allow(clippy::unnecessary_cast)]
        limits.set(
            libc::RLIMIT_NOFILE as i32,
            crate::tracer::process_env::VirtualResourceLimit {
                cur: 512,
                max: 1024,
            },
        );
        let lim_txt = String::from_utf8(format_proc_limits(&limits)).unwrap();
        assert!(lim_txt.starts_with("Limit"), "{lim_txt}");
        assert!(lim_txt.contains("Max open files"));
        assert!(lim_txt.contains("512"));
        assert!(lim_txt.contains("1024"));
        assert!(lim_txt.contains("unlimited"));
        assert_eq!(lim_txt.lines().count(), 17);

        // format_proc_filesystems merges host entries without duplicates and handles None.
        let fs_none = String::from_utf8(format_proc_filesystems(None)).unwrap();
        for ft in [
            "tmpfs", "ramfs", "proc", "cgroup2", "overlay", "devpts", "sysfs", "devtmpfs",
        ] {
            assert!(fs_none.contains(&format!("nodev\t{ft}\n")), "{fs_none}");
        }
        let fs_merged =
            String::from_utf8(format_proc_filesystems(Some("nodev\ttmpfs\n\text4\n"))).unwrap();
        assert_eq!(fs_merged.matches("\ttmpfs\n").count(), 1);
        assert!(fs_merged.contains("\text4\n"));
        assert!(fs_merged.contains("nodev\toverlay\n"));

        // format_proc_global_stat rewrites existing counters and synthesizes fallback.
        let stat_rw = String::from_utf8(format_proc_global_stat(
            Some("cpu  1 2 3 4\nbtime 100\nprocesses 999\nprocs_running 8\nprocs_blocked 3\n"),
            1700000000,
            42,
            5,
        ))
        .unwrap();
        assert!(stat_rw.contains("cpu  1 2 3 4\n"));
        assert!(stat_rw.contains("btime 1700000000\n"));
        assert!(stat_rw.contains("processes 42\n"));
        assert!(stat_rw.contains("procs_running 5\n"));
        assert!(stat_rw.contains("procs_blocked 0\n"));

        let stat_none = String::from_utf8(format_proc_global_stat(None, 1700000000, 7, 2)).unwrap();
        assert!(stat_none.contains("cpu  0 0 0 0 0 0 0 0 0 0\n"));
        assert!(stat_none.contains("btime 1700000000\n"));
        assert!(stat_none.contains("processes 7\n"));
        assert!(stat_none.contains("procs_running 2\n"));
        assert!(stat_none.contains("procs_blocked 0\n"));
    }

    #[test]
    fn test_proc_passthrough_maps_eacces_to_enoent() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let restricted = tmp.path().join("restricted");
        fs::create_dir_all(&restricted).unwrap();
        fs::write(restricted.join("secret"), b"nope").unwrap();
        fs::set_permissions(&restricted, fs::Permissions::from_mode(0o000)).unwrap();

        let mut proc_fs = ProcFilesystem::new("/proc");
        proc_fs.host_proc = tmp.path().to_path_buf();
        let vfs = VFS::new(Shared::new(crate::tracer::stats::ProgramStats::default()));
        let mut ctx = ResolveContext::new(super::super::super::VfsCaller::new(1, 1));
        let err = proc_fs
            .resolve(
                &vfs,
                Path::new("/proc/restricted/secret"),
                Path::new("restricted/secret"),
                Intent::Read,
                &mut ctx,
            )
            .unwrap_err();
        fs::set_permissions(&restricted, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
    }
}
