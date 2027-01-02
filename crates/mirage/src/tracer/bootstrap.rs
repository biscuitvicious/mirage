use std::{
    collections::{HashMap, HashSet},
    env,
    ffi::{CString, OsStr, OsString},
    fmt::Display,
    fs, io,
    marker::PhantomData,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{ffi::OsStrExt, io::RawFd, process::ExitStatusExt},
    },
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex, mpsc},
    time::Instant,
};

use anyhow::{Context, Result, anyhow, bail};
use libc::pipe2;
use nix::{
    errno::Errno,
    sys::{
        ptrace,
        signal::Signal::{SIGKILL, SIGSTOP, SIGTRAP},
        wait::WaitStatus as NixWaitStatus,
    },
    unistd::{Pid, chdir, execve},
};

use tracing::{debug, info, warn};

use linux::ptrace::{WaitStatus, resume_cont, seize, waitpid};

use unicat::{
    CRope,
    ffi::{CStringResultExt, TryIntoCString, TryToCRope},
    trunc::Truncate,
};
use util::interp::{
    loader_supports_argv0, parse_shebang_line, read_elf_interp, read_script_interpreter,
};

use crate::{
    config::IdentityConfig,
    registry::generated::Sysnr,
    tracee::{syscall_info::ProgramState, thread::TraceeThread},
};

use super::{
    guest::GuestSerialize,
    hypervisor::{Hypervisor, LoopControl, RootInput},
    process::{Child, Output, ParentPipes, Pipeline, Stdio, StdioAction},
    shared::Shared,
    stats::ProgramStats,
    thread::TracedThread,
    vfs::{self, Intent, Links, Mount, VFS},
    work_state::CurrentSyscall,
};

#[repr(i32)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Debug)]
pub enum StartupStage {
    Traceme = 1,
    RaiseStop,
    AwaitParent,
    Seccomp,
    Chdir,
    Execve,
    ICantEven,
}

impl StartupStage {
    pub fn from(i: i32) -> Self {
        match i {
            1 => StartupStage::Traceme,
            2 => StartupStage::RaiseStop,
            3 => StartupStage::AwaitParent,
            4 => StartupStage::Seccomp,
            5 => StartupStage::Chdir,
            6 => StartupStage::Execve,
            7 => StartupStage::ICantEven,
            invalid => panic!("Invalid startup stage: {}", invalid),
        }
    }

    fn errno_decorator(self) -> impl FnOnce(Errno) -> (StartupStage, Errno) {
        move |err| (self, err)
    }
}

impl Display for StartupStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StartupStage::Traceme => write!(f, "Traceme"),
            StartupStage::RaiseStop => write!(f, "RaiseStop"),
            StartupStage::AwaitParent => write!(f, "AwaitParent"),
            StartupStage::Seccomp => write!(f, "Seccomp"),
            StartupStage::Chdir => write!(f, "Chdir"),
            StartupStage::Execve => write!(f, "Execve"),
            StartupStage::ICantEven => write!(f, "ICantEven"),
        }
    }
}

/// The in-guest closure variant of a bootstrap (Phase 10): the child runs a
/// registered entry instead of exec'ing a guest binary. `env_fd`/`result_fd`
/// are inherited fds (memfd or temp-file fallback) carrying the serialized
/// environment in and the serialized `Result<R, String>` out.
#[derive(Debug)]
pub struct ClosureSpec {
    pub name: String,
    pub env_fd: i32,
    pub result_fd: i32,
    /// Fds inherited into the guest (Phase 12); their numbers are validated
    /// child-side by `InheritedFd` against this list.
    pub inherit_fds: Vec<i32>,
}

pub type EnvEntry = (OsString, OsString);

/// Controls how a newly spawned guest configures its session and controlling
/// TTY before installing seccomp and exec'ing the target program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum ConsoleSessionMode {
    /// Inherit the parent's session and controlling TTY unchanged.
    #[default]
    Inherit = 0,
    /// Call `setsid()` to detach from any host controlling terminal without
    /// claiming the console PTY as PID 1's controlling TTY (so `getty` can
    /// acquire it later via `setsid()` + `TIOCSCTTY`).
    DetachedSession = 1,
    /// Call `setsid()` and `ioctl(STDIN_FILENO, TIOCSCTTY, 0)` so `/dev/tty`
    /// and job control bind directly to the console PTY (interactive shells).
    ControllingTty = 2,
}

impl ConsoleSessionMode {
    pub(crate) fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::DetachedSession,
            2 => Self::ControllingTty,
            _ => Self::Inherit,
        }
    }
}

/// Returns `true` when `comm` names a multi-session init/supervisor binary
/// that spawns its own `getty`/session leaders and should therefore not claim
/// the console PTY as PID 1's controlling TTY by default.
pub(crate) fn is_init_command(comm: Option<&[u8]>) -> bool {
    matches!(
        comm,
        Some(
            b"init"
                | b"systemd"
                | b"openrc-init"
                | b"runit"
                | b"runit-init"
                | b"s6-svscan"
                | b"sysvinit"
                | b"tini"
                | b"dumb-init"
        )
    )
}

#[derive(Debug)]
pub struct BootstrapInit {
    pub vfs: Shared<VFS>,
    pub stats: Shared<ProgramStats>,
    pub host_workdir: PathBuf,
    pub guest_workdir: PathBuf,
    pub guest_exe_path: PathBuf,
    /// Original guest command basename (before shebang/loader rewriting) for
    /// virtual `comm` in `--init` mode (`None` for in-guest closures).
    pub guest_comm: Option<Vec<u8>>,
    /// Encoded NUL-delimited guest `argv` (after shebang expansion, before
    /// `PT_INTERP` loader rewriting) for `/proc/1/cmdline` (`None` for closures).
    pub guest_cmdline: Option<Vec<u8>>,
    pub host_cmd: OsString,
    pub argv: Vec<OsString>,
    pub envp: Vec<EnvEntry>,
    pub stdin: Stdio,
    pub stdout: Stdio,
    pub stderr: Stdio,
    pub seccomp: bool,
    pub init_mode: bool,
    /// Session/controlling-TTY setup performed by the trampoline before
    /// installing seccomp and exec'ing the guest.
    pub console_mode: ConsoleSessionMode,
    pub identity: IdentityConfig,
    /// Optional FD overrides applied in the child via posix_spawn file actions.
    pub stdin_fd: Option<RawFd>,
    pub stdout_fd: Option<RawFd>,
    pub stderr_fd: Option<RawFd>,
    /// If set, the guest is an in-guest closure (Phase 10): the trampoline runs
    /// the registered entry instead of exec'ing a guest binary.
    pub closure: Option<ClosureSpec>,
    /// Fds to inherit into the guest's fd table (Phase 12): CLOEXEC is
    /// cleared for this spawn so the closure can read them via
    /// [`InheritedFd`](crate::InheritedFd), then restored in the parent.
    pub inherit_fds: Vec<RawFd>,
}

#[derive(Debug)]
pub struct BootstrapForkChild {
    pub write_error_fd: i32,
    pub sync_pipe_read: i32,
    pub host_workdir: PathBuf,
    pub host_cmd: CString,
    pub argv: Vec<CString>,
    pub envp: Vec<CString>,
    pub seccomp: bool,
    pub init_mode: bool,
    pub console_mode: ConsoleSessionMode,
}

#[derive(Debug)]
pub struct BootstrapForkParent {
    pub tracee: TraceeThread,
    pub read_error_fd: OwnedFd,
    pub sync_pipe_write: OwnedFd,
    pub vfs: Shared<VFS>,
    pub stats: Shared<ProgramStats>,
    pub guest_workdir: PathBuf,
    pub guest_exe_path: PathBuf,
    pub guest_comm: Option<Vec<u8>>,
    pub guest_cmdline: Option<Vec<u8>>,
    pub seccomp: bool,
    pub init_mode: bool,
    pub is_closure: bool,
    pub identity: IdentityConfig,
    /// Parent-held ends of any `Stdio::Piped` streams. Kept open for the whole
    /// run so a guest writing to its (piped) stdout never hits SIGPIPE and a
    /// guest reading its (piped) stdin never sees premature EOF. Owned by the
    /// [`Child`] handle (`Mirage::start`) and
    /// closed when it drops — at the end of `run()`/`wait()`.
    pub parent_pipes: ParentPipes,
}

#[derive(Debug)]
pub struct BootstrapHandover {
    pub vfs: Shared<VFS>,
    pub stats: Shared<ProgramStats>,
    pub root_thread: TracedThread,
    pub seccomp: bool,
    pub identity: IdentityConfig,
    /// See [`BootstrapForkParent::parent_pipes`].
    pub parent_pipes: ParentPipes,
}

#[derive(Debug)]
pub enum Bootstrap {
    Init(BootstrapInit),
    ForkChild(BootstrapForkChild),
    ForkParent(BootstrapForkParent),
    Handover(Box<BootstrapHandover>),
}

/// Options for bootstrapping a traced process.
#[derive(Debug)]
pub struct BootstrapOptions {
    /// Mount specifications. The VFS is constructed from these inside
    /// `Bootstrap::new` (via `VFS::from_mounts`), so the caller only needs to
    /// describe the virtual filesystem, not build it.
    pub mounts: Vec<Mount>,
    /// Optional `--rootfs` layout macro root (must be `Mount::Bind` or
    /// `Mount::Overlay` anchored at `/`). Expands into root + `/proc`,
    /// `/sys:ro` (if present), `/dev`, ephemeral RW `/tmp` (unless overridden
    /// by a user mount at `/tmp`), default `/etc/resolv.conf` and `/etc/hosts`
    /// seeding (unless explicitly mounted), and — when running unprivileged and
    /// `/etc/resolv.conf` was auto-seeded — masks `systemd-resolved.service`
    /// and `systemd-networkd.service` via empty read-only ephemeral unit files
    /// if `/etc/systemd/system` exists, followed by `mounts`.
    pub rootfs: Option<Mount>,
    pub stats: Shared<ProgramStats>,
    pub host_cwd: PathBuf,
    pub work_dir: Option<OsString>,
    pub mkdir: bool,
    pub cmd: OsString,
    pub args: Vec<OsString>,
    pub clear_env: bool,
    pub env_vars: Vec<OsString>,
    pub stdin: Stdio,
    pub stdout: Stdio,
    pub stderr: Stdio,
    pub seccomp: bool,
    pub init_mode: bool,
    /// When `true`, seeds `container=mirage` (unless the caller already passed
    /// a `container` entry), bind-mounts an ephemeral `/etc/hostname` (unless
    /// explicitly mounted), and auto-selects `/sbin/init` (or systemd fallback)
    /// when `cmd` is empty.
    pub boot: bool,
    /// When `true`, the trampoline detaches from any host controlling terminal
    /// (`setsid()`). Whether it also claims fd 0 with `TIOCSCTTY` is governed
    /// by `console_claim_ctty`.
    pub console_session: bool,
    /// Overrides whether the trampoline binds fd 0 via `TIOCSCTTY` when
    /// `console_session` is `true`. `None` auto-selects `!is_init_command`.
    pub console_claim_ctty: Option<bool>,
    pub identity: IdentityConfig,
    pub host_env: HashMap<OsString, OsString>,
    /// Override stdio FDs in the spawned child (via posix_spawn file actions).
    /// `None` means inherit the parent's FD. The FD is consumed (closed in the
    /// parent) after `posix_spawn` returns.
    pub stdin_fd: Option<RawFd>,
    pub stdout_fd: Option<RawFd>,
    pub stderr_fd: Option<RawFd>,
    /// Fds to inherit into the guest's fd table for this spawn (Phase 12).
    pub inherit_fds: Vec<RawFd>,
}

impl Default for BootstrapOptions {
    fn default() -> Self {
        let host_cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        let host_env = env::vars_os().collect();
        #[allow(clippy::arc_with_non_send_sync)]
        Self {
            mounts: Vec::new(),
            rootfs: None,
            stats: Shared::new(ProgramStats::default()),
            host_cwd,
            host_env,
            work_dir: None,
            mkdir: false,
            cmd: OsString::new(),
            args: Vec::new(),
            clear_env: false,
            env_vars: Vec::new(),
            stdin: Stdio::Inherit,
            stdout: Stdio::Inherit,
            stderr: Stdio::Inherit,
            seccomp: true,
            init_mode: false,
            boot: false,
            console_session: false,
            console_claim_ctty: None,
            identity: IdentityConfig::from_host(),
            stdin_fd: None,
            stdout_fd: None,
            stderr_fd: None,
            inherit_fds: Vec::new(),
        }
    }
}

/// Fluent entry point for running a program under a virtual filesystem.
///
/// This is the "process builder" entry point — [`Mirage::run`] spawns the
/// command as a traced child, supervises it to completion, and returns its
/// exit code, **without** replacing the calling process. Configure the jail
/// by chaining [`Mirage::mount`], [`Mirage::env`], [`Mirage::workdir`], etc.,
/// then run:
///
/// ```no_run
/// use mirage::{AccessMode, Mirage, Mount};
///
/// let code = Mirage::new()
///     .mount(Mount::Bind {
///         mount_point: "/data".into(),
///         host: "/var/lib/mirage-data".into(),
///         mode: Some(AccessMode::ReadWrite),
///     })
///     .env("PATH=/usr/bin:/bin")
///     .workdir("/data")
///     .run("/bin/sh", ["-c", "ls -la"])?;
/// # Ok::<(), anyhow::Error>(())
/// ```
#[derive(Debug, Clone)]
pub struct Mirage {
    mounts: Vec<Mount>,
    rootfs: Option<Mount>,
    work_dir: Option<OsString>,
    mkdir: bool,
    clear_env: Option<bool>,
    /// Per-instance entrypoint registry (names registered via
    /// [`Self::register`]). Host-side bookkeeping/fail-fast; the child's
    /// fresh exec finds the entry code in its own linker section. `Arc` so
    /// `Mirage` stays `Clone` (the builder is cloned into hypervisor threads).
    registry: Arc<Mutex<HashSet<&'static str>>>,
    env_vars: Vec<OsString>,
    stdin: Stdio,
    stdout: Stdio,
    stderr: Stdio,
    seccomp: bool,
    init_mode: Option<bool>,
    root_identity: Option<bool>,
    uid: Option<u32>,
    gid: Option<u32>,
    hostname: Option<OsString>,
    domainname: Option<OsString>,
    inherit_fds: Vec<RawFd>,
    stdin_fd: Option<RawFd>,
    stdout_fd: Option<RawFd>,
    stderr_fd: Option<RawFd>,
    console_slave: Option<Arc<OwnedFd>>,
    console_claim_ctty: Option<bool>,
}

impl Mirage {
    pub fn new() -> Self {
        Self {
            mounts: Vec::new(),
            rootfs: None,
            work_dir: None,
            mkdir: false,
            clear_env: None,
            registry: Arc::new(Mutex::new(HashSet::new())),
            env_vars: Vec::new(),
            stdin: Stdio::Inherit,
            stdout: Stdio::Inherit,
            stderr: Stdio::Inherit,
            seccomp: true,
            init_mode: None,
            root_identity: None,
            uid: None,
            gid: None,
            hostname: None,
            domainname: None,
            stdin_fd: None,
            stdout_fd: None,
            stderr_fd: None,
            console_slave: None,
            console_claim_ctty: None,
            inherit_fds: Vec::new(),
        }
    }

    /// Replace the mount list.
    pub fn mounts(mut self, mounts: Vec<Mount>) -> Self {
        self.mounts = mounts;
        self
    }

    /// Append a mount to the virtual filesystem.
    pub fn mount(mut self, mount: Mount) -> Self {
        self.mounts.push(mount);
        self
    }

    /// Mount a host directory at `/` via the `--rootfs` layout macro:
    /// automatically wires `/proc`, `/sys:ro` (if present), `/dev`, and an
    /// ephemeral RW `/tmp`, seeds default `/etc/resolv.conf` and `/etc/hosts`
    /// (unless explicitly mounted), masks `systemd-resolved.service` and
    /// `systemd-networkd.service` via empty read-only ephemeral unit files when
    /// running unprivileged and `/etc/resolv.conf` was auto-seeded (if
    /// `/etc/systemd/system` exists), sets default `workdir` to `/`, and
    /// defaults `clear_env`, `init` (`--init` mode), and `root`
    /// (`uid=0, gid=0`) to `true` (unless overridden by [`Self::clear_env`] /
    /// [`Self::init`] / [`Self::root`] / [`Self::uid`] / [`Self::gid`]).
    /// User [`Self::mount`] entries are appended last so overrides always win.
    pub fn rootfs(mut self, host: impl Into<PathBuf>) -> Self {
        self.rootfs = Some(Mount::Bind {
            mount_point: PathBuf::from("/"),
            host: host.into(),
            mode: None,
        });
        self
    }

    /// Configure the `--rootfs` layout macro with an explicit root [`Mount`]
    /// (must be [`Mount::Bind`] or [`Mount::Overlay`] anchored at `/`).
    pub fn rootfs_mount(mut self, root: Mount) -> Self {
        self.rootfs = Some(root);
        self
    }

    /// Start the guest with a clean environment (only default `PATH` and
    /// virtual `HOSTNAME`) instead of inheriting host environment variables.
    /// Defaults to `false`, or `true` when [`Self::rootfs`]/[`Self::rootfs_mount`]
    /// is configured.
    pub fn clear_env(mut self, clear: bool) -> Self {
        self.clear_env = Some(clear);
        self
    }

    /// Set or inherit an environment variable in the guest: `KEY=VALUE` to set
    /// a value, `KEY` to inherit from the host. May be called repeatedly.
    ///
    /// Accepts owned values without copying or borrowed string-likes
    /// (`&str`/`&OsStr`/`&Path`) via [`Into<OsString>`].
    pub fn env(mut self, var: impl Into<OsString>) -> Self {
        self.env_vars.push(var.into());
        self
    }

    /// Guest working directory (joined onto the snapped host CWD).
    ///
    /// Accepts owned values without copying or borrowed string-likes
    /// (`&str`/`&OsStr`/`&Path`) via [`Into<OsString>`].
    pub fn workdir(mut self, dir: impl Into<OsString>) -> Self {
        self.work_dir = Some(dir.into());
        self
    }

    /// Create missing host mount directories (like `mkdir -p`).
    pub fn mkdir(mut self, mkdir: bool) -> Self {
        self.mkdir = mkdir;
        self
    }

    /// Redirect all of the guest's stdio to `/dev/null` (sugar for
    /// `.stdin(Stdio::Null).stdout(Stdio::Null).stderr(Stdio::Null)`).
    pub fn quiet(mut self) -> Self {
        self.stdin = Stdio::Null;
        self.stdout = Stdio::Null;
        self.stderr = Stdio::Null;
        self
    }

    /// Configure the guest's stdin.
    pub fn stdin(mut self, stdio: Stdio) -> Self {
        self.stdin = stdio;
        self
    }

    /// Configure the guest's stdout.
    pub fn stdout(mut self, stdio: Stdio) -> Self {
        self.stdout = stdio;
        self
    }

    /// Configure the guest's stderr.
    pub fn stderr(mut self, stdio: Stdio) -> Self {
        self.stderr = stdio;
        self
    }

    /// Enable or disable seccomp-bpf syscall filtering (default: true).
    pub fn seccomp(mut self, seccomp: bool) -> Self {
        self.seccomp = seccomp;
        self
    }

    /// Enable or disable coherent PID namespace virtualization (`--init` mode).
    /// Defaults to `false`, or `true` when [`Self::rootfs`]/[`Self::rootfs_mount`]
    /// is configured.
    pub fn init(mut self, init_mode: bool) -> Self {
        self.init_mode = Some(init_mode);
        self
    }

    /// Override the child's stdin (FD 0) via `posix_spawn` file actions.
    /// The FD is redirected in the child only; the parent's FD is closed after
    /// spawn. Takes precedence over [`Mirage::stdin`].
    pub fn stdin_fd(mut self, fd: RawFd) -> Self {
        self.stdin_fd = Some(fd);
        self
    }

    /// Override the child's stdout (FD 1) via `posix_spawn` file actions.
    /// Takes precedence over [`Mirage::stdout`].
    pub fn stdout_fd(mut self, fd: RawFd) -> Self {
        self.stdout_fd = Some(fd);
        self
    }

    /// Override the child's stderr (FD 2) via `posix_spawn` file actions.
    /// Takes precedence over [`Mirage::stderr`].
    pub fn stderr_fd(mut self, fd: RawFd) -> Self {
        self.stderr_fd = Some(fd);
        self
    }

    /// Attach a [`ConsolePty`](crate::ConsolePty) to the guest: bind-mounts the
    /// PTY slave onto `/dev/console` and `/dev/tty1` and wires unset
    /// `stdin`/`stdout`/`stderr` streams to a duplicated copy of the slave FD
    /// when launched (safe to clone or drop without leaking FDs).
    pub fn console_pty(mut self, pty: &super::console::ConsolePty) -> Result<Self> {
        self.mounts.extend(pty.mounts());
        self.console_slave = Some(Arc::new(
            pty.dup_slave_fd()
                .context("failed to duplicate console PTY slave fd")?,
        ));
        Ok(self)
    }

    /// Explicitly control whether a guest attached via [`Mirage::console_pty`]
    /// claims fd 0 as its controlling TTY (`TIOCSCTTY`) in the trampoline.
    /// When unset (default), init binaries (e.g. `/sbin/init`, `systemd`)
    /// detach via `setsid()` only so `getty` can acquire the PTY cleanly,
    /// while interactive shells claim it directly.
    pub fn console_claim_ctty(mut self, claim: bool) -> Self {
        self.console_claim_ctty = Some(claim);
        self
    }

    /// Pass an already-open fd into the guest's inherited fd table for this
    /// spawn (Phase 12): CLOEXEC is cleared for the spawn so an in-guest
    /// closure can read the fd via its [`InheritedFd`](crate::InheritedFd)
    /// env field, then restored in the parent. Thread-safe — no fork — so it
    /// is valid from any thread of a multithreaded embedder. The fd must stay
    /// open for the duration of the spawn.
    pub fn inherit_fd(mut self, fd: RawFd) -> Self {
        self.inherit_fds.push(fd);
        self
    }

    /// Enable or disable virtual root identity (`--root`: `uid=0, gid=0, groups=[0]`).
    /// Defaults to `false`, or `true` when [`Self::rootfs`]/[`Self::rootfs_mount`]
    /// is configured. Explicit [`Self::uid`]/[`Self::gid`] override individual fields.
    pub fn root(mut self, root: bool) -> Self {
        self.root_identity = Some(root);
        self
    }

    /// Virtual UID for the guest (default: host UID, or `0` under
    /// [`Self::root`]/[`Self::rootfs`]).
    pub fn uid(mut self, uid: u32) -> Self {
        self.uid = Some(uid);
        self
    }

    /// Virtual GID for the guest (default: host GID, or `0` under
    /// [`Self::root`]/[`Self::rootfs`]).
    pub fn gid(mut self, gid: u32) -> Self {
        self.gid = Some(gid);
        self
    }

    /// Virtual host name reported by `uname`/`gethostname(3)` and seeded into
    /// the guest's `$HOSTNAME` (default: `"localhost"`).
    ///
    /// Accepts owned values without copying or borrowed string-likes via
    /// [`Into<OsString>`].
    ///
    /// # Panics
    ///
    /// Panics if `hostname` contains an interior NUL byte.
    pub fn hostname(mut self, hostname: impl Into<OsString>) -> Self {
        let hostname = hostname.into();
        assert!(
            !hostname.as_bytes().contains(&0),
            "virtual hostname must not contain interior NUL bytes"
        );
        self.hostname = Some(hostname);
        self
    }

    /// Virtual NIS domain name reported by `uname`/`getdomainname(3)`.
    /// Unset (the default) leaves the kernel's value untouched.
    ///
    /// Accepts owned values without copying or borrowed string-likes via
    /// [`Into<OsString>`].
    ///
    /// # Panics
    ///
    /// Panics if `domainname` contains an interior NUL byte.
    pub fn domainname(mut self, domainname: impl Into<OsString>) -> Self {
        let domainname = domainname.into();
        assert!(
            !domainname.as_bytes().contains(&0),
            "virtual domainname must not contain interior NUL bytes"
        );
        self.domainname = Some(domainname);
        self
    }

    /// Run `cmd` with `args` inside the virtual filesystem to completion
    /// behind a `Future` ([`Bootstrap::run_async`], Phase 11): the returned
    /// future blocks its driving thread until the guest exits, tracing on
    /// the plain blocking wait4 loop (single guest).
    pub async fn run_async(
        self,
        cmd: impl Into<OsString>,
        args: impl IntoIterator<Item = impl Into<OsString>>,
    ) -> Result<std::process::ExitStatus> {
        let args = args.into_iter().map(Into::into).collect();
        Bootstrap::run_async(self.into_options(cmd.into(), args)).await
    }

    fn apply_boot_defaults(&mut self) {
        if self.init_mode.is_none() {
            self.init_mode = Some(true);
        }
        if self.root_identity.is_none() {
            self.root_identity = Some(true);
        }
        if self.hostname.is_none() {
            self.hostname = Some(OsString::from(crate::config::generate_boot_hostname()));
        }
    }

    /// Boot the guest as PID 1 (mirroring CLI `--boot`): defaults `init` and
    /// `root` to `true` (if unset), generates a Docker-style `adjective-noun`
    /// hostname (unless [`Self::hostname`] was called), bind-mounts an
    /// ephemeral `/etc/hostname` (unless explicitly mounted), seeds
    /// `container=mirage` (unless overridden via [`Self::env`]), and launches
    /// the first init candidate found in the VFS (`/sbin/init`,
    /// `/usr/sbin/init`, `/lib/systemd/systemd`, `/usr/lib/systemd/systemd`).
    pub fn boot(mut self) -> Result<Child> {
        self.apply_boot_defaults();
        let mut opts = self.into_options(OsString::new(), Vec::new());
        opts.boot = true;
        Bootstrap::start(opts)
    }

    /// Run `cmd` with `args` inside the virtual filesystem to completion and
    /// return its exit status.
    ///
    /// The name follows the duct convention: `run` executes to completion and
    /// returns the guest's [`std::process::ExitStatus`], unlike `exec(2)`
    /// which replaces the current process image. Use
    /// `exit_status.code()`/`exit_status.signal()` to distinguish a normal
    /// exit from a signal kill (a bare `i32` would collapse both to a single
    /// number).
    pub fn run(
        self,
        cmd: impl Into<OsString>,
        args: impl IntoIterator<Item = impl Into<OsString>>,
    ) -> Result<std::process::ExitStatus> {
        self.start(cmd, args)?.wait()
    }

    /// Run `cmd` with `args` inside the virtual filesystem and return its
    /// captured piped stdout/stderr plus exit status
    /// ([`std::process::Command::output`] parity).
    ///
    /// Forces `stdout`/`stderr` to [`Stdio::piped()`], exactly like
    /// `std::process::Command::output()`, overriding any earlier
    /// `.stdout(..)`/`.stderr(..)` configuration so capture always works; a
    /// separately configured `stdin` is left as-is. The captured bytes are
    /// drained concurrently with the hypervisor thread (see [`Child::output`]),
    /// so MB-scale guest output never deadlocks.
    pub fn output(
        self,
        cmd: impl Into<OsString>,
        args: impl IntoIterator<Item = impl Into<OsString>>,
    ) -> Result<Output> {
        self.stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start(cmd, args)?
            .output()
    }

    /// Compose `self` as the **left** side of a two-guest pipeline with
    /// `right` ([`Pipeline`], `cmd_a | cmd_b`): the left guest's stdout feeds
    /// the right guest's stdin over a single shared pipe, both hypervisors on
    /// their own threads, running concurrently with kernel-driven backpressure.
    /// Run with [`Pipeline::run`] (returns `(left_status, right_status)`) or
    /// [`Pipeline::start`] (live [`PipelineChild`](crate::tracer::process::PipelineChild)). The parent holds no pipe
    /// ends: EOF and SIGPIPE are the kernel's business.
    pub fn pipe(self, right: Mirage) -> Pipeline {
        Pipeline::new(self, right)
    }

    /// Bootstrap several guests with this same configuration, multiplexed
    /// onto **one** hypervisor thread ([`Bootstrap::start_many`], Phase 9).
    /// `commands` is a sequence of `(cmd, args)` pairs; returns one live
    /// [`Child`] per pair, in order, each reporting its own status
    /// independently.
    pub fn start_many<I, C, A>(self, commands: I) -> Result<Vec<Child>>
    where
        I: IntoIterator<Item = (C, A)>,
        C: Into<OsString>,
        A: IntoIterator,
        A::Item: Into<OsString>,
    {
        let opts = commands
            .into_iter()
            .map(|(cmd, args)| {
                let args = args.into_iter().map(Into::into).collect();
                self.clone().into_options(cmd.into(), args)
            })
            .collect();
        Bootstrap::start_many(opts)
    }

    /// Spawn N traced guests concurrently as Tokio tasks on the current
    /// runtime ([`Bootstrap::spawn_async`], Phase M4).
    pub fn spawn_async<I, C, A>(self, commands: I) -> Result<Vec<Child>>
    where
        I: IntoIterator<Item = (C, A)>,
        C: Into<OsString>,
        A: IntoIterator,
        A::Item: Into<OsString>,
    {
        let opts = commands
            .into_iter()
            .map(|(cmd, args)| {
                let args = args.into_iter().map(Into::into).collect();
                self.clone().into_options(cmd.into(), args)
            })
            .collect();
        Bootstrap::spawn_async(opts)
    }

    /// Convenience to spawn a single guest as a Tokio task on the current
    /// runtime (Phase M4).
    pub fn spawn_async_one(
        self,
        cmd: impl Into<OsString>,
        args: impl IntoIterator<Item = impl Into<OsString>>,
    ) -> Result<Child> {
        let args = args.into_iter().map(Into::into).collect();
        let mut children = Bootstrap::spawn_async(vec![self.into_options(cmd.into(), args)])?;
        Ok(children.swap_remove(0))
    }

    /// Register an in-guest entrypoint and get a typed handle carrying this
    /// `Mirage` reference and the entry's invoke/result/error types. The
    /// entrypoint is a closure or `fn` item taking the serialized payload and
    /// returning `GuestResult<R, E>` — call this via
    /// [`register_guest_entrypoint!`](crate::register_guest_entrypoint!),
    /// which also places the entry in the `mirage_entrypoints` linker section
    /// for the child's fresh exec to find; this method records it in the
    /// instance's registry and returns the handle.
    pub fn register<E, R, Err, F>(
        &self,
        name: &'static str,
        _f: F,
    ) -> crate::GuestEntrypoint<'_, E, R, Err>
    where
        F: Fn(E) -> Result<R, Err> + Send + Sync + 'static,
    {
        self.registry.lock().unwrap().insert(name);
        crate::GuestEntrypoint {
            mirage: self,
            name,
            marker: PhantomData,
        }
    }

    /// Spawn a registered in-guest entrypoint without waiting (internal — use
    /// the [`GuestEntrypoint`](crate::GuestEntrypoint) handle from
    /// [`Self::register`]). Returns a live
    /// [`GuestTask`](crate::GuestTask) carrying the entry's result type `R`
    /// and error type `Err`, so [`GuestTask::join`](crate::GuestTask::join)
    /// needs no qualification.
    pub(crate) fn spawn_in_guest<E: GuestSerialize, R: GuestSerialize, Err: GuestSerialize>(
        self,
        name: &str,
        payload: E,
    ) -> Result<crate::GuestTask<R, Err>> {
        if !self.registry.lock().unwrap().contains(name) {
            return Err(anyhow!(
                "no in-guest entrypoint {name:?} registered on this Mirage"
            ));
        }
        let exe = env::current_exe().context("failed to locate current_exe")?;
        let opts = self.into_options(exe.clone().into_os_string(), Vec::new());
        super::guest::spawn_closure(opts, name, &payload)
    }

    /// Start `cmd` with `args` inside the virtual filesystem without waiting,
    /// returning a live [`Child`] handle to the running guest.
    ///
    /// The hypervisor runs on a background thread, so the caller can do other
    /// work (or pump the piped streams in [`Child::stdin`]/[`Child::stdout`])
    /// while the guest runs. Collect the result with [`Child::wait`] (blocking)
    /// or [`Child::exit_code`] (non-blocking probe). The duct-style name
    /// mirrors `run` as the non-blocking spawn.
    pub fn start(
        self,
        cmd: impl Into<OsString>,
        args: impl IntoIterator<Item = impl Into<OsString>>,
    ) -> Result<Child> {
        let args = args.into_iter().map(Into::into).collect();
        Bootstrap::start(self.into_options(cmd.into(), args))
    }

    /// Main contract: folds the builder with already-owned command + args,
    /// moving them in without copying.
    fn into_options(self, cmd: OsString, args: Vec<OsString>) -> BootstrapOptions {
        let clear_env = self.clear_env.unwrap_or(self.rootfs.is_some());
        let init_mode = self.init_mode.unwrap_or(self.rootfs.is_some());
        let use_root = self.root_identity.unwrap_or(self.rootfs.is_some());
        let mut identity = if use_root {
            IdentityConfig::root()
        } else {
            IdentityConfig::from_host()
        };
        if let Some(uid) = self.uid {
            identity.uid = uid;
            identity.euid = uid;
            identity.ruid = uid;
            identity.suid = uid;
        }
        if let Some(gid) = self.gid {
            identity.gid = gid;
            identity.egid = gid;
            identity.rgid = gid;
            identity.sgid = gid;
            identity.groups = vec![gid];
        }
        identity.hostname = self
            .hostname
            .unwrap_or_else(|| OsString::from(crate::config::DEFAULT_HOSTNAME));
        identity.domainname = self.domainname;
        let (mut stdin_fd, mut stdout_fd, mut stderr_fd) =
            (self.stdin_fd, self.stdout_fd, self.stderr_fd);
        if let Some(slave) = &self.console_slave
            && (stdin_fd.is_none() || stdout_fd.is_none() || stderr_fd.is_none())
        {
            let dup = unsafe { libc::fcntl(slave.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
            if dup >= 0 {
                if stdin_fd.is_none() {
                    stdin_fd = Some(dup);
                }
                if stdout_fd.is_none() {
                    stdout_fd = Some(dup);
                }
                if stderr_fd.is_none() {
                    stderr_fd = Some(dup);
                }
            }
        }
        BootstrapOptions {
            mounts: self.mounts,
            rootfs: self.rootfs,
            work_dir: self.work_dir,
            mkdir: self.mkdir,
            cmd,
            args,
            clear_env,
            env_vars: self.env_vars,
            stdin: self.stdin,
            stdout: self.stdout,
            stderr: self.stderr,
            seccomp: self.seccomp,
            init_mode,
            console_session: self.console_slave.is_some(),
            console_claim_ctty: self.console_claim_ctty,
            identity,
            stdin_fd,
            stdout_fd,
            stderr_fd,
            inherit_fds: self.inherit_fds,
            ..BootstrapOptions::default()
        }
    }
}

impl Default for Mirage {
    fn default() -> Self {
        Self::new()
    }
}

enum WorkdirProbe {
    Existing(PathBuf),
    Missing(Option<PathBuf>),
}

fn probe_workdir(vfs: &VFS, guest_dir: &Path) -> Result<WorkdirProbe> {
    match vfs.resolve(guest_dir, Intent::Read, Links::Follow, Path::new("/")) {
        Ok(res) => match res.backing {
            vfs::HostBacking::Host(p) if p.is_dir() => Ok(WorkdirProbe::Existing(p)),
            vfs::HostBacking::Host(p) if p.exists() => {
                Err(io::Error::from_raw_os_error(libc::ENOTDIR)).with_context(|| {
                    format!(
                        "Working directory '{}' resolved to '{}' which is not a directory",
                        guest_dir.display(),
                        p.display(),
                    )
                })
            }
            vfs::HostBacking::Host(p) => Ok(WorkdirProbe::Missing(Some(p))),
            vfs::HostBacking::Virtual(v)
                if v.is_dir()
                    && (guest_dir == Path::new("/")
                        || vfs.is_path_mount_point(guest_dir)
                        || !vfs.is_ancestor_of_mount(guest_dir)) =>
            {
                Ok(WorkdirProbe::Existing(PathBuf::new()))
            }
            vfs::HostBacking::Virtual(_) => Ok(WorkdirProbe::Missing(None)),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(WorkdirProbe::Missing(None)),
        Err(e) => Err(e).with_context(|| {
            format!(
                "Failed to resolve working directory '{}' through VFS",
                guest_dir.display()
            )
        }),
    }
}

fn mkdir_single_component(vfs: &VFS, guest_dir: &Path) -> Result<PathBuf> {
    let res = vfs
        .resolve(guest_dir, Intent::Mkdir, Links::Stop, Path::new("/"))
        .with_context(|| {
            format!(
                "Failed to create working directory '{}' through VFS",
                guest_dir.display()
            )
        })?;
    let host_path = res.try_host_path().with_context(|| {
        format!(
            "Failed to create working directory '{}' through VFS",
            guest_dir.display()
        )
    })?;
    let result = (|| -> io::Result<()> {
        vfs.commit(&res.mutations)?;
        if !host_path.exists() {
            fs::create_dir(host_path)?;
        }
        vfs.commit_post(&res.post_mutations)
    })();
    // `fs::create_dir` alone does not trigger cache invalidation when both
    // mutation lists are empty, so clear unconditionally before returning.
    vfs.clear_cache();
    result.with_context(|| {
        format!(
            "Failed to create working directory '{}' at '{}'",
            guest_dir.display(),
            host_path.display()
        )
    })?;
    Ok(host_path.to_path_buf())
}

/// Resolve the guest working directory to a host directory, optionally
/// creating missing components top-down through the VFS (`Intent::Mkdir`,
/// `mkdir -p` semantics) when `mkdir` is true.
///
/// Routing each component through `Intent::Mkdir` enforces read-only mount
/// checks, keeps overlay creations in the upper layer, resurrects intermediate
/// and leaf whiteouts via `post_mutations`, and materializes in-mount virtual
/// ancestors cleanly.
pub(super) fn resolve_host_workdir(
    vfs: &VFS,
    guest_workdir: &Path,
    mkdir: bool,
) -> Result<PathBuf> {
    match probe_workdir(vfs, guest_workdir)? {
        WorkdirProbe::Existing(p) => return Ok(p),
        WorkdirProbe::Missing(Some(host)) if !mkdir => {
            anyhow::bail!(
                "Working directory '{}' resolved to '{}' which does not exist on disk. \
                 Use -p/--mkdir to auto-create missing directories.",
                guest_workdir.display(),
                host.display(),
            );
        }
        WorkdirProbe::Missing(None) if !mkdir => {
            return Err(io::Error::from(io::ErrorKind::NotFound)).with_context(|| {
                format!(
                    "Failed to resolve working directory '{}' through VFS",
                    guest_workdir.display()
                )
            });
        }
        WorkdirProbe::Missing(_) => {}
    }

    let norm = vfs::normalize_path(guest_workdir);
    let base = vfs
        .find_mount(&norm)
        .map(|m| m.mount_point().to_path_buf())
        .unwrap_or_else(|| PathBuf::from("/"));

    let mut cur = base.clone();
    let mut host_path = None;
    for comp in norm
        .strip_prefix(&base)
        .unwrap_or(Path::new(""))
        .components()
    {
        let Component::Normal(seg) = comp else {
            continue;
        };
        cur.push(seg);
        host_path = Some(match probe_workdir(vfs, &cur)? {
            WorkdirProbe::Existing(p) => p,
            WorkdirProbe::Missing(_) => mkdir_single_component(vfs, &cur)?,
        });
    }

    match host_path {
        Some(p) => Ok(p),
        None => mkdir_single_component(vfs, &norm),
    }
}

/// Expands a `--rootfs` root mount into the ordered mount stack:
const MINIMAL_DEV_NODES: &[&str] = &["null", "zero", "full", "random", "urandom", "tty", "ptmx"];
const MINIMAL_DEV_SYMLINKS: &[(&str, &str)] = &[
    ("fd", "/proc/self/fd"),
    ("stdin", "/proc/self/fd/0"),
    ("stdout", "/proc/self/fd/1"),
    ("stderr", "/proc/self/fd/2"),
];

fn has_user_mount(user_mounts: &[Mount], target: &Path) -> bool {
    user_mounts
        .iter()
        .any(|m| vfs::normalize_path(m.mount_point()) == target)
}

/// Seeds the scratch `/dev` directory created by [`expand_rootfs_mounts`] with
/// mode `0o755` and the standard `/dev/{fd,stdin,stdout,stderr}` symlinks.
pub(super) fn seed_minimal_dev(vfs: &VFS) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let res = vfs
        .resolve(
            Path::new("/dev"),
            vfs::Intent::Read,
            vfs::Links::Stop,
            Path::new("/"),
        )
        .context("Failed to resolve minimal /dev scratch directory")?;
    let Some(dev_host) = res.host_path() else {
        return Ok(());
    };
    let _ = fs::set_permissions(dev_host, fs::Permissions::from_mode(0o755));
    for (name, target) in MINIMAL_DEV_SYMLINKS {
        let link_path = dev_host.join(name);
        if link_path.symlink_metadata().is_err() {
            std::os::unix::fs::symlink(target, &link_path)
                .with_context(|| format!("Failed to create minimal /dev/{name} symlink"))?;
        }
    }
    Ok(())
}

/// 1. `rootfs` (must be `Mount::Bind` or `Mount::Overlay` at `/`)
/// 2. `/proc` (`Mount::Proc` pure virtual procfs)
/// 3. `/sys:ro` (only when `sys_dir` exists on the host) and `/sys/fs/cgroup`
///    (`Mount::Cgroup2`, unless `user_mounts` overrides `/sys/fs/cgroup`)
/// 4. Minimal `/dev` (scratch `/dev` + standard char nodes + `/dev/pts` +
///    scratch `/dev/shm`, unless `user_mounts` already mounts `/dev`)
/// 5. `Mount::Scratch` at `/tmp` (unless `user_mounts` already mounts `/tmp`)
/// 6. `user_mounts` appended last so explicit overrides always win.
pub(super) fn expand_rootfs_mounts(
    rootfs: Mount,
    user_mounts: Vec<Mount>,
    sys_dir: &Path,
    dev_dir: &Path,
) -> Result<Vec<Mount>> {
    if !matches!(rootfs, Mount::Bind { .. } | Mount::Overlay { .. }) {
        bail!(
            "rootfs mount must be Bind or Overlay, got: {}",
            rootfs.to_os_string().to_string_lossy()
        );
    }
    if vfs::normalize_path(rootfs.mount_point()) != Path::new("/") {
        bail!(
            "rootfs mount point must be '/', got '{}'",
            rootfs.mount_point().display()
        );
    }

    let has_user_dev = has_user_mount(&user_mounts, Path::new("/dev"));
    let has_user_tmp = has_user_mount(&user_mounts, Path::new("/tmp"));

    let mut mounts = Vec::with_capacity(14 + user_mounts.len());
    mounts.push(rootfs);
    mounts.push(Mount::Proc {
        mount_point: PathBuf::from("/proc"),
    });
    if sys_dir.is_dir() {
        mounts.push(Mount::Identity {
            mount_point: PathBuf::from("/sys"),
            host: sys_dir.to_path_buf(),
            mode: Some(vfs::AccessMode::ReadOnly),
        });
        if !has_user_mount(&user_mounts, Path::new("/sys/fs/cgroup")) {
            mounts.push(Mount::Cgroup2 {
                mount_point: PathBuf::from("/sys/fs/cgroup"),
            });
        }
    }
    if !has_user_dev {
        mounts.push(Mount::Scratch {
            mount_point: PathBuf::from("/dev"),
        });
        for name in MINIMAL_DEV_NODES {
            let mp = PathBuf::from(format!("/dev/{name}"));
            let host_node = dev_dir.join(name);
            if !has_user_mount(&user_mounts, &mp) && host_node.exists() {
                mounts.push(Mount::Bind {
                    mount_point: mp,
                    host: host_node,
                    mode: Some(vfs::AccessMode::ReadWrite),
                });
            }
        }
        let host_pts = dev_dir.join("pts");
        if !has_user_mount(&user_mounts, Path::new("/dev/pts")) && host_pts.is_dir() {
            if dev_dir == Path::new("/dev") {
                mounts.push(Mount::Identity {
                    mount_point: PathBuf::from("/dev/pts"),
                    host: host_pts,
                    mode: Some(vfs::AccessMode::ReadWrite),
                });
            } else {
                mounts.push(Mount::Bind {
                    mount_point: PathBuf::from("/dev/pts"),
                    host: host_pts,
                    mode: Some(vfs::AccessMode::ReadWrite),
                });
            }
        }
        if !has_user_mount(&user_mounts, Path::new("/dev/shm")) {
            mounts.push(Mount::Scratch {
                mount_point: PathBuf::from("/dev/shm"),
            });
        }
    }
    if !has_user_tmp {
        mounts.push(Mount::Scratch {
            mount_point: PathBuf::from("/tmp"),
        });
    }

    mounts.extend(user_mounts);
    debug!(?mounts, "Expanded --rootfs layout macro");
    Ok(mounts)
}

#[derive(Debug, PartialEq, Eq)]
enum ResolvConfSource {
    HostFile(PathBuf),
    Ephemeral(Vec<u8>),
}

fn resolve_default_resolv_conf(
    host_resolv_path: &Path,
    fallback_nameservers: &[std::net::IpAddr],
) -> Option<ResolvConfSource> {
    if let Ok(canonical) = fs::canonicalize(host_resolv_path)
        && canonical.is_file()
        && fs::File::open(&canonical).is_ok()
    {
        return Some(ResolvConfSource::HostFile(canonical));
    }
    if !fallback_nameservers.is_empty() {
        let mut content = String::new();
        for ip in fallback_nameservers {
            content.push_str("nameserver ");
            content.push_str(&ip.to_string());
            content.push('\n');
        }
        return Some(ResolvConfSource::Ephemeral(content.into_bytes()));
    }
    None
}

#[cfg(target_os = "android")]
fn default_fallback_nameservers() -> Vec<std::net::IpAddr> {
    use std::ffi::CStr;
    use std::net::{IpAddr, Ipv4Addr};

    unsafe extern "C" {
        fn __system_property_get(
            name: *const libc::c_char,
            value: *mut libc::c_char,
        ) -> libc::c_int;
    }

    const PROP_VALUE_MAX: usize = 92;
    let mut servers = Vec::new();
    for prop in [c"net.dns1", c"net.dns2", c"net.dns3", c"net.dns4"] {
        let mut buf = [0 as libc::c_char; PROP_VALUE_MAX];
        let len = unsafe { __system_property_get(prop.as_ptr(), buf.as_mut_ptr()) };
        if len > 0
            && let Ok(val) = unsafe { CStr::from_ptr(buf.as_ptr()) }.to_str()
            && let Ok(ip) = val.trim().parse::<IpAddr>()
            && !servers.contains(&ip)
        {
            servers.push(ip);
        }
    }
    if servers.is_empty() {
        servers.push(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        servers.push(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    }
    servers
}

#[cfg(not(target_os = "android"))]
fn default_fallback_nameservers() -> Vec<std::net::IpAddr> {
    Vec::new()
}

fn build_seeded_etc_hosts(existing: Option<&str>, hostname: &str) -> Option<Vec<u8>> {
    let existing = existing.unwrap_or("");
    let mut has_localhost = false;
    let mut has_hostname = false;

    for line in existing.lines() {
        let uncommented = line.split('#').next().unwrap_or("");
        let mut tokens = uncommented.split_ascii_whitespace();
        if tokens.next().is_none() {
            continue;
        }
        for name in tokens {
            if name == "localhost" {
                has_localhost = true;
            }
            if !hostname.is_empty() && name == hostname {
                has_hostname = true;
            }
        }
    }

    let need_hostname = !hostname.is_empty() && hostname != "localhost" && !has_hostname;
    if has_localhost && !need_hostname {
        return None;
    }

    let mut out = String::from(existing);
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !has_localhost {
        out.push_str("127.0.0.1\tlocalhost\n::1\tlocalhost\n");
    }
    if need_hostname {
        out.push_str("127.0.1.1\t");
        out.push_str(hostname);
        out.push('\n');
    }
    Some(out.into_bytes())
}

const SYSTEMD_SYSTEM_DIR: &str = "/etc/systemd/system";
const AUTO_MASKED_SYSTEMD_NETWORK_UNITS: &[&str] = &[
    "/etc/systemd/system/systemd-resolved.service",
    "/etc/systemd/system/systemd-networkd.service",
];

fn seed_rootfs_network_files(
    vfs: &mut VFS,
    user_mounted_resolv: bool,
    user_mounted_hosts: bool,
    hostname: &OsStr,
    host_cwd: &Path,
) -> Result<bool> {
    if !vfs.is_dir_path(Path::new("/etc"), Path::new("/")) {
        return Ok(false);
    }

    let mut seeded_resolv = false;
    if !user_mounted_resolv {
        match resolve_default_resolv_conf(
            Path::new("/etc/resolv.conf"),
            &default_fallback_nameservers(),
        ) {
            Some(ResolvConfSource::HostFile(canonical)) => {
                let resolv_mount = VFS::make_file_bind_mount(
                    PathBuf::from("/etc/resolv.conf"),
                    canonical,
                    vfs::AccessMode::ReadOnly,
                    host_cwd,
                )?;
                vfs.push_prepared_mount(resolv_mount);
                seeded_resolv = true;
            }
            Some(ResolvConfSource::Ephemeral(bytes)) => {
                let resolv_mount = VFS::make_ephemeral_file_bind_mount(
                    PathBuf::from("/etc/resolv.conf"),
                    &bytes,
                    vfs::AccessMode::ReadWrite,
                    host_cwd,
                )?;
                vfs.push_prepared_mount(resolv_mount);
                seeded_resolv = true;
            }
            None => {}
        }
    }

    if !user_mounted_hosts {
        let existing = vfs
            .resolve(
                Path::new("/etc/hosts"),
                Intent::Read,
                Links::Follow,
                Path::new("/"),
            )
            .ok()
            .and_then(|r| r.try_into_host_path().ok())
            .filter(|host| host.is_file())
            .and_then(|host| fs::read_to_string(host).ok());
        let hostname_str = hostname.to_str().unwrap_or("");
        if let Some(bytes) = build_seeded_etc_hosts(existing.as_deref(), hostname_str) {
            let hosts_mount = VFS::make_ephemeral_file_bind_mount(
                PathBuf::from("/etc/hosts"),
                &bytes,
                vfs::AccessMode::ReadWrite,
                host_cwd,
            )?;
            vfs.push_prepared_mount(hosts_mount);
        }
    }

    Ok(seeded_resolv)
}

/// Masks `systemd-resolved.service` and `systemd-networkd.service` via empty
/// read-only ephemeral unit files (which systemd treats as `masked`) when
/// running unprivileged and `/etc/resolv.conf` was auto-seeded.
fn mask_unprivileged_systemd_network_units(
    vfs: &mut VFS,
    user_mounted_units: &[bool],
    is_unprivileged: bool,
    seeded_resolv_conf: bool,
    host_cwd: &Path,
) -> Result<()> {
    if !is_unprivileged || !seeded_resolv_conf {
        return Ok(());
    }
    if !vfs.is_dir_path(Path::new(SYSTEMD_SYSTEM_DIR), Path::new("/")) {
        return Ok(());
    }
    for (unit_path, &user_mounted) in AUTO_MASKED_SYSTEMD_NETWORK_UNITS
        .iter()
        .zip(user_mounted_units)
    {
        if user_mounted {
            continue;
        }
        let mask_mount = VFS::make_ephemeral_file_bind_mount(
            PathBuf::from(unit_path),
            b"",
            vfs::AccessMode::ReadOnly,
            host_cwd,
        )?;
        vfs.push_prepared_mount(mask_mount);
    }
    Ok(())
}

/// Seeds `container=mirage` in PID 1's environment during `--boot` unless the
/// caller already passed `container` or `container=...`.
///
/// `container=mirage` is recognized by systemd as
/// `VIRTUALIZATION_CONTAINER_OTHER` without triggering Incus/LinuxContainers.org
/// `lxc` generator workarounds (allowing systemd's native mount-namespace
/// sandboxing to run on Mirage's virtual `CLONE_NEWNS`/`CLONE_NEWUTS`), and is
/// ignored harmlessly by BusyBox `init`, `runit`, and SysVinit. Callers can
/// still override it via `-e container=...` / [`Mirage::env`].
fn seed_boot_container_env(env_vars: &mut Vec<OsString>) {
    let already_set = env_vars.iter().any(|entry| {
        let bytes = entry.as_bytes();
        bytes == b"container" || bytes.starts_with(b"container=")
    });
    if !already_set {
        env_vars.push(OsString::from("container=mirage"));
    }
}

/// Returns the first init candidate present in `vfs`, falling back to
/// `/sbin/init` so normal resolution reports a clear error if none exist.
fn resolve_boot_init_cmd(vfs: &VFS) -> OsString {
    const CANDIDATES: &[&str] = &[
        "/sbin/init",
        "/usr/sbin/init",
        "/lib/systemd/systemd",
        "/usr/lib/systemd/systemd",
    ];
    for candidate in CANDIDATES {
        if let Ok(resolved) = vfs.resolve(
            Path::new(candidate),
            Intent::Read,
            Links::Follow,
            Path::new("/"),
        ) && let Ok(host) = resolved.try_into_host_path()
            && host.is_file()
        {
            return OsString::from(*candidate);
        }
    }
    OsString::from("/sbin/init")
}

fn build_vfs_and_workdir(
    rootfs: Option<Mount>,
    mounts: Vec<Mount>,
    work_dir: Option<OsString>,
    stats: Shared<ProgramStats>,
    host_cwd: &Path,
    mkdir: bool,
) -> Result<(VFS, Option<OsString>)> {
    let seed_dev = rootfs.is_some() && !has_user_mount(&mounts, Path::new("/dev"));
    let (effective_mounts, effective_work_dir) = if let Some(root) = rootfs {
        let expanded = expand_rootfs_mounts(root, mounts, Path::new("/sys"), Path::new("/dev"))?;
        (expanded, work_dir.or_else(|| Some(OsString::from("/"))))
    } else {
        (mounts, work_dir)
    };

    let vfs = VFS::from_mounts(effective_mounts, stats, host_cwd, mkdir)
        .context("Failed to build VFS mount stack")?;
    if seed_dev {
        seed_minimal_dev(&vfs)?;
    }
    Ok((vfs, effective_work_dir))
}

struct ResolvedRootCommand {
    host_cmd: OsString,
    argv: Vec<OsString>,
    guest_exe_path: PathBuf,
    guest_comm: Option<Vec<u8>>,
    guest_cmdline: Option<Vec<u8>>,
}

impl Bootstrap {
    /// Run a traced program to completion and return its exit status.
    ///
    /// Convenience wrapper over [`Bootstrap::start`] + [`Child::wait`]
    /// that hides the Init/ForkChild/ForkParent/Handover state machine. The
    /// lower-level entry point for embedders that need `BootstrapOptions`
    /// directly: describe mounts + command, get back an
    /// [`std::process::ExitStatus`]. Most embedders should prefer
    /// [`Mirage::run`].
    pub fn run(opts: BootstrapOptions) -> Result<std::process::ExitStatus> {
        Self::start(opts)?.wait()
    }

    /// Run a single guest to completion behind a `Future` (Phase 11). The
    /// bootstrap and the tracer loop run on the calling (executor) thread —
    /// the future blocks it until the guest exits (it completes in a single
    /// `poll`), so it is safe on any executor. A single root uses the plain
    /// blocking wait4 loop (no SIGCHLD handler — the lowest per-stop
    /// wakeup); a reactor that wants fd-driven multiplexing should use
    /// [`Hypervisor::pump`](crate::Hypervisor::pump) via
    /// [`Bootstrap::start_many`](crate::Bootstrap::start_many).
    pub async fn run_async(opts: BootstrapOptions) -> Result<std::process::ExitStatus> {
        let init = match Self::new(opts)? {
            Bootstrap::Init(init) => init,
            _ => unreachable!("Bootstrap::new must produce Bootstrap::Init"),
        };
        let handover = match init.dispatch()? {
            Bootstrap::Handover(handover) => *handover,
            _ => unreachable!("Bootstrap::dispatch must produce Handover"),
        };
        let BootstrapHandover {
            vfs,
            stats,
            root_thread,
            seccomp,
            identity,
            parent_pipes,
        } = handover;
        // Hold the parent-held pipe ends open for the guest's lifetime (the
        // `Child` handle normally owns them).
        let _pipes = parent_pipes;
        // A single root without serviced pipes needs no event loop: the plain
        // blocking loop (no SIGCHLD handler) is the **wait4** path — the
        // lowest per-stop wakeup. Installing the pump's handler would poison
        // it (a handler + a spawned thread's wait4 breaks the ptrace-stop
        // wakeup on some kernels). The pump stays for multiplexed loops and
        // reactor-driven `pump(ZERO)`.
        let mut hypervisor = Hypervisor::new_many(
            vec![RootInput {
                pid: root_thread.pid,
                vfs,
                stats,
                root_thread,
                seccomp,
                identity,
            }],
            None,
            None,
            false,
        );
        let mut statuses = hypervisor.run_async().await?;
        Ok(statuses
            .pop()
            .unwrap_or_else(|| std::process::ExitStatus::from_raw(0)))
    }

    /// Run a traced program to completion, returning its captured piped
    /// stdout/stderr plus exit status.
    ///
    /// Lower-level counterpart of [`Mirage::output`] for embedders that use
    /// `BootstrapOptions` directly: unlike the builder sugar it does **not**
    /// force `Piped` — the caller must set `opts.stdout`/`opts.stderr` to
    /// `Stdio::Piped` themselves, and [`Child::output`] fails fast otherwise.
    pub fn output(opts: BootstrapOptions) -> Result<Output> {
        Self::start(opts)?.output()
    }

    /// Bootstrap a traced program and start its hypervisor on a background
    /// thread, returning a live [`Child`] handle without blocking on the
    /// guest's exit.
    ///
    /// The lower-level counterpart of [`Mirage::start`]: `Bootstrap::new` →
    /// spawn the hypervisor thread, which runs the remaining `dispatch`
    /// (posix_spawn → seize → execve stop → handover) itself — the ptrace
    /// relationship is bound to the seizing thread, so the whole bootstrap
    /// must happen on the tracing thread, not the caller's. The parent-held
    /// ends of any `Stdio::Piped` streams move into the returned handle, so
    /// the caller can read/write guest output and input while the guest runs.
    /// See [`Child::wait`] and [`Child::exit_code`] for how to collect the
    /// exit status.
    pub fn start(opts: BootstrapOptions) -> Result<Child> {
        let init = match Self::new(opts)? {
            Bootstrap::Init(init) => init,
            _ => unreachable!("Bootstrap::new must produce Bootstrap::Init"),
        };
        Child::spawn(init)
    }

    /// Bootstrap several guests and multiplex them onto **one** hypervisor
    /// thread (Phase 9): a `poll(2)` loop — woken by a process-global SIGCHLD
    /// self-pipe handler (installed only when the embedder has no custom
    /// handler; a plain waitpid loop is the fallback) — services every
    /// guest's ptrace stops and any pipe streams registered by
    /// [`Child::stream_output`](crate::Child::stream_output) /
    /// [`Child::stream_lines`](crate::Child::stream_lines), no thread per
    /// guest. Thread-per-guest [`Bootstrap::start`] remains the default for
    /// single children.
    ///
    /// All guests are bootstrapped (posix_spawn + seize + execve-stop) before
    /// any of them starts running; a bootstrap failure kills the already
    /// bootstrapped guests and fails the whole batch. Each returned [`Child`]
    /// reports its own status independently (per-child result channels), so
    /// waiting one child never blocks on the others. Dropping children does
    /// not kill their guests.
    pub fn start_many(opts: Vec<BootstrapOptions>) -> Result<Vec<Child>> {
        let n = opts.len();
        if n == 0 {
            return Ok(Vec::new());
        }

        // Loop control: children enqueue WatchPipe requests and poke a wakeup
        // pipe so the hypervisor's poll(2) set returns to drain the queue.
        let (control, ctrl_queue, wake_read) = LoopControl::channel()
            .map_err(|e| anyhow!("pipe2 for the loop control failed: {e}"))?;

        let (pipes_txs, pipes_rxs): (Vec<_>, Vec<_>) = (0..n).map(|_| mpsc::channel()).unzip();
        let (result_txs, result_rxs): (Vec<_>, Vec<_>) = (0..n).map(|_| mpsc::channel()).unzip();

        let thread = std::thread::Builder::new()
            .name("mirage-hypervisor-many".to_string())
            .spawn(move || {
                // Bootstrap every guest on this thread (ptrace binds to the
                // seizing thread — the same thread drives the whole loop).
                let mut root_inputs = Vec::with_capacity(n);
                for (i, opt) in opts.into_iter().enumerate() {
                    let result = (|| -> Result<BootstrapHandover> {
                        let init = match Self::new(opt)? {
                            Bootstrap::Init(init) => init,
                            _ => unreachable!("Bootstrap::new must produce Bootstrap::Init"),
                        };
                        match init.dispatch()? {
                            Bootstrap::Handover(h) => Ok(*h),
                            _ => unreachable!("Bootstrap::dispatch must produce Handover"),
                        }
                    })();
                    match result {
                        Ok(h) => {
                            let _ = pipes_txs[i].send(Ok(h.parent_pipes));
                            root_inputs.push(RootInput {
                                pid: h.root_thread.pid,
                                vfs: h.vfs,
                                stats: h.stats,
                                root_thread: h.root_thread,
                                seccomp: h.seccomp,
                                identity: h.identity,
                            });
                        }
                        Err(e) => {
                            // Kill the already-bootstrapped guests (they are
                            // ptrace-stopped at the execve barrier) so nothing
                            // lingers, then fail the whole batch.
                            warn!(index = i, error = ?e, "start_many bootstrap failed; killing bootstrapped guests");
                            for input in &root_inputs {
                                let pid = input.root_thread.pid;
                                let _ = ptrace::cont(pid, SIGKILL);
                                let _ = waitpid(pid, None);
                            }
                            for tx in &pipes_txs {
                                let _ = tx.send(Err(anyhow!(e.to_string())));
                            }
                            return;
                        }
                    }
                }
                let mut hypervisor =
                    Hypervisor::new_many(root_inputs, Some(ctrl_queue), Some(wake_read), false);
                let statuses = hypervisor.run_many();
                for (i, tx) in result_txs.into_iter().enumerate() {
                    let _ = tx.send(match &statuses {
                        Ok(ss) => Ok(ss[i]),
                        Err(e) => Err(anyhow!(e.to_string())),
                    });
                }
            })
            .context("failed to spawn the multiplexed hypervisor thread")?;

        let mut children = Vec::with_capacity(n);
        for (pipes_rx, result_rx) in pipes_rxs.into_iter().zip(result_rxs) {
            let parent_pipes = match pipes_rx.recv() {
                Ok(Ok(pipes)) => pipes,
                Ok(Err(e)) => {
                    let _ = thread.join();
                    return Err(e);
                }
                Err(_) => {
                    let _ = thread.join();
                    return Err(anyhow!("hypervisor thread terminated during bootstrap"));
                }
            };
            let ParentPipes {
                stdin,
                stdout,
                stderr,
            } = parent_pipes;
            children.push(Child {
                // No per-child thread to join: the shared hypervisor thread
                // exits on its own once every guest is done, and each child's
                // status arrives on its own channel.
                thread: None,
                result_rx,
                cached_result: None,
                stdin,
                stdout,
                stderr,
                loop_tx: Some(control.fork()?),
            });
        }
        Ok(children)
    }

    /// Spawn N traced guests concurrently as Tokio tasks on the current
    /// Tokio runtime ([`Mirage::spawn_async`], Phase M4).
    ///
    /// Each guest runs its own [`Hypervisor`] wired to Tokio's reactor,
    /// swept on wakeup by the process-global SIGCHLD self-pipe. Returns one
    /// live [`Child`] per guest immediately; each child reports its status
    /// independently over its own channel without blocking others.
    pub fn spawn_async(opts: Vec<BootstrapOptions>) -> Result<Vec<Child>> {
        let n = opts.len();
        if n == 0 {
            return Ok(Vec::new());
        }

        let mut inits = Vec::with_capacity(n);
        for opt in opts {
            let init = match Self::new(opt)? {
                Bootstrap::Init(init) => init,
                _ => unreachable!("Bootstrap::new must produce Bootstrap::Init"),
            };
            inits.push(init);
        }

        let (pipes_txs, pipes_rxs): (Vec<_>, Vec<_>) = (0..n).map(|_| mpsc::channel()).unzip();
        let (result_txs, result_rxs): (Vec<_>, Vec<_>) = (0..n).map(|_| mpsc::channel()).unzip();
        let mut controls = Vec::with_capacity(n);

        for (i, init) in inits.into_iter().enumerate() {
            let (control, ctrl_queue, ctrl_wake) = LoopControl::channel()
                .map_err(|e| anyhow!("pipe2 for loop control failed: {e}"))?;
            controls.push(control);

            let pipes_tx = pipes_txs[i].clone();
            let result_tx = result_txs[i].clone();

            std::thread::Builder::new()
                .name(format!("mirage-worker-{}", i))
                .spawn(move || {
                    let rt = match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(rt) => rt,
                        Err(e) => {
                            let msg = e.to_string();
                            let _ = pipes_tx.send(Err(anyhow!(msg.clone())));
                            let _ = result_tx.send(Err(anyhow!(msg)));
                            return;
                        }
                    };

                    rt.block_on(async move {
                        let handover = match init.dispatch() {
                            Ok(Bootstrap::Handover(h)) => *h,
                            Ok(_) => unreachable!("dispatch must produce Handover"),
                            Err(e) => {
                                let _ = pipes_tx.send(Err(anyhow!(e.to_string())));
                                let _ = result_tx.send(Err(anyhow!(e.to_string())));
                                return;
                            }
                        };

                        let BootstrapHandover {
                            vfs,
                            stats,
                            root_thread,
                            seccomp,
                            identity,
                            parent_pipes,
                        } = handover;

                        let _ = pipes_tx.send(Ok(parent_pipes));

                        let mut hypervisor = Hypervisor::new_many(
                            vec![RootInput {
                                pid: root_thread.pid,
                                vfs,
                                stats,
                                root_thread,
                                seccomp,
                                identity,
                            }],
                            Some(ctrl_queue),
                            Some(ctrl_wake),
                            true,
                        );

                        let res = hypervisor.run_async().await;
                        let status_res = res.map(|mut v| {
                            v.pop()
                                .unwrap_or_else(|| std::process::ExitStatus::from_raw(0))
                        });
                        let _ = result_tx.send(status_res);
                    });
                })
                .context("failed to spawn worker thread")?;
        }

        let mut children = Vec::with_capacity(n);
        for (pipes_rx, result_rx) in pipes_rxs.into_iter().zip(result_rxs) {
            let parent_pipes = match pipes_rx.recv() {
                Ok(Ok(pipes)) => pipes,
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(anyhow!("hypervisor task terminated during bootstrap")),
            };
            let ParentPipes {
                stdin,
                stdout,
                stderr,
            } = parent_pipes;

            let control = controls.remove(0);
            children.push(Child {
                thread: None,
                result_rx,
                cached_result: None,
                stdin,
                stdout,
                stderr,
                loop_tx: Some(control),
            });
        }

        Ok(children)
    }

    /// Resolve the guest working directory from CLI args + host CWD + VFS.
    ///
    /// Algorithm:
    /// 1. Walk mounts (latest first takes precedence over depth) to find the one whose host path is
    ///    a prefix of the host CWD.
    /// 2. Compute snapped CWD = mount.guest + suffix (remaining host path after the matching host
    ///    prefix).
    /// 3. If orphaned (no mount covers host CWD): snap to guest root if `/` is overmounted,
    ///    otherwise use host CWD as-is.
    /// 4. If a `work_dir_arg` is given, join it to the snapped CWD.
    pub fn new(opts: BootstrapOptions) -> Result<Self> {
        let BootstrapOptions {
            mounts,
            rootfs,
            stats,
            host_cwd,
            host_env,
            work_dir,
            mkdir,
            cmd,
            args,
            clear_env,
            mut env_vars,
            stdin,
            stdout,
            stderr,
            seccomp,
            init_mode,
            boot,
            console_session,
            console_claim_ctty,
            identity,
            stdin_fd,
            stdout_fd,
            stderr_fd,
            inherit_fds,
        } = opts;
        Self::validate_identity_names(&identity)?;

        let has_rootfs = rootfs.is_some();
        let user_mounted_etc_hostname = has_user_mount(&mounts, Path::new("/etc/hostname"));
        let user_mounted_etc_resolv = has_user_mount(&mounts, Path::new("/etc/resolv.conf"));
        let user_mounted_etc_hosts = has_user_mount(&mounts, Path::new("/etc/hosts"));
        let user_mounted_network_units: [bool; AUTO_MASKED_SYSTEMD_NETWORK_UNITS.len()] =
            std::array::from_fn(|i| {
                has_user_mount(&mounts, Path::new(AUTO_MASKED_SYSTEMD_NETWORK_UNITS[i]))
            });

        // Construct the VFS from the caller's mount list (expanding `--rootfs`
        // macro mounts first when configured). Relative host paths are resolved
        // against the host CWD, and missing host directories are optionally
        // created (`mkdir`).
        let (mut vfs, work_dir) =
            build_vfs_and_workdir(rootfs, mounts, work_dir, stats.clone(), &host_cwd, mkdir)?;

        if has_rootfs {
            let seeded_resolv = seed_rootfs_network_files(
                &mut vfs,
                user_mounted_etc_resolv,
                user_mounted_etc_hosts,
                &identity.hostname,
                &host_cwd,
            )?;
            let is_unprivileged = unsafe { libc::geteuid() != 0 };
            mask_unprivileged_systemd_network_units(
                &mut vfs,
                &user_mounted_network_units,
                is_unprivileged,
                seeded_resolv,
                &host_cwd,
            )?;
        }

        let cmd = if boot {
            seed_boot_container_env(&mut env_vars);
            if !user_mounted_etc_hostname
                && !identity.hostname.is_empty()
                && vfs.is_dir_path(Path::new("/etc"), Path::new("/"))
            {
                let mut content = identity.hostname.as_bytes().to_vec();
                content.push(b'\n');
                let etc_hostname = VFS::make_ephemeral_file_bind_mount(
                    PathBuf::from("/etc/hostname"),
                    &content,
                    vfs::AccessMode::ReadWrite,
                    &host_cwd,
                )?;
                vfs.push_prepared_mount(etc_hostname);
            }
            if cmd.is_empty() {
                resolve_boot_init_cmd(&vfs)
            } else {
                cmd
            }
        } else {
            cmd
        };

        let (cmd, argv, envp) = Self::build_execv_arguments(
            cmd,
            args,
            clear_env,
            env_vars,
            host_env,
            &identity.hostname,
        )?;

        // Resolve the guest workdir from args + host CWD + VFS. This is
        // bootstrap-only backwards mapping (the host CWD predates mirage).
        let guest_workdir = vfs::resolve_guest_workdir(&vfs, &host_cwd, work_dir.as_deref());

        // Resolve guest workdir → host path. Create through VFS (`Intent::Mkdir`) if --mkdir.
        let host_workdir = resolve_host_workdir(&vfs, &guest_workdir, mkdir)?;

        let ResolvedRootCommand {
            host_cmd,
            argv,
            guest_exe_path,
            guest_comm,
            guest_cmdline,
        } = Self::resolve_root_command(&vfs, &guest_workdir, cmd, argv)?;

        let console_mode = if !console_session {
            ConsoleSessionMode::Inherit
        } else if console_claim_ctty.unwrap_or(!is_init_command(guest_comm.as_deref())) {
            ConsoleSessionMode::ControllingTty
        } else {
            ConsoleSessionMode::DetachedSession
        };

        Ok(Bootstrap::Init(BootstrapInit {
            vfs: Shared::new(vfs),
            stats,
            host_workdir,
            guest_workdir,
            guest_exe_path,
            guest_comm,
            guest_cmdline,
            host_cmd,
            argv,
            envp,
            stdin,
            stdout,
            stderr,
            identity,
            seccomp,
            init_mode,
            console_mode,
            stdin_fd,
            stdout_fd,
            stderr_fd,
            closure: None,
            inherit_fds,
        }))
    }

    /// Resolve the root command through the VFS: follow `#!` shebangs
    /// iteratively (up to 40 hops) so root script commands use virtualized
    /// interpreters, then check `PT_INTERP` and rewrite through a virtualized
    /// dynamic linker (with `--argv0` preservation when supported) if needed.
    fn resolve_root_command(
        vfs: &VFS,
        guest_workdir: &Path,
        mut cmd: OsString,
        mut argv: Vec<OsString>,
    ) -> Result<ResolvedRootCommand> {
        const MAX_SHEBANG_HOPS: usize = 40;
        let guest_comm = Path::new(&cmd).file_name().map(|s| s.as_bytes().to_vec());

        for _ in 0..MAX_SHEBANG_HOPS {
            let resolved_bin = vfs
                .resolve(Path::new(&cmd), Intent::Read, Links::Follow, guest_workdir)
                .with_context(|| format!("Failed to resolve command {:?}", cmd))?;
            let host_bin_path = resolved_bin
                .try_host_path_or(libc::EACCES)
                .with_context(|| format!("Command {:?} has no host backing", cmd))?;

            if let Ok(file) = fs::File::open(host_bin_path)
                && let Some(shebang) = read_script_interpreter(file)?
                && let Some((interp_path, interp_arg)) = parse_shebang_line(&shebang)
            {
                interp_path.try_to_crope().nix()?;
                if let Some(ref arg) = interp_arg {
                    arg.try_to_crope().nix()?;
                }
                let mut new_argv = Vec::with_capacity(argv.len() + 2);
                new_argv.push(interp_path.clone());
                if let Some(arg) = interp_arg {
                    new_argv.push(arg);
                }
                new_argv.push(cmd);
                new_argv.extend(argv.into_iter().skip(1));
                cmd = interp_path;
                argv = new_argv;
                continue;
            }

            let guest_exe_path = resolved_bin.guest_path.clone();
            let guest_cmdline = Some(super::pid_map::encode_cmdline(&argv));

            // If the binary has a PT_INTERP that lives inside a mount
            // (e.g. musl ld inside an Alpine rootfs), we must execve the
            // interpreter directly — the kernel resolves the interpreter
            // path before ptrace can virtualize it.
            if let Some(interp_guest) = read_elf_interp(host_bin_path)? {
                let resolved_interp = vfs
                    .resolve(
                        Path::new(&interp_guest),
                        Intent::Read,
                        Links::Follow,
                        guest_workdir,
                    )
                    .with_context(|| {
                        format!(
                            "Failed to resolve ELF interpreter {:?} for {:?}",
                            interp_guest, cmd
                        )
                    })?;
                if resolved_interp.is_mount_transformed {
                    let host_interp = resolved_interp
                        .try_host_path_or(libc::EACCES)
                        .with_context(|| {
                            format!(
                                "ELF interpreter {:?} for {:?} has no host backing",
                                interp_guest, cmd
                            )
                        })?;
                    info!(
                        guest_interp = ?interp_guest,
                        host_interp = %host_interp.display(),
                        "PT_INTERP is virtualized, bootstrapping via loader"
                    );
                    host_interp.try_to_crope().nix()?;
                    interp_guest.try_to_crope().nix()?;
                    let orig_argv0 = argv.first().cloned();
                    let use_argv0 = orig_argv0.is_some() && loader_supports_argv0(host_interp);
                    let mut new_argv =
                        Vec::with_capacity(argv.len() + if use_argv0 { 3 } else { 1 });
                    new_argv.push(interp_guest);
                    if let Some(a0) = orig_argv0.filter(|_| use_argv0) {
                        new_argv.push(OsString::from("--argv0"));
                        new_argv.push(a0);
                        new_argv.push(guest_exe_path.clone().into_os_string());
                    } else {
                        new_argv.push(cmd);
                    }
                    new_argv.extend(argv.into_iter().skip(1));
                    return Ok(ResolvedRootCommand {
                        host_cmd: host_interp.to_path_buf().into_os_string(),
                        argv: new_argv,
                        guest_exe_path,
                        guest_comm,
                        guest_cmdline,
                    });
                }
            }

            host_bin_path.try_to_crope().nix()?;
            return Ok(ResolvedRootCommand {
                host_cmd: host_bin_path.to_path_buf().into_os_string(),
                argv,
                guest_exe_path,
                guest_comm,
                guest_cmdline,
            });
        }

        bail!(
            "Too many levels of script interpreters (>{MAX_SHEBANG_HOPS}) while resolving {:?}",
            cmd
        )
    }

    pub fn dispatch(self) -> Result<Self> {
        match self {
            Bootstrap::Init(i) => i.dispatch(),
            Bootstrap::ForkChild(c) => c.dispatch(),
            Bootstrap::ForkParent(p) => p.dispatch().map(|h| Bootstrap::Handover(Box::new(h))),
            res @ Bootstrap::Handover(_) => Ok(res),
        }
    }

    /// Reject virtual UTS names that contain interior NUL bytes or cannot fit a
    /// `utsname` field.
    ///
    /// The CLI parser and `Mirage` setters enforce these at their own
    /// boundaries, but callers constructing `BootstrapOptions` directly bypass
    /// both, so validate again where the values become tracer state.
    fn validate_identity_names(identity: &IdentityConfig) -> Result<()> {
        crate::config::validate_uts_name(&identity.hostname)
            .map_err(|e| anyhow!("invalid virtual hostname: {e}"))?;
        if let Some(domainname) = &identity.domainname {
            crate::config::validate_uts_name(domainname)
                .map_err(|e| anyhow!("invalid virtual domainname: {e}"))?;
        }
        Ok(())
    }

    /// Build the guest's `argv`/`envp`.
    ///
    /// `hostname` is the virtual host name: it always seeds `$HOSTNAME` (never
    /// the host's value, even when inheriting the host environment), so the
    /// environment agrees with `uname -n`.
    fn build_execv_arguments(
        cmd: OsString,
        args: Vec<OsString>,
        clear_env: bool,
        env_vars: Vec<OsString>,
        host_env: HashMap<OsString, OsString>,
        hostname: &OsStr,
    ) -> Result<(OsString, Vec<OsString>, Vec<EnvEntry>)> {
        cmd.try_to_crope().nix()?;
        for arg in &args {
            arg.try_to_crope().nix()?;
        }

        let mut full_argv = Vec::with_capacity(1 + args.len());
        full_argv.push(cmd.clone());
        full_argv.extend(args);

        let mut env_map: HashMap<OsString, OsString> = if clear_env {
            let mut defaults = HashMap::with_capacity(8);
            defaults.insert(
                OsStr::new("PATH").to_os_string(),
                OsStr::new("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
                    .to_os_string(),
            );
            defaults
        } else {
            host_env.clone()
        };

        // `$HOSTNAME` is the virtual host name, never the host's: it must
        // agree with `uname -n`, even when inheriting the host environment.
        // An explicit `-e HOSTNAME=...` below still wins.
        env_map.insert(
            OsStr::new("HOSTNAME").to_os_string(),
            hostname.to_os_string(),
        );

        for entry in &env_vars {
            let bytes = entry.as_bytes();
            if let Some(pos) = bytes.iter().position(|&b| b == b'=') {
                let key = OsStr::from_bytes(&bytes[..pos]).to_os_string();
                let value = OsStr::from_bytes(&bytes[pos + 1..]).to_os_string();
                env_map.insert(key, value);
            } else if let Some(value) = host_env.get(entry) {
                env_map.insert(entry.clone(), value.clone());
            }
        }

        let mut envp = Vec::with_capacity(env_map.len());
        for (k, v) in env_map {
            let parts: [&[u8]; 3] = [k.as_bytes(), b"=", v.as_bytes()];
            CRope::try_from_chunks(&parts).nix()?;
            envp.push((k, v));
        }

        Ok((cmd, full_argv, envp))
    }
}

#[allow(clippy::too_many_arguments)]
fn serialize_trampoline_payload(
    write_error_fd: libc::c_int,
    sync_pipe_read: libc::c_int,
    seccomp: bool,
    init_mode: bool,
    console_mode: ConsoleSessionMode,
    host_workdir: &Path,
    host_cmd: &OsStr,
    argv: &[OsString],
    envp: &[EnvEntry],
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&write_error_fd.to_le_bytes());
    buf.extend_from_slice(&sync_pipe_read.to_le_bytes());
    buf.push(seccomp as u8);
    buf.push(init_mode as u8);
    buf.push(console_mode as u8);

    let workdir_bytes = host_workdir.as_os_str().as_bytes();
    buf.extend_from_slice(&(workdir_bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(workdir_bytes);

    let cmd_crope = host_cmd
        .try_to_crope()
        .expect("host_cmd validated in Bootstrap::new");
    buf.extend_from_slice(&(cmd_crope.len() as u32).to_le_bytes());
    for chunk in cmd_crope.chunks() {
        buf.extend_from_slice(chunk);
    }

    buf.extend_from_slice(&(argv.len() as u32).to_le_bytes());
    for arg in argv {
        let arg_crope = arg
            .try_to_crope()
            .expect("argv validated in build_execv_arguments");
        buf.extend_from_slice(&(arg_crope.len() as u32).to_le_bytes());
        for chunk in arg_crope.chunks() {
            buf.extend_from_slice(chunk);
        }
    }

    buf.extend_from_slice(&(envp.len() as u32).to_le_bytes());
    for (k, v) in envp {
        let parts: [&[u8]; 3] = [k.as_bytes(), b"=", v.as_bytes()];
        let entry =
            CRope::try_from_chunks(&parts).expect("envp validated in build_execv_arguments");
        buf.extend_from_slice(&(entry.len() as u32).to_le_bytes());
        for chunk in entry.chunks() {
            buf.extend_from_slice(chunk);
        }
    }

    buf
}

struct TrampolinePayload {
    write_error_fd: libc::c_int,
    sync_pipe_read: libc::c_int,
    host_workdir: PathBuf,
    host_cmd: CString,
    argv: Vec<CString>,
    envp: Vec<CString>,
    seccomp: bool,
    init_mode: bool,
    console_mode: ConsoleSessionMode,
}

impl TrampolinePayload {
    fn read_from_fd(fd: libc::c_int) -> Result<Self> {
        let mut data = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = unsafe { libc::read(fd, chunk.as_mut_ptr() as *mut _, chunk.len()) };
            if n > 0 {
                data.extend_from_slice(&chunk[..n as usize]);
            } else if n == 0 {
                break;
            } else {
                let err = Errno::last();
                if err == Errno::EINTR {
                    continue;
                }
                anyhow::bail!("Read payload failed: {}", err);
            }
        }

        let mut cursor = 0;
        let read_u32 = |c: &mut usize| -> Result<u32> {
            if *c + 4 > data.len() {
                anyhow::bail!("Buffer underflow");
            }
            let val = u32::from_le_bytes(data[*c..*c + 4].try_into()?);
            *c += 4;
            Ok(val)
        };
        let read_i32 = |c: &mut usize| -> Result<i32> {
            if *c + 4 > data.len() {
                anyhow::bail!("Buffer underflow");
            }
            let val = i32::from_le_bytes(data[*c..*c + 4].try_into()?);
            *c += 4;
            Ok(val)
        };
        let read_u8 = |c: &mut usize| -> Result<u8> {
            if *c + 1 > data.len() {
                anyhow::bail!("Buffer underflow");
            }
            let val = data[*c];
            *c += 1;
            Ok(val)
        };

        let write_error_fd = read_i32(&mut cursor)?;
        let sync_pipe_read = read_i32(&mut cursor)?;
        let seccomp = read_u8(&mut cursor)? != 0;
        let init_mode = read_u8(&mut cursor)? != 0;
        let console_mode = ConsoleSessionMode::from_u8(read_u8(&mut cursor)?);

        let workdir_len = read_u32(&mut cursor)? as usize;
        if cursor + workdir_len > data.len() {
            anyhow::bail!("Buffer underflow workdir");
        }
        let host_workdir = PathBuf::from(OsStr::from_bytes(&data[cursor..cursor + workdir_len]));
        cursor += workdir_len;

        let cmd_len = read_u32(&mut cursor)? as usize;
        if cursor + cmd_len > data.len() {
            anyhow::bail!("Buffer underflow cmd");
        }
        let host_cmd = CString::from_vec_with_nul(data[cursor..cursor + cmd_len].to_vec())?;
        cursor += cmd_len;

        let argv_count = read_u32(&mut cursor)? as usize;
        let mut argv = Vec::with_capacity(argv_count);
        for _ in 0..argv_count {
            let arg_len = read_u32(&mut cursor)? as usize;
            if cursor + arg_len > data.len() {
                anyhow::bail!("Buffer underflow argv");
            }
            let cstr = CString::from_vec_with_nul(data[cursor..cursor + arg_len].to_vec())?;
            cursor += arg_len;
            argv.push(cstr);
        }

        let envp_count = read_u32(&mut cursor)? as usize;
        let mut envp = Vec::with_capacity(envp_count);
        for _ in 0..envp_count {
            let env_len = read_u32(&mut cursor)? as usize;
            if cursor + env_len > data.len() {
                anyhow::bail!("Buffer underflow envp");
            }
            let cstr = CString::from_vec_with_nul(data[cursor..cursor + env_len].to_vec())?;
            cursor += env_len;
            envp.push(cstr);
        }

        Ok(Self {
            write_error_fd,
            sync_pipe_read,
            host_workdir,
            host_cmd,
            argv,
            envp,
            seccomp,
            init_mode,
            console_mode,
        })
    }
}

pub fn check_trampoline() -> bool {
    let Ok(cmdline) = std::fs::read("/proc/self/cmdline") else {
        return false;
    };
    let mut parts = cmdline.split(|&b| b == 0);
    let _arg0 = parts.next();
    // `arg1` is consumed once and shared by both marker branches below.
    let arg1 = parts.next();
    if arg1 == Some(b"__mirage_trampoline__".as_slice()) {
        // `std::process::Command` parity: reset SIGPIPE to its default
        // disposition in the guest. `posix_spawn` offers no child-side
        // pre-exec hook, so this trampoline run (before the re-exec) is the
        // earliest possible point; the disposition persists across the
        // re-exec. Without it, a guest inherits the embedder's disposition
        // (e.g. the Rust test harness ignores SIGPIPE) and a pipeline
        // left-side writing into an early-closed pipe sees EPIPE instead of
        // dying of SIGPIPE — real shell pipeline semantics require the
        // signal death.
        // SAFETY: signal(2) with SIG_DFL; async-signal-safe, no locks.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
        if let Some(arg2) = parts.next()
            && let Ok(arg2_str) = std::str::from_utf8(arg2)
            && let Ok(payload_fd) = arg2_str.parse::<i32>()
            && let Ok(payload) = TrampolinePayload::read_from_fd(payload_fd)
        {
            unsafe { libc::close(payload_fd) };
            let fork_child = BootstrapForkChild {
                write_error_fd: payload.write_error_fd,
                sync_pipe_read: payload.sync_pipe_read,
                host_workdir: payload.host_workdir,
                host_cmd: payload.host_cmd,
                argv: payload.argv,
                envp: payload.envp,
                seccomp: payload.seccomp,
                init_mode: payload.init_mode,
                console_mode: payload.console_mode,
            };
            let _ = fork_child.dispatch();
        }
        unsafe { libc::_exit(1) };
    }
    #[cfg(not(target_os = "android"))]
    if arg1 == Some(b"__mirage_guest_closure__".as_slice()) {
        // `std::process::Command` parity (same as the guest branch above):
        // reset SIGPIPE so a closure writing into a closed pipe dies of
        // SIGPIPE instead of inheriting the embedder's disposition and
        // seeing EPIPE.
        // SAFETY: signal(2) with SIG_DFL; async-signal-safe, no locks.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
        // In-guest closure (Phase 10): run a registered entry instead of a
        // guest binary. The child process *is* the traced guest, so every
        // syscall the entry makes is virtualized by the hypervisor.
        if let Some(arg2) = parts.next()
            && let Some(payload_fd) = std::str::from_utf8(arg2)
                .ok()
                .and_then(|s| s.parse::<i32>().ok())
            && let Ok(payload) = super::guest::ClosurePayload::read_from_fd(payload_fd)
        {
            unsafe { libc::close(payload_fd) };
            super::guest::dispatch_closure(payload);
        }
        unsafe { libc::_exit(1) };
    }
    false
}

/// On Android, Bionic's `linker64` holds `g_dl_mutex` while invoking
/// `.init_array` constructors. Running `__mirage_guest_closure__` directly
/// inside `.init_array` deadlocks any closure that joins a spawned thread
/// which unwinds (panics) or calls `dl_iterate_phdr`/`dlopen`.
///
/// Interposing `__libc_init` lets us defer closure execution into the
/// `slingshot` (`main`) callback, after `linker64` has released `g_dl_mutex`
/// and Bionic has completed full libc initialization.
#[cfg(target_os = "android")]
mod android_closure_entry {
    type SlingshotFn = unsafe extern "C" fn(
        libc::c_int,
        *mut *mut libc::c_char,
        *mut *mut libc::c_char,
    ) -> libc::c_int;

    type LibcInitFn = unsafe extern "C" fn(
        *mut libc::c_void,
        Option<unsafe extern "C" fn()>,
        SlingshotFn,
        *const libc::c_void,
    ) -> !;

    unsafe extern "C" fn mirage_guest_closure_main(
        argc: libc::c_int,
        argv: *mut *mut libc::c_char,
        _envp: *mut *mut libc::c_char,
    ) -> libc::c_int {
        // SAFETY: signal(2) with SIG_DFL; matches `std::process::Command` parity.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
        if argc >= 3 {
            // SAFETY: kernel-provided argv with argc >= 3.
            let arg2 = unsafe { *argv.add(2) };
            if !arg2.is_null()
                && let Some(payload_fd) = unsafe { std::ffi::CStr::from_ptr(arg2) }
                    .to_str()
                    .ok()
                    .and_then(|s| s.parse::<i32>().ok())
                && let Ok(payload) = crate::tracer::guest::ClosurePayload::read_from_fd(payload_fd)
            {
                // SAFETY: payload_fd was inherited specifically for this read.
                unsafe { libc::close(payload_fd) };
                crate::tracer::guest::dispatch_closure(payload);
            }
        }
        // SAFETY: exits process immediately without unwinding.
        unsafe { libc::_exit(1) };
    }

    /// SAFETY: Invoked by Bionic's `crtbegin_dynamic` before `main`. Must not
    /// allocate, call into `std`, or panic before forwarding to the real
    /// `__libc_init`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn __libc_init(
        raw_args: *mut libc::c_void,
        onexit: Option<unsafe extern "C" fn()>,
        slingshot: SlingshotFn,
        structors: *const libc::c_void,
    ) -> ! {
        // SAFETY: Resolve Bionic's real `__libc_init` via RTLD_NEXT.
        let sym = unsafe { libc::dlsym(libc::RTLD_NEXT, c"__libc_init".as_ptr()) };
        if sym.is_null() {
            unsafe { libc::_exit(127) };
        }
        // SAFETY: `sym` has the exact Bionic `__libc_init` ABI.
        let real_libc_init: LibcInitFn = unsafe { std::mem::transmute(sym) };

        let mut target = slingshot;
        if !raw_args.is_null() {
            // SAFETY: Linux initial stack layout: [argc, argv[0], argv[1], ...].
            let argc = unsafe { *(raw_args as *const isize) };
            if argc >= 3 {
                let argv = unsafe { (raw_args as *const *const libc::c_char).add(1) };
                let arg1 = unsafe { *argv.add(1) };
                if !arg1.is_null()
                    && unsafe { libc::strcmp(arg1, c"__mirage_guest_closure__".as_ptr()) } == 0
                {
                    target = mirage_guest_closure_main;
                }
            }
        }

        // SAFETY: Forward to Bionic's real `__libc_init` (never returns).
        unsafe { real_libc_init(raw_args, onexit, target, structors) }
    }

    #[used]
    #[allow(non_upper_case_globals)]
    static MIRAGE_KEEP_LIBC_INIT: LibcInitFn = __libc_init;
}

#[used]
#[allow(non_upper_case_globals)]
#[unsafe(link_section = ".init_array")]
static MIRAGE_TRAMPOLINE_INIT: extern "C" fn() = {
    extern "C" fn init() {
        let _ = check_trampoline();
    }
    init
};

unsafe extern "C" {
    fn posix_spawn(
        pid: *mut libc::pid_t,
        path: *const libc::c_char,
        file_actions: *const libc::c_void,
        attrp: *const libc::c_void,
        argv: *const *mut libc::c_char,
        envp: *const *mut libc::c_char,
    ) -> libc::c_int;

    fn posix_spawn_file_actions_init(actions: *mut libc::c_void) -> libc::c_int;
    fn posix_spawn_file_actions_destroy(actions: *mut libc::c_void) -> libc::c_int;
    fn posix_spawn_file_actions_adddup2(
        actions: *mut libc::c_void,
        fd: libc::c_int,
        newfd: libc::c_int,
    ) -> libc::c_int;
    fn posix_spawn_file_actions_addopen(
        actions: *mut libc::c_void,
        fd: libc::c_int,
        path: *const libc::c_char,
        oflag: libc::c_int,
        mode: libc::c_uint,
    ) -> libc::c_int;
}

/// Closes freshly-created `Stdio::Piped` pipes on drop, so a mid-sequence
/// `pipe2` failure after an earlier pipe succeeded leaks nothing. Disarm it
/// (transferring ownership of the fds) once the pipes are fully committed.
struct CreatedPipes(Vec<(i32, i32)>);

impl CreatedPipes {
    fn disarm(mut self) {
        self.0.clear();
    }
}

impl Drop for CreatedPipes {
    fn drop(&mut self) {
        for &(read_fd, write_fd) in &self.0 {
            unsafe { libc::close(read_fd) };
            unsafe { libc::close(write_fd) };
        }
    }
}

/// Resolves 0/1/2 cycles or `OpenNull` aliasing in `posix_spawn_file_actions`
/// by duplicating any `Dup2 { fd, target }` source where `0 <= fd <= 2 && fd != target`
/// to a fresh high `FD_CLOEXEC` scratch FD (`>= 3`). That guarantees earlier
/// `dup2`/`open("/dev/null")` actions onto 0/1/2 can never clobber a source FD
/// needed by a later action. The returned `OwnedFd`s must stay alive across
/// `posix_spawn` and are closed automatically when dropped.
fn resolve_stdio_action_conflicts(actions: &mut [StdioAction; 3]) -> Result<Vec<OwnedFd>> {
    let mut scratch = Vec::new();
    for action in actions.iter_mut() {
        if let StdioAction::Dup2 { fd, target } = action
            && (0..=2).contains(fd)
            && *fd != *target
        {
            let dup_fd = Errno::result(unsafe { libc::fcntl(*fd, libc::F_DUPFD_CLOEXEC, 3) })
                .with_context(|| format!("F_DUPFD_CLOEXEC failed for stdio override fd {}", *fd))?;
            // SAFETY: fresh fd returned by fcntl(F_DUPFD_CLOEXEC).
            scratch.push(unsafe { OwnedFd::from_raw_fd(dup_fd) });
            *fd = dup_fd;
        }
    }
    Ok(scratch)
}

/// Kills and reaps a spawned child on early bootstrap error unless disarmed.
struct ChildCleanupGuard {
    pid: Pid,
    armed: bool,
}

impl ChildCleanupGuard {
    fn new(pid: Pid) -> Self {
        Self { pid, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ChildCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = nix::sys::signal::kill(self.pid, SIGKILL);
            let _ = nix::sys::wait::waitpid(self.pid, None);
        }
    }
}

/// Serializes the critical section around `posix_spawn` where non-CLOEXEC FDs
/// (trampoline bootstrap pipes and embedder inherited FDs) are temporarily
/// inheritable. Without serialization across threads, concurrent spawns would
/// inherit sibling threads' unclosed pipes, causing pipe EOF delays and hangs.
static SPAWN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

impl BootstrapInit {
    fn create_pipe(flags: i32) -> Result<(OwnedFd, OwnedFd)> {
        let mut fds = [0; 2];
        Errno::result(unsafe { pipe2(fds.as_mut_ptr(), flags) })?;
        let [read_fd, write_fd] = fds;
        // SAFETY: fresh pipe fds returned by pipe2.
        Ok(unsafe {
            (
                OwnedFd::from_raw_fd(read_fd),
                OwnedFd::from_raw_fd(write_fd),
            )
        })
    }

    fn create_raw_pipe(flags: i32) -> Result<(i32, i32)> {
        let mut fds = [0; 2];
        Errno::result(unsafe { pipe2(fds.as_mut_ptr(), flags) })?;
        let [read_fd, write_fd] = fds;
        Ok((read_fd, write_fd))
    }

    pub fn dispatch(self) -> Result<Bootstrap> {
        let (read_error_fd, write_error_fd) = Self::create_pipe(libc::O_CLOEXEC)?;
        let (sync_pipe_read, sync_pipe_write) = Self::create_pipe(libc::O_CLOEXEC)?;
        let payload_fd = super::guest::create_secret_fd(c"mirage-trampoline-payload")?;

        if tracing::enabled!(tracing::Level::INFO) {
            let mut env_buf = Truncate::at(200).new_buffer();
            for (i, (k, v)) in self.envp.iter().enumerate() {
                let k = k.to_string_lossy();
                let v = v.to_string_lossy();
                if i > 0 && env_buf.append(" ").is_break()
                    || env_buf.append(&k).is_break()
                    || env_buf.append("=").is_break()
                    || env_buf.append(&v).is_break()
                {
                    break;
                }
            }
            let env_preview = env_buf.into_string();

            info!(
                host_workdir = ?self.host_workdir,
                host_cmd = ?self.host_cmd,
                argv = ?self.argv,
                env_preview,
                "Spawning command under tracing hypervisor via posix_spawn",
            );
        }

        let seccomp = self.seccomp;
        let init_mode = self.init_mode;
        let console_mode = self.console_mode;
        info!(
            "Seccomp: {}, Init mode: {}",
            if seccomp { "enabled" } else { "disabled" },
            if init_mode { "enabled" } else { "disabled" }
        );

        let (bytes, arg1) = if let Some(closure) = &self.closure {
            info!(entry = ?closure.name, "Spawning in-guest closure under tracing hypervisor");
            let payload = super::guest::ClosurePayload {
                write_error_fd: write_error_fd.as_raw_fd(),
                sync_pipe_read: sync_pipe_read.as_raw_fd(),
                host_workdir: self.host_workdir.clone(),
                name: closure.name.clone(),
                env_fd: closure.env_fd,
                result_fd: closure.result_fd,
                inherit_fds: closure.inherit_fds.clone(),
                seccomp,
                init_mode,
            };
            (payload.serialize(), c"__mirage_guest_closure__")
        } else {
            let bytes = serialize_trampoline_payload(
                write_error_fd.as_raw_fd(),
                sync_pipe_read.as_raw_fd(),
                seccomp,
                init_mode,
                console_mode,
                &self.host_workdir,
                &self.host_cmd,
                &self.argv,
                &self.envp,
            );
            (bytes, c"__mirage_trampoline__")
        };
        super::guest::write_fd_all(payload_fd.as_raw_fd(), &bytes)
            .context("Failed writing trampoline payload")?;
        Errno::result(unsafe { libc::lseek(payload_fd.as_raw_fd(), 0, libc::SEEK_SET) })
            .context("Failed rewinding trampoline payload fd")?;

        let current_exe = env::current_exe().context("Failed to locate current_exe")?;
        let c_exe = current_exe.as_path().try_into_cstring().nix()?;

        let arg0 = c"mirage-trampoline";
        let arg2 = payload_fd
            .as_raw_fd()
            .to_string()
            .try_into_cstring()
            .nix()?;

        let argv = [
            arg0.as_ptr(),
            arg1.as_ptr(),
            arg2.as_ptr(),
            std::ptr::null(),
        ];

        // Build `envp` for `posix_spawn`:
        // - For in-guest closures, the trampoline never re-execs, so the constructed `self.envp`
        //   (host env + explicit `env_vars` + virtual `HOSTNAME`) must be passed directly to
        //   `posix_spawn`.
        // - For normal guests, the trampoline re-execs with `payload.envp`, so we only preserve
        //   `LD_LIBRARY_PATH` (if set) so dynamically linked embedders locate their shared
        //   libraries during trampoline startup.
        let spawn_env_cstrings: Vec<CString> = if self.closure.is_some() {
            let mut out = Vec::with_capacity(self.envp.len());
            for (k, v) in &self.envp {
                let mut entry = Vec::with_capacity(k.as_bytes().len() + 1 + v.as_bytes().len());
                entry.extend_from_slice(k.as_bytes());
                entry.push(b'=');
                entry.extend_from_slice(v.as_bytes());
                out.push(CString::new(entry).map_err(|_| Errno::EINVAL)?);
            }
            out
        } else if let Some(ld_path) = env::var_os("LD_LIBRARY_PATH") {
            let mut entry =
                Vec::with_capacity(b"LD_LIBRARY_PATH=".len() + ld_path.as_bytes().len());
            entry.extend_from_slice(b"LD_LIBRARY_PATH=");
            entry.extend_from_slice(ld_path.as_bytes());
            match CString::new(entry) {
                Ok(c) => vec![c],
                Err(_) => Vec::new(),
            }
        } else {
            Vec::new()
        };
        let mut spawn_env_ptrs: Vec<*const libc::c_char> =
            Vec::with_capacity(spawn_env_cstrings.len() + 1);
        for c in &spawn_env_cstrings {
            spawn_env_ptrs.push(c.as_ptr());
        }
        spawn_env_ptrs.push(std::ptr::null());

        // Pre-create pipes for Piped streams before touching the file actions.
        // `pipe2(O_CLOEXEC)`: the CLOEXEC on the child end is fine — posix_spawn
        // dup2s it onto 0/1/2, whose targets lose CLOEXEC, and the original
        // closes on exec. `CreatedPipes` closes everything if a later pipe2
        // fails, so a mid-sequence error leaks nothing.
        let (stdin_ends, stdout_ends, stderr_ends) = (|| -> Result<_> {
            let mut guard = CreatedPipes(Vec::new());
            let stdin_ends = if self.stdin_fd.is_none() && self.stdin.is_piped() {
                // Guest reads from the pipe: parent keeps write, child gets read.
                let (read_fd, write_fd) = Self::create_raw_pipe(libc::O_CLOEXEC)?;
                guard.0.push((write_fd, read_fd));
                Some((write_fd, read_fd))
            } else {
                None
            };
            let stdout_ends = if self.stdout_fd.is_none() && self.stdout.is_piped() {
                // Guest writes to the pipe: parent keeps read, child gets write.
                let (read_fd, write_fd) = Self::create_raw_pipe(libc::O_CLOEXEC)?;
                guard.0.push((read_fd, write_fd));
                Some((read_fd, write_fd))
            } else {
                None
            };
            let stderr_ends = if self.stderr_fd.is_none() && self.stderr.is_piped() {
                let (read_fd, write_fd) = Self::create_raw_pipe(libc::O_CLOEXEC)?;
                guard.0.push((read_fd, write_fd));
                Some((read_fd, write_fd))
            } else {
                None
            };
            // The tuples now own the fds; stop the guard from closing them.
            guard.disarm();
            Ok((stdin_ends, stdout_ends, stderr_ends))
        })()?;

        // (parent_end, child_end) per stream. The parent end stays open for the
        // guest's lifetime so a guest writing to its stdout/stderr never hits
        // SIGPIPE and a guest reading its stdin never sees premature EOF. It is
        // owned by `ParentPipes`, which the `Child` handle (from `start()`)
        // closes when it drops — at the end of `run()`/`wait()`. The child end
        // is dup2'd into the child by posix_spawn and the parent closes its own
        // copy. The ends are `(i32, i32)` (Copy), so mapping the parent ends
        // into owned fds leaves the child ends usable below.
        let mut parent_pipes = ParentPipes {
            stdin: stdin_ends.map(|(parent, _)| unsafe { OwnedFd::from_raw_fd(parent) }),
            stdout: stdout_ends.map(|(parent, _)| unsafe { OwnedFd::from_raw_fd(parent) }),
            stderr: stderr_ends.map(|(parent, _)| unsafe { OwnedFd::from_raw_fd(parent) }),
        };
        let mut child_pipe_ends: Vec<libc::c_int> = [stdin_ends, stdout_ends, stderr_ends]
            .into_iter()
            .flatten()
            .map(|(_, child)| child)
            .collect();

        // Resolve each stream's spawn-time file action, honoring FD overrides
        // and the pipe child-ends above. `Stdio::action` decides the wiring.
        let mut actions = [
            self.stdin.action(
                self.stdin_fd,
                libc::STDIN_FILENO,
                stdin_ends.map(|(_, child)| child),
            ),
            self.stdout.action(
                self.stdout_fd,
                libc::STDOUT_FILENO,
                stdout_ends.map(|(_, child)| child),
            ),
            self.stderr.action(
                self.stderr_fd,
                libc::STDERR_FILENO,
                stderr_ends.map(|(_, child)| child),
            ),
        ];
        let has_stdio_actions = actions.iter().any(|a| !matches!(a, StdioAction::Inherit));
        let scratch_dup_fds = if has_stdio_actions {
            resolve_stdio_action_conflicts(&mut actions)?
        } else {
            Vec::new()
        };

        // Align to 8 bytes.
        #[repr(align(8))]
        struct FileActionsBuf([u8; 256]);
        let mut fa_buf = FileActionsBuf([0u8; 256]);
        let fa_ptr = fa_buf.0.as_mut_ptr() as *mut libc::c_void;

        let init_res = unsafe { posix_spawn_file_actions_init(fa_ptr) };
        if init_res != 0 {
            parent_pipes.close_all();
            for fd in child_pipe_ends.drain(..) {
                unsafe { libc::close(fd) };
            }
            return Err(
                anyhow!(Errno::from_raw(init_res)).context("posix_spawn_file_actions_init failed")
            );
        }

        let add_dup2 = |actions: *mut libc::c_void, fd: libc::c_int, target: libc::c_int| {
            unsafe { posix_spawn_file_actions_adddup2(actions, fd, target) };
        };
        let add_null = |actions: *mut libc::c_void, target: libc::c_int, flags: libc::c_int| {
            unsafe {
                posix_spawn_file_actions_addopen(actions, target, c"/dev/null".as_ptr(), flags, 0)
            };
        };

        for action in actions {
            match action {
                StdioAction::Inherit => {}
                StdioAction::OpenNull { target, flags } => add_null(fa_ptr, target, flags),
                StdioAction::Dup2 { fd, target } => add_dup2(fa_ptr, fd, target),
            }
        }

        // POSIX `posix_spawn_file_actions_adddup2(fa, fd, fd)` clears
        // `FD_CLOEXEC` strictly inside the spawned child without ever clearing
        // `FD_CLOEXEC` in the parent process — so concurrent unrelated
        // `Command::new(...)` calls in the embedder can NEVER inherit Mirage's
        // internal bootstrap or closure FDs.
        for &fd in &[
            write_error_fd.as_raw_fd(),
            sync_pipe_read.as_raw_fd(),
            payload_fd.as_raw_fd(),
        ] {
            add_dup2(fa_ptr, fd, fd);
        }

        let _spawn_guard = SPAWN_LOCK.lock().unwrap();

        let closure_fds = self
            .closure
            .as_ref()
            .map(|c| [c.env_fd, c.result_fd])
            .into_iter()
            .flatten();
        for fd in closure_fds.chain(self.inherit_fds.iter().copied()) {
            // SAFETY: fcntl on an open or caller-supplied fd; a closed fd is
            // skipped (the closure's child-side validation surfaces it cleanly).
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if flags >= 0 {
                add_dup2(fa_ptr, fd, fd);
            }
        }

        let mut child_pid: libc::pid_t = 0;
        let spawn_res = unsafe {
            posix_spawn(
                &mut child_pid,
                c_exe.as_ptr(),
                fa_ptr as *const libc::c_void,
                std::ptr::null(),
                argv.as_ptr() as *const *mut libc::c_char,
                spawn_env_ptrs.as_ptr() as *const *mut libc::c_char,
            )
        };

        unsafe { posix_spawn_file_actions_destroy(fa_ptr) };

        // Close the parent's copies of the override FDs (deduplicated in case
        // two streams shared one FD) and pipe child ends now that posix_spawn
        // has dup2'd its own copies into the child.
        let mut override_fds: Vec<RawFd> = [self.stdin_fd, self.stdout_fd, self.stderr_fd]
            .into_iter()
            .flatten()
            .collect();
        override_fds.sort_unstable();
        override_fds.dedup();
        for fd in override_fds {
            unsafe { libc::close(fd) };
        }
        for fd in child_pipe_ends {
            unsafe { libc::close(fd) };
        }
        drop(scratch_dup_fds);
        drop(write_error_fd);
        drop(sync_pipe_read);
        drop(payload_fd);

        drop(_spawn_guard);

        if spawn_res != 0 {
            // `read_error_fd`, `sync_pipe_write`, and `parent_pipes` all close
            // cleanly on drop.
            return Err(anyhow!(Errno::from_raw(spawn_res)).context("posix_spawn failed"));
        }

        let child = Pid::from_raw(child_pid);

        Bootstrap::ForkParent(BootstrapForkParent {
            tracee: TraceeThread::new(child),
            read_error_fd,
            sync_pipe_write,
            vfs: self.vfs,
            stats: self.stats,
            guest_workdir: self.guest_workdir,
            guest_exe_path: self.guest_exe_path,
            guest_comm: self.guest_comm,
            guest_cmdline: self.guest_cmdline,
            seccomp,
            init_mode,
            is_closure: self.closure.is_some(),
            identity: self.identity,
            parent_pipes,
        })
        .dispatch()
    }
}

/// Bootstrap an in-guest closure (Phase 10): the child runs the registered
/// entry instead of exec'ing a guest binary. Honors `opts.clear_env` and
/// `opts.env_vars` (matching `Bootstrap::new`), while preserving host
/// `LD_LIBRARY_PATH` when `clear_env` is set so dynamically linked embedders
/// locate their shared libraries on re-exec.
impl Bootstrap {
    pub(crate) fn new_closure(opts: BootstrapOptions, closure: ClosureSpec) -> Result<Bootstrap> {
        let BootstrapOptions {
            mounts,
            rootfs,
            stats,
            host_cwd,
            host_env,
            work_dir,
            mkdir,
            clear_env,
            env_vars,
            stdin,
            stdout,
            stderr,
            seccomp,
            init_mode,
            identity,
            stdin_fd,
            stdout_fd,
            stderr_fd,
            inherit_fds,
            ..
        } = opts;

        Self::validate_identity_names(&identity)?;

        let (vfs, work_dir) =
            build_vfs_and_workdir(rootfs, mounts, work_dir, stats.clone(), &host_cwd, mkdir)?;

        let guest_workdir = vfs::resolve_guest_workdir(&vfs, &host_cwd, work_dir.as_deref());
        let host_workdir = resolve_host_workdir(&vfs, &guest_workdir, mkdir)?;

        let current_exe = env::current_exe().context("Failed to locate current_exe")?;
        current_exe.try_to_crope().nix()?;
        let host_cmd = current_exe.clone().into_os_string();
        let argv = vec![host_cmd.clone()];

        let mut closure_env_vars = Vec::with_capacity(env_vars.len() + 1);
        if clear_env && host_env.contains_key(OsStr::new("LD_LIBRARY_PATH")) {
            closure_env_vars.push(OsString::from("LD_LIBRARY_PATH"));
        }
        closure_env_vars.extend(env_vars);
        let (_, _, envp) = Self::build_execv_arguments(
            host_cmd.clone(),
            Vec::new(),
            clear_env,
            closure_env_vars,
            host_env,
            &identity.hostname,
        )?;

        Ok(Bootstrap::Init(BootstrapInit {
            vfs: Shared::new(vfs),
            stats,
            host_workdir,
            guest_workdir,
            guest_exe_path: current_exe,
            guest_comm: None,
            guest_cmdline: None,
            host_cmd,
            argv,
            envp,
            stdin,
            stdout,
            stderr,
            identity,
            seccomp,
            init_mode,
            console_mode: ConsoleSessionMode::Inherit,
            stdin_fd,
            stdout_fd,
            stderr_fd,
            closure: Some(closure),
            inherit_fds,
        }))
    }
}

impl BootstrapForkChild {
    pub fn dispatch(self) -> Result<Bootstrap> {
        unsafe {
            libc::fcntl(self.write_error_fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }

        let result = (|| -> std::result::Result<(), (StartupStage, Errno)> {
            self.await_parent_seize()
                .map_err(StartupStage::AwaitParent.errno_decorator())?;

            // The sync pipe is only a seize barrier. It must survive
            // posix_spawn's internal exec into the trampoline (so it can't be
            // CLOEXEC before that), but it is never used by the guest — close
            // it here so it doesn't leak into the exec'd program.
            unsafe { libc::close(self.sync_pipe_read) };

            if !self.host_workdir.as_os_str().is_empty() {
                // chdir *before* installing the seccomp filter: the filter is
                // not yet active, so this host-path chdir is never observed by
                // the hypervisor. If it ran after the filter install, it would
                // be treated as a guest syscall and rewritten through the VFS
                // mount stack (double-prefixing paths under a `/` bind mount
                // and corrupting the virtual cwd).
                chdir(self.host_workdir.as_path())
                    .map_err(StartupStage::Chdir.errno_decorator())?;
            }

            if self.init_mode {
                enable_child_subreaper();
            }

            attach_console_ctty(self.console_mode);

            if self.seccomp {
                // Install seccomp-bpf filter to reduce ptrace stops.
                // PR_SET_NO_NEW_PRIVS is required before installing a filter without
                // CAP_SYS_ADMIN.
                super::seccomp::set_no_new_privs().map_err(|e| (StartupStage::Seccomp, e))?;
                super::seccomp::install_filter(self.init_mode)
                    .map_err(|e| (StartupStage::Seccomp, e))?;
            }

            execve(&self.host_cmd, &self.argv, &self.envp)
                .map(|_| ())
                .map_err(StartupStage::Execve.errno_decorator())?;

            // we should never reach this but let's keep the compiler happy
            Err((StartupStage::ICantEven, Errno::last()))
        })();

        if let Err((stage, errno)) = result {
            let err_data = [stage as i32, errno as i32];
            unsafe {
                libc::write(self.write_error_fd, err_data.as_ptr() as *const _, 8);
                libc::_exit(1);
            }
        }
        unsafe { libc::_exit(0) };
    }

    fn await_parent_seize(&self) -> nix::Result<()> {
        await_parent_seize(self.sync_pipe_read)
    }
}

/// Enables `PR_SET_CHILD_SUBREAPER` on the guest PID 1 process so orphaned
/// descendants are reparented to guest PID 1 by the host kernel in `--init`
/// mode. Best-effort (logs/ignores errors if restricted by the host kernel).
pub(crate) fn enable_child_subreaper() {
    const PR_SET_CHILD_SUBREAPER: libc::c_int = 36;
    // SAFETY: `prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)` only updates the
    // calling process's subreaper attribute and is cleared across `fork()`.
    let rc = unsafe { libc::prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    if rc != 0 {
        warn!(
            errno = ?Errno::last(),
            "PR_SET_CHILD_SUBREAPER failed; orphan reparenting may be unavailable"
        );
    }
}

/// Configures the guest session and controlling TTY before seccomp/execve:
/// - `Inherit`: leave parent session/CTTY unchanged.
/// - `DetachedSession`: call `setsid()` to detach from any host CTTY without
///   claiming the console PTY as PID 1's CTTY (so `getty` can acquire it).
/// - `ControllingTty`: call `setsid()` and `TIOCSCTTY` on fd 0.
pub(crate) fn attach_console_ctty(mode: ConsoleSessionMode) {
    // SAFETY: `setsid` and `ioctl(STDIN_FILENO, TIOCSCTTY, 0)` only affect the
    // newly spawned child session before seccomp/execve.
    match mode {
        ConsoleSessionMode::Inherit => {}
        ConsoleSessionMode::DetachedSession => unsafe {
            let _ = libc::setsid();
        },
        ConsoleSessionMode::ControllingTty => unsafe {
            let _ = libc::setsid();
            let _ = libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY as _, 0 as libc::c_int);
        },
    }
}

/// Block on the seize barrier: the child waits until the parent has SEIZEd it
/// (the parent closes `sync_pipe_write` after seizing, which makes the read
/// return 0). Shared by the guest and in-guest-closure child paths.
pub(crate) fn await_parent_seize(sync_pipe_read: i32) -> nix::Result<()> {
    let mut buf = [0u8; 1];

    // Pipe barrier: block reading from sync_pipe_read until the parent
    // has SEIZEd us. The parent closes sync_pipe_write after seizing,
    // which makes this read return 0 and unblocks us.
    loop {
        let n = unsafe { libc::read(sync_pipe_read, buf.as_mut_ptr() as *mut _, 1) };
        if n == 0 {
            break;
        }
        if n == -1 {
            let err = Errno::last();
            if err == Errno::EINTR {
                continue;
            }
            return Err(err);
        }
    }

    Ok(())
}

impl BootstrapForkParent {
    fn dispatch(self) -> anyhow::Result<BootstrapHandover> {
        let BootstrapForkParent {
            tracee,
            read_error_fd,
            sync_pipe_write,
            vfs,
            stats,
            guest_workdir,
            guest_exe_path,
            guest_comm,
            guest_cmdline,
            seccomp,
            init_mode,
            is_closure,
            identity,
            parent_pipes,
        } = self;

        let child_pid = tracee.pid;
        let total_start = Instant::now();
        let mut child_guard = ChildCleanupGuard::new(child_pid);
        let mut read_error_fd = Some(read_error_fd);

        // 1. SEIZE the child with all ptrace options at once (both with and without seccomp-BPF so
        //    group-stop / PTRACE_LISTEN semantics are identical in both modes). Only
        //    PTRACE_O_TRACESECCOMP is gated on `seccomp`.
        //
        //    The child is blocked on the sync pipe and won't run until we
        //    close sync_pipe_write below, so there's no race.
        let mut full_opts = ptrace::Options::PTRACE_O_EXITKILL
            | ptrace::Options::PTRACE_O_TRACESYSGOOD
            | ptrace::Options::PTRACE_O_TRACEEXEC
            | ptrace::Options::PTRACE_O_TRACEFORK
            | ptrace::Options::PTRACE_O_TRACEVFORK
            | ptrace::Options::PTRACE_O_TRACECLONE
            | ptrace::Options::PTRACE_O_TRACEEXIT;
        if seccomp {
            full_opts |= ptrace::Options::PTRACE_O_TRACESECCOMP;
        }

        seize(child_pid, full_opts).with_context(|| {
            format!(
                "Failed to seize child {:?} with options {:?}",
                child_pid, full_opts,
            )
        })?;

        // 2. Release the sync pipe barrier so the child unblocks from read() and proceeds to
        //    (optionally) install the seccomp-bpf filter and call execve (or raise its closure
        //    setup SIGSTOP).
        drop(sync_pipe_write);

        // 3. WAIT FOR THE EXECVE STOP (guests) or the closure setup stop (in-guest closures: no
        //    re-exec, so the child raises SIGSTOP).
        let status = if is_closure {
            Self::wait_for_closure_setup_stop(child_pid, &mut read_error_fd)?
        } else {
            loop {
                let status = waitpid(child_pid, None).context("Failed waiting for execve stop")?;
                match status {
                    WaitStatus::PtraceEvent(_, SIGTRAP, event)
                        if event == ptrace::Event::PTRACE_EVENT_EXEC as i32 =>
                    {
                        // posix_spawn re-execs this same binary as a trampoline
                        // (argv[1] == "__mirage_trampoline__") before the guest
                        // command is bootstrapped. The trampoline's own execve is
                        // a host-path syscall that must never reach the hypervisor;
                        // skip it and keep waiting for the guest command's exec.
                        if Self::is_trampoline_exec(child_pid) {
                            ptrace::cont(child_pid, None).with_context(|| {
                                format!("Failed to cont after trampoline exec {:?}", status)
                            })?;
                            continue;
                        }
                        break status;
                    }
                    WaitStatus::PtraceEvent(_, _, _) => {
                        ptrace::cont(child_pid, None).with_context(|| {
                            format!("Failed to cont after intermediate event {:?}", status)
                        })?;
                    }
                    WaitStatus::Exited(_, code) => {
                        child_guard.disarm();
                        if let Some(fd) = read_error_fd.take()
                            && let Ok(Some((stage, errno))) =
                                Self::read_child_status_pipe(fd, child_pid)
                        {
                            bail!(
                                "Child exited with code {}. Startup failed at [{:?}]: {}",
                                code,
                                stage,
                                errno
                            );
                        }
                        bail!("Child exited with code {} before execve stop", code);
                    }
                    // Signals (e.g. SIGWINCH from terminal resize) can arrive during bootstrap
                    // under high parallelism. Forward them and keep waiting rather than
                    // bailing.
                    WaitStatus::Stopped(pid, sig) => {
                        resume_cont(pid, Some(sig)).with_context(|| {
                            format!("Failed to forward signal {:?} during execve wait", sig)
                        })?;
                    }
                    other => {
                        bail!("Unexpected status waiting for execve: {:?}", other);
                    }
                }
            }
        };

        // Check error pipe to see if execve (or previous steps) failed
        if let Some(fd) = read_error_fd.take()
            && let Ok(Some((stage, errno))) = Self::read_child_status_pipe(fd, child_pid)
        {
            return Err(errno).context(format!("Child startup failed at stage [{:?}]", stage));
        }

        if is_closure
            || status
                == WaitStatus::PtraceEvent(
                    child_pid,
                    SIGTRAP,
                    ptrace::Event::PTRACE_EVENT_EXEC as i32,
                )
        {
            // Create the root thread supervisor
            let mut root_thread = TracedThread::new(tracee, vfs.clone(), stats.clone(), &identity);

            if !seccomp && !is_closure {
                // When seccomp is disabled, we resume from PTRACE_EVENT_EXEC using
                // PTRACE_SYSCALL. The kernel skips the entry stop of the currently
                // executing execve() and stops at its exit stop.
                //
                // We seed current_syscall so the hypervisor knows we are in the
                // exit path of the initial execve(). (Not for closures — there
                // is no execve; the child is at its post-setup SIGSTOP.)
                root_thread.work.current_syscall = Some(CurrentSyscall::new(
                    Sysnr::execve,
                    [0; 6],
                    ProgramState::default(),
                ));
            }

            {
                // Set the guest's cwd, so that relative paths resolve correctly
                root_thread.env.fs.lock().cwd = guest_workdir;
                // Track the exec'd binary's guest path for /proc/self/exe synthesis
                root_thread.env.mm.lock().exe_guest_path = Some(guest_exe_path);
                // Initialize virtual PID map (guest PID 1) when --init is enabled
                if init_mode {
                    let pid_map = Shared::new(super::pid_map::PidMap::new_with_creds(
                        child_pid.as_raw(),
                        identity.euid,
                        identity.egid,
                    ));
                    {
                        let id = root_thread.env.identity.lock();
                        pid_map.lock().update_identity(child_pid.as_raw(), &id);
                    }
                    pid_map
                        .lock()
                        .set_root_image(guest_comm.as_deref(), guest_cmdline);
                    pid_map
                        .lock()
                        .set_rlimits(child_pid.as_raw(), root_thread.env.rlimits.clone());
                    pid_map.lock().set_ns_ids(
                        child_pid.as_raw(),
                        vfs.lock().mnt_ns_id(),
                        root_thread.env.uts_ns_id(),
                    );
                    root_thread.env.pid_map = Some(pid_map.clone());
                    vfs.lock().attach_pid_map(pid_map);
                }
            }

            // Snapshot inherited path FDs so *at syscalls can resolve
            // relative paths against them
            Self::populate_initial_fds(&vfs, &mut root_thread)?;

            let bootstrap_time = total_start.elapsed();
            debug!(
                "[bench] bootstrap: {:.2}ms",
                bootstrap_time.as_micros() as f64 / 1000.0
            );
            stats.lock().bootstrap_time = bootstrap_time;

            child_guard.disarm();
            Ok(BootstrapHandover {
                vfs,
                stats,
                root_thread,
                seccomp,
                identity,
                parent_pipes,
            })
        } else {
            bail!("Child did not reach execve. Status: {:?}", status);
        }
    }

    /// Detect whether the child's most recent execve was the posix_spawn
    /// trampoline re-exec (this binary invoked with `__mirage_trampoline__`),
    /// rather than the bootstrap execve of the guest command.
    ///
    /// At a `PTRACE_EVENT_EXEC` stop the child's `/proc/<pid>/cmdline` already
    /// reflects the new image, so we can read it without ptrace memory access.
    fn is_trampoline_exec(child: Pid) -> bool {
        let Ok(cmdline) = std::fs::read(format!("/proc/{}/cmdline", child)) else {
            return false;
        };
        let mut args = cmdline.split(|&b| b == 0).filter(|a| !a.is_empty());
        args.next();
        args.next() == Some(b"__mirage_trampoline__".as_slice())
    }

    /// For in-guest closures there is no re-exec (hence no execve-stop); the
    /// child raises SIGSTOP after its setup instead. Wait for that clean,
    /// dispatch-free stop, forwarding anything else (signals, intermediate
    /// events) and surfacing early exits via the error pipe.
    fn wait_for_closure_setup_stop(
        child_pid: Pid,
        read_error_fd: &mut Option<OwnedFd>,
    ) -> anyhow::Result<WaitStatus> {
        loop {
            let status =
                waitpid(child_pid, None).context("Failed waiting for the closure setup stop")?;
            match status {
                WaitStatus::Stopped(_, linux::signal::Signal::Posix(SIGSTOP)) => {
                    return Ok(status);
                }
                WaitStatus::Stopped(pid, sig) => {
                    resume_cont(pid, Some(sig)).with_context(|| {
                        format!(
                            "Failed to forward signal {:?} during the closure setup wait",
                            sig
                        )
                    })?;
                }
                WaitStatus::PtraceEvent(_, _, _) => {
                    ptrace::cont(child_pid, None).with_context(|| {
                        format!("Failed to cont after intermediate event {:?}", status)
                    })?;
                }
                WaitStatus::Exited(_, code) => {
                    if let Some(fd) = read_error_fd.take()
                        && let Ok(Some((stage, errno))) =
                            Self::read_child_status_pipe(fd, child_pid)
                    {
                        bail!(
                            "Child exited with code {}. Startup failed at [{:?}]: {}",
                            code,
                            stage,
                            errno
                        );
                    }
                    bail!(
                        "Child exited with code {} before the closure setup stop",
                        code
                    );
                }
                other => {
                    bail!(
                        "Unexpected status waiting for the closure setup stop: {:?}",
                        other
                    );
                }
            }
        }
    }

    fn read_child_status_pipe(
        read_fd: OwnedFd,
        child: Pid,
    ) -> Result<Option<(StartupStage, Errno)>, anyhow::Error> {
        let raw_fd = read_fd.as_raw_fd();
        // Protocol: child writes exactly 8 bytes (
        // [stage: i32, errno: i32]) on failure before calling _exit(1). On
        // successful execve, the write end is closed by CLOEXEC, making read()
        // return 0.
        //
        // We use poll(2) to wait for the pipe to become readable rather than
        // spinning on the read. This handles two cases efficiently:
        // - EOF (POLLHUP): execve succeeded and CLOEXEC closed the write end.
        // - Data (POLLIN): child wrote its 8-byte error payload.
        //
        // If poll times out we check waitpid(WNOHANG) to detect silent child
        // death (e.g. killed by SIGKILL before reaching the pipe write).
        //
        // Failure modes:
        // - bytes == 8:  startup error; decode and return it.
        // - bytes == 0:  EOF via CLOEXEC on execve — success.
        // - EINTR:       signal interrupted poll or read; retry immediately.
        // - 0 < bytes < 8: partial read — should not occur since 8-byte pipe writes are atomic
        //   (well under PIPE_BUF), but handled defensively.
        // - other errno: unexpected fd error; bail immediately.
        let startup_err = loop {
            // Block until the pipe is readable or a 5s safety timeout fires.
            // 5s is generous enough that no real startup will hit it; if we
            // do time out it means the child died without touching the pipe.
            let mut pfd = libc::pollfd {
                fd: raw_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let poll_ret = unsafe { libc::poll(&mut pfd, 1, 5_000) };

            if poll_ret == -1 {
                if Errno::last() == Errno::EINTR {
                    continue; // signal interrupted poll, retry
                }
                return Err(anyhow!(
                    "poll() on child status pipe failed: {}",
                    Errno::last()
                ));
            }

            if poll_ret == 0 {
                // Timed out — check whether the child died silently.
                match nix::sys::wait::waitpid(child, Some(nix::sys::wait::WaitPidFlag::WNOHANG)) {
                    Ok(NixWaitStatus::Exited(_, _)) | Ok(NixWaitStatus::Signaled(_, _, _)) => {
                        return Err(anyhow!("Child died during startup"));
                    }
                    _ => {
                        return Err(anyhow!("No response from child (startup timeout)"));
                    }
                }
            }

            // poll_ret > 0: pipe is readable (POLLIN or POLLHUP).
            let mut err_buf = [0i32; 2];
            let bytes = unsafe { libc::read(raw_fd, err_buf.as_mut_ptr() as *mut _, 8) };

            if bytes == 8 {
                let [stage, errno] = err_buf;
                break Some((StartupStage::from(stage), Errno::from_raw(errno)));
            }

            if bytes == 0 {
                break None; // EOF — execve success (CLOEXEC closed write end)
            }

            if bytes > 0 && bytes < 8 {
                return Err(anyhow!(
                    "Partial read from child status pipe: {} of 8 bytes",
                    bytes
                ));
            }

            // bytes == -1
            match Errno::last() {
                Errno::EINTR => continue,  // signal interrupted read, retry poll
                Errno::EAGAIN => continue, // defensive: shouldn't happen after poll
                other => {
                    return Err(anyhow!(
                        "Unexpected error reading child status pipe: {}",
                        other
                    ));
                }
            }
        };

        Ok(startup_err)
    }

    fn populate_initial_fds(vfs: &Shared<VFS>, thread: &mut TracedThread) -> Result<()> {
        let proc = match procfs::process::Process::new(thread.pid.as_raw()) {
            Err(e) => {
                return Err(e)
                    .with_context(|| "Failed to open process info via procfs during bootstrap")?;
            }
            Ok(proc) => proc,
        };

        match proc.fd() {
            Ok(fds) => {
                for fd in fds.flatten() {
                    let raw_fd = fd.fd as u64;

                    // Includes stdio (0/1/2): a shell redirection like
                    // `mirage ... -- cmd < /work/input` gives the traced
                    // command fd 0 pointing at a path inside a mount backing,
                    // and it receives the same virtualization as any other
                    // inherited path FD (readlink /proc/self/fd/0, fstat
                    // inode virtualization, etc.)
                    if let procfs::process::FDTarget::Path(path) = fd.target
                        && path.exists()
                    {
                        // Backwards mapping is bootstrap-only: the parent
                        // opened these FDs before mirage existed, so only the
                        // host name is known. Result is cached in fd_paths.
                        let guest_path = vfs::mask_host_path(&vfs.lock(), &path);
                        thread.env.files.lock().fd_paths.insert(raw_fd, guest_path);
                    }
                }
            }
            Err(e) => {
                warn!(?e, "Failed to read FDs from procfs");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
