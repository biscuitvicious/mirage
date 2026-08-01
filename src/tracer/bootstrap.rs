use std::{
    cell::RefCell,
    collections::HashMap,
    env,
    ffi::{CString, OsStr, OsString},
    fmt::Display,
    fs::{self, File},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use anyhow::{Context, Result, anyhow, bail};
use libc::{O_CLOEXEC, O_NONBLOCK, pipe2};
use nix::{
    errno::Errno,
    sys::{
        ptrace,
        signal::{
            self,
            Signal::{SIGSTOP, SIGTRAP},
        },
        wait::WaitStatus as NixWaitStatus,
    },
    unistd::{ForkResult, Pid, chdir, execve, fork},
};
use tracing::{debug, info, warn};

use linux::ptrace::{WaitStatus, interrupt, resume_cont, seize, waitpid};

use util::{
    ffi::{CStringResultExt, TryIntoCString, TryIntoCStrings},
    fmt::trunc::{JoinTruncate, Truncate},
    interp::read_elf_interp,
};

use crate::{
    config::IdentityConfig,
    registry::generated::Sysnr,
    tracee::{syscall_info::ProgramState, thread::TraceeThread},
};

use super::{
    hypervisor::Hypervisor,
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
    Silence,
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
            4 => StartupStage::Silence,
            5 => StartupStage::Seccomp,
            6 => StartupStage::Chdir,
            7 => StartupStage::Execve,
            8 => StartupStage::ICantEven,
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
            StartupStage::Silence => write!(f, "Silence"),
            StartupStage::Seccomp => write!(f, "Seccomp"),
            StartupStage::Chdir => write!(f, "Chdir"),
            StartupStage::Execve => write!(f, "Execve"),
            StartupStage::ICantEven => write!(f, "ICantEven"),
        }
    }
}

#[derive(Debug)]
pub struct BootstrapInit {
    pub vfs: VFS,
    pub stats: Arc<RefCell<ProgramStats>>,
    pub host_workdir: PathBuf,
    pub guest_workdir: PathBuf,
    pub guest_exe_path: PathBuf,
    pub c_host_cmd: CString,
    pub argv: Vec<CString>,
    pub envp: Vec<CString>,
    pub quiet: bool,
    pub seccomp: bool,
    pub identity: IdentityConfig,
}

#[derive(Debug)]
pub struct BootstrapForkChild {
    pub write_error_fd: i32,
    pub sync_pipe_read: i32,
    pub host_workdir: PathBuf,
    pub host_cmd: CString,
    pub argv: Vec<CString>,
    pub envp: Vec<CString>,
    pub quiet: bool,
    pub seccomp: bool,
}

#[derive(Debug)]
pub struct BootstrapForkParent {
    pub tracee: TraceeThread,
    pub read_error_fd: i32,
    pub sync_pipe_write: i32,
    pub vfs: VFS,
    pub stats: Arc<RefCell<ProgramStats>>,
    pub guest_workdir: PathBuf,
    pub guest_exe_path: PathBuf,
    pub quiet: bool,
    pub seccomp: bool,
    pub identity: IdentityConfig,
}

#[derive(Debug)]
pub struct BootstrapHandover {
    pub vfs: VFS,
    pub stats: Arc<RefCell<ProgramStats>>,
    pub root_thread: TracedThread,
    pub seccomp: bool,
    pub identity: IdentityConfig,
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
    pub stats: Arc<RefCell<ProgramStats>>,
    pub host_cwd: PathBuf,
    pub work_dir: Option<OsString>,
    pub mkdir: bool,
    pub cmd: OsString,
    pub args: Vec<OsString>,
    pub keep_env: bool,
    pub env_vars: Vec<OsString>,
    pub quiet: bool,
    pub seccomp: bool,
    pub identity: IdentityConfig,
    pub host_env: HashMap<OsString, OsString>,
}

impl Default for BootstrapOptions {
    fn default() -> Self {
        let host_cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        let host_env = env::vars_os().collect();
        #[allow(clippy::arc_with_non_send_sync)]
        Self {
            mounts: Vec::new(),
            stats: Arc::new(RefCell::new(ProgramStats::default())),
            host_cwd,
            host_env,
            work_dir: None,
            mkdir: false,
            cmd: OsString::new(),
            args: Vec::new(),
            keep_env: false,
            env_vars: Vec::new(),
            quiet: false,
            seccomp: true,
            identity: IdentityConfig::from_host(),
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
#[derive(Debug)]
pub struct Mirage {
    mounts: Vec<Mount>,
    work_dir: Option<OsString>,
    mkdir: bool,
    keep_env: bool,
    env_vars: Vec<OsString>,
    quiet: bool,
    seccomp: bool,
    identity: IdentityConfig,
}

impl Mirage {
    pub fn new() -> Self {
        Self {
            mounts: Vec::new(),
            work_dir: None,
            mkdir: false,
            keep_env: false,
            env_vars: Vec::new(),
            quiet: false,
            seccomp: true,
            identity: IdentityConfig::from_host(),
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

    /// Pass through all host environment variables to the guest.
    pub fn keep_env(mut self, keep: bool) -> Self {
        self.keep_env = keep;
        self
    }

    /// Set or inherit an environment variable in the guest: `KEY=VALUE` to set
    /// a value, `KEY` to inherit from the host. May be called repeatedly.
    pub fn env(mut self, var: impl Into<OsString>) -> Self {
        self.env_vars.push(var.into());
        self
    }

    /// Guest working directory (joined onto the snapped host CWD).
    pub fn workdir(mut self, dir: impl Into<OsString>) -> Self {
        self.work_dir = Some(dir.into());
        self
    }

    /// Create missing host mount directories (like `mkdir -p`).
    pub fn mkdir(mut self, mkdir: bool) -> Self {
        self.mkdir = mkdir;
        self
    }

    /// Redirect the guest's stdio to `/dev/null`.
    pub fn quiet(mut self, quiet: bool) -> Self {
        self.quiet = quiet;
        self
    }

    /// Enable or disable seccomp-bpf syscall filtering (default: true).
    pub fn seccomp(mut self, seccomp: bool) -> Self {
        self.seccomp = seccomp;
        self
    }

    /// Virtual UID for the guest (default: host UID).
    pub fn uid(mut self, uid: u32) -> Self {
        self.identity.uid = uid;
        self.identity.euid = uid;
        self.identity.ruid = uid;
        self.identity.suid = uid;
        self
    }

    /// Virtual GID for the guest (default: host GID).
    pub fn gid(mut self, gid: u32) -> Self {
        self.identity.gid = gid;
        self.identity.egid = gid;
        self.identity.rgid = gid;
        self.identity.sgid = gid;
        self.identity.groups = vec![gid];
        self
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
        cmd: impl AsRef<OsStr>,
        args: impl IntoIterator<Item = impl AsRef<OsStr>>,
    ) -> Result<std::process::ExitStatus> {
        Bootstrap::run(BootstrapOptions {
            mounts: self.mounts,
            work_dir: self.work_dir,
            mkdir: self.mkdir,
            cmd: cmd.as_ref().to_os_string(),
            args: args
                .into_iter()
                .map(|a| a.as_ref().to_os_string())
                .collect(),
            keep_env: self.keep_env,
            env_vars: self.env_vars,
            quiet: self.quiet,
            seccomp: self.seccomp,
            identity: self.identity,
            ..BootstrapOptions::default()
        })
    }
}

impl Default for Mirage {
    fn default() -> Self {
        Self::new()
    }
}

impl Bootstrap {
    /// Run a traced program to completion and return its exit status.
    ///
    /// Convenience wrapper over [`Bootstrap::new`] → `dispatch` →
    /// [`Hypervisor::run`] that hides the Init/ForkChild/ForkParent/Handover
    /// state machine. The lower-level entry point for embedders that need
    /// `BootstrapOptions` directly: describe mounts + command, get back an
    /// [`std::process::ExitStatus`]. Most embedders should prefer
    /// [`Mirage::run`].
    pub fn run(opts: BootstrapOptions) -> Result<std::process::ExitStatus> {
        match Self::new(opts)?.dispatch()? {
            Bootstrap::Handover(success) => Hypervisor::new(*success).run(),
            _ => unreachable!("Bootstrap::dispatch must produce Handover"),
        }
    }

    /// Resolve the guest working directory from CLI args + host CWD + VFS.
    ///
    /// Algorithm:
    /// 1. Walk mounts (latest first takes precedence over depth) to find the
    ///    one whose host path is a prefix of the host CWD.
    /// 2. Compute snapped CWD = mount.guest + suffix (remaining host path after
    ///    the matching host prefix).
    /// 3. If orphaned (no mount covers host CWD): snap to guest root if `/` is
    ///    overmounted, otherwise use host CWD as-is.
    /// 4. If a `work_dir_arg` is given, join it to the snapped CWD.
    pub fn new(opts: BootstrapOptions) -> Result<Self> {
        let BootstrapOptions {
            mounts,
            stats,
            host_cwd,
            host_env,
            work_dir,
            mkdir,
            cmd,
            args,
            keep_env,
            env_vars,
            quiet,
            seccomp,
            identity,
        } = opts;
        let (c_cmd, c_argv, c_envp) =
            Self::build_execv_arguments(cmd, args, keep_env, env_vars, host_env)?;

        // Construct the VFS from the caller's mount list. Relative host paths
        // are resolved against the host CWD, and missing host directories are
        // optionally created (`mkdir`).
        let vfs = VFS::from_mounts(mounts, Arc::clone(&stats), &host_cwd, mkdir)
            .context("Failed to build VFS mount stack")?;

        // Resolve the guest workdir from args + host CWD + VFS. This is
        // bootstrap-only backwards mapping (the host CWD predates mirage).
        let guest_workdir = vfs::resolve_guest_workdir(&vfs, &host_cwd, work_dir.as_deref());

        // Resolve guest workdir → host path. Create if --mkdir.
        let host_workdir = vfs
            .resolve(&guest_workdir, Intent::Read, Links::Stop, Path::new("/"))
            .with_context(|| {
                format!(
                    "Failed to resolve working directory '{}' through VFS",
                    guest_workdir.display()
                )
            })
            .map(|r| r.host_path)?;

        if mkdir && !host_workdir.exists() {
            fs::create_dir_all(&host_workdir).with_context(|| {
                format!("Failed to create workdir at {}", host_workdir.display())
            })?;
        }
        if !host_workdir.exists() {
            anyhow::bail!(
                "Working directory '{}' resolved to '{}' which does not exist on disk. \
                 Use -p/--mkdir to auto-create missing directories.",
                guest_workdir.display(),
                host_workdir.display(),
            );
        }

        let guest_bin_path = c_cmd.clone();
        let resolved_bin = vfs
            .resolve(
                Path::new(OsStr::from_bytes(guest_bin_path.as_bytes())),
                Intent::Read,
                Links::Follow,
                &guest_workdir,
            )
            .with_context(|| format!("Failed to resolve command {:?}", guest_bin_path))?;
        let host_bin_path = &resolved_bin.host_path;
        let guest_exe_path = resolved_bin.guest_path.clone();

        // If the binary has a PT_INTERP that lives inside a mount
        // (e.g. musl ld inside an Alpine rootfs), we must execve the
        // interpreter directly — the kernel resolves the interpreter
        // path before ptrace can virtualize it.
        let (c_host_cmd, argv) = if let Some(interp_guest) = read_elf_interp(host_bin_path)? {
            let resolved_interp = vfs.resolve(
                Path::new(&interp_guest),
                Intent::Read,
                Links::Follow,
                &guest_workdir,
            );
            match resolved_interp {
                Ok(ref ir) if ir.is_mount_transformed => {
                    info!(
                        guest_interp = ?interp_guest,
                        host_interp = %ir.host_path.display(),
                        "PT_INTERP is virtualized, bootstrapping via loader"
                    );
                    // execve the host interpreter. argv[0] = guest interpreter
                    // (display name), argv[1] = guest binary (the interpreter
                    // opens this, but its open is traced and VFS-resolved, so
                    // it must be a guest path that maps through mounts), rest
                    // unchanged (guest paths).
                    let c_interp = ir.host_path.as_path().try_into_cstring().nix()?;
                    let interp_name: CString = interp_guest.clone().try_into_cstring().nix()?;
                    let mut new_argv = vec![interp_name, guest_bin_path.clone()];
                    new_argv.extend(c_argv.into_iter().skip(1));
                    (c_interp, new_argv)
                }
                _ => {
                    let c_bin = host_bin_path.as_path().try_into_cstring().nix()?;
                    (c_bin, c_argv)
                }
            }
        } else {
            let c_bin = host_bin_path.as_path().try_into_cstring().nix()?;
            (c_bin, c_argv)
        };

        Ok(Bootstrap::Init(BootstrapInit {
            vfs,
            stats,
            host_workdir,
            guest_workdir,
            guest_exe_path,
            c_host_cmd,
            argv,
            envp: c_envp,
            quiet,
            identity,
            seccomp,
        }))
    }

    pub fn dispatch(self) -> Result<Self> {
        match self {
            Bootstrap::Init(i) => i.dispatch(),
            Bootstrap::ForkChild(c) => c.dispatch(),
            Bootstrap::ForkParent(p) => p.dispatch().map(|h| Bootstrap::Handover(Box::new(h))),
            res @ Bootstrap::Handover(_) => Ok(res),
        }
    }

    fn build_execv_arguments(
        cmd: OsString,
        args: Vec<OsString>,
        keep_env: bool,
        env_vars: Vec<OsString>,
        host_env: HashMap<OsString, OsString>,
    ) -> Result<(CString, Vec<CString>, Vec<CString>), anyhow::Error> {
        let c_cmd = cmd.clone().try_into_cstring().nix()?;

        let mut full_argv = Vec::with_capacity(1 + args.len());
        full_argv.push(cmd.clone());
        full_argv.extend(args);
        let c_argv: Vec<CString> = full_argv.try_into_cstrings().nix()?;

        let mut env_map: HashMap<OsString, OsString> = if keep_env {
            host_env.clone()
        } else {
            let mut defaults = HashMap::with_capacity(16);
            defaults.insert(
                OsStr::new("PATH").to_os_string(),
                OsStr::new("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
                    .to_os_string(),
            );
            for (key, fallback) in [
                (OsStr::new("HOME"), OsStr::new("/root")),
                (OsStr::new("TERM"), OsStr::new("xterm")),
                (OsStr::new("HOSTNAME"), OsStr::new("mirage")),
            ] {
                let value = host_env
                    .get(key)
                    .cloned()
                    .unwrap_or_else(|| fallback.to_os_string());
                defaults.insert(key.to_os_string(), value);
            }
            defaults
        };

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

        let c_envp: Vec<CString> = env_map
            .iter()
            .map(|(k, v)| {
                let mut entry = k.clone();
                entry.push("=");
                entry.push(v);
                entry
            })
            .try_into_cstrings()
            .nix()?;

        Ok((c_cmd, c_argv, c_envp))
    }
}

impl BootstrapInit {
    fn create_pipe(flags: i32) -> Result<(i32, i32)> {
        let mut fds = [0; 2];
        Errno::result(unsafe { pipe2(fds.as_mut_ptr(), flags) })?;
        let [read_fd, write_fd] = fds;
        Ok((read_fd, write_fd))
    }

    pub fn dispatch(self) -> Result<Bootstrap> {
        let (read_error_fd, write_error_fd) = Self::create_pipe(O_CLOEXEC | O_NONBLOCK)?;

        // Sync pipe: child blocks on read until parent seizes, then parent
        // closes the write end to release the child.
        let (sync_pipe_read, sync_pipe_write) = Self::create_pipe(O_CLOEXEC)?;

        let env_preview = self
            .envp
            .iter()
            .map(|cstring| {
                cstring
                    .to_str()
                    .unwrap_or_else(|e| panic!("Invalid UTF-8 in: {cstring:?}: {e}"))
            })
            .join_enforce(" ", &Truncate::at(200));

        info!(
            host_workdir = ?self.host_workdir,
            host_cmd = ?self.c_host_cmd,
            argv = ?self.argv,
            env_preview,
            "Forking and executing command under tracing hypervisor",
        );

        let seccomp = self.seccomp;
        info!("Seccomp: {}", if seccomp { "enabled" } else { "disabled" });

        match unsafe { fork() } {
            Ok(ForkResult::Child) => {
                unsafe { libc::close(read_error_fd) };
                unsafe { libc::close(sync_pipe_write) };
                Bootstrap::ForkChild(BootstrapForkChild {
                    write_error_fd,
                    sync_pipe_read,
                    host_workdir: self.host_workdir,
                    host_cmd: self.c_host_cmd,
                    argv: self.argv,
                    envp: self.envp,
                    quiet: self.quiet,
                    seccomp,
                })
                .dispatch()
            }
            Ok(ForkResult::Parent { child }) => {
                unsafe { libc::close(write_error_fd) };
                unsafe { libc::close(sync_pipe_read) };
                Bootstrap::ForkParent(BootstrapForkParent {
                    tracee: TraceeThread::new(child),
                    read_error_fd,
                    sync_pipe_write,
                    vfs: self.vfs,
                    stats: self.stats,
                    guest_workdir: self.guest_workdir,
                    guest_exe_path: self.guest_exe_path,
                    quiet: self.quiet,
                    seccomp,
                    identity: self.identity,
                })
                .dispatch()
            }
            Err(e) => Err(anyhow!(e).context("Fork failed")),
        }
    }
}

impl BootstrapForkChild {
    pub fn dispatch(self) -> Result<Bootstrap> {
        let result = (|| -> std::result::Result<(), (StartupStage, Errno)> {
            if self.seccomp {
                self.await_parent_seize()
                    .map_err(StartupStage::AwaitParent.errno_decorator())?;
            } else {
                ptrace::traceme().map_err(StartupStage::Traceme.errno_decorator())?;
                signal::raise(SIGSTOP).map_err(StartupStage::RaiseStop.errno_decorator())?;
            }

            if self.quiet {
                Self::silence().map_err(StartupStage::Silence.errno_decorator())?;
            }

            if self.seccomp {
                // Install seccomp-bpf filter to reduce ptrace stops.
                // PR_SET_NO_NEW_PRIVS is required before installing a filter without
                // CAP_SYS_ADMIN.
                super::seccomp::set_no_new_privs().map_err(|e| (StartupStage::Seccomp, e))?;
                super::seccomp::install_filter().map_err(|e| (StartupStage::Seccomp, e))?;
            }

            if !self.host_workdir.as_os_str().is_empty() {
                chdir(self.host_workdir.as_path())
                    .map_err(StartupStage::Chdir.errno_decorator())?;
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
        let mut buf = [0u8; 1];

        // Pipe barrier: block reading from sync_pipe_read until the parent
        // has SEIZEd us. The parent closes sync_pipe_write after seizing,
        // which makes this read return 0 and unblocks us.
        loop {
            let n = unsafe { libc::read(self.sync_pipe_read, buf.as_mut_ptr() as *mut _, 1) };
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

    fn silence() -> nix::Result<()> {
        use std::os::unix::io::IntoRawFd;

        let dev_null_read = File::open("/dev/null").map_err(|_| Errno::last())?;
        let dev_null_write = File::create("/dev/null").map_err(|_| Errno::last())?;

        let read_fd = dev_null_read.into_raw_fd();
        if unsafe { libc::dup2(read_fd, 0) } == -1 {
            return Err(Errno::last());
        }
        if read_fd > 0 {
            unsafe { libc::close(read_fd) };
        }

        let write_fd = dev_null_write.into_raw_fd();
        if unsafe { libc::dup2(write_fd, 1) } == -1 {
            return Err(Errno::last());
        }
        if unsafe { libc::dup2(write_fd, 2) } == -1 {
            return Err(Errno::last());
        }
        if write_fd > 2 {
            unsafe { libc::close(write_fd) };
        }

        Ok(())
    }
}

impl BootstrapForkParent {
    fn dispatch(mut self) -> anyhow::Result<BootstrapHandover> {
        let child_pid = self.tracee.pid;
        let total_start = Instant::now();

        let status = if self.seccomp {
            // 1. SEIZE the child with all ptrace options at once. Unlike TRACEME +
            //    setoptions, SEIZE sets options atomically. It also enables
            //    PTRACE_EVENT_SECCOMP for future BPF integration.
            //
            //    The child is blocked on the sync pipe and won't run until we
            //    close sync_pipe_write below, so there's no race.
            let full_opts = ptrace::Options::PTRACE_O_EXITKILL
                | ptrace::Options::PTRACE_O_TRACESYSGOOD
                | ptrace::Options::PTRACE_O_TRACEEXEC
                | ptrace::Options::PTRACE_O_TRACEFORK
                | ptrace::Options::PTRACE_O_TRACEVFORK
                | ptrace::Options::PTRACE_O_TRACECLONE
                | ptrace::Options::PTRACE_O_TRACEEXIT
                | ptrace::Options::PTRACE_O_TRACESECCOMP;

            seize(child_pid, full_opts).with_context(|| {
                format!(
                    "Failed to seize child {:?} with options {:?}",
                    child_pid, full_opts,
                )
            })?;

            // 2. Interrupt the child so it stops (it's currently blocked on the pipe).
            //    PTRACE_INTERRUPT is race-free since the child is genuinely stopped on the
            //    pipe read, not executing any syscalls.
            interrupt(child_pid).context("Failed to interrupt child after seize")?;

            // 3. Wait for the interrupt stop, draining any intermediate events.
            loop {
                let status = waitpid(child_pid, None).context("Failed initial waitpid")?;
                match status {
                    WaitStatus::PtraceEvent(_, SIGTRAP, event)
                        if event == ptrace::Event::PTRACE_EVENT_STOP as i32 =>
                    {
                        break;
                    }
                    WaitStatus::PtraceEvent(_, _, _) => {
                        ptrace::cont(child_pid, None).with_context(|| {
                            format!("Failed to cont after early event {:?}", status)
                        })?;
                    }
                    // Signals (e.g. SIGWINCH) can arrive here too — forward and keep waiting.
                    WaitStatus::Stopped(pid, sig) => {
                        resume_cont(pid, Some(sig)).with_context(|| {
                            format!("Failed to forward signal {:?} during interrupt wait", sig)
                        })?;
                    }
                    other => {
                        bail!("Unexpected status waiting for interrupt: {:?}", other);
                    }
                }
            }

            // 4. Release the sync pipe barrier so the child can proceed to execve. The
            //    child is now in a ptrace stop, so closing the pipe here is safe.
            unsafe { libc::close(self.sync_pipe_write) };

            // 5. Let the child continue until execve completes.
            ptrace::cont(child_pid, None).context("Failed to continue child after interrupt")?;

            // 6. WAIT FOR EXECVE STOP. The kernel stops the child before the first
            //    instruction of the new binary. Drain any intermediate events (e.g., CLONE
            //    from bash spawning subshells).
            loop {
                let status = waitpid(child_pid, None).context("Failed waiting for execve stop")?;
                match status {
                    WaitStatus::PtraceEvent(_, SIGTRAP, event)
                        if event == ptrace::Event::PTRACE_EVENT_EXEC as i32 =>
                    {
                        break status;
                    }
                    WaitStatus::PtraceEvent(_, _, _) => {
                        ptrace::cont(child_pid, None).with_context(|| {
                            format!("Failed to cont after intermediate event {:?}", status)
                        })?;
                    }
                    WaitStatus::Exited(_, code) => {
                        if let Ok(Some((stage, errno))) =
                            Self::read_child_status_pipe(self.read_error_fd, child_pid)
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
                    // under high parallelism. Forward them and keep waiting rather than bailing.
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
        } else {
            // 1. Catch raise(SIGSTOP) from the child
            let status = waitpid(child_pid, None).context("Failed initial waitpid")?;
            match status {
                WaitStatus::Stopped(_, linux::signal::Signal::Posix(SIGSTOP)) => {}
                _ => bail!("Unexpected status waiting for SIGSTOP: {:?}", status),
            }

            // 2. Set minimal flags. TRACEEXEC is key. EXITKILL for safety.
            let minimal_opts = ptrace::Options::PTRACE_O_EXITKILL
                | ptrace::Options::PTRACE_O_TRACESYSGOOD
                | ptrace::Options::PTRACE_O_TRACEEXEC;

            ptrace::setoptions(child_pid, minimal_opts).with_context(|| {
                format!(
                    "Failed to set ptrace options for child {:?}: {:?}",
                    child_pid, minimal_opts,
                )
            })?;

            // 3. Let the child continue until EXECVE is done.
            // We use CONT to skip the old address space's dying breaths.
            ptrace::cont(child_pid, None).context("Failed to continue child")?;

            // 4. WAIT FOR EXECVE STOP
            // The kernel stops the child exactly before the first instruction of the new
            // binary. Drain signals (e.g. SIGWINCH from terminal resize under
            // high parallelism) by forwarding them and looping, same as the
            // seccomp path above.
            loop {
                let status = waitpid(child_pid, None).context("Failed waiting for execve stop")?;
                match status {
                    WaitStatus::PtraceEvent(_, SIGTRAP, event)
                        if event == ptrace::Event::PTRACE_EVENT_EXEC as i32 =>
                    {
                        break status;
                    }
                    WaitStatus::Stopped(pid, sig) => {
                        resume_cont(pid, Some(sig)).with_context(|| {
                            format!("Failed to forward signal {:?} during execve wait", sig)
                        })?;
                    }
                    other => {
                        bail!("Unexpected status waiting for execve stop: {:?}", other);
                    }
                }
            }
        };

        // Check error pipe to see if execve (or previous steps) failed
        if let Ok(Some((stage, errno))) =
            Self::read_child_status_pipe(self.read_error_fd, child_pid)
        {
            return Err(errno).context(format!("Child startup failed at stage [{:?}]", stage));
        }

        if status
            == WaitStatus::PtraceEvent(child_pid, SIGTRAP, ptrace::Event::PTRACE_EVENT_EXEC as i32)
        {
            if !self.seccomp {
                // Enable fork/vfork/clone/exit tracing so the hypervisor can
                // supervise the entire process tree, not just the root child.
                let full_opts = ptrace::Options::PTRACE_O_EXITKILL
                    | ptrace::Options::PTRACE_O_TRACESYSGOOD
                    | ptrace::Options::PTRACE_O_TRACEEXEC
                    | ptrace::Options::PTRACE_O_TRACEFORK
                    | ptrace::Options::PTRACE_O_TRACEVFORK
                    | ptrace::Options::PTRACE_O_TRACECLONE
                    | ptrace::Options::PTRACE_O_TRACEEXIT;

                ptrace::setoptions(child_pid, full_opts).with_context(|| {
                    format!(
                        "Failed to set full ptrace options for child {:?}",
                        child_pid
                    )
                })?;
            }

            // Create the root thread supervisor
            #[allow(clippy::arc_with_non_send_sync)]
            let mut root_thread = TracedThread::new(
                self.tracee,
                &mut self.vfs,
                Arc::clone(&self.stats),
                &self.identity,
            );

            if !self.seccomp {
                // When seccomp is disabled, we resume from PTRACE_EVENT_EXEC using
                // PTRACE_SYSCALL. The kernel skips the entry stop of the currently
                // executing execve() and stops at its exit stop.
                //
                // We seed current_syscall so the hypervisor knows we are in the
                // exit path of the initial execve().
                root_thread.work.current_syscall = Some(CurrentSyscall::new(
                    Sysnr::execve,
                    [0; 6],
                    ProgramState::default(),
                ));
            }

            {
                let mut env_mut = root_thread.env.borrow_mut();

                // Set the guest's cwd, so that relative paths resolve correctly
                env_mut.cwd = self.guest_workdir.clone();
                // Track the exec'd binary's guest path for /proc/self/exe synthesis
                env_mut.exe_guest_path = Some(self.guest_exe_path.clone());
            }

            // Snapshot inherited path FDs so *at syscalls can resolve
            // relative paths against them
            self.populate_initial_fds(&mut root_thread)?;

            let bootstrap_time = total_start.elapsed();
            debug!(
                "[bench] bootstrap: {:.2}ms",
                bootstrap_time.as_micros() as f64 / 1000.0
            );
            self.stats.borrow_mut().bootstrap_time = bootstrap_time;

            Ok(BootstrapHandover {
                vfs: self.vfs,
                stats: self.stats,
                root_thread,
                seccomp: self.seccomp,
                identity: self.identity,
            })
        } else {
            bail!("Child did not reach execve. Status: {:?}", status);
        }
    }

    fn read_child_status_pipe(
        read_fd: i32,
        child: Pid,
    ) -> Result<Option<(StartupStage, Errno)>, anyhow::Error> {
        // The pipe is O_NONBLOCK. Protocol: child writes exactly 8 bytes (
        // [stage: i32, errno: i32]) on failure before calling _exit(1). On
        // successful execve, the write end is closed by CLOEXEC, making read()
        // return 0.
        //
        // We use poll(2) to wait for the pipe to become readable rather than
        // sleep-spinning on EAGAIN. This handles two cases efficiently:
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
        // - 0 < bytes < 8: partial read — should not occur since 8-byte pipe writes are
        //   atomic (well under PIPE_BUF), but handled defensively.
        // - other errno: unexpected fd error; bail immediately.
        let result = (|| -> Result<Option<(StartupStage, Errno)>, anyhow::Error> {
            let startup_err = loop {
                // Block until the pipe is readable or a 5s safety timeout fires.
                // 5s is generous enough that no real startup will hit it; if we
                // do time out it means the child died without touching the pipe.
                let mut pfd = libc::pollfd {
                    fd: read_fd,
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
                    match nix::sys::wait::waitpid(child, Some(nix::sys::wait::WaitPidFlag::WNOHANG))
                    {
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
                let bytes = unsafe { libc::read(read_fd, err_buf.as_mut_ptr() as *mut _, 8) };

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
        })();

        unsafe { libc::close(read_fd) };
        result
    }

    fn populate_initial_fds(&self, thread: &mut TracedThread) -> Result<()> {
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
                        let guest_path = vfs::mask_host_path(&self.vfs, &path);
                        thread.env.borrow_mut().fd_paths.insert(raw_fd, guest_path);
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
mod tests {
    use super::*;
    use crate::tracer::vfs::Mount;
    #[cfg(target_arch = "x86_64")]
    use nix::sys::signal::{SIGKILL, kill};
    use std::ffi::CStr;
    #[cfg(target_arch = "x86_64")]
    use std::{thread, time::Duration};

    fn parse_envp(envp: &[CString]) -> Vec<(&str, &str)> {
        envp.iter()
            .map(|cs| {
                let s = CStr::to_str(cs).unwrap();
                let (k, v) = s.split_once('=').unwrap();
                (k, v)
            })
            .collect()
    }

    fn env_map(envp: &[CString]) -> HashMap<&str, &str> {
        parse_envp(envp).into_iter().collect()
    }

    #[test]
    fn test_keep_env_inherits_all_host_vars() {
        unsafe {
            std::env::set_var("MIRAGE_TEST_KEEP_1", "hello");
            std::env::set_var("MIRAGE_TEST_KEEP_2", "world");
        }
        let host_env = std::env::vars_os().collect();
        let (_, _, envp) =
            Bootstrap::build_execv_arguments("cmd".into(), vec![], true, vec![], host_env).unwrap();
        let map = env_map(&envp);
        assert_eq!(map.get("MIRAGE_TEST_KEEP_1").copied(), Some("hello"));
        assert_eq!(map.get("MIRAGE_TEST_KEEP_2").copied(), Some("world"));
        unsafe {
            std::env::remove_var("MIRAGE_TEST_KEEP_1");
            std::env::remove_var("MIRAGE_TEST_KEEP_2");
        }
    }

    #[test]
    fn test_no_keep_env_has_sane_defaults() {
        unsafe {
            std::env::remove_var("MIRAGE_TEST_UNSET_XYZ");
        }
        let host_env = std::env::vars_os().collect();
        let (_, _, envp) =
            Bootstrap::build_execv_arguments("cmd".into(), vec![], false, vec![], host_env)
                .unwrap();
        let map = env_map(&envp);
        assert!(map.contains_key("PATH"), "PATH should be set");
        assert!(map.contains_key("HOME"), "HOME should be set");
        assert!(map.contains_key("TERM"), "TERM should be set");
        assert!(
            map.contains_key("HOSTNAME"),
            "HOSTNAME should be set (from host or fallback)"
        );
        assert!(
            !map.contains_key("MIRAGE_TEST_UNSET_XYZ"),
            "arbitrary host vars should not leak"
        );
    }

    #[test]
    fn test_no_keep_env_defaults_fall_back_when_host_has_value() {
        unsafe {
            std::env::set_var("HOME", "/home/testuser");
        }
        let host_env = std::env::vars_os().collect();
        let (_, _, envp) =
            Bootstrap::build_execv_arguments("cmd".into(), vec![], false, vec![], host_env)
                .unwrap();
        let map = env_map(&envp);
        assert_eq!(
            map.get("HOME").copied(),
            Some("/home/testuser"),
            "should inherit host value when present"
        );
        unsafe {
            std::env::remove_var("HOME");
        }
    }

    #[test]
    fn test_no_keep_env_defaults_use_fallback_when_host_missing() {
        unsafe {
            std::env::remove_var("MIRAGE_TEST_HOSTNAME_FALLBACK");
        }
        let host_env = std::env::vars_os().collect();
        let (_, _, envp) = Bootstrap::build_execv_arguments(
            "cmd".into(),
            vec![],
            false,
            vec!["MIRAGE_TEST_HOSTNAME_FALLBACK=mirage".into()],
            host_env,
        )
        .unwrap();
        let map = env_map(&envp);
        assert_eq!(
            map.get("MIRAGE_TEST_HOSTNAME_FALLBACK").copied(),
            Some("mirage"),
            "explicit -e should set value"
        );
        unsafe {
            std::env::remove_var("MIRAGE_TEST_HOSTNAME_FALLBACK");
        }
    }

    #[test]
    fn test_env_key_value_overrides_default() {
        let host_env = std::env::vars_os().collect();
        let (_, _, envp) = Bootstrap::build_execv_arguments(
            "cmd".into(),
            vec![],
            false,
            vec!["HOME=/jail".into()],
            host_env,
        )
        .unwrap();
        let map = env_map(&envp);
        assert_eq!(map.get("HOME").copied(), Some("/jail"));
    }

    #[test]
    fn test_env_key_value_sets_new_var() {
        let host_env = std::env::vars_os().collect();
        let (_, _, envp) = Bootstrap::build_execv_arguments(
            "cmd".into(),
            vec![],
            false,
            vec!["CUSTOM_VAR=custom_value".into()],
            host_env,
        )
        .unwrap();
        let map = env_map(&envp);
        assert_eq!(map.get("CUSTOM_VAR").copied(), Some("custom_value"));
    }

    #[test]
    fn test_env_key_only_inherits_from_host() {
        unsafe {
            std::env::set_var("MIRAGE_TEST_INHERIT", "inherited_val");
        }
        let host_env = std::env::vars_os().collect();
        let (_, _, envp) = Bootstrap::build_execv_arguments(
            "cmd".into(),
            vec![],
            false,
            vec!["MIRAGE_TEST_INHERIT".into()],
            host_env,
        )
        .unwrap();
        let map = env_map(&envp);
        assert_eq!(
            map.get("MIRAGE_TEST_INHERIT").copied(),
            Some("inherited_val")
        );
        unsafe {
            std::env::remove_var("MIRAGE_TEST_INHERIT");
        }
    }

    #[test]
    fn test_env_key_only_missing_from_host_is_skipped() {
        unsafe {
            std::env::remove_var("MIRAGE_TEST_NOEXIST_12345");
        }
        let host_env = std::env::vars_os().collect();
        let (_, _, envp) = Bootstrap::build_execv_arguments(
            "cmd".into(),
            vec![],
            false,
            vec!["MIRAGE_TEST_NOEXIST_12345".into()],
            host_env,
        )
        .unwrap();
        let map = env_map(&envp);
        assert!(
            !map.contains_key("MIRAGE_TEST_NOEXIST_12345"),
            "key should NOT be present when not on host and no =value given"
        );
    }

    #[test]
    fn test_env_overrides_keep_env() {
        unsafe {
            std::env::set_var("MIRAGE_TEST_OVERRIDE", "original");
        }
        let host_env = std::env::vars_os().collect();
        let (_, _, envp) = Bootstrap::build_execv_arguments(
            "cmd".into(),
            vec![],
            true,
            vec!["MIRAGE_TEST_OVERRIDE=replaced".into()],
            host_env,
        )
        .unwrap();
        let map = env_map(&envp);
        assert_eq!(map.get("MIRAGE_TEST_OVERRIDE").copied(), Some("replaced"));
        unsafe {
            std::env::remove_var("MIRAGE_TEST_OVERRIDE");
        }
    }

    #[test]
    fn test_multiple_env_vars() {
        unsafe {
            std::env::set_var("MIRAGE_TEST_A", "a_host");
        }
        let host_env = std::env::vars_os().collect();
        let (_, _, envp) = Bootstrap::build_execv_arguments(
            "cmd".into(),
            vec![],
            false,
            vec![
                "MIRAGE_TEST_B=explicit".into(),
                "MIRAGE_TEST_A".into(),
                "MIRAGE_TEST_C=another".into(),
            ],
            host_env,
        )
        .unwrap();
        let map = env_map(&envp);
        assert_eq!(
            map.get("MIRAGE_TEST_A").copied(),
            Some("a_host"),
            "inherit from host"
        );
        assert_eq!(
            map.get("MIRAGE_TEST_B").copied(),
            Some("explicit"),
            "explicit set"
        );
        assert_eq!(
            map.get("MIRAGE_TEST_C").copied(),
            Some("another"),
            "explicit set"
        );
        unsafe {
            std::env::remove_var("MIRAGE_TEST_A");
        }
    }

    #[test]
    fn test_argv_preserved() {
        let host_env = std::env::vars_os().collect();
        let (c_cmd, c_argv, _) = Bootstrap::build_execv_arguments(
            "mycmd".into(),
            vec!["--flag".into(), "arg1".into()],
            false,
            vec![],
            host_env,
        )
        .unwrap();
        assert_eq!(CStr::to_str(&c_cmd).unwrap(), "mycmd");
        let args: Vec<&str> = c_argv.iter().map(|cs| CStr::to_str(cs).unwrap()).collect();
        assert_eq!(args, vec!["mycmd", "--flag", "arg1"]);
    }

    // --- read_child_status_pipe ---
    //
    // These tests fork child processes and exercise pipe-based IPC. They are
    // gated to x86_64 because QEMU user-mode emulation crashes when handling
    // fork() + signal delivery on aarch64 (qemu-aarch64-static internal
    // SIGSEGV at addr 0x20).

    /// Helper: create a non-blocking pipe. Returns (read_fd, write_fd).
    #[cfg(target_arch = "x86_64")]
    fn create_test_pipe() -> (i32, i32) {
        let mut fds = [0; 2];
        Errno::result(unsafe { pipe2(fds.as_mut_ptr(), O_NONBLOCK) }).unwrap();
        let [read_fd, write_fd] = fds;
        (read_fd, write_fd)
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_read_child_status_pipe_execve_success() {
        let (read_fd, write_fd) = create_test_pipe();

        match unsafe { fork() }.unwrap() {
            ForkResult::Child => {
                unsafe { libc::close(read_fd) };
                // Simulate execve success: close write end (CLOEXEC would do
                // this), then stay alive until the parent signals us. In the
                // real bootstrap the child execve's and never exits with code
                // 0, so _exit(0) here would race the parent's read().
                unsafe { libc::close(write_fd) };
                unsafe { libc::pause() };
                unsafe { libc::_exit(0) };
            }
            ForkResult::Parent { child } => {
                unsafe { libc::close(write_fd) };
                let result = BootstrapForkParent::read_child_status_pipe(read_fd, child);
                assert!(result.is_ok(), "expected Ok, got {result:?}");
                assert_eq!(result.unwrap(), None);

                let _ = kill(child, SIGKILL);
                let _ = nix::sys::wait::waitpid(child, None);
            }
        }
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_read_child_status_pipe_startup_error() {
        let (read_fd, write_fd) = create_test_pipe();

        match unsafe { fork() }.unwrap() {
            ForkResult::Child => {
                unsafe { libc::close(read_fd) };
                let err_data = [StartupStage::Seccomp as i32, Errno::EPERM as i32];
                unsafe {
                    libc::write(write_fd, err_data.as_ptr() as *const _, 8);
                    libc::close(write_fd);
                    libc::_exit(1);
                }
            }
            ForkResult::Parent { child } => {
                unsafe { libc::close(write_fd) };
                let result = BootstrapForkParent::read_child_status_pipe(read_fd, child);
                assert!(result.is_ok(), "expected Ok, got {result:?}");
                let (stage, _errno): (StartupStage, Errno) =
                    result.unwrap().expect("expected Some(error)");
                assert_eq!(stage, StartupStage::Seccomp);
                let _ = nix::sys::wait::waitpid(child, None);
            }
        }
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_read_child_status_pipe_child_dies_without_writing() {
        let (read_fd, write_fd) = create_test_pipe();

        match unsafe { fork() }.unwrap() {
            ForkResult::Child => {
                unsafe { libc::close(read_fd) };
                // Exit immediately without touching the pipe.
                unsafe { libc::_exit(42) };
            }
            ForkResult::Parent { child } => {
                unsafe { libc::close(write_fd) };
                let result = BootstrapForkParent::read_child_status_pipe(read_fd, child);
                // The child may die before or after our first read, so we can
                // get either Ok(None) (EOF before we notice death) or
                // Err("Child died...") (EAGAIN then waitpid sees it). Either is
                // acceptable as long as we don't hang.
                match result {
                    Ok(None) => {}
                    Err(e) => {
                        let msg = e.to_string();
                        assert!(
                            msg.contains("Child died during startup")
                                || msg.contains("Unexpected return value")
                                || msg.contains("Partial read"),
                            "unexpected error: {msg}"
                        );
                    }
                    Ok(Some(_)) => panic!("unexpected success with error data"),
                }
                let _ = nix::sys::wait::waitpid(child, None);
            }
        }
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_read_child_status_pipe_slow_child_succeeds() {
        // With poll(2) and a 5s timeout, a child that takes 500ms to close the
        // pipe (simulating a slow execve) must now succeed rather than timeout.
        // Previously with the 200ms spin-loop this would have timed out.
        let (read_fd, write_fd) = create_test_pipe();

        match unsafe { fork() }.unwrap() {
            ForkResult::Child => {
                unsafe { libc::close(read_fd) };
                // Simulate a slow-starting child: sleep 500ms then close write
                // end to signal execve success.
                thread::sleep(Duration::from_millis(500));
                unsafe { libc::close(write_fd) };
                unsafe { libc::_exit(0) };
            }
            ForkResult::Parent { child } => {
                unsafe { libc::close(write_fd) };
                let result = BootstrapForkParent::read_child_status_pipe(read_fd, child);
                assert!(result.is_ok(), "expected Ok for slow child, got {result:?}");
                assert_eq!(result.unwrap(), None);

                let _ = nix::sys::wait::waitpid(child, None);
            }
        }
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_read_child_status_pipe_fd_always_closed() {
        // Verify the fd is closed even when the function returns an error.
        let (read_fd, _write_fd) = create_test_pipe();

        // Use a bogus PID that doesn't exist. read() will return EAGAIN
        // (empty pipe), then waitpid on a non-child will fail with ECHILD,
        // causing an error return. The fd should still be closed.
        let bogus = Pid::from_raw(999999);
        let result = BootstrapForkParent::read_child_status_pipe(read_fd, bogus);
        assert!(result.is_err());

        // read_fd should now be closed. Check with fcntl to avoid a double-close race
        // condition.
        let rc = unsafe { libc::fcntl(read_fd, libc::F_GETFD) };
        assert_eq!(rc, -1);
        assert_eq!(Errno::last(), Errno::EBADF);
    }

    // --- resolve_guest_workdir ---

    #[test]
    fn test_workdir_snap_to_deepest_mount() {
        let tmp = tempfile::tempdir().unwrap();
        let host_a = tmp.path().join("a");
        let host_ab = host_a.join("b");
        let host_abc = host_ab.join("c");
        std::fs::create_dir_all(&host_abc).unwrap();

        let mut vfs = VFS::default();
        vfs.push_mount(
            Mount::Bind {
                mount_point: PathBuf::from("/mnt1"),
                host: host_a.clone(),
                mode: Some(super::super::vfs::AccessMode::ReadOnly),
            },
            Path::new("/"),
            false,
        )
        .unwrap();
        vfs.push_mount(
            Mount::Bind {
                mount_point: PathBuf::from("/mnt2"),
                host: host_ab.clone(),
                mode: Some(super::super::vfs::AccessMode::ReadOnly),
            },
            Path::new("/"),
            false,
        )
        .unwrap();
        let resolved = vfs::resolve_guest_workdir(&vfs, &host_abc, None);
        assert_eq!(
            resolved,
            PathBuf::from("/mnt2/c"),
            "Should snap to the deepest matching mount point and preserve subpath"
        );
    }

    #[test]
    fn test_workdir_orphan_snaps_to_root() {
        let tmp = tempfile::tempdir().unwrap();
        let jail = tmp.path().join("jail");
        let other = tmp.path().join("other");
        std::fs::create_dir_all(&jail).unwrap();
        std::fs::create_dir_all(&other).unwrap();

        let mut vfs = VFS::default();
        vfs.push_mount(
            Mount::Bind {
                mount_point: PathBuf::from("/"),
                host: jail.clone(),
                mode: Some(super::super::vfs::AccessMode::ReadOnly),
            },
            Path::new("/"),
            false,
        )
        .unwrap();

        let resolved = vfs::resolve_guest_workdir(&vfs, &other, None);
        assert_eq!(
            resolved,
            PathBuf::from("/"),
            "Orphaned host CWD should snap to guest root if it's overmounted"
        );
    }

    #[test]
    fn test_workdir_reverse_mount_shadowing() {
        let tmp = tempfile::tempdir().unwrap();
        let host_dir = tmp.path().join("dir");
        std::fs::create_dir_all(&host_dir).unwrap();

        let mut vfs = VFS::default();
        vfs.push_mount(
            Mount::Bind {
                mount_point: PathBuf::from("/mnt1"),
                host: host_dir.clone(),
                mode: Some(super::super::vfs::AccessMode::ReadOnly),
            },
            Path::new("/"),
            false,
        )
        .unwrap();
        vfs.push_mount(
            Mount::Bind {
                mount_point: PathBuf::from("/mnt2"),
                host: host_dir.clone(),
                mode: Some(super::super::vfs::AccessMode::ReadOnly),
            },
            Path::new("/"),
            false,
        )
        .unwrap();

        let resolved = vfs::resolve_guest_workdir(&vfs, &host_dir, None);
        assert_eq!(
            resolved,
            PathBuf::from("/mnt2"),
            "Most recently pushed mount sharing the same host path should win"
        );
    }

    #[test]
    fn test_workdir_with_offset_arg() {
        let tmp = tempfile::tempdir().unwrap();
        let host_dir = tmp.path().join("dir");
        std::fs::create_dir_all(&host_dir).unwrap();

        let mut vfs = VFS::default();
        vfs.push_mount(
            Mount::Bind {
                mount_point: PathBuf::from("/app"),
                host: host_dir.clone(),
                mode: Some(super::super::vfs::AccessMode::ReadWrite),
            },
            Path::new("/"),
            false,
        )
        .unwrap();

        let resolved = vfs::resolve_guest_workdir(&vfs, &host_dir, Some(OsStr::new("src")));
        assert_eq!(
            resolved,
            PathBuf::from("/app/src"),
            "Workdir arg should join relative to snapped CWD"
        );
    }

    #[test]
    fn test_bootstrap_options_env_free() {
        let opts = BootstrapOptions::default();
        assert!(opts.seccomp, "seccomp should default to true");
        assert!(
            !opts.host_cwd.as_os_str().is_empty(),
            "host_cwd should be snapshotted"
        );

        let handle = std::thread::spawn(move || {
            let _ = opts.host_env.len();
            let _ = opts.host_cwd.display();
        });
        handle.join().unwrap();
    }

    #[test]
    fn test_mirage_seccomp_builder() {
        let mirage = Mirage::new().seccomp(false);
        assert!(
            !mirage.seccomp,
            "seccomp(false) should set seccomp to false"
        );
    }
}
