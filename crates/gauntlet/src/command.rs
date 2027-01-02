use std::{
    collections::HashMap,
    env,
    ffi::{OsStr, OsString},
    iter::chain,
    net::TcpListener,
    os::unix::io::IntoRawFd,
    path::PathBuf,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use anyhow::Context;
use duct::cmd;
use os_pipe::{PipeReader, PipeWriter, pipe};

use util::io::{CaptureData, SharedCapture, TieredCapture};

use mirage::{Child, Mount, Output, Pipeline, Stdio};

use crate::{
    Gauntlet, GauntletTemp, Result, TestError,
    args::IntoArgs,
    async_util::ChildExt,
    capture::{self, StreamType},
    mount::MountExt,
    output::{Capture, Invocation, OutputInspector, Report},
    settings::{
        CAPTURE_COMPRESSED_MEMORY_THRESHOLD, CAPTURE_LOG_COMPRESSED_MEMORY_THRESHOLD,
        CAPTURE_LOG_RAW_MEMORY_THRESHOLD, CAPTURE_RAW_MEMORY_THRESHOLD,
    },
};

/// Which execution backend a command runs through.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Execution {
    /// Spawn the `mirage` CLI binary (arg parsing + VFS construction).
    #[default]
    Binary,
    /// Call the embedded library (`Mirage::run`) directly inline in the test
    /// process.
    Library,
}

#[must_use = "Command must be executed with .ok(), .err(), .exit(), .start(), or .output()"]
#[derive(Clone, Debug)]
pub struct Command {
    run_file_base_path: PathBuf,
    mirage_cmd_path: PathBuf,
    execution: Execution,
    seccomp: bool,
    init_mode: Option<bool>,
    root_identity: Option<bool>,
    clear_env: Option<bool>,
    gauntlet_mounts: Vec<Mount>,
    gauntlet_envs: HashMap<OsString, OsString>,
    gauntlet_workdir: Option<OsString>,
    rootfs: Option<Mount>,
    scout_mount: Option<Mount>,
    program: OsString,
    args: Vec<OsString>,
    mounts: Vec<Mount>,
    envs: HashMap<OsString, OsString>,
    guest_envs: Vec<OsString>,
    tracer_envs: HashMap<OsString, OsString>,
    workdir: Option<OsString>,
    mkdir: bool,
    uid: Option<u32>,
    gid: Option<u32>,
    hostname: Option<OsString>,
    domainname: Option<OsString>,
    inherit_fds: Vec<std::os::unix::io::RawFd>,
    context_store: GauntletTemp,
    timeout: Option<Duration>,
    stdin_path: Option<PathBuf>,
    bench_echo: bool,
    /// Embedder-only stdio: `None` = default (`Inherit` stdin, `Piped`
    /// stdout/stderr); see [`Command::start`]/[`Command::output`].
    stdin: Option<Stdio>,
    stdout: Option<Stdio>,
    stderr: Option<Stdio>,
    /// Embedder-only raw-fd overrides (win over [`Command::stdin`]/etc).
    stdin_fd: Option<std::os::unix::io::RawFd>,
    stdout_fd: Option<std::os::unix::io::RawFd>,
    stderr_fd: Option<std::os::unix::io::RawFd>,
}

/// The outcome of executing a command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommandStatus {
    /// The process exited normally with the given exit code.
    Exit(i32),
    /// The process was killed by a signal (or otherwise terminated
    /// without an exit code).
    Signal,
    Timeout(Duration),
}

impl CommandStatus {
    /// Returns the exit code if the process exited normally.
    pub fn code(&self) -> Option<i32> {
        match self {
            CommandStatus::Exit(code) => Some(*code),
            _ => None,
        }
    }
}

impl Command {
    pub fn from_gauntlet(gauntlet: &Gauntlet, program: OsString, args: Vec<OsString>) -> Self {
        Self {
            run_file_base_path: gauntlet.tmp.run_file_base_path(),
            mirage_cmd_path: gauntlet.env.mirage_cmd_path.clone(),
            execution: gauntlet.execution,
            seccomp: gauntlet.seccomp,
            init_mode: gauntlet.init_mode,
            root_identity: gauntlet.root_identity,
            clear_env: gauntlet.clear_env,
            gauntlet_mounts: gauntlet.mounts.clone(),
            gauntlet_envs: gauntlet.envs.clone(),
            gauntlet_workdir: gauntlet.workdir.clone(),
            rootfs: gauntlet.rootfs.clone(),
            scout_mount: Some(gauntlet.env.scout.mount()),
            program,
            args,
            mounts: Vec::new(),
            envs: HashMap::new(),
            guest_envs: Vec::new(),
            tracer_envs: HashMap::new(),
            workdir: None,
            mkdir: gauntlet.mkdir,
            uid: gauntlet.uid,
            gid: gauntlet.gid,
            hostname: gauntlet.hostname.clone(),
            domainname: gauntlet.domainname.clone(),
            inherit_fds: gauntlet.inherit_fds.clone(),
            context_store: gauntlet.tmp.clone(),
            timeout: gauntlet.timeout,
            stdin_path: None,
            bench_echo: false,
            stdin: None,
            stdout: None,
            stderr: None,
            stdin_fd: None,
            stdout_fd: None,
            stderr_fd: None,
        }
    }

    /// Run through the CLI binary backend (default).
    pub fn via_binary(mut self) -> Self {
        self.execution = Execution::Binary;
        self
    }

    /// Run through the embedded library backend (`Mirage::run`).
    pub fn via_library(mut self) -> Self {
        self.execution = Execution::Library;
        self
    }

    pub fn execution(&self) -> Execution {
        self.execution
    }

    /// Build a `/bin/sh -ec <script>` command (accepts owned or borrowed string-likes).
    pub fn sh(gauntlet: &Gauntlet, script: impl Into<OsString>) -> Self {
        Self::from_gauntlet(
            gauntlet,
            OsStr::new("/bin/sh").to_os_string(),
            vec![OsStr::new("-ec").to_os_string(), script.into()],
        )
    }

    /// Build a command for `program` (accepts owned or borrowed string-likes).
    pub fn cmd(gauntlet: &Gauntlet, program: impl Into<OsString>) -> Self {
        Self::from_gauntlet(gauntlet, program.into(), Vec::new())
    }

    /// Build a command for `program` with `args`.
    pub fn cmd_with_args(
        gauntlet: &Gauntlet,
        program: impl Into<OsString>,
        args: impl IntoArgs,
    ) -> Self {
        Self::from_gauntlet(gauntlet, program.into(), args.into_args())
    }

    /// Append a single argument (accepts owned or borrowed string-likes).
    pub fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.args.push(arg.into());
        self
    }

    /// Append a pair of arguments (e.g. a flag and its value).
    pub fn arg_pair(self, arg: impl Into<OsString>, val: impl Into<OsString>) -> Self {
        self.arg(arg).arg(val)
    }

    pub fn args(mut self, args: impl IntoArgs) -> Self {
        self.args.extend(args.into_args());
        self
    }

    pub fn mount(mut self, mount: Mount) -> Self {
        self.mounts.push(mount);
        self
    }

    pub fn scout(self) -> Self {
        match self.scout_mount.clone() {
            Some(mount) => self.mount(mount),
            None => self,
        }
    }

    pub fn mounts(mut self, mounts: Vec<Mount>) -> Self {
        self.mounts.extend(mounts);
        self
    }

    /// Start the guest with a clean environment (`--clear-env`).
    pub fn clear_env(mut self, clear: bool) -> Self {
        self.clear_env = Some(clear);
        self
    }

    /// Set an environment variable (accepts owned or borrowed string-likes).
    pub fn env(mut self, key: impl Into<OsString>, val: impl Into<OsString>) -> Self {
        self.envs.insert(key.into(), val.into());
        self
    }

    /// Set multiple environment variables from `(key, value)` pairs.
    pub fn envs<K: Into<OsString>, V: Into<OsString>>(
        mut self,
        envs: impl IntoIterator<Item = (K, V)>,
    ) -> Self {
        self.envs
            .extend(envs.into_iter().map(|(k, v)| (k.into(), v.into())));
        self
    }

    /// Pass an explicit guest environment assignment (`-e KEY=VAL` in binary
    /// mode, `Mirage::env("KEY=VAL")` in library mode).
    pub fn guest_env(mut self, key: impl Into<OsString>, val: impl Into<OsString>) -> Self {
        let mut entry = key.into();
        entry.push("=");
        entry.push(val.into());
        self.guest_envs.push(entry);
        self
    }

    /// Inherit a single host environment variable into the guest (`-e KEY` in
    /// binary mode, `Mirage::env("KEY")` in library mode).
    pub fn guest_inherit_env(mut self, key: impl Into<OsString>) -> Self {
        self.guest_envs.push(key.into());
        self
    }

    /// Set an environment variable on the tracer (`mirage` binary) process
    /// without injecting it into the guest via `-e` or `Mirage::env`.
    pub fn tracer_env(mut self, key: impl Into<OsString>, val: impl Into<OsString>) -> Self {
        self.tracer_envs.insert(key.into(), val.into());
        self
    }

    pub fn bpf_off(mut self) -> Self {
        self.seccomp = false;
        self
    }

    /// Set the guest working directory (accepts owned or borrowed string-likes).
    pub fn workdir(mut self, dir: impl Into<OsString>) -> Self {
        self.workdir = Some(dir.into());
        self
    }

    /// Create missing host mount directories on startup (`--mkdir` / `-p`).
    pub fn mkdir(mut self, mkdir: bool) -> Self {
        self.mkdir = mkdir;
        self
    }

    /// Inherit an open FD into the guest (embedder/library backend).
    pub fn inherit_fd(mut self, fd: std::os::unix::io::RawFd) -> Self {
        self.inherit_fds.push(fd);
        self
    }

    /// Enable or disable virtual root identity (`--root` / `--no-root`).
    pub fn root(mut self, root: bool) -> Self {
        self.root_identity = Some(root);
        self
    }

    pub fn uid(mut self, uid: u32) -> Self {
        self.uid = Some(uid);
        self
    }

    pub fn gid(mut self, gid: u32) -> Self {
        self.gid = Some(gid);
        self
    }

    /// Virtual host name the guest sees (`uname -n`, `$HOSTNAME`).
    pub fn hostname(mut self, hostname: impl Into<OsString>) -> Self {
        self.hostname = Some(hostname.into());
        self
    }

    /// Virtual NIS domain name the guest sees (`getdomainname`).
    pub fn domainname(mut self, domainname: impl Into<OsString>) -> Self {
        self.domainname = Some(domainname.into());
        self
    }

    pub fn timeout(mut self, seconds: u64) -> Self {
        self.timeout = Some(Duration::from_secs(seconds));
        self
    }

    /// Echo the tracer's `[bench]` stats lines to the console (stderr) as they
    /// stream over the log channel. Intended for the benchmark suite
    /// (`tests/e2e/bench.rs`); off by default so routine e2e runs stay quiet.
    pub fn bench_echo(mut self) -> Self {
        self.bench_echo = true;
        self
    }

    /// Sets the file to use as the spawned mirage process's stdin (fd 0).
    ///
    /// This is opened by the host *before* mirage forks, letting tests
    /// exercise inherited-FD bootstrap behavior (`populate_initial_fds`):
    /// the file survives fork+exec and lands on the traced command's fd 0
    /// exactly as it would for a real shell redirection into mirage.
    pub fn stdin_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.stdin_path = Some(path.into());
        self
    }

    // ── Embedder-API stdio (used by [`Command::start`]/[`Command::output`]) ──
    //
    // These mirror the `mirage::Mirage` builder. They only affect the embedder
    // terminators below; the report-based path (`.ok()`/`.err()`/`.exit()`)
    // keeps wiring output through the capture session's fd overrides.

    /// Connect the guest's stdin. Default: `Stdio::Inherit`.
    pub fn stdin(mut self, stdio: Stdio) -> Self {
        self.stdin = Some(stdio);
        self
    }

    /// Connect the guest's stdout. Default for embedder starts: `Stdio::Piped`.
    pub fn stdout(mut self, stdio: Stdio) -> Self {
        self.stdout = Some(stdio);
        self
    }

    /// Connect the guest's stderr. Default for embedder starts: `Stdio::Piped`.
    pub fn stderr(mut self, stdio: Stdio) -> Self {
        self.stderr = Some(stdio);
        self
    }

    /// Redirect all three streams to `/dev/null` (sugar for
    /// `.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())`).
    pub fn quiet(mut self) -> Self {
        self.stdin = Some(Stdio::null());
        self.stdout = Some(Stdio::null());
        self.stderr = Some(Stdio::null());
        self
    }

    /// Override the guest's stdin fd (wins over [`Command::stdin`]).
    pub fn stdin_fd(mut self, fd: std::os::unix::io::RawFd) -> Self {
        self.stdin_fd = Some(fd);
        self
    }

    /// Override the guest's stdout fd (wins over [`Command::stdout`]).
    pub fn stdout_fd(mut self, fd: std::os::unix::io::RawFd) -> Self {
        self.stdout_fd = Some(fd);
        self
    }

    /// Override the guest's stderr fd (wins over [`Command::stderr`]).
    pub fn stderr_fd(mut self, fd: std::os::unix::io::RawFd) -> Self {
        self.stderr_fd = Some(fd);
        self
    }

    /// Compose this command as the **left** side of a two-guest pipeline with
    /// `right` ([`mirage::Pipeline`], Phase 8): the left guest's stdout feeds
    /// the right guest's stdin over one shared pipe, both hypervisors on their
    /// own threads. Both commands' actual programs and arguments are forwarded.
    #[track_caller]
    pub fn pipe(self, right: Command) -> GauntletPipeline {
        self.require_library("pipe()");
        let left_mirage = self.build_mirage();
        let right_mirage = right.build_mirage();
        GauntletPipeline {
            pipeline: left_mirage.pipe(right_mirage),
            left_program: self.program,
            left_args: self.args,
            right_program: right.program,
            right_args: right.args,
        }
    }

    /// Run this command to completion through the async hypervisor loop
    /// (`Mirage::run_async`). Library backend only.
    pub async fn run_async(self) -> Result<std::process::ExitStatus> {
        self.require_library("run_async()");
        self.build_mirage()
            .run_async(self.program, self.args)
            .await
            .map_err(TestError::from)
    }

    /// Spawn this command as an async guest on the active Tokio runtime (or
    /// standalone poll fallback). Library backend only.
    #[track_caller]
    pub fn spawn_async(self) -> Result<Child> {
        self.require_library("spawn_async()");
        self.build_mirage()
            .spawn_async_one(self.program, self.args)
            .map_err(TestError::from)
    }

    pub(crate) fn into_program_args(self) -> (OsString, Vec<OsString>) {
        (self.program, self.args)
    }

    #[track_caller]
    pub fn ok(self) -> Report {
        let report = self.execute();
        match &report.status {
            CommandStatus::Exit(0) => report,
            CommandStatus::Exit(code) => {
                panic!("Expected command to succeed, but exit code was: {code}")
            }
            CommandStatus::Signal => {
                panic!("Expected command to succeed, but process was killed")
            }
            CommandStatus::Timeout(duration) => {
                panic!("Command timed out after {duration:?}")
            }
        }
    }

    #[track_caller]
    pub fn err(self) -> Report {
        let report = self.execute();
        match &report.status {
            CommandStatus::Exit(0) => panic!("Expected command to fail, but exit code was: 0"),
            CommandStatus::Exit(_) => report,
            CommandStatus::Signal => panic!("Expected command to fail, but process was killed"),
            CommandStatus::Timeout(duration) => {
                panic!("Command timed out after {duration:?}")
            }
        }
    }

    #[track_caller]
    pub fn exit(self, expected: i32) -> Report {
        assert_ne!(0, expected, "Expected exit code must be nonzero");
        let report = self.execute();
        match &report.status {
            CommandStatus::Exit(code) if *code != expected => panic!(
                "Expected command to exit with exit code {expected}, but exit code was: {code}"
            ),
            CommandStatus::Exit(_) => report,
            CommandStatus::Signal => {
                panic!("Expected command to exit with exit code {expected}, but process was killed")
            }
            CommandStatus::Timeout(duration) => {
                panic!("Command timed out after {duration:?}")
            }
        }
    }

    /// Assert that the command exited with the given Linux errno code.
    #[track_caller]
    pub fn errno(self, errno: nix::errno::Errno) -> Report {
        self.exit(errno as i32)
    }

    /// Execute expecting startup to fail before the guest runs, returning the
    /// startup error without triggering [`GauntletTemp`] failure preservation.
    #[track_caller]
    pub fn expect_startup_err(self) -> anyhow::Error {
        match self.execution {
            Execution::Library => {
                let mirage = self
                    .build_mirage()
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                match mirage.run(&self.program, &self.args) {
                    Ok(status) => panic!(
                        "Expected startup error for {:?}, but guest started and exited with {status}",
                        self.program
                    ),
                    Err(e) => e,
                }
            }
            Execution::Binary => {
                let program = self.program.clone();
                let report = self.execute();
                if matches!(report.status, CommandStatus::Exit(0)) {
                    panic!("Expected startup error for {program:?}, but CLI exited 0\n{report}");
                }
                let stderr = report
                    .capture
                    .stderr
                    .read_lines_ok()
                    .collect::<Vec<_>>()
                    .join("\n");
                anyhow::anyhow!("{stderr}")
            }
        }
    }

    // ── Embedder terminators: the process API (Phases 5-7) ──────────────────
    //
    // `start()`/`output()` return live [`mirage::Child`]/[`mirage::Output`]
    // handles instead of a `Report`, for tests that exercise the embedder API
    // itself (`Child::wait`/`exit_code`/`output`/`stream_output`).

    /// Start the command as a guest under the embedder API and return a live
    /// [`mirage::Child`] handle (background hypervisor thread).
    ///
    /// Library backend only (`via_library()`); the CLI binary cannot hand back
    /// a live handle. stdout/stderr default to `Stdio::Piped` so
    /// [`mirage::Child::output`]/[`mirage::Child::stream_output`] work with no
    /// extra setup — override per-stream with
    /// [`Command::stdin`]/[`Command::stdout`]/[`Command::stderr`].
    /// Callers must collect the guest (`.wait()`/`.output()`, or drop after it
    /// exits); a leaked child keeps its guest running.
    #[track_caller]
    pub fn start(self) -> Result<Child> {
        self.require_library("start()");
        self.build_mirage()
            .start(self.program, self.args)
            .map_err(TestError::from)
    }

    /// Run the command to completion under the embedder API, capturing its
    /// piped stdout/stderr and exit status.
    ///
    /// Like [`std::process::Command::output`], forces `stdout`/`stderr` to
    /// `Piped` (overriding any [`Command::stdout`]/[`Command::stderr`] setting)
    /// so capture always works; `stdin` is left as configured (default
    /// inherited). Library backend only (`via_library()`).
    #[track_caller]
    pub fn output(self) -> Result<Output> {
        self.require_library("output()");
        let child = self
            .build_mirage()
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start(self.program, self.args)?;
        child.output().map_err(TestError::from)
    }

    /// Panic unless running through the library backend (embedder terminators
    /// need in-process access to the `Mirage` builder).
    #[track_caller]
    fn require_library(&self, method: &str) {
        assert_eq!(
            self.execution,
            Execution::Library,
            "Command::{method} requires the library backend — build the gauntlet \
             with via_library()"
        );
    }

    /// Fold the command into a [`mirage::Mirage`] builder: mounts, envs,
    /// workdir, uid/gid, seccomp, and the embedder stdio settings. The program
    /// and args are passed at `start()`/`output()` time.
    fn build_mirage(&self) -> mirage::Mirage {
        let merged_mounts: Vec<Mount> = chain(self.gauntlet_mounts.iter(), self.mounts.iter())
            .cloned()
            .collect();

        let mut mirage = mirage::Mirage::new()
            .mounts(merged_mounts)
            .seccomp(self.seccomp)
            .mkdir(self.mkdir)
            .stdin(self.stdin.unwrap_or(Stdio::Inherit))
            .stdout(self.stdout.unwrap_or(Stdio::Piped))
            .stderr(self.stderr.unwrap_or(Stdio::Piped));
        if let Some(init) = self.init_mode {
            mirage = mirage.init(init);
        }
        if let Some(root) = self.root_identity {
            mirage = mirage.root(root);
        }
        if let Some(clear) = self.clear_env {
            mirage = mirage.clear_env(clear);
        }
        if let Some(root) = &self.rootfs {
            mirage = mirage.rootfs_mount(root.clone());
        }
        for &fd in &self.inherit_fds {
            mirage = mirage.inherit_fd(fd);
        }
        if let Some(fd) = self.stdin_fd {
            mirage = mirage.stdin_fd(fd);
        }
        if let Some(fd) = self.stdout_fd {
            mirage = mirage.stdout_fd(fd);
        }
        if let Some(fd) = self.stderr_fd {
            mirage = mirage.stderr_fd(fd);
        }
        if let Some(wd) = self.workdir.as_ref().or(self.gauntlet_workdir.as_ref()) {
            mirage = mirage.workdir(wd);
        }
        if let Some(uid) = self.uid {
            mirage = mirage.uid(uid);
        }
        if let Some(gid) = self.gid {
            mirage = mirage.gid(gid);
        }
        if let Some(hostname) = &self.hostname {
            mirage = mirage.hostname(hostname.clone());
        }
        if let Some(domainname) = &self.domainname {
            mirage = mirage.domainname(domainname.clone());
        }
        for (k, v) in self.gauntlet_envs.iter().chain(self.envs.iter()) {
            let mut assignment = k.clone();
            assignment.push("=");
            assignment.push(v);
            mirage = mirage.env(assignment);
        }
        for entry in &self.guest_envs {
            mirage = mirage.env(entry.clone());
        }
        mirage
    }

    pub fn resolve_timeout(&self) -> Duration {
        self.timeout
            .or_else(|| {
                env::var("GAUNTLET_TIMEOUT_SECONDS")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .map(Duration::from_secs)
            })
            .unwrap_or(Duration::from_secs(120))
    }

    pub fn execute(self) -> Report {
        let merged_mounts: Vec<Mount> = chain(self.gauntlet_mounts.iter(), self.mounts.iter())
            .cloned()
            .collect();

        // Initialize output and log capture session (TCP log listener is only
        // used by the binary backend; library mode runs in-process).
        let mut session = CaptureSession::new(
            &self.run_file_base_path,
            self.execution == Execution::Binary,
        );
        session.set_bench_echo(self.bench_echo);
        let env_vars = self.build_env_vars(session.log_port());

        let (status, out_data, err_data, log_data, timed_out) = match self.execution {
            Execution::Binary => {
                let args = self.build_args();
                let bin = self.mirage_cmd_path.clone();
                let (cmd_handle, timed_out) =
                    self.spawn_and_pump(&bin, args, env_vars.clone(), &mut session);

                let output = cmd_handle
                    .wait()
                    .with_context(|| format!("Failed to wait for {}", bin.display()))
                    .unwrap();

                let status = if timed_out {
                    CommandStatus::Timeout(self.resolve_timeout())
                } else {
                    match output.status.code() {
                        Some(code) => CommandStatus::Exit(code),
                        None => CommandStatus::Signal,
                    }
                };

                let (out_data, err_data, log_data) = session.finish(timed_out);
                (status, out_data, err_data, log_data, timed_out)
            }
            Execution::Library => {
                // Open the stdin file (or /dev/null) and get raw pipe write FDs
                // for stdout/stderr. These are passed to Mirage via the
                // stdin_fd/stdout_fd/stderr_fd builder methods, which wire them
                // into posix_spawn_file_actions so redirection happens inside
                // the child only — no parent FD mutation, no deadlocks with
                // cargo's test infrastructure.
                let stdin_raw_fd = match &self.stdin_path {
                    Some(path) => {
                        use std::os::unix::fs::OpenOptionsExt;
                        std::fs::OpenOptions::new()
                            .read(true)
                            .custom_flags(libc::O_CLOEXEC)
                            .open(path)
                            .map(|f| {
                                use std::os::unix::io::IntoRawFd;
                                f.into_raw_fd()
                            })
                            .ok()
                    }
                    None => None,
                };
                let stdout_raw_fd = session.take_stdout_write().into_raw_fd();
                let stderr_raw_fd = session.take_stderr_write().into_raw_fd();

                session.start_drain();

                let mut mirage = mirage::Mirage::new()
                    .mounts(merged_mounts.clone())
                    .seccomp(self.seccomp)
                    .mkdir(self.mkdir)
                    .stdout_fd(stdout_raw_fd)
                    .stderr_fd(stderr_raw_fd);
                if let Some(init) = self.init_mode {
                    mirage = mirage.init(init);
                }
                if let Some(root) = self.root_identity {
                    mirage = mirage.root(root);
                }
                if let Some(clear) = self.clear_env {
                    mirage = mirage.clear_env(clear);
                }
                if let Some(root) = &self.rootfs {
                    mirage = mirage.rootfs_mount(root.clone());
                }
                for &fd in &self.inherit_fds {
                    mirage = mirage.inherit_fd(fd);
                }
                if let Some(fd) = stdin_raw_fd {
                    mirage = mirage.stdin_fd(fd);
                }
                if let Some(wd) = self.workdir.as_ref().or(self.gauntlet_workdir.as_ref()) {
                    mirage = mirage.workdir(wd);
                }
                if let Some(uid) = self.uid {
                    mirage = mirage.uid(uid);
                }
                if let Some(gid) = self.gid {
                    mirage = mirage.gid(gid);
                }
                if let Some(hostname) = &self.hostname {
                    mirage = mirage.hostname(hostname.clone());
                }
                if let Some(domainname) = &self.domainname {
                    mirage = mirage.domainname(domainname.clone());
                }
                let skip_tracer_defaults = self.clear_env.unwrap_or(self.rootfs.is_some());
                for (k, v) in &env_vars {
                    if self.tracer_envs.contains_key(k) {
                        continue;
                    }
                    if skip_tracer_defaults
                        && !self.envs.contains_key(k)
                        && !self.gauntlet_envs.contains_key(k)
                        && matches!(
                            k.to_str(),
                            Some(
                                "PATH"
                                    | RUST_LOG
                                    | RUST_BACKTRACE
                                    | MIRAGE_LOG_FILE
                                    | MIRAGE_SECCOMP
                            )
                        )
                    {
                        continue;
                    }
                    let mut assignment = k.clone();
                    assignment.push("=");
                    assignment.push(v);
                    mirage = mirage.env(assignment);
                }
                for entry in &self.guest_envs {
                    mirage = mirage.env(entry.clone());
                }

                if self.bench_echo {
                    init_bench_tracing();
                }
                let exit_res = mirage.run(&self.program, &self.args);

                // The pipe write-ends were consumed (closed) inside
                // posix_spawn dispatch, so the tee threads will have seen EOF
                // and drained. finish() just joins them.
                let status = match exit_res {
                    Ok(exit_status) => {
                        if let Some(code) = exit_status.code() {
                            CommandStatus::Exit(code)
                        } else {
                            CommandStatus::Signal
                        }
                    }
                    Err(e) => panic!("Mirage::run failed in Execution::Library: {e:?}"),
                };

                let (out_data, err_data, log_data) = session.finish(false);
                if self.bench_echo {
                    // Library-backend counterpart of the binary path's live
                    // echo (the pump loop is binary-only).
                    echo_capture(StreamType::Stdout, &out_data);
                    echo_capture(StreamType::Stderr, &err_data);
                }
                (status, out_data, err_data, log_data, false)
            }
        };

        if timed_out {
            self.context_store.keep();
        }

        let bin = self.mirage_cmd_path.clone();
        let report = Report::new(
            merged_mounts,
            env_vars,
            Invocation {
                bin,
                args: Vec::new(),
                backend: self.execution,
            },
            self.program,
            self.args,
            status,
            Capture {
                stdout: OutputInspector::new("OUT", out_data)
                    .with_base_dir(self.context_store.base_dir().clone()),
                stderr: OutputInspector::new("ERR", err_data)
                    .with_base_dir(self.context_store.base_dir().clone()),
                log: OutputInspector::new("LOG", log_data)
                    .with_base_dir(self.context_store.base_dir().clone()),
            },
        );

        self.context_store.store_last_report(report.clone());

        report
    }

    /// Spawns `bin` with `args` under `env_vars`, redirecting stdio onto the
    /// capture pipes, then pumps output until the child exits or times out.
    ///
    /// Returns the running duct handle and whether the pump timed out (in
    /// which case the child has already been SIGKILLed by the pump).
    fn spawn_and_pump(
        &self,
        bin: &std::path::Path,
        args: Vec<OsString>,
        env_vars: HashMap<OsString, OsString>,
        session: &mut CaptureSession,
    ) -> (duct::Handle, bool) {
        let mut cmd_handle = cmd(bin, &args).full_env(&env_vars);
        if let Some(stdin_path) = self.stdin_path.clone() {
            cmd_handle = cmd_handle.stdin_path(stdin_path);
        }
        let mut cmd_handle = cmd_handle
            .stdout_file(session.take_stdout_write())
            .stderr_file(session.take_stderr_write())
            .unchecked()
            .start()
            .with_context(|| format!("Failed to start {}", bin.display()))
            .unwrap();

        session.start_forwarding();

        let timeout = self.resolve_timeout();
        let timed_out = session.pump(&mut cmd_handle, timeout);
        (cmd_handle, timed_out)
    }

    pub(crate) fn build_args(&self) -> Vec<OsString> {
        let mut args = Vec::new();

        if let Some(root) = &self.rootfs {
            let full = root.to_string();
            let spec = full
                .strip_prefix("/:")
                .unwrap_or_else(|| panic!("rootfs mount must be anchored at '/', got: {full}"));
            args.push(OsStr::new("--rootfs").to_os_string());
            args.push(OsString::from(spec));
        }

        let mount_specs_args =
            chain(&self.gauntlet_mounts, &self.mounts).flat_map(|mnt| mnt.cmd_mnt_arg_specs());

        for mount_spec in mount_specs_args {
            args.push(OsStr::new("-m").to_os_string());
            args.push(OsString::from(mount_spec));
        }

        if self.mkdir {
            args.push(OsStr::new("--mkdir").to_os_string());
        }

        if let Some(workdir) = self.workdir.as_ref().or(self.gauntlet_workdir.as_ref()) {
            args.push(OsStr::new("-w").to_os_string());
            args.push(workdir.clone());
        }

        if let Some(uid) = self.uid {
            args.push(OsStr::new("--uid").to_os_string());
            args.push(OsString::from(uid.to_string()));
        }

        if let Some(gid) = self.gid {
            args.push(OsStr::new("--gid").to_os_string());
            args.push(OsString::from(gid.to_string()));
        }

        if let Some(hostname) = &self.hostname {
            args.push(OsStr::new("--hostname").to_os_string());
            args.push(hostname.clone());
        }

        if let Some(domainname) = &self.domainname {
            args.push(OsStr::new("--domainname").to_os_string());
            args.push(domainname.clone());
        }

        if !self.seccomp {
            args.push(OsStr::new("--no-seccomp").to_os_string());
        }

        match self.init_mode {
            Some(true) => args.push(OsStr::new("--init").to_os_string()),
            Some(false) => args.push(OsStr::new("--no-init").to_os_string()),
            None => {}
        }

        match self.root_identity {
            Some(true) => args.push(OsStr::new("--root").to_os_string()),
            Some(false) => args.push(OsStr::new("--no-root").to_os_string()),
            None => {}
        }

        if self.clear_env == Some(true) {
            args.push(OsStr::new("--clear-env").to_os_string());
        }

        for entry in &self.guest_envs {
            args.push(OsStr::new("-e").to_os_string());
            args.push(entry.clone());
        }

        // `--` prevents mirage from consuming short flags meant for the
        // traced command (clap's `last = true` requires `--` before
        // the command-and-args positional).
        args.push(OsStr::new("--").to_os_string());
        args.push(self.program.clone());
        args.extend(self.args.iter().cloned());

        args
    }

    fn build_env_vars(&self, log_port: Option<u16>) -> HashMap<OsString, OsString> {
        let mut env_vars = env::vars()
            .filter(|(k, v)| {
                !v.trim().is_empty()
                    && (k == RUST_LOG
                        || k == MIRAGE_LOG_FILE
                        || k == RUST_BACKTRACE
                        || k == MIRAGE_SECCOMP
                        || k == "PATH")
            })
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect::<HashMap<_, _>>();

        env_vars
            .entry(OsStr::new(RUST_LOG).to_os_string())
            .or_insert_with(|| OsStr::new(DEFAULT_RUST_LOG).to_os_string());

        if let Some(log_port) = log_port {
            env_vars.insert(
                OsStr::new(MIRAGE_LOG_FILE).to_os_string(),
                OsString::from(format!("tcp:127.0.0.1:{}", log_port)),
            );
        }

        env_vars
            .entry(OsStr::new(RUST_BACKTRACE).to_os_string())
            .or_insert_with(|| OsStr::new("1").to_os_string());

        env_vars.extend(self.tracer_envs.clone());
        env_vars.extend(self.gauntlet_envs.clone());
        env_vars.extend(self.envs.clone());

        env_vars
    }
}

/// Two-guest pipeline built from [`Command::pipe`], carrying both commands'
/// programs and arguments so callers never specify them twice.
pub struct GauntletPipeline {
    pipeline: Pipeline,
    left_program: OsString,
    left_args: Vec<OsString>,
    right_program: OsString,
    right_args: Vec<OsString>,
}

impl GauntletPipeline {
    pub fn start(self) -> Result<mirage::PipelineChild> {
        self.pipeline
            .start(
                self.left_program,
                self.left_args,
                self.right_program,
                self.right_args,
            )
            .map_err(TestError::from)
    }

    pub fn run(self) -> Result<(std::process::ExitStatus, std::process::ExitStatus)> {
        self.pipeline
            .run(
                self.left_program,
                self.left_args,
                self.right_program,
                self.right_args,
            )
            .map_err(TestError::from)
    }

    /// Start the pipeline, drain the right guest's piped stdout to EOF, and
    /// wait for both exit statuses.
    pub fn output(self) -> Result<(std::process::ExitStatus, std::process::ExitStatus, Vec<u8>)> {
        let mut pipe = self.start()?;
        let bytes = pipe.right.read_stdout_to_end();
        let (left, right) = pipe.wait()?;
        Ok((left, right, bytes))
    }
}

const RUST_LOG: &str = "RUST_LOG";
const DEFAULT_RUST_LOG: &str = "info";
const MIRAGE_LOG_FILE: &str = "MIRAGE_LOG_FILE";
const MIRAGE_SECCOMP: &str = "MIRAGE_SECCOMP";
const RUST_BACKTRACE: &str = "RUST_BACKTRACE";

/// The child process supervised by `CaptureSession::pump` is always a spawned
/// binary driven through duct — both execution backends share one supervision
/// path. Manages stdout/stderr/log setup, background forwarding, timeout-based
/// process termination, and capture completion.
/// One-time in-process `tracing` subscriber so the **library backend's**
/// in-process hypervisor emits its `[bench]` stats to the test's stderr (the
/// binary backend forwards its logs over TCP instead — see `build_env_vars`).
/// Public so direct-API bench tests (e.g. `Mirage::run_async`) can enable
/// the same stats.
pub fn init_bench_tracing() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        // Only the bench-stat targets: the path handler logs every rewrite at
        // INFO, which would drown the run in megabytes of noise.
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(
                "mirage::tracer::hypervisor=info,mirage::tracer::stats=info",
            ))
            .with_writer(std::io::stderr)
            .try_init();
    });
}

/// Echo a captured stream to the test's stdout/stderr (library-backend
/// counterpart of the binary path's live pump; runs after the guest finishes).
fn echo_capture(stream_type: StreamType, data: &util::io::CaptureData) {
    use std::io::Write;
    let bytes: std::borrow::Cow<'_, [u8]> = match data {
        util::io::CaptureData::Raw { data, .. } => std::borrow::Cow::Borrowed(data),
        util::io::CaptureData::SpilledRaw { path, .. } => match std::fs::read(path) {
            Ok(bytes) => std::borrow::Cow::Owned(bytes),
            Err(_) => return,
        },
        // Compressed/spilled-compressed: skip (bench output is small).
        _ => return,
    };
    let mut sink: Box<dyn Write> = match stream_type {
        StreamType::Stdout => Box::new(std::io::stdout()),
        _ => Box::new(std::io::stderr()),
    };
    let _ = sink.write_all(&bytes);
    let _ = sink.flush();
}

enum Forwarding {
    Idle,
    Streaming {
        rx: Option<mpsc::Receiver<(StreamType, Vec<u8>)>>,
        log_shutdown_tx: Option<PipeWriter>,
        tee_out: thread::JoinHandle<anyhow::Result<SharedCapture>>,
        tee_err: thread::JoinHandle<anyhow::Result<SharedCapture>>,
        copy_log: Option<thread::JoinHandle<anyhow::Result<SharedCapture>>>,
    },
    QuietDrain {
        drain_both: thread::JoinHandle<anyhow::Result<(SharedCapture, SharedCapture)>>,
    },
}

struct CaptureSession {
    out_cap: SharedCapture,
    err_cap: SharedCapture,
    log_cap: SharedCapture,

    log_listener: Option<TcpListener>,
    log_port: Option<u16>,

    stdout_read: Option<PipeReader>,
    stdout_write: Option<PipeWriter>,
    stderr_read: Option<PipeReader>,
    stderr_write: Option<PipeWriter>,

    forwarding: Forwarding,

    /// Echo `[bench]` stats lines from the log stream to the console.
    bench_echo: bool,
}

impl CaptureSession {
    pub fn new(run_file_base_path: &std::path::Path, with_tcp_log: bool) -> Self {
        let out_path = run_file_base_path.with_added_extension("stdout");
        let err_path = run_file_base_path.with_added_extension("stderr");
        let log_path = run_file_base_path.with_added_extension("log");

        let (log_listener, log_port) = if with_tcp_log {
            let listener = TcpListener::bind("127.0.0.1:0")
                .context("Failed to bind TCP log listener")
                .unwrap();
            let port = listener.local_addr().unwrap().port();
            (Some(listener), Some(port))
        } else {
            (None, None)
        };

        let out_cap = TieredCapture::new(
            &out_path,
            CAPTURE_RAW_MEMORY_THRESHOLD,
            CAPTURE_COMPRESSED_MEMORY_THRESHOLD,
        );
        let err_cap = TieredCapture::new(
            &err_path,
            CAPTURE_RAW_MEMORY_THRESHOLD,
            CAPTURE_COMPRESSED_MEMORY_THRESHOLD,
        );
        let log_cap = TieredCapture::new(
            &log_path,
            CAPTURE_LOG_RAW_MEMORY_THRESHOLD,
            CAPTURE_LOG_COMPRESSED_MEMORY_THRESHOLD,
        );

        let (stdout_read, stdout_write) = pipe().expect("Should create stdout pipe");
        let (stderr_read, stderr_write) = pipe().expect("Should create stderr pipe");

        Self {
            out_cap: SharedCapture::new(out_cap),
            err_cap: SharedCapture::new(err_cap),
            log_cap: SharedCapture::new(log_cap),
            log_listener,
            log_port,
            stdout_read: Some(stdout_read),
            stdout_write: Some(stdout_write),
            stderr_read: Some(stderr_read),
            stderr_write: Some(stderr_write),
            forwarding: Forwarding::Idle,
            bench_echo: false,
        }
    }

    pub fn set_bench_echo(&mut self, bench_echo: bool) {
        self.bench_echo = bench_echo;
    }

    pub fn log_port(&self) -> Option<u16> {
        self.log_port
    }

    /// Close the shutdown pipe write end so the TCP log accept thread wakes
    /// immediately from `poll(2)` with `POLLHUP`.
    pub fn shutdown_log(&mut self) {
        if let Forwarding::Streaming {
            log_shutdown_tx, ..
        } = &mut self.forwarding
        {
            log_shutdown_tx.take();
        }
    }

    pub fn take_stdout_write(&mut self) -> PipeWriter {
        self.stdout_write
            .take()
            .expect("stdout_write already taken")
    }

    pub fn take_stderr_write(&mut self) -> PipeWriter {
        self.stderr_write
            .take()
            .expect("stderr_write already taken")
    }

    /// Drains stdout and stderr into capture buffers on a single `poll(2)`
    /// thread without an `mpsc` channel (used by `Execution::Library`).
    pub fn start_drain(&mut self) {
        let stdout_read = self.stdout_read.take().expect("stdout_read already taken");
        let stderr_read = self.stderr_read.take().expect("stderr_read already taken");
        let drain_both = capture::drain_pair(
            stdout_read,
            self.out_cap.clone(),
            stderr_read,
            self.err_cap.clone(),
        );
        self.forwarding = Forwarding::QuietDrain { drain_both };
    }

    pub fn start_forwarding(&mut self) {
        let (tx, rx) = mpsc::channel::<(StreamType, Vec<u8>)>();

        let stdout_read = self.stdout_read.take().expect("stdout_read already taken");
        let stderr_read = self.stderr_read.take().expect("stderr_read already taken");

        let tee_out = capture::tee(stdout_read, self.out_cap.clone(), &tx, StreamType::Stdout);
        let tee_err = capture::tee(stderr_read, self.err_cap.clone(), &tx, StreamType::Stderr);
        let mut log_shutdown_tx = None;
        let copy_log = self.log_listener.take().map(|log_listener| {
            let (shutdown_rx, shutdown_tx) = pipe().expect("Should create log shutdown pipe");
            log_shutdown_tx = Some(shutdown_tx);
            capture::forward_socket_with_tee(
                log_listener,
                self.log_cap.clone(),
                tx.clone(),
                shutdown_rx,
            )
        });

        // Drop our own sender so the receiver closes when background threads exit
        drop(tx);

        self.forwarding = Forwarding::Streaming {
            rx: Some(rx),
            log_shutdown_tx,
            tee_out,
            tee_err,
            copy_log,
        };
    }

    /// Pumps output from the receiver channel until child exits or timeout
    /// occurs. Returns true if timed out.
    pub fn pump(&mut self, handle: &mut duct::Handle, timeout: Duration) -> bool {
        let rx = match &mut self.forwarding {
            Forwarding::Streaming { rx, .. } => rx.take().expect("forwarding already pumped"),
            _ => panic!("forwarding not started"),
        };
        let start = Instant::now();
        let mut timed_out = false;

        loop {
            if start.elapsed() > timeout {
                timed_out = true;
                break;
            }
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok((stream_type, data)) => {
                    Self::print_stream_data(self.bench_echo, stream_type, &data)
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if handle.try_wait().ok().flatten().is_some() {
                        self.shutdown_log();
                        while let Ok((stream_type, data)) =
                            rx.recv_timeout(Duration::from_millis(100))
                        {
                            Self::print_stream_data(self.bench_echo, stream_type, &data);
                        }
                        break;
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }

        if timed_out {
            let _ = handle.kill();
            self.shutdown_log();

            const KILL_WAIT_ATTEMPTS: u32 = 50;
            for _ in 0..KILL_WAIT_ATTEMPTS {
                if handle.try_wait().ok().flatten().is_some() {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
        }

        timed_out
    }

    fn print_stream_data(bench_echo: bool, stream_type: StreamType, data: &[u8]) {
        let text = String::from_utf8_lossy(data);
        match stream_type {
            StreamType::Stdout => print!("{}", text),
            StreamType::Stderr => eprint!("{}", text),
            StreamType::Log => {
                if !bench_echo {
                    return;
                }
                for line in text.lines() {
                    if line.contains("[bench] ") {
                        eprintln!("{}", line);
                    }
                }
            }
        }
    }

    pub fn finish(self, timed_out: bool) -> (CaptureData, CaptureData, CaptureData) {
        match self.forwarding {
            Forwarding::Idle => {}
            Forwarding::Streaming {
                tee_out,
                tee_err,
                copy_log,
                ..
            } if !timed_out => {
                let _ = tee_out.join().expect("stdout tee thread panicked").unwrap();
                let _ = tee_err.join().expect("stderr tee thread panicked").unwrap();
                if let Some(copy_log) = copy_log {
                    let _ = copy_log
                        .join()
                        .expect("log forward thread panicked")
                        .unwrap();
                }
            }
            Forwarding::Streaming { .. } => {}
            Forwarding::QuietDrain { drain_both } => {
                let _ = drain_both
                    .join()
                    .expect("pipe drain thread panicked")
                    .unwrap();
            }
        }

        let out_data = self.out_cap.into_data().expect("stdout capture into data");
        let err_data = self.err_cap.into_data().expect("stderr capture into data");
        let log_data = self.log_cap.into_data().expect("log capture into data");

        (out_data, err_data, log_data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_capture_session_timeout() {
        let tmp = tempdir().unwrap();
        let run_base = tmp.path().join("run-001");

        let mut session = CaptureSession::new(&run_base, true);

        let mut handle = cmd(
            "sh",
            &["-c", "echo 'hello stdout'; sleep 5; echo 'goodbye'"],
        )
        .stdout_file(session.take_stdout_write())
        .stderr_file(session.take_stderr_write())
        .unchecked()
        .start()
        .unwrap();

        session.start_forwarding();

        let timed_out = session.pump(&mut handle, Duration::from_secs(1));
        assert!(timed_out, "Command should have timed out");

        let _ = handle.wait();

        let (out_data, _err_data, _log_data) = session.finish(timed_out);

        let out_inspector = OutputInspector::new("OUT", out_data);
        assert!(out_inspector.contains("hello stdout"));
        assert!(!out_inspector.contains("goodbye"));
    }
}
