use std::{
    collections::HashMap,
    env,
    iter::chain,
    net::{TcpListener, TcpStream},
    path::PathBuf,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use anyhow::Context;
use duct::cmd;
use os_pipe::pipe;

use util::io::TieredCapture;

use crate::{
    GauntletTemp, Runner,
    args::IntoArgs,
    capture::{self, StreamType},
    mount::Mount,
    output::{Capture, Invocation, OutputInspector, Report},
    settings::{
        CAPTURE_COMPRESSED_MEMORY_THRESHOLD, CAPTURE_LOG_COMPRESSED_MEMORY_THRESHOLD,
        CAPTURE_LOG_RAW_MEMORY_THRESHOLD, CAPTURE_RAW_MEMORY_THRESHOLD,
    },
};

#[must_use = "Command must be executed with .ok(), .err(), or .exit()"]
#[derive(Clone, Debug)]
pub struct Command {
    run_file_base_path: PathBuf,
    mirage_cmd_path: PathBuf,
    gauntlet_mounts: Vec<Mount>,
    gauntlet_envs: HashMap<String, String>,
    gauntlet_workdir: Option<String>,
    scout_mount: Option<Mount>,
    program: String,
    args: Vec<String>,
    mounts: Vec<Mount>,
    envs: HashMap<String, String>,
    workdir: Option<String>,
    uid: Option<u32>,
    gid: Option<u32>,
    context_store: GauntletTemp,
    timeout: Option<Duration>,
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
    pub fn from_gauntlet(gauntlet: &Runner, program: String, args: Vec<String>) -> Self {
        Self {
            run_file_base_path: gauntlet.tmp.run_file_base_path(),
            mirage_cmd_path: gauntlet.env.mirage_cmd_path.clone(),
            gauntlet_mounts: gauntlet.mounts.clone(),
            gauntlet_envs: gauntlet.envs.clone(),
            gauntlet_workdir: gauntlet.workdir.clone(),
            scout_mount: Some(gauntlet.env.scout.mount()),
            program,
            args,
            mounts: Vec::new(),
            envs: HashMap::new(),
            workdir: None,
            uid: None,
            gid: None,
            context_store: gauntlet.tmp.clone(),
            timeout: None,
        }
    }

    pub fn sh(gauntlet: &Runner, script: impl AsRef<str>) -> Self {
        Self::from_gauntlet(
            gauntlet,
            "/bin/sh".to_string(),
            vec!["-ec".to_string(), script.as_ref().to_string()],
        )
    }

    pub fn cmd(gauntlet: &Runner, program: impl AsRef<str>) -> Self {
        Self::from_gauntlet(gauntlet, program.as_ref().to_string(), Vec::new())
    }

    pub fn cmd_with_args(gauntlet: &Runner, program: impl AsRef<str>, args: impl IntoArgs) -> Self {
        Self::from_gauntlet(gauntlet, program.as_ref().to_string(), args.into_args())
    }

    pub fn arg(mut self, arg: impl AsRef<str>) -> Self {
        self.args.push(arg.as_ref().to_string());
        self
    }

    pub fn arg_pair(self, arg: impl AsRef<str>, val: impl AsRef<str>) -> Self {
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

    pub fn env(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.envs.insert(key.into(), val.into());
        self
    }

    pub fn envs(
        mut self,
        envs: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    ) -> Self {
        self.envs
            .extend(envs.into_iter().map(|(k, v)| (k.into(), v.into())));
        self
    }

    pub fn bpf_off(self) -> Self {
        self.env("MIRAGE_SECCOMP", "0")
    }

    pub fn workdir(mut self, dir: impl Into<String>) -> Self {
        self.workdir = Some(dir.into());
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

    pub fn timeout(mut self, seconds: u64) -> Self {
        self.timeout = Some(Duration::from_secs(seconds));
        self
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

    pub fn execute(self) -> Report {
        let merged_mounts: Vec<Mount> = chain(self.gauntlet_mounts.iter(), self.mounts.iter())
            .cloned()
            .collect();

        let out_path = self.run_file_base_path.with_added_extension("stdout");
        let err_path = self.run_file_base_path.with_added_extension("stderr");

        // Determine log paths upfront.
        let log_path = self.run_file_base_path.with_added_extension("log");

        // TCP loopback — avoids filesystem permission issues with Unix
        // domain sockets (e.g. SELinux on Android blocks socket creation).
        let log_listener = TcpListener::bind("127.0.0.1:0")
            .context("Failed to bind TCP log listener")
            .unwrap();
        let log_port = log_listener.local_addr().unwrap().port();

        let args = self.build_args();
        let env_vars = self.build_env_vars(log_port);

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

        let bin = self.mirage_cmd_path.clone();
        let handle = cmd(&bin, &args)
            .full_env(&env_vars)
            .stdout_file(stdout_write)
            .stderr_file(stderr_write)
            .unchecked()
            .start()
            .with_context(|| format!("Failed to start mirage: {:?}", bin))
            .unwrap();

        let (tx, rx) = mpsc::channel::<(StreamType, Vec<u8>)>();
        let (log_shutdown_tx, log_shutdown_rx) = mpsc::channel::<()>();

        let tee_out = capture::tee(stdout_read, out_cap, &tx, StreamType::Stdout);
        let tee_err = capture::tee(stderr_read, err_cap, &tx, StreamType::Stderr);
        let log_tx = tx.clone();
        let copy_log =
            capture::forward_socket_with_tee(log_listener, log_cap, log_tx, log_shutdown_rx);

        // Drop our own sender so the receiver closes when background threads exit
        drop(tx);

        let timeout = self
            .timeout
            .or_else(|| {
                env::var("GAUNTLET_TIMEOUT_SECONDS")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .map(Duration::from_secs)
            })
            .unwrap_or(Duration::from_secs(120));

        let start = Instant::now();
        let mut timed_out = false;

        fn print_stream_data(stream_type: StreamType, data: &[u8]) {
            let text = String::from_utf8_lossy(data);
            match stream_type {
                StreamType::Stdout => print!("{}", text),
                StreamType::Stderr => eprint!("{}", text),
                StreamType::Log => {
                    for line in text.lines() {
                        if line.contains("[bench] ") {
                            eprintln!("{}", line);
                        }
                    }
                }
            }
        }

        loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok((stream_type, data)) => print_stream_data(stream_type, &data),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if let Ok(Some(_)) = handle.try_wait() {
                        while let Ok((stream_type, data)) =
                            rx.recv_timeout(Duration::from_millis(100))
                        {
                            print_stream_data(stream_type, &data);
                        }
                        break;
                    }
                    if start.elapsed() > timeout {
                        timed_out = true;
                        break;
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }

        if timed_out {
            let _ = handle.kill();
            let _ = log_shutdown_tx.send(());
            let _ = TcpStream::connect(format!("127.0.0.1:{}", log_port));

            const KILL_WAIT_ATTEMPTS: u32 = 50;
            for _ in 0..KILL_WAIT_ATTEMPTS {
                if let Ok(Some(_)) = handle.try_wait() {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }

            self.context_store.keep();
        }

        let output = handle
            .wait()
            .with_context(|| format!("Failed to wait for {}", bin.display()))
            .unwrap();

        let out_cap = tee_out.join().expect("stdout tee thread panicked").unwrap();
        let err_cap = tee_err.join().expect("stderr tee thread panicked").unwrap();
        let log_cap = copy_log
            .join()
            .expect("log forward thread panicked")
            .unwrap();

        let out_data = out_cap.into_data().expect("stdout capture into data");
        let err_data = err_cap.into_data().expect("stderr capture into data");
        let log_data = log_cap.into_data().expect("log capture into data");

        let status = if timed_out {
            CommandStatus::Timeout(timeout)
        } else {
            match output.status.code() {
                Some(code) => CommandStatus::Exit(code),
                None => CommandStatus::Signal,
            }
        };

        let report = Report::new(
            merged_mounts,
            env_vars,
            Invocation { bin, args },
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

    fn build_args(&self) -> Vec<String> {
        let mut args = Vec::new();

        let mount_specs_args =
            chain(&self.mounts, &self.gauntlet_mounts).flat_map(|mnt| mnt.cmd_mnt_arg_specs());

        for mount_spec in mount_specs_args {
            args.push("-b".to_string());
            args.push(mount_spec);
        }

        if let Some(workdir) = self.workdir.as_ref().or(self.gauntlet_workdir.as_ref()) {
            args.push("-w".to_string());
            args.push(workdir.clone());
        }

        if let Some(uid) = self.uid {
            args.push("--uid".to_string());
            args.push(uid.to_string());
        }

        if let Some(gid) = self.gid {
            args.push("--gid".to_string());
            args.push(gid.to_string());
        }

        args.push(self.program.clone());
        args.extend(self.args.iter().cloned());

        args
    }

    fn build_env_vars(&self, log_port: u16) -> HashMap<String, String> {
        let mut env_vars = env::vars()
            .filter(|(k, v)| {
                !v.trim().is_empty()
                    && (k == RUST_LOG
                        || k == MIRAGE_LOG_FILE
                        || k == RUST_BACKTRACE
                        || k == MIRAGE_SECCOMP)
            })
            .collect::<HashMap<_, _>>();

        env_vars
            .entry(RUST_LOG.into())
            .or_insert(DEFAULT_RUST_LOG.into());

        env_vars.insert(
            MIRAGE_LOG_FILE.into(),
            format!("tcp:127.0.0.1:{}", log_port),
        );

        env_vars.entry(RUST_BACKTRACE.into()).or_insert("1".into());

        env_vars.extend(self.gauntlet_envs.clone());
        env_vars.extend(self.envs.clone());

        env_vars
    }
}

const RUST_LOG: &str = "RUST_LOG";
const DEFAULT_RUST_LOG: &str = "info";
const MIRAGE_LOG_FILE: &str = "MIRAGE_LOG_FILE";
const MIRAGE_SECCOMP: &str = "MIRAGE_SECCOMP";
const RUST_BACKTRACE: &str = "RUST_BACKTRACE";
