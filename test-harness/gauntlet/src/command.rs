use std::{
    collections::HashMap,
    env,
    fs::File,
    io::{Read, Write},
    iter::chain,
    path::PathBuf,
    thread,
};

use anyhow::Context;
use duct::cmd;
use os_pipe::pipe;

use crate::{
    Gauntlet, GauntletTemp,
    mount::Mount,
    output::{CommandResultInspector, CommandStatusInspector, OutputInspector},
};

pub struct CommandInvocation<'a> {
    pub tmp_dir: &'a GauntletTemp,
    pub mirage_cmd_path: PathBuf,
    pub mounts: Vec<Mount>,
    pub envs: HashMap<String, String>,
    pub workdir: Option<String>,
}

struct ExecutionConfig<'a> {
    bin: PathBuf,
    args: Vec<String>,
    env: HashMap<String, String>,
    exec: Exec<'a>,
}

struct ExecutionResult {
    out_path: PathBuf,
    err_path: PathBuf,
    log_path: PathBuf,
    exit_code: Option<i32>,
}

impl<'a> CommandInvocation<'a> {
    pub fn run(self, exec: Exec<'a>) -> CommandStatusInspector<'a> {
        let run_file_base_path = self.tmp_dir.run_file_base_path();

        let bin = self.mirage_cmd_path.to_owned();
        let args = self.build_cmd_args(&exec);
        let default_log_path = run_file_base_path.with_added_extension("log");
        let env = self.build_cmd_env_vars(&exec, default_log_path);

        let config = ExecutionConfig {
            bin,
            args,
            env,
            exec,
        };

        let out_path = run_file_base_path.with_added_extension("stdout");
        let err_path = run_file_base_path.with_added_extension("stderr");

        let (stdout_read, stdout_write) = pipe().expect("Should create stdout pipe");
        let (stderr_read, stderr_write) = pipe().expect("Should create stderr pipe");

        let handle = cmd(&config.bin, &config.args)
            .full_env(&config.env)
            .stdout_file(stdout_write)
            .stderr_file(stderr_write)
            .unchecked()
            .start()
            .with_context(|| format!("Failed to start {}", config.bin.display()))
            .unwrap();

        let (tx, rx) = std::sync::mpsc::channel::<(StreamType, Vec<u8>)>();

        let tee_out = thread::spawn({
            let out_path = out_path.clone();
            let tx = tx.clone();
            move || {
                tee(
                    stdout_read,
                    File::create(out_path).expect("Should create stdout file"),
                    tx,
                    StreamType::Stdout,
                )
            }
        });
        let tee_err = thread::spawn({
            let err_path = err_path.clone();
            let tx = tx.clone();
            move || {
                tee(
                    stderr_read,
                    File::create(err_path).expect("Should create stderr file"),
                    tx,
                    StreamType::Stderr,
                )
            }
        });

        // Drop our own sender so the receiver closes when background threads exit
        drop(tx);

        while let Ok((stream_type, data)) = rx.recv() {
            let text = String::from_utf8_lossy(&data);
            match stream_type {
                StreamType::Stdout => {
                    print!("{}", text);
                }
                StreamType::Stderr => {
                    eprint!("{}", text);
                }
            }
        }

        let output = handle
            .wait()
            .with_context(|| format!("Failed to wait for {}", config.bin.display()))
            .unwrap();

        tee_out.join().expect("stdout tee thread panicked");
        tee_err.join().expect("stderr tee thread panicked");

        let log_path = config
            .env
            .get("MIRAGE_LOG_FILE")
            .map(PathBuf::from)
            .expect("MIRAGE_LOG_FILE should be present in envs");

        let result = ExecutionResult {
            out_path,
            err_path,
            log_path,
            exit_code: output.status.code(),
        };

        self.build_cmd_run_result(config, result)
    }

    fn build_cmd_args(&self, exec: &'a Exec<'a>) -> Vec<String> {
        let mut args = Vec::new();

        let mount_specs_args =
            chain(&exec.mounts, &self.mounts).flat_map(|mnt| mnt.cmd_mnt_arg_specs());

        for mount_spec in mount_specs_args {
            args.push("-b".to_string());
            args.push(mount_spec);
        }

        if let Some(workdir) = exec.workdir.as_ref().or(self.workdir.as_ref()) {
            args.push("-w".to_string());
            args.push(workdir.clone());
        }

        args.push(exec.cmd.to_owned());
        args.extend(exec.args.to_owned());

        args
    }

    fn build_cmd_env_vars(
        &self,
        exec: &'a Exec<'a>,
        default_log_path: PathBuf,
    ) -> HashMap<String, String> {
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

        env_vars
            .entry(MIRAGE_LOG_FILE.into())
            .or_insert_with(|| default_log_path.to_string_lossy().into());

        env_vars.entry(RUST_BACKTRACE.into()).or_insert("1".into());

        env_vars.extend(self.envs.to_owned());
        env_vars.extend(exec.envs.to_owned());

        env_vars
    }

    fn build_cmd_run_result(
        self,
        config: ExecutionConfig<'a>,
        result: ExecutionResult,
    ) -> CommandStatusInspector<'a> {
        let result_inspector = CommandResultInspector {
            mounts: self.mounts,
            envs: config.env,
            bin: config.bin,
            args: config.args,
            exec: config.exec,
            exit_code: result.exit_code,
            stdout: OutputInspector::new("OUT", result.out_path),
            stderr: OutputInspector::new("ERR", result.err_path),
            log: OutputInspector::new("LOG", result.log_path),
        };

        CommandStatusInspector {
            exit_code: result.exit_code,
            result: result_inspector,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum StreamType {
    Stdout,
    Stderr,
}

fn tee(
    mut src: impl Read,
    mut file: impl Write,
    tx: std::sync::mpsc::Sender<(StreamType, Vec<u8>)>,
    stream_type: StreamType,
) {
    let mut buf = [0u8; 8192];
    loop {
        match src.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let data = buf[..n].to_vec();
                file.write_all(&data).expect("Should write to capture file");
                if tx.send((stream_type, data)).is_err() {
                    break;
                }
            }
        }
    }
}

const RUST_LOG: &str = "RUST_LOG";
const DEFAULT_RUST_LOG: &str = "info";
const MIRAGE_LOG_FILE: &str = "MIRAGE_LOG_FILE";
const MIRAGE_SECCOMP: &str = "MIRAGE_SECCOMP";
const RUST_BACKTRACE: &str = "RUST_BACKTRACE";

#[derive(Clone, Debug)]
pub struct Exec<'a> {
    pub runner: &'a Gauntlet<'a>,
    pub cmd: String,
    pub args: Vec<String>,
    pub mounts: Vec<Mount>,
    pub envs: HashMap<String, String>,
    pub workdir: Option<String>,
}

impl<'a> Exec<'a> {
    pub fn cmd(runner: &'a Gauntlet, bin: impl AsRef<str>) -> Self {
        Self {
            runner,
            cmd: bin.as_ref().into(),
            args: Vec::new(),
            mounts: Vec::new(),
            envs: HashMap::new(),
            workdir: None,
        }
    }

    pub fn sh(runner: &'a Gauntlet, script: impl AsRef<str>) -> Self {
        Self::cmd(runner, "/bin/sh").args(&["-ec", script.as_ref()])
    }

    pub fn arg(mut self, arg: impl AsRef<str>) -> Self {
        self.args.push(arg.as_ref().to_string());
        self
    }

    pub fn arg_pair(self, arg: impl AsRef<str>, val: impl AsRef<str>) -> Self {
        self.arg(arg).arg(val)
    }

    pub fn args(mut self, args: &[impl AsRef<str>]) -> Self {
        self.args
            .extend(args.iter().map(|s| s.as_ref().to_string()));
        self
    }

    pub fn mount(mut self, mount: Mount) -> Self {
        self.mounts.push(mount);
        self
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

    pub fn disable_seccomp(self) -> Exec<'a> {
        self.env("MIRAGE_SECCOMP", "0")
    }

    pub fn workdir(mut self, dir: impl Into<String>) -> Self {
        self.workdir = Some(dir.into());
        self
    }

    pub fn run(self) -> CommandStatusInspector<'a> {
        self.runner.mirage().run(self)
    }
}
