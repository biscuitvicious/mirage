use std::{
    collections::HashMap,
    env,
    fs::File,
    io::Write,
    iter::chain,
    path::{Path, PathBuf},
};

use anyhow::Context;
use duct::cmd;

use crate::{
    Gauntlet, GauntletTemp,
    mount::Mount,
    output::{CommandResultInspector, CommandStatusInspector, OutputInspector},
};

pub struct CommandInvocation<'a> {
    pub tmp_dir: &'a GauntletTemp,
    pub mirage_cmd_path: PathBuf,
    pub mounts: Vec<Mount>,
    pub lazytail_name: Option<String>,
    pub envs: HashMap<String, String>,
}

impl<'a> CommandInvocation<'a> {
    pub fn run(self, exec: Exec<'a>) -> CommandStatusInspector<'a> {
        let run_tmp_dir = self.tmp_dir.create_run_dir();

        let bin_path = self.mirage_cmd_path.to_owned();

        let args = self.build_cmd_args(&exec);

        let default_log_path = run_tmp_dir.join("mirage.log");

        let env = self.build_cmd_env_vars(&exec, default_log_path);

        /*
        // WIP lazytail integration:
        if let Some(lazytail_name) = self.lazytail_name.as_ref() {
            let log_path = PathBuf::from(&env[MIRAGE_LOG_FILE]);

            // Pre-create the log file so tail -f can find it immediately
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_path)
                .expect("Failed to pre-create log file");

            let _lazytail_handle = cmd!("tail", "-f", &log_path)
                .pipe(cmd!("lazytail", "-n", lazytail_name))
                .start()
                .expect("Failed to start lazytail piping");
        }
        */

        let output = cmd(&bin_path, &args)
            .full_env(&env)
            .stdout_capture()
            .stderr_capture()
            .unchecked()
            .run()
            .with_context(|| format!("Failed to start {}", bin_path.display()))
            .unwrap();

        let stdout_path = run_tmp_dir.join("stdout.txt");
        File::create(&stdout_path)
            .expect("Should create stdout file")
            .write_all(&output.stdout)
            .expect("Should write stdout contents");

        let stderr_path = run_tmp_dir.join("stderr.txt");
        File::create(&stderr_path)
            .expect("Should create stderr file")
            .write_all(&output.stderr)
            .expect("Should write stderr contents");

        self.build_cmd_run_result(
            bin_path,
            args,
            env,
            exec,
            stdout_path,
            stderr_path,
            output.status.code(),
        )
    }

    fn build_cmd_args(&self, exec: &'a Exec<'a>) -> Vec<String> {
        let mut args = Vec::new();

        let mount_specs_args =
            chain(&exec.mounts, &self.mounts).flat_map(|mnt| mnt.cmd_mnt_arg_specs());

        for mount_spec in mount_specs_args {
            args.push("-b".to_string());
            args.push(mount_spec);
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
        bin: PathBuf,
        args: Vec<String>,
        envs: HashMap<String, String>,
        exec: Exec<'a>,
        stdout_path: PathBuf,
        stderr_path: PathBuf,
        exit_code: Option<i32>,
    ) -> CommandStatusInspector<'a> {
        let bin_filename = Path::new(&bin)
            .file_name()
            .expect("Command should have a filename")
            .to_string_lossy()
            .to_string();

        let log_path = PathBuf::from(envs[MIRAGE_LOG_FILE].clone());

        let result = CommandResultInspector {
            mounts: self.mounts,
            envs,
            command: bin_filename,
            args,
            exec: exec,
            exit_code,
            stdout: OutputInspector::new("STDOUT", stdout_path),
            stderr: OutputInspector::new("STDERR", stderr_path),
            log: OutputInspector::new("LOG", log_path),
        };

        CommandStatusInspector { exit_code, result }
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
}

impl<'a> Exec<'a> {
    pub fn cmd(runner: &'a Gauntlet, bin: impl AsRef<str>) -> Self {
        Self {
            runner,
            cmd: bin.as_ref().into(),
            args: Vec::new(),
            mounts: Vec::new(),
            envs: HashMap::new(),
        }
    }

    pub fn sh(runner: &'a Gauntlet, script: impl AsRef<str>) -> Self {
        Self::cmd(runner, "/bin/sh").args(&["-c", script.as_ref()])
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
            .extend(args.into_iter().map(|s| s.as_ref().to_string()));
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

    pub fn run(self) -> CommandStatusInspector<'a> {
        self.runner.mirage().run(self)
    }
}
