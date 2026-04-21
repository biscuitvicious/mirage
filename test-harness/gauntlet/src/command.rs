use std::{collections::HashMap, env, fs::File, io::Write, iter::chain, path::PathBuf};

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
    pub envs: HashMap<String, String>,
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

        let output = cmd(&config.bin, &config.args)
            .full_env(&config.env)
            .stdout_capture()
            .stderr_capture()
            .unchecked()
            .run()
            .with_context(|| format!("Failed to start {}", config.bin.display()))
            .unwrap();

        let out_path = run_file_base_path.with_added_extension("stdout");
        File::create(&out_path)
            .expect("Should create stdout file")
            .write_all(&output.stdout)
            .expect("Should write stdout contents");

        let err_path = run_file_base_path.with_added_extension("stderr");
        File::create(&err_path)
            .expect("Should create stderr file")
            .write_all(&output.stderr)
            .expect("Should write stderr contents");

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

    pub fn run(self) -> CommandStatusInspector<'a> {
        self.runner.mirage().run(self)
    }
}
