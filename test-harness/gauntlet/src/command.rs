use anyhow::Context;
use duct::cmd;
use std::{
    collections::HashMap,
    env,
    iter::chain,
    path::{Path, PathBuf},
};

use crate::{
    TestHelper,
    mount::Mount,
    output::{CommandResultInspector, CommandStatusInspector, OutputInspector},
};

pub struct CommandInvocation<'a> {
    pub run_tmp_dir: PathBuf,
    pub mirage_cmd_path: PathBuf,
    pub exec: Exec,
    pub mounts: Vec<&'a Mount>,
}

impl<'a> CommandInvocation<'a> {
    pub fn new(
        run_tmp_dir: PathBuf,
        mirage_cmd_path: PathBuf,
        exec: Exec,
        mounts: Vec<&'a Mount>,
    ) -> Self {
        Self {
            run_tmp_dir,
            mirage_cmd_path,
            exec,
            mounts,
        }
    }

    pub fn run(self) -> CommandStatusInspector<'a> {
        let bin_path = self.mirage_cmd_path.to_owned();
        let args = self.build_cmd_args();

        let stdout_path = self.run_tmp_dir.join("stdout.txt");
        let stderr_path = self.run_tmp_dir.join("stderr.txt");

        let default_log_path = self.run_tmp_dir.join("mirage.log");

        let env = self.build_cmd_env_vars(default_log_path);

        let cmd = cmd(&bin_path, &args)
            .full_env(&env)
            .stdout_path(&stdout_path)
            .stderr_path(&stderr_path);

        let output = cmd
            .unchecked()
            .run()
            .with_context(|| format!("Failed to start {}", bin_path.display()))
            .unwrap();

        self.build_cmd_run_result(
            bin_path,
            args,
            env,
            stdout_path,
            stderr_path,
            output.status.code(),
        )
    }

    fn build_cmd_args(&self) -> Vec<String> {
        let mut args = Vec::new();

        let mount_specs =
            chain(self.mounts.clone(), &self.exec.mounts).flat_map(|mnt| mnt.cmd_mnt_arg_specs());

        for mount_spec in mount_specs {
            args.push("-b".to_string());
            args.push(mount_spec);
        }

        args.push(self.exec.cmd.to_owned());
        for arg in &self.exec.args {
            args.push(arg.to_owned());
        }

        args
    }

    fn build_cmd_env_vars(&self, default_log_path: PathBuf) -> HashMap<String, String> {
        let mut env_vars = env::vars()
            .filter(|(k, v)| {
                !v.trim().is_empty()
                    && (k == RUST_LOG || k == MIRAGE_LOG_FILE || k == RUST_BACKTRACE)
            })
            .collect::<HashMap<_, _>>();

        env_vars
            .entry(RUST_LOG.into())
            .or_insert(DEFAULT_RUST_LOG.into());

        env_vars
            .entry(MIRAGE_LOG_FILE.into())
            .or_insert_with(|| default_log_path.to_string_lossy().into());

        env_vars.entry(RUST_BACKTRACE.into()).or_insert("1".into());

        env_vars
    }

    fn build_cmd_run_result(
        self,
        bin: PathBuf,
        args: Vec<String>,
        envs: HashMap<String, String>,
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
            exec: self.exec,
            mounts: self.mounts,
            envs,
            command: bin_filename,
            args,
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
const RUST_BACKTRACE: &str = "RUST_BACKTRACE";

#[derive(Clone, Debug)]
pub struct Exec {
    pub cmd: String,
    pub args: Vec<String>,
    pub mounts: Vec<Mount>,
}

impl Exec {
    pub fn cmd(bin: impl AsRef<str>, args: Vec<impl AsRef<str>>) -> Self {
        Self {
            mounts: Vec::new(),
            cmd: bin.as_ref().into(),
            args: args.into_iter().map(|a| a.as_ref().to_string()).collect(),
        }
    }

    pub fn sh(script: impl AsRef<str>) -> Self {
        Self::cmd("/bin/sh", vec!["-c", script.as_ref()])
    }

    pub fn helper_sh(test_helper: &TestHelper, args: impl AsRef<str>) -> Self {
        let mount = test_helper
            .mount()
            .context("Should have test helper mount")
            .unwrap();

        let script = format!(
            "{} {}",
            mount.mount_point.to_string_lossy().as_ref(),
            args.as_ref()
        );

        Self::sh(&script).with_mounts(vec![mount])
    }

    pub fn helper_cmd(test_helper: &TestHelper, args: &[impl AsRef<str>]) -> Self {
        let mount = test_helper
            .mount()
            .context("Should have test helper mount")
            .unwrap();

        Self::cmd(
            mount.mount_point.to_string_lossy().as_ref(),
            args.iter().map(|a| a.as_ref()).collect(),
        )
        .with_mounts(vec![mount])
    }

    pub fn with_mounts(mut self, mounts: Vec<Mount>) -> Self {
        self.mounts.extend(mounts);
        self
    }
}
