use crate::mount::{Mount, MountImplementation, MountMode};
use crate::output::{CommandResultInspector, CommandStatusInspector, OutputInspector};

use anyhow::Context;
use std::{
    collections::HashMap,
    env,
    fs::{read_to_string, write},
    iter::chain,
    path::{Path, PathBuf},
    process::{Command, Output},
};

pub struct CommandInvocation<'a> {
    pub run_tmp_dir: PathBuf,
    pub mirage_cmd_path: PathBuf,
    pub options: CommandRunOptions,
    pub mounts: Vec<&'a Mount>,
}

impl<'a> CommandInvocation<'a> {
    pub fn new(
        run_tmp_dir: PathBuf,
        mirage_cmd_path: PathBuf,
        options: CommandRunOptions,
        mounts: Vec<&'a Mount>,
    ) -> Self {
        Self {
            run_tmp_dir,
            mirage_cmd_path,
            options,
            mounts,
        }
    }

    pub fn run(self) -> CommandStatusInspector<'a> {
        let mut cmd = Command::new(&self.mirage_cmd_path);

        let log_path = self.run_tmp_dir.join("mirage.log");

        let env_vars = self.build_env_vars(log_path);
        cmd.env_clear();
        cmd.envs(env_vars.clone());

        let mount_specs = chain(self.mounts.clone(), &self.options.mounts)
            .flat_map(|mnt| mnt.cmd_mnt_arg_specs());

        for mount_spec in mount_specs {
            cmd.arg("-b");
            cmd.arg(mount_spec);
        }

        cmd.arg(&self.options.cmd);
        for arg in &self.options.args {
            cmd.arg(arg);
        }

        let output = cmd
            .output()
            .with_context(|| format!("Failed to execute {}", cmd.get_program().display()))
            .unwrap();

        self.build_cmd_run_result(cmd, output)
    }

    fn build_env_vars(&self, log_path: PathBuf) -> HashMap<String, String> {
        let mut env_vars = env::vars()
            .filter(|(k, v)| {
                !v.trim().is_empty() && (k == RUST_LOG || k == LOG_FILE || k == RUST_BACKTRACE)
            })
            .collect::<HashMap<_, _>>();

        env_vars
            .entry(RUST_LOG.into())
            .or_insert(DEFAULT_RUST_LOG.into());

        env_vars
            .entry(LOG_FILE.into())
            .or_insert_with(|| log_path.to_string_lossy().into());

        env_vars.entry(RUST_BACKTRACE.into()).or_insert("1".into());

        env_vars
    }

    fn build_cmd_run_result(self, cmd: Command, output: Output) -> CommandStatusInspector<'a> {
        let command = Path::new(cmd.get_program())
            .file_name()
            .expect("Command should have a filename")
            .to_string_lossy()
            .to_string();

        let args = cmd
            .get_args()
            .map(|arg| arg.to_string_lossy().to_string())
            .collect::<Vec<_>>();

        let envs = cmd
            .get_envs()
            .flat_map(|(k, v)| v.map(|v| (k, v)))
            .map(|(k, v)| {
                (
                    k.to_string_lossy().to_string(),
                    v.to_string_lossy().to_string(),
                )
            })
            .collect::<HashMap<_, _>>();

        let stdout_str = String::from_utf8_lossy(&output.stdout);
        let stderr_str = String::from_utf8_lossy(&output.stderr);

        let log_path = PathBuf::from(envs[LOG_FILE].clone());

        let log_str = read_to_string(&log_path)
            .with_context(|| format!("Failed to read log file: {:?}", log_path))
            .unwrap();

        let stdout_path = self.run_tmp_dir.join("stdout.txt");
        write(&stdout_path, &output.stdout)
            .with_context(|| format!("Should write stdout to: '{}'", stdout_path.display()))
            .unwrap();

        let stderr_path = self.run_tmp_dir.join("stderr.txt");
        write(&stderr_path, &output.stderr)
            .with_context(|| format!("Should write stderr to: '{}'", stderr_path.display()))
            .unwrap();

        let result = CommandResultInspector {
            options: self.options,
            mounts: self.mounts,
            envs,
            command,
            args,
            exit_code: output.status.code(),
            stdout: OutputInspector::new("STDOUT", stdout_str, stdout_path),
            stderr: OutputInspector::new("STDERR", stderr_str, stderr_path),
            log: OutputInspector::new("LOG", log_str, log_path),
        };

        let summary_path = self.run_tmp_dir.join("summary.txt");
        write(summary_path.clone(), result.to_string())
            .with_context(|| format!("Failed to write summary to: {}", summary_path.display()))
            .unwrap();

        CommandStatusInspector {
            exit_code: output.status.code(),
            result,
        }
    }
}

const RUST_LOG: &'static str = "RUST_LOG";
const DEFAULT_RUST_LOG: &'static str = "info";
const LOG_FILE: &'static str = "LOG_FILE";
const RUST_BACKTRACE: &'static str = "RUST_BACKTRACE";

#[derive(Clone, Debug)]
pub struct CommandRunOptions {
    pub cmd: String,
    pub args: Vec<String>,
    pub mounts: Vec<Mount>,
}

impl CommandRunOptions {
    pub fn new(cmd: &str, args: Vec<&str>) -> Self {
        Self {
            mounts: Vec::new(),
            cmd: cmd.into(),
            args: args.into_iter().map(str::to_string).collect(),
        }
    }

    pub fn shell_script(script: &str) -> Self {
        Self::new("/bin/sh", vec!["-c", script])
    }

    pub fn test_helper(test_helper_cmd: &str, args: &str) -> Self {
        // Mount the mirage test helper binary into the jail so it can be used in tests to provoke hard to reach syscalls.
        // NOTE ON PATH SELECTION (ANDROID/TERMUX COMPATIBILITY):
        // We MUST NOT use standard Linux paths like `/usr/bin/mirage`, `/bin/mirage`, `/etc`, etc.
        // In Termux, the default shell (`sh` / `bash`) automatically intercepts these hardcoded
        // standard paths and rewrites them to the Termux prefix (e.g. `/data/data/.../usr/bin/mirage`)
        // *before* calling execve. Mirage intercepts this translated path, fails to find it in the
        // VFS mounts, and passes it through to the host where it doesn't exist (ENOENT).
        // By using a custom, non-standard root directory (`/.mirage_testing/...`), we bypass Termux's
        // translation hooks completely and keep our test tooling cleanly separated from the `/work` area.
        const TEST_HELPER_MOUNT_POINT: &str = "/.mirage/bin/test-helper";

        let script = format!("{} {}", TEST_HELPER_MOUNT_POINT, args);

        let test_helper_mount = Mount {
            mount_point: PathBuf::from(TEST_HELPER_MOUNT_POINT),
            implementation: MountImplementation::Bind {
                path: PathBuf::from(test_helper_cmd),
                mode: MountMode::ReadOnly,
            },
        };

        Self::shell_script(&script).with_mounts(vec![test_helper_mount])
    }

    pub fn with_mounts(mut self, mounts: Vec<Mount>) -> Self {
        self.mounts = mounts;
        self
    }
}
