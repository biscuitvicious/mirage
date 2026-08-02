use std::{
    ffi::{OsStr, OsString},
    os::unix::process::ExitStatusExt,
    process::ExitCode,
    sync::OnceLock,
};

use anyhow::{Context, Result, anyhow};
use clap::{Parser, builder::TypedValueParser};
use tracing::info;

use util::fmt::quote_shell_args_lossy;

use crate::config::{Config, IdentityConfig, verbose::Verbose};

use crate::tracer::{
    bootstrap::{Bootstrap, BootstrapOptions},
    process::Stdio,
    vfs::Mount,
};

/// Clap value parser for `Mount` specs.
#[derive(Clone)]
struct MountValueParser;

impl TypedValueParser for MountValueParser {
    type Value = Mount;

    fn parse_ref(
        &self,
        _cmd: &clap::Command,
        _arg: Option<&clap::Arg>,
        value: &OsStr,
    ) -> Result<Self::Value, clap::Error> {
        Mount::try_from(value).map_err(|e| {
            let mut err = clap::Error::new(clap::error::ErrorKind::ValueValidation);
            err.insert(
                clap::error::ContextKind::InvalidValue,
                clap::error::ContextValue::String(format!("invalid mount spec: {}", e)),
            );
            err
        })
    }
}

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
pub struct Args {
    /// Mount specification (guest_path[:host_path[:mode]] or overlay syntax).
    ///
    /// Examples:
    ///   -m /path              identity mount (rw)
    ///   -m /path:ro           identity mount (ro)
    ///   -m /guest:/host       bind mount (rw)
    ///   -m /guest:/host:ro    bind mount (ro)
    ///   -m /mnt:/lower:lo     overlay with one lower layer
    ///   -m /mnt:/lo:lo,/up:up:/w:wk   overlay with lower+upper+workdir
    #[arg(short = 'm', long, value_parser = MountValueParser, value_name = "MOUNT_SPEC")]
    mount: Vec<Mount>,

    /// Create host mount directories if they don't exist (like `mkdir -p`).
    /// Without this flag, a missing host path causes an error.
    #[arg(short = 'p', long)]
    mkdir: bool,

    /// Pass through all host environment variables to the guest
    #[arg(long)]
    keep_env: bool,

    /// Pass through specific environment variables to the guest (KEY=VALUE to
    /// set, KEY to inherit from host)
    #[arg(short, long = "env", value_name = "KEY[=VALUE]")]
    env_vars: Vec<OsString>,

    #[arg(short, long)]
    quiet: bool,

    /// Disable seccomp-bpf syscall filtering (intercept all syscalls via ptrace
    /// stops)
    #[arg(long)]
    no_seccomp: bool,

    #[arg(short, long)]
    verbose: bool,

    #[arg(short = 'w', long)]
    work_dir: Option<OsString>,

    /// Virtual UID for the tracee (default: host UID)
    #[arg(long, value_name = "UID")]
    uid: Option<u32>,

    /// Virtual GID for the tracee (default: host GID)
    #[arg(long, value_name = "GID")]
    gid: Option<u32>,

    /// Command and its arguments. Use `--` before this to prevent mirage
    /// from consuming flags meant for the traced command (e.g.
    /// `mirage -m /:/:ro -- mycommand -v`).
    #[arg(last = true, required = true, num_args = 1.., allow_hyphen_values = true)]
    cmd_and_args: Vec<OsString>,
}

static CONFIG: OnceLock<Config> = OnceLock::new();

fn init_config(mut init: impl FnMut(&mut Config)) -> &'static Config {
    CONFIG.get_or_init(|| {
        let mut config = Config::default();
        init(&mut config);
        config
    })
}

pub fn global_config() -> &'static Config {
    CONFIG.get_or_init(Config::default)
}

pub fn run<A, I>(args: A) -> Result<ExitCode>
where
    A: Fn() -> I,
    I: IntoIterator<Item = OsString>,
{
    let pretty_argv = quote_shell_args_lossy(args());
    info!("Initializing Mirage: {}", pretty_argv);

    let app_args = Args::parse_from(args());
    info!(?app_args, "Parsed app args");

    let config = init_config(|c| {
        if app_args.verbose {
            c.verbose = Verbose::On;
        }
    });
    info!(?config, "Initialized config");

    let identity = build_identity(&app_args);
    info!(?identity, "Resolved virtual identity");

    let mut cmd_and_args = app_args.cmd_and_args;
    let cmd = cmd_and_args
        .drain(..1)
        .next()
        .ok_or_else(|| anyhow!("cmd is required"))?;

    // `--quiet` is sugar for redirecting all three streams to `/dev/null`.
    let (stdin, stdout, stderr) = if app_args.quiet {
        (Stdio::Null, Stdio::Null, Stdio::Null)
    } else {
        (Stdio::Inherit, Stdio::Inherit, Stdio::Inherit)
    };

    let exit_status = Bootstrap::run(BootstrapOptions {
        mounts: app_args.mount,
        work_dir: app_args.work_dir,
        mkdir: app_args.mkdir,
        cmd,
        args: cmd_and_args,
        keep_env: app_args.keep_env,
        env_vars: app_args.env_vars,
        stdin,
        stdout,
        stderr,
        seccomp: !app_args.no_seccomp,
        identity,
        ..BootstrapOptions::default()
    })
    .context("error running command tracer")?;

    // Reduce the guest's exit status to a u8 for our own termination. Normal
    // exit → its code; signal death → shell convention `128 + signal`.
    let exit_code = match exit_status.code() {
        Some(code) => ExitCode::from(code as u8),
        None => ExitCode::from((128 + exit_status.signal().unwrap_or(0)) as u8),
    };

    Ok(exit_code)
}

fn build_identity(args: &Args) -> IdentityConfig {
    let mut identity = IdentityConfig::from_host();
    if let Some(uid) = args.uid {
        identity.uid = uid;
        identity.euid = uid;
        identity.ruid = uid;
        identity.suid = uid;
    }
    if let Some(gid) = args.gid {
        identity.gid = gid;
        identity.egid = gid;
        identity.rgid = gid;
        identity.sgid = gid;
        identity.groups = vec![gid];
    }
    identity
}

#[cfg(test)]
mod tests {
    use std::{fs::create_dir_all, path::PathBuf};

    use tempfile::tempdir;

    use super::*;
    use crate::tracer::vfs;

    #[test]
    fn test_real_world_command_line() {
        let tmp = tempdir().unwrap();
        let lower = tmp.path().join("lower");
        let upper = tmp.path().join("upper");
        let data = tmp.path().join("data");
        create_dir_all(&lower).unwrap();
        create_dir_all(&upper).unwrap();
        create_dir_all(&data).unwrap();

        let args = Args::parse_from([
            "mirage",
            "-m",
            &format!("{}:/:ro", lower.display()),
            "-m",
            &format!("{}:/:rw", upper.display()),
            "-m",
            &format!("{}:/data", data.display()),
            "--",
            "/bin/ls",
            "-al",
            "-b",
            "child_arg",
        ]);

        assert_eq!(
            args.cmd_and_args,
            vec![
                OsString::from("/bin/ls"),
                OsString::from("-al"),
                OsString::from("-b"),
                OsString::from("child_arg"),
            ]
        );
        assert_eq!(args.mount.len(), 3);
    }

    #[test]
    fn test_cli_mount_value_parser_identity() {
        // Verify the value parser works for identity mounts
        let args = Args::parse_from(["mirage", "-m", "/path:ro", "--", "/bin/sh"]);
        assert_eq!(args.mount.len(), 1);
        assert_eq!(
            args.mount[0],
            Mount::Identity {
                mount_point: PathBuf::from("/path"),
                mode: Some(vfs::AccessMode::ReadOnly),
                host: PathBuf::from("/path"),
            }
        );
    }

    #[test]
    fn test_cli_mount_value_parser_bind() {
        let args = Args::parse_from(["mirage", "-m", "/guest:/host:ro", "--", "/bin/sh"]);
        assert_eq!(args.mount.len(), 1);
        assert_eq!(
            args.mount[0],
            Mount::Bind {
                mount_point: PathBuf::from("/guest"),
                host: PathBuf::from("/host"),
                mode: Some(vfs::AccessMode::ReadOnly),
            }
        );
    }

    #[test]
    fn test_cli_mount_value_parser_overlay() {
        let args = Args::parse_from([
            "mirage",
            "-m",
            "/mnt:/lower:lo,/upper:up:/w:wk",
            "--",
            "/bin/sh",
        ]);
        assert_eq!(args.mount.len(), 1);
        assert!(matches!(args.mount[0], Mount::Overlay { .. }));
    }
}
