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

/// Clap value parser for `--rootfs` specs (plain directory, `:ro`/`:rw`, or overlay).
#[derive(Clone)]
struct RootfsValueParser;

impl TypedValueParser for RootfsValueParser {
    type Value = Mount;

    fn parse_ref(
        &self,
        _cmd: &clap::Command,
        _arg: Option<&clap::Arg>,
        value: &OsStr,
    ) -> Result<Self::Value, clap::Error> {
        Mount::parse_rootfs(value).map_err(|e| {
            let mut err = clap::Error::new(clap::error::ErrorKind::ValueValidation);
            err.insert(
                clap::error::ContextKind::InvalidValue,
                clap::error::ContextValue::String(format!("invalid rootfs spec: {}", e)),
            );
            err
        })
    }
}

/// Clap value parser for virtual UTS names (`--hostname`, `--domainname`).
///
/// Host names are raw byte sequences, not UTF-8, so the value stays an
/// `OsString`; enforces the kernel's `utsname` field budget and rejects
/// interior NUL bytes.
#[derive(Clone)]
struct UtsNameValueParser;

impl TypedValueParser for UtsNameValueParser {
    type Value = OsString;

    fn parse_ref(
        &self,
        cmd: &clap::Command,
        arg: Option<&clap::Arg>,
        value: &OsStr,
    ) -> Result<Self::Value, clap::Error> {
        crate::config::validate_uts_name(value).map_err(|e| {
            let msg = match arg {
                Some(arg) => format!("invalid value for '{arg}': {e}"),
                None => e,
            };
            cmd.clone()
                .error(clap::error::ErrorKind::ValueValidation, msg)
        })?;
        Ok(value.to_os_string())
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
    ///   -m /tmp:scratch       ephemeral rw scratch directory (deleted on exit)
    ///   -m /proc:proc         pure virtual read-only /proc filesystem
    ///   -m /mnt:/lower:lo     overlay with one lower layer
    ///   -m /mnt:/lo:lo,/up:up overlay with lower+upper
    #[arg(short = 'm', long, value_parser = MountValueParser, value_name = "MOUNT_SPEC")]
    mount: Vec<Mount>,

    /// Root filesystem layout macro: mount SPEC (directory bind or overlay) at
    /// `/`, wire `/proc`, `/sys:ro` (if present), `/dev`, and ephemeral RW
    /// `/tmp`, seed default `/etc/resolv.conf` and `/etc/hosts` (unless
    /// explicitly mounted), mask `systemd-resolved.service` and
    /// `systemd-networkd.service` when unprivileged and `/etc/resolv.conf` was
    /// auto-seeded (if `/etc/systemd/system` exists), default `workdir` to `/`,
    /// and imply `--clear-env`, `--init` (override with `--no-init`), and
    /// `--root` (override with `--no-root`). User `-m` mounts apply after the
    /// macro mounts so overrides always win.
    #[arg(long, value_parser = RootfsValueParser, value_name = "SPEC")]
    rootfs: Option<Mount>,

    /// Create host mount directories if they don't exist (like `mkdir -p`).
    /// Without this flag, a missing host path causes an error.
    #[arg(short = 'p', long)]
    mkdir: bool,

    /// Start with a clean environment (only default PATH and virtual HOSTNAME)
    /// instead of inheriting host environment variables
    #[arg(short = 'i', long)]
    clear_env: bool,

    /// Pass through specific environment variables to the guest (KEY=VALUE to
    /// set, KEY to inherit from host)
    #[arg(short, long = "env", value_name = "KEY[=VALUE]")]
    env_vars: Vec<OsString>,

    #[arg(short, long, conflicts_with = "console")]
    quiet: bool,

    /// Allocate a virtual console PTY, bind-mount it onto `/dev/console` and
    /// `/dev/tty1`, and bridge host stdin/stdout/`SIGWINCH` in raw terminal mode.
    #[arg(long, conflicts_with = "quiet")]
    console: bool,

    /// Boot the root filesystem as PID 1: implies `--console`, `--init`
    /// (unless `--no-init`), and `--root` (unless `--no-root`), generates a
    /// Docker-style `adjective-noun` hostname (unless `--hostname` is given),
    /// bind-mounts `/etc/hostname` ephemerally (unless explicitly mounted),
    /// seeds `container=mirage` (unless overridden via `-e container=...`), and
    /// launches the first init binary found in the VFS (`/sbin/init`,
    /// `/usr/sbin/init`, `/lib/systemd/systemd`, `/usr/lib/systemd/systemd`)
    /// when `<CMD_AND_ARGS>` is omitted.
    #[arg(long, conflicts_with = "quiet")]
    boot: bool,

    /// Disable seccomp-bpf syscall filtering (intercept all syscalls via ptrace
    /// stops)
    #[arg(long)]
    no_seccomp: bool,

    /// Enable coherent PID namespace virtualization (`--init` mode): root guest
    /// runs as PID 1 and PID-bearing syscalls translate through `PidMap`.
    /// Implied by `--rootfs` unless `--no-init` is passed.
    #[arg(long, conflicts_with = "no_init")]
    init: bool,

    /// Disable `--init` mode (keep host PIDs) even when `--rootfs` is set.
    #[arg(long, conflicts_with = "init")]
    no_init: bool,

    /// Simulate virtual root identity (`uid=0, gid=0, groups=[0]`).
    /// Implied by `--rootfs` unless `--no-root` is passed. Explicit
    /// `--uid`/`--gid` override the individual fields.
    #[arg(long, conflicts_with = "no_root")]
    root: bool,

    /// Disable default virtual root identity (keep host UID/GID) even when
    /// `--rootfs` is set.
    #[arg(long, conflicts_with = "root")]
    no_root: bool,

    #[arg(short, long)]
    verbose: bool,

    #[arg(short = 'w', long)]
    work_dir: Option<OsString>,

    /// Virtual UID for the tracee (default: host UID, or 0 under --root/--rootfs)
    #[arg(long, value_name = "UID")]
    uid: Option<u32>,

    /// Virtual GID for the tracee (default: host GID, or 0 under --root/--rootfs)
    #[arg(long, value_name = "GID")]
    gid: Option<u32>,

    /// Virtual host name the guest sees (`uname -n`, `gethostname`,
    /// `$HOSTNAME`) (default: localhost)
    #[arg(long, value_parser = UtsNameValueParser, value_name = "NAME")]
    hostname: Option<OsString>,

    /// Virtual NIS domain name the guest sees (`getdomainname`) (default: the
    /// host's)
    #[arg(long, value_parser = UtsNameValueParser, value_name = "NAME")]
    domainname: Option<OsString>,

    /// Command and its arguments (optional when `--boot` is set). Use `--`
    /// before this to prevent mirage from consuming flags meant for the traced
    /// command (e.g. `mirage -m /:/:ro -- mycommand -v`).
    #[arg(
        last = true,
        required_unless_present = "boot",
        num_args = 1..,
        allow_hyphen_values = true
    )]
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
    let cmd = if cmd_and_args.is_empty() {
        OsString::new()
    } else {
        cmd_and_args
            .drain(..1)
            .next()
            .ok_or_else(|| anyhow!("cmd is required"))?
    };

    // `--quiet` is sugar for redirecting all three streams to `/dev/null`.
    let (stdin, stdout, stderr) = if app_args.quiet {
        (Stdio::Null, Stdio::Null, Stdio::Null)
    } else {
        (Stdio::Inherit, Stdio::Inherit, Stdio::Inherit)
    };

    let clear_env = app_args.clear_env || app_args.rootfs.is_some();
    let init_mode = if app_args.no_init {
        false
    } else {
        app_args.init || app_args.boot || app_args.rootfs.is_some()
    };
    let console = app_args.console || app_args.boot;
    let mut mounts = app_args.mount;
    let (console_pty, console_relay, stdin_fd, stdout_fd, stderr_fd) = if console {
        use std::os::fd::IntoRawFd;
        let pty = crate::tracer::console::ConsolePty::open()
            .context("failed to open virtual console PTY")?;
        mounts.extend(pty.mounts());
        let slave_fd = pty
            .dup_slave_fd()
            .context("failed to duplicate console PTY slave fd")?
            .into_raw_fd();
        let relay = crate::tracer::console::ConsoleRelay::start(&pty)
            .context("failed to start virtual console relay")?;
        (
            Some(pty),
            Some(relay),
            Some(slave_fd),
            Some(slave_fd),
            Some(slave_fd),
        )
    } else {
        (None, None, None, None, None)
    };
    let exit_status = Bootstrap::start(BootstrapOptions {
        mounts,
        rootfs: app_args.rootfs,
        work_dir: app_args.work_dir,
        mkdir: app_args.mkdir,
        cmd,
        args: cmd_and_args,
        clear_env,
        env_vars: app_args.env_vars,
        stdin,
        stdout,
        stderr,
        seccomp: !app_args.no_seccomp,
        init_mode,
        boot: app_args.boot,
        console_session: console,
        console_claim_ctty: None,
        identity,
        stdin_fd,
        stdout_fd,
        stderr_fd,
        ..BootstrapOptions::default()
    })
    .context("error running command tracer")?
    .wait()
    .context("error waiting for command tracer")?;
    if let Some(relay) = console_relay {
        relay.stop();
    }
    drop(console_pty);

    // Reduce the guest's exit status to a u8 for our own termination. Normal
    // exit → its code; signal death → shell convention `128 + signal`.
    let exit_code = match exit_status.code() {
        Some(code) => ExitCode::from(code as u8),
        None => ExitCode::from((128 + exit_status.signal().unwrap_or(0)) as u8),
    };

    Ok(exit_code)
}

fn build_identity(args: &Args) -> IdentityConfig {
    let use_root = if args.no_root {
        false
    } else {
        args.root || args.boot || args.rootfs.is_some()
    };
    let mut identity = if use_root {
        IdentityConfig::root()
    } else {
        IdentityConfig::from_host()
    };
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
    if let Some(hostname) = &args.hostname {
        identity.hostname = hostname.clone();
    } else if args.boot {
        identity.hostname = OsString::from(crate::config::generate_boot_hostname());
    }
    if let Some(domainname) = &args.domainname {
        identity.domainname = Some(domainname.clone());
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
    fn test_cli_mount_value_parser_empty() {
        let args = Args::parse_from(["mirage", "-m", "/empty:empty", "--", "/bin/sh"]);
        assert_eq!(args.mount.len(), 1);
        assert_eq!(
            args.mount[0],
            Mount::Empty {
                mount_point: PathBuf::from("/empty"),
            }
        );
    }

    #[test]
    fn test_cli_mount_value_parser_absent() {
        let args = Args::parse_from([
            "mirage",
            "-m",
            "/:absent",
            "-m",
            "/secret:absent",
            "--",
            "/bin/sh",
        ]);
        assert_eq!(
            args.mount,
            vec![
                Mount::Absent {
                    mount_point: PathBuf::from("/"),
                },
                Mount::Absent {
                    mount_point: PathBuf::from("/secret"),
                },
            ]
        );
    }

    #[test]
    fn test_cli_mount_value_parser_shadow() {
        let args = Args::parse_from([
            "mirage",
            "-m",
            "/a:/ha:shadow",
            "-m",
            "/b:/hb:rw,shadow",
            "-m",
            "/c:/hc:ro,shadow",
            "--",
            "/bin/sh",
        ]);
        assert_eq!(
            args.mount,
            vec![
                Mount::Shadow {
                    mount_point: PathBuf::from("/a"),
                    host: PathBuf::from("/ha"),
                    mode: None,
                },
                Mount::Shadow {
                    mount_point: PathBuf::from("/b"),
                    host: PathBuf::from("/hb"),
                    mode: Some(vfs::AccessMode::ReadWrite),
                },
                Mount::Shadow {
                    mount_point: PathBuf::from("/c"),
                    host: PathBuf::from("/hc"),
                    mode: Some(vfs::AccessMode::ReadOnly),
                },
            ]
        );
    }

    #[test]
    fn test_cli_mount_value_parser_overlay_absent() {
        let args = Args::parse_from([
            "mirage",
            "-m",
            "/home:/real:lo,.ssh:absent,/up:up",
            "--",
            "/bin/sh",
        ]);
        assert_eq!(
            args.mount,
            vec![Mount::Overlay {
                mount_point: PathBuf::from("/home"),
                layers: vec![
                    vfs::OverlayLayer::Lower {
                        path: PathBuf::from("/real"),
                    },
                    vfs::OverlayLayer::Absent {
                        path: PathBuf::from(".ssh"),
                    },
                    vfs::OverlayLayer::Upper {
                        path: PathBuf::from("/up"),
                    },
                ],
            }]
        );
    }

    #[test]
    fn test_cli_clear_env_flag() {
        let default_args = Args::parse_from(["mirage", "--", "/bin/true"]);
        assert!(!default_args.clear_env);

        let long_args = Args::parse_from(["mirage", "--clear-env", "--", "/bin/true"]);
        assert!(long_args.clear_env);

        let short_args = Args::parse_from(["mirage", "-i", "--", "/bin/true"]);
        assert!(short_args.clear_env);

        assert!(Args::try_parse_from(["mirage", "--keep-env", "--", "/bin/true"]).is_err());
    }

    #[test]
    fn test_cli_hostname_defaults() {
        let args = Args::parse_from(["mirage", "--", "/bin/true"]);
        assert_eq!(args.hostname, None);
        assert_eq!(args.domainname, None);

        let identity = build_identity(&args);
        assert_eq!(identity.hostname, OsString::from("localhost"));
        assert_eq!(identity.domainname, None);
    }

    #[test]
    fn test_cli_boot_hostname_generation_and_explicit_override() {
        let generated = Args::parse_from(["mirage", "--boot"]);
        let gen_id = build_identity(&generated);
        let gen_str = gen_id.hostname.to_str().unwrap();
        assert_ne!(gen_str, "localhost");
        let parts: Vec<&str> = gen_str.split('-').collect();
        assert_eq!(parts.len(), 2, "expected adjective-noun, got {gen_str:?}");
        assert!(
            parts
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_lowercase())),
            "expected lowercase ASCII adjective-noun, got {gen_str:?}"
        );

        let explicit_localhost = Args::parse_from(["mirage", "--boot", "--hostname", "localhost"]);
        assert_eq!(
            build_identity(&explicit_localhost).hostname,
            OsString::from("localhost")
        );

        let explicit_custom = Args::parse_from(["mirage", "--boot", "--hostname", "custom-box"]);
        assert_eq!(
            build_identity(&explicit_custom).hostname,
            OsString::from("custom-box")
        );
    }

    #[test]
    fn test_cli_hostname_and_domainname_override() {
        let args = Args::parse_from([
            "mirage",
            "--hostname",
            "build-01",
            "--domainname",
            "lab.example",
            "--",
            "/bin/true",
        ]);
        let identity = build_identity(&args);
        assert_eq!(identity.hostname, OsString::from("build-01"));
        assert_eq!(identity.domainname, Some(OsString::from("lab.example")));
    }

    #[test]
    fn test_cli_hostname_length_budget() {
        let empty = Args::parse_from([
            "mirage",
            "--hostname",
            "",
            "--domainname",
            "",
            "--",
            "/bin/true",
        ]);
        assert_eq!(empty.hostname, Some(OsString::from("")));
        assert_eq!(empty.domainname, Some(OsString::from("")));

        let max = "a".repeat(64);
        let args = Args::parse_from(["mirage", "--hostname", &max, "--", "/bin/true"]);
        assert_eq!(args.hostname, Some(OsString::from(max)));

        let too_long = "a".repeat(65);
        let err = Args::try_parse_from(["mirage", "--hostname", &too_long, "--", "/bin/true"])
            .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(
            err.to_string().contains("64-byte"),
            "expected length-budget message, got: {err}"
        );

        let err = Args::try_parse_from(["mirage", "--domainname", &too_long, "--", "/bin/true"])
            .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(
            err.to_string().contains("64-byte"),
            "expected length-budget message, got: {err}"
        );
    }

    #[test]
    fn test_cli_uts_names_reject_nul_bytes() {
        use std::os::unix::ffi::OsStringExt;

        for flag in ["--hostname", "--domainname"] {
            let err = Args::try_parse_from([
                OsString::from("mirage"),
                OsString::from(flag),
                OsString::from_vec(b"bad\0name".to_vec()),
                OsString::from("--"),
                OsString::from("/bin/true"),
            ])
            .unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
            assert!(
                err.to_string().contains("NUL"),
                "expected NUL error message for {flag}, got: {err}"
            );
        }
    }

    #[test]
    fn test_cli_hostname_accepts_non_utf8() {
        use std::os::unix::ffi::OsStringExt;

        let args = Args::parse_from([
            OsString::from("mirage"),
            OsString::from("--hostname"),
            OsString::from_vec(b"build-\xff".to_vec()),
            OsString::from("--"),
            OsString::from("/bin/true"),
        ]);
        assert_eq!(
            args.hostname,
            Some(OsString::from_vec(b"build-\xff".to_vec()))
        );
    }

    #[test]
    fn test_cli_mount_value_parser_overlay() {
        let args = Args::parse_from(["mirage", "-m", "/mnt:/lower:lo,/upper:up", "--", "/bin/sh"]);
        assert_eq!(args.mount.len(), 1);
        assert!(matches!(args.mount[0], Mount::Overlay { .. }));
    }

    #[test]
    fn test_cli_rootfs_parser() {
        let bind = Args::parse_from(["mirage", "--rootfs", "/alpine", "--", "/bin/sh"]);
        assert_eq!(
            bind.rootfs,
            Some(Mount::Bind {
                mount_point: PathBuf::from("/"),
                host: PathBuf::from("/alpine"),
                mode: None,
            })
        );

        let ovl = Args::parse_from([
            "mirage",
            "--rootfs",
            "/lo:lo,/up:up",
            "-m",
            "/data:/host:ro",
            "--",
            "/bin/sh",
        ]);
        assert!(matches!(ovl.rootfs, Some(Mount::Overlay { .. })));
        assert_eq!(ovl.mount.len(), 1);

        for bad in ["empty", "ro"] {
            let err =
                Args::try_parse_from(["mirage", "--rootfs", bad, "--", "/bin/sh"]).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        }
    }

    #[test]
    fn test_cli_mount_value_parser_scratch() {
        let args = Args::parse_from(["mirage", "-m", "/work:scratch", "--", "/bin/sh"]);
        assert_eq!(
            args.mount,
            vec![Mount::Scratch {
                mount_point: PathBuf::from("/work"),
            }]
        );

        let err = Args::try_parse_from(["mirage", "-m", "/work:scratch:ro", "--", "/bin/sh"])
            .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    fn test_cli_mount_value_parser_proc() {
        let args = Args::parse_from(["mirage", "-m", "/proc:proc", "--", "/bin/sh"]);
        assert_eq!(
            args.mount,
            vec![Mount::Proc {
                mount_point: PathBuf::from("/proc"),
            }]
        );

        let err =
            Args::try_parse_from(["mirage", "-m", "/proc:proc:ro", "--", "/bin/sh"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    fn test_cli_init_flag() {
        let resolve = |a: &Args| {
            if a.no_init {
                false
            } else {
                a.init || a.rootfs.is_some()
            }
        };

        let default_args = Args::parse_from(["mirage", "--", "/bin/sh"]);
        assert!(!default_args.init);
        assert!(!default_args.no_init);
        assert!(!resolve(&default_args));

        let init_args = Args::parse_from(["mirage", "--init", "--", "/bin/sh"]);
        assert!(init_args.init);
        assert!(resolve(&init_args));

        let rootfs_args = Args::parse_from(["mirage", "--rootfs", "/tmp", "--", "/bin/sh"]);
        assert!(resolve(&rootfs_args));

        let rootfs_no_init =
            Args::parse_from(["mirage", "--rootfs", "/tmp", "--no-init", "--", "/bin/sh"]);
        assert!(rootfs_no_init.no_init);
        assert!(!resolve(&rootfs_no_init));

        let err =
            Args::try_parse_from(["mirage", "--init", "--no-init", "--", "/bin/sh"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn test_cli_root_and_no_root_identity_resolution() {
        let host = IdentityConfig::from_host();

        let default_args = Args::parse_from(["mirage", "--", "/bin/sh"]);
        assert!(!default_args.root);
        assert!(!default_args.no_root);
        assert_eq!(build_identity(&default_args), host);

        let root_args = Args::parse_from(["mirage", "--root", "--", "/bin/sh"]);
        assert!(root_args.root);
        let id = build_identity(&root_args);
        assert_eq!((id.uid, id.euid, id.ruid, id.suid), (0, 0, 0, 0));
        assert_eq!((id.gid, id.egid, id.rgid, id.sgid), (0, 0, 0, 0));
        assert_eq!(id.groups, vec![0]);

        let no_root_args = Args::parse_from(["mirage", "--no-root", "--", "/bin/sh"]);
        assert!(no_root_args.no_root);
        assert_eq!(build_identity(&no_root_args), host);

        let rootfs_args = Args::parse_from(["mirage", "--rootfs", "/tmp", "--", "/bin/sh"]);
        let id = build_identity(&rootfs_args);
        assert_eq!((id.uid, id.gid, id.groups.as_slice()), (0, 0, &[0][..]));

        let rootfs_no_root =
            Args::parse_from(["mirage", "--rootfs", "/tmp", "--no-root", "--", "/bin/sh"]);
        assert_eq!(build_identity(&rootfs_no_root), host);

        let root_uid = Args::parse_from(["mirage", "--root", "--uid", "123", "--", "/bin/sh"]);
        let id = build_identity(&root_uid);
        assert_eq!((id.uid, id.euid, id.ruid, id.suid), (123, 123, 123, 123));
        assert_eq!((id.gid, id.groups.as_slice()), (0, &[0][..]));

        let root_gid = Args::parse_from(["mirage", "--root", "--gid", "456", "--", "/bin/sh"]);
        let id = build_identity(&root_gid);
        assert_eq!((id.uid, id.gid, id.groups.as_slice()), (0, 456, &[456][..]));

        let rootfs_uid = Args::parse_from([
            "mirage", "--rootfs", "/tmp", "--uid", "789", "--", "/bin/sh",
        ]);
        let id = build_identity(&rootfs_uid);
        assert_eq!((id.uid, id.gid, id.groups.as_slice()), (789, 0, &[0][..]));

        let rootfs_no_root_uid = Args::parse_from([
            "mirage",
            "--rootfs",
            "/tmp",
            "--no-root",
            "--uid",
            "789",
            "--",
            "/bin/sh",
        ]);
        let id = build_identity(&rootfs_no_root_uid);
        assert_eq!(
            (id.uid, id.gid, id.groups.as_slice()),
            (789, host.gid, host.groups.as_slice())
        );

        let err =
            Args::try_parse_from(["mirage", "--root", "--no-root", "--", "/bin/sh"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn test_cli_boot_flag_defaults_and_overrides() {
        let resolve_init = |a: &Args| {
            if a.no_init {
                false
            } else {
                a.init || a.boot || a.rootfs.is_some()
            }
        };

        let rootfs_boot = Args::parse_from(["mirage", "--rootfs", "/alpine", "--boot"]);
        assert!(rootfs_boot.boot);
        assert!(rootfs_boot.cmd_and_args.is_empty());
        assert!(resolve_init(&rootfs_boot));
        let rootfs_id = build_identity(&rootfs_boot);
        assert_eq!(rootfs_id.uid, 0);
        assert_eq!(rootfs_id.gid, 0);
        assert_eq!(rootfs_id.groups, vec![0]);
        assert_ne!(rootfs_id.hostname, OsString::from("localhost"));
        assert!(rootfs_boot.console || rootfs_boot.boot);

        let bare_boot = Args::parse_from(["mirage", "--boot"]);
        assert!(bare_boot.boot);
        assert!(bare_boot.cmd_and_args.is_empty());
        assert!(resolve_init(&bare_boot));
        let bare_id = build_identity(&bare_boot);
        assert_eq!(bare_id.uid, 0);
        assert_eq!(bare_id.gid, 0);
        assert_eq!(bare_id.groups, vec![0]);
        assert_ne!(bare_id.hostname, OsString::from("localhost"));

        let opt_out = Args::parse_from(["mirage", "--boot", "--no-init", "--no-root"]);
        assert!(!resolve_init(&opt_out));
        let opt_out_id = build_identity(&opt_out);
        let host_id = IdentityConfig::from_host();
        assert_eq!(opt_out_id.uid, host_id.uid);
        assert_eq!(opt_out_id.gid, host_id.gid);
        assert_eq!(opt_out_id.groups, host_id.groups);
        assert_ne!(opt_out_id.hostname, OsString::from("localhost"));

        let custom_cmd =
            Args::parse_from(["mirage", "--boot", "--", "/sbin/init", "--log-level=debug"]);
        assert_eq!(
            custom_cmd.cmd_and_args,
            vec![
                OsString::from("/sbin/init"),
                OsString::from("--log-level=debug"),
            ]
        );

        let err = Args::try_parse_from(["mirage", "--boot", "--quiet"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);

        let err = Args::try_parse_from(["mirage", "--rootfs", "/alpine"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }
}
