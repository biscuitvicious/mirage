use std::{
    cell::RefCell,
    collections::HashSet,
    env,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{Arc, OnceLock},
};

use anyhow::{Context, Result, anyhow};
use clap::Parser;
use tracing::info;

use util::fmt::quote_shell_args;

use crate::config::{Config, IdentityConfig, verbose::Verbose};

use crate::{
    tracer::{
        bootstrap::Bootstrap,
        hypervisor::Hypervisor,
        stats::ProgramStats,
        vfs::{self, MountMode, MountSpec, VFS},
    },
    verbose,
};

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
pub struct Args {
    /// Bind mount specification (guest_path[:host_path[:mode[:scratch]]])
    /// Shorthands:
    ///   -b /path          => /path:/path:rw
    ///   -b /path::ro      => /path:/path:ro
    ///   -b /guest:/host   => /guest:/host:rw
    #[arg(short, long)]
    bind: Vec<String>,

    /// Pass through all host environment variables to the guest
    #[arg(long)]
    keep_env: bool,

    /// Pass through specific environment variables to the guest (KEY=VALUE to
    /// set, KEY to inherit from host)
    #[arg(short, long = "env", value_name = "KEY[=VALUE]")]
    env_vars: Vec<String>,

    #[arg(short, long)]
    quiet: bool,

    #[arg(short, long)]
    verbose: bool,

    #[arg(short = 'w', long)]
    work_dir: Option<String>,

    /// Virtual UID for the tracee (default: host UID)
    #[arg(long, value_name = "UID")]
    uid: Option<u32>,

    /// Virtual GID for the tracee (default: host GID)
    #[arg(long, value_name = "GID")]
    gid: Option<u32>,

    /// Command to run
    #[arg(required = true)]
    cmd: Option<String>,

    /// Command arguments
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    args: Vec<String>,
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
    I: IntoIterator<Item = String>,
{
    let pretty_argv = quote_shell_args(args());
    info!("Initializing Mirage: {}", pretty_argv);

    #[allow(clippy::arc_with_non_send_sync)]
    let stats = Arc::new(RefCell::new(ProgramStats::default()));

    let app_args = Args::parse_from(args());
    info!(?app_args, "Parsed app args");

    let config = init_config(|c| {
        if app_args.verbose {
            c.verbose = Verbose::On;
        }
    });
    info!(?config, "Initialized config");

    let host_cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));

    let (vfs, workdir) = build_vfs_and_workdir(
        &app_args.bind,
        &stats,
        &host_cwd,
        app_args.work_dir.as_deref(),
    )?;
    info!(?workdir, "Resolved working directory");

    let identity = build_identity(&app_args);
    info!(?identity, "Resolved virtual identity");

    let result = Bootstrap::new(
        vfs,
        stats,
        workdir,
        app_args.cmd.ok_or_else(|| anyhow!("cmd is required"))?,
        app_args.args,
        app_args.keep_env,
        app_args.env_vars,
        app_args.quiet,
        identity,
    )?
    .dispatch();

    match result {
        Ok(Bootstrap::Handover(success)) => {
            let mut hypervisor = Hypervisor::new(*success);
            let exit_code = hypervisor.run().context("error running command tracer")?;
            Ok(ExitCode::from(exit_code as u8))
        }
        Err(e) => Err(e),
        _ => unreachable!(
            "Invalid state: Bootstrap completed with non-Handover Ok(...) value: {:?}",
            result
        ),
    }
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

fn build_vfs_and_workdir(
    bind_specs: &[String],
    stats: &Arc<RefCell<ProgramStats>>,
    host_cwd: &Path,
    work_dir_arg: Option<&str>,
) -> Result<(VFS, PathBuf)> {
    let mut parsed_mounts = Vec::new();
    for spec in bind_specs {
        for mut mount_spec in MountSpec::parse(spec)? {
            mount_spec.canonicalize_host()?;
            parsed_mounts.push(mount_spec);
        }
    }

    // Validate WorkDir ordering: every WorkDir mount must have a preceding
    // ReadWrite mount on the same guest path.
    {
        let mut rw_guests = HashSet::new();
        for spec in &parsed_mounts {
            match spec.mode {
                MountMode::ReadWrite => {
                    rw_guests.insert(spec.guest_path.clone());
                }
                MountMode::WorkDir => {
                    if !rw_guests.contains(&spec.guest_path) {
                        anyhow::bail!(
                            "WorkDir mount for guest path {:?} must be preceded by a \
                             ReadWrite mount on the same path (e.g. -m {:?}:{:?}:rw \
                             before -m {:?}:{:?}:wk)",
                            spec.guest_path,
                            spec.guest_path,
                            spec.host_path,
                            spec.guest_path,
                            spec.host_path,
                        );
                    }
                }
                MountMode::ReadOnly => {}
            }
        }
    }

    let workdir = resolve_workdir(&parsed_mounts, host_cwd, work_dir_arg);

    let mut vfs = VFS::new(Arc::clone(stats));
    for mount_spec in parsed_mounts {
        let normalized_guest = vfs::normalize_path(workdir.join(&mount_spec.guest_path));

        if mount_spec.host_path == Path::new("/") && normalized_guest != Path::new("/") {
            verbose!(
                "note: mounting host root ({}) to non-root guest path ({}) creates a recursive filesystem view",
                mount_spec.host_path.display(),
                normalized_guest.display(),
            );
        }

        vfs.add_mount(normalized_guest, mount_spec.host_path, mount_spec.mode);
    }

    Ok((vfs, workdir))
}

fn resolve_workdir(
    parsed_mounts: &[MountSpec],
    host_cwd: &Path,
    work_dir_arg: Option<&str>,
) -> PathBuf {
    let mut deepest_match: Option<&MountSpec> = None;
    let normalized_host_cwd = vfs::normalize_path(host_cwd);

    for mount_spec in parsed_mounts {
        if !mount_spec.guest_path.is_absolute() {
            continue;
        }

        if normalized_host_cwd.starts_with(&mount_spec.host_path) {
            match deepest_match {
                None => deepest_match = Some(mount_spec),
                Some(best_match) => {
                    if mount_spec.host_path.components().count()
                        > best_match.host_path.components().count()
                    {
                        deepest_match = Some(mount_spec);
                    }
                }
            }
        }
    }

    let snapped_cwd = if let Some(mount_spec) = deepest_match {
        let relative_host_cwd = normalized_host_cwd
            .strip_prefix(&mount_spec.host_path)
            .unwrap();
        vfs::normalize_path(mount_spec.guest_path.join(relative_host_cwd))
    } else {
        let has_root_mount = parsed_mounts
            .iter()
            .any(|m| vfs::normalize_path(&m.guest_path) == Path::new("/"));
        if has_root_mount {
            PathBuf::from("/")
        } else {
            host_cwd.to_path_buf()
        }
    };

    vfs::normalize_path(
        work_dir_arg
            .map(|w| snapped_cwd.join(w))
            .unwrap_or(snapped_cwd),
    )
}

#[cfg(test)]
mod tests {
    use std::fs::{create_dir_all, remove_dir_all};

    use tempfile::tempdir;

    use super::*;
    use crate::tracer::vfs::MountMode;

    #[test]
    fn test_real_world_command_line() {
        let tmp = tempdir().unwrap();
        let lower = tmp.path().join("lower");
        let upper = tmp.path().join("upper");
        let work = tmp.path().join("work");
        let data = tmp.path().join("data");
        create_dir_all(&lower).unwrap();
        create_dir_all(&upper).unwrap();
        create_dir_all(&work).unwrap();
        create_dir_all(&data).unwrap();

        let args = Args::parse_from([
            "mirage",
            "-b",
            &format!("{}:/:ro", lower.display()),
            "-b",
            &format!("{}:/:rw:{}", upper.display(), work.display()),
            "-b",
            &format!("{}:/data", data.display()),
            "/bin/ls",
            "-al",
            "-b",
            "child_arg",
        ]);

        assert_eq!(args.cmd.as_deref(), Some("/bin/ls"));
        assert_eq!(args.args, vec!["-al", "-b", "child_arg"]);
        assert_eq!(args.bind.len(), 3);
    }

    #[test]
    fn test_parse_bind_mount_valid() {
        // Identity: /path (Implicit RW)
        let s1 = MountSpec::parse("/home").unwrap();
        assert_eq!(s1.len(), 1);
        assert_eq!(s1[0].guest_path, PathBuf::from("/home"));
        assert_eq!(s1[0].host_path, PathBuf::from("/home"));
        assert_eq!(s1[0].mode, MountMode::ReadWrite);

        // Identity with Mode: /path::ro
        let s2 = MountSpec::parse("/etc::ro").unwrap();
        assert_eq!(s2.len(), 1);
        assert_eq!(s2[0].guest_path, PathBuf::from("/etc"));
        assert_eq!(s2[0].host_path, PathBuf::from("/etc"));
        assert_eq!(s2[0].mode, MountMode::ReadOnly);

        // Standard: host:guest
        let s3 = MountSpec::parse("/src:/dst").unwrap();
        assert_eq!(s3[0].guest_path, PathBuf::from("/src"));
        assert_eq!(s3[0].host_path, PathBuf::from("/dst"));

        // Full: host:guest:mode
        assert_eq!(MountSpec::parse("src:dst:ro").unwrap().len(), 1);

        let combined = MountSpec::parse("up:work:rw:scratch").unwrap();
        assert_eq!(combined.len(), 2);
        assert_eq!(combined[0].mode, MountMode::ReadWrite);
        assert_eq!(combined[1].mode, MountMode::WorkDir);
    }

    #[test]
    fn test_parse_bind_mount_errors() {
        assert!(MountSpec::parse("src:dst:invalid").is_err());
        assert!(MountSpec::parse("src:dst:ro:scratch").is_err());
        assert!(MountSpec::parse("a:b:c:d:e").is_err());
    }

    #[test]
    fn test_resolve_initial_workdir_snap() -> anyhow::Result<()> {
        let tmp = tempdir()?;
        let host_a = tmp.path().join("a");
        let host_ab = host_a.join("b");
        let host_abc = host_ab.join("c");

        create_dir_all(&host_abc).context("Failed to create host_abc")?;

        let parsed_mounts = vec![
            MountSpec {
                guest_path: PathBuf::from("/mnt1"),
                host_path: host_a.clone(),
                mode: MountMode::ReadOnly,
            },
            MountSpec {
                guest_path: PathBuf::from("/mnt2"),
                host_path: host_ab.clone(),
                mode: MountMode::ReadOnly,
            },
        ];

        let resolved_workdir = resolve_workdir(&parsed_mounts, &host_abc, None);

        assert_eq!(
            resolved_workdir,
            PathBuf::from("/mnt2/c"),
            "Should snap to the deepest matching mount point and preserve subpath"
        );

        let _ = remove_dir_all(&host_a);
        Ok(())
    }

    #[test]
    fn test_resolve_initial_workdir_orphan() -> anyhow::Result<()> {
        // Host CWD is outside /jail
        let tmp = tempdir()?;
        let other = tmp.path().join("other");
        create_dir_all(&other)?;

        let parsed_mounts = vec![MountSpec {
            guest_path: PathBuf::from("/"),
            host_path: PathBuf::from("/jail"),
            mode: MountMode::ReadOnly,
        }];

        let resolved_workdir = resolve_workdir(&parsed_mounts, &other, None);

        assert_eq!(
            resolved_workdir,
            PathBuf::from("/"),
            "Orphaned host CWD should snap to guest root if it's overmounted"
        );

        let _ = remove_dir_all(&other);
        Ok(())
    }
}
