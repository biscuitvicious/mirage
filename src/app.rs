use anyhow::{Context, Result, bail};
use clap::Parser;
use std::cell::RefCell;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use tracing::info;

use crate::tracer::stats::ProgramStats;
use crate::tracer::vfs::MountEntry;
use crate::{
    config::{Config, verbose::Verbose},
    tracer::{
        bootstrap::Bootstrap,
        hypervisor::Hypervisor,
        vfs::{self, MountMode, VFS},
    },
    verbose,
};

use util::fmt::quote_shell_args;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
pub struct Args {
    /// Bind mount specification (host_path[:guest_path[:mode[:scratch]]])
    /// Shorthands:
    ///   -b /path          => /path:/path:rw
    ///   -b /path::ro      => /path:/path:ro
    ///   -b /src:/dst      => /src:/dst:rw
    #[arg(short, long)]
    bind: Vec<String>,

    /// Pass through all host environment variables to the guest
    #[arg(long)]
    keep_env: bool,

    /// Pass through specific environment variables to the guest (KEY=VALUE to set, KEY to inherit from host)
    #[arg(short, long = "env", value_name = "KEY[=VALUE]")]
    env_vars: Vec<String>,

    #[arg(short, long)]
    quiet: bool,

    #[arg(short, long)]
    verbose: bool,

    #[arg(short = 'w', long)]
    work_dir: Option<String>,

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

pub fn run<A, I>(args: A) -> Result<()>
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
    info!(config = ?config, "Initialized config");

    let vfs = build_vfs(&app_args.bind, &stats)?;

    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let workdir = resolve_workdir(&vfs, app_args.work_dir.as_deref(), cwd);
    info!(?workdir, "Resolved working directory");

    let result = Bootstrap::new(
        vfs,
        stats,
        workdir,
        app_args
            .cmd
            .ok_or_else(|| anyhow::anyhow!("cmd is required"))?,
        app_args.args,
        app_args.keep_env,
        app_args.env_vars,
        app_args.quiet,
    )?
    .dispatch();

    match result {
        Ok(Bootstrap::Handover(success)) => {
            let mut hyperv = Hypervisor::new(*success);
            let exit_code = hyperv
                .run()
                .context("Unexpected error running command & tracer")?;
            std::process::exit(exit_code);
        }
        Err(e) => Err(e),
        _ => unreachable!(
            "Invalid state: Bootstrap completed with non-Handover Ok(...) value: {:?}",
            result
        ),
    }
}

fn build_vfs(bind_specs: &[String], stats: &Arc<RefCell<ProgramStats>>) -> Result<VFS> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let mut vfs = VFS::new(Arc::clone(stats));

    for spec in bind_specs {
        for (host, guest, mode) in parse_bind_mount(spec)? {
            if host.as_os_str() == "/" && guest != Path::new("/") {
                verbose!(
                    "warning: mounting host root ({}) to non-root guest path ({}) creates a recursive filesystem view",
                    host.display(),
                    guest.display(),
                );
            }

            let canonical_host = if host.exists() {
                std::fs::canonicalize(&host).unwrap_or(host)
            } else {
                std::fs::create_dir_all(&host)
                    .with_context(|| format!("Failed to create host directory {:?}", host))?;
                std::fs::canonicalize(&host).unwrap_or(host)
            };

            let guest_abs = vfs::normalize_path(cwd.join(guest));

            let anchor = match File::open(&canonical_host) {
                Ok(f) => Some(Arc::new(f)),
                Err(e) => {
                    verbose!(
                        "warning: failed to anchor mount point {:?} for guest path {:?}: {:?}",
                        canonical_host,
                        guest_abs,
                        e
                    );
                    None
                }
            };

            vfs.add_mount(canonical_host, guest_abs, mode, anchor);
        }
    }

    Ok(vfs)
}

fn parse_bind_mount(spec: &str) -> Result<Vec<(PathBuf, PathBuf, MountMode)>> {
    let parts: Vec<&str> = spec.split(':').collect();

    let (host_str, guest_str, mode_str, scratch_str) = match parts.len() {
        1 => (parts[0], parts[0], "rw", None),
        2 => (parts[0], parts[1], "rw", None),
        3 => {
            let guest = if parts[1].is_empty() {
                parts[0]
            } else {
                parts[1]
            };
            (parts[0], guest, parts[2], None)
        }
        4 => {
            if parts[2] != "rw" {
                bail!(
                    "Scratch directory can only be specified for 'rw' mounts: {}",
                    spec
                );
            }
            (parts[0], parts[1], "rw", Some(parts[3]))
        }
        _ => bail!("Invalid bind mount spec (expected 1-4 segments): {}", spec),
    };

    let host = PathBuf::from(host_str);
    let guest = PathBuf::from(guest_str);
    let mode = match mode_str {
        "ro" => MountMode::ReadOnly,
        "rw" => MountMode::ReadWrite,
        "wk" => MountMode::WorkDir,
        _ => bail!("Invalid mount mode (expected ro, rw, or wk): {}", mode_str),
    };

    let mut results = vec![(host, guest.clone(), mode)];
    if let Some(s) = scratch_str {
        results.push((PathBuf::from(s), guest, MountMode::WorkDir));
    }

    Ok(results)
}

pub fn resolve_workdir(vfs: &VFS, args_work_dir: Option<&str>, host_cwd: PathBuf) -> PathBuf {
    if let Some(wd) = args_work_dir {
        return PathBuf::from(wd);
    }

    // Snap to the "Best" guest path:
    // 1. Try to find the deepest host-based mapping.
    let mut deepest_mount: Option<&MountEntry> = None;
    for m in &vfs.mounts {
        if host_cwd.starts_with(&m.host_path) {
            match deepest_mount {
                None => deepest_mount = Some(m),
                Some(best)
                    if m.host_path.components().count() > best.host_path.components().count() =>
                {
                    deepest_mount = Some(m);
                }
                _ => {}
            }
        }
    }

    if let Some(m) = deepest_mount {
        return m.guest_path.clone();
    }

    // 2. If no host-based match found, but we have overmounted the guest root ("/"),
    //    then logically we are "lost outside the jail" and should snap to "/".
    let has_root_mount = vfs.mounts.iter().any(|m| m.guest_path == Path::new("/"));
    if has_root_mount {
        return PathBuf::from("/");
    }

    // 3. Fallback: Transparent Mode (stay at host CWD).
    host_cwd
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
        let s1 = parse_bind_mount("/home").unwrap();
        assert_eq!(s1.len(), 1);
        assert_eq!(s1[0].1, PathBuf::from("/home"));
        assert_eq!(s1[0].2, MountMode::ReadWrite);

        // Identity with Mode: /path::ro
        let s2 = parse_bind_mount("/etc::ro").unwrap();
        assert_eq!(s2.len(), 1);
        assert_eq!(s2[0].0, PathBuf::from("/etc"));
        assert_eq!(s2[0].1, PathBuf::from("/etc"));
        assert_eq!(s2[0].2, MountMode::ReadOnly);

        // Standard: host:guest
        let s3 = parse_bind_mount("/src:/dst").unwrap();
        assert_eq!(s3[0].0, PathBuf::from("/src"));
        assert_eq!(s3[0].1, PathBuf::from("/dst"));

        // Full: host:guest:mode
        assert_eq!(parse_bind_mount("src:dst:ro").unwrap().len(), 1);

        let combined = parse_bind_mount("up:work:rw:scratch").unwrap();
        assert_eq!(combined.len(), 2);
        assert_eq!(combined[0].2, MountMode::ReadWrite);
        assert_eq!(combined[1].2, MountMode::WorkDir);
    }

    #[test]
    fn test_parse_bind_mount_errors() {
        assert!(parse_bind_mount("src:dst:invalid").is_err());
        assert!(parse_bind_mount("src:dst:ro:scratch").is_err());
        assert!(parse_bind_mount("a:b:c:d:e").is_err());
    }

    #[test]
    fn test_resolve_initial_workdir_snap() -> anyhow::Result<()> {
        let mut vfs = VFS::default();
        let tmp = tempdir()?;
        let host_a = tmp.path().join("a");
        let host_ab = host_a.join("b");
        let host_abc = host_ab.join("c");

        create_dir_all(&host_abc).context("Failed to create host_abc")?;

        vfs.add_mount(
            host_a.clone(),
            PathBuf::from("/mnt1"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            host_ab.clone(),
            PathBuf::from("/mnt2"),
            MountMode::ReadOnly,
            None,
        );

        let resolved_workdir = resolve_workdir(&vfs, None, host_abc);

        assert_eq!(
            resolved_workdir,
            PathBuf::from("/mnt2"),
            "Should snap to the deepest matching mount point"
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

        let mut vfs = VFS::default();

        // Host /jail is mapped to Guest /
        vfs.add_mount(
            PathBuf::from("/jail"),
            PathBuf::from("/"),
            MountMode::ReadOnly,
            None,
        );

        let resolved_workdir = resolve_workdir(&vfs, None, other.clone());

        assert_eq!(
            resolved_workdir,
            PathBuf::from("/"),
            "Orphaned host CWD should snap to guest root if it's overmounted"
        );

        let _ = remove_dir_all(&other);
        Ok(())
    }
}
