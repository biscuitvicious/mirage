use std::{
    collections::HashMap,
    env,
    ffi::{OsStr, OsString},
    fmt::{self, Debug},
    fs::{self, create_dir_all, read_dir, remove_dir_all, write},
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, panicking},
    time::Duration,
};

use anyhow::Context;
pub mod error;
pub(crate) use error::CURRENT_TEMP;
pub use error::{Result, TestError};

use tempfile::TempDir;

use mirage::{AccessMode, Mount, tracer::vfs::OverlayLayer};

#[doc(hidden)]
pub use mirage as __mirage;

pub use alpine::{ALPINE_TAR_PATH, Alpine, AlpineTar};
pub use args::{ArgsExt, IntoArgs, NoArgs, SplitArgs};
pub use assert::{BindCheck, OverlayCheck, PathCheck};
pub use async_util::{
    ChildExt, block_on_single_poll, cloexec_pipe, drain_stream_outputs, with_tokio_rt,
};
pub use command::{Command, CommandStatus, Execution, GauntletPipeline, init_bench_tracing};
pub use mirage::registry::sys;
pub use mount::{
    AutoTmpOverlayLayerSpec, BindSpec, FileBindSpec, IdentitySpec, MountExt, MountSpec,
    OverlayInspector, OverlaySpec, ShadowSpec,
};
pub use output::{
    Capture, CaptureState, CaptureStats, Invocation, OutputCheck, OutputContent, OutputInspector,
    Report,
};
pub use probe::{GuardPage, Probe, RwGuardPages};
pub use rootfs::{RootfsSource, RootfsSpec, RootfsTar, default_assets_dir, default_rootfs_dir};
pub use scout::Scout;
pub use time_format;
pub use tree::{EntryMeta, FsTree};
pub use util::FixedWidthCounter;

pub mod alpine;
pub mod args;
pub mod assert;
pub mod async_util;
pub mod caps;
pub mod capture;
pub mod command;
pub mod fixtures;
pub mod mount;
pub mod output;
pub mod probe;
pub mod rootfs;
pub mod scout;
pub mod settings;
pub mod tree;
pub mod util;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseDir {
    pub path: PathBuf,
}

impl BaseDir {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn relativize(&self, path: impl AsRef<Path>) -> PathBuf {
        let path = path.as_ref();

        match path.strip_prefix(&self.path) {
            Ok(relative_path) => relative_path,
            Err(_) => path,
        }
        .to_owned()
    }
}

#[derive(Debug)]
pub struct GauntletEnv {
    pub base_dir: BaseDir,
    pub tmp_dir: PathBuf,
    pub mirage_cmd_path: PathBuf,
    pub scout: Scout,
    pub alpine: Alpine,
    pub source_filename: String,
    pub created_datetime: String,
    pub stats_registry: Arc<Mutex<Vec<TestCaptureStats>>>,
}

#[derive(Debug, Clone)]
pub struct TestCaptureStats {
    pub test_name: String,
    pub stdout: CaptureStats,
    pub stderr: CaptureStats,
    pub log: CaptureStats,
}

impl GauntletEnv {
    /// Cleans up any temp directories in `tmp_dir` that are older than a week,
    /// skipping `alpine-<pid>-*` rootfs directories owned by a live process
    /// (in addition to `TarArchive::extract` passing `-m` so extracted
    /// directories keep current mtimes and concurrent test binaries never
    /// delete an active Alpine rootfs).
    pub fn clean_old_temp_dirs(&self) {
        let max_life = Duration::from_hours(24) * 7; // one week
        if let Ok(entries) = read_dir(&self.tmp_dir) {
            for entry in entries.flatten() {
                if Self::is_live_alpine_dir(&entry.file_name()) {
                    continue;
                }
                if let Ok(meta) = entry.metadata()
                    && meta.is_dir()
                    && let Ok(modified) = meta.modified()
                    && let Ok(elapsed) = modified.elapsed()
                    && elapsed > max_life
                {
                    // Attempt to delete it recursively.
                    let _ = remove_dir_all(entry.path());
                }
            }
        }
    }

    fn is_live_alpine_dir(name: &OsStr) -> bool {
        let Some(pid) = name
            .to_str()
            .and_then(|s| s.strip_prefix("alpine-"))
            .and_then(|s| s.split('-').next())
            .and_then(|s| s.parse::<libc::pid_t>().ok())
            .filter(|&pid| pid > 0)
        else {
            return false;
        };
        unsafe {
            libc::kill(pid, 0) == 0
                || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
    }

    pub fn cleanup(&self) {
        self.alpine.release();
        self.print_capture_stats_summary();
    }

    fn print_capture_stats_summary(&self) {
        // Opt-in via GAUNTLET_CAPTURE_SUMMARY=1 to keep normal test output quiet.
        if env::var("GAUNTLET_CAPTURE_SUMMARY").as_deref() != Ok("1") {
            return;
        }

        let stats = self.stats_registry.lock().unwrap();
        if stats.is_empty() {
            return;
        }

        eprintln!(
            "\n============> GAUNTLET CAPTURE SUMMARY ({} tests) <============",
            stats.len()
        );

        fn print_stream_stats(name: &str, data: Vec<CaptureStats>) {
            if data.is_empty() {
                return;
            }

            let mut uncompressed: Vec<usize> = data.iter().map(|s| s.total_uncompressed).collect();
            uncompressed.sort_unstable();

            let total_uncompressed: usize = uncompressed.iter().sum();
            let min = uncompressed[0];
            let max = uncompressed[uncompressed.len() - 1];
            let mean = total_uncompressed / uncompressed.len();
            let median = uncompressed[uncompressed.len() / 2];

            let mut states = HashMap::new();
            for s in data.iter() {
                *states.entry(s.state).or_insert(0) += 1;
            }

            let state_str = states
                .iter()
                .map(|(state, count)| format!("{}: {} tests", state, count))
                .collect::<Vec<_>>()
                .join(", ");

            eprintln!(
                "{:<8} | unc: {:>8} (min: {:>7}, mean: {:>7}, med: {:>7}, max: {:>7})",
                name,
                format_size(total_uncompressed),
                format_size(min),
                format_size(mean),
                format_size(median),
                format_size(max),
            );
            eprintln!("{:8} | states: [{}]", "", state_str);
        }

        print_stream_stats("Stdout", stats.iter().map(|s| s.stdout).collect());
        print_stream_stats("Stderr", stats.iter().map(|s| s.stderr).collect());
        print_stream_stats("Log", stats.iter().map(|s| s.log).collect());

        eprintln!("===============================================================\n");
    }
}

fn format_size(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{}B", bytes)
    } else if bytes < 1024 * 1024 {
        format!("{:.1}K", bytes as f64 / 1024.0)
    } else {
        format!("{:.1}M", bytes as f64 / (1024.0 * 1024.0))
    }
}

/// Wrapper around `Box<dyn Write + Send>` that implements `Debug`.
struct ReportSink(Box<dyn Write + Send>);

impl fmt::Debug for ReportSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ReportSink(..)")
    }
}

impl Write for ReportSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl ReportSink {
    fn stderr() -> Self {
        Self(Box::new(io::stderr()))
    }
}

#[derive(Debug)]
pub(crate) struct GauntletTempInner {
    base_dir: BaseDir,
    test_name: String,
    pub(crate) keep: AtomicBool,
    tmp_dir: TempDir,
    short_dirs: Mutex<Vec<TempDir>>,
    mode_restore_dirs: Mutex<Vec<PathBuf>>,
    mnt_spec_counter: Mutex<FixedWidthCounter>,
    identity_mnt_dir_name_builder: Mutex<FixedWidthCounter>,
    run_name_builder: Mutex<FixedWidthCounter>,
    last_report: Mutex<Option<Report>>,
    report_sink: Mutex<ReportSink>,
    stats_registry: Arc<Mutex<Vec<TestCaptureStats>>>,
}

impl Drop for GauntletTempInner {
    fn drop(&mut self) {
        let report = self.last_report.lock().unwrap().take();

        // Record stats if we have a report.
        if let Some(ref report) = report {
            let (stdout, stderr, log) = report.capture.stats();
            if let (Some(stdout), Some(stderr), Some(log)) = (stdout, stderr, log) {
                self.stats_registry.lock().unwrap().push(TestCaptureStats {
                    test_name: self.test_name.clone(),
                    stdout,
                    stderr,
                    log,
                });
            }
        }

        if panicking() || self.keep_tmp_dir() {
            self.tmp_dir.disable_cleanup(true);
            for dir in self.short_dirs.get_mut().unwrap().iter_mut() {
                dir.disable_cleanup(true);
            }

            // Flush any in-memory stdout/stderr/log to disk so they can be
            // inspected after the test exits.
            if let Some(report) = report {
                let _ = report.capture.flush_to_disk();

                let mut sink = self.report_sink.lock().unwrap();
                let _ = writeln!(sink, "\n--- Last command output ---\n{report}");

                // Append capture stats to the preservation report.
                let (stdout, stderr, log) = report.capture.stats();
                if let (Some(stdout), Some(stderr), Some(log)) = (stdout, stderr, log) {
                    let _ = writeln!(sink, "\n--- Capture Telemetry ---");
                    let _ = writeln!(
                        sink,
                        "  stdout: {:>8} ({})",
                        format_size(stdout.total_uncompressed),
                        stdout.state
                    );
                    let _ = writeln!(
                        sink,
                        "  stderr: {:>8} ({})",
                        format_size(stderr.total_uncompressed),
                        stderr.state
                    );
                    let _ = writeln!(
                        sink,
                        "     log: {:>8} ({})",
                        format_size(log.total_uncompressed),
                        log.state
                    );
                }
            }

            // let _ to swallow errors in drop/panic situation
            let mut sink = self.report_sink.lock().unwrap();
            let _ = writeln!(
                sink,
                "\n--- Gauntlet temp dir preserved at: '{}' ---",
                self.base_dir.relativize(self.tmp_dir.path()).display()
            );
        } else {
            // Restore restrictive directory modes deepest-first before tempdirs drop.
            let mut dirs = std::mem::take(self.mode_restore_dirs.get_mut().unwrap());
            dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
            for dir in dirs {
                let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o755));
            }
        }
    }
}

impl GauntletTempInner {
    fn keep_tmp_dir(&mut self) -> bool {
        self.keep.load(Ordering::Relaxed) || env::var("KEEP_GAUNTLET_TMP").is_ok()
    }
}

#[derive(Clone, Debug)]
pub struct GauntletTemp {
    inner: Arc<GauntletTempInner>,
}

impl GauntletTemp {
    pub fn new(env: &GauntletEnv) -> anyhow::Result<Self> {
        let test_name = thread::current()
            .name()
            .unwrap_or("unknown")
            .replace(":", "-")
            .replace("--", "-");

        let tmp_dir = tempfile::Builder::new()
            .prefix(&format!(
                "{}-{}-",
                env.source_filename, env.created_datetime
            ))
            .suffix(&test_name)
            .rand_bytes(0)
            .tempdir_in(&env.tmp_dir)
            .with_context(|| format!("Failed to create temp dir in '{}'", env.tmp_dir.display()))?;

        let run_name_builder = FixedWidthCounter::new("run", "", 2);

        let identity_mnt_dir_name_builder = FixedWidthCounter::new("identity", "", 2);

        // NOTE: relativizing tmp_dir.path() would produce cleaner diagnostic output,
        // but mirage mount specs currently require absolute paths.
        let tmp = Self {
            inner: Arc::new(GauntletTempInner {
                base_dir: env.base_dir.clone(),
                test_name,
                keep: AtomicBool::new(false),
                tmp_dir,
                short_dirs: Mutex::new(Vec::new()),
                mode_restore_dirs: Mutex::new(Vec::new()),
                mnt_spec_counter: Mutex::new(FixedWidthCounter::new("m", "", 2)),
                identity_mnt_dir_name_builder: Mutex::new(identity_mnt_dir_name_builder),
                run_name_builder: Mutex::new(run_name_builder),
                last_report: Mutex::new(None),
                report_sink: Mutex::new(ReportSink::stderr()),
                stats_registry: env.stats_registry.clone(),
            }),
        };

        CURRENT_TEMP.with(|cell| {
            *cell.borrow_mut() = Some(Arc::downgrade(&tmp.inner));
        });

        Ok(tmp)
    }

    pub fn keep(&self) {
        self.inner.keep.store(true, Ordering::Relaxed);
    }

    pub(crate) fn store_last_report(&self, report: Report) {
        *self.inner.last_report.lock().unwrap() = Some(report);
    }

    /// Replace the report sink with a custom writer (for testing).
    #[allow(dead_code)]
    pub(crate) fn set_report_sink(&self, sink: Box<dyn Write + Send>) {
        *self.inner.report_sink.lock().unwrap() = ReportSink(sink);
    }

    pub fn create_dir(&self, subdir_path: impl AsRef<Path>) -> PathBuf {
        let path = self.inner.tmp_dir.path().join(subdir_path.as_ref());

        create_dir_all(&path)
            .with_context(|| {
                format!(
                    "Failed to create subdir '{}' in tmp dir '{}'",
                    subdir_path.as_ref().display(),
                    self.inner.tmp_dir.path().display()
                )
            })
            .unwrap();

        path
    }

    pub fn create_mnt_dir(&self, mnt_subdir_path: impl AsRef<Path>) -> PathBuf {
        self.create_dir(Path::new("mounts").join(mnt_subdir_path))
    }

    pub fn base_dir(&self) -> &BaseDir {
        &self.inner.base_dir
    }

    pub fn create_mnt_pt_dir(&self, mount_point: &str, label: &str) -> PathBuf {
        let mount_point_filename = match mount_point {
            "/" => "root".to_owned(),
            non_root => non_root.replace("/", "-").trim_matches('-').to_owned(),
        };

        let tmp_dir_name = format!("{}-{}", mount_point_filename, label);

        self.create_mnt_dir(&tmp_dir_name)
    }

    /// Allocate a uniquely named backing directory for a mount spec, avoiding
    /// collisions when multiple mounts share the same guest path.
    pub fn next_mnt_dir(&self, mount_point: &str, label: &str) -> PathBuf {
        let seq = self.inner.mnt_spec_counter.lock().unwrap().next();
        self.create_mnt_pt_dir(mount_point, &format!("{label}-{seq}"))
    }

    /// Create a short-path temp directory (under `/tmp`, or `/data/local/tmp` on
    /// Android, when shorter than the default temp dir and writable) so `AF_UNIX`
    /// socket paths stay under `UNIX_PATH_MAX`. Preserved on panic/`keep()`
    /// alongside the main `GauntletTemp` directory.
    pub fn create_short_dir(&self) -> PathBuf {
        let env_tmp = env::temp_dir();
        let sys_tmp = if cfg!(target_os = "android") {
            Path::new("/data/local/tmp")
        } else {
            Path::new("/tmp")
        };
        let dir = create_short_dir_in(sys_tmp, &env_tmp)
            .with_context(|| {
                format!(
                    "Failed to create short temp dir in '{}' or '{}'",
                    sys_tmp.display(),
                    env_tmp.display()
                )
            })
            .unwrap();
        let path = dir.path().to_path_buf();
        self.inner.short_dirs.lock().unwrap().push(dir);
        path
    }

    #[cfg(test)]
    pub(crate) fn dir(&self) -> &Path {
        self.inner.tmp_dir.path()
    }

    /// Register a directory whose restrictive mode (e.g. `0o555`) must be
    /// restored to `0o755` on normal drop before temp dirs are removed.
    pub fn register_mode_restore(&self, dir: impl Into<PathBuf>) {
        self.inner
            .mode_restore_dirs
            .lock()
            .unwrap()
            .push(dir.into());
    }

    fn create_identity_mnt_dir(&self) -> PathBuf {
        self.create_mnt_dir(
            self.inner
                .identity_mnt_dir_name_builder
                .lock()
                .unwrap()
                .next(),
        )
    }

    fn run_file_base_path(&self) -> PathBuf {
        let path = self
            .inner
            .tmp_dir
            .path()
            .join(self.inner.run_name_builder.lock().unwrap().next());

        self.inner.base_dir.relativize(path)
    }
}

pub(crate) fn create_short_dir_in(sys_tmp: &Path, env_tmp: &Path) -> std::io::Result<TempDir> {
    if sys_tmp.is_dir() && sys_tmp.as_os_str().len() <= env_tmp.as_os_str().len() {
        tempfile::Builder::new()
            .prefix("m-")
            .tempdir_in(sys_tmp)
            .or_else(|_| tempfile::Builder::new().prefix("m-").tempdir_in(env_tmp))
    } else {
        tempfile::Builder::new().prefix("m-").tempdir_in(env_tmp)
    }
}

#[derive(Debug, Clone)]
pub struct Gauntlet {
    pub mounts: Vec<Mount>,
    pub rootfs: Option<Mount>,
    pub tmp: GauntletTemp,
    pub env: &'static GauntletEnv,
    pub envs: HashMap<OsString, OsString>,
    pub workdir: Option<OsString>,
    pub mkdir: bool,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub hostname: Option<OsString>,
    pub domainname: Option<OsString>,
    pub inherit_fds: Vec<std::os::unix::io::RawFd>,
    pub timeout: Option<Duration>,
    pub execution: Execution,
    pub seccomp: bool,
    pub init_mode: Option<bool>,
    pub root_identity: Option<bool>,
    pub clear_env: Option<bool>,
}

impl Gauntlet {
    pub fn new(env: &'static GauntletEnv) -> Self {
        let tmp = GauntletTemp::new(env)
            .with_context(|| {
                format!(
                    "Failed to create Gauntlet temp dir in: '{}'",
                    env.tmp_dir.display()
                )
            })
            .unwrap();

        Self {
            mounts: Vec::new(),
            rootfs: None,
            tmp,
            env,
            envs: HashMap::new(),
            workdir: None,
            mkdir: false,
            uid: None,
            gid: None,
            hostname: None,
            domainname: None,
            inherit_fds: Vec::new(),
            timeout: None,
            execution: Execution::default(),
            seccomp: true,
            init_mode: None,
            root_identity: None,
            clear_env: None,
        }
    }

    /// Empty gauntlet with no mounts (alias for [`Self::new`]).
    pub fn bare(env: &'static GauntletEnv) -> Self {
        Self::new(env)
    }

    /// Builds a `/` bind root jail: an empty tmp dir bound at `/` (read/write)
    /// with `/proc`, `/dev`, `/sys` identity-mounted. Scout is the only
    /// executable inside (mounted automatically by `scout()`).
    pub fn root_jail(env: &'static GauntletEnv) -> Self {
        Self::new(env)
            .with_tmp_bind_mount("/", None, |_| Ok(()))
            .with_identity_mount("/proc", None)
            .with_identity_mount("/dev", None)
            .with_identity_mount("/sys", None)
    }

    pub fn is_root_readonly(&self) -> bool {
        self.mounts
            .iter()
            .find(|m| m.mount_point() == Path::new("/"))
            .map(|m| match m {
                Mount::Identity { mode, .. } => *mode == Some(AccessMode::ReadOnly),
                Mount::Bind { mode, .. } | Mount::Shadow { mode, .. } => {
                    *mode == Some(AccessMode::ReadOnly)
                }
                Mount::Overlay { layers, .. } => !layers
                    .iter()
                    .any(|l| matches!(l, OverlayLayer::Upper { .. } | OverlayLayer::Scratch)),
                Mount::Empty { .. } | Mount::Absent { .. } | Mount::Proc { .. } => true,
                Mount::Scratch { .. } | Mount::Cgroup2 { .. } => false,
            })
            .unwrap_or(false)
    }

    /// Append a single mount (or [`MountSpec`]) to a copy of this gauntlet.
    pub fn with_mount(&self, mount: impl Into<MountSpec>) -> Self {
        let mut mounts = self.mounts.clone();
        mounts.push(mount.into().materialize(&self.tmp));
        self.clone_with(mounts)
    }

    /// Append multiple mounts (or [`MountSpec`]s) to a copy of this gauntlet.
    pub fn with_extra_mounts(&self, extra: impl IntoIterator<Item = impl Into<MountSpec>>) -> Self {
        let mut mounts = self.mounts.clone();
        mounts.extend(extra.into_iter().map(|m| m.into().materialize(&self.tmp)));
        self.clone_with(mounts)
    }

    /// Promote the latest overlay mount at `mount_point` by freezing its
    /// `Upper` layer(s) into `Lower` and installing a fresh empty `Upper` on
    /// top. Only that mount entry is replaced; root-jail and sibling mounts are
    /// preserved.
    pub fn snapshot_overlay(&self, mount_point: &str) -> Self {
        let target = Path::new(mount_point);
        let mut mounts = self.mounts.clone();
        let idx = mounts
            .iter()
            .rposition(|m| m.mount_point() == target)
            .unwrap_or_else(|| panic!("No mount found at '{mount_point}' to snapshot"));
        let Mount::Overlay { layers, .. } = &mounts[idx] else {
            panic!(
                "Expected an overlay mount at '{mount_point}' to snapshot, got: {:?}",
                mounts[idx]
            );
        };
        let mut new_layers: Vec<OverlayLayer> = layers
            .iter()
            .map(|l| match l {
                OverlayLayer::Upper { path } => OverlayLayer::Lower { path: path.clone() },
                other => other.clone(),
            })
            .collect();
        new_layers.push(OverlayLayer::Upper {
            path: self.tmp.next_mnt_dir(mount_point, "snap-up"),
        });
        mounts[idx] = Mount::Overlay {
            mount_point: target.to_path_buf(),
            layers: new_layers,
        };
        self.clone_with(mounts)
    }

    /// Replace the mount list explicitly (use [`Self::with_mount`] to append
    /// without dropping root-jail mounts).
    pub fn replace_mounts(&self, mounts: Vec<Mount>) -> Self {
        self.clone_with(mounts)
    }

    fn clone_with(&self, mounts: Vec<Mount>) -> Self {
        let mut g = self.clone();
        g.mounts = mounts;
        g
    }

    /// Set a guest environment variable (accepts owned or borrowed string-likes).
    pub fn with_env(&self, key: impl Into<OsString>, val: impl Into<OsString>) -> Self {
        let mut g = self.clone();
        g.envs.insert(key.into(), val.into());
        g
    }

    /// Create missing host mount directories on startup (`--mkdir` / `-p`).
    pub fn with_mkdir(&self, mkdir: bool) -> Self {
        let mut g = self.clone();
        g.mkdir = mkdir;
        g
    }

    /// Set the virtual UID seen by the guest (`--uid`).
    pub fn with_uid(&self, uid: u32) -> Self {
        let mut g = self.clone();
        g.uid = Some(uid);
        g
    }

    /// Set the virtual GID seen by the guest (`--gid`).
    pub fn with_gid(&self, gid: u32) -> Self {
        let mut g = self.clone();
        g.gid = Some(gid);
        g
    }

    /// Set the virtual hostname seen by the guest (`--hostname`).
    pub fn with_hostname(&self, hostname: impl Into<OsString>) -> Self {
        let mut g = self.clone();
        g.hostname = Some(hostname.into());
        g
    }

    /// Set the virtual NIS domainname seen by the guest (`--domainname`).
    pub fn with_domainname(&self, domainname: impl Into<OsString>) -> Self {
        let mut g = self.clone();
        g.domainname = Some(domainname.into());
        g
    }

    /// Enable or disable `--init` mode (coherent PID namespace virtualization).
    pub fn with_init(&self, init: bool) -> Self {
        let mut g = self.clone();
        g.init_mode = Some(init);
        g
    }

    /// Enable or disable virtual root identity (`--root` / `--no-root`).
    pub fn with_root(&self, root: bool) -> Self {
        let mut g = self.clone();
        g.root_identity = Some(root);
        g
    }

    /// Configure the `--rootfs` layout macro with a host directory path.
    pub fn with_rootfs(&self, host: impl Into<PathBuf>) -> Self {
        self.with_rootfs_mount(Mount::Bind {
            mount_point: PathBuf::from("/"),
            host: host.into(),
            mode: None,
        })
    }

    /// Configure the `--rootfs` layout macro with an explicit root [`Mount`] or [`MountSpec`].
    pub fn with_rootfs_mount(&self, root: impl Into<MountSpec>) -> Self {
        let mut g = self.clone();
        g.rootfs = Some(root.into().materialize(&self.tmp));
        g
    }

    /// Multiplex several commands onto **one** hypervisor loop (Phase 9,
    /// `mirage::Bootstrap::start_many`), returning raw `anyhow::Result` so
    /// expected startup errors do not trigger [`GauntletTemp`] preservation.
    #[track_caller]
    pub fn try_start_many(&self, commands: Vec<Command>) -> anyhow::Result<Vec<mirage::Child>> {
        assert_eq!(
            self.execution,
            Execution::Library,
            "Gauntlet::start_many() requires the library backend — build the gauntlet \
             with via_library()"
        );
        let pairs: Vec<(OsString, Vec<OsString>)> = commands
            .into_iter()
            .map(Command::into_program_args)
            .collect();
        self.mirage()
            .stdout(mirage::Stdio::piped())
            .stderr(mirage::Stdio::piped())
            .start_many(pairs)
    }

    /// Multiplex several commands onto **one** hypervisor loop (Phase 9,
    /// `mirage::Bootstrap::start_many`). Library backend only.
    #[track_caller]
    pub fn start_many(&self, commands: Vec<Command>) -> Result<Vec<mirage::Child>> {
        self.try_start_many(commands).map_err(TestError::from)
    }

    /// Spawn multiple concurrent guests as Tokio tasks (Phase M4,
    /// `mirage::Mirage::spawn_async`). Library backend only.
    #[track_caller]
    pub fn spawn_async(&self, commands: Vec<Command>) -> Result<Vec<mirage::Child>> {
        assert_eq!(
            self.execution,
            Execution::Library,
            "Gauntlet::spawn_async() requires the library backend — build the gauntlet \
             with via_library()"
        );
        let pairs: Vec<(OsString, Vec<OsString>)> = commands
            .into_iter()
            .map(Command::into_program_args)
            .collect();
        self.mirage()
            .stdout(mirage::Stdio::piped())
            .stderr(mirage::Stdio::piped())
            .spawn_async(pairs)
            .map_err(TestError::from)
    }

    /// Inherit an open FD into the guest (for in-guest closures).
    pub fn with_inherit_fd(&self, fd: std::os::unix::io::RawFd) -> Self {
        let mut g = self.clone();
        g.inherit_fds.push(fd);
        g
    }

    /// Set the default command timeout in seconds.
    pub fn with_timeout(&self, seconds: u64) -> Self {
        let mut g = self.clone();
        g.timeout = Some(Duration::from_secs(seconds));
        g
    }

    /// Build a [`mirage::Mirage`] carrying every configured knob on this
    /// gauntlet (mounts, rootfs, seccomp, init_mode, clear_env, workdir, mkdir,
    /// uid/gid, hostname/domainname, inherit_fds, and envs).
    pub fn mirage(&self) -> mirage::Mirage {
        let mut mirage = mirage::Mirage::new()
            .mounts(self.mounts.clone())
            .seccomp(self.seccomp)
            .mkdir(self.mkdir);
        if let Some(init) = self.init_mode {
            mirage = mirage.init(init);
        }
        if let Some(root) = self.root_identity {
            mirage = mirage.root(root);
        }
        if let Some(clear) = self.clear_env {
            mirage = mirage.clear_env(clear);
        }
        if let Some(root) = &self.rootfs {
            mirage = mirage.rootfs_mount(root.clone());
        }
        if let Some(wd) = &self.workdir {
            mirage = mirage.workdir(wd);
        }
        if let Some(uid) = self.uid {
            mirage = mirage.uid(uid);
        }
        if let Some(gid) = self.gid {
            mirage = mirage.gid(gid);
        }
        if let Some(hostname) = &self.hostname {
            mirage = mirage.hostname(hostname.clone());
        }
        if let Some(domainname) = &self.domainname {
            mirage = mirage.domainname(domainname.clone());
        }
        for &fd in &self.inherit_fds {
            mirage = mirage.inherit_fd(fd);
        }
        for (k, v) in &self.envs {
            let mut assignment = k.clone();
            assignment.push("=");
            assignment.push(v);
            mirage = mirage.env(assignment);
        }
        mirage
    }

    /// Start guest commands with a clean environment (`--clear-env`).
    pub fn clear_env(&self, clear: bool) -> Self {
        let mut g = self.clone();
        g.clear_env = Some(clear);
        g
    }

    pub fn bpf_off(&self) -> Self {
        let mut g = self.clone();
        g.seccomp = false;
        g
    }

    /// Run commands through the embedded library backend (`Mirage::run`).
    pub fn via_library(&self) -> Self {
        let mut g = self.clone();
        g.execution = Execution::Library;
        g
    }

    /// Run commands through the CLI binary backend (default).
    pub fn via_binary(&self) -> Self {
        let mut g = self.clone();
        g.execution = Execution::Binary;
        g
    }

    /// Whether this case runs on the embedded library backend
    /// (`via_library()`). Embedder-API tests (e.g. `Command::start()`/
    /// `Command::output()`) skip the binary-backend cases of the shared
    /// `gauntlet_test` template with this check.
    pub fn is_library(&self) -> bool {
        matches!(self.execution, Execution::Library)
    }

    pub fn host_passthru(env: &'static GauntletEnv) -> Self {
        Self::new(env).with_host_passthrough_root()
    }

    pub fn host_bind(env: &'static GauntletEnv) -> Self {
        Self::new(env).with_host_identity_root()
    }

    pub fn host_overlay(env: &'static GauntletEnv) -> Self {
        Self::new(env).with_host_overlay_root()
    }

    pub fn alpine_bind(env: &'static GauntletEnv) -> Self {
        Self::new(env).with_alpine_bind_root()
    }

    pub fn alpine_bind_rw(env: &'static GauntletEnv) -> Self {
        Self::new(env).with_alpine_bind_rw_root()
    }

    pub fn alpine_overlay(env: &'static GauntletEnv) -> Self {
        Self::new(env).with_alpine_overlay_root()
    }

    pub fn with_keep_tmp_dir(&self) -> Self {
        self.tmp.keep();
        self.clone()
    }

    pub fn with_workdir(&self, dir: impl Into<OsString>) -> Self {
        let mut g = self.clone();
        g.workdir = Some(dir.into());
        g
    }

    fn add_root_jail_system_mounts(&self) -> Vec<Mount> {
        let mut mounts = self.mounts.clone();
        for sys_mnt in ["/proc", "/dev", "/sys"] {
            mounts.push(Mount::Identity {
                mount_point: PathBuf::from(sys_mnt),
                mode: None,
                host: PathBuf::from(sys_mnt),
            });
        }

        let tmp_host_path = self.tmp.create_mnt_pt_dir("/tmp", "bind");
        mounts.push(Mount::Bind {
            mount_point: PathBuf::from("/tmp"),
            host: tmp_host_path,
            mode: None,
        });
        mounts
    }

    pub fn with_host_passthrough_root(&self) -> Self {
        self.clone_with(self.add_root_jail_system_mounts())
    }

    pub fn with_host_identity_root(&self) -> Self {
        let mut mounts = self.mounts.clone();
        mounts.push(Mount::Identity {
            mount_point: PathBuf::from("/"),
            mode: Some(AccessMode::ReadOnly),
            host: PathBuf::from("/"),
        });
        let mut g = self.clone_with(mounts);
        g.mounts = g.add_root_jail_system_mounts();
        g
    }

    pub fn with_host_overlay_root(&self) -> Self {
        let parent_dir = self.tmp.create_mnt_dir("host-overlay");

        let create_overlay_dir = |dir_name| {
            let dir_path = Path::new(dir_name);
            let path = parent_dir.join(dir_path);

            create_dir_all(&path)
                .with_context(|| {
                    format!(
                        "Failed to create subdir '{}' in overlay tmp dir '{}'",
                        dir_path.display(),
                        parent_dir.display()
                    )
                })
                .unwrap();

            path
        };

        let mut mounts = self.mounts.clone();
        mounts.push(Mount::Overlay {
            mount_point: PathBuf::from("/"),
            layers: vec![
                OverlayLayer::Lower {
                    path: PathBuf::from("/"),
                },
                OverlayLayer::Upper {
                    path: create_overlay_dir("upper"),
                },
            ],
        });

        let mut g = self.clone_with(mounts);
        g.mounts = g.add_root_jail_system_mounts();
        g
    }

    pub fn with_alpine_bind_root(&self) -> Self {
        let mut mounts = self.mounts.clone();
        mounts.push(Mount::Bind {
            mount_point: PathBuf::from("/"),
            host: self.alpine_root_dir(),
            mode: Some(AccessMode::ReadOnly),
        });
        let mut g = self.clone_with(mounts);
        // Alpine rootfs containers must not inherit host PATH/LD_PRELOAD
        // (especially on Android/Termux).
        g.clear_env = Some(true);
        g.mounts = g.add_root_jail_system_mounts();
        g
    }

    // Historical note: add_android_system_bin_overrides() used to live
    // here. It bind-mounted host /system/bin over guest /bin and added
    // identity mounts for /system, /odm, /vendor, /apex so that Android's
    // bionic binaries could run inside the jail. Removed because Alpine
    // root-jail binaries now work via PT_INTERP bootstrapping (see
    // src/tracer/bootstrap.rs). If host-passthrough gauntlet variants
    // ever need Android bionic utilities inside a jail, resurrect it.

    pub fn with_alpine_bind_rw_root(&self) -> Self {
        let alpine_root_dir = self.tmp.create_dir("alpine");

        let alpine_tar = AlpineTar::new(self.env.alpine.tar_path());
        alpine_tar.install_in(&alpine_root_dir).unwrap_or_else(|e| {
            panic!(
                "Should install Alpine in '{}': {}",
                alpine_root_dir.display(),
                e
            )
        });

        let mut mounts = self.mounts.clone();
        mounts.push(Mount::Bind {
            mount_point: PathBuf::from("/"),
            host: alpine_root_dir.clone(),
            mode: None,
        });

        let mut g = self.clone_with(mounts);
        g.clear_env = Some(true);
        g.config_alpine(&alpine_root_dir)
            .expect("Should configure Alpine");
        g.mounts = g.add_root_jail_system_mounts();
        g
    }

    pub fn with_alpine_overlay_root(&self) -> Self {
        let parent_dir = self.tmp.create_mnt_dir("alpine");

        let create_overlay_dir = |dir_name| {
            let dir_path = Path::new(dir_name);
            let path = parent_dir.join(dir_path);

            create_dir_all(&path)
                .with_context(|| {
                    format!(
                        "Failed to create subdir '{}' in overlay tmp dir '{}'",
                        dir_path.display(),
                        parent_dir.display()
                    )
                })
                .unwrap();

            path
        };

        let alpine_upper_dir = create_overlay_dir("upper");

        let mut mounts = self.mounts.clone();
        mounts.push(Mount::Overlay {
            mount_point: PathBuf::from("/"),
            layers: vec![
                OverlayLayer::Lower {
                    path: self.alpine_root_dir(),
                },
                OverlayLayer::Upper {
                    path: alpine_upper_dir.clone(),
                },
            ],
        });

        let mut g = self.clone_with(mounts);
        g.clear_env = Some(true);
        g.config_alpine(&alpine_upper_dir)
            .expect("Should configure Alpine");
        g.mounts = g.add_root_jail_system_mounts();
        g
    }

    fn config_alpine(&self, alpine_root_dir: impl AsRef<Path>) -> anyhow::Result<()> {
        let create_nested_file = |path: &Path, content: &str| -> anyhow::Result<()> {
            let relative_path = path.strip_prefix("/")?;
            let resolved_path = alpine_root_dir.as_ref().join(relative_path);

            let parent_dir = resolved_path.parent().unwrap();
            create_dir_all(parent_dir)?;

            write(resolved_path, content)?;

            Ok(())
        };

        create_nested_file(Path::new("/lib/apk/db/installed"), "")?;

        create_nested_file(Path::new("/etc/resolv.conf"), "nameserver 8.8.8.8\n")?;

        create_nested_file(
            Path::new("/etc/repositories"),
            &format!(
                "https://dl-cdn.alpinelinux.org/alpine/{branch}/main\nhttps://dl-cdn.alpinelinux.org/alpine/{branch}/community\n",
                branch = crate::alpine::ALPINE_BRANCH,
            ),
        )?;

        Ok(())
    }

    pub fn with_basic_tmp_overlay_mount<F>(&self, mount_point: &str, init: F) -> Self
    where
        F: FnOnce(&OverlayInspector) -> anyhow::Result<()>,
    {
        let layer_specs = [
            AutoTmpOverlayLayerSpec::Lower,
            AutoTmpOverlayLayerSpec::Upper,
        ];

        self.with_tmp_overlay_mount(mount_point, &layer_specs, init)
    }

    pub fn with_tmp_overlay_mount<F>(
        &self,
        mount_point: &str,
        tmp_layers: &[AutoTmpOverlayLayerSpec],
        init: F,
    ) -> Self
    where
        F: FnOnce(&OverlayInspector) -> anyhow::Result<()>,
    {
        assert_ne!(0, tmp_layers.len(), "No overlay layers provided");

        let overlay_tmp_parent_dir = self.tmp.create_mnt_pt_dir(mount_point, "overlay");

        let create_overlay_tmp_subdir = |dirname| {
            let path = overlay_tmp_parent_dir.join(dirname);

            create_dir_all(&path)
                .with_context(|| {
                    format!(
                        "Failed to create subdir '{}' in overlay tmp dir '{}'",
                        path.display(),
                        overlay_tmp_parent_dir.display()
                    )
                })
                .unwrap();

            path
        };

        let layer_num_max_width = tmp_layers.len().ilog10() as usize + 1;

        let mount_layers = tmp_layers
            .iter()
            .enumerate()
            .map(|(idx, layer_spec)| {
                use AutoTmpOverlayLayerSpec::*;

                let kind = match layer_spec {
                    Lower => "lo",
                    Upper => "up",
                };
                let dirname = format!("layer-{:0layer_num_max_width$}-{}", idx + 1, kind);

                let path = create_overlay_tmp_subdir(dirname.clone());

                match layer_spec {
                    Lower => OverlayLayer::Lower { path },
                    Upper => OverlayLayer::Upper { path },
                }
            })
            .collect::<Vec<_>>();

        let inspector = OverlayInspector::new(mount_layers.clone());

        init(&inspector).unwrap_or_else(|e| {
            panic!(
                "Initializer failed for tmp overlay mount: {:?}: {:?}",
                inspector, e
            )
        });

        let mut mounts = self.mounts.clone();
        mounts.push(Mount::Overlay {
            mount_point: PathBuf::from(mount_point),
            layers: mount_layers,
        });

        self.clone_with(mounts)
    }

    pub fn with_tmp_bind_mount<F>(
        &self,
        mount_point: impl AsRef<str>,
        mode: impl Into<Option<AccessMode>>,
        init: F,
    ) -> Self
    where
        F: FnOnce(&PathBuf) -> anyhow::Result<()>,
    {
        let host_path = self.tmp.create_mnt_pt_dir(mount_point.as_ref(), "bind");

        init(&host_path)
            .with_context(|| format!("Initializer failed for tmp bind mount: {:?}", host_path))
            .unwrap();

        self.with_bind_mount(mount_point.as_ref(), host_path, mode)
    }

    pub fn with_bind_mount(
        &self,
        mount_point: impl AsRef<Path>,
        path: impl AsRef<Path>,
        mode: impl Into<Option<AccessMode>>,
    ) -> Self {
        let mut mounts = self.mounts.clone();
        mounts.push(Mount::Bind {
            mount_point: mount_point.as_ref().to_owned(),
            host: path.as_ref().to_owned(),
            mode: mode.into(),
        });

        self.clone_with(mounts)
    }

    /// Creates a temp directory on the host filesystem and identity-mounts it.
    /// Returns the host path to the created directory.
    /// This is useful for testing transparent fallback behavior.
    pub fn with_tmp_identity_mount(&self, mode: impl Into<Option<AccessMode>>) -> (Self, PathBuf) {
        let path = self.tmp.create_identity_mnt_dir();

        let mut mounts = self.mounts.clone();
        mounts.push(Mount::Identity {
            mount_point: path.clone(),
            host: path.clone(),
            mode: mode.into(),
        });

        (self.clone_with(mounts), path)
    }

    pub fn with_identity_mount(
        &self,
        path: impl AsRef<Path>,
        mode: impl Into<Option<AccessMode>>,
    ) -> Self {
        let mut mounts = self.mounts.clone();
        mounts.push(Mount::Identity {
            mount_point: path.as_ref().to_path_buf(),
            host: path.as_ref().to_path_buf(),
            mode: mode.into(),
        });

        self.clone_with(mounts)
    }

    fn alpine_root_dir(&self) -> PathBuf {
        self.env
            .alpine
            .root_dir()
            .expect("Should have an Alpine root dir")
    }

    pub fn run_sh(&self, script: impl Into<OsString>) -> Command {
        Command::sh(self, script)
    }

    pub fn run_cmd(&self, program: impl Into<OsString>) -> Command {
        Command::cmd(self, program)
    }

    pub fn run_scout(&self, args: impl IntoArgs) -> Command {
        self.env.scout.scout(self, args)
    }

    pub fn root(&self) -> PathBuf {
        self.mounts
            .iter()
            .rfind(|m| m.mount_point() == Path::new("/"))
            .map(|m| m.host_path())
            .unwrap_or_else(|| PathBuf::from("/"))
    }

    pub fn overlay(&self, mount_point: &str) -> OverlayInspector {
        let mount = self.mount(mount_point);

        let Mount::Overlay { layers, .. } = mount else {
            panic!(
                "Expected an overlay mount at '{}', but was: {:?}",
                mount_point, mount
            );
        };

        OverlayInspector::new(layers.clone())
    }

    pub fn lower(&self, mount_point: &str, path: &str) -> PathBuf {
        self.overlay(mount_point).lower(path)
    }

    pub fn upper(&self, mount_point: &str, path: &str) -> PathBuf {
        self.overlay(mount_point).upper(path)
    }

    pub fn bind(&self, mount_point: &str) -> PathBuf {
        let mount = self.mount(mount_point);

        let Mount::Bind { host, .. } = mount else {
            panic!(
                "Expected a bind mount at '{}', but was: {:?}",
                mount_point, mount
            );
        };

        host.clone()
    }

    pub fn identity(&self, mount_point: &str) -> PathBuf {
        let mount = self.mount(mount_point);

        let Mount::Identity { mount_point, .. } = mount else {
            panic!(
                "Expected an identity mount at '{}', but was: {:?}",
                mount_point, mount
            );
        };

        mount_point.clone()
    }

    pub fn mount(&self, mount_point: &str) -> &Mount {
        let mount_point = Path::new(mount_point);

        self.mounts
            .iter()
            .rfind(|mnt| mnt.mount_point() == mount_point)
            .unwrap_or_else(|| panic!("Failed to find mount at: '{}'", mount_point.display()))
    }

    pub fn is_root_jail(&self) -> bool {
        self.mounts
            .iter()
            .any(|m| m.mount_point() == Path::new("/"))
    }

    /// Returns true if the gauntlet uses the Alpine rootfs.
    pub fn is_alpine(&self) -> bool {
        self.root().join("etc/alpine-release").exists()
    }

    /// Returns true if `/etc/os-release` exists in the gauntlet's rootfs
    /// (absent on Android hosts).
    pub fn has_os_release(&self) -> bool {
        self.root().join("etc/os-release").exists()
    }
}

/// Count direct child entries in `dir` whose filename begins with `prefix`.
pub fn count_temp_entries(dir: impl AsRef<Path>, prefix: &str) -> usize {
    read_dir(dir.as_ref())
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().starts_with(prefix))
                .count()
        })
        .unwrap_or(0)
}

/// Assert that no direct child entries in `dir` begin with `prefix`.
#[track_caller]
pub fn assert_no_temp_leaks(dir: impl AsRef<Path>, prefix: &str) {
    let count = count_temp_entries(dir.as_ref(), prefix);
    assert_eq!(
        count,
        0,
        "found {count} leaked '{prefix}*' entries in '{}'",
        dir.as_ref().display()
    );
}

#[cfg(test)]
mod tests;
