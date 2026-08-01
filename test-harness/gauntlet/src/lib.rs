use std::{
    collections::HashMap,
    env,
    fmt::{self, Debug},
    fs::{create_dir_all, read_dir, remove_dir_all, write},
    io::{self, Write},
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

pub use alpine::{ALPINE_TAR_PATH, Alpine, AlpineTar};
pub use args::{ArgsExt, IntoArgs, NoArgs, SplitArgs};
pub use command::{Command, CommandStatus, Execution};
pub use mount::{
    AutoTmpOverlayLayerSpec, Mount, MountImplementation, MountMode, OverlayInspector, OverlayLayer,
    OverlayLayerImplementation, OverlayLayerKind,
};
pub use output::{
    Capture, CaptureState, CaptureStats, Invocation, OutputCheck, OutputContent, OutputInspector,
    Report,
};
pub use scout::Scout;
pub use time_format;
pub use util::FixedWidthCounter;

pub mod alpine;
pub mod args;
pub mod capture;
pub mod command;
pub mod fixtures;
pub mod mount;
pub mod output;
pub mod scout;
pub mod settings;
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
    pub librunner_cmd_path: PathBuf,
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
    /// Cleans up any temp directories in `tmp_dir` that are older than a week.
    pub fn clean_old_temp_dirs(&self) {
        let max_life = Duration::from_hours(24) * 7; // one week
        if let Ok(entries) = read_dir(&self.tmp_dir) {
            for entry in entries.flatten() {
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

    pub fn cleanup(&self) {
        self.alpine.release();
        self.print_capture_stats_summary();
    }

    fn print_capture_stats_summary(&self) {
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

#[derive(Debug)]
pub struct Gauntlet {
    pub mounts: Vec<Mount>,
    pub tmp: GauntletTemp,
    pub env: &'static GauntletEnv,
    pub envs: HashMap<String, String>,
    pub workdir: Option<String>,
    pub execution: Execution,
}

pub struct Runner {
    pub mounts: Vec<Mount>,
    pub tmp: GauntletTemp,
    pub env: &'static GauntletEnv,
    pub envs: HashMap<String, String>,
    pub workdir: Option<String>,
    pub execution: Execution,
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
            tmp,
            env,
            envs: HashMap::new(),
            workdir: None,
            execution: Execution::default(),
        }
    }

    pub fn is_root_readonly(&self) -> bool {
        self.mounts
            .iter()
            .find(|m| m.mount_point == Path::new("/"))
            .map(|m| match &m.implementation {
                MountImplementation::Identity { mode } => *mode == MountMode::ReadOnly,
                MountImplementation::Bind { mode, .. } => *mode == MountMode::ReadOnly,
                MountImplementation::Overlay { layers } => !layers
                    .iter()
                    .any(|l| matches!(l.implementation, OverlayLayerImplementation::Upper { .. })),
            })
            .unwrap_or(false)
    }

    fn clone_with(&self, mounts: Vec<Mount>) -> Self {
        Self {
            mounts,
            tmp: self.tmp.clone(),
            env: self.env,
            envs: self.envs.clone(),
            workdir: self.workdir.clone(),
            execution: self.execution,
        }
    }

    pub fn bpf_off(&self) -> Self {
        self.with_env("MIRAGE_SECCOMP", "0")
    }

    /// Run commands through the embedded library backend (`Mirage::run`).
    pub fn via_library(&self) -> Self {
        let mut g = self.clone_with(self.mounts.clone());
        g.execution = Execution::Library;
        g
    }

    /// Run commands through the CLI binary backend (default).
    pub fn via_binary(&self) -> Self {
        let mut g = self.clone_with(self.mounts.clone());
        g.execution = Execution::Binary;
        g
    }

    fn with_env(&self, k: impl Into<String>, v: impl Into<String>) -> Self {
        let mut g = self.clone_with(self.mounts.clone());
        g.envs.insert(k.into(), v.into());
        g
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
        self.clone_with(self.mounts.clone())
    }

    pub fn with_workdir(&self, dir: impl Into<String>) -> Self {
        Self {
            mounts: self.mounts.clone(),
            tmp: self.tmp.clone(),
            env: self.env,
            envs: self.envs.clone(),
            workdir: Some(dir.into()),
            execution: self.execution,
        }
    }

    fn add_root_jail_system_mounts(&self) -> Vec<Mount> {
        let mut mounts = self.mounts.clone();
        for sys_mnt in ["/proc", "/dev", "/sys"] {
            mounts.push(Mount {
                mount_point: PathBuf::from(sys_mnt),
                implementation: MountImplementation::Identity {
                    mode: MountMode::DefaultReadWrite,
                },
            });
        }

        let tmp_host_path = self.tmp.create_mnt_pt_dir("/tmp", "bind");
        mounts.push(Mount {
            mount_point: PathBuf::from("/tmp"),
            implementation: MountImplementation::Bind {
                path: tmp_host_path,
                mode: MountMode::DefaultReadWrite,
            },
        });
        mounts
    }

    pub fn with_host_passthrough_root(&self) -> Self {
        self.clone_with(self.add_root_jail_system_mounts())
    }

    pub fn with_host_identity_root(&self) -> Self {
        let mut mounts = self.mounts.clone();
        mounts.push(Mount {
            mount_point: PathBuf::from("/"),
            implementation: MountImplementation::Identity {
                mode: MountMode::ReadOnly,
            },
        });
        let mut g = Self {
            mounts,
            tmp: self.tmp.clone(),
            env: self.env,
            envs: self.envs.clone(),
            workdir: self.workdir.clone(),
            execution: self.execution,
        };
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
        mounts.push(Mount {
            mount_point: PathBuf::from("/"),
            implementation: MountImplementation::Overlay {
                layers: vec![
                    OverlayLayer {
                        path: PathBuf::from("/"),
                        implementation: OverlayLayerImplementation::Lower,
                    },
                    OverlayLayer {
                        path: create_overlay_dir("upper"),
                        implementation: OverlayLayerImplementation::Upper {
                            work: Some(create_overlay_dir("upper-work")),
                        },
                    },
                ],
            },
        });

        let mut g = Self {
            mounts,
            tmp: self.tmp.clone(),
            env: self.env,
            envs: self.envs.clone(),
            workdir: self.workdir.clone(),
            execution: self.execution,
        };
        g.mounts = g.add_root_jail_system_mounts();
        g
    }

    pub fn with_alpine_bind_root(&self) -> Self {
        let mut mounts = self.mounts.clone();
        mounts.push(Mount {
            mount_point: PathBuf::from("/"),
            implementation: MountImplementation::Bind {
                path: self.alpine_root_dir(),
                mode: MountMode::ReadOnly,
            },
        });
        let mut g = Self {
            mounts,
            tmp: self.tmp.clone(),
            env: self.env,
            envs: self.envs.clone(),
            workdir: self.workdir.clone(),
            execution: self.execution,
        };
        g.mounts = g.add_root_jail_system_mounts();
        g
    }

    // Historical note: add_android_system_bin_overrides() used to live
    // here. It bind-mounted host /system/bin over guest /bin and added
    // identity mounts for /system, /odm, /vendor, /apex so that Android'"'"'s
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
        mounts.push(Mount {
            mount_point: PathBuf::from("/"),
            implementation: MountImplementation::Bind {
                path: alpine_root_dir.clone(),
                mode: MountMode::DefaultReadWrite,
            },
        });

        let mut g = Self {
            mounts,
            tmp: self.tmp.clone(),
            env: self.env,
            envs: self.envs.clone(),
            workdir: self.workdir.clone(),
            execution: self.execution,
        };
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
        mounts.push(Mount {
            mount_point: PathBuf::from("/"),
            implementation: MountImplementation::Overlay {
                layers: vec![
                    OverlayLayer {
                        path: self.alpine_root_dir(),
                        implementation: OverlayLayerImplementation::Lower,
                    },
                    OverlayLayer {
                        path: alpine_upper_dir.clone(),
                        implementation: OverlayLayerImplementation::Upper {
                            work: Some(create_overlay_dir("upper-work")),
                        },
                    },
                ],
            },
        });

        let mut g = Self {
            mounts,
            tmp: self.tmp.clone(),
            env: self.env,
            envs: self.envs.clone(),
            workdir: self.workdir.clone(),
            execution: self.execution,
        };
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
            r#"https://dl-cdn.alpinelinux.org/alpine/v3.23/main
https://dl-cdn.alpinelinux.org/alpine/v3.23/community
"#,
        )?;

        Ok(())
    }

    pub fn with_basic_tmp_overlay_mount<F>(&self, mount_point: &str, init: F) -> Self
    where
        F: FnOnce(&OverlayInspector) -> anyhow::Result<()>,
    {
        let layer_specs = [
            AutoTmpOverlayLayerSpec::Lower,
            AutoTmpOverlayLayerSpec::Upper { work_dir: true },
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
                    Upper { .. } => "up",
                };
                let dirname = format!("layer-{:0layer_num_max_width$}-{}", idx + 1, kind);

                let path = create_overlay_tmp_subdir(dirname.clone());

                match layer_spec {
                    Lower => OverlayLayer {
                        path,
                        implementation: OverlayLayerImplementation::Lower,
                    },
                    Upper { work_dir } => {
                        let work = match *work_dir {
                            true => Some(create_overlay_tmp_subdir(format!("{}-wk", dirname))),
                            false => None,
                        };

                        OverlayLayer {
                            path,
                            implementation: OverlayLayerImplementation::Upper { work },
                        }
                    }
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
        mounts.push(Mount {
            mount_point: PathBuf::from(mount_point),
            implementation: MountImplementation::Overlay {
                layers: mount_layers.to_owned(),
            },
        });

        self.clone_with(mounts)
    }

    pub fn with_tmp_bind_mount<F>(
        &self,
        mount_point: impl AsRef<str>,
        mode: MountMode,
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
        mode: MountMode,
    ) -> Self {
        let mut mounts = self.mounts.clone();
        mounts.push(Mount {
            mount_point: mount_point.as_ref().to_owned(),
            implementation: MountImplementation::Bind {
                path: path.as_ref().to_owned(),
                mode,
            },
        });

        self.clone_with(mounts)
    }

    /// Creates a temp directory on the host filesystem and identity-mounts it.
    /// Returns the host path to the created directory.
    /// This is useful for testing transparent fallback behavior.
    pub fn with_tmp_identity_mount(&self, mode: MountMode) -> (Self, PathBuf) {
        let path = self.tmp.create_identity_mnt_dir();

        let mut mounts = self.mounts.clone();
        mounts.push(Mount {
            mount_point: path.clone(),
            implementation: MountImplementation::Identity { mode },
        });

        (self.clone_with(mounts), path)
    }

    pub fn with_identity_mount(&self, path: impl AsRef<Path>, mode: MountMode) -> Self {
        let mut mounts = self.mounts.clone();
        mounts.push(Mount {
            mount_point: path.as_ref().to_path_buf(),
            implementation: MountImplementation::Identity { mode },
        });

        self.clone_with(mounts)
    }

    fn alpine_root_dir(&self) -> PathBuf {
        self.env
            .alpine
            .root_dir()
            .expect("Should have an Alpine root dir")
    }

    pub fn runner(&self) -> Runner {
        Runner {
            mounts: self.mounts.clone(),
            tmp: self.tmp.clone(),
            env: self.env,
            envs: self.envs.clone(),
            workdir: self.workdir.clone(),
            execution: self.execution,
        }
    }

    pub fn root(&self) -> PathBuf {
        self.mounts
            .iter()
            .rfind(|m| m.mount_point == Path::new("/"))
            .map(|m| m.host_path())
            .unwrap_or_else(|| PathBuf::from("/"))
    }

    pub fn overlay(&self, mount_point: &str) -> OverlayInspector {
        let mount = self.mount(mount_point);

        let MountImplementation::Overlay { layers } = &mount.implementation else {
            panic!(
                "Expected an overlay mount at '{}', but was a: {:?}",
                mount_point, mount.implementation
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

        let MountImplementation::Bind { path, .. } = &mount.implementation else {
            panic!(
                "Expected a bind mount at '{}', but was a: {:?}",
                mount_point, mount.implementation
            );
        };

        path.clone()
    }

    pub fn identity(&self, mount_point: &str) -> PathBuf {
        let mount = self.mount(mount_point);

        let MountImplementation::Identity { .. } = &mount.implementation else {
            panic!(
                "Expected an identity mount at '{}', but was a: {:?}",
                mount_point, mount.implementation
            );
        };

        mount.mount_point.clone()
    }

    pub fn mount(&self, mount_point: &str) -> &Mount {
        let mount_point = Path::new(mount_point);

        self.mounts
            .iter()
            .rfind(|mnt| mnt.mount_point == mount_point)
            .unwrap_or_else(|| panic!("Failed to find mount at: '{}'", mount_point.display()))
    }

    pub fn is_root_jail(&self) -> bool {
        self.mounts.iter().any(|m| m.mount_point == Path::new("/"))
    }

    /// Returns true if the gauntlet uses the Alpine rootfs.
    pub fn is_alpine(&self) -> bool {
        self.root().join("etc/alpine-release").exists()
    }
}

impl Runner {
    pub fn sh(&self, script: impl AsRef<str>) -> Command {
        Command::sh(self, script)
    }

    pub fn cmd(&self, program: impl AsRef<str>) -> Command {
        Command::cmd(self, program)
    }

    pub fn scout(&self, args: impl IntoArgs) -> Command {
        self.env.scout.scout(self, args)
    }

    pub fn root(&self) -> PathBuf {
        self.mounts
            .iter()
            .rfind(|m| m.mount_point == Path::new("/"))
            .map(|m| m.host_path())
            .unwrap_or_else(|| PathBuf::from("/"))
    }

    pub fn overlay(&self, mount_point: &str) -> OverlayInspector {
        let mount = self.mount(mount_point);

        let MountImplementation::Overlay { layers } = &mount.implementation else {
            panic!(
                "Expected an overlay mount at '{}', but was a: {:?}",
                mount_point, mount.implementation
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

        let MountImplementation::Bind { path, .. } = &mount.implementation else {
            panic!(
                "Expected a bind mount at '{}', but was a: {:?}",
                mount_point, mount.implementation
            );
        };

        path.clone()
    }

    pub fn identity(&self, mount_point: &str) -> PathBuf {
        let mount = self.mount(mount_point);

        let MountImplementation::Identity { .. } = &mount.implementation else {
            panic!(
                "Expected an identity mount at '{}', but was a: {:?}",
                mount_point, mount.implementation
            );
        };

        mount.mount_point.clone()
    }

    pub fn mount(&self, mount_point: &str) -> &Mount {
        let mount_point = Path::new(mount_point);

        self.mounts
            .iter()
            .rfind(|mnt| mnt.mount_point == mount_point)
            .unwrap_or_else(|| panic!("Failed to find mount at: '{}'", mount_point.display()))
    }

    pub fn is_root_jail(&self) -> bool {
        self.mounts.iter().any(|m| m.mount_point == Path::new("/"))
    }

    /// Returns true if the gauntlet uses the Alpine rootfs.
    pub fn is_alpine(&self) -> bool {
        self.root().join("etc/alpine-release").exists()
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::Cell,
        env,
        fs::write,
        io, mem,
        panic::{self, AssertUnwindSafe},
    };

    use super::{
        output::{Capture, CaptureData, CaptureState, CaptureStats, Invocation, OutputInspector},
        *,
    };

    /// A `Write + Send` that writes to a shared buffer, for capturing panic
    /// output in tests.
    #[derive(Clone)]
    struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    impl SharedBuffer {
        fn new() -> Self {
            Self(Arc::new(Mutex::new(Vec::new())))
        }

        fn take_output(&self) -> String {
            let data = mem::take(&mut *self.0.lock().unwrap());
            String::from_utf8_lossy(&data).into_owned()
        }
    }

    impl io::Write for SharedBuffer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn create_test_env() -> GauntletEnv {
        let tmp = env::temp_dir().join(format!("mirage-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        GauntletEnv {
            base_dir: BaseDir::new(&tmp),
            tmp_dir: tmp.clone(),
            mirage_cmd_path: "/usr/bin/echo".into(),
            librunner_cmd_path: "/usr/bin/echo".into(),
            scout: Scout::new("/tmp/scout"),
            alpine: Alpine::new(alpine::ALPINE_TAR_PATH, &tmp),
            source_filename: "test".to_string(),
            created_datetime: "test".to_string(),
            stats_registry: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn create_test_report(status: CommandStatus) -> Report {
        Report::new(
            vec![],
            HashMap::new(),
            Invocation {
                bin: "/usr/bin/mirage".into(),
                args: vec!["-b".into(), "/host:/guest".into()],
                backend: Execution::Binary,
            },
            "/bin/sh".to_string(),
            vec!["-ec".to_string(), "echo hello world".to_string()],
            status,
            Capture {
                stdout: OutputInspector::new("OUT", PathBuf::from("/tmp/test.stdout")),
                stderr: OutputInspector::new("ERR", PathBuf::from("/tmp/test.stderr")),
                log: OutputInspector::new("LOG", PathBuf::from("/tmp/test.log")),
            },
        )
    }

    /// Holds temp dir alive so the capture files remain readable.
    struct TestFiles {
        _tmp_dir: tempfile::TempDir,
        stdout_path: PathBuf,
        stderr_path: PathBuf,
        log_path: PathBuf,
    }

    fn create_test_files() -> TestFiles {
        let tmp_dir = tempfile::tempdir().unwrap();
        let stdout_path = tmp_dir.path().join("stdout");
        let stderr_path = tmp_dir.path().join("stderr");
        let log_path = tmp_dir.path().join("log");

        write(&stdout_path, "hello from stdout\n").unwrap();
        write(&stderr_path, "").unwrap();

        // 50 lines to trigger MultiPage truncation (PAGE_SIZE = 20 → 10 head + 10 tail)
        let log_content: String = (1..=50).map(|i| format!("log line {:03}\n", i)).collect();
        write(&log_path, log_content).unwrap();

        TestFiles {
            _tmp_dir: tmp_dir,
            stdout_path,
            stderr_path,
            log_path,
        }
    }

    fn create_test_report_with_files(status: CommandStatus, files: &TestFiles) -> Report {
        let base_dir = BaseDir::new(files.log_path.parent().unwrap());
        Report::new(
            vec![],
            HashMap::new(),
            Invocation {
                bin: "/usr/bin/mirage".into(),
                args: vec!["-b".into(), "/host:/guest".into()],
                backend: Execution::Binary,
            },
            "/bin/sh".to_string(),
            vec!["-ec".to_string(), "echo hello world".to_string()],
            status,
            Capture {
                stdout: OutputInspector::new("OUT", files.stdout_path.clone())
                    .with_base_dir(base_dir.clone()),
                stderr: OutputInspector::new("ERR", files.stderr_path.clone())
                    .with_base_dir(base_dir.clone()),
                log: OutputInspector::new("LOG", files.log_path.clone()).with_base_dir(base_dir),
            },
        )
    }

    // ── Panic with report → context is printed ──────────────────────────

    #[test]
    fn test_explicit_panic_prints_stored_report() {
        let buffer = SharedBuffer::new();
        let sink = buffer.clone();

        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            let tmp = GauntletTemp::new(&create_test_env()).unwrap();
            tmp.set_report_sink(Box::new(sink));
            tmp.store_last_report(create_test_report(CommandStatus::Exit(0)));
            panic!("explicit panic for testing");
        }));

        assert!(result.is_err());
        let output = buffer.take_output();
        assert!(output.contains("--- Last command output ---"));
        assert!(output.contains("SUB CMD:"));
        assert!(output.contains("CMD:"));
    }

    #[test]
    fn test_err_return_coercion_preserves_context() {
        let buffer = SharedBuffer::new();
        let sink = buffer.clone();

        let test_fn = || -> Result<()> {
            let tmp = GauntletTemp::new(&create_test_env()).unwrap();
            tmp.set_report_sink(Box::new(sink));
            tmp.store_last_report(create_test_report(CommandStatus::Exit(0)));

            let err = anyhow::anyhow!("simulated error");
            Err(err)?;

            Ok(())
        };

        let res = test_fn();
        assert!(res.is_err());

        let output = buffer.take_output();
        assert!(
            output.contains("--- Last command output ---"),
            "Output was: {}",
            output
        );
        assert!(output.contains("SUB CMD:"));
        assert!(output.contains("CMD:"));
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_assert_failure_prints_stored_report() {
        let buffer = SharedBuffer::new();
        let sink = buffer.clone();

        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            let tmp = GauntletTemp::new(&create_test_env()).unwrap();
            tmp.set_report_sink(Box::new(sink));
            tmp.store_last_report(create_test_report(CommandStatus::Exit(1)));
            assert!(false, "intentional assertion failure");
        }));

        assert!(result.is_err());
        let output = buffer.take_output();
        assert!(output.contains("--- Last command output ---"));
    }

    #[test]
    #[allow(clippy::unnecessary_literal_unwrap)]
    fn test_expect_failure_prints_stored_report() {
        let buffer = SharedBuffer::new();
        let sink = buffer.clone();

        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            let tmp = GauntletTemp::new(&create_test_env()).unwrap();
            tmp.set_report_sink(Box::new(sink));
            tmp.store_last_report(create_test_report(CommandStatus::Exit(1)));
            let _: &str = None.expect("intentional expect failure");
        }));

        assert!(result.is_err());
        let output = buffer.take_output();
        assert!(output.contains("--- Last command output ---"));
    }

    // ── No panic or no report → nothing extra printed ───────────────────

    #[test]
    fn test_panic_without_report_prints_nothing() {
        let buffer = SharedBuffer::new();
        let sink = buffer.clone();

        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            let tmp = GauntletTemp::new(&create_test_env()).unwrap();
            tmp.set_report_sink(Box::new(sink));
            // No report stored
            panic!("intentional panic");
        }));

        assert!(result.is_err());
        let output = buffer.take_output();
        assert!(!output.contains("--- Last command output"));
    }

    #[test]
    fn test_normal_drop_does_not_print_report() {
        let buffer = SharedBuffer::new();
        let sink = buffer.clone();

        {
            let tmp = GauntletTemp::new(&create_test_env()).unwrap();
            tmp.set_report_sink(Box::new(sink));
            tmp.store_last_report(create_test_report(CommandStatus::Exit(0)));
            // Normal drop — no panic
        }

        let output = buffer.take_output();
        assert!(
            !output.contains("--- Last command output"),
            "Report should NOT be printed on normal drop"
        );
    }

    // ── Temp dir preservation on panic ──────────────────────────────────

    #[test]
    fn test_panic_preserves_temp_dir() {
        let buffer = SharedBuffer::new();
        let sink = buffer.clone();
        let preserved_path: Cell<Option<PathBuf>> = Cell::new(None);

        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            let tmp = GauntletTemp::new(&create_test_env()).unwrap();
            tmp.set_report_sink(Box::new(sink));
            tmp.store_last_report(create_test_report(CommandStatus::Exit(0)));
            preserved_path.set(Some(tmp.inner.tmp_dir.path().to_path_buf()));
            panic!("intentional panic");
        }));

        assert!(result.is_err());
        let path = preserved_path.take().unwrap();
        assert!(
            path.exists(),
            "Temp dir should be preserved on panic: {}",
            path.display()
        );
    }

    #[test]
    fn test_panic_flushes_in_memory_output() {
        let env = create_test_env();
        let out_path = env.tmp_dir.join("test.stdout");
        let err_path = env.tmp_dir.join("test.stderr");
        let log_path = env.tmp_dir.join("test.log");

        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            let tmp = GauntletTemp::new(&env).unwrap();
            tmp.set_report_sink(Box::new(Vec::<u8>::new()));
            // Create a report with in-memory data
            let report = Report::new(
                vec![],
                HashMap::new(),
                Invocation {
                    bin: "/bin/sh".into(),
                    args: vec![],
                    backend: Execution::Binary,
                },
                "sh".to_string(),
                vec![],
                CommandStatus::Exit(0),
                Capture {
                    stdout: OutputInspector::new(
                        "OUT",
                        CaptureData::Raw {
                            path: out_path.clone(),
                            data: b"hello stdout".to_vec(),
                            stats: CaptureStats {
                                total_uncompressed: 12,
                                total_compressed: None,
                                state: CaptureState::RawMemory,
                            },
                        },
                    ),
                    stderr: OutputInspector::new(
                        "ERR",
                        CaptureData::Raw {
                            path: err_path.clone(),
                            data: b"hello stderr".to_vec(),
                            stats: CaptureStats {
                                total_uncompressed: 12,
                                total_compressed: None,
                                state: CaptureState::RawMemory,
                            },
                        },
                    ),
                    log: OutputInspector::new(
                        "LOG",
                        CaptureData::Raw {
                            path: log_path.clone(),
                            data: b"hello log".to_vec(),
                            stats: CaptureStats {
                                total_uncompressed: 9,
                                total_compressed: None,
                                state: CaptureState::RawMemory,
                            },
                        },
                    ),
                },
            );
            tmp.store_last_report(report);
            panic!("intentional panic");
        }));

        assert!(result.is_err());
        assert!(out_path.exists(), "stdout should be flushed to disk");
        assert!(err_path.exists(), "stderr should be flushed to disk");
        assert!(log_path.exists(), "log should be flushed to disk");
        assert_eq!(std::fs::read(out_path).unwrap(), b"hello stdout");
        assert_eq!(std::fs::read(err_path).unwrap(), b"hello stderr");
        assert_eq!(std::fs::read(log_path).unwrap(), b"hello log");
    }

    #[test]
    fn test_normal_drop_cleans_up_temp_dir() {
        let preserved_path: Cell<Option<PathBuf>> = Cell::new(None);

        {
            let tmp = GauntletTemp::new(&create_test_env()).unwrap();
            preserved_path.set(Some(tmp.inner.tmp_dir.path().to_path_buf()));
            // Normal drop — no panic, no keep
        }

        let path = preserved_path.take().unwrap();
        assert!(
            !path.exists(),
            "Temp dir should be cleaned up on normal drop: {}",
            path.display()
        );
    }

    // ── Output format: exact full-output comparison ─────────────────────

    /// Exact full-output comparison with exit code 0.
    #[test]
    fn test_panic_report_exact_output_exit_0() {
        let files = create_test_files();
        let buffer = SharedBuffer::new();
        let sink = buffer.clone();

        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            let tmp = GauntletTemp::new(&create_test_env()).unwrap();
            tmp.set_report_sink(Box::new(sink));
            tmp.store_last_report(create_test_report_with_files(
                CommandStatus::Exit(0),
                &files,
            ));
            panic!("intentional panic");
        }));

        assert!(result.is_err());
        let output = buffer.take_output();

        // Run with --nocapture to see actual output if this assertion fails
        let expected = r#"
--- Last command output ---
SUB CMD: /bin/sh -ec 'echo hello world' # -> exit: 0

FULL CMD:
  $  mirage -b /host:/guest

OUT: <1 line>: hello from stdout

ERR: <empty>

LOG: <20/50 lines shown> (see: log):
  > log line 001
  > log line 002
  > log line 003
  > log line 004
  > log line 005
  > log line 006
  > log line 007
  > log line 008
  > log line 009
  > log line 010
----------------------------------------8<----------------------------------------
... 30 lines omitted, see: log
----------------------------------------8<----------------------------------------
  > log line 041
  > log line 042
  > log line 043
  > log line 044
  > log line 045
  > log line 046
  > log line 047
  > log line 048
  > log line 049
  > log line 050


--- Gauntlet temp dir preserved at: 'test-test-tests-test_panic_report_exact_output_exit_0' ---
"#
        .to_string();
        assert_eq!(output, expected);
    }

    /// Exact full-output comparison with exit code 42.
    #[test]
    fn test_panic_report_exact_output_exit_42() {
        let files = create_test_files();
        let buffer = SharedBuffer::new();
        let sink = buffer.clone();

        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            let tmp = GauntletTemp::new(&create_test_env()).unwrap();
            tmp.set_report_sink(Box::new(sink));
            tmp.store_last_report(create_test_report_with_files(
                CommandStatus::Exit(42),
                &files,
            ));
            panic!("intentional panic");
        }));

        assert!(result.is_err());
        let output = buffer.take_output();

        // Run with --nocapture to see actual output if this assertion fails
        let expected = r#"
--- Last command output ---
SUB CMD: /bin/sh -ec 'echo hello world' # -> exit: 42

FULL CMD:
  $  mirage -b /host:/guest

OUT: <1 line>: hello from stdout

ERR: <empty>

LOG: <20/50 lines shown> (see: log):
  > log line 001
  > log line 002
  > log line 003
  > log line 004
  > log line 005
  > log line 006
  > log line 007
  > log line 008
  > log line 009
  > log line 010
----------------------------------------8<----------------------------------------
... 30 lines omitted, see: log
----------------------------------------8<----------------------------------------
  > log line 041
  > log line 042
  > log line 043
  > log line 044
  > log line 045
  > log line 046
  > log line 047
  > log line 048
  > log line 049
  > log line 050


--- Gauntlet temp dir preserved at: 'test-test-tests-test_panic_report_exact_output_exit_42' ---
"#
        .to_string();
        assert_eq!(output, expected);
    }
}
