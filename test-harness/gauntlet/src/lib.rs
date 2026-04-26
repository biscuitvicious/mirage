use std::{
    collections::HashMap,
    env,
    fs::{create_dir_all, write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::panicking,
};

use anyhow::{Context, Result};
use tempfile::TempDir;

pub use alpine::{ALPINE_TAR_PATH, Alpine, AlpineTar};
pub use args::{ArgsExt, IntoArgs, NoArgs, SplitArgs};
pub use command::Command;
pub use mount::{
    AutoTmpOverlayLayerSpec, Mount, MountImplementation, MountMode, OverlayInspector, OverlayLayer,
    OverlayLayerImplementation, OverlayLayerKind,
};
pub use output::{Capture, Invocation, OutputCheck, OutputContent, OutputInspector, Report};
pub use scout::Scout;
pub use util::FixedWidthCounter;

pub mod alpine;
pub mod args;
pub mod command;
pub mod fixtures;
pub mod mount;
pub mod output;
pub mod scout;
pub mod util;

#[derive(Debug, Clone)]
pub struct BaseDir {
    pub path: &'static str,
}

impl BaseDir {
    pub fn new(path: &'static str) -> Self {
        Self { path }
    }

    pub fn relativize(&self, path: impl AsRef<Path>) -> PathBuf {
        let base_path = Path::new(self.path);
        let path = path.as_ref();

        match path.strip_prefix(base_path) {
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
}

impl GauntletEnv {
    pub fn cleanup(&self) {
        self.scout.release();
        self.alpine.release();
    }
}

#[derive(Debug)]
struct GauntletTempInner {
    base_dir: BaseDir,
    keep: AtomicBool,
    tmp_dir: TempDir,
    identity_mnt_dir_name_builder: Mutex<FixedWidthCounter>,
    run_name_builder: Mutex<FixedWidthCounter>,
}

impl Drop for GauntletTempInner {
    fn drop(&mut self) {
        if self.keep.load(Ordering::Relaxed) || env::var("KEEP_GAUNTLET_TMP").is_ok() || panicking()
        {
            self.tmp_dir.disable_cleanup(true);

            eprintln!(
                "\nGauntlet temp dir preserved at: {}",
                self.base_dir.relativize(self.tmp_dir.path()).display()
            );
        }
    }
}

#[derive(Clone, Debug)]
pub struct GauntletTemp {
    inner: Arc<GauntletTempInner>,
}

impl GauntletTemp {
    pub fn new(env: &GauntletEnv) -> Result<Self> {
        let current_time = time_format::now_ms().context("Failed to get current time")?;

        let formatted_time = time_format::strftime_ms_local("%y%m%d-%H%M%S-{ms}", current_time)
            .context("Failed to format current time")?;

        let tmp_dir = tempfile::Builder::new()
            .prefix(&format!("gauntlet-{}-", formatted_time))
            .tempdir_in(&env.tmp_dir)
            .with_context(|| {
                format!("Failed to create temp dir in '{}'", &env.tmp_dir.display())
            })?;

        let run_name_builder = FixedWidthCounter::new("run", "", 2);

        let identity_mnt_dir_name_builder = FixedWidthCounter::new("identity", "", 2);

        // FIXME: the idea was to relativize(tmp_dir.path()) for cleaner diagnostic output,
        // FIXME: but relative paths in mirage mount specs don't currently work
        Ok(Self {
            inner: Arc::new(GauntletTempInner {
                base_dir: env.base_dir.clone(),
                keep: AtomicBool::new(false),
                tmp_dir,
                identity_mnt_dir_name_builder: Mutex::new(identity_mnt_dir_name_builder),
                run_name_builder: Mutex::new(run_name_builder),
            }),
        })
    }

    pub fn keep(&self) {
        self.inner.keep.store(true, Ordering::Relaxed);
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
}

pub struct Runner {
    pub mounts: Vec<Mount>,
    pub tmp: GauntletTemp,
    pub env: &'static GauntletEnv,
    pub envs: HashMap<String, String>,
    pub workdir: Option<String>,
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
        }
    }

    fn clone_with(&self, mounts: Vec<Mount>) -> Self {
        Self {
            mounts,
            tmp: self.tmp.clone(),
            env: self.env,
            envs: self.envs.clone(),
            workdir: self.workdir.clone(),
        }
    }

    pub fn bpf_off(&self) -> Self {
        self.with_env("MIRAGE_SECCOMP", "0")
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
        };
        g.mounts = g.add_root_jail_system_mounts();
        g
    }

    pub fn with_alpine_bind_rw_root(&self) -> Self {
        let alpine_root_dir = self.tmp.create_dir("alpine");

        let alpine_tar = AlpineTar::new(ALPINE_TAR_PATH);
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
                            true => Some(create_overlay_tmp_subdir(format!("{}-wk", &dirname))),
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
                &inspector, e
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
            .with_context(|| format!("Initializer failed for tmp bind mount: {:?}", &host_path))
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
        }
    }

    pub fn root(&self) -> PathBuf {
        self.mounts
            .iter()
            .rfind(|m| m.mount_point == std::path::Path::new("/"))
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
        self.mounts
            .iter()
            .any(|m| m.mount_point == std::path::Path::new("/"))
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
            .rfind(|m| m.mount_point == std::path::Path::new("/"))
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
        self.mounts
            .iter()
            .any(|m| m.mount_point == std::path::Path::new("/"))
    }
}
