pub use alpine::{Alpine, AlpineTar};
pub use command::{CommandInvocation, Exec};
pub use mount::{
    AutoTmpOverlayLayerSpec, Mount, MountImplementation, MountMode, OverlayInspector, OverlayLayer,
    OverlayLayerImplementation, OverlayLayerKind,
};
pub use output::{
    CommandResultInspector, CommandStatusInspector, OutputCheck, OutputContent, OutputInspector,
};
pub use test_helper::TestHelper;
pub use util::FixedWidthCounter;

use anyhow::{Context, Result};
use std::{
    collections::HashMap,
    env,
    fs::{create_dir_all, write},
    path::{Path, PathBuf},
    thread::panicking,
};
use tempfile::TempDir;

use crate::alpine::ALPINE_TAR_PATH;

pub mod alpine;
pub mod command;
pub mod mount;
pub mod output;
pub mod test_helper;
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
    pub test_helper: TestHelper,
    pub alpine: Alpine,
}

impl GauntletEnv {
    pub fn cleanup(&self) {
        self.test_helper.release();
        self.alpine.release();
    }
}

#[derive(Debug)]
pub struct GauntletTemp {
    base_dir: BaseDir,
    keep: bool,
    tmp_dir: TempDir,
    identity_mnt_dir_name_builder: FixedWidthCounter,
    run_dir_name_builder: FixedWidthCounter,
}

impl Drop for GauntletTemp {
    fn drop(&mut self) {
        if self.keep || env::var("KEEP_GAUNTLET_TMP").is_ok() || panicking() {
            self.tmp_dir.disable_cleanup(true);

            eprintln!(
                "\nGauntlet temp dir preserved at: {}",
                self.base_dir.relativize(self.tmp_dir.path()).display()
            );
        }
    }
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

        let run_dir_name_builder = FixedWidthCounter::new("run", "", 3);

        let identity_mnt_dir_name_builder = FixedWidthCounter::new("identity", "", 3);

        // FIXME: the idea was to relativize(tmp_dir.path()) for cleaner diagnostic output,
        // FIXME: but relative paths in mirage mount specs don't currently work
        Ok(Self {
            base_dir: env.base_dir.clone(),
            keep: false,
            tmp_dir,
            identity_mnt_dir_name_builder,
            run_dir_name_builder,
        })
    }

    pub fn keep(&mut self) {
        self.keep = true;
    }

    pub fn create_dir(&self, subdir_path: impl AsRef<Path>) -> PathBuf {
        let path = self.tmp_dir.path().join(subdir_path.as_ref());

        create_dir_all(&path)
            .with_context(|| {
                format!(
                    "Failed to create subdir '{}' in tmp dir '{}'",
                    subdir_path.as_ref().display(),
                    self.tmp_dir.path().display()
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

    fn create_identity_mnt_dir(&mut self) -> PathBuf {
        self.create_mnt_dir(self.identity_mnt_dir_name_builder.next())
    }

    fn create_run_dir(&self) -> PathBuf {
        let run_dir = &self.create_dir(self.run_dir_name_builder.next());

        self.base_dir.relativize(run_dir)
    }
}

#[derive(Debug)]
pub struct Gauntlet<'a> {
    pub mounts: Vec<Mount>,
    pub tmp: GauntletTemp,
    pub env: &'a GauntletEnv,
    pub lazytail_name: Option<String>,
    pub envs: HashMap<String, String>,
}

impl<'a> Gauntlet<'a> {
    pub fn new(env: &'a GauntletEnv) -> Self {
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
            lazytail_name: None,
            envs: HashMap::new(),
        }
    }

    pub fn with_lazytail(mut self, name: impl Into<String>) -> Self {
        self.lazytail_name = Some(name.into());
        self
    }

    pub fn without_seccomp(self) -> Self {
        self.with_env("MIRAGE_SECCOMP", "0")
    }

    fn with_env(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.envs.insert(k.into(), v.into());
        self
    }

    pub fn host_passthru(env: &'a GauntletEnv) -> Self {
        Self::new(env).with_host_passthrough_root()
    }

    pub fn host_bind(env: &'a GauntletEnv) -> Self {
        Self::new(env).with_host_identity_root()
    }

    pub fn host_overlay(env: &'a GauntletEnv) -> Self {
        Self::new(env).with_host_overlay_root()
    }

    pub fn alpine_bind(env: &'a GauntletEnv) -> Self {
        Self::new(env).with_alpine_bind_root()
    }

    pub fn alpine_bind_rw(env: &'a GauntletEnv) -> Self {
        Self::new(env).with_alpine_bind_rw_root()
    }

    pub fn alpine_overlay(env: &'a GauntletEnv) -> Self {
        Self::new(env).with_alpine_overlay_root()
    }

    pub fn with_keep_tmp_dir(mut self) -> Self {
        self.tmp.keep();
        self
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

    pub fn with_host_passthrough_root(mut self) -> Self {
        let tmp_host_path = self.tmp.create_mnt_pt_dir("/tmp", "bind");
        self.mounts.push(Mount {
            mount_point: PathBuf::from("/tmp"),
            implementation: MountImplementation::Bind {
                path: tmp_host_path,
                mode: MountMode::DefaultReadWrite,
            },
        });

        self
    }

    pub fn with_host_identity_root(mut self) -> Self {
        self.mounts.push(Mount {
            mount_point: PathBuf::from("/"),
            implementation: MountImplementation::Identity {
                mode: MountMode::ReadOnly,
            },
        });

        for sys_mnt in ["/proc", "/dev", "/sys"] {
            self.mounts.push(Mount {
                mount_point: PathBuf::from(sys_mnt),
                implementation: MountImplementation::Identity {
                    mode: MountMode::DefaultReadWrite,
                },
            })
        }

        let tmp_host_path = self.tmp.create_mnt_pt_dir("/tmp", "bind");
        self.mounts.push(Mount {
            mount_point: PathBuf::from("/tmp"),
            implementation: MountImplementation::Bind {
                path: tmp_host_path,
                mode: MountMode::DefaultReadWrite,
            },
        });

        self
    }

    pub fn with_host_overlay_root(mut self) -> Self {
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

        self.mounts.push(Mount {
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

        for sys_mnt in ["/proc", "/dev", "/sys"] {
            self.mounts.push(Mount {
                mount_point: PathBuf::from(sys_mnt),
                implementation: MountImplementation::Identity {
                    mode: MountMode::DefaultReadWrite,
                },
            })
        }

        let tmp_host_path = self.tmp.create_mnt_pt_dir("/tmp", "bind");
        self.mounts.push(Mount {
            mount_point: PathBuf::from("/tmp"),
            implementation: MountImplementation::Bind {
                path: tmp_host_path,
                mode: MountMode::DefaultReadWrite,
            },
        });

        self
    }

    pub fn with_alpine_bind_root(mut self) -> Self {
        self.mounts.push(Mount {
            mount_point: PathBuf::from("/"),
            implementation: MountImplementation::Bind {
                path: self.alpine_root_dir(),
                mode: MountMode::ReadOnly,
            },
        });

        for sys_mnt in ["/proc", "/dev", "/sys"] {
            self.mounts.push(Mount {
                mount_point: PathBuf::from(sys_mnt),
                implementation: MountImplementation::Identity {
                    mode: MountMode::DefaultReadWrite,
                },
            })
        }

        let tmp_host_path = self.tmp.create_mnt_pt_dir("/tmp", "bind");
        self.mounts.push(Mount {
            mount_point: PathBuf::from("/tmp"),
            implementation: MountImplementation::Bind {
                path: tmp_host_path,
                mode: MountMode::DefaultReadWrite,
            },
        });

        self
    }

    pub fn with_alpine_bind_rw_root(mut self) -> Self {
        let alpine_root_dir = self.tmp.create_dir("alpine");

        let alpine_tar = AlpineTar::new(ALPINE_TAR_PATH);
        alpine_tar.install_in(&alpine_root_dir).unwrap_or_else(|e| {
            panic!(
                "Should install Alpine in '{}': {}",
                alpine_root_dir.display(),
                e
            )
        });

        self.mounts.push(Mount {
            mount_point: PathBuf::from("/"),
            implementation: MountImplementation::Bind {
                path: alpine_root_dir.clone(),
                mode: MountMode::DefaultReadWrite,
            },
        });

        self.config_alpine(&alpine_root_dir)
            .expect("Should configure Alpine");

        for sys_mnt in ["/proc", "/dev", "/sys"] {
            self.mounts.push(Mount {
                mount_point: PathBuf::from(sys_mnt),
                implementation: MountImplementation::Identity {
                    mode: MountMode::DefaultReadWrite,
                },
            })
        }

        let tmp_host_path = self.tmp.create_mnt_pt_dir("/tmp", "bind");
        self.mounts.push(Mount {
            mount_point: PathBuf::from("/tmp"),
            implementation: MountImplementation::Bind {
                path: tmp_host_path,
                mode: MountMode::DefaultReadWrite,
            },
        });

        self
    }

    pub fn with_alpine_overlay_root(mut self) -> Self {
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

        self.mounts.push(Mount {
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

        self.config_alpine(&alpine_upper_dir)
            .expect("Should configure Alpine");

        for sys_mnt in ["/proc", "/dev", "/sys"] {
            self.mounts.push(Mount {
                mount_point: PathBuf::from(sys_mnt),
                implementation: MountImplementation::Identity {
                    mode: MountMode::DefaultReadWrite,
                },
            })
        }

        let tmp_host_path = self.tmp.create_mnt_pt_dir("/tmp", "bind");
        self.mounts.push(Mount {
            mount_point: PathBuf::from("/tmp"),
            implementation: MountImplementation::Bind {
                path: tmp_host_path,
                mode: MountMode::DefaultReadWrite,
            },
        });

        self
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

    pub fn with_basic_tmp_overlay_mount<F>(self, mount_point: &str, init: F) -> Self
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
        mut self,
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

        init(&inspector).unwrap_or_else(|_| {
            panic!("Initializer failed for tmp overlay mount: {:?}", &inspector,)
        });

        self.mounts.push(Mount {
            mount_point: PathBuf::from(mount_point),
            implementation: MountImplementation::Overlay {
                layers: mount_layers.to_owned(),
            },
        });

        self
    }

    pub fn with_tmp_bind_mount<F>(
        self,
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
        mut self,
        mount_point: impl AsRef<Path>,
        path: impl AsRef<Path>,
        mode: MountMode,
    ) -> Self {
        self.mounts.push(Mount {
            mount_point: mount_point.as_ref().to_owned(),
            implementation: MountImplementation::Bind {
                path: path.as_ref().to_owned(),
                mode,
            },
        });

        self
    }

    /// Creates a temp directory on the host filesystem and identity-mounts it.
    /// Returns the host path to the created directory.
    /// This is useful for testing transparent fallback behavior.
    pub fn add_tmp_identity_mount(&mut self, mode: MountMode) -> PathBuf {
        let path = self.tmp.create_identity_mnt_dir();

        self.mounts.push(Mount {
            mount_point: path.clone(),
            implementation: MountImplementation::Identity { mode },
        });

        path
    }

    pub fn with_identity_mount(mut self, path: impl AsRef<Path>, mode: MountMode) -> Self {
        self.mounts.push(Mount {
            mount_point: path.as_ref().to_path_buf(),
            implementation: MountImplementation::Identity { mode },
        });

        self
    }

    fn alpine_root_dir(&self) -> PathBuf {
        self.env
            .alpine
            .root_dir()
            .expect("Should have an Alpine root dir")
    }

    pub fn helper_cmd(&'a self) -> Exec<'a> {
        self.env.test_helper.cmd(self)
    }

    pub fn helper_sh(&'a self, args: impl AsRef<str>) -> Exec<'a> {
        self.env.test_helper.sh(self, args)
    }

    pub fn sh(&'a self, script: impl AsRef<str>) -> Exec<'a> {
        Exec::sh(self, script)
    }

    pub fn cmd(&'a self, cmd: impl AsRef<str>) -> Exec<'a> {
        Exec::cmd(self, cmd)
    }

    pub fn mirage(&'a self) -> CommandInvocation<'a> {
        CommandInvocation {
            tmp_dir: &self.tmp,
            mirage_cmd_path: self.env.mirage_cmd_path.clone(),
            mounts: self.mounts.clone(),
            lazytail_name: self.lazytail_name.clone(),
            envs: self.envs.clone(),
        }
    }
}
