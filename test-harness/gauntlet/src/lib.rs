pub use alpine::{Alpine, AlpineCache, AlpineTar};
pub use mount::{
    AutoTmpOverlayLayerSpec, Mount, MountImplementation, MountMode, OverlayInspector, OverlayLayer,
    OverlayLayerImplementation, OverlayLayerKind,
};
pub use output::{
    CommandResultInspector, CommandStatusInspector, OutputCheck, OutputContent, OutputInspector,
};
pub use util::FixedWidthCounter;

use anyhow::{Context, Result};
use std::{
    env,
    fs::{create_dir, create_dir_all, write},
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Mutex,
    thread::panicking,
};
use tempfile::{NamedTempFile, TempDir, TempPath};

use crate::command::{CommandInvocation, CommandRunOptions};

pub mod alpine;
pub mod command;
pub mod mount;
pub mod output;
pub mod util;

#[cfg(target_arch = "aarch64")]
const TEST_HELPER_BYTES: &'static [u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../test-helper/target/aarch64-unknown-linux-musl/release/test-helper"
));

#[cfg(target_arch = "x86_64")]
const TEST_HELPER_BYTES: &'static [u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../test-helper/target/x86_64-unknown-linux-musl/release/test-helper"
));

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
pub struct TestHelper {
    pub tmp_dir: PathBuf,
    pub cmd_path: Mutex<Option<TempPath>>,
}

impl TestHelper {
    pub fn new(tmp_dir: impl AsRef<Path>) -> Self {
        Self {
            tmp_dir: tmp_dir.as_ref().to_path_buf(),
            cmd_path: Mutex::new(None),
        }
    }

    pub fn cmd_path(&self) -> Result<PathBuf> {
        let mut guard = self
            .cmd_path
            .lock()
            .map_err(|e| anyhow::anyhow!("Mutex poisoned: {}", e))?;

        if let Some(cmd_path) = &*guard {
            return Ok(cmd_path.to_path_buf());
        }

        let cmd_temp_path = self.create()?;

        let path = cmd_temp_path.to_path_buf();
        *guard = Some(cmd_temp_path);
        Ok(path)
    }

    pub fn release(&self) {
        if let Ok(mut guard) = self.cmd_path.lock() {
            guard.take();
        }
    }

    fn create(&self) -> Result<TempPath> {
        let mut named_temp_file = NamedTempFile::with_prefix_in("test-helper-", &self.tmp_dir)?;

        let file = named_temp_file.as_file_mut();

        file.write_all(TEST_HELPER_BYTES)?;

        let mut permissions = file.metadata()?.permissions();
        permissions.set_mode(0o755);
        file.set_permissions(permissions)?;

        file.sync_all()?;

        Ok(named_temp_file.into_temp_path())
    }
}

#[derive(Debug)]
pub struct GauntletEnv {
    pub base_dir: BaseDir,
    pub tmp_dir: PathBuf,
    pub mirage_cmd_path: PathBuf,
    pub test_helper: TestHelper,
    pub alpine_tar: AlpineTar,
    pub alpine_cache: AlpineCache,
}

impl GauntletEnv {
    pub fn alpine(&self) -> &Alpine {
        self.alpine_cache.get(&self.alpine_tar)
    }

    pub fn cleanup(&self) {
        self.alpine_cache.clear();
        self.test_helper.release();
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
        if self.keep || panicking() {
            self.tmp_dir.disable_cleanup(true);

            eprintln!(
                "Gauntlet temp dir preserved at: {}",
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
    pub alpine: &'a Alpine,
    pub env: &'a GauntletEnv,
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

        let alpine = env.alpine();

        Self {
            mounts: Vec::new(),
            tmp,
            alpine,
            env,
        }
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
            .rfind(|m| m.mount_point == PathBuf::from("/"))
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
            .expect(&format!(
                "Failed to find mount at: '{}'",
                mount_point.display()
            ))
    }

    pub fn is_root_jail(&self) -> bool {
        self.mounts
            .iter()
            .any(|m| m.mount_point == PathBuf::from("/"))
    }

    pub fn with_host_passthrough_root(self) -> Self {
        self
    }

    pub fn with_host_identity_root(mut self) -> Self {
        self.mounts.push(Mount {
            mount_point: PathBuf::from("/"),
            implementation: MountImplementation::Identity {
                mode: MountMode::ReadOnly,
            },
        });

        for sys_mnt in ["/proc", "/dev", "/sys", "/tmp"] {
            self.mounts.push(Mount {
                mount_point: PathBuf::from(sys_mnt),
                implementation: MountImplementation::Identity {
                    mode: MountMode::DefaultReadWrite,
                },
            })
        }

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

        for sys_mnt in ["/proc", "/dev", "/sys", "/tmp"] {
            self.mounts.push(Mount {
                mount_point: PathBuf::from(sys_mnt),
                implementation: MountImplementation::Identity {
                    mode: MountMode::DefaultReadWrite,
                },
            })
        }

        self
    }

    pub fn with_alpine_bind_root(mut self) -> Self {
        self.mounts.push(Mount {
            mount_point: PathBuf::from("/"),
            implementation: MountImplementation::Bind {
                path: self.alpine.path().to_path_buf(),
                mode: MountMode::ReadOnly,
            },
        });

        for sys_mnt in ["/proc", "/dev", "/sys", "/tmp"] {
            self.mounts.push(Mount {
                mount_point: PathBuf::from(sys_mnt),
                implementation: MountImplementation::Identity {
                    mode: MountMode::DefaultReadWrite,
                },
            })
        }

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

        self.mounts.push(Mount {
            mount_point: PathBuf::from("/"),
            implementation: MountImplementation::Overlay {
                layers: vec![
                    OverlayLayer {
                        path: self.alpine.path().to_owned(),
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

        for sys_mnt in ["/proc", "/dev", "/sys", "/tmp"] {
            self.mounts.push(Mount {
                mount_point: PathBuf::from(sys_mnt),
                implementation: MountImplementation::Identity {
                    mode: MountMode::DefaultReadWrite,
                },
            })
        }

        self
    }

    pub fn with_work_overlay(self) -> Self {
        self.with_basic_tmp_overlay_mount("/work", |overlay| {
            write(overlay.lower("read_only.txt"), "I am immutable")?;
            write(overlay.lower("to_be_deleted.txt"), "Goodbye world")?;
            create_dir(overlay.lower("existing_dir"))?;
            write(overlay.lower("existing_dir/file.txt"), "deep contents")?;

            Ok(())
        })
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

        init(&inspector).expect(&format!(
            "Initializer failed for tmp overlay mount: {:?}",
            &inspector,
        ));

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

    pub fn run_shell_script(&'a self, script: impl AsRef<str>) -> CommandStatusInspector<'a> {
        self.run(CommandRunOptions::shell_script(script.as_ref()))
    }

    pub fn run_test_helper(&'a self, args: impl AsRef<str>) -> CommandStatusInspector<'a> {
        self.run(CommandRunOptions::test_helper(
            &self
                .env
                .test_helper
                .cmd_path()
                .with_context(|| format!("Should have created a temporary test-helper"))
                .unwrap()
                .to_string_lossy()
                .to_string(),
            args.as_ref(),
        ))
    }

    pub fn run(&'a self, options: CommandRunOptions) -> CommandStatusInspector<'a> {
        let run_tmp_dir = self.tmp.create_run_dir();

        let invocation = CommandInvocation {
            run_tmp_dir,
            mirage_cmd_path: self.env.mirage_cmd_path.clone(),
            options,
            mounts: self.mounts.iter().collect(),
        };

        invocation.run()
    }
}
