#![allow(dead_code)]

use anyhow::{Context, Result};
use mirage::types::{pretty_print_command_line, quote_shell_like};

pub use mount::{
    AutoTmpOverlayLayerSpec, Mount, MountImplementation, MountMode, OverlayInspector, OverlayLayer,
    OverlayLayerImplementation, OverlayLayerKind,
};
pub use output::{
    CommandResultInspector, CommandStatusInspector, OutputCheck, OutputContent, OutputInspector,
};
pub use util::{FixedWidthCounter, relativize, resolve_bin};

use std::{
    collections::HashMap,
    env::{self},
    fs::{File, create_dir, create_dir_all, read_to_string, write},
    iter::chain,
    path::{Path, PathBuf},
    process::Command,
    thread::panicking,
};

use tempfile::TempDir;

pub mod mount;
pub mod output;
pub mod util;

#[derive(Debug)]
pub struct GauntletTemp {
    pub path: PathBuf,
    keep: bool,
    hold: TempDir,
}

impl Drop for GauntletTemp {
    fn drop(&mut self) {
        if self.keep || panicking() {
            self.hold.disable_cleanup(true);

            eprintln!(
                "Gauntlet temp dir preserved at: {}",
                relativize(&self.path).display()
            );
        }
    }
}

impl GauntletTemp {
    pub fn new(tmp_dir: &str) -> Result<Self> {
        let current_time = time_format::now_ms().context("Failed to get current time")?;

        let formatted_time = time_format::strftime_ms_local("%y%m%d-%H%M%S-{ms}", current_time)
            .context("Failed to format current time")?;

        let tmp_dir = tempfile::Builder::new()
            .prefix(&format!("gauntlet-{}-", formatted_time))
            .tempdir_in(tmp_dir)
            .with_context(|| format!("Failed to create temp dir in {:?}", tmp_dir))?;

        Ok(Self {
            // FIXME: the idea was to relativize(path) but relative paths in mirage mount specs don't currently work
            path: tmp_dir.path().to_owned(),
            keep: false,
            hold: tmp_dir,
        })
    }

    pub fn keep(&mut self) {
        self.keep = true;
    }

    pub fn create_subdir(&self, subdir_path: impl AsRef<Path>) -> PathBuf {
        let path = self.path.join(subdir_path.as_ref());

        create_dir_all(&path)
            .with_context(|| {
                format!(
                    "Failed to create subdir '{}' in tmp dir '{}'",
                    subdir_path.as_ref().display(),
                    self.path.display()
                )
            })
            .unwrap();

        path
    }

    pub fn create_mnt_subdir(&self, mnt_subdir_path: impl AsRef<Path>) -> PathBuf {
        self.create_subdir(Path::new("mounts").join(mnt_subdir_path))
    }

    pub fn create_mnt_pt_subdir(&self, mount_point: &str, label: &str) -> PathBuf {
        let mount_point_filename = match mount_point {
            "/" => "root".to_owned(),
            non_root => non_root.replace("/", "-").trim_matches('-').to_owned(),
        };

        let tmp_dir_name = format!("{}-{}", mount_point_filename, label);

        self.create_mnt_subdir(&tmp_dir_name)
    }
}

#[derive(Debug)]
pub struct Gauntlet {
    pub mounts: Vec<Mount>,
    pub tmp: GauntletTemp,
}

impl Gauntlet {
    const MIRAGE_BIN_NAME: &str = "mirage";
    const TEST_ASSETS: &str = "assets";

    pub fn new(tmp_dir: &str) -> Self {
        let tmp = GauntletTemp::new(tmp_dir)
            .with_context(|| format!("Failed to create Gauntlet temp dir in: '{}'", tmp_dir))
            .unwrap();

        Self {
            mounts: Vec::new(),
            tmp,
        }
    }

    pub fn host_passthru(tmp_dir: &str) -> Self {
        Self::new(tmp_dir).with_host_passthrough_root()
    }

    pub fn host_bind(tmp_dir: &str) -> Self {
        Self::new(tmp_dir).with_host_identity_root()
    }

    pub fn host_overlay(tmp_dir: &str) -> Self {
        Self::new(tmp_dir).with_host_overlay_root()
    }

    pub fn alpine_write(tmp_dir: &str) -> Self {
        Self::new(tmp_dir).with_alpine_write_root()
    }

    pub fn alpine_bind(tmp_dir: &str) -> Self {
        Self::new(tmp_dir).with_alpine_bind_root()
    }

    pub fn alpine_overlay(tmp_dir: &str) -> Self {
        Self::new(tmp_dir).with_alpine_overlay_root()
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

        for write_mnt in ["tmp", "var"] {
            self.mounts.push(Mount {
                mount_point: PathBuf::from("/").join(write_mnt),
                implementation: MountImplementation::Identity {
                    mode: MountMode::DefaultReadWrite,
                },
            });
        }

        for sys_mnt in ["/proc", "/dev", "/sys"] {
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
        let parent_dir = self.tmp.create_mnt_subdir("host-overlay");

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

    pub fn with_alpine_write_root(mut self) -> Self {
        let alpine_tmp_root_path = self.tmp.create_mnt_subdir("alpine");

        Self::install_alpine_in(&alpine_tmp_root_path);

        self.mounts.push(Mount {
            mount_point: PathBuf::from("/"),
            implementation: MountImplementation::Bind {
                path: alpine_tmp_root_path.clone(),
                mode: MountMode::DefaultReadWrite,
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

        self
    }

    pub fn with_alpine_bind_root(mut self) -> Self {
        let alpine_tmp_root_path = self.tmp.create_mnt_subdir("alpine");

        Self::install_alpine_in(&alpine_tmp_root_path);

        self.mounts.push(Mount {
            mount_point: PathBuf::from("/"),
            implementation: MountImplementation::Bind {
                path: alpine_tmp_root_path.clone(),
                mode: MountMode::ReadOnly,
            },
        });

        for write_mnt in ["tmp", "var", "run"] {
            self.mounts.push(Mount {
                mount_point: PathBuf::from("/").join(write_mnt),
                implementation: MountImplementation::Bind {
                    path: alpine_tmp_root_path.clone().join(write_mnt),
                    mode: MountMode::DefaultReadWrite,
                },
            });
        }

        for sys_mnt in ["/proc", "/dev", "/sys"] {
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
        let parent_dir = self.tmp.create_mnt_subdir("alpine");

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
                        path: Self::install_alpine_in(&create_overlay_dir("lower")).to_path_buf(),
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

    fn install_alpine_in(root_dir: &Path) -> &Path {
        let alpine_tar_path = Self::alpine_tar_path();

        let output = Command::new("tar")
            .arg("-xzf")
            .arg(&alpine_tar_path)
            .arg("-C")
            .arg(root_dir)
            .output()
            .expect("Failed to spawn/await tar subprocess");

        if !output.status.success() {
            panic!(
                "Failed to extract Alpine rootfs ({:?}) into {:?}:\n{:?}",
                alpine_tar_path, root_dir, output
            );
        }

        root_dir
    }

    fn alpine_tar_path() -> PathBuf {
        let alpine_arch = match env::consts::ARCH {
            arch @ ("x86_64" | "aarch64") => arch,
            arch => panic!("Unsupported architecture: {}", arch),
        };

        let alpine_tar_name = format!("alpine-minirootfs-3.23.2-{}.tar.gz", alpine_arch);

        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let alpine_tar_path = manifest_dir.join(Self::TEST_ASSETS).join(&alpine_tar_name);

        if !alpine_tar_path.exists() {
            panic!(
                "Alpine rootfs not found! Expected to find it at: {:?}\n\
                     Please ensure the file '{}' exists in '{}'.",
                alpine_tar_path,
                alpine_tar_name,
                Self::TEST_ASSETS
            );
        }
        alpine_tar_path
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

        let overlay_tmp_parent_dir = self.tmp.create_mnt_pt_subdir(mount_point, "overlay");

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
        let host_path = self.tmp.create_mnt_pt_subdir(mount_point.as_ref(), "bind");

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
        static IDENTITY_MNT_NAME_BUILDER: FixedWidthCounter =
            FixedWidthCounter::new("identity", "", 3);

        let path = self.tmp.create_mnt_subdir(IDENTITY_MNT_NAME_BUILDER.next());

        self.mounts.push(Mount {
            mount_point: path.clone(),
            implementation: MountImplementation::Identity { mode },
        });

        path
    }

    pub fn with_identity_mount(mut self, path: &str, mode: MountMode) -> Self {
        self.mounts.push(Mount {
            mount_point: PathBuf::from(path),
            implementation: MountImplementation::Identity { mode },
        });

        self
    }

    pub fn run_shell_script(&self, script: impl AsRef<str>) -> CommandStatusInspector {
        self.run(CommandRunOptions::shell_script(script.as_ref()))
    }

    pub fn run_test_helper(&self, args: impl AsRef<str>) -> CommandStatusInspector {
        self.run(CommandRunOptions::test_helper(args.as_ref()))
    }

    pub fn run(&self, options: CommandRunOptions) -> CommandStatusInspector {
        static RUN_DIR_NAME_BUILDER: FixedWidthCounter = FixedWidthCounter::new("run", "", 3);

        let run_tmp_dir = relativize(&self.tmp.create_subdir(RUN_DIR_NAME_BUILDER.next()));

        let stdout_path = run_tmp_dir.join("stdout.txt");
        let stderr_path = run_tmp_dir.join("stderr.txt");
        let log_path = run_tmp_dir.join("mirage.log");

        let stdout_file = File::create_new(&stdout_path).unwrap();
        let stderr_file = File::create_new(&stderr_path).unwrap();

        let mut cmd = Command::new(resolve_bin(Self::MIRAGE_BIN_NAME));
        cmd.stdout(stdout_file);
        cmd.stderr(stderr_file);

        const RUST_LOG: &str = "RUST_LOG";
        const DEFAULT_RUST_LOG: &str = "info";
        const LOG_FILE: &str = "LOG_FILE";
        const RUST_BACKTRACE: &str = "RUST_BACKTRACE";

        let mut env_vars = std::env::vars()
            .filter(|(k, v)| {
                !v.trim().is_empty() && (k == RUST_LOG || k == LOG_FILE || k == RUST_BACKTRACE)
            })
            .collect::<HashMap<_, _>>();

        // Only set default RUST_LOG if not already provided in parent environment
        if !env_vars.contains_key(RUST_LOG) {
            env_vars.insert(RUST_LOG.into(), DEFAULT_RUST_LOG.into());
        }
        env_vars
            .entry(LOG_FILE.into())
            .or_insert_with(|| log_path.to_string_lossy().into());
        env_vars.entry(RUST_BACKTRACE.into()).or_insert("1".into());

        cmd.env_clear();
        cmd.envs(env_vars.clone());

        let mounts = chain(self.mounts.clone(), options.mounts.clone()).collect::<Vec<_>>();

        let mount_specs = mounts
            .iter()
            .flat_map(|mnt| mnt.cmd_mnt_arg_specs())
            .collect::<Vec<_>>();

        for mount_spec in &mount_specs {
            cmd.arg("-b");
            cmd.arg(mount_spec);
        }

        cmd.arg(&options.cmd);
        for arg in &options.args {
            cmd.arg(arg);
        }

        let output = cmd
            .output()
            .with_context(|| {
                format!(
                    "Failed to spawn/await {}",
                    Path::new(cmd.get_program()).file_name().unwrap().display(),
                )
            })
            .unwrap();

        let command = Path::new(cmd.get_program())
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();

        let args = cmd
            .get_args()
            .map(|arg| arg.display().to_string())
            .collect::<Vec<_>>();

        let command_line = format!(
            "{} {} {}",
            env_vars
                .iter()
                .map(|(k, v)| format!("{}={}", k, quote_shell_like(v)))
                .collect::<Vec<_>>()
                .join(" "),
            command,
            pretty_print_command_line(&args)
        );

        let stdout_str = read_to_string(&stdout_path)
            .with_context(|| format!("Failed to read stdout file: {:?}", &stdout_path))
            .unwrap();

        let stderr_str = read_to_string(&stderr_path)
            .with_context(|| format!("Failed to read stderr file: {:?}", &stderr_path))
            .unwrap();

        let log_path = PathBuf::from(env_vars[LOG_FILE].clone());

        let log_str = read_to_string(&log_path)
            .with_context(|| format!("Failed to read log file: {:?}", log_path))
            .unwrap();

        let result = CommandResultInspector {
            options,
            mounts,
            command,
            args,
            command_line,
            exit_code: output.status.code(),
            stdout: OutputInspector::new("STDOUT", stdout_str, stdout_path),
            stderr: OutputInspector::new("STDERR", stderr_str, stderr_path),
            log: OutputInspector::new("LOG", log_str, log_path),
        };

        let summary_path = run_tmp_dir.join("summary.txt");
        write(summary_path.clone(), result.to_string())
            .with_context(|| format!("Failed to write summary to: {}", summary_path.display()))
            .unwrap();

        CommandStatusInspector {
            exit_code: output.status.code(),
            result,
        }
    }
}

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

    pub fn test_helper(args: &str) -> Self {
        // Mount the mirage test helper binary into the jail so it can be used in tests to provoke hard to reach syscalls.
        // NOTE ON PATH SELECTION (ANDROID/TERMUX COMPATIBILITY):
        // We MUST NOT use standard Linux paths like `/usr/bin/mirage`, `/bin/mirage`, `/etc`, etc.
        // In Termux, the default shell (`sh` / `bash`) automatically intercepts these hardcoded
        // standard paths and rewrites them to the Termux prefix (e.g. `/data/data/.../usr/bin/mirage`)
        // *before* calling execve. Mirage intercepts this translated path, fails to find it in the
        // VFS mounts, and passes it through to the host where it doesn't exist (ENOENT).
        // By using a custom, non-standard root directory (`/.mirage_testing/...`), we bypass Termux's
        // translation hooks completely and keep our test tooling cleanly separated from the `/work` area.
        const TEST_HELPER_MOUNT_POINT: &str = "/.mirage_testing/bin/mirage_test_helper";

        let test_helper_bin = resolve_bin("mirage_test_helper");
        if !test_helper_bin.exists() {
            panic!(
                "mirage_test_helper binary not found at {:?}",
                test_helper_bin.display()
            );
        }

        let script = format!("{} {}", TEST_HELPER_MOUNT_POINT, args);

        let test_helper_mount = Mount {
            mount_point: PathBuf::from(TEST_HELPER_MOUNT_POINT),
            implementation: MountImplementation::Bind {
                path: test_helper_bin,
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
