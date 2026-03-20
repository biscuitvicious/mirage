#![allow(dead_code)]

use mirage::types::{pretty_print_command_line, quote_shell_like};

pub use mount::{
    AutoTmpOverlayLayerSpec, Mount, MountImplementation, MountMode, OverlayInspector, OverlayLayer,
    OverlayLayerImplementation, OverlayLayerKind,
};
pub use output::{
    CommandResultInspector, CommandStatusInspector, OutputCheck, OutputContent, OutputInspector,
};

use std::{
    collections::HashMap,
    env,
    fs::{self, create_dir, create_dir_all, read_to_string},
    iter::chain,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU16, Ordering},
};

use tempfile::TempDir;

pub mod mount;
pub mod output;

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

    pub fn shell(script: &str) -> Self {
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

        Self::shell(&script).with_mounts(vec![test_helper_mount])
    }

    pub fn with_mounts(mut self, mounts: Vec<Mount>) -> Self {
        self.mounts = mounts;
        self
    }
}

fn create_subdir(parent: &Path, sub_path: &String) -> PathBuf {
    let path = parent.join(sub_path);

    create_dir_all(&path).expect(&format!("Failed to create subdir: {:?}", path));

    path
}

fn resolve_bin(name: &str) -> PathBuf {
    // Cargo sets CARGO_BIN_EXE_<name> for integration tests. Even though this is now
    // a separate library crate, the environment variables should be available to the
    // test process at runtime.
    let env_key = format!("CARGO_BIN_EXE_{}", name);
    if let Ok(val) = env::var(env_key) {
        return PathBuf::from(val);
    }

    // Fallback: search relative to the current test executable
    let mut path = env::current_exe().expect("Failed to get current exe path");
    path.pop(); // pop filename (e2e_gauntlet-xxx)

    // Handle different paths:
    // target/debug/deps/e2e_gauntlet-xxx -> target
    // target/debug/e2e_gauntlet -> target
    if path.ends_with("deps") {
        path.pop(); // pop deps -> target/debug
    }

    // Now path is target/debug or target/release
    // Check if binary exists here first
    let bin = path.join(name);
    if bin.is_file() {
        return bin;
    }

    // Try musl-built binary (for Alpine compatibility)
    // musl binary is named mirage-test-helper (kebab-case)
    let musl_name = if name == "mirage_test_helper" {
        "mirage-test-helper"
    } else {
        name
    };
    let musl_bin = path
        .join("x86_64-unknown-linux-musl")
        .join("debug")
        .join(musl_name);
    if musl_bin.is_file() {
        return musl_bin;
    }

    // Try the other build directory
    let other = if path.ends_with("debug") {
        path.with_file_name("release").join(name)
    } else if path.ends_with("release") {
        path.with_file_name("debug").join(name)
    } else {
        // Fallback: try both
        let debug_bin = path.join("debug").join(name);
        let release_bin = path.join("release").join(name);
        if release_bin.is_file() {
            return release_bin;
        }
        return debug_bin;
    };

    if other.is_file() {
        return other;
    }

    // Final fallback: assume it is on the PATH
    PathBuf::from(name)
}

pub struct Gauntlet {
    pub mounts: Vec<Mount>,
    pub tmp_dir: std::mem::ManuallyDrop<TempDir>,
    pub keep_tmp_dir: bool,
}

impl Drop for Gauntlet {
    fn drop(&mut self) {
        if self.keep_tmp_dir {
            unsafe {
                // Read the TempDir out of ManuallyDrop and keep it,
                // which prevents its custom Drop (cleanup) from running.
                let temp = std::ptr::read(&*self.tmp_dir);
                let path = temp.keep();
                eprintln!("Gauntlet temp dir preserved at: {}", path.display());
            }
        } else {
            // Drop it normally to clean up the directory
            unsafe {
                std::mem::ManuallyDrop::drop(&mut self.tmp_dir);
            }
        }
    }
}

impl Gauntlet {
    const MIRAGE_BIN_NAME: &str = "mirage";
    const TEST_ASSETS: &str = "assets";

    pub fn empty() -> Self {
        Self {
            mounts: Vec::new(),
            tmp_dir: std::mem::ManuallyDrop::new(
                tempfile::Builder::new()
                    .prefix("gauntlet-")
                    .tempdir()
                    .expect("Failed to create Gauntlet global temp dir"),
            ),
            keep_tmp_dir: false,
        }
    }

    pub fn with_keep_tmp_dir(mut self) -> Self {
        self.keep_tmp_dir = true;
        self
    }

    pub fn host_passthru() -> Self {
        Self::empty()
    }

    pub fn host_bind() -> Self {
        Self::empty().with_host_identity_root()
    }

    pub fn alpine_bind() -> Self {
        Self::empty().with_alpine_bind_root()
    }

    pub fn alpine_overlay() -> Self {
        Self::empty().with_alpine_overlay_root()
    }

    pub fn create_tmp_dir(&mut self, dir_name: &str) -> PathBuf {
        let path = self.tmp_dir.path().join(dir_name);

        create_dir_all(&path).expect(&format!(
            "Failed to create subdir {:?} in Gauntlet temp dir {:?}",
            dir_name,
            self.tmp_dir.path().display(),
        ));

        path
    }

    fn create_mnt_pt_dir_in_gauntlet_tmp(&mut self, mount_point: &str, label: &str) -> PathBuf {
        let tmp_dir_name = Self::mount_tmp_dir_name(mount_point, label);
        self.create_tmp_dir(&tmp_dir_name)
    }

    fn mount_tmp_dir_name(mount_point: &str, label: &str) -> String {
        let mount_point_tmp_name = Self::mount_point_as_label(mount_point);

        format!("{}-{}", mount_point_tmp_name, label)
    }

    fn mount_point_as_label(mount_point: &str) -> String {
        let mount_point_tmp_name = match mount_point {
            "/" => "root".to_owned(),
            non_root => non_root.replace("/", "-").trim_matches('-').to_owned(),
        };
        mount_point_tmp_name
    }

    pub fn root(&self) -> PathBuf {
        self.mounts
            .iter()
            .find(|m| m.mount_point == PathBuf::from("/"))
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

    fn with_host_identity_root(mut self) -> Gauntlet {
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

    pub fn with_alpine_bind_root(mut self) -> Self {
        let alpine_tmp_root_path = self.create_tmp_dir("alpine");

        Self::install_alpine_in(&alpine_tmp_root_path);

        self.mounts.push(Mount {
            mount_point: PathBuf::from("/"),
            implementation: MountImplementation::Bind {
                path: alpine_tmp_root_path.clone(),
                mode: MountMode::ReadOnly,
            },
        });

        for write_mnt in ["tmp", "var"] {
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
        let parent_dir = self.create_tmp_dir("alpine");

        let create_overlay_dir = |dir_name| {
            let dir_path = parent_dir.join(dir_name);
            create_dir(&dir_path).expect(&format!(
                "Failed to create temp alpine overlay '{}' dir",
                dir_name,
            ));
            dir_path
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
            fs::write(overlay.lower("read_only.txt"), "I am immutable")?;
            fs::write(overlay.lower("to_be_deleted.txt"), "Goodbye world")?;
            create_dir(overlay.lower("existing_dir"))?;
            fs::write(overlay.lower("existing_dir/file.txt"), "deep contents")?;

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

        let overlay_tmp_parent_dir = self.create_mnt_pt_dir_in_gauntlet_tmp(mount_point, "overlay");
        let create_overlay_tmp_subdir = |dirname| create_subdir(&overlay_tmp_parent_dir, &dirname);

        let layer_num_max_width = tmp_layers.len().ilog10() as usize + 1;

        let mount_layers = tmp_layers
            .iter()
            .enumerate()
            .map(|(id, layer_spec)| {
                use AutoTmpOverlayLayerSpec::*;

                let kind = match layer_spec {
                    Lower => "lo",
                    Upper { .. } => "up",
                };
                let dirname = format!("layer-{:0layer_num_max_width$}-{}", id + 1, kind);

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

    pub fn with_tmp_bind_mount<F>(mut self, mount_point: &str, mode: MountMode, init: F) -> Self
    where
        F: FnOnce(&PathBuf) -> anyhow::Result<()>,
    {
        let host_path = self.create_mnt_pt_dir_in_gauntlet_tmp(mount_point, "bind");

        init(&host_path).expect(&format!(
            "Initializer failed for tmp bind mount: {:?}",
            &host_path,
        ));

        self.with_bind_mount(mount_point, &*host_path.to_string_lossy(), mode)
    }

    pub fn with_bind_mount(mut self, mount_point: &str, path: &str, mode: MountMode) -> Self {
        self.mounts.push(Mount {
            mount_point: PathBuf::from(mount_point),
            implementation: MountImplementation::Bind {
                path: PathBuf::from(path),
                mode,
            },
        });

        self
    }

    /// Creates a temp directory on the host filesystem and identity-mounts it.
    /// Returns the host path to the created directory.
    /// This is useful for testing transparent fallback behavior.
    pub fn add_tmp_identity_mount(&mut self, mode: MountMode) -> PathBuf {
        static COUNTER: AtomicU16 = AtomicU16::new(1);

        let next_cnt = COUNTER.fetch_add(1, Ordering::SeqCst);

        assert_ne!(
            10000, next_cnt,
            "Max tmp identity mounts reached: {}",
            next_cnt,
        );

        let path = self.create_tmp_dir(&format!("identity-{:04}", next_cnt));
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

    pub fn run_shell_script(&self, script: &str) -> CommandStatusInspector {
        self.run(CommandRunOptions::shell(script))
    }

    pub fn run_test_helper(&self, args: &str) -> CommandStatusInspector {
        self.run(CommandRunOptions::test_helper(args))
    }

    pub fn run(&self, options: CommandRunOptions) -> CommandStatusInspector {
        let mut cmd = Command::new(resolve_bin(Self::MIRAGE_BIN_NAME));

        const RUST_LOG: &str = "RUST_LOG";
        const LOG_FILE: &str = "LOG_FILE";
        const RUST_BACKTRACE: &str = "RUST_BACKTRACE";

        let mut env_vars = std::env::vars()
            .filter(|(k, v)| {
                !v.trim().is_empty() && (k == RUST_LOG || k == LOG_FILE || k == RUST_BACKTRACE)
            })
            .collect::<HashMap<_, _>>();

        env_vars.entry(RUST_LOG.into()).or_insert("info".into());
        env_vars.entry(LOG_FILE.into()).or_insert(
            self.tmp_dir
                .path()
                .join(new_log_filename())
                .to_string_lossy()
                .into_owned()
                .into(),
        );
        env_vars.entry(RUST_BACKTRACE.into()).or_insert("1".into());

        cmd.env_clear();
        cmd.envs(env_vars.clone());

        let active_mounts = chain(self.mounts.clone(), options.mounts.clone()).collect::<Vec<_>>();

        let mount_specs = active_mounts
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

        let output = cmd.output().expect(&format!(
            "Failed to spawn/await {}",
            Path::new(cmd.get_program()).file_name().unwrap().display(),
        ));

        let command = Path::new(cmd.get_program())
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();

        let args = cmd
            .get_args()
            .map(|arg| arg.display().to_string())
            .collect::<Vec<_>>();

        let command_summary = format!(
            "{} {}",
            options.cmd,
            pretty_print_command_line(&options.args)
        );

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

        let log_file = PathBuf::from(env_vars[LOG_FILE].clone());

        let log_str =
            read_to_string(&log_file).expect(&format!("Failed to read log file: {:?}", log_file));
        let out_str = String::from_utf8_lossy(&output.stdout).into_owned();
        let err_str = String::from_utf8_lossy(&output.stderr).into_owned();

        CommandStatusInspector {
            result: CommandResultInspector {
                options,
                active_mounts,
                command,
                args,
                command_summary,
                command_line,
                exit_code: output.status.code(),
                stdout: OutputInspector::new("stdout", out_str),
                stderr: OutputInspector::new("stderr", err_str),
                log: OutputInspector::new(format!("log ({})", log_file.display()), log_str),
            },
        }
    }
}

fn new_log_filename() -> String {
    static COUNTER: AtomicU16 = AtomicU16::new(1);

    let next_cnt = COUNTER.fetch_add(1, Ordering::SeqCst);

    // if increasing this max (1 000), also update the format string below
    // (width of counter padding in `identity-{:03}` -- handles 001 - 999)
    assert_ne!(1000, next_cnt, "Max tmp log files reached: {}", next_cnt,);

    format!("mirage-{:03}.log", next_cnt)
}
