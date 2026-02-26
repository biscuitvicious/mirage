#![allow(dead_code)]
use anyhow::Context;
use std::fmt::Debug;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;
use tempfile::TempDir;
use tracing::info;

// Disabled in favor of test_log: add `use test_log::test;` to enable test logging in new test files
// pub use mirage::init_test_logging;

#[derive(Clone, Eq, PartialEq, Hash, Debug)]
pub struct CommandLineOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

impl CommandLineOutput {
    pub fn contains(&self, pattern: &str) -> bool {
        self.stdout.contains(pattern) || self.stderr.contains(pattern)
    }
}

/// Create a temporary directory, preferring /dev/shm on Linux for performance.
fn create_temp_dir(label: &str) -> TempDir {
    let tmp_base = Path::new("/dev/shm");
    if tmp_base.exists() {
        tempfile::Builder::new()
            .tempdir_in(tmp_base)
            .with_context(|| format!("Failed to create temp dir in /dev/shm for {}", label))
            .unwrap_or_else(|_| {
                tempfile::Builder::new()
                    .tempdir()
                    .expect("Failed to create fallback temp dir")
            })
    } else {
        tempfile::Builder::new()
            .tempdir()
            .with_context(|| format!("Failed to create temp dir for {}", label))
            .expect("Failed to create temp dir")
    }
}

/// Shared Alpine rootfs to avoid redundant extraction across tests.
pub static ALPINE: LazyLock<TempDir> = LazyLock::new(|| {
    let tmp = create_temp_dir("Alpine");

    install_alpine_at_root(tmp.path());

    tmp
});

fn install_alpine_under(parent_dir: &Path) -> PathBuf {
    let root_dir_name = format!("alpine-minirootfs-3.23.2-{}", alpine_arch());

    let root_dir = parent_dir.join(root_dir_name);

    fs::create_dir_all(&root_dir).expect("Failed to create colocated alpine dir");

    install_alpine_at_root(&root_dir);

    root_dir
}

fn alpine_arch() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        panic!("Unsupported architecture for locally sourced alpine rootfs");
    }
}

fn install_alpine_at_root(root_dir: &Path) {
    let tar_name = format!("alpine-minirootfs-3.23.2-{}.tar.gz", alpine_arch());

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    let tar_path = manifest_dir.join("tests/assets").join(&tar_name);

    if !tar_path.exists() {
        panic!(
            "Alpine rootfs not found! Expected to find it at: {:?}\n\
             Please ensure the file '{}' exists in tests/assets/.",
            tar_path, tar_name
        );
    }

    let status = Command::new("tar")
        .arg("-xzf")
        .arg(&tar_path)
        .arg("-C")
        .arg(root_dir)
        .status()
        .expect("Failed to execute tar");

    if !status.success() {
        panic!("Failed to extract Alpine rootfs to {:?}", root_dir);
    }
}

/// Extra mount configuration for testing partial virtualization scenarios.
#[derive(Clone)]
pub struct ExtraMount {
    pub host_path: PathBuf,
    pub guest_path: PathBuf,
    pub read_only: bool,
}

/// The Gauntlet provides a managed environment for E2E virtualization tests.
pub struct Gauntlet {
    pub tmp_dir: PathBuf,
    pub lower: PathBuf,
    pub upper: PathBuf,
    pub work: PathBuf,
    pub guest: PathBuf,
    /// Optional extra lower layer (e.g. for Alpine)
    pub base_layer: Option<PathBuf>,
    /// Additional mounts beyond the default /work mount.
    /// Useful for testing partial virtualization scenarios.
    pub extra_mounts: Vec<ExtraMount>,
    /// Path to the mirage test helper binary within the virtualized environment, used to
    /// provoke the calling of hard to reach syscalls so that we can test their virtualization.
    pub test_helper: String,
    // TempDir guard is last in struct to ensure it is dropped last (freeing the directory)
    pub _tmp: TempDir,
}

impl Gauntlet {
    pub fn new() -> Self {
        // Disabled in favor of test_log: add `use test_log::test;` to enable test logging in new test files
        // init_test_logging();

        let tmp = create_temp_dir("Gauntlet");

        let lower = tmp.path().join("lower");
        let upper = tmp.path().join("upper");
        let work = tmp.path().join("work");

        fs::create_dir(&lower).unwrap();
        fs::create_dir(&upper).unwrap();
        fs::create_dir(&work).unwrap();

        // Populate lower with some seed data to verify CoW and layering
        fs::write(lower.join("read_only.txt"), "I am immutable").unwrap();
        fs::write(lower.join("to_be_deleted.txt"), "Goodbye world").unwrap();
        fs::create_dir(lower.join("existing_dir")).unwrap();
        fs::write(lower.join("existing_dir/file.txt"), "deep contents").unwrap();

        Self {
            tmp_dir: tmp.path().to_path_buf(),
            lower,
            upper,
            work,
            guest: PathBuf::from("/work"),
            base_layer: None,
            extra_mounts: Vec::new(),
            test_helper: "/.mirage_testing/bin/mirage_test_helper".to_string(),
            _tmp: tmp,
        }
    }

    pub fn with_alpine() -> Self {
        let mut g = Self::new();
        g.base_layer = Some(ALPINE.path().to_path_buf());
        g
    }

    pub fn with_colocated_alpine() -> Self {
        let mut g = Self::new();
        let alpine_path = install_alpine_under(&g.tmp_dir);
        g.base_layer = Some(alpine_path);
        g
    }

    /// Add an extra mount for testing partial virtualization scenarios.
    /// The host_path will have lower/upper/work created as subdirectories.
    pub fn add_mount(mut self, guest_path: &str) -> Self {
        let host_path = self
            ._tmp
            .path()
            .join(format!("mount_{}", self.extra_mounts.len()));
        let lower = host_path.join("lower");
        let upper = host_path.join("upper");
        let work = host_path.join("work");

        fs::create_dir_all(&lower).unwrap();
        fs::create_dir_all(&upper).unwrap();
        fs::create_dir_all(&work).unwrap();

        self.extra_mounts.push(ExtraMount {
            host_path,
            guest_path: PathBuf::from(guest_path),
            read_only: false,
        });
        self
    }

    /// Add a read-only extra mount.
    pub fn add_read_only_mount(mut self, guest_path: &str) -> Self {
        let host_path = self
            ._tmp
            .path()
            .join(format!("mount_{}", self.extra_mounts.len()));
        let lower = host_path.join("lower");
        // No upper/work needed for RO mount

        fs::create_dir_all(&lower).unwrap();

        self.extra_mounts.push(ExtraMount {
            host_path,
            guest_path: PathBuf::from(guest_path),
            read_only: true,
        });
        self
    }

    /// Check if this Gauntlet is configured as a "root jail" (mounting the root filesystem).
    /// This determines shell semantics: root jail = sh -i (login shell), pass-through = --keep-env (transparent).
    fn is_root_jail(&self) -> bool {
        // The default guest is /work, which is pass-through
        // Check if default guest or any extra mount targets root
        self.guest == PathBuf::from("/")
            || self
                .extra_mounts
                .iter()
                .any(|m| m.guest_path == PathBuf::from("/"))
    }

    pub fn build_mount_args(&self, target: &str) -> Vec<String> {
        let mut args = Vec::new();

        // Base layer (Alpine) if present
        if let Some(base) = &self.base_layer {
            args.push("-b".to_string());
            args.push(format!("{}:{}:ro", base.display(), target));
        }

        // Lower layer: -b <lower>:<target>:ro
        args.push("-b".to_string());
        args.push(format!("{}:{}:ro", self.lower.display(), target));

        // Upper layer: -b <upper>:<target>:rw:<work>
        args.push("-b".to_string());
        args.push(format!(
            "{}:{}:rw:{}",
            self.upper.display(),
            target,
            self.work.display()
        ));

        if target == "/" {
            // System mounts: -s enables /dev, /proc, /sys passthrough
            args.push("-s".to_string());
        }

        // Extra mounts (for partial virtualization testing)
        for mount in &self.extra_mounts {
            let mount_host = &mount.host_path;
            let mount_lower = mount_host.join("lower");
            let mount_upper = mount_host.join("upper");
            let mount_work = mount_host.join("work");
            let mount_target = mount.guest_path.display().to_string();

            // Extra lower
            args.push("-b".to_string());
            args.push(format!("{}:{}:ro", mount_lower.display(), mount_target));

            // Extra upper (only if not read-only)
            if !mount.read_only {
                args.push("-b".to_string());
                args.push(format!(
                    "{}:{}:rw:{}",
                    mount_upper.display(),
                    mount_target,
                    mount_work.display()
                ));
            }
        }

        args
    }

    /// Executes a shell script within the virtualized Mirage environment.
    /// This triggers real syscalls which Mirage must intercept and redirect.
    ///
    /// Shell semantics differ based on whether we're running a "root jail" or "pass-through":
    /// - Root jail (mounting /): use `sh -i` for a fresh login shell environment
    /// - Pass-through (partial mount): use `--keep-env` for transparent command execution
    pub fn run_command(&self, script: &str) -> CommandLineOutput {
        let mirage_bin = env!("CARGO_BIN_EXE_mirage");

        let mut cmd = Command::new(mirage_bin);

        // Add mount args (target is /work)
        let mount_args = self.build_mount_args("/work");
        for arg in mount_args {
            cmd.arg(arg);
        }

        // Mount the mirage test helper binary into the jail so it can be used in tests to provoke hard to reach syscalls.
        // NOTE ON PATH SELECTION (ANDROID/TERMUX COMPATIBILITY):
        // We MUST NOT use standard Linux paths like `/usr/bin/mirage`, `/bin/mirage`, `/etc`, etc.
        // In Termux, the default shell (`sh` / `bash`) automatically intercepts these hardcoded
        // standard paths and rewrites them to the Termux prefix (e.g. `/data/data/.../usr/bin/mirage`)
        // *before* calling execve. Mirage intercepts this translated path, fails to find it in the
        // VFS mounts, and passes it through to the host where it doesn't exist (ENOENT).
        // By using a custom, non-standard root directory (`/.mirage_testing/...`), we bypass Termux's
        // translation hooks completely and keep our test tooling cleanly separated from the `/work` area.
        let test_helper_bin = PathBuf::from(env!("CARGO_BIN_EXE_mirage_test_helper"));
        if !test_helper_bin.exists() {
            panic!(
                "mirage_test_helper binary not found at {}",
                test_helper_bin.display()
            );
        }

        cmd.arg("-b");
        cmd.arg(format!(
            "{}:{}:ro",
            test_helper_bin.display(),
            self.test_helper
        ));

        // Choose shell invocation based on mount type:
        // - Root jail (mounting /): sh -i for login shell semantics
        // - Pass-through: --keep-env for transparent execution
        if self.is_root_jail() {
            // Root jail: use interactive shell to get clean environment
            cmd.arg("/bin/sh");
            cmd.arg("-i");
            cmd.arg("-c");
            cmd.arg(script);
        } else {
            // Pass-through: keep environment for transparent execution
            cmd.arg("--keep-env");
            cmd.arg("/bin/sh");
            cmd.arg("-c");
            cmd.arg(script);
        }

        let output = cmd.output().expect("Failed to run mirage");

        info!("Mirage command execution result: {:?}", output);

        CommandLineOutput {
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            exit_code: output.status.code().unwrap_or(-1),
        }
    }

    pub fn run_test_helper(&self, args: &str) -> CommandLineOutput {
        self.run_command(&format!("{} {}", self.test_helper, args))
    }
}
