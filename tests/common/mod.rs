#![allow(dead_code)]
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::LazyLock;
use tempfile::TempDir;

pub use mirage::init_test_logging;

pub struct CommandLineOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

/// Shared Alpine rootfs to avoid redundant extraction across tests.
pub static ALPINE_ROOTFS: LazyLock<TempDir> = LazyLock::new(|| {
    let tmp = TempDir::new().expect("Failed to create temp dir for Alpine");
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let arch = if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else {
        "aarch64"
    };
    let tar_name = format!("alpine-minirootfs-3.23.2-{}.tar.gz", arch);
    let mut tar_path = manifest_dir.join("tests/assets").join(&tar_name);

    if !tar_path.exists() {
        tar_path = manifest_dir.join("tests/assets/alpine-minirootfs-3.23.2-x86_64.tar.gz");
    }

    if !tar_path.exists() {
        panic!("Alpine rootfs not found at {:?}", tar_path);
    }

    let status = Command::new("tar")
        .arg("-xzf")
        .arg(&tar_path)
        .arg("-C")
        .arg(tmp.path())
        .status()
        .expect("Failed to execute tar");

    if !status.success() {
        panic!("Failed to extract Alpine rootfs to {:?}", tmp.path());
    }

    tmp
});

/// The Gauntlet provides a managed environment for E2E virtualization tests.
pub struct Gauntlet {
    pub _tmp: TempDir,
    pub lower: PathBuf,
    pub upper: PathBuf,
    pub work: PathBuf,
    pub guest: PathBuf,
    /// Optional extra lower layer (e.g. for Alpine)
    pub base_layer: Option<PathBuf>,
}

impl Gauntlet {
    pub fn new() -> Self {
        init_test_logging();
        let tmp = TempDir::new().expect("Failed to create temp dir");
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
            _tmp: tmp,
            lower,
            upper,
            work,
            guest: PathBuf::from("/work"),
            base_layer: None,
        }
    }

    pub fn with_alpine() -> Self {
        let mut g = Self::new();
        g.base_layer = Some(ALPINE_ROOTFS.path().to_path_buf());
        g
    }

    pub fn build_mount_args(&self, target: &str) -> Vec<String> {
        let mut args = Vec::new();

        // Lower layer: -b <lower>:<target>:ro
        args.push("-b".to_string());
        args.push(format!("{}:{}:ro", self.lower.display(), target));

        // Base layer (Alpine) if present
        if let Some(base) = &self.base_layer {
            args.push("-b".to_string());
            args.push(format!("{}:{}:ro", base.display(), target));
        }

        // Upper layer: -b <upper>:<target>:rw:<work>
        args.push("-b".to_string());
        args.push(format!(
            "{}:{}:rw:{}",
            self.upper.display(),
            target,
            self.work.display()
        ));

        // Workdir: -b <work>:<target>:wk
        args.push("-b".to_string());
        args.push(format!("{}:{}:wk", self.work.display(), target));

        // System mounts: -s enables /dev, /proc, /sys passthrough
        args.push("-s".to_string());

        args
    }

    /// Executes a shell script within the virtualized Mirage environment.
    /// This triggers real syscalls which Mirage must intercept and redirect.
    pub fn run_command(&self, script: &str, guest_workdir: Option<&str>) -> CommandLineOutput {
        let mirage_bin = env!("CARGO_BIN_EXE_mirage");

        let mut cmd = Command::new(mirage_bin);

        // Add mount args (target is /work)
        let mount_args = self.build_mount_args("/work");
        for arg in mount_args {
            cmd.arg(arg);
        }

        // Add guest workdir if specified
        if let Some(wd) = guest_workdir {
            cmd.arg("-w");
            cmd.arg(wd);
        }

        // Add shell command
        cmd.arg("/bin/sh");
        cmd.arg("-c");
        cmd.arg(script);

        let output = cmd.output().expect("Failed to execute mirage");

        CommandLineOutput {
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            exit_code: output.status.code().unwrap_or(-1),
        }
    }
}
