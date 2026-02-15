#![allow(dead_code)]
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::LazyLock;
use tempfile::TempDir;

pub use mirage::init_test_logging;
use mirage::tracer::bootstrap::Bootstrap;
use mirage::tracer::hypervisor::Hypervisor;
use mirage::tracer::vfs::{MountMode, VFS};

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

    pub fn create_vfs(&self, guest_path: Option<PathBuf>) -> VFS {
        let mut vfs = VFS::new();
        let target = guest_path.unwrap_or_else(|| self.guest.clone());

        // Physical anchoring is a core Mirage safety invariant to prevent TOCTOU.
        let l_anchor = Arc::new(File::open(&self.lower).expect("Failed to anchor lower"));
        let u_anchor = Arc::new(File::open(&self.upper).expect("Failed to anchor upper"));
        let w_anchor = Arc::new(File::open(&self.work).expect("Failed to anchor workdir"));

        vfs.add_mount(
            self.lower.clone(),
            target.clone(),
            MountMode::ReadOnly,
            Some(l_anchor),
        );

        if let Some(base) = &self.base_layer {
            let b_anchor = Arc::new(File::open(base).expect("Failed to anchor base layer"));
            vfs.add_mount(
                base.clone(),
                target.clone(),
                MountMode::ReadOnly,
                Some(b_anchor),
            );
        }

        vfs.add_mount(
            self.upper.clone(),
            target.clone(),
            MountMode::ReadWrite,
            Some(u_anchor),
        );
        vfs.add_mount(
            self.work.clone(),
            target.clone(),
            MountMode::WorkDir,
            Some(w_anchor),
        );

        vfs
    }

    /// Executes a shell script within the virtualized Mirage environment.
    /// This triggers real syscalls which Mirage must intercept and redirect.
    pub fn run_command(&self, script: &str, guest_root: bool) -> i32 {
        let vfs = self.create_vfs(if guest_root {
            Some(PathBuf::from("/"))
        } else {
            None
        });

        let shell = "/bin/sh";
        let args = ["-c", script];

        let bootstrap = Bootstrap::new(
            vfs,
            Path::new("/").to_path_buf(),
            shell.to_string(),
            args.iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
                .into(),
            false,
            true,
        )
        .expect("Failed to initialize bootstrap")
        .dispatch();

        match bootstrap {
            Ok(Bootstrap::Handover(handover)) => {
                let mut hyperv = Hypervisor::new(handover);
                hyperv.run().expect("Hypervisor exited with error")
            }
            Err(e) => panic!("Bootstrap failed: {:?}", e),
            _ => unreachable!("Bootstrap::dispatch returned unexpected state"),
        }
    }
}
