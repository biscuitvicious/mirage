use log::debug;
use nix::sys::ptrace;
use nix::unistd::{ForkResult, execve, execvp, fork};
use serial_test::serial;
use std::ffi::CString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use tempfile::TempDir;

// The Mirage source files use `crate::` imports to refer to sibling modules.
// By defining these modules at the root of our integration test and including
// the source files, those imports will resolve correctly within the test crate.
mod types {
    include!("../src/types.rs");
}
mod adapter {
    include!("../src/adapter.rs");
}
mod vfs {
    include!("../src/vfs.rs");
}
mod tracer {
    include!("../src/tracer.rs");
}
mod scratch_area {
    include!("../src/scratch_area.rs");
}
mod runner {
    include!("../src/runner.rs");
}

use runner::Mirage;
use vfs::{MountMode, VFS};

/// The Gauntlet provides a managed environment for E2E virtualization tests.
/// It orchestrates real system binaries (sh, touch, rm, etc.) inside a
/// Mirage-virtualized filesystem stack.
struct Gauntlet {
    _tmp: TempDir,
    pub lower: PathBuf,
    pub upper: PathBuf,
    pub work: PathBuf,
    pub guest: PathBuf,
}

impl Gauntlet {
    fn new() -> Self {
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
        }
    }

    fn extract_alpine(&self, target_dir: &Path) {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let arch = if cfg!(target_arch = "x86_64") {
            "x86_64"
        } else {
            "aarch64"
        };
        let tar_name = format!("alpine-minirootfs-3.23.2-{}.tar.gz", arch);
        let mut tar_path = manifest_dir.join("tests/assets").join(&tar_name);

        if !tar_path.exists() {
            // Fallback to x86_64 if aarch64 not found
            tar_path = manifest_dir.join("tests/assets/alpine-minirootfs-3.23.2-x86_64.tar.gz");
        }

        if !tar_path.exists() {
            panic!("Alpine rootfs not found at {:?}", tar_path);
        }

        let status = Command::new("tar")
            .arg("-xzf")
            .arg(&tar_path)
            .arg("-C")
            .arg(target_dir)
            .status()
            .expect("Failed to execute tar");

        if !status.success() {
            panic!("Failed to extract Alpine rootfs to {:?}", target_dir);
        }
    }

    fn create_vfs(&self, guest_path: Option<PathBuf>) -> VFS {
        let mut vfs = VFS::new();
        let target = guest_path.unwrap_or_else(|| self.guest.clone());

        // Physical anchoring is a core Mirage safety invariant to prevent TOCTOU.
        let l_anchor = Arc::new(fs::File::open(&self.lower).expect("Failed to anchor lower"));
        let u_anchor = Arc::new(fs::File::open(&self.upper).expect("Failed to anchor upper"));
        let w_anchor = Arc::new(fs::File::open(&self.work).expect("Failed to anchor workdir"));

        vfs.add_mount(
            self.lower.clone(),
            target.clone(),
            MountMode::ReadOnly,
            Some(l_anchor),
        );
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
    fn run_command(&self, script: &str, guest_root: bool) {
        let vfs = self.create_vfs(if guest_root {
            Some(PathBuf::from("/"))
        } else {
            None
        });

        match unsafe { fork() }.expect("Fork failed") {
            ForkResult::Child => {
                let _ = env_logger::builder().is_test(true).try_init();
                debug!("[Gauntlet] Child: Executing script: {}", script);
                // Initialize ptrace attachment
                ptrace::traceme().expect("Traceme failed");
                nix::sys::signal::raise(nix::sys::signal::Signal::SIGSTOP).unwrap();

                // Find a shell binary available on the host (Android vs Standard Linux)
                let shell = if Path::new("/system/bin/sh").exists() {
                    CString::new("/system/bin/sh").unwrap()
                } else if Path::new("/bin/sh").exists() {
                    CString::new("/bin/sh").unwrap()
                } else {
                    CString::new("sh").unwrap()
                };

                let c_arg = CString::new("-c").unwrap();
                let c_script = CString::new(script).unwrap();

                // Execute shell. Mirage will intercept all subsequent syscalls.
                debug!("[Gauntlet] Child: Calling execvp on {:?}", shell);
                let _ = execvp(&shell, &[shell.clone(), c_arg, c_script]);
                std::process::exit(1);
            }
            ForkResult::Parent { child } => {
                debug!(
                    "[Gauntlet] Parent: Starting Mirage orchestrator for PID {}",
                    child
                );
                let mut mirage = Mirage::new(child, vfs);
                // The orchestrator runs the process tree to completion.
                // This implicitly tests our new mmap-based memory injection.
                mirage.run().expect("Mirage orchestrator failed");
            }
        }
    }
}

#[test]
#[serial]
fn test_gauntlet_cow_workflow() {
    let _ = env_logger::builder().is_test(true).try_init();
    let gauntlet = Gauntlet::new();

    // 1. Create a new file in the virtual guest root
    gauntlet.run_command("touch /work/created_in_guest.txt", false);
    assert!(
        gauntlet.upper.join("created_in_guest.txt").exists(),
        "New file should persist in upper layer"
    );

    // 2. Modify an existing file from the read-only lower layer (triggers atomic copy-up)
    gauntlet.run_command("echo 'modified content' > /work/read_only.txt", false);
    assert!(
        gauntlet.upper.join("read_only.txt").exists(),
        "Modified file should be copied to upper layer"
    );
    let content = fs::read_to_string(gauntlet.upper.join("read_only.txt")).unwrap();
    assert_eq!(content.trim(), "modified content");

    // Safety check: verify original file in lower layer remains untouched
    assert_eq!(
        fs::read_to_string(gauntlet.lower.join("read_only.txt")).unwrap(),
        "I am immutable"
    );
}

#[test]
#[serial]
fn test_gauntlet_whiteout_semantics() {
    let _ = env_logger::builder().is_test(true).try_init();
    let gauntlet = Gauntlet::new();

    // Delete a file that exists only in the lower layer
    gauntlet.run_command("rm /work/to_be_deleted.txt", false);

    // Result: File should be logically gone, and a whiteout (.wh.) created in upper
    assert!(!gauntlet.upper.join("to_be_deleted.txt").exists());
    assert!(
        gauntlet.upper.join(".wh.to_be_deleted.txt").exists(),
        "Whiteout marker missing in upper layer"
    );

    // Verify that standard tools (like 'ls' or shell tests) no longer see it
    gauntlet.run_command("if [ -f /work/to_be_deleted.txt ]; then exit 1; fi", false);
}

#[test]
#[serial]
fn test_gauntlet_directory_ops() {
    let _ = env_logger::builder().is_test(true).try_init();
    let gauntlet = Gauntlet::new();

    // 1. Create deeply nested directories
    gauntlet.run_command("mkdir -p /work/a/b/c && touch /work/a/b/c/leaf.txt", false);
    assert!(gauntlet.upper.join("a/b/c/leaf.txt").exists());

    // 2. Move an existing directory (triggers rename logic)
    gauntlet.run_command("mv /work/existing_dir /work/renamed_dir", false);
    assert!(
        gauntlet.upper.join(".wh.existing_dir").exists(),
        "Original directory should be whited out"
    );
    assert!(
        gauntlet.upper.join("renamed_dir/file.txt").exists(),
        "Contents should be visible in new location"
    );
}

#[test]
#[serial]
fn test_gauntlet_complex_shell_piping() {
    let _ = env_logger::builder().is_test(true).try_init();
    let gauntlet = Gauntlet::new();

    // Test complex redirection and piping that uses multiple FDs and syscalls
    gauntlet.run_command(
        "echo 'line1' > /work/pipe.txt && cat /work/read_only.txt >> /work/pipe.txt",
        false,
    );

    let content = fs::read_to_string(gauntlet.upper.join("pipe.txt")).unwrap();
    assert!(content.contains("line1"));
    assert!(content.contains("immutable"));
}

#[test]
#[serial]
fn test_gauntlet_symlink_traversal() {
    let _ = env_logger::builder().is_test(true).try_init();
    let gauntlet = Gauntlet::new();

    // Create a relative symlink in the guest pointing to another guest path
    gauntlet.run_command("ln -s read_only.txt /work/link_to_file", false);

    // Verify shell can resolve and read through the link
    gauntlet.run_command("cat /work/link_to_file | grep 'immutable'", false);

    let host_link = gauntlet.upper.join("link_to_file");
    assert!(host_link.is_symlink());
}

#[test]
#[serial]
fn test_gauntlet_alpine_readonly_integrity() {
    let _ = env_logger::builder().is_test(true).try_init();
    let gauntlet = Gauntlet::new();

    // Extract Alpine to lower layer
    gauntlet.extract_alpine(&gauntlet.lower);

    // Verify we can read Alpine's os-release via the guest view
    gauntlet.run_command("grep 'Alpine Linux' /work/etc/os-release", false);

    // Verify that attempting to delete a system file creates a whiteout but doesn't touch lower
    gauntlet.run_command("rm /work/etc/alpine-release", false);
    assert!(gauntlet.upper.join("etc/.wh.alpine-release").exists());
    assert!(gauntlet.lower.join("etc/alpine-release").exists());
}

#[test]
#[serial]
fn test_gauntlet_alpine_overlay_nesting() {
    let _ = env_logger::builder().is_test(true).try_init();
    let gauntlet = Gauntlet::new();

    gauntlet.extract_alpine(&gauntlet.lower);

    // Create a "jail" inside the alpine root to test nested virtualization logic
    gauntlet.run_command(
        "mkdir -p /work/home/mirage/jail && touch /work/home/mirage/jail/anchor",
        false,
    );

    // Verify full path resolution through multi-layered directories
    gauntlet.run_command("ls -la /work/home/mirage/jail/anchor", false);
    assert!(gauntlet.upper.join("home/mirage/jail/anchor").exists());
}

#[test]
#[serial]
fn test_gauntlet_alpine_complex_symlink_chain() {
    let _ = env_logger::builder().is_test(true).try_init();
    let gauntlet = Gauntlet::new();

    gauntlet.extract_alpine(&gauntlet.lower);

    // Alpine rootfs usually has symlinks like /bin/sh -> /bin/busybox
    // Let's create our own chain in the upper layer
    gauntlet.run_command("ln -s /work/etc/os-release /work/os-link", false);
    gauntlet.run_command("ln -s os-link /work/os-link-2", false);

    // Verify cat can follow the chain through the VFS
    gauntlet.run_command("cat /work/os-link-2 | grep 'Alpine'", false);
}

#[test]
#[serial]
fn test_gauntlet_alpine_native_execution() {
    let _ = env_logger::builder().is_test(true).try_init();
    let gauntlet = Gauntlet::new();

    // Extract Alpine to lower layer
    gauntlet.extract_alpine(&gauntlet.lower);

    // Setup: Alpine at /, plus a host folder at /data
    let mut vfs = VFS::new();
    let l_anchor = Arc::new(fs::File::open(&gauntlet.lower).expect("Failed to anchor lower"));
    let u_anchor = Arc::new(fs::File::open(&gauntlet.upper).expect("Failed to anchor upper"));
    let w_anchor = Arc::new(fs::File::open(&gauntlet.work).expect("Failed to anchor workdir"));

    let host_data = gauntlet._tmp.path().join("host_data");
    fs::create_dir(&host_data).unwrap();
    fs::write(host_data.join("secret.txt"), "host-secret").unwrap();
    let d_anchor = Arc::new(fs::File::open(&host_data).expect("Failed to anchor data"));

    vfs.add_mount(
        gauntlet.lower.clone(),
        PathBuf::from("/"),
        MountMode::ReadOnly,
        Some(l_anchor),
    );
    vfs.add_mount(
        gauntlet.upper.clone(),
        PathBuf::from("/"),
        MountMode::ReadWrite,
        Some(u_anchor),
    );
    vfs.add_mount(
        gauntlet.work.clone(),
        PathBuf::from("/"),
        MountMode::WorkDir,
        Some(w_anchor),
    );
    vfs.add_mount(
        host_data.clone(),
        PathBuf::from("/data"),
        MountMode::ReadWrite,
        Some(d_anchor),
    );

    // Test: Run /bin/sh from ALPINE rootfs (not host).
    // Mirage should resolve /bin/sh and its loader within the extracted rootfs.
    let script = "ls /data && cat /data/secret.txt && echo 'pwned' > /data/pwned.txt && mkdir -p /home/test && touch /home/test/done";

    match unsafe { fork() }.expect("Fork failed") {
        ForkResult::Child => {
            ptrace::traceme().expect("Traceme failed");
            nix::sys::signal::raise(nix::sys::signal::Signal::SIGSTOP).unwrap();

            // Native path in jail
            let cmd = CString::new("/bin/sh").unwrap();
            let arg0 = CString::new("sh").unwrap();
            let arg1 = CString::new("-c").unwrap();
            let arg2 = CString::new(script).unwrap();

            let _ = execve(
                &cmd,
                &[arg0, arg1, arg2],
                &[CString::new("PATH=/bin:/usr/bin").unwrap()],
            );
            std::process::exit(1);
        }
        ForkResult::Parent { child } => {
            let mut mirage = Mirage::new(child, vfs);
            mirage.run().expect("Mirage orchestrator failed");
        }
    }

    // Verify side effects
    assert_eq!(
        fs::read_to_string(host_data.join("pwned.txt"))
            .expect("pwned.txt should have been created")
            .trim(),
        "pwned"
    );
    assert!(gauntlet.upper.join("home/test/done").exists());
}
