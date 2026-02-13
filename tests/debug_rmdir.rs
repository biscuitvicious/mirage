use anyhow::Result;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use tempfile::TempDir;

use mirage::init_test_logging;
use mirage::tracer::bootstrap::Bootstrap;
use mirage::tracer::hypervisor::Hypervisor;
use mirage::tracer::vfs::{MountMode, VFS};

struct Gauntlet {
    _tmp: TempDir,
    pub lower: PathBuf,
    pub upper: PathBuf,
    pub jail: PathBuf,
}

impl Gauntlet {
    fn new() -> Self {
        init_test_logging();
        let tmp = tempfile::tempdir().unwrap();
        let lower = tmp.path().join("lower");
        let upper = tmp.path().join("upper");
        let work = tmp.path().join("work");
        let jail = tmp.path().join("jail");

        fs::create_dir(&lower).unwrap();
        fs::create_dir(&upper).unwrap();
        fs::create_dir(&work).unwrap();
        fs::create_dir(&jail).unwrap();

        // Populate lower with some basics (optional but good for context)
        // We'll just keep it minimal.

        Self {
            _tmp: tmp,
            lower,
            upper,
            jail,
        }
    }

    fn run_command_raw(&mut self, command_line: &str) -> std::process::Output {
        let vfs = {
            let mut vfs = VFS::new();
            // Mount host root for binaries
            vfs.add_mount(PathBuf::from("/"), "/".into(), MountMode::ReadOnly, None);
            vfs.add_mount(
                PathBuf::from("/dev"),
                "/dev".into(),
                MountMode::ReadWrite,
                None,
            );
            vfs.add_mount(
                PathBuf::from("/tmp"),
                "/tmp".into(),
                MountMode::ReadWrite,
                None,
            );

            // Mount test layers at /work
            vfs.add_mount(
                self.lower.clone(),
                "/work".into(),
                MountMode::ReadOnly,
                None,
            );
            vfs.add_mount(
                self.upper.clone(),
                "/work".into(),
                MountMode::ReadWrite,
                None,
            );
            vfs.add_mount(self.jail.clone(), "/work".into(), MountMode::WorkDir, None);
            vfs
        };

        // Parse command line using shell splitting to handle arguments correctly
        let args = vec!["-c".to_string(), command_line.to_string()];

        // We run everything via /bin/sh to mimic Gauntlet behavior
        let shell = "/bin/sh".to_string();

        let bootstrap = Bootstrap::new(vfs, Path::new("/").to_path_buf(), shell, args, false)
            .expect("Failed to initialize bootstrap")
            .dispatch();

        match bootstrap {
            Ok(Bootstrap::Handover(handover)) => {
                let mut hyperv = Hypervisor::new(handover);

                let res = hyperv.run();

                // Mock an Output for the test signature
                std::process::Output {
                    status: std::os::unix::process::ExitStatusExt::from_raw(if res.is_ok() {
                        0
                    } else {
                        1
                    }),
                    stdout: vec![],
                    stderr: vec![],
                }
            }
            Err(e) => panic!("Bootstrap failed: {:?}", e),
            _ => unreachable!("Bootstrap::dispatch returned unexpected state"),
        }
    }
}

fn path_from_program(program: &str) -> PathBuf {
    if program.contains('/') {
        PathBuf::from(program)
    } else {
        // Simple fallback without 'which' crate: assume in /bin or /usr/bin
        let bin_path = PathBuf::from("/bin").join(program);
        if bin_path.exists() {
            bin_path
        } else {
            PathBuf::from("/usr/bin").join(program)
        }
    }
}

#[test]
fn test_debug_unlinkat_interception() {
    let mut gauntlet = Gauntlet::new();

    // 1. Create a directory
    gauntlet.run_command_raw("mkdir -p /work/debug_dir");

    // 2. Create a file in lower layer (simulated by gauntlet helper if possible, or just copy in)
    // Actually Gauntlet provides separate upper/lower access.
    // Create file in lower
    let lower_file = gauntlet.lower.join("debug_dir/file.txt");
    fs::create_dir_all(lower_file.parent().unwrap()).unwrap();
    fs::write(&lower_file, "lower").unwrap();

    // 3. Run command to delete it (creating whiteout in upper)
    gauntlet.run_command_raw("rm /work/debug_dir/file.txt");

    // 4. Now 'debug_dir' contains '.wh.file.txt' in upper layer.
    //    'rmdir' should fail with ENOTEMPTY physically, but succeed virtually.

    // Check if the whiteout exists
    assert!(gauntlet.upper.join("debug_dir/.wh.file.txt").exists());

    println!("Running rmdir...");
    let output = gauntlet.run_command_raw("rmdir /work/debug_dir");

    println!("Output: {:?}", output);
    assert!(output.status.success());

    // Verify virtual removal
    assert!(gauntlet.upper.join(".wh.debug_dir").exists());
}
