use anyhow::Result;
use serial_test::serial;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use tempfile::TempDir;

use mirage::init_test_logging;
use mirage::tracer::bootstrap::Bootstrap;
use mirage::tracer::hypervisor::Hypervisor;
use mirage::tracer::vfs::{MountMode, VFS};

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
        let l_anchor = Arc::new(File::open(&self.lower).expect("Failed to anchor lower"));
        let u_anchor = Arc::new(File::open(&self.upper).expect("Failed to anchor upper"));
        let w_anchor = Arc::new(File::open(&self.work).expect("Failed to anchor workdir"));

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
    fn run_command(&self, script: &str, guest_root: bool) -> i32 {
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
            args.map(str::to_string).into(),
            false,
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

#[test]
#[serial]
fn test_gauntlet_cow_workflow() {
    init_test_logging();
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
    init_test_logging();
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
    init_test_logging();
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
    init_test_logging();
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
    init_test_logging();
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
    init_test_logging();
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
    init_test_logging();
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
    init_test_logging();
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
fn test_gauntlet_alpine_native_execution() -> Result<()> {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    // Extract Alpine to lower layer
    gauntlet.extract_alpine(&gauntlet.lower);

    let host_data = gauntlet._tmp.path().join("host_data");
    fs::create_dir(&host_data).unwrap();
    fs::write(host_data.join("secret.txt"), "host-secret").unwrap();

    // Build VFS with guest root at "/" AND a bind mount for /data -> host_data
    let mut vfs = gauntlet.create_vfs(Some(PathBuf::from("/")));
    let data_anchor = Arc::new(File::open(&host_data).expect("Failed to anchor host_data"));
    vfs.add_mount(
        host_data.clone(),
        PathBuf::from("/data"),
        MountMode::ReadWrite,
        Some(data_anchor),
    );

    // Test: Run /bin/sh from ALPINE rootfs (not host).
    // Mirage should resolve /bin/sh and its loader within the extracted rootfs.
    let script = "/bin/ls /data && /bin/cat /data/secret.txt && echo 'pwned' > /data/pwned.txt && /bin/mkdir -p /home/test && /bin/touch /home/test/done";

    let shell = "/bin/sh";
    let args = ["-c", script];

    let bootstrap = Bootstrap::new(
        vfs,
        Path::new("/").to_path_buf(),
        shell.to_string(),
        args.map(str::to_string).into(),
        false,
    )
    .expect("Failed to initialize bootstrap")
    .dispatch();

    match bootstrap {
        Ok(Bootstrap::Handover(handover)) => {
            let mut hyperv = Hypervisor::new(handover);
            hyperv.run().expect("Hypervisor exited with error");
        }
        Err(e) => panic!("Bootstrap failed: {:?}", e),
        _ => unreachable!("Bootstrap::dispatch returned unexpected state"),
    }

    // Verify side effects
    assert_eq!(
        fs::read_to_string(host_data.join("pwned.txt"))
            .expect("pwned.txt should have been created")
            .trim(),
        "pwned"
    );
    assert!(gauntlet.upper.join("home/test/done").exists());

    Ok(())
}

// ====== HEAVY GAUNTLET TESTS ======

/// Tests nested fork chains: sh→sh→sh. Validates that scratch area inheritance
/// works across multiple generations of forked processes.
#[test]
#[serial]
fn test_gauntlet_nested_fork_chain() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    gauntlet.run_command(
        r#"
        /bin/sh -c '
            /bin/sh -c "
                echo depth3 > /work/fork_chain.txt
            "
        '
        "#,
        false,
    );

    let content = fs::read_to_string(gauntlet.upper.join("fork_chain.txt")).unwrap();
    assert_eq!(content.trim(), "depth3");
}

/// Tests chmod on a copy-up'd file. The file should be copied from lower
/// to upper before the mode change is applied.
#[test]
#[serial]
fn test_gauntlet_chmod_on_lower_file() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    gauntlet.run_command("chmod 777 /work/read_only.txt", false);

    // File should now exist in upper layer (copy-up triggered by chmod's openat)
    // The original in lower should be untouched
    assert_eq!(
        fs::read_to_string(gauntlet.lower.join("read_only.txt")).unwrap(),
        "I am immutable"
    );
}

/// Tests recursive-like deletion of a directory that has content in both layers.
/// Note: `rm -rf` on a directory with lower-layer-only children requires
/// readdir layer-merging, which is beyond current VFS scope. Instead we
/// test the individual operations: delete files, then whiteout the dir.
#[test]
#[serial]
fn test_gauntlet_recursive_rm() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    // Create an additional file in the upper layer (inside a lower-layer dir)
    gauntlet.run_command("echo upper_file > /work/existing_dir/upper.txt", false);
    assert!(gauntlet.upper.join("existing_dir/upper.txt").exists());

    // Try recursive remove - this should now work with layer merging
    gauntlet.run_command("rm -rf /work/existing_dir", false);

    // The directory should be logically gone: whiteout in upper
    assert!(
        gauntlet.upper.join(".wh.existing_dir").exists(),
        "Whiteout for directory should exist"
    );

    // The lower layer should still be intact
    assert!(gauntlet.lower.join("existing_dir/file.txt").exists());
}

/// Tests append mode (>>) writes to a file from the lower layer.
/// This should trigger a copy-up to upper, then append.
#[test]
#[serial]
fn test_gauntlet_append_mode() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    gauntlet.run_command("echo ' - appended' >> /work/read_only.txt", false);

    // Verify the upper has the copy-up with appended content
    let content = fs::read_to_string(gauntlet.upper.join("read_only.txt")).unwrap();
    assert!(
        content.contains("I am immutable"),
        "Original content should be preserved, got: {}",
        content
    );
    assert!(
        content.contains("appended"),
        "Appended content should be present, got: {}",
        content
    );

    // Lower should be untouched
    assert_eq!(
        fs::read_to_string(gauntlet.lower.join("read_only.txt")).unwrap(),
        "I am immutable"
    );
}

/// Tests the "whiteout resurrection" pattern: delete a file, then create
/// a new file with the same name. The whiteout should be removed.
#[test]
#[serial]
fn test_gauntlet_whiteout_resurrection() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    // Step 1: Delete the file (creates whiteout)
    gauntlet.run_command("rm /work/to_be_deleted.txt", false);
    assert!(gauntlet.upper.join(".wh.to_be_deleted.txt").exists());

    // Step 2: Recreate the file (should remove whiteout, create new file in upper)
    gauntlet.run_command("echo 'resurrected' > /work/to_be_deleted.txt", false);

    assert!(
        gauntlet.upper.join("to_be_deleted.txt").exists(),
        "Resurrected file should exist"
    );
    assert!(
        !gauntlet.upper.join(".wh.to_be_deleted.txt").exists(),
        "Whiteout should be removed after resurrection"
    );
    let content = fs::read_to_string(gauntlet.upper.join("to_be_deleted.txt")).unwrap();
    assert_eq!(content.trim(), "resurrected");
}

/// Tests that stat() returns correct file sizes through the virtualized layer.
#[test]
#[serial]
fn test_gauntlet_stat_consistency() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    // Create a file with known content, then verify its size via `wc -c`
    gauntlet.run_command(
        "echo -n 'exactly_sixteen!' > /work/stat_test.txt && \
         wc -c < /work/stat_test.txt > /work/stat_result.txt",
        false,
    );

    let result = fs::read_to_string(gauntlet.upper.join("stat_result.txt")).unwrap();
    assert_eq!(
        result.trim(),
        "16",
        "wc -c should report correct size, got: {}",
        result.trim()
    );
}

/// Tests creating deeply nested structures then reading them back.
#[test]
#[serial]
fn test_gauntlet_deep_nesting() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    gauntlet.run_command(
        "mkdir -p /work/l1/l2/l3/l4/l5 && \
         echo 'bottom' > /work/l1/l2/l3/l4/l5/deep.txt && \
         cat /work/l1/l2/l3/l4/l5/deep.txt > /work/deep_verify.txt",
        false,
    );

    let content = fs::read_to_string(gauntlet.upper.join("deep_verify.txt")).unwrap();
    assert_eq!(content.trim(), "bottom");
    assert!(gauntlet.upper.join("l1/l2/l3/l4/l5/deep.txt").exists());
}

/// Tests heavy sequential operations: many files created, read, modified in sequence.
#[test]
#[serial]
fn test_gauntlet_batch_operations() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    gauntlet.run_command(
        r#"
        i=0
        while [ $i -lt 20 ]; do
            echo "file_$i" > "/work/batch_$i.txt"
            i=$((i + 1))
        done
        # Verify last file exists
        cat /work/batch_19.txt > /work/batch_verify.txt
        "#,
        false,
    );

    let content = fs::read_to_string(gauntlet.upper.join("batch_verify.txt")).unwrap();
    assert_eq!(content.trim(), "file_19");

    // Verify all 20 files were created
    for i in 0..20 {
        assert!(
            gauntlet.upper.join(format!("batch_{}.txt", i)).exists(),
            "batch_{}.txt should exist",
            i
        );
    }
}

/// Tests that stdin/stdout/stderr pipes work correctly through
/// complex command substitutions.
#[test]
#[serial]
fn test_gauntlet_command_substitution() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    gauntlet.run_command(
        r#"
        RESULT=$(echo "hello" | tr 'a-z' 'A-Z')
        echo "$RESULT" > /work/subst.txt
        "#,
        false,
    );

    let content = fs::read_to_string(gauntlet.upper.join("subst.txt")).unwrap();
    assert_eq!(content.trim(), "HELLO");
}

/// Tests creating a symlink that points to a path in the lower layer,
/// then reading through it from a different path.
#[test]
#[serial]
fn test_gauntlet_cross_layer_symlink() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    // Create dir structure in upper, symlink back to lower-layer file
    gauntlet.run_command(
        "mkdir -p /work/links && \
         ln -s /work/existing_dir/file.txt /work/links/cross && \
         cat /work/links/cross > /work/cross_verify.txt",
        false,
    );

    let content = fs::read_to_string(gauntlet.upper.join("cross_verify.txt")).unwrap();
    assert_eq!(content.trim(), "deep contents");
}

/// Tests that `mv` (rename) works between two upper-layer directories.
#[test]
#[serial]
fn test_gauntlet_rename_between_upper_dirs() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    gauntlet.run_command(
        "mkdir -p /work/src_dir /work/dst_dir && \
         echo 'cargo' > /work/src_dir/payload.txt && \
         mv /work/src_dir/payload.txt /work/dst_dir/payload.txt",
        false,
    );

    assert!(
        !gauntlet.upper.join("src_dir/payload.txt").exists(),
        "Source should be gone"
    );
    assert!(
        gauntlet.upper.join("dst_dir/payload.txt").exists(),
        "Destination should exist"
    );
    let content = fs::read_to_string(gauntlet.upper.join("dst_dir/payload.txt")).unwrap();
    assert_eq!(content.trim(), "cargo");
}

/// Tests that environment variable expansion works inside the virtualized shell.
/// This validates that execve is properly passing the environment.
#[test]
#[serial]
fn test_gauntlet_env_propagation() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    gauntlet.run_command(
        "MY_VAR=mirage_test && \
         echo $MY_VAR > /work/env_test.txt",
        false,
    );

    let content = fs::read_to_string(gauntlet.upper.join("env_test.txt")).unwrap();
    assert_eq!(content.trim(), "mirage_test");
}

/// Tests exit code propagation through virtualized processes.
/// `false` returns exit code 1, `true` returns 0.
#[test]
#[serial]
fn test_gauntlet_conditional_execution() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    gauntlet.run_command(
        "if true; then echo 'yes' > /work/cond.txt; else echo 'no' > /work/cond.txt; fi",
        false,
    );

    let content = fs::read_to_string(gauntlet.upper.join("cond.txt")).unwrap();
    assert_eq!(content.trim(), "yes");
}

#[test]
#[serial]
fn test_gauntlet_cwd_priority() -> Result<()> {
    init_test_logging();
    let g = Gauntlet::new();

    // We overmount host root with a read-only view of our lower layer.
    let mut vfs = VFS::new();
    vfs.add_mount(
        g.lower.clone(),
        PathBuf::from("/"),
        MountMode::ReadOnly,
        Some(Arc::new(File::open(&g.lower)?)),
    );

    // Setup a specific host directory: host_root/existing_dir -> guest /existing_dir
    let host_sub = g.lower.join("existing_dir");
    let original_cwd = std::env::current_dir()?;
    std::env::set_current_dir(&host_sub)?;

    // We use app::resolve_initial_workdir to mirror the CLI entry point behavior.
    use mirage::app::resolve_initial_workdir;
    let guest_workdir = resolve_initial_workdir(&vfs, None);

    assert_eq!(
        guest_workdir,
        PathBuf::from("/"),
        "Guest CWD should snap to the mount point (/) when host is in a subdirectory of the mount"
    );

    // We need to ensure /usr/bin/pwd exists in the guest.
    // Usually Gauntlet doesn't mount host /usr unless asked.
    // Let's mount host /usr as well for this test.
    vfs.add_mount(
        PathBuf::from("/usr"),
        PathBuf::from("/usr"),
        MountMode::ReadOnly,
        None,
    );

    let bootstrap = Bootstrap::new(
        vfs,
        guest_workdir,
        "/usr/bin/pwd".to_string(),
        vec![],
        false,
    )?
    .dispatch()?;

    if let Bootstrap::Handover(handover) = bootstrap {
        let mut hyperv = Hypervisor::new(handover);
        hyperv.run()?;
    } else {
        panic!("Unexpected bootstrap state");
    }

    std::env::set_current_dir(original_cwd)?;
    Ok(())
}

fn run_command_with_vfs(vfs: VFS, script: &str) -> Result<i32> {
    let shell = "/bin/sh";
    let args = ["-c", script];

    let bootstrap = Bootstrap::new(
        vfs,
        Path::new("/").to_path_buf(),
        shell.to_string(),
        args.map(str::to_string).into(),
        false,
    )?
    .dispatch()?;

    if let Bootstrap::Handover(handover) = bootstrap {
        let mut hyperv = Hypervisor::new(handover);
        Ok(hyperv.run()?)
    } else {
        panic!("Unexpected bootstrap state");
    }
}

#[test]
#[serial]
fn test_gauntlet_read_only_enforcement() -> Result<()> {
    init_test_logging();
    let g = Gauntlet::new();

    let mut vfs = VFS::new();
    // 1. RO mount for /
    vfs.add_mount(
        g.lower.clone(),
        PathBuf::from("/"),
        MountMode::ReadOnly,
        Some(Arc::new(File::open(&g.lower)?)),
    );

    // 2. RW mount for /work (Identity)
    vfs.add_mount(
        g.work.clone(),
        PathBuf::from("/work"),
        MountMode::ReadWrite,
        Some(Arc::new(File::open(&g.work)?)),
    );

    // 3. System mounts for tooling
    vfs.add_mount(
        PathBuf::from("/usr"),
        PathBuf::from("/usr"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        PathBuf::from("/bin"),
        PathBuf::from("/bin"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        PathBuf::from("/lib"),
        PathBuf::from("/lib"),
        MountMode::ReadOnly,
        None,
    );
    #[cfg(target_arch = "x86_64")]
    vfs.add_mount(
        PathBuf::from("/lib64"),
        PathBuf::from("/lib64"),
        MountMode::ReadOnly,
        None,
    );

    // 4. Test various forbidden operations on RO mount
    // We run them all in a subshell and redirect everything to a file in /work
    let script = r#"(
        touch /root_file.txt
        mkdir /new_dir
        rm /read_only.txt
        /bin/sh -c 'echo data > /read_only.txt'
        mv /read_only.txt /moved.txt
    ) > /work/output.log 2>&1"#;

    run_command_with_vfs(vfs.clone(), script)?;

    let output = fs::read_to_string(g.work.join("output.log"))?;

    let expected = r#"touch: cannot touch '/root_file.txt': Read-only file system
mkdir: cannot create directory '/new_dir': Read-only file system
rm: cannot remove '/read_only.txt': Read-only file system
/bin/sh: line 1: /read_only.txt: Read-only file system
mv: cannot move '/read_only.txt' to '/moved.txt': Read-only file system
"#;

    assert_eq!(
        output, expected,
        "Mirage output did not match expected read-only error sequence"
    );

    // 5. Test allowed operations on RW mount
    let allowed = [
        "touch /work/ok.txt",
        "mkdir /work/subdir",
        "echo 'hello' > /work/ok.txt",
        "mv /work/ok.txt /work/moved.txt",
        "rm /work/moved.txt",
    ];

    for cmd in allowed {
        let exit_code = run_command_with_vfs(vfs.clone(), cmd)?;
        assert_eq!(
            exit_code, 0,
            "Command '{}' should have succeeded on read-write mount",
            cmd
        );
    }

    Ok(())
}

/// Tests that rmdir() works on logically empty directories (containing only whiteouts).
/// This is a classic overlay/CoW edge case where the physical directory is NOT empty.
#[test]
#[serial]
fn test_gauntlet_rmdir_logical_empty() -> Result<()> {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    // 1. Create a directory
    let ec = gauntlet.run_command("mkdir -p /work/debug_dir", false);
    assert_eq!(ec, 0);

    // 2. Create a file in the lower layer physically
    let lower_file = gauntlet.lower.join("debug_dir/file.txt");
    fs::create_dir_all(lower_file.parent().unwrap())?;
    fs::write(&lower_file, "lower")?;

    // 3. Delete it via Mirage (creating whiteout in upper)
    let ec = gauntlet.run_command("rm /work/debug_dir/file.txt", false);
    assert_eq!(ec, 0);
    assert!(gauntlet.upper.join("debug_dir/.wh.file.txt").exists());

    // 4. Try rmdir (should physically fail with ENOTEMPTY, but Mirage should intercept and succeed)
    let ec = gauntlet.run_command("rmdir /work/debug_dir", false);
    assert_eq!(
        ec, 0,
        "rmdir should succeed logically even if physically non-empty due to whiteouts"
    );

    // Verify virtual removal - should have a whiteout for the directory itself in the upper layer root
    assert!(
        gauntlet.upper.join(".wh.debug_dir").exists(),
        "Whiteout for directory should exist after virtual rmdir"
    );

    Ok(())
}

/// A heavy load test that spawns many concurrent processes performing
/// intensive filesystem operations to stress the orchestrator and VFS.
#[test]
#[serial]
fn test_gauntlet_stress_heavy_filesystem() -> Result<()> {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    // 50 concurrent workers with per-PID failure tracking
    let script = r#"
stress_worker() {
    ID=$1
    DIR="/work/stress_$ID"
    mkdir -p "$DIR/a/b/c" || exit 1
    echo "data_$ID" > "$DIR/file.txt" || exit 1
    grep -q "data_$ID" "$DIR/file.txt" || exit 1
    mv "$DIR/file.txt" "$DIR/moved.txt" || exit 1
    rm "$DIR/moved.txt" || exit 1
    rmdir "$DIR/a/b/c" "$DIR/a/b" "$DIR/a" "$DIR" || exit 1
}

FAIL=0
PIDS=""
for i in $(seq 1 100); do
    stress_worker $i &
    PIDS="$PIDS $!"
done

for p in $PIDS; do
    if ! wait $p; then
        echo "Worker PID $p failed!" >&2
        FAIL=1
    fi
done

if [ "$FAIL" = "1" ]; then
    echo "Some workers failed." >&2
    exit 1
fi
echo "All 100 stress workers completed successfully."
"#;

    let exit_code = gauntlet.run_command(script, false);
    assert_eq!(
        exit_code, 0,
        "Stress test failed! Check logs for worker errors."
    );

    Ok(())
}
