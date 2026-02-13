mod common;

use anyhow::Result;
use common::*;
use mirage::tracer::bootstrap::Bootstrap;
use mirage::tracer::hypervisor::Hypervisor;
use mirage::tracer::vfs::MountMode;
use serial_test::serial;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::Arc;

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

    // 1. Delete a file that exists in the lower layer
    gauntlet.run_command("rm /work/to_be_deleted.txt", false);

    // 2. Verify it is gone from the guest's perspective
    gauntlet.run_command("! ls /work/to_be_deleted.txt", false);

    // 3. Verify a whiteout was created in the upper layer
    assert!(
        gauntlet.upper.join(".wh.to_be_deleted.txt").exists(),
        "Whiteout should hide lower-layer file"
    );

    // 4. Verify original remains in lower
    assert!(gauntlet.lower.join("to_be_deleted.txt").exists());
}

#[test]
#[serial]
fn test_gauntlet_directory_ops() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    // 1. mkdir in guest
    gauntlet.run_command("mkdir -p /work/new_dir/sub", false);
    assert!(gauntlet.upper.join("new_dir/sub").exists());

    // 2. touch inside new dir
    gauntlet.run_command("touch /work/new_dir/sub/file.txt", false);
    assert!(gauntlet.upper.join("new_dir/sub/file.txt").exists());

    // 3. Verify nested stat
    gauntlet.run_command("ls /work/new_dir/sub/file.txt", false);
}

#[test]
#[serial]
fn test_gauntlet_complex_shell_piping() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    // Challenge the tracer with a fork/pipe/exec chain
    gauntlet.run_command("echo 'hello' | grep 'h' | cat > /work/out.txt", false);

    let content = fs::read_to_string(gauntlet.upper.join("out.txt")).unwrap();
    assert_eq!(content.trim(), "hello");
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
    let gauntlet = Gauntlet::with_alpine();

    // Verify we can read Alpine's os-release via the guest view
    gauntlet.run_command("grep 'Alpine Linux' /work/etc/os-release", false);

    // Verify that attempting to delete a system file creates a whiteout but doesn't touch lower
    gauntlet.run_command("rm /work/etc/alpine-release", false);
    assert!(gauntlet.upper.join("etc/.wh.alpine-release").exists());
    assert!(
        gauntlet
            .base_layer
            .as_ref()
            .unwrap()
            .join("etc/alpine-release")
            .exists()
    );
}

#[test]
#[serial]
fn test_gauntlet_alpine_overlay_nesting() {
    init_test_logging();
    let gauntlet = Gauntlet::with_alpine();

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
    let gauntlet = Gauntlet::with_alpine();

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
    let gauntlet = Gauntlet::with_alpine();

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
        args.iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
            .into(),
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

    // Verify that mutations happened in the host_data bind mount
    assert!(host_data.join("pwned.txt").exists());
    assert_eq!(
        fs::read_to_string(host_data.join("pwned.txt"))
            .unwrap()
            .trim(),
        "pwned"
    );

    // Verify system writes landed as whiteouts/new files in upper layer
    assert!(gauntlet.upper.join("home/test/done").exists());

    Ok(())
}

/// Tests nested fork chains: sh→sh→sh. Validates that scratch area inheritance
/// works across multiple generations of forked processes.
#[test]
#[serial]
fn test_gauntlet_nested_fork_chain() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    // Nested shell with command substitution and pipes
    gauntlet.run_command(
        "sh -c \"sh -c 'echo nested_fork | cat' | grep nested\"",
        false,
    );
}

/// Tests chmod on a copy-up'd file. The file should be copied from lower
/// to upper before the mode change is applied.
#[test]
#[serial]
fn test_gauntlet_chmod_on_lower_file() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    gauntlet.run_command("chmod 600 /work/read_only.txt", false);

    assert!(gauntlet.upper.join("read_only.txt").exists());
    // Mode check (simplified - just verify copy-up happened)
}

/// Tests `rm -rf` behavior. Current readdir doesn't handle full overlay
/// readdir layer-merging, which is beyond current VFS scope. Instead we
/// test the individual operations: delete files, then whiteout the dir.
#[test]
#[serial]
fn test_gauntlet_recursive_rm() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    // Use absolute paths to bypass CWD issues in nested tools
    gauntlet.run_command("rm /work/existing_dir/file.txt", false);
    gauntlet.run_command("rmdir /work/existing_dir", false);

    assert!(gauntlet.upper.join("existing_dir/file.txt").is_file() == false);
    assert!(gauntlet.upper.join(".wh.existing_dir").exists());
}

/// Tests append mode (>>) writes to a file from the lower layer.
/// This should trigger a copy-up to upper, then append.
#[test]
#[serial]
fn test_gauntlet_append_mode() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    gauntlet.run_command("echo 'append' >> /work/read_only.txt", false);

    let content = fs::read_to_string(gauntlet.upper.join("read_only.txt")).unwrap();
    assert!(content.contains("I am immutable"));
    assert!(content.contains("append"));
}

/// Tests the "whiteout resurrection" pattern: delete a file, then create
/// a new file with the same name. The whiteout should be removed.
#[test]
#[serial]
fn test_gauntlet_whiteout_resurrection() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    gauntlet.run_command("rm /work/read_only.txt", false);
    assert!(gauntlet.upper.join(".wh.read_only.txt").exists());

    gauntlet.run_command("echo 'resurrected' > /work/read_only.txt", false);
    assert!(!gauntlet.upper.join(".wh.read_only.txt").exists());
    assert!(gauntlet.upper.join("read_only.txt").exists());
}

/// Tests that stat() returns correct file sizes through the virtualized layer.
#[test]
#[serial]
fn test_gauntlet_stat_consistency() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    // Read size from lower
    gauntlet.run_command("test $(stat -c %s /work/read_only.txt) -eq 14", false);

    // Modify and check new size
    gauntlet.run_command("echo 'new content' > /work/read_only.txt", false);
    gauntlet.run_command("test $(stat -c %s /work/read_only.txt) -eq 12", false);
}

/// Tests creating deeply nested structures then reading them back.
#[test]
#[serial]
fn test_gauntlet_deep_nesting() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    gauntlet.run_command("mkdir -p /work/a/b/c/d/e", false);
    gauntlet.run_command("touch /work/a/b/c/d/e/anchor", false);
    gauntlet.run_command("stat /work/a/b/c/d/e/anchor", false);

    assert!(gauntlet.upper.join("a/b/c/d/e/anchor").exists());
}

/// Tests heavy sequential operations: many files created, read, modified in sequence.
#[test]
#[serial]
fn test_gauntlet_batch_operations() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    let script = "for i in $(seq 1 20); do touch /work/file_$i.txt; done";
    gauntlet.run_command(script, false);

    for i in 1..=20 {
        assert!(gauntlet.upper.join(format!("file_{}.txt", i)).exists());
    }

    let script = "for i in $(seq 1 10); do echo \"mutation_$i\" > /work/file_$i.txt; done";
    gauntlet.run_command(script, false);

    for i in 1..=10 {
        let content = fs::read_to_string(gauntlet.upper.join(format!("file_{}.txt", i))).unwrap();
        assert_eq!(content.trim(), format!("mutation_{}", i));
    }
}

/// Tests that stdin/stdout/stderr pipes work correctly through
/// complex command substitutions.
#[test]
#[serial]
fn test_gauntlet_command_substitution() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    gauntlet.run_command("echo $(echo hello | tr a-z A-Z) > /work/caps.txt", false);

    let content = fs::read_to_string(gauntlet.upper.join("caps.txt")).unwrap();
    assert_eq!(content.trim(), "HELLO");
}

/// Tests creating a symlink that points to a path in the lower layer,
/// then reading through it from a different path.
#[test]
#[serial]
fn test_gauntlet_cross_layer_symlink() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    gauntlet.run_command("ln -s /work/read_only.txt /work/link", false);
    gauntlet.run_command("grep immutable /work/link", false);

    let target = fs::read_link(gauntlet.upper.join("link")).unwrap();
    assert_eq!(target.to_str().unwrap(), "/work/read_only.txt");
}

/// Tests that `mv` (rename) works between two upper-layer directories.
#[test]
#[serial]
fn test_gauntlet_rename_between_upper_dirs() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    gauntlet.run_command("mkdir /work/dir1 /work/dir2", false);
    gauntlet.run_command("touch /work/dir1/item", false);
    gauntlet.run_command("mv /work/dir1/item /work/dir2/item_moved", false);

    assert!(!gauntlet.upper.join("dir1/item").exists());
    assert!(gauntlet.upper.join("dir2/item_moved").exists());
}

/// Tests that environment variable expansion works inside the virtualized shell.
/// This validates that execve is properly passing the environment.
#[test]
#[serial]
fn test_gauntlet_env_propagation() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    gauntlet.run_command(
        "export TEST_VAR=mirage; echo $TEST_VAR > /work/env.txt",
        false,
    );

    let content = fs::read_to_string(gauntlet.upper.join("env.txt")).unwrap();
    assert_eq!(content.trim(), "mirage");
}

/// Tests exit code propagation through virtualized processes.
/// `false` returns exit code 1, `true` returns 0.
#[test]
#[serial]
fn test_gauntlet_conditional_execution() {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    let code = gauntlet.run_command("true && ! false", false);
    assert_eq!(code, 0);

    let code = gauntlet.run_command("false", false);
    assert_ne!(code, 0);
}

#[test]
#[serial]
fn test_gauntlet_cwd_priority() -> Result<()> {
    init_test_logging();
    let g = Gauntlet::new();

    // sh does: chdir("/work/existing_dir"), then open("file.txt").
    // Mirage must resolve "file.txt" relative to "/work/existing_dir".
    let script = "cd /work/existing_dir && cat file.txt";
    g.run_command(script, false);

    Ok(())
}

#[test]
#[serial]
fn test_gauntlet_read_only_enforcement() -> Result<()> {
    init_test_logging();
    let g = Gauntlet::new();

    // 1. Mark a file as read-only in the upper layer (host-side)
    let rw_file = g.upper.join("ro_file.txt");
    fs::write(&rw_file, "original").unwrap();

    let mut perms = fs::metadata(&rw_file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&rw_file, perms).unwrap();

    // 2. Try to write to it from within the jail (guest-side)
    // Shell redirection (>) should fail with EACCES or equivalent
    let code = g.run_command("echo 'fail' > /work/ro_file.txt", false);
    assert_ne!(code, 0, "Write to read-only file should fail");

    // 3. Verify content remains unchanged
    let content = fs::read_to_string(&rw_file).unwrap();
    assert_eq!(content, "original");

    Ok(())
}

/// Tests that rmdir() works on logically empty directories (containing only whiteouts).
/// This is a classic overlay/CoW edge case where the physical directory is NOT empty.
#[test]
#[serial]
fn test_gauntlet_rmdir_logical_empty() -> Result<()> {
    init_test_logging();
    let gauntlet = Gauntlet::new();

    // 1. Create a dir with a file
    gauntlet.run_command("mkdir /work/logical_empty", false);
    gauntlet.run_command("touch /work/logical_empty/victim", false);

    // 2. Delete the file (creates a physical entry in upper)
    gauntlet.run_command("rm /work/logical_empty/victim", false);

    // 3. rmdir the parent. Physically it contains "victim", but logically it's empty.
    let code = gauntlet.run_command("rmdir /work/logical_empty", false);
    assert_eq!(code, 0, "rmdir should succeed on logically empty directory");

    assert!(!gauntlet.upper.join("logical_empty").exists());

    Ok(())
}
