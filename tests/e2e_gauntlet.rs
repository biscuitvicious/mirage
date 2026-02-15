mod common;

use anyhow::Result;
use common::*;
use serial_test::serial;
use std::fs;

#[test]
#[serial]
fn test_gauntlet_cow_workflow() {
    let gauntlet = Gauntlet::new();

    // 1. Create a new file in the virtual guest root
    let output = gauntlet.run_command("touch /work/created_in_guest.txt", None);
    assert_eq!(output.exit_code, 0);
    assert!(
        gauntlet.upper.join("created_in_guest.txt").exists(),
        "New file should persist in upper layer"
    );

    // 2. Modify an existing file from the read-only lower layer (triggers atomic copy-up)
    let output = gauntlet.run_command("echo 'modified content' > /work/read_only.txt", None);
    assert_eq!(output.exit_code, 0);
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
    let gauntlet = Gauntlet::new();

    // 1. Delete a file that exists in the lower layer
    let output = gauntlet.run_command("rm /work/to_be_deleted.txt", None);
    assert_eq!(output.exit_code, 0);

    // 2. Verify it is gone from the guest's perspective
    let output = gauntlet.run_command("! ls /work/to_be_deleted.txt", None);
    assert_eq!(output.exit_code, 0);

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
    let gauntlet = Gauntlet::new();

    // 1. mkdir in guest
    let output = gauntlet.run_command("mkdir -p /work/new_dir/sub", None);
    assert_eq!(output.exit_code, 0);
    assert!(gauntlet.upper.join("new_dir/sub").exists());

    // 2. touch inside new dir
    let output = gauntlet.run_command("touch /work/new_dir/sub/file.txt", None);
    assert_eq!(output.exit_code, 0);
    assert!(gauntlet.upper.join("new_dir/sub/file.txt").exists());

    // 3. Verify nested stat
    let output = gauntlet.run_command("ls /work/new_dir/sub/file.txt", None);
    assert_eq!(output.exit_code, 0);
}

#[test]
#[serial]
fn test_gauntlet_complex_shell_piping() {
    let gauntlet = Gauntlet::new();

    // Challenge the tracer with a fork/pipe/exec chain
    let output = gauntlet.run_command("echo 'hello' | grep 'h' | cat > /work/out.txt", None);
    assert_eq!(output.exit_code, 0);

    let content = fs::read_to_string(gauntlet.upper.join("out.txt")).unwrap();
    assert_eq!(content.trim(), "hello");
}

#[test]
#[serial]
fn test_gauntlet_symlink_traversal() {
    let gauntlet = Gauntlet::new();

    // Create a relative symlink in the guest pointing to another guest path
    let output = gauntlet.run_command("ln -s read_only.txt /work/link_to_file", None);
    assert_eq!(output.exit_code, 0);

    // Verify shell can resolve and read through the link
    let output = gauntlet.run_command("cat /work/link_to_file | grep 'immutable'", None);
    assert_eq!(output.exit_code, 0);

    let host_link = gauntlet.upper.join("link_to_file");
    assert!(host_link.is_symlink());
}

#[test]
#[serial]
fn test_gauntlet_alpine_readonly_integrity() {
    let gauntlet = Gauntlet::with_alpine();

    // Verify we can read Alpine's os-release via the guest view
    let output = gauntlet.run_command("grep 'Alpine Linux' /work/etc/os-release", None);
    assert_eq!(output.exit_code, 0);

    // Verify that attempting to delete a system file creates a whiteout but doesn't touch lower
    let output = gauntlet.run_command("rm /work/etc/alpine-release", None);
    assert_eq!(output.exit_code, 0);
    assert!(gauntlet.upper.join("etc/.wh.alpine-release").exists());
    assert!(gauntlet
        .base_layer
        .as_ref()
        .unwrap()
        .join("etc/alpine-release")
        .exists());
}

#[test]
#[serial]
fn test_gauntlet_alpine_overlay_nesting() {
    let gauntlet = Gauntlet::with_alpine();

    // Create a "jail" inside the alpine root to test nested virtualization logic
    let output = gauntlet.run_command(
        "mkdir -p /work/home/mirage/jail && touch /work/home/mirage/jail/anchor",
        None,
    );
    assert_eq!(output.exit_code, 0);

    // Verify full path resolution through multi-layered directories
    let output = gauntlet.run_command("ls -la /work/home/mirage/jail/anchor", None);
    assert_eq!(output.exit_code, 0);
    assert!(gauntlet.upper.join("home/mirage/jail/anchor").exists());
}

#[test]
#[serial]
fn test_gauntlet_alpine_complex_symlink_chain() {
    let gauntlet = Gauntlet::with_alpine();

    // Alpine rootfs usually has symlinks like /bin/sh -> /bin/busybox
    // Let's create our own chain in the upper layer
    let output = gauntlet.run_command("ln -s /work/etc/os-release /work/os-link", None);
    assert_eq!(output.exit_code, 0);
    let output = gauntlet.run_command("ln -s os-link /work/os-link-2", None);
    assert_eq!(output.exit_code, 0);

    // Verify cat can follow the chain through the VFS
    let output = gauntlet.run_command("cat /work/os-link-2 | grep 'Alpine'", None);
    assert_eq!(output.exit_code, 0);
}

#[test]
#[serial]
fn test_gauntlet_alpine_native_execution() -> Result<()> {
    let gauntlet = Gauntlet::with_alpine();

    let host_data = gauntlet._tmp.path().join("host_data");
    fs::create_dir(&host_data).unwrap();
    fs::write(host_data.join("secret.txt"), "host-secret").unwrap();

    // Build command manually
    let mirage_bin = env!("CARGO_BIN_EXE_mirage");
    let mut cmd = std::process::Command::new(mirage_bin);

    // Add standard mounts at "/"
    let mount_args = gauntlet.build_mount_args("/");
    for arg in mount_args {
        cmd.arg(arg);
    }

    // Add extra mount: /data -> host_data (rw)
    // Syntax: -b <host>:<guest>:rw
    cmd.arg("-b");
    cmd.arg(format!("{}:/data:rw", host_data.display()));

    // Script
    let script = "/bin/ls /data && /bin/cat /data/secret.txt && echo 'pwned' > /data/pwned.txt && /bin/mkdir -p /home/test && /bin/touch /home/test/done";

    cmd.arg("/bin/sh");
    cmd.arg("-c");
    cmd.arg(script);

    let output = cmd.output().expect("Failed to execute mirage");

    if !output.status.success() {
        println!("Stdout: {}", String::from_utf8_lossy(&output.stdout));
        println!("Stderr: {}", String::from_utf8_lossy(&output.stderr));
        panic!("Mirage exited with error code: {:?}", output.status.code());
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

#[test]
#[serial]
fn test_gauntlet_nested_fork_chain() {
    let gauntlet = Gauntlet::new();

    // Nested shell with command substitution and pipes
    let output = gauntlet.run_command(
        "sh -c \"sh -c 'echo nested_fork | cat' | grep nested\"",
        None,
    );
    assert_eq!(output.exit_code, 0);
}

#[test]
#[serial]
fn test_gauntlet_chmod_on_lower_file() {
    let gauntlet = Gauntlet::new();

    let output = gauntlet.run_command("chmod 600 /work/read_only.txt", None);
    assert_eq!(output.exit_code, 0);

    assert!(gauntlet.upper.join("read_only.txt").exists());
}

#[test]
#[serial]
fn test_gauntlet_recursive_rm() {
    let gauntlet = Gauntlet::new();

    // Use absolute paths to bypass CWD issues in nested tools
    let output = gauntlet.run_command("rm /work/existing_dir/file.txt", None);
    assert_eq!(output.exit_code, 0);

    // Test rmdir on directory containing only a whiteout
    // Use rm -r which uses unlinkat with AT_REMOVEDIR
    let output = gauntlet.run_command("rm -r /work/existing_dir", None);
    println!("rm -r stdout: {}", output.stdout);
    println!("rm -r stderr: {}", output.stderr);
    println!("rm -r exit_code: {}", output.exit_code);
    assert_eq!(output.exit_code, 0);

    assert!(gauntlet.upper.join("existing_dir/file.txt").is_file() == false);
    assert!(gauntlet.upper.join(".wh.existing_dir").exists());
}

#[test]
#[serial]
fn test_gauntlet_append_mode() {
    let gauntlet = Gauntlet::new();

    let output = gauntlet.run_command("echo 'append' >> /work/read_only.txt", None);
    assert_eq!(output.exit_code, 0);

    let content = fs::read_to_string(gauntlet.upper.join("read_only.txt")).unwrap();
    assert!(content.contains("I am immutable"));
    assert!(content.contains("append"));
}

#[test]
#[serial]
fn test_gauntlet_whiteout_resurrection() {
    let gauntlet = Gauntlet::new();

    let output = gauntlet.run_command("rm /work/read_only.txt", None);
    assert_eq!(output.exit_code, 0);
    assert!(gauntlet.upper.join(".wh.read_only.txt").exists());

    let output = gauntlet.run_command("echo 'resurrected' > /work/read_only.txt", None);
    assert_eq!(output.exit_code, 0);
    assert!(!gauntlet.upper.join(".wh.read_only.txt").exists());
    assert!(gauntlet.upper.join("read_only.txt").exists());
}

#[test]
#[serial]
fn test_gauntlet_stat_consistency() {
    let gauntlet = Gauntlet::new();

    // Read size from lower
    let output = gauntlet.run_command("test $(stat -c %s /work/read_only.txt) -eq 14", None);
    assert_eq!(output.exit_code, 0);

    // Modify and check new size
    let output = gauntlet.run_command("echo 'new content' > /work/read_only.txt", None);
    assert_eq!(output.exit_code, 0);
    let output = gauntlet.run_command("test $(stat -c %s /work/read_only.txt) -eq 12", None);
    assert_eq!(output.exit_code, 0);
}

#[test]
#[serial]
fn test_gauntlet_deep_nesting() {
    let gauntlet = Gauntlet::new();

    let output = gauntlet.run_command("mkdir -p /work/a/b/c/d/e", None);
    assert_eq!(output.exit_code, 0);
    let output = gauntlet.run_command("touch /work/a/b/c/d/e/anchor", None);
    assert_eq!(output.exit_code, 0);
    let output = gauntlet.run_command("stat -c %n /work/a/b/c/d/e/anchor", None);
    assert_eq!(output.exit_code, 0);

    assert!(gauntlet.upper.join("a/b/c/d/e/anchor").exists());
}

#[test]
#[serial]
fn test_gauntlet_batch_operations() {
    let gauntlet = Gauntlet::new();

    let script = "for i in $(seq 1 20); do touch /work/file_$i.txt; done";
    let output = gauntlet.run_command(script, None);
    assert_eq!(output.exit_code, 0);

    for i in 1..=20 {
        assert!(gauntlet.upper.join(format!("file_{}.txt", i)).exists());
    }

    let script = "for i in $(seq 1 10); do echo \"mutation_$i\" > /work/file_$i.txt; done";
    let output = gauntlet.run_command(script, None);
    assert_eq!(output.exit_code, 0);

    for i in 1..=10 {
        let content = fs::read_to_string(gauntlet.upper.join(format!("file_{}.txt", i))).unwrap();
        assert_eq!(content.trim(), format!("mutation_{}", i));
    }
}

#[test]
#[serial]
fn test_gauntlet_command_substitution() {
    let gauntlet = Gauntlet::new();

    let output = gauntlet.run_command("echo $(echo hello | tr a-z A-Z) > /work/caps.txt", None);
    assert_eq!(output.exit_code, 0);

    let content = fs::read_to_string(gauntlet.upper.join("caps.txt")).unwrap();
    assert_eq!(content.trim(), "HELLO");
}

#[test]
#[serial]
fn test_gauntlet_cross_layer_symlink() {
    let gauntlet = Gauntlet::new();

    let output = gauntlet.run_command("ln -s /work/read_only.txt /work/link", None);
    assert_eq!(output.exit_code, 0);
    let output = gauntlet.run_command("grep immutable /work/link", None);
    assert_eq!(output.exit_code, 0);

    let target = fs::read_link(gauntlet.upper.join("link")).unwrap();
    assert_eq!(target.to_str().unwrap(), "/work/read_only.txt");
}

#[test]
#[serial]
fn test_gauntlet_rename_between_upper_dirs() {
    let gauntlet = Gauntlet::new();

    let output = gauntlet.run_command("mkdir /work/dir1 /work/dir2", None);
    assert_eq!(output.exit_code, 0);
    let output = gauntlet.run_command("touch /work/dir1/item", None);
    assert_eq!(output.exit_code, 0);
    let output = gauntlet.run_command("mv /work/dir1/item /work/dir2/item_moved", None);
    assert_eq!(output.exit_code, 0);

    assert!(!gauntlet.upper.join("dir1/item").exists());
    assert!(gauntlet.upper.join("dir2/item_moved").exists());
}

#[test]
#[serial]
fn test_gauntlet_env_propagation() {
    let gauntlet = Gauntlet::new();

    let output = gauntlet.run_command(
        "export TEST_VAR=mirage; echo $TEST_VAR > /work/env.txt",
        None,
    );
    assert_eq!(output.exit_code, 0);

    let content = fs::read_to_string(gauntlet.upper.join("env.txt")).unwrap();
    assert_eq!(content.trim(), "mirage");
}

#[test]
#[serial]
fn test_gauntlet_conditional_execution() {
    let gauntlet = Gauntlet::new();

    let output = gauntlet.run_command("true && ! false", None);
    assert_eq!(output.exit_code, 0);

    let output = gauntlet.run_command("false", None);
    assert_ne!(output.exit_code, 0);
}

#[test]
#[serial]
fn test_gauntlet_cwd_priority() -> Result<()> {
    let g = Gauntlet::new();

    // sh does: chdir("/work/existing_dir"), then open("file.txt").
    // Mirage must resolve "file.txt" relative to "/work/existing_dir".
    let script = "cd /work/existing_dir && cat file.txt";
    let output = g.run_command(script, None);
    assert_eq!(output.exit_code, 0);

    Ok(())
}

#[test]
#[serial]
fn test_gauntlet_read_only_enforcement() -> Result<()> {
    let g = Gauntlet::new();

    // 1. Mark a file as read-only in the upper layer (host-side)
    let rw_file = g.upper.join("ro_file.txt");
    fs::write(&rw_file, "original").unwrap();

    let mut perms = fs::metadata(&rw_file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&rw_file, perms).unwrap();

    // 2. Try to write to it from within the jail (guest-side)
    // Shell redirection (>) should fail with EACCES or equivalent
    let output = g.run_command("echo 'fail' > /work/ro_file.txt", None);
    assert_ne!(output.exit_code, 0, "Write to read-only file should fail");

    // 3. Verify content remains unchanged
    let content = fs::read_to_string(&rw_file).unwrap();
    assert_eq!(content, "original");

    Ok(())
}

#[test]
#[serial]
fn test_gauntlet_rmdir_logical_empty() -> Result<()> {
    let gauntlet = Gauntlet::new();

    // 1. Create a dir with a file
    let output = gauntlet.run_command("mkdir /work/logical_empty", None);
    assert_eq!(output.exit_code, 0);
    let output = gauntlet.run_command("touch /work/logical_empty/victim", None);
    assert_eq!(output.exit_code, 0);

    // 2. Delete the file (creates a physical entry in upper)
    let output = gauntlet.run_command("rm /work/logical_empty/victim", None);
    assert_eq!(output.exit_code, 0);

    // 3. rmdir the parent. Physically it contains "victim", but logically it's empty.
    let output = gauntlet.run_command("rmdir /work/logical_empty", None);
    assert_eq!(
        output.exit_code, 0,
        "rmdir should succeed on logically empty directory"
    );

    assert!(!gauntlet.upper.join("logical_empty").exists());

    Ok(())
}
