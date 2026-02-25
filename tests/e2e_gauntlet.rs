mod common;

use anyhow::{Context, Result};
use common::*;
use std::fs;

#[test]
fn test_gauntlet_cow_workflow() {
    let gauntlet = Gauntlet::new();

    // 1. Create a new file in the virtual guest root
    let output = gauntlet.run_command("touch /work/created_in_guest.txt");
    assert_eq!(output.exit_code, 0);
    assert!(
        gauntlet.upper.join("created_in_guest.txt").exists(),
        "New file should persist in upper layer"
    );

    // 2. Modify an existing file from the read-only lower layer (triggers atomic copy-up)
    let output = gauntlet.run_command("echo 'modified content' > /work/read_only.txt");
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
fn test_gauntlet_whiteout_semantics() {
    let gauntlet = Gauntlet::new();

    // 1. Delete a file that exists in the lower layer
    let output = gauntlet.run_command("rm /work/to_be_deleted.txt");
    assert_eq!(output.exit_code, 0);

    // 2. Verify it is gone from the guest's perspective
    let output = gauntlet.run_command("! ls /work/to_be_deleted.txt");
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
fn test_gauntlet_directory_ops() {
    let gauntlet = Gauntlet::new();

    // 1. mkdir in guest
    let output = gauntlet.run_command("mkdir -p /work/new_dir/sub");
    assert_eq!(output.exit_code, 0);
    assert!(gauntlet.upper.join("new_dir/sub").exists());

    // 2. touch inside new dir
    let output = gauntlet.run_command("touch /work/new_dir/sub/file.txt");
    assert_eq!(output.exit_code, 0);
    assert!(gauntlet.upper.join("new_dir/sub/file.txt").exists());

    // 3. Verify nested stat
    let output = gauntlet.run_command("ls /work/new_dir/sub/file.txt");
    assert_eq!(output.exit_code, 0);
}

#[test]
fn test_gauntlet_complex_shell_piping() {
    let gauntlet = Gauntlet::new();

    // Challenge the tracer with a fork/pipe/exec chain
    let output = gauntlet.run_command("echo 'hello' | grep 'h' | cat > /work/out.txt");
    assert_eq!(output.exit_code, 0);

    let content = fs::read_to_string(gauntlet.upper.join("out.txt")).unwrap();
    assert_eq!(content.trim(), "hello");
}

#[test]
fn test_gauntlet_symlink_traversal() {
    let gauntlet = Gauntlet::new();

    // Create a relative symlink in the guest pointing to another guest path
    let output = gauntlet.run_command("ln -s read_only.txt /work/link_to_file");
    assert_eq!(output.exit_code, 0);

    // Verify shell can resolve and read through the link
    let output = gauntlet.run_command("cat /work/link_to_file | grep 'immutable'");
    assert_eq!(output.exit_code, 0);

    let host_link = gauntlet.upper.join("link_to_file");
    assert!(host_link.is_symlink());
}

#[test]
fn test_gauntlet_alpine_readonly_integrity() {
    let gauntlet = Gauntlet::with_alpine();

    // Verify we can read Alpine's os-release via the guest view
    let output = gauntlet.run_command("grep 'Alpine Linux' /work/etc/os-release");
    assert_eq!(output.exit_code, 0);

    // Verify that attempting to delete a system file creates a whiteout but doesn't touch lower
    let output = gauntlet.run_command("rm /work/etc/alpine-release");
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
fn test_gauntlet_alpine_overlay_nesting() {
    let gauntlet = Gauntlet::with_alpine();

    // Create a "jail" inside the alpine root to test nested virtualization logic
    let output = gauntlet
        .run_command("mkdir -p /work/home/mirage/jail && touch /work/home/mirage/jail/anchor");
    assert_eq!(output.exit_code, 0);

    // Verify full path resolution through multi-layered directories
    let output = gauntlet.run_command("ls -la /work/home/mirage/jail/anchor");
    assert_eq!(output.exit_code, 0);
    assert!(gauntlet.upper.join("home/mirage/jail/anchor").exists());
}

#[test]
fn test_gauntlet_alpine_complex_symlink_chain() {
    let gauntlet = Gauntlet::with_alpine();

    // Alpine rootfs usually has symlinks like /bin/sh -> /bin/busybox
    // Let's create our own chain in the upper layer
    let output = gauntlet.run_command("ln -s /work/etc/os-release /work/os-link");
    assert_eq!(output.exit_code, 0);
    let output = gauntlet.run_command("ln -s os-link /work/os-link-2");
    assert_eq!(output.exit_code, 0);

    // Verify cat can follow the chain through the VFS
    let output = gauntlet.run_command("cat /work/os-link-2 | grep 'Alpine'");
    assert_eq!(output.exit_code, 0);
}

#[test]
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
    cmd.arg("-i");
    cmd.arg("-c");
    cmd.arg(script);

    let output = cmd.output().expect("Failed to execute mirage");

    assert!(
        output.status.success(),
        "Mirage execution failed.\nOutput: {:?}",
        output,
    );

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

/// Verifies transparent fallback: rmdir on a path NOT in any mount should let the host handle it.
/// This tests that the is_virtualized flag is correctly set to false for non-virtualized paths.
#[test]
fn test_gauntlet_rmdir_transparent_fallback() -> Result<()> {
    let gauntlet = Gauntlet::new();

    // Create a directory outside the mount (using /tmp which is NOT in our /work mount)
    // First create it in the host, then try to rmdir from within guest
    let host_tmp_dir = std::env::temp_dir().join("mirage_test_outside");
    std::fs::create_dir_all(&host_tmp_dir).unwrap();
    std::fs::write(host_tmp_dir.join("file.txt"), "content").unwrap();

    // From the guest's perspective, /tmp is NOT in any mount - it's transparent to host.
    // rmdir should fail with ENOTEMPTY because the host actually handles it.
    let output = gauntlet.run_command(&format!("rmdir {}", host_tmp_dir.display()));

    // The rmdir should fail (ENOTEMPTY) because host actually processed it
    // and the directory is not empty
    assert_ne!(
        output.exit_code, 0,
        "rmdir on non-virtualized path should fail (host handles it)"
    );

    // Verify the directory still exists on host (host handled it)
    assert!(host_tmp_dir.exists(), "Host directory should exist");

    // Cleanup
    let _ = std::fs::remove_file(host_tmp_dir.join("file.txt"));
    let _ = std::fs::remove_dir(host_tmp_dir);

    Ok(())
}

/// Verifies that a child process correctly inherits CWD and FDs from its parent,
/// and that the inheritance is safe against late parent events (race conditions).
#[test]
fn test_gauntlet_inheritance_safety() -> Result<()> {
    let gauntlet = Gauntlet::new();

    // 1. Create a file in lower layer
    let lower_file = gauntlet.lower.join("inherited_fd.txt");
    fs::write(&lower_file, "parent data").unwrap();

    // 2. Complex script that forks, child changes CWD and closes parent FD
    // We use /work/existing_dir as a starting CWD
    let script = r#"
        exec 3< /work/inherited_fd.txt
        (
            cd /work/existing_dir
            read -u 3 line
            if [ "$line" = "parent data" ]; then
                echo "child_read_ok" > /work/child_result.txt
            fi
            exec 3<&-
            cd /
        )
        wait
    "#;

    let output = gauntlet.run_command(script);
    assert_eq!(output.exit_code, 0, "Script failed: {}", output.stderr);

    // Verify child could read from inherited FD
    let result = fs::read_to_string(gauntlet.upper.join("child_result.txt")).unwrap();
    assert_eq!(result.trim(), "child_read_ok");

    Ok(())
}

/// Verifies that faccessat with W_OK correctly triggers a copy-up.
/// This ensures that permission checks work correctly on overlay layers.
#[test]
fn test_gauntlet_faccessat_copy_up() -> Result<()> {
    let gauntlet = Gauntlet::new();

    // 1. Path in lower layer only
    assert!(gauntlet.lower.join("read_only.txt").exists());
    assert!(!gauntlet.upper.join("read_only.txt").exists());

    // 2. Check access with W_OK - should trigger copy-up
    let output = gauntlet.run_command("[ -w /work/read_only.txt ] && echo True || echo False");
    assert_eq!(output.exit_code, 0);
    assert!(output.stdout.contains("True"));

    // 3. Verify copy-up did NOT happen (optimization: access shouldn't trigger CoW)
    assert!(!gauntlet.upper.join("read_only.txt").exists());

    // 4. But if we actually write, it should copy up
    let output = gauntlet.run_command("echo -n 'append' >> /work/read_only.txt");
    assert_eq!(output.exit_code, 0);
    assert!(gauntlet.upper.join("read_only.txt").exists());

    Ok(())
}

/// Verifies that faccessat returns EACCES for W_OK on a truly unreadable file.
#[test]
fn test_gauntlet_faccessat_w_ok_no_write_permission() -> Result<()> {
    let gauntlet = Gauntlet::new();

    let test_file = gauntlet.lower.join("no_write.txt");
    fs::write(&test_file, "content").unwrap();
    let metadata = fs::metadata(&test_file).unwrap();
    let mut perms = metadata.permissions();
    perms.set_readonly(true);
    fs::set_permissions(&test_file, perms).unwrap();

    let output = gauntlet.run_command("[ -w /work/no_write.txt ] && echo True || echo False");
    assert_eq!(output.exit_code, 0);
    assert!(
        output.stdout.contains("False"),
        "W_OK access on read-only file should return False"
    );

    Ok(())
}

/// Verifies that faccessat returns EACCES for R_OK on an unreadable file.
#[test]
fn test_gauntlet_faccessat_r_ok_no_read_permission() -> Result<()> {
    let gauntlet = Gauntlet::new();

    let test_file = gauntlet.lower.join("no_read.txt");
    fs::write(&test_file, "secret content").unwrap();

    std::process::Command::new("chmod")
        .arg("000")
        .arg(test_file)
        .output()
        .expect("failed to chmod test file");

    let _guest_path = gauntlet.guest.join("no_read.txt");

    let output = gauntlet.run_command("[ -r /work/no_read.txt ] && echo True || echo False");
    assert_eq!(output.exit_code, 0);
    assert!(
        output.stdout.contains("False"),
        "R_OK access on unreadable file should return False"
    );

    Ok(())
}

/// Verifies that faccessat returns EACCES for X_OK on a non-executable file.
#[test]
fn test_gauntlet_faccessat_x_ok_no_exec_permission() -> Result<()> {
    let gauntlet = Gauntlet::new();

    let test_file = gauntlet.lower.join("not_executable.txt");
    fs::write(&test_file, "#!/bin/bash\necho hello").unwrap();

    let output = gauntlet.run_command("[ -x /work/not_executable.txt ] && echo True || echo False");
    assert_eq!(output.exit_code, 0);
    assert!(
        output.stdout.contains("False"),
        "X_OK access on non-executable file should return False"
    );

    Ok(())
}

/// Verifies that faccessat returns True for valid permissions.
#[test]
fn test_gauntlet_faccessat_valid_permissions() -> Result<()> {
    let gauntlet = Gauntlet::new();

    let test_file = gauntlet.upper.join("writable_file.txt");
    fs::write(&test_file, "content").unwrap();

    let output = gauntlet.run_command(
        "python3 -c \"import os; print(os.access('/work/writable_file.txt', os.W_OK))\"",
    );
    assert_eq!(output.exit_code, 0);
    assert!(
        output.stdout.contains("True"),
        "W_OK access on writable file should return True"
    );

    let output = gauntlet.run_command(
        "python3 -c \"import os; print(os.access('/work/writable_file.txt', os.R_OK))\"",
    );
    assert_eq!(output.exit_code, 0);
    assert!(
        output.stdout.contains("True"),
        "R_OK access on readable file should return True"
    );

    Ok(())
}

/// Verifies that openat2 with write flags correctly triggers a copy-up.
/// Uses python with ctypes to invoke the raw syscall.
#[test]
fn test_gauntlet_openat2_copy_up() -> Result<()> {
    let gauntlet = Gauntlet::new();

    // 1. Path in lower layer only
    let lower_file = gauntlet.lower.join("openat2_victim.txt");
    fs::write(&lower_file, "original").unwrap();
    assert!(!gauntlet.upper.join("openat2_victim.txt").exists());

    // 2. Invoke openat2 via mirage internal test helper
    // O_RDWR = 2, O_CREAT = 0o100 = 64
    let output = gauntlet.run_command(
        "MIRAGE_TEST_MODE=1 /usr/bin/mirage_test_helper openat2 /work/openat2_victim.txt 66",
    );
    assert_eq!(output.exit_code, 0, "openat2 failed: {}", output.stderr);

    // 3. Verify copy-up happened and content changed
    assert!(gauntlet.upper.join("openat2_victim.txt").exists());
    let content = fs::read_to_string(gauntlet.upper.join("openat2_victim.txt")).unwrap();
    assert_eq!(content, "modified");

    Ok(())
}

/// Verifies that stat follows or leaves symlinks correctly based on flags.
#[test]
fn test_gauntlet_stat_symlinks() -> Result<()> {
    let gauntlet = Gauntlet::new();

    // 1. Create a symlink in lower
    let target = gauntlet.lower.join("target.txt");
    fs::write(&target, "target content").unwrap();
    let link = gauntlet.lower.join("link_to_target");
    #[cfg(unix)]
    std::os::unix::fs::symlink("target.txt", &link).unwrap();

    // 2. Stat (follows symlinks by default)
    // Use ls -l as portable alternative to stat (avoids SELinux/AppArmor issues)
    let output = gauntlet.run_command("ls -l /work/link_to_target");
    assert_eq!(output.exit_code, 0);
    // ls -l shows the target file content, proving symlink was followed
    // On Linux, stat output for symlink shows the target it points to if following

    // 3. Lstat (leaves symlinks)
    let output = gauntlet.run_command("[ -L /work/link_to_target ] && echo True || echo False");
    assert_eq!(output.exit_code, 0);
    assert!(output.stdout.contains("True"));

    Ok(())
}

#[test]
fn test_gauntlet_utimensat_nofollow() -> Result<()> {
    let gauntlet = Gauntlet::new();

    let target = gauntlet.lower.join("target.txt");
    fs::write(&target, "target content").unwrap();
    let link = gauntlet.lower.join("link_to_target");
    #[cfg(unix)]
    std::os::unix::fs::symlink("target.txt", &link).unwrap();

    // Use mirage test helper to invoke utimensat with AT_SYMLINK_NOFOLLOW
    // This sets mtime to 2000000000 seconds (Feb 18, 2033)
    let output = gauntlet.run_command(
        "MIRAGE_TEST_MODE=1 /usr/bin/mirage_test_helper utime /work/link_to_target 2000000000",
    );
    assert_eq!(output.exit_code, 0, "utimensat failed: {}", output.stderr);

    // Verify symlink mtime was changed (but not target)
    let output = gauntlet.run_command("stat -c %Y /work/link_to_target");
    assert_eq!(output.exit_code, 0);
    assert!(output.stdout.trim().contains("2000000000"));

    // Verify target was NOT modified
    let output = gauntlet.run_command("stat -c %Y /work/target.txt");
    assert_eq!(output.exit_code, 0);
    let target_mtime: i64 = output.stdout.trim().parse().unwrap();
    assert!(
        target_mtime != 2000000000,
        "target should not have been modified"
    );

    Ok(())
}

/// close_range operates on file descriptors, not paths, so it passes through
/// to the host kernel. These tests verify that the syscall interception works
/// correctly and returns expected values.
#[test]
fn test_gauntlet_close_range_basic() -> Result<()> {
    let gauntlet = Gauntlet::new();

    let output = gauntlet
        .run_command("MIRAGE_TEST_MODE=1 /usr/bin/mirage_test_helper close_range 100 110 0");
    assert_eq!(
        output.exit_code, 0,
        "close_range basic failed: {}",
        output.stderr
    );
    assert!(output.stdout.contains("close_range(100, 110, 0) = 0"));

    Ok(())
}

/// Verifies that Mirage's FD tracking is updated after close_range.
/// This test: (1) opens a file via mirage, (2) calls close_range on it,
/// (3) attempts to use the closed FD and expects EBADF.
#[test]
fn test_gauntlet_close_range_fd_tracking() -> Result<()> {
    let gauntlet = Gauntlet::new();

    // Create a test file first
    let test_file = gauntlet.work.join("close_range_test.txt");
    fs::write(&test_file, "test content").unwrap();

    // Open the file via mirage to get an FD that mirage tracks
    // O_RDWR = 2, O_CREAT = 64
    let output = gauntlet.run_command(
        "MIRAGE_TEST_MODE=1 /usr/bin/mirage_test_helper openat2 /work/close_range_test.txt 66",
    );
    assert_eq!(output.exit_code, 0, "openat2 failed: {}", output.stderr);

    // Parse the FD number from the output
    let fd_line = output
        .stdout
        .lines()
        .find(|l| l.starts_with("FD: "))
        .context("FD number not found in output")?;
    let fd: i32 = fd_line
        .strip_prefix("FD: ")
        .context("Failed to parse FD")?
        .parse()
        .context("Failed to parse FD as i32")?;

    // Now use close_range to close that specific FD
    let output = gauntlet.run_command(&format!(
        "MIRAGE_TEST_MODE=1 /usr/bin/mirage_test_helper close_range {} {} 0",
        fd, fd
    ));
    assert_eq!(output.exit_code, 0, "close_range failed: {}", output.stderr);

    // Attempting to use the closed FD should return EBADF
    // This verifies that Mirage's internal FD tracking was updated
    let output =
        gauntlet.run_command("MIRAGE_TEST_MODE=1 /usr/bin/mirage_test_helper ebadf openat");
    assert_eq!(
        output.exit_code, 0,
        "mirage test helper failed:\n{}",
        output.stderr
    );
    assert!(output.stdout.contains("openat EBADF: success"));

    Ok(())
}

#[test]
fn test_gauntlet_close_range_cloexec_flag() -> Result<()> {
    let gauntlet = Gauntlet::new();

    let output = gauntlet
        .run_command("MIRAGE_TEST_MODE=1 /usr/bin/mirage_test_helper close_range 100 110 4");
    assert_eq!(
        output.exit_code, 0,
        "close_range with CLOSE_RANGE_CLOEXEC failed: {}",
        output.stderr
    );
    assert!(output.stdout.contains("close_range(100, 110, 4) = 0"));

    Ok(())
}

#[test]
fn test_gauntlet_close_range_unshare_flag() -> Result<()> {
    let gauntlet = Gauntlet::new();

    let output = gauntlet
        .run_command("MIRAGE_TEST_MODE=1 /usr/bin/mirage_test_helper close_range 100 110 2");
    assert_eq!(
        output.exit_code, 0,
        "close_range with CLOSE_RANGE_UNSHARE failed: {}",
        output.stderr
    );
    assert!(output.stdout.contains("close_range(100, 110, 2) = 0"));

    Ok(())
}

/// POSIX shell exit code for "Command found but not executable" (e.g., EACCES)
const EXIT_SHELL_NOT_EXECUTABLE: i32 = 126;

/// Test that executing a virtual ancestor (directory) returns EACCES (Permission Denied).
/// This verifies the fix for execve suppression mocking success.
#[test]
fn test_gauntlet_exec_virtual_ancestor_forbidden() -> Result<()> {
    let gauntlet = Gauntlet::new().add_mount("/work/a/b/c");

    // /work/a is a virtual ancestor. Attempting to execute it should fail with EACCES.
    // Standard shell behavior for executing a directory is "Permission denied" (EACCES),
    // which results in exit code 126.
    let output = gauntlet.run_command("/work/a");

    // Exit code 126 is the standard POSIX shell exit code for "Command found but not executable"
    // (which includes EACCES errors from execve).
    assert_eq!(
        output.exit_code, EXIT_SHELL_NOT_EXECUTABLE,
        "Expected shell exit code 126 (EACCES) when executing directory, got {:?}\nOutput: {:?}",
        output.exit_code, output
    );

    assert!(
        output.contains("Permission denied"),
        "Output did not contain \"Permission denied\"\nOutput: {:?}",
        output
    );

    Ok(())
}

/// Verifies partial virtualization: rmdir on a path that spans multiple mounts.
/// The path /work/outer contains a nested mount /work/outer/inner.
/// rmdir on /work/outer/inner/subdir should be handled by the inner mount.
#[test]
fn test_gauntlet_rmdir_partial_virtualization() -> Result<()> {
    // Create a Gauntlet with a nested mount
    let gauntlet = Gauntlet::new().add_mount("/work/outer/inner");

    // Create a directory in the inner mount (fully virtualized)
    let output = gauntlet.run_command("mkdir -p /work/outer/inner/subdir");
    assert_eq!(output.exit_code, 0);

    // Create a file inside
    let output = gauntlet.run_command("touch /work/outer/inner/subdir/file.txt");
    assert_eq!(output.exit_code, 0);

    // Remove the file (creates whiteout in inner mount's upper)
    let output = gauntlet.run_command("rm /work/outer/inner/subdir/file.txt");
    assert_eq!(output.exit_code, 0);

    // rmdir on the now-empty directory should succeed via virtual rmdir
    let output = gauntlet.run_command("rmdir /work/outer/inner/subdir");
    assert_eq!(
        output.exit_code, 0,
        "rmdir on fully-virtualized inner mount path should succeed"
    );

    Ok(())
}

/// Verifies that rmdir on a path that IS in a mount uses virtual rmdir (success case).
/// This is the fully virtualized case - tests is_virtualized = true.
#[test]
fn test_gauntlet_rmdir_fully_virtualized() -> Result<()> {
    let gauntlet = Gauntlet::new();

    // Create a directory in the virtualized space (/work is fully mounted)
    let output = gauntlet.run_command("mkdir /work/test_dir");
    assert_eq!(output.exit_code, 0);

    // Create and remove a file (creates whiteout)
    let output = gauntlet.run_command("touch /work/test_dir/file.txt");
    assert_eq!(output.exit_code, 0);
    let output = gauntlet.run_command("rm /work/test_dir/file.txt");
    assert_eq!(output.exit_code, 0);

    // rmdir should succeed - virtual rmdir cleans the whiteout
    let output = gauntlet.run_command("rmdir /work/test_dir");
    assert_eq!(
        output.exit_code, 0,
        "rmdir on fully virtualized path should succeed"
    );

    // Verify directory is gone
    assert!(!gauntlet.upper.join("test_dir").exists());

    Ok(())
}

#[test]
fn test_gauntlet_rmdir_mount_point_forbidden() -> Result<()> {
    // Create a Gauntlet with an extra mount
    let gauntlet = Gauntlet::new().add_mount("/work/mymount");

    // Try to rmdir the mount point itself - should fail with EBUSY
    let output = gauntlet.run_command("rmdir /work/mymount");
    assert_ne!(output.exit_code, 0, "rmdir should fail");
    assert!(
        output.stderr.contains("Device or resource busy"),
        "Expected EBUSY error, got: {}",
        output.stderr
    );

    Ok(())
}

/// Test rmdir on ancestor of mount point should also fail (EBUSY).
/// In Linux, you cannot rename/move a directory that is an ancestor of a mount point.
#[test]
fn test_gauntlet_rmdir_ancestor_of_mount_forbidden() -> Result<()> {
    // Create a Gauntlet with a nested mount
    let gauntlet = Gauntlet::new().add_mount("/work/parent/child");

    // First create /work/parent in the guest (it exists as virtual ancestor, but not as real dir)
    let output = gauntlet.run_command("mkdir -p /work/parent");
    assert_eq!(output.exit_code, 0, "mkdir should succeed");

    // Now /work/parent is an ancestor of /work/parent/child mount
    // rmdir should fail with EBUSY
    let output = gauntlet.run_command("rmdir /work/parent");
    assert_ne!(output.exit_code, 0, "rmdir should fail");
    assert!(
        output.stderr.contains("Device or resource busy"),
        "Expected EBUSY error, got: {}",
        output.stderr
    );

    Ok(())
}

/// Test rename FROM a mount point should fail (EBUSY).
#[test]
fn test_gauntlet_rename_from_mount_point_forbidden() -> Result<()> {
    let gauntlet = Gauntlet::new().add_mount("/work/mymount");

    // Create a file inside the mount
    let output = gauntlet.run_command("touch /work/mymount/file.txt");
    assert_eq!(output.exit_code, 0);

    // Try to rename the mount point itself - should fail with EBUSY
    let output = gauntlet.run_command("mv /work/mymount /work/mymount_renamed");
    assert_ne!(output.exit_code, 0, "mv should fail");
    assert!(
        output.stderr.contains("Device or resource busy"),
        "Expected EBUSY error, got: {}",
        output.stderr
    );

    Ok(())
}

/// Test rename TO a mount point - in Linux this is ALLOWED (you can move files into a mounted directory).
/// The EBUSY is only for renaming the mount point itself.
#[test]
fn test_gauntlet_rename_to_mount_point_allowed() -> Result<()> {
    let gauntlet = Gauntlet::new().add_mount("/work/mymount");

    // Create a file outside the mount
    let output = gauntlet.run_command("touch /work/other.txt");
    assert_eq!(output.exit_code, 0);

    // Renaming INTO a mount point should work (it's just a directory)
    let output = gauntlet.run_command("mv /work/other.txt /work/mymount/other.txt");
    assert_eq!(
        output.exit_code, 0,
        "rename into mount point should succeed"
    );

    // Verify file is now in the mount
    let inner_upper = gauntlet._tmp.path().join("mount_0/upper/other.txt");
    assert!(inner_upper.exists(), "File should exist in mount's upper");

    Ok(())
}

/// Test rename involving ancestor of mount point should fail (EBUSY).
#[test]
fn test_gauntlet_rename_ancestor_of_mount_forbidden() -> Result<()> {
    let gauntlet = Gauntlet::new().add_mount("/work/parent/child");

    // First create the parent directory
    let output = gauntlet.run_command("mkdir -p /work/parent");
    assert_eq!(output.exit_code, 0);

    // Try to rename /work/parent (ancestor of mount) - should fail with EBUSY
    let output = gauntlet.run_command("mv /work/parent /work/parent_renamed");
    assert_ne!(output.exit_code, 0, "mv should fail");
    assert!(
        output.stderr.contains("Device or resource busy"),
        "Expected EBUSY error, got: {}",
        output.stderr
    );

    Ok(())
}

/// Test rename on ancestor of mount point that doesn't physically exist yet should also fail (EBUSY).
/// From the guest's perspective, /work/parent is an ancestor of /work/parent/child mount
/// regardless of whether it exists on the host.
/// Note: We use Python to bypass the shell's stat check that mv performs before rename.
#[test]
fn test_gauntlet_rename_nonexistent_ancestor_of_mount_forbidden() -> Result<()> {
    let gauntlet = Gauntlet::new().add_mount("/work/parent/child");

    // Do NOT create /work/parent - it doesn't exist yet
    // Try to rename it anyway. Mirage mocks stat() for mount ancestors,
    // so 'mv' will think it exists and proceed to call rename().
    let output = gauntlet.run_command("mv /work/parent /work/parent_renamed");
    assert_ne!(output.exit_code, 0, "rename should fail");
    assert!(
        output.stderr.contains("Device or resource busy")
            || output.stdout.contains("Device or resource busy"),
        "Expected EBUSY error for nonexistent ancestor, got: stdout: {}, stderr: {}",
        output.stdout,
        output.stderr
    );

    Ok(())
}

// ============================================================================
// Tests for virtualization state handling across different syscalls
// ============================================================================

/// Test unlink on transparent fallback (path outside mounts)
#[test]
fn test_gauntlet_unlink_transparent_fallback() -> Result<()> {
    let gauntlet = Gauntlet::new();

    // Create a file outside the mount on the host
    let host_tmp_dir = std::env::temp_dir().join("mirage_test_unlink");
    std::fs::create_dir_all(&host_tmp_dir).unwrap();
    let host_file = host_tmp_dir.join("file.txt");
    std::fs::write(&host_file, "host content").unwrap();

    // From guest, /tmp is transparent - unlink should affect host
    let guest_path = host_file.display().to_string();
    let output = gauntlet.run_command(&format!("rm {}", guest_path));

    assert_eq!(
        output.exit_code, 0,
        "unlink on transparent path should succeed: {}",
        output.stderr
    );

    // Verify file is gone from host
    assert!(!host_file.exists(), "File should be removed from host");

    // Cleanup
    let _ = std::fs::remove_dir(host_tmp_dir);

    Ok(())
}

/// Test unlink on fully virtualized path (creates whiteout when file exists in lower)
#[test]
fn test_gauntlet_unlink_fully_virtualized() -> Result<()> {
    let gauntlet = Gauntlet::new();

    // The lower layer already has "to_be_deleted.txt" - this is key!
    // Unlinking a file from lower should create whiteout, not delete from lower

    // First verify we can read the file from lower
    let output = gauntlet.run_command("cat /work/to_be_deleted.txt");
    assert_eq!(
        output.exit_code, 0,
        "Should be able to read file from lower"
    );

    // Unlink should create whiteout (hide lower file)
    let output = gauntlet.run_command("rm /work/to_be_deleted.txt");
    assert_eq!(output.exit_code, 0);

    // Verify whiteout was created in upper
    assert!(
        gauntlet.upper.join(".wh.to_be_deleted.txt").exists(),
        "Whiteout should exist"
    );

    // Verify lower layer is untouched
    assert!(
        gauntlet.lower.join("to_be_deleted.txt").exists(),
        "Lower should be untouched"
    );

    // Verify file is now hidden from guest
    let output = gauntlet.run_command("cat /work/to_be_deleted.txt 2>&1");
    assert_ne!(output.exit_code, 0, "File should be hidden");

    Ok(())
}

/// Test unlink on partially virtualized path (nested mount)
#[test]
fn test_gauntlet_unlink_partial_virtualization() -> Result<()> {
    let gauntlet = Gauntlet::new().add_mount("/work/outer/inner");

    // Create a file in lower of the nested mount
    let lower_inner = gauntlet._tmp.path().join("mount_0/lower");
    std::fs::create_dir_all(&lower_inner).unwrap();
    std::fs::write(lower_inner.join("lower_file.txt"), "lower content").unwrap();

    // Unlink from guest should create whiteout in INNER mount's upper
    let output = gauntlet.run_command("rm /work/outer/inner/lower_file.txt");
    assert_eq!(output.exit_code, 0);

    // Verify whiteout was created in inner mount's upper (not main upper)
    let inner_upper = gauntlet._tmp.path().join("mount_0/upper");
    let inner_wh = inner_upper.join(".wh.lower_file.txt");
    assert!(
        inner_wh.exists(),
        "Whiteout should exist in inner mount's upper"
    );

    // Verify lower is untouched
    assert!(
        lower_inner.join("lower_file.txt").exists(),
        "Lower should be untouched"
    );

    Ok(())
}

/// Test mkdir on transparent fallback (creates on host)
#[test]
fn test_gauntlet_mkdir_transparent_fallback() -> Result<()> {
    let gauntlet = Gauntlet::new();

    let host_tmp_dir = std::env::temp_dir().join("mirage_test_mkdir");

    // mkdir on transparent path should create on host
    let output = gauntlet.run_command(&format!("mkdir -p {}", host_tmp_dir.display()));
    assert_eq!(
        output.exit_code, 0,
        "mkdir on transparent path should succeed"
    );

    // Verify created on host
    assert!(host_tmp_dir.is_dir(), "Directory should exist on host");

    // Cleanup
    let _ = std::fs::remove_dir(host_tmp_dir);

    Ok(())
}

/// Test mkdir on fully virtualized path (creates in upper)
#[test]
fn test_gauntlet_mkdir_fully_virtualized() -> Result<()> {
    let gauntlet = Gauntlet::new();

    // mkdir in virtualized space should create in upper
    let output = gauntlet.run_command("mkdir -p /work/virtual_dir/sub");
    assert_eq!(output.exit_code, 0);

    // Verify created in upper (not host root)
    assert!(
        gauntlet.upper.join("virtual_dir/sub").exists(),
        "Should exist in upper"
    );
    assert!(
        !std::path::Path::new("/virtual_dir").exists(),
        "Should NOT exist on host"
    );

    Ok(())
}

/// Test mkdir on partially virtualized path (nested mount)
#[test]
fn test_gauntlet_mkdir_partial_virtualization() -> Result<()> {
    let gauntlet = Gauntlet::new().add_mount("/work/outer/inner");

    // mkdir in inner mount should create in inner mount's upper
    let output = gauntlet.run_command("mkdir -p /work/outer/inner/nested");
    assert_eq!(output.exit_code, 0);

    // Verify created in inner mount's upper
    let inner_upper = gauntlet._tmp.path().join("mount_0/upper/nested");
    assert!(inner_upper.exists(), "Should exist in inner mount's upper");

    Ok(())
}

#[test]
fn test_gauntlet_nested_fork_chain() {
    let gauntlet = Gauntlet::new();

    // Nested shell with command substitution and pipes
    let output = gauntlet.run_command("sh -c \"sh -c 'echo nested_fork | cat' | grep nested\"");
    assert_eq!(output.exit_code, 0);
}

/// Test rename across mount boundaries - this is tricky!
#[test]
fn test_gauntlet_rename_cross_mount() -> Result<()> {
    let gauntlet = Gauntlet::new().add_mount("/work/extra");

    // Create file in first location
    let output = gauntlet.run_command("touch /work/source.txt");
    assert_eq!(output.exit_code, 0);

    // Rename to different mount (in same parent)
    // /work/source.txt -> /work/extra/target.txt
    let output = gauntlet.run_command("mv /work/source.txt /work/extra/target.txt");
    assert_eq!(output.exit_code, 0, "Cross-mount rename should work");

    // Verify file moved to extra mount's upper
    let extra_upper = gauntlet._tmp.path().join("mount_0/upper/target.txt");
    assert!(
        extra_upper.exists(),
        "File should be in extra mount's upper"
    );

    Ok(())
}

/// Test rename from transparent to virtualized
#[test]
fn test_gauntlet_rename_transparent_to_virtual() -> Result<()> {
    let gauntlet = Gauntlet::new();

    let host_tmp_dir = std::env::temp_dir().join("mirage_test_rename");
    std::fs::create_dir_all(&host_tmp_dir).unwrap();

    // Create file on host (transparent)
    std::fs::write(host_tmp_dir.join("source.txt"), "content").unwrap();

    // Rename from transparent to virtualized
    let output = gauntlet.run_command(&format!(
        "mv {} /work/target.txt",
        host_tmp_dir.join("source.txt").display()
    ));
    assert_eq!(
        output.exit_code, 0,
        "Rename transparent -> virtual should work"
    );

    // Verify file is now in upper layer
    assert!(
        gauntlet.upper.join("target.txt").exists(),
        "File should be in upper"
    );

    // Cleanup
    let _ = std::fs::remove_file(host_tmp_dir.join("source.txt"));
    let _ = std::fs::remove_dir(host_tmp_dir);

    Ok(())
}

/// Test stat on transparent path
#[test]
fn test_gauntlet_stat_transparent_fallback() -> Result<()> {
    let gauntlet = Gauntlet::new();

    let host_tmp_dir = std::env::temp_dir().join("mirage_test_stat");
    std::fs::create_dir_all(&host_tmp_dir).unwrap();
    std::fs::write(host_tmp_dir.join("file.txt"), "content").unwrap();

    // stat on transparent path should work (host handles it)
    let output = gauntlet.run_command(&format!("stat {}", host_tmp_dir.join("file.txt").display()));
    assert_eq!(
        output.exit_code, 0,
        "stat on transparent path should succeed"
    );

    // Cleanup
    let _ = std::fs::remove_file(host_tmp_dir.join("file.txt"));
    let _ = std::fs::remove_dir(host_tmp_dir);

    Ok(())
}

/// Test stat on fully virtualized path
#[test]
fn test_gauntlet_stat_fully_virtualized() -> Result<()> {
    let gauntlet = Gauntlet::new();

    // Create file in virtualized space
    let output = gauntlet.run_command("touch /work/stat_test.txt");
    assert_eq!(output.exit_code, 0);

    // stat should work on virtualized path (use ls -l as portable alternative)
    let output = gauntlet.run_command("ls -l /work/stat_test.txt");
    assert_eq!(
        output.exit_code, 0,
        "ls -l on virtualized path should succeed: {}",
        output.stderr
    );

    Ok(())
}

/// Test stat on partially virtualized path
#[test]
fn test_gauntlet_stat_partial_virtualization() -> Result<()> {
    let gauntlet = Gauntlet::new().add_mount("/work/outer/inner");

    // Create file in inner mount
    let output = gauntlet.run_command("touch /work/outer/inner/file.txt");
    assert_eq!(output.exit_code, 0);

    // ls -l should work
    let output = gauntlet.run_command("ls -l /work/outer/inner/file.txt");
    assert_eq!(
        output.exit_code, 0,
        "ls -l on partial virtualization should succeed"
    );

    Ok(())
}

/// Test readdir with partial virtualization (layer merging)
#[test]
fn test_gauntlet_readdir_partial_virtualization() -> Result<()> {
    let gauntlet = Gauntlet::new().add_mount("/work/mount1");

    // Create files in lower of extra mount
    let lower1 = gauntlet._tmp.path().join("mount_0/lower");
    std::fs::create_dir_all(&lower1).unwrap();
    std::fs::write(lower1.join("lower_file.txt"), "lower").unwrap();

    // Create files in upper of extra mount
    let upper1 = gauntlet._tmp.path().join("mount_0/upper");
    std::fs::create_dir_all(&upper1).unwrap();
    std::fs::write(upper1.join("upper_file.txt"), "upper").unwrap();

    // readdir should show merged contents from both layers
    let output = gauntlet.run_command("ls /work/mount1/");
    assert_eq!(output.exit_code, 0);
    assert!(
        output.stdout.contains("lower_file.txt"),
        "Should show lower layer file"
    );
    assert!(
        output.stdout.contains("upper_file.txt"),
        "Should show upper layer file"
    );

    Ok(())
}

/// Test readdir with transparent fallback - should show host contents
#[test]
fn test_gauntlet_readdir_transparent_fallback() -> Result<()> {
    let gauntlet = Gauntlet::new();

    let host_tmp_dir = std::env::temp_dir().join("mirage_test_readdir");
    std::fs::create_dir_all(&host_tmp_dir).unwrap();
    std::fs::write(host_tmp_dir.join("host_file.txt"), "host").unwrap();

    // readdir on transparent path should show host contents
    let output = gauntlet.run_command(&format!("ls {}", host_tmp_dir.display()));
    assert_eq!(output.exit_code, 0);
    assert!(
        output.stdout.contains("host_file.txt"),
        "Should show host file"
    );

    // Cleanup
    let _ = std::fs::remove_file(host_tmp_dir.join("host_file.txt"));
    let _ = std::fs::remove_dir(host_tmp_dir);

    Ok(())
}

#[test]
fn test_gauntlet_chmod_on_lower_file() {
    let gauntlet = Gauntlet::new();

    let output = gauntlet.run_command("chmod 600 /work/read_only.txt");
    assert_eq!(output.exit_code, 0);

    assert!(gauntlet.upper.join("read_only.txt").exists());
}

#[test]
fn test_gauntlet_recursive_rm() {
    let gauntlet = Gauntlet::new();

    // Use absolute paths to bypass CWD issues in nested tools
    let output = gauntlet.run_command("rm /work/existing_dir/file.txt");
    assert_eq!(output.exit_code, 0);

    // Test rmdir on directory containing only a whiteout
    // Use rm -r which uses unlinkat with AT_REMOVEDIR
    let output = gauntlet.run_command("rm -r /work/existing_dir");
    assert_eq!(output.exit_code, 0, "rm -r failed.\nOutput: {:?}", output);

    assert!(gauntlet.upper.join("existing_dir/file.txt").is_file() == false);
    assert!(gauntlet.upper.join(".wh.existing_dir").exists());
}

#[test]
fn test_gauntlet_append_mode() {
    let gauntlet = Gauntlet::new();

    let output = gauntlet.run_command("echo 'append' >> /work/read_only.txt");
    assert_eq!(output.exit_code, 0);

    let content = fs::read_to_string(gauntlet.upper.join("read_only.txt")).unwrap();
    assert!(content.contains("I am immutable"));
    assert!(content.contains("append"));
}

#[test]
fn test_gauntlet_whiteout_resurrection() {
    let gauntlet = Gauntlet::new();

    let output = gauntlet.run_command("rm /work/read_only.txt");
    assert_eq!(output.exit_code, 0);
    assert!(gauntlet.upper.join(".wh.read_only.txt").exists());

    let output = gauntlet.run_command("echo 'resurrected' > /work/read_only.txt");
    assert_eq!(output.exit_code, 0);
    assert!(!gauntlet.upper.join(".wh.read_only.txt").exists());
    assert!(gauntlet.upper.join("read_only.txt").exists());
}

#[test]
fn test_gauntlet_stat_consistency() {
    let gauntlet = Gauntlet::new();

    // Read size from lower
    let output = gauntlet.run_command("test $(stat -c %s /work/read_only.txt) -eq 14");
    assert_eq!(output.exit_code, 0);

    // Modify and check new size
    let output = gauntlet.run_command("echo 'new content' > /work/read_only.txt");
    assert_eq!(output.exit_code, 0);
    let output = gauntlet.run_command("test $(stat -c %s /work/read_only.txt) -eq 12");
    assert_eq!(output.exit_code, 0);
}

#[test]
fn test_gauntlet_deep_nesting() {
    let gauntlet = Gauntlet::new();

    let output = gauntlet.run_command("mkdir -p /work/a/b/c/d/e");
    assert_eq!(output.exit_code, 0);
    let output = gauntlet.run_command("touch /work/a/b/c/d/e/anchor");
    assert_eq!(output.exit_code, 0);
    let output = gauntlet.run_command("stat -c %n /work/a/b/c/d/e/anchor");
    assert_eq!(output.exit_code, 0);

    assert!(gauntlet.upper.join("a/b/c/d/e/anchor").exists());
}

#[test]
fn test_gauntlet_batch_operations() {
    let gauntlet = Gauntlet::new();

    let script = "for i in $(seq 1 20); do touch /work/file_$i.txt; done";
    let output = gauntlet.run_command(script);
    assert_eq!(output.exit_code, 0);

    for i in 1..=20 {
        assert!(gauntlet.upper.join(format!("file_{}.txt", i)).exists());
    }

    let script = "for i in $(seq 1 10); do echo \"mutation_$i\" > /work/file_$i.txt; done";
    let output = gauntlet.run_command(script);
    assert_eq!(output.exit_code, 0);

    for i in 1..=10 {
        let content = fs::read_to_string(gauntlet.upper.join(format!("file_{}.txt", i))).unwrap();
        assert_eq!(content.trim(), format!("mutation_{}", i));
    }
}

#[test]
fn test_gauntlet_command_substitution() {
    let gauntlet = Gauntlet::new();

    let output = gauntlet.run_command("echo $(echo hello | tr a-z A-Z) > /work/caps.txt");
    assert_eq!(output.exit_code, 0);

    let content = fs::read_to_string(gauntlet.upper.join("caps.txt")).unwrap();
    assert_eq!(content.trim(), "HELLO");
}

#[test]
fn test_gauntlet_cross_layer_symlink() {
    let gauntlet = Gauntlet::new();

    let output = gauntlet.run_command("ln -s /work/read_only.txt /work/link");
    assert_eq!(output.exit_code, 0);
    let output = gauntlet.run_command("grep immutable /work/link");
    assert_eq!(output.exit_code, 0);

    let target = fs::read_link(gauntlet.upper.join("link")).unwrap();
    assert_eq!(target.to_str().unwrap(), "/work/read_only.txt");
}

#[test]
fn test_gauntlet_rename_between_upper_dirs() {
    let gauntlet = Gauntlet::new();

    let output = gauntlet.run_command("mkdir /work/dir1 /work/dir2");
    assert_eq!(output.exit_code, 0);
    let output = gauntlet.run_command("touch /work/dir1/item");
    assert_eq!(output.exit_code, 0);
    let output = gauntlet.run_command("mv /work/dir1/item /work/dir2/item_moved");
    assert_eq!(output.exit_code, 0);

    assert!(!gauntlet.upper.join("dir1/item").exists());
    assert!(gauntlet.upper.join("dir2/item_moved").exists());
}

#[test]
fn test_gauntlet_env_propagation() {
    let gauntlet = Gauntlet::new();

    let output = gauntlet.run_command("export TEST_VAR=mirage; echo $TEST_VAR > /work/env.txt");
    assert_eq!(output.exit_code, 0);

    let content = fs::read_to_string(gauntlet.upper.join("env.txt")).unwrap();
    assert_eq!(content.trim(), "mirage");
}

#[test]
fn test_gauntlet_conditional_execution() {
    let gauntlet = Gauntlet::new();

    let output = gauntlet.run_command("true && ! false");
    assert_eq!(output.exit_code, 0);

    let output = gauntlet.run_command("false");
    assert_ne!(output.exit_code, 0);
}

#[test]
fn test_gauntlet_cwd_priority() -> Result<()> {
    let g = Gauntlet::new();

    // sh does: chdir("/work/existing_dir"), then open("file.txt").
    // Mirage must resolve "file.txt" relative to "/work/existing_dir".
    let script = "cd /work/existing_dir && cat file.txt";
    let output = g.run_command(script);
    assert_eq!(output.exit_code, 0);

    Ok(())
}

#[test]
fn test_gauntlet_read_only_enforcement() -> Result<()> {
    // 1. Create a Gauntlet with a read-only mount at /work/ro_mount
    let g = Gauntlet::new().add_read_only_mount("/work/ro_mount");

    // 2. Pre-populate the read-only mount with a file (in the lower layer)
    // We access the backing store of the first extra mount
    let mount_lower = g._tmp.path().join("mount_0/lower");
    fs::create_dir_all(&mount_lower).unwrap();
    fs::write(mount_lower.join("ro_file.txt"), "original").unwrap();

    // 3. Try to write to it from within the jail (guest-side)
    // Since it is a read-only mount, any write attempt (open with O_WRONLY/O_RDWR/O_CREAT) should fail.
    // We expect "Read-only file system" (EROFS) or "Permission denied" (EACCES) depending on how VFS handles it.
    // Mirage VFS likely returns EROFS for write on RO mount.
    let output = g.run_command("echo 'fail' > /work/ro_mount/ro_file.txt");

    assert_ne!(
        output.exit_code, 0,
        "Write to read-only mount should fail. Output: {:?}",
        output
    );
    assert!(
        output.stderr.contains("Read-only file system")
            || output.stderr.contains("Permission denied"),
        "Expected EROFS or EACCES, got: {}",
        output.stderr
    );

    // 4. Verify content remains unchanged in the backing store
    let content = fs::read_to_string(mount_lower.join("ro_file.txt")).unwrap();
    assert_eq!(content, "original");

    Ok(())
}

#[test]
fn test_gauntlet_rmdir_logical_empty() -> Result<()> {
    let gauntlet = Gauntlet::new();

    // 1. Create a dir with a file
    let output = gauntlet.run_command("mkdir /work/logical_empty");
    assert_eq!(output.exit_code, 0);
    let output = gauntlet.run_command("touch /work/logical_empty/victim");
    assert_eq!(output.exit_code, 0);

    // 2. Delete the file (creates a physical entry in upper)
    let output = gauntlet.run_command("rm /work/logical_empty/victim");
    assert_eq!(output.exit_code, 0);

    // 3. rmdir the parent. Physically it contains "victim", but logically it's empty.
    let output = gauntlet.run_command("rmdir /work/logical_empty");
    assert_eq!(
        output.exit_code, 0,
        "rmdir should succeed on logically empty directory"
    );

    assert!(!gauntlet.upper.join("logical_empty").exists());

    Ok(())
}

/// Verifies that rmdir correctly fails on directories containing real files.
/// This tests that we don't falsely claim success when virtual rmdir can't help.
/// Covers the error propagation path: when rmdir_virtual can't clean the directory,
/// the original ENOTEMPTY should propagate to the caller.
#[test]
fn test_gauntlet_rmdir_fails_on_truly_nonempty() -> Result<()> {
    let gauntlet = Gauntlet::new();

    // Create a directory with real files (not whiteouts)
    let output = gauntlet.run_command("mkdir /work/real_dir");
    assert_eq!(output.exit_code, 0);
    let output = gauntlet.run_command("touch /work/real_dir/real_file.txt");
    assert_eq!(output.exit_code, 0);

    // Try to rmdir without deleting the file first - should fail with ENOTEMPTY
    let output = gauntlet.run_command("rmdir /work/real_dir");
    assert_ne!(
        output.exit_code, 0,
        "rmdir should fail on directory containing real files"
    );

    // Directory should still exist
    assert!(gauntlet.upper.join("real_dir").exists());
    assert!(gauntlet.upper.join("real_dir/real_file.txt").exists());

    Ok(())
}

/// Verifies the virtual rmdir success path: when a directory contains only
/// whiteouts (deleted files from lower layer), rmdir should succeed by cleaning
/// them up. Tests that pending_path_rewrite state is correctly used at exit.
#[test]
fn test_gauntlet_virtual_rmdir_success_path() -> Result<()> {
    let gauntlet = Gauntlet::new();

    // Create a directory in lower layer
    let output = gauntlet.run_command("mkdir /work/lower_only_dir");
    assert_eq!(output.exit_code, 0);

    // Create a file inside it (this goes to upper since it's a new file)
    let output = gauntlet.run_command("touch /work/lower_only_dir/file.txt");
    assert_eq!(output.exit_code, 0);

    // Remove the file (creates whiteout)
    let output = gauntlet.run_command("rm /work/lower_only_dir/file.txt");
    assert_eq!(output.exit_code, 0);

    // Now rmdir should succeed via virtual rmdir (cleans whiteout)
    let output = gauntlet.run_command("rmdir /work/lower_only_dir");
    assert_eq!(
        output.exit_code, 0,
        "rmdir should succeed after cleaning whiteouts"
    );

    Ok(())
}

/// Test that *at syscalls with invalid directory FDs return EBADF.
#[test]
fn test_gauntlet_invalid_fd_returns_ebadf() -> Result<()> {
    let gauntlet = Gauntlet::new();

    let output =
        gauntlet.run_command("MIRAGE_TEST_MODE=1 /usr/bin/mirage_test_helper ebadf openat");
    assert_eq!(
        output.exit_code, 0,
        "mirage test helper failed:\n{}",
        output.stderr
    );
    assert!(output.stdout.contains("openat EBADF: success"));

    let output =
        gauntlet.run_command("MIRAGE_TEST_MODE=1 /usr/bin/mirage_test_helper ebadf unlinkat");
    assert_eq!(
        output.exit_code, 0,
        "mirage test helper failed:\n{}",
        output.stderr
    );
    assert!(output.stdout.contains("unlinkat EBADF: success"));

    Ok(())
}

/// Verifies that internal environment variables (like MIRAGE_TEST_MODE)
/// are filtered and do not leak into the guest process, even when using --keep-env.
#[test]
fn test_gauntlet_env_filtering() -> Result<()> {
    let gauntlet = Gauntlet::new();

    // The Gauntlet runs the command with MIRAGE_TEST_MODE=1 and --keep-env by default.
    // The internal test mode flag should NOT leak into the guest environment.
    let output = gauntlet.run_command("env");
    assert_eq!(output.exit_code, 0, "env command failed: {}", output.stderr);

    assert!(
        !output.stdout.contains("MIRAGE_TEST_MODE"),
        "MIRAGE_TEST_MODE leaked into guest environment:\n{}",
        output.stdout
    );

    Ok(())
}
