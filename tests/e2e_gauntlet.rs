use anyhow::{Result, anyhow};
use libc::utsname;
use nix::errno::Errno;
use rstest::rstest;
use rstest_reuse::{self, *};
use std::{
    ffi::CStr,
    fs::{self, create_dir, read_link, read_to_string, write},
    os::unix::{fs::symlink, prelude::*},
    path::Path,
    sync::LazyLock,
};

use tempfile::TempDir;

use gauntlet::{BaseDir, *};

static GAUNTLET_ENV: LazyLock<GauntletEnv> = LazyLock::new(|| -> GauntletEnv {
    extern "C" fn cleanup_gauntlet() {
        GAUNTLET_ENV.cleanup();
    }

    unsafe {
        libc::atexit(cleanup_gauntlet);
    }

    const BASE_DIR: &str = env!("CARGO_WORKSPACE_DIR");
    const TMP_DIR: &str = env!("CARGO_TARGET_TMPDIR");
    const MIRAGE_CMD_PATH: &str = env!("CARGO_BIN_EXE_mirage");
    const TEST_HELPER_TMP_DIR: &str = "/dev/shm";
    const ALPINE_ROOTFS_TMP_DIR: &str = "/dev/shm";

    GauntletEnv {
        base_dir: BaseDir::new(BASE_DIR),
        tmp_dir: TMP_DIR.into(),
        mirage_cmd_path: MIRAGE_CMD_PATH.into(),
        test_helper: TestHelper::new(TEST_HELPER_TMP_DIR),
        alpine: Alpine::new(ALPINE_ROOTFS_TMP_DIR),
    }
});

#[template]
#[rstest]
#[case::host_passthru_w_sc(Gauntlet::host_passthru(&GAUNTLET_ENV))]
#[case::host_bind_w_sc(Gauntlet::host_bind(&GAUNTLET_ENV))]
#[case::host_overlay_w_sc(Gauntlet::host_overlay(&GAUNTLET_ENV))]
#[case::alpine_bind_w_sc(Gauntlet::alpine_bind(&GAUNTLET_ENV))]
#[case::alpine_overlay_w_sc(Gauntlet::alpine_overlay(&GAUNTLET_ENV))]
#[case::host_passthru_wo_sc(Gauntlet::host_passthru(&GAUNTLET_ENV).without_seccomp())]
#[case::host_bind_wo_sc(Gauntlet::host_bind(&GAUNTLET_ENV).without_seccomp())]
#[case::host_overlay_wo_sc(Gauntlet::host_overlay(&GAUNTLET_ENV).without_seccomp())]
#[case::alpine_bind_wo_sc(Gauntlet::alpine_bind(&GAUNTLET_ENV).without_seccomp())]
#[case::alpine_overlay_wo_sc(Gauntlet::alpine_overlay(&GAUNTLET_ENV).without_seccomp())]
fn gauntlet_test(#[case] gauntlet: Gauntlet) -> Result<()> {
    Ok(())
}

/// POSIX shell exit code for "Command found but not executable" (e.g., EACCES)
const EXIT_SHELL_NOT_EXECUTABLE: i32 = 126;

#[apply(gauntlet_test)]
fn test_cow_workflow(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("read_only.txt"), "I am immutable")?;

        Ok(())
    });
    let work = gauntlet.overlay("/work");

    // 1. Create a new file in the virtual guest root
    gauntlet.sh("touch /work/created_in_guest.txt").run().ok();

    assert!(
        work.upper("created_in_guest.txt").exists(),
        "New file should persist in upper layer"
    );

    // 2. Modify an existing file from the read-only lower layer (triggers atomic copy-up)
    gauntlet
        .sh("echo 'modified content' > /work/read_only.txt")
        .run()
        .ok();

    assert!(
        work.upper("read_only.txt").exists(),
        "Modified file should be copied to upper layer"
    );

    let content = read_to_string(work.upper("read_only.txt"))?;
    assert_eq!(content.trim(), "modified content");

    // Safety check: verify original file in lower layer remains untouched
    assert_eq!(
        fs::read_to_string(work.lower("read_only.txt"))?,
        "I am immutable"
    );

    Ok(())
}

#[apply(gauntlet_test)]
fn test_whiteout_semantics(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("to_be_deleted.txt"), "Goodbye world")?;

        Ok(())
    });

    // 1. Delete a file that exists in the lower layer
    gauntlet.sh("rm /work/to_be_deleted.txt").run().ok();

    // 2. Verify it is gone from the guest's perspective
    gauntlet.sh("! ls /work/to_be_deleted.txt").run().ok();

    let work = gauntlet.overlay("/work");

    // 3. Verify a whiteout was created in the upper layer
    assert!(
        work.upper(".wh.to_be_deleted.txt").exists(),
        "Whiteout should hide lower-layer file"
    );

    // 4. Verify original remains in lower
    assert!(work.lower("to_be_deleted.txt").exists());

    Ok(())
}

#[apply(gauntlet_test)]
fn test_directory_ops(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));
    let work = gauntlet.overlay("/work");

    // 1. mkdir in guest
    gauntlet.sh("mkdir -p /work/new_dir/sub").run().ok();
    assert!(work.upper("new_dir/sub").exists());

    // 2. touch inside new dir
    gauntlet.sh("touch /work/new_dir/sub/file.txt").run().ok();
    assert!(work.upper("new_dir/sub/file.txt").exists());

    // 3. Verify nested stat
    gauntlet.sh("ls /work/new_dir/sub/file.txt").run().ok();

    Ok(())
}

#[apply(gauntlet_test)]
fn test_complex_shell_piping(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));

    // Challenge the tracer with a fork/pipe/exec chain
    gauntlet
        .sh("echo 'hello' | grep 'h' | cat > /work/out.txt")
        .run()
        .ok();

    let content = read_to_string(gauntlet.upper("/work", "out.txt"))?;
    assert_eq!(content.trim(), "hello");

    Ok(())
}

#[apply(gauntlet_test)]
fn test_symlink_traversal(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("read_only.txt"), "I am immutable")?;

        Ok(())
    });

    // Create a relative symlink in the guest pointing to another guest path
    gauntlet
        .sh("ln -s read_only.txt /work/link_to_file")
        .run()
        .ok();

    // Verify shell can resolve and read through the link
    gauntlet
        .sh("cat /work/link_to_file | grep 'immutable'")
        .run()
        .ok();

    let host_link = gauntlet.upper("/work", "link_to_file");
    assert!(host_link.is_symlink());

    Ok(())
}

/// Test that system files cannot be deleted from a readonly bind mount root.
/// For overlay roots, whiteouts are allowed (tested separately).
#[rstest]
#[case::host_passthru(Gauntlet::host_passthru(&GAUNTLET_ENV))]
#[case::host_bind(Gauntlet::host_bind(&GAUNTLET_ENV))]
#[case::alpine_bind(Gauntlet::alpine_bind(&GAUNTLET_ENV))]
fn test_root_readonly_integrity_bind(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Verify we can read os-release via the guest view
    gauntlet
        .sh("grep -q ^PRETTY_NAME= /etc/os-release")
        .run()
        .ok();

    // Verify that attempting to delete a system file fails (for readonly mounts)
    gauntlet.sh("rm /etc/os-release").run().exit(1);

    // Verify that the file still exists after the failed delete
    assert!(gauntlet.root().join("etc/os-release").exists());

    Ok(())
}

/// Test that for overlay roots, deleting a file in the lower layer
/// creates a whiteout (file appears deleted to guest, but exists on host).
#[rstest]
#[case::host_overlay(Gauntlet::host_overlay(&GAUNTLET_ENV))]
#[case::alpine_overlay(Gauntlet::alpine_overlay(&GAUNTLET_ENV))]
fn test_root_readonly_integrity_overlay(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Verify we can read os-release via the guest view
    gauntlet
        .sh("grep -q ^PRETTY_NAME= /etc/os-release")
        .run()
        .ok();

    // For overlays, deleting a file in the lower layer creates a whiteout.
    // The delete command succeeds (exit 0) because whiteout is created.
    gauntlet.sh("rm /etc/os-release").run().ok();

    // The file appears deleted to the guest (whiteout hides it)
    gauntlet.sh("test -e /etc/os-release").run().exit(1);

    // But the file still exists on the host (in the lower layer)
    assert!(gauntlet.root().join("etc/os-release").exists());

    Ok(())
}

#[apply(gauntlet_test)]
fn test_alpine_overlay_nesting(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", MountMode::DefaultReadWrite, |_| Ok(()));

    // Create a directory inside the work directory
    gauntlet
        .sh("mkdir -p /work/mirage/jail && touch /work/mirage/jail/anchor")
        .run()
        .ok();

    // Verify full path resolution
    gauntlet.sh("ls -la /work/mirage/jail/anchor").run().ok();

    Ok(())
}

#[apply(gauntlet_test)]
fn test_complex_symlink_chain(#[case] gauntlet: Gauntlet) -> Result<()> {
    fn read_os_name(path: &str) -> Result<String> {
        read_to_string(path)?
            .lines()
            .find(|l| l.starts_with("NAME="))
            .and_then(|l| l.strip_prefix("NAME="))
            .map(|v| v.to_string())
            .ok_or_else(|| anyhow!("NAME not found in {}", path))
    }

    // Create a chain of symlinks in /work
    //
    // /work/os-link -> /etc/os-release
    // /work/os-link-2 -> /work/os-link
    // /work/os-link-3 -> os-link-2
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", MountMode::DefaultReadWrite, |path| {
        symlink("/etc/os-release", path.join("os-link"))?;
        symlink("/work/os-link", path.join("os-link-2"))?;
        symlink("os-link-2", path.join("os-link-3"))?;

        Ok(())
    });

    let expected_os = read_os_name(&gauntlet.root().join("etc/os-release").to_string_lossy())?;

    // Verify mirage can follow the chain
    gauntlet
        .sh(format!("grep 'NAME={}' /work/os-link-3", expected_os))
        .run()
        .ok();

    Ok(())
}

/// Symlink pre-existing in lower layer, target also in lower.
/// This is the core real-world scenario (Alpine: /bin/sh -> /bin/busybox).
#[apply(gauntlet_test)]
fn test_lower_symlink_readthrough(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("target.txt"), "lower layer content")?;
        symlink("target.txt", overlay.lower("link_to_target"))?;
        Ok(())
    });

    gauntlet
        .sh("cat /work/link_to_target")
        .run()
        .ok()
        .stdout(|o| o.contains("lower layer content"));

    assert!(
        gauntlet.lower("/work", "target.txt").exists(),
        "Target should remain in lower layer after read"
    );
    assert!(
        !gauntlet.upper("/work", "target.txt").exists(),
        "Target should NOT be copied up for read"
    );

    Ok(())
}

/// Absolute guest-path symlink in lower layer (e.g., /bin/sh -> /bin/busybox).
/// The symlink target is an absolute guest path, resolved through VFS.
#[apply(gauntlet_test)]
fn test_lower_symlink_absolute_guest_path(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(
            overlay.lower("real_binary"),
            "#!/bin/sh\necho I am the real binary",
        )?;
        symlink("/work/real_binary", overlay.lower("sh"))?;
        Ok(())
    });

    gauntlet
        .sh("cat /work/sh")
        .run()
        .ok()
        .stdout(|o| o.contains("I am the real binary"));

    assert!(
        gauntlet.lower("/work", "sh").is_symlink(),
        "Symlink should remain in lower layer"
    );

    Ok(())
}

/// Chain of symlinks all pre-existing in the lower layer.
#[apply(gauntlet_test)]
fn test_lower_symlink_chain(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("final.txt"), "end of the chain")?;
        symlink("final.txt", overlay.lower("link3"))?;
        symlink("link3", overlay.lower("link2"))?;
        symlink("link2", overlay.lower("link1"))?;
        Ok(())
    });

    gauntlet
        .sh("cat /work/link1")
        .run()
        .ok()
        .stdout(|o| o.contains("end of the chain"));

    Ok(())
}

/// Unlink a symlink in lower layer should create a whiteout for the symlink,
/// not affect the target file.
#[apply(gauntlet_test)]
fn test_unlink_lower_symlink_preserves_target(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("target.txt"), "I should survive")?;
        symlink("target.txt", overlay.lower("link"))?;
        Ok(())
    });

    gauntlet.sh("rm /work/link").run().ok();

    assert!(
        gauntlet.upper("/work", ".wh.link").exists(),
        "Whiteout should hide the symlink"
    );

    gauntlet
        .sh("cat /work/target.txt")
        .run()
        .ok()
        .stdout(|o| o.contains("I should survive"));

    assert!(gauntlet.lower("/work", "target.txt").exists());
    assert!(
        !gauntlet.upper("/work", "target.txt").exists(),
        "Target should not be copied up"
    );

    Ok(())
}

/// readlink on a lower-layer symlink should return the raw target string.
#[apply(gauntlet_test)]
fn test_readlink_lower_symlink(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("target.txt"), "content")?;
        symlink("target.txt", overlay.lower("mylink"))?;
        Ok(())
    });

    gauntlet
        .sh("readlink /work/mylink")
        .run()
        .ok()
        .stdout(|o| o.contains("target.txt"));

    Ok(())
}

/// Broken symlink in lower layer: readlink succeeds, stat/cat fails.
#[apply(gauntlet_test)]
fn test_broken_symlink_in_lower(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        symlink("does_not_exist", overlay.lower("broken_link"))?;
        Ok(())
    });

    gauntlet
        .sh("readlink /work/broken_link")
        .run()
        .ok()
        .stdout(|o| o.contains("does_not_exist"));

    gauntlet.sh("cat /work/broken_link").run().exit(1);
    gauntlet.sh("test -e /work/broken_link").run().exit(1);
    gauntlet.sh("test -L /work/broken_link").run().ok();

    Ok(())
}

/// Writing through a lower-layer symlink should copy up the TARGET, not the symlink.
#[apply(gauntlet_test)]
fn test_write_through_lower_symlink_copies_up_target(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("data.txt"), "original")?;
        symlink("data.txt", overlay.lower("link_to_data"))?;
        Ok(())
    });

    gauntlet
        .sh("echo 'modified' > /work/link_to_data")
        .run()
        .ok();

    assert_eq!(
        read_to_string(gauntlet.upper("/work", "data.txt"))?,
        "modified\n",
        "Target should be copied up with modified content"
    );

    assert_eq!(
        read_to_string(gauntlet.lower("/work", "data.txt"))?,
        "original",
        "Lower target should be unchanged"
    );

    assert!(
        gauntlet.lower("/work", "link_to_data").is_symlink(),
        "Symlink should remain in lower layer"
    );
    assert!(
        !gauntlet.upper("/work", "link_to_data").exists(),
        "Symlink should NOT be copied to upper"
    );

    gauntlet
        .sh("cat /work/link_to_data")
        .run()
        .ok()
        .stdout(|o| o.contains("modified"));

    Ok(())
}

/// Symlink to directory in lower: cd through it and list/read contents.
#[apply(gauntlet_test)]
fn test_symlink_to_directory_in_lower(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        create_dir(overlay.lower("real_dir"))?;
        write(overlay.lower("real_dir/file.txt"), "inside dir")?;
        symlink("real_dir", overlay.lower("dir_link"))?;
        Ok(())
    });

    gauntlet
        .sh("ls /work/dir_link")
        .run()
        .ok()
        .stdout(|o| o.contains("file.txt"));

    gauntlet
        .sh("cat /work/dir_link/file.txt")
        .run()
        .ok()
        .stdout(|o| o.contains("inside dir"));

    gauntlet
        .sh("cd /work/dir_link && cat file.txt")
        .run()
        .ok()
        .stdout(|o| o.contains("inside dir"));

    Ok(())
}

/// Test transparent fallback - paths outside mounts go to host.
/// For Alpine (where / is bind-mounted), we use a host passthrough directory.
#[apply(gauntlet_test)]
fn test_rmdir_transparent_fallback(mut gauntlet: Gauntlet) -> Result<()> {
    // Create a host directory and identity-mount it for true host passthrough
    let host_path = gauntlet.add_tmp_identity_mount(MountMode::ReadWrite);

    // Create a subdir
    let host_subdir = host_path.join("subdir");
    create_dir(&host_subdir)?;

    // rmdir on the subdir should succeed
    gauntlet
        .sh(format!("rmdir {}", host_path.join("subdir").display()))
        .run()
        .ok();

    // Verify it was actually removed from host
    assert!(!host_subdir.exists());

    Ok(())
}

#[apply(gauntlet_test)]
fn test_inheritance_safety(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        create_dir(overlay.lower("existing_dir"))?;
        write(overlay.lower("inherited_fd.txt"), "parent data\n")?;

        Ok(())
    });

    // 2. Complex script that forks, child changes CWD and closes parent FD
    let script = r#"
            exec 3< /work/inherited_fd.txt
            (
                cd /work/existing_dir
                read line <&3
                if [ "$line" = "parent data" ]; then
                    echo "child_read_ok" > /work/child_result.txt
                fi
                exec 3<&-
                cd /
            )
            wait
        "#;

    gauntlet.sh(script).run().ok();

    let work = gauntlet.overlay("/work");
    assert_eq!(
        fs::read_to_string(work.upper("child_result.txt"))?,
        "child_read_ok\n"
    );

    Ok(())
}

#[apply(gauntlet_test)]
fn test_faccessat_copy_up(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("read_only.txt"), "I am immutable")?;

        Ok(())
    });
    let work = gauntlet.overlay("/work");

    // 1. Check access with W_OK
    gauntlet.sh("[ -w /work/read_only.txt ]").run().ok();

    // 2. Verify copy-up did NOT happen yet
    assert!(!work.upper("read_only.txt").exists());

    // 5. Actually write
    gauntlet
        .sh("echo -n ': append' >> /work/read_only.txt")
        .run()
        .ok();

    // 6. Verify copy-up
    assert_eq!(
        read_to_string(work.upper("read_only.txt"))?,
        "I am immutable: append"
    );

    // 7. Verify lower file remains unchanged
    assert_eq!(
        read_to_string(work.lower("read_only.txt"))?,
        "I am immutable"
    );

    Ok(())
}

/// Verifies that faccessat returns EACCES for X_OK on a non-executable file.
#[apply(gauntlet_test)]
fn test_faccessat_x_ok_no_exec_permission(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", MountMode::ReadOnly, |bind| {
        write(bind.join("not_executable.txt"), "#!/bin/bash\necho hello")?;

        Ok(())
    });

    // File is NOT executable, so [ -x ... ] returns 1 (false)
    // Exit code 1 means the test condition failed (file not executable)
    gauntlet.sh("[ -x /work/not_executable.txt ]").run().exit(1);

    Ok(())
}

/// Verifies that faccessat returns True for valid permissions.
#[apply(gauntlet_test)]
fn test_faccessat_valid_permissions(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", MountMode::DefaultReadWrite, |bind| {
        write(bind.join("writable_file.txt"), "content")?;

        Ok(())
    });

    // Test write access (W_OK = 2) - should return 0 (access granted)
    gauntlet
        .helper_sh("access /work/writable_file.txt 2")
        .run()
        .ok()
        .stdout(|o| o.contains("access"));

    // Test read access (R_OK = 4) - should return 0 (access granted)
    gauntlet
        .helper_sh("access /work/writable_file.txt 4")
        .run()
        .ok()
        .stdout(|o| o.contains("access"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_openat2_copy_up(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |work| {
        write(work.lower("openat2_victim.txt"), "original")?;

        Ok(())
    });

    // FIXME: "O_RDWR = 2" -- figure out meaning and possibly correct test conditions
    // 2. Invoke openat2 via mirage internal test helper
    // O_RDWR = 2
    gauntlet
        .helper_sh("openat2 /work/openat2_victim.txt 66")
        .run()
        .ok()
        .overlay("/work", |work| {
            let content = read_to_string(work.upper("openat2_victim.txt"))?;
            assert_eq!(content, "modified");

            Ok(())
        });

    Ok(())
}

#[apply(gauntlet_test)]
fn test_stat_symlinks(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |work| {
        write(work.lower("target.txt"), "target content")?;
        symlink("target.txt", work.lower("link_to_target"))?;

        Ok(())
    });

    gauntlet.sh("ls -l /work/link_to_target").run().ok();

    gauntlet.sh("[ -L /work/link_to_target ]").run().ok();

    Ok(())
}

#[apply(gauntlet_test)]
fn test_utimensat_nofollow(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |work| {
        write(work.lower("target.txt"), "target content")?;
        symlink("target.txt", work.lower("link_to_target"))?;

        Ok(())
    });

    // Use mirage test helper to invoke utimensat with AT_SYMLINK_NOFOLLOW
    // This sets mtime to 2000000000 seconds (Feb 18, 2033)
    gauntlet
        .helper_sh("utime /work/link_to_target 2000000000")
        .run()
        .ok();

    // Verify symlink mtime was changed (but not target)
    assert_eq!(
        gauntlet
            .upper("/work", "link_to_target")
            .symlink_metadata()?
            .mtime(),
        2000000000_i64
    );

    // Verify original symlink mtime in lower layer was NOT changed
    assert_ne!(
        gauntlet
            .lower("/work", "link_to_target")
            .symlink_metadata()?
            .mtime(),
        2000000000_i64
    );

    // Verify target was NOT modified (remains unchanged in lower layer, not copied up)
    assert!(!gauntlet.upper("/work", "target.txt").exists());
    assert_ne!(
        gauntlet
            .lower("/work", "target.txt")
            .symlink_metadata()?
            .mtime(),
        2000000000_i64
    );

    Ok(())
}

/// close_range operates on file descriptors, not paths, so it passes through
/// to the host kernel. These tests verify that the syscall interception works
/// correctly and returns expected values.
#[apply(gauntlet_test)]
fn test_close_range_basic(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .helper_sh("close_range 100 110 0")
        .run()
        .ok()
        .stdout(|o| o.line("close_range(100, 110, 0) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_close_range_fd_tracking(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", MountMode::DefaultReadWrite, |_| Ok(()));

    let work = gauntlet.bind("/work");

    let test_file = work.join("close_range_test.txt");
    write(&test_file, "test content")?;

    let result = gauntlet
        .helper_sh("openat2 /work/close_range_test.txt 66")
        .run()
        .ok();

    let fd = result
        .stdout
        .single_match_single_capture(r"FD: (\d+)")
        .parse::<i32>()?;

    gauntlet
        .helper_sh(format!("close_range {} {} 0", fd, fd))
        .run()
        .ok();

    gauntlet
        .helper_sh("openat --dirfd 1000000 /nonexistent")
        .run()
        .exit(9)
        .stdout(|o| o.contains("EBADF"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_close_range_cloexec_flag(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .helper_sh("close_range 100 110 4")
        .run()
        .ok()
        .stdout(|o| o.line("close_range(100, 110, 4) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_close_range_unshare_flag(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .helper_sh("close_range 100 110 2")
        .run()
        .ok()
        .stdout(|o| o.line("close_range(100, 110, 2) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_exec_virtual_ancestor_forbidden(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Standard setup plus a nested mount to create a virtual ancestor /work/a
    let gauntlet =
        gauntlet.with_tmp_bind_mount("/work/a/b", MountMode::DefaultReadWrite, |_| Ok(()));

    // Verify that attempting to execute a virtual ancestor (e.g. virtually a directory)
    // fails with exit code 126 (POSIX shell exit code for "file found but not executable")
    gauntlet.sh("/work/a").run().exit(EXIT_SHELL_NOT_EXECUTABLE);

    Ok(())
}

#[apply(gauntlet_test)]
fn test_exec_concurrent_stress(
    #[case] gauntlet: Gauntlet,
    #[values("execve", "execveat")] variant: &str,
) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));

    let result = gauntlet
        .helper_cmd()
        .args(&[
            "-p",
            "-t",
            "10",
            "-r",
            &format!("exec {} /bin/ls -1 /", variant),
        ])
        .run()
        .ok();

    let lines: Vec<String> = result.stdout.read_lines_ok().collect();
    assert!(!lines.is_empty(), "Expected output from stress test");

    let mut sorted_lines = lines.clone();
    sorted_lines.sort_by(|a, b| {
        let prefix_a = a.split(':').next().unwrap_or("");
        let prefix_b = b.split(':').next().unwrap_or("");
        prefix_a.cmp(prefix_b)
    });

    let mut thread_groups: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    for line in &sorted_lines {
        let prefix = line.split(':').next().unwrap_or("").to_string();
        let content = line
            .split_once(": ")
            .map(|(_, c)| c.to_string())
            .unwrap_or_default();
        thread_groups.entry(prefix).or_default().push(content);
    }

    let thread_count = thread_groups.len();
    assert_eq!(
        thread_count, 10,
        "Expected 10 thread groups, got {}. Lines:\n{:?}",
        thread_count, sorted_lines
    );

    let reference_thread = thread_groups.keys().next().unwrap();
    let reference_ls_lines: Vec<String> = thread_groups[reference_thread]
        .iter()
        .filter(|l| !l.starts_with("exec"))
        .cloned()
        .collect();

    assert!(
        !reference_ls_lines.is_empty(),
        "Expected ls output lines in reference thread, got: {:?}",
        thread_groups[reference_thread]
    );

    for (prefix, lines) in &thread_groups {
        let ls_lines: Vec<String> = lines
            .iter()
            .filter(|l| !l.starts_with("exec"))
            .cloned()
            .collect();
        assert_eq!(
            ls_lines.len(),
            reference_ls_lines.len(),
            "Thread {} has {} ls lines, expected {} (same as reference)",
            prefix,
            ls_lines.len(),
            reference_ls_lines.len()
        );

        for (i, (got, expected)) in ls_lines.iter().zip(reference_ls_lines.iter()).enumerate() {
            assert_eq!(
                got, expected,
                "Thread {} ls line {} differs from reference",
                prefix, i
            );
        }

        let exit_line = lines.iter().find(|l| l.starts_with("exec"));
        assert!(
            exit_line.is_some(),
            "Thread {} missing exec exit line",
            prefix
        );
        assert!(
            exit_line.unwrap().contains("exit(0)"),
            "Thread {} exec did not exit 0: {}",
            prefix,
            exit_line.unwrap()
        );
    }

    Ok(())
}

/// Verifies partial virtualization: rmdir on a path that spans multiple mounts.
/// The path /work/outer contains a nested mount /work/outer/inner.
/// rmdir on /work/outer/inner/subdir should be handled by the inner mount.
#[apply(gauntlet_test)]
fn test_rmdir_partial_virtualization(#[case] gauntlet: Gauntlet) -> Result<()> {
    // FIXME: Make this test actually validate something (it doesn't look like its doing anything useful)

    // Create a Gauntlet with a nested mount
    let gauntlet = gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .with_basic_tmp_overlay_mount("/work/outer/inner", |_| Ok(()));

    // Create a directory in the inner mount (fully virtualized)
    gauntlet.sh("mkdir -p /work/outer/inner/subdir").run().ok();

    // Create a file inside
    gauntlet
        .sh("touch /work/outer/inner/subdir/file.txt")
        .run()
        .ok();

    // Remove the file (creates whiteout in inner mount's upper)
    gauntlet
        .sh("rm /work/outer/inner/subdir/file.txt")
        .run()
        .ok();

    // rmdir on the now-empty directory should succeed via virtual rmdir
    gauntlet.sh("rmdir /work/outer/inner/subdir").run().ok();

    Ok(())
}

#[apply(gauntlet_test)]
fn test_rmdir_fully_virtualized(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        create_dir(overlay.lower("test_dir"))?;
        write(overlay.lower("test_dir/file.txt"), "target content")?;

        Ok(())
    });

    gauntlet
        .sh("rm /work/test_dir/file.txt && rmdir /work/test_dir")
        .run()
        .ok();

    assert!(!gauntlet.upper("/work", "test_dir").exists());
    assert!(gauntlet.upper("/work", ".wh.test_dir").exists());

    Ok(())
}

#[apply(gauntlet_test)]
fn test_rmdir_mount_point_forbidden(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet =
        gauntlet.with_tmp_bind_mount("/work/mymount", MountMode::DefaultReadWrite, |_| Ok(()));

    gauntlet
        .sh("rmdir /work/mymount")
        .run()
        .exit(1)
        .stderr(|e| e.matches("(?i:resource busy)"));

    Ok(())
}

/// Test rmdir on ancestor of mount point should also fail (EBUSY).
/// In Linux, you cannot rmdir a directory that is an ancestor of a mount point.
/// This test verifies that rmdir on /work/parent (ancestor of /work/parent/child mount) fails with EBUSY.
#[apply(gauntlet_test)]
fn test_rmdir_ancestor_of_mount_forbidden(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Create a writable /work mount and a nested mount at /work/parent/child
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work/parent/child", |_| Ok(()));

    // /work/parent is a virtual ancestor of the /work/parent/child mount
    // rmdir on it should fail with EBUSY
    gauntlet
        .sh("rmdir /work/parent")
        .run()
        .exit(1)
        .stderr(|e| e.matches("(?i)resource busy"));

    Ok(())
}

/// Test rename FROM a mount point should fail (EBUSY).
#[apply(gauntlet_test)]
fn test_rename_from_mount_point_forbidden(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .with_basic_tmp_overlay_mount("/work/mymount", |_| Ok(()));

    // Create a file inside the mount
    gauntlet.sh("touch /work/mymount/file.txt").run().ok();

    // Try to rename the mount point itself - should fail with EBUSY
    gauntlet
        .sh("mv /work/mymount /work/mymount_renamed")
        .run()
        .exit(1)
        .stderr(|e| e.matches("(?i)resource busy"));

    Ok(())
}

/// Test rename TO a mount point - in Linux this is ALLOWED (you can move files into a mounted directory).
/// The EBUSY is only for renaming the mount point itself.
#[apply(gauntlet_test)]
fn test_rename_to_mount_point_allowed(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .with_basic_tmp_overlay_mount("/work/mymount", |_| Ok(()));

    // Create a file outside the mount
    gauntlet.sh("touch /work/other.txt").run().ok();

    // Renaming INTO a mount point should work (it's just a directory)
    gauntlet
        .sh("mv /work/other.txt /work/mymount/other.txt")
        .run()
        .ok();

    // Verify file is now in the inner mount, and not in the outer mount
    assert!(
        gauntlet.upper("/work/mymount", "other.txt").exists(),
        "File should exist in inner mount's upper"
    );
    assert!(
        !gauntlet.upper("/work", "other.txt").exists(),
        "File should not exist in outer mount's upper"
    );

    Ok(())
}

/// Test rename involving ancestor of mount point should fail (EBUSY).
#[apply(gauntlet_test)]
fn test_rename_ancestor_of_mount_forbidden(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .with_basic_tmp_overlay_mount("/work/parent/child", |_| Ok(()));

    // First create the parent directory
    gauntlet.sh("mkdir -p /work/parent").run().ok();

    // Try to rename /work/parent (ancestor of mount) - should fail with EBUSY
    gauntlet
        .sh("mv /work/parent /work/parent_renamed")
        .run()
        .exit(1)
        .stderr(|e| e.matches("(?i)resource busy"));

    Ok(())
}

/// Test rename on ancestor of mount point that doesn't physically exist yet should also fail (EBUSY).
/// From the guest's perspective, /work/parent is an ancestor of /work/parent/child mount
/// regardless of whether it exists on the host.
#[apply(gauntlet_test)]
fn test_rename_nonexistent_ancestor_of_mount_forbidden(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .with_basic_tmp_overlay_mount("/work/parent/child", |_| Ok(()));

    // Do NOT create /work/parent - it doesn't exist yet
    // Try to rename it anyway. Mirage mocks stat() for mount ancestors,
    // so 'mv' will think it exists and proceed to call rename().
    gauntlet
        .sh("mv /work/parent /work/parent_renamed")
        .run()
        .exit(1)
        .stderr(|e| e.matches("(?i)resource busy"));

    Ok(())
}

// ============================================================================
// Tests for virtualization state handling across different syscalls
// ============================================================================

/// Test unlink on transparent fallback (path outside mounts, needs identity mount)
#[apply(gauntlet_test)]
fn test_unlink_transparent_fallback(mut gauntlet: Gauntlet) -> Result<()> {
    let host_path = gauntlet.add_tmp_identity_mount(MountMode::ReadWrite);

    let host_file = host_path.join("file.txt");
    write(&host_file, "content")?;

    gauntlet
        .sh(format!("rm {}", host_file.display()))
        .run()
        .ok();

    assert!(!host_file.exists(), "File should be removed from host");

    Ok(())
}

/// Test unlink on fully virtualized path (creates whiteout when file exists in lower)
#[apply(gauntlet_test)]
fn test_unlink_fully_virtualized(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("to_be_deleted.txt"), "Goodbye world")?;

        Ok(())
    });

    // The lower layer already has "to_be_deleted.txt" - this is key!
    // Unlinking a file from lower should create whiteout, not delete from lower

    // First verify we can read the file from lower
    gauntlet.sh("cat /work/to_be_deleted.txt").run().ok();

    // Unlink should create whiteout (hide lower file)
    gauntlet.sh("rm /work/to_be_deleted.txt").run().ok();

    // Verify whiteout was created in upper
    assert!(
        gauntlet.upper("/work", ".wh.to_be_deleted.txt").exists(),
        "Whiteout should exist"
    );

    // Verify lower layer is untouched
    assert!(
        gauntlet.lower("/work", "to_be_deleted.txt").exists(),
        "Lower should be untouched"
    );

    // Verify file is now hidden from guest
    gauntlet.sh("cat /work/to_be_deleted.txt").run().exit(1);

    Ok(())
}

/// Test unlink on partially virtualized path (nested mount)
#[apply(gauntlet_test)]
fn test_unlink_partial_virtualization(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .with_basic_tmp_overlay_mount("/work/outer/inner", |overlay| {
            // Create a file in lower of the nested mount
            write(overlay.lower("lower_file.txt"), "lower content")?;
            Ok(())
        });

    // Unlink from guest should create whiteout in INNER mount's upper
    gauntlet
        .sh("rm /work/outer/inner/lower_file.txt")
        .run()
        .ok();

    // Verify whiteout was created in inner mount's upper (not main upper)
    assert_eq!(
        read_to_string(gauntlet.upper("/work/outer/inner", ".wh.lower_file.txt"))?,
        "",
        "Empty whiteout marker file should exist in inner mount's upper"
    );

    // Verify lower is untouched
    assert_eq!(
        read_to_string(gauntlet.lower("/work/outer/inner", "lower_file.txt"))?,
        "lower content",
        "Original file should remain untouched in Inner mount's lower"
    );

    Ok(())
}

/// Test unlink where parent directory exists in lower but the file itself doesn't.
/// This should NOT create a whiteout because the file never existed in lower.
/// This mirrors the mkdir/rmdir cycle bug but for file deletion.
#[apply(gauntlet_test)]
fn test_unlink_no_whiteout_for_upper_only_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        // Create parent directory in LOWER layer
        create_dir(overlay.lower("parent_dir"))?;
        Ok(())
    });

    // Create a file in parent_dir via guest (goes to upper)
    let file_path = "/work/parent_dir/upper_file.txt";
    gauntlet
        .sh(format!("echo 'content' > {}", file_path))
        .run()
        .ok();

    // Verify file exists in upper
    assert!(
        gauntlet
            .upper("/work", "parent_dir/upper_file.txt")
            .is_file(),
        "File should exist in upper after creation"
    );

    // Unlink the file
    gauntlet.sh(format!("rm {}", file_path)).run().ok();

    // Verify file is gone
    assert!(
        !gauntlet
            .upper("/work", "parent_dir/upper_file.txt")
            .exists(),
        "File should be removed after unlink"
    );

    // CRITICAL: No whiteout should exist because the file never existed in lower
    assert!(
        !gauntlet
            .upper("/work", "parent_dir/.wh.upper_file.txt")
            .exists(),
        "Whiteout should NOT exist (file never existed in lower)"
    );

    Ok(())
}

/// Test unlink with multiple lower layers - file exists in one lower layer.
/// Whiteout MUST be created because the file shadows something in a lower layer.
#[apply(gauntlet_test)]
fn test_unlink_whiteout_across_multiple_lower_layers(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        // Create file in the first (lowest) lower layer
        write(overlay.lower("shadowed_file.txt"), "from lower")?;
        Ok(())
    });

    // Create the same file in upper (shadowing the lower)
    write(gauntlet.upper("/work", "shadowed_file.txt"), "from upper")?;

    // Unlink should create whiteout because file exists in lower
    gauntlet.sh("rm /work/shadowed_file.txt").run().ok();

    // Whiteout MUST exist because file was shadowing something in lower
    assert!(
        gauntlet.upper("/work", ".wh.shadowed_file.txt").exists(),
        "Whiteout should exist (file shadowed something in lower)"
    );

    // Lower should be untouched
    assert_eq!(
        read_to_string(gauntlet.lower("/work", "shadowed_file.txt"))?,
        "from lower",
        "Lower layer file should be untouched"
    );

    Ok(())
}

/// Test unlink with TWO lower layers where file exists only in the FIRST (lowest) layer.
/// This verifies that the fix checks ALL lower layers, not just the last one.
#[apply(gauntlet_test)]
fn test_unlink_whiteout_checks_all_lower_layers(#[case] gauntlet: Gauntlet) -> Result<()> {
    use gauntlet::AutoTmpOverlayLayerSpec::{Lower, Upper};

    let gauntlet = gauntlet.with_tmp_overlay_mount(
        "/work",
        &[Lower, Lower, Upper { work_dir: true }],
        |overlay| {
            // File only in the FIRST (lowest) lower layer, not the second
            write(overlay.lower("deep_file.txt"), "from deepest layer")?;
            Ok(())
        },
    );

    // Create the same file in upper (shadowing both lowers)
    write(gauntlet.upper("/work", "deep_file.txt"), "from upper")?;

    // Unlink should create whiteout because file exists in lower1
    gauntlet.sh("rm /work/deep_file.txt").run().ok();

    // Whiteout MUST exist even though file doesn't exist in lower2 (the "last" lower)
    assert!(
        gauntlet.upper("/work", ".wh.deep_file.txt").exists(),
        "Whiteout should exist (file shadowed something in lower layer 1)"
    );

    // Lower1 should be untouched
    assert_eq!(
        read_to_string(gauntlet.lower("/work", "deep_file.txt"))?,
        "from deepest layer",
        "Lowest layer file should be untouched"
    );

    Ok(())
}

/// Test that creating a NEW file in a directory that exists in lower
/// correctly creates a file (not a directory) in upper.
/// This tests the found_lower_path handling in the copy-up logic.
#[apply(gauntlet_test)]
fn test_write_new_file_in_lower_parent(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        // Create parent directory in LOWER layer
        create_dir(overlay.lower("parent"))?;
        Ok(())
    });

    // Create a NEW file in the parent (file doesn't exist in lower)
    let file_path = "/work/parent/new_file.txt";
    gauntlet
        .sh(format!("echo 'file content' > {}", file_path))
        .run()
        .ok();

    // Verify the file was created as a FILE (not a directory) in upper
    let upper_file = gauntlet.upper("/work", "parent/new_file.txt");
    assert!(upper_file.is_file(), "Should be a file, not a directory");
    assert!(!upper_file.is_dir(), "Should NOT be a directory");

    // Verify the content
    let content = read_to_string(&upper_file)?;
    assert_eq!(
        content.trim(),
        "file content",
        "File should contain expected content"
    );

    Ok(())
}

/// Test readdir correctly filters whiteouts across multiple layers.
/// This verifies that whiteouts from lower layers properly hide files
/// and that files in upper layers resurrect whiteouts.
#[apply(gauntlet_test)]
fn test_readdir_whiteout_filtering(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        // Create files in lower layer
        write(overlay.lower("visible.txt"), "lower content")?;
        write(overlay.lower("will_be_whiteout.txt"), "lower content")?;
        Ok(())
    });

    // Create a whiteout in upper to hide will_be_whiteout.txt
    write(gauntlet.upper("/work", ".wh.will_be_whiteout.txt"), "")?;

    // List directory from guest
    let result = gauntlet.sh("ls /work").run().ok();

    // visible.txt should appear (from lower, not whiteouted)
    assert!(
        result.stdout.contains("visible.txt"),
        "visible.txt should appear in readdir"
    );

    // will_be_whiteout.txt should NOT appear (whiteouted)
    assert!(
        !result.stdout.contains("will_be_whiteout.txt"),
        "will_be_whiteout.txt should be hidden by whiteout"
    );

    // Whiteout marker itself should NOT appear
    assert!(
        !result.stdout.contains(".wh."),
        "Whiteout markers should not appear in readdir"
    );

    Ok(())
}

/// Test readdir with opaque directory - lower layer contents should be hidden.
#[apply(gauntlet_test)]
fn test_readdir_opaque_directory(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        // Create directory with files in lower layer
        create_dir(overlay.lower("opaque_dir"))?;
        write(overlay.lower("opaque_dir/lower_file.txt"), "lower")?;
        Ok(())
    });

    // Create opaque directory in upper (hides all lower contents)
    create_dir(gauntlet.upper("/work", "opaque_dir"))?;
    write(gauntlet.upper("/work", "opaque_dir/.wh..wh..opq"), "")?;
    // Add a file in the upper opaque directory
    write(
        gauntlet.upper("/work", "opaque_dir/upper_file.txt"),
        "upper",
    )?;

    // List directory from guest
    let result = gauntlet.sh("ls /work/opaque_dir").run().ok();

    // upper_file.txt should appear
    assert!(
        result.stdout.contains("upper_file.txt"),
        "upper_file.txt should appear in opaque dir"
    );

    // lower_file.txt should NOT appear (hidden by opaque marker)
    assert!(
        !result.stdout.contains("lower_file.txt"),
        "lower_file.txt should be hidden by opaque marker"
    );

    Ok(())
}

/// Test rename within upper layer - should NOT create whiteout for file that never existed in lower.
#[apply(gauntlet_test)]
fn test_rename_no_whiteout_for_upper_only(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        // Create parent directory in lower
        create_dir(overlay.lower("parent"))?;
        Ok(())
    });

    // Create a file in parent via guest (triggers copy-up of parent to upper)
    gauntlet
        .sh("echo 'content' > /work/parent/file.txt")
        .run()
        .ok();

    // Rename the file within upper
    gauntlet
        .sh("mv /work/parent/file.txt /work/parent/renamed.txt")
        .run()
        .ok();

    // Verify rename worked
    assert!(
        gauntlet.upper("/work", "parent/renamed.txt").is_file(),
        "Renamed file should exist"
    );
    assert!(
        !gauntlet.upper("/work", "parent/file.txt").exists(),
        "Original file should be gone"
    );

    // No whiteout for file.txt since it never existed in lower
    assert!(
        !gauntlet.upper("/work", "parent/.wh.file.txt").exists(),
        "No whiteout for file that never existed in lower"
    );

    Ok(())
}

/// Test rename where source shadows a lower layer - whiteout SHOULD be created.
#[apply(gauntlet_test)]
fn test_rename_whiteout_for_shadowed_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        // Create file in lower
        write(overlay.lower("file.txt"), "lower content")?;
        Ok(())
    });

    // Create same file in upper (shadowing lower)
    write(gauntlet.upper("/work", "file.txt"), "upper content")?;

    // Rename the file
    gauntlet
        .sh("mv /work/file.txt /work/renamed.txt")
        .run()
        .ok();

    // Verify rename worked
    assert!(
        gauntlet.upper("/work", "renamed.txt").is_file(),
        "Renamed file should exist"
    );
    assert!(
        !gauntlet.upper("/work", "file.txt").exists(),
        "Original file should be gone"
    );

    // Whiteout for file.txt IS needed since it shadowed something in lower
    assert!(
        gauntlet.upper("/work", ".wh.file.txt").exists(),
        "Whiteout needed for file that shadowed lower"
    );

    // Lower should be untouched
    assert_eq!(
        read_to_string(gauntlet.lower("/work", "file.txt"))?,
        "lower content",
        "Lower layer should be untouched"
    );

    Ok(())
}

/// Test mkdir on transparent fallback (creates on host).
/// Only runs on host_passthru and host_bind variants because Alpine's /tmp
/// bind mount shadows identity mounts added inside /tmp.
#[apply(gauntlet_test)]
fn test_mkdir_transparent_fallback(#[case] gauntlet: Gauntlet) -> Result<()> {
    let tmp_dir = TempDir::new()?;

    // Create a host directory and identity-mount it for true host passthrough
    let gauntlet = gauntlet.with_identity_mount(tmp_dir.path(), MountMode::ReadWrite);

    let target_mkdir_path = tmp_dir.path().join("a/b/c");

    // mkdir in the host path should create on host
    gauntlet
        .sh(format!("mkdir -p {}", target_mkdir_path.display()))
        .run()
        .ok();

    // Verify created on host
    assert!(target_mkdir_path.is_dir(), "Directory should exist on host");

    Ok(())
}

/// Test mkdir on fully virtualized path (creates in upper)
#[apply(gauntlet_test)]
fn test_mkdir_fully_virtualized(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));

    // mkdir in virtualized space should create in upper
    gauntlet.sh("mkdir -p /work/virtual_dir/sub").run().ok();

    // Verify created in upper (not host root)
    assert!(
        gauntlet.upper("/work", "virtual_dir/sub").is_dir(),
        "Directory should have been created in upper"
    );

    for host_path_candidate in ["/virtual_dir", "virtual_dir", "/work/virtual_dir"] {
        assert!(
            !Path::new(host_path_candidate).exists(),
            "Should NOT have been created on host, but found: {:?}",
            host_path_candidate,
        );
    }

    Ok(())
}

/// Test mkdir on partially virtualized path (nested mount).
///
/// NOTE: This test is SKIPPED because nested overlay mounts require:
/// 1. Updating guest CWD when virtual ancestor mkdir is suppressed
/// 2. Checking for more-specific nested mounts during component-by-component resolution
/// Test mkdir on partially virtualized path (nested mount).
#[apply(gauntlet_test)]
fn test_mkdir_partial_virtualization(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .with_basic_tmp_overlay_mount("/work/outer/inner", |_| Ok(()));

    // mkdir in inner mount should create in inner mount's upper
    gauntlet.sh("mkdir -p /work/outer/inner/nested").run().ok();

    let expected_path = gauntlet.upper("/work/outer/inner", "nested");

    // Verify created in inner mount's upper
    assert!(
        expected_path.is_dir(),
        "Directory should have been created in inner mount's upper at {:?}",
        expected_path
    );

    Ok(())
}

#[apply(gauntlet_test)]
fn test_nested_fork_chain(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Nested shell with command substitution and pipes
    gauntlet
        .sh(r#"sh -c "sh -c 'echo nested_fork | cat' | grep nested""#)
        .run()
        .ok();

    Ok(())
}

/// Test rename across mount boundaries - this is tricky!
#[apply(gauntlet_test)]
fn test_rename_cross_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .with_basic_tmp_overlay_mount("/work/extra", |_| Ok(()));

    // Create file in first location
    gauntlet.sh("touch /work/source.txt").run().ok();

    // Rename to different mount (in same parent)
    // /work/source.txt -> /work/extra/target.txt
    gauntlet
        .sh("mv /work/source.txt /work/extra/target.txt")
        .run()
        .ok();

    // Verify file moved to extra mount's upper
    assert!(
        gauntlet.upper("/work/extra", "target.txt").exists(),
        "File should exist in extra mount's upper",
    );
    assert!(
        !gauntlet.upper("/work", "target.txt").exists(),
        "File should NOT exist in work mount's upper",
    );

    Ok(())
}

/// Test rename from transparent passthrough to virtualized overlay.
/// Uses identity mount so the source file is accessed via transparent passthrough.
#[apply(gauntlet_test)]
fn test_rename_transparent_to_virtual(mut gauntlet: Gauntlet) -> Result<()> {
    // Create a host directory and identity-mount it for true host passthrough
    let host_path = gauntlet.add_tmp_identity_mount(MountMode::ReadWrite);

    // Then add overlay mount
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));

    // Create source file on HOST (inside the identity-mounted directory)
    let source_path = host_path.join("source.txt");
    write(&source_path, "content")?;

    // Rename from transparent passthrough to virtualized overlay
    gauntlet
        .sh(format!("mv {} /work/target.txt", source_path.display()))
        .run()
        .ok();

    // Verify file is now in /work's upper layer
    assert_eq!(
        read_to_string(gauntlet.upper("/work", "target.txt"))?,
        "content",
        "File should have been moved to work upper",
    );

    // Verify source file no longer exists on host
    assert!(
        !source_path.exists(),
        "Source file should not remain on host"
    );

    Ok(())
}

/// Test stat on transparent path
#[apply(gauntlet_test)]
fn test_stat_transparent_fallback(mut gauntlet: Gauntlet) -> Result<()> {
    // Create a host directory and identity-mount it for true host passthrough
    let host_path = gauntlet.add_tmp_identity_mount(MountMode::ReadWrite);

    let host_file = host_path.join("file.txt");
    write(&host_file, "content")?;

    // stat on transparent path should work (host handles it)
    gauntlet
        .sh(format!("stat {}", host_file.display()))
        .run()
        .ok();

    Ok(())
}

/// Test stat on fully virtualized path
#[apply(gauntlet_test)]
fn test_stat_fully_virtualized(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));

    // Create file in virtualized space
    gauntlet.sh("touch /work/stat_test.txt").run().ok();

    // stat should work on virtualized path (use ls -l as portable alternative)
    gauntlet.sh("ls -l /work/stat_test.txt").run().ok();

    Ok(())
}

/// Test stat on partially virtualized path
#[apply(gauntlet_test)]
fn test_stat_partial_virtualization(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .with_basic_tmp_overlay_mount("/work/outer/inner", |_| Ok(()));

    // Create file in inner mount
    gauntlet.sh("touch /work/outer/inner/file.txt").run().ok();

    // ls -l should work
    gauntlet.sh("ls -l /work/outer/inner/file.txt").run().ok();

    Ok(())
}

/// Test readdir with partial virtualization (layer merging)
#[apply(gauntlet_test)]
fn test_readdir_partial_virtualization(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .with_basic_tmp_overlay_mount("/work/mount1", |overlay| {
            // Create files in lower of mount
            write(overlay.lower("lower_file.txt"), "lower")?;

            // Create files in upper of mount
            write(overlay.upper("upper_file.txt"), "upper")?;

            Ok(())
        });

    // readdir should show merged contents from both layers
    gauntlet
        .sh("ls /work/mount1/")
        .run()
        .ok()
        .stdout(|o| o.contains_all(&["lower_file.txt", "upper_file.txt"]));

    Ok(())
}

/// Test readdir with transparent fallback - should show host contents
#[apply(gauntlet_test)]
fn test_readdir_transparent_fallback(#[case] mut gauntlet: Gauntlet) -> Result<()> {
    let host_path = gauntlet.add_tmp_identity_mount(MountMode::ReadWrite);

    write(host_path.join("host_file.txt"), "host")?;

    gauntlet
        .sh(format!("ls {}", host_path.display()))
        .run()
        .ok()
        .stdout(|o| o.contains("host_file.txt"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_chmod_on_lower_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("read_only.txt"), "I am immutable")?;

        Ok(())
    });

    gauntlet.sh("chmod 600 /work/read_only.txt").run().ok();

    assert_eq!(
        gauntlet.upper("/work", "read_only.txt").metadata()?.mode(),
        0o100600,
        "File should have been copied up with modified rights applied",
    );

    assert_eq!(
        gauntlet.lower("/work", "read_only.txt").metadata()?.mode(),
        0o100644,
        "Lower file should not have modified rights applied",
    );

    Ok(())
}

#[apply(gauntlet_test)]
fn test_recursive_rm(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        create_dir(overlay.lower("existing_dir"))?;
        write(overlay.lower("existing_dir/file.txt"), "deep contents")?;

        Ok(())
    });

    // Use absolute paths to bypass CWD issues in nested tools
    gauntlet.sh("rm /work/existing_dir/file.txt").run().ok();

    // Test rmdir on directory containing only a whiteout
    // Use rm -r which uses unlinkat with AT_REMOVEDIR
    gauntlet.sh("rm -r /work/existing_dir").run().ok();

    assert!(!gauntlet.upper("/work", "existing_dir/file.txt").is_file());
    assert!(!gauntlet.upper("/work", "existing_dir").is_dir());
    assert_eq!(
        read_to_string(gauntlet.upper("/work", ".wh.existing_dir"))?,
        "",
        "Empty whiteout file for deleted directory should have been created in upper"
    );

    Ok(())
}

#[apply(gauntlet_test)]
fn test_append_mode(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("read_only.txt"), "I am immutable")?;

        Ok(())
    });

    gauntlet
        .sh("echo ' - append' >> /work/read_only.txt")
        .run()
        .ok();

    assert_eq!(
        read_to_string(gauntlet.upper("/work", "read_only.txt"))?,
        "I am immutable - append\n",
        "File should have been copied up and appended",
    );

    assert_eq!(
        read_to_string(gauntlet.lower("/work", "read_only.txt"))?,
        "I am immutable",
        "Lower file should remain unchanged",
    );

    Ok(())
}

#[apply(gauntlet_test)]
fn test_whiteout_resurrection(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("read_only.txt"), "I am immutable")?;

        Ok(())
    });

    gauntlet.sh("rm /work/read_only.txt").run().ok();
    assert!(gauntlet.upper("/work", ".wh.read_only.txt").is_file());

    gauntlet
        .sh("echo -n 'resurrected' > /work/read_only.txt")
        .run()
        .ok();

    assert!(!gauntlet.upper("/work", ".wh.read_only.txt").exists());
    assert_eq!(
        read_to_string(gauntlet.upper("/work", "read_only.txt"))?,
        "resurrected",
        "File should have been resurrected with expected content",
    );
    assert_eq!(
        read_to_string(gauntlet.lower("/work", "read_only.txt"))?,
        "I am immutable",
        "Lower file should remain unchanged",
    );

    Ok(())
}

#[apply(gauntlet_test)]
fn test_stat_consistency(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("read_only.txt"), "I am immutable")?;

        Ok(())
    });

    // Read size from lower
    gauntlet
        .sh("test $(stat -c %s /work/read_only.txt) -eq 14")
        .run()
        .ok();

    // Modify and check new size
    gauntlet
        .sh("echo 'new content' > /work/read_only.txt")
        .run()
        .ok();
    gauntlet
        .sh("test $(stat -c %s /work/read_only.txt) -eq 12")
        .run()
        .ok();

    Ok(())
}

#[apply(gauntlet_test)]
fn test_deep_nesting(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));

    gauntlet.sh("mkdir -p /work/a/b/c/d/e").run().ok();
    gauntlet.sh("touch /work/a/b/c/d/e/anchor").run().ok();
    gauntlet.sh("stat -c %n /work/a/b/c/d/e/anchor").run().ok();

    assert!(gauntlet.upper("/work", "a/b/c/d/e/anchor").is_file());

    Ok(())
}

#[apply(gauntlet_test)]
fn test_batch_operations(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));

    gauntlet
        .sh("for i in $(seq 1 20); do touch /work/file_$i.txt; done")
        .run()
        .ok();

    for i in 1..=20 {
        let filename = format!("file_{}.txt", i);
        assert!(
            gauntlet.upper("/work", &filename).is_file(),
            "Upper file 1-20 ({}) should have been created",
            filename,
        );
    }

    gauntlet
        .sh("for i in $(seq 1 10); do echo -n mutation_$i > /work/file_$i.txt; done")
        .run()
        .ok();

    for i in 1..=10 {
        let filename = format!("file_{}.txt", i);
        let content = read_to_string(gauntlet.upper("/work", &filename))?;
        assert_eq!(
            content,
            format!("mutation_{}", i),
            "Upper file 1-10 ({}) should be mutated",
            filename,
        );
    }

    for i in 11..=20 {
        let filename = format!("file_{}.txt", i);
        let content = read_to_string(gauntlet.upper("/work", &filename))?;
        assert_eq!(
            content, "",
            "Upper file 11-20 ({}) should be empty (unmodified)",
            filename,
        );
    }

    Ok(())
}

#[apply(gauntlet_test)]
fn test_command_substitution(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));

    gauntlet
        .sh("echo -n $(echo -n hello | tr a-z A-Z) > /work/caps.txt")
        .run()
        .ok();

    let content = read_to_string(gauntlet.upper("/work", "caps.txt"))?;
    assert_eq!(content, "HELLO");

    Ok(())
}

// FIXME: There's nothing "cross-layer" about this:
// FIXME: Figure out whether the test is meaningful as it stands,
// FIXME: or whether we should modify it and/or create a new test
// FIXME: which is *actually* cross-layer. Compare with other linking
// FIXME: tests to determine if this test is needed or is a duplication
#[apply(gauntlet_test)]
fn test_cross_layer_symlink(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("read_only.txt"), "I am immutable")?;

        Ok(())
    });

    gauntlet
        .sh("ln -s /work/read_only.txt /work/link")
        .run()
        .ok();
    gauntlet.sh("grep immutable /work/link").run().ok();

    let target = read_link(gauntlet.upper("/work", "link"))?;
    assert_eq!(&*target.to_string_lossy(), "/work/read_only.txt");

    Ok(())
}

#[apply(gauntlet_test)]
fn test_rename_between_upper_dirs(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));

    gauntlet.sh("mkdir /work/dir1 /work/dir2").run().ok();
    gauntlet.sh("touch /work/dir1/item").run().ok();
    gauntlet
        .sh("mv /work/dir1/item /work/dir2/item_moved")
        .run()
        .ok();

    assert!(!gauntlet.upper("/work", "dir1/item").exists());
    assert!(gauntlet.upper("/work", "dir1").is_dir());
    assert!(gauntlet.upper("/work", "dir2/item_moved").is_file());

    Ok(())
}

// FIXME: Not sure what this test is actually meant to verify
// FIXME: Figure out whether it's useful in its current form
// FIXME: or whether it should be rewritten to actually test something meaningful
#[apply(gauntlet_test)]
fn test_env_propagation(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));

    gauntlet
        .sh("export TEST_VAR=mirage; echo $TEST_VAR > /work/env.txt")
        .run()
        .ok();

    let content = read_to_string(gauntlet.upper("/work", "env.txt"))?;
    assert_eq!(content.trim(), "mirage");

    Ok(())
}

#[apply(gauntlet_test)]
fn test_conditional_execution(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet.sh("true && ! false").run().ok();

    gauntlet.sh("false").run().exit(1);

    Ok(())
}

#[apply(gauntlet_test)]
fn test_cwd_priority(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        create_dir(overlay.lower("existing_dir"))?;
        write(overlay.lower("existing_dir/file.txt"), "deep contents")?;

        Ok(())
    });

    // sh does: chdir("/work/existing_dir"), then open("file.txt").
    // Mirage must resolve "file.txt" relative to "/work/existing_dir".
    gauntlet
        .sh("cd /work/existing_dir && cat file.txt")
        .run()
        .ok();

    Ok(())
}

#[apply(gauntlet_test)]
fn test_read_only_enforcement(#[case] gauntlet: Gauntlet) -> Result<()> {
    // 1. Create a Gauntlet with a read-only mount at /work/ro_mount
    let gauntlet = gauntlet.with_tmp_bind_mount("/work/ro_mount", MountMode::ReadOnly, |bind| {
        // 2. Pre-populate the read-only mount with a file
        write(bind.join("ro_file.txt"), "original")?;
        Ok(())
    });

    // 3. Try to write to the file from within the jail (guest-side)
    // Since it is a read-only mount, any write attempt (open with O_WRONLY/O_RDWR/O_CREAT) should fail.
    // We expect "Read-only file system" (EROFS) or "Permission denied" (EACCES) depending on how VFS handles it.
    // Mirage VFS likely returns EROFS for write on RO mount.
    gauntlet
        .sh("cp /etc/os-release /work/ro_mount/ro_file.txt")
        .run()
        .exit(1)
        // FIXME: Actually test for exactly the output we expect,
        // FIXME: possibly parameterizing per OS standard behaviour,
        // FIXME: or relying on VGS default error reporting for actual text
        .stderr(|e| e.contains_any(&["Read-only file system", "Permission denied"]));

    // 4. Verify content remains unchanged in the backing store
    let content = read_to_string(gauntlet.bind("/work/ro_mount").join("ro_file.txt"))?;
    assert_eq!(content, "original");

    Ok(())
}

#[apply(gauntlet_test)]
fn test_rmdir_logical_empty(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));

    // 1. Create a dir with a file
    gauntlet.sh("mkdir /work/logical_empty").run().ok();
    gauntlet.sh("touch /work/logical_empty/victim").run().ok();

    // FIXME: Given the above initialization, the file obviously
    // FIXME: starts its life in the upper layer, hence this does NOT
    // FIXME: "create a physical entry in upper" -- all we're testing
    // FIXME: is creation and then immediate removal of a file in upper.
    // FIXME: Rewrite test to actually correctly verify "logical empty" behavior.
    // 2. Delete the file (creates a physical entry in upper)
    gauntlet.sh("rm /work/logical_empty/victim").run().ok();

    // 3. rmdir the parent. Physically it contains "victim", but logically it's empty.
    gauntlet.sh("rmdir /work/logical_empty").run().ok();

    assert!(!gauntlet.upper("/work", "logical_empty").exists());

    Ok(())
}

/// Verifies that rmdir correctly fails on directories containing real files.
/// This tests that we don't falsely claim success when virtual rmdir can't help.
/// Covers the error propagation path: when rmdir_virtual can't clean the directory,
/// the original ENOTEMPTY should propagate to the caller.
#[apply(gauntlet_test)]
fn test_rmdir_fails_on_truly_nonempty(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));

    // Create a directory with real files (not whiteouts)
    gauntlet.sh("mkdir /work/real_dir").run().ok();
    gauntlet.sh("touch /work/real_dir/real_file.txt").run().ok();

    // Try to rmdir without deleting the file first - should fail with ENOTEMPTY
    gauntlet.sh("rmdir /work/real_dir").run().exit(1);

    // Directory should still exist
    assert!(gauntlet.upper("/work", "real_dir").is_dir());
    assert!(gauntlet.upper("/work", "real_dir/real_file.txt").is_file());

    Ok(())
}

/// Verifies the virtual rmdir success path: when a directory contains only
/// whiteouts (deleted files from lower layer), rmdir should succeed by cleaning
/// them up. Tests that tracked_path_rewrite state is correctly used at exit.
#[apply(gauntlet_test)]
fn test_virtual_rmdir_success_path(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));

    // Create a directory in lower layer
    // FIXME: No it does not, it creates it in the upper layer (obviously).
    // FIXME: Use overlay initializer on an empty overlay mount above instead
    gauntlet.sh("mkdir /work/lower_only_dir").run().ok();

    // Create a file inside it (this goes to upper since it's a new file)
    gauntlet
        .sh("touch /work/lower_only_dir/file.txt")
        .run()
        .ok();

    // Remove the file (creates whiteout)
    // FIXME: Does not create a whiteout since the file is in the upper layer only
    // FIXME: Obviously just removes the file from upper so the rmdir below tests nothing
    gauntlet.sh("rm /work/lower_only_dir/file.txt").run().ok();

    // Now rmdir should succeed via virtual rmdir (cleans whiteout)
    gauntlet.sh("rmdir /work/lower_only_dir").run().ok();

    // FIXME: Add more verifications for actual exact state expected

    Ok(())
}

#[apply(gauntlet_test)]
fn test_openat_nonexistent_returns_enoent(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .helper_sh("openat /nonexistent_file_12345")
        .run()
        .exit(2)
        .stdout(|o| o.contains("ENOENT"));

    gauntlet
        .helper_sh("unlinkat /nonexistent_file_12345")
        .run()
        .exit(2)
        .stdout(|o| o.contains("ENOENT"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_stat_bind_mount_ancestors(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet =
        gauntlet.with_tmp_bind_mount("/work/child_a/grandchild_b", MountMode::ReadOnly, |bind| {
            write(bind.join("file.txt"), "")?;

            Ok(())
        });

    // File should exist
    gauntlet
        .sh("ls -l /work/child_a/grandchild_b/file.txt")
        .run()
        .ok()
        .stdout(|o| o.contains("file.txt"));

    // Directory listing should work (virtual ancestors)
    gauntlet
        .sh("ls -ld /work/child_a/grandchild_b")
        .run()
        .ok()
        .stdout(|o| o.contains("grandchild_b"));

    gauntlet
        .sh("ls -ld /work/child_a")
        .run()
        .ok()
        .stdout(|o| o.contains("child_a"));

    // /work is also a virtual ancestor - should be listable
    gauntlet
        .sh("ls -ld /work")
        .run()
        .ok()
        .stdout(|o| o.contains("work"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_stat_overlay_mount_ancestors(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work/child_a/grandchild_b", |overlay| {
        write(overlay.lower("file.txt"), "")?;

        Ok(())
    });

    // File should exist
    gauntlet
        .sh("ls -l /work/child_a/grandchild_b/file.txt")
        .run()
        .ok()
        .stdout(|o| o.contains("file.txt"));

    // Directory listing should work (virtual ancestors)
    gauntlet
        .sh("ls -ld /work/child_a/grandchild_b")
        .run()
        .ok()
        .stdout(|o| o.contains("grandchild_b"));

    gauntlet
        .sh("ls -ld /work/child_a")
        .run()
        .ok()
        .stdout(|o| o.contains("child_a"));

    // /work is also a virtual ancestor - should be listable
    gauntlet
        .sh("ls -ld /work")
        .run()
        .ok()
        .stdout(|o| o.contains("work"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_direct_command(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .cmd("/bin/ls")
        .args(&["-la", "/"])
        .run()
        .ok()
        .stdout(|o| o.contains_all(&["bin", "etc"]));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_ls_root_with_extra_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Add a mount into a sub-path of .mirage to trigger virtual ancestor creation
    let gauntlet = gauntlet.with_bind_mount("/.mirage/etc", "/etc", MountMode::ReadOnly);

    // 1. Verify ls / sees the virtual ancestor .mirage
    gauntlet
        .cmd("/bin/ls")
        .args(&["-1a", "/"])
        .run()
        .ok()
        .stdout(|o| o.contains_all(&[".mirage", "bin", "etc"]));

    // 2. Verify ls /.mirage sees the mount point etc
    gauntlet
        .cmd("/bin/ls")
        .args(&["-1", "/.mirage"])
        .run()
        .ok()
        .stdout(|o| o.contains("etc"));

    // 3. Verify ls /.mirage/etc sees the contents of etc
    gauntlet
        .cmd("/bin/ls")
        .args(&["-1", "/.mirage/etc"])
        .run()
        .ok()
        .stdout(|o| o.contains("hostname"));

    // 4. Verify cat /.mirage/etc/hostname reads a regular file through the mount
    gauntlet
        .cmd("/bin/cat")
        .args(&["/.mirage/etc/hostname"])
        .run()
        .ok();

    Ok(())
}

/// Test fstat on a file in an overlay mount.
/// This exercises fd-based stat which needs special handling - the fd
/// is opened via openat (path-based, intercepted) then fstat (fd-based)
/// must return the correct stat data for the virtualized path.
#[apply(gauntlet_test)]
fn test_fstat_on_overlay_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("fstat_target.txt"), "fstat content")?;
        Ok(())
    });

    // fstat should work - opens the file via openat, then calls fstat on the fd
    let result = gauntlet
        .helper_sh("fstat /work/fstat_target.txt")
        .run()
        .ok();

    // Verify the stat output shows the correct file
    result.stdout(|o| o.contains("fstat").contains("mode="));

    Ok(())
}

/// Test fstat on a file in the upper layer (after copy-up).
#[apply(gauntlet_test)]
fn test_fstat_after_copy_up(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("to_copy_up.txt"), "original")?;
        Ok(())
    });

    // Modify the file to trigger copy-up
    gauntlet
        .sh("echo 'modified' > /work/to_copy_up.txt")
        .run()
        .ok();

    // fstat should still work on the copied-up file
    let result = gauntlet.helper_sh("fstat /work/to_copy_up.txt").run().ok();

    result.stdout(|o| o.contains("fstat").contains("mode="));

    Ok(())
}

/// Test fstat on a virtual directory (virtual ancestor).
/// The fd is a synthetic fd created for the virtual ancestor,
/// and fstat should return synthetic stat data as if it were a real directory.
#[apply(gauntlet_test)]
fn test_fstat_on_virtual_ancestor(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet =
        gauntlet.with_tmp_bind_mount("/work/child_a/grandchild_b", MountMode::ReadOnly, |bind| {
            write(bind.join("file.txt"), "test content")?;
            Ok(())
        });

    // /work/child_a is a virtual ancestor - open returns synthetic fd
    // fstat on that fd should return synthetic stat data
    let result = gauntlet.helper_sh("fstat /work/child_a").run().ok();

    result.stdout(|o| o.contains("fstat").contains("mode="));

    Ok(())
}

/// Test fchmod on a real file - passes through to kernel.
///
/// fchmod is in the BPF filter, intercepted by the fd virtualization handler.
/// For real fds (from open), the handler lets the syscall pass through to kernel.
#[apply(gauntlet_test)]
fn test_fchmod_real_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        let path = overlay.upper("test_file.txt");
        write(&path, "test content")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        Ok(())
    });

    gauntlet
        .helper_sh("fchmod 755 /work/test_file.txt")
        .run()
        .ok()
        .stdout(|o| o.contains("fchmod").contains("ok"));

    assert_eq!(
        gauntlet.upper("/work", "test_file.txt").metadata()?.mode(),
        0o100755,
        "Mode should be 755 after fchmod"
    );

    Ok(())
}

/// Test fchmod returns EBUSY on mount points (both virtual ancestors and bind mounts).
///
/// /work/child_a is a virtual ancestor — open returns synthetic fd → EBUSY.
/// /work/child_a/grandchild_b is a real bind-mounted directory → EBUSY (mount point).
#[apply(gauntlet_test)]
fn test_fchmod_synthetic_vs_real_fd(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet =
        gauntlet.with_tmp_bind_mount("/work/child_a/grandchild_b", MountMode::ReadOnly, |bind| {
            write(bind.join("file.txt"), "test content")?;
            fs::set_permissions(bind, fs::Permissions::from_mode(0o700))?;
            Ok(())
        });

    gauntlet
        .helper_sh("fchmod 755 /work/child_a")
        .run()
        .exit(Errno::EBUSY as i32);

    gauntlet
        .helper_sh("fchmod 755 /work/child_a/grandchild_b")
        .run()
        .exit(Errno::EBUSY as i32);

    assert_eq!(
        gauntlet
            .bind("/work/child_a/grandchild_b")
            .metadata()?
            .mode(),
        0o40700,
        "Mount point mode should remain 700 after failed fchmod"
    );

    Ok(())
}

/// Test fchmod failure on nonexistent file.
#[apply(gauntlet_test)]
fn test_fchmod_nonexistent_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()));

    gauntlet
        .helper_sh("fchmod 644 /work/nonexistent.txt")
        .run()
        .exit(Errno::ENOENT as i32);

    Ok(())
}

/// Test fchmod on existing file in read-only bind mount returns EROFS and mode is unchanged.
#[apply(gauntlet_test)]
fn test_fchmod_readonly_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", MountMode::ReadOnly, |bind| {
        write(bind.join("real.txt"), "content")?;
        fs::set_permissions(bind.join("real.txt"), fs::Permissions::from_mode(0o600))?;
        Ok(())
    });

    gauntlet
        .helper_sh("fchmod 755 /work/real.txt")
        .run()
        .exit(Errno::EROFS as i32);

    assert_eq!(
        gauntlet.bind("/work").join("real.txt").metadata()?.mode(),
        0o100600,
        "File mode should remain 600 after failed fchmod on read-only mount"
    );

    Ok(())
}

// --- fchown e2e tests ---

/// Test fchown on a real file — passes through to kernel.
#[apply(gauntlet_test)]
fn test_fchown_real_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let uid = nix::unistd::getuid().as_raw();
    let gid = nix::unistd::getgid().as_raw();
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.upper("file.txt"), "content")?;
        Ok(())
    });

    gauntlet
        .helper_sh(format!("fchown {} {} /work/file.txt", uid, gid))
        .run()
        .ok()
        .stdout(|o| o.contains("fchown").contains("ok"));

    let meta = gauntlet.upper("/work", "file.txt").metadata()?;
    assert_eq!(meta.uid(), uid, "uid should match after fchown");
    assert_eq!(meta.gid(), gid, "gid should match after fchown");

    Ok(())
}

/// Test fchown returns EBUSY on mount points (synthetic fd and real bind mount).
#[apply(gauntlet_test)]
fn test_fchown_mount_point(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet =
        gauntlet.with_tmp_bind_mount("/work/child_a/grandchild_b", MountMode::ReadWrite, |bind| {
            write(bind.join("file.txt"), "content")?;
            Ok(())
        });

    gauntlet
        .helper_sh("fchown 0 0 /work/child_a")
        .run()
        .exit(Errno::EBUSY as i32);

    gauntlet
        .helper_sh("fchown 0 0 /work/child_a/grandchild_b")
        .run()
        .exit(Errno::EBUSY as i32);

    Ok(())
}

/// Test fchown on nonexistent file returns ENOENT.
#[apply(gauntlet_test)]
fn test_fchown_nonexistent_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()));

    gauntlet
        .helper_sh("fchown 0 0 /work/nonexistent.txt")
        .run()
        .exit(Errno::ENOENT as i32);

    Ok(())
}

/// Test fchown on read-only mount returns EROFS.
#[apply(gauntlet_test)]
fn test_fchown_readonly_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let uid = nix::unistd::getuid().as_raw();
    let gid = nix::unistd::getgid().as_raw();
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", MountMode::ReadOnly, |bind| {
        write(bind.join("file.txt"), "content")?;
        Ok(())
    });

    gauntlet
        .helper_sh(format!("fchown {} {} /work/file.txt", uid, gid))
        .run()
        .exit(Errno::EROFS as i32);

    Ok(())
}

// --- lchown e2e tests ---

/// Test lchown on a real file — passes through to kernel with Symlinks::Leave.
#[apply(gauntlet_test)]
fn test_lchown_real_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let uid = nix::unistd::getuid().as_raw();
    let gid = nix::unistd::getgid().as_raw();
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.upper("file.txt"), "content")?;
        Ok(())
    });

    gauntlet
        .helper_sh(format!("lchown {} {} /work/file.txt", uid, gid))
        .run()
        .ok()
        .stdout(|o| o.contains("lchown").contains("ok"));

    let meta = gauntlet.upper("/work", "file.txt").metadata()?;
    assert_eq!(meta.uid(), uid, "uid should match after lchown");
    assert_eq!(meta.gid(), gid, "gid should match after lchown");

    Ok(())
}

/// Test lchown on a symlink — should change the symlink's ownership, not the target's.
/// This is the key behavioral difference from chown (which follows symlinks).
#[apply(gauntlet_test)]
fn test_lchown_on_symlink(#[case] gauntlet: Gauntlet) -> Result<()> {
    let uid = nix::unistd::getuid().as_raw();
    let gid = nix::unistd::getgid().as_raw();
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.upper("target.txt"), "content")?;
        std::os::unix::fs::symlink("target.txt", overlay.upper("link"))?;
        Ok(())
    });

    gauntlet
        .helper_sh(format!("lchown {} {} /work/link", uid, gid))
        .run()
        .ok();

    let link_meta = std::fs::symlink_metadata(gauntlet.upper("/work", "link"))?;
    assert_eq!(
        link_meta.uid(),
        uid,
        "symlink uid should match after lchown"
    );
    assert_eq!(
        link_meta.gid(),
        gid,
        "symlink gid should match after lchown"
    );

    Ok(())
}

/// Test lchown on nonexistent file returns ENOENT.
#[apply(gauntlet_test)]
fn test_lchown_nonexistent_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()));

    gauntlet
        .helper_sh("lchown 0 0 /work/nonexistent.txt")
        .run()
        .exit(Errno::ENOENT as i32);

    Ok(())
}

/// Test lchown on read-only mount returns EROFS.
#[apply(gauntlet_test)]
fn test_lchown_readonly_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let uid = nix::unistd::getuid().as_raw();
    let gid = nix::unistd::getgid().as_raw();
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", MountMode::ReadOnly, |bind| {
        write(bind.join("file.txt"), "content")?;
        Ok(())
    });

    gauntlet
        .helper_sh(format!("lchown {} {} /work/file.txt", uid, gid))
        .run()
        .exit(Errno::EROFS as i32);

    Ok(())
}

// --- ftruncate e2e tests ---

/// Test ftruncate on a real file in a writable overlay — passes through to kernel.
#[apply(gauntlet_test)]
fn test_ftruncate_real_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.upper("file.txt"), "hello world")?;
        Ok(())
    });

    gauntlet
        .helper_sh("ftruncate 5 /work/file.txt")
        .run()
        .ok()
        .stdout(|o| o.contains("ftruncate").contains("ok"));

    let data = std::fs::read(gauntlet.upper("/work", "file.txt"))?;
    assert_eq!(data.len(), 5, "File should be truncated to 5 bytes");
    assert_eq!(&data, b"hello", "File content should be truncated");

    Ok(())
}

/// Test ftruncate on nonexistent file returns ENOENT.
#[apply(gauntlet_test)]
fn test_ftruncate_nonexistent_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()));

    gauntlet
        .helper_sh("ftruncate 100 /work/nonexistent.txt")
        .run()
        .exit(Errno::ENOENT as i32);

    Ok(())
}

/// Test ftruncate on read-only mount returns EROFS.
#[apply(gauntlet_test)]
fn test_ftruncate_readonly_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", MountMode::ReadOnly, |bind| {
        write(bind.join("file.txt"), "hello world")?;
        Ok(())
    });

    gauntlet
        .helper_sh("ftruncate 5 /work/file.txt")
        .run()
        .exit(Errno::EROFS as i32);

    assert_eq!(
        std::fs::read(gauntlet.bind("/work").join("file.txt"))?.len(),
        11,
        "File should remain unmodified on RO mount"
    );

    Ok(())
}

// --- truncate e2e tests ---

/// Test truncate on a real file in a writable overlay — path rewrite, passes through to kernel.
#[apply(gauntlet_test)]
fn test_truncate_real_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.upper("file.txt"), "hello world")?;
        Ok(())
    });

    gauntlet
        .helper_sh("truncate 5 /work/file.txt")
        .run()
        .ok()
        .stdout(|o| o.contains("truncate").contains("ok"));

    let data = std::fs::read(gauntlet.upper("/work", "file.txt"))?;
    assert_eq!(data.len(), 5, "File should be truncated to 5 bytes");
    assert_eq!(&data, b"hello", "File content should be truncated");

    Ok(())
}

/// Test truncate on nonexistent file returns ENOENT.
#[apply(gauntlet_test)]
fn test_truncate_nonexistent_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()));

    gauntlet
        .helper_sh("truncate 100 /work/nonexistent.txt")
        .run()
        .exit(Errno::ENOENT as i32);

    Ok(())
}

/// Test truncate extending a file (larger than current size) — kernel fills with null bytes.
#[apply(gauntlet_test)]
fn test_truncate_extend_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.upper("file.txt"), "hello")?;
        Ok(())
    });

    gauntlet
        .helper_sh("truncate 10 /work/file.txt")
        .run()
        .ok()
        .stdout(|o| o.contains("truncate").contains("ok"));

    let data = std::fs::read(gauntlet.upper("/work", "file.txt"))?;
    assert_eq!(data.len(), 10, "File should be extended to 10 bytes");
    assert_eq!(&data[..5], b"hello", "Original content preserved");
    assert_eq!(
        &data[5..],
        &[0u8; 5],
        "Extended region should be null bytes"
    );

    Ok(())
}

/// Test truncate on read-only mount returns EROFS.
#[apply(gauntlet_test)]
fn test_truncate_readonly_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", MountMode::ReadOnly, |bind| {
        write(bind.join("file.txt"), "hello world")?;
        Ok(())
    });

    gauntlet
        .helper_sh("truncate 5 /work/file.txt")
        .run()
        .exit(Errno::EROFS as i32);

    assert_eq!(
        std::fs::read(gauntlet.bind("/work").join("file.txt"))?.len(),
        11,
        "File should remain unmodified on RO mount"
    );

    Ok(())
}

// --- link e2e tests ---

/// Test creating a hard link within a writable overlay — both paths rewritten.
#[apply(gauntlet_test)]
fn test_link_real_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.upper("target.txt"), "hello")?;
        Ok(())
    });

    gauntlet.sh("ln /work/target.txt /work/link.txt").run().ok();

    let data = std::fs::read_to_string(gauntlet.upper("/work", "link.txt"))?;
    assert_eq!(data, "hello", "Link should have same content as target");

    let target_meta = std::fs::metadata(gauntlet.upper("/work", "target.txt"))?;
    let link_meta = std::fs::metadata(gauntlet.upper("/work", "link.txt"))?;
    assert_eq!(
        target_meta.ino(),
        link_meta.ino(),
        "Hard link should share inode"
    );

    Ok(())
}

/// Test link on nonexistent target returns ENOENT.
#[apply(gauntlet_test)]
fn test_link_nonexistent_target(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()));

    gauntlet
        .sh("ln /work/nonexistent.txt /work/link.txt")
        .run()
        .exit(1)
        .stderr(|e| e.matches("(?i)no such file"));

    Ok(())
}

/// Test link on read-only mount returns EROFS.
#[apply(gauntlet_test)]
fn test_link_readonly_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", MountMode::ReadOnly, |bind| {
        write(bind.join("target.txt"), "hello")?;
        Ok(())
    });

    gauntlet
        .sh("ln /work/target.txt /work/link.txt")
        .run()
        .exit(1)
        .stderr(|e| e.matches("(?i)read-only"));

    assert!(
        !gauntlet.bind("/work").join("link.txt").exists(),
        "Link should not be created on RO mount"
    );

    Ok(())
}

/// Test link to existing path fails with EEXIST.
#[apply(gauntlet_test)]
fn test_link_existing_target(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.upper("source.txt"), "hello")?;
        write(overlay.upper("dest.txt"), "world")?;
        Ok(())
    });

    gauntlet
        .sh("ln /work/source.txt /work/dest.txt")
        .run()
        .exit(1)
        .stderr(|e| e.matches("(?i)(file exists|already)"));

    let dest = std::fs::read_to_string(gauntlet.upper("/work", "dest.txt"))?;
    assert_eq!(dest, "world", "dest.txt should be unchanged");

    Ok(())
}

/// Test link does not follow symlinks on source path by default.
/// link(2) creates a hard link to the symlink itself, not its target.
#[apply(gauntlet_test)]
fn test_link_does_not_follow_symlinks(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.upper("real.txt"), "content")?;
        Ok(())
    });

    gauntlet.sh("ln -s /work/real.txt /work/symlink").run().ok();
    gauntlet.sh("ln /work/symlink /work/hardlink").run().ok();

    let symlink_meta = std::fs::symlink_metadata(gauntlet.upper("/work", "hardlink"))?;
    assert!(
        symlink_meta.file_type().is_symlink(),
        "hardlink should be a symlink (linked to the symlink inode, not the target)"
    );

    let target = std::fs::read_link(gauntlet.upper("/work", "hardlink"))?;
    assert_eq!(&*target.to_string_lossy(), "/work/real.txt");

    Ok(())
}

// --- mknod e2e tests ---

/// Test creating a FIFO inside a writable overlay — path rewritten, passes through.
#[apply(gauntlet_test)]
fn test_mknod_fifo(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()));

    gauntlet.sh("mkfifo /work/myfifo").run().ok();

    let meta = std::fs::symlink_metadata(gauntlet.upper("/work", "myfifo"))?;
    assert!(meta.file_type().is_fifo(), "Created file should be a FIFO");

    Ok(())
}

/// Test mknod char device creation is blocked with EPERM.
#[apply(gauntlet_test)]
fn test_mknod_char_device_blocked(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()));

    gauntlet
        .sh("mknod /work/zero c 1 5")
        .run()
        .exit(1)
        .stderr(|e| e.matches("(?i)denied|permitted"));

    assert!(
        !gauntlet.upper("/work", "zero").exists(),
        "Device node should not be created"
    );

    Ok(())
}

/// Test mknod block device creation is blocked with EPERM.
#[apply(gauntlet_test)]
fn test_mknod_block_device_blocked(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()));

    gauntlet
        .sh("mknod /work/sda b 8 0")
        .run()
        .exit(1)
        .stderr(|e| e.matches("(?i)denied|permitted"));

    assert!(
        !gauntlet.upper("/work", "sda").exists(),
        "Block device should not be created"
    );

    Ok(())
}

/// Test mknod on read-only mount returns EROFS.
#[apply(gauntlet_test)]
fn test_mknod_readonly_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", MountMode::ReadOnly, |_bind| Ok(()));

    gauntlet
        .sh("mkfifo /work/myfifo")
        .run()
        .exit(1)
        .stderr(|e| e.matches("(?i)read-only"));

    Ok(())
}

// --- fallocate e2e tests ---

/// Test fallocate on a real file in a writable overlay — passes through to kernel.
#[apply(gauntlet_test)]
fn test_fallocate_real_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.upper("file.txt"), "hello")?;
        Ok(())
    });

    gauntlet
        .helper_sh("fallocate 4096 /work/file.txt")
        .run()
        .ok()
        .stdout(|o| o.contains("fallocate").contains("ok"));

    let meta = gauntlet.upper("/work", "file.txt").metadata()?;
    assert!(
        meta.len() >= 4096,
        "File should be at least 4096 bytes after fallocate"
    );

    Ok(())
}

/// Test fallocate on nonexistent file returns ENOENT.
#[apply(gauntlet_test)]
fn test_fallocate_nonexistent_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()));

    gauntlet
        .helper_sh("fallocate 4096 /work/nonexistent.txt")
        .run()
        .exit(Errno::ENOENT as i32);

    Ok(())
}

/// Test fallocate on read-only mount returns EROFS.
#[apply(gauntlet_test)]
fn test_fallocate_readonly_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", MountMode::ReadOnly, |bind| {
        write(bind.join("file.txt"), "hello")?;
        Ok(())
    });

    gauntlet
        .helper_sh("fallocate 4096 /work/file.txt")
        .run()
        .exit(Errno::EROFS as i32);

    assert_eq!(
        gauntlet.bind("/work").join("file.txt").metadata()?.len(),
        5,
        "File should remain 5 bytes on RO mount"
    );

    Ok(())
}

/// Test mkdir/rmdir cycle with opaque markers.
/// This isolates the behavior observed in the stress test where:
/// 1. Parent directory exists in LOWER layer
/// 2. mkdir in guest should trigger copy-up of parent to UPPER
/// 3. Then mkdir lock inside the parent in UPPER should succeed
/// 4. rmdir on lock should succeed and NOT leave a whiteout for lock
///    (because lock doesn't exist in lower, so doesn't need whiteout)
///
/// This test reproduces the Phase 11 stress test failure where mkdir is not
/// atomic the second time it's called (lock acquired twice).
#[apply(gauntlet_test)]
fn test_mkdir_rmdir_cycle(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Create overlay with parent directory in LOWER layer (not upper)
    // This tests the copy-up behavior when we try to mkdir inside it
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        // Create parent directory in LOWER layer (read-only)
        create_dir(overlay.lower("test_cycle_parent"))?;
        Ok(())
    });

    let parent_dir = "/work/test_cycle_parent";
    let lock_dir = format!("{}/test_lock", parent_dir);

    // Run the mkdir/create file/remove file/rmdir sequence 3 times.
    // The bug was triggered on the 2nd iteration before the fix.
    for iteration in 1..=3 {
        // mkdir should trigger copy-up of test_cycle_parent to upper,
        // then create test_lock inside it in upper layer
        gauntlet.sh(format!("mkdir {}", lock_dir)).run().ok();

        // Verify the lock directory was created in upper layer
        assert!(
            gauntlet
                .upper("/work", "test_cycle_parent/test_lock")
                .is_dir(),
            "Iteration {}: Lock directory should exist in upper layer after mkdir",
            iteration
        );

        // Create a file inside test_lock with unique content per iteration
        let owner_file = format!("{}/owner", lock_dir);
        let expected_content = format!("content{}", iteration);
        gauntlet
            .sh(format!("echo '{}' > {}", expected_content, owner_file))
            .run()
            .ok();
        let owner_path = gauntlet.upper("/work", "test_cycle_parent/test_lock/owner");
        assert!(
            owner_path.is_file(),
            "Iteration {}: Owner file should exist after creation",
            iteration
        );
        let content = read_to_string(&owner_path)?;
        assert_eq!(
            content.trim(),
            expected_content,
            "Iteration {}: Owner file should contain '{}'",
            iteration,
            expected_content
        );

        // Remove the file from inside test_lock
        gauntlet.sh(format!("rm {}", owner_file)).run().ok();
        assert!(
            !gauntlet
                .upper("/work", "test_cycle_parent/test_lock/owner")
                .exists(),
            "Iteration {}: Owner file should be removed",
            iteration
        );
        // No whiteout for the file since it never existed in lower
        assert!(
            !gauntlet
                .upper("/work", "test_cycle_parent/test_lock/.wh.owner")
                .exists(),
            "Iteration {}: Whiteout for owner file should NOT exist",
            iteration
        );

        // rmdir should succeed
        gauntlet.sh(format!("rmdir {}", lock_dir)).run().ok();

        // Verify the directory was removed
        assert!(
            !gauntlet
                .upper("/work", "test_cycle_parent/test_lock")
                .exists(),
            "Iteration {}: Lock directory should be removed after rmdir",
            iteration
        );
    }

    // 6. CRITICAL: There should be NO whiteout for the lock directory
    // because lock never existed in lower layer, so no need to whiteout
    assert!(
        !gauntlet
            .upper("/work", "test_cycle_parent/.wh.test_lock")
            .exists(),
        "Whiteout for lock directory should NOT exist (lock never existed in lower)"
    );

    Ok(())
}

/// Regression test for seccomp BPF filter correctness.
///
/// `getpid` is NOT listed in the seccomp BPF filter (src/tracer/seccomp.rs).
/// `close_range` IS listed in the filter and should be traced.
///
/// With MIRAGE_SECCOMP=0 (filter disabled):
///   - Both syscalls arrive via PtraceSyscall → "Syscall entry triggered"
///   - No SECCOMP_EVENT stops
///
/// Without MIRAGE_SECCOMP (filter enabled by default):
///   - getpid returns SECCOMP_RET_ALLOW → no SECCOMP_EVENT (verified now)
///   - getpid should NOT trigger any ptrace stop (TODO: currently buggy)
///   - close_range returns SECCOMP_RET_TRACE → arrives via SECCOMP_EVENT
///
/// Uses helper_cmd (not helper_sh) to avoid shell startup noise that may
/// trigger unrelated syscalls. Runs with RUST_LOG=mirage=debug to capture
/// debug-level log lines from the hypervisor.
#[rstest]
#[case::host_passthru(Gauntlet::host_passthru(&GAUNTLET_ENV))]
#[case::host_bind(Gauntlet::host_bind(&GAUNTLET_ENV))]
#[case::host_overlay(Gauntlet::host_overlay(&GAUNTLET_ENV))]
#[case::alpine_bind(Gauntlet::alpine_bind(&GAUNTLET_ENV))]
#[case::alpine_overlay(Gauntlet::alpine_overlay(&GAUNTLET_ENV))]
fn test_seccomp_bpf_filter(#[case] gauntlet: Gauntlet) -> Result<()> {
    let getpid = gauntlet
        .helper_cmd()
        .args(&["getpid"])
        .env("RUST_LOG", "mirage=debug");

    let close_range = gauntlet
        .helper_cmd()
        .args(&["close_range", "100", "110", "0"])
        .env("RUST_LOG", "mirage=debug");

    // --- MIRAGE_SECCOMP=0: filter disabled ---

    // getpid should be traced (Syscall entry triggered)
    getpid
        .clone()
        .disable_seccomp()
        .run()
        .ok()
        .stdout(|o| o.contains("getpid ="))
        .log(|check| {
            check.contains("getpid").validate(
                "no SECCOMP_EVENT for getpid without filter",
                |line| {
                    // Check if the line indicates a seccomp event stop specifically,
                    // rather than just containing the word "seccomp" (which may be in paths)
                    !(line.contains("seccomp event") || line.contains("SeccompStop"))
                },
            )
        });

    // close_range should be traced (Syscall entry triggered)
    close_range
        .clone()
        .disable_seccomp()
        .run()
        .ok()
        .stdout(|o| o.contains("close_range(100, 110, 0) ="))
        .log(|check| {
            check
                .contains("close_range")
                .validate("no SECCOMP_EVENT for close_range without filter", |line| {
                    !(line.contains("seccomp event") || line.contains("SeccompStop"))
                })
        });

    // --- MIRAGE_SECCOMP unset (default): filter enabled ---

    // BPF returns SECCOMP_RET_ALLOW for getpid → no SECCOMP_EVENT
    // (even though the ptrace syscall stop still fires due to the current bug)
    getpid
        .run()
        .ok()
        .stdout(|o| o.contains("getpid ="))
        .log(|check| {
            check.validate(
                "getpid must not arrive via SECCOMP_EVENT (SECCOMP_RET_ALLOW)",
                |line| {
                    let is_seccomp_event =
                        line.contains("seccomp event") || line.contains("SeccompStop");
                    let has_getpid = line.contains("getpid");
                    !(is_seccomp_event && has_getpid)
                },
            )
        });

    // TODO: Once the BPF filter correctly suppresses ptrace stops for ALLOW'd
    // syscalls, enable these assertions:
    //   check.validate("getpid must not appear in log (filter active)", |line| {
    //       !line.contains("getpid")
    //   });

    // close_range should arrive via SECCOMP_EVENT
    close_range.run()
        .ok()
        .stdout(|o| o.contains("close_range(100, 110, 0) ="))
        .log(|check| {
            check
                .contains("close_range")
                .contains("seccomp")
                .validate(
                    "no BUG warning: entry handler must not run for traced syscall when seccomp is active",
                    |line| !line.contains("BUG: syscall entry handler called despite seccomp"),
                )
        });

    Ok(())
}

#[apply(gauntlet_test)]
fn test_uname_nodename_virtualization(#[case] gauntlet: Gauntlet) -> Result<()> {
    let host_parts = get_host_uname();

    let output = gauntlet.sh("uname -a").run().ok().stdout.line();
    assert!(
        output.starts_with("Linux localhost"),
        "nodename should be virtualized to localhost"
    );
    assert!(
        output.contains(&host_parts[2]),
        "release ({}) should be passthrough",
        host_parts[2]
    );
    assert!(
        output.contains(&host_parts[4]),
        "machine ({}) should be passthrough",
        host_parts[4]
    );
    assert!(
        output.contains("SMP PREEMPT"),
        "version should contain kernel build info (date/time may vary)"
    );

    Ok(())
}

fn get_host_uname() -> Vec<String> {
    let mut uts: utsname = unsafe { std::mem::zeroed() };
    unsafe { libc::uname(&mut uts) };

    let mut parts: Vec<String> = [
        uts.sysname,
        uts.release,
        uts.version,
        uts.machine,
        uts.domainname,
    ]
    .into_iter()
    .map(|data| {
        unsafe { CStr::from_ptr(data.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    })
    .collect();

    parts.insert(1, "localhost".into());

    parts
}

#[apply(gauntlet_test)]
fn test_close_range_error_isolation(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("keep_me.txt"), "data\n")?;
        Ok(())
    });

    // Bind mount test-helper into the jail
    let helper_host_path = gauntlet.env.test_helper.host_cmd_path();
    let gauntlet = gauntlet.with_bind_mount(
        "/.mirage/bin/test-helper",
        helper_host_path,
        MountMode::ReadOnly,
    );

    // 1. Open a file and get its FD.
    // 2. Call close_range with invalid flags (0x80000000), which should return EINVAL.
    // 3. Verify that we can still read from the FD (metadata was not purged).

    let script = r#"
        # Open FD 3
        exec 3< /work/keep_me.txt

        # Call close_range with invalid flags (0x80000000) using test-helper
        # We use || true because test-helper will exit with 22 (EINVAL), which would trip set -e
        /.mirage/bin/test-helper close_range 3 3 2147483648 > /work/cr_result.txt 2>&1 || true

        # Verify cr_result.txt contains EINVAL (22)
        grep -q "errno 22" /work/cr_result.txt || {
            echo "FAIL: close_range did not return EINVAL"
            cat /work/cr_result.txt
            exit 1
        }

        # If the bug is present, Mirage will have purged metadata for FD 3.
        read line <&3
        if [ "$line" = "data" ]; then
            echo "metadata_preserved" > /work/final_result.txt
        else
            echo "data_mismatch: '$line'" > /work/final_result.txt
            exit 1
        fi
    "#;
    gauntlet.sh(script).run().ok();

    let work = gauntlet.overlay("/work");
    assert_eq!(
        fs::read_to_string(work.upper("final_result.txt"))?,
        "metadata_preserved\n"
    );

    Ok(())
}

#[apply(gauntlet_test)]
fn test_readlink_relative_virtualization_leak(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/guest_dst", MountMode::ReadWrite, |host_path| {
        write(host_path.join("file"), "hello")?;
        Ok(())
    });

    let dst_host_path = gauntlet.mount("/guest_dst").host_path();
    let gauntlet =
        gauntlet.with_tmp_bind_mount("/guest_src", MountMode::ReadWrite, move |host_path| {
            let rel_target =
                mirage::tracer::vfs::diff_paths(host_path, dst_host_path.join("file")).unwrap();
            symlink(rel_target, host_path.join("link"))?;
            Ok(())
        });

    let stdout = gauntlet
        .sh("readlink /guest_src/link")
        .env("RUST_LOG", "debug")
        .run()
        .ok()
        .stdout
        .line();

    // We expect it to be virtualized to the guest relative path
    assert_eq!(stdout.trim(), "../guest_dst/file");
    Ok(())
}

#[apply(gauntlet_test)]
fn test_readlink_relative_call_virtualization(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/guest_dst", MountMode::ReadWrite, |host_path| {
        write(host_path.join("file"), "hello")?;
        Ok(())
    });

    let dst_host_path = gauntlet.mount("/guest_dst").host_path();
    let gauntlet =
        gauntlet.with_tmp_bind_mount("/guest_src", MountMode::ReadWrite, move |host_path| {
            let rel_target =
                mirage::tracer::vfs::diff_paths(host_path, dst_host_path.join("file")).unwrap();
            symlink(rel_target, host_path.join("link"))?;
            Ok(())
        });

    // Call readlink with a relative path
    let stdout = gauntlet
        .sh("cd /guest_src && readlink link")
        .run()
        .ok()
        .stdout
        .line();

    // We expect it to be virtualized to the guest relative path, NOT absolute /guest_dst/file
    assert_eq!(stdout.trim(), "../guest_dst/file");
    Ok(())
}

#[apply(gauntlet_test)]
fn test_readlink_relative_resolution_works(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/guest_dst", MountMode::ReadWrite, |host_path| {
        write(host_path.join("file"), "hello")?;
        Ok(())
    });

    let dst_host_path = gauntlet.mount("/guest_dst").host_path();
    let gauntlet =
        gauntlet.with_tmp_bind_mount("/guest_src", MountMode::ReadWrite, move |host_path| {
            let rel_target =
                mirage::tracer::vfs::diff_paths(host_path, dst_host_path.join("file")).unwrap();
            symlink(rel_target, host_path.join("link"))?;
            Ok(())
        });

    // cat will try to open /guest_src/link, which readlink might return as something
    // that doesn't resolve to /guest_dst/file in guest space.
    let result = gauntlet.sh("cat /guest_src/link").run().ok();
    assert_eq!(result.stdout.line().trim(), "hello");

    Ok(())
}

/// Comprehensive test for relative directory handling with non-root workdir.
///
/// Sets up a /work bind mount with a seeded directory tree and starts mirage
/// with `-w /work`, then exercises every major path-based syscall through
/// relative paths to verify correct VFS resolution from the CWD.
#[apply(gauntlet_test)]
fn test_relative_workdir(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet
        .with_tmp_bind_mount("/work", MountMode::ReadWrite, |host_path| {
            let sub = host_path.join("sub");
            create_dir(&sub)?;
            create_dir(sub.join("deep"))?;
            create_dir(sub.join("deep").join("nested"))?;
            create_dir(host_path.join("other"))?;

            write(host_path.join("root_file.txt"), "root_data")?;
            write(sub.join("sub_file.txt"), "sub_data")?;
            write(sub.join("deep").join("deep_file.txt"), "deep_data")?;
            write(
                sub.join("deep").join("nested").join("leaf.txt"),
                "leaf_data",
            )?;
            write(host_path.join("other").join("sibling.txt"), "sibling_data")?;

            Ok(())
        })
        .with_workdir("/work");

    gauntlet.sh(RELATIVE_WORKDIR_SCRIPT).run().ok();

    gauntlet.sh(RELATIVE_WORKDIR_VERIFY_SCRIPT).run().ok();

    Ok(())
}

const RELATIVE_WORKDIR_SCRIPT: &str = r#"set -ex

# ── Phase 1: Verify initial CWD is /work ──
CWD=$(pwd)
echo "CWD=$CWD"
echo "$CWD" | grep -q "^/work/\?$" || { echo "P1: expected CWD=/work, got $CWD"; exit 1; }

# ── Phase 2: Relative file create/read/write ──
echo "hello_rel" > created.txt 2>&1 || { echo "P2a: relative create failed"; exit 1; }
test -f created.txt 2>&1 || { echo "P2b: relative test -f failed"; exit 1; }
CONTENT=$(cat created.txt)
echo "$CONTENT" | grep -q "hello_rel" || { echo "P2c: relative read failed: $CONTENT"; exit 1; }

# Append via relative path
echo "appended" >> created.txt 2>&1 || { echo "P2d: relative append failed"; exit 1; }
grep -q "appended" created.txt 2>&1 || { echo "P2e: relative append verify failed"; exit 1; }

# ── Phase 3: Relative mkdir ──
mkdir newdir 2>&1 || { echo "P3a: mkdir newdir failed"; exit 1; }
mkdir newdir/child 2>&1 || { echo "P3b: mkdir newdir/child failed"; exit 1; }
test -d newdir/child 2>&1 || { echo "P3c: test -d newdir/child failed"; exit 1; }
mkdir -p newdir/a/b/c 2>&1 || { echo "P3d: mkdir -p newdir/a/b/c failed"; exit 1; }
test -d newdir/a/b/c 2>&1 || { echo "P3e: test -d newdir/a/b/c failed"; exit 1; }

# ── Phase 4: Relative path with ./ prefix ──
echo "dot_data" > ./dot_file.txt 2>&1 || { echo "P4a: ./ create failed"; exit 1; }
test -f ./dot_file.txt 2>&1 || { echo "P4b: ./ test -f failed"; exit 1; }
cat ./dot_file.txt | grep -q "dot_data" 2>&1 || { echo "P4c: ./ read failed"; exit 1; }

# ── Phase 5: Relative path traversal with .. ──
# From /work, ../work should bring us back
echo "traverse_data" > traverse.txt 2>&1
cat ../work/traverse.txt | grep -q "traverse_data" 2>&1 || { echo "P5a: ../work traversal failed"; exit 1; }

# Navigate into sub and back via ..
cat sub/../root_file.txt | grep -q "root_data" 2>&1 || { echo "P5b: sub/.. traversal failed"; exit 1; }
cat sub/deep/../../root_file.txt | grep -q "root_data" 2>&1 || { echo "P5c: sub/deep/../.. traversal failed"; exit 1; }
cat sub/deep/nested/../../../root_file.txt | grep -q "root_data" 2>&1 || { echo "P5d: deep ../.. traversal failed"; exit 1; }

# ── Phase 6: Relative access to sibling directories ──
cat other/sibling.txt | grep -q "sibling_data" 2>&1 || { echo "P6a: sibling read failed"; exit 1; }
cp other/sibling.txt newdir/sibling_copy.txt 2>&1 || { echo "P6b: sibling copy failed"; exit 1; }
test -f newdir/sibling_copy.txt 2>&1 || { echo "P6c: sibling copy verify failed"; exit 1; }

# ── Phase 7: Relative stat checks ──
test -f root_file.txt 2>&1 || { echo "P7a: test -f root_file.txt failed"; exit 1; }
test -d sub 2>&1 || { echo "P7b: test -d sub failed"; exit 1; }
test -d sub/deep/nested 2>&1 || { echo "P7c: test -d sub/deep/nested failed"; exit 1; }
test -r root_file.txt 2>&1 || { echo "P7d: test -r failed"; exit 1; }
test -w root_file.txt 2>&1 || { echo "P7e: test -w failed"; exit 1; }
test -s root_file.txt 2>&1 || { echo "P7f: test -s (non-empty) failed"; exit 1; }
test ! -s nonexistent 2>&1 || { echo "P7g: test -s on nonexistent wrong"; exit 1; }

# ── Phase 8: Relative symlink create + readlink + resolve ──
ln -s root_file.txt link_to_root 2>&1 || { echo "P8a: symlink create failed"; exit 1; }
test -L link_to_root 2>&1 || { echo "P8b: test -L failed"; exit 1; }
cat link_to_root | grep -q "root_data" 2>&1 || { echo "P8c: symlink read failed"; exit 1; }
LINK_TARGET=$(readlink link_to_root) 2>&1 || { echo "P8d: readlink failed"; exit 1; }
echo "link_target=$LINK_TARGET"
echo "$LINK_TARGET" | grep -q "root_file.txt" || { echo "P8e: readlink target wrong: $LINK_TARGET"; exit 1; }

# Symlink to directory
ln -s sub link_to_sub 2>&1 || { echo "P8f: dir symlink create failed"; exit 1; }
cat link_to_sub/sub_file.txt | grep -q "sub_data" 2>&1 || { echo "P8g: dir symlink read failed"; exit 1; }
test -d link_to_sub 2>&1 || { echo "P8h: dir symlink test -d failed"; exit 1; }

# Chained symlinks with relative targets
ln -s link_to_root link_chain_2 2>&1 || { echo "P8i: chain symlink 2 failed"; exit 1; }
cat link_chain_2 | grep -q "root_data" 2>&1 || { echo "P8j: chain read failed"; exit 1; }
ln -s link_chain_2 link_chain_3 2>&1 || { echo "P8k: chain symlink 3 failed"; exit 1; }
cat link_chain_3 | grep -q "root_data" 2>&1 || { echo "P8l: chain read 3 failed"; exit 1; }

# Symlink with relative path into subdirectory
ln -s sub/deep/deep_file.txt link_deep 2>&1 || { echo "P8m: deep symlink failed"; exit 1; }
cat link_deep | grep -q "deep_data" 2>&1 || { echo "P8n: deep symlink read failed"; exit 1; }

# Symlink pointing upward via ..
(cd sub && ln -s ../root_file.txt upward_link 2>&1) || { echo "P8o: upward symlink failed"; exit 1; }
cat sub/upward_link | grep -q "root_data" 2>&1 || { echo "P8p: upward symlink read failed"; exit 1; }

# ── Phase 9: Relative rename ──
echo "rename_me" > before_rename.txt 2>&1 || { echo "P9a: create failed"; exit 1; }
mv before_rename.txt after_rename.txt 2>&1 || { echo "P9b: rename failed"; exit 1; }
test -f after_rename.txt 2>&1 || { echo "P9c: renamed file missing"; exit 1; }
test ! -f before_rename.txt 2>&1 || { echo "P9d: old file still exists"; exit 1; }

# Rename across relative subdirectories
echo "move_me" > move_src.txt 2>&1 || { echo "P9e: create move_src failed"; exit 1; }
mv move_src.txt sub/moved_here.txt 2>&1 || { echo "P9f: cross-dir rename failed"; exit 1; }
test -f sub/moved_here.txt 2>&1 || { echo "P9g: cross-dir target missing"; exit 1; }
test ! -f move_src.txt 2>&1 || { echo "P9h: cross-dir src still exists"; exit 1; }

# Rename with .. in path
echo "up_me" > sub/up_me.txt 2>&1 || { echo "P9i: create up_me failed"; exit 1; }
mv sub/up_me.txt ../work/up_renamed.txt 2>&1 || { echo "P9j: upward rename failed"; exit 1; }
test -f ../work/up_renamed.txt 2>&1 || { echo "P9k: upward target missing"; exit 1; }

# ── Phase 10: Relative unlink/rmdir ──
echo "delete_me" > to_delete.txt 2>&1 || { echo "P10a: create to_delete failed"; exit 1; }
rm to_delete.txt 2>&1 || { echo "P10b: rm failed"; exit 1; }
test ! -f to_delete.txt 2>&1 || { echo "P10c: file still exists"; exit 1; }

# rmdir with relative path
mkdir empty_dir 2>&1 || { echo "P10d: mkdir empty_dir failed"; exit 1; }
rmdir empty_dir 2>&1 || { echo "P10e: rmdir failed"; exit 1; }
test ! -d empty_dir 2>&1 || { echo "P10f: dir still exists"; exit 1; }

# rm with relative path into subdir
echo "sub_delete" > sub/to_del.txt 2>&1 || { echo "P10g: create sub/to_del failed"; exit 1; }
rm sub/to_del.txt 2>&1 || { echo "P10h: rm sub failed"; exit 1; }
test ! -f sub/to_del.txt 2>&1 || { echo "P10i: sub file still exists"; exit 1; }

# ── Phase 11: chdir + relative operations from new CWD ──
(
    cd sub 2>&1 || { echo "P11a: cd sub failed"; exit 1; }
    CWD=$(pwd)
    echo "$CWD" | grep -q "/work/sub$" 2>&1 || { echo "P11b: cd CWD wrong: $CWD"; exit 1; }

    # Create file relative to new CWD
    echo "in_sub" > in_sub.txt 2>&1 || { echo "P11c: relative write in sub failed"; exit 1; }
    cat in_sub.txt | grep -q "in_sub" 2>&1 || { echo "P11d: relative read in sub failed"; exit 1; }

    # Access file in deeper dir relative to new CWD
    cat deep/deep_file.txt | grep -q "deep_data" 2>&1 || { echo "P11e: deep relative read failed"; exit 1; }

    # Access parent dir via ..
    cat ../root_file.txt | grep -q "root_data" 2>&1 || { echo "P11f: ../ from sub failed"; exit 1; }

    # Symlink + readlink from sub CWD
    ln -s ../root_file.txt from_parent 2>&1 || { echo "P11g: symlink from sub failed"; exit 1; }
    cat from_parent | grep -q "root_data" 2>&1 || { echo "P11h: symlink read from sub failed"; exit 1; }
    LINK=$(readlink from_parent) 2>&1 || { echo "P11i: readlink from sub failed"; exit 1; }
    echo "$LINK" | grep -q "root_file.txt" || { echo "P11j: readlink target wrong: $LINK"; exit 1; }

    # mkdir relative to new CWD
    mkdir new_in_sub 2>&1 || { echo "P11k: mkdir in sub failed"; exit 1; }
    test -d new_in_sub 2>&1 || { echo "P11l: test -d new_in_sub failed"; exit 1; }

    # Rename within sub CWD
    echo "mv_in_sub" > mv_src.txt 2>&1 || { echo "P11m: create in sub failed"; exit 1; }
    mv mv_src.txt mv_dst.txt 2>&1 || { echo "P11n: rename in sub failed"; exit 1; }
    test -f mv_dst.txt 2>&1 || { echo "P11o: renamed file missing in sub"; exit 1; }
) || exit 1

# ── Phase 12: Deep chdir + nested relative operations ──
(
    cd sub/deep/nested 2>&1 || { echo "P12a: cd deep/nested failed"; exit 1; }
    CWD=$(pwd)
    echo "$CWD" | grep -q "/work/sub/deep/nested$" 2>&1 || { echo "P12b: deep CWD wrong: $CWD"; exit 1; }

    # Read the leaf
    cat leaf.txt | grep -q "leaf_data" 2>&1 || { echo "P12c: leaf read failed"; exit 1; }

    # Create file deep and read it with a relative path that goes up and down
    echo "deep_new" > deep_new.txt 2>&1 || { echo "P12d: deep create failed"; exit 1; }
    cat ../../deep/nested/deep_new.txt | grep -q "deep_new" 2>&1 || { echo "P12e: zigzag read failed"; exit 1; }

    # Access root via multiple ..
    cat ../../../root_file.txt | grep -q "root_data" 2>&1 || { echo "P12f: ../../../ traversal failed"; exit 1; }

    # Access sibling via ../../other
    cat ../../../other/sibling.txt | grep -q "sibling_data" 2>&1 || { echo "P12g: sibling via ../.. failed"; exit 1; }

    # mkdir + rmdir deep via relative
    mkdir rel_deep_dir 2>&1 || { echo "P12h: mkdir in nested failed"; exit 1; }
    rmdir rel_deep_dir 2>&1 || { echo "P12i: rmdir in nested failed"; exit 1; }

    # Symlink upward from deep CWD
    ln -s ../../../root_file.txt deep_up_link 2>&1 || { echo "P12j: deep upward symlink failed"; exit 1; }
    cat deep_up_link | grep -q "root_data" 2>&1 || { echo "P12k: deep upward read failed"; exit 1; }
) || exit 1

# ── Phase 13: ls (getdents64) with relative paths ──
LISTING=$(ls sub/) 2>&1 || { echo "P13a: ls sub/ failed"; exit 1; }
echo "$LISTING" | grep -q "sub_file.txt" || { echo "P13b: ls missing sub_file.txt"; exit 1; }
echo "$LISTING" | grep -q "deep" || { echo "P13c: ls missing deep dir"; exit 1; }

LISTING2=$(ls .) 2>&1 || { echo "P13d: ls . failed"; exit 1; }
echo "$LISTING2" | grep -q "root_file.txt" || { echo "P13e: ls . missing root_file"; exit 1; }
echo "$LISTING2" | grep -q "sub" || { echo "P13f: ls . missing sub"; exit 1; }

# ls with .. path
LISTING3=$(ls ../work/) 2>&1 || { echo "P13g: ls ../work/ failed"; exit 1; }
echo "$LISTING3" | grep -q "root_file.txt" || { echo "P13h: ls ../work/ missing root_file"; exit 1; }

# ── Phase 14: chmod with relative path ──
echo "chmod_target" > chmod_me.txt 2>&1 || { echo "P14a: create chmod target failed"; exit 1; }
chmod 755 chmod_me.txt 2>&1 || { echo "P14b: chmod failed"; exit 1; }

# ── Phase 15: Edge cases ──

# . as path argument
test -d . 2>&1 || { echo "P15a: test -d . failed"; exit 1; }

# .. as path argument
test -d .. 2>&1 || { echo "P15b: test -d .. failed"; exit 1; }

# path with trailing slash on directory
test -d sub/ 2>&1 || { echo "P15c: test -d sub/ failed"; exit 1; }

# path with double slash
cat sub//sub_file.txt | grep -q "sub_data" 2>&1 || { echo "P15d: double slash failed"; exit 1; }

# path with ./././ prefix
cat ./././root_file.txt | grep -q "root_data" 2>&1 || { echo "P15e: ./././ prefix failed"; exit 1; }

# path that normalizes via . and ..
cat sub/./../sub/deep/../sub_file.txt | grep -q "sub_data" 2>&1 || { echo "P15f: mixed ./.. normalization failed"; exit 1; }

# create and read file with spaces in relative path
mkdir "space dir" 2>&1 || { echo "P15g: mkdir with spaces failed"; exit 1; }
echo "space data" > "space dir/space file.txt" 2>&1 || { echo "P15h: write with spaces failed"; exit 1; }
cat "space dir/space file.txt" | grep -q "space data" 2>&1 || { echo "P15i: read with spaces failed"; exit 1; }

# symlink to . and ..
ln -s . dot_link 2>&1 || { echo "P15j: symlink to . failed"; exit 1; }
cat dot_link/root_file.txt | grep -q "root_data" 2>&1 || { echo "P15k: symlink-to-. traversal failed"; exit 1; }

# Absolute path should still work from non-root CWD
(
    cd sub 2>&1 || { echo "P15l: cd sub failed"; exit 1; }
    cat /work/root_file.txt | grep -q "root_data" 2>&1 || { echo "P15m: absolute from sub CWD failed"; exit 1; }
    test -f /work/sub/sub_file.txt 2>&1 || { echo "P15n: absolute test -f from sub failed"; exit 1; }
) || exit 1

# ── Phase 16: chdir to .. and operations from parent ──
(
    cd .. 2>&1 || { echo "P16a: cd .. failed"; exit 1; }
    CWD=$(pwd)
    echo "$CWD" | grep -q "^/$" 2>&1 || { echo "P16b: CWD after cd .. wrong: $CWD"; exit 1; }
    cat work/root_file.txt | grep -q "root_data" 2>&1 || { echo "P16c: read from parent failed"; exit 1; }
    cd work 2>&1 || { echo "P16d: cd back to work failed"; exit 1; }
    cat root_file.txt | grep -q "root_data" 2>&1 || { echo "P16e: read after cd back failed"; exit 1; }
) || exit 1

# ── Phase 17: cp and mv with relative paths ──
cp root_file.txt copy_of_root.txt 2>&1 || { echo "P17a: cp relative failed"; exit 1; }
test -f copy_of_root.txt 2>&1 || { echo "P17b: cp result missing"; exit 1; }
cat copy_of_root.txt | grep -q "root_data" 2>&1 || { echo "P17c: cp content wrong"; exit 1; }

cp root_file.txt sub/copy_in_sub.txt 2>&1 || { echo "P17d: cp to sub failed"; exit 1; }
cat sub/copy_in_sub.txt | grep -q "root_data" 2>&1 || { echo "P17e: cp to sub content wrong"; exit 1; }

echo "mv_src" > mv_rel_src.txt 2>&1
mv mv_rel_src.txt sub/ 2>&1 || { echo "P17f: mv into dir failed"; exit 1; }
test -f sub/mv_rel_src.txt 2>&1 || { echo "P17g: mv result missing in dir"; exit 1; }
test ! -f mv_rel_src.txt 2>&1 || { echo "P17h: mv src still exists"; exit 1; }

# ── Phase 18: touch + find + grep with relative paths ──
touch newdir/touched.txt 2>&1 || { echo "P18a: touch failed"; exit 1; }
test -f newdir/touched.txt 2>&1 || { echo "P18b: touch result missing"; exit 1; }

# find with relative start path
FOUND=$(find sub -name "sub_file.txt" 2>&1) || { echo "P18c: find failed"; exit 1; }
echo "$FOUND" | grep -q "sub_file.txt" || { echo "P18d: find did not locate sub_file.txt"; exit 1; }

# grep -r with relative path
grep -r "sub_data" sub/ > /dev/null 2>&1 || { echo "P18e: grep -r failed"; exit 1; }

echo "All relative workdir phases passed."
"#;

const RELATIVE_WORKDIR_VERIFY_SCRIPT: &str = r#"set -ex

# Post-run verification: check that key files created during the script exist on the host mount

test -f created.txt 2>&1 || { echo "VERIFY: created.txt missing"; exit 1; }
grep -q "hello_rel" created.txt 2>&1 || { echo "VERIFY: created.txt content wrong"; exit 1; }
grep -q "appended" created.txt 2>&1 || { echo "VERIFY: append missing"; exit 1; }

test -f after_rename.txt 2>&1 || { echo "VERIFY: after_rename.txt missing"; exit 1; }
test ! -f before_rename.txt 2>&1 || { echo "VERIFY: before_rename.txt still exists"; exit 1; }

test -f sub/moved_here.txt 2>&1 || { echo "VERIFY: sub/moved_here.txt missing"; exit 1; }
test -f up_renamed.txt 2>&1 || { echo "VERIFY: up_renamed.txt missing"; exit 1; }

test -f link_to_root 2>&1 || { echo "VERIFY: link_to_root missing"; exit 1; }
test -L link_to_root 2>&1 || { echo "VERIFY: link_to_root not a symlink"; exit 1; }
test -L link_to_sub 2>&1 || { echo "VERIFY: link_to_sub missing"; exit 1; }
test -L link_chain_3 2>&1 || { echo "VERIFY: link_chain_3 missing"; exit 1; }
test -L link_deep 2>&1 || { echo "VERIFY: link_deep missing"; exit 1; }
test -L sub/upward_link 2>&1 || { echo "VERIFY: sub/upward_link missing"; exit 1; }

test -f sub/in_sub.txt 2>&1 || { echo "VERIFY: sub/in_sub.txt missing"; exit 1; }
test -f sub/mv_dst.txt 2>&1 || { echo "VERIFY: sub/mv_dst.txt missing"; exit 1; }

test -f sub/deep/nested/deep_new.txt 2>&1 || { echo "VERIFY: deep_new.txt missing"; exit 1; }
test -L sub/deep/nested/deep_up_link 2>&1 || { echo "VERIFY: deep_up_link missing"; exit 1; }

test -f "space dir/space file.txt" 2>&1 || { echo "VERIFY: space file missing"; exit 1; }
test -L dot_link 2>&1 || { echo "VERIFY: dot_link missing"; exit 1; }

test -f copy_of_root.txt 2>&1 || { echo "VERIFY: copy_of_root.txt missing"; exit 1; }
test -f sub/copy_in_sub.txt 2>&1 || { echo "VERIFY: sub/copy_in_sub.txt missing"; exit 1; }
test -f sub/mv_rel_src.txt 2>&1 || { echo "VERIFY: sub/mv_rel_src.txt missing"; exit 1; }

test -d newdir 2>&1 || { echo "VERIFY: newdir missing"; exit 1; }
test -d newdir/child 2>&1 || { echo "VERIFY: newdir/child missing"; exit 1; }
test -d newdir/a/b/c 2>&1 || { echo "VERIFY: newdir/a/b/c missing"; exit 1; }
test -d sub/new_in_sub 2>&1 || { echo "VERIFY: sub/new_in_sub missing"; exit 1; }

test -f chmod_me.txt 2>&1 || { echo "VERIFY: chmod_me.txt missing"; exit 1; }
test -f newdir/touched.txt 2>&1 || { echo "VERIFY: newdir/touched.txt missing"; exit 1; }

echo "All verification checks passed."
"#;
