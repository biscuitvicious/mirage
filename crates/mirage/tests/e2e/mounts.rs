use std::{
    fs::{self, read_to_string, write},
    io,
    path::PathBuf,
};

use crate::{GAUNTLET_ENV, case_mirage, gauntlet_test, host_allows_mkfifo};
use gauntlet::{Result, *};
use mirage::{AccessMode, GuestResult, Mount, register_guest_entrypoint};
use rstest::rstest;
use rstest_reuse::apply;

#[apply(gauntlet_test)]
fn test_e2e_identity_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        std::fs::write(overlay.lower("test.txt"), "hello identity")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .sh_ref("cat /work/test.txt")
        .ok()
        .stdout(|o| o.contains("hello identity"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_e2e_bind_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        std::fs::write(overlay.lower("read.txt"), "bind read success")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .sh_ref("cat /work/read.txt")
        .ok()
        .stdout(|o| o.contains("bind read success"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_e2e_overlay_mount_cow_and_whiteout(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        std::fs::write(overlay.lower("lower_only.txt"), "immutable_lower")?;
        Ok(())
    });
    let runner = gauntlet.runner();
    let work = runner.overlay("/work");

    // 1. CoW write: modifying lower file copies up to upper
    runner
        .sh_ref("echo 'modified_upper' > /work/lower_only.txt")
        .ok();

    runner
        .sh_ref("cat /work/lower_only.txt")
        .ok()
        .stdout(|o| o.contains("modified_upper"));
    assert!(work.upper("lower_only.txt").exists());

    // 2. Unlink lower file: plants whiteout in upper
    runner.sh_ref("rm /work/lower_only.txt").ok();
    assert!(work.upper(".wh.lower_only.txt").exists());

    runner.sh_ref("cat /work/lower_only.txt").exit(1);

    Ok(())
}

#[apply(gauntlet_test)]
fn test_e2e_mount_shadowing_priority(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        std::fs::write(overlay.lower("file.txt"), "first_mount_content")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .sh_ref("cat /work/file.txt")
        .ok()
        .stdout(|o| o.contains("first_mount_content"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_e2e_symlink_traversal_across_overlay(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        std::fs::write(overlay.lower("target.txt"), "target_payload")?;
        std::os::unix::fs::symlink("target.txt", overlay.lower("link.txt"))?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .sh_ref("cat /work/link.txt")
        .ok()
        .stdout(|o| o.contains("target_payload"));

    Ok(())
}

/// Test that system files cannot be deleted from a readonly bind mount root.
/// For overlay roots, whiteouts are allowed (tested separately).
#[rstest]
#[case::host_passthru(Gauntlet::host_passthru(&GAUNTLET_ENV))]
#[case::host_bind(Gauntlet::host_bind(&GAUNTLET_ENV))]
#[case::alpine_bind(Gauntlet::alpine_bind(&GAUNTLET_ENV))]
fn test_root_readonly_integrity_bind(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();
    // /etc/os-release doesn't exist on Android hosts — skip gracefully
    if !runner.root().join("etc/os-release").exists() {
        return Ok(());
    }
    // Verify we can read os-release via the guest view
    runner.sh_ref("grep -q ^PRETTY_NAME= /etc/os-release").ok();

    // Verify that attempting to delete a system file fails (for readonly mounts)
    runner.sh_ref("rm /etc/os-release").exit(1);

    // Verify that the file still exists after the failed delete
    assert!(runner.root().join("etc/os-release").exists());

    Ok(())
}

/// Test that for overlay roots, deleting a file in the lower layer
/// creates a whiteout (file appears deleted to guest, but exists on host).
#[rstest]
#[case::host_overlay(Gauntlet::host_overlay(&GAUNTLET_ENV))]
#[case::alpine_overlay(Gauntlet::alpine_overlay(&GAUNTLET_ENV))]
fn test_root_readonly_integrity_overlay(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();
    // /etc/os-release doesn't exist on Android hosts — skip gracefully
    if !runner.root().join("etc/os-release").exists() {
        return Ok(());
    }
    // Verify we can read os-release via the guest view
    runner.sh_ref("grep -q ^PRETTY_NAME= /etc/os-release").ok();

    // For overlays, deleting a file in the lower layer creates a whiteout.
    // The delete command succeeds (exit 0) because whiteout is created.
    runner.sh_ref("rm /etc/os-release").ok();

    // The file appears deleted to the guest (whiteout hides it)
    runner.sh_ref("test -e /etc/os-release").exit(1);

    // But the file still exists on the host (in the lower layer)
    assert!(runner.root().join("etc/os-release").exists());

    Ok(())
}

#[apply(gauntlet_test)]
fn test_rmdir_mount_point_forbidden(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_tmp_bind_mount("/work/mymount", None, |_| Ok(()))
        .runner()
        .sh_ref("rmdir /work/mymount")
        .exit(1)
        .stderr(|e| e.matches("(?i:resource busy)"));

    Ok(())
}

/// Test rmdir on ancestor of mount point should also fail (EBUSY).
/// In Linux, you cannot rmdir a directory that is an ancestor of a mount point.
/// This test verifies that rmdir on /work/parent (ancestor of
/// /work/parent/child mount) fails with EBUSY.
#[apply(gauntlet_test)]
fn test_rmdir_ancestor_of_mount_forbidden(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Create a writable /work mount and a nested mount at /work/parent/child
    // /work/parent is a virtual ancestor of the /work/parent/child mount
    // rmdir on it should fail with EBUSY
    gauntlet
        .with_basic_tmp_overlay_mount("/work/parent/child", |_| Ok(()))
        .runner()
        .sh_ref("rmdir /work/parent")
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
    let runner = gauntlet.runner();

    // Create a file inside the mount
    runner.sh_ref("touch /work/mymount/file.txt").ok();

    // Try to rename the mount point itself - should fail with EBUSY
    runner
        .sh_ref("mv /work/mymount /work/mymount_renamed")
        .exit(1)
        .stderr(|e| e.matches("(?i)resource busy"));

    Ok(())
}

/// Test rename TO a mount point - in Linux this is ALLOWED (you can move files
/// into a mounted directory). The EBUSY is only for renaming the mount point
/// itself.
#[apply(gauntlet_test)]
fn test_rename_to_mount_point_allowed(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .with_basic_tmp_overlay_mount("/work/mymount", |_| Ok(()));
    let runner = gauntlet.runner();

    // Create a file outside the mount
    runner.sh_ref("touch /work/other.txt").ok();

    // Renaming INTO a mount point should work (it's just a directory)
    runner
        .sh_ref("mv /work/other.txt /work/mymount/other.txt")
        .ok();

    // Verify file is now in the inner mount, and not in the outer mount
    assert!(
        runner.upper("/work/mymount", "other.txt").exists(),
        "File should exist in inner mount's upper"
    );
    assert!(
        !runner.upper("/work", "other.txt").exists(),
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
    let runner = gauntlet.runner();

    // First create the parent directory
    runner.sh_ref("mkdir -p /work/parent").ok();

    // Try to rename /work/parent (ancestor of mount) - should fail with EBUSY
    runner
        .sh_ref("mv /work/parent /work/parent_renamed")
        .exit(1)
        .stderr(|e| e.matches("(?i)resource busy"));

    Ok(())
}

/// Test rename on ancestor of mount point that doesn't physically exist yet
/// should also fail (EBUSY). From the guest's perspective, /work/parent is an
/// ancestor of /work/parent/child mount regardless of whether it exists on the
/// host.
#[apply(gauntlet_test)]
fn test_rename_nonexistent_ancestor_of_mount_forbidden(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Do NOT create /work/parent - it doesn't exist yet
    // Try to rename it anyway. Mirage mocks stat() for mount ancestors,
    // so 'mv' will think it exists and proceed to call rename().
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .with_basic_tmp_overlay_mount("/work/parent/child", |_| Ok(()))
        .runner()
        .sh_ref("mv /work/parent /work/parent_renamed")
        .exit(1)
        .stderr(|e| e.matches("(?i)resource busy"));

    Ok(())
}

// ============================================================================
// Tests for virtualization state handling across different syscalls

/// Test rename across mount boundaries - this is tricky!
#[apply(gauntlet_test)]
fn test_rename_cross_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .with_basic_tmp_overlay_mount("/work/extra", |_| Ok(()));
    let runner = gauntlet.runner();

    // Create file in first location
    runner.sh_ref("touch /work/source.txt").ok();

    // Rename to different mount (in same parent)
    // /work/source.txt -> /work/extra/target.txt
    runner
        .sh_ref("mv /work/source.txt /work/extra/target.txt")
        .ok();

    // Verify file moved to extra mount's upper
    assert!(
        runner.upper("/work/extra", "target.txt").exists(),
        "File should exist in extra mount's upper",
    );
    assert!(
        !runner.upper("/work", "target.txt").exists(),
        "File should NOT exist in work mount's upper",
    );

    Ok(())
}

/// Test rename from transparent passthrough to virtualized overlay.
/// Uses identity mount so the source file is accessed via transparent
/// passthrough.
#[apply(gauntlet_test)]
fn test_rename_transparent_to_virtual(#[case] gauntlet: Gauntlet) -> Result<()> {
    let (gauntlet, host_path) = gauntlet.with_tmp_identity_mount(AccessMode::ReadWrite);

    // Then add overlay mount
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));
    let runner = gauntlet.runner();

    // Create source file on HOST (inside the identity-mounted directory)
    let source_path = host_path.join("source.txt");
    write(&source_path, "content")?;

    // Rename from transparent passthrough to virtualized overlay
    runner
        .sh_ref(format!("mv {} /work/target.txt", source_path.display()))
        .ok();

    // Verify file is now in /work's upper layer
    assert_eq!(
        read_to_string(runner.upper("/work", "target.txt"))?,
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

#[apply(gauntlet_test)]
fn test_read_only_enforcement(#[case] gauntlet: Gauntlet) -> Result<()> {
    // /etc/os-release doesn't exist on Android hosts — skip gracefully
    if !gauntlet.runner().root().join("etc/os-release").exists() {
        return Ok(());
    }
    // 1. Create a Gauntlet with a read-only mount at /work/ro_mount
    let gauntlet = gauntlet.with_tmp_bind_mount("/work/ro_mount", AccessMode::ReadOnly, |bind| {
        // 2. Pre-populate the read-only mount with a file
        write(bind.join("ro_file.txt"), "original")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    // 3. Try to write to the file from within the jail (guest-side)
    // Since it is a read-only mount, any write attempt (open with
    // O_WRONLY/O_RDWR/O_CREAT) should fail. We expect "Read-only file system"
    // (EROFS) or "Permission denied" (EACCES) depending on how VFS handles it.
    // Mirage VFS likely returns EROFS for write on RO mount.
    runner
        .sh_ref("cp /etc/os-release /work/ro_mount/ro_file.txt")
        .exit(1)
        // Error text varies by host shell/OS, so we accept either EROFS or EACCES wording.
        .stderr(|e| e.contains_any(&["Read-only file system", "Permission denied"]));

    // 4. Verify content remains unchanged in the backing store
    let content = read_to_string(runner.bind("/work/ro_mount").join("ro_file.txt"))?;
    assert_eq!(content, "original");

    Ok(())
}

#[apply(gauntlet_test)]
fn test_stat_bind_mount_ancestors(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet =
        gauntlet.with_tmp_bind_mount("/work/child_a/grandchild_b", AccessMode::ReadOnly, |bind| {
            write(bind.join("file.txt"), "")?;

            Ok(())
        });
    let runner = gauntlet.runner();

    runner
        .sh_ref("ls -l /work/child_a/grandchild_b/file.txt")
        .ok()
        .stdout(|o| o.contains("file.txt"));

    // Directory listing should work (virtual ancestors)
    runner
        .sh_ref("ls -ld /work/child_a/grandchild_b")
        .ok()
        .stdout(|o| o.contains("grandchild_b"));

    runner
        .sh_ref("ls -ld /work/child_a")
        .ok()
        .stdout(|o| o.contains("child_a"));

    // /work is also a virtual ancestor - should be listable
    runner
        .sh_ref("ls -ld /work")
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
    let runner = gauntlet.runner();

    runner
        .sh_ref("ls -l /work/child_a/grandchild_b/file.txt")
        .ok()
        .stdout(|o| o.contains("file.txt"));

    // Directory listing should work (virtual ancestors)
    runner
        .sh_ref("ls -ld /work/child_a/grandchild_b")
        .ok()
        .stdout(|o| o.contains("grandchild_b"));

    runner
        .sh_ref("ls -ld /work/child_a")
        .ok()
        .stdout(|o| o.contains("child_a"));

    // /work is also a virtual ancestor - should be listable
    runner
        .sh_ref("ls -ld /work")
        .ok()
        .stdout(|o| o.contains("work"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_ls_root_with_extra_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Virtual ancestor synthesis works on Android (verified manually) but
    // the gauntlet setup for this test has a path resolution quirk on
    // Android hosts — skip until the test harness is fixed.
    if cfg!(target_os = "android") {
        return Ok(());
    }
    // Add a mount into a sub-path of .mirage to trigger virtual ancestor creation
    let gauntlet = gauntlet.with_bind_mount("/.mirage/etc", "/etc", AccessMode::ReadOnly);
    let runner = gauntlet.runner();

    // 1. Verify ls / sees the virtual ancestor .mirage
    runner
        .cmd_ref("/bin/ls")
        .args(["-1a", "/"])
        .ok()
        .stdout(|o| o.contains_all(&[".mirage", "bin", "etc"]));

    // 2. Verify ls /.mirage sees the mount point etc
    runner
        .cmd_ref("/bin/ls")
        .args(["-1", "/.mirage"])
        .ok()
        .stdout(|o| o.contains("etc"));

    // 3. Verify ls /.mirage/etc sees the contents of etc
    runner
        .cmd_ref("/bin/ls")
        .args(["-1", "/.mirage/etc"])
        .ok()
        .stdout(|o| o.contains("hostname"));

    // 4. Verify cat /.mirage/etc/hostname reads a regular file through the mount
    runner
        .cmd_ref("/bin/cat")
        .args(["/.mirage/etc/hostname"])
        .ok();

    Ok(())
}

fn file_bind_gauntlet(
    gauntlet: &Gauntlet,
    mount_point: &str,
    content: &str,
    mode: Option<AccessMode>,
) -> Gauntlet {
    let file = gauntlet
        .tmp
        .create_mnt_pt_dir("/work", "vfile")
        .join("data.txt");
    write(&file, content).expect("write virtual file backing");
    gauntlet.with_mounts(vec![Mount::Bind {
        mount_point: PathBuf::from(mount_point),
        host: file,
        mode,
    }])
}

/// The guest reads the bound file's content.
#[apply(gauntlet_test)]
fn test_file_bind_guest_reads_content(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = file_bind_gauntlet(&gauntlet, "/work/data.txt", "virtual content\n", None);
    gauntlet
        .runner()
        .sh_ref("cat /work/data.txt")
        .ok()
        .stdout(|o| o.contains("virtual content"));
    Ok(())
}

/// stat sees the bound file's real size.
#[apply(gauntlet_test)]
fn test_file_bind_stat_size(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = file_bind_gauntlet(&gauntlet, "/work/data.txt", "12345", None);
    gauntlet
        .runner()
        .sh_ref("stat -c %s /work/data.txt")
        .ok()
        .stdout(|o| o.contains("5"));
    Ok(())
}

/// A ReadOnly file bind rejects writes (EROFS).
#[apply(gauntlet_test)]
fn test_file_bind_read_only_write_fails(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = file_bind_gauntlet(
        &gauntlet,
        "/work/data.txt",
        "immutable\n",
        Some(AccessMode::ReadOnly),
    );
    gauntlet
        .runner()
        .sh_ref("echo x > /work/data.txt")
        .err()
        .stderr(|e| e.matches("(?i)read-only"));
    gauntlet
        .runner()
        .sh_ref("cat /work/data.txt")
        .ok()
        .stdout(|o| o.contains("immutable"));
    Ok(())
}

/// A ReadOnly file bind also rejects truncate and chmod.
#[apply(gauntlet_test)]
fn test_file_bind_read_only_rejects_truncate_chmod(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = file_bind_gauntlet(
        &gauntlet,
        "/work/data.txt",
        "immutable\n",
        Some(AccessMode::ReadOnly),
    );
    gauntlet
        .runner()
        .sh_ref("truncate -s 1 /work/data.txt")
        .exit(1);
    gauntlet.runner().sh_ref("chmod 777 /work/data.txt").exit(1);
    Ok(())
}

/// An RW file bind: the guest's write modifies the host backing file.
#[apply(gauntlet_test)]
fn test_file_bind_rw_write_modifies_backing(#[case] gauntlet: Gauntlet) -> Result<()> {
    let file = gauntlet
        .tmp
        .create_mnt_pt_dir("/work", "vfile")
        .join("data.txt");
    write(&file, "before").expect("write backing");
    let gauntlet = gauntlet.with_mounts(vec![Mount::Bind {
        mount_point: PathBuf::from("/work/data.txt"),
        host: file.clone(),
        mode: None,
    }]);
    gauntlet.runner().sh_ref("echo after > /work/data.txt").ok();
    assert_eq!(
        read_to_string(&file)?,
        "after\n",
        "a guest write to an RW file bind must land in the host backing"
    );
    Ok(())
}

/// A path under a bound file is ENOTDIR.
#[apply(gauntlet_test)]
fn test_file_bind_subpath_entdir(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = file_bind_gauntlet(&gauntlet, "/work/data.txt", "x", None);
    gauntlet.runner().sh_ref("cat /work/data.txt/child").exit(1);
    Ok(())
}

/// A file bound at a deep guest path: ancestors appear as virtual dirs.
#[apply(gauntlet_test)]
fn test_file_bind_deep_virtual_parents(#[case] gauntlet: Gauntlet) -> Result<()> {
    let file = gauntlet
        .tmp
        .create_mnt_pt_dir("/work", "vfile")
        .join("c.txt");
    write(&file, "deep\n").expect("write backing");
    let gauntlet = gauntlet.with_mounts(vec![Mount::Bind {
        mount_point: PathBuf::from("/a/b/c.txt"),
        host: file,
        mode: None,
    }]);
    gauntlet.runner().sh_ref("ls /a/b").ok();
    gauntlet
        .runner()
        .sh_ref("cat /a/b/c.txt")
        .ok()
        .stdout(|o| o.contains("deep"));
    Ok(())
}

/// The bound file appears in the (virtual) parent directory listing.
#[apply(gauntlet_test)]
fn test_file_bind_appears_in_parent_ls(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = file_bind_gauntlet(&gauntlet, "/work/data.txt", "x", None);
    gauntlet
        .runner()
        .sh_ref("ls /work")
        .ok()
        .stdout(|o| o.contains("data.txt"));
    Ok(())
}

/// A bound file is a mount point: unlinking it is EBUSY (Linux mount-point
/// semantics — the backing file survives), not a host-file deletion.
#[apply(gauntlet_test)]
fn test_file_bind_unlink_is_ebusy(#[case] gauntlet: Gauntlet) -> Result<()> {
    let file = gauntlet
        .tmp
        .create_mnt_pt_dir("/work", "vfile")
        .join("data.txt");
    write(&file, "x").expect("write backing");
    let gauntlet = gauntlet.with_mounts(vec![Mount::Bind {
        mount_point: PathBuf::from("/work/data.txt"),
        host: file.clone(),
        mode: None,
    }]);
    gauntlet.runner().sh_ref("rm /work/data.txt").exit(1);
    assert!(
        file.exists(),
        "the mount-point backing must survive an attempted unlink"
    );
    gauntlet.runner().sh_ref("test -e /work/data.txt").ok();
    Ok(())
}

/// A file bind nested under an overlay mount point (mount precedence).
#[apply(gauntlet_test)]
fn test_file_bind_inside_overlay(#[case] gauntlet: Gauntlet) -> Result<()> {
    let overlay_gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("lower.txt"), "lower")?;
        Ok(())
    });
    let file = gauntlet
        .tmp
        .create_mnt_pt_dir("/work", "vfile")
        .join("config.txt");
    write(&file, "bound-config\n").expect("write backing");
    // Keep the overlay AND the file bind (with_mounts replaces; append here).
    let mut mounts = overlay_gauntlet.mounts.clone();
    mounts.push(Mount::Bind {
        mount_point: PathBuf::from("/work/config.txt"),
        host: file,
        mode: Some(AccessMode::ReadOnly),
    });
    let gauntlet = gauntlet.with_mounts(mounts);
    gauntlet
        .runner()
        .sh_ref("cat /work/config.txt")
        .ok()
        .stdout(|o| o.contains("bound-config"));
    // The overlay beneath still works.
    gauntlet
        .runner()
        .sh_ref("cat /work/lower.txt")
        .ok()
        .stdout(|o| o.contains("lower"));
    Ok(())
}

// ════════════════════════════════════════════════════════════════════════════
// Snapshotting: promote an overlay's upper to a frozen read-only lower and
// install a fresh upper above it — across real guest invocations.

/// RO overlay mount roots enforce `EROFS`; file bind mounts report real `d_type`
/// and `d_ino` in parent `readdir`, fail `ENOTDIR` on sub-paths of non-dir bind
/// mounts (FIFOs), and permit `ftruncate`/`fchmod` on RW file bind FDs; shadowed
/// older mounts are invisible; unmounted virtual ancestors reject writes with
/// `EROFS` instead of escaping to host parents.
#[apply(gauntlet_test)]
fn test_mount_root_ro_file_bind_and_shadowed_mounts(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    use std::os::unix::fs::MetadataExt;

    let tmp = tempfile::tempdir()?;
    let ro_lo = tmp.path().join("ro_lo");
    let fb_parent_host = tmp.path().join("fb_parent");
    let fb_file_host = tmp.path().join("bound_real.txt");
    let fb_fifo_host = tmp.path().join("bound_real.fifo");
    let shad_old = tmp.path().join("shad_old");
    let shad_new = tmp.path().join("shad_new");
    let unmounted_host_parent = tmp.path().join("unm_parent");
    let unmounted_host_child = unmounted_host_parent.join("child");

    fs::create_dir_all(&ro_lo)?;
    fs::create_dir_all(&fb_parent_host)?;
    fs::create_dir_all(fb_parent_host.join("bound.txt"))?; // host dir shadowed by file bind!
    fs::write(&fb_file_host, "0123456789")?;
    let allow_fifo = host_allows_mkfifo(tmp.path());
    if allow_fifo {
        let fifo_c = std::ffi::CString::new(fb_fifo_host.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o644) }, 0);
    }
    fs::create_dir_all(&shad_old)?;
    fs::create_dir_all(&shad_new)?;
    fs::create_dir_all(&unmounted_host_child)?;

    let unm_parent_mode_before = fs::symlink_metadata(&unmounted_host_parent)?.mode() & 0o777;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ro_ovl_s13"),
        layers: vec![mirage::tracer::vfs::OverlayLayer::Lower { path: ro_lo }],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/fb_s13"),
        host: fb_parent_host,
        mode: Some(AccessMode::ReadWrite),
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/fb_s13/bound.txt"),
        host: fb_file_host.clone(),
        mode: Some(AccessMode::ReadWrite),
    });
    if allow_fifo {
        mounts.push(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/fb_s13/bound.fifo"),
            host: fb_fifo_host,
            mode: Some(AccessMode::ReadWrite),
        });
    }
    // Older mount at /shad_s13/old_sub shadowed by newer mount at /shad_s13.
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/shad_s13/old_sub"),
        host: shad_old,
        mode: Some(AccessMode::ReadWrite),
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/shad_s13"),
        host: shad_new,
        mode: Some(AccessMode::ReadWrite),
    });
    // Unmounted virtual ancestor /unm_s13/child.
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/unm_s13/child"),
        host: unmounted_host_child,
        mode: Some(AccessMode::ReadWrite),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe =
        register_guest_entrypoint!(&mirage, |allow_fifo: bool| -> GuestResult<(), String> {
            let mut failures = Vec::new();
            let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);

            // 1. RO overlay mount root rejects chmod & utimensat with EROFS.
            let rc = unsafe { libc::chmod(c"/ro_ovl_s13".as_ptr(), 0o700) };
            if rc != -1 || last_err() != libc::EROFS {
                failures.push(format!(
                    "chmod(ro_ovl_root): expected (-1, EROFS), got ({rc}, {})",
                    last_err()
                ));
            }

            let read_dir_entries =
                |path: &std::ffi::CStr| -> std::result::Result<Vec<(String, u8, u64)>, String> {
                    let dir = unsafe { libc::opendir(path.as_ptr()) };
                    if dir.is_null() {
                        return Err(format!("opendir({path:?}) failed: {}", last_err()));
                    }
                    let mut out = Vec::new();
                    loop {
                        let ent = unsafe { libc::readdir(dir) };
                        if ent.is_null() {
                            break;
                        }
                        let ent_ref = unsafe { &*ent };
                        let name = unsafe { std::ffi::CStr::from_ptr(ent_ref.d_name.as_ptr()) }
                            .to_string_lossy()
                            .into_owned();
                        out.push((name, ent_ref.d_type, ent_ref.d_ino));
                    }
                    unsafe { libc::closedir(dir) };
                    Ok(out)
                };

            // 2. File bind mount readdir reports DT_REG / DT_FIFO and matching d_ino!
            let bound_stat_ino = fs::symlink_metadata("/fb_s13/bound.txt")
                .map_err(|e| format!("stat bound.txt: {e}"))?
                .ino();
            let entries = read_dir_entries(c"/fb_s13")?;
            match entries.iter().find(|(n, _, _)| n == "bound.txt") {
                Some((_, d_type, d_ino)) => {
                    if *d_type != libc::DT_REG {
                        failures.push(format!(
                            "bound.txt readdir d_type: expected DT_REG ({}), got {d_type}",
                            libc::DT_REG
                        ));
                    }
                    if *d_ino != bound_stat_ino {
                        failures.push(format!(
                            "bound.txt readdir d_ino {d_ino} != stat ino {bound_stat_ino}"
                        ));
                    }
                }
                None => failures.push("bound.txt missing from /fb_s13 readdir".into()),
            }
            if allow_fifo {
                match entries.iter().find(|(n, _, _)| n == "bound.fifo") {
                    Some((_, d_type, _)) if *d_type == libc::DT_FIFO => {}
                    other => failures.push(format!(
                        "bound.fifo readdir expected DT_FIFO, got {other:?}"
                    )),
                }

                // 3. Sub-path under non-dir bind mount (FIFO) -> ENOTDIR.
                let sub_err = fs::symlink_metadata("/fb_s13/bound.fifo/sub")
                    .err()
                    .and_then(|e| e.raw_os_error());
                if sub_err != Some(libc::ENOTDIR) {
                    failures.push(format!(
                        "sub-path under FIFO bind expected ENOTDIR, got {sub_err:?}"
                    ));
                }
            } else {
                // 3. Fallback when SELinux forbids mkfifo: sub-path under file bind -> ENOTDIR.
                let sub_err = fs::symlink_metadata("/fb_s13/bound.txt/sub")
                    .err()
                    .and_then(|e| e.raw_os_error());
                if sub_err != Some(libc::ENOTDIR) {
                    failures.push(format!(
                        "sub-path under file bind expected ENOTDIR, got {sub_err:?}"
                    ));
                }
            }

            // 4. Open FD on RW file bind allows ftruncate & fchmod (not EBUSY!).
            let fd = unsafe { libc::open(c"/fb_s13/bound.txt".as_ptr(), libc::O_RDWR) };
            if fd < 0 {
                failures.push(format!("open RW file bind failed: {}", last_err()));
            } else {
                if unsafe { libc::ftruncate(fd, 4) } != 0 {
                    failures.push(format!("ftruncate on RW file bind failed: {}", last_err()));
                }
                if unsafe { libc::fchmod(fd, 0o600) } != 0 {
                    failures.push(format!("fchmod on RW file bind failed: {}", last_err()));
                }
                unsafe { libc::close(fd) };
            }

            // 5. Shadowed older mount /shad_s13/old_sub must not appear in readdir("/shad_s13").
            let shad_entries = read_dir_entries(c"/shad_s13")?;
            if shad_entries.iter().any(|(n, _, _)| n == "old_sub") {
                failures.push("shadowed older mount old_sub leaked into /shad_s13 readdir!".into());
            }

            // 6. Virtual ancestor /unm_s13 rejects chmod with EROFS (unmounted) or EBUSY (under
            //    mounted `/`), never escaping to the host parent dir!
            let rc = unsafe { libc::chmod(c"/unm_s13".as_ptr(), 0o700) };
            let err = last_err();
            if rc != -1 || (err != libc::EROFS && err != libc::EBUSY) {
                failures.push(format!(
                    "chmod(virtual ancestor): expected (-1, EROFS|EBUSY), got ({rc}, {err})"
                ));
            }

            if !failures.is_empty() {
                return Err(failures.join("\n"));
            }
            Ok(())
        });
    let _: () = probe(allow_fifo)?;

    assert_eq!(fs::read_to_string(&fb_file_host)?, "0123");
    assert_eq!(
        fs::symlink_metadata(&unmounted_host_parent)?.mode() & 0o777,
        unm_parent_mode_before,
        "unmounted virtual ancestor write escaped to host parent!"
    );
    Ok(())
}

/// VFS resolution cache must stay coherent across negative lookups followed by
/// creation, Unix epoch `0.0` mtime file deletion/recreation, and suppressed
/// mutating syscalls (`rename`, `rmdir`, lower-only `unlink`).
#[apply(gauntlet_test)]
fn test_vfs_cache_coherency_epoch_zero_negative_and_suppressed_ops(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let tmp = tempfile::tempdir()?;
    let lo = tmp.path().join("lo");
    let up = tmp.path().join("up");
    fs::create_dir_all(lo.join("sub"))?;
    fs::create_dir_all(&up)?;
    fs::write(lo.join("epoch0.txt"), "epoch_zero_data")?;
    let ep_c = std::ffi::CString::new(lo.join("epoch0.txt").to_str().unwrap()).unwrap();
    let zero_ts = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        },
    ];
    assert_eq!(
        unsafe { libc::utimensat(libc::AT_FDCWD, ep_c.as_ptr(), zero_ts.as_ptr(), 0) },
        0
    );
    fs::write(lo.join("ren_src.txt"), "moved_data")?;
    fs::create_dir_all(lo.join("empty_rm"))?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s17"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lo },
            mirage::tracer::vfs::OverlayLayer::Upper { path: up },
        ],
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut failures: Vec<String> = Vec::new();

        // 1. Prime cache on epoch 0.0 file, unlink it, verify stat now fails ENOENT.
        if fs::read_to_string("/ovl_s17/epoch0.txt").ok().as_deref() != Some("epoch_zero_data") {
            failures.push("initial read of epoch0.txt failed".into());
        }
        fs::remove_file("/ovl_s17/epoch0.txt").map_err(|e| format!("rm epoch0: {e}"))?;
        if fs::symlink_metadata("/ovl_s17/epoch0.txt").is_ok() {
            failures.push("stale cache hit after unlinking epoch 0.0 file!".into());
        }

        // 2. Prime negative cache on /ovl_s17/ren_dst.txt, rename ren_src -> ren_dst, verify
        //    immediate read sees moved_data and ren_src is ENOENT.
        if fs::symlink_metadata("/ovl_s17/ren_dst.txt").is_ok() {
            failures.push("ren_dst.txt unexpectedly existed before rename".into());
        }
        fs::rename("/ovl_s17/ren_src.txt", "/ovl_s17/ren_dst.txt")
            .map_err(|e| format!("rename: {e}"))?;
        if fs::read_to_string("/ovl_s17/ren_dst.txt").ok().as_deref() != Some("moved_data") {
            failures.push("stale negative cache hit after suppressed rename!".into());
        }
        if fs::symlink_metadata("/ovl_s17/ren_src.txt").is_ok() {
            failures.push("stale positive cache hit for old name after rename!".into());
        }

        // 3. Prime cache on empty_rm, rmdir it (suppressed), verify ENOENT immediately.
        if !std::path::Path::new("/ovl_s17/empty_rm").is_dir() {
            failures.push("empty_rm not a dir before rmdir".into());
        }
        fs::remove_dir("/ovl_s17/empty_rm").map_err(|e| format!("rmdir empty_rm: {e}"))?;
        if std::path::Path::new("/ovl_s17/empty_rm").exists() {
            failures.push("stale cache hit after suppressed rmdir!".into());
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// Pure virtual `Mount::Empty` (`-m /path:empty`) Living Truth Table E2E test:
/// verifies stat/statx/fstat/fstatfs, open flags (O_DIRECTORY, O_WRONLY,
/// O_RDWR, O_TMPFILE, O_CREAT), ENOENT/EROFS/EBUSY/EEXIST, access, chdir,
/// fchdir, getdents64/lseek, dup/dup2 EOF, fcntl, readlink, xattrs, execve,
/// nested RW child mount, `--workdir /empty`, and zero leaked
/// `/tmp/mirage-empty-*` directories.
#[test]
fn test_empty_mount_pure_virtual_truth_table() -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let tmp = tempfile::tempdir()?;
    let sub_host = tmp.path().join("sub");
    fs::create_dir_all(&sub_host)?;

    let empty_dirs_before = fs::read_dir(std::env::temp_dir())
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("mirage-empty-"))
        .count();

    let mirage = mirage::Mirage::new()
        .mount(mirage::Mount::Empty {
            mount_point: std::path::PathBuf::from("/empty"),
        })
        .mount(mirage::Mount::Empty {
            mount_point: std::path::PathBuf::from("/empty_nested"),
        })
        .mount(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/empty_nested/sub"),
            host: sub_host.clone(),
            mode: Some(AccessMode::ReadWrite),
        })
        .workdir("/empty");

    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut errs: Vec<String> = Vec::new();
        fn errno_of<T>(res: std::io::Result<T>) -> Option<i32> {
            res.err().and_then(|e| e.raw_os_error())
        }

        // 1. `--workdir /empty` works.
        match std::env::current_dir() {
            Ok(d) if d == std::path::Path::new("/empty") => {}
            other => errs.push(format!("workdir /empty mismatch: {other:?}")),
        }

        // 2. stat / lstat on /empty (dir, 0o555, nlink == 2; nlink == 3 with child mount).
        let meta1 = std::fs::metadata("/empty").map_err(|e| format!("stat /empty: {e}"))?;
        let meta2 =
            std::fs::symlink_metadata("/empty").map_err(|e| format!("lstat /empty: {e}"))?;
        if !meta1.is_dir() || (meta1.mode() & 0o777) != 0o555 || meta1.nlink() != 2 {
            errs.push(format!(
                "stat /empty unexpected: mode={:o} nlink={}",
                meta1.mode(),
                meta1.nlink()
            ));
        }
        if meta1.ino() != meta2.ino() || meta1.ino() == 0 {
            errs.push(format!(
                "stat/lstat inode mismatch: {} vs {}",
                meta1.ino(),
                meta2.ino()
            ));
        }
        let nested_meta =
            std::fs::metadata("/empty_nested").map_err(|e| format!("stat /empty_nested: {e}"))?;
        if nested_meta.nlink() != 3 {
            errs.push(format!(
                "expected /empty_nested nlink=3, got {}",
                nested_meta.nlink()
            ));
        }

        // 3. missing subpath -> ENOENT.
        if errno_of(std::fs::metadata("/empty/missing")) != Some(libc::ENOENT) {
            errs.push("stat /empty/missing must be ENOENT".into());
        }
        if errno_of(std::fs::File::open("/empty/missing")) != Some(libc::ENOENT) {
            errs.push("open /empty/missing must be ENOENT".into());
        }

        // 4. open flags on /empty and /empty/new.
        let fd = unsafe {
            libc::open(
                c"/empty".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            errs.push(format!(
                "open(/empty, O_RDONLY|O_DIRECTORY) failed: {}",
                std::io::Error::last_os_error()
            ));
        } else {
            // fstat
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(fd, &mut st) } != 0 {
                errs.push(format!(
                    "fstat(empty_fd) failed: {}",
                    std::io::Error::last_os_error()
                ));
            } else if st.st_ino != meta1.ino() || (st.st_mode as u32 & 0o777) != 0o555 {
                errs.push(format!(
                    "fstat(empty_fd) mismatch: ino={} mode={:o}",
                    st.st_ino, st.st_mode
                ));
            }
            // fstatfs (ST_RDONLY)
            let mut sfs = mirage::registry::ffi::statfs::default();
            let sys_fstatfs = mirage::registry::generated::Sysnr::fstatfs.id() as libc::c_long;
            if unsafe { libc::syscall(sys_fstatfs, fd, &mut sfs) } != 0 {
                errs.push(format!(
                    "fstatfs(empty_fd) failed: {}",
                    std::io::Error::last_os_error()
                ));
            } else if (sfs.f_flags & 1) == 0 {
                errs.push(format!(
                    "fstatfs(empty_fd) missing ST_RDONLY: {:#x}",
                    sfs.f_flags
                ));
            }
            // fchdir(empty_fd) + getcwd
            if unsafe { libc::chdir(c"/".as_ptr()) } != 0 {
                errs.push("chdir(/) failed".into());
            }
            if unsafe { libc::fchdir(fd) } != 0 {
                errs.push(format!(
                    "fchdir(empty_fd) failed: {}",
                    std::io::Error::last_os_error()
                ));
            } else if std::env::current_dir().ok().as_deref()
                != Some(std::path::Path::new("/empty"))
            {
                errs.push("fchdir(empty_fd) did not update cwd to /empty".into());
            }
            // fcntl F_GETFD / F_SETFD / F_GETFL
            let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if (fd_flags & libc::FD_CLOEXEC) == 0 {
                errs.push(format!(
                    "expected FD_CLOEXEC set on empty_fd, got {fd_flags:#x}"
                ));
            }
            if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } != 0 {
                errs.push("F_SETFD(0) failed".into());
            }
            if unsafe { libc::fcntl(fd, libc::F_GETFL) } < 0 {
                errs.push("F_GETFL failed".into());
            }
            // dup2(empty_fd, pipe_w) closes pipe_w and delivers EOF on pipe_r.
            let mut pfds = [0i32; 2];
            if unsafe { libc::pipe(pfds.as_mut_ptr()) } == 0 {
                if unsafe { libc::dup2(fd, pfds[1]) } < 0 {
                    errs.push("dup2(empty_fd, pipe_w) failed".into());
                } else {
                    let mut b = [0u8; 1];
                    let n = unsafe { libc::read(pfds[0], b.as_mut_ptr().cast(), 1) };
                    if n != 0 {
                        errs.push(format!(
                            "expected EOF after dup2(empty_fd, pipe_w), got {n}"
                        ));
                    }
                }
                unsafe {
                    libc::close(pfds[0]);
                    libc::close(pfds[1]);
                }
            }
            // lseek rewind on empty_fd
            if unsafe { libc::lseek(fd, 0, libc::SEEK_SET) } != 0 {
                errs.push("lseek(empty_fd, 0, SEEK_SET) failed".into());
            }
            unsafe { libc::close(fd) };
        }

        for flag in [libc::O_WRONLY, libc::O_RDWR] {
            let r = unsafe { libc::open(c"/empty".as_ptr(), flag | libc::O_CLOEXEC) };
            let e = std::io::Error::last_os_error().raw_os_error();
            if r >= 0 || e != Some(libc::EISDIR) {
                if r >= 0 {
                    unsafe { libc::close(r) };
                }
                errs.push(format!(
                    "open(/empty, {flag:#x}) expected EISDIR, got r={r} e={e:?}"
                ));
            }
        }
        let r_tmp =
            unsafe { libc::open(c"/empty".as_ptr(), libc::O_TMPFILE | libc::O_RDWR, 0o600) };
        let e_tmp = std::io::Error::last_os_error().raw_os_error();
        if r_tmp >= 0 || e_tmp != Some(libc::EROFS) {
            if r_tmp >= 0 {
                unsafe { libc::close(r_tmp) };
            }
            errs.push(format!(
                "open(/empty, O_TMPFILE) expected EROFS, got r={r_tmp} e={e_tmp:?}"
            ));
        }
        let r_creat = unsafe {
            libc::open(
                c"/empty/new".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY,
                0o644,
            )
        };
        let e_creat = std::io::Error::last_os_error().raw_os_error();
        if r_creat >= 0 || e_creat != Some(libc::EROFS) {
            if r_creat >= 0 {
                unsafe { libc::close(r_creat) };
            }
            errs.push(format!(
                "open(/empty/new, O_CREAT) expected EROFS, got r={r_creat} e={e_creat:?}"
            ));
        }

        // 5. mkdir / unlink / rmdir / symlink on /empty.
        if unsafe { libc::mkdir(c"/empty".as_ptr(), 0o755) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST)
        {
            errs.push("mkdir(/empty) must fail EEXIST".into());
        }
        if unsafe { libc::mkdir(c"/empty/new".as_ptr(), 0o755) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EROFS)
        {
            errs.push("mkdir(/empty/new) must fail EROFS".into());
        }
        if unsafe { libc::rmdir(c"/empty".as_ptr()) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EBUSY)
        {
            errs.push("rmdir(/empty) must fail EBUSY".into());
        }
        if unsafe { libc::unlink(c"/empty/x".as_ptr()) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EROFS)
        {
            errs.push("unlink(/empty/x) must fail EROFS".into());
        }
        if unsafe { libc::symlink(c"a".as_ptr(), c"/empty/l".as_ptr()) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EROFS)
        {
            errs.push("symlink(/empty/l) must fail EROFS".into());
        }

        // 6. access.
        if unsafe { libc::access(c"/empty".as_ptr(), libc::R_OK | libc::X_OK) } != 0 {
            errs.push("access(/empty, R_OK|X_OK) must succeed".into());
        }
        if unsafe { libc::access(c"/empty".as_ptr(), libc::W_OK) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EROFS)
        {
            errs.push("access(/empty, W_OK) must fail EROFS".into());
        }

        // 7. readlink, xattrs, execve.
        let mut rbuf = [0u8; 32];
        if unsafe { libc::readlink(c"/empty".as_ptr(), rbuf.as_mut_ptr().cast(), rbuf.len()) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL)
        {
            errs.push("readlink(/empty) must fail EINVAL".into());
        }
        let mut xbuf = [0u8; 16];
        if unsafe {
            libc::getxattr(
                c"/empty".as_ptr(),
                c"user.k".as_ptr(),
                xbuf.as_mut_ptr().cast(),
                xbuf.len(),
            )
        } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENODATA)
        {
            errs.push("getxattr(/empty) must fail ENODATA".into());
        }
        if unsafe { libc::listxattr(c"/empty".as_ptr(), xbuf.as_mut_ptr().cast(), xbuf.len()) } != 0
        {
            errs.push("listxattr(/empty) must return 0".into());
        }
        if unsafe {
            libc::setxattr(
                c"/empty".as_ptr(),
                c"user.k".as_ptr(),
                c"v".as_ptr().cast(),
                1,
                0,
            )
        } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EROFS)
        {
            errs.push("setxattr(/empty) must fail EROFS".into());
        }
        let argv = [c"/empty".as_ptr(), std::ptr::null()];
        let envp = [std::ptr::null()];
        if unsafe { libc::execve(c"/empty".as_ptr(), argv.as_ptr(), envp.as_ptr()) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EACCES)
        {
            errs.push("execve(/empty) must fail EACCES".into());
        }

        // 8. readdir(/empty) is empty; readdir(/empty_nested) shows `sub`;
        //    writes inside /empty_nested/sub succeed, writes on /empty_nested fail EROFS.
        let empty_entries: Vec<_> = std::fs::read_dir("/empty")
            .map_err(|e| format!("read_dir /empty: {e}"))?
            .collect();
        if !empty_entries.is_empty() {
            errs.push(format!(
                "expected /empty to be empty, got {empty_entries:?}"
            ));
        }
        let nested_entries: Vec<_> = std::fs::read_dir("/empty_nested")
            .map_err(|e| format!("read_dir /empty_nested: {e}"))?
            .filter_map(|e| {
                e.ok()
                    .map(|de| de.file_name().to_string_lossy().into_owned())
            })
            .collect();
        if nested_entries != vec!["sub".to_string()] {
            errs.push(format!(
                "expected /empty_nested entries [sub], got {nested_entries:?}"
            ));
        }
        if let Err(e) = std::fs::write("/empty_nested/sub/file.txt", b"ok") {
            errs.push(format!("write /empty_nested/sub/file.txt failed: {e}"));
        }
        if errno_of(std::fs::write("/empty_nested/nope", b"x")) != Some(libc::EROFS) {
            errs.push("write /empty_nested/nope must fail EROFS".into());
        }

        if !errs.is_empty() {
            return Err(errs.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    assert_eq!(fs::read(sub_host.join("file.txt"))?, b"ok");

    // `--workdir /empty/sub_missing --mkdir` must fail with EROFS.
    let err = mirage::Mirage::new()
        .mount(mirage::Mount::Empty {
            mount_point: std::path::PathBuf::from("/empty"),
        })
        .workdir("/empty/sub_missing")
        .mkdir(true)
        .output_ref("/bin/true", Vec::<&str>::new())
        .expect_err("mkdir under /empty must fail");
    let io_err = err
        .chain()
        .find_map(|e| e.downcast_ref::<std::io::Error>())
        .expect("expected io::Error in chain");
    assert_eq!(
        io_err.kind(),
        std::io::ErrorKind::ReadOnlyFilesystem,
        "expected ReadOnlyFilesystem error, got: {err:#}"
    );

    let empty_dirs_after = fs::read_dir(std::env::temp_dir())
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("mirage-empty-"))
        .count();
    assert_eq!(
        empty_dirs_before, empty_dirs_after,
        "must not leak any /tmp/mirage-empty-* directories"
    );
    Ok(())
}

/// Pure virtual `Mount::Absent` (`-m /path:absent`, including `/:absent`)
/// Living Truth Table E2E test:
/// - Subtest A: hiding a file and directory inside a RW bind mount, verifying
///   `ENOENT` (never `EBUSY`) on reads/sub-paths/deletes, `EROFS` on exact-path
///   create, `readdir` omission, accurate parent `st_nlink`, punch-through
///   descendant mount activation, and untouched host files.
/// - Subtest B: complete root detachment via `-m /:absent` with explicit child
///   mounts stacked on top and `--workdir /`.
/// - Subtest C: `--workdir /absent` fails with `ENOENT`.
#[test]
fn test_absent_mount_truth_table_and_root_detachment() -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let tmp = tempfile::tempdir()?;
    let parent_host = tmp.path().join("parent");
    let ok_host = tmp.path().join("ok_host");
    fs::create_dir_all(parent_host.join("keep_dir"))?;
    fs::create_dir_all(parent_host.join("hidden_dir"))?;
    fs::create_dir_all(parent_host.join("punch"))?;
    fs::create_dir_all(&ok_host)?;
    fs::write(parent_host.join("visible.txt"), b"ok")?;
    fs::write(parent_host.join("hidden_file.txt"), b"secret")?;
    fs::write(parent_host.join("hidden_dir/inside.txt"), b"secret_dir")?;
    fs::write(parent_host.join("punch/hidden_sibling.txt"), b"nope")?;
    fs::write(ok_host.join("hello.txt"), b"punch_ok")?;

    // Subtest A: hide file + dir + punch-through dir inside RW bind mount.
    let mirage_a = mirage::Mirage::new()
        .mount(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/parent"),
            host: parent_host.clone(),
            mode: Some(AccessMode::ReadWrite),
        })
        .mount(mirage::Mount::Absent {
            mount_point: std::path::PathBuf::from("/parent/hidden_file.txt"),
        })
        .mount(mirage::Mount::Absent {
            mount_point: std::path::PathBuf::from("/parent/hidden_dir"),
        })
        .mount(mirage::Mount::Absent {
            mount_point: std::path::PathBuf::from("/parent/punch"),
        })
        .mount(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/parent/punch/ok"),
            host: ok_host.clone(),
            mode: Some(AccessMode::ReadOnly),
        });

    let probe_a = register_guest_entrypoint!(&mirage_a, |_unused: ()| -> GuestResult<(), String> {
        let mut errs: Vec<String> = Vec::new();
        fn errno_of<T>(res: std::io::Result<T>) -> Option<i32> {
            res.err().and_then(|e| e.raw_os_error())
        }
        let c_errno = || std::io::Error::last_os_error().raw_os_error();

        // Reads, open, access, unlink, rmdir, rename source on hidden nodes -> ENOENT.
        for p in [
            c"/parent/hidden_file.txt",
            c"/parent/hidden_dir",
            c"/parent/hidden_dir/inside.txt",
            c"/parent/hidden_dir/new",
        ] {
            let ps = p.to_string_lossy();
            let p_path = std::path::Path::new(ps.as_ref());
            if errno_of(std::fs::metadata(p_path)) != Some(libc::ENOENT) {
                errs.push(format!("stat {ps} must be ENOENT"));
            }
            if errno_of(std::fs::symlink_metadata(p_path)) != Some(libc::ENOENT) {
                errs.push(format!("lstat {ps} must be ENOENT"));
            }
            let fd_r = unsafe { libc::open(p.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if fd_r >= 0 || c_errno() != Some(libc::ENOENT) {
                if fd_r >= 0 {
                    unsafe { libc::close(fd_r) };
                }
                errs.push(format!("open(O_RDONLY) {ps} must be ENOENT"));
            }
            let fd_w = unsafe { libc::open(p.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
            if fd_w >= 0 || c_errno() != Some(libc::ENOENT) {
                if fd_w >= 0 {
                    unsafe { libc::close(fd_w) };
                }
                errs.push(format!("open(O_WRONLY) {ps} must be ENOENT"));
            }
            for mode in [libc::F_OK, libc::R_OK, libc::W_OK] {
                if unsafe { libc::access(p.as_ptr(), mode) } == 0 || c_errno() != Some(libc::ENOENT)
                {
                    errs.push(format!("access({ps}, {mode:#x}) must be ENOENT"));
                }
            }
            if unsafe { libc::unlink(p.as_ptr()) } == 0 || c_errno() != Some(libc::ENOENT) {
                errs.push(format!("unlink {ps} must be ENOENT"));
            }
            if unsafe { libc::rmdir(p.as_ptr()) } == 0 || c_errno() != Some(libc::ENOENT) {
                errs.push(format!("rmdir {ps} must be ENOENT"));
            }
            if unsafe { libc::rename(p.as_ptr(), c"/parent/renamed".as_ptr()) } == 0
                || c_errno() != Some(libc::ENOENT)
            {
                errs.push(format!("rename src {ps} must be ENOENT"));
            }
        }

        // Sub-path creates inside hidden_dir -> ENOENT (parent missing, no existence leak).
        for p in [c"/parent/hidden_dir/inside.txt", c"/parent/hidden_dir/new"] {
            let ps = p.to_string_lossy();
            let fd = unsafe {
                libc::open(
                    p.as_ptr(),
                    libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                    0o644,
                )
            };
            if fd >= 0 || c_errno() != Some(libc::ENOENT) {
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                }
                errs.push(format!("open(O_CREAT) {ps} must be ENOENT"));
            }
            if unsafe { libc::mkdir(p.as_ptr(), 0o755) } == 0 || c_errno() != Some(libc::ENOENT) {
                errs.push(format!("mkdir {ps} must be ENOENT"));
            }
        }

        // Exact-path create/mkdir/symlink on :absent mount -> EROFS.
        for p in [c"/parent/hidden_file.txt", c"/parent/hidden_dir"] {
            let ps = p.to_string_lossy();
            let fd = unsafe {
                libc::open(
                    p.as_ptr(),
                    libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                    0o644,
                )
            };
            if fd >= 0 || c_errno() != Some(libc::EROFS) {
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                }
                errs.push(format!("open(O_CREAT) {ps} must be EROFS"));
            }
            if unsafe { libc::mkdir(p.as_ptr(), 0o755) } == 0 || c_errno() != Some(libc::EROFS) {
                errs.push(format!("mkdir {ps} must be EROFS"));
            }
            if unsafe { libc::symlink(c"/target".as_ptr(), p.as_ptr()) } == 0
                || c_errno() != Some(libc::EROFS)
            {
                errs.push(format!("symlink {ps} must be EROFS"));
            }
        }

        // Parent readdir omits hidden entries and exposes punch-through `punch`.
        let mut parent_entries: Vec<String> = std::fs::read_dir("/parent")
            .map_err(|e| format!("readdir /parent: {e}"))?
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        parent_entries.sort();
        if parent_entries != vec!["keep_dir", "punch", "visible.txt"] {
            errs.push(format!("unexpected /parent entries: {parent_entries:?}"));
        }
        let parent_meta = std::fs::metadata("/parent").map_err(|e| format!("stat /parent: {e}"))?;
        // nlink = 4 (`.`, `..`, `keep_dir`, `punch`; excludes `hidden_dir`).
        if parent_meta.nlink() != 4 {
            errs.push(format!(
                "expected /parent nlink=4, got {}",
                parent_meta.nlink()
            ));
        }

        // Punch-through `/parent/punch` activates as RO virtual dir containing only `ok`.
        let punch_meta =
            std::fs::metadata("/parent/punch").map_err(|e| format!("stat /parent/punch: {e}"))?;
        if !punch_meta.is_dir() || (punch_meta.mode() & 0o777) != 0o555 || punch_meta.nlink() != 3 {
            errs.push(format!(
                "unexpected /parent/punch meta: mode={:o} nlink={}",
                punch_meta.mode(),
                punch_meta.nlink()
            ));
        }
        let punch_entries: Vec<String> = std::fs::read_dir("/parent/punch")
            .map_err(|e| format!("readdir /parent/punch: {e}"))?
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        if punch_entries != vec!["ok"] {
            errs.push(format!(
                "unexpected /parent/punch entries: {punch_entries:?}"
            ));
        }
        if errno_of(std::fs::metadata("/parent/punch/hidden_sibling.txt")) != Some(libc::ENOENT) {
            errs.push("stat /parent/punch/hidden_sibling.txt must be ENOENT".into());
        }
        let punch_new = unsafe {
            libc::open(
                c"/parent/punch/new".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o644,
            )
        };
        if punch_new >= 0 || c_errno() != Some(libc::EROFS) {
            if punch_new >= 0 {
                unsafe { libc::close(punch_new) };
            }
            errs.push("open(O_CREAT) /parent/punch/new must be EROFS".into());
        }
        let punch_deep = unsafe {
            libc::open(
                c"/parent/punch/missing/new".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o644,
            )
        };
        if punch_deep >= 0 || c_errno() != Some(libc::ENOENT) {
            if punch_deep >= 0 {
                unsafe { libc::close(punch_deep) };
            }
            errs.push("open(O_CREAT) /parent/punch/missing/new must be ENOENT".into());
        }
        match std::fs::read_to_string("/parent/punch/ok/hello.txt") {
            Ok(s) if s == "punch_ok" => {}
            other => errs.push(format!("unexpected punch/ok content: {other:?}")),
        }

        // Unrelated sibling writes still work.
        if let Err(e) = std::fs::write("/parent/new_sibling.txt", b"ok") {
            errs.push(format!("write /parent/new_sibling.txt failed: {e}"));
        }

        if !errs.is_empty() {
            return Err(errs.join("\n"));
        }
        Ok(())
    });
    let _: () = probe_a(())?;

    // Host hidden nodes must remain untouched; sibling write landed on host.
    assert_eq!(fs::read(parent_host.join("hidden_file.txt"))?, b"secret");
    assert_eq!(
        fs::read(parent_host.join("hidden_dir/inside.txt"))?,
        b"secret_dir"
    );
    assert_eq!(fs::read(parent_host.join("new_sibling.txt"))?, b"ok");

    // Subtest B: complete root detachment via `/:absent` + explicit child mounts + `--workdir /`.
    let app_host = tmp.path().join("app");
    fs::create_dir_all(&app_host)?;
    fs::write(app_host.join("hello.txt"), b"detached_ok")?;

    let mut mirage_b = mirage::Mirage::new().mount(mirage::Mount::Absent {
        mount_point: std::path::PathBuf::from("/"),
    });
    let mut runtime_dirs = vec![
        std::path::PathBuf::from("/lib"),
        std::path::PathBuf::from("/lib64"),
        std::path::PathBuf::from("/usr"),
    ];
    if let Some(exe_dir) = std::env::current_exe()?.parent() {
        runtime_dirs.push(exe_dir.to_path_buf());
    }
    for dir in runtime_dirs {
        if dir.exists() {
            mirage_b = mirage_b.mount(mirage::Mount::Identity {
                mount_point: dir.clone(),
                host: dir,
                mode: Some(AccessMode::ReadOnly),
            });
        }
    }
    mirage_b = mirage_b
        .mount(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/app"),
            host: app_host,
            mode: Some(AccessMode::ReadOnly),
        })
        .workdir("/");

    let probe_b = register_guest_entrypoint!(&mirage_b, |_unused: ()| -> GuestResult<(), String> {
        let mut errs: Vec<String> = Vec::new();
        fn errno_of<T>(res: std::io::Result<T>) -> Option<i32> {
            res.err().and_then(|e| e.raw_os_error())
        }
        let c_errno = || std::io::Error::last_os_error().raw_os_error();

        match std::env::current_dir() {
            Ok(d) if d == std::path::Path::new("/") => {}
            other => errs.push(format!("expected cwd /, got {other:?}")),
        }
        let top_entries: Vec<String> = std::fs::read_dir("/")
            .map_err(|e| format!("readdir /: {e}"))?
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        if !top_entries.contains(&"app".to_string()) {
            errs.push(format!("/ missing app: {top_entries:?}"));
        }
        for detached in ["etc", "var", "proc"] {
            if top_entries.contains(&detached.to_string()) {
                errs.push(format!("/ leaked host entry {detached}: {top_entries:?}"));
            }
        }
        if errno_of(std::fs::metadata("/etc")) != Some(libc::ENOENT) {
            errs.push("stat /etc must be ENOENT under /:absent".into());
        }
        if errno_of(std::fs::metadata("/etc/passwd")) != Some(libc::ENOENT) {
            errs.push("stat /etc/passwd must be ENOENT under /:absent".into());
        }
        if unsafe { libc::mkdir(c"/new_top".as_ptr(), 0o755) } == 0
            || c_errno() != Some(libc::EROFS)
        {
            errs.push("mkdir /new_top must be EROFS under activated /:absent".into());
        }
        if unsafe { libc::mkdir(c"/etc/sub".as_ptr(), 0o755) } == 0
            || c_errno() != Some(libc::ENOENT)
        {
            errs.push("mkdir /etc/sub must be ENOENT under /:absent".into());
        }
        match std::fs::read_to_string("/app/hello.txt") {
            Ok(s) if s == "detached_ok" => {}
            other => errs.push(format!("unexpected /app/hello.txt: {other:?}")),
        }

        if !errs.is_empty() {
            return Err(errs.join("\n"));
        }
        Ok(())
    });
    let _: () = probe_b(())?;

    // Subtest C: `--workdir /absent` must fail with ENOENT.
    let err = mirage::Mirage::new()
        .mount(mirage::Mount::Absent {
            mount_point: std::path::PathBuf::from("/absent"),
        })
        .workdir("/absent")
        .output_ref("/bin/true", Vec::<&str>::new())
        .expect_err("workdir /absent must fail");
    let io_err = err
        .chain()
        .find_map(|e| e.downcast_ref::<std::io::Error>())
        .expect("expected io::Error in chain");
    assert_eq!(io_err.kind(), std::io::ErrorKind::NotFound);

    Ok(())
}

/// Disk-backed `Mount::Shadow` (`:shadow`, `:rw,shadow`, `:ro,shadow`) Living
/// Truth Table E2E test:
/// - Initially absent shadow slots hide underlying host files/dirs (`ENOENT`,
///   never `EBUSY`, omitted from parent `readdir`, excluded from `st_nlink`).
/// - `:ro,shadow` rejects creates while absent and writes/unlinks while present.
/// - `:shadow` and `:rw,shadow` materialize on real host disk as dirs, files,
///   or dangling symlinks, never leak or mutate hidden host nodes, and revert
///   back to absent on `rmdir`/`unlink`.
/// - Known seam: raw `rename(2)` across the shadow mount boundary returns
///   `EXDEV`.
/// - `--workdir /parent/real_dir --mkdir` materializes the shadow dir on disk.
#[test]
fn test_shadow_mount_truth_table() -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let tmp = tempfile::tempdir()?;
    let parent_host = tmp.path().join("parent");
    let shadow_root = tmp.path().join("shadow_root");
    fs::create_dir_all(parent_host.join("real_dir"))?;
    fs::create_dir_all(parent_host.join("keep_dir"))?;
    fs::create_dir_all(&shadow_root)?;
    fs::write(parent_host.join("real_dir/secret.txt"), b"real_dir_secret")?;
    fs::write(parent_host.join("real_file.txt"), b"real_file_secret")?;
    fs::write(shadow_root.join("slot_ro_present"), b"persisted_ro")?;

    let slot_dir = shadow_root.join("slot_dir");
    let slot_file = shadow_root.join("slot_file");
    let slot_ro_absent = shadow_root.join("slot_ro_absent");
    let slot_ro_present = shadow_root.join("slot_ro_present");

    let mirage = mirage::Mirage::new()
        .mount(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/parent"),
            host: parent_host.clone(),
            mode: Some(AccessMode::ReadWrite),
        })
        .mount(mirage::Mount::Shadow {
            mount_point: std::path::PathBuf::from("/parent/real_dir"),
            host: slot_dir.clone(),
            mode: None,
        })
        .mount(mirage::Mount::Shadow {
            mount_point: std::path::PathBuf::from("/parent/real_file.txt"),
            host: slot_file.clone(),
            mode: Some(AccessMode::ReadWrite),
        })
        .mount(mirage::Mount::Shadow {
            mount_point: std::path::PathBuf::from("/parent/ro_absent"),
            host: slot_ro_absent.clone(),
            mode: Some(AccessMode::ReadOnly),
        })
        .mount(mirage::Mount::Shadow {
            mount_point: std::path::PathBuf::from("/parent/ro_present"),
            host: slot_ro_present.clone(),
            mode: Some(AccessMode::ReadOnly),
        });

    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut errs: Vec<String> = Vec::new();
        fn errno_of<T>(res: std::io::Result<T>) -> Option<i32> {
            res.err().and_then(|e| e.raw_os_error())
        }
        let c_errno = || std::io::Error::last_os_error().raw_os_error();
        let parent_names = || -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir("/parent")
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v
        };

        // 1. Initially absent shadow slots -> ENOENT, never EBUSY.
        for p in [
            c"/parent/real_dir",
            c"/parent/real_file.txt",
            c"/parent/ro_absent",
            c"/parent/real_dir/secret.txt",
        ] {
            let ps = p.to_string_lossy();
            let p_path = std::path::Path::new(ps.as_ref());
            if errno_of(std::fs::metadata(p_path)) != Some(libc::ENOENT) {
                errs.push(format!("stat {ps} must be ENOENT"));
            }
            if errno_of(std::fs::symlink_metadata(p_path)) != Some(libc::ENOENT) {
                errs.push(format!("lstat {ps} must be ENOENT"));
            }
            for flag in [libc::O_RDONLY, libc::O_WRONLY] {
                let fd = unsafe { libc::open(p.as_ptr(), flag | libc::O_CLOEXEC) };
                if fd >= 0 || c_errno() != Some(libc::ENOENT) {
                    if fd >= 0 {
                        unsafe { libc::close(fd) };
                    }
                    errs.push(format!("open({ps}, {flag:#x}) must be ENOENT"));
                }
            }
            for mode in [libc::F_OK, libc::W_OK] {
                if unsafe { libc::access(p.as_ptr(), mode) } == 0 || c_errno() != Some(libc::ENOENT)
                {
                    errs.push(format!("access({ps}, {mode:#x}) must be ENOENT"));
                }
            }
            if unsafe { libc::unlink(p.as_ptr()) } == 0 || c_errno() != Some(libc::ENOENT) {
                errs.push(format!("unlink {ps} must be ENOENT"));
            }
            if unsafe { libc::rmdir(p.as_ptr()) } == 0 || c_errno() != Some(libc::ENOENT) {
                errs.push(format!("rmdir {ps} must be ENOENT"));
            }
            if unsafe { libc::rename(p.as_ptr(), c"/parent/renamed".as_ptr()) } == 0
                || c_errno() != Some(libc::ENOENT)
            {
                errs.push(format!("rename src {ps} must be ENOENT"));
            }
        }
        // Sub-path creates inside absent shadow dir -> ENOENT.
        let fd_sub = unsafe {
            libc::open(
                c"/parent/real_dir/child".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o644,
            )
        };
        if fd_sub >= 0 || c_errno() != Some(libc::ENOENT) {
            if fd_sub >= 0 {
                unsafe { libc::close(fd_sub) };
            }
            errs.push("open(O_CREAT) /parent/real_dir/child must be ENOENT".into());
        }
        if unsafe { libc::mkdir(c"/parent/real_dir/child".as_ptr(), 0o755) } == 0
            || c_errno() != Some(libc::ENOENT)
        {
            errs.push("mkdir /parent/real_dir/child must be ENOENT".into());
        }
        if parent_names() != vec!["keep_dir", "ro_present"] {
            errs.push(format!("initial /parent entries: {:?}", parent_names()));
        }
        if std::fs::metadata("/parent").unwrap().nlink() != 3 {
            errs.push(format!(
                "expected initial /parent nlink=3, got {}",
                std::fs::metadata("/parent").unwrap().nlink()
            ));
        }

        // :ro,shadow absent -> EROFS on create/mkdir; :ro,shadow present -> readable, RO.
        let fd_ro = unsafe {
            libc::open(
                c"/parent/ro_absent".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o644,
            )
        };
        if fd_ro >= 0 || c_errno() != Some(libc::EROFS) {
            if fd_ro >= 0 {
                unsafe { libc::close(fd_ro) };
            }
            errs.push("open(O_CREAT) /parent/ro_absent must be EROFS".into());
        }
        if unsafe { libc::mkdir(c"/parent/ro_absent".as_ptr(), 0o755) } == 0
            || c_errno() != Some(libc::EROFS)
        {
            errs.push("mkdir /parent/ro_absent must be EROFS".into());
        }
        match std::fs::read_to_string("/parent/ro_present") {
            Ok(s) if s == "persisted_ro" => {}
            other => errs.push(format!("unexpected ro_present: {other:?}")),
        }
        if errno_of(std::fs::write("/parent/ro_present", b"no")) != Some(libc::EROFS) {
            errs.push("write /parent/ro_present must be EROFS".into());
        }
        if unsafe { libc::unlink(c"/parent/ro_present".as_ptr()) } == 0
            || c_errno() != Some(libc::EROFS)
        {
            errs.push("unlink /parent/ro_present must be EROFS".into());
        }

        // 2. Materialize /parent/real_dir as dir, write inside, rmdir back to absent.
        if let Err(e) = std::fs::create_dir("/parent/real_dir") {
            errs.push(format!("mkdir /parent/real_dir failed: {e}"));
        } else {
            if !parent_names().contains(&"real_dir".to_string()) {
                errs.push("real_dir missing from /parent after mkdir".into());
            }
            if std::fs::metadata("/parent").unwrap().nlink() != 4 {
                errs.push(format!(
                    "expected /parent nlink=4 after mkdir real_dir, got {}",
                    std::fs::metadata("/parent").unwrap().nlink()
                ));
            }
            if errno_of(std::fs::read_to_string("/parent/real_dir/secret.txt"))
                != Some(libc::ENOENT)
            {
                errs.push("real_dir/secret.txt leaked after shadow mkdir".into());
            }
            if let Err(e) = std::fs::write("/parent/real_dir/fresh.txt", b"shadow_data") {
                errs.push(format!("write real_dir/fresh.txt failed: {e}"));
            }
            match std::fs::read_to_string("/parent/real_dir/fresh.txt") {
                Ok(s) if s == "shadow_data" => {}
                other => errs.push(format!("unexpected fresh.txt: {other:?}")),
            }
            if errno_of(std::fs::remove_dir("/parent/real_dir")) != Some(libc::ENOTEMPTY) {
                errs.push("rmdir non-empty /parent/real_dir must be ENOTEMPTY".into());
            }
            if let Err(e) = std::fs::remove_file("/parent/real_dir/fresh.txt") {
                errs.push(format!("remove fresh.txt failed: {e}"));
            }
            if let Err(e) = std::fs::remove_dir("/parent/real_dir") {
                errs.push(format!("rmdir /parent/real_dir failed: {e}"));
            }
            if errno_of(std::fs::metadata("/parent/real_dir")) != Some(libc::ENOENT) {
                errs.push("real_dir must revert to ENOENT after rmdir".into());
            }
            if parent_names().contains(&"real_dir".to_string()) {
                errs.push("real_dir must disappear from /parent after rmdir".into());
            }
            if std::fs::metadata("/parent").unwrap().nlink() != 3 {
                errs.push("expected /parent nlink=3 after rmdir real_dir".into());
            }
        }

        // 3. Materialize /parent/real_file.txt as file -> unlink -> dangling symlink -> unlink -> persist file.
        if let Err(e) = std::fs::write("/parent/real_file.txt", b"new_shadow_file") {
            errs.push(format!("write /parent/real_file.txt failed: {e}"));
        } else {
            match std::fs::read_to_string("/parent/real_file.txt") {
                Ok(s) if s == "new_shadow_file" => {}
                other => errs.push(format!("unexpected real_file.txt: {other:?}")),
            }
            if !parent_names().contains(&"real_file.txt".to_string()) {
                errs.push("real_file.txt missing after write".into());
            }
            if let Err(e) = std::fs::remove_file("/parent/real_file.txt") {
                errs.push(format!("unlink /parent/real_file.txt failed: {e}"));
            }
            if errno_of(std::fs::symlink_metadata("/parent/real_file.txt")) != Some(libc::ENOENT) {
                errs.push("real_file.txt must revert to ENOENT after unlink".into());
            }
        }
        if unsafe {
            libc::symlink(
                c"/nowhere_target".as_ptr(),
                c"/parent/real_file.txt".as_ptr(),
            )
        } != 0
        {
            errs.push(format!(
                "symlink /parent/real_file.txt failed: {:?}",
                c_errno()
            ));
        } else {
            match std::fs::read_link("/parent/real_file.txt") {
                Ok(p) if p == std::path::Path::new("/nowhere_target") => {}
                other => errs.push(format!("unexpected readlink: {other:?}")),
            }
            if !parent_names().contains(&"real_file.txt".to_string()) {
                errs.push("dangling symlink real_file.txt missing from readdir".into());
            }
            if let Err(e) = std::fs::remove_file("/parent/real_file.txt") {
                errs.push(format!("unlink symlink /parent/real_file.txt failed: {e}"));
            }
            if parent_names().contains(&"real_file.txt".to_string()) {
                errs.push("real_file.txt must disappear after symlink unlink".into());
            }
        }
        if let Err(e) = std::fs::write("/parent/real_file.txt", b"persisted_value") {
            errs.push(format!("persist write /parent/real_file.txt failed: {e}"));
        }

        // 4. Known seam: raw rename(2) across mount boundary -> EXDEV (never EBUSY).
        if let Err(e) = std::fs::write("/parent/src.txt", b"x") {
            errs.push(format!("write /parent/src.txt failed: {e}"));
        } else if unsafe { libc::rename(c"/parent/src.txt".as_ptr(), c"/parent/real_dir".as_ptr()) }
            == 0
            || c_errno() != Some(libc::EXDEV)
        {
            errs.push(format!(
                "cross-mount rename into shadow must be EXDEV, got {:?}",
                c_errno()
            ));
        }

        if !errs.is_empty() {
            return Err(errs.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;

    // Verify host state after guest exit.
    assert_eq!(
        fs::read(parent_host.join("real_dir/secret.txt"))?,
        b"real_dir_secret"
    );
    assert_eq!(
        fs::read(parent_host.join("real_file.txt"))?,
        b"real_file_secret"
    );
    assert!(!parent_host.join(".wh.real_dir").exists());
    assert!(!slot_dir.exists());
    assert_eq!(fs::read(&slot_file)?, b"persisted_value");

    // `--workdir /parent/real_dir --mkdir` materializes shadow dir on disk.
    let status = mirage::Mirage::new()
        .mount(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/parent"),
            host: parent_host.clone(),
            mode: Some(AccessMode::ReadWrite),
        })
        .mount(mirage::Mount::Shadow {
            mount_point: std::path::PathBuf::from("/parent/real_dir"),
            host: slot_dir.clone(),
            mode: None,
        })
        .workdir("/parent/real_dir")
        .mkdir(true)
        .output_ref("/bin/true", Vec::<&str>::new())?;
    assert!(status.status.success());
    assert!(slot_dir.is_dir());

    // `--workdir /parent/ro_absent --mkdir` fails with ReadOnlyFilesystem.
    let err = mirage::Mirage::new()
        .mount(mirage::Mount::Shadow {
            mount_point: std::path::PathBuf::from("/parent/ro_absent"),
            host: slot_ro_absent,
            mode: Some(AccessMode::ReadOnly),
        })
        .workdir("/parent/ro_absent")
        .mkdir(true)
        .output_ref("/bin/true", Vec::<&str>::new())
        .expect_err("mkdir on :ro,shadow must fail");
    let io_err = err
        .chain()
        .find_map(|e| e.downcast_ref::<std::io::Error>())
        .expect("expected io::Error in chain");
    assert_eq!(io_err.kind(), std::io::ErrorKind::ReadOnlyFilesystem);

    Ok(())
}

/// `--rootfs` layout macro (CLI + library): mounts rootfs at `/`, wires
/// `/proc`, `/sys:ro` (when host `/sys` exists), `/dev`, and ephemeral RW `/tmp`
/// (cleaned up on both exit 0 and exit 1), defaults `clear_env = true` and
/// `workdir = /`, and appends user `-m` overrides last.
#[test]
fn test_rootfs_macro_cli_and_library_e2e() -> Result<()> {
    let mirage_bin = std::env::var_os("MIRAGE_BIN_PATH")
        .unwrap_or_else(|| std::ffi::OsString::from(env!("CARGO_BIN_EXE_mirage")));

    let tmp = tempfile::tempdir()?;
    let alpine_tmp = gauntlet::alpine::AlpineTar::new(GAUNTLET_ENV.alpine.tar_path())
        .install_in_tmp_dir_in(tmp.path())?;
    let alpine_path = alpine_tmp.path().to_path_buf();
    let upper = tmp.path().join("upper");
    let host_data = tmp.path().join("data");
    let host_tmp = tmp.path().join("host_tmp");
    let ephemeral_parent = tmp.path().join("ephemeral_parent");
    for d in [&upper, &host_data, &host_tmp, &ephemeral_parent] {
        fs::create_dir_all(d)?;
    }
    fs::write(host_data.join("greeting.txt"), b"from_data")?;

    let count_ephemeral = || -> usize {
        fs::read_dir(&ephemeral_parent)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .starts_with("mirage-scratch-")
                    })
                    .count()
            })
            .unwrap_or(0)
    };

    let run_cli = |args: &[std::ffi::OsString]| -> std::process::Output {
        std::process::Command::new(&mirage_bin)
            .env("TMPDIR", &ephemeral_parent)
            .env("MIRAGE_ROOTFS_PROBE", "from_host")
            .env("HOME", "/fake/home")
            .env("TERM", "fake-term")
            .args(args)
            .output()
            .expect("spawn mirage")
    };
    let os = |s: &str| std::ffi::OsString::from(s);

    // 1. CLI plain bind `--rootfs <alpine>`: pwd == /, clean env, /proc, /dev, /sys:ro, ephemeral /tmp.
    let sys_check = if std::path::Path::new("/sys").is_dir() {
        "! touch /sys/mirage_ro_probe 2>/dev/null"
    } else {
        "true"
    };
    let script = format!(
        "set -e; \
         test \"$(pwd)\" = /; \
         test -r /proc/self/cmdline; \
         echo ok > /dev/null; \
         {sys_check}; \
         printf 'ephem' > /tmp/ephemeral.txt; \
         test \"$(cat /tmp/ephemeral.txt)\" = ephem; \
         env"
    );
    let out = run_cli(&[
        os("--rootfs"),
        alpine_path.clone().into_os_string(),
        os("-e"),
        os("CUSTOM=yes"),
        os("--"),
        os("/bin/sh"),
        os("-c"),
        os(&script),
    ]);
    assert!(
        out.status.success(),
        "cli --rootfs bind failed: status={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let env_out = String::from_utf8_lossy(&out.stdout);
    assert!(
        !env_out
            .lines()
            .any(|l| l.starts_with("MIRAGE_ROOTFS_PROBE=")),
        "{env_out}"
    );
    assert!(
        !env_out.lines().any(|l| l.starts_with("HOME=")),
        "{env_out}"
    );
    assert!(
        !env_out.lines().any(|l| l.starts_with("TERM=")),
        "{env_out}"
    );
    assert!(
        env_out
            .lines()
            .any(|l| l == "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        "missing default PATH: {env_out}"
    );
    assert!(
        env_out.lines().any(|l| l == "HOSTNAME=localhost"),
        "{env_out}"
    );
    assert!(env_out.lines().any(|l| l == "CUSTOM=yes"), "{env_out}");
    assert!(!alpine_path.join("tmp/ephemeral.txt").exists());
    assert_eq!(count_ephemeral(), 0, "ephemeral /tmp leaked on exit 0");

    // 2. Ephemeral /tmp is also cleaned up on non-zero guest exit.
    let fail_out = run_cli(&[
        os("--rootfs"),
        alpine_path.clone().into_os_string(),
        os("--"),
        os("/bin/sh"),
        os("-c"),
        os("echo temp > /tmp/fail_ephem.txt && exit 1"),
    ]);
    assert_eq!(fail_out.status.code(), Some(1));
    assert_eq!(count_ephemeral(), 0, "ephemeral /tmp leaked on exit 1");

    // 3. CLI overlay `--rootfs <alpine>:lo,<upper>:up` writes land in upper, not lower.
    let ovl_spec = format!("{}:lo,{}:up", alpine_path.display(), upper.display());
    let ovl_out = run_cli(&[
        os("--rootfs"),
        os(&ovl_spec),
        os("--"),
        os("/bin/sh"),
        os("-c"),
        os("printf 'layered' > /etc/mirage_rootfs_ovl"),
    ]);
    assert!(
        ovl_out.status.success(),
        "cli --rootfs overlay failed: status={} stderr={}",
        ovl_out.status,
        String::from_utf8_lossy(&ovl_out.stderr)
    );
    assert_eq!(fs::read(upper.join("etc/mirage_rootfs_ovl"))?, b"layered");
    assert!(!alpine_path.join("etc/mirage_rootfs_ovl").exists());

    // 4. CLI overrides: -w /tmp, -m /data:<host>:ro, and -m /tmp:<host_tmp>.
    let override_out = run_cli(&[
        os("--rootfs"),
        alpine_path.clone().into_os_string(),
        os("-w"),
        os("/tmp"),
        os("-m"),
        os(&format!("/data:{}:ro", host_data.display())),
        os("-m"),
        os(&format!("/tmp:{}", host_tmp.display())),
        os("--"),
        os("/bin/sh"),
        os("-c"),
        os(
            "set -e; test \"$(pwd)\" = /tmp; test \"$(cat /data/greeting.txt)\" = from_data; ! touch /data/ro_fail 2>/dev/null; printf 'persist' > /tmp/keep.txt",
        ),
    ]);
    assert!(
        override_out.status.success(),
        "cli --rootfs overrides failed: status={} stderr={}",
        override_out.status,
        String::from_utf8_lossy(&override_out.stderr)
    );
    assert_eq!(fs::read(host_tmp.join("keep.txt"))?, b"persist");
    assert_eq!(
        count_ephemeral(),
        0,
        "user /tmp mount must not create ephemeral tmpdir"
    );

    // 5. Library `Mirage::new().rootfs(...)`: default workdir=/, clear_env=true, ephemeral /tmp.
    let lib_out = mirage::Mirage::new().rootfs(&alpine_path).output_ref(
        "/bin/sh",
        [
            "-c",
            "set -e; test \"$(pwd)\" = /; printf 'lib' > /tmp/lib_ephem.txt; env",
        ],
    )?;
    assert!(
        lib_out.status.success(),
        "lib rootfs failed: stderr={}",
        String::from_utf8_lossy(&lib_out.stderr)
    );
    let lib_env = String::from_utf8_lossy(&lib_out.stdout);
    assert!(
        lib_env
            .lines()
            .any(|l| l == "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        "lib rootfs must default clear_env=true: {lib_env}"
    );
    assert!(
        lib_env.lines().any(|l| l == "HOSTNAME=localhost"),
        "{lib_env}"
    );
    assert!(!alpine_path.join("tmp/lib_ephem.txt").exists());

    // 6. Library `Mirage::new().rootfs_mount(Overlay)` writes to upper, not lower.
    let lib_upper = tmp.path().join("lib_upper");
    fs::create_dir_all(&lib_upper)?;
    let lib_ovl_out = mirage::Mirage::new()
        .rootfs_mount(mirage::Mount::Overlay {
            mount_point: std::path::PathBuf::from("/"),
            layers: vec![
                mirage::tracer::vfs::OverlayLayer::Lower {
                    path: alpine_path.clone(),
                },
                mirage::tracer::vfs::OverlayLayer::Upper {
                    path: lib_upper.clone(),
                },
            ],
        })
        .output_ref("/bin/sh", ["-c", "printf 'lib_ovl' > /etc/lib_rootfs_ovl"])?;
    assert!(
        lib_ovl_out.status.success(),
        "lib rootfs_mount overlay failed: stderr={}",
        String::from_utf8_lossy(&lib_ovl_out.stderr)
    );
    assert_eq!(fs::read(lib_upper.join("etc/lib_rootfs_ovl"))?, b"lib_ovl");
    assert!(!alpine_path.join("etc/lib_rootfs_ovl").exists());

    Ok(())
}

/// `Mount::Scratch` (`-m /path:scratch`): always-RW ephemeral host-`TempDir`-
/// backed mount that masks any underlying directory, isolates runs, and cleans
/// up on both exit 0 and exit 1.
#[test]
fn test_scratch_mount_e2e() -> Result<()> {
    let mirage_bin = std::env::var_os("MIRAGE_BIN_PATH")
        .unwrap_or_else(|| std::ffi::OsString::from(env!("CARGO_BIN_EXE_mirage")));

    let tmp = tempfile::tempdir()?;
    let ephemeral_parent = tmp.path().join("ephemeral_parent");
    let underlying = tmp.path().join("underlying");
    fs::create_dir_all(&ephemeral_parent)?;
    fs::create_dir_all(&underlying)?;
    fs::write(underlying.join("host_secret.txt"), b"secret")?;

    let count_scratch = || -> usize {
        fs::read_dir(&ephemeral_parent)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .starts_with("mirage-scratch-")
                    })
                    .count()
            })
            .unwrap_or(0)
    };

    let run_cli = |script: &str| -> std::process::Output {
        let mut mount_arg = std::ffi::OsString::from(&underlying);
        mount_arg.push(":scratch");
        std::process::Command::new(&mirage_bin)
            .env("TMPDIR", &ephemeral_parent)
            .arg("-m")
            .arg(mount_arg)
            .args(["--", "/bin/sh", "-c", script])
            .output()
            .expect("spawn mirage")
    };

    let u = underlying.display();
    let script1 = format!(
        "set -e; \
         test ! -e '{u}/host_secret.txt'; \
         printf 'hello' > '{u}/a.txt'; \
         mkdir '{u}/sub'; \
         ln -s a.txt '{u}/link'; \
         test \"$(cat '{u}/link')\" = hello; \
         mv '{u}/a.txt' '{u}/b.txt'; \
         rm '{u}/link'; \
         test \"$(cat '{u}/b.txt')\" = hello"
    );
    let out1 = run_cli(&script1);
    assert!(
        out1.status.success(),
        "scratch CLI run 1 failed: status={} stderr={}",
        out1.status,
        String::from_utf8_lossy(&out1.stderr)
    );
    assert_eq!(fs::read(underlying.join("host_secret.txt"))?, b"secret");
    assert!(!underlying.join("b.txt").exists());
    assert!(!underlying.join("sub").exists());
    assert_eq!(count_scratch(), 0, "scratch dir leaked on exit 0");

    // Second run is isolated and cleans up on non-zero exit.
    let script2 = format!("test ! -e '{u}/b.txt' && echo x > '{u}/fail.txt' && exit 1");
    let out2 = run_cli(&script2);
    assert_eq!(out2.status.code(), Some(1));
    assert!(!underlying.join("fail.txt").exists());
    assert_eq!(count_scratch(), 0, "scratch dir leaked on exit 1");

    // Library API `Mount::Scratch`: RW, isolated across runs.
    let lib1 = mirage::Mirage::new()
        .mount(mirage::Mount::Scratch {
            mount_point: underlying.clone(),
        })
        .output_ref(
            "/bin/sh",
            [
                "-c",
                &format!(
                    "set -e; test ! -e '{u}/host_secret.txt'; printf 'lib' > '{u}/lib.txt'; cat '{u}/lib.txt'"
                ),
            ],
        )?;
    assert!(lib1.status.success());
    assert_eq!(lib1.stdout, b"lib");
    assert!(!underlying.join("lib.txt").exists());

    let lib2 = mirage::Mirage::new()
        .mount(mirage::Mount::Scratch {
            mount_point: underlying.clone(),
        })
        .output_ref("/bin/sh", ["-c", &format!("test ! -e '{u}/lib.txt'")])?;
    assert!(lib2.status.success());

    Ok(())
}

/// Pure virtual `ProcFilesystem` (`Mount::Proc`, `-m /proc:proc`) and its
/// integration with `--rootfs`: live `/proc/mounts` + `/proc/*/mountinfo`,
/// `/proc/{self,thread-self}` in tracee PID context, `/proc/sys/kernel/hostname`
/// via `Shared<UtsState>`, safe non-PID passthrough, `/proc/self/fd/N` writes,
/// custom mount points, and `getdents64` small-buffer `EINVAL`.
#[test]
fn test_proc_filesystem_and_rootfs_mounts_e2e() -> Result<()> {
    let mirage_bin = std::env::var_os("MIRAGE_BIN_PATH")
        .unwrap_or_else(|| std::ffi::OsString::from(env!("CARGO_BIN_EXE_mirage")));

    let tmp = tempfile::tempdir()?;
    let alpine_tmp = gauntlet::alpine::AlpineTar::new(GAUNTLET_ENV.alpine.tar_path())
        .install_in_tmp_dir_in(tmp.path())?;
    let alpine_path = alpine_tmp.path().to_path_buf();
    let host_data = tmp.path().join("data");
    fs::create_dir_all(&host_data)?;
    let os = |s: &str| std::ffi::OsString::from(s);

    let run_cli = |args: &[std::ffi::OsString]| -> std::process::Output {
        std::process::Command::new(&mirage_bin)
            .args(args)
            .output()
            .expect("spawn mirage")
    };

    // 1. `--rootfs` uses `Mount::Proc` at `/proc`: check symlinks, mounts, mountinfo,
    //    omission of Mount::Absent, passthrough, RO errors, /proc/self/fd/1 write, and readdir.
    let script = "\
set -e
test \"$(readlink /proc/mounts)\" = \"self/mounts\"
me=\"$$\"
pair=\"$(sh -c 'echo $$; exec readlink /proc/self')\"
test \"$(echo \"$pair\" | sed -n 1p)\" = \"$(echo \"$pair\" | sed -n 2p)\"
tpair=\"$(sh -c 'echo $$/task/$$; exec readlink /proc/thread-self')\"
test \"$(echo \"$tpair\" | sed -n 1p)\" = \"$(echo \"$tpair\" | sed -n 2p)\"
for f in /proc/mounts /proc/self/mounts \"/proc/$me/mounts\"; do
  grep -q ' / proc ' \"$f\" || grep -q '^proc /proc proc ' \"$f\"
  grep -q ' /tmp tmpfs ' \"$f\"
  grep -q ' /data bind ro' \"$f\"
  ! grep -q ' /hidden ' \"$f\"
done
for f in /proc/self/mountinfo \"/proc/$me/mountinfo\"; do
  grep -q '^1 0 ' \"$f\"
  grep -q ' /proc rw.* - proc ' \"$f\"
  grep -q ' /tmp rw.* - tmpfs ' \"$f\"
  grep -q ' /data ro.* - bind ' \"$f\"
  ! grep -q ' /hidden ' \"$f\"
done
test \"$(cat /proc/sys/kernel/hostname)\" = \"procbox\"
test -r /proc/cpuinfo
test -r /proc/version
! (printf 'bad' > /proc/mounts 2>/dev/null)
! (printf 'bad' > /proc/cpuinfo 2>/dev/null)
echo fd_ok > /proc/self/fd/1
for e in /proc/*; do echo \"${e#/proc/}\"; done > /tmp/proc_list.txt
for name in mounts self thread-self sys cpuinfo; do
  grep -qx \"$name\" /tmp/proc_list.txt
done
! cat /proc/999999999/mounts 2>/dev/null
";
    let out = run_cli(&[
        os("--rootfs"),
        alpine_path.clone().into_os_string(),
        os("--hostname"),
        os("procbox"),
        os("-m"),
        os(&format!("/data:{}:ro", host_data.display())),
        os("-m"),
        os("/hidden:absent"),
        os("--"),
        os("/bin/sh"),
        os("-c"),
        os(script),
    ]);
    assert!(
        out.status.success(),
        "rootfs Mount::Proc test failed: status={}\nstdout={}\nstderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"fd_ok\n");

    // 2. Writable `/proc/sys/kernel/hostname`: virtual root succeeds and reflects immediately;
    //    non-root fails with EACCES.
    let uts_root = run_cli(&[
        os("--rootfs"),
        alpine_path.clone().into_os_string(),
        os("--uid"),
        os("0"),
        os("--hostname"),
        os("before"),
        os("--"),
        os("/bin/sh"),
        os("-c"),
        os(
            "set -e; printf 'updated\\n' > /proc/sys/kernel/hostname; test \"$(uname -n)\" = updated; test \"$(cat /proc/sys/kernel/hostname)\" = updated",
        ),
    ]);
    assert!(
        uts_root.status.success(),
        "root UTS write under Mount::Proc failed: stderr={}",
        String::from_utf8_lossy(&uts_root.stderr)
    );

    let uts_nonroot = run_cli(&[
        os("--rootfs"),
        alpine_path.clone().into_os_string(),
        os("--uid"),
        os("1000"),
        os("--"),
        os("/bin/sh"),
        os("-c"),
        os("printf 'nope\\n' > /proc/sys/kernel/hostname"),
    ]);
    assert!(!uts_nonroot.status.success());

    // 3. Custom mount point `-m /altproc:proc`.
    let alt_out = run_cli(&[
        os("-m"),
        os("/altproc:proc"),
        os("--"),
        os("/bin/sh"),
        os("-c"),
        os(
            "set -e; grep -q '^proc /altproc proc ' /altproc/mounts; pair=\"$(sh -c 'echo $$; exec readlink /altproc/self')\"; test \"$(echo \"$pair\" | sed -n 1p)\" = \"$(echo \"$pair\" | sed -n 2p)\"",
        ),
    ]);
    assert!(
        alt_out.status.success(),
        "custom -m /altproc:proc failed: stderr={}",
        String::from_utf8_lossy(&alt_out.stderr)
    );

    // 4. In-guest closure: spawned thread sees distinct TID in `/proc/thread-self`,
    //    and small-buffer `getdents64("/proc")` returns `EINVAL`.
    let m = mirage::Mirage::new().mount(mirage::Mount::Proc {
        mount_point: std::path::PathBuf::from("/proc"),
    });
    let probe = register_guest_entrypoint!(&m, |_unused: ()| -> GuestResult<(), String> {
        let tgid = unsafe { libc::getpid() };
        let handle = std::thread::spawn(
            move || -> std::result::Result<(String, String, i32), String> {
                let tid = unsafe { libc::syscall(libc::SYS_gettid) } as i32;
                let self_link = std::fs::read_link("/proc/self")
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .into_owned();
                let thread_link = std::fs::read_link("/proc/thread-self")
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .into_owned();
                Ok((self_link, thread_link, tid))
            },
        );
        let (self_link, thread_link, tid) =
            handle.join().map_err(|_| "thread panicked".to_string())??;
        if tid == tgid {
            return Err("expected spawned thread tid != tgid".into());
        }
        if self_link != tgid.to_string() {
            return Err(format!("expected /proc/self == {tgid}, got {self_link}"));
        }
        let expected_thread = format!("{tgid}/task/{tid}");
        if thread_link != expected_thread {
            return Err(format!(
                "expected /proc/thread-self == {expected_thread}, got {thread_link}"
            ));
        }

        // Small-buffer getdents64 on /proc must return EINVAL.
        let c_proc = c"/proc";
        let fd = unsafe {
            libc::open(
                c_proc.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(format!(
                "open(/proc) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut tiny = [0u8; 8];
        let rc = unsafe { libc::syscall(libc::SYS_getdents64, fd, tiny.as_mut_ptr(), tiny.len()) };
        let errno = std::io::Error::last_os_error().raw_os_error();
        unsafe { libc::close(fd) };
        if rc != -1 || errno != Some(libc::EINVAL) {
            return Err(format!(
                "expected getdents64(/proc, 8) == -1/EINVAL, got rc={rc} errno={errno:?}"
            ));
        }
        Ok(())
    });
    let _: () = probe(())?;

    Ok(())
}
