use std::fs::{self, read_to_string, write};

use crate::{GAUNTLET_ENV, gauntlet_lib_test, gauntlet_test};
use gauntlet::{Result, *};
use mirage::AccessMode;
use rstest::rstest;
use rstest_reuse::apply;

#[apply(gauntlet_test)]
fn test_e2e_identity_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let (gauntlet, path) = gauntlet.with_tmp_identity_mount(None);
    write(path.join("test.txt"), "hello identity")?;
    let path_str = path.to_string_lossy();

    gauntlet
        .run_sh(format!("cat '{path_str}/test.txt'"))
        .ok()
        .stdout(|o| o.contains("hello identity"));

    gauntlet
        .run_sh(format!("printf 'written' > '{path_str}/out.txt'"))
        .ok();
    assert_eq!(read_to_string(path.join("out.txt"))?, "written");

    Ok(())
}

#[apply(gauntlet_test)]
fn test_e2e_bind_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", None, |bind| {
        write(bind.join("read.txt"), "bind read success")?;
        Ok(())
    });

    gauntlet
        .run_sh("cat /work/read.txt")
        .ok()
        .stdout(|o| o.contains("bind read success"));

    gauntlet.run_sh("printf 'bound' > /work/out.txt").ok();
    assert_eq!(
        read_to_string(gauntlet.bind("/work").join("out.txt"))?,
        "bound"
    );

    Ok(())
}

#[apply(gauntlet_test)]
fn test_e2e_overlay_mount_cow_and_whiteout(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        std::fs::write(overlay.lower("lower_only.txt"), "immutable_lower")?;
        Ok(())
    });
    let work = gauntlet.overlay("/work");

    // 1. CoW write: modifying lower file copies up to upper
    gauntlet
        .run_sh("echo 'modified_upper' > /work/lower_only.txt")
        .ok();

    gauntlet
        .run_sh("cat /work/lower_only.txt")
        .ok()
        .stdout(|o| o.contains("modified_upper"));
    assert!(work.upper("lower_only.txt").exists());

    // 2. Unlink lower file: plants whiteout in upper
    gauntlet.run_sh("rm /work/lower_only.txt").ok();
    assert!(work.upper(".wh.lower_only.txt").exists());

    gauntlet.run_sh("cat /work/lower_only.txt").exit(1);

    Ok(())
}

#[apply(gauntlet_test)]
fn test_e2e_mount_shadowing_priority(#[case] gauntlet: Gauntlet) -> Result<()> {
    let first = gauntlet.tmp.create_mnt_pt_dir("/work", "shadow-first");
    let second = gauntlet.tmp.create_mnt_pt_dir("/work", "shadow-second");
    write(first.join("file.txt"), "first_mount_content")?;
    write(second.join("file.txt"), "second_mount_wins")?;

    let gauntlet = gauntlet
        .with_bind_mount("/work", first, None)
        .with_bind_mount("/work", second, None);

    let report = gauntlet
        .run_sh("cat /work/file.txt")
        .ok()
        .stdout(|o| o.contains("second_mount_wins"));
    assert!(
        !report.capture.stdout.contains("first_mount_content"),
        "later mount must shadow earlier mount at /work"
    );

    Ok(())
}

#[apply(gauntlet_test)]
fn test_e2e_symlink_traversal_across_overlay(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        std::fs::write(overlay.lower("target.txt"), "target_payload")?;
        std::os::unix::fs::symlink("target.txt", overlay.lower("link.txt"))?;
        Ok(())
    });

    gauntlet
        .run_sh("cat /work/link.txt")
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
    // /etc/os-release doesn't exist on Android hosts — skip gracefully
    if !gauntlet.has_os_release() {
        return Ok(());
    }
    // Verify we can read os-release via the guest view
    gauntlet
        .run_sh("grep -q ^PRETTY_NAME= /etc/os-release")
        .ok();

    // Verify that attempting to delete a system file fails (for readonly mounts)
    gauntlet.run_sh("rm /etc/os-release").exit(1);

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
    // /etc/os-release doesn't exist on Android hosts — skip gracefully
    if !gauntlet.has_os_release() {
        return Ok(());
    }
    // Verify we can read os-release via the guest view
    gauntlet
        .run_sh("grep -q ^PRETTY_NAME= /etc/os-release")
        .ok();

    // For overlays, deleting a file in the lower layer creates a whiteout.
    // The delete command succeeds (exit 0) because whiteout is created.
    gauntlet.run_sh("rm /etc/os-release").ok();

    // The file appears deleted to the guest (whiteout hides it)
    gauntlet.run_sh("test -e /etc/os-release").exit(1);

    // But the file still exists on the host (in the lower layer)
    assert!(gauntlet.root().join("etc/os-release").exists());

    Ok(())
}

#[apply(gauntlet_test)]
fn test_rmdir_mount_point_forbidden(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_tmp_bind_mount("/work/mymount", None, |_| Ok(()))
        .run_sh("rmdir /work/mymount")
        .exit(1)
        .stderr(|e| e.matches_ci("resource busy"));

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
        .run_sh("rmdir /work/parent")
        .exit(1)
        .stderr(|e| e.matches_ci("resource busy"));

    Ok(())
}

/// Test rename FROM a mount point should fail (EBUSY).
#[apply(gauntlet_test)]
fn test_rename_from_mount_point_forbidden(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .with_basic_tmp_overlay_mount("/work/mymount", |_| Ok(()));

    // Create a file inside the mount
    gauntlet.run_sh("touch /work/mymount/file.txt").ok();

    // Try to rename the mount point itself - should fail with EBUSY
    gauntlet
        .run_sh("mv /work/mymount /work/mymount_renamed")
        .exit(1)
        .stderr(|e| e.matches_ci("resource busy"));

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

    // Create a file outside the mount
    gauntlet.run_sh("touch /work/other.txt").ok();

    // Renaming INTO a mount point should work (it's just a directory)
    gauntlet
        .run_sh("mv /work/other.txt /work/mymount/other.txt")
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
    gauntlet.run_sh("mkdir -p /work/parent").ok();

    // Try to rename /work/parent (ancestor of mount) - should fail with EBUSY
    gauntlet
        .run_sh("mv /work/parent /work/parent_renamed")
        .exit(1)
        .stderr(|e| e.matches_ci("resource busy"));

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
        .run_sh("mv /work/parent /work/parent_renamed")
        .exit(1)
        .stderr(|e| e.matches_ci("resource busy"));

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

    // Create file in first location
    gauntlet.run_sh("touch /work/source.txt").ok();

    // Rename to different mount (in same parent)
    // /work/source.txt -> /work/extra/target.txt
    gauntlet
        .run_sh("mv /work/source.txt /work/extra/target.txt")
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
/// Uses identity mount so the source file is accessed via transparent
/// passthrough.
#[apply(gauntlet_test)]
fn test_rename_transparent_to_virtual(#[case] gauntlet: Gauntlet) -> Result<()> {
    let (gauntlet, host_path) = gauntlet.with_tmp_identity_mount(AccessMode::ReadWrite);

    // Then add overlay mount
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));

    // Create source file on HOST (inside the identity-mounted directory)
    let source_path = host_path.join("source.txt");
    write(&source_path, "content")?;

    // Rename from transparent passthrough to virtualized overlay
    gauntlet
        .run_sh(format!("mv {} /work/target.txt", source_path.display()))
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

#[apply(gauntlet_test)]
fn test_read_only_enforcement(#[case] gauntlet: Gauntlet) -> Result<()> {
    // /etc/os-release doesn't exist on Android hosts — skip gracefully
    if !gauntlet.has_os_release() {
        return Ok(());
    }
    // 1. Create a Gauntlet with a read-only mount at /work/ro_mount
    let gauntlet = gauntlet.with_tmp_bind_mount("/work/ro_mount", AccessMode::ReadOnly, |bind| {
        // 2. Pre-populate the read-only mount with a file
        write(bind.join("ro_file.txt"), "original")?;
        Ok(())
    });

    // 3. Try to write to the file from within the jail (guest-side)
    // Since it is a read-only mount, any write attempt (open with
    // O_WRONLY/O_RDWR/O_CREAT) should fail. We expect "Read-only file system"
    // (EROFS) or "Permission denied" (EACCES) depending on how VFS handles it.
    // Mirage VFS likely returns EROFS for write on RO mount.
    gauntlet
        .run_sh("cp /etc/os-release /work/ro_mount/ro_file.txt")
        .exit(1)
        // Error text varies by host shell/OS, so we accept either EROFS or EACCES wording.
        .stderr(|e| e.contains_any(&["Read-only file system", "Permission denied"]));

    // 4. Verify content remains unchanged in the backing store
    let content = read_to_string(gauntlet.bind("/work/ro_mount").join("ro_file.txt"))?;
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

    gauntlet
        .run_sh("ls -l /work/child_a/grandchild_b/file.txt")
        .ok()
        .stdout(|o| o.contains("file.txt"));

    // Directory listing should work (virtual ancestors)
    gauntlet
        .run_sh("ls -ld /work/child_a/grandchild_b")
        .ok()
        .stdout(|o| o.contains("grandchild_b"));

    gauntlet
        .run_sh("ls -ld /work/child_a")
        .ok()
        .stdout(|o| o.contains("child_a"));

    // /work is also a virtual ancestor - should be listable
    gauntlet
        .run_sh("ls -ld /work")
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

    gauntlet
        .run_sh("ls -l /work/child_a/grandchild_b/file.txt")
        .ok()
        .stdout(|o| o.contains("file.txt"));

    // Directory listing should work (virtual ancestors)
    gauntlet
        .run_sh("ls -ld /work/child_a/grandchild_b")
        .ok()
        .stdout(|o| o.contains("grandchild_b"));

    gauntlet
        .run_sh("ls -ld /work/child_a")
        .ok()
        .stdout(|o| o.contains("child_a"));

    // /work is also a virtual ancestor - should be listable
    gauntlet
        .run_sh("ls -ld /work")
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

    // 1. Verify ls / sees the virtual ancestor .mirage
    gauntlet
        .run_cmd("/bin/ls")
        .args(["-1a", "/"])
        .ok()
        .stdout(|o| o.contains_all(&[".mirage", "bin", "etc"]));

    // 2. Verify ls /.mirage sees the mount point etc
    gauntlet
        .run_cmd("/bin/ls")
        .args(["-1", "/.mirage"])
        .ok()
        .stdout(|o| o.contains("etc"));

    // 3. Verify ls /.mirage/etc sees the contents of etc
    gauntlet
        .run_cmd("/bin/ls")
        .args(["-1", "/.mirage/etc"])
        .ok()
        .stdout(|o| o.contains("hostname"));

    // 4. Verify cat /.mirage/etc/hostname reads a regular file through the mount
    gauntlet
        .run_cmd("/bin/cat")
        .args(["/.mirage/etc/hostname"])
        .ok();

    Ok(())
}

/// The guest reads the bound file's content.
#[apply(gauntlet_test)]
fn test_file_bind_guest_reads_content(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_mount(MountSpec::file("/work/data.txt", "virtual content\n"));
    gauntlet
        .run_sh("cat /work/data.txt")
        .ok()
        .stdout(|o| o.contains("virtual content"));
    Ok(())
}

/// stat sees the bound file's real size.
#[apply(gauntlet_test)]
fn test_file_bind_stat_size(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_mount(MountSpec::file("/work/data.txt", "12345"));
    gauntlet
        .run_sh("stat -c %s /work/data.txt")
        .ok()
        .stdout(|o| o.contains("5"));
    Ok(())
}

/// A ReadOnly file bind rejects writes (EROFS).
#[apply(gauntlet_test)]
fn test_file_bind_read_only_write_fails(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_mount(MountSpec::file("/work/data.txt", "immutable\n").ro());
    gauntlet
        .run_sh("echo x > /work/data.txt")
        .err()
        .stderr(|e| e.matches_ci("read-only"));
    gauntlet
        .run_sh("cat /work/data.txt")
        .ok()
        .stdout(|o| o.contains("immutable"));
    Ok(())
}

/// A ReadOnly file bind also rejects truncate and chmod.
#[apply(gauntlet_test)]
fn test_file_bind_read_only_rejects_truncate_chmod(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_mount(MountSpec::file("/work/data.txt", "immutable\n").ro());
    gauntlet.run_sh("truncate -s 1 /work/data.txt").exit(1);
    gauntlet.run_sh("chmod 777 /work/data.txt").exit(1);
    Ok(())
}

/// An RW file bind: the guest's write modifies the host backing file.
#[apply(gauntlet_test)]
fn test_file_bind_rw_write_modifies_backing(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_mount(MountSpec::file("/work/data.txt", "before"));
    gauntlet
        .run_sh("echo after > /work/data.txt")
        .ok()
        .bind("/work/data.txt", |b| {
            b.root().content("after\n");
        });
    Ok(())
}

/// A path under a bound file is ENOTDIR.
#[apply(gauntlet_test)]
fn test_file_bind_subpath_entdir(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_mount(MountSpec::file("/work/data.txt", "x"));
    gauntlet.run_sh("cat /work/data.txt/child").exit(1);
    Ok(())
}

/// A file bound at a deep guest path: ancestors appear as virtual dirs.
#[apply(gauntlet_test)]
fn test_file_bind_deep_virtual_parents(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_mount(MountSpec::file("/a/b/c.txt", "deep\n"));
    gauntlet.run_sh("ls /a/b").ok();
    gauntlet
        .run_sh("cat /a/b/c.txt")
        .ok()
        .stdout(|o| o.contains("deep"));
    Ok(())
}

/// The bound file appears in the (virtual) parent directory listing.
#[apply(gauntlet_test)]
fn test_file_bind_appears_in_parent_ls(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_mount(MountSpec::file("/work/data.txt", "x"));
    gauntlet
        .run_sh("ls /work")
        .ok()
        .stdout(|o| o.contains("data.txt"));
    Ok(())
}

/// A bound file is a mount point: unlinking it is EBUSY (Linux mount-point
/// semantics — the backing file survives), not a host-file deletion.
#[apply(gauntlet_test)]
fn test_file_bind_unlink_is_ebusy(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_mount(MountSpec::file("/work/data.txt", "x"));
    gauntlet
        .run_sh("rm /work/data.txt")
        .exit(1)
        .bind("/work/data.txt", |b| {
            b.root().exists();
        });
    gauntlet.run_sh("test -e /work/data.txt").ok();
    Ok(())
}

/// A file bind nested under an overlay mount point (mount precedence).
#[apply(gauntlet_test)]
fn test_file_bind_inside_overlay(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet
        .with_mount(
            MountSpec::overlay("/work")
                .lower(FsTree::new().file("lower.txt", "lower"))
                .upper_empty(),
        )
        .with_mount(MountSpec::file("/work/config.txt", "bound-config\n").ro());
    gauntlet
        .run_sh("cat /work/config.txt")
        .ok()
        .stdout(|o| o.contains("bound-config"));
    // The overlay beneath still works.
    gauntlet
        .run_sh("cat /work/lower.txt")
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
#[apply(gauntlet_lib_test)]
fn test_mount_root_ro_file_bind_and_shadowed_mounts(#[case] gauntlet: Gauntlet) -> Result<()> {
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
    let allow_fifo = caps::allows_mkfifo(tmp.path());
    if allow_fifo {
        let fifo_c = std::ffi::CString::new(fb_fifo_host.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o644) }, 0);
    }
    fs::create_dir_all(&shad_old)?;
    fs::create_dir_all(&shad_new)?;
    fs::create_dir_all(&unmounted_host_child)?;

    let unm_parent_mode_before = fs::symlink_metadata(&unmounted_host_parent)?.mode() & 0o777;

    let mut mounts = vec![
        mirage::Mount::Overlay {
            mount_point: std::path::PathBuf::from("/ro_ovl_s13"),
            layers: vec![mirage::tracer::vfs::OverlayLayer::Lower { path: ro_lo }],
        },
        mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/fb_s13"),
            host: fb_parent_host,
            mode: Some(AccessMode::ReadWrite),
        },
        mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/fb_s13/bound.txt"),
            host: fb_file_host.clone(),
            mode: Some(AccessMode::ReadWrite),
        },
        // Older mount at /shad_s13/old_sub shadowed by newer mount at /shad_s13.
        mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/shad_s13/old_sub"),
            host: shad_old,
            mode: Some(AccessMode::ReadWrite),
        },
        mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/shad_s13"),
            host: shad_new,
            mode: Some(AccessMode::ReadWrite),
        },
        // Unmounted virtual ancestor /unm_s13/child.
        mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/unm_s13/child"),
            host: unmounted_host_child,
            mode: Some(AccessMode::ReadWrite),
        },
    ];
    if allow_fifo {
        mounts.push(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/fb_s13/bound.fifo"),
            host: fb_fifo_host,
            mode: Some(AccessMode::ReadWrite),
        });
    }
    let gauntlet = gauntlet.with_extra_mounts(mounts);

    gauntlet_probe!(&gauntlet, allow_fifo, |probe, allow_fifo: bool| {
        // 1. RO overlay mount root rejects chmod & utimensat with EROFS.
        let rc = unsafe { libc::chmod(c"/ro_ovl_s13".as_ptr(), 0o700) };
        if rc != -1 || probe.last_errno() != libc::EROFS {
            probe.fail(format!(
                "chmod(ro_ovl_root): expected (-1, EROFS), got ({rc}, {})",
                probe.last_errno()
            ));
        }

        let read_dir_entries =
            |path: &std::ffi::CStr| -> std::result::Result<Vec<(String, u8, u64)>, String> {
                let dir = unsafe { libc::opendir(path.as_ptr()) };
                if dir.is_null() {
                    return Err(format!(
                        "opendir({path:?}) failed: {}",
                        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
                    ));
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
                    probe.fail(format!(
                        "bound.txt readdir d_type: expected DT_REG ({}), got {d_type}",
                        libc::DT_REG
                    ));
                }
                if *d_ino != bound_stat_ino {
                    probe.fail(format!(
                        "bound.txt readdir d_ino {d_ino} != stat ino {bound_stat_ino}"
                    ));
                }
            }
            None => probe.fail("bound.txt missing from /fb_s13 readdir"),
        }
        if allow_fifo {
            match entries.iter().find(|(n, _, _)| n == "bound.fifo") {
                Some((_, d_type, _)) if *d_type == libc::DT_FIFO => {}
                other => probe.fail(format!(
                    "bound.fifo readdir expected DT_FIFO, got {other:?}"
                )),
            }

            // 3. Sub-path under non-dir bind mount (FIFO) -> ENOTDIR.
            let sub_err = fs::symlink_metadata("/fb_s13/bound.fifo/sub")
                .err()
                .and_then(|e| e.raw_os_error());
            if sub_err != Some(libc::ENOTDIR) {
                probe.fail(format!(
                    "sub-path under FIFO bind expected ENOTDIR, got {sub_err:?}"
                ));
            }
        } else {
            // 3. Fallback when SELinux forbids mkfifo: sub-path under file bind -> ENOTDIR.
            let sub_err = fs::symlink_metadata("/fb_s13/bound.txt/sub")
                .err()
                .and_then(|e| e.raw_os_error());
            if sub_err != Some(libc::ENOTDIR) {
                probe.fail(format!(
                    "sub-path under file bind expected ENOTDIR, got {sub_err:?}"
                ));
            }
        }

        // 4. Open FD on RW file bind allows ftruncate & fchmod (not EBUSY!).
        let fd = unsafe { libc::open(c"/fb_s13/bound.txt".as_ptr(), libc::O_RDWR) };
        if fd < 0 {
            probe.fail(format!("open RW file bind failed: {}", probe.last_errno()));
        } else {
            if unsafe { libc::ftruncate(fd, 4) } != 0 {
                probe.fail(format!(
                    "ftruncate on RW file bind failed: {}",
                    probe.last_errno()
                ));
            }
            if unsafe { libc::fchmod(fd, 0o600) } != 0 {
                probe.fail(format!(
                    "fchmod on RW file bind failed: {}",
                    probe.last_errno()
                ));
            }
            unsafe { libc::close(fd) };
        }

        // 5. Shadowed older mount /shad_s13/old_sub must not appear in readdir("/shad_s13").
        let shad_entries = read_dir_entries(c"/shad_s13")?;
        if shad_entries.iter().any(|(n, _, _)| n == "old_sub") {
            probe.fail("shadowed older mount old_sub leaked into /shad_s13 readdir!");
        }

        // 6. Virtual ancestor /unm_s13 rejects chmod with EROFS (unmounted) or EBUSY (under
        //    mounted `/`), never escaping to the host parent dir!
        let rc = unsafe { libc::chmod(c"/unm_s13".as_ptr(), 0o700) };
        let err = probe.last_errno();
        if rc != -1 || (err != libc::EROFS && err != libc::EBUSY) {
            probe.fail(format!(
                "chmod(virtual ancestor): expected (-1, EROFS|EBUSY), got ({rc}, {err})"
            ));
        }
    })?;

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
#[apply(gauntlet_lib_test)]
fn test_vfs_cache_coherency_epoch_zero_negative_and_suppressed_ops(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    let gauntlet = gauntlet.with_mount(
        MountSpec::overlay("/ovl_s17")
            .lower(
                FsTree::new()
                    .empty_dir("sub")
                    .empty_dir("empty_rm")
                    .file_with(
                        "epoch0.txt",
                        "epoch_zero_data",
                        EntryMeta::new().atime(0).mtime(0),
                    )
                    .file("ren_src.txt", "moved_data"),
            )
            .upper_empty(),
    );

    gauntlet_probe!(&gauntlet, |probe| {
        // 1. Prime cache on epoch 0.0 file, unlink it, verify stat now fails ENOENT.
        if fs::read_to_string("/ovl_s17/epoch0.txt").ok().as_deref() != Some("epoch_zero_data") {
            probe.fail("initial read of epoch0.txt failed");
        }
        fs::remove_file("/ovl_s17/epoch0.txt").map_err(|e| format!("rm epoch0: {e}"))?;
        if fs::symlink_metadata("/ovl_s17/epoch0.txt").is_ok() {
            probe.fail("stale cache hit after unlinking epoch 0.0 file!");
        }

        // 2. Prime negative cache on /ovl_s17/ren_dst.txt, rename ren_src -> ren_dst, verify
        //    immediate read sees moved_data and ren_src is ENOENT.
        if fs::symlink_metadata("/ovl_s17/ren_dst.txt").is_ok() {
            probe.fail("ren_dst.txt unexpectedly existed before rename");
        }
        fs::rename("/ovl_s17/ren_src.txt", "/ovl_s17/ren_dst.txt")
            .map_err(|e| format!("rename: {e}"))?;
        if fs::read_to_string("/ovl_s17/ren_dst.txt").ok().as_deref() != Some("moved_data") {
            probe.fail("stale negative cache hit after suppressed rename!");
        }
        if fs::symlink_metadata("/ovl_s17/ren_src.txt").is_ok() {
            probe.fail("stale positive cache hit for old name after rename!");
        }

        // 3. Prime cache on empty_rm, rmdir it (suppressed), verify ENOENT immediately.
        if !std::path::Path::new("/ovl_s17/empty_rm").is_dir() {
            probe.fail("empty_rm not a dir before rmdir");
        }
        fs::remove_dir("/ovl_s17/empty_rm").map_err(|e| format!("rmdir empty_rm: {e}"))?;
        if std::path::Path::new("/ovl_s17/empty_rm").exists() {
            probe.fail("stale cache hit after suppressed rmdir!");
        }
    })?;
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

    let empty_dirs_before = fs::read_dir(std::env::temp_dir())
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("mirage-empty-"))
        .count();

    let gauntlet = Gauntlet::bare(&GAUNTLET_ENV)
        .with_mount(MountSpec::empty("/empty"))
        .with_mount(MountSpec::empty("/empty_nested"))
        .with_mount(MountSpec::bind("/empty_nested/sub").rw())
        .with_workdir("/empty");
    let sub_host = gauntlet.bind("/empty_nested/sub");

    gauntlet_probe!(&gauntlet, |probe| {
        fn errno_of<T>(res: std::io::Result<T>) -> Option<i32> {
            res.err().and_then(|e| e.raw_os_error())
        }

        // 1. `--workdir /empty` works.
        match std::env::current_dir() {
            Ok(d) if d == std::path::Path::new("/empty") => {}
            other => probe.fail(format!("workdir /empty mismatch: {other:?}")),
        }

        // 2. stat / lstat on /empty (dir, 0o555, nlink == 2; nlink == 3 with child mount).
        let meta1 = std::fs::metadata("/empty").map_err(|e| format!("stat /empty: {e}"))?;
        let meta2 =
            std::fs::symlink_metadata("/empty").map_err(|e| format!("lstat /empty: {e}"))?;
        if !meta1.is_dir() || (meta1.mode() & 0o777) != 0o555 || meta1.nlink() != 2 {
            probe.fail(format!(
                "stat /empty unexpected: mode={:o} nlink={}",
                meta1.mode(),
                meta1.nlink()
            ));
        }
        if meta1.ino() != meta2.ino() || meta1.ino() == 0 {
            probe.fail(format!(
                "stat/lstat inode mismatch: {} vs {}",
                meta1.ino(),
                meta2.ino()
            ));
        }
        let nested_meta =
            std::fs::metadata("/empty_nested").map_err(|e| format!("stat /empty_nested: {e}"))?;
        if nested_meta.nlink() != 3 {
            probe.fail(format!(
                "expected /empty_nested nlink=3, got {}",
                nested_meta.nlink()
            ));
        }

        // 3. missing subpath -> ENOENT.
        if errno_of(std::fs::metadata("/empty/missing")) != Some(libc::ENOENT) {
            probe.fail("stat /empty/missing must be ENOENT");
        }
        if errno_of(std::fs::File::open("/empty/missing")) != Some(libc::ENOENT) {
            probe.fail("open /empty/missing must be ENOENT");
        }

        // 4. open flags on /empty and /empty/new.
        let fd = unsafe {
            libc::open(
                c"/empty".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            probe.fail(format!(
                "open(/empty, O_RDONLY|O_DIRECTORY) failed: {}",
                std::io::Error::last_os_error()
            ));
        } else {
            // fstat
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(fd, &mut st) } != 0 {
                probe.fail(format!(
                    "fstat(empty_fd) failed: {}",
                    std::io::Error::last_os_error()
                ));
            } else if st.st_ino != meta1.ino() || (st.st_mode as u32 & 0o777) != 0o555 {
                probe.fail(format!(
                    "fstat(empty_fd) mismatch: ino={} mode={:o}",
                    st.st_ino, st.st_mode
                ));
            }
            // fstatfs (ST_RDONLY)
            let mut sfs = mirage::registry::ffi::statfs::default();
            if let Err(e) = unsafe { sys::fstatfs(fd, &mut sfs) } {
                probe.fail(format!("fstatfs(empty_fd) failed: {e:?}"));
            } else if (sfs.f_flags & 1) == 0 {
                probe.fail(format!(
                    "fstatfs(empty_fd) missing ST_RDONLY: {:#x}",
                    sfs.f_flags
                ));
            }
            // fchdir(empty_fd) + getcwd
            if unsafe { libc::chdir(c"/".as_ptr()) } != 0 {
                probe.fail("chdir(/) failed");
            }
            if unsafe { libc::fchdir(fd) } != 0 {
                probe.fail(format!(
                    "fchdir(empty_fd) failed: {}",
                    std::io::Error::last_os_error()
                ));
            } else if std::env::current_dir().ok().as_deref()
                != Some(std::path::Path::new("/empty"))
            {
                probe.fail("fchdir(empty_fd) did not update cwd to /empty");
            }
            // fcntl F_GETFD / F_SETFD / F_GETFL
            let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if (fd_flags & libc::FD_CLOEXEC) == 0 {
                probe.fail(format!(
                    "expected FD_CLOEXEC set on empty_fd, got {fd_flags:#x}"
                ));
            }
            if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } != 0 {
                probe.fail("F_SETFD(0) failed");
            }
            if unsafe { libc::fcntl(fd, libc::F_GETFL) } < 0 {
                probe.fail("F_GETFL failed");
            }
            // dup2(empty_fd, pipe_w) closes pipe_w and delivers EOF on pipe_r.
            let mut pfds = [0i32; 2];
            if unsafe { libc::pipe(pfds.as_mut_ptr()) } == 0 {
                if unsafe { libc::dup2(fd, pfds[1]) } < 0 {
                    probe.fail("dup2(empty_fd, pipe_w) failed");
                } else {
                    let mut b = [0u8; 1];
                    let n = unsafe { libc::read(pfds[0], b.as_mut_ptr().cast(), 1) };
                    if n != 0 {
                        probe.fail(format!(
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
                probe.fail("lseek(empty_fd, 0, SEEK_SET) failed");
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
                probe.fail(format!(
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
            probe.fail(format!(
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
            probe.fail(format!(
                "open(/empty/new, O_CREAT) expected EROFS, got r={r_creat} e={e_creat:?}"
            ));
        }

        // 5. mkdir / unlink / rmdir / symlink on /empty.
        if unsafe { libc::mkdir(c"/empty".as_ptr(), 0o755) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST)
        {
            probe.fail("mkdir(/empty) must fail EEXIST");
        }
        if unsafe { libc::mkdir(c"/empty/new".as_ptr(), 0o755) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EROFS)
        {
            probe.fail("mkdir(/empty/new) must fail EROFS");
        }
        if unsafe { libc::rmdir(c"/empty".as_ptr()) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EBUSY)
        {
            probe.fail("rmdir(/empty) must fail EBUSY");
        }
        if unsafe { libc::unlink(c"/empty/x".as_ptr()) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EROFS)
        {
            probe.fail("unlink(/empty/x) must fail EROFS");
        }
        if unsafe { libc::symlink(c"a".as_ptr(), c"/empty/l".as_ptr()) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EROFS)
        {
            probe.fail("symlink(/empty/l) must fail EROFS");
        }

        // 6. access.
        if unsafe { libc::access(c"/empty".as_ptr(), libc::R_OK | libc::X_OK) } != 0 {
            probe.fail("access(/empty, R_OK|X_OK) must succeed");
        }
        if unsafe { libc::access(c"/empty".as_ptr(), libc::W_OK) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EROFS)
        {
            probe.fail("access(/empty, W_OK) must fail EROFS");
        }

        // 7. readlink, xattrs, execve.
        let mut rbuf = [0u8; 32];
        if unsafe { libc::readlink(c"/empty".as_ptr(), rbuf.as_mut_ptr().cast(), rbuf.len()) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL)
        {
            probe.fail("readlink(/empty) must fail EINVAL");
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
            probe.fail("getxattr(/empty) must fail ENODATA");
        }
        if unsafe { libc::listxattr(c"/empty".as_ptr(), xbuf.as_mut_ptr().cast(), xbuf.len()) } != 0
        {
            probe.fail("listxattr(/empty) must return 0");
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
            probe.fail("setxattr(/empty) must fail EROFS");
        }
        let argv = [c"/empty".as_ptr(), std::ptr::null()];
        let envp = [std::ptr::null()];
        if unsafe { libc::execve(c"/empty".as_ptr(), argv.as_ptr(), envp.as_ptr()) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EACCES)
        {
            probe.fail("execve(/empty) must fail EACCES");
        }

        // 8. readdir(/empty) is empty; readdir(/empty_nested) shows `sub`;
        //    writes inside /empty_nested/sub succeed, writes on /empty_nested fail EROFS.
        let empty_entries: Vec<_> = std::fs::read_dir("/empty")
            .map_err(|e| format!("read_dir /empty: {e}"))?
            .collect();
        if !empty_entries.is_empty() {
            probe.fail(format!(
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
            probe.fail(format!(
                "expected /empty_nested entries [sub], got {nested_entries:?}"
            ));
        }
        if let Err(e) = std::fs::write("/empty_nested/sub/file.txt", b"ok") {
            probe.fail(format!("write /empty_nested/sub/file.txt failed: {e}"));
        }
        if errno_of(std::fs::write("/empty_nested/nope", b"x")) != Some(libc::EROFS) {
            probe.fail("write /empty_nested/nope must fail EROFS");
        }
    })?;
    assert_eq!(fs::read(sub_host.join("file.txt"))?, b"ok");

    // `--workdir /empty/sub_missing --mkdir` must fail with EROFS.
    let err = mirage::Mirage::new()
        .mount(mirage::Mount::Empty {
            mount_point: std::path::PathBuf::from("/empty"),
        })
        .workdir("/empty/sub_missing")
        .mkdir(true)
        .output("/bin/true", Vec::<&str>::new())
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

    // Subtest A: hide file + dir + punch-through dir inside RW bind mount.
    let gauntlet_a = Gauntlet::bare(&GAUNTLET_ENV)
        .with_mount(
            MountSpec::bind("/parent").rw().tree(
                FsTree::new()
                    .empty_dir("keep_dir")
                    .file("visible.txt", "ok")
                    .file("hidden_file.txt", "secret")
                    .file("hidden_dir/inside.txt", "secret_dir")
                    .file("punch/hidden_sibling.txt", "nope"),
            ),
        )
        .with_mount(MountSpec::absent("/parent/hidden_file.txt"))
        .with_mount(MountSpec::absent("/parent/hidden_dir"))
        .with_mount(MountSpec::absent("/parent/punch"))
        .with_mount(
            MountSpec::bind("/parent/punch/ok")
                .ro()
                .tree(FsTree::new().file("hello.txt", "punch_ok")),
        );
    let parent_host = gauntlet_a.bind("/parent");

    gauntlet_probe!(&gauntlet_a, |probe| {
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
                probe.fail(format!("stat {ps} must be ENOENT"));
            }
            if errno_of(std::fs::symlink_metadata(p_path)) != Some(libc::ENOENT) {
                probe.fail(format!("lstat {ps} must be ENOENT"));
            }
            let fd_r = unsafe { libc::open(p.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if fd_r >= 0 || c_errno() != Some(libc::ENOENT) {
                if fd_r >= 0 {
                    unsafe { libc::close(fd_r) };
                }
                probe.fail(format!("open(O_RDONLY) {ps} must be ENOENT"));
            }
            let fd_w = unsafe { libc::open(p.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
            if fd_w >= 0 || c_errno() != Some(libc::ENOENT) {
                if fd_w >= 0 {
                    unsafe { libc::close(fd_w) };
                }
                probe.fail(format!("open(O_WRONLY) {ps} must be ENOENT"));
            }
            for mode in [libc::F_OK, libc::R_OK, libc::W_OK] {
                if unsafe { libc::access(p.as_ptr(), mode) } == 0 || c_errno() != Some(libc::ENOENT)
                {
                    probe.fail(format!("access({ps}, {mode:#x}) must be ENOENT"));
                }
            }
            if unsafe { libc::unlink(p.as_ptr()) } == 0 || c_errno() != Some(libc::ENOENT) {
                probe.fail(format!("unlink {ps} must be ENOENT"));
            }
            if unsafe { libc::rmdir(p.as_ptr()) } == 0 || c_errno() != Some(libc::ENOENT) {
                probe.fail(format!("rmdir {ps} must be ENOENT"));
            }
            if unsafe { libc::rename(p.as_ptr(), c"/parent/renamed".as_ptr()) } == 0
                || c_errno() != Some(libc::ENOENT)
            {
                probe.fail(format!("rename src {ps} must be ENOENT"));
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
                probe.fail(format!("open(O_CREAT) {ps} must be ENOENT"));
            }
            if unsafe { libc::mkdir(p.as_ptr(), 0o755) } == 0 || c_errno() != Some(libc::ENOENT) {
                probe.fail(format!("mkdir {ps} must be ENOENT"));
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
                probe.fail(format!("open(O_CREAT) {ps} must be EROFS"));
            }
            if unsafe { libc::mkdir(p.as_ptr(), 0o755) } == 0 || c_errno() != Some(libc::EROFS) {
                probe.fail(format!("mkdir {ps} must be EROFS"));
            }
            if unsafe { libc::symlink(c"/target".as_ptr(), p.as_ptr()) } == 0
                || c_errno() != Some(libc::EROFS)
            {
                probe.fail(format!("symlink {ps} must be EROFS"));
            }
        }

        // Parent readdir omits hidden entries and exposes punch-through `punch`.
        let mut parent_entries: Vec<String> = std::fs::read_dir("/parent")
            .map_err(|e| format!("readdir /parent: {e}"))?
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        parent_entries.sort();
        if parent_entries != vec!["keep_dir", "punch", "visible.txt"] {
            probe.fail(format!("unexpected /parent entries: {parent_entries:?}"));
        }
        let parent_meta = std::fs::metadata("/parent").map_err(|e| format!("stat /parent: {e}"))?;
        // nlink = 4 (`.`, `..`, `keep_dir`, `punch`; excludes `hidden_dir`).
        if parent_meta.nlink() != 4 {
            probe.fail(format!(
                "expected /parent nlink=4, got {}",
                parent_meta.nlink()
            ));
        }

        // Punch-through `/parent/punch` activates as RO virtual dir containing only `ok`.
        let punch_meta =
            std::fs::metadata("/parent/punch").map_err(|e| format!("stat /parent/punch: {e}"))?;
        if !punch_meta.is_dir() || (punch_meta.mode() & 0o777) != 0o555 || punch_meta.nlink() != 3 {
            probe.fail(format!(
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
            probe.fail(format!(
                "unexpected /parent/punch entries: {punch_entries:?}"
            ));
        }
        if errno_of(std::fs::metadata("/parent/punch/hidden_sibling.txt")) != Some(libc::ENOENT) {
            probe.fail("stat /parent/punch/hidden_sibling.txt must be ENOENT");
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
            probe.fail("open(O_CREAT) /parent/punch/new must be EROFS");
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
            probe.fail("open(O_CREAT) /parent/punch/missing/new must be ENOENT");
        }
        match std::fs::read_to_string("/parent/punch/ok/hello.txt") {
            Ok(s) if s == "punch_ok" => {}
            other => probe.fail(format!("unexpected punch/ok content: {other:?}")),
        }

        // Unrelated sibling writes still work.
        if let Err(e) = std::fs::write("/parent/new_sibling.txt", b"ok") {
            probe.fail(format!("write /parent/new_sibling.txt failed: {e}"));
        }
    })?;

    // Host hidden nodes must remain untouched; sibling write landed on host.
    assert_eq!(fs::read(parent_host.join("hidden_file.txt"))?, b"secret");
    assert_eq!(
        fs::read(parent_host.join("hidden_dir/inside.txt"))?,
        b"secret_dir"
    );
    assert_eq!(fs::read(parent_host.join("new_sibling.txt"))?, b"ok");

    // Subtest B: complete root detachment via `/:absent` + explicit child mounts + `--workdir /`.
    let mut gauntlet_b = gauntlet_a
        .replace_mounts(Vec::new())
        .with_mount(MountSpec::absent("/"));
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
            gauntlet_b = gauntlet_b.with_mount(MountSpec::identity(dir).ro());
        }
    }
    gauntlet_b = gauntlet_b
        .with_mount(
            MountSpec::bind("/app")
                .ro()
                .tree(FsTree::new().file("hello.txt", "detached_ok")),
        )
        .with_workdir("/");

    gauntlet_probe!(&gauntlet_b, |probe| {
        fn errno_of<T>(res: std::io::Result<T>) -> Option<i32> {
            res.err().and_then(|e| e.raw_os_error())
        }
        let c_errno = || std::io::Error::last_os_error().raw_os_error();

        match std::env::current_dir() {
            Ok(d) if d == std::path::Path::new("/") => {}
            other => probe.fail(format!("expected cwd /, got {other:?}")),
        }
        let top_entries: Vec<String> = std::fs::read_dir("/")
            .map_err(|e| format!("readdir /: {e}"))?
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        if !top_entries.contains(&"app".to_string()) {
            probe.fail(format!("/ missing app: {top_entries:?}"));
        }
        for detached in ["etc", "var", "proc"] {
            if top_entries.contains(&detached.to_string()) {
                probe.fail(format!("/ leaked host entry {detached}: {top_entries:?}"));
            }
        }
        if errno_of(std::fs::metadata("/etc")) != Some(libc::ENOENT) {
            probe.fail("stat /etc must be ENOENT under /:absent");
        }
        if errno_of(std::fs::metadata("/etc/passwd")) != Some(libc::ENOENT) {
            probe.fail("stat /etc/passwd must be ENOENT under /:absent");
        }
        if unsafe { libc::mkdir(c"/new_top".as_ptr(), 0o755) } == 0
            || c_errno() != Some(libc::EROFS)
        {
            probe.fail("mkdir /new_top must be EROFS under activated /:absent");
        }
        if unsafe { libc::mkdir(c"/etc/sub".as_ptr(), 0o755) } == 0
            || c_errno() != Some(libc::ENOENT)
        {
            probe.fail("mkdir /etc/sub must be ENOENT under /:absent");
        }
        match std::fs::read_to_string("/app/hello.txt") {
            Ok(s) if s == "detached_ok" => {}
            other => probe.fail(format!("unexpected /app/hello.txt: {other:?}")),
        }
    })?;

    // Subtest C: `--workdir /absent` must fail with ENOENT.
    let err = mirage::Mirage::new()
        .mount(mirage::Mount::Absent {
            mount_point: std::path::PathBuf::from("/absent"),
        })
        .workdir("/absent")
        .output("/bin/true", Vec::<&str>::new())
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

    let gauntlet = Gauntlet::bare(&GAUNTLET_ENV)
        .with_mount(
            MountSpec::bind("/parent").rw().tree(
                FsTree::new()
                    .empty_dir("keep_dir")
                    .file("real_dir/secret.txt", "real_dir_secret")
                    .file("real_file.txt", "real_file_secret"),
            ),
        )
        .with_mount(MountSpec::shadow("/parent/real_dir"))
        .with_mount(MountSpec::shadow("/parent/real_file.txt").rw())
        .with_mount(MountSpec::shadow("/parent/ro_absent").ro())
        .with_mount(
            MountSpec::shadow("/parent/ro_present")
                .ro()
                .file("persisted_ro"),
        );

    let parent_host = gauntlet.bind("/parent");
    let slot_dir = gauntlet.mount("/parent/real_dir").host_path();
    let slot_file = gauntlet.mount("/parent/real_file.txt").host_path();
    let slot_ro_absent = gauntlet.mount("/parent/ro_absent").host_path();

    gauntlet_probe!(&gauntlet, |probe| {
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
                probe.fail(format!("stat {ps} must be ENOENT"));
            }
            if errno_of(std::fs::symlink_metadata(p_path)) != Some(libc::ENOENT) {
                probe.fail(format!("lstat {ps} must be ENOENT"));
            }
            for flag in [libc::O_RDONLY, libc::O_WRONLY] {
                let fd = unsafe { libc::open(p.as_ptr(), flag | libc::O_CLOEXEC) };
                if fd >= 0 || c_errno() != Some(libc::ENOENT) {
                    if fd >= 0 {
                        unsafe { libc::close(fd) };
                    }
                    probe.fail(format!("open({ps}, {flag:#x}) must be ENOENT"));
                }
            }
            for mode in [libc::F_OK, libc::W_OK] {
                if unsafe { libc::access(p.as_ptr(), mode) } == 0 || c_errno() != Some(libc::ENOENT)
                {
                    probe.fail(format!("access({ps}, {mode:#x}) must be ENOENT"));
                }
            }
            if unsafe { libc::unlink(p.as_ptr()) } == 0 || c_errno() != Some(libc::ENOENT) {
                probe.fail(format!("unlink {ps} must be ENOENT"));
            }
            if unsafe { libc::rmdir(p.as_ptr()) } == 0 || c_errno() != Some(libc::ENOENT) {
                probe.fail(format!("rmdir {ps} must be ENOENT"));
            }
            if unsafe { libc::rename(p.as_ptr(), c"/parent/renamed".as_ptr()) } == 0
                || c_errno() != Some(libc::ENOENT)
            {
                probe.fail(format!("rename src {ps} must be ENOENT"));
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
            probe.fail("open(O_CREAT) /parent/real_dir/child must be ENOENT");
        }
        if unsafe { libc::mkdir(c"/parent/real_dir/child".as_ptr(), 0o755) } == 0
            || c_errno() != Some(libc::ENOENT)
        {
            probe.fail("mkdir /parent/real_dir/child must be ENOENT");
        }
        if parent_names() != vec!["keep_dir", "ro_present"] {
            probe.fail(format!("initial /parent entries: {:?}", parent_names()));
        }
        if std::fs::metadata("/parent").unwrap().nlink() != 3 {
            probe.fail(format!(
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
            probe.fail("open(O_CREAT) /parent/ro_absent must be EROFS");
        }
        if unsafe { libc::mkdir(c"/parent/ro_absent".as_ptr(), 0o755) } == 0
            || c_errno() != Some(libc::EROFS)
        {
            probe.fail("mkdir /parent/ro_absent must be EROFS");
        }
        match std::fs::read_to_string("/parent/ro_present") {
            Ok(s) if s == "persisted_ro" => {}
            other => probe.fail(format!("unexpected ro_present: {other:?}")),
        }
        if errno_of(std::fs::write("/parent/ro_present", b"no")) != Some(libc::EROFS) {
            probe.fail("write /parent/ro_present must be EROFS");
        }
        if unsafe { libc::unlink(c"/parent/ro_present".as_ptr()) } == 0
            || c_errno() != Some(libc::EROFS)
        {
            probe.fail("unlink /parent/ro_present must be EROFS");
        }

        // 2. Materialize /parent/real_dir as dir, write inside, rmdir back to absent.
        if let Err(e) = std::fs::create_dir("/parent/real_dir") {
            probe.fail(format!("mkdir /parent/real_dir failed: {e}"));
        } else {
            if !parent_names().contains(&"real_dir".to_string()) {
                probe.fail("real_dir missing from /parent after mkdir");
            }
            if std::fs::metadata("/parent").unwrap().nlink() != 4 {
                probe.fail(format!(
                    "expected /parent nlink=4 after mkdir real_dir, got {}",
                    std::fs::metadata("/parent").unwrap().nlink()
                ));
            }
            if errno_of(std::fs::read_to_string("/parent/real_dir/secret.txt"))
                != Some(libc::ENOENT)
            {
                probe.fail("real_dir/secret.txt leaked after shadow mkdir");
            }
            if let Err(e) = std::fs::write("/parent/real_dir/fresh.txt", b"shadow_data") {
                probe.fail(format!("write real_dir/fresh.txt failed: {e}"));
            }
            match std::fs::read_to_string("/parent/real_dir/fresh.txt") {
                Ok(s) if s == "shadow_data" => {}
                other => probe.fail(format!("unexpected fresh.txt: {other:?}")),
            }
            if errno_of(std::fs::remove_dir("/parent/real_dir")) != Some(libc::ENOTEMPTY) {
                probe.fail("rmdir non-empty /parent/real_dir must be ENOTEMPTY");
            }
            if let Err(e) = std::fs::remove_file("/parent/real_dir/fresh.txt") {
                probe.fail(format!("remove fresh.txt failed: {e}"));
            }
            if let Err(e) = std::fs::remove_dir("/parent/real_dir") {
                probe.fail(format!("rmdir /parent/real_dir failed: {e}"));
            }
            if errno_of(std::fs::metadata("/parent/real_dir")) != Some(libc::ENOENT) {
                probe.fail("real_dir must revert to ENOENT after rmdir");
            }
            if parent_names().contains(&"real_dir".to_string()) {
                probe.fail("real_dir must disappear from /parent after rmdir");
            }
            if std::fs::metadata("/parent").unwrap().nlink() != 3 {
                probe.fail("expected /parent nlink=3 after rmdir real_dir");
            }
        }

        // 3. Materialize /parent/real_file.txt as file -> unlink -> dangling symlink -> unlink -> persist file.
        if let Err(e) = std::fs::write("/parent/real_file.txt", b"new_shadow_file") {
            probe.fail(format!("write /parent/real_file.txt failed: {e}"));
        } else {
            match std::fs::read_to_string("/parent/real_file.txt") {
                Ok(s) if s == "new_shadow_file" => {}
                other => probe.fail(format!("unexpected real_file.txt: {other:?}")),
            }
            if !parent_names().contains(&"real_file.txt".to_string()) {
                probe.fail("real_file.txt missing after write");
            }
            if let Err(e) = std::fs::remove_file("/parent/real_file.txt") {
                probe.fail(format!("unlink /parent/real_file.txt failed: {e}"));
            }
            if errno_of(std::fs::symlink_metadata("/parent/real_file.txt")) != Some(libc::ENOENT) {
                probe.fail("real_file.txt must revert to ENOENT after unlink");
            }
        }
        if unsafe {
            libc::symlink(
                c"/nowhere_target".as_ptr(),
                c"/parent/real_file.txt".as_ptr(),
            )
        } != 0
        {
            probe.fail(format!(
                "symlink /parent/real_file.txt failed: {:?}",
                c_errno()
            ));
        } else {
            match std::fs::read_link("/parent/real_file.txt") {
                Ok(p) if p == std::path::Path::new("/nowhere_target") => {}
                other => probe.fail(format!("unexpected readlink: {other:?}")),
            }
            if !parent_names().contains(&"real_file.txt".to_string()) {
                probe.fail("dangling symlink real_file.txt missing from readdir");
            }
            if let Err(e) = std::fs::remove_file("/parent/real_file.txt") {
                probe.fail(format!("unlink symlink /parent/real_file.txt failed: {e}"));
            }
            if parent_names().contains(&"real_file.txt".to_string()) {
                probe.fail("real_file.txt must disappear after symlink unlink");
            }
        }
        if let Err(e) = std::fs::write("/parent/real_file.txt", b"persisted_value") {
            probe.fail(format!("persist write /parent/real_file.txt failed: {e}"));
        }

        // 4. Known seam: raw rename(2) across mount boundary -> EXDEV (never EBUSY).
        if let Err(e) = std::fs::write("/parent/src.txt", b"x") {
            probe.fail(format!("write /parent/src.txt failed: {e}"));
        } else if unsafe { libc::rename(c"/parent/src.txt".as_ptr(), c"/parent/real_dir".as_ptr()) }
            == 0
            || c_errno() != Some(libc::EXDEV)
        {
            probe.fail(format!(
                "cross-mount rename into shadow must be EXDEV, got {:?}",
                c_errno()
            ));
        }
    })?;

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
        .output("/bin/true", Vec::<&str>::new())?;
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
        .output("/bin/true", Vec::<&str>::new())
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
    let base = Gauntlet::bare(&GAUNTLET_ENV).via_binary();
    let alpine_parent = base.tmp.create_dir("alpine_parent");
    let alpine_tmp = gauntlet::alpine::AlpineTar::new(GAUNTLET_ENV.alpine.tar_path())
        .install_in_tmp_dir_in(&alpine_parent)?;
    let alpine_path = alpine_tmp.path().to_path_buf();
    let upper = base.tmp.create_dir("upper");
    let host_data = base.tmp.create_dir("data");
    let host_tmp = base.tmp.create_dir("host_tmp");
    let ephemeral_parent = base.tmp.create_dir("ephemeral_parent");
    fs::write(host_data.join("greeting.txt"), b"from_data")?;

    let rootfs_bind = base.with_rootfs(&alpine_path);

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
    rootfs_bind
        .run_sh(&script)
        .tracer_env("TMPDIR", &ephemeral_parent)
        .tracer_env("MIRAGE_ROOTFS_PROBE", "from_host")
        .tracer_env("HOME", "/fake/home")
        .tracer_env("TERM", "fake-term")
        .guest_env("CUSTOM", "yes")
        .ok()
        .stdout(|o| {
            o.not_contains("MIRAGE_ROOTFS_PROBE=")
                .not_contains("HOME=")
                .not_contains("TERM=")
                .has_line("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
                .has_line("HOSTNAME=localhost")
                .has_line("CUSTOM=yes")
        });
    assert!(!alpine_path.join("tmp/ephemeral.txt").exists());
    assert_no_temp_leaks(&ephemeral_parent, "mirage-scratch-");

    // 2. Ephemeral /tmp is also cleaned up on non-zero guest exit.
    rootfs_bind
        .run_sh("echo temp > /tmp/fail_ephem.txt && exit 1")
        .tracer_env("TMPDIR", &ephemeral_parent)
        .exit(1);
    assert_no_temp_leaks(&ephemeral_parent, "mirage-scratch-");

    // 3. CLI overlay `--rootfs <alpine>:lo,<upper>:up` writes land in upper, not lower.
    let rootfs_ovl = base.with_rootfs_mount(
        MountSpec::overlay("/")
            .lower_dir(&alpine_path)
            .upper_dir(&upper),
    );
    rootfs_ovl
        .run_sh("printf 'layered' > /etc/mirage_rootfs_ovl")
        .tracer_env("TMPDIR", &ephemeral_parent)
        .ok();
    assert_eq!(fs::read(upper.join("etc/mirage_rootfs_ovl"))?, b"layered");
    assert!(!alpine_path.join("etc/mirage_rootfs_ovl").exists());

    // 4. CLI overrides: -w /tmp, -m /data:<host>:ro, and -m /tmp:<host_tmp>.
    rootfs_bind
        .with_workdir("/tmp")
        .with_mount(MountSpec::bind("/data").ro().host(&host_data))
        .with_mount(MountSpec::bind("/tmp").host(&host_tmp))
        .run_sh(
            "set -e; test \"$(pwd)\" = /tmp; test \"$(cat /data/greeting.txt)\" = from_data; ! touch /data/ro_fail 2>/dev/null; printf 'persist' > /tmp/keep.txt",
        )
        .tracer_env("TMPDIR", &ephemeral_parent)
        .ok();
    assert_eq!(fs::read(host_tmp.join("keep.txt"))?, b"persist");
    assert_no_temp_leaks(&ephemeral_parent, "mirage-scratch-");

    // 5. Library `rootfs`: default workdir=/, clear_env=true, ephemeral /tmp.
    let lib_out = rootfs_bind
        .via_library()
        .run_sh("set -e; test \"$(pwd)\" = /; printf 'lib' > /tmp/lib_ephem.txt; env")
        .output()?;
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

    // 6. Library `with_rootfs_mount(Overlay)` writes to upper, not lower.
    let lib_upper = base.tmp.create_dir("lib_upper");
    let lib_ovl_out = base
        .via_library()
        .with_rootfs_mount(
            MountSpec::overlay("/")
                .lower_dir(&alpine_path)
                .upper_dir(&lib_upper),
        )
        .run_sh("printf 'lib_ovl' > /etc/lib_rootfs_ovl")
        .output()?;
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
    let base = Gauntlet::bare(&GAUNTLET_ENV).via_binary();
    let ephemeral_parent = base.tmp.create_dir("ephemeral_parent");
    let underlying = base.tmp.create_dir("underlying");
    fs::write(underlying.join("host_secret.txt"), b"secret")?;

    let g = base.with_mount(MountSpec::scratch(&underlying));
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
    g.run_sh(&script1)
        .tracer_env("TMPDIR", &ephemeral_parent)
        .ok();
    assert_eq!(fs::read(underlying.join("host_secret.txt"))?, b"secret");
    assert!(!underlying.join("b.txt").exists());
    assert!(!underlying.join("sub").exists());
    assert_no_temp_leaks(&ephemeral_parent, "mirage-scratch-");

    // Second run is isolated and cleans up on non-zero exit.
    let script2 = format!("test ! -e '{u}/b.txt' && echo x > '{u}/fail.txt' && exit 1");
    g.run_sh(&script2)
        .tracer_env("TMPDIR", &ephemeral_parent)
        .exit(1);
    assert!(!underlying.join("fail.txt").exists());
    assert_no_temp_leaks(&ephemeral_parent, "mirage-scratch-");

    // Library API `Mount::Scratch`: RW, isolated across runs.
    let g_lib = g.via_library();
    let lib1 = g_lib
        .run_sh(format!(
            "set -e; test ! -e '{u}/host_secret.txt'; printf 'lib' > '{u}/lib.txt'; cat '{u}/lib.txt'"
        ))
        .output()?;
    assert!(lib1.status.success());
    assert_eq!(lib1.stdout, b"lib");
    assert!(!underlying.join("lib.txt").exists());

    let lib2 = g_lib.run_sh(format!("test ! -e '{u}/lib.txt'")).output()?;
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
    let base = Gauntlet::bare(&GAUNTLET_ENV).via_binary();
    let alpine_parent = base.tmp.create_dir("alpine_parent");
    let alpine_tmp = gauntlet::alpine::AlpineTar::new(GAUNTLET_ENV.alpine.tar_path())
        .install_in_tmp_dir_in(&alpine_parent)?;
    let alpine_path = alpine_tmp.path().to_path_buf();
    let host_data = base.tmp.create_dir("data");

    let rootfs_g = base.with_rootfs(&alpine_path);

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
    rootfs_g
        .with_hostname("procbox")
        .with_mount(MountSpec::bind("/data").ro().host(&host_data))
        .with_mount(MountSpec::absent("/hidden"))
        .run_sh(script)
        .ok()
        .stdout(|o| o.has_line("fd_ok"));

    // 2. Writable `/proc/sys/kernel/hostname`: virtual root succeeds and reflects immediately;
    //    non-root fails with EACCES.
    rootfs_g
        .with_uid(0)
        .with_hostname("before")
        .run_sh(
            "set -e; printf 'updated\\n' > /proc/sys/kernel/hostname; test \"$(uname -n)\" = updated; test \"$(cat /proc/sys/kernel/hostname)\" = updated",
        )
        .ok();

    rootfs_g
        .with_uid(1000)
        .run_sh("printf 'nope\\n' > /proc/sys/kernel/hostname")
        .err();

    // 3. Custom mount point `-m /altproc:proc`.
    base.with_mount(MountSpec::proc("/altproc"))
        .run_sh(
            "set -e; grep -q '^proc /altproc proc ' /altproc/mounts; pair=\"$(sh -c 'echo $$; exec readlink /altproc/self')\"; test \"$(echo \"$pair\" | sed -n 1p)\" = \"$(echo \"$pair\" | sed -n 2p)\"",
        )
        .ok();

    // 4. In-guest closure: spawned thread sees distinct TID in `/proc/thread-self`,
    //    and small-buffer `getdents64("/proc")` returns `EINVAL`.
    let proc_g = base
        .replace_mounts(Vec::new())
        .with_mount(MountSpec::proc("/proc"));
    gauntlet_probe!(&proc_g, |_probe| {
        let tgid = unsafe { libc::getpid() };
        let handle = std::thread::spawn(
            move || -> std::result::Result<(String, String, i32), String> {
                let tid = unsafe { sys::gettid() }.map_err(|e| e.to_string())? as i32;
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
        let res = unsafe { sys::getdents64(fd, &mut tiny, 8) };
        unsafe { libc::close(fd) };
        if res != Err(nix::errno::Errno::EINVAL) {
            return Err(format!(
                "expected getdents64(/proc, 8) == Err(EINVAL), got {res:?}"
            ));
        }
    })?;

    Ok(())
}

/// Verifies `--rootfs` exposes a minimal container `/dev` baseline instead of
/// the full host `/dev`: standard char devices, `/dev/pts`, isolated writable
/// `/dev/shm`, `/dev/{fd,stdin,stdout,stderr}` symlinks, writable mode-755
/// `/dev`, `--console` `/dev/{console,tty1}`, and explicit user `-m /dev:/dev`
/// override precedence.
#[test]
fn test_rootfs_minimal_dev_layout_e2e() -> Result<()> {
    const ALLOWED: &[&str] = &[
        "null", "zero", "full", "random", "urandom", "tty", "pts", "ptmx", "shm", "fd", "stdin",
        "stdout", "stderr", "console", "tty1",
    ];
    let extra_dev = fs::read_dir("/dev")?
        .flatten()
        .find_map(|e| {
            let name = e.file_name();
            let s = name.to_str()?;
            if !s.starts_with('.') && !ALLOWED.contains(&s) {
                Some(s.to_string())
            } else {
                None
            }
        })
        .expect("host /dev must contain at least one entry outside minimal allowlist");

    let base = Gauntlet::bare(&GAUNTLET_ENV).via_binary();
    let alpine_parent = base.tmp.create_dir("alpine_parent");
    let alpine_tmp = gauntlet::alpine::AlpineTar::new(GAUNTLET_ENV.alpine.tar_path())
        .install_in_tmp_dir_in(&alpine_parent)?;
    let alpine_path = alpine_tmp.path().to_path_buf();

    let shm_marker = format!("mirage_shm_iso_{}", std::process::id());
    let custom_marker = format!("mirage_dev_custom_{}", std::process::id());

    let script = format!(
        r#"set -e
# Standard char devices
test -c /dev/null
echo ok > /dev/null
test -c /dev/zero
test "$(head -c 8 /dev/zero | wc -c)" -eq 8
test -c /dev/full
! (echo x > /dev/full 2>/dev/null)
test -c /dev/random
test -r /dev/random
test -c /dev/urandom
test -r /dev/urandom
test -c /dev/tty
test -c /dev/ptmx

# Directories
test -d /dev/pts
test -d /dev/shm
printf 'iso' > /dev/shm/{shm_marker}

# Symlinks
test "$(readlink /dev/fd)" = /proc/self/fd
test "$(readlink /dev/stdin)" = /proc/self/fd/0
test "$(readlink /dev/stdout)" = /proc/self/fd/1
test "$(readlink /dev/stderr)" = /proc/self/fd/2
echo stdout_ok > /dev/stdout
echo fd1_ok > /dev/fd/1

# /dev itself is writable and mode 755
test "$(stat -c '%a' /dev)" = 755
printf 'x' > /dev/{custom_marker}
rm -f /dev/{custom_marker}

# Host extra device must NOT leak into minimal /dev
! test -e /dev/{extra_dev}
for name in $(ls -A /dev); do
    case "$name" in
        null|zero|full|random|urandom|tty|pts|ptmx|shm|fd|stdin|stdout|stderr) ;;
        *) echo "UNEXPECTED_DEV:$name"; exit 1 ;;
    esac
done
"#
    );

    let rootfs_g = base.with_rootfs(&alpine_path);
    rootfs_g
        .run_sh(&script)
        .ok()
        .stdout(|o| o.has_line("stdout_ok").has_line("fd1_ok"));

    // Verify guest /dev/shm and /dev writes did not leak to host.
    assert!(
        !std::path::Path::new("/dev/shm").join(&shm_marker).exists(),
        "/dev/shm write leaked to host"
    );
    assert!(
        !std::path::Path::new("/dev").join(&custom_marker).exists(),
        "/dev write leaked to host"
    );

    // Library `--rootfs` + ConsolePty exposes /dev/console and /dev/tty1.
    let pty = mirage::ConsolePty::open()?;
    let child = mirage::Mirage::new()
        .rootfs(&alpine_path)
        .uid(0)
        .console_pty(&pty)?
        .start(
            "/bin/sh",
            [
                "-c",
                &format!(
                    "test -c /dev/console && test -c /dev/tty1 && test -c /dev/null && ! test -e /dev/{extra_dev} && echo console_dev_ok"
                ),
            ],
        )?;
    let mut pty_out = String::new();
    let mut buf = [0u8; 4096];
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline && !pty_out.contains("console_dev_ok") {
        let rem = deadline.saturating_duration_since(std::time::Instant::now());
        match pty.read_timeout(&mut buf, rem.min(std::time::Duration::from_millis(50))) {
            Ok(0) => continue,
            Ok(n) => pty_out.push_str(&String::from_utf8_lossy(&buf[..n])),
            Err(_) => break,
        }
    }
    let status = child.wait()?;
    assert!(
        status.success() && pty_out.contains("console_dev_ok"),
        "console+minimal /dev check failed: status={status:?} pty_out={pty_out}"
    );

    // Explicit user -m /dev:/dev override wins and exposes host /dev/<extra>.
    rootfs_g
        .with_mount(MountSpec::identity("/dev"))
        .run_sh(format!("test -e /dev/{extra_dev} && echo override_ok"))
        .ok()
        .stdout(|o| o.has_line("override_ok"));

    Ok(())
}

/// `--rootfs` seeds default `/etc/resolv.conf` (canonicalized host file `:ro`
/// on Linux, ephemeral DNS fallback on Android) and ensures `/etc/hosts`
/// resolves `localhost` and any non-`localhost` `--hostname`, without mutating
/// the host rootfs or overriding explicit user `-m` mounts.
#[test]
fn test_rootfs_default_resolv_conf_and_etc_hosts() -> Result<()> {
    let base = Gauntlet::bare(&GAUNTLET_ENV).via_binary();
    let alpine_parent = base.tmp.create_dir("alpine_parent");
    let alpine_tmp = gauntlet::alpine::AlpineTar::new(GAUNTLET_ENV.alpine.tar_path())
        .install_in_tmp_dir_in(&alpine_parent)?;
    let alpine_path = alpine_tmp.path().to_path_buf();
    let ephemeral_parent = base.tmp.create_dir("ephemeral_parent");

    let host_resolv_exists_before = alpine_path.join("etc/resolv.conf").exists();
    assert!(
        !host_resolv_exists_before,
        "raw Alpine rootfs should not ship /etc/resolv.conf"
    );

    // 1. Raw Alpine `--rootfs` gets readable `/etc/resolv.conf` with a `nameserver ` line.
    let rootfs_g = base.with_rootfs(&alpine_path);
    let resolv_report = rootfs_g
        .run_sh("set -e; test -r /etc/resolv.conf; cat /etc/resolv.conf")
        .tracer_env("TMPDIR", &ephemeral_parent)
        .ok();
    #[cfg_attr(target_os = "android", allow(unused_variables))]
    let resolv_report = resolv_report.stdout(|o| o.contains("nameserver "));
    #[cfg(not(target_os = "android"))]
    {
        let canonical = fs::canonicalize("/etc/resolv.conf")?;
        let expected = fs::read_to_string(canonical)?;
        let actual: Vec<String> = resolv_report
            .capture
            .stdout
            .read_lines_ok()
            .map(|l| l.into_owned())
            .collect();
        let expected_lines: Vec<&str> = expected.lines().collect();
        assert_eq!(
            actual, expected_lines,
            "guest /etc/resolv.conf must match host canonical /etc/resolv.conf"
        );
        rootfs_g
            .run_sh("! sh -c 'echo nameserver 9.9.9.9 >> /etc/resolv.conf' 2>/dev/null")
            .tracer_env("TMPDIR", &ephemeral_parent)
            .ok();
    }
    assert!(
        !alpine_path.join("etc/resolv.conf").exists(),
        "seeding /etc/resolv.conf must not mutate host rootfs"
    );

    // 2. Dangling `/etc/resolv.conf` symlink inside a rootfs is shadowed by default.
    let dangling_upper = base.tmp.create_dir("dangling_upper");
    fs::create_dir_all(dangling_upper.join("etc"))?;
    std::os::unix::fs::symlink(
        "../run/systemd/resolve/stub-resolv.conf",
        dangling_upper.join("etc/resolv.conf"),
    )?;
    base.with_rootfs_mount(
        MountSpec::overlay("/")
            .lower_dir(&alpine_path)
            .upper_dir(&dangling_upper),
    )
    .run_sh("set -e; test -r /etc/resolv.conf; cat /etc/resolv.conf")
    .tracer_env("TMPDIR", &ephemeral_parent)
    .ok()
    .stdout(|o| o.contains("nameserver "));

    // 3. `--hostname custom-mirage-box` seeds `/etc/hosts` without mutating host rootfs.
    rootfs_g
        .with_hostname("custom-mirage-box")
        .run_sh("set -e; cat /etc/hosts")
        .tracer_env("TMPDIR", &ephemeral_parent)
        .ok()
        .stdout(|o| {
            o.contains("localhost")
                .contains("127.0.1.1")
                .contains("custom-mirage-box")
        });
    if alpine_path.join("etc/hosts").exists() {
        let host_hosts = fs::read_to_string(alpine_path.join("etc/hosts"))?;
        assert!(
            !host_hosts.contains("custom-mirage-box"),
            "seeding /etc/hosts must not mutate host rootfs"
        );
    }

    // 4. Explicit user overrides win over default seeding (including :absent).
    let custom_dir = base.tmp.create_dir("custom_net");
    let custom_resolv = custom_dir.join("resolv.conf");
    let custom_hosts = custom_dir.join("hosts");
    fs::write(&custom_resolv, "nameserver 192.0.2.53\n")?;
    fs::write(&custom_hosts, "127.0.0.1 custom-only\n")?;

    rootfs_g
        .with_hostname("custom-mirage-box")
        .with_mount(
            MountSpec::bind("/etc/resolv.conf")
                .ro()
                .host(&custom_resolv),
        )
        .with_mount(MountSpec::bind("/etc/hosts").ro().host(&custom_hosts))
        .run_sh("set -e; cat /etc/resolv.conf; echo ---; cat /etc/hosts")
        .tracer_env("TMPDIR", &ephemeral_parent)
        .ok()
        .stdout(|o| {
            o.contains("nameserver 192.0.2.53")
                .contains("127.0.0.1 custom-only")
                .not_contains("custom-mirage-box")
        });

    rootfs_g
        .with_mount(MountSpec::absent("/etc/resolv.conf"))
        .run_sh("! test -e /etc/resolv.conf")
        .tracer_env("TMPDIR", &ephemeral_parent)
        .ok();

    assert_no_temp_leaks(&ephemeral_parent, "mirage-vbind-");
    Ok(())
}

/// When running unprivileged (`geteuid() != 0`) AND automatically seeding
/// `/etc/resolv.conf`, `--rootfs` masks `systemd-resolved.service` and
/// `systemd-networkd.service` via empty read-only ephemeral unit files if
/// `/etc/systemd/system` exists, without mutating the host rootfs or
/// overriding explicit user mounts.
#[test]
fn test_rootfs_unprivileged_systemd_network_masking() -> Result<()> {
    let base = Gauntlet::bare(&GAUNTLET_ENV).via_binary();
    let alpine_parent = base.tmp.create_dir("alpine_parent");
    let alpine_tmp = gauntlet::alpine::AlpineTar::new(GAUNTLET_ENV.alpine.tar_path())
        .install_in_tmp_dir_in(&alpine_parent)?;
    let alpine_path = alpine_tmp.path().to_path_buf();
    let ephemeral_parent = base.tmp.create_dir("ephemeral_parent");
    let is_unprivileged = unsafe { libc::geteuid() != 0 };

    // Case A: Non-systemd rootfs (no `/etc/systemd/system`) is untouched.
    base.with_rootfs(&alpine_path)
        .run_sh("! test -e /etc/systemd/system")
        .tracer_env("TMPDIR", &ephemeral_parent)
        .ok();

    // Case B: Systemd rootfs with auto-seeded `/etc/resolv.conf`.
    let systemd_upper = base.tmp.create_dir("systemd_upper");
    fs::create_dir_all(systemd_upper.join("etc/systemd/system"))?;
    let systemd_g = base.with_rootfs_mount(
        MountSpec::overlay("/")
            .lower_dir(&alpine_path)
            .upper_dir(&systemd_upper),
    );

    if is_unprivileged {
        systemd_g
            .run_sh(
                "set -e
                 test -f /etc/systemd/system/systemd-resolved.service
                 test ! -s /etc/systemd/system/systemd-resolved.service
                 test -f /etc/systemd/system/systemd-networkd.service
                 test ! -s /etc/systemd/system/systemd-networkd.service
                 ls /etc/systemd/system | grep -qx systemd-resolved.service
                 ls /etc/systemd/system | grep -qx systemd-networkd.service
                 ! sh -c 'echo x >> /etc/systemd/system/systemd-resolved.service' 2>/dev/null
                 ! sh -c 'echo x >> /etc/systemd/system/systemd-networkd.service' 2>/dev/null",
            )
            .tracer_env("TMPDIR", &ephemeral_parent)
            .ok();
        assert!(
            !systemd_upper
                .join("etc/systemd/system/systemd-resolved.service")
                .exists(),
            "masking must not mutate host rootfs"
        );
        assert!(
            !systemd_upper
                .join("etc/systemd/system/systemd-networkd.service")
                .exists(),
            "masking must not mutate host rootfs"
        );
    } else {
        systemd_g
            .run_sh(
                "! test -e /etc/systemd/system/systemd-resolved.service && \
                 ! test -e /etc/systemd/system/systemd-networkd.service",
            )
            .tracer_env("TMPDIR", &ephemeral_parent)
            .ok();
    }

    // Case C: Explicit `/etc/resolv.conf` override (bind or :absent) disables masking.
    let custom_dir = base.tmp.create_dir("custom_net_mask");
    let custom_resolv = custom_dir.join("resolv.conf");
    fs::write(&custom_resolv, "nameserver 192.0.2.53\n")?;

    systemd_g
        .with_mount(
            MountSpec::bind("/etc/resolv.conf")
                .ro()
                .host(&custom_resolv),
        )
        .run_sh(
            "! test -e /etc/systemd/system/systemd-resolved.service && \
             ! test -e /etc/systemd/system/systemd-networkd.service",
        )
        .tracer_env("TMPDIR", &ephemeral_parent)
        .ok();

    systemd_g
        .with_mount(MountSpec::absent("/etc/resolv.conf"))
        .run_sh(
            "! test -e /etc/systemd/system/systemd-resolved.service && \
             ! test -e /etc/systemd/system/systemd-networkd.service",
        )
        .tracer_env("TMPDIR", &ephemeral_parent)
        .ok();

    // Case D: Per-unit user override wins while the other unit stays masked.
    if is_unprivileged {
        let custom_unit = custom_dir.join("systemd-resolved.service");
        fs::write(&custom_unit, "[Unit]\nDescription=custom\n")?;

        systemd_g
            .with_mount(
                MountSpec::bind("/etc/systemd/system/systemd-resolved.service")
                    .ro()
                    .host(&custom_unit),
            )
            .run_sh(
                "set -e
                 cat /etc/systemd/system/systemd-resolved.service
                 test -f /etc/systemd/system/systemd-networkd.service
                 test ! -s /etc/systemd/system/systemd-networkd.service",
            )
            .tracer_env("TMPDIR", &ephemeral_parent)
            .ok()
            .stdout(|o| o.contains("Description=custom"));

        systemd_g
            .with_mount(MountSpec::absent(
                "/etc/systemd/system/systemd-resolved.service",
            ))
            .run_sh(
                "set -e
                 ! test -e /etc/systemd/system/systemd-resolved.service
                 test -f /etc/systemd/system/systemd-networkd.service
                 test ! -s /etc/systemd/system/systemd-networkd.service",
            )
            .tracer_env("TMPDIR", &ephemeral_parent)
            .ok();
    }

    assert_no_temp_leaks(&ephemeral_parent, "mirage-vbind-");
    Ok(())
}

/// On read-only mounts (including child `CLONE_NEWNS` sandboxes after
/// `MS_REMOUNT | MS_RDONLY`), Linux `may_open`/`inode_permission` still allows
/// opening special files (e.g. `/dev/null`) for writing and `access(W_OK)`,
/// while keeping `chmod`/`fchmod` and regular-file writes failing with `EROFS`.
#[apply(gauntlet_lib_test)]
fn test_ro_mount_special_file_open_and_access(#[case] gauntlet: Gauntlet) -> Result<()> {
    let m_dir = gauntlet.tmp.create_dir("ro_special_dir");
    fs::write(m_dir.join("reg.txt"), b"orig")?;
    fs::write(m_dir.join("null_dev"), b"")?;

    let gauntlet = gauntlet
        .with_init(true)
        .with_root(true)
        .with_mount(MountSpec::bind("/m").rw().host(&m_dir))
        .with_mount(MountSpec::bind("/m/null_dev").rw().host("/dev/null"));

    gauntlet_probe!(&gauntlet, |p| {
        let expect_errno = |p: &mut Probe, label: &str, rc: i32, expected: i32| {
            let err = p.last_errno();
            if rc != -1 || err != expected {
                p.fail(format!(
                    "{label}: expected (-1, {expected}), got ({rc}, {err})"
                ));
            }
        };

        // Isolate and remount both `/m` and `/m/null_dev` read-only.
        let mut setup_ok = true;
        if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
            p.fail(format!("unshare(CLONE_NEWNS) failed: {}", p.last_errno()));
            setup_ok = false;
        }
        let remount_flags = (libc::MS_REMOUNT | libc::MS_RDONLY) as libc::c_ulong;
        if setup_ok
            && unsafe {
                libc::mount(
                    std::ptr::null(),
                    c"/m".as_ptr(),
                    std::ptr::null(),
                    remount_flags,
                    std::ptr::null(),
                )
            } != 0
        {
            p.fail(format!("remount /m RO failed: {}", p.last_errno()));
            setup_ok = false;
        }
        if setup_ok
            && unsafe {
                libc::mount(
                    std::ptr::null(),
                    c"/m/null_dev".as_ptr(),
                    std::ptr::null(),
                    remount_flags,
                    std::ptr::null(),
                )
            } != 0
        {
            p.fail(format!("remount /m/null_dev RO failed: {}", p.last_errno()));
            setup_ok = false;
        }

        if setup_ok {
            // Special file `/m/null_dev`: O_WRONLY, O_RDWR, O_WRONLY|O_CREAT|O_TRUNC, access(W_OK) succeed.
            let fd_wo = unsafe { libc::open(c"/m/null_dev".as_ptr(), libc::O_WRONLY) };
            if fd_wo < 0 {
                p.fail(format!(
                    "open(/m/null_dev, O_WRONLY) on RO failed: {}",
                    p.last_errno()
                ));
            } else {
                let wn = unsafe { libc::write(fd_wo, b"abc".as_ptr().cast(), 3) };
                p.expect_eq("write(/m/null_dev)", wn, 3);
                expect_errno(
                    &mut p,
                    "fchmod(/m/null_dev) still EROFS",
                    unsafe { libc::fchmod(fd_wo, 0o666) },
                    libc::EROFS,
                );
                unsafe { libc::close(fd_wo) };
            }

            let fd_rw = unsafe { libc::open(c"/m/null_dev".as_ptr(), libc::O_RDWR) };
            if fd_rw < 0 {
                p.fail(format!(
                    "open(/m/null_dev, O_RDWR) on RO failed: {}",
                    p.last_errno()
                ));
            } else {
                unsafe { libc::close(fd_rw) };
            }

            let fd_ct = unsafe {
                libc::open(
                    c"/m/null_dev".as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
                    0o644,
                )
            };
            if fd_ct < 0 {
                p.fail(format!(
                    "open(/m/null_dev, O_WRONLY|O_CREAT|O_TRUNC) on RO failed: {}",
                    p.last_errno()
                ));
            } else {
                unsafe { libc::close(fd_ct) };
            }

            expect_errno(
                &mut p,
                "open(/m/null_dev, O_WRONLY|O_CREAT|O_EXCL) -> EEXIST",
                unsafe {
                    libc::open(
                        c"/m/null_dev".as_ptr(),
                        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                        0o644,
                    )
                },
                libc::EEXIST,
            );

            let acc = unsafe { libc::access(c"/m/null_dev".as_ptr(), libc::W_OK) };
            if acc != 0 {
                p.fail(format!(
                    "access(/m/null_dev, W_OK) on RO failed: rc={acc} err={}",
                    p.last_errno()
                ));
            }
            expect_errno(
                &mut p,
                "chmod(/m/null_dev) still EROFS",
                unsafe { libc::chmod(c"/m/null_dev".as_ptr(), 0o666) },
                libc::EROFS,
            );

            // Regular files and new creations on the same RO mount still fail EROFS.
            expect_errno(
                &mut p,
                "open(/m/reg.txt, O_WRONLY) -> EROFS",
                unsafe { libc::open(c"/m/reg.txt".as_ptr(), libc::O_WRONLY) },
                libc::EROFS,
            );
            expect_errno(
                &mut p,
                "access(/m/reg.txt, W_OK) -> EROFS",
                unsafe { libc::access(c"/m/reg.txt".as_ptr(), libc::W_OK) },
                libc::EROFS,
            );
            expect_errno(
                &mut p,
                "open(/m/new.txt, O_WRONLY|O_CREAT) -> EROFS",
                unsafe {
                    libc::open(
                        c"/m/new.txt".as_ptr(),
                        libc::O_WRONLY | libc::O_CREAT,
                        0o644,
                    )
                },
                libc::EROFS,
            );
        }
    })?;
    Ok(())
}

/// Verifies extended `ProcFilesystem` virtual files (`/proc/uptime`,
/// `/proc/sys/kernel/random/boot_id`, `/proc/filesystems`, `/proc/stat`,
/// `/proc/sys/fs/{nr_open,file-max}`, `/proc/kmsg`, `/proc/kallsyms`,
/// `/proc/modules`, and `/proc/*/limits`), `MS_BIND` over `/proc/kmsg` and
/// `/proc/kallsyms`, and read DAC enforcement (`0o400`) on `/proc/kmsg`.
#[apply(gauntlet_lib_test)]
fn test_procfs_extended_virtual_files_and_dac(#[case] gauntlet: Gauntlet) -> Result<()> {
    let bind_dir = gauntlet.tmp.create_dir("proc_bind_stubs");
    let empty_stub = bind_dir.join("empty");
    fs::write(&empty_stub, b"")?;

    let gauntlet = gauntlet
        .with_init(true)
        .with_root(true)
        .with_mount(MountSpec::proc("/proc"))
        .with_mount(MountSpec::bind("/stubs").ro().host(&bind_dir));

    gauntlet_probe!(&gauntlet, |p| {
        use std::os::unix::fs::MetadataExt;

        let expect_errno = |p: &mut Probe, label: &str, rc: i32, expected: i32| {
            let err = p.last_errno();
            if rc != -1 || err != expected {
                p.fail(format!(
                    "{label}: expected (-1, {expected}), got ({rc}, {err})"
                ));
            }
        };
        let is_uuid_v4 = |s: &str| -> bool {
            let b = s.as_bytes();
            b.len() == 36
                && b[8] == b'-'
                && b[13] == b'-'
                && b[18] == b'-'
                && b[23] == b'-'
                && b[14] == b'4'
                && matches!(b[19], b'8' | b'9' | b'a' | b'b')
                && b.iter().enumerate().all(|(i, &c)| {
                    matches!(i, 8 | 13 | 18 | 23)
                        || c.is_ascii_hexdigit() && !c.is_ascii_uppercase()
                })
        };

        // 1. /proc/uptime: two non-negative floats, monotonic.
        let up1 = fs::read_to_string("/proc/uptime").map_err(|e| e.to_string())?;
        let parts1: Vec<f64> = up1
            .split_whitespace()
            .filter_map(|s| s.parse().ok())
            .collect();
        if parts1.len() != 2 || parts1[0] < 0.0 || parts1[1] < 0.0 {
            p.fail(format!("invalid /proc/uptime: {up1:?}"));
        } else {
            let up2 = fs::read_to_string("/proc/uptime").map_err(|e| e.to_string())?;
            let parts2: Vec<f64> = up2
                .split_whitespace()
                .filter_map(|s| s.parse().ok())
                .collect();
            if parts2.len() != 2 || parts2[0] < parts1[0] {
                p.fail(format!("non-monotonic /proc/uptime: {up1:?} -> {up2:?}"));
            }
        }

        // 2. /proc/sys/kernel/random/boot_id: valid UUID v4, stable across reads & CLONE_NEWNS.
        let boot_id_1 =
            fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|e| e.to_string())?;
        let boot_id_trimmed = boot_id_1.trim_end_matches('\n');
        if !boot_id_1.ends_with('\n') || !is_uuid_v4(boot_id_trimmed) {
            p.fail(format!(
                "invalid /proc/sys/kernel/random/boot_id: {boot_id_1:?}"
            ));
        }
        let boot_id_2 =
            fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|e| e.to_string())?;
        p.expect_eq("boot_id stable across reads", boot_id_2, boot_id_1.clone());

        // 3. /proc/filesystems includes all virtualized fs types.
        let filesystems = fs::read_to_string("/proc/filesystems").map_err(|e| e.to_string())?;
        for fstype in [
            "tmpfs", "ramfs", "proc", "cgroup2", "overlay", "devpts", "sysfs", "devtmpfs",
        ] {
            if !filesystems
                .lines()
                .any(|l| l.split_whitespace().last() == Some(fstype))
            {
                p.fail(format!(
                    "/proc/filesystems missing {fstype}: {filesystems:?}"
                ));
            }
        }

        // 4. /proc/stat contains core counters.
        let gstat = fs::read_to_string("/proc/stat").map_err(|e| e.to_string())?;
        for prefix in [
            "cpu ",
            "btime ",
            "processes ",
            "procs_running ",
            "procs_blocked ",
        ] {
            if !gstat.lines().any(|l| l.starts_with(prefix)) {
                p.fail(format!("/proc/stat missing line starting with {prefix:?}"));
            }
        }

        // 5. /proc/sys/fs/{nr_open,file-max}: positive integers, read-only.
        for sys_file in ["/proc/sys/fs/nr_open", "/proc/sys/fs/file-max"] {
            let txt = fs::read_to_string(sys_file).map_err(|e| e.to_string())?;
            if txt.trim().parse::<u64>().ok().is_none_or(|v| v == 0) {
                p.fail(format!("invalid {sys_file}: {txt:?}"));
            }
            let cpath = std::ffi::CString::new(sys_file).unwrap();
            expect_errno(
                &mut p,
                &format!("open({sys_file}, O_WRONLY) -> EROFS"),
                unsafe { libc::open(cpath.as_ptr(), libc::O_WRONLY) },
                libc::EROFS,
            );
        }

        // 6. /proc/self/limits and /proc/1/limits reflect virtual setrlimit(RLIMIT_NOFILE).
        let new_rl = libc::rlimit {
            rlim_cur: 512,
            rlim_max: 1024,
        };
        p.expect_eq(
            "setrlimit(RLIMIT_NOFILE, 512/1024)",
            unsafe { libc::setrlimit(libc::RLIMIT_NOFILE as _, &new_rl) },
            0,
        );
        for lp in ["/proc/self/limits", "/proc/1/limits"] {
            let limits = fs::read_to_string(lp).map_err(|e| e.to_string())?;
            if !limits.lines().next().is_some_and(|h| {
                h.starts_with("Limit")
                    && h.contains("Soft Limit")
                    && h.contains("Hard Limit")
                    && h.contains("Units")
            }) {
                p.fail(format!("{lp} missing header: {limits:?}"));
            }
            let nofile_line = limits
                .lines()
                .find(|l| l.starts_with("Max open files"))
                .unwrap_or("");
            let nums: Vec<&str> = nofile_line.split_whitespace().collect();
            if !(nums.contains(&"512") && nums.contains(&"1024")) {
                p.fail(format!(
                    "{lp} did not reflect RLIMIT_NOFILE 512/1024: {nofile_line:?}"
                ));
            }
        }

        // 7. /proc readdir contains all new virtual entries.
        let mut names = Vec::new();
        for e in fs::read_dir("/proc").map_err(|e| e.to_string())?.flatten() {
            names.push(e.file_name().to_string_lossy().into_owned());
        }
        for required in [
            "uptime",
            "stat",
            "filesystems",
            "kmsg",
            "kallsyms",
            "modules",
        ] {
            if !names.iter().any(|n| n == required) {
                p.fail(format!("/proc readdir missing {required:?}"));
            }
        }

        // 8. /proc/kmsg (0o400 root:root) and /proc/{kallsyms,modules} (0o444 root:root).
        let kmsg_meta = fs::symlink_metadata("/proc/kmsg").map_err(|e| e.to_string())?;
        p.expect_eq(
            "/proc/kmsg mode/uid/gid",
            (
                kmsg_meta.mode() & 0o177777,
                kmsg_meta.uid(),
                kmsg_meta.gid(),
            ),
            (0o100400, 0, 0),
        );
        p.expect_eq(
            "root read /proc/kmsg empty",
            fs::read("/proc/kmsg").map_err(|e| e.to_string())?,
            Vec::<u8>::new(),
        );
        for ro_stub in ["/proc/kallsyms", "/proc/modules"] {
            let meta = fs::symlink_metadata(ro_stub).map_err(|e| e.to_string())?;
            p.expect_eq(
                &format!("{ro_stub} mode/uid/gid"),
                (meta.mode() & 0o177777, meta.uid(), meta.gid()),
                (0o100444, 0, 0),
            );
            p.expect_eq(
                &format!("root read {ro_stub} empty"),
                fs::read(ro_stub).map_err(|e| e.to_string())?,
                Vec::<u8>::new(),
            );
        }

        // 9. Virtual CLONE_NEWNS preserves boot_id and allows MS_BIND over /proc/kmsg & /proc/kallsyms.
        if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
            p.fail(format!("unshare(CLONE_NEWNS) failed: {}", p.last_errno()));
        } else {
            let boot_id_ns =
                fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|e| e.to_string())?;
            p.expect_eq("boot_id stable across CLONE_NEWNS", boot_id_ns, boot_id_1);

            for target in [c"/proc/kmsg", c"/proc/kallsyms"] {
                let rc = unsafe {
                    libc::mount(
                        c"/stubs/empty".as_ptr(),
                        target.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND as libc::c_ulong,
                        std::ptr::null(),
                    )
                };
                if rc != 0 {
                    p.fail(format!(
                        "MS_BIND over {:?} failed: {}",
                        target,
                        p.last_errno()
                    ));
                }
            }
            // Restore original view? Unmount both so step 10 tests the real virtual /proc/kmsg & /proc/kallsyms.
            let _ = unsafe { libc::umount2(c"/proc/kmsg".as_ptr(), 0) };
            let _ = unsafe { libc::umount2(c"/proc/kallsyms".as_ptr(), 0) };
        }

        // 10. Non-root DAC on /proc/kmsg (EACCES on read/open, O_PATH ok) vs /proc/{kallsyms,modules} (readable).
        p.expect_eq(
            "setreuid(1000, 1000)",
            unsafe { libc::setreuid(1000, 1000) },
            0,
        );
        expect_errno(
            &mut p,
            "non-root open(/proc/kmsg, O_RDONLY) -> EACCES",
            unsafe { libc::open(c"/proc/kmsg".as_ptr(), libc::O_RDONLY) },
            libc::EACCES,
        );
        expect_errno(
            &mut p,
            "non-root access(/proc/kmsg, R_OK) -> EACCES",
            unsafe { libc::access(c"/proc/kmsg".as_ptr(), libc::R_OK) },
            libc::EACCES,
        );
        let opath_fd =
            unsafe { libc::open(c"/proc/kmsg".as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if opath_fd < 0 {
            p.fail(format!(
                "non-root open(/proc/kmsg, O_PATH) failed: {}",
                p.last_errno()
            ));
        } else {
            unsafe { libc::close(opath_fd) };
        }
        for ro_stub in ["/proc/kallsyms", "/proc/modules"] {
            p.expect_eq(
                &format!("non-root read {ro_stub} empty"),
                fs::read(ro_stub).map_err(|e| e.to_string())?,
                Vec::<u8>::new(),
            );
        }
    })?;
    Ok(())
}
