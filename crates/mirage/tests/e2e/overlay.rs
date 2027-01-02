use std::{
    fs::{self, Permissions, create_dir, read_link, read_to_string, write},
    io,
    os::unix::{fs::symlink, prelude::*},
    path::Path,
};

use crate::{GAUNTLET_ENV, gauntlet_lib_test, gauntlet_test};
use gauntlet::{Result, *};
use mirage::AccessMode;
use rstest::rstest;
use rstest_reuse::apply;

#[apply(gauntlet_test)]
fn test_cow_workflow(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("read_only.txt"), "I am immutable")?;

        Ok(())
    });
    let work = gauntlet.overlay("/work");

    // 1. Create a new file in the virtual guest root
    gauntlet.run_sh("touch /work/created_in_guest.txt").ok();

    assert!(
        work.upper("created_in_guest.txt").exists(),
        "New file should persist in upper layer"
    );

    // 2. Modify an existing file from the read-only lower layer (triggers atomic copy-up)
    gauntlet
        .run_sh("echo 'modified content' > /work/read_only.txt")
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

    // 1. Delete a file that exists in the lower layer, verify it is gone from
    // the guest, a whiteout exists in upper, and original remains in lower.
    gauntlet
        .run_sh("rm /work/to_be_deleted.txt")
        .ok()
        .overlay("/work", |ov| {
            ov.has_whiteout("to_be_deleted.txt");
            ov.lower("to_be_deleted.txt").exists();
        });
    gauntlet.run_sh("! ls /work/to_be_deleted.txt").ok();

    Ok(())
}

#[apply(gauntlet_test)]
fn test_directory_ops(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));
    let work = gauntlet.overlay("/work");

    // 1. mkdir in guest
    gauntlet.run_sh("mkdir -p /work/new_dir/sub").ok();
    assert!(work.upper("new_dir/sub").exists());

    // 2. touch inside new dir
    gauntlet.run_sh("touch /work/new_dir/sub/file.txt").ok();
    assert!(work.upper("new_dir/sub/file.txt").exists());

    // 3. Verify nested stat
    gauntlet.run_sh("ls /work/new_dir/sub/file.txt").ok();

    Ok(())
}

#[apply(gauntlet_test)]
fn test_alpine_overlay_nesting(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_tmp_bind_mount("/work", None, |_| Ok(()))
        .run_sh("mkdir -p /work/mirage/jail && touch /work/mirage/jail/anchor && ls -la /work/mirage/jail/anchor")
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
        .run_sh("cat /work/link_to_target")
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
        .run_sh("cat /work/sh")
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
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |overlay| {
            write(overlay.lower("final.txt"), "end of the chain")?;
            symlink("final.txt", overlay.lower("link3"))?;
            symlink("link3", overlay.lower("link2"))?;
            symlink("link2", overlay.lower("link1"))?;
            Ok(())
        })
        .run_sh("cat /work/link1")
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

    gauntlet
        .run_sh("rm /work/link")
        .ok()
        .overlay("/work", |ov| {
            ov.has_whiteout("link");
        });

    gauntlet
        .run_sh("cat /work/target.txt")
        .ok()
        .stdout(|o| o.contains("I should survive"))
        .overlay("/work", |ov| {
            ov.lower("target.txt").exists();
            ov.upper("target.txt").missing();
        });

    Ok(())
}

/// readlink on a lower-layer symlink should return the raw target string.
#[apply(gauntlet_test)]
fn test_readlink_lower_symlink(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |overlay| {
            write(overlay.lower("target.txt"), "content")?;
            symlink("target.txt", overlay.lower("mylink"))?;
            Ok(())
        })
        .run_sh("readlink /work/mylink")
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
        .run_sh("readlink /work/broken_link")
        .ok()
        .stdout(|o| o.contains("does_not_exist"));

    gauntlet.run_sh("cat /work/broken_link").exit(1);
    gauntlet.run_sh("test -e /work/broken_link").exit(1);
    gauntlet.run_sh("test -L /work/broken_link").ok();

    Ok(())
}

/// Writing through a lower-layer symlink should copy up the TARGET, not the
/// symlink.
#[apply(gauntlet_test)]
fn test_write_through_lower_symlink_copies_up_target(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("data.txt"), "original")?;
        symlink("data.txt", overlay.lower("link_to_data"))?;
        Ok(())
    });

    gauntlet.run_sh("echo 'modified' > /work/link_to_data").ok();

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
        .run_sh("cat /work/link_to_data")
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
        .run_sh("ls /work/dir_link")
        .ok()
        .stdout(|o| o.contains("file.txt"));

    gauntlet
        .run_sh("cat /work/dir_link/file.txt")
        .ok()
        .stdout(|o| o.contains("inside dir"));

    gauntlet
        .run_sh("cd /work/dir_link && cat file.txt")
        .ok()
        .stdout(|o| o.contains("inside dir"));

    Ok(())
}

/// Test transparent fallback - paths outside mounts go to host.
/// For Alpine (where / is bind-mounted), we use a host passthrough directory.
#[apply(gauntlet_test)]
fn test_rmdir_transparent_fallback(#[case] gauntlet: Gauntlet) -> Result<()> {
    let (gauntlet, host_path) = gauntlet.with_tmp_identity_mount(AccessMode::ReadWrite);

    // Create a subdir
    let host_subdir = host_path.join("subdir");
    create_dir(&host_subdir)?;

    // rmdir on the subdir should succeed
    gauntlet
        .run_sh(format!("rmdir {}", host_path.join("subdir").display()))
        .ok();

    // Verify it was actually removed from host
    assert!(!host_subdir.exists());

    Ok(())
}

/// Verifies partial virtualization: rmdir on a path that spans multiple mounts.
/// The path /work/outer contains a nested mount /work/outer/inner.
/// rmdir on /work/outer/inner/subdir should be handled by the inner mount.
#[apply(gauntlet_test)]
fn test_rmdir_partial_virtualization(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Create a Gauntlet with a nested mount
    let gauntlet = gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .with_basic_tmp_overlay_mount("/work/outer/inner", |_| Ok(()));

    // Create a directory in the inner mount (fully virtualized)
    gauntlet.run_sh("mkdir -p /work/outer/inner/subdir").ok();

    // Create a file inside
    gauntlet
        .run_sh("touch /work/outer/inner/subdir/file.txt")
        .ok();

    // Remove the file (creates whiteout in inner mount's upper)
    gauntlet.run_sh("rm /work/outer/inner/subdir/file.txt").ok();

    // rmdir on the now-empty directory should succeed via virtual rmdir
    gauntlet.run_sh("rmdir /work/outer/inner/subdir").ok();

    // Verify the directory was actually removed from the inner mount's upper layer
    assert!(!gauntlet.upper("/work/outer/inner", "subdir").exists());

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
        .run_sh("rm /work/test_dir/file.txt && rmdir /work/test_dir")
        .ok()
        .overlay("/work", |ov| {
            ov.upper("test_dir").missing();
            ov.has_whiteout("test_dir");
        });

    Ok(())
}

/// Test unlink on transparent fallback (path outside mounts, needs identity
/// mount)
#[apply(gauntlet_test)]
fn test_unlink_transparent_fallback(#[case] gauntlet: Gauntlet) -> Result<()> {
    let (gauntlet, host_path) = gauntlet.with_tmp_identity_mount(AccessMode::ReadWrite);

    let host_file = host_path.join("file.txt");
    write(&host_file, "content")?;

    gauntlet.run_sh(format!("rm {}", host_file.display())).ok();

    assert!(!host_file.exists(), "File should be removed from host");

    Ok(())
}

/// Test unlink on fully virtualized path (creates whiteout when file exists in
/// lower)
#[apply(gauntlet_test)]
fn test_unlink_fully_virtualized(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("to_be_deleted.txt"), "Goodbye world")?;

        Ok(())
    });

    // The lower layer already has "to_be_deleted.txt" - this is key!
    // Unlinking a file from lower should create whiteout, not delete from lower

    // First verify we can read the file from lower
    gauntlet.run_sh("cat /work/to_be_deleted.txt").ok();

    // Unlink should create whiteout (hide lower file)
    gauntlet
        .run_sh("rm /work/to_be_deleted.txt")
        .ok()
        .overlay("/work", |ov| {
            ov.has_whiteout("to_be_deleted.txt");
            ov.lower("to_be_deleted.txt").exists();
        });

    // Verify file is now hidden from guest
    gauntlet.run_sh("cat /work/to_be_deleted.txt").exit(1);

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

    // Unlink from guest should create whiteout in INNER mount's upper (not main upper)
    gauntlet
        .run_sh("rm /work/outer/inner/lower_file.txt")
        .ok()
        .overlay("/work/outer/inner", |ov| {
            ov.has_whiteout("lower_file.txt");
            ov.upper(".wh.lower_file.txt").content("");
            ov.lower("lower_file.txt").content("lower content");
        });

    Ok(())
}

/// Test unlink where parent directory exists in lower but the file itself
/// doesn't. This should NOT create a whiteout because the file never existed in
/// lower. This mirrors the mkdir/rmdir cycle bug but for file deletion.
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
        .run_sh(format!("echo 'content' > {}", file_path))
        .ok();

    // Verify file exists in upper
    assert!(
        gauntlet
            .upper("/work", "parent_dir/upper_file.txt")
            .is_file(),
        "File should exist in upper after creation"
    );

    // Unlink the file
    gauntlet.run_sh(format!("rm {}", file_path)).ok();

    // Verify file is gone
    // CRITICAL: No whiteout should exist because the file never existed in lower
    let work_ov = gauntlet.overlay("/work");
    assert!(
        !work_ov.upper("parent_dir/upper_file.txt").exists(),
        "File should be removed after unlink"
    );
    assert!(
        !work_ov.has_whiteout("parent_dir/upper_file.txt"),
        "Whiteout should NOT exist (file never existed in lower)"
    );

    Ok(())
}

/// Test unlink with multiple lower layers - file exists in one lower layer.
/// Whiteout MUST be created because the file shadows something in a lower
/// layer.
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
    gauntlet
        .run_sh("rm /work/shadowed_file.txt")
        .ok()
        .overlay("/work", |ov| {
            ov.has_whiteout("shadowed_file.txt");
            ov.lower("shadowed_file.txt").content("from lower");
        });

    Ok(())
}

/// Test unlink with TWO lower layers where file exists only in the FIRST
/// (lowest) layer. This verifies that the fix checks ALL lower layers, not just
/// the last one.
#[apply(gauntlet_test)]
fn test_unlink_whiteout_checks_all_lower_layers(#[case] gauntlet: Gauntlet) -> Result<()> {
    use gauntlet::AutoTmpOverlayLayerSpec::{Lower, Upper};

    let gauntlet = gauntlet.with_tmp_overlay_mount("/work", &[Lower, Lower, Upper], |overlay| {
        // File only in the FIRST (lowest) lower layer, not the second
        write(overlay.lower("deep_file.txt"), "from deepest layer")?;
        Ok(())
    });

    // Create the same file in upper (shadowing both lowers)
    write(gauntlet.upper("/work", "deep_file.txt"), "from upper")?;

    // Unlink should create whiteout because file exists in lower1
    gauntlet
        .run_sh("rm /work/deep_file.txt")
        .ok()
        .overlay("/work", |ov| {
            ov.has_whiteout("deep_file.txt");
            ov.lower("deep_file.txt").content("from deepest layer");
        });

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
        .run_sh(format!("echo 'file content' > {}", file_path))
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
    gauntlet.run_sh("ls /work").ok().stdout(|o| {
        o.contains("visible.txt")
            .contains_none(&["will_be_whiteout.txt", ".wh."])
    });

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
    write(gauntlet.overlay("/work").opaque_path("opaque_dir"), "")?;
    // Add a file in the upper opaque directory
    write(
        gauntlet.upper("/work", "opaque_dir/upper_file.txt"),
        "upper",
    )?;

    // List directory from guest
    gauntlet
        .run_sh("ls /work/opaque_dir")
        .ok()
        .stdout(|o| o.contains("upper_file.txt").not_contains("lower_file.txt"));

    Ok(())
}

/// Test rename within upper layer - should NOT create whiteout for file that
/// never existed in lower.
#[apply(gauntlet_test)]
fn test_rename_no_whiteout_for_upper_only(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        // Create parent directory in lower
        create_dir(overlay.lower("parent"))?;
        Ok(())
    });

    // Create a file in parent via guest (triggers copy-up of parent to upper)
    gauntlet
        .run_sh("echo 'content' > /work/parent/file.txt")
        .ok();

    // Rename the file within upper
    gauntlet
        .run_sh("mv /work/parent/file.txt /work/parent/renamed.txt")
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
    let work_ov = gauntlet.overlay("/work");
    assert!(
        !work_ov.has_whiteout("parent/file.txt"),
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

    // Rename the file — verify result and whiteout on lower-shadowed entry
    gauntlet
        .run_sh("mv /work/file.txt /work/renamed.txt")
        .ok()
        .overlay("/work", |ov| {
            ov.upper("renamed.txt").is_file();
            ov.upper("file.txt").missing();
            ov.has_whiteout("file.txt");
            ov.lower("file.txt").content("lower content");
        });

    Ok(())
}

/// Test mkdir on transparent fallback (creates on host).
/// Only runs on host_passthru and host_bind variants because Alpine's /tmp
/// bind mount shadows identity mounts added inside /tmp.
#[apply(gauntlet_test)]
fn test_mkdir_transparent_fallback(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Create a host directory and bind-mount it for true host passthrough.
    // The bind lives at /hosttmp (a top-level synthetic mount) rather than at
    // the host path: the Alpine root jail is a read-only bind, so a shell
    // `mkdir -p` walking /data/... could not traverse its parents.
    let mut host_dir = None;
    let gauntlet = gauntlet.with_tmp_bind_mount("/hosttmp", AccessMode::ReadWrite, |path| {
        host_dir = Some(path.clone());
        Ok(())
    });
    let host_dir = host_dir.expect("host tmp bind dir");
    let target_mkdir_path = host_dir.join("a/b/c");

    // mkdir in the host path should create on host
    gauntlet.run_sh("mkdir -p /hosttmp/a/b/c").ok();

    // Verify created on host
    assert!(target_mkdir_path.is_dir(), "Directory should exist on host");

    Ok(())
}

/// Test mkdir on fully virtualized path (creates in upper)
#[apply(gauntlet_test)]
fn test_mkdir_fully_virtualized(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));

    // mkdir in virtualized space should create in upper
    gauntlet.run_sh("mkdir -p /work/virtual_dir/sub").ok();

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
    gauntlet.run_sh("mkdir -p /work/outer/inner/nested").ok();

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
fn test_chmod_on_lower_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("read_only.txt"), "I am immutable")?;

        Ok(())
    });

    gauntlet.run_sh("chmod 600 /work/read_only.txt").ok();

    assert_eq!(
        gauntlet.upper("/work", "read_only.txt").metadata()?.mode(),
        0o100600,
        "File should have been copied up with modified rights applied",
    );
    // Lower file mode should be preserved as-is (its value depends on
    // the platform's umask when the file was first created).
    let lower_orig = gauntlet.lower("/work", "read_only.txt").metadata()?.mode();
    assert_ne!(
        lower_orig, 0o100600,
        "Lower file must differ from the chmod'd upper file",
    );
    assert_eq!(
        gauntlet.lower("/work", "read_only.txt").metadata()?.mode(),
        lower_orig,
        "Lower file should not have modified rights applied",
    );

    Ok(())
}

#[apply(gauntlet_test)]
fn test_chmod_simple_identity(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/tmp", AccessMode::ReadWrite, |tmp_dir| {
        let test_file = tmp_dir.join("chmod_test.txt");
        write(&test_file, "test content")?;
        fs::set_permissions(&test_file, Permissions::from_mode(0o644))?;
        Ok(())
    });
    let host_tmp = gauntlet.bind("/tmp");

    // Verify initial permissions
    let test_file = host_tmp.join("chmod_test.txt");
    let mode_perm = |m: u32| m & 0o7777;
    assert_eq!(
        mode_perm(test_file.metadata()?.mode()),
        0o644,
        "File should start with mode 0644"
    );

    // Run chmod through mirage (no overlay, just bind mount)
    gauntlet.run_sh("chmod 600 /tmp/chmod_test.txt").ok();

    // Check mode directly on the host path
    let actual = mode_perm(test_file.metadata()?.mode());
    assert_eq!(
        actual, 0o600,
        "chmod should set mode to 0600 (got {:#o})",
        actual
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
    gauntlet.run_sh("rm /work/existing_dir/file.txt").ok();

    // Test rmdir on directory containing only a whiteout
    // Use rm -r which uses unlinkat with AT_REMOVEDIR
    gauntlet
        .run_sh("rm -r /work/existing_dir")
        .ok()
        .overlay("/work", |ov| {
            ov.upper("existing_dir/file.txt").missing();
            ov.upper("existing_dir").missing();
            ov.has_whiteout("existing_dir");
            ov.upper(".wh.existing_dir").content("");
        });

    Ok(())
}

#[apply(gauntlet_test)]
fn test_append_mode(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("read_only.txt"), "I am immutable")?;

        Ok(())
    });

    gauntlet
        .run_sh("echo ' - append' >> /work/read_only.txt")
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

    gauntlet
        .run_sh("rm /work/read_only.txt")
        .ok()
        .overlay("/work", |ov| {
            ov.has_whiteout("read_only.txt");
        });

    gauntlet
        .run_sh("echo -n 'resurrected' > /work/read_only.txt")
        .ok()
        .overlay("/work", |ov| {
            ov.no_whiteout("read_only.txt");
            ov.upper("read_only.txt").content("resurrected");
            ov.lower("read_only.txt").content("I am immutable");
        });

    Ok(())
}

#[apply(gauntlet_test)]
fn test_deep_nesting(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));

    gauntlet.run_sh("mkdir -p /work/a/b/c/d/e").ok();
    gauntlet.run_sh("touch /work/a/b/c/d/e/anchor").ok();
    gauntlet.run_sh("stat -c %n /work/a/b/c/d/e/anchor").ok();

    assert!(gauntlet.upper("/work", "a/b/c/d/e/anchor").is_file());

    Ok(())
}

#[apply(gauntlet_test)]
fn test_batch_operations(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));

    gauntlet
        .run_sh("for i in $(seq 1 20); do touch /work/file_$i.txt; done")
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
        .run_sh("for i in $(seq 1 10); do echo -n mutation_$i > /work/file_$i.txt; done")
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

/// Verifies that a symlink created in the overlay (upper layer) pointing to a
/// file that exists only in the lower layer resolves correctly through the VFS.
#[apply(gauntlet_test)]
fn test_symlink_overlay_to_lower(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("read_only.txt"), "I am immutable")?;

        Ok(())
    });

    gauntlet.run_sh("ln -s /work/read_only.txt /work/link").ok();
    gauntlet.run_sh("grep immutable /work/link").ok();

    let target = read_link(gauntlet.upper("/work", "link"))?;
    assert_eq!(&*target.to_string_lossy(), "/work/read_only.txt");

    Ok(())
}

#[apply(gauntlet_test)]
fn test_rename_between_upper_dirs(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));

    gauntlet.run_sh("mkdir /work/dir1 /work/dir2").ok();
    gauntlet.run_sh("touch /work/dir1/item").ok();
    gauntlet
        .run_sh("mv /work/dir1/item /work/dir2/item_moved")
        .ok();

    assert!(!gauntlet.upper("/work", "dir1/item").exists());
    assert!(gauntlet.upper("/work", "dir1").is_dir());
    assert!(gauntlet.upper("/work", "dir2/item_moved").is_file());

    Ok(())
}

#[apply(gauntlet_test)]
fn test_rmdir_logical_empty(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Pre-seed the lower layer with a directory and file so that `rm`
    // creates a whiteout in upper rather than physically deleting the file.
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |work| {
        create_dir(work.lower("logical_empty"))?;
        write(work.lower("logical_empty/victim"), "i exist in lower")?;
        Ok(())
    });

    // 1. Delete the file from the overlay (creates a whiteout in upper)
    gauntlet.run_sh("rm /work/logical_empty/victim").ok();

    // 2. rmdir the parent. The lower layer still has the physical file, but the overlay is
    //    logically empty because of the whiteout.
    gauntlet.run_sh("rmdir /work/logical_empty").ok();

    // 3. Verify the directory is gone from the guest view
    assert!(!gauntlet.upper("/work", "logical_empty").exists());

    Ok(())
}

/// Verifies that rmdir correctly fails on directories containing real files.
/// This tests that we don't falsely claim success when virtual rmdir can't
/// help. Covers the error propagation path: when rmdir_virtual can't clean the
/// directory, the original ENOTEMPTY should propagate to the caller.
#[apply(gauntlet_test)]
fn test_rmdir_fails_on_truly_nonempty(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));

    // Create a directory with real files (not whiteouts)
    gauntlet.run_sh("mkdir /work/real_dir").ok();
    gauntlet.run_sh("touch /work/real_dir/real_file.txt").ok();

    // Try to rmdir without deleting the file first - should fail with ENOTEMPTY
    gauntlet.run_sh("rmdir /work/real_dir").exit(1);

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
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |work| {
        create_dir(work.lower("lower_only_dir"))?;
        write(work.lower("lower_only_dir/file.txt"), "lower content")?;
        Ok(())
    });

    gauntlet
        .run_sh("rm /work/lower_only_dir/file.txt && rmdir /work/lower_only_dir")
        .ok();

    // The directory should no longer exist in the guest view
    assert!(!gauntlet.upper("/work", "lower_only_dir").exists());

    Ok(())
}

/// Test mkdir/rmdir cycle with opaque markers.
/// This isolates the behavior observed in the stress test where:
/// 1. Parent directory exists in LOWER layer
/// 2. mkdir in guest should trigger copy-up of parent to UPPER
/// 3. Then mkdir lock inside the parent in UPPER should succeed
/// 4. rmdir on lock should succeed and NOT leave a whiteout for lock (because lock doesn't exist in
///    lower, so doesn't need whiteout)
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
        gauntlet.run_sh(format!("mkdir {}", lock_dir)).ok();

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
            .run_sh(format!("echo '{}' > {}", expected_content, owner_file))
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
        gauntlet
            .run_sh(format!("rm {}", owner_file))
            .ok()
            .overlay("/work", |ov| {
                ov.upper("test_cycle_parent/test_lock/owner").missing();
                ov.no_whiteout("test_cycle_parent/test_lock/owner");
            });

        // rmdir should succeed
        gauntlet
            .run_sh(format!("rmdir {}", lock_dir))
            .ok()
            .overlay("/work", |ov| {
                ov.upper("test_cycle_parent/test_lock").missing();
            });
    }

    // 6. CRITICAL: There should be NO whiteout for the lock directory
    // because lock never existed in lower layer, so no need to whiteout
    assert!(
        !gauntlet
            .overlay("/work")
            .has_whiteout("test_cycle_parent/test_lock"),
        "Whiteout for lock directory should NOT exist (lock never existed in lower)"
    );

    Ok(())
}

#[apply(gauntlet_test)]
fn test_copy_up_preserves_metadata(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("read_only.txt"), "I am immutable")?;
        Ok(())
    });

    // Trigger copy-up and change permissions via chmod.
    gauntlet.run_sh("chmod 600 /work/read_only.txt").ok();

    assert!(
        gauntlet.upper("/work", "read_only.txt").exists(),
        "File should be copied-up"
    );
    assert_eq!(
        gauntlet.upper("/work", "read_only.txt").metadata()?.mode(),
        0o100600,
        "File should have been copied up with modified rights applied"
    );
    // Lower file mode should be preserved as-is (its value depends on
    // the platform's umask when the file was first created).
    let lower_orig = gauntlet.lower("/work", "read_only.txt").metadata()?.mode();
    assert_ne!(
        lower_orig, 0o100600,
        "Lower file must differ from the chmod'd upper file",
    );
    assert_eq!(
        gauntlet.lower("/work", "read_only.txt").metadata()?.mode(),
        lower_orig,
        "Lower file should not have modified rights applied"
    );

    Ok(())
}

#[apply(gauntlet_test)]
fn test_copy_up_preserves_timestamps(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("timestamps.txt"), "content")?;
        Ok(())
    });

    // Record lower file mtime before copy-up
    let lower = gauntlet.lower("/work", "timestamps.txt");
    let lower_mtime = lower.metadata()?.modified()?;

    // Trigger copy-up via chmod (which does NOT modify timestamps unlike touch)
    gauntlet.run_sh("chmod a+r /work/timestamps.txt").ok();

    let upper = gauntlet.upper("/work", "timestamps.txt");
    assert!(upper.exists(), "Upper file should exist after copy-up");

    // BUG: fs::copy in CopyUp handler does not preserve file timestamps.
    // The upper file gets the current time instead of the lower file's mtime.
    let upper_mtime = upper.metadata()?.modified()?;
    assert_eq!(
        upper_mtime, lower_mtime,
        "Copy-up should preserve file timestamps (upper={:?}, lower={:?})",
        upper_mtime, lower_mtime,
    );

    Ok(())
}

/// Two-generation snapshot: guest A writes/deletes/opaques against [L0,
/// upperA]; guest B runs against [L0, upperA-as-lower, upperB] and must see A's
/// session exactly (whiteouts suppress L0, copy-ups win, new files visible,
/// opaque dir hides L0 content) while its own mutations land in upperB without
/// touching the frozen layer.
#[apply(gauntlet_test)]
fn test_snapshot_two_generations(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet_a = gauntlet.with_mount(
        MountSpec::overlay("/work")
            .lower(
                FsTree::new()
                    .file("base.txt", "l0-base")
                    .file("gone.txt", "l0-gone")
                    .file("untouched.txt", "l0-untouched")
                    .file("opaque/hidden.txt", "l0-hidden"),
            )
            .upper_empty(),
    );
    let frozen = gauntlet_a.overlay("/work").upper("");

    // ── Guest A's session ──
    gauntlet_a
        .run_sh(
            "echo a-base > /work/base.txt && touch /work/new.txt \
             && rm /work/gone.txt && rm /work/opaque/hidden.txt",
        )
        .ok();
    gauntlet_a
        .run_sh("cat /work/base.txt")
        .ok()
        .stdout(|o| o.contains("a-base"));
    gauntlet_a.run_sh("test ! -e /work/gone.txt").ok();

    // ── Guest B: [L0, upperA-as-frozen-lower, upperB] ──
    let gauntlet_b = gauntlet_a.snapshot_overlay("/work");

    // B sees A's session exactly:
    gauntlet_b
        .run_sh("cat /work/base.txt")
        .ok()
        .stdout(|o| o.contains("a-base"));
    gauntlet_b.run_sh("test -e /work/new.txt").ok();
    gauntlet_b.run_sh("test ! -e /work/gone.txt").ok(); // A's whiteout suppresses L0
    gauntlet_b.run_sh("test ! -e /work/opaque/hidden.txt").ok(); // A's delete suppresses L0
    gauntlet_b.run_sh("test -e /work/untouched.txt").ok(); // untouched L0 survives

    // ── B's session: mutations must land in upperB ──
    gauntlet_b.run_sh("echo b-base > /work/base.txt").ok(); // copy-up to upperB
    gauntlet_b.run_sh("rm /work/new.txt").ok(); // whiteout in B masks A's layer
    gauntlet_b.run_sh("touch /work/gone.txt").ok(); // resurrection in B

    gauntlet_b
        .run_sh("cat /work/base.txt")
        .ok()
        .stdout(|o| o.contains("b-base"));
    gauntlet_b.run_sh("test ! -e /work/new.txt").ok();
    gauntlet_b.run_sh("test -e /work/gone.txt").ok();

    // ── The frozen layer is untouched by B's session ──
    // A's whiteout survives (B's `touch` resurrected in B's own upper, not by
    // deleting the frozen marker).
    assert!(
        gauntlet_a.overlay("/work").has_whiteout("gone.txt"),
        "frozen whiteout must survive B"
    );
    // A's copy-up keeps its content (B's `echo b-base` copied up to upperB).
    assert_eq!(
        read_to_string(frozen.join("base.txt"))?,
        "a-base\n",
        "frozen copy-up must be untouched by B"
    );
    // A's new.txt survives B's `rm` (B's delete created a whiteout in upperB).
    assert!(
        frozen.join("new.txt").is_file(),
        "A's new.txt must survive in the frozen layer"
    );
    // B's resurrection created gone.txt in upperB — never in the frozen layer.
    assert!(
        !frozen.join("gone.txt").exists(),
        "B's resurrection must not mutate the frozen layer"
    );
    Ok(())
}

/// Three-generation snapshot: [L0, gen1, gen2, upper] — gen2's whiteout
/// suppresses gen1's file, gen1 content survives, gen2's wins.
#[apply(gauntlet_test)]
fn test_snapshot_three_generations(#[case] gauntlet: Gauntlet) -> Result<()> {
    let g1 = gauntlet.with_mount(
        MountSpec::overlay("/work")
            .lower(
                FsTree::new()
                    .file("base.txt", "l0")
                    .file("killed-in-gen2.txt", "l0"),
            )
            .upper_empty(),
    );
    // gen1: modify base, create gen1-only, kill killed-in-gen2.
    g1.run_sh(
        "echo gen1 > /work/base.txt && touch /work/gen1-only.txt && rm /work/killed-in-gen2.txt",
    )
    .ok();

    let g2 = g1.snapshot_overlay("/work");
    // gen2: create gen2-only.
    g2.run_sh("touch /work/gen2-only.txt").ok();

    // gen3: [L0, gen1, gen2, upper3]
    let g3 = g2.snapshot_overlay("/work");

    // gen3 sees: gen1's base, gen1-only, gen2-only, killed-in-gen2 gone.
    g3.run_sh("cat /work/base.txt")
        .ok()
        .stdout(|o| o.contains("gen1"));
    g3.run_sh("test -e /work/gen1-only.txt").ok();
    g3.run_sh("test -e /work/gen2-only.txt").ok();
    g3.run_sh("test ! -e /work/killed-in-gen2.txt").ok();
    Ok(())
}

/// Snapshot with an opaque directory: A replaces a lower dir wholesale
/// (rm + recreate → opaque marker); B must not see the lower dir's original
/// content, only A's replacement, and B's additions land above it.
#[apply(gauntlet_test)]
fn test_snapshot_opaque_dir(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet_a = gauntlet.with_mount(
        MountSpec::overlay("/work")
            .lower(FsTree::new().file("dir/hidden.txt", "l0-hidden"))
            .upper_empty(),
    );
    // A adds a file to the lower dir (copy-up into A's upper, which becomes
    // the frozen layer), then the dir is made opaque — the same marker a
    // delete-and-recreate would leave, seeded host-side like the existing
    // opaque-dir e2e tests.
    gauntlet_a.run_sh("touch /work/dir/visible.txt").ok();
    let opq = gauntlet_a.overlay("/work").opaque_path("dir");
    write(&opq, "")?;
    assert!(
        gauntlet_a.overlay("/work").is_opaque("dir"),
        "the opaque marker must sit in A's upper (the future frozen layer)"
    );

    let gauntlet_b = gauntlet_a.snapshot_overlay("/work");

    // B sees only A's replacement — the lower dir's original content is hidden.
    gauntlet_b.run_sh("test -e /work/dir/visible.txt").ok();
    gauntlet_b.run_sh("test ! -e /work/dir/hidden.txt").ok();

    // B adds to the opaque dir — visible on top.
    gauntlet_b.run_sh("touch /work/dir/b-added.txt").ok();
    gauntlet_b.run_sh("test -e /work/dir/b-added.txt").ok();
    gauntlet_b.run_sh("test ! -e /work/dir/hidden.txt").ok();
    Ok(())
}

/// A snapshot with BOTH a whiteout and a copy-up in the frozen layer,
/// verified via readdir (ls) rather than individual paths.
#[apply(gauntlet_test)]
fn test_snapshot_readdir_merged(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet_a = gauntlet.with_mount(
        MountSpec::overlay("/work")
            .lower(
                FsTree::new()
                    .file("l0-only.txt", "l0")
                    .file("gone.txt", "l0"),
            )
            .upper_empty(),
    );
    gauntlet_a
        .run_sh("rm /work/gone.txt && touch /work/a-only.txt")
        .ok();

    let gauntlet_b = gauntlet_a.snapshot_overlay("/work");

    gauntlet_b.run_sh("ls /work").ok().stdout(|o| {
        o.contains_all(&["l0-only.txt", "a-only.txt"])
            .not_contains("gone.txt")
    });
    gauntlet_b.run_sh("test ! -e /work/gone.txt").ok();
    Ok(())
}

/// Overlay whiteout resurrection semantics: non-creating writes on whiteouted
/// names return `ENOENT` without resurrecting, while `O_CREAT|O_EXCL`, `mkdir`,
/// `symlink`, `link`, `mknod`, and frozen-layer `mkdir` resurrect cleanly with
/// opaque directory markers.
#[apply(gauntlet_lib_test)]
fn test_overlay_whiteout_resurrection_and_non_creating_writes(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    let gauntlet = gauntlet
        .with_mount(
            MountSpec::overlay("/ovl_s11a")
                .lower(
                    FsTree::new()
                        .file("gone.txt", "lower_gone")
                        .file("gone_sym", "lower_sym")
                        .file("gone_link", "lower_link")
                        .file("gone_fifo", "lower_fifo")
                        .file("gone_dir/old_secret.txt", "secret"),
                )
                .upper_empty(),
        )
        .with_mount(
            MountSpec::overlay("/ovl_s11f")
                .lower(FsTree::new().file("fdir/secret.txt", "frozen_secret"))
                .lower(FsTree::new().whiteout("fdir"))
                .upper_empty(),
        );

    let lo_root = gauntlet.overlay("/ovl_s11a").lower("");
    let allow_link = caps::allows_hard_link(&lo_root);
    let allow_fifo = caps::allows_mkfifo(&lo_root);
    gauntlet_probe!(
        &gauntlet,
        (allow_link, allow_fifo),
        |probe, args: (bool, bool)| {
            let (allow_link, allow_fifo) = args;

            // Delete lower entries to create upper whiteouts.
            for p in [
                "/ovl_s11a/gone.txt",
                "/ovl_s11a/gone_sym",
                "/ovl_s11a/gone_link",
                "/ovl_s11a/gone_fifo",
                "/ovl_s11a/gone_dir/old_secret.txt",
            ] {
                if let Err(e) = fs::remove_file(p) {
                    return Err(format!("remove_file({p}) failed: {e}"));
                }
            }
            if let Err(e) = fs::remove_dir("/ovl_s11a/gone_dir") {
                return Err(format!("remove_dir(gone_dir) failed: {e}"));
            }

            // 1. Non-creating writes on whiteouted file MUST return ENOENT and NOT resurrect.
            let fd = unsafe { libc::open(c"/ovl_s11a/gone.txt".as_ptr(), libc::O_WRONLY) };
            if fd >= 0 || probe.last_errno() != libc::ENOENT {
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                }
                probe.fail(format!(
                    "open(whiteout, O_WRONLY): expected (-1, ENOENT), got ({fd}, {})",
                    probe.last_errno()
                ));
            }
            if unsafe { libc::chmod(c"/ovl_s11a/gone.txt".as_ptr(), 0o600) } != -1
                || probe.last_errno() != libc::ENOENT
            {
                probe.fail(format!(
                    "chmod(whiteout): expected ENOENT, got {}",
                    probe.last_errno()
                ));
            }
            if unsafe { libc::truncate(c"/ovl_s11a/gone.txt".as_ptr(), 0) } != -1
                || probe.last_errno() != libc::ENOENT
            {
                probe.fail(format!(
                    "truncate(whiteout): expected ENOENT, got {}",
                    probe.last_errno()
                ));
            }
            if std::path::Path::new("/ovl_s11a/gone.txt").exists() {
                probe.fail("non-creating write resurrected /ovl_s11a/gone.txt");
            }

            // 2. O_CREAT | O_EXCL on whiteouted file MUST succeed.
            let fd = unsafe {
                libc::open(
                    c"/ovl_s11a/gone.txt".as_ptr(),
                    libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
                    0o644,
                )
            };
            if fd < 0 {
                probe.fail(format!(
                    "open(whiteout, O_CREAT|O_EXCL): expected ok, got err={}",
                    probe.last_errno()
                ));
            } else {
                let msg = b"resurrected";
                unsafe {
                    libc::write(fd, msg.as_ptr().cast(), msg.len());
                    libc::close(fd);
                }
                match fs::read_to_string("/ovl_s11a/gone.txt") {
                    Ok(s) if s == "resurrected" => {}
                    other => probe.fail(format!("read resurrected file: {other:?}")),
                }
            }

            // 3. mkdir on whiteouted dir MUST succeed and stay opaque (old lower file hidden).
            if unsafe { libc::mkdir(c"/ovl_s11a/gone_dir".as_ptr(), 0o755) } != 0 {
                probe.fail(format!(
                    "mkdir(whiteouted gone_dir) failed: {}",
                    probe.last_errno()
                ));
            } else {
                if std::path::Path::new("/ovl_s11a/gone_dir/old_secret.txt").exists() {
                    probe.fail("mkdir resurrection leaked lower old_secret.txt");
                }
                let entries: Vec<_> = fs::read_dir("/ovl_s11a/gone_dir")
                    .map(|rd| rd.flatten().collect())
                    .unwrap_or_default();
                if !entries.is_empty() {
                    probe.fail(format!(
                        "resurrected gone_dir not empty: {:?}",
                        entries.iter().map(|e| e.file_name()).collect::<Vec<_>>()
                    ));
                }
            }

            // 4. symlink, link, mkfifo on whiteouted names MUST succeed.
            if let Err(e) = std::os::unix::fs::symlink("gone.txt", "/ovl_s11a/gone_sym") {
                probe.fail(format!("symlink(whiteout) failed: {e}"));
            }
            if allow_link && let Err(e) = fs::hard_link("/ovl_s11a/gone.txt", "/ovl_s11a/gone_link")
            {
                probe.fail(format!("link(whiteout) failed: {e}"));
            }
            if allow_fifo && unsafe { libc::mkfifo(c"/ovl_s11a/gone_fifo".as_ptr(), 0o644) } != 0 {
                probe.fail(format!("mkfifo(whiteout) failed: {}", probe.last_errno()));
            }

            // 5. Frozen-layer whiteout resurrection via mkdir MUST create opaque dir.
            if unsafe { libc::mkdir(c"/ovl_s11f/fdir".as_ptr(), 0o755) } != 0 {
                probe.fail(format!(
                    "mkdir(frozen-whiteouted fdir) failed: {}",
                    probe.last_errno()
                ));
            } else {
                if std::path::Path::new("/ovl_s11f/fdir/secret.txt").exists() {
                    probe.fail("frozen-layer mkdir resurrection leaked l0 secret.txt");
                }
                let entries: Vec<_> = fs::read_dir("/ovl_s11f/fdir")
                    .map(|rd| rd.flatten().collect())
                    .unwrap_or_default();
                if !entries.is_empty() {
                    probe.fail(format!(
                        "frozen resurrected fdir not empty: {:?}",
                        entries.iter().map(|e| e.file_name()).collect::<Vec<_>>()
                    ));
                }
            }
        }
    )?;
    Ok(())
}

/// Overlay `unlink`/`rmdir` fidelity: file-vs-dir validation before whiteout,
/// merged-dir `ENOTEMPTY` without deleting inner whiteouts, `Links::Stop` in
/// `rmdir_virtual`, deep lower-only `unlink`, RO overlay `EROFS`, and lower
/// dangling symlink whiteout.
#[apply(gauntlet_lib_test)]
fn test_overlay_unlink_rmdir_type_emptiness_deep_ro_and_dangling_symlink(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    let gauntlet = gauntlet
        .with_mount(
            MountSpec::overlay("/ovl_s11b")
                .lower(
                    FsTree::new()
                        .empty_dir("lower_dir")
                        .empty_dir("merged_dir")
                        .empty_dir("empty_dir")
                        .file("lower_file", "lf")
                        .file("lower_dir/inside.txt", "in")
                        .file("merged_dir/m.txt", "m")
                        .file("partial_dir/a.txt", "a")
                        .file("partial_dir/b.txt", "b")
                        .file("deep/a/b/c/leaf.txt", "leaf")
                        .symlink("sym_to_empty", "empty_dir")
                        .symlink("dangling_sym", "/nonexistent_target_s11"),
                )
                .upper(FsTree::new().empty_dir("merged_dir")),
        )
        .with_mount(MountSpec::overlay("/ro_ovl_s11").lower(FsTree::new().file("ro.txt", "ro")));

    gauntlet_probe!(&gauntlet, |probe| {
        // 1. unlink on lower_dir and merged_dir -> EISDIR, neither hidden!
        for d in ["/ovl_s11b/lower_dir", "/ovl_s11b/merged_dir"] {
            let c = std::ffi::CString::new(d).unwrap();
            if unsafe { libc::unlink(c.as_ptr()) } != -1 || probe.last_errno() != libc::EISDIR {
                probe.fail(format!(
                    "unlink({d}): expected (-1, EISDIR), got err={}",
                    probe.last_errno()
                ));
            }
            if !std::path::Path::new(d).is_dir() {
                probe.fail(format!("unlink({d}) hid/removed directory!"));
            }
        }

        // 2. rmdir on lower_file and symlink-to-dir -> ENOTDIR, targets intact!
        if unsafe { libc::rmdir(c"/ovl_s11b/lower_file".as_ptr()) } != -1
            || probe.last_errno() != libc::ENOTDIR
        {
            probe.fail(format!(
                "rmdir(lower_file): expected ENOTDIR, got {}",
                probe.last_errno()
            ));
        }
        if !std::path::Path::new("/ovl_s11b/lower_file").exists() {
            probe.fail("rmdir(lower_file) deleted lower_file!");
        }
        if unsafe { libc::rmdir(c"/ovl_s11b/sym_to_empty".as_ptr()) } != -1
            || probe.last_errno() != libc::ENOTDIR
        {
            probe.fail(format!(
                "rmdir(sym_to_empty): expected ENOTDIR, got {}",
                probe.last_errno()
            ));
        }
        if !std::path::Path::new("/ovl_s11b/empty_dir").is_dir() {
            probe.fail("rmdir(sym_to_empty) followed symlink and deleted empty_dir!");
        }

        // 3. rmdir on non-empty lower_dir -> ENOTEMPTY
        if unsafe { libc::rmdir(c"/ovl_s11b/lower_dir".as_ptr()) } != -1
            || probe.last_errno() != libc::ENOTEMPTY
        {
            probe.fail(format!(
                "rmdir(lower_dir): expected ENOTEMPTY, got {}",
                probe.last_errno()
            ));
        }
        if !std::path::Path::new("/ovl_s11b/lower_dir/inside.txt").exists() {
            probe.fail("rmdir(lower_dir) wiped non-empty lower_dir!");
        }

        // 4. Failed rmdir on partial_dir must NOT resurrect previously deleted a.txt!
        fs::remove_file("/ovl_s11b/partial_dir/a.txt").map_err(|e| format!("remove a.txt: {e}"))?;
        if unsafe { libc::rmdir(c"/ovl_s11b/partial_dir".as_ptr()) } != -1
            || probe.last_errno() != libc::ENOTEMPTY
        {
            probe.fail(format!(
                "rmdir(partial_dir): expected ENOTEMPTY, got {}",
                probe.last_errno()
            ));
        }
        if std::path::Path::new("/ovl_s11b/partial_dir/a.txt").exists() {
            probe.fail("failed rmdir(partial_dir) resurrected deleted a.txt!");
        }

        // 5. Deep lower-only unlink creates missing upper parent chain.
        if let Err(e) = fs::remove_file("/ovl_s11b/deep/a/b/c/leaf.txt") {
            probe.fail(format!("deep lower-only unlink failed: {e}"));
        } else if std::path::Path::new("/ovl_s11b/deep/a/b/c/leaf.txt").exists() {
            probe.fail("deep lower-only leaf.txt still visible after unlink");
        }

        // 6. RO overlay unlink returns EROFS (not EACCES).
        if unsafe { libc::unlink(c"/ro_ovl_s11/ro.txt".as_ptr()) } != -1
            || probe.last_errno() != libc::EROFS
        {
            probe.fail(format!(
                "unlink(/ro_ovl_s11/ro.txt): expected EROFS, got {}",
                probe.last_errno()
            ));
        }

        // 7. Upper entry shadowing lower dangling symlink -> unlink must whiteout it.
        fs::remove_file("/ovl_s11b/dangling_sym").map_err(|e| format!("rm dsym 1: {e}"))?;
        fs::write("/ovl_s11b/dangling_sym", "upper_reg").map_err(|e| format!("write dsym: {e}"))?;
        fs::remove_file("/ovl_s11b/dangling_sym").map_err(|e| format!("rm dsym 2: {e}"))?;
        if fs::symlink_metadata("/ovl_s11b/dangling_sym").is_ok() {
            probe.fail("unlinking upper entry resurrected lower dangling symlink!");
        }
    })?;
    Ok(())
}

/// Overlay `NAME_MAX` (255-byte) filename support across copy-up, unlink,
/// readdir, and resurrection, plus literal `.wh.*` and `.mirage_*` guest
/// filenames without metadata collision.
#[apply(gauntlet_lib_test)]
fn test_overlay_name_max_255_and_literal_wh_mirage_filenames(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    let long_name = "a".repeat(255);
    let gauntlet = gauntlet.with_mount(
        MountSpec::overlay("/ovl_s11c")
            .lower(
                FsTree::new()
                    .file(&long_name, "lower_255")
                    .file("foo", "real_foo")
                    .file("keep_me", "still_visible"),
            )
            .upper_empty(),
    );

    gauntlet_probe!(&gauntlet, |probe| {
        let long_name = "a".repeat(255);
        let long_path = format!("/ovl_s11c/{long_name}");

        // 1. Copy-up + write + read on 255-byte filename
        if let Err(e) = fs::write(&long_path, "upper_255") {
            probe.fail(format!("write 255B file failed: {e}"));
        } else if fs::read_to_string(&long_path).ok().as_deref() != Some("upper_255") {
            probe.fail("read back 255B file mismatch");
        }

        // 2. Unlink 255-byte file (hashed whiteout), verify hidden in stat & readdir
        if let Err(e) = fs::remove_file(&long_path) {
            probe.fail(format!("remove_file 255B failed: {e}"));
        } else {
            if std::path::Path::new(&long_path).exists() {
                probe.fail("255B file still exists after unlink");
            }
            let names: std::collections::HashSet<String> = fs::read_dir("/ovl_s11c")
                .map(|rd| {
                    rd.flatten()
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            if names.contains(&long_name) {
                probe.fail("255B file still visible in readdir after unlink");
            }
            if names.iter().any(|n| n.starts_with(".wh.")) {
                probe.fail(format!("whiteout leaked into readdir: {names:?}"));
            }
            // Resurrect 255-byte file via O_CREAT|O_EXCL
            let c_long = std::ffi::CString::new(long_path.as_str()).unwrap();
            let fd = unsafe {
                libc::open(
                    c_long.as_ptr(),
                    libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
                    0o644,
                )
            };
            if fd < 0 {
                probe.fail(format!(
                    "resurrect 255B O_CREAT|O_EXCL failed: {}",
                    io::Error::last_os_error()
                ));
            } else {
                unsafe { libc::close(fd) };
            }
        }

        // 3. Literal `.wh.foo`, `.wh..wh..opq`, and `.mirage_staging.x` guest files
        for (fname, content) in [
            (".wh.foo", "lit_wh_foo"),
            (".wh..wh..opq", "lit_opq"),
            (".mirage_staging.x", "lit_mirage"),
        ] {
            let p = format!("/ovl_s11c/{fname}");
            if let Err(e) = fs::write(&p, content) {
                probe.fail(format!("write({p}) failed: {e}"));
                continue;
            }
            match fs::read_to_string(&p) {
                Ok(s) if s == content => {}
                other => probe.fail(format!("read({p}): expected {content}, got {other:?}")),
            }
        }
        // Real lower `foo` and `keep_me` must NOT be hidden by literal `.wh.foo` / `.wh..wh..opq`!
        if fs::read_to_string("/ovl_s11c/foo").ok().as_deref() != Some("real_foo") {
            probe.fail("literal .wh.foo hid lower file /ovl_s11c/foo!");
        }
        if fs::read_to_string("/ovl_s11c/keep_me").ok().as_deref() != Some("still_visible") {
            probe.fail("literal .wh..wh..opq made /ovl_s11c opaque!");
        }
        let names: std::collections::HashSet<String> = fs::read_dir("/ovl_s11c")
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        for expected in [
            ".wh.foo",
            ".wh..wh..opq",
            ".mirage_staging.x",
            "foo",
            "keep_me",
        ] {
            if !names.contains(expected) {
                probe.fail(format!("readdir missing {expected}: {names:?}"));
            }
        }
        if let Err(e) = fs::remove_file("/ovl_s11c/.wh.foo") {
            probe.fail(format!("remove_file(.wh.foo) failed: {e}"));
        } else if std::path::Path::new("/ovl_s11c/.wh.foo").exists() {
            probe.fail(".wh.foo still exists after unlink");
        }
    })?;
    Ok(())
}

/// `rename` / `renameat2` pre-mutation validation (self-rename, missing source,
/// cross-mount `EXDEV`, RO `EROFS`, file-vs-dir `EISDIR`/`ENOTDIR`, non-empty
/// target `ENOTEMPTY`, ancestor cycle `EINVAL`) and `renameat2` flags
/// (`RENAME_NOREPLACE`, `RENAME_EXCHANGE`, `RENAME_WHITEOUT`/invalid `EINVAL`).
#[apply(gauntlet_lib_test)]
fn test_rename_validation_self_missing_exdev_types_cycles_and_renameat2_flags(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    let gauntlet = gauntlet
        .with_mount(
            MountSpec::overlay("/ovl_s12a")
                .lower(
                    FsTree::new()
                        .empty_dir("src_dir")
                        .empty_dir("empty_dir")
                        .file("a.txt", "a_data")
                        .file("keep.txt", "keep_data")
                        .file("nonempty_dir/child.txt", "nonempty")
                        .file("exch_file.txt", "exch_f_data")
                        .file("exch_dir/inside.txt", "exch_d_data")
                        .symlink("sym_to_dir", "empty_dir"),
                )
                .upper_empty(),
        )
        .with_mount(MountSpec::bind("/other_s12").rw())
        .with_mount(
            MountSpec::bind("/ro_s12")
                .ro()
                .tree(FsTree::new().file("ro.txt", "ro_data")),
        );
    let lo = gauntlet.overlay("/ovl_s12a").lower("");

    gauntlet_probe!(&gauntlet, |probe| {
        const RENAME_NOREPLACE: u32 = 1;
        const RENAME_EXCHANGE: u32 = 2;
        const RENAME_WHITEOUT: u32 = 4;

        let r2 = |a: &std::ffi::CStr, b: &std::ffi::CStr, flags: u32| -> (i64, i32) {
            match unsafe { sys::renameat2(libc::AT_FDCWD, a, libc::AT_FDCWD, b, flags) } {
                Ok(rc) => (rc, 0),
                Err(e) => (-1, e as i32),
            }
        };

        // 1. Self-rename is a no-op; file must stay intact.
        let (rc, err) = r2(c"/ovl_s12a/a.txt", c"/ovl_s12a/a.txt", 0);
        if rc != 0 || fs::read_to_string("/ovl_s12a/a.txt").ok().as_deref() != Some("a_data") {
            probe.fail(format!(
                "self-rename failed or damaged a.txt: rc={rc} err={err}"
            ));
        }

        // 2. Missing source -> ENOENT, existing target untouched!
        let (rc, err) = r2(c"/ovl_s12a/missing", c"/ovl_s12a/keep.txt", 0);
        if rc != -1 || err != libc::ENOENT {
            probe.fail(format!("missing src: expected ENOENT, got ({rc}, {err})"));
        }
        if fs::read_to_string("/ovl_s12a/keep.txt").ok().as_deref() != Some("keep_data") {
            probe.fail("missing src rename destroyed keep.txt!");
        }

        // 3. Cross-mount rename -> EXDEV, source untouched!
        let (rc, err) = r2(c"/ovl_s12a/a.txt", c"/other_s12/a.txt", 0);
        if rc != -1 || err != libc::EXDEV {
            probe.fail(format!(
                "cross-mount rename: expected EXDEV, got ({rc}, {err})"
            ));
        }
        if fs::read_to_string("/ovl_s12a/a.txt").ok().as_deref() != Some("a_data") {
            probe.fail("failed cross-mount rename damaged a.txt!");
        }

        // 4. RO mount rename -> EROFS.
        let (rc, err) = r2(c"/ro_s12/ro.txt", c"/ro_s12/ro2.txt", 0);
        if rc != -1 || err != libc::EROFS {
            probe.fail(format!("ro rename: expected EROFS, got ({rc}, {err})"));
        }

        // 5. File over dir -> EISDIR; dir over file -> ENOTDIR; dir over symlink -> ENOTDIR.
        let (rc, err) = r2(c"/ovl_s12a/a.txt", c"/ovl_s12a/empty_dir", 0);
        if rc != -1 || err != libc::EISDIR {
            probe.fail(format!("file over dir: expected EISDIR, got ({rc}, {err})"));
        }
        let (rc, err) = r2(c"/ovl_s12a/src_dir", c"/ovl_s12a/a.txt", 0);
        if rc != -1 || err != libc::ENOTDIR {
            probe.fail(format!(
                "dir over file: expected ENOTDIR, got ({rc}, {err})"
            ));
        }
        if fs::read_to_string("/ovl_s12a/a.txt").ok().as_deref() != Some("a_data") {
            probe.fail("failed dir-over-file destroyed a.txt!");
        }
        let (rc, err) = r2(c"/ovl_s12a/src_dir", c"/ovl_s12a/sym_to_dir", 0);
        if rc != -1 || err != libc::ENOTDIR {
            probe.fail(format!(
                "dir over symlink: expected ENOTDIR, got ({rc}, {err})"
            ));
        }
        if fs::symlink_metadata("/ovl_s12a/sym_to_dir").is_err() {
            probe.fail("failed dir-over-symlink destroyed sym_to_dir!");
        }

        // 6. Dir over non-empty dir -> ENOTEMPTY; ancestor cycle -> EINVAL.
        let (rc, err) = r2(c"/ovl_s12a/src_dir", c"/ovl_s12a/nonempty_dir", 0);
        if rc != -1 || (err != libc::ENOTEMPTY && err != libc::EEXIST) {
            probe.fail(format!(
                "dir over nonempty: expected ENOTEMPTY, got ({rc}, {err})"
            ));
        }
        let (rc, err) = r2(c"/ovl_s12a/src_dir", c"/ovl_s12a/src_dir/sub", 0);
        if rc != -1 || err != libc::EINVAL {
            probe.fail(format!(
                "ancestor cycle: expected EINVAL, got ({rc}, {err})"
            ));
        }

        // 7. RENAME_NOREPLACE, invalid flags, RENAME_WHITEOUT
        let (rc, err) = r2(c"/ovl_s12a/a.txt", c"/ovl_s12a/keep.txt", RENAME_NOREPLACE);
        if rc != -1 || err != libc::EEXIST {
            probe.fail(format!(
                "RENAME_NOREPLACE existing: expected EEXIST, got ({rc}, {err})"
            ));
        }
        if fs::read_to_string("/ovl_s12a/keep.txt").ok().as_deref() != Some("keep_data") {
            probe.fail("RENAME_NOREPLACE overwrote keep.txt!");
        }
        let (rc, err) = r2(c"/ovl_s12a/a.txt", c"/ovl_s12a/a.txt", RENAME_NOREPLACE);
        if rc != -1 || err != libc::EEXIST {
            probe.fail(format!(
                "RENAME_NOREPLACE self: expected EEXIST, got ({rc}, {err})"
            ));
        }
        let (rc, err) = r2(
            c"/ovl_s12a/a.txt",
            c"/ovl_s12a/fresh_nr.txt",
            RENAME_NOREPLACE,
        );
        if rc != 0 {
            probe.fail(format!("RENAME_NOREPLACE fresh failed: ({rc}, {err})"));
        }
        for (label, bad_flags) in [
            ("NOREPLACE|EXCHANGE", RENAME_NOREPLACE | RENAME_EXCHANGE),
            ("WHITEOUT", RENAME_WHITEOUT),
            ("unknown 0x100", 0x100),
        ] {
            let (rc, err) = r2(c"/ovl_s12a/fresh_nr.txt", c"/ovl_s12a/keep.txt", bad_flags);
            if rc != -1 || err != libc::EINVAL {
                probe.fail(format!(
                    "renameat2({label}): expected EINVAL, got ({rc}, {err})"
                ));
            }
        }

        // 8. RENAME_EXCHANGE (missing -> ENOENT; lower file <-> lower dir -> swapped!)
        let (rc, err) = r2(c"/ovl_s12a/missing", c"/ovl_s12a/keep.txt", RENAME_EXCHANGE);
        if rc != -1 || err != libc::ENOENT {
            probe.fail(format!(
                "RENAME_EXCHANGE missing: expected ENOENT, got ({rc}, {err})"
            ));
        }
        let (rc, err) = r2(
            c"/ovl_s12a/exch_file.txt",
            c"/ovl_s12a/exch_dir",
            RENAME_EXCHANGE,
        );
        if rc != 0 {
            probe.fail(format!("RENAME_EXCHANGE file<->dir failed: ({rc}, {err})"));
        } else {
            if !std::path::Path::new("/ovl_s12a/exch_file.txt").is_dir()
                || fs::read_to_string("/ovl_s12a/exch_file.txt/inside.txt")
                    .ok()
                    .as_deref()
                    != Some("exch_d_data")
            {
                probe.fail("RENAME_EXCHANGE: exch_file.txt did not become exch_dir!");
            }
            if fs::read_to_string("/ovl_s12a/exch_dir").ok().as_deref() != Some("exch_f_data") {
                probe.fail("RENAME_EXCHANGE: exch_dir did not become exch_file.txt!");
            }
        }
    })?;

    // Lower layer must remain untouched.
    assert!(lo.join("exch_file.txt").is_file());
    assert!(lo.join("exch_dir").is_dir());
    Ok(())
}

/// Renaming a merged overlay directory preserves lower+upper entries, respects
/// whiteouts, preserves symlinks/FIFOs/modes, marks destination opaque over
/// shadowed lower dirs, and updates tracked `cwd` and `fd_paths`.
#[apply(gauntlet_lib_test)]
fn test_rename_merged_dir_preserves_lower_specials_and_updates_cwd_fd_paths(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    let lo_tree = FsTree::new()
        .file("mdir/lo.txt", "from_lower")
        .file("mdir/deleted.txt", "should_stay_deleted")
        .file("mdir/sub/deep.txt", "deep_lower")
        .file_with("mdir/mode.txt", "mode_file", EntryMeta::new().mode(0o640))
        .symlink("mdir/sym", "lo.txt")
        .try_fifo("mdir/my_fifo", 0o644)
        .empty_dir("dst_dir")
        .file("dst_wh/old_stale.txt", "stale");

    let gauntlet =
        gauntlet.with_mount(MountSpec::overlay("/ovl_s12b").lower(lo_tree).upper_empty());
    let allow_fifo = caps::allows_mkfifo(gauntlet.overlay("/ovl_s12b").lower(""));

    gauntlet_probe!(&gauntlet, allow_fifo, |probe, allow_fifo: bool| {
        // Mutate /ovl_s12b/mdir in upper so it is a merged (upper + lower) directory.
        fs::write("/ovl_s12b/mdir/up.txt", "from_upper").map_err(|e| format!("write up: {e}"))?;
        fs::remove_file("/ovl_s12b/mdir/deleted.txt")
            .map_err(|e| format!("rm deleted.txt: {e}"))?;
        // Delete dst_wh so it is whiteouted in upper while dst_wh/old_stale.txt exists in
        // lower.
        fs::remove_file("/ovl_s12b/dst_wh/old_stale.txt")
            .map_err(|e| format!("rm old_stale: {e}"))?;
        fs::remove_dir("/ovl_s12b/dst_wh").map_err(|e| format!("rmdir dst_wh: {e}"))?;

        // Open dirfd on /ovl_s12b/mdir/sub and chdir into it BEFORE renaming /ovl_s12b/mdir.
        let sub_fd = unsafe {
            libc::open(
                c"/ovl_s12b/mdir/sub".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY,
            )
        };
        if sub_fd < 0 {
            return Err(format!("open sub failed: {}", io::Error::last_os_error()));
        }
        std::env::set_current_dir("/ovl_s12b/mdir/sub")
            .map_err(|e| format!("chdir sub failed: {e}"))?;

        // Rename merged directory /ovl_s12b/mdir -> /ovl_s12b/dst_wh
        fs::rename("/ovl_s12b/mdir", "/ovl_s12b/dst_wh")
            .map_err(|e| format!("rename merged dir failed: {e}"))?;

        if std::path::Path::new("/ovl_s12b/mdir").exists() {
            probe.fail("old /ovl_s12b/mdir still exists after rename");
        }
        if fs::read_to_string("/ovl_s12b/dst_wh/lo.txt")
            .ok()
            .as_deref()
            != Some("from_lower")
        {
            probe.fail("lower-only file lo.txt vanished on merged dir rename!");
        }
        if fs::read_to_string("/ovl_s12b/dst_wh/up.txt")
            .ok()
            .as_deref()
            != Some("from_upper")
        {
            probe.fail("upper-only file up.txt missing after merged dir rename!");
        }
        if fs::read_to_string("/ovl_s12b/dst_wh/sub/deep.txt")
            .ok()
            .as_deref()
            != Some("deep_lower")
        {
            probe.fail("nested sub/deep.txt vanished on merged dir rename!");
        }
        if std::path::Path::new("/ovl_s12b/dst_wh/deleted.txt").exists() {
            probe.fail("whiteouted deleted.txt resurrected on merged dir rename!");
        }
        if std::path::Path::new("/ovl_s12b/dst_wh/old_stale.txt").exists() {
            probe.fail("destination was not marked opaque: old_stale.txt leaked!");
        }
        match fs::read_link("/ovl_s12b/dst_wh/sym") {
            Ok(t) if t == std::path::Path::new("lo.txt") => {}
            other => probe.fail(format!("symlink not preserved: {other:?}")),
        }
        if allow_fifo {
            match fs::symlink_metadata("/ovl_s12b/dst_wh/my_fifo") {
                Ok(m) if m.file_type().is_fifo() => {}
                other => probe.fail(format!("FIFO not preserved: {other:?}")),
            }
        }
        match fs::symlink_metadata("/ovl_s12b/dst_wh/mode.txt") {
            Ok(m) if (m.permissions().mode() & 0o777) == 0o640 => {}
            other => probe.fail(format!("mode 0640 not preserved: {other:?}")),
        }

        // Verify CWD and open dirfd were updated to follow the renamed directory!
        let cwd = std::env::current_dir().map_err(|e| format!("getcwd: {e}"))?;
        if cwd != std::path::Path::new("/ovl_s12b/dst_wh/sub") {
            probe.fail(format!(
                "getcwd after dir rename: expected /ovl_s12b/dst_wh/sub, got {}",
                cwd.display()
            ));
        }
        match fs::read_link(format!("/proc/self/fd/{sub_fd}")) {
            Ok(p) if p == std::path::Path::new("/ovl_s12b/dst_wh/sub") => {}
            other => probe.fail(format!(
                "readlink(/proc/self/fd/{sub_fd}) after dir rename: expected /ovl_s12b/dst_wh/sub, got {other:?}"
            )),
        }
        unsafe { libc::close(sub_fd) };
    })?;
    Ok(())
}

/// CoW copy-up must handle non-regular files (FIFO, socket, symlink) without
/// deadlocking/failing, preserve timestamps/xattrs/modes on `0444`/`0000` files
/// and copied-up directories (including `0555` parents), preserve pre-existing
/// hard links and `link()` lower-layer isolation + cross-mount `EXDEV`, keep
/// `st_ino` stable across copy-up, and avoid copying up lower files when
/// `mknod` fails with `EEXIST`.
#[apply(gauntlet_lib_test)]
fn test_cow_copyup_specials_metadata_hardlinks_and_inode_stability(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    let lo_tree = FsTree::new()
        .try_fifo("lo.fifo", 0o640)
        .try_socket("lo.sock", 0o644)
        .file_with(
            "ro444.txt",
            "readonly_data",
            EntryMeta::new()
                .try_xattr("user.mirage_s13", b"preserved")
                .mtime(1_600_000_000)
                .atime(1_600_000_000)
                .mode(0o444),
        )
        .file_with("mode000.txt", "", EntryMeta::new().mode(0o000))
        .dir_with("ro_dir", EntryMeta::new().mode(0o555), |d| {
            d.file_with("inner.txt", "inner_lo", EntryMeta::new().mode(0o644))
        })
        .dir_with("sticky_dir", EntryMeta::new().mode(0o1750), |d| {
            d.file("child.txt", "child_lo")
        })
        .file("ino_stable.txt", "v1")
        .file("link_src.txt", "link_lo")
        .file("mknod_exists.txt", "do_not_copyup")
        .file("hl_a.txt", "hl_orig")
        .try_hardlink("hl_b.txt", "hl_a.txt");

    let gauntlet = gauntlet
        .with_mount(MountSpec::overlay("/ovl_s13").lower(lo_tree).upper_empty())
        .with_mount(MountSpec::bind("/other_s13").rw());

    let ovl = gauntlet.overlay("/ovl_s13");
    let lo = ovl.lower("");
    let up = ovl.upper("");

    let allow_fifo = caps::allows_mkfifo(&lo);
    let allow_sock = caps::allows_mknod_sock(&lo);
    let allow_link = caps::allows_hard_link(&lo);
    let xattr_supported = caps::allows_user_xattr(&lo) && {
        let f444_c = std::ffi::CString::new(lo.join("ro444.txt").to_str().unwrap()).unwrap();
        let mut buf = [0u8; 16];
        let n = unsafe {
            libc::lgetxattr(
                f444_c.as_ptr(),
                c"user.mirage_s13".as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        n == 9
    };

    gauntlet_probe!(
        &gauntlet,
        (xattr_supported, allow_fifo, allow_sock, allow_link),
        |probe, args: (bool, bool, bool, bool)| {
            let (xattr_supported, allow_fifo, allow_sock, allow_link) = args;

            // 1. Copy-up of FIFO and socket (must not deadlock or fail ENXIO!).
            if allow_fifo {
                if let Err(e) =
                    fs::set_permissions("/ovl_s13/lo.fifo", fs::Permissions::from_mode(0o600))
                {
                    probe.fail(format!("chmod lower FIFO failed: {e}"));
                } else if let Ok(m) = fs::symlink_metadata("/ovl_s13/lo.fifo")
                    && (!m.file_type().is_fifo() || (m.mode() & 0o777) != 0o600)
                {
                    probe.fail(format!("copied-up FIFO corrupted: mode={:#o}", m.mode()));
                }
            }

            if allow_sock {
                if let Err(e) =
                    fs::set_permissions("/ovl_s13/lo.sock", fs::Permissions::from_mode(0o600))
                {
                    probe.fail(format!("chmod lower socket failed: {e}"));
                } else if let Ok(m) = fs::symlink_metadata("/ovl_s13/lo.sock")
                    && (!m.file_type().is_socket() || (m.mode() & 0o777) != 0o600)
                {
                    probe.fail(format!("copied-up socket corrupted: mode={:#o}", m.mode()));
                }
            }

            // 2. 0444 lower file preserves custom mtime and xattr across copy-up.
            if let Err(e) =
                fs::set_permissions("/ovl_s13/ro444.txt", fs::Permissions::from_mode(0o644))
            {
                probe.fail(format!("chmod 0444 lower failed: {e}"));
            } else {
                let meta = fs::symlink_metadata("/ovl_s13/ro444.txt").unwrap();
                if meta.mtime() != 1_600_000_000 {
                    probe.fail(format!(
                        "0444 copy-up dropped mtime: expected 1600000000, got {}",
                        meta.mtime()
                    ));
                }
                if xattr_supported {
                    let mut buf = [0u8; 32];
                    let n = unsafe {
                        libc::lgetxattr(
                            c"/ovl_s13/ro444.txt".as_ptr(),
                            c"user.mirage_s13".as_ptr(),
                            buf.as_mut_ptr().cast(),
                            buf.len(),
                        )
                    };
                    if n != 9 || &buf[..9] != b"preserved" {
                        probe.fail(format!(
                            "0444 copy-up dropped xattr: n={n} err={}",
                            probe.last_errno()
                        ));
                    }
                }
            }

            // 3. 0000 empty lower file copy-up via chmod.
            if let Err(e) =
                fs::set_permissions("/ovl_s13/mode000.txt", fs::Permissions::from_mode(0o644))
            {
                probe.fail(format!("chmod 0000 lower file failed: {e}"));
            }

            // 4. Writing to 0644 file inside 0555 lower dir succeeds and keeps dir modes!
            if let Err(e) = fs::write("/ovl_s13/ro_dir/inner.txt", "inner_up") {
                probe.fail(format!("write inside 0555 lower dir failed: {e}"));
            } else if let Ok(dm) = fs::symlink_metadata("/ovl_s13/ro_dir")
                && (dm.mode() & 0o777) != 0o555
            {
                probe.fail(format!(
                    "copied-up 0555 dir lost mode: got {:#o}",
                    dm.mode() & 0o777
                ));
            }

            if let Err(e) = fs::write("/ovl_s13/sticky_dir/child.txt", "child_up") {
                probe.fail(format!("write inside sticky_dir failed: {e}"));
            } else if let Ok(dm) = fs::symlink_metadata("/ovl_s13/sticky_dir")
                && (dm.mode() & 0o1777) != 0o1750
            {
                probe.fail(format!(
                    "copied-up sticky dir lost mode: expected 01750, got {:#o}",
                    dm.mode() & 0o1777
                ));
            }

            // 5. CoW inode stability: st_ino before write == st_ino after write!
            let ino_before = fs::symlink_metadata("/ovl_s13/ino_stable.txt")
                .map_err(|e| format!("stat before: {e}"))?
                .ino();
            fs::write("/ovl_s13/ino_stable.txt", "v2")
                .map_err(|e| format!("write ino_stable: {e}"))?;
            let ino_after = fs::symlink_metadata("/ovl_s13/ino_stable.txt")
                .map_err(|e| format!("stat after: {e}"))?
                .ino();
            if ino_before != ino_after {
                probe.fail(format!(
                    "CoW changed st_ino: before={ino_before}, after={ino_after}"
                ));
            }

            // 6. Pre-existing lower hard-link preservation.
            if allow_link {
                let hl_ino_before = fs::symlink_metadata("/ovl_s13/hl_a.txt").unwrap().ino();
                fs::write("/ovl_s13/hl_a.txt", "hl_updated")
                    .map_err(|e| format!("write hl_a: {e}"))?;
                if fs::read_to_string("/ovl_s13/hl_b.txt").ok().as_deref() != Some("hl_updated") {
                    probe.fail("hard-linked lower peer hl_b did not see write to hl_a!");
                }
                fs::write("/ovl_s13/hl_b.txt", "hl_from_b")
                    .map_err(|e| format!("write hl_b: {e}"))?;
                if fs::read_to_string("/ovl_s13/hl_a.txt").ok().as_deref() != Some("hl_from_b") {
                    probe.fail("hard-linked lower peer hl_a did not see write to hl_b!");
                }
                let hl_a_ino = fs::symlink_metadata("/ovl_s13/hl_a.txt").unwrap().ino();
                let hl_b_ino = fs::symlink_metadata("/ovl_s13/hl_b.txt").unwrap().ino();
                if hl_a_ino != hl_b_ino || hl_a_ino != hl_ino_before {
                    probe.fail(format!(
                    "hard-link inodes diverged: before={hl_ino_before} a={hl_a_ino} b={hl_b_ino}"
                ));
                }

                // 7. link() on lower file copies up src (lower untouched) + cross-mount EXDEV.
                if let Err(e) = fs::hard_link("/ovl_s13/link_src.txt", "/ovl_s13/link_dst.txt") {
                    probe.fail(format!("hard_link on lower file failed: {e}"));
                } else {
                    fs::write("/ovl_s13/link_dst.txt", "linked_write")
                        .map_err(|e| format!("write link_dst: {e}"))?;
                    if fs::read_to_string("/ovl_s13/link_src.txt").ok().as_deref()
                        != Some("linked_write")
                    {
                        probe.fail("link_src did not reflect write to link_dst!");
                    }
                }
                let cross_err = fs::hard_link("/ovl_s13/link_src.txt", "/other_s13/cross.txt")
                    .err()
                    .and_then(|e| e.raw_os_error());
                if cross_err != Some(libc::EXDEV) {
                    probe.fail(format!(
                        "cross-mount link expected EXDEV, got {cross_err:?}"
                    ));
                }
            }

            // 8. mknod on existing lower file -> EEXIST (and upper must not get a copy-up!).
            if allow_fifo {
                let rc = unsafe { libc::mkfifo(c"/ovl_s13/mknod_exists.txt".as_ptr(), 0o644) };
                if rc != -1 || probe.last_errno() != libc::EEXIST {
                    probe.fail(format!(
                        "mkfifo on existing lower file: expected (-1, EEXIST), got ({rc}, {})",
                        probe.last_errno()
                    ));
                }
            }
        }
    )?;

    // ro_dir mode is restored automatically on GauntletTemp drop. Verify lower immutability.
    assert_eq!(fs::read_to_string(lo.join("hl_a.txt"))?, "hl_orig");
    assert_eq!(fs::read_to_string(lo.join("link_src.txt"))?, "link_lo");
    if allow_fifo {
        assert_eq!(
            fs::symlink_metadata(lo.join("lo.fifo"))?.mode() & 0o777,
            0o640
        );
    }
    assert!(
        !up.join("mknod_exists.txt").exists(),
        "mknod EEXIST must not pre-copy-up lower file into upper"
    );
    Ok(())
}

/// Overlay `:absent` layer (`OverlayLayer::Absent`) Living Truth Table E2E test:
/// - Below `:up` (`.ssh:absent`, `nested/secret.key:absent`): masks lower nodes
///   (`ENOENT`, omitted from `readdir`, excluded from parent `st_nlink`), allows
///   recreation in `upper` (`mkdir` with opaque marker, `write`, same-mount
///   `rename(2)` with zero `EXDEV` and zero lower leak), and reverts cleanly back
///   to absent on `rmdir`/`unlink` without leaving `.wh.*` pollution in `upper`.
/// - Above `:up` (`hard_hidden:absent`): masks both lower and existing upper
///   entries (`ENOENT`), and rejects exact-path create/mkdir/rename with `EROFS`.
#[test]
fn test_overlay_absent_layer_truth_table() -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let gauntlet = Gauntlet::bare(&GAUNTLET_ENV).with_mount(
        MountSpec::overlay("/ovl")
            .lower(
                FsTree::new()
                    .empty_dir("keep_dir")
                    .file("visible.txt", "vis")
                    .file(".ssh/id_rsa", "lower_secret_key")
                    .file("nested/secret.key", "nested_secret")
                    .file("nested/public.txt", "nested_pub")
                    .file("hard_hidden/data.txt", "hard_lower"),
            )
            .absent(".ssh")
            .absent("nested/secret.key")
            .upper(FsTree::new().file("hard_hidden/up_data.txt", "hard_upper"))
            .absent("hard_hidden"),
    );
    let ovl = gauntlet.overlay("/ovl");
    let lower = ovl.lower("");
    let upper = ovl.upper("");

    gauntlet_probe!(&gauntlet, |probe| {
        fn errno_of<T>(res: std::io::Result<T>) -> Option<i32> {
            res.err().and_then(|e| e.raw_os_error())
        }
        let c_errno = || std::io::Error::last_os_error().raw_os_error();
        let list_dir = |dir: &str| -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v
        };

        // 1. Initially masked below :up -> ENOENT, omitted from readdir & st_nlink.
        for p in [c"/ovl/.ssh", c"/ovl/.ssh/id_rsa", c"/ovl/nested/secret.key"] {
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
            if unsafe { libc::rename(p.as_ptr(), c"/ovl/renamed".as_ptr()) } == 0
                || c_errno() != Some(libc::ENOENT)
            {
                probe.fail(format!("rename src {ps} must be ENOENT"));
            }
        }
        let fd_sub = unsafe {
            libc::open(
                c"/ovl/.ssh/new_key".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd_sub >= 0 || c_errno() != Some(libc::ENOENT) {
            if fd_sub >= 0 {
                unsafe { libc::close(fd_sub) };
            }
            probe.fail("open(O_CREAT) /ovl/.ssh/new_key must be ENOENT");
        }
        if unsafe { libc::mkdir(c"/ovl/.ssh/new_dir".as_ptr(), 0o700) } == 0
            || c_errno() != Some(libc::ENOENT)
        {
            probe.fail("mkdir /ovl/.ssh/new_dir must be ENOENT");
        }
        if list_dir("/ovl") != vec!["keep_dir", "nested", "visible.txt"] {
            probe.fail(format!("initial /ovl entries: {:?}", list_dir("/ovl")));
        }
        if std::fs::metadata("/ovl").unwrap().nlink() != 4 {
            probe.fail(format!(
                "expected initial /ovl nlink=4, got {}",
                std::fs::metadata("/ovl").unwrap().nlink()
            ));
        }
        if list_dir("/ovl/nested") != vec!["public.txt"] {
            probe.fail(format!(
                "initial /ovl/nested entries: {:?}",
                list_dir("/ovl/nested")
            ));
        }

        // 2. Recreate .ssh in upper -> no lower leak -> rmdir reverts to absent.
        if unsafe { libc::mkdir(c"/ovl/.ssh".as_ptr(), 0o700) } != 0 {
            probe.fail(format!("mkdir /ovl/.ssh failed: {:?}", c_errno()));
        } else {
            if !list_dir("/ovl").contains(&".ssh".to_string()) {
                probe.fail(".ssh missing from /ovl after mkdir");
            }
            if std::fs::metadata("/ovl").unwrap().nlink() != 5 {
                probe.fail(format!(
                    "expected /ovl nlink=5 after mkdir .ssh, got {}",
                    std::fs::metadata("/ovl").unwrap().nlink()
                ));
            }
            if !list_dir("/ovl/.ssh").is_empty() {
                probe.fail(format!(
                    "/ovl/.ssh leaked lower entries: {:?}",
                    list_dir("/ovl/.ssh")
                ));
            }
            if errno_of(std::fs::metadata("/ovl/.ssh/id_rsa")) != Some(libc::ENOENT) {
                probe.fail("/ovl/.ssh/id_rsa leaked after mkdir");
            }
            if let Err(e) = std::fs::write("/ovl/.ssh/fresh_key", b"new_key") {
                probe.fail(format!("write /ovl/.ssh/fresh_key failed: {e}"));
            }
            match std::fs::read_to_string("/ovl/.ssh/fresh_key") {
                Ok(s) if s == "new_key" => {}
                other => probe.fail(format!("unexpected fresh_key: {other:?}")),
            }
            if errno_of(std::fs::remove_dir("/ovl/.ssh")) != Some(libc::ENOTEMPTY) {
                probe.fail("rmdir non-empty /ovl/.ssh must be ENOTEMPTY");
            }
            if let Err(e) = std::fs::remove_file("/ovl/.ssh/fresh_key") {
                probe.fail(format!("remove fresh_key failed: {e}"));
            }
            if let Err(e) = std::fs::remove_dir("/ovl/.ssh") {
                probe.fail(format!("rmdir /ovl/.ssh failed: {e}"));
            }
            if errno_of(std::fs::metadata("/ovl/.ssh")) != Some(libc::ENOENT) {
                probe.fail("/ovl/.ssh must revert to ENOENT after rmdir");
            }
            if errno_of(std::fs::metadata("/ovl/.ssh/id_rsa")) != Some(libc::ENOENT) {
                probe.fail("/ovl/.ssh/id_rsa must remain ENOENT after rmdir");
            }
            if list_dir("/ovl").contains(&".ssh".to_string()) {
                probe.fail(".ssh must disappear from /ovl after rmdir");
            }
            if std::fs::metadata("/ovl").unwrap().nlink() != 4 {
                probe.fail("expected /ovl nlink=4 after rmdir .ssh");
            }
        }

        // 3. Same-mount rename(2) into masked paths (zero EXDEV, zero lower leak).
        if let Err(e) = std::fs::write("/ovl/tmp_key", b"renamed_secret") {
            probe.fail(format!("write /ovl/tmp_key failed: {e}"));
        } else if unsafe {
            libc::rename(c"/ovl/tmp_key".as_ptr(), c"/ovl/nested/secret.key".as_ptr())
        } != 0
        {
            probe.fail(format!(
                "same-mount rename into masked nested/secret.key failed: {:?}",
                c_errno()
            ));
        } else {
            match std::fs::read_to_string("/ovl/nested/secret.key") {
                Ok(s) if s == "renamed_secret" => {}
                other => probe.fail(format!("unexpected renamed secret.key: {other:?}")),
            }
            if let Err(e) = std::fs::remove_file("/ovl/nested/secret.key") {
                probe.fail(format!("unlink /ovl/nested/secret.key failed: {e}"));
            }
            if errno_of(std::fs::metadata("/ovl/nested/secret.key")) != Some(libc::ENOENT) {
                probe.fail("lower nested/secret.key resurfaced after unlink");
            }
        }

        if let Err(e) = std::fs::create_dir("/ovl/src_dir") {
            probe.fail(format!("mkdir /ovl/src_dir failed: {e}"));
        } else if let Err(e) = std::fs::write("/ovl/src_dir/a.txt", b"a") {
            probe.fail(format!("write /ovl/src_dir/a.txt failed: {e}"));
        } else if unsafe { libc::rename(c"/ovl/src_dir".as_ptr(), c"/ovl/.ssh".as_ptr()) } != 0 {
            probe.fail(format!(
                "same-mount rename dir into masked .ssh failed: {:?}",
                c_errno()
            ));
        } else {
            match std::fs::read_to_string("/ovl/.ssh/a.txt") {
                Ok(s) if s == "a" => {}
                other => probe.fail(format!("unexpected /ovl/.ssh/a.txt: {other:?}")),
            }
            if errno_of(std::fs::metadata("/ovl/.ssh/id_rsa")) != Some(libc::ENOENT) {
                probe.fail("lower .ssh/id_rsa leaked after dir rename");
            }
            let _ = std::fs::remove_file("/ovl/.ssh/a.txt");
            if let Err(e) = std::fs::remove_dir("/ovl/.ssh") {
                probe.fail(format!("rmdir /ovl/.ssh after rename failed: {e}"));
            }
        }

        // 4. Above-:up hard-no (`hard_hidden:absent` after `:up`).
        for p in [
            c"/ovl/hard_hidden",
            c"/ovl/hard_hidden/data.txt",
            c"/ovl/hard_hidden/up_data.txt",
        ] {
            let ps = p.to_string_lossy();
            if errno_of(std::fs::metadata(std::path::Path::new(ps.as_ref()))) != Some(libc::ENOENT)
            {
                probe.fail(format!("stat {ps} must be ENOENT"));
            }
        }
        let fd_hh = unsafe {
            libc::open(
                c"/ovl/hard_hidden".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o644,
            )
        };
        if fd_hh >= 0 || c_errno() != Some(libc::EROFS) {
            if fd_hh >= 0 {
                unsafe { libc::close(fd_hh) };
            }
            probe.fail("open(O_CREAT) /ovl/hard_hidden must be EROFS");
        }
        if unsafe { libc::mkdir(c"/ovl/hard_hidden".as_ptr(), 0o755) } == 0
            || c_errno() != Some(libc::EROFS)
        {
            probe.fail("mkdir /ovl/hard_hidden must be EROFS");
        }
        let fd_hh_sub = unsafe {
            libc::open(
                c"/ovl/hard_hidden/new".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o644,
            )
        };
        if fd_hh_sub >= 0 || c_errno() != Some(libc::ENOENT) {
            if fd_hh_sub >= 0 {
                unsafe { libc::close(fd_hh_sub) };
            }
            probe.fail("open(O_CREAT) /ovl/hard_hidden/new must be ENOENT");
        }
        if let Err(e) = std::fs::write("/ovl/rename_src", b"x") {
            probe.fail(format!("write /ovl/rename_src failed: {e}"));
        } else if unsafe { libc::rename(c"/ovl/rename_src".as_ptr(), c"/ovl/hard_hidden".as_ptr()) }
            == 0
            || c_errno() != Some(libc::EROFS)
        {
            probe.fail(format!(
                "rename into above-:up hard_hidden must be EROFS, got {:?}",
                c_errno()
            ));
        }
    })?;

    // Host lower & masked upper must remain completely untouched, with no whiteout pollution.
    assert_eq!(fs::read(lower.join(".ssh/id_rsa"))?, b"lower_secret_key");
    assert_eq!(fs::read(lower.join("nested/secret.key"))?, b"nested_secret");
    assert_eq!(fs::read(lower.join("hard_hidden/data.txt"))?, b"hard_lower");
    assert_eq!(
        fs::read(upper.join("hard_hidden/up_data.txt"))?,
        b"hard_upper"
    );
    assert!(!ovl.has_whiteout(".ssh"));
    assert!(!ovl.has_whiteout("nested/secret.key"));

    Ok(())
}

/// Verifies ephemeral `:scratch` overlay upper layers (`-m /work:<lo>:lo,:scratch`)
/// support writes and CoW copy-up without mutating the lower layer, and delete
/// the temporary `mirage-scratch-*` directory on exit in both CLI and library modes.
#[rstest]
#[case::binary(true)]
#[case::library(false)]
fn test_overlay_scratch_upper_layer_cli_and_library(#[case] use_binary: bool) -> Result<()> {
    let base = if use_binary {
        Gauntlet::host_bind(&GAUNTLET_ENV).via_binary()
    } else {
        Gauntlet::host_bind(&GAUNTLET_ENV).via_library()
    };
    let lower = base.tmp.create_dir("scratch_ovl_lo");
    let ephemeral_parent = base.tmp.create_dir("ephemeral_parent");
    fs::write(lower.join("base.txt"), b"from_lower")?;

    let g = base.with_mount(
        MountSpec::overlay("/work")
            .lower_dir(&lower)
            .upper_scratch(),
    );
    let cmd = g.run_sh(
        "set -e; \
         test \"$(cat /work/base.txt)\" = from_lower; \
         printf 'cow' > /work/base.txt; \
         printf 'created' > /work/new.txt; \
         test \"$(cat /work/base.txt)\" = cow; \
         test \"$(cat /work/new.txt)\" = created",
    );
    if use_binary {
        cmd.tracer_env("TMPDIR", &ephemeral_parent).ok();
    } else {
        cmd.ok();
    }

    assert_eq!(fs::read(lower.join("base.txt"))?, b"from_lower");
    assert!(!lower.join("new.txt").exists());
    if use_binary {
        assert_no_temp_leaks(&ephemeral_parent, "mirage-scratch-");
    }

    Ok(())
}
