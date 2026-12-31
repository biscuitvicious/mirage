use std::{
    fs::{self, Permissions, create_dir, read_link, read_to_string, write},
    io,
    os::unix::{fs::symlink, prelude::*},
    path::{Path, PathBuf},
};

use crate::{
    GAUNTLET_ENV, case_mirage, gauntlet_test, host_allows_hard_link, host_allows_mkfifo,
    host_allows_mknod_sock,
};
use gauntlet::{Result, *};
use mirage::{
    AccessMode, GuestResult, Mount, register_guest_entrypoint,
    tracer::vfs::{OverlayLayer, OverlayLayerKind},
};
use rstest::rstest;
use rstest_reuse::apply;

#[apply(gauntlet_test)]
fn test_cow_workflow(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("read_only.txt"), "I am immutable")?;

        Ok(())
    });
    let runner = gauntlet.runner();
    let work = runner.overlay("/work");

    // 1. Create a new file in the virtual guest root
    runner.sh_ref("touch /work/created_in_guest.txt").ok();

    assert!(
        work.upper("created_in_guest.txt").exists(),
        "New file should persist in upper layer"
    );

    // 2. Modify an existing file from the read-only lower layer (triggers atomic copy-up)
    runner
        .sh_ref("echo 'modified content' > /work/read_only.txt")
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
    let runner = gauntlet.runner();

    // 1. Delete a file that exists in the lower layer
    runner.sh_ref("rm /work/to_be_deleted.txt").ok();

    // 2. Verify it is gone from the guest's perspective
    runner.sh_ref("! ls /work/to_be_deleted.txt").ok();

    let work = runner.overlay("/work");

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
    let runner = gauntlet.runner();
    let work = runner.overlay("/work");

    // 1. mkdir in guest
    runner.sh_ref("mkdir -p /work/new_dir/sub").ok();
    assert!(work.upper("new_dir/sub").exists());

    // 2. touch inside new dir
    runner.sh_ref("touch /work/new_dir/sub/file.txt").ok();
    assert!(work.upper("new_dir/sub/file.txt").exists());

    // 3. Verify nested stat
    runner.sh_ref("ls /work/new_dir/sub/file.txt").ok();

    Ok(())
}

#[apply(gauntlet_test)]
fn test_alpine_overlay_nesting(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_tmp_bind_mount("/work", None, |_| Ok(()))
        .runner()
        .sh_ref("mkdir -p /work/mirage/jail && touch /work/mirage/jail/anchor && ls -la /work/mirage/jail/anchor")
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
    let runner = gauntlet.runner();

    runner
        .sh_ref("cat /work/link_to_target")
        .ok()
        .stdout(|o| o.contains("lower layer content"));

    assert!(
        runner.lower("/work", "target.txt").exists(),
        "Target should remain in lower layer after read"
    );
    assert!(
        !runner.upper("/work", "target.txt").exists(),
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
    let runner = gauntlet.runner();

    runner
        .sh_ref("cat /work/sh")
        .ok()
        .stdout(|o| o.contains("I am the real binary"));

    assert!(
        runner.lower("/work", "sh").is_symlink(),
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
        .runner()
        .sh_ref("cat /work/link1")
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
    let runner = gauntlet.runner();

    runner.sh_ref("rm /work/link").ok();

    assert!(
        runner.upper("/work", ".wh.link").exists(),
        "Whiteout should hide the symlink"
    );

    runner
        .sh_ref("cat /work/target.txt")
        .ok()
        .stdout(|o| o.contains("I should survive"));

    assert!(runner.lower("/work", "target.txt").exists());
    assert!(
        !runner.upper("/work", "target.txt").exists(),
        "Target should not be copied up"
    );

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
        .runner()
        .sh_ref("readlink /work/mylink")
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
    let runner = gauntlet.runner();

    runner
        .sh_ref("readlink /work/broken_link")
        .ok()
        .stdout(|o| o.contains("does_not_exist"));

    runner.sh_ref("cat /work/broken_link").exit(1);
    runner.sh_ref("test -e /work/broken_link").exit(1);
    runner.sh_ref("test -L /work/broken_link").ok();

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
    let runner = gauntlet.runner();

    runner.sh_ref("echo 'modified' > /work/link_to_data").ok();

    assert_eq!(
        read_to_string(runner.upper("/work", "data.txt"))?,
        "modified\n",
        "Target should be copied up with modified content"
    );

    assert_eq!(
        read_to_string(runner.lower("/work", "data.txt"))?,
        "original",
        "Lower target should be unchanged"
    );

    assert!(
        runner.lower("/work", "link_to_data").is_symlink(),
        "Symlink should remain in lower layer"
    );
    assert!(
        !runner.upper("/work", "link_to_data").exists(),
        "Symlink should NOT be copied to upper"
    );

    runner
        .sh_ref("cat /work/link_to_data")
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
    let runner = gauntlet.runner();

    runner
        .sh_ref("ls /work/dir_link")
        .ok()
        .stdout(|o| o.contains("file.txt"));

    runner
        .sh_ref("cat /work/dir_link/file.txt")
        .ok()
        .stdout(|o| o.contains("inside dir"));

    runner
        .sh_ref("cd /work/dir_link && cat file.txt")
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
        .runner()
        .sh_ref(format!("rmdir {}", host_path.join("subdir").display()))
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
    let runner = gauntlet.runner();

    // Create a directory in the inner mount (fully virtualized)
    runner.sh_ref("mkdir -p /work/outer/inner/subdir").ok();

    // Create a file inside
    runner
        .sh_ref("touch /work/outer/inner/subdir/file.txt")
        .ok();

    // Remove the file (creates whiteout in inner mount's upper)
    runner.sh_ref("rm /work/outer/inner/subdir/file.txt").ok();

    // rmdir on the now-empty directory should succeed via virtual rmdir
    runner.sh_ref("rmdir /work/outer/inner/subdir").ok();

    // Verify the directory was actually removed from the inner mount's upper layer
    assert!(!runner.upper("/work/outer/inner", "subdir").exists());

    Ok(())
}

#[apply(gauntlet_test)]
fn test_rmdir_fully_virtualized(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        create_dir(overlay.lower("test_dir"))?;
        write(overlay.lower("test_dir/file.txt"), "target content")?;

        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .sh_ref("rm /work/test_dir/file.txt && rmdir /work/test_dir")
        .ok();

    assert!(!runner.upper("/work", "test_dir").exists());
    assert!(runner.upper("/work", ".wh.test_dir").exists());

    Ok(())
}

/// Test unlink on transparent fallback (path outside mounts, needs identity
/// mount)
#[apply(gauntlet_test)]
fn test_unlink_transparent_fallback(#[case] gauntlet: Gauntlet) -> Result<()> {
    let (gauntlet, host_path) = gauntlet.with_tmp_identity_mount(AccessMode::ReadWrite);

    let host_file = host_path.join("file.txt");
    write(&host_file, "content")?;

    gauntlet
        .runner()
        .sh_ref(format!("rm {}", host_file.display()))
        .ok();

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
    let runner = gauntlet.runner();

    // The lower layer already has "to_be_deleted.txt" - this is key!
    // Unlinking a file from lower should create whiteout, not delete from lower

    // First verify we can read the file from lower
    runner.sh_ref("cat /work/to_be_deleted.txt").ok();

    // Unlink should create whiteout (hide lower file)
    runner.sh_ref("rm /work/to_be_deleted.txt").ok();

    // Verify whiteout was created in upper
    assert!(
        runner.upper("/work", ".wh.to_be_deleted.txt").exists(),
        "Whiteout should exist"
    );

    // Verify lower layer is untouched
    assert!(
        runner.lower("/work", "to_be_deleted.txt").exists(),
        "Lower should be untouched"
    );

    // Verify file is now hidden from guest
    runner.sh_ref("cat /work/to_be_deleted.txt").exit(1);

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
    let runner = gauntlet.runner();

    // Unlink from guest should create whiteout in INNER mount's upper
    runner.sh_ref("rm /work/outer/inner/lower_file.txt").ok();

    // Verify whiteout was created in inner mount's upper (not main upper)
    assert_eq!(
        read_to_string(runner.upper("/work/outer/inner", ".wh.lower_file.txt"))?,
        "",
        "Empty whiteout marker file should exist in inner mount's upper"
    );

    // Verify lower is untouched
    assert_eq!(
        read_to_string(runner.lower("/work/outer/inner", "lower_file.txt"))?,
        "lower content",
        "Original file should remain untouched in Inner mount's lower"
    );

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
    let runner = gauntlet.runner();

    // Create a file in parent_dir via guest (goes to upper)
    let file_path = "/work/parent_dir/upper_file.txt";
    runner
        .sh_ref(format!("echo 'content' > {}", file_path))
        .ok();

    // Verify file exists in upper
    assert!(
        runner.upper("/work", "parent_dir/upper_file.txt").is_file(),
        "File should exist in upper after creation"
    );

    // Unlink the file
    runner.sh_ref(format!("rm {}", file_path)).ok();

    // Verify file is gone
    assert!(
        !runner.upper("/work", "parent_dir/upper_file.txt").exists(),
        "File should be removed after unlink"
    );

    // CRITICAL: No whiteout should exist because the file never existed in lower
    assert!(
        !runner
            .upper("/work", "parent_dir/.wh.upper_file.txt")
            .exists(),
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
    let runner = gauntlet.runner();

    // Create the same file in upper (shadowing the lower)
    write(runner.upper("/work", "shadowed_file.txt"), "from upper")?;

    // Unlink should create whiteout because file exists in lower
    runner.sh_ref("rm /work/shadowed_file.txt").ok();

    // Whiteout MUST exist because file was shadowing something in lower
    assert!(
        runner.upper("/work", ".wh.shadowed_file.txt").exists(),
        "Whiteout should exist (file shadowed something in lower)"
    );

    // Lower should be untouched
    assert_eq!(
        read_to_string(runner.lower("/work", "shadowed_file.txt"))?,
        "from lower",
        "Lower layer file should be untouched"
    );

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
    let runner = gauntlet.runner();

    // Create the same file in upper (shadowing both lowers)
    write(runner.upper("/work", "deep_file.txt"), "from upper")?;

    // Unlink should create whiteout because file exists in lower1
    runner.sh_ref("rm /work/deep_file.txt").ok();

    // Whiteout MUST exist even though file doesn't exist in lower2 (the "last"
    // lower)
    assert!(
        runner.upper("/work", ".wh.deep_file.txt").exists(),
        "Whiteout should exist (file shadowed something in lower layer 1)"
    );

    // Lower1 should be untouched
    assert_eq!(
        read_to_string(runner.lower("/work", "deep_file.txt"))?,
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
    let runner = gauntlet.runner();

    // Create a NEW file in the parent (file doesn't exist in lower)
    let file_path = "/work/parent/new_file.txt";
    runner
        .sh_ref(format!("echo 'file content' > {}", file_path))
        .ok();

    // Verify the file was created as a FILE (not a directory) in upper
    let upper_file = runner.upper("/work", "parent/new_file.txt");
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
    let runner = gauntlet.runner();

    // Create a whiteout in upper to hide will_be_whiteout.txt
    write(runner.upper("/work", ".wh.will_be_whiteout.txt"), "")?;

    // List directory from guest
    let result = runner.sh_ref("ls /work").ok();

    // visible.txt should appear (from lower, not whiteouted)
    assert!(
        result.capture.stdout.contains("visible.txt"),
        "visible.txt should appear in readdir"
    );

    // will_be_whiteout.txt should NOT appear (whiteouted)
    assert!(
        !result.capture.stdout.contains("will_be_whiteout.txt"),
        "will_be_whiteout.txt should be hidden by whiteout"
    );

    // Whiteout marker itself should NOT appear
    assert!(
        !result.capture.stdout.contains(".wh."),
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
    let runner = gauntlet.runner();

    // Create opaque directory in upper (hides all lower contents)
    create_dir(runner.upper("/work", "opaque_dir"))?;
    write(runner.upper("/work", "opaque_dir/.wh..wh..opq"), "")?;
    // Add a file in the upper opaque directory
    write(runner.upper("/work", "opaque_dir/upper_file.txt"), "upper")?;

    // List directory from guest
    let result = runner.sh_ref("ls /work/opaque_dir").ok();

    // upper_file.txt should appear
    assert!(
        result.capture.stdout.contains("upper_file.txt"),
        "upper_file.txt should appear in opaque dir"
    );

    // lower_file.txt should NOT appear (hidden by opaque marker)
    assert!(
        !result.capture.stdout.contains("lower_file.txt"),
        "lower_file.txt should be hidden by opaque marker"
    );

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
    let runner = gauntlet.runner();

    // Create a file in parent via guest (triggers copy-up of parent to upper)
    runner.sh_ref("echo 'content' > /work/parent/file.txt").ok();

    // Rename the file within upper
    runner
        .sh_ref("mv /work/parent/file.txt /work/parent/renamed.txt")
        .ok();

    // Verify rename worked
    assert!(
        runner.upper("/work", "parent/renamed.txt").is_file(),
        "Renamed file should exist"
    );
    assert!(
        !runner.upper("/work", "parent/file.txt").exists(),
        "Original file should be gone"
    );

    // No whiteout for file.txt since it never existed in lower
    assert!(
        !runner.upper("/work", "parent/.wh.file.txt").exists(),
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
    let runner = gauntlet.runner();

    // Create same file in upper (shadowing lower)
    write(runner.upper("/work", "file.txt"), "upper content")?;

    // Rename the file
    runner.sh_ref("mv /work/file.txt /work/renamed.txt").ok();

    // Verify rename worked
    assert!(
        runner.upper("/work", "renamed.txt").is_file(),
        "Renamed file should exist"
    );
    assert!(
        !runner.upper("/work", "file.txt").exists(),
        "Original file should be gone"
    );

    // Whiteout for file.txt IS needed since it shadowed something in lower
    assert!(
        runner.upper("/work", ".wh.file.txt").exists(),
        "Whiteout needed for file that shadowed lower"
    );

    // Lower should be untouched
    assert_eq!(
        read_to_string(runner.lower("/work", "file.txt"))?,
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
    gauntlet.runner().sh_ref("mkdir -p /hosttmp/a/b/c").ok();

    // Verify created on host
    assert!(target_mkdir_path.is_dir(), "Directory should exist on host");

    Ok(())
}

/// Test mkdir on fully virtualized path (creates in upper)
#[apply(gauntlet_test)]
fn test_mkdir_fully_virtualized(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));
    let runner = gauntlet.runner();

    // mkdir in virtualized space should create in upper
    runner.sh_ref("mkdir -p /work/virtual_dir/sub").ok();

    // Verify created in upper (not host root)
    assert!(
        runner.upper("/work", "virtual_dir/sub").is_dir(),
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
    let runner = gauntlet.runner();

    // mkdir in inner mount should create in inner mount's upper
    runner.sh_ref("mkdir -p /work/outer/inner/nested").ok();

    let expected_path = runner.upper("/work/outer/inner", "nested");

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
    let runner = gauntlet.runner();

    runner.sh_ref("chmod 600 /work/read_only.txt").ok();

    assert_eq!(
        runner.upper("/work", "read_only.txt").metadata()?.mode(),
        0o100600,
        "File should have been copied up with modified rights applied",
    );
    // Lower file mode should be preserved as-is (its value depends on
    // the platform's umask when the file was first created).
    let lower_orig = runner.lower("/work", "read_only.txt").metadata()?.mode();
    assert_ne!(
        lower_orig, 0o100600,
        "Lower file must differ from the chmod'd upper file",
    );
    assert_eq!(
        runner.lower("/work", "read_only.txt").metadata()?.mode(),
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
    let runner = gauntlet.runner();
    let host_tmp = runner.bind("/tmp");

    // Verify initial permissions
    let test_file = host_tmp.join("chmod_test.txt");
    let mode_perm = |m: u32| m & 0o7777;
    assert_eq!(
        mode_perm(test_file.metadata()?.mode()),
        0o644,
        "File should start with mode 0644"
    );

    // Run chmod through mirage (no overlay, just bind mount)
    runner.sh_ref("chmod 600 /tmp/chmod_test.txt").ok();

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
    let runner = gauntlet.runner();

    // Use absolute paths to bypass CWD issues in nested tools
    runner.sh_ref("rm /work/existing_dir/file.txt").ok();

    // Test rmdir on directory containing only a whiteout
    // Use rm -r which uses unlinkat with AT_REMOVEDIR
    runner.sh_ref("rm -r /work/existing_dir").ok();

    assert!(!runner.upper("/work", "existing_dir/file.txt").is_file());
    assert!(!runner.upper("/work", "existing_dir").is_dir());
    assert_eq!(
        read_to_string(runner.upper("/work", ".wh.existing_dir"))?,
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
    let runner = gauntlet.runner();

    runner
        .sh_ref("echo ' - append' >> /work/read_only.txt")
        .ok();

    assert_eq!(
        read_to_string(runner.upper("/work", "read_only.txt"))?,
        "I am immutable - append\n",
        "File should have been copied up and appended",
    );

    assert_eq!(
        read_to_string(runner.lower("/work", "read_only.txt"))?,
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
    let runner = gauntlet.runner();

    runner.sh_ref("rm /work/read_only.txt").ok();
    assert!(runner.upper("/work", ".wh.read_only.txt").is_file());

    runner
        .sh_ref("echo -n 'resurrected' > /work/read_only.txt")
        .ok();

    assert!(!runner.upper("/work", ".wh.read_only.txt").exists());
    assert_eq!(
        read_to_string(runner.upper("/work", "read_only.txt"))?,
        "resurrected",
        "File should have been resurrected with expected content",
    );
    assert_eq!(
        read_to_string(runner.lower("/work", "read_only.txt"))?,
        "I am immutable",
        "Lower file should remain unchanged",
    );

    Ok(())
}

#[apply(gauntlet_test)]
fn test_deep_nesting(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));
    let runner = gauntlet.runner();

    runner.sh_ref("mkdir -p /work/a/b/c/d/e").ok();
    runner.sh_ref("touch /work/a/b/c/d/e/anchor").ok();
    runner.sh_ref("stat -c %n /work/a/b/c/d/e/anchor").ok();

    assert!(runner.upper("/work", "a/b/c/d/e/anchor").is_file());

    Ok(())
}

#[apply(gauntlet_test)]
fn test_batch_operations(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));
    let runner = gauntlet.runner();

    runner
        .sh_ref("for i in $(seq 1 20); do touch /work/file_$i.txt; done")
        .ok();

    for i in 1..=20 {
        let filename = format!("file_{}.txt", i);
        assert!(
            runner.upper("/work", &filename).is_file(),
            "Upper file 1-20 ({}) should have been created",
            filename,
        );
    }

    runner
        .sh_ref("for i in $(seq 1 10); do echo -n mutation_$i > /work/file_$i.txt; done")
        .ok();

    for i in 1..=10 {
        let filename = format!("file_{}.txt", i);
        let content = read_to_string(runner.upper("/work", &filename))?;
        assert_eq!(
            content,
            format!("mutation_{}", i),
            "Upper file 1-10 ({}) should be mutated",
            filename,
        );
    }

    for i in 11..=20 {
        let filename = format!("file_{}.txt", i);
        let content = read_to_string(runner.upper("/work", &filename))?;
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
    let runner = gauntlet.runner();

    runner.sh_ref("ln -s /work/read_only.txt /work/link").ok();
    runner.sh_ref("grep immutable /work/link").ok();

    let target = read_link(runner.upper("/work", "link"))?;
    assert_eq!(&*target.to_string_lossy(), "/work/read_only.txt");

    Ok(())
}

#[apply(gauntlet_test)]
fn test_rename_between_upper_dirs(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));
    let runner = gauntlet.runner();

    runner.sh_ref("mkdir /work/dir1 /work/dir2").ok();
    runner.sh_ref("touch /work/dir1/item").ok();
    runner
        .sh_ref("mv /work/dir1/item /work/dir2/item_moved")
        .ok();

    assert!(!runner.upper("/work", "dir1/item").exists());
    assert!(runner.upper("/work", "dir1").is_dir());
    assert!(runner.upper("/work", "dir2/item_moved").is_file());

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
    let runner = gauntlet.runner();

    // 1. Delete the file from the overlay (creates a whiteout in upper)
    runner.sh_ref("rm /work/logical_empty/victim").ok();

    // 2. rmdir the parent. The lower layer still has the physical file, but the overlay is
    //    logically empty because of the whiteout.
    runner.sh_ref("rmdir /work/logical_empty").ok();

    // 3. Verify the directory is gone from the guest view
    assert!(!runner.upper("/work", "logical_empty").exists());

    Ok(())
}

/// Verifies that rmdir correctly fails on directories containing real files.
/// This tests that we don't falsely claim success when virtual rmdir can't
/// help. Covers the error propagation path: when rmdir_virtual can't clean the
/// directory, the original ENOTEMPTY should propagate to the caller.
#[apply(gauntlet_test)]
fn test_rmdir_fails_on_truly_nonempty(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));
    let runner = gauntlet.runner();

    // Create a directory with real files (not whiteouts)
    runner.sh_ref("mkdir /work/real_dir").ok();
    runner.sh_ref("touch /work/real_dir/real_file.txt").ok();

    // Try to rmdir without deleting the file first - should fail with ENOTEMPTY
    runner.sh_ref("rmdir /work/real_dir").exit(1);

    // Directory should still exist
    assert!(runner.upper("/work", "real_dir").is_dir());
    assert!(runner.upper("/work", "real_dir/real_file.txt").is_file());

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
    let runner = gauntlet.runner();

    runner
        .sh_ref("rm /work/lower_only_dir/file.txt && rmdir /work/lower_only_dir")
        .ok();

    // The directory should no longer exist in the guest view
    assert!(!runner.upper("/work", "lower_only_dir").exists());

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
    let runner = gauntlet.runner();

    let parent_dir = "/work/test_cycle_parent";
    let lock_dir = format!("{}/test_lock", parent_dir);

    // Run the mkdir/create file/remove file/rmdir sequence 3 times.
    // The bug was triggered on the 2nd iteration before the fix.
    for iteration in 1..=3 {
        // mkdir should trigger copy-up of test_cycle_parent to upper,
        // then create test_lock inside it in upper layer
        runner.sh_ref(format!("mkdir {}", lock_dir)).ok();

        // Verify the lock directory was created in upper layer
        assert!(
            runner
                .upper("/work", "test_cycle_parent/test_lock")
                .is_dir(),
            "Iteration {}: Lock directory should exist in upper layer after mkdir",
            iteration
        );

        // Create a file inside test_lock with unique content per iteration
        let owner_file = format!("{}/owner", lock_dir);
        let expected_content = format!("content{}", iteration);
        runner
            .sh_ref(format!("echo '{}' > {}", expected_content, owner_file))
            .ok();
        let owner_path = runner.upper("/work", "test_cycle_parent/test_lock/owner");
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
        runner.sh_ref(format!("rm {}", owner_file)).ok();
        assert!(
            !runner
                .upper("/work", "test_cycle_parent/test_lock/owner")
                .exists(),
            "Iteration {}: Owner file should be removed",
            iteration
        );
        // No whiteout for the file since it never existed in lower
        assert!(
            !runner
                .upper("/work", "test_cycle_parent/test_lock/.wh.owner")
                .exists(),
            "Iteration {}: Whiteout for owner file should NOT exist",
            iteration
        );

        // rmdir should succeed
        runner.sh_ref(format!("rmdir {}", lock_dir)).ok();

        // Verify the directory was removed
        assert!(
            !runner
                .upper("/work", "test_cycle_parent/test_lock")
                .exists(),
            "Iteration {}: Lock directory should be removed after rmdir",
            iteration
        );
    }

    // 6. CRITICAL: There should be NO whiteout for the lock directory
    // because lock never existed in lower layer, so no need to whiteout
    assert!(
        !runner
            .upper("/work", "test_cycle_parent/.wh.test_lock")
            .exists(),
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
    let runner = gauntlet.runner();

    // Trigger copy-up and change permissions via chmod.
    runner.sh_ref("chmod 600 /work/read_only.txt").ok();

    assert!(
        runner.upper("/work", "read_only.txt").exists(),
        "File should be copied-up"
    );
    assert_eq!(
        runner.upper("/work", "read_only.txt").metadata()?.mode(),
        0o100600,
        "File should have been copied up with modified rights applied"
    );
    // Lower file mode should be preserved as-is (its value depends on
    // the platform's umask when the file was first created).
    let lower_orig = runner.lower("/work", "read_only.txt").metadata()?.mode();
    assert_ne!(
        lower_orig, 0o100600,
        "Lower file must differ from the chmod'd upper file",
    );
    assert_eq!(
        runner.lower("/work", "read_only.txt").metadata()?.mode(),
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
    let runner = gauntlet.runner();

    // Record lower file mtime before copy-up
    let lower = runner.lower("/work", "timestamps.txt");
    let lower_mtime = lower.metadata()?.modified()?;

    // Trigger copy-up via chmod (which does NOT modify timestamps unlike touch)
    runner.sh_ref("chmod a+r /work/timestamps.txt").ok();

    let upper = runner.upper("/work", "timestamps.txt");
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
    use gauntlet::AutoTmpOverlayLayerSpec::{Lower, Upper};

    let mut a_upper = None;
    let mut a_lower = None;
    let gauntlet_a = gauntlet.with_tmp_overlay_mount("/work", &[Lower, Upper], |i| {
        write(i.lower("base.txt"), "l0-base")?;
        write(i.lower("gone.txt"), "l0-gone")?;
        write(i.lower("untouched.txt"), "l0-untouched")?;
        fs::create_dir_all(i.lower("opaque"))?;
        write(i.lower("opaque/hidden.txt"), "l0-hidden")?;
        a_upper = Some(i.upper(""));
        a_lower = Some(i.lower(""));
        Ok(())
    });

    // ── Guest A's session ──
    gauntlet_a
        .runner()
        .sh_ref(
            "echo a-base > /work/base.txt && touch /work/new.txt \
             && rm /work/gone.txt && rm /work/opaque/hidden.txt",
        )
        .ok();
    gauntlet_a
        .runner()
        .sh_ref("cat /work/base.txt")
        .ok()
        .stdout(|o| o.contains("a-base"));
    gauntlet_a.runner().sh_ref("test ! -e /work/gone.txt").ok();

    // ── Guest B: [L0, upperA-as-frozen-lower, upperB] ──
    let up_b = gauntlet.tmp.create_mnt_pt_dir("/work", "snapshot-up");
    let frozen = a_upper.unwrap();
    let gauntlet_b = gauntlet.with_mounts(vec![Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: a_lower.unwrap(),
            },
            OverlayLayer::Lower {
                path: frozen.clone(),
            },
            OverlayLayer::Upper { path: up_b },
        ],
    }]);

    // B sees A's session exactly:
    gauntlet_b
        .runner()
        .sh_ref("cat /work/base.txt")
        .ok()
        .stdout(|o| o.contains("a-base"));
    gauntlet_b.runner().sh_ref("test -e /work/new.txt").ok();
    gauntlet_b.runner().sh_ref("test ! -e /work/gone.txt").ok(); // A's whiteout suppresses L0
    gauntlet_b
        .runner()
        .sh_ref("test ! -e /work/opaque/hidden.txt")
        .ok(); // A's delete suppresses L0
    gauntlet_b
        .runner()
        .sh_ref("test -e /work/untouched.txt")
        .ok(); // untouched L0 survives

    // ── B's session: mutations must land in upperB ──
    gauntlet_b
        .runner()
        .sh_ref("echo b-base > /work/base.txt")
        .ok(); // copy-up to upperB
    gauntlet_b.runner().sh_ref("rm /work/new.txt").ok(); // whiteout in B masks A's layer
    gauntlet_b.runner().sh_ref("touch /work/gone.txt").ok(); // resurrection in B

    gauntlet_b
        .runner()
        .sh_ref("cat /work/base.txt")
        .ok()
        .stdout(|o| o.contains("b-base"));
    gauntlet_b.runner().sh_ref("test ! -e /work/new.txt").ok();
    gauntlet_b.runner().sh_ref("test -e /work/gone.txt").ok();

    // ── The frozen layer is untouched by B's session ──
    // A's whiteout survives (B's `touch` resurrected in B's own upper, not by
    // deleting the frozen marker).
    assert!(
        frozen.join(".wh.gone.txt").is_file(),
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
    use gauntlet::AutoTmpOverlayLayerSpec::{Lower, Upper};

    let mut gen1_upper = None;
    let mut l0 = None;
    let g1 = gauntlet.with_tmp_overlay_mount("/work", &[Lower, Upper], |i| {
        write(i.lower("base.txt"), "l0")?;
        write(i.lower("killed-in-gen2.txt"), "l0")?;
        gen1_upper = Some(i.upper(""));
        l0 = Some(i.lower(""));
        Ok(())
    });
    // gen1: modify base, create gen1-only, kill killed-in-gen2.
    g1.runner()
        .sh_ref("echo gen1 > /work/base.txt && touch /work/gen1-only.txt && rm /work/killed-in-gen2.txt")
        .ok();

    let g2 = gauntlet.with_mounts(vec![Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower { path: l0.unwrap() },
            OverlayLayer::Lower {
                path: gen1_upper.unwrap(),
            },
            OverlayLayer::Upper {
                path: gauntlet.tmp.create_mnt_pt_dir("/work", "snap2-up"),
            },
        ],
    }]);
    // gen2: create gen2-only.
    g2.runner().sh_ref("touch /work/gen2-only.txt").ok();
    let gen2_upper = g2.overlay("/work").upper("");

    // gen3: [L0, gen1, gen2, upper3]
    let g3 = gauntlet.with_mounts(vec![Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: lower_at(&g2, 0),
            },
            OverlayLayer::Lower {
                path: lower_at(&g2, 1),
            },
            OverlayLayer::Lower { path: gen2_upper },
            OverlayLayer::Upper {
                path: gauntlet.tmp.create_mnt_pt_dir("/work", "snap3-up"),
            },
        ],
    }]);

    // gen3 sees: gen1's base, gen1-only, gen2-only, killed-in-gen2 gone.
    g3.runner()
        .sh_ref("cat /work/base.txt")
        .ok()
        .stdout(|o| o.contains("gen1"));
    g3.runner().sh_ref("test -e /work/gen1-only.txt").ok();
    g3.runner().sh_ref("test -e /work/gen2-only.txt").ok();
    g3.runner()
        .sh_ref("test ! -e /work/killed-in-gen2.txt")
        .ok();
    Ok(())
}

/// Snapshot with an opaque directory: A replaces a lower dir wholesale
/// (rm + recreate → opaque marker); B must not see the lower dir's original
/// content, only A's replacement, and B's additions land above it.
#[apply(gauntlet_test)]
fn test_snapshot_opaque_dir(#[case] gauntlet: Gauntlet) -> Result<()> {
    use gauntlet::AutoTmpOverlayLayerSpec::{Lower, Upper};

    let mut a_upper = None;
    let mut a_lower = None;
    let gauntlet_a = gauntlet.with_tmp_overlay_mount("/work", &[Lower, Upper], |i| {
        fs::create_dir_all(i.lower("dir"))?;
        write(i.lower("dir/hidden.txt"), "l0-hidden")?;
        a_upper = Some(i.upper(""));
        a_lower = Some(i.lower(""));
        Ok(())
    });
    // A adds a file to the lower dir (copy-up into A's upper, which becomes
    // the frozen layer), then the dir is made opaque — the same marker a
    // delete-and-recreate would leave, seeded host-side like the existing
    // opaque-dir e2e tests.
    gauntlet_a
        .runner()
        .sh_ref("touch /work/dir/visible.txt")
        .ok();
    write(a_upper.as_ref().unwrap().join("dir/.wh..wh..opq"), "")?;
    assert!(
        a_upper.as_ref().unwrap().join("dir/.wh..wh..opq").is_file(),
        "the opaque marker must sit in A's upper (the future frozen layer)"
    );

    let gauntlet_b = gauntlet.with_mounts(vec![Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: a_lower.unwrap(),
            },
            OverlayLayer::Lower {
                path: a_upper.unwrap(),
            },
            OverlayLayer::Upper {
                path: gauntlet.tmp.create_mnt_pt_dir("/work", "opq-up"),
            },
        ],
    }]);

    // B sees only A's replacement — the lower dir's original content is hidden.
    gauntlet_b
        .runner()
        .sh_ref("test -e /work/dir/visible.txt")
        .ok();
    gauntlet_b
        .runner()
        .sh_ref("test ! -e /work/dir/hidden.txt")
        .ok();

    // B adds to the opaque dir — visible on top.
    gauntlet_b
        .runner()
        .sh_ref("touch /work/dir/b-added.txt")
        .ok();
    gauntlet_b
        .runner()
        .sh_ref("test -e /work/dir/b-added.txt")
        .ok();
    gauntlet_b
        .runner()
        .sh_ref("test ! -e /work/dir/hidden.txt")
        .ok();
    Ok(())
}

/// A snapshot with BOTH a whiteout and a copy-up in the frozen layer,
/// verified via readdir (ls) rather than individual paths.
#[apply(gauntlet_test)]
fn test_snapshot_readdir_merged(#[case] gauntlet: Gauntlet) -> Result<()> {
    use gauntlet::AutoTmpOverlayLayerSpec::{Lower, Upper};

    let mut a_upper = None;
    let mut a_lower = None;
    let gauntlet_a = gauntlet.with_tmp_overlay_mount("/work", &[Lower, Upper], |i| {
        write(i.lower("l0-only.txt"), "l0")?;
        write(i.lower("gone.txt"), "l0")?;
        a_upper = Some(i.upper(""));
        a_lower = Some(i.lower(""));
        Ok(())
    });
    gauntlet_a
        .runner()
        .sh_ref("rm /work/gone.txt && touch /work/a-only.txt")
        .ok();

    let gauntlet_b = gauntlet.with_mounts(vec![Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: a_lower.unwrap(),
            },
            OverlayLayer::Lower {
                path: a_upper.unwrap(),
            },
            OverlayLayer::Upper {
                path: gauntlet.tmp.create_mnt_pt_dir("/work", "ls-up"),
            },
        ],
    }]);

    gauntlet_b
        .runner()
        .sh_ref("ls /work")
        .ok()
        .stdout(|o| o.contains_all(&["l0-only.txt", "a-only.txt"]));
    // The whiteouted name is absent from the merged listing AND the path.
    gauntlet_b
        .runner()
        .sh_ref("ls /work | grep -c gone.txt")
        .exit(1);
    gauntlet_b.runner().sh_ref("test ! -e /work/gone.txt").ok();
    Ok(())
}

// Helper for the multi-generation flows: read a lower layer's host path back
// from a mounted overlay's inspector (0 = bottom).
fn lower_at(gauntlet: &Gauntlet, idx: usize) -> PathBuf {
    gauntlet
        .overlay("/work")
        .layer(OverlayLayerKind::Lower, idx)
}

/// Overlay whiteout resurrection semantics: non-creating writes on whiteouted
/// names return `ENOENT` without resurrecting, while `O_CREAT|O_EXCL`, `mkdir`,
/// `symlink`, `link`, `mknod`, and frozen-layer `mkdir` resurrect cleanly with
/// opaque directory markers.
#[apply(gauntlet_test)]
fn test_overlay_whiteout_resurrection_and_non_creating_writes(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let lo = ovl_tmp.path().join("lo");
    let up = ovl_tmp.path().join("up");
    fs::create_dir_all(lo.join("gone_dir"))?;
    fs::create_dir_all(&up)?;
    fs::write(lo.join("gone.txt"), "lower_gone")?;
    fs::write(lo.join("gone_sym"), "lower_sym")?;
    fs::write(lo.join("gone_link"), "lower_link")?;
    fs::write(lo.join("gone_fifo"), "lower_fifo")?;
    fs::write(lo.join("gone_dir/old_secret.txt"), "secret")?;

    let frz_tmp = tempfile::tempdir()?;
    let frz_l0 = frz_tmp.path().join("l0");
    let frz_l1 = frz_tmp.path().join("l1");
    let frz_up = frz_tmp.path().join("up");
    fs::create_dir_all(frz_l0.join("fdir"))?;
    fs::create_dir_all(&frz_l1)?;
    fs::create_dir_all(&frz_up)?;
    fs::write(frz_l0.join("fdir/secret.txt"), "frozen_secret")?;
    fs::write(frz_l1.join(".wh.fdir"), "")?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s11a"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lo },
            mirage::tracer::vfs::OverlayLayer::Upper { path: up },
        ],
    });
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s11f"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: frz_l0 },
            mirage::tracer::vfs::OverlayLayer::Lower { path: frz_l1 },
            mirage::tracer::vfs::OverlayLayer::Upper { path: frz_up },
        ],
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let allow_link = host_allows_hard_link(ovl_tmp.path());
    let allow_fifo = host_allows_mkfifo(ovl_tmp.path());
    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(
        &mirage,
        |(allow_link, allow_fifo): (bool, bool)| -> GuestResult<(), String> {
            let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
            let mut failures = Vec::new();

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
            if fd >= 0 || last_err() != libc::ENOENT {
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                }
                failures.push(format!(
                    "open(whiteout, O_WRONLY): expected (-1, ENOENT), got ({fd}, {})",
                    last_err()
                ));
            }
            if unsafe { libc::chmod(c"/ovl_s11a/gone.txt".as_ptr(), 0o600) } != -1
                || last_err() != libc::ENOENT
            {
                failures.push(format!(
                    "chmod(whiteout): expected ENOENT, got {}",
                    last_err()
                ));
            }
            if unsafe { libc::truncate(c"/ovl_s11a/gone.txt".as_ptr(), 0) } != -1
                || last_err() != libc::ENOENT
            {
                failures.push(format!(
                    "truncate(whiteout): expected ENOENT, got {}",
                    last_err()
                ));
            }
            if std::path::Path::new("/ovl_s11a/gone.txt").exists() {
                failures.push("non-creating write resurrected /ovl_s11a/gone.txt".into());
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
                failures.push(format!(
                    "open(whiteout, O_CREAT|O_EXCL): expected ok, got err={}",
                    last_err()
                ));
            } else {
                let msg = b"resurrected";
                unsafe {
                    libc::write(fd, msg.as_ptr().cast(), msg.len());
                    libc::close(fd);
                }
                match fs::read_to_string("/ovl_s11a/gone.txt") {
                    Ok(s) if s == "resurrected" => {}
                    other => failures.push(format!("read resurrected file: {other:?}")),
                }
            }

            // 3. mkdir on whiteouted dir MUST succeed and stay opaque (old lower file hidden).
            if unsafe { libc::mkdir(c"/ovl_s11a/gone_dir".as_ptr(), 0o755) } != 0 {
                failures.push(format!("mkdir(whiteouted gone_dir) failed: {}", last_err()));
            } else {
                if std::path::Path::new("/ovl_s11a/gone_dir/old_secret.txt").exists() {
                    failures.push("mkdir resurrection leaked lower old_secret.txt".into());
                }
                let entries: Vec<_> = fs::read_dir("/ovl_s11a/gone_dir")
                    .map(|rd| rd.flatten().collect())
                    .unwrap_or_default();
                if !entries.is_empty() {
                    failures.push(format!(
                        "resurrected gone_dir not empty: {:?}",
                        entries.iter().map(|e| e.file_name()).collect::<Vec<_>>()
                    ));
                }
            }

            // 4. symlink, link, mkfifo on whiteouted names MUST succeed.
            if let Err(e) = std::os::unix::fs::symlink("gone.txt", "/ovl_s11a/gone_sym") {
                failures.push(format!("symlink(whiteout) failed: {e}"));
            }
            if allow_link && let Err(e) = fs::hard_link("/ovl_s11a/gone.txt", "/ovl_s11a/gone_link")
            {
                failures.push(format!("link(whiteout) failed: {e}"));
            }
            if allow_fifo && unsafe { libc::mkfifo(c"/ovl_s11a/gone_fifo".as_ptr(), 0o644) } != 0 {
                failures.push(format!("mkfifo(whiteout) failed: {}", last_err()));
            }

            // 5. Frozen-layer whiteout resurrection via mkdir MUST create opaque dir.
            if unsafe { libc::mkdir(c"/ovl_s11f/fdir".as_ptr(), 0o755) } != 0 {
                failures.push(format!(
                    "mkdir(frozen-whiteouted fdir) failed: {}",
                    last_err()
                ));
            } else {
                if std::path::Path::new("/ovl_s11f/fdir/secret.txt").exists() {
                    failures.push("frozen-layer mkdir resurrection leaked l0 secret.txt".into());
                }
                let entries: Vec<_> = fs::read_dir("/ovl_s11f/fdir")
                    .map(|rd| rd.flatten().collect())
                    .unwrap_or_default();
                if !entries.is_empty() {
                    failures.push(format!(
                        "frozen resurrected fdir not empty: {:?}",
                        entries.iter().map(|e| e.file_name()).collect::<Vec<_>>()
                    ));
                }
            }

            if !failures.is_empty() {
                return Err(failures.join("\n"));
            }
            Ok(())
        }
    );
    let _: () = probe.run((allow_link, allow_fifo))?;
    Ok(())
}

/// Overlay `unlink`/`rmdir` fidelity: file-vs-dir validation before whiteout,
/// merged-dir `ENOTEMPTY` without deleting inner whiteouts, `Links::Stop` in
/// `rmdir_virtual`, deep lower-only `unlink`, RO overlay `EROFS`, and lower
/// dangling symlink whiteout.
#[apply(gauntlet_test)]
fn test_overlay_unlink_rmdir_type_emptiness_deep_ro_and_dangling_symlink(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let lo = ovl_tmp.path().join("lo");
    let up = ovl_tmp.path().join("up");
    fs::create_dir_all(lo.join("lower_dir"))?;
    fs::create_dir_all(lo.join("merged_dir"))?;
    fs::create_dir_all(lo.join("empty_dir"))?;
    fs::create_dir_all(lo.join("partial_dir"))?;
    fs::create_dir_all(lo.join("deep/a/b/c"))?;
    fs::create_dir_all(up.join("merged_dir"))?;
    fs::write(lo.join("lower_file"), "lf")?;
    fs::write(lo.join("lower_dir/inside.txt"), "in")?;
    fs::write(lo.join("merged_dir/m.txt"), "m")?;
    fs::write(lo.join("partial_dir/a.txt"), "a")?;
    fs::write(lo.join("partial_dir/b.txt"), "b")?;
    fs::write(lo.join("deep/a/b/c/leaf.txt"), "leaf")?;
    std::os::unix::fs::symlink("empty_dir", lo.join("sym_to_empty"))?;
    std::os::unix::fs::symlink("/nonexistent_target_s11", lo.join("dangling_sym"))?;

    let ro_lo = tempfile::tempdir()?;
    fs::write(ro_lo.path().join("ro.txt"), "ro")?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s11b"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lo },
            mirage::tracer::vfs::OverlayLayer::Upper { path: up },
        ],
    });
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ro_ovl_s11"),
        layers: vec![mirage::tracer::vfs::OverlayLayer::Lower {
            path: ro_lo.path().to_path_buf(),
        }],
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let mut failures = Vec::new();

        // 1. unlink on lower_dir and merged_dir -> EISDIR, neither hidden!
        for d in ["/ovl_s11b/lower_dir", "/ovl_s11b/merged_dir"] {
            let c = std::ffi::CString::new(d).unwrap();
            if unsafe { libc::unlink(c.as_ptr()) } != -1 || last_err() != libc::EISDIR {
                failures.push(format!(
                    "unlink({d}): expected (-1, EISDIR), got err={}",
                    last_err()
                ));
            }
            if !std::path::Path::new(d).is_dir() {
                failures.push(format!("unlink({d}) hid/removed directory!"));
            }
        }

        // 2. rmdir on lower_file and symlink-to-dir -> ENOTDIR, targets intact!
        if unsafe { libc::rmdir(c"/ovl_s11b/lower_file".as_ptr()) } != -1
            || last_err() != libc::ENOTDIR
        {
            failures.push(format!(
                "rmdir(lower_file): expected ENOTDIR, got {}",
                last_err()
            ));
        }
        if !std::path::Path::new("/ovl_s11b/lower_file").exists() {
            failures.push("rmdir(lower_file) deleted lower_file!".into());
        }
        if unsafe { libc::rmdir(c"/ovl_s11b/sym_to_empty".as_ptr()) } != -1
            || last_err() != libc::ENOTDIR
        {
            failures.push(format!(
                "rmdir(sym_to_empty): expected ENOTDIR, got {}",
                last_err()
            ));
        }
        if !std::path::Path::new("/ovl_s11b/empty_dir").is_dir() {
            failures.push("rmdir(sym_to_empty) followed symlink and deleted empty_dir!".into());
        }

        // 3. rmdir on non-empty lower_dir -> ENOTEMPTY
        if unsafe { libc::rmdir(c"/ovl_s11b/lower_dir".as_ptr()) } != -1
            || last_err() != libc::ENOTEMPTY
        {
            failures.push(format!(
                "rmdir(lower_dir): expected ENOTEMPTY, got {}",
                last_err()
            ));
        }
        if !std::path::Path::new("/ovl_s11b/lower_dir/inside.txt").exists() {
            failures.push("rmdir(lower_dir) wiped non-empty lower_dir!".into());
        }

        // 4. Failed rmdir on partial_dir must NOT resurrect previously deleted a.txt!
        fs::remove_file("/ovl_s11b/partial_dir/a.txt").map_err(|e| format!("remove a.txt: {e}"))?;
        if unsafe { libc::rmdir(c"/ovl_s11b/partial_dir".as_ptr()) } != -1
            || last_err() != libc::ENOTEMPTY
        {
            failures.push(format!(
                "rmdir(partial_dir): expected ENOTEMPTY, got {}",
                last_err()
            ));
        }
        if std::path::Path::new("/ovl_s11b/partial_dir/a.txt").exists() {
            failures.push("failed rmdir(partial_dir) resurrected deleted a.txt!".into());
        }

        // 5. Deep lower-only unlink creates missing upper parent chain.
        if let Err(e) = fs::remove_file("/ovl_s11b/deep/a/b/c/leaf.txt") {
            failures.push(format!("deep lower-only unlink failed: {e}"));
        } else if std::path::Path::new("/ovl_s11b/deep/a/b/c/leaf.txt").exists() {
            failures.push("deep lower-only leaf.txt still visible after unlink".into());
        }

        // 6. RO overlay unlink returns EROFS (not EACCES).
        if unsafe { libc::unlink(c"/ro_ovl_s11/ro.txt".as_ptr()) } != -1
            || last_err() != libc::EROFS
        {
            failures.push(format!(
                "unlink(/ro_ovl_s11/ro.txt): expected EROFS, got {}",
                last_err()
            ));
        }

        // 7. Upper entry shadowing lower dangling symlink -> unlink must whiteout it.
        fs::remove_file("/ovl_s11b/dangling_sym").map_err(|e| format!("rm dsym 1: {e}"))?;
        fs::write("/ovl_s11b/dangling_sym", "upper_reg").map_err(|e| format!("write dsym: {e}"))?;
        fs::remove_file("/ovl_s11b/dangling_sym").map_err(|e| format!("rm dsym 2: {e}"))?;
        if fs::symlink_metadata("/ovl_s11b/dangling_sym").is_ok() {
            failures.push("unlinking upper entry resurrected lower dangling symlink!".into());
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// Overlay `NAME_MAX` (255-byte) filename support across copy-up, unlink,
/// readdir, and resurrection, plus literal `.wh.*` and `.mirage_*` guest
/// filenames without metadata collision.
#[apply(gauntlet_test)]
fn test_overlay_name_max_255_and_literal_wh_mirage_filenames(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let lo = ovl_tmp.path().join("lo");
    let up = ovl_tmp.path().join("up");
    fs::create_dir_all(&lo)?;
    fs::create_dir_all(&up)?;
    let long_name = "a".repeat(255);
    fs::write(lo.join(&long_name), "lower_255")?;
    fs::write(lo.join("foo"), "real_foo")?;
    fs::write(lo.join("keep_me"), "still_visible")?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s11c"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lo },
            mirage::tracer::vfs::OverlayLayer::Upper { path: up },
        ],
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut failures = Vec::new();
        let long_name = "a".repeat(255);
        let long_path = format!("/ovl_s11c/{long_name}");

        // 1. Copy-up + write + read on 255-byte filename
        if let Err(e) = fs::write(&long_path, "upper_255") {
            failures.push(format!("write 255B file failed: {e}"));
        } else if fs::read_to_string(&long_path).ok().as_deref() != Some("upper_255") {
            failures.push("read back 255B file mismatch".into());
        }

        // 2. Unlink 255-byte file (hashed whiteout), verify hidden in stat & readdir
        if let Err(e) = fs::remove_file(&long_path) {
            failures.push(format!("remove_file 255B failed: {e}"));
        } else {
            if std::path::Path::new(&long_path).exists() {
                failures.push("255B file still exists after unlink".into());
            }
            let names: std::collections::HashSet<String> = fs::read_dir("/ovl_s11c")
                .map(|rd| {
                    rd.flatten()
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            if names.contains(&long_name) {
                failures.push("255B file still visible in readdir after unlink".into());
            }
            if names.iter().any(|n| n.starts_with(".wh.")) {
                failures.push(format!("whiteout leaked into readdir: {names:?}"));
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
                failures.push(format!(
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
                failures.push(format!("write({p}) failed: {e}"));
                continue;
            }
            match fs::read_to_string(&p) {
                Ok(s) if s == content => {}
                other => failures.push(format!("read({p}): expected {content}, got {other:?}")),
            }
        }
        // Real lower `foo` and `keep_me` must NOT be hidden by literal `.wh.foo` / `.wh..wh..opq`!
        if fs::read_to_string("/ovl_s11c/foo").ok().as_deref() != Some("real_foo") {
            failures.push("literal .wh.foo hid lower file /ovl_s11c/foo!".into());
        }
        if fs::read_to_string("/ovl_s11c/keep_me").ok().as_deref() != Some("still_visible") {
            failures.push("literal .wh..wh..opq made /ovl_s11c opaque!".into());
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
                failures.push(format!("readdir missing {expected}: {names:?}"));
            }
        }
        if let Err(e) = fs::remove_file("/ovl_s11c/.wh.foo") {
            failures.push(format!("remove_file(.wh.foo) failed: {e}"));
        } else if std::path::Path::new("/ovl_s11c/.wh.foo").exists() {
            failures.push(".wh.foo still exists after unlink".into());
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// `rename` / `renameat2` pre-mutation validation (self-rename, missing source,
/// cross-mount `EXDEV`, RO `EROFS`, file-vs-dir `EISDIR`/`ENOTDIR`, non-empty
/// target `ENOTEMPTY`, ancestor cycle `EINVAL`) and `renameat2` flags
/// (`RENAME_NOREPLACE`, `RENAME_EXCHANGE`, `RENAME_WHITEOUT`/invalid `EINVAL`).
#[apply(gauntlet_test)]
fn test_rename_validation_self_missing_exdev_types_cycles_and_renameat2_flags(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let lo = ovl_tmp.path().join("lo");
    let up = ovl_tmp.path().join("up");
    fs::create_dir_all(lo.join("src_dir"))?;
    fs::create_dir_all(lo.join("empty_dir"))?;
    fs::create_dir_all(lo.join("nonempty_dir"))?;
    fs::create_dir_all(lo.join("exch_dir"))?;
    fs::create_dir_all(&up)?;
    fs::write(lo.join("a.txt"), "a_data")?;
    fs::write(lo.join("keep.txt"), "keep_data")?;
    fs::write(lo.join("nonempty_dir/child.txt"), "nonempty")?;
    fs::write(lo.join("exch_file.txt"), "exch_f_data")?;
    fs::write(lo.join("exch_dir/inside.txt"), "exch_d_data")?;
    std::os::unix::fs::symlink("empty_dir", lo.join("sym_to_dir"))?;

    let other_rw = tempfile::tempdir()?;
    let ro_dir = tempfile::tempdir()?;
    fs::write(ro_dir.path().join("ro.txt"), "ro_data")?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s12a"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lo.clone() },
            mirage::tracer::vfs::OverlayLayer::Upper { path: up },
        ],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/other_s12"),
        host: other_rw.path().to_path_buf(),
        mode: Some(AccessMode::ReadWrite),
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/ro_s12"),
        host: ro_dir.path().to_path_buf(),
        mode: Some(AccessMode::ReadOnly),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        const RENAME_NOREPLACE: u32 = 1;
        const RENAME_EXCHANGE: u32 = 2;
        const RENAME_WHITEOUT: u32 = 4;

        let sys_renameat2 = mirage::registry::generated::Sysnr::renameat2.id() as libc::c_long;
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let r2 = |a: &std::ffi::CStr, b: &std::ffi::CStr, flags: u32| -> (i64, i32) {
            let rc = unsafe {
                libc::syscall(
                    sys_renameat2,
                    libc::AT_FDCWD,
                    a.as_ptr(),
                    libc::AT_FDCWD,
                    b.as_ptr(),
                    flags,
                ) as i64
            };
            (rc, if rc == 0 { 0 } else { last_err() })
        };

        let mut failures = Vec::new();

        // 1. Self-rename is a no-op; file must stay intact.
        let (rc, err) = r2(c"/ovl_s12a/a.txt", c"/ovl_s12a/a.txt", 0);
        if rc != 0 || fs::read_to_string("/ovl_s12a/a.txt").ok().as_deref() != Some("a_data") {
            failures.push(format!(
                "self-rename failed or damaged a.txt: rc={rc} err={err}"
            ));
        }

        // 2. Missing source -> ENOENT, existing target untouched!
        let (rc, err) = r2(c"/ovl_s12a/missing", c"/ovl_s12a/keep.txt", 0);
        if rc != -1 || err != libc::ENOENT {
            failures.push(format!("missing src: expected ENOENT, got ({rc}, {err})"));
        }
        if fs::read_to_string("/ovl_s12a/keep.txt").ok().as_deref() != Some("keep_data") {
            failures.push("missing src rename destroyed keep.txt!".into());
        }

        // 3. Cross-mount rename -> EXDEV, source untouched!
        let (rc, err) = r2(c"/ovl_s12a/a.txt", c"/other_s12/a.txt", 0);
        if rc != -1 || err != libc::EXDEV {
            failures.push(format!(
                "cross-mount rename: expected EXDEV, got ({rc}, {err})"
            ));
        }
        if fs::read_to_string("/ovl_s12a/a.txt").ok().as_deref() != Some("a_data") {
            failures.push("failed cross-mount rename damaged a.txt!".into());
        }

        // 4. RO mount rename -> EROFS.
        let (rc, err) = r2(c"/ro_s12/ro.txt", c"/ro_s12/ro2.txt", 0);
        if rc != -1 || err != libc::EROFS {
            failures.push(format!("ro rename: expected EROFS, got ({rc}, {err})"));
        }

        // 5. File over dir -> EISDIR; dir over file -> ENOTDIR; dir over symlink -> ENOTDIR.
        let (rc, err) = r2(c"/ovl_s12a/a.txt", c"/ovl_s12a/empty_dir", 0);
        if rc != -1 || err != libc::EISDIR {
            failures.push(format!("file over dir: expected EISDIR, got ({rc}, {err})"));
        }
        let (rc, err) = r2(c"/ovl_s12a/src_dir", c"/ovl_s12a/a.txt", 0);
        if rc != -1 || err != libc::ENOTDIR {
            failures.push(format!(
                "dir over file: expected ENOTDIR, got ({rc}, {err})"
            ));
        }
        if fs::read_to_string("/ovl_s12a/a.txt").ok().as_deref() != Some("a_data") {
            failures.push("failed dir-over-file destroyed a.txt!".into());
        }
        let (rc, err) = r2(c"/ovl_s12a/src_dir", c"/ovl_s12a/sym_to_dir", 0);
        if rc != -1 || err != libc::ENOTDIR {
            failures.push(format!(
                "dir over symlink: expected ENOTDIR, got ({rc}, {err})"
            ));
        }
        if fs::symlink_metadata("/ovl_s12a/sym_to_dir").is_err() {
            failures.push("failed dir-over-symlink destroyed sym_to_dir!".into());
        }

        // 6. Dir over non-empty dir -> ENOTEMPTY; ancestor cycle -> EINVAL.
        let (rc, err) = r2(c"/ovl_s12a/src_dir", c"/ovl_s12a/nonempty_dir", 0);
        if rc != -1 || (err != libc::ENOTEMPTY && err != libc::EEXIST) {
            failures.push(format!(
                "dir over nonempty: expected ENOTEMPTY, got ({rc}, {err})"
            ));
        }
        let (rc, err) = r2(c"/ovl_s12a/src_dir", c"/ovl_s12a/src_dir/sub", 0);
        if rc != -1 || err != libc::EINVAL {
            failures.push(format!(
                "ancestor cycle: expected EINVAL, got ({rc}, {err})"
            ));
        }

        // 7. RENAME_NOREPLACE, invalid flags, RENAME_WHITEOUT
        let (rc, err) = r2(c"/ovl_s12a/a.txt", c"/ovl_s12a/keep.txt", RENAME_NOREPLACE);
        if rc != -1 || err != libc::EEXIST {
            failures.push(format!(
                "RENAME_NOREPLACE existing: expected EEXIST, got ({rc}, {err})"
            ));
        }
        if fs::read_to_string("/ovl_s12a/keep.txt").ok().as_deref() != Some("keep_data") {
            failures.push("RENAME_NOREPLACE overwrote keep.txt!".into());
        }
        let (rc, err) = r2(c"/ovl_s12a/a.txt", c"/ovl_s12a/a.txt", RENAME_NOREPLACE);
        if rc != -1 || err != libc::EEXIST {
            failures.push(format!(
                "RENAME_NOREPLACE self: expected EEXIST, got ({rc}, {err})"
            ));
        }
        let (rc, err) = r2(
            c"/ovl_s12a/a.txt",
            c"/ovl_s12a/fresh_nr.txt",
            RENAME_NOREPLACE,
        );
        if rc != 0 {
            failures.push(format!("RENAME_NOREPLACE fresh failed: ({rc}, {err})"));
        }
        for (label, bad_flags) in [
            ("NOREPLACE|EXCHANGE", RENAME_NOREPLACE | RENAME_EXCHANGE),
            ("WHITEOUT", RENAME_WHITEOUT),
            ("unknown 0x100", 0x100),
        ] {
            let (rc, err) = r2(c"/ovl_s12a/fresh_nr.txt", c"/ovl_s12a/keep.txt", bad_flags);
            if rc != -1 || err != libc::EINVAL {
                failures.push(format!(
                    "renameat2({label}): expected EINVAL, got ({rc}, {err})"
                ));
            }
        }

        // 8. RENAME_EXCHANGE (missing -> ENOENT; lower file <-> lower dir -> swapped!)
        let (rc, err) = r2(c"/ovl_s12a/missing", c"/ovl_s12a/keep.txt", RENAME_EXCHANGE);
        if rc != -1 || err != libc::ENOENT {
            failures.push(format!(
                "RENAME_EXCHANGE missing: expected ENOENT, got ({rc}, {err})"
            ));
        }
        let (rc, err) = r2(
            c"/ovl_s12a/exch_file.txt",
            c"/ovl_s12a/exch_dir",
            RENAME_EXCHANGE,
        );
        if rc != 0 {
            failures.push(format!("RENAME_EXCHANGE file<->dir failed: ({rc}, {err})"));
        } else {
            if !std::path::Path::new("/ovl_s12a/exch_file.txt").is_dir()
                || fs::read_to_string("/ovl_s12a/exch_file.txt/inside.txt")
                    .ok()
                    .as_deref()
                    != Some("exch_d_data")
            {
                failures.push("RENAME_EXCHANGE: exch_file.txt did not become exch_dir!".into());
            }
            if fs::read_to_string("/ovl_s12a/exch_dir").ok().as_deref() != Some("exch_f_data") {
                failures.push("RENAME_EXCHANGE: exch_dir did not become exch_file.txt!".into());
            }
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;

    // Lower layer must remain untouched.
    assert!(lo.join("exch_file.txt").is_file());
    assert!(lo.join("exch_dir").is_dir());
    Ok(())
}

/// Renaming a merged overlay directory preserves lower+upper entries, respects
/// whiteouts, preserves symlinks/FIFOs/modes, marks destination opaque over
/// shadowed lower dirs, and updates tracked `cwd` and `fd_paths`.
#[apply(gauntlet_test)]
fn test_rename_merged_dir_preserves_lower_specials_and_updates_cwd_fd_paths(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    let ovl_tmp = tempfile::tempdir()?;
    let lo = ovl_tmp.path().join("lo");
    let up = ovl_tmp.path().join("up");
    fs::create_dir_all(lo.join("mdir/sub"))?;
    fs::create_dir_all(lo.join("dst_dir"))?;
    fs::create_dir_all(&up)?;
    fs::write(lo.join("mdir/lo.txt"), "from_lower")?;
    fs::write(lo.join("mdir/deleted.txt"), "should_stay_deleted")?;
    fs::write(lo.join("mdir/sub/deep.txt"), "deep_lower")?;
    fs::write(lo.join("mdir/mode.txt"), "mode_file")?;
    fs::set_permissions(lo.join("mdir/mode.txt"), fs::Permissions::from_mode(0o640))?;
    std::os::unix::fs::symlink("lo.txt", lo.join("mdir/sym"))?;
    let allow_fifo = host_allows_mkfifo(ovl_tmp.path());
    if allow_fifo {
        let fifo_c = std::ffi::CString::new(lo.join("mdir/my_fifo").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o644) }, 0);
    }
    // Empty target dir in lower (to test renaming over existing lower dir -> opaque!)
    // We leave dst_dir empty in lower so rename over dst_dir succeeds, AND test a
    // whiteouted lower dir dst_wh with old_stale.txt inside.
    fs::create_dir_all(lo.join("dst_wh"))?;
    fs::write(lo.join("dst_wh/old_stale.txt"), "stale")?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s12b"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lo },
            mirage::tracer::vfs::OverlayLayer::Upper { path: up },
        ],
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(
        &mirage,
        |allow_fifo: bool| -> GuestResult<(), String> {
            let mut failures = Vec::new();

            // Mutate /ovl_s12b/mdir in upper so it is a merged (upper + lower) directory.
            fs::write("/ovl_s12b/mdir/up.txt", "from_upper")
                .map_err(|e| format!("write up: {e}"))?;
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
                failures.push("old /ovl_s12b/mdir still exists after rename".into());
            }
            if fs::read_to_string("/ovl_s12b/dst_wh/lo.txt")
                .ok()
                .as_deref()
                != Some("from_lower")
            {
                failures.push("lower-only file lo.txt vanished on merged dir rename!".into());
            }
            if fs::read_to_string("/ovl_s12b/dst_wh/up.txt")
                .ok()
                .as_deref()
                != Some("from_upper")
            {
                failures.push("upper-only file up.txt missing after merged dir rename!".into());
            }
            if fs::read_to_string("/ovl_s12b/dst_wh/sub/deep.txt")
                .ok()
                .as_deref()
                != Some("deep_lower")
            {
                failures.push("nested sub/deep.txt vanished on merged dir rename!".into());
            }
            if std::path::Path::new("/ovl_s12b/dst_wh/deleted.txt").exists() {
                failures.push("whiteouted deleted.txt resurrected on merged dir rename!".into());
            }
            if std::path::Path::new("/ovl_s12b/dst_wh/old_stale.txt").exists() {
                failures.push("destination was not marked opaque: old_stale.txt leaked!".into());
            }
            match fs::read_link("/ovl_s12b/dst_wh/sym") {
                Ok(t) if t == std::path::Path::new("lo.txt") => {}
                other => failures.push(format!("symlink not preserved: {other:?}")),
            }
            if allow_fifo {
                match fs::symlink_metadata("/ovl_s12b/dst_wh/my_fifo") {
                    Ok(m) if m.file_type().is_fifo() => {}
                    other => failures.push(format!("FIFO not preserved: {other:?}")),
                }
            }
            match fs::symlink_metadata("/ovl_s12b/dst_wh/mode.txt") {
                Ok(m) if (m.permissions().mode() & 0o777) == 0o640 => {}
                other => failures.push(format!("mode 0640 not preserved: {other:?}")),
            }

            // Verify CWD and open dirfd were updated to follow the renamed directory!
            let cwd = std::env::current_dir().map_err(|e| format!("getcwd: {e}"))?;
            if cwd != std::path::Path::new("/ovl_s12b/dst_wh/sub") {
                failures.push(format!(
                    "getcwd after dir rename: expected /ovl_s12b/dst_wh/sub, got {}",
                    cwd.display()
                ));
            }
            match fs::read_link(format!("/proc/self/fd/{sub_fd}")) {
            Ok(p) if p == std::path::Path::new("/ovl_s12b/dst_wh/sub") => {}
            other => failures.push(format!(
                "readlink(/proc/self/fd/{sub_fd}) after dir rename: expected /ovl_s12b/dst_wh/sub, got {other:?}"
            )),
        }
            unsafe { libc::close(sub_fd) };

            if !failures.is_empty() {
                return Err(failures.join("\n"));
            }
            Ok(())
        }
    );
    let _: () = probe(allow_fifo)?;
    Ok(())
}

/// CoW copy-up must handle non-regular files (FIFO, socket, symlink) without
/// deadlocking/failing, preserve timestamps/xattrs/modes on `0444`/`0000` files
/// and copied-up directories (including `0555` parents), preserve pre-existing
/// hard links and `link()` lower-layer isolation + cross-mount `EXDEV`, keep
/// `st_ino` stable across copy-up, and avoid copying up lower files when
/// `mknod` fails with `EEXIST`.
#[apply(gauntlet_test)]
fn test_cow_copyup_specials_metadata_hardlinks_and_inode_stability(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    let tmp = tempfile::tempdir()?;
    let lo = tmp.path().join("lo");
    let up = tmp.path().join("up");
    let other = tmp.path().join("other");
    fs::create_dir_all(lo.join("ro_dir"))?;
    fs::create_dir_all(lo.join("sticky_dir"))?;
    fs::create_dir_all(&up)?;
    fs::create_dir_all(&other)?;

    let allow_fifo = host_allows_mkfifo(tmp.path());
    let allow_sock = host_allows_mknod_sock(tmp.path());
    let allow_link = host_allows_hard_link(tmp.path());

    // FIFO and UNIX socket in lower (when permitted by host SELinux policy).
    if allow_fifo {
        let fifo_c = std::ffi::CString::new(lo.join("lo.fifo").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o640) }, 0);
    }
    if allow_sock {
        let sock_c = std::ffi::CString::new(lo.join("lo.sock").to_str().unwrap()).unwrap();
        assert_eq!(
            unsafe { libc::mknod(sock_c.as_ptr(), libc::S_IFSOCK | 0o644, 0) },
            0
        );
    }

    // 0444 lower file with custom mtime and (if supported) xattr.
    let f444 = lo.join("ro444.txt");
    fs::write(&f444, "readonly_data")?;
    let f444_c = std::ffi::CString::new(f444.to_str().unwrap()).unwrap();
    let xattr_supported = unsafe {
        libc::lsetxattr(
            f444_c.as_ptr(),
            c"user.mirage_s13".as_ptr(),
            c"preserved".as_ptr().cast(),
            9,
            0,
        )
    } == 0;
    let custom_times = [
        libc::timespec {
            tv_sec: 1_600_000_000,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: 1_600_000_000,
            tv_nsec: 0,
        },
    ];
    assert_eq!(
        unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                f444_c.as_ptr(),
                custom_times.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        },
        0
    );
    fs::set_permissions(&f444, fs::Permissions::from_mode(0o444))?;

    // 0000 empty lower file.
    let f000 = lo.join("mode000.txt");
    fs::write(&f000, "")?;
    fs::set_permissions(&f000, fs::Permissions::from_mode(0o000))?;

    // 0555 directory containing a writable 0644 file; sticky 01750 directory.
    fs::write(lo.join("ro_dir/inner.txt"), "inner_lo")?;
    fs::set_permissions(
        lo.join("ro_dir/inner.txt"),
        fs::Permissions::from_mode(0o644),
    )?;
    fs::set_permissions(lo.join("ro_dir"), fs::Permissions::from_mode(0o555))?;
    fs::set_permissions(lo.join("sticky_dir"), fs::Permissions::from_mode(0o1750))?;
    fs::write(lo.join("sticky_dir/child.txt"), "child_lo")?;

    // Inode stability file, link() source, mknod EEXIST file, and pre-existing hard links.
    fs::write(lo.join("ino_stable.txt"), "v1")?;
    fs::write(lo.join("link_src.txt"), "link_lo")?;
    fs::write(lo.join("mknod_exists.txt"), "do_not_copyup")?;
    fs::write(lo.join("hl_a.txt"), "hl_orig")?;
    if allow_link {
        fs::hard_link(lo.join("hl_a.txt"), lo.join("hl_b.txt"))?;
    }

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s13"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lo.clone() },
            mirage::tracer::vfs::OverlayLayer::Upper { path: up.clone() },
        ],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/other_s13"),
        host: other,
        mode: Some(AccessMode::ReadWrite),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |(
        xattr_supported,
        allow_fifo,
        allow_sock,
        allow_link,
    ): (bool, bool, bool, bool)|
     -> GuestResult<(), String> {
        let mut failures = Vec::new();
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);

        // 1. Copy-up of FIFO and socket (must not deadlock or fail ENXIO!).
        if allow_fifo {
            if let Err(e) =
                fs::set_permissions("/ovl_s13/lo.fifo", fs::Permissions::from_mode(0o600))
            {
                failures.push(format!("chmod lower FIFO failed: {e}"));
            } else if let Ok(m) = fs::symlink_metadata("/ovl_s13/lo.fifo")
                && (!m.file_type().is_fifo() || (m.mode() & 0o777) != 0o600)
            {
                failures.push(format!("copied-up FIFO corrupted: mode={:#o}", m.mode()));
            }
        }

        if allow_sock {
            if let Err(e) =
                fs::set_permissions("/ovl_s13/lo.sock", fs::Permissions::from_mode(0o600))
            {
                failures.push(format!("chmod lower socket failed: {e}"));
            } else if let Ok(m) = fs::symlink_metadata("/ovl_s13/lo.sock")
                && (!m.file_type().is_socket() || (m.mode() & 0o777) != 0o600)
            {
                failures.push(format!("copied-up socket corrupted: mode={:#o}", m.mode()));
            }
        }

        // 2. 0444 lower file preserves custom mtime and xattr across copy-up.
        if let Err(e) = fs::set_permissions("/ovl_s13/ro444.txt", fs::Permissions::from_mode(0o644))
        {
            failures.push(format!("chmod 0444 lower failed: {e}"));
        } else {
            let meta = fs::symlink_metadata("/ovl_s13/ro444.txt").unwrap();
            if meta.mtime() != 1_600_000_000 {
                failures.push(format!(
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
                    failures.push(format!(
                        "0444 copy-up dropped xattr: n={n} err={}",
                        last_err()
                    ));
                }
            }
        }

        // 3. 0000 empty lower file copy-up via chmod.
        if let Err(e) =
            fs::set_permissions("/ovl_s13/mode000.txt", fs::Permissions::from_mode(0o644))
        {
            failures.push(format!("chmod 0000 lower file failed: {e}"));
        }

        // 4. Writing to 0644 file inside 0555 lower dir succeeds and keeps dir modes!
        if let Err(e) = fs::write("/ovl_s13/ro_dir/inner.txt", "inner_up") {
            failures.push(format!("write inside 0555 lower dir failed: {e}"));
        } else if let Ok(dm) = fs::symlink_metadata("/ovl_s13/ro_dir")
            && (dm.mode() & 0o777) != 0o555
        {
            failures.push(format!(
                "copied-up 0555 dir lost mode: got {:#o}",
                dm.mode() & 0o777
            ));
        }

        if let Err(e) = fs::write("/ovl_s13/sticky_dir/child.txt", "child_up") {
            failures.push(format!("write inside sticky_dir failed: {e}"));
        } else if let Ok(dm) = fs::symlink_metadata("/ovl_s13/sticky_dir")
            && (dm.mode() & 0o1777) != 0o1750
        {
            failures.push(format!(
                "copied-up sticky dir lost mode: expected 01750, got {:#o}",
                dm.mode() & 0o1777
            ));
        }

        // 5. CoW inode stability: st_ino before write == st_ino after write!
        let ino_before = fs::symlink_metadata("/ovl_s13/ino_stable.txt")
            .map_err(|e| format!("stat before: {e}"))?
            .ino();
        fs::write("/ovl_s13/ino_stable.txt", "v2").map_err(|e| format!("write ino_stable: {e}"))?;
        let ino_after = fs::symlink_metadata("/ovl_s13/ino_stable.txt")
            .map_err(|e| format!("stat after: {e}"))?
            .ino();
        if ino_before != ino_after {
            failures.push(format!(
                "CoW changed st_ino: before={ino_before}, after={ino_after}"
            ));
        }

        // 6. Pre-existing lower hard-link preservation.
        if allow_link {
            let hl_ino_before = fs::symlink_metadata("/ovl_s13/hl_a.txt").unwrap().ino();
            fs::write("/ovl_s13/hl_a.txt", "hl_updated").map_err(|e| format!("write hl_a: {e}"))?;
            if fs::read_to_string("/ovl_s13/hl_b.txt").ok().as_deref() != Some("hl_updated") {
                failures.push("hard-linked lower peer hl_b did not see write to hl_a!".into());
            }
            fs::write("/ovl_s13/hl_b.txt", "hl_from_b").map_err(|e| format!("write hl_b: {e}"))?;
            if fs::read_to_string("/ovl_s13/hl_a.txt").ok().as_deref() != Some("hl_from_b") {
                failures.push("hard-linked lower peer hl_a did not see write to hl_b!".into());
            }
            let hl_a_ino = fs::symlink_metadata("/ovl_s13/hl_a.txt").unwrap().ino();
            let hl_b_ino = fs::symlink_metadata("/ovl_s13/hl_b.txt").unwrap().ino();
            if hl_a_ino != hl_b_ino || hl_a_ino != hl_ino_before {
                failures.push(format!(
                    "hard-link inodes diverged: before={hl_ino_before} a={hl_a_ino} b={hl_b_ino}"
                ));
            }

            // 7. link() on lower file copies up src (lower untouched) + cross-mount EXDEV.
            if let Err(e) = fs::hard_link("/ovl_s13/link_src.txt", "/ovl_s13/link_dst.txt") {
                failures.push(format!("hard_link on lower file failed: {e}"));
            } else {
                fs::write("/ovl_s13/link_dst.txt", "linked_write")
                    .map_err(|e| format!("write link_dst: {e}"))?;
                if fs::read_to_string("/ovl_s13/link_src.txt").ok().as_deref()
                    != Some("linked_write")
                {
                    failures.push("link_src did not reflect write to link_dst!".into());
                }
            }
            let cross_err = fs::hard_link("/ovl_s13/link_src.txt", "/other_s13/cross.txt")
                .err()
                .and_then(|e| e.raw_os_error());
            if cross_err != Some(libc::EXDEV) {
                failures.push(format!(
                    "cross-mount link expected EXDEV, got {cross_err:?}"
                ));
            }
        }

        // 8. mknod on existing lower file -> EEXIST (and upper must not get a copy-up!).
        if allow_fifo {
            let rc = unsafe { libc::mkfifo(c"/ovl_s13/mknod_exists.txt".as_ptr(), 0o644) };
            if rc != -1 || last_err() != libc::EEXIST {
                failures.push(format!(
                    "mkfifo on existing lower file: expected (-1, EEXIST), got ({rc}, {})",
                    last_err()
                ));
            }
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe.run((xattr_supported, allow_fifo, allow_sock, allow_link))?;

    // Restore 0755 on ro_dir in lower for TempDir cleanup, and verify lower immutability.
    fs::set_permissions(lo.join("ro_dir"), fs::Permissions::from_mode(0o755))?;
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

    let tmp = tempfile::tempdir()?;
    let lower = tmp.path().join("lower");
    let upper = tmp.path().join("upper");
    fs::create_dir_all(lower.join("keep_dir"))?;
    fs::create_dir_all(lower.join(".ssh"))?;
    fs::create_dir_all(lower.join("nested"))?;
    fs::create_dir_all(lower.join("hard_hidden"))?;
    fs::create_dir_all(upper.join("hard_hidden"))?;
    fs::write(lower.join("visible.txt"), b"vis")?;
    fs::write(lower.join(".ssh/id_rsa"), b"lower_secret_key")?;
    fs::write(lower.join("nested/secret.key"), b"nested_secret")?;
    fs::write(lower.join("nested/public.txt"), b"nested_pub")?;
    fs::write(lower.join("hard_hidden/data.txt"), b"hard_lower")?;
    fs::write(upper.join("hard_hidden/up_data.txt"), b"hard_upper")?;

    let mirage = mirage::Mirage::new().mount(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower {
                path: lower.clone(),
            },
            mirage::tracer::vfs::OverlayLayer::Absent {
                path: std::path::PathBuf::from(".ssh"),
            },
            mirage::tracer::vfs::OverlayLayer::Absent {
                path: std::path::PathBuf::from("nested/secret.key"),
            },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: upper.clone(),
            },
            mirage::tracer::vfs::OverlayLayer::Absent {
                path: std::path::PathBuf::from("hard_hidden"),
            },
        ],
    });

    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut errs: Vec<String> = Vec::new();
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
            if unsafe { libc::rename(p.as_ptr(), c"/ovl/renamed".as_ptr()) } == 0
                || c_errno() != Some(libc::ENOENT)
            {
                errs.push(format!("rename src {ps} must be ENOENT"));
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
            errs.push("open(O_CREAT) /ovl/.ssh/new_key must be ENOENT".into());
        }
        if unsafe { libc::mkdir(c"/ovl/.ssh/new_dir".as_ptr(), 0o700) } == 0
            || c_errno() != Some(libc::ENOENT)
        {
            errs.push("mkdir /ovl/.ssh/new_dir must be ENOENT".into());
        }
        if list_dir("/ovl") != vec!["keep_dir", "nested", "visible.txt"] {
            errs.push(format!("initial /ovl entries: {:?}", list_dir("/ovl")));
        }
        if std::fs::metadata("/ovl").unwrap().nlink() != 4 {
            errs.push(format!(
                "expected initial /ovl nlink=4, got {}",
                std::fs::metadata("/ovl").unwrap().nlink()
            ));
        }
        if list_dir("/ovl/nested") != vec!["public.txt"] {
            errs.push(format!(
                "initial /ovl/nested entries: {:?}",
                list_dir("/ovl/nested")
            ));
        }

        // 2. Recreate .ssh in upper -> no lower leak -> rmdir reverts to absent.
        if unsafe { libc::mkdir(c"/ovl/.ssh".as_ptr(), 0o700) } != 0 {
            errs.push(format!("mkdir /ovl/.ssh failed: {:?}", c_errno()));
        } else {
            if !list_dir("/ovl").contains(&".ssh".to_string()) {
                errs.push(".ssh missing from /ovl after mkdir".into());
            }
            if std::fs::metadata("/ovl").unwrap().nlink() != 5 {
                errs.push(format!(
                    "expected /ovl nlink=5 after mkdir .ssh, got {}",
                    std::fs::metadata("/ovl").unwrap().nlink()
                ));
            }
            if !list_dir("/ovl/.ssh").is_empty() {
                errs.push(format!(
                    "/ovl/.ssh leaked lower entries: {:?}",
                    list_dir("/ovl/.ssh")
                ));
            }
            if errno_of(std::fs::metadata("/ovl/.ssh/id_rsa")) != Some(libc::ENOENT) {
                errs.push("/ovl/.ssh/id_rsa leaked after mkdir".into());
            }
            if let Err(e) = std::fs::write("/ovl/.ssh/fresh_key", b"new_key") {
                errs.push(format!("write /ovl/.ssh/fresh_key failed: {e}"));
            }
            match std::fs::read_to_string("/ovl/.ssh/fresh_key") {
                Ok(s) if s == "new_key" => {}
                other => errs.push(format!("unexpected fresh_key: {other:?}")),
            }
            if errno_of(std::fs::remove_dir("/ovl/.ssh")) != Some(libc::ENOTEMPTY) {
                errs.push("rmdir non-empty /ovl/.ssh must be ENOTEMPTY".into());
            }
            if let Err(e) = std::fs::remove_file("/ovl/.ssh/fresh_key") {
                errs.push(format!("remove fresh_key failed: {e}"));
            }
            if let Err(e) = std::fs::remove_dir("/ovl/.ssh") {
                errs.push(format!("rmdir /ovl/.ssh failed: {e}"));
            }
            if errno_of(std::fs::metadata("/ovl/.ssh")) != Some(libc::ENOENT) {
                errs.push("/ovl/.ssh must revert to ENOENT after rmdir".into());
            }
            if errno_of(std::fs::metadata("/ovl/.ssh/id_rsa")) != Some(libc::ENOENT) {
                errs.push("/ovl/.ssh/id_rsa must remain ENOENT after rmdir".into());
            }
            if list_dir("/ovl").contains(&".ssh".to_string()) {
                errs.push(".ssh must disappear from /ovl after rmdir".into());
            }
            if std::fs::metadata("/ovl").unwrap().nlink() != 4 {
                errs.push("expected /ovl nlink=4 after rmdir .ssh".into());
            }
        }

        // 3. Same-mount rename(2) into masked paths (zero EXDEV, zero lower leak).
        if let Err(e) = std::fs::write("/ovl/tmp_key", b"renamed_secret") {
            errs.push(format!("write /ovl/tmp_key failed: {e}"));
        } else if unsafe {
            libc::rename(c"/ovl/tmp_key".as_ptr(), c"/ovl/nested/secret.key".as_ptr())
        } != 0
        {
            errs.push(format!(
                "same-mount rename into masked nested/secret.key failed: {:?}",
                c_errno()
            ));
        } else {
            match std::fs::read_to_string("/ovl/nested/secret.key") {
                Ok(s) if s == "renamed_secret" => {}
                other => errs.push(format!("unexpected renamed secret.key: {other:?}")),
            }
            if let Err(e) = std::fs::remove_file("/ovl/nested/secret.key") {
                errs.push(format!("unlink /ovl/nested/secret.key failed: {e}"));
            }
            if errno_of(std::fs::metadata("/ovl/nested/secret.key")) != Some(libc::ENOENT) {
                errs.push("lower nested/secret.key resurfaced after unlink".into());
            }
        }

        if let Err(e) = std::fs::create_dir("/ovl/src_dir") {
            errs.push(format!("mkdir /ovl/src_dir failed: {e}"));
        } else if let Err(e) = std::fs::write("/ovl/src_dir/a.txt", b"a") {
            errs.push(format!("write /ovl/src_dir/a.txt failed: {e}"));
        } else if unsafe { libc::rename(c"/ovl/src_dir".as_ptr(), c"/ovl/.ssh".as_ptr()) } != 0 {
            errs.push(format!(
                "same-mount rename dir into masked .ssh failed: {:?}",
                c_errno()
            ));
        } else {
            match std::fs::read_to_string("/ovl/.ssh/a.txt") {
                Ok(s) if s == "a" => {}
                other => errs.push(format!("unexpected /ovl/.ssh/a.txt: {other:?}")),
            }
            if errno_of(std::fs::metadata("/ovl/.ssh/id_rsa")) != Some(libc::ENOENT) {
                errs.push("lower .ssh/id_rsa leaked after dir rename".into());
            }
            let _ = std::fs::remove_file("/ovl/.ssh/a.txt");
            if let Err(e) = std::fs::remove_dir("/ovl/.ssh") {
                errs.push(format!("rmdir /ovl/.ssh after rename failed: {e}"));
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
                errs.push(format!("stat {ps} must be ENOENT"));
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
            errs.push("open(O_CREAT) /ovl/hard_hidden must be EROFS".into());
        }
        if unsafe { libc::mkdir(c"/ovl/hard_hidden".as_ptr(), 0o755) } == 0
            || c_errno() != Some(libc::EROFS)
        {
            errs.push("mkdir /ovl/hard_hidden must be EROFS".into());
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
            errs.push("open(O_CREAT) /ovl/hard_hidden/new must be ENOENT".into());
        }
        if let Err(e) = std::fs::write("/ovl/rename_src", b"x") {
            errs.push(format!("write /ovl/rename_src failed: {e}"));
        } else if unsafe { libc::rename(c"/ovl/rename_src".as_ptr(), c"/ovl/hard_hidden".as_ptr()) }
            == 0
            || c_errno() != Some(libc::EROFS)
        {
            errs.push(format!(
                "rename into above-:up hard_hidden must be EROFS, got {:?}",
                c_errno()
            ));
        }

        if !errs.is_empty() {
            return Err(errs.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;

    // Host lower & masked upper must remain completely untouched, with no whiteout pollution.
    assert_eq!(fs::read(lower.join(".ssh/id_rsa"))?, b"lower_secret_key");
    assert_eq!(fs::read(lower.join("nested/secret.key"))?, b"nested_secret");
    assert_eq!(fs::read(lower.join("hard_hidden/data.txt"))?, b"hard_lower");
    assert_eq!(
        fs::read(upper.join("hard_hidden/up_data.txt"))?,
        b"hard_upper"
    );
    assert!(!upper.join(".wh..ssh").exists());
    assert!(!upper.join("nested/.wh.secret.key").exists());

    Ok(())
}
