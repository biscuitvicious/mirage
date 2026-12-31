use std::{
    ffi::CStr,
    fs::{self, read_to_string, write},
    io, mem,
    os::unix::{fs::symlink, prelude::*},
};

use crate::{GAUNTLET_ENV, case_mirage, find_unused_fd, gauntlet_test, is_perm_denied};
use gauntlet::{Result, *};
use mirage::{AccessMode, GuestResult, register_guest_entrypoint};
use nix::{
    errno::Errno,
    unistd::{getgid, getuid},
};
use rstest::rstest;
use rstest_reuse::apply;

#[apply(gauntlet_test)]
fn test_faccessat_copy_up(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("read_only.txt"), "I am immutable")?;

        Ok(())
    });
    let runner = gauntlet.runner();
    let work = runner.overlay("/work");

    // 1. Check access with W_OK
    runner.sh_ref("[ -w /work/read_only.txt ]").ok();

    // 2. Verify copy-up did NOT happen yet
    assert!(!work.upper("read_only.txt").exists());

    // 5. Actually write
    runner
        .sh_ref("echo -n ': append' >> /work/read_only.txt")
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
    // File is NOT executable, so [ -x ... ] returns 1 (false)
    // Exit code 1 means the test condition failed (file not executable)
    gauntlet
        .with_tmp_bind_mount("/work", AccessMode::ReadOnly, |bind| {
            write(bind.join("not_executable.txt"), "#!/bin/bash\necho hello")?;

            Ok(())
        })
        .runner()
        .sh_ref("[ -x /work/not_executable.txt ]")
        .exit(1);

    Ok(())
}

/// Verifies that faccessat returns True for valid permissions.
#[apply(gauntlet_test)]
fn test_faccessat_valid_permissions(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", None, |bind| {
        write(bind.join("writable_file.txt"), "content")?;

        Ok(())
    });
    let runner = gauntlet.runner();

    // Test write access (W_OK = 2) - should return 0 (access granted)
    runner
        .scout("access /work/writable_file.txt 2".args())
        .ok()
        .stdout(|o| o.contains("access"));

    // Test read access (R_OK = 4) - should return 0 (access granted)
    runner
        .scout("access /work/writable_file.txt 4".args())
        .ok()
        .stdout(|o| o.contains("access"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_stat_symlinks(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |work| {
        write(work.lower("target.txt"), "target content")?;
        symlink("target.txt", work.lower("link_to_target"))?;

        Ok(())
    });
    let runner = gauntlet.runner();

    runner.sh_ref("ls -l /work/link_to_target").ok();

    runner.sh_ref("[ -L /work/link_to_target ]").ok();

    Ok(())
}

#[apply(gauntlet_test)]
fn test_utimensat_nofollow(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |work| {
        write(work.lower("target.txt"), "target content")?;
        symlink("target.txt", work.lower("link_to_target"))?;

        Ok(())
    });
    let runner = gauntlet.runner();

    // Use mirage test scout to invoke utimensat with AT_SYMLINK_NOFOLLOW
    // This sets mtime to 2000000000 seconds (Feb 18, 2033)
    runner
        .scout("utime /work/link_to_target 2000000000".args())
        .ok();

    // Verify symlink mtime was changed (but not target)
    assert_eq!(
        runner
            .upper("/work", "link_to_target")
            .symlink_metadata()?
            .mtime(),
        2000000000_i64
    );

    // Verify original symlink mtime in lower layer was NOT changed
    assert_ne!(
        runner
            .lower("/work", "link_to_target")
            .symlink_metadata()?
            .mtime(),
        2000000000_i64
    );

    // Verify target was NOT modified (remains unchanged in lower layer, not copied
    // up)
    assert!(!runner.upper("/work", "target.txt").exists());
    assert_ne!(
        runner
            .lower("/work", "target.txt")
            .symlink_metadata()?
            .mtime(),
        2000000000_i64
    );

    Ok(())
}

/// Test stat on transparent path
#[apply(gauntlet_test)]
fn test_stat_transparent_fallback(#[case] gauntlet: Gauntlet) -> Result<()> {
    let (gauntlet, host_path) = gauntlet.with_tmp_identity_mount(AccessMode::ReadWrite);

    let host_file = host_path.join("file.txt");
    write(&host_file, "content")?;

    // stat on transparent path should work (host handles it)
    gauntlet
        .runner()
        .sh_ref(format!("stat {}", host_file.display()))
        .ok();

    Ok(())
}

/// Test stat on fully virtualized path
#[apply(gauntlet_test)]
fn test_stat_fully_virtualized(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .runner()
        .sh_ref("touch /work/stat_test.txt && ls -l /work/stat_test.txt")
        .ok();

    Ok(())
}

/// Test stat on partially virtualized path
#[apply(gauntlet_test)]
fn test_stat_partial_virtualization(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .with_basic_tmp_overlay_mount("/work/outer/inner", |_| Ok(()))
        .runner()
        .sh_ref("touch /work/outer/inner/file.txt && ls -l /work/outer/inner/file.txt")
        .ok();

    Ok(())
}

#[apply(gauntlet_test)]
fn test_stat_consistency(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |overlay| {
            write(overlay.lower("read_only.txt"), "I am immutable")?;

            Ok(())
        })
        .runner()
        .sh_ref("test $(stat -c %s /work/read_only.txt) -eq 14 && echo 'new content' > /work/read_only.txt && test $(stat -c %s /work/read_only.txt) -eq 12")
        .ok();

    Ok(())
}

/// Test fstat on a file in an overlay mount.
/// This exercises fd-based stat which needs special handling - the fd
/// is opened via openat (path-based, intercepted) then fstat (fd-based)
/// must return the correct stat data for the virtualized path.
#[apply(gauntlet_test)]
fn test_fstat_on_overlay_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    // fstat should work - opens the file via openat, then calls fstat on the fd
    // Verify the stat output shows the correct file
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |overlay| {
            write(overlay.lower("fstat_target.txt"), "fstat content")?;
            Ok(())
        })
        .runner()
        .scout("fstat /work/fstat_target.txt".args())
        .ok()
        .stdout(|o| o.contains("fstat").contains("mode="));

    Ok(())
}

/// Test fstat on a file in the upper layer (after copy-up).
#[apply(gauntlet_test)]
fn test_fstat_after_copy_up(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("to_copy_up.txt"), "original")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    // Modify the file to trigger copy-up
    runner.sh_ref("echo 'modified' > /work/to_copy_up.txt").ok();

    // fstat should still work on the copied-up file
    runner
        .scout("fstat /work/to_copy_up.txt".args())
        .ok()
        .stdout(|o| o.contains("fstat").contains("mode="));

    Ok(())
}

/// Test fstat on a virtual directory (virtual ancestor).
/// The fd is a synthetic fd created for the virtual ancestor,
/// and fstat should return synthetic stat data as if it were a real directory.
#[apply(gauntlet_test)]
fn test_fstat_on_virtual_ancestor(#[case] gauntlet: Gauntlet) -> Result<()> {
    // /work/child_a is a virtual ancestor - open returns synthetic fd
    // fstat on that fd should return synthetic stat data
    gauntlet
        .with_tmp_bind_mount("/work/child_a/grandchild_b", AccessMode::ReadOnly, |bind| {
            write(bind.join("file.txt"), "test content")?;
            Ok(())
        })
        .runner()
        .scout("fstat /work/child_a".args())
        .ok()
        .stdout(|o| o.contains("fstat").contains("mode="));

    Ok(())
}

/// Test fchmod on a real file - passes through to kernel.
///
/// fchmod is in the BPF filter, intercepted by the fd virtualization handler.
/// For real fds (from open), the handler lets the syscall pass through to
/// kernel.
#[apply(gauntlet_test)]
fn test_fchmod_real_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        let path = overlay.upper("test_file.txt");
        write(&path, "test content")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .scout("fchmod 755 /work/test_file.txt".args())
        .ok()
        .stdout(|o| o.contains("fchmod").contains("ok"));

    assert_eq!(
        runner.upper("/work", "test_file.txt").metadata()?.mode(),
        0o100755,
        "Mode should be 755 after fchmod"
    );

    Ok(())
}

/// Test fchmod returns EBUSY on mount points (both virtual ancestors and bind
/// mounts).
///
/// /work/child_a is a virtual ancestor — open returns synthetic fd → EBUSY.
/// /work/child_a/grandchild_b is a real bind-mounted directory → EBUSY (mount
/// point).
#[apply(gauntlet_test)]
fn test_fchmod_synthetic_vs_real_fd(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet =
        gauntlet.with_tmp_bind_mount("/work/child_a/grandchild_b", AccessMode::ReadOnly, |bind| {
            write(bind.join("file.txt"), "test content")?;
            fs::set_permissions(bind, fs::Permissions::from_mode(0o700))?;
            Ok(())
        });
    let runner = gauntlet.runner();

    runner
        .scout("fchmod 755 /work/child_a".args())
        .exit(Errno::EBUSY as i32);

    runner
        .scout("fchmod 755 /work/child_a/grandchild_b".args())
        .exit(Errno::EBUSY as i32);

    assert_eq!(
        runner.bind("/work/child_a/grandchild_b").metadata()?.mode(),
        0o40700,
        "Mount point mode should remain 700 after failed fchmod"
    );

    Ok(())
}

/// Test fchmod failure on nonexistent file.
#[apply(gauntlet_test)]
fn test_fchmod_nonexistent_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()))
        .runner()
        .scout("fchmod 644 /work/nonexistent.txt".args())
        .exit(Errno::ENOENT as i32);

    Ok(())
}

/// Test fchmod on existing file in read-only bind mount returns EROFS and mode
/// is unchanged.
#[apply(gauntlet_test)]
fn test_fchmod_readonly_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", AccessMode::ReadOnly, |bind| {
        write(bind.join("real.txt"), "content")?;
        fs::set_permissions(bind.join("real.txt"), fs::Permissions::from_mode(0o600))?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .scout("fchmod 755 /work/real.txt".args())
        .exit(Errno::EROFS as i32);

    assert_eq!(
        runner.bind("/work").join("real.txt").metadata()?.mode(),
        0o100600,
        "File mode should remain 600 after failed fchmod on read-only mount"
    );

    Ok(())
}

// --- futimens e2e tests ---

/// Test futimens on a real file - passes through to kernel.
#[apply(gauntlet_test)]
fn test_futimens_real_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        let path = overlay.upper("test_file.txt");
        write(&path, "test content")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .scout("futimens 123456789 /work/test_file.txt".args())
        .ok()
        .stdout(|o| o.contains("futimens").contains("ok"));

    let mtime = runner
        .upper("/work", "test_file.txt")
        .metadata()?
        .modified()?
        .duration_since(std::time::SystemTime::UNIX_EPOCH)?
        .as_secs();
    assert_eq!(
        mtime, 123456789,
        "Modification time should be updated to 123456789"
    );

    Ok(())
}

/// Test futimens returns EBUSY on mount points and synthetic fds.
#[apply(gauntlet_test)]
fn test_futimens_synthetic_vs_real_fd(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet =
        gauntlet.with_tmp_bind_mount("/work/child_a/grandchild_b", AccessMode::ReadOnly, |bind| {
            write(bind.join("file.txt"), "test content")?;
            Ok(())
        });
    let runner = gauntlet.runner();

    runner
        .scout("futimens 123456789 /work/child_a".args())
        .exit(Errno::EBUSY as i32);

    runner
        .scout("futimens 123456789 /work/child_a/grandchild_b".args())
        .exit(Errno::EBUSY as i32);

    Ok(())
}

/// Test futimens on existing file in read-only bind mount returns EROFS.
#[apply(gauntlet_test)]
fn test_futimens_readonly_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", AccessMode::ReadOnly, |bind| {
        write(bind.join("real.txt"), "content")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .scout("futimens 123456789 /work/real.txt".args())
        .exit(Errno::EROFS as i32);

    Ok(())
}

// --- fchown e2e tests ---

/// Test fchown on a real file — passes through to kernel.
#[apply(gauntlet_test)]
fn test_fchown_real_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let uid = getuid().as_raw();
    let gid = getgid().as_raw();

    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.upper("file.txt"), "content")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .scout(format!("fchown {} {} /work/file.txt", uid, gid).args())
        .ok()
        .stdout(|o| o.contains("fchown").contains("ok"));

    let meta = runner.upper("/work", "file.txt").metadata()?;
    assert_eq!(meta.uid(), uid, "uid should match after fchown");
    assert_eq!(meta.gid(), gid, "gid should match after fchown");

    Ok(())
}

/// Test fchown returns EBUSY on mount points (synthetic fd and real bind
/// mount).
#[apply(gauntlet_test)]
fn test_fchown_mount_point(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount(
        "/work/child_a/grandchild_b",
        AccessMode::ReadWrite,
        |bind| {
            write(bind.join("file.txt"), "content")?;
            Ok(())
        },
    );
    let runner = gauntlet.runner();

    runner
        .scout("fchown 0 0 /work/child_a".args())
        .exit(Errno::EBUSY as i32);

    runner
        .scout("fchown 0 0 /work/child_a/grandchild_b".args())
        .exit(Errno::EBUSY as i32);

    Ok(())
}

/// Test fchown on nonexistent file returns ENOENT.
#[apply(gauntlet_test)]
fn test_fchown_nonexistent_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()))
        .runner()
        .scout("fchown 0 0 /work/nonexistent.txt".args())
        .exit(Errno::ENOENT as i32);

    Ok(())
}

/// Test fchown on read-only mount returns EROFS.
#[apply(gauntlet_test)]
fn test_fchown_readonly_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let uid = getuid().as_raw();
    let gid = getgid().as_raw();
    gauntlet
        .with_tmp_bind_mount("/work", AccessMode::ReadOnly, |bind| {
            write(bind.join("file.txt"), "content")?;
            Ok(())
        })
        .runner()
        .scout(format!("fchown {} {} /work/file.txt", uid, gid).args())
        .exit(Errno::EROFS as i32);

    Ok(())
}

// --- lchown e2e tests ---

/// Test lchown on a real file — passes through to kernel with Symlinks::Leave.
#[apply(gauntlet_test)]
fn test_lchown_real_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let uid = getuid().as_raw();
    let gid = getgid().as_raw();
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.upper("file.txt"), "content")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .scout(format!("lchown {} {} /work/file.txt", uid, gid).args())
        .ok()
        .stdout(|o| o.contains("lchown").contains("ok"));

    let meta = runner.upper("/work", "file.txt").metadata()?;
    assert_eq!(meta.uid(), uid, "uid should match after lchown");
    assert_eq!(meta.gid(), gid, "gid should match after lchown");

    Ok(())
}

/// Test lchown on a symlink — should change the symlink's ownership, not the
/// target's. This is the key behavioral difference from chown (which follows
/// symlinks).
#[apply(gauntlet_test)]
fn test_lchown_on_symlink(#[case] gauntlet: Gauntlet) -> Result<()> {
    let uid = getuid().as_raw();
    let gid = getgid().as_raw();
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.upper("target.txt"), "content")?;
        std::os::unix::fs::symlink("target.txt", overlay.upper("link"))?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .scout(format!("lchown {} {} /work/link", uid, gid).args())
        .ok();

    let link_meta = std::fs::symlink_metadata(runner.upper("/work", "link"))?;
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
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()))
        .runner()
        .scout("lchown 0 0 /work/nonexistent.txt".args())
        .exit(Errno::ENOENT as i32);

    Ok(())
}

/// Test lchown on read-only mount returns EROFS.
#[apply(gauntlet_test)]
fn test_lchown_readonly_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let uid = getuid().as_raw();
    let gid = getgid().as_raw();

    gauntlet
        .with_tmp_bind_mount("/work", AccessMode::ReadOnly, |bind| {
            write(bind.join("file.txt"), "content")?;
            Ok(())
        })
        .runner()
        .scout(format!("lchown {} {} /work/file.txt", uid, gid).args())
        .exit(Errno::EROFS as i32);

    Ok(())
}

// --- ftruncate e2e tests ---

/// Test ftruncate on a real file in a writable overlay — passes through to
/// kernel.
#[apply(gauntlet_test)]
fn test_ftruncate_real_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.upper("file.txt"), "hello world")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .scout("ftruncate 5 /work/file.txt".args())
        .ok()
        .stdout(|o| o.contains("ftruncate").contains("ok"));

    let data = std::fs::read(runner.upper("/work", "file.txt"))?;
    assert_eq!(data.len(), 5, "File should be truncated to 5 bytes");
    assert_eq!(&data, b"hello", "File content should be truncated");

    Ok(())
}

/// Test ftruncate on nonexistent file returns ENOENT.
#[apply(gauntlet_test)]
fn test_ftruncate_nonexistent_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()))
        .runner()
        .scout("ftruncate 100 /work/nonexistent.txt".args())
        .exit(Errno::ENOENT as i32);

    Ok(())
}

/// Test ftruncate on read-only mount returns EROFS.
#[apply(gauntlet_test)]
fn test_ftruncate_readonly_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", AccessMode::ReadOnly, |bind| {
        write(bind.join("file.txt"), "hello world")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .scout("ftruncate 5 /work/file.txt".args())
        .exit(Errno::EROFS as i32);

    assert_eq!(
        std::fs::read(runner.bind("/work").join("file.txt"))?.len(),
        11,
        "File should remain unmodified on RO mount"
    );

    Ok(())
}

// --- truncate e2e tests ---

/// Test truncate on a real file in a writable overlay — path rewrite, passes
/// through to kernel.
#[apply(gauntlet_test)]
fn test_truncate_real_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.upper("file.txt"), "hello world")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .scout("truncate 5 /work/file.txt".args())
        .ok()
        .stdout(|o| o.contains("truncate").contains("ok"));

    let data = std::fs::read(runner.upper("/work", "file.txt"))?;
    assert_eq!(data.len(), 5, "File should be truncated to 5 bytes");
    assert_eq!(&data, b"hello", "File content should be truncated");

    Ok(())
}

/// Test truncate on nonexistent file returns ENOENT.
#[apply(gauntlet_test)]
fn test_truncate_nonexistent_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()))
        .runner()
        .scout("truncate 100 /work/nonexistent.txt".args())
        .exit(Errno::ENOENT as i32);

    Ok(())
}

/// Test truncate extending a file (larger than current size) — kernel fills
/// with null bytes.
#[apply(gauntlet_test)]
fn test_truncate_extend_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.upper("file.txt"), "hello")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .scout("truncate 10 /work/file.txt".args())
        .ok()
        .stdout(|o| o.contains("truncate").contains("ok"));

    let data = std::fs::read(runner.upper("/work", "file.txt"))?;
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
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", AccessMode::ReadOnly, |bind| {
        write(bind.join("file.txt"), "hello world")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .scout("truncate 5 /work/file.txt".args())
        .exit(Errno::EROFS as i32);

    assert_eq!(
        std::fs::read(runner.bind("/work").join("file.txt"))?.len(),
        11,
        "File should remain unmodified on RO mount"
    );

    Ok(())
}

// --- link e2e tests ---

/// Test creating a hard link within a writable overlay — both paths rewritten.
#[apply(gauntlet_test)]
fn test_link_real_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Android SELinux blocks hard links — skip
    if cfg!(target_os = "android") {
        return Ok(());
    }
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.upper("target.txt"), "hello")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner.sh_ref("ln /work/target.txt /work/link.txt").ok();

    let data = std::fs::read_to_string(runner.upper("/work", "link.txt"))?;
    assert_eq!(data, "hello", "Link should have same content as target");

    let target_meta = std::fs::metadata(runner.upper("/work", "target.txt"))?;
    let link_meta = std::fs::metadata(runner.upper("/work", "link.txt"))?;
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
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()))
        .runner()
        .sh_ref("ln /work/nonexistent.txt /work/link.txt")
        .exit(1)
        .stderr(|e| e.matches("(?i)no such file"));

    Ok(())
}

/// Test link on read-only mount returns EROFS.
#[apply(gauntlet_test)]
fn test_link_readonly_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", AccessMode::ReadOnly, |bind| {
        write(bind.join("target.txt"), "hello")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .sh_ref("ln /work/target.txt /work/link.txt")
        .exit(1)
        .stderr(|e| e.matches("(?i)read-only"));

    assert!(
        !runner.bind("/work").join("link.txt").exists(),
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
    let runner = gauntlet.runner();

    runner
        .sh_ref("ln /work/source.txt /work/dest.txt")
        .exit(1)
        .stderr(|e| e.matches("(?i)(file exists|already)"));

    let dest = std::fs::read_to_string(runner.upper("/work", "dest.txt"))?;
    assert_eq!(dest, "world", "dest.txt should be unchanged");

    Ok(())
}

/// Test link does not follow symlinks on source path by default.
/// link(2) creates a hard link to the symlink itself, not its target.
#[apply(gauntlet_test)]
fn test_link_does_not_follow_symlinks(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Android SELinux blocks hard links — skip
    if cfg!(target_os = "android") {
        return Ok(());
    }
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.upper("real.txt"), "content")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner.sh_ref("ln -s /work/real.txt /work/symlink").ok();
    runner.sh_ref("ln /work/symlink /work/hardlink").ok();

    let symlink_meta = std::fs::symlink_metadata(runner.upper("/work", "hardlink"))?;
    assert!(
        symlink_meta.file_type().is_symlink(),
        "hardlink should be a symlink (linked to the symlink inode, not the target)"
    );

    let target = std::fs::read_link(runner.upper("/work", "hardlink"))?;
    assert_eq!(&*target.to_string_lossy(), "/work/real.txt");

    Ok(())
}

// --- mknod e2e tests ---

/// Test creating a FIFO inside a writable overlay — path rewritten, passes
/// through.
#[apply(gauntlet_test)]
fn test_mknod_fifo(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Android SELinux blocks mkfifo — skip
    if cfg!(target_os = "android") {
        return Ok(());
    }
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()));
    let runner = gauntlet.runner();

    runner.sh_ref("mkfifo /work/myfifo").ok();

    let meta = std::fs::symlink_metadata(runner.upper("/work", "myfifo"))?;
    assert!(meta.file_type().is_fifo(), "Created file should be a FIFO");

    Ok(())
}

/// Test mknod char device creation is blocked with EPERM.
#[apply(gauntlet_test)]
fn test_mknod_char_device_blocked(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()));
    let runner = gauntlet.runner();

    runner
        .sh_ref("mknod /work/zero c 1 5")
        .err()
        .stderr(|e| e.matches("(?i)denied|permitted"));

    assert!(
        !runner.upper("/work", "zero").exists(),
        "Device node should not be created"
    );

    Ok(())
}

/// Test mknod block device creation is blocked with EPERM.
#[apply(gauntlet_test)]
fn test_mknod_block_device_blocked(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()));
    let runner = gauntlet.runner();

    runner
        .sh_ref("mknod /work/sda b 8 0")
        .err()
        .stderr(|e| e.matches("(?i)denied|permitted"));

    assert!(
        !runner.upper("/work", "sda").exists(),
        "Block device should not be created"
    );

    Ok(())
}

/// Test mknod on read-only mount returns EROFS.
#[apply(gauntlet_test)]
fn test_mknod_readonly_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_tmp_bind_mount("/work", AccessMode::ReadOnly, |_bind| Ok(()))
        .runner()
        .sh_ref("mkfifo /work/myfifo")
        .exit(1)
        .stderr(|e| e.matches("(?i)read-only"));

    Ok(())
}

// --- fallocate e2e tests ---

/// Test fallocate on a real file in a writable overlay — passes through to
/// kernel.
#[apply(gauntlet_test)]
fn test_fallocate_real_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.upper("file.txt"), "hello")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .scout("fallocate 4096 /work/file.txt".args())
        .ok()
        .stdout(|o| o.contains("fallocate").contains("ok"));

    let meta = runner.upper("/work", "file.txt").metadata()?;
    assert!(
        meta.len() >= 4096,
        "File should be at least 4096 bytes after fallocate"
    );

    Ok(())
}

/// Test fallocate on nonexistent file returns ENOENT.
#[apply(gauntlet_test)]
fn test_fallocate_nonexistent_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()))
        .runner()
        .scout("fallocate 4096 /work/nonexistent.txt".args())
        .exit(Errno::ENOENT as i32);

    Ok(())
}

/// Test fallocate on read-only mount returns EROFS.
#[apply(gauntlet_test)]
fn test_fallocate_readonly_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", AccessMode::ReadOnly, |bind| {
        write(bind.join("file.txt"), "hello")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .scout("fallocate 4096 /work/file.txt".args())
        .exit(Errno::EROFS as i32);

    assert_eq!(
        runner.bind("/work").join("file.txt").metadata()?.len(),
        5,
        "File should remain 5 bytes on RO mount"
    );

    Ok(())
}

/// Extended-attribute syscalls (`*xattr`) must be translated through the VFS:
/// RW bind mounts, symlink follow vs nofollow, RO `EROFS` guards (path and FD),
/// overlay CoW with immediate read-cache invalidation and whiteouts, and
/// virtual ancestor / synthetic FD handling.
#[apply(gauntlet_test)]
fn test_xattr_virtualization_cow_ro_symlinks_and_synthetic_fds(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt, path::PathBuf};

    if !gauntlet.is_library() {
        return Ok(());
    }

    let mut ovl_lower = PathBuf::new();
    let mut ovl_upper = PathBuf::new();
    let gauntlet = gauntlet
        .with_tmp_bind_mount("/virt_xattr/rw", AccessMode::ReadWrite, |host| {
            fs::write(host.join("target.txt"), "t")?;
            fs::write(host.join("other.txt"), "o")?;
            std::os::unix::fs::symlink("/virt_xattr/rw/target.txt", host.join("link.txt"))?;
            Ok(())
        })
        .with_tmp_bind_mount("/virt_xattr/ro", AccessMode::ReadOnly, |host| {
            fs::write(host.join("ro.txt"), "r")?;
            Ok(())
        })
        .with_basic_tmp_overlay_mount("/virt_xattr/ovl", |ovl| {
            ovl_lower = ovl.lower("lower.txt");
            ovl_upper = ovl.upper("lower.txt");
            fs::write(&ovl_lower, "from-lower")?;
            fs::write(ovl.lower("deleted.txt"), "del")?;
            Ok(())
        });

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut failures: Vec<String> = Vec::new();
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);

        let sys_setxattr =
            |nr: libc::c_long, path: &CStr, name: &CStr, val: &[u8]| -> (libc::c_long, i32) {
                let rc = unsafe {
                    libc::syscall(
                        nr,
                        path.as_ptr(),
                        name.as_ptr(),
                        val.as_ptr(),
                        val.len(),
                        0i32,
                    )
                };
                (rc, if rc < 0 { last_err() } else { 0 })
            };
        let sys_getxattr =
            |nr: libc::c_long, path: &CStr, name: &CStr, buf: &mut [u8]| -> (libc::c_long, i32) {
                let rc = unsafe {
                    libc::syscall(
                        nr,
                        path.as_ptr(),
                        name.as_ptr(),
                        buf.as_mut_ptr(),
                        buf.len(),
                    )
                };
                (rc, if rc < 0 { last_err() } else { 0 })
            };
        let sys_listxattr =
            |nr: libc::c_long, path: &CStr, buf: &mut [u8]| -> (libc::c_long, i32) {
                let rc = unsafe { libc::syscall(nr, path.as_ptr(), buf.as_mut_ptr(), buf.len()) };
                (rc, if rc < 0 { last_err() } else { 0 })
            };
        let sys_removexattr = |nr: libc::c_long, path: &CStr, name: &CStr| -> (libc::c_long, i32) {
            let rc = unsafe { libc::syscall(nr, path.as_ptr(), name.as_ptr()) };
            (rc, if rc < 0 { last_err() } else { 0 })
        };

        let sys_fsetxattr = |fd: i32, name: &CStr, val: &[u8]| -> (libc::c_long, i32) {
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_fsetxattr,
                    fd,
                    name.as_ptr(),
                    val.as_ptr(),
                    val.len(),
                    0i32,
                )
            };
            (rc, if rc < 0 { last_err() } else { 0 })
        };
        let sys_fgetxattr = |fd: i32, name: &CStr, buf: &mut [u8]| -> (libc::c_long, i32) {
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_fgetxattr,
                    fd,
                    name.as_ptr(),
                    buf.as_mut_ptr(),
                    buf.len(),
                )
            };
            (rc, if rc < 0 { last_err() } else { 0 })
        };
        let sys_flistxattr = |fd: i32, buf: &mut [u8]| -> (libc::c_long, i32) {
            let rc =
                unsafe { libc::syscall(libc::SYS_flistxattr, fd, buf.as_mut_ptr(), buf.len()) };
            (rc, if rc < 0 { last_err() } else { 0 })
        };
        let sys_fremovexattr = |fd: i32, name: &CStr| -> (libc::c_long, i32) {
            let rc = unsafe { libc::syscall(libc::SYS_fremovexattr, fd, name.as_ptr()) };
            (rc, if rc < 0 { last_err() } else { 0 })
        };

        let check_eq = |failures: &mut Vec<String>,
                        label: &str,
                        got: (libc::c_long, i32),
                        exp: (libc::c_long, i32)| {
            if got != exp {
                failures.push(format!("{label}: expected {exp:?}, got {got:?}"));
            }
        };

        let mut buf = [0u8; 256];
        let mut lbuf = [0u8; 256];

        // 1. RW bind mount path round-trip.
        {
            let target = c"/virt_xattr/rw/target.txt";
            let other = c"/virt_xattr/rw/other.txt";
            let key = c"user.mirage";
            let lkey = c"user.ltest";

            check_eq(
                &mut failures,
                "s1 setxattr(target)",
                sys_setxattr(libc::SYS_setxattr, target, key, b"target-val"),
                (0, 0),
            );
            let (n, err) = sys_getxattr(libc::SYS_getxattr, target, key, &mut buf);
            if n != 10 || &buf[..10] != b"target-val" {
                failures.push(format!(
                    "s1 getxattr(target): expected b\"target-val\", got (n={n}, err={err})"
                ));
            }
            let (ln, lerr) = sys_listxattr(libc::SYS_listxattr, target, &mut lbuf);
            if ln <= 0
                || !lbuf[..ln as usize]
                    .windows(key.to_bytes_with_nul().len())
                    .any(|w| w == key.to_bytes_with_nul())
            {
                failures.push(format!(
                    "s1 listxattr(target): expected user.mirage, got (ln={ln}, err={lerr})"
                ));
            }

            check_eq(
                &mut failures,
                "s1 lsetxattr(other)",
                sys_setxattr(libc::SYS_lsetxattr, other, lkey, b"lval"),
                (0, 0),
            );
            let (n, err) = sys_getxattr(libc::SYS_lgetxattr, other, lkey, &mut buf);
            if n != 4 || &buf[..4] != b"lval" {
                failures.push(format!(
                    "s1 lgetxattr(other): expected b\"lval\", got (n={n}, err={err})"
                ));
            }
            let (ln, lerr) = sys_listxattr(libc::SYS_llistxattr, other, &mut lbuf);
            if ln <= 0
                || !lbuf[..ln as usize]
                    .windows(lkey.to_bytes_with_nul().len())
                    .any(|w| w == lkey.to_bytes_with_nul())
            {
                failures.push(format!(
                    "s1 llistxattr(other): expected user.ltest, got (ln={ln}, err={lerr})"
                ));
            }
            check_eq(
                &mut failures,
                "s1 lremovexattr(other)",
                sys_removexattr(libc::SYS_lremovexattr, other, lkey),
                (0, 0),
            );
            check_eq(
                &mut failures,
                "s1 lgetxattr(other) after remove",
                sys_getxattr(libc::SYS_lgetxattr, other, lkey, &mut buf),
                (-1, libc::ENODATA),
            );
        }

        // 2. Symlink follow vs nofollow.
        {
            let link = c"/virt_xattr/rw/link.txt";
            let key = c"user.mirage";

            let (n, err) = sys_getxattr(libc::SYS_getxattr, link, key, &mut buf);
            if n != 10 || &buf[..10] != b"target-val" {
                failures.push(format!(
                    "s2 getxattr(link): expected b\"target-val\", got (n={n}, err={err})"
                ));
            }
            check_eq(
                &mut failures,
                "s2 lgetxattr(link)",
                sys_getxattr(libc::SYS_lgetxattr, link, key, &mut buf),
                (-1, libc::ENODATA),
            );
            let (ln, lerr) = sys_listxattr(libc::SYS_llistxattr, link, &mut lbuf);
            if ln < 0
                || lerr != 0
                || lbuf[..ln as usize]
                    .windows(key.to_bytes_with_nul().len())
                    .any(|w| w == key.to_bytes_with_nul())
            {
                failures.push(format!(
                    "s2 llistxattr(link): unexpected (ln={ln}, err={lerr}, contains user.mirage)"
                ));
            }
            check_eq(
                &mut failures,
                "s2 lsetxattr(link)",
                sys_setxattr(libc::SYS_lsetxattr, link, key, b"x"),
                (-1, libc::EPERM),
            );
        }

        // 3. RW bind mount FD round-trip.
        {
            let fd = unsafe {
                libc::open(
                    c"/virt_xattr/rw/other.txt".as_ptr(),
                    libc::O_RDWR | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                failures.push(format!("s3 open(other.txt) failed: err={}", last_err()));
            } else {
                let fkey = c"user.fdtest";
                check_eq(
                    &mut failures,
                    "s3 fsetxattr(other)",
                    sys_fsetxattr(fd, fkey, b"fdval"),
                    (0, 0),
                );
                let (n, err) = sys_fgetxattr(fd, fkey, &mut buf);
                if n != 5 || &buf[..5] != b"fdval" {
                    failures.push(format!(
                        "s3 fgetxattr(other): expected b\"fdval\", got (n={n}, err={err})"
                    ));
                }
                let (ln, lerr) = sys_flistxattr(fd, &mut lbuf);
                if ln <= 0
                    || !lbuf[..ln as usize]
                        .windows(fkey.to_bytes_with_nul().len())
                        .any(|w| w == fkey.to_bytes_with_nul())
                {
                    failures.push(format!(
                        "s3 flistxattr(other): expected user.fdtest, got (ln={ln}, err={lerr})"
                    ));
                }
                check_eq(
                    &mut failures,
                    "s3 fremovexattr(other)",
                    sys_fremovexattr(fd, fkey),
                    (0, 0),
                );
                check_eq(
                    &mut failures,
                    "s3 fgetxattr(other) after remove",
                    sys_fgetxattr(fd, fkey, &mut buf),
                    (-1, libc::ENODATA),
                );
                unsafe { libc::close(fd) };
            }
        }

        // 4. RO bind mount guards (path and FD).
        {
            let ro = c"/virt_xattr/ro/ro.txt";
            let key = c"user.ro";
            check_eq(
                &mut failures,
                "s4 setxattr(ro)",
                sys_setxattr(libc::SYS_setxattr, ro, key, b"v"),
                (-1, libc::EROFS),
            );
            check_eq(
                &mut failures,
                "s4 lsetxattr(ro)",
                sys_setxattr(libc::SYS_lsetxattr, ro, key, b"v"),
                (-1, libc::EROFS),
            );
            check_eq(
                &mut failures,
                "s4 removexattr(ro)",
                sys_removexattr(libc::SYS_removexattr, ro, key),
                (-1, libc::EROFS),
            );
            check_eq(
                &mut failures,
                "s4 lremovexattr(ro)",
                sys_removexattr(libc::SYS_lremovexattr, ro, key),
                (-1, libc::EROFS),
            );

            let fd = unsafe { libc::open(ro.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if fd < 0 {
                failures.push(format!("s4 open(ro.txt) failed: err={}", last_err()));
            } else {
                check_eq(
                    &mut failures,
                    "s4 fsetxattr(ro)",
                    sys_fsetxattr(fd, key, b"v"),
                    (-1, libc::EROFS),
                );
                check_eq(
                    &mut failures,
                    "s4 fremovexattr(ro)",
                    sys_fremovexattr(fd, key),
                    (-1, libc::EROFS),
                );
                let (ln, lerr) = sys_flistxattr(fd, &mut lbuf);
                if ln < 0 {
                    failures.push(format!(
                        "s4 flistxattr(ro): expected >= 0, got (ln={ln}, err={lerr})"
                    ));
                }
                check_eq(
                    &mut failures,
                    "s4 fgetxattr(ro)",
                    sys_fgetxattr(fd, key, &mut buf),
                    (-1, libc::ENODATA),
                );
                unsafe { libc::close(fd) };
            }
        }

        // 5. Overlay CoW + immediate read-cache invalidation + whiteout.
        {
            let lower = c"/virt_xattr/ovl/lower.txt";
            let deleted = c"/virt_xattr/ovl/deleted.txt";
            let key = c"user.cow";

            // Warm VFS read cache with the lower layer path.
            check_eq(
                &mut failures,
                "s5 initial getxattr(lower)",
                sys_getxattr(libc::SYS_getxattr, lower, key, &mut buf),
                (-1, libc::ENODATA),
            );
            check_eq(
                &mut failures,
                "s5 setxattr(lower)",
                sys_setxattr(libc::SYS_setxattr, lower, key, b"upper-only"),
                (0, 0),
            );
            let (n, err) = sys_getxattr(libc::SYS_getxattr, lower, key, &mut buf);
            if n != 10 || &buf[..10] != b"upper-only" {
                failures.push(format!("s5 getxattr(lower) after copy-up: expected b\"upper-only\", got (n={n}, err={err})"));
            }
            check_eq(
                &mut failures,
                "s5 removexattr(lower)",
                sys_removexattr(libc::SYS_removexattr, lower, key),
                (0, 0),
            );
            check_eq(
                &mut failures,
                "s5 setxattr(lower) kept",
                sys_setxattr(libc::SYS_setxattr, lower, key, b"kept-in-upper"),
                (0, 0),
            );

            if let Err(e) = fs::remove_file("/virt_xattr/ovl/deleted.txt") {
                failures.push(format!("s5 remove_file(deleted.txt) failed: {e}"));
            } else {
                check_eq(
                    &mut failures,
                    "s5 getxattr(deleted)",
                    sys_getxattr(libc::SYS_getxattr, deleted, key, &mut buf),
                    (-1, libc::ENOENT),
                );
            }
        }

        // 6. Virtual ancestor (/virt_xattr) + synthetic FD.
        {
            let virt = c"/virt_xattr";
            let key = c"user.mirage";
            check_eq(
                &mut failures,
                "s6 getxattr(virt)",
                sys_getxattr(libc::SYS_getxattr, virt, key, &mut buf),
                (-1, libc::ENODATA),
            );
            check_eq(
                &mut failures,
                "s6 lgetxattr(virt)",
                sys_getxattr(libc::SYS_lgetxattr, virt, key, &mut buf),
                (-1, libc::ENODATA),
            );
            check_eq(
                &mut failures,
                "s6 listxattr(virt)",
                sys_listxattr(libc::SYS_listxattr, virt, &mut lbuf),
                (0, 0),
            );
            check_eq(
                &mut failures,
                "s6 llistxattr(virt)",
                sys_listxattr(libc::SYS_llistxattr, virt, &mut lbuf),
                (0, 0),
            );

            let synth_xattr_fd = find_unused_fd(200);
            let synth_raw = unsafe {
                libc::open(
                    virt.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if synth_raw < 0 {
                failures.push(format!("s6 open(/virt_xattr) failed: err={}", last_err()));
            } else {
                let rc = unsafe { libc::dup2(synth_raw, synth_xattr_fd) };
                unsafe { libc::close(synth_raw) };
                if rc != synth_xattr_fd {
                    failures.push(format!(
                        "s6 dup2({synth_raw}, {synth_xattr_fd}) returned {rc}: err={}",
                        last_err()
                    ));
                } else {
                    check_eq(
                        &mut failures,
                        "s6 fgetxattr(synth)",
                        sys_fgetxattr(synth_xattr_fd, key, &mut buf),
                        (-1, libc::ENODATA),
                    );
                    check_eq(
                        &mut failures,
                        "s6 flistxattr(synth)",
                        sys_flistxattr(synth_xattr_fd, &mut lbuf),
                        (0, 0),
                    );
                    check_eq(
                        &mut failures,
                        "s6 fsetxattr(synth)",
                        sys_fsetxattr(synth_xattr_fd, key, b"v"),
                        (-1, libc::EBUSY),
                    );
                    check_eq(
                        &mut failures,
                        "s6 fremovexattr(synth)",
                        sys_fremovexattr(synth_xattr_fd, key),
                        (-1, libc::EBUSY),
                    );
                    unsafe { libc::close(synth_xattr_fd) };
                }
            }
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }

        Ok(())
    });
    let _: () = probe(())?;

    // Host-side CoW check: lower layer must stay untouched, upper layer must carry the xattr.
    let key = c"user.cow";
    let lower_c = CString::new(ovl_lower.as_os_str().as_bytes()).unwrap();
    let upper_c = CString::new(ovl_upper.as_os_str().as_bytes()).unwrap();
    let mut hbuf = [0u8; 64];
    let lower_rc = unsafe {
        libc::syscall(
            libc::SYS_getxattr,
            lower_c.as_ptr(),
            key.as_ptr(),
            hbuf.as_mut_ptr(),
            hbuf.len(),
        )
    };
    let lower_err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
    assert_eq!(
        (lower_rc, lower_err),
        (-1, libc::ENODATA),
        "lower overlay file must not gain user.cow xattr"
    );
    let upper_rc = unsafe {
        libc::syscall(
            libc::SYS_getxattr,
            upper_c.as_ptr(),
            key.as_ptr(),
            hbuf.as_mut_ptr(),
            hbuf.len(),
        )
    };
    assert_eq!(upper_rc, 13, "upper overlay file must carry user.cow");
    assert_eq!(&hbuf[..13], b"kept-in-upper");

    Ok(())
}

/// `fstatfs` on synthetic FDs and `statfs` on virtual ancestors must populate
/// a valid synthetic `struct statfs` (and return `EFAULT` on bad/null buffers)
/// while passing real paths and FDs through to the backing filesystem.
#[apply(gauntlet_test)]
fn test_fstatfs_synthetic_fd_and_statfs_virtual_ancestor(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let gauntlet = gauntlet.with_tmp_bind_mount("/virt_statfs/rw", AccessMode::ReadWrite, |host| {
        fs::write(host.join("file.txt"), "hi")?;
        Ok(())
    });

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        #[repr(C)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        struct KernelStatfs {
            f_type: i64,
            f_bsize: i64,
            f_blocks: i64,
            f_bfree: i64,
            f_bavail: i64,
            f_files: i64,
            f_ffree: i64,
            f_fsid: [i32; 2],
            f_namelen: i64,
            f_frsize: i64,
            f_flags: i64,
            f_spare: [i64; 4],
        }
        const _: () = assert!(std::mem::size_of::<KernelStatfs>() == 120);

        const EXPECTED_SYNTH: KernelStatfs = KernelStatfs {
            f_type: 0x0102_1994, // TMPFS_MAGIC
            f_bsize: 4096,
            f_blocks: 1_048_576,
            f_bfree: 1_048_576,
            f_bavail: 1_048_576,
            f_files: 65_536,
            f_ffree: 65_536,
            f_fsid: [0, 0],
            f_namelen: 255,
            f_frsize: 4096,
            f_flags: 0x0020, // ST_VALID
            f_spare: [0; 4],
        };

        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let sentinel_buf = || -> KernelStatfs {
            unsafe {
                let mut buf = std::mem::MaybeUninit::<KernelStatfs>::uninit();
                std::ptr::write_bytes(
                    buf.as_mut_ptr().cast::<u8>(),
                    0xAA,
                    std::mem::size_of::<KernelStatfs>(),
                );
                buf.assume_init()
            }
        };

        let bad_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if bad_ptr == libc::MAP_FAILED {
            return Err(format!("mmap PROT_NONE failed: err={}", last_err()));
        }

        let mut failures: Vec<String> = Vec::new();
        let virt = c"/virt_statfs";
        let sys_statfs = mirage::registry::generated::Sysnr::statfs.id() as libc::c_long;
        let sys_fstatfs = mirage::registry::generated::Sysnr::fstatfs.id() as libc::c_long;

        // 1. statfs on virtual ancestor.
        let mut sfs = sentinel_buf();
        let rc = unsafe { libc::syscall(sys_statfs, virt.as_ptr(), &mut sfs) };
        let err = if rc < 0 { last_err() } else { 0 };
        if (rc, err) != (0, 0) || sfs != EXPECTED_SYNTH {
            failures.push(format!(
                "s1 statfs(/virt_statfs): expected ((0, 0), {EXPECTED_SYNTH:?}), got (({rc}, {err}), {sfs:?})"
            ));
        }

        // 2. statfs on virtual ancestor with PROT_NONE buffer.
        let rc = unsafe { libc::syscall(sys_statfs, virt.as_ptr(), bad_ptr) };
        let err = if rc < 0 { last_err() } else { 0 };
        if (rc, err) != (-1, libc::EFAULT) {
            failures.push(format!(
                "s2 statfs(/virt_statfs, bad_ptr): expected (-1, EFAULT), got ({rc}, {err})"
            ));
        }

        // 3 & 4. fstatfs on synthetic FD (use high slot to avoid guest closure's result memfd).
        let synth_statfs_fd = find_unused_fd(200);
        let synth_raw = unsafe {
            libc::open(
                virt.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if synth_raw < 0 {
            failures.push(format!("s3 open(/virt_statfs) failed: err={}", last_err()));
        } else {
            let dup_rc = unsafe { libc::dup2(synth_raw, synth_statfs_fd) };
            unsafe { libc::close(synth_raw) };
            if dup_rc != synth_statfs_fd {
                failures.push(format!(
                    "s3 dup2({synth_raw}, {synth_statfs_fd}) returned {dup_rc}: err={}",
                    last_err()
                ));
            } else {
                let mut fbuf = sentinel_buf();
                let rc = unsafe { libc::syscall(sys_fstatfs, synth_statfs_fd, &mut fbuf) };
                let err = if rc < 0 { last_err() } else { 0 };
                if (rc, err) != (0, 0) || fbuf != EXPECTED_SYNTH {
                    failures.push(format!(
                        "s3 fstatfs(synth): expected ((0, 0), {EXPECTED_SYNTH:?}), got (({rc}, {err}), {fbuf:?})"
                    ));
                }

                let rc = unsafe { libc::syscall(sys_fstatfs, synth_statfs_fd, bad_ptr) };
                let err = if rc < 0 { last_err() } else { 0 };
                if (rc, err) != (-1, libc::EFAULT) {
                    failures.push(format!(
                        "s4 fstatfs(synth, bad_ptr): expected (-1, EFAULT), got ({rc}, {err})"
                    ));
                }

                let rc = unsafe {
                    libc::syscall(
                        sys_fstatfs,
                        synth_statfs_fd,
                        std::ptr::null_mut::<libc::c_void>(),
                    )
                };
                let err = if rc < 0 { last_err() } else { 0 };
                if (rc, err) != (-1, libc::EFAULT) {
                    failures.push(format!(
                        "s4 fstatfs(synth, null): expected (-1, EFAULT), got ({rc}, {err})"
                    ));
                }

                unsafe { libc::close(synth_statfs_fd) };
            }
        }

        // 5. Real path statfs & real FD fstatfs pass through to backing filesystem.
        let real_path = c"/virt_statfs/rw/file.txt";
        let mut r_path = sentinel_buf();
        let rc = unsafe { libc::syscall(sys_statfs, real_path.as_ptr(), &mut r_path) };
        let err = if rc < 0 { last_err() } else { 0 };
        if (rc, err) != (0, 0) || r_path.f_bsize <= 0 || r_path.f_namelen <= 0 {
            failures.push(format!(
                "s5 real statfs failed: rc={rc}, err={err}, buf={r_path:?}"
            ));
        }
        let real_fd = unsafe { libc::open(real_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if real_fd < 0 {
            failures.push(format!("s5 open(file.txt) failed: err={}", last_err()));
        } else {
            let mut r_fd = sentinel_buf();
            let rc = unsafe { libc::syscall(sys_fstatfs, real_fd, &mut r_fd) };
            let err = if rc < 0 { last_err() } else { 0 };
            if (rc, err) != (0, 0)
                || r_fd.f_bsize <= 0
                || r_fd.f_namelen <= 0
                || r_fd.f_type != r_path.f_type
                || r_fd.f_bsize != r_path.f_bsize
            {
                failures.push(format!(
                    "s5 real fstatfs mismatch: rc={rc}, err={err}, fd_buf={r_fd:?}, path_buf={r_path:?}"
                ));
            }
            unsafe { libc::close(real_fd) };
        }

        unsafe { libc::munmap(bad_ptr, 4096) };

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }

        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// Verifies `statx().stx_ino == stat().st_ino == readdir().d_ino` across
/// regular files, subdirs, symlinks, FIFOs, `.`/`..`, and virtual ancestors,
/// plus accurate `d_type` (`DT_LNK`, `DT_FIFO`, `DT_DIR`, `DT_REG`) and
/// `fstat(synth_fd, NULL) == EFAULT`.
#[apply(gauntlet_test)]
fn test_statx_inode_matches_stat_and_readdir(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let gauntlet = gauntlet
        .with_basic_tmp_overlay_mount("/ovl", |ovl| {
            fs::write(ovl.lower("lower_file.txt"), "lower")?;
            fs::create_dir_all(ovl.lower("lower_sub"))?;
            std::os::unix::fs::symlink("lower_file.txt", ovl.lower("lower_link"))?;
            Ok(())
        })
        .with_tmp_bind_mount("/virt_root/child", AccessMode::ReadOnly, |host| {
            fs::write(host.join("x"), "1")?;
            Ok(())
        });

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut failures = Vec::new();
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);

        let rc = unsafe { libc::mkfifo(c"/ovl/my_fifo".as_ptr(), 0o644) };
        let has_fifo = if rc == 0 {
            true
        } else if is_perm_denied(Some(last_err())) {
            false
        } else {
            return Err(format!("mkfifo failed: {}", io::Error::last_os_error()));
        };
        let rc = unsafe { libc::symlink(c"lower_file.txt".as_ptr(), c"/ovl/upper_link".as_ptr()) };
        if rc != 0 {
            return Err(format!("symlink failed: {}", io::Error::last_os_error()));
        }

        let sys_newfstatat = mirage::registry::generated::Sysnr::newfstatat.id() as libc::c_long;
        let sys_fstat = mirage::registry::generated::Sysnr::fstat.id() as libc::c_long;

        let stat_ino = |path: &CStr| -> std::result::Result<u64, String> {
            let mut st: libc::stat = unsafe { mem::zeroed() };
            let rc = unsafe {
                libc::syscall(
                    sys_newfstatat,
                    libc::AT_FDCWD,
                    path.as_ptr(),
                    &mut st as *mut libc::stat,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc != 0 {
                return Err(format!("newfstatat({path:?}) failed: {}", last_err()));
            }
            Ok(st.st_ino)
        };
        let statx_ino = |path: &CStr| -> std::result::Result<u64, String> {
            let mut stx: mirage::registry::ffi::statx = Default::default();
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_statx,
                    libc::AT_FDCWD,
                    path.as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                    0x07FFu32,
                    &mut stx as *mut mirage::registry::ffi::statx,
                )
            };
            if rc != 0 {
                return Err(format!("statx({path:?}) failed: {}", last_err()));
            }
            Ok(stx.stx_ino)
        };

        let dir_fd = unsafe { libc::open(c"/ovl".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if dir_fd < 0 {
            return Err(format!("open(/ovl) failed: {}", last_err()));
        }
        let mut by_name: std::collections::HashMap<Vec<u8>, (u64, u8)> =
            std::collections::HashMap::new();
        let mut buf = [0u8; 4096];
        loop {
            let n =
                unsafe { libc::syscall(libc::SYS_getdents64, dir_fd, buf.as_mut_ptr(), buf.len()) };
            if n < 0 {
                unsafe { libc::close(dir_fd) };
                return Err(format!("getdents64(/ovl) failed: {}", last_err()));
            }
            if n == 0 {
                break;
            }
            let mut pos = 0usize;
            while pos < n as usize {
                let hdr = mirage::registry::ffi::dirent64_header::from_bytes(&buf[pos..]).unwrap();
                let d_ino = hdr.d_ino;
                let reclen = hdr.d_reclen as usize;
                let d_type = hdr.d_type;
                let tail = &buf[pos + 19..pos + reclen];
                let nul = tail.iter().position(|&b| b == 0).unwrap();
                by_name.insert(tail[..nul].to_vec(), (d_ino, d_type));
                pos += reclen;
            }
        }
        unsafe { libc::close(dir_fd) };

        let mut checks = vec![
            (
                b"lower_file.txt".as_slice(),
                c"/ovl/lower_file.txt",
                libc::DT_REG,
            ),
            (b"lower_sub".as_slice(), c"/ovl/lower_sub", libc::DT_DIR),
            (b"lower_link".as_slice(), c"/ovl/lower_link", libc::DT_LNK),
            (b"upper_link".as_slice(), c"/ovl/upper_link", libc::DT_LNK),
        ];
        if has_fifo {
            checks.push((b"my_fifo".as_slice(), c"/ovl/my_fifo", libc::DT_FIFO));
        }
        for (name, path, expected_dtype) in checks {
            let s_ino = stat_ino(path)?;
            let sx_ino = statx_ino(path)?;
            if s_ino != sx_ino {
                failures.push(format!("{path:?}: stat ino {s_ino} != statx ino {sx_ino}"));
            }
            match by_name.get(name) {
                Some(&(d_ino, d_type)) => {
                    if d_type != expected_dtype {
                        failures.push(format!(
                            "{path:?}: expected d_type={expected_dtype}, got {d_type}"
                        ));
                    }
                    if d_ino != s_ino {
                        failures.push(format!(
                            "{path:?}: readdir d_ino {d_ino} != stat ino {s_ino}"
                        ));
                    }
                }
                None => failures.push(format!("{path:?}: missing from readdir")),
            }
        }

        let dot_stat = stat_ino(c"/ovl")?;
        let dotdot_stat = stat_ino(c"/")?;
        if let Some(&(d_ino, _)) = by_name.get(b".".as_slice())
            && d_ino != dot_stat
        {
            failures.push(format!("'.' d_ino {d_ino} != stat(/ovl) {dot_stat}"));
        }
        if let Some(&(d_ino, _)) = by_name.get(b"..".as_slice())
            && d_ino != dotdot_stat
        {
            failures.push(format!("'..' d_ino {d_ino} != stat(/) {dotdot_stat}"));
        }

        let virt_stat_ino = stat_ino(c"/virt_root")?;
        let virt_fd =
            unsafe { libc::open(c"/virt_root".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if virt_fd < 0 {
            return Err(format!("open(/virt_root) failed: {}", last_err()));
        }
        let mut vst: libc::stat = unsafe { mem::zeroed() };
        let rc = unsafe { libc::syscall(sys_fstat, virt_fd, &mut vst as *mut libc::stat) };
        if rc != 0 || vst.st_ino != virt_stat_ino {
            failures.push(format!(
                "fstat(/virt_root): rc={rc}, ino={} != stat ino {virt_stat_ino}",
                vst.st_ino
            ));
        }
        if (vst.st_mode & 0o777) != 0o555 {
            failures.push(format!(
                "fstat(RO virtual ancestor): expected mode 0o555, got {:o}",
                vst.st_mode & 0o777
            ));
        }
        let rc = unsafe { libc::syscall(sys_fstat, virt_fd, 0u64) };
        if rc != -1 || last_err() != libc::EFAULT {
            failures.push(format!(
                "fstat(synth_fd, NULL): expected (-1, EFAULT), got ({rc}, {})",
                last_err()
            ));
        }
        unsafe { libc::close(virt_fd) };

        let root_fd = unsafe { libc::open(c"/".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if root_fd >= 0 {
            let mut found_virt_ino = None;
            loop {
                let n = unsafe {
                    libc::syscall(libc::SYS_getdents64, root_fd, buf.as_mut_ptr(), buf.len())
                };
                if n <= 0 {
                    break;
                }
                let mut pos = 0usize;
                while pos < n as usize {
                    let hdr =
                        mirage::registry::ffi::dirent64_header::from_bytes(&buf[pos..]).unwrap();
                    let reclen = hdr.d_reclen as usize;
                    let tail = &buf[pos + 19..pos + reclen];
                    let nul = tail.iter().position(|&b| b == 0).unwrap();
                    if &tail[..nul] == b"virt_root" {
                        found_virt_ino = Some(hdr.d_ino);
                    }
                    pos += reclen;
                }
            }
            unsafe { libc::close(root_fd) };
            if found_virt_ino != Some(virt_stat_ino) {
                failures.push(format!(
                    "readdir(/) virt_root d_ino {found_virt_ino:?} != stat ino {virt_stat_ino}"
                ));
            }
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// `statfs`/`fstatfs` must report `ST_RDONLY` on read-only mounts and RO
/// virtual ancestors, and non-zero block/inode counts on synthetic ancestors.
#[apply(gauntlet_test)]
fn test_statfs_fstatfs_ro_flag_and_synthetic_counts(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let gauntlet = gauntlet
        .with_tmp_bind_mount("/ro_virt/sub", AccessMode::ReadOnly, |host| {
            fs::write(host.join("a"), "1")?;
            Ok(())
        })
        .with_tmp_bind_mount("/rw_virt/sub", AccessMode::ReadWrite, |host| {
            fs::write(host.join("b"), "2")?;
            Ok(())
        });
    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        const ST_RDONLY: i64 = 0x0001;
        let mut failures = Vec::new();
        let sys_statfs = mirage::registry::generated::Sysnr::statfs.id() as libc::c_long;
        let sys_fstatfs = mirage::registry::generated::Sysnr::fstatfs.id() as libc::c_long;

        for (label, path, expect_ro, expect_synthetic) in [
            ("ro bind mount", c"/ro_virt/sub", true, false),
            ("ro virtual ancestor", c"/ro_virt", true, true),
            ("rw virtual ancestor", c"/rw_virt", false, true),
        ] {
            let mut sfs = mirage::registry::ffi::statfs::default();
            let rc = unsafe {
                libc::syscall(
                    sys_statfs,
                    path.as_ptr(),
                    &mut sfs as *mut mirage::registry::ffi::statfs,
                )
            };
            if rc != 0 {
                failures.push(format!(
                    "statfs({label}) failed: {}",
                    io::Error::last_os_error()
                ));
                continue;
            }
            let is_ro = (sfs.f_flags & ST_RDONLY) != 0;
            if is_ro != expect_ro {
                failures.push(format!(
                    "statfs({label}): expected ST_RDONLY={expect_ro}, got f_flags={:#x}",
                    sfs.f_flags
                ));
            }
            if expect_synthetic && (sfs.f_blocks <= 0 || sfs.f_files <= 0) {
                failures.push(format!(
                    "statfs({label}): expected non-zero blocks/files, got blocks={}, files={}",
                    sfs.f_blocks, sfs.f_files
                ));
            }

            let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
            if fd < 0 {
                failures.push(format!(
                    "open({label}) failed: {}",
                    io::Error::last_os_error()
                ));
                continue;
            }
            let mut fsfs = mirage::registry::ffi::statfs::default();
            let rc = unsafe {
                libc::syscall(
                    sys_fstatfs,
                    fd,
                    &mut fsfs as *mut mirage::registry::ffi::statfs,
                )
            };
            unsafe { libc::close(fd) };
            if rc != 0 {
                failures.push(format!(
                    "fstatfs({label}) failed: {}",
                    io::Error::last_os_error()
                ));
                continue;
            }
            let is_ro = (fsfs.f_flags & ST_RDONLY) != 0;
            if is_ro != expect_ro {
                failures.push(format!(
                    "fstatfs({label}): expected ST_RDONLY={expect_ro}, got f_flags={:#x}",
                    fsfs.f_flags
                ));
            }
            if expect_synthetic && (fsfs.f_blocks <= 0 || fsfs.f_files <= 0) {
                failures.push(format!(
                    "fstatfs({label}): expected non-zero blocks/files, got blocks={}, files={}",
                    fsfs.f_blocks, fsfs.f_files
                ));
            }
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// `fchmodat2` must be registered and virtualized through VFS (CoW on writable
/// overlays, `EROFS` on read-only mounts, `AT_SYMLINK_NOFOLLOW` via `Links::Stop`,
/// and `AT_EMPTY_PATH` enforcing RO/synthetic FD policies).
#[apply(gauntlet_test)]
fn test_fchmodat2_virtualization_and_flags(#[case] gauntlet: Gauntlet) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let ovl_lower = ovl_tmp.path().join("lower");
    let ovl_upper = ovl_tmp.path().join("upper");
    fs::create_dir_all(&ovl_lower)?;
    fs::create_dir_all(&ovl_upper)?;
    fs::write(ovl_lower.join("file.txt"), "hello")?;
    fs::set_permissions(
        ovl_lower.join("file.txt"),
        fs::Permissions::from_mode(0o644),
    )?;

    let ro_tmp = tempfile::tempdir()?;
    fs::write(ro_tmp.path().join("ro.txt"), "ro")?;
    fs::set_permissions(
        ro_tmp.path().join("ro.txt"),
        fs::Permissions::from_mode(0o644),
    )?;

    std::os::unix::fs::symlink("/virt_fc2/ro/ro.txt", ovl_lower.join("link_to_ro"))?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/virt_fc2/ovl"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower {
                path: ovl_lower.clone(),
            },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: ovl_upper.clone(),
            },
        ],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/virt_fc2/ro"),
        host: ro_tmp.path().to_path_buf(),
        mode: Some(AccessMode::ReadOnly),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let sys_fchmodat2 = mirage::registry::generated::Sysnr::fchmodat2.id() as libc::c_long;
        let mut failures = Vec::new();

        // 1. RO mount must return EROFS.
        let rc = unsafe {
            libc::syscall(
                sys_fchmodat2,
                libc::AT_FDCWD,
                c"/virt_fc2/ro/ro.txt".as_ptr(),
                0o600u32,
                0i32,
            )
        };
        if rc != -1 || last_err() != libc::EROFS {
            failures.push(format!(
                "fchmodat2(RO): expected (-1, EROFS), got ({rc}, {})",
                last_err()
            ));
        }

        // 2. Writable overlay lower file must CoW-chmod without mutating lower.
        let rc = unsafe {
            libc::syscall(
                sys_fchmodat2,
                libc::AT_FDCWD,
                c"/virt_fc2/ovl/file.txt".as_ptr(),
                0o600u32,
                0i32,
            )
        };
        if rc != 0 {
            if last_err() != libc::ENOSYS {
                failures.push(format!(
                    "fchmodat2(overlay lower): expected 0, got ({rc}, {})",
                    last_err()
                ));
            }
        } else {
            let mode = fs::metadata("/virt_fc2/ovl/file.txt")
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            if mode != 0o600 {
                failures.push(format!(
                    "fchmodat2(overlay lower): expected mode 0o600, got {:o}",
                    mode
                ));
            }
        }

        // 3. AT_SYMLINK_NOFOLLOW on symlink pointing to RO file must NOT follow into the RO target
        //    (so must not fail with EROFS).
        let rc = unsafe {
            libc::syscall(
                sys_fchmodat2,
                libc::AT_FDCWD,
                c"/virt_fc2/ovl/link_to_ro".as_ptr(),
                0o600u32,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        let err = last_err();
        if rc == 0 || err == libc::EROFS {
            failures.push(format!(
                "fchmodat2(AT_SYMLINK_NOFOLLOW -> ro): expected EOPNOTSUPP/ENOSYS, got ({rc}, {err})"
            ));
        }

        // 4. AT_EMPTY_PATH on open RO FD must return EROFS, and on synthetic virtual-ancestor FD
        //    must return EBUSY.
        let ro_fd = unsafe { libc::open(c"/virt_fc2/ro/ro.txt".as_ptr(), libc::O_RDONLY) };
        if ro_fd < 0 {
            failures.push(format!("open(ro.txt) failed: {}", last_err()));
        } else {
            let rc = unsafe {
                libc::syscall(
                    sys_fchmodat2,
                    ro_fd,
                    c"".as_ptr(),
                    0o600u32,
                    libc::AT_EMPTY_PATH,
                )
            };
            if rc != -1 || last_err() != libc::EROFS {
                failures.push(format!(
                    "fchmodat2(ro_fd, '', AT_EMPTY_PATH): expected (-1, EROFS), got ({rc}, {})",
                    last_err()
                ));
            }
            unsafe { libc::close(ro_fd) };
        }

        let synth_fd =
            unsafe { libc::open(c"/virt_fc2".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if synth_fd < 0 {
            failures.push(format!("open(/virt_fc2) failed: {}", last_err()));
        } else {
            let rc = unsafe {
                libc::syscall(
                    sys_fchmodat2,
                    synth_fd,
                    c"".as_ptr(),
                    0o755u32,
                    libc::AT_EMPTY_PATH,
                )
            };
            if rc != -1 || last_err() != libc::EBUSY {
                failures.push(format!(
                    "fchmodat2(synth_fd, '', AT_EMPTY_PATH): expected (-1, EBUSY), got ({rc}, {})",
                    last_err()
                ));
            }
            unsafe { libc::close(synth_fd) };
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;

    // Verify lower file was untouched by CoW fchmodat2.
    let lower_mode = fs::metadata(ovl_lower.join("file.txt"))?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        lower_mode, 0o644,
        "fchmodat2 must not mutate overlay lower file"
    );
    Ok(())
}

/// `access` / `faccessat` / `faccessat2` must evaluate against `virtual_identity`
/// (`ruid`/`rgid` by default, `euid`/`egid` with `AT_EACCESS`, virtual root
/// `uid == 0` rules including `X_OK` requiring an exec bit on non-dirs) and VFS
/// mount writability (writable overlay lower `W_OK` without copy-up, RO mount
/// `EROFS`, virtual ancestor mode validation and invalid-mode `EINVAL`).
#[apply(gauntlet_test)]
fn test_access_faccessat_virtual_identity_and_overlay_semantics(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let lo = tmp.path().join("lo");
    let up = tmp.path().join("up");
    let ro = tmp.path().join("ro");
    let virt_ro_child = tmp.path().join("virt_ro_child");
    fs::create_dir_all(&lo)?;
    fs::create_dir_all(&up)?;
    fs::create_dir_all(&ro)?;
    fs::create_dir_all(&virt_ro_child)?;

    fs::write(lo.join("ro444.txt"), "lower_444")?;
    fs::set_permissions(lo.join("ro444.txt"), fs::Permissions::from_mode(0o444))?;
    fs::write(lo.join("exec555.txt"), "#!/bin/sh\n")?;
    fs::set_permissions(lo.join("exec555.txt"), fs::Permissions::from_mode(0o555))?;
    fs::write(ro.join("ro.txt"), "ro_file")?;
    fs::set_permissions(ro.join("ro.txt"), fs::Permissions::from_mode(0o666))?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_acc_s15"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lo },
            mirage::tracer::vfs::OverlayLayer::Upper { path: up.clone() },
        ],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/ro_acc_s15"),
        host: ro,
        mode: Some(AccessMode::ReadOnly),
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/virt_ro_s15/child"),
        host: virt_ro_child,
        mode: Some(AccessMode::ReadOnly),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet).uid(0).gid(0);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut failures = Vec::new();
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let sys_faccessat2 = mirage::registry::generated::Sysnr::faccessat2.id() as libc::c_long;

        // 1. As virtual root (uid=0, euid=0): W_OK on 0444 file in writable overlay -> 0 (and NO
        //    copy-up!).
        if unsafe { libc::access(c"/ovl_acc_s15/ro444.txt".as_ptr(), libc::W_OK) } != 0 {
            failures.push(format!(
                "root access(ovl 0444, W_OK) failed: {}",
                last_err()
            ));
        }
        //    X_OK on 0444 non-dir -> EACCES (root still needs >= 1 exec bit on files!).
        let rc_x = unsafe { libc::access(c"/ovl_acc_s15/ro444.txt".as_ptr(), libc::X_OK) };
        if rc_x != -1 || last_err() != libc::EACCES {
            failures.push(format!(
                "root access(0444, X_OK): expected (-1, EACCES), got ({rc_x}, {})",
                last_err()
            ));
        }
        //    X_OK on 0555 file -> 0.
        if unsafe { libc::access(c"/ovl_acc_s15/exec555.txt".as_ptr(), libc::X_OK) } != 0 {
            failures.push(format!("root access(0555, X_OK) failed: {}", last_err()));
        }
        //    W_OK on RO mount -> EROFS even as virtual root!
        let rc_ro = unsafe { libc::access(c"/ro_acc_s15/ro.txt".as_ptr(), libc::W_OK) };
        if rc_ro != -1 || last_err() != libc::EROFS {
            failures.push(format!(
                "root access(RO mount, W_OK): expected (-1, EROFS), got ({rc_ro}, {})",
                last_err()
            ));
        }

        // 2. Virtual ancestor validation: F_OK/R_OK/X_OK succeed, invalid mode -> EINVAL, RO
        //    virtual ancestor W_OK -> EROFS.
        if unsafe { libc::access(c"/virt_ro_s15".as_ptr(), libc::R_OK | libc::X_OK) } != 0 {
            failures.push(format!(
                "access(virtual ancestor, R_OK|X_OK) failed: {}",
                last_err()
            ));
        }
        let rc_inv = unsafe { libc::access(c"/virt_ro_s15".as_ptr(), 0xFF) };
        if rc_inv != -1 || last_err() != libc::EINVAL {
            failures.push(format!(
                "access(virtual ancestor, 0xFF): expected (-1, EINVAL), got ({rc_inv}, {})",
                last_err()
            ));
        }
        let rc_bad_flag = unsafe {
            libc::syscall(
                sys_faccessat2,
                libc::AT_FDCWD,
                c"/ovl_acc_s15/ro444.txt".as_ptr(),
                libc::F_OK,
                0x8000,
            )
        };
        if rc_bad_flag != -1 || last_err() != libc::EINVAL {
            failures.push(format!(
                "faccessat2 invalid flag: expected (-1, EINVAL), got ({rc_bad_flag}, {})",
                last_err()
            ));
        }

        // 3. Drop ruid to 1000 while keeping euid=0: access() checks ruid=1000 -> EACCES on 0444
        //    file; faccessat2(..., AT_EACCESS) checks euid=0 -> 0!
        if unsafe { libc::setreuid(1000, 0) } != 0 {
            return Err(format!("setreuid(1000, 0) failed: {}", last_err()));
        }
        let rc_real = unsafe { libc::access(c"/ovl_acc_s15/ro444.txt".as_ptr(), libc::W_OK) };
        if rc_real != -1 || last_err() != libc::EACCES {
            failures.push(format!(
                "access(ruid=1000, euid=0, 0444, W_OK): expected (-1, EACCES), got ({rc_real}, {})",
                last_err()
            ));
        }
        let rc_eff = unsafe {
            libc::syscall(
                sys_faccessat2,
                libc::AT_FDCWD,
                c"/ovl_acc_s15/ro444.txt".as_ptr(),
                libc::W_OK,
                0x200i32, // AT_EACCESS (portable across glibc/musl/Android)
            )
        };
        if rc_eff != 0 {
            failures.push(format!(
                "faccessat2(ruid=1000, euid=0, 0444, W_OK, AT_EACCESS): expected 0, got ({rc_eff}, {})",
                last_err()
            ));
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;

    assert!(
        !up.join("ro444.txt").exists(),
        "access(W_OK) must NOT copy up lower file into upper"
    );
    Ok(())
}
