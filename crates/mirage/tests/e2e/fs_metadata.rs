use std::{
    ffi::CStr,
    fs::{self, read_to_string, write},
    io, mem,
    os::unix::{fs::symlink, prelude::*},
};

use crate::{GAUNTLET_ENV, gauntlet_lib_test, gauntlet_test};
use gauntlet::{Result, *};
use mirage::AccessMode;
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
    let work = gauntlet.overlay("/work");

    // 1. Check access with W_OK
    gauntlet.run_sh("[ -w /work/read_only.txt ]").ok();

    // 2. Verify copy-up did NOT happen yet
    assert!(!work.upper("read_only.txt").exists());

    // 5. Actually write
    gauntlet
        .run_sh("echo -n ': append' >> /work/read_only.txt")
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
        .run_sh("[ -x /work/not_executable.txt ]")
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

    // Test write access (W_OK = 2) - should return 0 (access granted)
    gauntlet
        .run_scout("access /work/writable_file.txt 2".args())
        .ok()
        .stdout(|o| o.contains("access"));

    // Test read access (R_OK = 4) - should return 0 (access granted)
    gauntlet
        .run_scout("access /work/writable_file.txt 4".args())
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

    gauntlet.run_sh("ls -l /work/link_to_target").ok();

    gauntlet.run_sh("[ -L /work/link_to_target ]").ok();

    Ok(())
}

#[apply(gauntlet_test)]
fn test_utimensat_nofollow(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |work| {
        write(work.lower("target.txt"), "target content")?;
        symlink("target.txt", work.lower("link_to_target"))?;

        Ok(())
    });

    // Use mirage test scout to invoke utimensat with AT_SYMLINK_NOFOLLOW
    // This sets mtime to 2000000000 seconds (Feb 18, 2033)
    gauntlet
        .run_scout("utime /work/link_to_target 2000000000".args())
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

    // Verify target was NOT modified (remains unchanged in lower layer, not copied
    // up)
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

/// Test stat on transparent path
#[apply(gauntlet_test)]
fn test_stat_transparent_fallback(#[case] gauntlet: Gauntlet) -> Result<()> {
    let (gauntlet, host_path) = gauntlet.with_tmp_identity_mount(AccessMode::ReadWrite);

    let host_file = host_path.join("file.txt");
    write(&host_file, "content")?;

    // stat on transparent path should work (host handles it)
    gauntlet
        .run_sh(format!("stat {}", host_file.display()))
        .ok();

    Ok(())
}

/// Test stat on fully virtualized path
#[apply(gauntlet_test)]
fn test_stat_fully_virtualized(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .run_sh("touch /work/stat_test.txt && ls -l /work/stat_test.txt")
        .ok();

    Ok(())
}

/// Test stat on partially virtualized path
#[apply(gauntlet_test)]
fn test_stat_partial_virtualization(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .with_basic_tmp_overlay_mount("/work/outer/inner", |_| Ok(()))
        .run_sh("touch /work/outer/inner/file.txt && ls -l /work/outer/inner/file.txt")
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
        .run_sh("test $(stat -c %s /work/read_only.txt) -eq 14 && echo 'new content' > /work/read_only.txt && test $(stat -c %s /work/read_only.txt) -eq 12")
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
        .run_scout("fstat /work/fstat_target.txt".args())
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

    // Modify the file to trigger copy-up
    gauntlet
        .run_sh("echo 'modified' > /work/to_copy_up.txt")
        .ok();

    // fstat should still work on the copied-up file
    gauntlet
        .run_scout("fstat /work/to_copy_up.txt".args())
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
        .run_scout("fstat /work/child_a".args())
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

    gauntlet
        .run_scout("fchmod 755 /work/test_file.txt".args())
        .ok()
        .stdout(|o| o.contains("fchmod").contains("ok"))
        .overlay("/work", |ov| {
            ov.upper("test_file.txt").perm(0o755);
        });

    Ok(())
}

/// Test fchmod returns EBUSY on synthetic virtual ancestors and EROFS on
/// read-only bind-mounted directory roots.
///
/// /work/child_a is a virtual ancestor — open returns synthetic fd → EBUSY.
/// /work/child_a/grandchild_b is a real read-only bind-mounted directory → EROFS.
#[apply(gauntlet_test)]
fn test_fchmod_synthetic_vs_real_fd(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet =
        gauntlet.with_tmp_bind_mount("/work/child_a/grandchild_b", AccessMode::ReadOnly, |bind| {
            write(bind.join("file.txt"), "test content")?;
            fs::set_permissions(bind, fs::Permissions::from_mode(0o700))?;
            Ok(())
        });

    gauntlet
        .run_scout("fchmod 755 /work/child_a".args())
        .errno(Errno::EBUSY);

    gauntlet
        .run_scout("fchmod 755 /work/child_a/grandchild_b".args())
        .errno(Errno::EROFS)
        .bind("/work/child_a/grandchild_b", |b| {
            b.root().perm(0o700);
        });

    Ok(())
}

/// Test fchmod failure on nonexistent file.
#[apply(gauntlet_test)]
fn test_fchmod_nonexistent_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()))
        .run_scout("fchmod 644 /work/nonexistent.txt".args())
        .errno(Errno::ENOENT);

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

    gauntlet
        .run_scout("fchmod 755 /work/real.txt".args())
        .errno(Errno::EROFS)
        .bind("/work", |b| {
            b.path("real.txt").perm(0o600);
        });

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

    gauntlet
        .run_scout("futimens 123456789 /work/test_file.txt".args())
        .ok()
        .stdout(|o| o.contains("futimens").contains("ok"));

    let mtime = gauntlet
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

/// Test futimens returns EBUSY on synthetic virtual ancestors and EROFS on
/// read-only bind-mounted directory roots.
#[apply(gauntlet_test)]
fn test_futimens_synthetic_vs_real_fd(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet =
        gauntlet.with_tmp_bind_mount("/work/child_a/grandchild_b", AccessMode::ReadOnly, |bind| {
            write(bind.join("file.txt"), "test content")?;
            Ok(())
        });

    gauntlet
        .run_scout("futimens 123456789 /work/child_a".args())
        .errno(Errno::EBUSY);

    gauntlet
        .run_scout("futimens 123456789 /work/child_a/grandchild_b".args())
        .errno(Errno::EROFS);

    Ok(())
}

/// Test futimens on existing file in read-only bind mount returns EROFS.
#[apply(gauntlet_test)]
fn test_futimens_readonly_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", AccessMode::ReadOnly, |bind| {
        write(bind.join("real.txt"), "content")?;
        Ok(())
    });

    gauntlet
        .run_scout("futimens 123456789 /work/real.txt".args())
        .errno(Errno::EROFS);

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

    gauntlet
        .run_scout(format!("fchown {} {} /work/file.txt", uid, gid).args())
        .ok()
        .stdout(|o| o.contains("fchown").contains("ok"));

    let meta = gauntlet.upper("/work", "file.txt").metadata()?;
    assert_eq!(meta.uid(), uid, "uid should match after fchown");
    assert_eq!(meta.gid(), gid, "gid should match after fchown");

    Ok(())
}

/// Test fchown returns EBUSY on synthetic virtual ancestors, succeeds on
/// writable bind-mounted directory roots, and returns EROFS on read-only
/// bind-mounted directory roots.
#[apply(gauntlet_test)]
fn test_fchown_mount_point(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet
        .with_tmp_bind_mount(
            "/work/child_a/grandchild_b",
            AccessMode::ReadWrite,
            |bind| {
                write(bind.join("file.txt"), "content")?;
                Ok(())
            },
        )
        .with_tmp_bind_mount(
            "/work/child_a/grandchild_ro",
            AccessMode::ReadOnly,
            |bind| {
                write(bind.join("file.txt"), "content")?;
                Ok(())
            },
        );

    gauntlet
        .run_scout("fchown 0 0 /work/child_a".args())
        .errno(Errno::EBUSY);

    gauntlet
        .run_scout("fchown 0 0 /work/child_a/grandchild_b".args())
        .ok();

    gauntlet
        .run_scout("fchown 0 0 /work/child_a/grandchild_ro".args())
        .errno(Errno::EROFS);

    Ok(())
}

/// Test fchown on nonexistent file returns ENOENT.
#[apply(gauntlet_test)]
fn test_fchown_nonexistent_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()))
        .run_scout("fchown 0 0 /work/nonexistent.txt".args())
        .errno(Errno::ENOENT);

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
        .run_scout(format!("fchown {} {} /work/file.txt", uid, gid).args())
        .errno(Errno::EROFS);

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

    gauntlet
        .run_scout(format!("lchown {} {} /work/file.txt", uid, gid).args())
        .ok()
        .stdout(|o| o.contains("lchown").contains("ok"));

    let meta = gauntlet.upper("/work", "file.txt").metadata()?;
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

    gauntlet
        .run_scout(format!("lchown {} {} /work/link", uid, gid).args())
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
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()))
        .run_scout("lchown 0 0 /work/nonexistent.txt".args())
        .errno(Errno::ENOENT);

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
        .run_scout(format!("lchown {} {} /work/file.txt", uid, gid).args())
        .errno(Errno::EROFS);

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

    gauntlet
        .run_scout("ftruncate 5 /work/file.txt".args())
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
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()))
        .run_scout("ftruncate 100 /work/nonexistent.txt".args())
        .errno(Errno::ENOENT);

    Ok(())
}

/// Test ftruncate on read-only mount returns EROFS.
#[apply(gauntlet_test)]
fn test_ftruncate_readonly_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", AccessMode::ReadOnly, |bind| {
        write(bind.join("file.txt"), "hello world")?;
        Ok(())
    });

    gauntlet
        .run_scout("ftruncate 5 /work/file.txt".args())
        .errno(Errno::EROFS);

    assert_eq!(
        std::fs::read(gauntlet.bind("/work").join("file.txt"))?.len(),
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

    gauntlet
        .run_scout("truncate 5 /work/file.txt".args())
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
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()))
        .run_scout("truncate 100 /work/nonexistent.txt".args())
        .errno(Errno::ENOENT);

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

    gauntlet
        .run_scout("truncate 10 /work/file.txt".args())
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
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", AccessMode::ReadOnly, |bind| {
        write(bind.join("file.txt"), "hello world")?;
        Ok(())
    });

    gauntlet
        .run_scout("truncate 5 /work/file.txt".args())
        .errno(Errno::EROFS);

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
    if !caps::allows_hard_link(gauntlet.upper("/work", "")) {
        return Ok(());
    }

    gauntlet
        .run_sh("ln /work/target.txt /work/link.txt")
        .ok()
        .overlay("/work", |ov| {
            ov.upper("link.txt")
                .content("hello")
                .same_inode(ov.inspector().upper("target.txt"));
        });

    Ok(())
}

/// Test link on nonexistent target returns ENOENT.
#[apply(gauntlet_test)]
fn test_link_nonexistent_target(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()))
        .run_sh("ln /work/nonexistent.txt /work/link.txt")
        .exit(1)
        .stderr(|e| e.matches_ci("no such file"));

    Ok(())
}

/// Test link on read-only mount returns EROFS.
#[apply(gauntlet_test)]
fn test_link_readonly_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", AccessMode::ReadOnly, |bind| {
        write(bind.join("target.txt"), "hello")?;
        Ok(())
    });

    gauntlet
        .run_sh("ln /work/target.txt /work/link.txt")
        .exit(1)
        .stderr(|e| e.matches_ci("read-only"))
        .bind("/work", |b| {
            b.path("link.txt").missing();
        });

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
        .run_sh("ln /work/source.txt /work/dest.txt")
        .exit(1)
        .stderr(|e| e.matches_ci("file exists|already"))
        .overlay("/work", |ov| {
            ov.upper("dest.txt").content("world");
        });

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
    if !caps::allows_hard_link(gauntlet.upper("/work", "")) {
        return Ok(());
    }

    gauntlet.run_sh("ln -s /work/real.txt /work/symlink").ok();
    gauntlet.run_sh("ln /work/symlink /work/hardlink").ok();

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

/// Test creating a FIFO inside a writable overlay — path rewritten, passes
/// through.
#[apply(gauntlet_test)]
fn test_mknod_fifo(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()));
    if !caps::allows_mkfifo(gauntlet.upper("/work", "")) {
        return Ok(());
    }

    gauntlet.run_sh("mkfifo /work/myfifo").ok();

    let meta = std::fs::symlink_metadata(gauntlet.upper("/work", "myfifo"))?;
    assert!(meta.file_type().is_fifo(), "Created file should be a FIFO");

    Ok(())
}

/// Test mknod char device creation is blocked with EPERM.
#[apply(gauntlet_test)]
fn test_mknod_char_device_blocked(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()));

    gauntlet
        .run_sh("mknod /work/zero c 1 5")
        .err()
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
        .run_sh("mknod /work/sda b 8 0")
        .err()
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
    gauntlet
        .with_tmp_bind_mount("/work", AccessMode::ReadOnly, |_bind| Ok(()))
        .run_sh("mkfifo /work/myfifo")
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

    gauntlet
        .run_scout("fallocate 4096 /work/file.txt".args())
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
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_overlay| Ok(()))
        .run_scout("fallocate 4096 /work/nonexistent.txt".args())
        .errno(Errno::ENOENT);

    Ok(())
}

/// Test fallocate on read-only mount returns EROFS.
#[apply(gauntlet_test)]
fn test_fallocate_readonly_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", AccessMode::ReadOnly, |bind| {
        write(bind.join("file.txt"), "hello")?;
        Ok(())
    });

    gauntlet
        .run_scout("fallocate 4096 /work/file.txt".args())
        .errno(Errno::EROFS);

    assert_eq!(
        gauntlet.bind("/work").join("file.txt").metadata()?.len(),
        5,
        "File should remain 5 bytes on RO mount"
    );

    Ok(())
}

/// Extended-attribute syscalls (`*xattr`) must be translated through the VFS:
/// RW bind mounts, symlink follow vs nofollow, RO `EROFS` guards (path and FD),
/// overlay CoW with immediate read-cache invalidation and whiteouts, and
/// virtual ancestor / synthetic FD handling.
#[apply(gauntlet_lib_test)]
fn test_xattr_virtualization_cow_ro_symlinks_and_synthetic_fds(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt, path::PathBuf};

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
    if !caps::allows_user_xattr(gauntlet.bind("/virt_xattr/rw")) {
        return Ok(());
    }

    gauntlet_probe!(&gauntlet, |probe| {
        let sys_setxattr =
            |nr: libc::c_long, path: &CStr, name: &CStr, val: &[u8]| -> (libc::c_long, i32) {
                let res = if nr == libc::SYS_lsetxattr {
                    unsafe { sys::lsetxattr(path, name, val, val.len(), 0) }
                } else {
                    unsafe { sys::setxattr(path, name, val, val.len(), 0) }
                };
                match res {
                    Ok(rc) => (rc as libc::c_long, 0),
                    Err(e) => (-1, e as i32),
                }
            };
        let sys_getxattr =
            |nr: libc::c_long, path: &CStr, name: &CStr, buf: &mut [u8]| -> (libc::c_long, i32) {
                let len = buf.len();
                let res = if nr == libc::SYS_lgetxattr {
                    unsafe { sys::lgetxattr(path, name, buf, len) }
                } else {
                    unsafe { sys::getxattr(path, name, buf, len) }
                };
                match res {
                    Ok(rc) => (rc as libc::c_long, 0),
                    Err(e) => (-1, e as i32),
                }
            };
        let sys_listxattr =
            |nr: libc::c_long, path: &CStr, buf: &mut [u8]| -> (libc::c_long, i32) {
                let len = buf.len();
                let res = if nr == libc::SYS_llistxattr {
                    unsafe { sys::llistxattr(path, buf, len) }
                } else {
                    unsafe { sys::listxattr(path, buf, len) }
                };
                match res {
                    Ok(rc) => (rc as libc::c_long, 0),
                    Err(e) => (-1, e as i32),
                }
            };
        let sys_removexattr = |nr: libc::c_long, path: &CStr, name: &CStr| -> (libc::c_long, i32) {
            let res = if nr == libc::SYS_lremovexattr {
                unsafe { sys::lremovexattr(path, name) }
            } else {
                unsafe { sys::removexattr(path, name) }
            };
            match res {
                Ok(rc) => (rc as libc::c_long, 0),
                Err(e) => (-1, e as i32),
            }
        };

        let sys_fsetxattr = |fd: i32, name: &CStr, val: &[u8]| -> (libc::c_long, i32) {
            match unsafe { sys::fsetxattr(fd, name, val, val.len(), 0) } {
                Ok(rc) => (rc as libc::c_long, 0),
                Err(e) => (-1, e as i32),
            }
        };
        let sys_fgetxattr = |fd: i32, name: &CStr, buf: &mut [u8]| -> (libc::c_long, i32) {
            let len = buf.len();
            match unsafe { sys::fgetxattr(fd, name, buf, len) } {
                Ok(rc) => (rc as libc::c_long, 0),
                Err(e) => (-1, e as i32),
            }
        };
        let sys_flistxattr = |fd: i32, buf: &mut [u8]| -> (libc::c_long, i32) {
            let len = buf.len();
            match unsafe { sys::flistxattr(fd, buf, len) } {
                Ok(rc) => (rc as libc::c_long, 0),
                Err(e) => (-1, e as i32),
            }
        };
        let sys_fremovexattr = |fd: i32, name: &CStr| -> (libc::c_long, i32) {
            match unsafe { sys::fremovexattr(fd, name) } {
                Ok(rc) => (rc as libc::c_long, 0),
                Err(e) => (-1, e as i32),
            }
        };

        let check_eq =
            |probe: &mut Probe, label: &str, got: (libc::c_long, i32), exp: (libc::c_long, i32)| {
                if got != exp {
                    probe.fail(format!("{label}: expected {exp:?}, got {got:?}"));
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
                &mut probe,
                "s1 setxattr(target)",
                sys_setxattr(libc::SYS_setxattr, target, key, b"target-val"),
                (0, 0),
            );
            let (n, err) = sys_getxattr(libc::SYS_getxattr, target, key, &mut buf);
            if n != 10 || &buf[..10] != b"target-val" {
                probe.fail(format!(
                    "s1 getxattr(target): expected b\"target-val\", got (n={n}, err={err})"
                ));
            }
            let (ln, lerr) = sys_listxattr(libc::SYS_listxattr, target, &mut lbuf);
            if ln <= 0
                || !lbuf[..ln as usize]
                    .windows(key.to_bytes_with_nul().len())
                    .any(|w| w == key.to_bytes_with_nul())
            {
                probe.fail(format!(
                    "s1 listxattr(target): expected user.mirage, got (ln={ln}, err={lerr})"
                ));
            }

            check_eq(
                &mut probe,
                "s1 lsetxattr(other)",
                sys_setxattr(libc::SYS_lsetxattr, other, lkey, b"lval"),
                (0, 0),
            );
            let (n, err) = sys_getxattr(libc::SYS_lgetxattr, other, lkey, &mut buf);
            if n != 4 || &buf[..4] != b"lval" {
                probe.fail(format!(
                    "s1 lgetxattr(other): expected b\"lval\", got (n={n}, err={err})"
                ));
            }
            let (ln, lerr) = sys_listxattr(libc::SYS_llistxattr, other, &mut lbuf);
            if ln <= 0
                || !lbuf[..ln as usize]
                    .windows(lkey.to_bytes_with_nul().len())
                    .any(|w| w == lkey.to_bytes_with_nul())
            {
                probe.fail(format!(
                    "s1 llistxattr(other): expected user.ltest, got (ln={ln}, err={lerr})"
                ));
            }
            check_eq(
                &mut probe,
                "s1 lremovexattr(other)",
                sys_removexattr(libc::SYS_lremovexattr, other, lkey),
                (0, 0),
            );
            check_eq(
                &mut probe,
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
                probe.fail(format!(
                    "s2 getxattr(link): expected b\"target-val\", got (n={n}, err={err})"
                ));
            }
            check_eq(
                &mut probe,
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
                probe.fail(format!(
                    "s2 llistxattr(link): unexpected (ln={ln}, err={lerr}, contains user.mirage)"
                ));
            }
            check_eq(
                &mut probe,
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
                probe.fail(format!(
                    "s3 open(other.txt) failed: err={}",
                    probe.last_errno()
                ));
            } else {
                let fkey = c"user.fdtest";
                check_eq(
                    &mut probe,
                    "s3 fsetxattr(other)",
                    sys_fsetxattr(fd, fkey, b"fdval"),
                    (0, 0),
                );
                let (n, err) = sys_fgetxattr(fd, fkey, &mut buf);
                if n != 5 || &buf[..5] != b"fdval" {
                    probe.fail(format!(
                        "s3 fgetxattr(other): expected b\"fdval\", got (n={n}, err={err})"
                    ));
                }
                let (ln, lerr) = sys_flistxattr(fd, &mut lbuf);
                if ln <= 0
                    || !lbuf[..ln as usize]
                        .windows(fkey.to_bytes_with_nul().len())
                        .any(|w| w == fkey.to_bytes_with_nul())
                {
                    probe.fail(format!(
                        "s3 flistxattr(other): expected user.fdtest, got (ln={ln}, err={lerr})"
                    ));
                }
                check_eq(
                    &mut probe,
                    "s3 fremovexattr(other)",
                    sys_fremovexattr(fd, fkey),
                    (0, 0),
                );
                check_eq(
                    &mut probe,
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
                &mut probe,
                "s4 setxattr(ro)",
                sys_setxattr(libc::SYS_setxattr, ro, key, b"v"),
                (-1, libc::EROFS),
            );
            check_eq(
                &mut probe,
                "s4 lsetxattr(ro)",
                sys_setxattr(libc::SYS_lsetxattr, ro, key, b"v"),
                (-1, libc::EROFS),
            );
            check_eq(
                &mut probe,
                "s4 removexattr(ro)",
                sys_removexattr(libc::SYS_removexattr, ro, key),
                (-1, libc::EROFS),
            );
            check_eq(
                &mut probe,
                "s4 lremovexattr(ro)",
                sys_removexattr(libc::SYS_lremovexattr, ro, key),
                (-1, libc::EROFS),
            );

            let fd = unsafe { libc::open(ro.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if fd < 0 {
                probe.fail(format!(
                    "s4 open(ro.txt) failed: err={}",
                    probe.last_errno()
                ));
            } else {
                check_eq(
                    &mut probe,
                    "s4 fsetxattr(ro)",
                    sys_fsetxattr(fd, key, b"v"),
                    (-1, libc::EROFS),
                );
                check_eq(
                    &mut probe,
                    "s4 fremovexattr(ro)",
                    sys_fremovexattr(fd, key),
                    (-1, libc::EROFS),
                );
                let (ln, lerr) = sys_flistxattr(fd, &mut lbuf);
                if ln < 0 {
                    probe.fail(format!(
                        "s4 flistxattr(ro): expected >= 0, got (ln={ln}, err={lerr})"
                    ));
                }
                check_eq(
                    &mut probe,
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
                &mut probe,
                "s5 initial getxattr(lower)",
                sys_getxattr(libc::SYS_getxattr, lower, key, &mut buf),
                (-1, libc::ENODATA),
            );
            check_eq(
                &mut probe,
                "s5 setxattr(lower)",
                sys_setxattr(libc::SYS_setxattr, lower, key, b"upper-only"),
                (0, 0),
            );
            let (n, err) = sys_getxattr(libc::SYS_getxattr, lower, key, &mut buf);
            if n != 10 || &buf[..10] != b"upper-only" {
                probe.fail(format!("s5 getxattr(lower) after copy-up: expected b\"upper-only\", got (n={n}, err={err})"));
            }
            check_eq(
                &mut probe,
                "s5 removexattr(lower)",
                sys_removexattr(libc::SYS_removexattr, lower, key),
                (0, 0),
            );
            check_eq(
                &mut probe,
                "s5 setxattr(lower) kept",
                sys_setxattr(libc::SYS_setxattr, lower, key, b"kept-in-upper"),
                (0, 0),
            );

            if let Err(e) = fs::remove_file("/virt_xattr/ovl/deleted.txt") {
                probe.fail(format!("s5 remove_file(deleted.txt) failed: {e}"));
            } else {
                check_eq(
                    &mut probe,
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
                &mut probe,
                "s6 getxattr(virt)",
                sys_getxattr(libc::SYS_getxattr, virt, key, &mut buf),
                (-1, libc::ENODATA),
            );
            check_eq(
                &mut probe,
                "s6 lgetxattr(virt)",
                sys_getxattr(libc::SYS_lgetxattr, virt, key, &mut buf),
                (-1, libc::ENODATA),
            );
            check_eq(
                &mut probe,
                "s6 listxattr(virt)",
                sys_listxattr(libc::SYS_listxattr, virt, &mut lbuf),
                (0, 0),
            );
            check_eq(
                &mut probe,
                "s6 llistxattr(virt)",
                sys_listxattr(libc::SYS_llistxattr, virt, &mut lbuf),
                (0, 0),
            );

            let synth_xattr_fd = gauntlet::probe::find_unused_fd(200);
            let synth_raw = unsafe {
                libc::open(
                    virt.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if synth_raw < 0 {
                probe.fail(format!(
                    "s6 open(/virt_xattr) failed: err={}",
                    probe.last_errno()
                ));
            } else {
                let rc = unsafe { libc::dup2(synth_raw, synth_xattr_fd) };
                unsafe { libc::close(synth_raw) };
                if rc != synth_xattr_fd {
                    probe.fail(format!(
                        "s6 dup2({synth_raw}, {synth_xattr_fd}) returned {rc}: err={}",
                        probe.last_errno()
                    ));
                } else {
                    check_eq(
                        &mut probe,
                        "s6 fgetxattr(synth)",
                        sys_fgetxattr(synth_xattr_fd, key, &mut buf),
                        (-1, libc::ENODATA),
                    );
                    check_eq(
                        &mut probe,
                        "s6 flistxattr(synth)",
                        sys_flistxattr(synth_xattr_fd, &mut lbuf),
                        (0, 0),
                    );
                    check_eq(
                        &mut probe,
                        "s6 fsetxattr(synth)",
                        sys_fsetxattr(synth_xattr_fd, key, b"v"),
                        (-1, libc::EBUSY),
                    );
                    check_eq(
                        &mut probe,
                        "s6 fremovexattr(synth)",
                        sys_fremovexattr(synth_xattr_fd, key),
                        (-1, libc::EBUSY),
                    );
                    unsafe { libc::close(synth_xattr_fd) };
                }
            }
        }
    })?;

    // Host-side CoW check: lower layer must stay untouched, upper layer must carry the xattr.
    let key = c"user.cow";
    let lower_c = CString::new(ovl_lower.as_os_str().as_bytes()).unwrap();
    let upper_c = CString::new(ovl_upper.as_os_str().as_bytes()).unwrap();
    let mut hbuf = [0u8; 64];
    let lower_res = unsafe { sys::getxattr(&lower_c, key, &mut hbuf, 64) };
    assert_eq!(
        lower_res,
        Err(Errno::ENODATA),
        "lower overlay file must not gain user.cow xattr"
    );
    let upper_res = unsafe { sys::getxattr(&upper_c, key, &mut hbuf, 64) };
    assert_eq!(upper_res, Ok(13), "upper overlay file must carry user.cow");
    assert_eq!(&hbuf[..13], b"kept-in-upper");

    Ok(())
}

/// `fstatfs` on synthetic FDs and `statfs` on virtual ancestors must populate
/// a valid synthetic `struct statfs` (and return `EFAULT` on bad/null buffers)
/// while passing real paths and FDs through to the backing filesystem.
#[apply(gauntlet_lib_test)]
fn test_fstatfs_synthetic_fd_and_statfs_virtual_ancestor(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/virt_statfs/rw", AccessMode::ReadWrite, |host| {
        fs::write(host.join("file.txt"), "hi")?;
        Ok(())
    });

    gauntlet_probe!(&gauntlet, |probe| {
        use mirage::registry::ffi::statfs as KernelStatfs;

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

        let guard = probe.guard_page();
        let virt = c"/virt_statfs";

        // 1. statfs on virtual ancestor.
        let mut sfs = sentinel_buf();
        let res = unsafe { sys::statfs(virt, &mut sfs) };
        if res != Ok(0) || sfs.as_bytes() != EXPECTED_SYNTH.as_bytes() {
            probe.fail(format!(
                "s1 statfs(/virt_statfs): expected (Ok(0), {EXPECTED_SYNTH:?}), got ({res:?}, {sfs:?})"
            ));
        }

        // 2. statfs on virtual ancestor with PROT_NONE buffer.
        probe.expect_sys_efault("s2 statfs(/virt_statfs, guard)", unsafe {
            sys::statfs(virt, &guard)
        });

        // 3 & 4. fstatfs on synthetic FD (use high slot to avoid guest closure's result memfd).
        match probe.open_synthetic_fd(virt, 200) {
            Ok(synth_statfs_fd) => {
                let mut fbuf = sentinel_buf();
                let res = unsafe { sys::fstatfs(synth_statfs_fd, &mut fbuf) };
                if res != Ok(0) || fbuf != EXPECTED_SYNTH {
                    probe.fail(format!(
                        "s3 fstatfs(synth): expected (Ok(0), {EXPECTED_SYNTH:?}), got ({res:?}, {fbuf:?})"
                    ));
                }

                probe.expect_sys_efault("s4 fstatfs(synth, guard)", unsafe {
                    sys::fstatfs(synth_statfs_fd, &guard)
                });
                probe.expect_sys_efault("s4 fstatfs(synth, null)", unsafe {
                    sys::fstatfs(synth_statfs_fd, sys::NULL)
                });

                unsafe { libc::close(synth_statfs_fd) };
            }
            Err(e) => probe.fail(format!("s3 {e}")),
        }

        // 5. Real path statfs & real FD fstatfs pass through to backing filesystem.
        let real_path = c"/virt_statfs/rw/file.txt";
        let mut r_path = sentinel_buf();
        let res = unsafe { sys::statfs(real_path, &mut r_path) };
        if res != Ok(0) || r_path.f_bsize <= 0 || r_path.f_namelen <= 0 {
            probe.fail(format!(
                "s5 real statfs failed: res={res:?}, buf={r_path:?}"
            ));
        }
        let real_fd = unsafe { libc::open(real_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if real_fd < 0 {
            probe.fail(format!(
                "s5 open(file.txt) failed: err={}",
                probe.last_errno()
            ));
        } else {
            let mut r_fd = sentinel_buf();
            let res = unsafe { sys::fstatfs(real_fd, &mut r_fd) };
            if res != Ok(0)
                || r_fd.f_bsize <= 0
                || r_fd.f_namelen <= 0
                || r_fd.f_type != r_path.f_type
                || r_fd.f_bsize != r_path.f_bsize
            {
                probe.fail(format!(
                    "s5 real fstatfs mismatch: res={res:?}, fd_buf={r_fd:?}, path_buf={r_path:?}"
                ));
            }
            unsafe { libc::close(real_fd) };
        }
    })?;
    Ok(())
}

/// Verifies `statx().stx_ino == stat().st_ino == readdir().d_ino` across
/// regular files, subdirs, symlinks, FIFOs, `.`/`..`, and virtual ancestors,
/// plus accurate `d_type` (`DT_LNK`, `DT_FIFO`, `DT_DIR`, `DT_REG`) and
/// `fstat(synth_fd, NULL) == EFAULT`.
#[apply(gauntlet_lib_test)]
fn test_statx_inode_matches_stat_and_readdir(#[case] gauntlet: Gauntlet) -> Result<()> {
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

    gauntlet_probe!(&gauntlet, |probe| {
        let rc = unsafe { libc::mkfifo(c"/ovl/my_fifo".as_ptr(), 0o644) };
        let has_fifo = if rc == 0 {
            true
        } else if caps::is_perm_denied(Some(probe.last_errno())) {
            false
        } else {
            return Err(format!("mkfifo failed: {}", io::Error::last_os_error()));
        };
        let rc = unsafe { libc::symlink(c"lower_file.txt".as_ptr(), c"/ovl/upper_link".as_ptr()) };
        if rc != 0 {
            return Err(format!("symlink failed: {}", io::Error::last_os_error()));
        }

        let stat_ino = |path: &CStr| -> std::result::Result<u64, String> {
            let mut st: libc::stat = unsafe { mem::zeroed() };
            unsafe { sys::newfstatat(libc::AT_FDCWD, path, &mut st, libc::AT_SYMLINK_NOFOLLOW) }
                .map_err(|e| format!("newfstatat({path:?}) failed: {e:?}"))?;
            Ok(st.st_ino)
        };
        let statx_ino = |path: &CStr| -> std::result::Result<u64, String> {
            let mut stx: mirage::registry::ffi::statx = Default::default();
            unsafe {
                sys::statx(
                    libc::AT_FDCWD,
                    path,
                    libc::AT_SYMLINK_NOFOLLOW,
                    0x07FFu32,
                    &mut stx,
                )
            }
            .map_err(|e| format!("statx({path:?}) failed: {e:?}"))?;
            Ok(stx.stx_ino)
        };

        let dir_fd = unsafe { libc::open(c"/ovl".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if dir_fd < 0 {
            return Err(format!("open(/ovl) failed: {}", probe.last_errno()));
        }
        let mut by_name: std::collections::HashMap<Vec<u8>, (u64, u8)> =
            std::collections::HashMap::new();
        let mut buf = [0u8; 4096];
        loop {
            let len = buf.len();
            let n = match unsafe { sys::getdents64(dir_fd, &mut buf, len) } {
                Ok(0) => break,
                Ok(n) => n as usize,
                Err(e) => {
                    unsafe { libc::close(dir_fd) };
                    return Err(format!("getdents64(/ovl) failed: {e:?}"));
                }
            };
            let mut pos = 0usize;
            while pos < n {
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
                probe.fail(format!("{path:?}: stat ino {s_ino} != statx ino {sx_ino}"));
            }
            match by_name.get(name) {
                Some(&(d_ino, d_type)) => {
                    if d_type != expected_dtype {
                        probe.fail(format!(
                            "{path:?}: expected d_type={expected_dtype}, got {d_type}"
                        ));
                    }
                    if d_ino != s_ino {
                        probe.fail(format!(
                            "{path:?}: readdir d_ino {d_ino} != stat ino {s_ino}"
                        ));
                    }
                }
                None => probe.fail(format!("{path:?}: missing from readdir")),
            }
        }

        let dot_stat = stat_ino(c"/ovl")?;
        let dotdot_stat = stat_ino(c"/")?;
        if let Some(&(d_ino, _)) = by_name.get(b".".as_slice())
            && d_ino != dot_stat
        {
            probe.fail(format!("'.' d_ino {d_ino} != stat(/ovl) {dot_stat}"));
        }
        if let Some(&(d_ino, _)) = by_name.get(b"..".as_slice())
            && d_ino != dotdot_stat
        {
            probe.fail(format!("'..' d_ino {d_ino} != stat(/) {dotdot_stat}"));
        }

        let virt_stat_ino = stat_ino(c"/virt_root")?;
        let virt_fd =
            unsafe { libc::open(c"/virt_root".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if virt_fd < 0 {
            return Err(format!("open(/virt_root) failed: {}", probe.last_errno()));
        }
        let mut vst: libc::stat = unsafe { mem::zeroed() };
        let res = unsafe { sys::fstat(virt_fd, &mut vst) };
        if res != Ok(0) || vst.st_ino != virt_stat_ino {
            probe.fail(format!(
                "fstat(/virt_root): res={res:?}, ino={} != stat ino {virt_stat_ino}",
                vst.st_ino
            ));
        }
        if (vst.st_mode & 0o777) != 0o555 {
            probe.fail(format!(
                "fstat(RO virtual ancestor): expected mode 0o555, got {:o}",
                vst.st_mode & 0o777
            ));
        }
        probe.expect_sys_efault("fstat(synth_fd, NULL)", unsafe {
            sys::fstat(virt_fd, sys::NULL)
        });
        unsafe { libc::close(virt_fd) };

        let root_fd = unsafe { libc::open(c"/".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if root_fd >= 0 {
            let mut found_virt_ino = None;
            loop {
                let len = buf.len();
                let n = match unsafe { sys::getdents64(root_fd, &mut buf, len) } {
                    Ok(n) if n > 0 => n as usize,
                    _ => break,
                };
                let mut pos = 0usize;
                while pos < n {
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
                probe.fail(format!(
                    "readdir(/) virt_root d_ino {found_virt_ino:?} != stat ino {virt_stat_ino}"
                ));
            }
        }
    })?;
    Ok(())
}

/// `statfs`/`fstatfs` must report `ST_RDONLY` on read-only mounts and RO
/// virtual ancestors, and non-zero block/inode counts on synthetic ancestors.
#[apply(gauntlet_lib_test)]
fn test_statfs_fstatfs_ro_flag_and_synthetic_counts(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet
        .with_tmp_bind_mount("/ro_virt/sub", AccessMode::ReadOnly, |host| {
            fs::write(host.join("a"), "1")?;
            Ok(())
        })
        .with_tmp_bind_mount("/rw_virt/sub", AccessMode::ReadWrite, |host| {
            fs::write(host.join("b"), "2")?;
            Ok(())
        });
    gauntlet_probe!(&gauntlet, |probe| {
        const ST_RDONLY: i64 = 0x0001;

        for (label, path, expect_ro, expect_synthetic) in [
            ("ro bind mount", c"/ro_virt/sub", true, false),
            ("ro virtual ancestor", c"/ro_virt", true, true),
            ("rw virtual ancestor", c"/rw_virt", false, true),
        ] {
            let mut sfs = mirage::registry::ffi::statfs::default();
            if let Err(e) = unsafe { sys::statfs(path, &mut sfs) } {
                probe.fail(format!("statfs({label}) failed: {e:?}"));
                continue;
            }
            let is_ro = (sfs.f_flags & ST_RDONLY) != 0;
            if is_ro != expect_ro {
                probe.fail(format!(
                    "statfs({label}): expected ST_RDONLY={expect_ro}, got f_flags={:#x}",
                    sfs.f_flags
                ));
            }
            if expect_synthetic && (sfs.f_blocks <= 0 || sfs.f_files <= 0) {
                probe.fail(format!(
                    "statfs({label}): expected non-zero blocks/files, got blocks={}, files={}",
                    sfs.f_blocks, sfs.f_files
                ));
            }

            let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
            if fd < 0 {
                probe.fail(format!(
                    "open({label}) failed: {}",
                    io::Error::last_os_error()
                ));
                continue;
            }
            let mut fsfs = mirage::registry::ffi::statfs::default();
            let res = unsafe { sys::fstatfs(fd, &mut fsfs) };
            unsafe { libc::close(fd) };
            if let Err(e) = res {
                probe.fail(format!("fstatfs({label}) failed: {e:?}"));
                continue;
            }
            let is_ro = (fsfs.f_flags & ST_RDONLY) != 0;
            if is_ro != expect_ro {
                probe.fail(format!(
                    "fstatfs({label}): expected ST_RDONLY={expect_ro}, got f_flags={:#x}",
                    fsfs.f_flags
                ));
            }
            if expect_synthetic && (fsfs.f_blocks <= 0 || fsfs.f_files <= 0) {
                probe.fail(format!(
                    "fstatfs({label}): expected non-zero blocks/files, got blocks={}, files={}",
                    fsfs.f_blocks, fsfs.f_files
                ));
            }
        }
    })?;
    Ok(())
}

/// Verifies `statfs` and `fstatfs` synthesize accurate Linux `f_type` magic
/// values across virtual, overlay, and `fstype_override` mounts while
/// preserving host `f_type` on plain binds and `ST_RDONLY` on read-only mounts.
#[apply(gauntlet_lib_test)]
fn test_statfs_fstatfs_f_type_synthesis(#[case] gauntlet: Gauntlet) -> Result<()> {
    let base = gauntlet.tmp.create_dir("statfs_ftype");
    for sub in [
        "m_tmpfs",
        "m_ramfs",
        "m_sysfs",
        "m_devtmpfs",
        "m_devpts",
        "m_ovl",
        "m_ro_tmpfs",
        "ovl_lo",
        "ovl_up",
        "ovl_wk",
    ] {
        fs::create_dir_all(base.join(sub))?;
    }
    let host_bind_ftype = {
        let mut hsfs = std::mem::MaybeUninit::<libc::statfs>::zeroed();
        let c_base = std::ffi::CString::new(base.to_string_lossy().as_bytes()).unwrap();
        let rc = unsafe { libc::statfs(c_base.as_ptr(), hsfs.as_mut_ptr()) };
        assert_eq!(rc, 0, "host statfs failed");
        unsafe { hsfs.assume_init().f_type }
    };

    let host_can_open_devpts = unsafe {
        let fd = libc::open(c"/dev/pts".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
        if fd >= 0 {
            libc::close(fd);
            true
        } else {
            false
        }
    };

    let gauntlet = gauntlet
        .with_uid(0)
        .with_init(true)
        .with_mount(MountSpec::proc("/test_proc"))
        .with_mount(MountSpec::scratch("/test_scratch"))
        .with_mount(MountSpec::empty("/test_empty"))
        .with_mount(
            MountSpec::overlay("/test_ovl")
                .lower(FsTree::new().file("hello.txt", "hi"))
                .upper_empty(),
        )
        .with_mount(MountSpec::bind("/test_bind").host(&base))
        .with_env("HOST_BIND_FTYPE", host_bind_ftype.to_string())
        .with_env(
            "HOST_CAN_OPEN_DEVPTS",
            if host_can_open_devpts { "1" } else { "0" },
        );

    gauntlet_probe!(&gauntlet, |probe| {
        use std::ffi::CString;

        const PROC_SUPER_MAGIC: i64 = 0x9fa0;
        const TMPFS_MAGIC: i64 = 0x0102_1994;
        const RAMFS_MAGIC: i64 = 0x8584_58f6;
        const SYSFS_MAGIC: i64 = 0x6265_6572;
        const DEVPTS_SUPER_MAGIC: i64 = 0x1cd1;
        const OVERLAYFS_SUPER_MAGIC: i64 = 0x794c_7630;
        const ST_RDONLY: i64 = 0x0001;
        const MS_RDONLY: libc::c_ulong = 1;

        let host_bind_ftype: i64 = std::env::var("HOST_BIND_FTYPE").unwrap().parse().unwrap();
        let host_can_open_devpts = std::env::var("HOST_CAN_OPEN_DEVPTS").as_deref() == Ok("1");

        let do_mount =
            |src: &str, tgt: &str, fstype: &str, flags: libc::c_ulong, data: Option<&str>| {
                let src_c = CString::new(src).unwrap();
                let tgt_c = CString::new(tgt).unwrap();
                let fst_c = CString::new(fstype).unwrap();
                let dat_c = data.map(|s| CString::new(s).unwrap());
                let rc = unsafe {
                    libc::mount(
                        src_c.as_ptr(),
                        tgt_c.as_ptr(),
                        fst_c.as_ptr(),
                        flags,
                        dat_c
                            .as_ref()
                            .map_or(std::ptr::null(), |s| s.as_ptr().cast()),
                    )
                };
                if rc == 0 { Ok(()) } else { Err(Errno::last()) }
            };

        probe.expect_eq(
            "mount tmpfs",
            do_mount("tmpfs", "/test_bind/m_tmpfs", "tmpfs", 0, None),
            Ok(()),
        );
        probe.expect_eq(
            "mount ro tmpfs",
            do_mount("tmpfs", "/test_bind/m_ro_tmpfs", "tmpfs", MS_RDONLY, None),
            Ok(()),
        );
        probe.expect_eq(
            "mount ramfs",
            do_mount("ramfs", "/test_bind/m_ramfs", "ramfs", 0, None),
            Ok(()),
        );
        probe.expect_eq(
            "mount sysfs",
            do_mount("sysfs", "/test_bind/m_sysfs", "sysfs", 0, None),
            Ok(()),
        );
        probe.expect_eq(
            "mount devtmpfs",
            do_mount("devtmpfs", "/test_bind/m_devtmpfs", "devtmpfs", 0, None),
            Ok(()),
        );
        probe.expect_eq(
            "mount devpts",
            do_mount("devpts", "/test_bind/m_devpts", "devpts", 0, None),
            Ok(()),
        );
        probe.expect_eq(
            "mount overlay",
            do_mount(
                "overlay",
                "/test_bind/m_ovl",
                "overlay",
                0,
                Some("lowerdir=/test_bind/ovl_lo,upperdir=/test_bind/ovl_up,workdir=/test_bind/ovl_wk"),
            ),
            Ok(()),
        );

        let mut check_pair = |path: &str, expected_type: i64, expect_ro: Option<bool>| {
            let c_path = CString::new(path).unwrap();
            let mut sfs = mirage::registry::ffi::statfs::default();
            if let Err(e) = unsafe { sys::statfs(&c_path, &mut sfs) } {
                probe.fail(format!("statfs({path}) failed: {e:?}"));
                return;
            }
            if sfs.f_type != expected_type {
                probe.fail(format!(
                    "statfs({path}): expected f_type={expected_type:#x}, got {:#x}",
                    sfs.f_type
                ));
            }
            if let Some(ro) = expect_ro
                && ((sfs.f_flags & ST_RDONLY) != 0) != ro
            {
                probe.fail(format!(
                    "statfs({path}): expected ST_RDONLY={ro}, got f_flags={:#x}",
                    sfs.f_flags
                ));
            }

            let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if fd < 0 {
                let err = std::io::Error::last_os_error();
                // Android SELinux denies shell open() on host /dev/pts while
                // statfs() above still verifies DEVPTS_SUPER_MAGIC.
                if path == "/test_bind/m_devpts"
                    && !host_can_open_devpts
                    && err.raw_os_error() == Some(libc::EACCES)
                {
                    return;
                }
                probe.fail(format!("open({path}) failed: {err}"));
                return;
            }
            let mut fsfs = mirage::registry::ffi::statfs::default();
            let fres = unsafe { sys::fstatfs(fd, &mut fsfs) };
            unsafe { libc::close(fd) };
            if let Err(e) = fres {
                probe.fail(format!("fstatfs({path}) failed: {e:?}"));
                return;
            }
            if fsfs.f_type != expected_type {
                probe.fail(format!(
                    "fstatfs({path}): expected f_type={expected_type:#x}, got {:#x}",
                    fsfs.f_type
                ));
            }
            if let Some(ro) = expect_ro
                && ((fsfs.f_flags & ST_RDONLY) != 0) != ro
            {
                probe.fail(format!(
                    "fstatfs({path}): expected ST_RDONLY={ro}, got f_flags={:#x}",
                    fsfs.f_flags
                ));
            }
        };

        for (path, magic, ro) in [
            ("/test_proc", PROC_SUPER_MAGIC, Some(true)),
            ("/test_proc/mounts", PROC_SUPER_MAGIC, Some(true)),
            ("/test_scratch", TMPFS_MAGIC, Some(false)),
            ("/test_empty", TMPFS_MAGIC, Some(true)),
            ("/test_bind/m_tmpfs", TMPFS_MAGIC, Some(false)),
            ("/test_bind/m_ro_tmpfs", TMPFS_MAGIC, Some(true)),
            ("/test_bind/m_devtmpfs", TMPFS_MAGIC, Some(false)),
            ("/test_bind/m_ramfs", RAMFS_MAGIC, Some(false)),
            ("/test_bind/m_sysfs", SYSFS_MAGIC, Some(false)),
            ("/test_bind/m_devpts", DEVPTS_SUPER_MAGIC, Some(false)),
            ("/test_ovl", OVERLAYFS_SUPER_MAGIC, Some(false)),
            ("/test_bind/m_ovl", OVERLAYFS_SUPER_MAGIC, Some(false)),
            ("/test_bind", host_bind_ftype, Some(false)),
        ] {
            check_pair(path, magic, ro);
        }

        // Symlink resolution: statfs follows symlinks to the target mount.
        let _ = std::os::unix::fs::symlink("/test_proc/mounts", "/test_bind/link_to_proc");
        let _ = std::os::unix::fs::symlink("/test_bind/m_ramfs", "/test_bind/link_to_ramfs");
        check_pair("/test_bind/link_to_proc", PROC_SUPER_MAGIC, None);
        check_pair("/test_bind/link_to_ramfs", RAMFS_MAGIC, None);
    })?;

    Ok(())
}

/// `fchmodat2` must be registered and virtualized through VFS (CoW on writable
/// overlays, `EROFS` on read-only mounts, `AT_SYMLINK_NOFOLLOW` via `Links::Stop`,
/// and `AT_EMPTY_PATH` enforcing RO/synthetic FD policies).
#[apply(gauntlet_lib_test)]
fn test_fchmodat2_virtualization_and_flags(#[case] gauntlet: Gauntlet) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let gauntlet = gauntlet
        .with_mount(
            MountSpec::overlay("/virt_fc2/ovl")
                .lower(
                    FsTree::new()
                        .file_with("file.txt", "hello", EntryMeta::new().mode(0o644))
                        .symlink("link_to_ro", "/virt_fc2/ro/ro.txt"),
                )
                .upper_empty(),
        )
        .with_mount(
            MountSpec::bind("/virt_fc2/ro")
                .ro()
                .tree(FsTree::new().file_with("ro.txt", "ro", EntryMeta::new().mode(0o644))),
        );
    let ovl_lower = gauntlet.overlay("/virt_fc2/ovl").lower("");

    gauntlet_probe!(&gauntlet, |probe| {
        // 1. RO mount must return EROFS.
        probe.expect_sys_err("fchmodat2(RO)", Errno::EROFS, unsafe {
            sys::fchmodat2(libc::AT_FDCWD, c"/virt_fc2/ro/ro.txt", 0o600u32, 0)
        });

        // 2. Writable overlay lower file must CoW-chmod without mutating lower.
        match unsafe { sys::fchmodat2(libc::AT_FDCWD, c"/virt_fc2/ovl/file.txt", 0o600u32, 0) } {
            Ok(_) => {
                let mode = fs::metadata("/virt_fc2/ovl/file.txt")
                    .map(|m| m.permissions().mode() & 0o777)
                    .unwrap_or(0);
                if mode != 0o600 {
                    probe.fail(format!(
                        "fchmodat2(overlay lower): expected mode 0o600, got {:o}",
                        mode
                    ));
                }
            }
            Err(Errno::ENOSYS) => {}
            Err(e) => probe.fail(format!("fchmodat2(overlay lower): expected Ok, got {e:?}")),
        }

        // 3. AT_SYMLINK_NOFOLLOW on symlink pointing to RO file must NOT follow into the RO target
        //    (so must not fail with EROFS).
        let res = unsafe {
            sys::fchmodat2(
                libc::AT_FDCWD,
                c"/virt_fc2/ovl/link_to_ro",
                0o600u32,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if matches!(res, Ok(_) | Err(Errno::EROFS)) {
            probe.fail(format!(
                "fchmodat2(AT_SYMLINK_NOFOLLOW -> ro): expected EOPNOTSUPP/ENOSYS, got {res:?}"
            ));
        }

        // 4. AT_EMPTY_PATH on open RO FD must return EROFS, and on synthetic virtual-ancestor FD
        //    must return EBUSY.
        let ro_fd = unsafe { libc::open(c"/virt_fc2/ro/ro.txt".as_ptr(), libc::O_RDONLY) };
        if ro_fd < 0 {
            probe.fail(format!("open(ro.txt) failed: {}", probe.last_errno()));
        } else {
            probe.expect_sys_err(
                "fchmodat2(ro_fd, '', AT_EMPTY_PATH)",
                Errno::EROFS,
                unsafe { sys::fchmodat2(ro_fd, c"", 0o600u32, libc::AT_EMPTY_PATH) },
            );
            unsafe { libc::close(ro_fd) };
        }

        let synth_fd =
            unsafe { libc::open(c"/virt_fc2".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if synth_fd < 0 {
            probe.fail(format!("open(/virt_fc2) failed: {}", probe.last_errno()));
        } else {
            probe.expect_sys_err(
                "fchmodat2(synth_fd, '', AT_EMPTY_PATH)",
                Errno::EBUSY,
                unsafe { sys::fchmodat2(synth_fd, c"", 0o755u32, libc::AT_EMPTY_PATH) },
            );
            unsafe { libc::close(synth_fd) };
        }
    })?;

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
#[apply(gauntlet_lib_test)]
fn test_access_faccessat_virtual_identity_and_overlay_semantics(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    let gauntlet = gauntlet
        .with_mount(
            MountSpec::overlay("/ovl_acc_s15")
                .lower(
                    FsTree::new()
                        .file_with("ro444.txt", "lower_444", EntryMeta::new().mode(0o444))
                        .file_with("exec555.txt", "#!/bin/sh\n", EntryMeta::new().mode(0o555)),
                )
                .upper_empty(),
        )
        .with_mount(
            MountSpec::bind("/ro_acc_s15")
                .ro()
                .tree(FsTree::new().file_with("ro.txt", "ro_file", EntryMeta::new().mode(0o666))),
        )
        .with_mount(MountSpec::bind("/virt_ro_s15/child").ro())
        .with_uid(0)
        .with_gid(0);
    let up = gauntlet.overlay("/ovl_acc_s15").upper("");

    gauntlet_probe!(&gauntlet, |probe| {
        // 1. As virtual root (uid=0, euid=0): W_OK on 0444 file in writable overlay -> 0 (and NO
        //    copy-up!).
        if unsafe { libc::access(c"/ovl_acc_s15/ro444.txt".as_ptr(), libc::W_OK) } != 0 {
            probe.fail(format!(
                "root access(ovl 0444, W_OK) failed: {}",
                probe.last_errno()
            ));
        }
        //    X_OK on 0444 non-dir -> EACCES (root still needs >= 1 exec bit on files!).
        let rc_x = unsafe { libc::access(c"/ovl_acc_s15/ro444.txt".as_ptr(), libc::X_OK) };
        if rc_x != -1 || probe.last_errno() != libc::EACCES {
            probe.fail(format!(
                "root access(0444, X_OK): expected (-1, EACCES), got ({rc_x}, {})",
                probe.last_errno()
            ));
        }
        //    X_OK on 0555 file -> 0.
        if unsafe { libc::access(c"/ovl_acc_s15/exec555.txt".as_ptr(), libc::X_OK) } != 0 {
            probe.fail(format!(
                "root access(0555, X_OK) failed: {}",
                probe.last_errno()
            ));
        }
        //    W_OK on RO mount -> EROFS even as virtual root!
        let rc_ro = unsafe { libc::access(c"/ro_acc_s15/ro.txt".as_ptr(), libc::W_OK) };
        if rc_ro != -1 || probe.last_errno() != libc::EROFS {
            probe.fail(format!(
                "root access(RO mount, W_OK): expected (-1, EROFS), got ({rc_ro}, {})",
                probe.last_errno()
            ));
        }

        // 2. Virtual ancestor validation: F_OK/R_OK/X_OK succeed, invalid mode -> EINVAL, RO
        //    virtual ancestor W_OK -> EROFS.
        if unsafe { libc::access(c"/virt_ro_s15".as_ptr(), libc::R_OK | libc::X_OK) } != 0 {
            probe.fail(format!(
                "access(virtual ancestor, R_OK|X_OK) failed: {}",
                probe.last_errno()
            ));
        }
        let rc_inv = unsafe { libc::access(c"/virt_ro_s15".as_ptr(), 0xFF) };
        if rc_inv != -1 || probe.last_errno() != libc::EINVAL {
            probe.fail(format!(
                "access(virtual ancestor, 0xFF): expected (-1, EINVAL), got ({rc_inv}, {})",
                probe.last_errno()
            ));
        }
        probe.expect_sys_err("faccessat2 invalid flag", Errno::EINVAL, unsafe {
            sys::faccessat2(
                libc::AT_FDCWD,
                c"/ovl_acc_s15/ro444.txt",
                libc::F_OK,
                0x8000,
            )
        });

        // 3. Drop ruid to 1000 while keeping euid=0: access() checks ruid=1000 -> EACCES on 0444
        //    file; faccessat2(..., AT_EACCESS) checks euid=0 -> 0!
        if unsafe { libc::setreuid(1000, 0) } != 0 {
            return Err(format!("setreuid(1000, 0) failed: {}", probe.last_errno()));
        }
        let rc_real = unsafe { libc::access(c"/ovl_acc_s15/ro444.txt".as_ptr(), libc::W_OK) };
        if rc_real != -1 || probe.last_errno() != libc::EACCES {
            probe.fail(format!(
                "access(ruid=1000, euid=0, 0444, W_OK): expected (-1, EACCES), got ({rc_real}, {})",
                probe.last_errno()
            ));
        }
        probe.expect_sys_ok(
            "faccessat2(ruid=1000, euid=0, 0444, W_OK, AT_EACCESS)",
            unsafe {
                sys::faccessat2(
                    libc::AT_FDCWD,
                    c"/ovl_acc_s15/ro444.txt",
                    libc::W_OK,
                    0x200i32, // AT_EACCESS (portable across glibc/musl/Android)
                )
            },
        );
    })?;

    assert!(
        !up.join("ro444.txt").exists(),
        "access(W_OK) must NOT copy up lower file into upper"
    );
    Ok(())
}

/// Non-structural FD metadata mutations (`fsetxattr`, `fremovexattr`, `fchmod`,
/// `fchown`, `futimens`, `fchmodat2(..., AT_EMPTY_PATH)`,
/// `fchownat(..., AT_EMPTY_PATH)`) must succeed on writable directory mount
/// roots (dynamic `tmpfs`/`ramfs` and RW bind mounts, matching Linux and
/// fixing systemd's `step CREDENTIALS` `EBUSY`), return `EROFS` on RO mount
/// roots, and keep `EBUSY` on synthetic virtual-ancestor FDs and structural
/// `rmdir`/`rename` of mount roots.
#[apply(gauntlet_lib_test)]
fn test_fd_metadata_on_writable_and_readonly_mount_roots(#[case] gauntlet: Gauntlet) -> Result<()> {
    let g = gauntlet
        .with_root(true)
        .with_tmp_bind_mount("/mnt_meta/rw_bind", AccessMode::ReadWrite, |bind| {
            fs::set_permissions(bind, fs::Permissions::from_mode(0o700))?;
            Ok(())
        })
        .with_tmp_bind_mount("/mnt_meta/ro_bind", AccessMode::ReadOnly, |bind| {
            fs::set_permissions(bind, fs::Permissions::from_mode(0o700))?;
            Ok(())
        })
        .with_tmp_bind_mount("/mnt_meta/dyn_parent", AccessMode::ReadWrite, |bind| {
            fs::create_dir(bind.join("tmpfs"))?;
            fs::create_dir(bind.join("ramfs"))?;
            Ok(())
        });

    gauntlet_probe!(&g, |p| {
        let do_mount = |fstype: &std::ffi::CStr, target: &std::ffi::CStr| {
            let rc = unsafe {
                libc::mount(
                    fstype.as_ptr(),
                    target.as_ptr(),
                    fstype.as_ptr(),
                    0,
                    std::ptr::null(),
                )
            };
            if rc != 0 {
                Err(Errno::from_raw(
                    io::Error::last_os_error().raw_os_error().unwrap_or(0),
                ))
            } else {
                Ok(())
            }
        };

        p.expect_eq(
            "mount tmpfs",
            do_mount(c"tmpfs", c"/mnt_meta/dyn_parent/tmpfs"),
            Ok(()),
        );
        p.expect_eq(
            "mount ramfs",
            do_mount(c"ramfs", c"/mnt_meta/dyn_parent/ramfs"),
            Ok(()),
        );

        let check_writable_root = |p: &mut Probe, label: &str, path: &std::ffi::CStr| {
            let fd = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                p.fail(format!("{label}: open failed errno={}", p.last_errno()));
                return;
            }

            // fsetxattr / fremovexattr (accept Ok or EOPNOTSUPP if host FS lacks user xattrs,
            // never EBUSY).
            let key = c"user.mirage_cred";
            let val = b"ok";
            let sx = unsafe { sys::fsetxattr(fd, key, val.as_ptr(), val.len(), 0i32) };
            if !matches!(sx, Ok(0) | Err(Errno::EOPNOTSUPP)) {
                p.fail(format!("{label}: fsetxattr unexpected {sx:?}"));
            }
            if sx == Ok(0) {
                p.expect_sys_ok(&format!("{label}: fremovexattr"), unsafe {
                    sys::fremovexattr(fd, key)
                });
            }

            p.expect_eq(
                &format!("{label}: fchmod"),
                unsafe { libc::fchmod(fd, 0o750) },
                0,
            );
            let _ = unsafe { libc::fchmod(fd, 0o755) };
            let fc2 = unsafe { sys::fchmodat2(fd, c"", 0o750u32, libc::AT_EMPTY_PATH) };
            if !matches!(fc2, Ok(0) | Err(Errno::ENOSYS)) {
                p.fail(format!(
                    "{label}: fchmodat2(AT_EMPTY_PATH) unexpected {fc2:?}"
                ));
            }
            p.expect_eq(
                &format!("{label}: fchown"),
                unsafe { libc::fchown(fd, 0, 0) },
                0,
            );
            p.expect_eq(
                &format!("{label}: fchownat(AT_EMPTY_PATH)"),
                unsafe { libc::fchownat(fd, c"".as_ptr(), 0, 0, libc::AT_EMPTY_PATH) },
                0,
            );
            let ts = [
                libc::timespec {
                    tv_sec: 1_700_000_000,
                    tv_nsec: 0,
                },
                libc::timespec {
                    tv_sec: 1_700_000_001,
                    tv_nsec: 0,
                },
            ];
            p.expect_eq(
                &format!("{label}: futimens"),
                unsafe { libc::futimens(fd, ts.as_ptr()) },
                0,
            );

            // Also verify fchownat(AT_FDCWD, "", ..., AT_EMPTY_PATH) when cwd is the mount root.
            let saved = std::env::current_dir().unwrap();
            if unsafe { libc::fchdir(fd) } == 0 {
                p.expect_eq(
                    &format!("{label}: fchownat(AT_FDCWD, AT_EMPTY_PATH)"),
                    unsafe {
                        libc::fchownat(libc::AT_FDCWD, c"".as_ptr(), 0, 0, libc::AT_EMPTY_PATH)
                    },
                    0,
                );
                let _ = std::env::set_current_dir(&saved);
            }

            unsafe { libc::close(fd) };

            // Structural rmdir and rename on writable mount root must remain EBUSY.
            p.expect_errno(&format!("{label}: rmdir"), Errno::EBUSY, || unsafe {
                libc::rmdir(path.as_ptr()) as libc::c_long
            });
            p.expect_errno(&format!("{label}: rename"), Errno::EBUSY, || unsafe {
                libc::rename(path.as_ptr(), c"/mnt_meta/renamed_root".as_ptr()) as libc::c_long
            });
        };

        check_writable_root(&mut p, "rw_bind", c"/mnt_meta/rw_bind");
        check_writable_root(&mut p, "tmpfs", c"/mnt_meta/dyn_parent/tmpfs");
        check_writable_root(&mut p, "ramfs", c"/mnt_meta/dyn_parent/ramfs");

        // Read-only bind mount root: metadata ops must return EROFS (not EBUSY).
        let ro_fd = unsafe {
            libc::open(
                c"/mnt_meta/ro_bind".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if ro_fd < 0 {
            p.fail(format!("ro_bind open failed: {}", p.last_errno()));
        } else {
            p.expect_sys_err("ro_bind fsetxattr -> EROFS", Errno::EROFS, unsafe {
                sys::fsetxattr(ro_fd, c"user.k", b"v".as_ptr(), 1usize, 0i32)
            });
            p.expect_errno("ro_bind fchmod -> EROFS", Errno::EROFS, || unsafe {
                libc::fchmod(ro_fd, 0o755) as libc::c_long
            });
            p.expect_errno("ro_bind fchown -> EROFS", Errno::EROFS, || unsafe {
                libc::fchown(ro_fd, 0, 0) as libc::c_long
            });
            let ts = [
                libc::timespec {
                    tv_sec: 1_700_000_000,
                    tv_nsec: 0,
                },
                libc::timespec {
                    tv_sec: 1_700_000_001,
                    tv_nsec: 0,
                },
            ];
            p.expect_errno("ro_bind futimens -> EROFS", Errno::EROFS, || unsafe {
                libc::futimens(ro_fd, ts.as_ptr()) as libc::c_long
            });
            p.expect_sys_err(
                "ro_bind fchmodat2(AT_EMPTY_PATH) -> EROFS",
                Errno::EROFS,
                unsafe { sys::fchmodat2(ro_fd, c"", 0o755u32, libc::AT_EMPTY_PATH) },
            );
            p.expect_errno(
                "ro_bind fchownat(AT_EMPTY_PATH) -> EROFS",
                Errno::EROFS,
                || unsafe {
                    libc::fchownat(ro_fd, c"".as_ptr(), 0, 0, libc::AT_EMPTY_PATH) as libc::c_long
                },
            );
            unsafe { libc::close(ro_fd) };
        }

        // Synthetic virtual-ancestor directory FD: still returns EBUSY.
        let synth_fd = unsafe {
            libc::open(
                c"/mnt_meta".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if synth_fd < 0 {
            p.fail(format!("synth open failed: {}", p.last_errno()));
        } else {
            p.expect_sys_err("synth fsetxattr -> EBUSY", Errno::EBUSY, unsafe {
                sys::fsetxattr(synth_fd, c"user.k", b"v".as_ptr(), 1usize, 0i32)
            });
            p.expect_errno("synth fchmod -> EBUSY", Errno::EBUSY, || unsafe {
                libc::fchmod(synth_fd, 0o755) as libc::c_long
            });
            unsafe { libc::close(synth_fd) };
        }
    })?;

    Ok(())
}
