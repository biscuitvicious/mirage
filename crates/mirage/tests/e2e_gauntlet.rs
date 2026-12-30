use std::{
    ffi::CStr,
    fs::{self, Permissions, create_dir, read_link, read_to_string, write},
    os::unix::{fs::symlink, prelude::*},
    path::{Path, PathBuf},
    sync::OnceLock,
};

use anyhow::anyhow;
use gauntlet::Result;
use libc::utsname;
use nix::{
    errno::Errno,
    unistd::{getgid, getuid},
};
use rstest::rstest;
use rstest_reuse::{self, *};

use gauntlet::*;
use mirage::{
    AccessMode, Mount,
    tracer::vfs::{OverlayLayer, OverlayLayerKind},
};

define_gauntlet_env!();
define_gauntlet_test_template!();

/// POSIX shell exit code for "Command found but not executable" (e.g., EACCES)
const EXIT_SHELL_NOT_EXECUTABLE: i32 = 126;

/// Guest kernel release as a comparable `[major, minor, patch]` (zero-padded).
/// The test process runs on the guest kernel (the device, for Android runs).
fn guest_kernel_release() -> [u32; 3] {
    static RELEASE: OnceLock<[u32; 3]> = OnceLock::new();
    *RELEASE.get_or_init(|| {
        let host = get_host_uname();
        let mut parts = host[2].split('.').filter_map(|p| p.parse::<u32>().ok());
        [
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
        ]
    })
}

/// True if the guest kernel implements `close_range` (Linux >= 5.9). Older
/// kernels (e.g. Android 11's 5.4) return ENOSYS, so the close_range tests
/// are skipped there rather than asserting kernel capability through mirage.
fn guest_supports_close_range() -> bool {
    guest_kernel_release() >= [5, 9, 0]
}

/// True if the guest kernel implements `openat2` (Linux >= 5.6).
fn guest_supports_openat2() -> bool {
    guest_kernel_release() >= [5, 6, 0]
}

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
fn test_complex_shell_piping(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));
    let runner = gauntlet.runner();

    // Challenge the tracer with a fork/pipe/exec chain
    runner
        .sh_ref("echo 'hello' | grep 'h' | cat > /work/out.txt")
        .ok();

    let content = read_to_string(runner.upper("/work", "out.txt"))?;
    assert_eq!(content.trim(), "hello");

    Ok(())
}

#[apply(gauntlet_test)]
fn test_symlink_traversal(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("read_only.txt"), "I am immutable")?;

        Ok(())
    });
    let runner = gauntlet.runner();

    // Create a relative symlink in the guest pointing to another guest path
    runner.sh_ref("ln -s read_only.txt /work/link_to_file").ok();

    // Verify shell can resolve and read through the link
    runner
        .sh_ref("cat /work/link_to_file | grep 'immutable'")
        .ok();

    let host_link = runner.upper("/work", "link_to_file");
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
fn test_alpine_overlay_nesting(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_tmp_bind_mount("/work", None, |_| Ok(()))
        .runner()
        .sh_ref("mkdir -p /work/mirage/jail && touch /work/mirage/jail/anchor && ls -la /work/mirage/jail/anchor")
        .ok();

    Ok(())
}

#[apply(gauntlet_test)]
fn test_complex_symlink_chain(#[case] gauntlet: Gauntlet) -> Result<()> {
    // /etc/os-release doesn't exist on Android hosts — skip gracefully
    let runner = gauntlet.runner();
    if !runner.root().join("etc/os-release").exists() {
        return Ok(());
    }
    fn read_os_name(path: &str) -> Result<String> {
        Ok(read_to_string(path)?
            .lines()
            .find(|l| l.starts_with("NAME="))
            .and_then(|l| l.strip_prefix("NAME="))
            .map(|v| v.to_string())
            .ok_or_else(|| anyhow!("NAME not found in {}", path))?)
    }

    // Create a chain of symlinks in /work
    //
    // /work/os-link -> /etc/os-release
    // /work/os-link-2 -> /work/os-link
    // /work/os-link-3 -> os-link-2
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", None, |path| {
        symlink("/etc/os-release", path.join("os-link"))?;
        symlink("/work/os-link", path.join("os-link-2"))?;
        symlink("os-link-2", path.join("os-link-3"))?;

        Ok(())
    });
    let runner = gauntlet.runner();

    let expected_os = read_os_name(&runner.root().join("etc/os-release").to_string_lossy())?;

    // Verify mirage can follow the chain
    runner
        .sh_ref(format!("grep 'NAME={}' /work/os-link-3", expected_os))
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

#[apply(gauntlet_test)]
fn test_inheritance_safety(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        create_dir(overlay.lower("existing_dir"))?;
        write(overlay.lower("inherited_fd.txt"), "parent data\n")?;

        Ok(())
    });
    let runner = gauntlet.runner();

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

    runner.sh_ref(script).ok();

    let work = runner.overlay("/work");
    assert_eq!(
        fs::read_to_string(work.upper("child_result.txt"))?,
        "child_read_ok\n"
    );

    Ok(())
}

/// FDs inherited from *before* mirage's bootstrap fork+exec (e.g. a shell
/// redirection like `mirage ... -- cmd < file`) must be virtualized the same
/// way as any FD opened during tracing: `readlink /proc/self/fd/N` should
/// show the guest path, not the host path.
///
/// This specifically covers fd 0/1/2 — `populate_initial_fds` used to skip
/// them unconditionally, leaking the host path for redirected stdio.
#[apply(gauntlet_test)]
fn test_bootstrap_inherited_stdin_fd_is_virtualized(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", AccessMode::ReadOnly, |host_path| {
        write(host_path.join("input.txt"), "hello")?;
        Ok(())
    });

    let host_input = gauntlet.mount("/work").host_path().join("input.txt");

    gauntlet
        .runner()
        .sh_ref("readlink /proc/self/fd/0")
        .stdin_path(host_input)
        .ok()
        .stdout(|c| c.line("/work/input.txt"));

    Ok(())
}

/// End-to-end coverage of the `try_mask_host_path` round-trip closure fix,
/// exercised through the real bootstrap path (`populate_initial_fds`) rather
/// than direct VFS unit tests.
///
/// Mount table (`-m` order, oldest → newest):
///   /c      -> base            (unrelated alternate route to `base`)
///   /a      -> base
///   /a/sub  -> base/other      (shadows the /a/sub subtree entirely)
///
/// The inherited stdin FD points at `base/sub/f` ("right"). Naively
/// unmapping it through the `/a` mount produces the candidate `/a/sub/f`,
/// but that guest path is actually served by `/a/sub` (shadowing) and
/// resolves to `base/other/f` ("wrong") — a different file. The real,
/// round-tripping name is `/c/sub/f`, reached via the `/c` mount which isn't
/// shadowed.
#[apply(gauntlet_test)]
fn test_bootstrap_inherited_fd_round_trip_closure(#[case] gauntlet: Gauntlet) -> Result<()> {
    let base = tempfile::tempdir()?;
    create_dir(base.path().join("other"))?;
    create_dir(base.path().join("sub"))?;
    write(base.path().join("other/f"), "wrong")?;
    write(base.path().join("sub/f"), "right")?;

    let gauntlet = gauntlet
        .with_bind_mount("/c", base.path(), AccessMode::ReadOnly)
        .with_bind_mount("/a", base.path(), AccessMode::ReadOnly)
        .with_bind_mount("/a/sub", base.path().join("other"), AccessMode::ReadOnly);

    gauntlet
        .runner()
        .sh_ref("readlink /proc/self/fd/0; cat $(readlink /proc/self/fd/0)")
        .stdin_path(base.path().join("sub/f"))
        .ok()
        .stdout(|c| c.contains("/c/sub/f").contains("right"));

    Ok(())
}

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
fn test_openat2_copy_up(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !guest_supports_openat2() {
        return Ok(()); // kernel < 5.6: openat2 returns ENOSYS
    }
    // Scout openat2 takes flags as a decimal integer.
    // 66 = O_RDWR (2) | O_CREAT (64), which triggers copy-up on the lower-layer
    // file.
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |work| {
            write(work.lower("openat2_victim.txt"), "original")?;

            Ok(())
        })
        .runner()
        .scout("openat2 /work/openat2_victim.txt 66".args())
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

/// close_range operates on file descriptors, not paths, so it passes through
/// to the host kernel. These tests verify that the syscall interception works
/// correctly and returns expected values.
#[apply(gauntlet_test)]
fn test_close_range_basic(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !guest_supports_close_range() {
        return Ok(()); // kernel < 5.9: close_range returns ENOSYS
    }
    gauntlet
        .runner()
        .scout("close_range 100 110 0".args())
        .ok()
        .stdout(|o| o.line("close_range(100, 110, 0) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_close_range_fd_tracking(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !guest_supports_close_range() || !guest_supports_openat2() {
        return Ok(()); // needs close_range (5.9+) and openat2 (5.6+)
    }
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", None, |_| Ok(()));
    let runner = gauntlet.runner();

    let work = runner.bind("/work");

    let test_file = work.join("close_range_test.txt");
    write(&test_file, "test content")?;

    let result = runner
        .scout("openat2 /work/close_range_test.txt 66".args())
        .ok();

    let fd = result
        .capture
        .stdout
        .single_match_single_capture(r"FD: (\d+)");

    runner.scout(["close_range", &fd, &fd, "0"]).ok();

    runner
        .scout("openat --dirfd 1000000 /nonexistent".args())
        .exit(9)
        .stdout(|o| o.contains("EBADF"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_close_range_cloexec_flag(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !guest_supports_close_range() {
        return Ok(()); // kernel < 5.9: close_range returns ENOSYS
    }
    gauntlet
        .runner()
        .scout("close_range 100 110 4".args())
        .ok()
        .stdout(|o| o.line("close_range(100, 110, 4) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_close_range_unshare_flag(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !guest_supports_close_range() {
        return Ok(()); // kernel < 5.9: close_range returns ENOSYS
    }
    gauntlet
        .runner()
        .scout("close_range 100 110 2".args())
        .ok()
        .stdout(|o| o.line("close_range(100, 110, 2) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_exec_virtual_ancestor_forbidden(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Standard setup plus a nested mount to create a virtual ancestor /work/a
    // Verify that attempting to execute a virtual ancestor (e.g. virtually a
    // directory) fails with exit code 126 (POSIX shell exit code for "file
    // found but not executable")
    gauntlet
        .with_tmp_bind_mount("/work/a/b", None, |_| Ok(()))
        .runner()
        .sh_ref("/work/a")
        .exit(EXIT_SHELL_NOT_EXECUTABLE);

    Ok(())
}

#[apply(gauntlet_test)]
fn test_exec_concurrent_stress(
    #[case] gauntlet: Gauntlet,
    #[values("execve", "execveat")] variant: &str,
) -> Result<()> {
    let lines: Vec<String> = gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .runner()
        .scout([
            "-p",
            "-t",
            "10",
            "-r",
            &format!("exec {} /bin/ls -1 /", variant),
        ])
        .ok()
        .capture
        .stdout
        .read_lines_ok()
        .map(|c| c.into_owned())
        .collect();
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
// ============================================================================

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

    let gauntlet = gauntlet.with_tmp_overlay_mount(
        "/work",
        &[Lower, Lower, Upper { work_dir: true }],
        |overlay| {
            // File only in the FIRST (lowest) lower layer, not the second
            write(overlay.lower("deep_file.txt"), "from deepest layer")?;
            Ok(())
        },
    );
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
fn test_nested_fork_chain(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Nested shell with command substitution and pipes
    gauntlet
        .runner()
        .sh_ref(r#"sh -c "sh -c 'echo nested_fork | cat' | grep nested""#)
        .ok();

    Ok(())
}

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

/// Test readdir with partial virtualization (layer merging)
#[apply(gauntlet_test)]
fn test_readdir_partial_virtualization(#[case] gauntlet: Gauntlet) -> Result<()> {
    // readdir should show merged contents from both layers
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .with_basic_tmp_overlay_mount("/work/mount1", |overlay| {
            // Create files in lower of mount
            write(overlay.lower("lower_file.txt"), "lower")?;

            // Create files in upper of mount
            write(overlay.upper("upper_file.txt"), "upper")?;

            Ok(())
        })
        .runner()
        .sh_ref("ls /work/mount1/")
        .ok()
        .stdout(|o| o.contains_all(&["lower_file.txt", "upper_file.txt"]));

    Ok(())
}

/// Test readdir with transparent fallback - should show host contents
#[apply(gauntlet_test)]
fn test_readdir_transparent_fallback(#[case] gauntlet: Gauntlet) -> Result<()> {
    let (gauntlet, host_path) = gauntlet.with_tmp_identity_mount(AccessMode::ReadWrite);

    write(host_path.join("host_file.txt"), "host")?;

    gauntlet
        .runner()
        .sh_ref(format!("ls {}", host_path.display()))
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

#[apply(gauntlet_test)]
fn test_command_substitution(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));
    let runner = gauntlet.runner();

    runner
        .sh_ref("echo -n $(echo -n hello | tr a-z A-Z) > /work/caps.txt")
        .ok();

    let content = read_to_string(runner.upper("/work", "caps.txt"))?;
    assert_eq!(content, "HELLO");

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

/// Verifies basic shell execution and file I/O inside the jail.
/// The inline `export` exercises the shell, not the gauntlet→tracee env
/// mechanism.
#[apply(gauntlet_test)]
fn test_shell_basic_execution(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));
    let runner = gauntlet.runner();

    runner
        .sh_ref("export TEST_VAR=mirage; echo $TEST_VAR > /work/env.txt")
        .ok();

    let content = read_to_string(runner.upper("/work", "env.txt"))?;
    assert_eq!(content.trim(), "mirage");

    Ok(())
}

#[apply(gauntlet_test)]
fn test_conditional_execution(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();
    runner.sh_ref("true && ! false").ok();

    runner.sh_ref("false").exit(1);

    Ok(())
}

#[apply(gauntlet_test)]
fn test_cwd_priority(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |overlay| {
            create_dir(overlay.lower("existing_dir"))?;
            write(overlay.lower("existing_dir/file.txt"), "deep contents")?;

            Ok(())
        })
        .runner()
        .sh_ref("cd /work/existing_dir && cat file.txt")
        .ok();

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

#[apply(gauntlet_test)]
fn test_openat_nonexistent_returns_enoent(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();

    // Root read-only detection doesn't work reliably on Android —
    // skip the unlinkat subtest there.
    let is_android = cfg!(target_os = "android");

    runner
        .scout("openat /nonexistent_file_12345".args())
        .exit(2)
        .stdout(|o| o.contains("ENOENT"));

    if is_android {
        return Ok(());
    }

    let root_is_readonly = gauntlet.is_root_readonly(); // host_passthru is rw

    let expected_unlink_exit = if root_is_readonly { 30 } else { 2 };
    let expected_unlink_str = if root_is_readonly { "EROFS" } else { "ENOENT" };

    runner
        .scout("unlinkat /nonexistent_file_12345".args())
        .exit(expected_unlink_exit)
        .stdout(|o| o.contains(expected_unlink_str));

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
fn test_direct_command(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .runner()
        .cmd_ref("/bin/ls")
        .args(["-la", "/"])
        .ok()
        .stdout(|o| o.contains_all(&["bin", "etc"]));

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

/// Regression test for seccomp BPF filter correctness.
///
/// `getpid` is NOT listed in the seccomp BPF filter (src/tracer/seccomp.rs).
/// `fstat` IS listed in the filter and should be traced.
///
/// With MIRAGE_SECCOMP=0 (filter disabled):
///   - Both syscalls arrive via PtraceSyscall → "Syscall entry triggered"
///   - No SECCOMP_EVENT stops
///
/// Without MIRAGE_SECCOMP (filter enabled by default):
///   - getpid returns SECCOMP_RET_ALLOW → no SECCOMP_EVENT (verified now)
///   - getpid should NOT trigger any ptrace stop
///   - fstat returns SECCOMP_RET_TRACE → arrives via SECCOMP_EVENT
///
/// Uses scout([...]) (not sh) to avoid shell startup noise that may
/// trigger unrelated syscalls. Runs with RUST_LOG=mirage=debug to capture
/// debug-level log lines from the hypervisor.
#[rstest]
#[case::host_passthru(Gauntlet::host_passthru(&GAUNTLET_ENV))]
#[case::host_bind(Gauntlet::host_bind(&GAUNTLET_ENV))]
#[case::host_overlay(Gauntlet::host_overlay(&GAUNTLET_ENV))]
#[case::alpine_bind(Gauntlet::alpine_bind(&GAUNTLET_ENV))]
#[case::alpine_overlay(Gauntlet::alpine_overlay(&GAUNTLET_ENV))]
fn test_seccomp_bpf_filter(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();
    let getpid = runner.scout(["getpid"]).env_ref("RUST_LOG", "mirage=debug");

    // Probe a syscall mirage's filter routes via SECCOMP_RET_TRACE. fstat is
    // universally available (unlike close_range, which needs kernel 5.9+).
    let fstat = runner
        .scout(["fstat", "/dev/null"])
        .env_ref("RUST_LOG", "mirage=debug");

    // --- MIRAGE_SECCOMP=0: filter disabled ---

    // getpid should be traced (Syscall entry triggered)
    getpid
        .clone()
        .bpf_off()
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

    // fstat should be traced (Syscall entry triggered)
    fstat
        .clone()
        .bpf_off()
        .ok()
        .stdout(|o| o.contains("fstat(/dev/null) ok:"))
        .log(|check| {
            check
                .contains("fstat")
                .validate("no SECCOMP_EVENT for fstat without filter", |line| {
                    !(line.contains("seccomp event") || line.contains("SeccompStop"))
                })
        });

    // --- MIRAGE_SECCOMP unset (default): filter enabled ---

    // BPF returns SECCOMP_RET_ALLOW for getpid → no SECCOMP_EVENT stop.
    // Note: the log file is shared with the bpf_off run above, so we only
    // assert that no *seccomp event* line mentions getpid.
    getpid.ok().stdout(|o| o.contains("getpid =")).log(|check| {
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

    // fstat should arrive via SECCOMP_EVENT
    fstat
        .ok()
        .stdout(|o| o.contains("fstat(/dev/null) ok:"))
        .log(|check| {
            check
                .contains("fstat")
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
    let output = gauntlet
        .runner()
        .sh_ref("uname -a")
        .ok()
        .capture
        .stdout
        .line();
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
        output.contains("SMP") || output.contains("PREEMPT"),
        "version should contain kernel build info (date/time may vary), got: {output}"
    );

    Ok(())
}

/// `--hostname` drives every surface the guest can read the name from:
/// `uname -n`, `gethostname(3)` (via `hostname(1)`) and `$HOSTNAME`.
#[apply(gauntlet_test)]
fn test_hostname_flag_virtualizes_all_surfaces(#[case] gauntlet: Gauntlet) -> Result<()> {
    let output = gauntlet
        .runner()
        .sh_ref("echo \"$(uname -n)|$(hostname)|$HOSTNAME\"")
        .hostname_ref("build-01")
        .domainname_ref("lab.example")
        .ok()
        .capture
        .stdout
        .line();
    assert_eq!(output, "build-01|build-01|build-01");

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
    if !guest_supports_close_range() {
        return Ok(()); // kernel < 5.9: close_range returns ENOSYS
    }
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("keep_me.txt"), "data\n")?;
        Ok(())
    });

    // Bind mount scout into the jail
    let scout_host_path = gauntlet.env.scout.host_cmd_path.clone();
    let gauntlet =
        gauntlet.with_bind_mount("/.mirage/bin/scout", scout_host_path, AccessMode::ReadOnly);
    let runner = gauntlet.runner();

    // 1. Open a file and get its FD.
    // 2. Call close_range with invalid flags (0x80000000), which should return EINVAL.
    // 3. Verify that we can still read from the FD (metadata was not purged).

    let script = r#"
        # Open FD 3
        exec 3< /work/keep_me.txt

        # Call close_range with invalid flags (0x80000000) using scout
        # We use || true because scout will exit with 22 (EINVAL), which would trip set -e
        /.mirage/bin/scout close_range 3 3 2147483648 > /work/cr_result.txt 2>&1 || true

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
    runner.sh_ref(script).ok();

    let work = runner.overlay("/work");
    assert_eq!(
        fs::read_to_string(work.upper("final_result.txt"))?,
        "metadata_preserved\n"
    );

    Ok(())
}

#[apply(gauntlet_test)]
fn test_readlink_relative_virtualization_leak(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/guest_dst", AccessMode::ReadWrite, |host_path| {
        write(host_path.join("file"), "hello")?;
        Ok(())
    });

    let stdout = gauntlet
        .with_tmp_bind_mount("/guest_src", AccessMode::ReadWrite, move |host_path| {
            // Symlink payloads are guest-namespace strings: provision a
            // guest-relative target, which readlink must return verbatim
            // (no host-path leak).
            symlink("../guest_dst/file", host_path.join("link"))?;
            Ok(())
        })
        .runner()
        .sh_ref("readlink /guest_src/link")
        .env_ref("RUST_LOG", "debug")
        .ok()
        .capture
        .stdout
        .line();

    // The guest-relative payload is returned verbatim
    assert_eq!(stdout.trim(), "../guest_dst/file");
    Ok(())
}

#[apply(gauntlet_test)]
fn test_readlink_relative_call_virtualization(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/guest_dst", AccessMode::ReadWrite, |host_path| {
        write(host_path.join("file"), "hello")?;
        Ok(())
    });

    // Call readlink with a relative path
    let stdout = gauntlet
        .with_tmp_bind_mount("/guest_src", AccessMode::ReadWrite, move |host_path| {
            symlink("../guest_dst/file", host_path.join("link"))?;
            Ok(())
        })
        .runner()
        .sh_ref("cd /guest_src && readlink link")
        .ok()
        .capture
        .stdout
        .line();

    // We expect the guest relative payload verbatim, NOT an absolute path
    // like /guest_dst/file and NOT a host path
    assert_eq!(stdout.trim(), "../guest_dst/file");
    Ok(())
}

#[apply(gauntlet_test)]
fn test_readlink_relative_resolution_works(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/guest_dst", AccessMode::ReadWrite, |host_path| {
        write(host_path.join("file"), "hello")?;
        Ok(())
    });

    // cat will try to open /guest_src/link, whose guest-relative payload must
    // resolve against the link's guest parent directory:
    // /guest_src/../guest_dst/file
    let line = gauntlet
        .with_tmp_bind_mount("/guest_src", AccessMode::ReadWrite, move |host_path| {
            symlink("../guest_dst/file", host_path.join("link"))?;
            Ok(())
        })
        .runner()
        .sh_ref("cat /guest_src/link")
        .ok()
        .capture
        .stdout
        .line();
    assert_eq!(line.trim(), "hello");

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
        .with_tmp_bind_mount("/work", AccessMode::ReadWrite, |host_path| {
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
        .with_workdir_ref("/work");
    let runner = gauntlet.runner();

    runner.sh_ref(RELATIVE_WORKDIR_SCRIPT).ok();

    runner.sh_ref(RELATIVE_WORKDIR_VERIFY_SCRIPT).ok();

    Ok(())
}

const RELATIVE_WORKDIR_SCRIPT: &str = r#"set -ex

# ── Phase 1: Verify initial CWD is /work ──
CWD=$(pwd)
echo "CWD=$CWD"
echo "$CWD" | grep -qE "^/work/?$" || { echo "P1: expected CWD=/work, got $CWD"; exit 1; }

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

// --- Identity virtualization e2e tests ---

/// Verifies that `getuid`/`getgid` return the host's real UID/GID by default
/// (transparent virtualization — no behavior change unless explicitly
/// configured).
#[apply(gauntlet_test)]
fn test_identity_default_transparent(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();

    // Query host UID/GID for comparison
    let host_uid = nix::unistd::getuid().as_raw().to_string();
    let host_gid = nix::unistd::getgid().as_raw().to_string();

    runner
        .sh_ref("id -u")
        .ok()
        .stdout(|o| o.contains(&host_uid));

    runner
        .sh_ref("id -g")
        .ok()
        .stdout(|o| o.contains(&host_gid));

    Ok(())
}

/// Verifies that `--uid 0 --gid 0` makes the tracee appear as root.
#[apply(gauntlet_test)]
fn test_identity_virtual_root(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();

    runner
        .sh_ref("id -u")
        .uid(0)
        .gid(0)
        .ok()
        .stdout(|o| o.contains("0"));

    runner
        .sh_ref("id -g")
        .uid(0)
        .gid(0)
        .ok()
        .stdout(|o| o.contains("0"));

    Ok(())
}

/// Verifies that arbitrary `--uid`/`--gid` values are reflected correctly.
#[apply(gauntlet_test)]
fn test_identity_virtual_arbitrary(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Android toybox id(1) resolves UIDs via passwd and fails for
    // synthetic identities — gate until we have a scout getuid routine.
    if cfg!(target_os = "android") {
        return Ok(());
    }
    let runner = gauntlet.runner();

    runner
        .sh_ref("id -u")
        .uid(1234)
        .gid(5678)
        .ok()
        .stdout(|o| o.contains("1234"));

    runner
        .sh_ref("id -g")
        .uid(1234)
        .gid(5678)
        .ok()
        .stdout(|o| o.contains("5678"));

    Ok(())
}

/// Verifies that getresuid/getresgid return the configured virtual identity.
#[apply(gauntlet_test)]
fn test_identity_getresuid_getresgid(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Android toybox id(1) resolves UIDs via passwd and fails for
    // synthetic identities — gate until we have a scout getuid routine.
    if cfg!(target_os = "android") {
        return Ok(());
    }
    let runner = gauntlet.runner();

    // With --uid 0 --gid 0, getresuid should return 0 0 0
    runner
        .sh_ref("id -ru")
        .uid(0)
        .gid(0)
        .ok()
        .stdout(|o| o.contains("0"));

    runner
        .sh_ref("id -rg")
        .uid(0)
        .gid(0)
        .ok()
        .stdout(|o| o.contains("0"));

    // With arbitrary UID/GID
    runner
        .sh_ref("id -ru")
        .uid(1234)
        .gid(5678)
        .ok()
        .stdout(|o| o.contains("1234"));

    Ok(())
}

/// Verifies that getgroups reflects the configured virtual groups.
#[apply(gauntlet_test)]
fn test_identity_getgroups(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();

    // Default groups for root should contain 0
    runner
        .sh_ref("id -G")
        .uid(0)
        .gid(0)
        .ok()
        .stdout(|o| o.contains("0"));

    Ok(())
}

/// Verifies that a virtual root process can drop privileges using setuid and
/// setgid, and future getuid/geteuid/getgid/getegid calls reflect the new
/// values.
#[apply(gauntlet_test)]
fn test_identity_setuid_setgid_privileged(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();

    runner
        .scout("setuid".args())
        .uid(0)
        .gid(0)
        .ok()
        .stdout(|o| {
            o.contains("ok:")
                .contains("init_uid=0")
                .contains("init_gid=0")
                .contains("new_uid=9999")
                .contains("new_euid=9999")
                .contains("new_gid=8888")
                .contains("new_egid=8888")
        });

    Ok(())
}

/// Verifies that a virtual unprivileged process cannot set its UID to an
/// arbitrary value, returning EPERM.
#[apply(gauntlet_test)]
fn test_identity_setuid_setgid_unprivileged(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();

    runner
        .scout("setuid".args())
        .uid(1000)
        .gid(1000)
        .exit(libc::EPERM)
        .stdout(|o| o.contains("setuid(9999) failed"));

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

#[apply(gauntlet_test)]
fn test_host_passthrough_workdir_resolution(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Under host_passthrough (no root mount), the VFS cannot resolve
    // the workdir /tmp/mirage-test because the /tmp bind mount target
    // doesn't contain the mirage-test subdirectory. Without the fallback
    // in bootstrap.rs, this causes "entity not found" and mirage exits
    // before running the guest command.
    //
    // This test verifies the bootstrap falls back to the raw host path
    // when VFS resolution fails, allowing mirage to start under any
    // mount configuration.
    let runner = gauntlet.runner();
    runner.sh_ref("true").ok();
    Ok(())
}

/// Test that guest-initiated mount and umount2 syscalls are suppressed with
/// EPERM.
#[apply(gauntlet_test)]
fn test_mount_suppression(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();

    // Ensure we have a valid directory to attempt mounting on
    runner.sh_ref("mkdir -p /tmp/mnt_target").ok();

    // 1. Test mount suppression (raw syscall)
    // Using scout to invoke the raw syscall and check the exact errno.
    runner
        .scout(["mount", "none", "/tmp/mnt_target", "tmpfs", "0", ""])
        .exit(1); // EPERM = 1

    // 2. Test mount suppression (OS binary)
    // Most standard 'mount' binaries will fail when denied by seccomp.
    runner.sh_ref("mount -t tmpfs none /tmp/mnt_target").err();

    // 3. Test umount2 suppression (raw syscall)
    runner.scout(["umount", "/tmp/mnt_target", "0"]).exit(1); // EPERM = 1

    // 4. Test umount2 suppression (OS binary)
    runner.sh_ref("umount /tmp/mnt_target").err();

    Ok(())
}

/// Test that guest-initiated resource limit modifications are virtualized.
#[apply(gauntlet_test)]
fn test_rlimit_virtualization(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();

    // 7 is RLIMIT_NOFILE on both x86_64 and aarch64
    let nofile_res = "7";
    let mut host_rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut host_rl) },
        0
    );
    let expected_initial = format!("rlimit: cur={}, max={}", host_rl.rlim_cur, host_rl.rlim_max);

    // 1. Initial read should match the real host RLIMIT_NOFILE (never fake RLIM_INFINITY).
    runner
        .scout(["rlimit", nofile_res])
        .ok()
        .stdout(|o| o.contains(&expected_initial));

    // 2. Lower virtual limits within the host hard limit and read them back in a SINGLE scout
    //    invocation, verifying prlimit64 returns the *old* limit.
    let hard1 = 8192u64.min(host_rl.rlim_max);
    let soft1 = 4096u64.min(hard1);
    let hard2 = 2048u64.min(hard1);
    let soft2 = 1024u64.min(hard2);
    let expected_1 = format!("rlimit: cur={soft1}, max={hard1}");
    let expected_2 = format!("rlimit: cur={soft2}, max={hard2}");
    runner
        .scout([
            "-r",
            &format!("rlimit {nofile_res} --new-soft {soft1} --new-hard {hard1}"),
            "-r",
            &format!("rlimit {nofile_res} --new-soft {soft2} --new-hard {hard2}"),
            "-r",
            &format!("rlimit {nofile_res}"),
        ])
        .ok()
        .stdout(|o| {
            o.contains(&expected_initial) // Old values from 1st call
                .contains(&expected_1) // Old values from 2nd call
                .contains(&expected_2) // Current values from 3rd call
        });

    Ok(())
}

/// Test that standard OS utilities (ulimit, prlimit) work correctly with
/// virtualized resource limits.
#[apply(gauntlet_test)]
fn test_rlimit_os_utilities(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();

    let mut host_rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut host_rl) },
        0
    );
    let expected_initial = if host_rl.rlim_cur == libc::RLIM_INFINITY {
        "unlimited".to_string()
    } else {
        host_rl.rlim_cur.to_string()
    };

    // 1. Initial state check: Mirage seeds RLIMIT_NOFILE from the real host limit.
    runner
        .sh_ref("ulimit -n")
        .ok()
        .stdout(|o| o.contains(&expected_initial));

    // 2. Basic modification and persistence in subshells.
    // We set the soft limit and verify it survives an exec to a child shell.
    runner
        .sh_ref("ulimit -n 1234 && /bin/sh -c 'ulimit -n'")
        .ok()
        .stdout(|o| o.contains("1234"));

    // 3. Hard limit virtualization.
    // -H specifies the hard limit; lower soft limit first so cur <= max (Linux EINVAL rule).
    runner
        .sh_ref("ulimit -S -n 5000 && ulimit -H -n 5000 && ulimit -H -n")
        .ok()
        .stdout(|o| o.contains("5000"));

    // 4. Multiple resources check (e.g., stack size).
    // RLIMIT_STACK is usually resource 3.
    runner
        .sh_ref("ulimit -s 1024 && ulimit -s")
        .ok()
        .stdout(|o| o.contains("1024"));

    // 5. The 'prlimit' utility (external binary using prlimit64 syscall).
    // prlimit is not available on Alpine or Android — skip on those targets.
    if cfg!(not(target_os = "android")) && !runner.is_alpine() {
        runner
            .sh_ref("ulimit -S -n 1024 && ulimit -H -n 2048 && prlimit --nofile --output SOFT,HARD --noheadings")
            .ok()
            .stdout(|o| o.contains("1024").contains("2048"));
    }

    // 6. Edge case: Extremely low limits.
    runner
        .sh_ref("ulimit -n 10 && ulimit -n")
        .ok()
        .stdout(|o| o.contains("10"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_non_utf8_path_handling(#[case] gauntlet: Gauntlet) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let gauntlet = gauntlet.with_tmp_bind_mount("/work", None, |_| Ok(()));
    let runner = gauntlet.runner();
    let work = runner.bind("/work");

    // The name we want is valid on unix, invalid UTF-8.
    // E.g. [0x68, 0x65, 0x6c, 0x6c, 0x6f, 0xff] => "hello\xff"
    let invalid_utf8_bytes = b"hello\xff_world.txt";
    let non_utf8_os_str = std::ffi::OsStr::from_bytes(invalid_utf8_bytes);
    let target_file = work.join(non_utf8_os_str);

    fs::write(&target_file, "this file has a non-utf8 name")?;

    // Use python since typical shell tools might munge invalid utf-8 if not careful
    let script = r#"
import os, sys
files = os.listdir('/work')
for f in files:
    if f.endswith('.txt') and 'hello' in f:
        with open(os.path.join('/work', f), 'rb') as f_obj:
            print(f_obj.read().decode('ascii', errors='ignore'))
        sys.exit(0)
sys.exit(1)
"#;

    // Check if python3 is available (some environments may not have it)
    if runner.sh_ref("which python3").execute().status.code() == Some(0) {
        runner
            .sh_ref(format!("python3 -c \"{}\"", script))
            .ok()
            .stdout(|o| o.contains("this file has a non-utf8 name"));
    } else {
        // Fallback check with ls just to ensure the kernel processed the string
        // correctly (ls might output 'hello?_world.txt' or similar due to ?
        // replacement for non-printable chars)
        runner.sh_ref("ls /work").ok();
    }

    Ok(())
}

#[apply(gauntlet_test)]
fn test_non_utf8_exec_args_env(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();

    if runner.sh_ref("which python3").execute().status.code() != Some(0) {
        return Ok(());
    }

    let script = r#"
import os, sys
os.execve(
    sys.executable.encode(),
    [
        sys.executable.encode(),
        b'-c',
        b'''import sys, os; print('MATCH_ARG:' + sys.argv[1].encode('utf-8', 'surrogateescape').hex() + ' MATCH_ENV:' + os.environ.get('TEST_ENV', '').encode('utf-8', 'surrogateescape').hex())''',
        b'arg_\xff_value'
    ],
    {b'TEST_ENV': b'env_\xff_value'}
)
"#;

    runner
        .sh_ref(format!("python3 -c \"{}\"", script.replace('$', "\\$")))
        .ok()
        .stdout(|o| {
            o.contains("MATCH_ARG:6172675fff5f76616c7565")
                .contains("MATCH_ENV:656e765fff5f76616c7565")
        });

    Ok(())
}

#[apply(gauntlet_test)]
fn test_shebang_parsing_argument_splitting(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", None, |_| Ok(()));
    let runner = gauntlet.runner();
    let work = runner.bind("/work");

    // Write the interpreter script
    let interp_path = work.join("my_interp");
    let interp_content = r#"#!/bin/sh
echo "1: $1"
echo "2: $2"
"#;
    fs::write(&interp_path, interp_content)?;

    // Make interpreter executable
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(&interp_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&interp_path, perms)?;

    // Write the test script pointing to the interpreter
    let script_path = work.join("my_script");
    let script_content = "#!/work/my_interp arg1 arg2\nsome dummy content\n";
    fs::write(&script_path, script_content)?;

    let mut perms = fs::metadata(&script_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms)?;

    // Execute the test script under Mirage
    runner
        .sh_ref("/work/my_script")
        .ok()
        .stdout(|o| o.contains("1: arg1 arg2").contains("2: /work/my_script"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_shebang_parsing_whitespace(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", None, |_| Ok(()));
    let runner = gauntlet.runner();
    let work = runner.bind("/work");

    // Write the interpreter script
    let interp_path = work.join("my_interp");
    let interp_content = r#"#!/bin/sh
echo "argc: $#"
echo "1: $1"
echo "2: $2"
"#;
    fs::write(&interp_path, interp_content)?;

    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(&interp_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&interp_path, perms)?;

    // Case 1: Multiple spaces between interp and argument, and trailing spaces/tabs
    // Shebang: "#!/work/my_interp   arg_with_spaces_and_tabs \t  \n"
    let script_path = work.join("script_spaces");
    let script_content = "#!/work/my_interp   arg_with_spaces_and_tabs \t  \ndummy\n";
    fs::write(&script_path, script_content)?;
    let mut perms = fs::metadata(&script_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms)?;

    runner.sh_ref("/work/script_spaces").ok().stdout(|o| {
        o.contains("argc: 2")
            .contains("1: arg_with_spaces_and_tabs")
            .contains("2: /work/script_spaces")
    });

    // Case 2: Tab separator and trailing whitespace
    // Shebang: "#!/work/my_interp\tmy_arg\t\n"
    let script_path = work.join("script_tab");
    let script_content = "#!/work/my_interp\tmy_arg\t\ndummy\n";
    fs::write(&script_path, script_content)?;
    let mut perms = fs::metadata(&script_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms)?;

    runner.sh_ref("/work/script_tab").ok().stdout(|o| {
        o.contains("argc: 2")
            .contains("1: my_arg")
            .contains("2: /work/script_tab")
    });

    // Case 3: No argument but trailing whitespace
    // Shebang: "#!/work/my_interp \t  \n"
    let script_path = work.join("script_no_arg");
    let script_content = "#!/work/my_interp \t  \ndummy\n";
    fs::write(&script_path, script_content)?;
    let mut perms = fs::metadata(&script_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms)?;

    runner
        .sh_ref("/work/script_no_arg")
        .ok()
        .stdout(|o| o.contains("argc: 1").contains("1: /work/script_no_arg"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_shebang_parsing_non_utf8(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", None, |_| Ok(()));
    let runner = gauntlet.runner();
    let work = runner.bind("/work");

    if runner.sh_ref("which python3").execute().status.code() != Some(0) {
        return Ok(());
    }

    use std::os::unix::{ffi::OsStrExt, fs::PermissionsExt};

    // Define non-UTF-8 paths
    let interp_path_bytes = b"/work/my_interp_\xff";
    let interp_os_str = std::ffi::OsStr::from_bytes(interp_path_bytes);
    let _interp_path = PathBuf::from(interp_os_str);

    let _script_path_bytes = b"/work/my_script_\xff";

    // Host binding path for interpreter and script
    let host_interp_path = work.join(std::ffi::OsStr::from_bytes(b"my_interp_\xff"));
    let host_script_path = work.join(std::ffi::OsStr::from_bytes(b"my_script_\xff"));

    // Write interpreter content: Python script that checks its non-UTF-8 arguments
    let interp_content = r#"#!/usr/bin/env python3
import sys, os
arg1 = os.fsencode(sys.argv[1])
arg2 = os.fsencode(sys.argv[2])
if arg1 == b'arg_\xff_val' and arg2 == b'/work/my_script_\xff':
    print('MATCH_NON_UTF8')
    sys.exit(0)
else:
    print(f'MISMATCH: arg1={arg1!r} arg2={arg2!r}')
    sys.exit(1)
"#;
    fs::write(&host_interp_path, interp_content)?;

    let mut perms = fs::metadata(&host_interp_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&host_interp_path, perms)?;

    // Write script pointing to the non-UTF-8 interpreter path and non-UTF-8
    // argument
    let mut script_content = Vec::new();
    script_content.extend_from_slice(b"#!");
    script_content.extend_from_slice(interp_path_bytes);
    script_content.extend_from_slice(b" arg_\xff_val\ndummy code\n");
    fs::write(&host_script_path, script_content)?;

    let mut perms = fs::metadata(&host_script_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&host_script_path, perms)?;

    // Execute the non-UTF-8 script under Mirage using shell globbing
    runner
        .sh_ref("/work/my_script_*")
        .ok()
        .stdout(|o| o.contains("MATCH_NON_UTF8"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_non_utf8_readlink(#[case] gauntlet: Gauntlet) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let gauntlet = gauntlet.with_tmp_bind_mount("/work", None, |_| Ok(()));
    let runner = gauntlet.runner();
    let work = runner.bind("/work");

    // The target path contains a non-UTF-8 byte sequence
    let invalid_utf8_bytes = b"hello\xff_world.txt";
    let non_utf8_os_str = std::ffi::OsStr::from_bytes(invalid_utf8_bytes);

    // Create a symlink pointing to the non-UTF-8 filename target
    let symlink_path = work.join("link");
    std::os::unix::fs::symlink(non_utf8_os_str, &symlink_path)?;

    // Run python script inside the jail to read the symlink and verify target bytes
    let script = r#"
import os, sys
target = os.readlink('/work/link')
target_bytes = os.fsencode(target)
if b'hello\xff_world.txt' in target_bytes:
    print('readlink_success')
    sys.exit(0)
print(f'readlink_failed: {target_bytes}')
sys.exit(1)
"#;

    if runner.sh_ref("which python3").execute().status.code() == Some(0) {
        runner
            .sh_ref(format!("python3 -c \"{}\"", script))
            .ok()
            .stdout(|o| o.contains("readlink_success"));
    }

    Ok(())
}

// =============================================================================
// Bootstrap hygiene regression tests
// =============================================================================
//
// These encode two bootstrap bugs found during the Phase 3 posix_spawn
// migration, plus the closely-related failure modes:
//
//   1. HOST-PATH EXEC LEAK. The parent's execve-wait loop used to break on the posix_spawn
//      trampoline's OWN re-exec (`mirage-trampoline __mirage_trampoline__ <fd>`) instead of the
//      guest command's exec. The trampoline's host-path execve then leaked into the hypervisor as a
//      guest syscall and was rewritten through the VFS mount stack. Under a `/` bind root jail that
//      rewrite maps the host path into the (empty) jail root → ENOENT, so the guest dies before its
//      first instruction. Fixed by skipping trampoline execs via `is_trampoline_exec`
//      (src/tracer/bootstrap.rs) so the bootstrap exec is never observed by the hypervisor. The
//      alpine rootfs tests cover the same scenario, but the jail tests below need no rootfs and run
//      on every host.
//
//   2. BOOTSTRAP FD LEAK. The sync pipe read-end was only closed in the seccomp (bpf-on) child
//      branch, so bpf-off guests inherited an orphan fd. Fixed by moving the close to the common
//      child path, so the guest's inherited fd table is identical regardless of seccomp mode.

/// Builds a `/` bind root jail: an empty tmp dir bound at `/` (read/write) with
/// `/proc`, `/dev`, `/sys` passed through. scout is the only executable inside.
fn root_jail(env: &'static GauntletEnv) -> Gauntlet {
    Gauntlet::new(env)
        .with_tmp_bind_mount("/", None, |_| Ok(()))
        .with_identity_mount("/proc", None)
        .with_identity_mount("/dev", None)
        .with_identity_mount("/sys", None)
}

/// A `/` bind root jail must not corrupt the bootstrap exec (regression for the
/// host-path exec leak above). scout is the only guest binary (bind-mounted at
/// `/.mirage/bin/scout`); if the trampoline's host-path exec ever reaches the
/// hypervisor it is rewritten into the empty jail root → ENOENT and the command
/// fails with a non-zero exit instead of printing the PID.
#[rstest]
#[case::bin(root_jail(&GAUNTLET_ENV).via_binary())]
#[case::lib(root_jail(&GAUNTLET_ENV).via_library())]
fn test_bootstrap_root_jail_exec_does_not_leak(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .runner()
        .scout(["getpid"])
        .ok()
        .stdout(|o| o.contains("getpid ="));
    Ok(())
}

/// Mirror image of the leak regression: a guest command that names a HOST path
/// under a root jail must fail cleanly at startup with ENOENT (the same rewrite
/// a leaked bootstrap exec would have triggered). Also guards the startup
/// error-pipe protocol (`read_child_status_pipe` in src/tracer/bootstrap.rs):
/// the child reports `[Execve, ENOENT]` and the CLI exits 1 with a clear
/// message on stderr.
#[test]
fn test_bootstrap_root_jail_rejects_host_path_command() -> Result<()> {
    let runner = root_jail(&GAUNTLET_ENV).via_binary().runner();
    let host_scout = runner
        .env
        .scout
        .host_cmd_path
        .to_string_lossy()
        .into_owned();

    runner
        .cmd_ref(host_scout)
        .exit(1)
        .stderr(|e| e.contains("Startup failed at [Execve]"));

    Ok(())
}

/// Guest-initiated execve inside the jail: the execve handler must resolve the
/// bind-mounted guest path through the VFS and exec the host binary — the same
/// resolution machinery the leaked bootstrap exec wrongly entered. Companion to
/// `test_bootstrap_root_jail_exec_does_not_leak`.
#[rstest]
#[case::bin(root_jail(&GAUNTLET_ENV).via_binary())]
#[case::lib(root_jail(&GAUNTLET_ENV).via_library())]
fn test_bootstrap_guest_execve_under_root_jail(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .runner()
        .scout(["-r", "exec execve /.mirage/bin/scout getpid"])
        .ok()
        .stdout(|o| {
            o.contains("getpid =")
                .contains("execve(/.mirage/bin/scout) [args: [\"getpid\"]] = exit(0)")
        });
    Ok(())
}

/// Regression for the bootstrap fd leak: the guest's inherited fd table must be
/// identical across seccomp modes (and backends), and must match a bare
/// `/bin/sh` run through the same stdio plumbing.
///
/// Probe: `echo /proc/self/fd/*`. The shell glob-expands over its OWN fd table
/// (the glob keeps the directory fd open, which is why the count is one more
/// than {0,1,2}); no helper process is involved, so the output is exactly the
/// fds inherited at exec.
#[test]
fn test_bootstrap_no_inherited_pipe_fds() {
    let probe = "echo /proc/self/fd/*";

    let baseline = std::process::Command::new("/bin/sh")
        .args(["-ec", probe])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .output()
        .expect("direct /bin/sh baseline");
    assert!(baseline.status.success(), "baseline sh failed");
    let baseline = String::from_utf8(baseline.stdout)
        .expect("baseline sh stdout utf8")
        .trim()
        .to_string();
    assert!(!baseline.is_empty(), "baseline fd probe produced no output");

    for execution in [Execution::Binary, Execution::Library] {
        let gauntlet = Gauntlet::host_bind(&GAUNTLET_ENV);
        let gauntlet = match execution {
            Execution::Binary => gauntlet.via_binary(),
            Execution::Library => gauntlet.via_library(),
        };

        let on = probe_fd_table(gauntlet.runner());
        let off = probe_fd_table(gauntlet.bpf_off().runner());

        assert_eq!(
            on, off,
            "[{execution:?}] bpf-on and bpf-off guests must inherit identical fds \
             (a bootstrap pipe leaked into only one seccomp mode)"
        );
        assert_eq!(
            on, baseline,
            "[{execution:?}] guest fd table must match a bare /bin/sh \
             (a bootstrap fd leaked into every guest)"
        );
    }
}

fn probe_fd_table(runner: Runner) -> String {
    let mut lines: Vec<String> = runner
        .sh_ref("echo /proc/self/fd/*")
        .ok()
        .capture
        .stdout
        .read_lines_ok()
        .map(|c| c.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    lines.dedup();
    lines.join(" ")
}

// ════════════════════════════════════════════════════════════════════════════
// Bind-to-file ("virtual file") semantics — a `Mount::Bind` whose host target
// is a FILE. Static virtual files are exactly this; the guest sees a real
// file with the embedder-supplied content, RO/RW enforcement, ENOTDIR under
// it, deep virtual parents, readdir appearance, and unlink semantics.
// ════════════════════════════════════════════════════════════════════════════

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
// ════════════════════════════════════════════════════════════════════════════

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
    let gauntlet_a =
        gauntlet.with_tmp_overlay_mount("/work", &[Lower, Upper { work_dir: true }], |i| {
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
    let wk_b = gauntlet.tmp.create_mnt_pt_dir("/work", "snapshot-wk");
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
            OverlayLayer::Upper {
                path: up_b,
                work: Some(wk_b),
            },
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
    let g1 = gauntlet.with_tmp_overlay_mount("/work", &[Lower, Upper { work_dir: true }], |i| {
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
                work: Some(gauntlet.tmp.create_mnt_pt_dir("/work", "snap2-wk")),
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
                work: Some(gauntlet.tmp.create_mnt_pt_dir("/work", "snap3-wk")),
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
    let gauntlet_a =
        gauntlet.with_tmp_overlay_mount("/work", &[Lower, Upper { work_dir: true }], |i| {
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
                work: Some(gauntlet.tmp.create_mnt_pt_dir("/work", "opq-wk")),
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
    let gauntlet_a =
        gauntlet.with_tmp_overlay_mount("/work", &[Lower, Upper { work_dir: true }], |i| {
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
                work: Some(gauntlet.tmp.create_mnt_pt_dir("/work", "ls-wk")),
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
