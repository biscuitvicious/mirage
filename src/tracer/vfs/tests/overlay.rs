use std::{
    fs::{self},
    io,
    path::{Path, PathBuf},
};

use tempfile::TempDir;

use super::super::*;

#[test]
fn test_vfs_delta_root() -> io::Result<()> {
    let mut vfs = VFS::default();
    let jail = TempDir::new()?;
    let delta = TempDir::new()?;

    fs::write(jail.path().join("existing.txt"), "jail")?;
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(jail.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(delta.path().to_path_buf()),
                work: None,
            },
        ],
    });

    // 1. Read existing from jail
    let res = vfs.resolve(
        Path::new("/existing.txt"),
        Intent::Read,
        Links::Remain,
        Path::new("/"),
    )?;
    assert_eq!(res.host_path, jail.path().join("existing.txt"));

    // 2. Write (Copy-up) to delta
    let res_w = vfs.resolve(
        Path::new("/existing.txt"),
        Intent::Write,
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res_w.mutations)?;
    assert_eq!(res_w.host_path, delta.path().join("existing.txt"));
    assert!(delta.path().join("existing.txt").exists());

    // 3. New file in delta
    let res_new = vfs.resolve(
        Path::new("/new.txt"),
        Intent::Write,
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res_new.mutations)?;
    assert_eq!(res_new.host_path, delta.path().join("new.txt"));

    Ok(())
}

#[test]
fn test_vfs_nested_ro_rw() -> io::Result<()> {
    let mut vfs = VFS::default();
    let low = TempDir::new()?;
    let sub = TempDir::new()?;

    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: PathBuf::from("/work"),
        host: AnchoredPath::new(low.path().to_path_buf()),
        mode: Some(AccessMode::ReadOnly),
    });
    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: PathBuf::from("/work/sub"),
        host: AnchoredPath::new(sub.path().to_path_buf()),
        mode: Some(AccessMode::ReadWrite),
    });

    // 1. Read from RO parent
    let res1 = vfs.resolve(
        Path::new("/work/base.txt"),
        Intent::Read,
        Links::Remain,
        Path::new("/"),
    )?;
    assert_eq!(res1.host_path, low.path().join("base.txt"));

    let res_fail = vfs.resolve(
        Path::new("/work/new.txt"),
        Intent::Write,
        Links::Remain,
        Path::new("/"),
    );
    assert!(res_fail.is_err()); // Parent is RO

    // 2. Write to RW child
    let res2 = vfs.resolve(
        Path::new("/work/sub/new.txt"),
        Intent::Write,
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res2.mutations)?;
    assert_eq!(res2.host_path, sub.path().join("new.txt"));

    Ok(())
}

#[test]
fn test_vfs_multi_lower_overlay() -> io::Result<()> {
    let mut vfs = VFS::default();
    let low1 = TempDir::new()?;
    let low2 = TempDir::new()?;
    let up = TempDir::new()?;

    fs::write(low1.path().join("f1.txt"), "1")?;
    fs::write(low2.path().join("f2.txt"), "2")?;

    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(low1.path().to_path_buf()),
            },
            OverlayLayer::Lower {
                path: AnchoredPath::new(low2.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(up.path().to_path_buf()),
                work: None,
            },
        ],
    });

    // Should see both files (low1 has priority if same name, but here distinct)
    let res1 = vfs.resolve(
        Path::new("/work/f1.txt"),
        Intent::Read,
        Links::Remain,
        Path::new("/"),
    )?;
    assert_eq!(res1.host_path, low1.path().join("f1.txt"));

    let res2 = vfs.resolve(
        Path::new("/work/f2.txt"),
        Intent::Read,
        Links::Remain,
        Path::new("/"),
    )?;
    assert_eq!(res2.host_path, low2.path().join("f2.txt"));

    // Copy up of f2 should go to up
    let res_up = vfs.resolve(
        Path::new("/work/f2.txt"),
        Intent::Write,
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res_up.mutations)?;
    assert_eq!(res_up.host_path, up.path().join("f2.txt"));

    Ok(())
}

#[test]
fn test_vfs_atomic_copy_up_wk() -> io::Result<()> {
    let mut vfs = VFS::default();
    let low = TempDir::new()?;
    let up = TempDir::new()?;
    let wk = TempDir::new()?;

    fs::write(low.path().join("big.txt"), "data")?;

    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: low.path().to_path_buf().into(),
            },
            OverlayLayer::Upper {
                path: up.path().to_path_buf().into(),
                work: Some(wk.path().to_path_buf().into()),
            },
        ],
    });

    let res = vfs.resolve(
        Path::new("/work/big.txt"),
        Intent::Write,
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res.mutations)?;
    assert_eq!(res.host_path, up.path().join("big.txt"));

    Ok(())
}

#[test]
fn test_vfs_scenario_whiteout() -> io::Result<()> {
    let mut vfs = VFS::default();
    let low = TempDir::new()?;
    let up = TempDir::new()?;

    fs::write(low.path().join("dead.txt"), "ghost")?;
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(low.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(up.path().to_path_buf()),
                work: None,
            },
        ],
    });

    // 1. Delete the file
    let res = vfs.resolve(
        Path::new("/work/dead.txt"),
        Intent::Delete,
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res.mutations)?;
    assert!(res.suppress_syscall);
    assert!(up.path().join(".wh.dead.txt").exists());

    // 2. Read should now fail
    let res_read = vfs.resolve(
        Path::new("/work/dead.txt"),
        Intent::Read,
        Links::Remain,
        Path::new("/"),
    );
    assert!(res_read.is_err());

    // 3. readdir should not show it
    let entries = vfs.readdir(Path::new("/work"), Path::new("/"))?;
    let names: std::collections::HashSet<_> = entries
        .into_iter()
        .map(|e| e.name.to_string_lossy().into_owned())
        .collect();
    assert!(!names.contains("dead.txt"));
    Ok(())
}

#[test]
fn test_vfs_atomic_copy_up_no_wk() -> io::Result<()> {
    let mut vfs = VFS::default();
    let low = TempDir::new()?;
    let up = TempDir::new()?;

    fs::write(low.path().join("base.txt"), "data")?;
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(low.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(up.path().to_path_buf()),
                work: None,
            },
        ],
    });

    // This should trigger the "sister-file" logic because no 'wk' is mounted
    let res = vfs.resolve(
        Path::new("/work/base.txt"),
        Intent::Write,
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res.mutations)?;
    assert_eq!(res.host_path, up.path().join("base.txt"));
    assert!(up.path().join("base.txt").exists());

    Ok(())
}

#[test]
fn test_vfs_deep_nested_whiteout() -> io::Result<()> {
    let mut vfs = VFS::default();
    let low = TempDir::new()?;
    let up = TempDir::new()?;

    // 1. Create a deep structure in lower
    let deep_path = low.path().join("a/b/c");
    fs::create_dir_all(&deep_path)?;
    fs::write(deep_path.join("file.txt"), "hidden")?;

    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(low.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(up.path().to_path_buf()),
                work: None,
            },
        ],
    });

    // 2. Whiteout the middle directory 'b'
    // This simulates: 'rm -rf /work/a/b'
    let res_del = vfs.resolve(
        Path::new("/work/a/b"),
        Intent::Delete,
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res_del.mutations)?;
    assert!(res_del.suppress_syscall);
    assert!(up.path().join("a/.wh.b").exists());

    // 3. Resolve the deep file. It should return NotFound because 'b' is whited
    //    out.
    let res_file = vfs.resolve(
        Path::new("/work/a/b/c/file.txt"),
        Intent::Read,
        Links::Remain,
        Path::new("/"),
    );
    assert!(res_file.is_err());
    assert_eq!(res_file.unwrap_err().kind(), io::ErrorKind::NotFound);

    // 4. readdir on 'a' should NOT see 'b'
    let entries = vfs.readdir(Path::new("/work/a"), Path::new("/"))?;
    let names: std::collections::HashSet<_> = entries
        .into_iter()
        .map(|e| e.name.to_string_lossy().into_owned())
        .collect();
    assert!(!names.contains("b"));

    Ok(())
}

#[test]
fn test_vfs_whiteout_resurrection() -> io::Result<()> {
    let mut vfs = VFS::default();
    let low = TempDir::new()?;
    let up = TempDir::new()?;

    fs::write(low.path().join("ghost.txt"), "I am old")?;
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(low.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(up.path().to_path_buf()),
                work: None,
            },
        ],
    });

    // 1. Delete it
    let res_del = vfs.resolve(
        Path::new("/work/ghost.txt"),
        Intent::Delete,
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res_del.mutations)?;
    assert!(up.path().join(".wh.ghost.txt").exists());

    // 2. Resurrection: open for Write
    let res = vfs.resolve(
        Path::new("/work/ghost.txt"),
        Intent::Write,
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res.mutations)?;

    // 3. Marker should be gone
    assert!(
        !up.path().join(".wh.ghost.txt").exists(),
        "Whiteout marker must be cleared on resurrection"
    );
    assert_eq!(res.host_path, up.path().join("ghost.txt"));

    Ok(())
}

#[test]
fn test_vfs_recursive_directory_rename() -> io::Result<()> {
    let mut vfs = VFS::default();
    let low = TempDir::new()?;
    let up = TempDir::new()?;

    let src_dir = low.path().join("source_dir");
    fs::create_dir(&src_dir)?;
    fs::write(src_dir.join("a.txt"), "A")?;
    fs::write(src_dir.join("b.txt"), "B")?;

    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(low.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(up.path().to_path_buf()),
                work: None,
            },
        ],
    });

    // Rename across virtual namespace
    vfs.rename(
        Path::new("/"),
        Path::new("/work/source_dir"),
        Path::new("/work/target_dir"),
    )?;

    // Verify target content
    let target_path = up.path().join("target_dir");
    assert!(target_path.exists());
    assert_eq!(fs::read_to_string(target_path.join("a.txt"))?, "A");
    assert_eq!(fs::read_to_string(target_path.join("b.txt"))?, "B");

    // Verify source whiteout
    assert!(up.path().join(".wh.source_dir").exists());

    Ok(())
}

#[test]
fn test_vfs_opaque_directory_resurrection() -> io::Result<()> {
    let mut vfs = VFS::default();
    let low = TempDir::new()?;
    let up = TempDir::new()?;

    // 1. Setup: lower/dir/ghost.txt
    let lower_dir = low.path().join("dir");
    fs::create_dir(&lower_dir)?;
    fs::write(lower_dir.join("ghost.txt"), "I should disappear")?;

    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(low.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(up.path().to_path_buf()),
                work: None,
            },
        ],
    });

    // 2. Delete 'dir' (creates whiteout)
    let res_del = vfs.resolve(
        Path::new("/work/dir"),
        Intent::Delete,
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res_del.mutations)?;
    assert!(up.path().join(".wh.dir").exists());

    // 3. Recreate 'dir' (should resolve whiteout -> create opaque dir)
    let res_mkdir = vfs.resolve(
        Path::new("/work/dir"),
        Intent::Mkdir,
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res_mkdir.mutations)?;

    // 4. Verify Opaque Marker exists
    assert!(
        up.path().join("dir").join(".wh..wh..opq").exists(),
        "Opaque marker missing!"
    );

    // 5. Verify Content is hidden (Ghosting prevention)
    let entries = vfs.readdir(Path::new("/work/dir"), Path::new("/"))?;
    let names: std::collections::HashSet<_> = entries
        .into_iter()
        .map(|e| e.name.to_string_lossy().into_owned())
        .collect();
    assert!(
        !names.contains("ghost.txt"),
        "Ghost file leaked through opaque directory!"
    );
    assert!(names.contains("."), "Dot missing");

    // 6. Verify Whiteout is gone
    assert!(
        !up.path().join(".wh.dir").exists(),
        "Whiteout file should be gone"
    );

    Ok(())
}

#[test]
fn test_vfs_readdir_opaque_clearing() -> io::Result<()> {
    let mut vfs = VFS::default();
    let low = TempDir::new()?;
    let up = TempDir::new()?;

    // Lower: file1, file2
    fs::write(low.path().join("file1"), "1")?;
    fs::write(low.path().join("file2"), "2")?;

    // Upper: .wh..wh..opq, file3
    fs::write(up.path().join(".wh..wh..opq"), "")?;
    fs::write(up.path().join("file3"), "3")?;

    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(low.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(up.path().to_path_buf()),
                work: None,
            },
        ],
    });

    let entries = vfs.readdir(Path::new("/work"), Path::new("/"))?;
    let names: std::collections::HashSet<_> = entries
        .into_iter()
        .map(|e| e.name.to_string_lossy().into_owned())
        .collect();

    assert!(names.contains("file3"));
    assert!(!names.contains("file1"));
    assert!(!names.contains("file2"));
    assert!(names.contains("."));
    assert!(names.contains(".."));

    Ok(())
}

#[test]
fn test_vfs_resolve_resurrection_file_vs_dir() -> io::Result<()> {
    let mut vfs = VFS::default();
    let low = TempDir::new()?;
    let up = TempDir::new()?;

    fs::write(low.path().join("file"), "f")?;
    fs::create_dir(low.path().join("dir"))?;

    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(low.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(up.path().to_path_buf()),
                work: None,
            },
        ],
    });

    // 1. Whiteout the file, then Mkdir it
    let res_del_f = vfs.resolve(
        Path::new("/work/file"),
        Intent::Delete,
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res_del_f.mutations)?;
    assert!(up.path().join(".wh.file").exists());

    let res_mkdir_f = vfs.resolve(
        Path::new("/work/file"),
        Intent::Mkdir,
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res_mkdir_f.mutations)?;
    assert!(up.path().join("file").is_dir());
    assert!(up.path().join("file/.wh..wh..opq").exists());
    assert!(!up.path().join(".wh.file").exists());

    // 2. Whiteout the dir, then Write to it
    let res_del_d = vfs.resolve(
        Path::new("/work/dir"),
        Intent::Delete,
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res_del_d.mutations)?;
    assert!(up.path().join(".wh.dir").exists());

    let res_write_d = vfs.resolve(
        Path::new("/work/dir"),
        Intent::Write,
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res_write_d.mutations)?;
    assert!(up.path().join("dir").is_file());
    assert!(!up.path().join(".wh.dir").exists());

    Ok(())
}

#[test]
fn test_vfs_rmdir_virtual_internal_cleanup() -> io::Result<()> {
    let mut vfs = VFS::default();
    let lo = TempDir::new()?;
    let up = TempDir::new()?;

    // Add a read-only lower layer with the directory (so whiteout is needed)
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(lo.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(up.path().to_path_buf()),
                work: None,
            },
        ],
    });

    // Create the directory in the lower layer (so it's shadowed)
    fs::create_dir(lo.path().join("dir"))?;

    // Create the directory in upper (copy-up) with internal files
    let target = up.path().join("dir");
    fs::create_dir(&target)?;
    fs::write(target.join(".wh.some_file"), "")?;
    fs::write(target.join(".mirage_staging.tmp.123"), "")?;

    // Should succeed because it only contains virtual files
    vfs.rmdir_virtual(Path::new("/"), Path::new("/work/dir"))?;
    assert!(!target.exists());
    // Whiteout needed because dir existed in lower
    assert!(up.path().join(".wh.dir").exists());

    Ok(())
}

#[test]
fn test_rmdir_virtual_lower_layer_not_empty() -> io::Result<()> {
    let mut vfs = VFS::default();
    let lo = TempDir::new()?;
    let up = TempDir::new()?;

    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(lo.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(up.path().to_path_buf()),
                work: None,
            },
        ],
    });

    // Create dir in lower containing a real file
    fs::create_dir(lo.path().join("dir"))?;
    fs::write(lo.path().join("dir/lower_file.txt"), "hello")?;

    // Create empty dir in upper
    let target = up.path().join("dir");
    fs::create_dir(&target)?;

    // rmdir_virtual should fail with ENOTEMPTY because lower_file.txt is visible in
    // lower
    let res = vfs.rmdir_virtual(Path::new("/"), Path::new("/work/dir"));
    assert!(res.is_err());
    let err = res.unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ENOTEMPTY));

    // Now mask lower_file.txt in upper with a whiteout .wh.lower_file.txt
    fs::write(target.join(".wh.lower_file.txt"), "")?;

    // Now rmdir_virtual should succeed!
    vfs.rmdir_virtual(Path::new("/"), Path::new("/work/dir"))?;
    assert!(!target.exists());
    assert!(up.path().join(".wh.dir").exists());

    Ok(())
}

#[test]
fn test_rmdir_virtual_deepest_match() -> io::Result<()> {
    let mut vfs = VFS::default();
    let outer_lower = TempDir::new()?;
    let outer_upper = TempDir::new()?;
    let inner_lower = TempDir::new()?;
    let inner_upper = TempDir::new()?;

    // Lower (read-only) mounts - these contain the original directories
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(outer_lower.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(outer_upper.path().to_path_buf()),
                work: None,
            },
        ],
    });
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work/inner"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(inner_lower.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(inner_upper.path().to_path_buf()),
                work: None,
            },
        ],
    });

    // Create target in the inner LOWER mount (so it shadows something)
    let target_guest = Path::new("/work/inner/target");
    fs::create_dir(inner_lower.path().join("target"))?;

    // Create corresponding directory in inner UPPER (copy-up simulation)
    let target_host_inner = inner_upper.path().join("target");
    fs::create_dir(&target_host_inner)?;

    // rmdir_virtual should use inner upper mount.
    vfs.rmdir_virtual(Path::new("/"), target_guest)?;

    // Verify it was deleted from inner upper
    assert!(!target_host_inner.exists());

    // Verify whiteout was created in inner upper's parent.
    // The removed directory "target" shadowed something in the lower layer,
    // so .wh.target must be created to hide it.
    assert!(inner_upper.path().join(".wh.target").exists());

    Ok(())
}

#[test]
fn test_vfs_nested_mounts_deep() -> io::Result<()> {
    let mut vfs = VFS::default();
    let lower1 = TempDir::new()?;
    let upper1 = TempDir::new()?;
    let lower2 = TempDir::new()?;
    let upper2 = TempDir::new()?;

    // Mount at /work (overlay)
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(lower1.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(upper1.path().to_path_buf()),
                work: None,
            },
        ],
    });

    // Mount at /work/outer/inner (overlay)
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work/outer/inner"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(lower2.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(upper2.path().to_path_buf()),
                work: None,
            },
        ],
    });

    // Resolve /work/outer/inner/file.txt - should use inner mount
    let res = vfs.resolve(
        Path::new("/work/outer/inner/file.txt"),
        Intent::Read,
        Links::Remain,
        Path::new("/"),
    )?;
    assert!(res.is_mount_transformed, "Should be mount transformed");
    assert_eq!(res.host_path, upper2.path().join("file.txt"));

    Ok(())
}

/// Validates that `readdir` correctly merges upper and lower overlay layers
/// when a directory exists in both.
///
/// This is the VFS-level behaviour that `getdents64::try_getdents64_merge`
/// relies on. The handler was previously broken on aarch64 because it re-read
/// `args[0]` from exit-stop registers, which on aarch64 yields the syscall
/// number (61) via `orig_x0` rather than the actual fd — causing the `fd_paths`
/// lookup to always miss. The handler now reads the fd from the entry-time
/// `CurrentSyscall` instead.
///
/// Scenario: apk's `/etc/apk/keys` directory exists in the RO lower layer (with
/// key files) and as an empty directory in the RW upper layer (created by CoW
/// when a sibling write triggered directory copy-up). `readdir` must return the
/// lower-layer key files even though the upper directory is empty.
#[test]
fn test_overlay_dir_merge_readdir() -> io::Result<()> {
    let mut vfs = VFS::default();
    let lower = TempDir::new()?;
    let upper = TempDir::new()?;

    // Lower layer: directory with key files.
    let lower_keys = lower.path().join("etc/apk/keys");
    fs::create_dir_all(&lower_keys)?;
    fs::write(lower_keys.join("alpine-key.rsa.pub"), "key data")?;

    // Upper layer: empty copy of the same directory (CoW'd parent, but keys
    // subdirectory was never written to so it is empty).
    let upper_keys = upper.path().join("etc/apk/keys");
    fs::create_dir_all(&upper_keys)?;

    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(lower.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(upper.path().to_path_buf()),
                work: None,
            },
        ],
    });

    let keys_guest = Path::new("/etc/apk/keys");
    let cwd = Path::new("/");

    // resolve() returns the upper layer path (the directory exists there).
    let resolved = vfs.resolve(keys_guest, Intent::Read, Links::Follow, cwd)?;
    assert_eq!(
        resolved.host_path, upper_keys,
        "resolve should return upper layer"
    );
    // The upper directory is intentionally empty — direct read gives nothing.
    assert_eq!(fs::read_dir(&upper_keys)?.count(), 0);

    // readdir() must merge both layers and return the key file from the lower
    // layer.
    let merged = vfs.readdir(keys_guest, cwd)?;
    let names: Vec<_> = merged
        .iter()
        .map(|e| e.name.to_string_lossy().into_owned())
        .collect();
    assert!(
        names.contains(&"alpine-key.rsa.pub".to_string()),
        "readdir should merge lower-layer files into result: got {:?}",
        names
    );

    Ok(())
}

#[test]
fn test_resolve_empty_overlay_no_layers() {
    let mut vfs = VFS::default();
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/"),
        layers: Vec::new(),
    });

    let result = vfs.resolve(Path::new("/"), Intent::Read, Links::Remain, Path::new("/"));
    assert!(
        result.is_ok(),
        "empty overlay (no layers) should resolve mount point to empty dir"
    );

    // Sub-paths inside empty overlay should not exist
    let sub = vfs.resolve(
        Path::new("/foo"),
        Intent::Read,
        Links::Remain,
        Path::new("/"),
    );
    assert!(sub.is_err(), "sub-path in empty overlay should not resolve");

    // Writes inside empty overlay should fail with read-only error
    let write = vfs.resolve(
        Path::new("/foo"),
        Intent::Write,
        Links::Remain,
        Path::new("/"),
    );
    assert!(write.is_err(), "write in empty overlay should fail");
}

#[test]
fn test_resolve_missing_intermediate_upper_not_found() -> io::Result<()> {
    let mut vfs = VFS::default();
    let lower = TempDir::new()?;
    let upper = TempDir::new()?;

    fs::create_dir(upper.path().join("a"))?;
    fs::write(upper.path().join("a").join("c"), "bait")?;

    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(lower.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(upper.path().to_path_buf()),
                work: None,
            },
        ],
    });

    let res = vfs.resolve(
        Path::new("/a/b/c"),
        Intent::Read,
        Links::Remain,
        Path::new("/"),
    )?;

    let wrong_path = upper.path().join("a").join("c");
    assert_ne!(
        res.host_path, wrong_path,
        "C1 regression: must not resolve /a/b/c to upper/a/c (stale current_upper_dir) - got {:?}",
        res.host_path,
    );

    Ok(())
}

#[test]
fn test_vfs_rename_over_dangling_symlink() -> io::Result<()> {
    let mut vfs = VFS::default();
    let lower = TempDir::new()?;
    let upper = TempDir::new()?;

    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(lower.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(upper.path().to_path_buf()),
                work: None,
            },
        ],
    });

    fs::write(lower.path().join("src.txt"), "hello")?;

    // Create a dangling symlink in upper pointing to a non-existent path
    std::os::unix::fs::symlink("/nonexistent_path_xyz", upper.path().join("dangling_link"))?;

    vfs.rename(
        Path::new("/"),
        Path::new("/work/src.txt"),
        Path::new("/work/dangling_link"),
    )?;

    // Dangling symlink should be overwritten by src.txt
    let target_host = upper.path().join("dangling_link");
    assert!(target_host.exists());
    assert!(!fs::symlink_metadata(&target_host)?.file_type().is_symlink());
    assert_eq!(fs::read_to_string(&target_host)?, "hello");

    // Whiteout created in upper for lower's src.txt
    assert!(upper.path().join(".wh.src.txt").exists());

    Ok(())
}

#[test]
fn test_vfs_rename_over_symlink_pointing_to_dir() -> io::Result<()> {
    let mut vfs = VFS::default();
    let lower = TempDir::new()?;
    let upper = TempDir::new()?;

    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(lower.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(upper.path().to_path_buf()),
                work: None,
            },
        ],
    });

    fs::write(upper.path().join("src.txt"), "data")?;

    // Create real_dir with a file
    let real_dir = upper.path().join("real_dir");
    fs::create_dir(&real_dir)?;
    fs::write(real_dir.join("child.txt"), "child data")?;

    // Create symlink link_to_dir pointing to real_dir
    std::os::unix::fs::symlink("real_dir", upper.path().join("link_to_dir"))?;

    // Rename src.txt over link_to_dir
    vfs.rename(
        Path::new("/"),
        Path::new("/work/src.txt"),
        Path::new("/work/link_to_dir"),
    )?;

    // link_to_dir should be replaced by regular file containing "data"
    let target_host = upper.path().join("link_to_dir");
    assert!(target_host.exists());
    assert!(!fs::symlink_metadata(&target_host)?.file_type().is_symlink());
    assert_eq!(fs::read_to_string(&target_host)?, "data");

    // real_dir and its child must remain intact!
    assert!(real_dir.exists());
    assert_eq!(
        fs::read_to_string(real_dir.join("child.txt"))?,
        "child data"
    );

    Ok(())
}

#[test]
fn test_vfs_rename_dir_over_symlink_pointing_to_dir() -> io::Result<()> {
    let mut vfs = VFS::default();
    let lower = TempDir::new()?;
    let upper = TempDir::new()?;

    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(lower.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(upper.path().to_path_buf()),
                work: None,
            },
        ],
    });

    // Create source directory
    let src_dir = upper.path().join("src_dir");
    fs::create_dir(&src_dir)?;
    fs::write(src_dir.join("file.txt"), "payload")?;

    // Create target directory and a symlink to it
    let other_dir = upper.path().join("other_dir");
    fs::create_dir(&other_dir)?;

    std::os::unix::fs::symlink("other_dir", upper.path().join("link_to_dir"))?;

    // Rename src_dir over link_to_dir
    vfs.rename(
        Path::new("/"),
        Path::new("/work/src_dir"),
        Path::new("/work/link_to_dir"),
    )?;

    // link_to_dir should be replaced by directory containing file.txt
    let target_host = upper.path().join("link_to_dir");
    assert!(target_host.is_dir());
    assert_eq!(fs::read_to_string(target_host.join("file.txt"))?, "payload");

    Ok(())
}

#[test]
fn test_vfs_rename_over_whiteout() -> io::Result<()> {
    let mut vfs = VFS::default();
    let lower = TempDir::new()?;
    let upper = TempDir::new()?;

    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(lower.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(upper.path().to_path_buf()),
                work: None,
            },
        ],
    });

    fs::write(lower.path().join("target.txt"), "old lower content")?;

    // Create whiteout in upper hiding lower target.txt
    fs::write(upper.path().join(".wh.target.txt"), "")?;

    // Create src.txt in upper
    fs::write(upper.path().join("src.txt"), "new content")?;

    // Rename src.txt over target.txt
    vfs.rename(
        Path::new("/"),
        Path::new("/work/src.txt"),
        Path::new("/work/target.txt"),
    )?;

    // Whiteout .wh.target.txt must be removed, replaced by new file containing "new
    // content"
    assert!(!upper.path().join(".wh.target.txt").exists());
    assert_eq!(
        fs::read_to_string(upper.path().join("target.txt"))?,
        "new content"
    );

    Ok(())
}

#[test]
fn test_vfs_rename_multi_lower_topmost_whiteout() -> io::Result<()> {
    let mut vfs = VFS::default();
    let lower1 = TempDir::new()?;
    let lower2 = TempDir::new()?;
    let upper = TempDir::new()?;
    let work = TempDir::new()?;

    // Populate file.txt in lower1 and lower2
    fs::write(lower1.path().join("file.txt"), "bottom lower")?;
    fs::write(lower2.path().join("file.txt"), "topmost lower")?;

    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: lower1.path().to_path_buf().into(),
            },
            OverlayLayer::Lower {
                path: lower2.path().to_path_buf().into(),
            },
            OverlayLayer::Upper {
                path: upper.path().to_path_buf().into(),
                work: Some(work.path().to_path_buf().into()),
            },
        ],
    });

    // Rename /work/file.txt to /work/renamed.txt
    vfs.rename(
        Path::new("/"),
        Path::new("/work/file.txt"),
        Path::new("/work/renamed.txt"),
    )?;

    // Whiteout .wh.file.txt must be created in upper layer
    assert!(upper.path().join(".wh.file.txt").exists());

    // Content of renamed.txt in upper must match the topmost lower layer ("topmost
    // lower")
    assert_eq!(
        fs::read_to_string(upper.path().join("renamed.txt"))?,
        "topmost lower"
    );

    Ok(())
}

#[test]
fn test_vfs_rename_dangling_symlink_in_lower_layer_whiteout() -> io::Result<()> {
    let mut vfs = VFS::default();
    let lower = TempDir::new()?;
    let upper = TempDir::new()?;
    let work = TempDir::new()?;

    // Create a dangling symlink in lower layer pointing to /nonexistent
    std::os::unix::fs::symlink("/nonexistent_path_xyz", lower.path().join("dangling_lower"))?;

    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: lower.path().to_path_buf().into(),
            },
            OverlayLayer::Upper {
                path: upper.path().to_path_buf().into(),
                work: Some(work.path().to_path_buf().into()),
            },
        ],
    });

    // Rename dangling_lower to new_target
    vfs.rename(
        Path::new("/"),
        Path::new("/work/dangling_lower"),
        Path::new("/work/new_target"),
    )?;

    // Whiteout .wh.dangling_lower MUST be created in upper layer
    assert!(upper.path().join(".wh.dangling_lower").exists());

    // new_target in upper should be a dangling symlink
    let target_meta = fs::symlink_metadata(upper.path().join("new_target"))?;
    assert!(target_meta.file_type().is_symlink());

    Ok(())
}

// ── File vs directory mount point resolution ──────────────────────────

#[test]
fn test_overlay_file_layer_sub_path_resolved() -> io::Result<()> {
    // Lower layer host path is a FILE, upper layer host path is a DIRECTORY.
    // The topmost existing layer determines mount point type.
    // With an upper directory, sub-paths should resolve normally.
    let tmp = TempDir::new()?;
    let low_file = tmp.path().join("low_file");
    let up_dir = tmp.path().join("up_dir");
    fs::write(&low_file, "lower layer is a file")?;
    fs::create_dir(&up_dir)?;

    let mut vfs = VFS::default();
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/mnt"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(low_file.clone()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(up_dir.clone()),
                work: None,
            },
        ],
    });

    let res = vfs.resolve(
        Path::new("/mnt"),
        Intent::Read,
        Links::Remain,
        Path::new("/"),
    )?;
    assert_eq!(res.host_path, up_dir, "mount point resolves to upper dir");

    // Sub-paths succeed because the topmost existing layer is a directory
    let res2 = vfs.resolve(
        Path::new("/mnt/foo"),
        Intent::Write,
        Links::Remain,
        Path::new("/"),
    )?;
    assert_eq!(res2.host_path, up_dir.join("foo"));

    Ok(())
}

#[test]
fn test_overlay_file_layer_enotdir() -> io::Result<()> {
    // Single layer whose host path is a FILE → sub-paths get ENOTDIR.
    let tmp = TempDir::new()?;
    let low_file = tmp.path().join("low_file");
    fs::write(&low_file, "lower layer is a file")?;

    let mut vfs = VFS::default();
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/mnt"),
        layers: vec![OverlayLayer::Lower {
            path: AnchoredPath::new(low_file),
        }],
    });

    let res = vfs.resolve(
        Path::new("/mnt/foo"),
        Intent::Read,
        Links::Remain,
        Path::new("/"),
    );
    assert!(res.is_err());
    assert_eq!(
        res.unwrap_err().raw_os_error(),
        Some(libc::ENOTDIR),
        "sub-path under file mount should get ENOTDIR"
    );

    Ok(())
}

#[test]
fn test_overlay_upper_file_layer_enotdir() -> io::Result<()> {
    // Lower is a directory, upper is a FILE. Topmost existing layer is
    // the upper file → sub-paths get ENOTDIR.
    let tmp = TempDir::new()?;
    let low_dir = tmp.path().join("low_dir");
    let up_file = tmp.path().join("up_file");
    fs::create_dir(&low_dir)?;
    fs::write(&up_file, "upper layer is a file")?;

    let mut vfs = VFS::default();
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/mnt"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(low_dir),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(up_file),
                work: None,
            },
        ],
    });

    let res = vfs.resolve(
        Path::new("/mnt/foo"),
        Intent::Read,
        Links::Remain,
        Path::new("/"),
    );
    assert!(res.is_err());
    assert_eq!(
        res.unwrap_err().raw_os_error(),
        Some(libc::ENOTDIR),
        "sub-path under file-in-upper mount should get ENOTDIR"
    );

    Ok(())
}

#[test]
fn test_overlay_whiteout_file_recreated_as_dir() -> io::Result<()> {
    // File in lower layer → whiteout and recreate as directory in upper.
    // Resolve the mount point and sub-paths — should work as a directory.
    let mut vfs = VFS::default();
    let low = TempDir::new()?;
    let up = TempDir::new()?;

    fs::write(low.path().join("data"), "lower file")?;

    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(low.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(up.path().to_path_buf()),
                work: None,
            },
        ],
    });

    // Delete the file in the lower layer (creates whiteout in upper)
    let res_del = vfs.resolve(
        Path::new("/work/data"),
        Intent::Delete,
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res_del.mutations)?;
    assert!(up.path().join(".wh.data").exists());

    // Re-create as a directory
    let res_mkdir = vfs.resolve(
        Path::new("/work/data"),
        Intent::Mkdir,
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res_mkdir.mutations)?;
    assert!(up.path().join("data").is_dir());
    assert!(!up.path().join(".wh.data").exists());

    // Now resolve sub-paths under the recreated directory
    let res_sub = vfs.resolve(
        Path::new("/work/data/child"),
        Intent::Write,
        Links::Remain,
        Path::new("/"),
    )?;
    assert_eq!(
        res_sub.host_path,
        up.path().join("data").join("child"),
        "sub-path under resurrected dir resolves to upper"
    );

    Ok(())
}

#[test]
fn test_overlay_whiteout_file_not_recreated() -> io::Result<()> {
    // File in lower layer → whiteout, NOT recreated in upper.
    // Sub-paths should get ENOENT (path is hidden).
    let mut vfs = VFS::default();
    let low = TempDir::new()?;
    let up = TempDir::new()?;

    fs::write(low.path().join("data"), "lower file")?;

    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(low.path().to_path_buf()),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(up.path().to_path_buf()),
                work: None,
            },
        ],
    });

    let res_del = vfs.resolve(
        Path::new("/work/data"),
        Intent::Delete,
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res_del.mutations)?;
    assert!(up.path().join(".wh.data").exists());

    // The file is hidden (whiteouted) but not recreated. Accessing
    // sub-paths under the old file path should fail.
    // Here "data" was a file, so /work/data/subpath implies "data" is
    // a directory — which it's not. But since "data" is whiteouted,
    // it doesn't exist at all, so we get ENOENT (not ENOTDIR).
    let res_sub = vfs.resolve(
        Path::new("/work/data/child"),
        Intent::Read,
        Links::Remain,
        Path::new("/"),
    );
    assert!(res_sub.is_err());
    assert_eq!(
        res_sub.unwrap_err().kind(),
        io::ErrorKind::NotFound,
        "whiteouted file sub-path gets ENOENT, not ENOTDIR"
    );

    Ok(())
}

#[test]
fn test_overlay_dir_in_lower_file_in_upper_enotdir() -> io::Result<()> {
    // Directory in lower, file in upper at the mount point. Since upper
    // shadows, the mount point appears as a file. Sub-paths get ENOTDIR.
    let tmp = TempDir::new()?;
    let low_path = tmp.path().join("lower_dir");
    let up_path = tmp.path().join("upper_file");
    fs::create_dir(&low_path)?;
    fs::write(&up_path, "now it's a file")?;

    let mut vfs = VFS::default();
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/mnt"),
        layers: vec![
            OverlayLayer::Lower {
                path: AnchoredPath::new(low_path),
            },
            OverlayLayer::Upper {
                path: AnchoredPath::new(up_path),
                work: None,
            },
        ],
    });

    let res = vfs.resolve(
        Path::new("/mnt/child"),
        Intent::Read,
        Links::Remain,
        Path::new("/"),
    );
    assert!(res.is_err());
    assert_eq!(
        res.unwrap_err().raw_os_error(),
        Some(libc::ENOTDIR),
        "file in upper shadowing dir in lower → ENOTDIR"
    );

    Ok(())
}
