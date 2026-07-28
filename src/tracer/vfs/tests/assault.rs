use std::{
    fs, io,
    path::{Path, PathBuf},
};

use tempfile::TempDir;

use crate::tracer::vfs::{
    Intent, Links, MountMode, VFS,
    mount::{Mount, MountEntry, OverlayLayer},
};

#[test]
fn test_deep_mount_stack_shadowing_assault() -> io::Result<()> {
    let mut vfs = VFS::default();

    let root_dir = TempDir::new()?;
    let work1 = TempDir::new()?;
    let lower1 = TempDir::new()?;
    let upper1 = TempDir::new()?;
    let work_sub = TempDir::new()?;
    let lower2 = TempDir::new()?;
    let upper2 = TempDir::new()?;
    let lower3 = TempDir::new()?;
    let upper3 = TempDir::new()?;

    // 1. "/" Identity RO
    vfs.add_mount(
        PathBuf::from("/"),
        root_dir.path().to_path_buf(),
        MountMode::ReadOnly,
    );

    // 2. "/work" Identity RW
    vfs.add_mount(
        PathBuf::from("/work"),
        work1.path().to_path_buf(),
        MountMode::ReadWrite,
    );

    // 3. "/work" Overlay (Lower1, Upper1) - Shadows Identity RW
    vfs.mount_stack.mounts.push(MountEntry {
        mount: Mount::Overlay {
            mount_point: PathBuf::from("/work"),
            layers: vec![
                OverlayLayer::Lower {
                    path: lower1.path().to_path_buf(),
                },
                OverlayLayer::Upper {
                    path: upper1.path().to_path_buf(),
                    work: None,
                },
            ],
        },
    });

    // 4. "/work/sub" Bind RW
    vfs.add_mount(
        PathBuf::from("/work/sub"),
        work_sub.path().to_path_buf(),
        MountMode::ReadWrite,
    );

    // 5. "/work/sub/nested" Overlay (Lower2, Upper2)
    vfs.mount_stack.mounts.push(MountEntry {
        mount: Mount::Overlay {
            mount_point: PathBuf::from("/work/sub/nested"),
            layers: vec![
                OverlayLayer::Lower {
                    path: lower2.path().to_path_buf(),
                },
                OverlayLayer::Upper {
                    path: upper2.path().to_path_buf(),
                    work: None,
                },
            ],
        },
    });

    // 6. "/work" Topmost Overlay (Lower3, Upper3) - Shadows ALL mounts at /work
    vfs.mount_stack.mounts.push(MountEntry {
        mount: Mount::Overlay {
            mount_point: PathBuf::from("/work"),
            layers: vec![
                OverlayLayer::Lower {
                    path: lower3.path().to_path_buf(),
                },
                OverlayLayer::Upper {
                    path: upper3.path().to_path_buf(),
                    work: None,
                },
            ],
        },
    });

    // Verify reverse lookup: /work must return the topmost Overlay mount (Lower3,
    // Upper3)
    let active = vfs.find_mount(Path::new("/work")).unwrap();
    if let Mount::Overlay { layers, .. } = &active.mount {
        assert_eq!(layers.len(), 2);
        assert_eq!(layers[0].path(), lower3.path());
        assert_eq!(layers[1].path(), upper3.path());
    } else {
        panic!("Active mount at /work should be topmost overlay");
    }

    // Verify is_path_mount_point on /work
    assert!(vfs.is_path_mount_point(Path::new("/work")));

    // Verify is_virtualized
    assert!(vfs.is_virtualized(Path::new("/work")));
    assert!(vfs.is_virtualized(Path::new("/work/sub/nested")));

    // Verify resolution under topmost overlay
    fs::write(lower3.path().join("base.txt"), "lower3_content")?;
    let res = vfs.resolve(
        Path::new("/work/base.txt"),
        Intent::Read,
        Links::Remain,
        Path::new("/"),
    )?;
    assert_eq!(res.host_path, lower3.path().join("base.txt"));

    Ok(())
}

#[test]
fn test_pathological_symlink_maze() -> io::Result<()> {
    let mut vfs = VFS::default();
    let root = TempDir::new()?;
    let lower = TempDir::new()?;
    let upper = TempDir::new()?;

    vfs.add_mount(
        PathBuf::from("/"),
        root.path().to_path_buf(),
        MountMode::ReadOnly,
    );
    vfs.mount_stack.mounts.push(MountEntry {
        mount: Mount::Overlay {
            mount_point: PathBuf::from("/work"),
            layers: vec![
                OverlayLayer::Lower {
                    path: lower.path().to_path_buf(),
                },
                OverlayLayer::Upper {
                    path: upper.path().to_path_buf(),
                    work: None,
                },
            ],
        },
    });

    // Setup symlink maze:
    // /work/link1 -> link2 (relative in lower)
    // /work/link2 -> /work/link3 (absolute in upper)
    // /work/link3 -> sub/target.txt (relative in lower)
    // /work/sub/target.txt (file in upper)
    std::os::unix::fs::symlink("link2", lower.path().join("link1"))?;
    std::os::unix::fs::symlink("/work/link3", upper.path().join("link2"))?;
    std::os::unix::fs::symlink("sub/target.txt", lower.path().join("link3"))?;

    fs::create_dir_all(upper.path().join("sub"))?;
    fs::write(upper.path().join("sub/target.txt"), "maze_solved")?;

    let res = vfs.resolve(
        Path::new("/work/link1"),
        Intent::Read,
        Links::Follow,
        Path::new("/"),
    )?;

    assert_eq!(res.host_path, upper.path().join("sub/target.txt"));
    assert_eq!(fs::read_to_string(&res.host_path)?, "maze_solved");

    Ok(())
}

#[test]
fn test_symlink_loop_limit_boundary_assault() -> io::Result<()> {
    let mut vfs = VFS::default();
    let root = TempDir::new()?;

    vfs.add_mount(
        PathBuf::from("/"),
        root.path().to_path_buf(),
        MountMode::ReadWrite,
    );

    fs::write(root.path().join("target"), "goal")?;

    // Chain of 40 links (symlink_count <= 40, should succeed)
    std::os::unix::fs::symlink("target", root.path().join("link0"))?;
    for i in 1..40 {
        std::os::unix::fs::symlink(
            format!("link{}", i - 1),
            root.path().join(format!("link{}", i)),
        )?;
    }

    let res_ok = vfs.resolve(
        Path::new("/link39"),
        Intent::Read,
        Links::Follow,
        Path::new("/"),
    )?;
    assert_eq!(res_ok.host_path, root.path().join("target"));

    // Add 41st link (link40 -> link39, total 41 symlink hops > MAX_SYMLINKS)
    std::os::unix::fs::symlink("link39", root.path().join("link40"))?;
    let res_err = vfs.resolve(
        Path::new("/link40"),
        Intent::Read,
        Links::Follow,
        Path::new("/"),
    );

    assert!(res_err.is_err());
    let err = res_err.unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP));

    Ok(())
}

#[test]
fn test_rmdir_virtual_opaque_lower_masking_assault() -> io::Result<()> {
    let mut vfs = VFS::default();
    let lower1 = TempDir::new()?;
    let lower2 = TempDir::new()?;
    let upper = TempDir::new()?;

    // lower1 contains /dir/lower1_file.txt
    fs::create_dir_all(lower1.path().join("dir"))?;
    fs::write(lower1.path().join("dir/lower1_file.txt"), "l1")?;

    // lower2 contains /dir/lower2_file.txt
    fs::create_dir_all(lower2.path().join("dir"))?;
    fs::write(lower2.path().join("dir/lower2_file.txt"), "l2")?;

    // upper contains /dir/.wh..wh..opq (opaque marker) and /dir/active_file.txt
    fs::create_dir_all(upper.path().join("dir"))?;
    fs::write(upper.path().join("dir/.wh..wh..opq"), "")?;
    fs::write(upper.path().join("dir/active_file.txt"), "active")?;

    vfs.mount_stack.mounts.push(MountEntry {
        mount: Mount::Overlay {
            mount_point: PathBuf::from("/work"),
            layers: vec![
                OverlayLayer::Lower {
                    path: lower1.path().to_path_buf(),
                },
                OverlayLayer::Lower {
                    path: lower2.path().to_path_buf(),
                },
                OverlayLayer::Upper {
                    path: upper.path().to_path_buf(),
                    work: None,
                },
            ],
        },
    });

    // 1. rmdir_virtual should fail with ENOTEMPTY because active_file.txt exists
    let res1 = vfs.rmdir_virtual(Path::new("/"), Path::new("/work/dir"));
    assert!(res1.is_err());
    assert_eq!(res1.unwrap_err().raw_os_error(), Some(libc::ENOTEMPTY));

    // 2. Remove active_file.txt from upper. Now /dir only contains .wh..wh..opq
    fs::remove_file(upper.path().join("dir/active_file.txt"))?;

    // 3. rmdir_virtual should SUCCEED because lower1 and lower2 files are masked by
    //    .wh..wh..opq!
    vfs.rmdir_virtual(Path::new("/"), Path::new("/work/dir"))?;

    // Upper /dir should be replaced by .wh.dir whiteout
    assert!(!upper.path().join("dir").exists());
    assert!(upper.path().join(".wh.dir").exists());

    Ok(())
}

#[test]
fn test_rename_cross_layer_symlink_preserves_target() -> io::Result<()> {
    let mut vfs = VFS::default();
    let lower = TempDir::new()?;
    let upper = TempDir::new()?;

    vfs.mount_stack.mounts.push(MountEntry {
        mount: Mount::Overlay {
            mount_point: PathBuf::from("/work"),
            layers: vec![
                OverlayLayer::Lower {
                    path: lower.path().to_path_buf(),
                },
                OverlayLayer::Upper {
                    path: upper.path().to_path_buf(),
                    work: None,
                },
            ],
        },
    });

    // Create target file in lower
    fs::write(lower.path().join("real_target.txt"), "target_data")?;

    // Create symlink in lower pointing to real_target.txt
    std::os::unix::fs::symlink("real_target.txt", lower.path().join("my_symlink"))?;

    // Rename my_symlink to renamed_symlink
    vfs.rename(
        Path::new("/"),
        Path::new("/work/my_symlink"),
        Path::new("/work/renamed_symlink"),
    )?;

    // 1. upper/.wh.my_symlink whiteout created
    assert!(upper.path().join(".wh.my_symlink").exists());

    // 2. upper/renamed_symlink created as a symlink
    let target_meta = fs::symlink_metadata(upper.path().join("renamed_symlink"))?;
    assert!(target_meta.file_type().is_symlink());
    assert_eq!(
        fs::read_link(upper.path().join("renamed_symlink"))?,
        PathBuf::from("real_target.txt")
    );

    // 3. lower/real_target.txt is untouched!
    assert_eq!(
        fs::read_to_string(lower.path().join("real_target.txt"))?,
        "target_data"
    );

    Ok(())
}

#[test]
fn test_rapid_vfs_resolution_assault() -> io::Result<()> {
    let mut vfs = VFS::default();
    let root = TempDir::new()?;
    let lower = TempDir::new()?;
    let upper = TempDir::new()?;

    fs::write(lower.path().join("shared.txt"), "thread_safe_data")?;
    fs::write(upper.path().join("upper.txt"), "upper_data")?;

    vfs.add_mount(
        PathBuf::from("/"),
        root.path().to_path_buf(),
        MountMode::ReadOnly,
    );
    vfs.mount_stack.mounts.push(MountEntry {
        mount: Mount::Overlay {
            mount_point: PathBuf::from("/work"),
            layers: vec![
                OverlayLayer::Lower {
                    path: lower.path().to_path_buf(),
                },
                OverlayLayer::Upper {
                    path: upper.path().to_path_buf(),
                    work: None,
                },
            ],
        },
    });

    for _ in 0..1000 {
        // Resolution queries
        let res1 = vfs.resolve(
            Path::new("/work/shared.txt"),
            Intent::Read,
            Links::Follow,
            Path::new("/"),
        )?;
        assert_eq!(fs::read_to_string(&res1.host_path)?, "thread_safe_data");

        let res2 = vfs.resolve(
            Path::new("/work/upper.txt"),
            Intent::Read,
            Links::Follow,
            Path::new("/"),
        )?;
        assert_eq!(fs::read_to_string(&res2.host_path)?, "upper_data");

        // Helper queries
        assert!(vfs.is_virtualized(Path::new("/work/shared.txt")));
        assert!(vfs.is_path_mount_point(Path::new("/work")));
        assert!(vfs.is_read_only(Path::new("/"), Path::new("/")).unwrap());
        assert!(
            !vfs.is_read_only(Path::new("/work/shared.txt"), Path::new("/"))
                .unwrap()
        );
    }

    Ok(())
}
