use std::{
    io,
    path::{Path, PathBuf},
};

use crate::tracer::{
    shared::Shared,
    stats::ProgramStats,
    vfs::{
        Filesystem, Intent, Links, VFS,
        filesystem::EmptyFilesystem,
        mount::{AccessMode, AnchoredPath, Mount, MountStack, OverlayLayer, OverlayLayerKind},
    },
};

// ── AccessMode ──────────────────────────────────────────────

#[test]
fn test_access_mode_is_writable() {
    assert!(AccessMode::ReadWrite.is_writable());
    assert!(!AccessMode::ReadOnly.is_writable());
}

#[test]
fn test_access_mode_is_readonly() {
    assert!(AccessMode::ReadOnly.is_readonly());
    assert!(!AccessMode::ReadWrite.is_readonly());
}

// ── OverlayLayerKind ────────────────────────────────────────

#[test]
fn test_overlay_layer_kind_variants() {
    assert_eq!(OverlayLayerKind::Lower as isize, 0);
    assert_eq!(OverlayLayerKind::Upper as isize, 1);
}

// ── OverlayLayer ────────────────────────────────────────────

#[test]
fn test_overlay_layer_lower() {
    let layer = OverlayLayer::Lower {
        path: PathBuf::from("/lower"),
    };
    assert_eq!(layer.path(), Path::new("/lower"));
    assert_eq!(layer.kind(), OverlayLayerKind::Lower);
}

#[test]
fn test_overlay_layer_upper() {
    let layer = OverlayLayer::Upper {
        path: PathBuf::from("/upper"),
    };
    assert_eq!(layer.path(), Path::new("/upper"));
    assert_eq!(layer.kind(), OverlayLayerKind::Upper);
}

// ── Mount ───────────────────────────────────────────────────

#[test]
fn test_mount_identity_mount_point() {
    let m = Mount::Identity {
        mount_point: PathBuf::from("/mnt"),
        mode: Some(AccessMode::ReadOnly),
        host: PathBuf::from("/mnt"),
    };
    assert_eq!(m.mount_point(), Path::new("/mnt"));
}

#[test]
fn test_mount_bind_mount_point() {
    let m = Mount::Bind {
        mount_point: PathBuf::from("/guest"),
        host: PathBuf::from("/host"),
        mode: Some(AccessMode::ReadWrite),
    };
    assert_eq!(m.mount_point(), Path::new("/guest"));
}

#[test]
fn test_mount_overlay_mount_point() {
    let m = Mount::Overlay {
        mount_point: PathBuf::from("/overlay"),
        layers: vec![],
    };
    assert_eq!(m.mount_point(), Path::new("/overlay"));
}

// ── Mount ──────────────────────────────────────────────

fn entry(mount: Mount) -> Mount {
    mount
}

#[test]
fn test_has_writable_layer_identity_ro() {
    assert!(
        !entry(Mount::Identity {
            mount_point: PathBuf::from("/p"),
            mode: Some(AccessMode::ReadOnly),
            host: PathBuf::from("/p"),
        })
        .has_writable_layer()
    );
}

#[test]
fn test_has_writable_layer_identity_rw() {
    assert!(
        entry(Mount::Identity {
            mount_point: PathBuf::from("/p"),
            mode: Some(AccessMode::ReadWrite),
            host: PathBuf::from("/p"),
        })
        .has_writable_layer()
    );
}

#[test]
fn test_has_writable_layer_identity_default_rw() {
    assert!(
        entry(Mount::Identity {
            mount_point: PathBuf::from("/p"),
            mode: None,
            host: PathBuf::from("/p"),
        })
        .has_writable_layer()
    );
}

#[test]
fn test_has_writable_layer_bind_ro() {
    assert!(
        !entry(Mount::Bind {
            mount_point: PathBuf::from("/p"),
            host: PathBuf::from("/h"),
            mode: Some(AccessMode::ReadOnly),
        })
        .has_writable_layer()
    );
}

#[test]
fn test_has_writable_layer_bind_rw() {
    assert!(
        entry(Mount::Bind {
            mount_point: PathBuf::from("/p"),
            host: PathBuf::from("/h"),
            mode: Some(AccessMode::ReadWrite),
        })
        .has_writable_layer()
    );
}

#[test]
fn test_has_writable_layer_overlay_only_lower() {
    assert!(
        !entry(Mount::Overlay {
            mount_point: PathBuf::from("/p"),
            layers: vec![OverlayLayer::Lower {
                path: PathBuf::from("/lo")
            }],
        })
        .has_writable_layer()
    );
}

#[test]
fn test_has_writable_layer_overlay_with_upper() {
    assert!(
        entry(Mount::Overlay {
            mount_point: PathBuf::from("/p"),
            layers: vec![
                OverlayLayer::Lower {
                    path: PathBuf::from("/lo")
                },
                OverlayLayer::Upper {
                    path: PathBuf::from("/up"),
                },
            ],
        })
        .has_writable_layer()
    );
}

// ── MountStack ──────────────────────────────────────────────

#[test]
fn test_mount_stack_push_last_appends() {
    let mut stack = MountStack::new();
    assert!(stack.is_empty());
    assert_eq!(stack.len(), 0);

    stack.push_last(Mount::Identity {
        mount_point: PathBuf::from("/a"),
        mode: Some(AccessMode::ReadOnly),
        host: PathBuf::from("/a"),
    });
    assert_eq!(stack.len(), 1);
    assert!(!stack.is_empty());

    stack.push_last(Mount::Identity {
        mount_point: PathBuf::from("/b"),
        mode: Some(AccessMode::ReadWrite),
        host: PathBuf::from("/b"),
    });
    assert_eq!(stack.len(), 2);
}

#[test]
fn test_mount_stack_push_last_populates_ancestors() {
    let mut stack = MountStack::new();
    stack.push_last(Mount::Identity {
        mount_point: PathBuf::from("/a/b/c"),
        mode: Some(AccessMode::ReadOnly),
        host: PathBuf::from("/a/b/c"),
    });

    assert!(stack.ancestors.contains(Path::new("/a/b")));
    assert!(stack.ancestors.contains(Path::new("/a")));
    // Root and the mount point itself are not ancestors
    assert!(!stack.ancestors.contains(Path::new("/")));
    assert!(!stack.ancestors.contains(Path::new("/a/b/c")));
}

#[test]
fn test_mount_stack_push_last_shadows_earlier() {
    let mut stack = MountStack::new();
    stack.push_last(Mount::Identity {
        mount_point: PathBuf::from("/mnt"),
        mode: Some(AccessMode::ReadOnly),
        host: PathBuf::from("/mnt"),
    });
    stack.push_last(Mount::Identity {
        mount_point: PathBuf::from("/mnt"),
        mode: Some(AccessMode::ReadWrite),
        host: PathBuf::from("/mnt"),
    });

    // Both mounts are present; find_mount (reverse search) returns
    // the newest (last pushed) mount.
    assert_eq!(stack.len(), 2);
    let mounts: Vec<_> = stack.iter().collect();
    assert!(matches!(
        mounts[0].origin(),
        Some(Mount::Identity {
            mode: Some(AccessMode::ReadOnly),
            ..
        })
    ));
    assert!(matches!(
        mounts[1].origin(),
        Some(Mount::Identity {
            mode: Some(AccessMode::ReadWrite),
            ..
        })
    ));
}

#[test]
fn test_mount_stack_remove_last_removes_newest() {
    let mut stack = MountStack::new();
    stack.push_last(Mount::Identity {
        mount_point: PathBuf::from("/mnt"),
        mode: Some(AccessMode::ReadOnly),
        host: PathBuf::from("/mnt"),
    });
    stack.push_last(Mount::Identity {
        mount_point: PathBuf::from("/mnt"),
        mode: Some(AccessMode::ReadWrite),
        host: PathBuf::from("/mnt"),
    });

    let removed = stack.remove_last(Path::new("/mnt"));
    assert!(removed.is_some());
    assert!(matches!(
        removed.as_ref().unwrap().origin(),
        Some(Mount::Identity {
            mode: Some(AccessMode::ReadWrite),
            ..
        })
    ));

    // The older ReadOnly mount remains
    assert_eq!(stack.len(), 1);
    let remaining: Vec<_> = stack.iter().collect();
    assert!(matches!(
        remaining[0].origin(),
        Some(Mount::Identity {
            mode: Some(AccessMode::ReadOnly),
            ..
        })
    ));
}

#[test]
fn test_mount_stack_remove_last_nonexistent() {
    let mut stack = MountStack::new();
    stack.push_last(Mount::Identity {
        mount_point: PathBuf::from("/a"),
        mode: Some(AccessMode::ReadOnly),
        host: PathBuf::from("/a"),
    });

    let removed = stack.remove_last(Path::new("/b"));
    assert!(removed.is_none());
    assert_eq!(stack.len(), 1);
}

#[test]
fn test_mount_stack_remove_last_on_empty() {
    let mut stack = MountStack::new();
    assert!(stack.remove_last(Path::new("/anything")).is_none());
}

#[test]
fn test_mount_stack_remove_last_rebuilds_ancestors() {
    let mut stack = MountStack::new();
    stack.push_last(Mount::Identity {
        mount_point: PathBuf::from("/a/b/c"),
        mode: Some(AccessMode::ReadOnly),
        host: PathBuf::from("/a/b/c"),
    });

    // Ancestors exist after push
    assert!(stack.ancestors.contains(Path::new("/a/b")));
    assert!(stack.ancestors.contains(Path::new("/a")));

    // Remove and verify ancestors are gone
    stack.remove_last(Path::new("/a/b/c"));
    assert!(!stack.ancestors.contains(Path::new("/a/b")));
    assert!(!stack.ancestors.contains(Path::new("/a")));
}

#[test]
fn test_mount_stack_iter_empty() {
    let stack = MountStack::new();
    assert_eq!(stack.iter().count(), 0);
}

#[test]
fn test_mount_stack_iter_contains_all() {
    let mut stack = MountStack::new();
    stack.push_last(Mount::Identity {
        mount_point: PathBuf::from("/x"),
        mode: Some(AccessMode::ReadOnly),
        host: PathBuf::from("/x"),
    });
    stack.push_last(Mount::Bind {
        mount_point: PathBuf::from("/y"),
        host: PathBuf::from("/host/y"),
        mode: Some(AccessMode::ReadWrite),
    });

    let pts: Vec<_> = stack
        .iter()
        .map(|e| e.mount_point().to_path_buf())
        .collect();
    assert_eq!(pts, vec![PathBuf::from("/x"), PathBuf::from("/y")]);
}

#[test]
fn test_mount_stack_default_is_empty() {
    let stack: MountStack = Default::default();
    assert!(stack.is_empty());
}

// ── FindMount ──────────────────────────────────────────────

fn vfs_with(mounts: Vec<Mount>) -> VFS {
    let stats = Shared::new(ProgramStats::default());
    let mut vfs = VFS::new(stats);
    for m in mounts {
        vfs.mount_stack.push_last(m);
    }
    vfs
}

#[test]
fn test_find_mount_no_mounts() {
    let vfs = vfs_with(vec![]);
    assert!(vfs.find_mount(Path::new("/")).is_none());
}

#[test]
fn test_find_mount_exact_match() {
    let vfs = vfs_with(vec![entry(Mount::Identity {
        mount_point: PathBuf::from("/mnt"),
        mode: Some(AccessMode::ReadOnly),
        host: PathBuf::from("/mnt"),
    })]);
    let entry = vfs.find_mount(Path::new("/mnt")).unwrap();
    assert_eq!(entry.mount_point(), Path::new("/mnt"));
}

#[test]
fn test_find_mount_subpath_match() {
    let vfs = vfs_with(vec![entry(Mount::Identity {
        mount_point: PathBuf::from("/mnt"),
        mode: Some(AccessMode::ReadOnly),
        host: PathBuf::from("/mnt"),
    })]);
    let entry = vfs.find_mount(Path::new("/mnt/file")).unwrap();
    assert_eq!(entry.mount_point(), Path::new("/mnt"));
}

#[test]
fn test_find_mount_no_match() {
    let vfs = vfs_with(vec![entry(Mount::Identity {
        mount_point: PathBuf::from("/mnt"),
        mode: Some(AccessMode::ReadOnly),
        host: PathBuf::from("/mnt"),
    })]);
    assert!(vfs.find_mount(Path::new("/other")).is_none());
}

#[test]
fn test_find_mount_prefix_mismatch() {
    // /tmp/a should NOT match /tmp/alice
    let vfs = vfs_with(vec![entry(Mount::Identity {
        mount_point: PathBuf::from("/tmp/a"),
        mode: Some(AccessMode::ReadOnly),
        host: PathBuf::from("/tmp/a"),
    })]);
    assert!(vfs.find_mount(Path::new("/tmp/alice")).is_none());
}

#[test]
fn test_find_mount_root_mount() {
    let vfs = vfs_with(vec![entry(Mount::Identity {
        mount_point: PathBuf::from("/"),
        mode: Some(AccessMode::ReadOnly),
        host: PathBuf::from("/"),
    })]);
    let entry = vfs.find_mount(Path::new("/anything")).unwrap();
    assert_eq!(entry.mount_point(), Path::new("/"));
}

#[test]
fn test_find_mount_newest_wins_same_mount_point() {
    let vfs = vfs_with(vec![
        entry(Mount::Bind {
            mount_point: PathBuf::from("/mnt"),
            host: PathBuf::from("/old"),
            mode: Some(AccessMode::ReadOnly),
        }),
        entry(Mount::Bind {
            mount_point: PathBuf::from("/mnt"),
            host: PathBuf::from("/new"),
            mode: Some(AccessMode::ReadWrite),
        }),
    ]);
    let entry = vfs.find_mount(Path::new("/mnt/file")).unwrap();
    match entry.origin() {
        Some(Mount::Bind { host, .. }) => assert_eq!(host.as_path(), Path::new("/new")),
        _ => panic!("Expected Bind mount"),
    }
}

#[test]
fn test_find_mount_shallow_shadows_deep_when_pushed_later() {
    // /work pushed first, then / pushed second -> / shadows /work
    let vfs = vfs_with(vec![
        entry(Mount::Bind {
            mount_point: PathBuf::from("/work"),
            host: PathBuf::from("/host/work"),
            mode: Some(AccessMode::ReadWrite),
        }),
        entry(Mount::Bind {
            mount_point: PathBuf::from("/"),
            host: PathBuf::from("/alpine"),
            mode: Some(AccessMode::ReadOnly),
        }),
    ]);
    let entry = vfs.find_mount(Path::new("/work/file")).unwrap();
    assert_eq!(entry.mount_point(), Path::new("/"));
}

#[test]
fn test_find_mount_later_deep_unshadows() {
    // / first, then /work -> /work wins for /work/file, / wins for /etc
    let vfs = vfs_with(vec![
        entry(Mount::Bind {
            mount_point: PathBuf::from("/"),
            host: PathBuf::from("/alpine"),
            mode: Some(AccessMode::ReadOnly),
        }),
        entry(Mount::Bind {
            mount_point: PathBuf::from("/work"),
            host: PathBuf::from("/host/work"),
            mode: Some(AccessMode::ReadWrite),
        }),
    ]);
    let e1 = vfs.find_mount(Path::new("/work/file")).unwrap();
    assert_eq!(e1.mount_point(), Path::new("/work"));
    let e2 = vfs.find_mount(Path::new("/etc/passwd")).unwrap();
    assert_eq!(e2.mount_point(), Path::new("/"));
}

// ── Misc VFS helpers ────────────────────────────────────────

#[test]
fn test_is_path_mount_point() {
    let vfs = vfs_with(vec![entry(Mount::Identity {
        mount_point: PathBuf::from("/mnt"),
        mode: Some(AccessMode::ReadOnly),
        host: PathBuf::from("/mnt"),
    })]);
    assert!(vfs.is_path_mount_point(Path::new("/mnt")));
    assert!(!vfs.is_path_mount_point(Path::new("/other")));
}

#[test]
fn test_is_virtualized() {
    let vfs = vfs_with(vec![entry(Mount::Identity {
        mount_point: PathBuf::from("/mnt"),
        mode: Some(AccessMode::ReadOnly),
        host: PathBuf::from("/mnt"),
    })]);
    assert!(vfs.is_virtualized(Path::new("/mnt/file")));
    assert!(!vfs.is_virtualized(Path::new("/other")));
}

#[test]
fn test_is_read_only() {
    let vfs_ro = vfs_with(vec![entry(Mount::Identity {
        mount_point: PathBuf::from("/p"),
        mode: Some(AccessMode::ReadOnly),
        host: PathBuf::from("/p"),
    })]);
    assert!(
        vfs_ro
            .is_read_only(Path::new("/p"), Path::new("/"))
            .unwrap()
    );

    let vfs_rw = vfs_with(vec![entry(Mount::Identity {
        mount_point: PathBuf::from("/p"),
        mode: Some(AccessMode::ReadWrite),
        host: PathBuf::from("/p"),
    })]);
    assert!(
        !vfs_rw
            .is_read_only(Path::new("/p"), Path::new("/"))
            .unwrap()
    );

    // Test relative path normalized against cwd
    assert!(
        vfs_ro
            .is_read_only(Path::new("file.txt"), Path::new("/p"))
            .unwrap()
    );
}

#[test]
fn test_is_read_only_no_mount() {
    let vfs = vfs_with(vec![]);
    assert!(!vfs.is_read_only(Path::new("/p"), Path::new("/")).unwrap());
}

#[test]
fn test_is_read_only_overlay_lower_only() {
    let vfs = vfs_with(vec![entry(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![OverlayLayer::Lower {
            path: PathBuf::from("/tmp/lower"),
        }],
    })]);
    // Overlay with only Lower layers (no Upper layer) is read-only
    assert!(
        vfs.is_read_only(Path::new("/work/file.txt"), Path::new("/"))
            .unwrap()
    );
}

#[test]
fn test_is_ancestor_of_mount_no_mounts() {
    let vfs = vfs_with(vec![]);
    assert!(!vfs.is_ancestor_of_mount(Path::new("/")));
    assert!(!vfs.is_ancestor_of_mount(Path::new("/foo")));
}

#[test]
fn test_is_ancestor_of_mount_with_mounts() {
    let vfs = vfs_with(vec![entry(Mount::Identity {
        mount_point: PathBuf::from("/mnt/point"),
        mode: Some(AccessMode::ReadOnly),
        host: PathBuf::from("/mnt/point"),
    })]);
    // Root is a virtual ancestor when mounts exist
    assert!(vfs.is_ancestor_of_mount(Path::new("/")));
    // /mnt is an ancestor of /mnt/point
    assert!(vfs.is_ancestor_of_mount(Path::new("/mnt")));
    // /mnt/point itself is NOT an ancestor (it's the mount point)
    assert!(!vfs.is_ancestor_of_mount(Path::new("/mnt/point")));
    // /other is not related
    assert!(!vfs.is_ancestor_of_mount(Path::new("/other")));
}

#[test]
fn test_has_writable_mount_below() {
    let vfs = vfs_with(vec![
        entry(Mount::Identity {
            mount_point: PathBuf::from("/mnt"),
            mode: Some(AccessMode::ReadOnly),
            host: PathBuf::from("/mnt"),
        }),
        entry(Mount::Identity {
            mount_point: PathBuf::from("/mnt/rw"),
            mode: Some(AccessMode::ReadWrite),
            host: PathBuf::from("/mnt/rw"),
        }),
    ]);
    assert!(vfs.has_writable_mount_below(Path::new("/")));
    assert!(vfs.has_writable_mount_below(Path::new("/mnt")));
    assert!(!vfs.has_writable_mount_below(Path::new("/other")));
}

#[test]
fn test_has_writable_mount_below_no_mounts() {
    let vfs = vfs_with(vec![]);
    assert!(!vfs.has_writable_mount_below(Path::new("/")));
}

#[test]
fn test_shadowed_mounts_ignored_in_ancestors_and_writability() {
    let vfs = vfs_with(vec![
        entry(Mount::Identity {
            mount_point: PathBuf::from("/shad/deep/rw"),
            mode: Some(AccessMode::ReadWrite),
            host: PathBuf::from("/shad/deep/rw"),
        }),
        entry(Mount::Identity {
            mount_point: PathBuf::from("/shad"),
            mode: Some(AccessMode::ReadOnly),
            host: PathBuf::from("/shad"),
        }),
    ]);
    assert!(
        !vfs.is_ancestor_of_mount(Path::new("/shad/deep")),
        "shadowed older mount must not contribute virtual ancestors"
    );
    assert!(
        !vfs.has_writable_mount_below(Path::new("/shad")),
        "shadowed older writable mount must not report writable below"
    );
    assert_eq!(vfs.mount_stack.active_filesystems().count(), 1);
}

#[test]
fn test_empty_filesystem_mount_root_rejects_writes_with_erofs() {
    let mut vfs = VFS::default();
    vfs.mount_stack
        .push_last(Box::new(EmptyFilesystem::new("/empty")) as Box<dyn Filesystem>);

    let root_res = vfs
        .resolve(
            Path::new("/empty"),
            Intent::Read,
            Links::Stop,
            Path::new("/"),
        )
        .unwrap();
    assert!(root_res.is_virtual());
    assert!(root_res.suppress_syscall);
    assert!(root_res.host_path().is_none());

    assert_eq!(
        vfs.resolve(
            Path::new("/empty"),
            Intent::Mkdir,
            Links::Stop,
            Path::new("/")
        )
        .unwrap_err()
        .raw_os_error(),
        Some(libc::EEXIST)
    );
    for intent in [Intent::DeleteFile, Intent::DeleteDir] {
        assert_eq!(
            vfs.resolve(Path::new("/empty"), intent, Links::Stop, Path::new("/"))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EBUSY),
            "{intent:?} on EmptyFilesystem root must fail EBUSY"
        );
    }
    for intent in [Intent::Write, Intent::Create, Intent::CheckWrite] {
        let err = vfs
            .resolve(Path::new("/empty"), intent, Links::Stop, Path::new("/"))
            .unwrap_err();
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::ReadOnlyFilesystem,
            "{intent:?} on EmptyFilesystem root must fail EROFS"
        );
    }

    // Missing subpath: ENOENT on Read, EROFS on writes.
    assert_eq!(
        vfs.resolve(
            Path::new("/empty/missing"),
            Intent::Read,
            Links::Stop,
            Path::new("/")
        )
        .unwrap_err()
        .kind(),
        std::io::ErrorKind::NotFound
    );
    assert_eq!(
        vfs.resolve(
            Path::new("/empty/missing"),
            Intent::Create,
            Links::Stop,
            Path::new("/")
        )
        .unwrap_err()
        .kind(),
        std::io::ErrorKind::ReadOnlyFilesystem
    );

    // Mount::Empty spec round-trip & metadata.
    let parsed: Mount = "/empty:empty".parse().unwrap();
    assert_eq!(
        parsed,
        Mount::Empty {
            mount_point: PathBuf::from("/empty")
        }
    );
    assert_eq!(parsed.to_string(), "/empty:empty");
    assert!(!parsed.has_writable_layer());
    assert!(parsed.try_unmap_host_path(Path::new("/empty")).is_none());

    let fs = vfs.find_mount(Path::new("/empty")).unwrap();
    assert_eq!(fs.origin(), Some(&parsed));
    assert_eq!(fs.to_os_string(), std::ffi::OsStr::new("/empty:empty"));

    // Virtual ancestor inside /empty when a child mount is pushed below it.
    let tmp = tempfile::tempdir().unwrap();
    let child_host = tmp.path().join("child");
    std::fs::create_dir_all(&child_host).unwrap();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/empty/a/child"),
            host: child_host,
            mode: Some(AccessMode::ReadWrite),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    let anc = vfs
        .resolve(
            Path::new("/empty/a"),
            Intent::Read,
            Links::Stop,
            Path::new("/"),
        )
        .unwrap();
    assert!(anc.is_virtual());
    assert!(anc.suppress_syscall);
    assert_eq!(
        vfs.resolve(
            Path::new("/empty/a"),
            Intent::DeleteDir,
            Links::Stop,
            Path::new("/")
        )
        .unwrap_err()
        .raw_os_error(),
        Some(libc::EBUSY)
    );
    assert_eq!(
        vfs.resolve(
            Path::new("/empty/a"),
            Intent::Mkdir,
            Links::Stop,
            Path::new("/")
        )
        .unwrap_err()
        .kind(),
        std::io::ErrorKind::ReadOnlyFilesystem
    );
}

#[test]
fn test_virtual_ancestor_mkdir_gated_on_parent_mount_and_unmounted_no_escape() -> std::io::Result<()>
{
    let tmp = tempfile::tempdir()?;
    let rw_parent = tmp.path().join("rw_parent");
    let ro_child = tmp.path().join("ro_child");
    let ro_parent = tmp.path().join("ro_parent");
    let rw_child = tmp.path().join("rw_child");
    let unm_child = tmp.path().join("unm_parent/child");
    std::fs::create_dir_all(&rw_parent)?;
    std::fs::create_dir_all(&ro_child)?;
    std::fs::create_dir_all(&ro_parent)?;
    std::fs::create_dir_all(&rw_child)?;
    std::fs::create_dir_all(&unm_child)?;

    let mut vfs = VFS::default();
    // 1. RW parent + RO child: mkdir on virtual ancestor /rw_p/anc must succeed.
    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: PathBuf::from("/rw_p"),
        host: rw_parent.clone(),
        mode: Some(AccessMode::ReadWrite),
    });
    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: PathBuf::from("/rw_p/anc/child"),
        host: ro_child,
        mode: Some(AccessMode::ReadOnly),
    });
    let res = vfs.resolve(
        Path::new("/rw_p/anc"),
        Intent::Mkdir,
        Links::Stop,
        Path::new("/"),
    )?;
    assert_eq!(res.host_path().unwrap(), rw_parent.join("anc"));

    // 2. RO parent + RW child: mkdir on virtual ancestor /ro_p/anc must fail EROFS.
    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: PathBuf::from("/ro_p"),
        host: ro_parent,
        mode: Some(AccessMode::ReadOnly),
    });
    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: PathBuf::from("/ro_p/anc/child"),
        host: rw_child,
        mode: Some(AccessMode::ReadWrite),
    });
    let err = vfs
        .resolve(
            Path::new("/ro_p/anc"),
            Intent::Mkdir,
            Links::Stop,
            Path::new("/"),
        )
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ReadOnlyFilesystem);

    // 3. Unmounted virtual ancestor (/unm/child only): Write -> EROFS, Mkdir -> EEXIST, Delete ->
    //    EBUSY (never strips suffix to host parent!).
    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: PathBuf::from("/unm/child"),
        host: unm_child,
        mode: Some(AccessMode::ReadWrite),
    });
    assert_eq!(
        vfs.resolve(
            Path::new("/unm"),
            Intent::Write,
            Links::Stop,
            Path::new("/")
        )
        .unwrap_err()
        .raw_os_error(),
        Some(libc::EROFS)
    );
    assert_eq!(
        vfs.resolve(
            Path::new("/unm"),
            Intent::Mkdir,
            Links::Stop,
            Path::new("/")
        )
        .unwrap_err()
        .raw_os_error(),
        Some(libc::EEXIST)
    );
    assert_eq!(
        vfs.resolve(
            Path::new("/unm"),
            Intent::DeleteDir,
            Links::Stop,
            Path::new("/")
        )
        .unwrap_err()
        .raw_os_error(),
        Some(libc::EBUSY)
    );
    Ok(())
}

// ── FromStr / Display round-trip tests ───────────────────────

fn rt(s: &str) {
    let m: Mount = s.parse().unwrap();
    let out = m.to_string();
    assert_eq!(
        s, out,
        "Round-trip failed\n  input:  {}\n  output: {}",
        s, out
    );
}

fn rt_fail(s: &str) {
    assert!(
        s.parse::<Mount>().is_err(),
        "Expected parse error for: {}",
        s
    );
}

// ── Identity round-trip ──

#[test]
fn rt_identity_default() {
    rt("/path");
}

#[test]
fn rt_identity_ro() {
    rt("/path:ro");
}

#[test]
fn rt_identity_rw() {
    rt("/path:rw");
}

// ── Bind round-trip ──

#[test]
fn rt_bind_default() {
    rt("/guest:/host");
}

#[test]
fn rt_bind_ro() {
    rt("/guest:/host:ro");
}

#[test]
fn rt_bind_rw() {
    rt("/guest:/host:rw");
}

// ── Overlay round-trip ──

#[test]
fn rt_overlay_single_lower() {
    rt("/mnt:/lower:lo");
}

#[test]
fn rt_overlay_multi_lower() {
    rt("/mnt:/lo1:lo,/lo2:lo,/lo3:lo");
}

#[test]
fn rt_overlay_lower_upper() {
    rt("/mnt:/lower:lo,/upper:up");
}

#[test]
fn rt_overlay_multi_lower_single_upper() {
    rt("/mnt:/lo1:lo,/lo2:lo,/lo3:lo,/up:up");
}

#[test]
fn rt_overlay_nested_capture_zones() {
    rt("/mnt:/lo1:up,/lo2:lo,/up2:up");
}

#[test]
fn rt_overlay_consecutive_upper() {
    rt("/mnt:/lo:lo,/up1:up,/up2:up");
}

// ── Percent-encoding round-trip ──

#[test]
fn rt_percent_colon_in_path() {
    rt("/path%3Awithcolon:ro");
}

#[test]
fn rt_percent_colon_in_bind_host() {
    rt("/guest:/host%3Apath:ro");
}

#[test]
fn rt_percent_colon_in_overlay_layer() {
    rt("/mnt:/lower%3Apath:lo");
}

#[test]
fn rt_percent_pct_encode() {
    rt("/path%25withpercent:ro");
}

#[test]
fn rt_percent_mixed() {
    rt("/path%3A%25:ro");
}

// ── Bind ambiguity tests ──

#[test]
fn rt_bind_host_named_ro() {
    rt("/guest:/ro");
}

#[test]
fn rt_bind_host_named_rw() {
    rt("/guest:./rw");
}

#[test]
fn rt_bind_host_named_ro_path_prefix() {
    rt("/guest:/foo/ro");
}

// ── Parse error tests ──

#[test]
fn err_empty_input() {
    rt_fail("");
}

#[test]
fn err_too_many_colons() {
    rt_fail("/a:/b:/c:/d");
}

#[test]
fn err_wk_removed() {
    rt_fail("/mnt:/lower:lo,/upper:up:/work:wk");
    rt_fail("/mnt:/lower:lo:/work:wk");
}

#[test]
fn err_invalid_percent_encoding() {
    // %GG is not valid hex — the raw chars are preserved
    let m: Mount = "/path%GG:ro".parse().unwrap();
    assert_eq!(m.to_string(), "/path%25GG:ro");
}

// ── Overlay structural tests ──

#[test]
fn overlay_parse_commas_in_path() {
    // Comma in path is encoded as part of the reassembled segment
    let m: Mount = "/mnt:/a,b:lo".parse().unwrap();
    let out = m.to_string();
    assert_eq!(out, "/mnt:/a,b:lo");
    if let Mount::Overlay { layers, .. } = &m {
        assert_eq!(layers.len(), 1);
        assert_eq!(layers[0].path(), Path::new("/a,b"));
    } else {
        panic!("not an overlay");
    }
}

#[test]
fn overlay_multi_layer_order_preserved() {
    let m: Mount = "/mnt:/a:lo,/b:lo,/c:up".parse().unwrap();
    if let Mount::Overlay { layers, .. } = &m {
        assert_eq!(layers.len(), 3);
        assert_eq!(layers[0].path(), Path::new("/a"));
        assert_eq!(layers[0].kind(), OverlayLayerKind::Lower);
        assert_eq!(layers[1].path(), Path::new("/b"));
        assert_eq!(layers[1].kind(), OverlayLayerKind::Lower);
        assert_eq!(layers[2].path(), Path::new("/c"));
        assert_eq!(layers[2].kind(), OverlayLayerKind::Upper);
    } else {
        panic!("not an overlay");
    }
}

// ── Percent-encoding decode tests ──

#[test]
fn pct_decode_basic() {
    let m: Mount = "/path%3Afoo:ro".parse().unwrap();
    if let Mount::Identity { mount_point, .. } = &m {
        assert_eq!(mount_point.as_os_str(), "/path:foo");
    } else {
        panic!("not identity");
    }
}

#[test]
fn pct_decode_sequential() {
    let m: Mount = "/path%3A%3Afoo:ro".parse().unwrap();
    if let Mount::Identity { mount_point, .. } = &m {
        assert_eq!(mount_point.as_os_str(), "/path::foo");
    } else {
        panic!("not identity");
    }
}

#[test]
fn pct_decode_pct_encoded() {
    let m: Mount = "/path%2525foo:ro".parse().unwrap();
    if let Mount::Identity { mount_point, .. } = &m {
        assert_eq!(mount_point.as_os_str(), "/path%25foo");
    } else {
        panic!("not identity");
    }
}

#[test]
fn test_is_path_mount_point_active_vs_shadowed() {
    let mut vfs = VFS::default();

    vfs.add_mount(
        PathBuf::from("/work"),
        PathBuf::from("/tmp/work1"),
        AccessMode::ReadOnly,
    );

    assert!(vfs.is_path_mount_point(Path::new("/work")));
    assert!(!vfs.is_path_mount_point(Path::new("/work/file.txt")));

    // Push a shadowing overlay mount at /work
    vfs.add_mount(
        PathBuf::from("/work"),
        PathBuf::from("/tmp/work2"),
        AccessMode::ReadWrite,
    );

    // /work remains an active mount point
    assert!(vfs.is_path_mount_point(Path::new("/work")));
    assert!(!vfs.is_path_mount_point(Path::new("/work/file.txt")));
}

// ── AnchoredPath & TOCTOU Validation Tests ───────────────────

#[test]
fn test_anchored_path_open_and_validate_success() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("host_dir");
    std::fs::create_dir_all(&dir)?;

    let mut ap = AnchoredPath::new(&dir);
    assert!(ap.anchor().is_none());
    assert!(ap.validate_anchor().is_ok());

    ap.open_anchor(Path::new("/"))?;
    assert!(ap.anchor().is_some());
    assert!(ap.validate_anchor().is_ok());

    Ok(())
}

#[test]
fn test_anchored_path_toctou_detection_on_swap() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let host_dir = tmp.path().join("target");
    std::fs::create_dir_all(&host_dir)?;

    let mut ap = AnchoredPath::new(&host_dir);
    ap.open_anchor(Path::new("/"))?;
    assert!(ap.validate_anchor().is_ok());

    // Simulate TOCTOU attack: remove host_dir and recreate it (new inode)
    std::fs::remove_dir(&host_dir)?;
    std::fs::create_dir_all(&host_dir)?;

    // validate_anchor must detect inode mismatch and return PermissionDenied
    let err = ap.validate_anchor().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("TOCTOU violation"));

    Ok(())
}

#[test]
fn test_anchored_path_file_mount_anchor_validation() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let host_file = tmp.path().join("file.txt");
    std::fs::write(&host_file, "initial")?;

    let mut ap = AnchoredPath::new(&host_file);
    ap.open_anchor(Path::new("/"))?;
    assert!(ap.anchor().is_some());
    assert!(ap.validate_anchor().is_ok());

    // Simulate host file replacement
    std::fs::remove_file(&host_file)?;
    std::fs::write(&host_file, "replaced")?;

    let err = ap.validate_anchor().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("TOCTOU violation"));

    Ok(())
}

#[test]
fn test_absent_mount_parsing_and_filesystem_semantics() -> io::Result<()> {
    // Round-trip parsing and metadata.
    let secret: Mount = "/secret:absent".parse().unwrap();
    assert_eq!(
        secret,
        Mount::Absent {
            mount_point: PathBuf::from("/secret"),
        }
    );
    assert_eq!(secret.to_string(), "/secret:absent");
    assert!(!secret.has_writable_layer());
    assert!(secret.try_unmap_host_path(Path::new("/secret")).is_none());

    let root_absent: Mount = "/:absent".parse().unwrap();
    assert_eq!(
        root_absent,
        Mount::Absent {
            mount_point: PathBuf::from("/"),
        }
    );
    assert_eq!(root_absent.to_string(), "/:absent");

    // `/:absent` alone: global ENOENT, exact root create -> EROFS, sub-path create -> ENOENT.
    let mut vfs = VFS::default();
    vfs.push_mount(root_absent.clone(), Path::new("/"), false)?;
    let fs_root = vfs.find_mount(Path::new("/")).unwrap();
    assert!(!fs_root.is_present());
    assert_eq!(fs_root.mode(), AccessMode::ReadOnly);
    assert_eq!(fs_root.origin(), Some(&root_absent));
    assert!(!vfs.is_path_mount_point(Path::new("/")));
    assert!(!vfs.is_ancestor_of_mount(Path::new("/")));

    for path in ["/", "/anything", "/a/b"] {
        let err = vfs
            .resolve(Path::new(path), Intent::Read, Links::Stop, Path::new("/"))
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOENT), "read {path}");
    }
    assert_eq!(
        vfs.resolve(Path::new("/"), Intent::Mkdir, Links::Stop, Path::new("/"))
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EROFS)
    );
    assert_eq!(
        vfs.resolve(
            Path::new("/foo"),
            Intent::Create,
            Links::Stop,
            Path::new("/")
        )
        .unwrap_err()
        .raw_os_error(),
        Some(libc::ENOENT)
    );

    // Push a present mount `/app` above `/:absent`: `/` activates as RO virtual ancestor.
    let tmp = tempfile::tempdir()?;
    let app_dir = tmp.path().join("app");
    std::fs::create_dir_all(&app_dir)?;
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/app"),
            host: app_dir,
            mode: Some(AccessMode::ReadOnly),
        },
        Path::new("/"),
        false,
    )?;
    assert!(vfs.is_ancestor_of_mount(Path::new("/")));
    assert!(
        vfs.resolve(Path::new("/"), Intent::Read, Links::Stop, Path::new("/"))?
            .virtual_entry()
            .is_some_and(|v| v.is_dir())
    );
    assert_eq!(
        vfs.resolve(Path::new("/"), Intent::Mkdir, Links::Stop, Path::new("/"))
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EEXIST)
    );
    assert_eq!(
        vfs.resolve(
            Path::new("/"),
            Intent::DeleteDir,
            Links::Stop,
            Path::new("/")
        )
        .unwrap_err()
        .raw_os_error(),
        Some(libc::EBUSY)
    );
    assert_eq!(
        vfs.resolve(
            Path::new("/foo"),
            Intent::Create,
            Links::Stop,
            Path::new("/")
        )
        .unwrap_err()
        .raw_os_error(),
        Some(libc::EROFS)
    );
    assert_eq!(
        vfs.resolve(
            Path::new("/foo/bar"),
            Intent::Create,
            Links::Stop,
            Path::new("/")
        )
        .unwrap_err()
        .raw_os_error(),
        Some(libc::ENOENT)
    );

    Ok(())
}

#[test]
fn test_shadow_mount_parsing_prepare_and_lifecycle() -> io::Result<()> {
    // Round-trip parsing and metadata.
    let s_def: Mount = "/g:/h:shadow".parse().unwrap();
    assert_eq!(
        s_def,
        Mount::Shadow {
            mount_point: PathBuf::from("/g"),
            host: PathBuf::from("/h"),
            mode: None,
        }
    );
    assert_eq!(s_def.to_string(), "/g:/h:shadow");
    assert!(s_def.has_writable_layer());
    assert_eq!(
        s_def.try_unmap_host_path(Path::new("/h/a")),
        Some(PathBuf::from("/g/a"))
    );

    let s_rw: Mount = "/g:/h:rw,shadow".parse().unwrap();
    assert_eq!(
        s_rw,
        Mount::Shadow {
            mount_point: PathBuf::from("/g"),
            host: PathBuf::from("/h"),
            mode: Some(AccessMode::ReadWrite),
        }
    );
    assert_eq!(s_rw.to_string(), "/g:/h:rw,shadow");
    assert!(s_rw.has_writable_layer());

    let s_ro: Mount = "/g:/h:ro,shadow".parse().unwrap();
    assert_eq!(
        s_ro,
        Mount::Shadow {
            mount_point: PathBuf::from("/g"),
            host: PathBuf::from("/h"),
            mode: Some(AccessMode::ReadOnly),
        }
    );
    assert_eq!(s_ro.to_string(), "/g:/h:ro,shadow");
    assert!(!s_ro.has_writable_layer());

    // prepare() rejects `/` as guest mount point or host target.
    let tmp = tempfile::tempdir()?;
    let mut vfs = VFS::default();
    let err = vfs
        .push_mount(
            Mount::Shadow {
                mount_point: PathBuf::from("/"),
                host: tmp.path().join("slot"),
                mode: None,
            },
            Path::new("/"),
            false,
        )
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    let err = vfs
        .push_mount(
            Mount::Shadow {
                mount_point: PathBuf::from("/slot"),
                host: PathBuf::from("/"),
                mode: None,
            },
            Path::new("/"),
            false,
        )
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // prepare() fails when parent dir is missing and mkdir == false; succeeds when mkdir == true.
    let nested_slot = tmp.path().join("missing_parent/slot");
    assert!(
        vfs.push_mount(
            Mount::Shadow {
                mount_point: PathBuf::from("/nested"),
                host: nested_slot.clone(),
                mode: None,
            },
            Path::new("/"),
            false,
        )
        .is_err()
    );
    vfs.push_mount(
        Mount::Shadow {
            mount_point: PathBuf::from("/nested"),
            host: nested_slot.clone(),
            mode: None,
        },
        Path::new("/"),
        true,
    )?;
    assert!(nested_slot.parent().unwrap().is_dir());
    assert!(!nested_slot.exists());

    // Presence, dynamic presence, root-unlink, and ResolutionCache coherency.
    let fs = vfs.find_mount(Path::new("/nested")).unwrap();
    assert!(!fs.is_present());
    assert!(fs.has_dynamic_presence());
    assert!(fs.allows_root_unlink());
    assert!(!vfs.is_path_mount_point(Path::new("/nested")));
    assert!(!vfs.is_protected_mount_point(Path::new("/nested")));
    assert_eq!(
        vfs.resolve(
            Path::new("/nested"),
            Intent::Read,
            Links::Stop,
            Path::new("/")
        )
        .unwrap_err()
        .raw_os_error(),
        Some(libc::ENOENT)
    );
    assert_eq!(
        vfs.resolve(
            Path::new("/nested"),
            Intent::Create,
            Links::Stop,
            Path::new("/")
        )?
        .host_path(),
        Some(nested_slot.as_path())
    );

    // Materialize on disk: cache must immediately reflect present.
    std::fs::write(&nested_slot, b"hi")?;
    assert!(vfs.find_mount(Path::new("/nested")).unwrap().is_present());
    assert!(vfs.is_path_mount_point(Path::new("/nested")));
    assert!(!vfs.is_protected_mount_point(Path::new("/nested")));
    assert_eq!(
        vfs.resolve(
            Path::new("/nested"),
            Intent::Read,
            Links::Stop,
            Path::new("/")
        )?
        .host_path(),
        Some(nested_slot.as_path())
    );

    // Remove on disk: cache must immediately reflect absent again.
    std::fs::remove_file(&nested_slot)?;
    assert!(!vfs.find_mount(Path::new("/nested")).unwrap().is_present());
    assert!(!vfs.is_path_mount_point(Path::new("/nested")));
    assert_eq!(
        vfs.resolve(
            Path::new("/nested"),
            Intent::Read,
            Links::Stop,
            Path::new("/")
        )
        .unwrap_err()
        .raw_os_error(),
        Some(libc::ENOENT)
    );

    Ok(())
}

#[test]
fn test_overlay_absent_layer_parsing_and_validation() -> io::Result<()> {
    // Round-trip parsing: below :up, above :up, multiple masks.
    let spec_below = "/home:/real:lo,.ssh:absent,/up:up";
    let m_below: Mount = spec_below.parse().unwrap();
    assert_eq!(
        m_below,
        Mount::Overlay {
            mount_point: PathBuf::from("/home"),
            layers: vec![
                OverlayLayer::Lower {
                    path: PathBuf::from("/real"),
                },
                OverlayLayer::Absent {
                    path: PathBuf::from(".ssh"),
                },
                OverlayLayer::Upper {
                    path: PathBuf::from("/up"),
                },
            ],
        }
    );
    assert_eq!(m_below.to_string(), spec_below);

    let spec_above = "/home:/real:lo,/up:up,.ssh:absent";
    let m_above: Mount = spec_above.parse().unwrap();
    assert_eq!(m_above.to_string(), spec_above);

    let spec_multi = "/home:/real:lo,.ssh:absent,sub/key:absent,/up:up";
    let m_multi: Mount = spec_multi.parse().unwrap();
    assert_eq!(m_multi.to_string(), spec_multi);

    // Kind, Display, AccessMode conversion, and try_unmap_host_path skipping.
    let absent_layer = OverlayLayer::Absent {
        path: PathBuf::from(".ssh"),
    };
    assert_eq!(absent_layer.kind(), OverlayLayerKind::Absent);
    assert_eq!(OverlayLayerKind::Absent.to_string(), "absent");
    assert_eq!(
        AccessMode::from(OverlayLayerKind::Absent),
        AccessMode::ReadOnly
    );
    assert!(
        m_below
            .try_unmap_host_path(Path::new(".ssh/id_rsa"))
            .is_none()
    );

    // prepare() rejects invalid relative :absent paths.
    let tmp = tempfile::tempdir()?;
    let lo = tmp.path().join("lo");
    let up = tmp.path().join("up");
    std::fs::create_dir_all(&lo)?;
    std::fs::create_dir_all(&up)?;
    for bad in ["", ".", "/abs", "../escape", "a/../b"] {
        let mut vfs = VFS::default();
        let err = vfs
            .push_mount(
                Mount::Overlay {
                    mount_point: PathBuf::from("/ovl"),
                    layers: vec![
                        OverlayLayer::Lower { path: lo.clone() },
                        OverlayLayer::Absent {
                            path: PathBuf::from(bad),
                        },
                        OverlayLayer::Upper { path: up.clone() },
                    ],
                },
                Path::new("/"),
                false,
            )
            .unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidInput,
            "expected InvalidInput for bad :absent path {bad:?}, got {err}"
        );
    }

    // prepare() normalizes `./.ssh` cleanly, and freeze/thaw preserves Absent layer kind.
    let mut vfs = VFS::default();
    vfs.push_mount(
        Mount::Overlay {
            mount_point: PathBuf::from("/ovl"),
            layers: vec![
                OverlayLayer::Lower { path: lo },
                OverlayLayer::Absent {
                    path: PathBuf::from("./.ssh"),
                },
                OverlayLayer::Upper { path: up },
            ],
        },
        Path::new("/"),
        false,
    )?;
    vfs.freeze_mount(Path::new("/ovl"))?;
    vfs.thaw_mount(Path::new("/ovl"))?;
    let ovl = vfs
        .find_mount(Path::new("/ovl"))
        .unwrap()
        .as_any()
        .downcast_ref::<super::super::filesystem::OverlayFilesystem>()
        .unwrap();
    assert_eq!(ovl.layers[1].kind(), OverlayLayerKind::Absent);
    assert_eq!(ovl.layers[1].path(), Path::new(".ssh"));
    assert_eq!(ovl.layers[2].kind(), OverlayLayerKind::Upper);

    Ok(())
}

#[test]
fn test_mount_parse_rootfs() {
    use std::ffi::OsStr;

    assert_eq!(
        Mount::parse_rootfs(OsStr::new("/alpine")).unwrap(),
        Mount::Bind {
            mount_point: PathBuf::from("/"),
            host: PathBuf::from("/alpine"),
            mode: None,
        }
    );
    assert_eq!(
        Mount::parse_rootfs(OsStr::new("/alpine:ro")).unwrap(),
        Mount::Bind {
            mount_point: PathBuf::from("/"),
            host: PathBuf::from("/alpine"),
            mode: Some(AccessMode::ReadOnly),
        }
    );
    assert_eq!(
        Mount::parse_rootfs(OsStr::new("/alpine:rw")).unwrap(),
        Mount::Bind {
            mount_point: PathBuf::from("/"),
            host: PathBuf::from("/alpine"),
            mode: Some(AccessMode::ReadWrite),
        }
    );
    assert_eq!(
        Mount::parse_rootfs(OsStr::new("rel/alpine")).unwrap(),
        Mount::Bind {
            mount_point: PathBuf::from("/"),
            host: PathBuf::from("rel/alpine"),
            mode: None,
        }
    );
    assert_eq!(
        Mount::parse_rootfs(OsStr::new("/lo:lo,/up:up")).unwrap(),
        Mount::Overlay {
            mount_point: PathBuf::from("/"),
            layers: vec![
                OverlayLayer::Lower {
                    path: PathBuf::from("/lo"),
                },
                OverlayLayer::Upper {
                    path: PathBuf::from("/up"),
                },
            ],
        }
    );
    assert!(Mount::parse_rootfs(OsStr::new("/lo:lo,/up:up:/wk:wk")).is_err());

    // Invalid / rejected specs.
    for bad in ["", "ro", "rw", "empty", "absent", "/dir:shadow", "/:/dir"] {
        assert!(
            Mount::parse_rootfs(OsStr::new(bad)).is_err(),
            "expected parse_rootfs({bad:?}) to fail"
        );
    }
}

#[test]
fn test_mount_scratch_parse_display_prepare_and_drop() {
    use std::ffi::OsStr;

    let parsed: Mount = "/tmp:scratch".parse().unwrap();
    assert_eq!(
        parsed,
        Mount::Scratch {
            mount_point: PathBuf::from("/tmp"),
        }
    );
    assert_eq!(parsed.to_string(), "/tmp:scratch");
    assert!(parsed.has_writable_layer());
    assert!(parsed.try_unmap_host_path(Path::new("/tmp")).is_none());

    for bad in ["/tmp:scratch:ro", "/tmp:scratch:rw", "/tmp:/host:scratch"] {
        assert!(
            bad.parse::<Mount>().is_err(),
            "expected {bad:?} to be rejected"
        );
    }
    assert!(Mount::parse_rootfs(OsStr::new("scratch")).is_err());

    // Push into VFS, confirm ephemeral mirage-scratch-* host dir is created and writable.
    let mut vfs = VFS::default();
    vfs.push_mount(parsed, Path::new("/"), false).unwrap();
    let root_res = vfs
        .resolve(Path::new("/tmp"), Intent::Read, Links::Stop, Path::new("/"))
        .unwrap();
    let host_dir = root_res.host_path().unwrap().to_path_buf();
    assert!(host_dir.is_dir());
    assert!(
        host_dir
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("mirage-scratch-"),
        "unexpected scratch host dir: {}",
        host_dir.display()
    );
    let create_res = vfs
        .resolve(
            Path::new("/tmp/note.txt"),
            Intent::Create,
            Links::Stop,
            Path::new("/"),
        )
        .unwrap();
    std::fs::write(create_res.host_path().unwrap(), b"ok").unwrap();

    // Freeze / thaw toggles mode cleanly.
    vfs.freeze_mount(Path::new("/tmp")).unwrap();
    assert_eq!(
        vfs.resolve(
            Path::new("/tmp/ro_blocked"),
            Intent::Create,
            Links::Stop,
            Path::new("/"),
        )
        .unwrap_err()
        .kind(),
        std::io::ErrorKind::ReadOnlyFilesystem
    );
    vfs.thaw_mount(Path::new("/tmp")).unwrap();
    assert!(
        vfs.resolve(
            Path::new("/tmp/rw_again"),
            Intent::Create,
            Links::Stop,
            Path::new("/"),
        )
        .is_ok()
    );

    // Cloning VFS shares ownership of the backing TempDir; dropping all cleans it up.
    let vfs_clone = vfs.clone();
    drop(vfs);
    assert!(host_dir.is_dir(), "clone must keep scratch dir alive");
    drop(vfs_clone);
    assert!(!host_dir.exists(), "last drop must delete scratch dir");
}

#[test]
fn test_clone_at_all_backends_and_fstype_override() {
    let tmp = tempfile::tempdir().unwrap();
    let dir_a = tmp.path().join("a");
    let dir_b = tmp.path().join("b");
    let shadow_dir = tmp.path().join("shadow");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    let host_cwd = tmp.path();

    let mut vfs = VFS::default();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/bind"),
            host: dir_a.clone(),
            mode: Some(AccessMode::ReadOnly),
        },
        host_cwd,
        false,
    )
    .unwrap();
    let cloned_bind = vfs
        .find_mount(Path::new("/bind"))
        .unwrap()
        .clone_at(PathBuf::from("/bind2"));
    assert_eq!(cloned_bind.mount_point(), Path::new("/bind2"));
    assert_eq!(cloned_bind.mode(), AccessMode::ReadOnly);

    // Identity at /sys and /dev clones to BindFilesystem with fstype override.
    let sys_fs = VFS::make_special_host_mount(
        PathBuf::from("/sys"),
        "/sys",
        "sysfs",
        AccessMode::ReadOnly,
        host_cwd,
    )
    .unwrap();
    let sys_cloned = sys_fs.clone_at(PathBuf::from("/altsys"));
    assert_eq!(sys_cloned.mount_point(), Path::new("/altsys"));
    assert_eq!(sys_cloned.fstype_override(), Some("sysfs"));
    let sys_same = sys_fs.clone_at(PathBuf::from("/sys"));
    assert_eq!(sys_same.mount_point(), Path::new("/sys"));

    let dev_fs = VFS::make_special_host_mount(
        PathBuf::from("/dev"),
        "/dev",
        "devtmpfs",
        AccessMode::ReadWrite,
        host_cwd,
    )
    .unwrap();
    let dev_cloned = dev_fs.clone_at(PathBuf::from("/altdev"));
    assert_eq!(dev_cloned.fstype_override(), Some("devtmpfs"));

    let pts_fs = VFS::make_special_host_mount(
        PathBuf::from("/dev/pts"),
        "/dev/pts",
        "devpts",
        AccessMode::ReadWrite,
        host_cwd,
    )
    .unwrap();
    let pts_cloned = pts_fs.clone_at(PathBuf::from("/altpts"));
    assert_eq!(pts_cloned.fstype_override(), Some("devpts"));

    // Scratch / ramfs keeps override and shared TempDir backing.
    let ram_fs = VFS::make_tmpfs_mount(
        PathBuf::from("/ram"),
        Some("ramfs"),
        Some(0o755),
        false,
        host_cwd,
    )
    .unwrap();
    let ram_cloned = ram_fs.clone_at(PathBuf::from("/ram2"));
    assert_eq!(ram_cloned.mount_point(), Path::new("/ram2"));
    assert_eq!(ram_cloned.fstype_override(), Some("ramfs"));

    // Proc, Overlay, Shadow, Empty, Absent clone_at re-anchor mount_point.
    let proc_fs = VFS::make_proc_mount(PathBuf::from("/proc"), None);
    assert_eq!(
        proc_fs.clone_at(PathBuf::from("/altproc")).mount_point(),
        Path::new("/altproc")
    );

    let ovl_fs = VFS::make_overlay_mount(
        PathBuf::from("/ovl"),
        vec![
            OverlayLayer::Lower { path: dir_a },
            OverlayLayer::Upper { path: dir_b },
        ],
        false,
        host_cwd,
    )
    .unwrap();
    assert_eq!(
        ovl_fs.clone_at(PathBuf::from("/ovl2")).mount_point(),
        Path::new("/ovl2")
    );

    vfs.push_mount(
        Mount::Shadow {
            mount_point: PathBuf::from("/sh"),
            host: shadow_dir,
            mode: Some(AccessMode::ReadWrite),
        },
        host_cwd,
        false,
    )
    .unwrap();
    assert_eq!(
        vfs.find_mount(Path::new("/sh"))
            .unwrap()
            .clone_at(PathBuf::from("/sh2"))
            .mount_point(),
        Path::new("/sh2")
    );

    vfs.push_mount(
        Mount::Empty {
            mount_point: PathBuf::from("/emp"),
        },
        host_cwd,
        false,
    )
    .unwrap();
    assert_eq!(
        vfs.find_mount(Path::new("/emp"))
            .unwrap()
            .clone_at(PathBuf::from("/emp2"))
            .mount_point(),
        Path::new("/emp2")
    );

    vfs.push_mount(
        Mount::Absent {
            mount_point: PathBuf::from("/abs"),
        },
        host_cwd,
        false,
    )
    .unwrap();
    assert_eq!(
        vfs.find_mount(Path::new("/abs"))
            .unwrap()
            .clone_at(PathBuf::from("/abs2"))
            .mount_point(),
        Path::new("/abs2")
    );

    // Verify ProcFilesystem renders fstype_override entries accurately.
    vfs.push_prepared_mount(ram_cloned);
    vfs.push_prepared_mount(sys_cloned);
    vfs.push_prepared_mount(dev_cloned);
    vfs.push_prepared_mount(pts_fs);
    vfs.push_prepared_mount(pts_cloned);
    vfs.push_prepared_mount(proc_fs);
    let mounts = String::from_utf8(
        vfs.resolve_virtual_open_content(
            Path::new("/proc/self/mounts"),
            &crate::tracer::vfs::VirtualOpenContext::default(),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(mounts.contains(" /ram2 ramfs "), "{mounts}");
    assert!(mounts.contains(" /altsys sysfs "), "{mounts}");
    assert!(mounts.contains(" /altdev devtmpfs "), "{mounts}");
    assert!(mounts.contains(" /dev/pts devpts "), "{mounts}");
    assert!(mounts.contains(" /altpts devpts "), "{mounts}");
}

#[test]
fn test_fstype_magic_and_statfs_f_type_all_backends() {
    use crate::tracer::vfs::{
        CGROUP2_SUPER_MAGIC, DEVPTS_SUPER_MAGIC, OVERLAYFS_SUPER_MAGIC, PROC_SUPER_MAGIC,
        RAMFS_MAGIC, SYSFS_MAGIC, TMPFS_MAGIC, fstype_magic,
    };

    assert_eq!(fstype_magic("proc"), Some(PROC_SUPER_MAGIC));
    assert_eq!(fstype_magic("tmpfs"), Some(TMPFS_MAGIC));
    assert_eq!(fstype_magic("devtmpfs"), Some(TMPFS_MAGIC));
    assert_eq!(fstype_magic("ramfs"), Some(RAMFS_MAGIC));
    assert_eq!(fstype_magic("sysfs"), Some(SYSFS_MAGIC));
    assert_eq!(fstype_magic("devpts"), Some(DEVPTS_SUPER_MAGIC));
    assert_eq!(fstype_magic("overlay"), Some(OVERLAYFS_SUPER_MAGIC));
    assert_eq!(fstype_magic("cgroup2"), Some(CGROUP2_SUPER_MAGIC));
    assert_eq!(fstype_magic("ext4"), None);

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("d");
    let lower = tmp.path().join("lo");
    let upper = tmp.path().join("up");
    for d in [&dir, &lower, &upper] {
        std::fs::create_dir_all(d).unwrap();
    }
    let cwd = tmp.path();

    let mut vfs = VFS::default();
    let proc_fs = Mount::Proc {
        mount_point: PathBuf::from("/proc"),
    }
    .into_filesystem();
    assert_eq!(proc_fs.statfs_f_type(), Some(PROC_SUPER_MAGIC));

    let scratch_fs = Mount::Scratch {
        mount_point: PathBuf::from("/scratch"),
    }
    .into_filesystem();
    assert_eq!(scratch_fs.statfs_f_type(), Some(TMPFS_MAGIC));

    let empty_fs = Mount::Empty {
        mount_point: PathBuf::from("/empty"),
    }
    .into_filesystem();
    assert_eq!(empty_fs.statfs_f_type(), Some(TMPFS_MAGIC));

    let absent_fs = Mount::Absent {
        mount_point: PathBuf::from("/absent"),
    }
    .into_filesystem();
    assert_eq!(absent_fs.statfs_f_type(), None);

    let mut ovl_fs = Mount::Overlay {
        mount_point: PathBuf::from("/ovl"),
        layers: vec![
            OverlayLayer::Lower { path: lower },
            OverlayLayer::Upper { path: upper },
        ],
    }
    .into_filesystem();
    ovl_fs.prepare(cwd, false).unwrap();
    assert_eq!(ovl_fs.statfs_f_type(), Some(OVERLAYFS_SUPER_MAGIC));

    let mut bind_fs = Mount::Bind {
        mount_point: PathBuf::from("/bind"),
        host: dir.clone(),
        mode: Some(AccessMode::ReadWrite),
    }
    .into_filesystem();
    bind_fs.prepare(cwd, false).unwrap();
    assert_eq!(bind_fs.statfs_f_type(), None);

    let mut shadow_fs = Mount::Shadow {
        mount_point: PathBuf::from("/shadow"),
        host: dir.join("missing"),
        mode: Some(AccessMode::ReadWrite),
    }
    .into_filesystem();
    shadow_fs.prepare(cwd, false).unwrap();
    assert_eq!(shadow_fs.statfs_f_type(), None);

    let id_sys = Mount::Identity {
        mount_point: PathBuf::from("/sys"),
        host: PathBuf::from("/sys"),
        mode: Some(AccessMode::ReadOnly),
    }
    .into_filesystem();
    assert_eq!(id_sys.statfs_f_type(), Some(SYSFS_MAGIC));
    let id_dev = Mount::Identity {
        mount_point: PathBuf::from("/dev"),
        host: PathBuf::from("/dev"),
        mode: None,
    }
    .into_filesystem();
    assert_eq!(id_dev.statfs_f_type(), Some(TMPFS_MAGIC));
    let id_pts = Mount::Identity {
        mount_point: PathBuf::from("/dev/pts"),
        host: PathBuf::from("/dev/pts"),
        mode: None,
    }
    .into_filesystem();
    assert_eq!(id_pts.statfs_f_type(), Some(DEVPTS_SUPER_MAGIC));
    let id_proc = Mount::Identity {
        mount_point: PathBuf::from("/proc"),
        host: PathBuf::from("/proc"),
        mode: None,
    }
    .into_filesystem();
    assert_eq!(id_proc.statfs_f_type(), Some(PROC_SUPER_MAGIC));
    let id_other = Mount::Identity {
        mount_point: dir.clone(),
        host: dir.clone(),
        mode: None,
    }
    .into_filesystem();
    assert_eq!(id_other.statfs_f_type(), None);

    let ram_fs =
        VFS::make_tmpfs_mount(PathBuf::from("/ram"), Some("ramfs"), None, false, cwd).unwrap();
    assert_eq!(ram_fs.statfs_f_type(), Some(RAMFS_MAGIC));
    let cg2_fs = crate::tracer::vfs::filesystem::BindFilesystem::with_resolved(
        PathBuf::from("/cg2"),
        crate::tracer::vfs::AnchoredPath::new(dir),
        AccessMode::ReadWrite,
        Some("cgroup2"),
        None,
    );
    assert_eq!(cg2_fs.statfs_f_type(), Some(CGROUP2_SUPER_MAGIC));

    vfs.push_prepared_mount(ovl_fs);
    vfs.push_prepared_mount(proc_fs);
    vfs.push_prepared_mount(Box::new(cg2_fs));
    assert_eq!(
        vfs.statfs_f_type("/ovl/sub", "/"),
        Some(OVERLAYFS_SUPER_MAGIC)
    );
    assert_eq!(
        vfs.statfs_f_type("sub", "/ovl"),
        Some(OVERLAYFS_SUPER_MAGIC)
    );
    assert_eq!(vfs.synthetic_statfs_f_type("/ovl", "/"), TMPFS_MAGIC);
    assert_eq!(
        vfs.synthetic_statfs_f_type("mounts", "/proc"),
        PROC_SUPER_MAGIC
    );
    assert_eq!(
        vfs.synthetic_statfs_f_type("/cg2/sub", "/"),
        CGROUP2_SUPER_MAGIC
    );
}

#[test]
fn test_mount_stack_subtree_helpers_and_sole_root() {
    let tmp = tempfile::tempdir().unwrap();
    let d1 = tmp.path().join("d1");
    let d2 = tmp.path().join("d2");
    let d3 = tmp.path().join("d3");
    for d in [&d1, &d2, &d3] {
        std::fs::create_dir_all(d).unwrap();
    }
    let host_cwd = tmp.path();

    let mut vfs = VFS::default();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/"),
            host: d1.clone(),
            mode: Some(AccessMode::ReadWrite),
        },
        host_cwd,
        false,
    )
    .unwrap();
    assert!(vfs.mount_stack.is_sole_root_mount(Path::new("/")));
    assert!(!vfs.mount_stack.is_sole_root_mount(Path::new("/mnt")));

    // Overmounting `/` makes it no longer sole root.
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/"),
            host: d2.clone(),
            mode: Some(AccessMode::ReadWrite),
        },
        host_cwd,
        false,
    )
    .unwrap();
    assert!(!vfs.mount_stack.is_sole_root_mount(Path::new("/")));

    // Submount tracking & remove_subtree.
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/mnt"),
            host: d1.clone(),
            mode: Some(AccessMode::ReadWrite),
        },
        host_cwd,
        false,
    )
    .unwrap();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/mnt/sub"),
            host: d2.clone(),
            mode: Some(AccessMode::ReadWrite),
        },
        host_cwd,
        false,
    )
    .unwrap();
    assert!(vfs.mount_stack.has_submounts(Path::new("/mnt")));
    assert!(!vfs.mount_stack.has_submounts(Path::new("/mnt/sub")));
    let subs = vfs.mount_stack.active_submounts(Path::new("/mnt"));
    assert_eq!(subs.len(), 1);
    assert_eq!(subs[0].0, PathBuf::from("sub"));

    // Shadowed mount cannot be removed by remove_subtree.
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/mnt"),
            host: d3,
            mode: Some(AccessMode::ReadWrite),
        },
        host_cwd,
        false,
    )
    .unwrap();
    assert!(
        vfs.mount_stack
            .remove_subtree(Path::new("/mnt/sub"))
            .is_none()
    );

    let removed = vfs.mount_stack.remove_subtree(Path::new("/mnt")).unwrap();
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].mount_point(), Path::new("/mnt"));
}

#[test]
fn test_mount_cgroup2_parse_roundtrip_and_reject_mode_suffix() {
    let m: Mount = "/sys/fs/cgroup:cgroup2".parse().unwrap();
    assert_eq!(
        m,
        Mount::Cgroup2 {
            mount_point: PathBuf::from("/sys/fs/cgroup")
        }
    );
    assert_eq!(m.to_os_string(), "/sys/fs/cgroup:cgroup2");
    assert!(m.has_writable_layer());
    assert!(m.try_unmap_host_path(Path::new("/anything")).is_none());
    assert!(
        "invalid:/sys/fs/cgroup:cgroup2:ro"
            .parse::<Mount>()
            .is_err()
    );
    assert!("/sys/fs/cgroup:cgroup2:ro".parse::<Mount>().is_err());
}

#[test]
fn test_vfs_mount_id_for_matches_mountinfo_numbering() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    let sub = tmp.path().join("sub");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&sub).unwrap();
    let host_cwd = tmp.path();

    // Without root mount: visible mounts start at 2 (synthetic root is 1).
    let mut vfs_no_root = VFS::default();
    assert_eq!(
        vfs_no_root.mount_id_for(Path::new("/unmounted"), host_cwd),
        None
    );
    vfs_no_root
        .push_mount(
            Mount::Absent {
                mount_point: PathBuf::from("/hidden"),
            },
            host_cwd,
            false,
        )
        .unwrap();
    vfs_no_root
        .push_mount(
            Mount::Proc {
                mount_point: PathBuf::from("/proc"),
            },
            host_cwd,
            false,
        )
        .unwrap();
    vfs_no_root
        .push_mount(
            Mount::Bind {
                mount_point: PathBuf::from("/sub"),
                host: sub.clone(),
                mode: Some(AccessMode::ReadWrite),
            },
            host_cwd,
            false,
        )
        .unwrap();
    assert_eq!(
        vfs_no_root.mount_id_for(Path::new("/hidden"), host_cwd),
        None
    );
    assert_eq!(
        vfs_no_root.mount_id_for(Path::new("/proc"), host_cwd),
        Some(2)
    );
    assert_eq!(
        vfs_no_root.mount_id_for(Path::new("/sub/file"), host_cwd),
        Some(3)
    );

    // With root mount: visible mounts start at 1.
    let mut vfs = VFS::default();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/"),
            host: root,
            mode: Some(AccessMode::ReadWrite),
        },
        host_cwd,
        false,
    )
    .unwrap();
    vfs.push_mount(
        Mount::Cgroup2 {
            mount_point: PathBuf::from("/sys/fs/cgroup"),
        },
        host_cwd,
        false,
    )
    .unwrap();
    assert_eq!(vfs.mount_id_for(Path::new("/etc/hosts"), host_cwd), Some(1));
    assert_eq!(
        vfs.mount_id_for(Path::new("/sys/fs/cgroup/init.scope"), host_cwd),
        Some(2)
    );
}

#[test]
fn test_overlay_scratch_layer_parse_display_and_ephemeral_lifecycle() {
    use std::{ffi::OsStr, fs, str::FromStr};

    let m = Mount::from_str("/work:/lo:lo,:scratch").unwrap();
    assert_eq!(
        m,
        Mount::Overlay {
            mount_point: PathBuf::from("/work"),
            layers: vec![
                OverlayLayer::Lower {
                    path: PathBuf::from("/lo"),
                },
                OverlayLayer::Scratch,
            ],
        }
    );
    assert_eq!(m.to_string(), "/work:/lo:lo,:scratch");
    assert!(m.has_writable_layer());
    assert_eq!(OverlayLayer::Scratch.path(), Path::new(""));
    assert_eq!(OverlayLayer::Scratch.kind(), OverlayLayerKind::Upper);
    assert_eq!(
        m.try_unmap_host_path(Path::new("/lo/sub")),
        Some(PathBuf::from("/work/sub"))
    );
    assert_eq!(m.try_unmap_host_path(Path::new("/unrelated/file")), None);

    let rootfs = Mount::parse_rootfs(OsStr::new("/lo:lo,:scratch")).unwrap();
    assert_eq!(
        rootfs,
        Mount::Overlay {
            mount_point: PathBuf::from("/"),
            layers: vec![
                OverlayLayer::Lower {
                    path: PathBuf::from("/lo"),
                },
                OverlayLayer::Scratch,
            ],
        }
    );

    assert!(Mount::from_str("/work:/lo:lo,/foo:scratch").is_err());

    let tmp = tempfile::tempdir().unwrap();
    let lo = tmp.path().join("lo");
    fs::create_dir_all(&lo).unwrap();
    fs::write(lo.join("orig.txt"), b"lower").unwrap();

    let mut vfs = VFS::default();
    let host_cwd = tmp.path();
    vfs.push_mount(
        Mount::Overlay {
            mount_point: PathBuf::from("/work"),
            layers: vec![
                OverlayLayer::Lower { path: lo.clone() },
                OverlayLayer::Scratch,
            ],
        },
        host_cwd,
        false,
    )
    .unwrap();

    let created = vfs
        .resolve(
            Path::new("/work/new.txt"),
            Intent::Create,
            Links::Follow,
            Path::new("/"),
        )
        .unwrap();
    let new_host = created.try_into_host_path().unwrap();
    let scratch_root = new_host.parent().unwrap().to_path_buf();
    assert!(
        scratch_root
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("mirage-scratch-")),
        "expected mirage-scratch-* upper dir, got {scratch_root:?}"
    );
    fs::write(&new_host, b"ephemeral").unwrap();

    let orig_cow = vfs
        .resolve(
            Path::new("/work/orig.txt"),
            Intent::Write,
            Links::Follow,
            Path::new("/"),
        )
        .unwrap();
    let orig_host = orig_cow.try_into_host_path().unwrap();
    fs::write(&orig_host, b"upper").unwrap();
    assert_eq!(fs::read(lo.join("orig.txt")).unwrap(), b"lower");
    assert!(!lo.join("new.txt").exists());
    assert!(scratch_root.exists());

    // Sub-path bind clone retains the scratch Arc<TempDir> after original VFS drops.
    let sub_host = scratch_root.join("sub");
    fs::create_dir_all(&sub_host).unwrap();
    let sub_bind = vfs
        .make_overlay_bind_subpath(Path::new("/work/sub"), PathBuf::from("/sub_bind"), host_cwd)
        .unwrap()
        .expect("expected directory sub_bind");

    drop(vfs);
    assert!(
        scratch_root.exists(),
        "sub_bind should keep scratch upper dir alive: {scratch_root:?}"
    );
    drop(sub_bind);
    assert!(
        !scratch_root.exists(),
        "ephemeral scratch upper dir should be deleted once last clone drops: {scratch_root:?}"
    );
}

#[test]
fn test_vfs_clone_for_new_namespace_and_propagation_mountinfo() {
    use crate::tracer::vfs::mount::MountPropagation;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    let sub = tmp.path().join("sub");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&sub).unwrap();

    let mut parent = VFS::default();
    parent
        .push_mount(
            Mount::Bind {
                mount_point: PathBuf::from("/"),
                host: root,
                mode: Some(AccessMode::ReadWrite),
            },
            tmp.path(),
            false,
        )
        .unwrap();
    parent
        .push_mount(
            Mount::Proc {
                mount_point: PathBuf::from("/proc"),
            },
            tmp.path(),
            false,
        )
        .unwrap();

    let mut child = parent.clone_for_new_namespace();
    assert_ne!(parent.mnt_ns_id(), child.mnt_ns_id());

    child
        .push_mount(
            Mount::Bind {
                mount_point: PathBuf::from("/child_only"),
                host: sub,
                mode: Some(AccessMode::ReadWrite),
            },
            tmp.path(),
            false,
        )
        .unwrap();
    assert!(child.is_path_mount_point(Path::new("/child_only")));
    assert!(!parent.is_path_mount_point(Path::new("/child_only")));

    child.set_mount_propagation(Path::new("/"), MountPropagation::Slave, true);
    let mi_slave = String::from_utf8(
        child
            .resolve_virtual_open_content(
                Path::new("/proc/self/mountinfo"),
                &crate::tracer::vfs::filesystem::VirtualOpenContext::default(),
            )
            .unwrap(),
    )
    .unwrap();
    assert!(mi_slave.contains("master:1"), "got:\n{mi_slave}");

    child.set_mount_propagation(Path::new("/"), MountPropagation::Shared, false);
    let mi_shared = String::from_utf8(
        child
            .resolve_virtual_open_content(
                Path::new("/proc/self/mountinfo"),
                &crate::tracer::vfs::filesystem::VirtualOpenContext::default(),
            )
            .unwrap(),
    )
    .unwrap();
    assert!(mi_shared.contains("shared:1"), "got:\n{mi_shared}");

    child.set_mount_propagation(Path::new("/"), MountPropagation::Unbindable, false);
    let mi_unb = String::from_utf8(
        child
            .resolve_virtual_open_content(
                Path::new("/proc/self/mountinfo"),
                &crate::tracer::vfs::filesystem::VirtualOpenContext::default(),
            )
            .unwrap(),
    )
    .unwrap();
    assert!(mi_unb.contains("unbindable"), "got:\n{mi_unb}");

    // Parent propagation remains Private (no optional tag).
    let parent_mi = String::from_utf8(
        parent
            .resolve_virtual_open_content(
                Path::new("/proc/self/mountinfo"),
                &crate::tracer::vfs::filesystem::VirtualOpenContext::default(),
            )
            .unwrap(),
    )
    .unwrap();
    assert!(!parent_mi.contains("master:1"), "got:\n{parent_mi}");
    assert!(!parent_mi.contains("shared:1"), "got:\n{parent_mi}");
    assert!(!parent_mi.contains("unbindable"), "got:\n{parent_mi}");
}
