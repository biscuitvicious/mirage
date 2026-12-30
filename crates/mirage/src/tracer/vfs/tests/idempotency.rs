use std::{
    fs::{self, File},
    io::Write,
    path::PathBuf,
};

use tempfile::TempDir;

use super::super::*;

#[test]
fn test_resolve_write_idempotency() {
    let temp = TempDir::new().unwrap();
    let lower = temp.path().join("lower");
    let upper = temp.path().join("upper");

    fs::create_dir(&lower).unwrap();
    fs::create_dir(&upper).unwrap();

    // Create file in lower
    let mut f = File::create(lower.join("foo")).unwrap();
    f.write_all(b"lower content").unwrap();

    // Create whiteout in upper
    File::create(upper.join(".wh.foo")).unwrap();

    let mut vfs = VFS::default();
    vfs.add_mount(PathBuf::from("/"), lower.clone(), AccessMode::ReadOnly);
    vfs.add_mount(PathBuf::from("/"), upper.clone(), AccessMode::ReadWrite);

    // 1. First Resolve (Resurrection via creating open)
    let res1 = vfs
        .resolve(
            std::path::Path::new("/foo"),
            Intent::Create,
            Links::Follow,
            std::path::Path::new("/"),
        )
        .unwrap();
    vfs.commit(&res1.mutations).unwrap();

    // Create and write content to the resurrected file, then commit post-mutations
    {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(res1.host_path().unwrap())
            .unwrap();
        f.write_all(b"new content").unwrap();
    }
    vfs.commit_post(&res1.post_mutations).unwrap();

    // 2. Second Resolve (Should be idempotent and NOT truncate)
    let res2 = vfs
        .resolve(
            std::path::Path::new("/foo"),
            Intent::Write,
            Links::Follow,
            std::path::Path::new("/"),
        )
        .unwrap();

    assert_eq!(res1.host_path().unwrap(), res2.host_path().unwrap());

    // Verify content is preserved
    let content = fs::read_to_string(res2.host_path().unwrap()).unwrap();
    assert_eq!(content, "new content");
}

#[test]
fn test_cache_invalidation_negative_upper_whiteout_opaque_epoch_zero_push_mount_and_partial_commit()
-> std::io::Result<()> {
    let tmp = TempDir::new()?;
    let lo = tmp.path().join("lo");
    let up = tmp.path().join("up");
    let new_bind = tmp.path().join("new_bind");
    fs::create_dir_all(lo.join("dir"))?;
    fs::create_dir_all(&up)?;
    fs::create_dir_all(&new_bind)?;
    fs::write(lo.join("a.txt"), "lower_a")?;
    fs::write(lo.join("b.txt"), "lower_b")?;
    fs::write(lo.join("dir/c.txt"), "lower_c")?;
    fs::write(lo.join("epoch0.txt"), "epoch_zero")?;
    fs::write(new_bind.join("a.txt"), "bound_a")?;

    // Set mtime & atime of epoch0.txt to Unix epoch 0.0!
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

    let mut vfs = VFS::default();
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/ovl"),
        layers: vec![
            OverlayLayer::Lower { path: lo.clone() },
            OverlayLayer::Upper {
                path: up.clone(),
                work: None,
            },
        ],
    });
    let root = Path::new("/");

    // 1. Negative lookup cached -> external file creation on host -> must be observed!
    let r_neg = vfs.resolve(
        Path::new("/ovl/ghost.txt"),
        Intent::Read,
        Links::Follow,
        root,
    )?;
    assert!(r_neg.file_type.is_none());
    fs::write(up.join("ghost.txt"), "appeared")?;
    let r_pos = vfs.resolve(
        Path::new("/ovl/ghost.txt"),
        Intent::Read,
        Links::Follow,
        root,
    )?;
    assert_eq!(r_pos.host_path().unwrap(), up.join("ghost.txt"));
    assert!(
        r_pos.file_type.is_some_and(|ft| ft.is_file()),
        "negative cache entry went stale after external file creation!"
    );

    // 2. Cached lower read -> external upper file created -> must resolve to upper!
    let r_lo_a = vfs.resolve(Path::new("/ovl/a.txt"), Intent::Read, Links::Follow, root)?;
    assert_eq!(r_lo_a.host_path().unwrap(), lo.join("a.txt"));
    fs::write(up.join("a.txt"), "upper_a")?;
    let r_up_a = vfs.resolve(Path::new("/ovl/a.txt"), Intent::Read, Links::Follow, root)?;
    assert_eq!(
        r_up_a.host_path().unwrap(),
        up.join("a.txt"),
        "cached lower read missed external upper file creation!"
    );

    // 3. Cached lower read -> external upper whiteout created -> must return NotFound!
    let r_lo_b = vfs.resolve(Path::new("/ovl/b.txt"), Intent::Read, Links::Follow, root)?;
    assert_eq!(r_lo_b.host_path().unwrap(), lo.join("b.txt"));
    File::create(up.join(".wh.b.txt"))?;
    let err_b = vfs
        .resolve(Path::new("/ovl/b.txt"), Intent::Read, Links::Follow, root)
        .expect_err("cached lower read missed external whiteout!");
    assert_eq!(err_b.kind(), std::io::ErrorKind::NotFound);

    // 4. Cached lower read -> external opaque dir created in upper -> must return NotFound!
    let r_lo_c = vfs.resolve(
        Path::new("/ovl/dir/c.txt"),
        Intent::Read,
        Links::Follow,
        root,
    )?;
    assert_eq!(r_lo_c.host_path().unwrap(), lo.join("dir/c.txt"));
    fs::create_dir_all(up.join("dir"))?;
    File::create(up.join("dir/.wh..wh..opq"))?;
    let r_after_opq = vfs.resolve(
        Path::new("/ovl/dir/c.txt"),
        Intent::Read,
        Links::Follow,
        root,
    )?;
    assert!(
        r_after_opq.file_type.is_none() && r_after_opq.host_path().unwrap() == up.join("dir/c.txt"),
        "cached lower read missed external opaque dir: got {r_after_opq:?}"
    );

    // 4b. Depth-2 cached lower read where `up/deep_sub` doesn't exist yet ->
    //     creating `up/deep_sub/d.txt` or `up/deep_sub/.wh.d.txt` externally
    //     must invalidate via `up`'s directory stamp!
    fs::create_dir_all(lo.join("deep_sub"))?;
    fs::write(lo.join("deep_sub/d.txt"), "deep_lower")?;
    let r_deep = vfs.resolve(
        Path::new("/ovl/deep_sub/d.txt"),
        Intent::Read,
        Links::Follow,
        root,
    )?;
    assert_eq!(r_deep.host_path().unwrap(), lo.join("deep_sub/d.txt"));
    fs::create_dir_all(up.join("deep_sub"))?;
    fs::write(up.join("deep_sub/d.txt"), "deep_upper")?;
    let r_deep_after = vfs.resolve(
        Path::new("/ovl/deep_sub/d.txt"),
        Intent::Read,
        Links::Follow,
        root,
    )?;
    assert_eq!(
        r_deep_after.host_path().unwrap(),
        up.join("deep_sub/d.txt"),
        "depth-2 cached lower read missed external upper subdir + file creation!"
    );

    // 5. Epoch 0.0 mtime file cached -> deleted externally -> must NOT match (0, 0) sentinel!
    let r_ep = vfs.resolve(
        Path::new("/ovl/epoch0.txt"),
        Intent::Read,
        Links::Follow,
        root,
    )?;
    assert!(r_ep.file_type.is_some_and(|ft| ft.is_file()));
    fs::remove_file(lo.join("epoch0.txt"))?;
    let r_ep_after = vfs.resolve(
        Path::new("/ovl/epoch0.txt"),
        Intent::Read,
        Links::Follow,
        root,
    )?;
    assert!(
        r_ep_after.file_type.is_none(),
        "epoch 0.0 file deletion collided with (0, 0) sentinel!"
    );

    // 6. Partial VFS::commit failure must still invalidate cache!
    let r_partial_before =
        vfs.resolve(Path::new("/ovl/pdir"), Intent::Read, Links::Follow, root)?;
    assert!(r_partial_before.file_type.is_none());
    let partial_err = vfs.commit(&[
        VfsMutation::CreateDir {
            path: up.join("pdir"),
            is_opaque: false,
            source_dir: None,
        },
        VfsMutation::CopyUp {
            from: lo.join("does_not_exist_at_all"),
            to: up.join("pdir/fail"),
            metadata_mode: 0o100644,
            upper_root: Some(up.clone()),
        },
    ]);
    assert!(partial_err.is_err());
    let r_partial_after = vfs.resolve(Path::new("/ovl/pdir"), Intent::Read, Links::Follow, root)?;
    assert!(
        r_partial_after.file_type.is_some_and(|ft| ft.is_dir()),
        "partial commit failure left stale cache!"
    );

    // 7. VFS::push_mount must invalidate cached paths under the new mount!
    let r_before_push = vfs.resolve(Path::new("/ovl/a.txt"), Intent::Read, Links::Follow, root)?;
    assert_eq!(r_before_push.host_path().unwrap(), up.join("a.txt"));
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/ovl"),
            host: new_bind.clone(),
            mode: Some(AccessMode::ReadOnly),
        },
        tmp.path(),
        false,
    )?;
    let r_after_push = vfs.resolve(Path::new("/ovl/a.txt"), Intent::Read, Links::Follow, root)?;
    assert_eq!(
        r_after_push.host_path().unwrap(),
        new_bind.join("a.txt"),
        "push_mount failed to invalidate cached resolution!"
    );

    Ok(())
}
