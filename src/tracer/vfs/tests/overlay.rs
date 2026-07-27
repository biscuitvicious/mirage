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
    vfs.add_mount(
        PathBuf::from("/"),
        jail.path().to_path_buf(),
        MountMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/"),
        delta.path().to_path_buf(),
        MountMode::ReadWrite,
    );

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

    vfs.add_mount(
        PathBuf::from("/work"),
        low.path().to_path_buf(),
        MountMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/work/sub"),
        sub.path().to_path_buf(),
        MountMode::ReadWrite,
    );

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

    vfs.add_mount(
        PathBuf::from("/work"),
        low1.path().to_path_buf(),
        MountMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/work"),
        low2.path().to_path_buf(),
        MountMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/work"),
        up.path().to_path_buf(),
        MountMode::ReadWrite,
    );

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

    vfs.add_mount(
        PathBuf::from("/work"),
        low.path().to_path_buf(),
        MountMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/work"),
        up.path().to_path_buf(),
        MountMode::ReadWrite,
    );
    vfs.add_mount(
        PathBuf::from("/work"),
        wk.path().to_path_buf(),
        MountMode::WorkDir,
    );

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
    vfs.add_mount(
        PathBuf::from("/work"),
        low.path().to_path_buf(),
        MountMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/work"),
        up.path().to_path_buf(),
        MountMode::ReadWrite,
    );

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
    vfs.add_mount(
        PathBuf::from("/work"),
        low.path().to_path_buf(),
        MountMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/work"),
        up.path().to_path_buf(),
        MountMode::ReadWrite,
    );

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

    vfs.add_mount(
        PathBuf::from("/work"),
        low.path().to_path_buf(),
        MountMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/work"),
        up.path().to_path_buf(),
        MountMode::ReadWrite,
    );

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
    vfs.add_mount(
        PathBuf::from("/work"),
        low.path().to_path_buf(),
        MountMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/work"),
        up.path().to_path_buf(),
        MountMode::ReadWrite,
    );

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

    vfs.add_mount(
        PathBuf::from("/work"),
        low.path().to_path_buf(),
        MountMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/work"),
        up.path().to_path_buf(),
        MountMode::ReadWrite,
    );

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

    vfs.add_mount(
        PathBuf::from("/work"),
        low.path().to_path_buf(),
        MountMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/work"),
        up.path().to_path_buf(),
        MountMode::ReadWrite,
    );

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

    vfs.add_mount(
        PathBuf::from("/work"),
        low.path().to_path_buf(),
        MountMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/work"),
        up.path().to_path_buf(),
        MountMode::ReadWrite,
    );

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

    vfs.add_mount(
        PathBuf::from("/work"),
        low.path().to_path_buf(),
        MountMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/work"),
        up.path().to_path_buf(),
        MountMode::ReadWrite,
    );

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
    vfs.add_mount(
        PathBuf::from("/work"),
        lo.path().to_path_buf(),
        MountMode::ReadOnly,
    );

    // Add read-only upper layer that will receive modifications
    vfs.add_mount(
        PathBuf::from("/work"),
        up.path().to_path_buf(),
        MountMode::ReadWrite,
    );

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
fn test_rmdir_virtual_deepest_match() -> io::Result<()> {
    let mut vfs = VFS::default();
    let outer_lower = TempDir::new()?;
    let outer_upper = TempDir::new()?;
    let inner_lower = TempDir::new()?;
    let inner_upper = TempDir::new()?;

    // Lower (read-only) mounts - these contain the original directories
    vfs.add_mount(
        PathBuf::from("/work"),
        outer_lower.path().to_path_buf(),
        MountMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/work/inner"),
        inner_lower.path().to_path_buf(),
        MountMode::ReadOnly,
    );

    // Upper (read-write) mounts - these receive modifications
    vfs.add_mount(
        PathBuf::from("/work"),
        outer_upper.path().to_path_buf(),
        MountMode::ReadWrite,
    );
    vfs.add_mount(
        PathBuf::from("/work/inner"),
        inner_upper.path().to_path_buf(),
        MountMode::ReadWrite,
    );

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
    vfs.add_mount(
        PathBuf::from("/work"),
        lower1.path().to_path_buf(),
        MountMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/work"),
        upper1.path().to_path_buf(),
        MountMode::ReadWrite,
    );

    // Mount at /work/outer/inner (overlay)
    vfs.add_mount(
        PathBuf::from("/work/outer/inner"),
        lower2.path().to_path_buf(),
        MountMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/work/outer/inner"),
        upper2.path().to_path_buf(),
        MountMode::ReadWrite,
    );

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

    vfs.add_mount(
        PathBuf::from("/"),
        lower.path().to_path_buf(),
        MountMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/"),
        upper.path().to_path_buf(),
        MountMode::ReadWrite,
    );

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
    vfs.mount_stack.mounts.push(MountEntry {
        mount: Mount::Overlay {
            mount_point: PathBuf::from("/"),
            layers: Vec::new(),
        },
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

    vfs.add_mount(
        PathBuf::from("/"),
        lower.path().to_path_buf(),
        MountMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/"),
        upper.path().to_path_buf(),
        MountMode::ReadWrite,
    );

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
