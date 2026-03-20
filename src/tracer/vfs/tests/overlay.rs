use super::super::*;
use nix::unistd::Pid;
use std::fs::{self};
use std::io;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

#[test]
fn test_vfs_delta_root() -> io::Result<()> {
    let mut vfs = VFS::new();
    let jail = TempDir::new()?;
    let delta = TempDir::new()?;

    fs::write(jail.path().join("existing.txt"), "jail")?;
    vfs.add_mount(
        jail.path().to_path_buf(),
        PathBuf::from("/"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        delta.path().to_path_buf(),
        PathBuf::from("/"),
        MountMode::ReadWrite,
        None,
    );

    // 1. Read existing from jail
    let res = vfs.resolve(
        Path::new("/existing.txt"),
        FsOp::Read,
        Symlinks::Leave,
        None,
    )?;
    assert_eq!(res.host_path, jail.path().join("existing.txt"));

    // 2. Write (Copy-up) to delta
    let res_w = vfs.resolve(
        Path::new("/existing.txt"),
        FsOp::Write,
        Symlinks::Leave,
        None,
    )?;
    assert_eq!(res_w.host_path, delta.path().join("existing.txt"));
    assert!(delta.path().join("existing.txt").exists());

    // 3. New file in delta
    let res_new = vfs.resolve(Path::new("/new.txt"), FsOp::Write, Symlinks::Leave, None)?;
    assert_eq!(res_new.host_path, delta.path().join("new.txt"));

    Ok(())
}

#[test]
fn test_vfs_nested_ro_rw() -> io::Result<()> {
    let mut vfs = VFS::new();
    let low = TempDir::new()?;
    let sub = TempDir::new()?;

    vfs.add_mount(
        low.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        sub.path().to_path_buf(),
        PathBuf::from("/work/sub"),
        MountMode::ReadWrite,
        None,
    );

    // 1. Read from RO parent
    let res1 = vfs.resolve(
        Path::new("/work/base.txt"),
        FsOp::Read,
        Symlinks::Leave,
        None,
    )?;
    assert_eq!(res1.host_path, low.path().join("base.txt"));

    let res_fail = vfs.resolve(
        Path::new("/work/new.txt"),
        FsOp::Write,
        Symlinks::Leave,
        None,
    );
    assert!(res_fail.is_err()); // Parent is RO

    // 2. Write to RW child
    let res2 = vfs.resolve(
        Path::new("/work/sub/new.txt"),
        FsOp::Write,
        Symlinks::Leave,
        None,
    )?;
    assert_eq!(res2.host_path, sub.path().join("new.txt"));

    Ok(())
}

#[test]
fn test_vfs_multi_lower_overlay() -> io::Result<()> {
    let mut vfs = VFS::new();
    let low1 = TempDir::new()?;
    let low2 = TempDir::new()?;
    let up = TempDir::new()?;

    fs::write(low1.path().join("f1.txt"), "1")?;
    fs::write(low2.path().join("f2.txt"), "2")?;

    vfs.add_mount(
        low1.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        low2.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        up.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadWrite,
        None,
    );

    // Should see both files (low1 has priority if same name, but here distinct)
    let res1 = vfs.resolve(Path::new("/work/f1.txt"), FsOp::Read, Symlinks::Leave, None)?;
    assert_eq!(res1.host_path, low1.path().join("f1.txt"));

    let res2 = vfs.resolve(Path::new("/work/f2.txt"), FsOp::Read, Symlinks::Leave, None)?;
    assert_eq!(res2.host_path, low2.path().join("f2.txt"));

    // Copy up of f2 should go to up
    let res_up = vfs.resolve(
        Path::new("/work/f2.txt"),
        FsOp::Write,
        Symlinks::Leave,
        None,
    )?;
    assert_eq!(res_up.host_path, up.path().join("f2.txt"));

    Ok(())
}

#[test]
fn test_vfs_atomic_copy_up_wk() -> io::Result<()> {
    let mut vfs = VFS::new();
    let low = TempDir::new()?;
    let up = TempDir::new()?;
    let wk = TempDir::new()?;

    fs::write(low.path().join("big.txt"), "data")?;

    vfs.add_mount(
        low.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        up.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadWrite,
        None,
    );
    vfs.add_mount(
        wk.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::WorkDir,
        None,
    );

    let res = vfs.resolve(
        Path::new("/work/big.txt"),
        FsOp::Write,
        Symlinks::Leave,
        None,
    )?;
    assert_eq!(res.host_path, up.path().join("big.txt"));

    Ok(())
}

#[test]
fn test_vfs_scenario_whiteout() -> io::Result<()> {
    let mut vfs = VFS::new();
    let low = TempDir::new()?;
    let up = TempDir::new()?;

    fs::write(low.path().join("dead.txt"), "ghost")?;
    vfs.add_mount(
        low.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        up.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadWrite,
        None,
    );

    // 1. Delete the file
    let res = vfs.resolve(
        Path::new("/work/dead.txt"),
        FsOp::Delete,
        Symlinks::Leave,
        None,
    )?;
    assert!(res.suppress_syscall);
    assert!(up.path().join(".wh.dead.txt").exists());

    // 2. Read should now fail
    let res_read = vfs.resolve(
        Path::new("/work/dead.txt"),
        FsOp::Read,
        Symlinks::Leave,
        None,
    );
    assert!(res_read.is_err());

    // 3. readdir should not show it
    let entries = vfs.readdir(Path::new("/work"))?;
    let names: std::collections::HashSet<_> = entries.into_iter().map(|e| e.name).collect();
    assert!(!names.contains("dead.txt"));
    Ok(())
}

#[test]
fn test_vfs_atomic_copy_up_no_wk() -> io::Result<()> {
    let mut vfs = VFS::new();
    let low = TempDir::new()?;
    let up = TempDir::new()?;

    fs::write(low.path().join("base.txt"), "data")?;
    vfs.add_mount(
        low.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        up.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadWrite,
        None,
    );

    // This should trigger the "sister-file" logic because no 'wk' is mounted
    let res = vfs.resolve(
        Path::new("/work/base.txt"),
        FsOp::Write,
        Symlinks::Leave,
        None,
    )?;
    assert_eq!(res.host_path, up.path().join("base.txt"));
    assert!(up.path().join("base.txt").exists());

    Ok(())
}

#[test]
fn test_vfs_deep_nested_whiteout() -> io::Result<()> {
    let mut vfs = VFS::new();
    let low = TempDir::new()?;
    let up = TempDir::new()?;

    // 1. Create a deep structure in lower
    let deep_path = low.path().join("a/b/c");
    fs::create_dir_all(&deep_path)?;
    fs::write(deep_path.join("file.txt"), "hidden")?;

    vfs.add_mount(
        low.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        up.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadWrite,
        None,
    );

    // 2. Whiteout the middle directory 'b'
    // This simulates: 'rm -rf /work/a/b'
    let res_del = vfs.resolve(Path::new("/work/a/b"), FsOp::Delete, Symlinks::Leave, None)?;
    assert!(res_del.suppress_syscall);
    assert!(up.path().join("a/.wh.b").exists());

    // 3. Resolve the deep file. It should return NotFound because 'b' is whited out.
    let res_file = vfs.resolve(
        Path::new("/work/a/b/c/file.txt"),
        FsOp::Read,
        Symlinks::Leave,
        None,
    );
    assert!(res_file.is_err());
    assert_eq!(res_file.unwrap_err().kind(), io::ErrorKind::NotFound);

    // 4. readdir on 'a' should NOT see 'b'
    let entries = vfs.readdir(Path::new("/work/a"))?;
    let names: std::collections::HashSet<_> = entries.into_iter().map(|e| e.name).collect();
    assert!(!names.contains("b"));

    Ok(())
}

#[test]
fn test_vfs_whiteout_resurrection() -> io::Result<()> {
    let mut vfs = VFS::new();
    let low = TempDir::new()?;
    let up = TempDir::new()?;

    fs::write(low.path().join("ghost.txt"), "I am old")?;
    vfs.add_mount(
        low.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        up.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadWrite,
        None,
    );

    // 1. Delete it
    vfs.resolve(
        Path::new("/work/ghost.txt"),
        FsOp::Delete,
        Symlinks::Leave,
        None,
    )?;
    assert!(up.path().join(".wh.ghost.txt").exists());

    // 2. Resurrection: open for Write
    let res = vfs.resolve(
        Path::new("/work/ghost.txt"),
        FsOp::Write,
        Symlinks::Leave,
        None,
    )?;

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
    let mut vfs = VFS::new();
    let low = TempDir::new()?;
    let up = TempDir::new()?;

    let src_dir = low.path().join("source_dir");
    fs::create_dir(&src_dir)?;
    fs::write(src_dir.join("a.txt"), "A")?;
    fs::write(src_dir.join("b.txt"), "B")?;

    vfs.add_mount(
        low.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        up.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadWrite,
        None,
    );

    // Rename across virtual namespace
    vfs.rename(
        Pid::from_raw(1),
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
    let mut vfs = VFS::new();
    let low = TempDir::new()?;
    let up = TempDir::new()?;

    // 1. Setup: lower/dir/ghost.txt
    let lower_dir = low.path().join("dir");
    fs::create_dir(&lower_dir)?;
    fs::write(lower_dir.join("ghost.txt"), "I should disappear")?;

    vfs.add_mount(
        low.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        up.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadWrite,
        None,
    );

    // 2. Delete 'dir' (creates whiteout)
    vfs.resolve(Path::new("/work/dir"), FsOp::Delete, Symlinks::Leave, None)?;
    assert!(up.path().join(".wh.dir").exists());

    // 3. Recreate 'dir' (should resolve whiteout -> create opaque dir)
    vfs.resolve(Path::new("/work/dir"), FsOp::Mkdir, Symlinks::Leave, None)?;

    // 4. Verify Opaque Marker exists
    assert!(
        up.path().join("dir").join(".wh..wh..opq").exists(),
        "Opaque marker missing!"
    );

    // 5. Verify Content is hidden (Ghosting prevention)
    let entries = vfs.readdir(Path::new("/work/dir"))?;
    let names: std::collections::HashSet<_> = entries.into_iter().map(|e| e.name).collect();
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
    let mut vfs = VFS::new();
    let low = TempDir::new()?;
    let up = TempDir::new()?;

    // Lower: file1, file2
    fs::write(low.path().join("file1"), "1")?;
    fs::write(low.path().join("file2"), "2")?;

    // Upper: .wh..wh..opq, file3
    fs::write(up.path().join(".wh..wh..opq"), "")?;
    fs::write(up.path().join("file3"), "3")?;

    vfs.add_mount(
        low.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        up.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadWrite,
        None,
    );

    let entries = vfs.readdir(Path::new("/work"))?;
    let names: std::collections::HashSet<_> = entries.into_iter().map(|e| e.name).collect();

    assert!(names.contains("file3"));
    assert!(!names.contains("file1"));
    assert!(!names.contains("file2"));
    assert!(names.contains("."));
    assert!(names.contains(".."));

    Ok(())
}

#[test]
fn test_vfs_resolve_resurrection_file_vs_dir() -> io::Result<()> {
    let mut vfs = VFS::new();
    let low = TempDir::new()?;
    let up = TempDir::new()?;
    let pid = Pid::from_raw(1);

    fs::write(low.path().join("file"), "f")?;
    fs::create_dir(low.path().join("dir"))?;

    vfs.add_mount(
        low.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        up.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadWrite,
        None,
    );

    // 1. Whiteout the file, then Mkdir it
    vfs.resolve(
        Path::new("/work/file"),
        FsOp::Delete,
        Symlinks::Leave,
        Some(pid),
    )?;
    assert!(up.path().join(".wh.file").exists());
    vfs.resolve(
        Path::new("/work/file"),
        FsOp::Mkdir,
        Symlinks::Leave,
        Some(pid),
    )?;
    assert!(up.path().join("file").is_dir());
    assert!(up.path().join("file/.wh..wh..opq").exists());
    assert!(!up.path().join(".wh.file").exists());

    // 2. Whiteout the dir, then Write to it
    vfs.resolve(
        Path::new("/work/dir"),
        FsOp::Delete,
        Symlinks::Leave,
        Some(pid),
    )?;
    assert!(up.path().join(".wh.dir").exists());
    vfs.resolve(
        Path::new("/work/dir"),
        FsOp::Write,
        Symlinks::Leave,
        Some(pid),
    )?;
    assert!(up.path().join("dir").is_file());
    assert!(!up.path().join(".wh.dir").exists());

    Ok(())
}

#[test]
fn test_vfs_rmdir_virtual_internal_cleanup() -> io::Result<()> {
    let mut vfs = VFS::new();
    let up = TempDir::new()?;
    let pid = Pid::from_raw(1);

    vfs.add_mount(
        up.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadWrite,
        None,
    );

    let target = up.path().join("dir");
    fs::create_dir(&target)?;
    fs::write(target.join(".wh.some_file"), "")?;
    fs::write(target.join(".mirage_staging.tmp.123"), "")?;

    // Should succeed because it only contains virtual files
    vfs.rmdir_virtual(pid, Path::new("/work/dir"))?;
    assert!(!target.exists());
    assert!(up.path().join(".wh.dir").exists());

    Ok(())
}

#[test]
fn test_rmdir_virtual_deepest_match() -> io::Result<()> {
    let mut vfs = VFS::new();
    let outer_host = TempDir::new()?;
    let inner_host = TempDir::new()?;

    vfs.add_mount(
        outer_host.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadWrite,
        None,
    );
    vfs.add_mount(
        inner_host.path().to_path_buf(),
        PathBuf::from("/work/inner"),
        MountMode::ReadWrite,
        None,
    );

    // Create a directory in the inner mount
    let target_guest = Path::new("/work/inner/target");
    let target_host_inner = inner_host.path().join("target");
    fs::create_dir(&target_host_inner)?;

    // Ensure it doesn't exist in outer mount to be sure we're testing the selection
    let target_host_outer = outer_host.path().join("inner/target");
    assert!(!target_host_outer.exists());

    // rmdir_virtual should use inner mount.
    vfs.rmdir_virtual(Pid::from_raw(123), target_guest)?;

    // Verify it was deleted from inner host
    assert!(!target_host_inner.exists());

    // Verify whiteout was created in inner host's parent (since /work/inner is the mount root)
    // The removed directory is "target", so .wh.target should be created in inner_host.
    assert!(inner_host.path().join(".wh.target").exists());

    Ok(())
}

#[test]
fn test_vfs_nested_mounts_deep() -> io::Result<()> {
    let mut vfs = VFS::new();
    let lower1 = TempDir::new()?;
    let upper1 = TempDir::new()?;
    let lower2 = TempDir::new()?;
    let upper2 = TempDir::new()?;

    // Mount at /work (overlay)
    vfs.add_mount(
        lower1.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        upper1.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadWrite,
        None,
    );

    // Mount at /work/outer/inner (overlay)
    vfs.add_mount(
        lower2.path().to_path_buf(),
        PathBuf::from("/work/outer/inner"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        upper2.path().to_path_buf(),
        PathBuf::from("/work/outer/inner"),
        MountMode::ReadWrite,
        None,
    );

    // Resolve /work/outer/inner/file.txt - should use inner mount
    let res = vfs.resolve(
        Path::new("/work/outer/inner/file.txt"),
        FsOp::Read,
        Symlinks::Leave,
        None,
    )?;
    assert!(res.is_mount_transformed, "Should be mount transformed");
    assert_eq!(res.host_path, upper2.path().join("file.txt"));

    Ok(())
}
