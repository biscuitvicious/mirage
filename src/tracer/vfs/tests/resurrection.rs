use crate::tracer::vfs::{FsOp, MountMode, Symlinks, VFS};
use std::fs::{self, File};
use std::path::PathBuf;
use tempfile::TempDir;

#[test]
fn test_atomic_file_resurrection() {
    let temp = TempDir::new().unwrap();
    let lower = temp.path().join("lower");
    let upper = temp.path().join("upper");
    let work = temp.path().join("work");

    fs::create_dir(&lower).unwrap();
    fs::create_dir(&upper).unwrap();
    fs::create_dir(&work).unwrap();

    // Create file in lower
    File::create(lower.join("foo")).unwrap();

    // Create whiteout in upper (simulating deletion)
    File::create(upper.join(".wh.foo")).unwrap();

    let mut vfs = VFS::new();
    vfs.add_mount(lower.clone(), PathBuf::from("/"), MountMode::ReadOnly, None);
    vfs.add_mount(
        upper.clone(),
        PathBuf::from("/"),
        MountMode::ReadWrite,
        None,
    );
    vfs.add_mount(work.clone(), PathBuf::from("/"), MountMode::WorkDir, None);

    // Resolve with Write (should trigger resurrection)
    let _res = vfs
        .resolve(
            std::path::Path::new("/foo"),
            FsOp::Write,
            Symlinks::Follow,
            None,
        )
        .unwrap();

    // Verify whiteout is gone
    assert!(!upper.join(".wh.foo").exists());

    // Verify file exists in upper
    assert!(upper.join("foo").exists());

    // Verify no staging files left
    for entry in fs::read_dir(&upper).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.starts_with(".mirage_staging"));
    }
}
