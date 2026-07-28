use std::{
    fs::{self, File},
    os::unix::ffi::OsStrExt,
    path::PathBuf,
};

use tempfile::TempDir;

use super::super::*;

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

    let mut vfs = VFS::default();
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/"),
        layers: vec![
            OverlayLayer::Lower {
                path: lower.clone().into(),
            },
            OverlayLayer::Upper {
                path: upper.clone().into(),
                work: Some(work.clone().into()),
            },
        ],
    });

    // Resolve with Write (should trigger resurrection)
    let res = vfs
        .resolve(
            std::path::Path::new("/foo"),
            Intent::Write,
            Links::Follow,
            std::path::Path::new("/"),
        )
        .unwrap();
    vfs.commit(&res.mutations).unwrap();

    // Verify whiteout is gone
    assert!(!upper.join(".wh.foo").exists());

    // Verify file exists in upper
    assert!(upper.join("foo").exists());

    // Verify no staging files left
    for entry in fs::read_dir(&upper).unwrap() {
        let name = entry.unwrap().file_name();
        assert!(!name.as_bytes().starts_with(b".mirage_staging"));
    }
}
