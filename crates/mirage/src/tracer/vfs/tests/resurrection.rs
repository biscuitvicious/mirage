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
                path: lower.clone(),
            },
            OverlayLayer::Upper {
                path: upper.clone(),
                work: Some(work.clone()),
            },
        ],
    });

    // Non-creating Write on a whiteouted file must return ENOENT (no resurrection).
    let err = vfs
        .resolve(
            std::path::Path::new("/foo"),
            Intent::Write,
            Links::Follow,
            std::path::Path::new("/"),
        )
        .expect_err("non-creating Write must not resurrect whiteouted file");
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    assert!(upper.join(".wh.foo").exists());
    assert!(!upper.join("foo").exists());

    // Creating Create on a whiteouted file does NOT pre-create upper/foo (so
    // O_CREAT|O_EXCL succeeds natively), and removes `.wh.foo` in post_mutations.
    let res = vfs
        .resolve(
            std::path::Path::new("/foo"),
            Intent::Create,
            Links::Follow,
            std::path::Path::new("/"),
        )
        .unwrap();
    vfs.commit(&res.mutations).unwrap();
    assert!(
        !upper.join("foo").exists(),
        "must not pre-create before syscall"
    );
    assert!(
        upper.join(".wh.foo").exists(),
        "whiteout removed only after syscall succeeds"
    );

    // Simulate host syscall creating the file, then commit_post.
    File::create(res.host_path().unwrap()).unwrap();
    vfs.commit_post(&res.post_mutations).unwrap();

    // Verify whiteout is gone and file exists in upper
    assert!(!upper.join(".wh.foo").exists());
    assert!(upper.join("foo").exists());

    // Verify no staging files left
    for entry in fs::read_dir(&upper).unwrap() {
        let name = entry.unwrap().file_name();
        assert!(!name.as_bytes().starts_with(b".mirage_s."));
    }
}
