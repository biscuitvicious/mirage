use crate::tracer::vfs::{FsOp, MountMode, Symlinks, VFS};
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use tempfile::TempDir;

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
    vfs.add_mount(lower.clone(), PathBuf::from("/"), MountMode::ReadOnly, None);
    vfs.add_mount(
        upper.clone(),
        PathBuf::from("/"),
        MountMode::ReadWrite,
        None,
    );

    // 1. First Resolve (Resurrection)
    let res1 = vfs
        .resolve(
            std::path::Path::new("/foo"),
            FsOp::Write,
            Symlinks::Follow,
            std::path::Path::new("/"),
        )
        .unwrap();

    // Write some content to the resurrected file
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&res1.host_path)
            .unwrap();
        f.write_all(b"new content").unwrap();
    }

    // 2. Second Resolve (Should be idempotent and NOT truncate)
    let res2 = vfs
        .resolve(
            std::path::Path::new("/foo"),
            FsOp::Write,
            Symlinks::Follow,
            std::path::Path::new("/"),
        )
        .unwrap();

    assert_eq!(res1.host_path, res2.host_path);

    // Verify content is preserved
    let content = fs::read_to_string(&res2.host_path).unwrap();
    assert_eq!(content, "new content");
}
