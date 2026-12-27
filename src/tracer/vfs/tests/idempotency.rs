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
            .open(&res1.host_path)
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

    assert_eq!(res1.host_path, res2.host_path);

    // Verify content is preserved
    let content = fs::read_to_string(&res2.host_path).unwrap();
    assert_eq!(content, "new content");
}
