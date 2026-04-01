use super::super::*;

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

use util::arch_word_align;

#[test]
fn test_vfs_file_binding_safety() -> io::Result<()> {
    let mut vfs = VFS::new();
    let tmp = TempDir::new()?;
    let host_file = tmp.path().join("file.txt");
    File::create(&host_file)?;
    vfs.add_mount(
        host_file.clone(),
        PathBuf::from("/passwd"),
        MountMode::ReadOnly,
        None,
    );

    // Exact match
    let res = vfs.resolve(
        Path::new("/passwd"),
        FsOp::Read,
        Symlinks::Leave,
        Path::new("/"),
    )?;
    assert_eq!(res.host_path, host_file);

    // Sub-path should fail
    let res_sub = vfs.resolve(
        Path::new("/passwd/shadow"),
        FsOp::Read,
        Symlinks::Leave,
        Path::new("/"),
    );
    assert!(res_sub.is_err());
    Ok(())
}

#[test]
fn test_destructo_long_name_overflow() -> io::Result<()> {
    let mut vfs = VFS::new();
    let jail = TempDir::new()?;
    let lower = TempDir::new()?;
    let upper = TempDir::new()?;

    vfs.add_mount(
        jail.path().to_path_buf(),
        PathBuf::from("/"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        lower.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        upper.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadWrite,
        None,
    );

    File::create(lower.path().join("a"))?; // 1 byte name
    vfs.open_readdir_session(
        ReaddirSessionKey { tgid: 1, fd: 1 },
        Path::new("/work"),
        Path::new("/"),
    )?;

    // Header(19) + "a\0"(2) = 21 -> Aligned 24 (8-byte) or 32 (16-byte).
    // "." and ".." are also there!
    // "." -> 19 + 2 = 21
    // ".." -> 19 + 3 = 22
    // "a" -> 19 + 2 = 21
    let expected_size = arch_word_align(21) + arch_word_align(22) + arch_word_align(21);

    let (buf, _) = vfs
        .read_readdir_session(ReaddirSessionKey { tgid: 1, fd: 1 }, 1024)
        .unwrap();
    assert_eq!(buf.len(), expected_size, "Should have 3 entries (., .., a)");

    #[cfg(not(target_arch = "aarch64"))]
    assert_eq!(buf.len() % 8, 0, "Buffer MUST be 8-byte aligned");
    #[cfg(target_arch = "aarch64")]
    assert_eq!(buf.len() % 16, 0, "Buffer MUST be 16-byte aligned");

    // Check alignment of individual entries
    let reclen1 = u16::from_ne_bytes([buf[16], buf[17]]);
    let reclen_val = arch_word_align(21) as u16;
    assert_eq!(reclen1, reclen_val);
    Ok(())
}

#[test]
fn test_destructo_buffer_torture_too_small() -> io::Result<()> {
    let mut vfs = VFS::new();
    let jail = TempDir::new()?;
    let lower = TempDir::new()?;
    let upper = TempDir::new()?;

    vfs.add_mount(
        jail.path().to_path_buf(),
        PathBuf::from("/"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        lower.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        upper.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadWrite,
        None,
    );

    File::create(lower.path().join("long_filename_to_test_limits.txt"))?;
    vfs.open_readdir_session(
        ReaddirSessionKey { tgid: 1, fd: 1 },
        Path::new("/work"),
        Path::new("/"),
    )?;

    // Attack: Pass a buffer size of 1 byte.
    // Our logic now returns Err!
    let res = vfs.read_readdir_session(ReaddirSessionKey { tgid: 1, fd: 1 }, 1);

    assert!(res.is_err());
    assert_eq!(res.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    Ok(())
}

#[test]
fn test_destructo_symlink_wormhole() -> io::Result<()> {
    let mut vfs = VFS::new();
    let jail = TempDir::new()?;
    let lower = TempDir::new()?;
    let upper = TempDir::new()?;

    vfs.add_mount(
        jail.path().to_path_buf(),
        PathBuf::from("/"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        lower.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        upper.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadWrite,
        None,
    );

    // Escape attempt: symlink in lower pointing to host root
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/etc/passwd", lower.path().join("escape"))?;
        // Create intermediate directory so resolution doesn't fail with NotFound
        fs::create_dir(jail.path().join("etc"))?;
    }

    // resolve should NOT return /etc/passwd on the host.
    // It should resolve iteratively: /work/escape -> /etc/passwd (guest) -> jail/etc/passwd (host)
    let res = vfs.resolve(
        Path::new("/work/escape"),
        FsOp::Read,
        Symlinks::Follow,
        Path::new("/"),
    )?;

    // Since we mounted 'jail' at '/', it should map to jail/etc/passwd
    let expected = jail.path().join("etc/passwd");
    // Note: 'expected' won't exist physically unless we create it, so we check path string logic.
    assert_eq!(
        res.host_path, expected,
        "WORMHOLE DETECTED! Resovled path escaped jail: {:?}",
        res.host_path
    );
    Ok(())
}

#[test]
fn test_destructo_infinite_symlink_loop() -> io::Result<()> {
    let mut vfs = VFS::new();
    let jail = TempDir::new()?;
    let lower = TempDir::new()?;

    vfs.add_mount(
        jail.path().to_path_buf(),
        PathBuf::from("/"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        lower.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadOnly,
        None,
    );

    // Cycle: a -> b, b -> a
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/work/b", lower.path().join("a"))?;
        std::os::unix::fs::symlink("/work/a", lower.path().join("b"))?;
    }

    // Wait, loop limit is 40.
    let res = vfs.resolve(
        Path::new("/work/a"),
        FsOp::Read,
        Symlinks::Follow,
        Path::new("/"),
    );
    assert!(
        res.is_err(),
        "Infinite loop should trigger an error, but was: {:?}",
        res
    );

    let err_str = res.unwrap_err().to_string();
    assert!(
        ["exceeded", "Too many", "Symbolic link loop"]
            .iter()
            .any(|expected| err_str.contains(expected)),
        "Error message should contain expected value, but was: {:?}",
        err_str
    );

    Ok(())
}

#[test]
fn test_destructo_null_byte_injection() -> io::Result<()> {
    let mut vfs = VFS::new();
    let jail = TempDir::new()?;
    let lower = TempDir::new()?;

    vfs.add_mount(
        jail.path().to_path_buf(),
        PathBuf::from("/"),
        MountMode::ReadOnly,
        None,
    );
    vfs.add_mount(
        lower.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadOnly,
        None,
    );

    // Rust Path handles null bytes but OS might not.
    // Our resolve shouldn't choke or let it pass if unsafe.
    let evil_path = Path::new("/work/base.txt\0/etc/passwd");
    let res = vfs.resolve(evil_path, FsOp::Read, Symlinks::Follow, Path::new("/"));

    if let Ok(r) = res {
        // If it resolved, it better be inside the jail
        assert!(
            r.host_path.starts_with(jail.path()) || r.host_path.starts_with(lower.path()),
            "Resolved path escaped jail via null injection: {:?}",
            r.host_path
        );
    }
    Ok(())
}

#[test]
fn test_destructo_depth_charge() -> io::Result<()> {
    let mut vfs = VFS::new();
    let jail = TempDir::new()?;

    vfs.add_mount(
        jail.path().to_path_buf(),
        PathBuf::from("/"),
        MountMode::ReadOnly,
        None,
    );

    let mut deep_path = PathBuf::from("/work");
    let mut host_deep = jail.path().join("work");
    fs::create_dir_all(&host_deep)?;

    for _ in 0..100 {
        deep_path.push("a");
        host_deep.push("a");
        fs::create_dir(&host_deep)?;
    }

    let res = vfs.resolve(&deep_path, FsOp::Read, Symlinks::Follow, Path::new("/"));
    assert!(
        res.is_ok(),
        "Iterative VFS should handle deep paths without crashing"
    );
    Ok(())
}

#[test]
fn test_vfs_rename_ro_security() -> io::Result<()> {
    let mut vfs = VFS::new();
    let jail = TempDir::new()?;
    let work = TempDir::new()?;

    // Source is in a RO mount
    vfs.add_mount(
        jail.path().to_path_buf(),
        PathBuf::from("/"),
        MountMode::ReadOnly,
        None,
    );
    // Target is ALSO in a RO mount
    vfs.add_mount(
        work.path().to_path_buf(),
        PathBuf::from("/work"),
        MountMode::ReadOnly,
        None,
    );

    fs::write(jail.path().join("src.txt"), "hello")?;

    // This should fail because the target resolves to a RO mount with no upper layer
    let res = vfs.rename(
        Path::new("/"),
        Path::new("/src.txt"),
        Path::new("/work/dst.txt"),
    );
    assert!(res.is_err(), "Rename to RO mount should fail");
    assert_eq!(
        res.unwrap_err().kind(),
        io::ErrorKind::ReadOnlyFilesystem,
        "Should return ReadOnlyFilesystem"
    );

    Ok(())
}

#[test]
fn test_malicious_jailbreak_parent_dir() -> io::Result<()> {
    let mut vfs = VFS::new();
    let jail = TempDir::new()?;
    vfs.add_mount(
        jail.path().to_path_buf(),
        PathBuf::from("/"),
        MountMode::ReadOnly,
        None,
    );

    // Attempt to escape to host /etc (which exists on most systems)
    let res = vfs.resolve(
        Path::new("/../../../../../../../../../../etc"),
        FsOp::Read,
        Symlinks::Follow,
        Path::new("/"),
    )?;

    // If it didn't fail or stay in jail, it's a jailbreak
    assert!(
        res.host_path.starts_with(jail.path()),
        "JAILBREAK DETECTED: Path escaped to {:?}",
        res.host_path
    );
    Ok(())
}

#[test]
fn test_malicious_symlink_wormhole() -> io::Result<()> {
    let mut vfs = VFS::new();
    let jail = TempDir::new()?;
    vfs.add_mount(
        jail.path().to_path_buf(),
        PathBuf::from("/"),
        MountMode::ReadOnly,
        None,
    );

    // Create a symlink on the host that points to an absolute host path (/etc)
    let evil_link = jail.path().join("evil_link");
    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc", &evil_link)?;

    // Resolve the link through the VFS
    let res = vfs.resolve(
        Path::new("/evil_link"),
        FsOp::Read,
        Symlinks::Follow,
        Path::new("/"),
    )?;

    // It should resolve to jail/etc, NOT host /etc
    let expected = jail.path().join("etc");
    assert_eq!(
        res.host_path, expected,
        "WORMHOLE DETECTED: Symlink escaped to {:?}",
        res.host_path
    );
    Ok(())
}

#[test]
fn test_destructo_symlink_depth_limit() -> io::Result<()> {
    let mut vfs = VFS::new();
    let jail = TempDir::new()?;
    vfs.add_mount(
        jail.path().to_path_buf(),
        PathBuf::from("/"),
        MountMode::ReadWrite,
        None,
    );

    // Create a chain of 41 symlinks: link40 -> link39 -> ... -> link0 -> target
    fs::write(jail.path().join("target"), "goal")?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("target", jail.path().join("link0"))?;
        for i in 1..=40 {
            std::os::unix::fs::symlink(
                format!("link{}", i - 1),
                jail.path().join(format!("link{}", i)),
            )?;
        }
    }

    let res = vfs.resolve(
        Path::new("/link40"),
        FsOp::Read,
        Symlinks::Follow,
        Path::new("/"),
    );
    assert!(res.is_err());
    assert_eq!(res.unwrap_err().raw_os_error(), Some(libc::ELOOP));

    Ok(())
}

#[test]
fn test_destructo_path_length_limit() -> io::Result<()> {
    let vfs = VFS::new();
    let mut long_name = String::new();
    for _ in 0..4097 {
        long_name.push('a');
    }
    let res = vfs.resolve(
        Path::new(&long_name),
        FsOp::Read,
        Symlinks::Follow,
        Path::new("/"),
    );
    assert!(res.is_err());
    assert_eq!(res.unwrap_err().raw_os_error(), Some(libc::ENAMETOOLONG));
    Ok(())
}
