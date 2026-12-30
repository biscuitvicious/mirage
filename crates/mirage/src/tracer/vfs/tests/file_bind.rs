//! Ruthless unit tests for **bind-to-file** mounts (the "virtual file"
//! primitive): a `Mount::Bind` whose host target is a *file*. Every claim
//! about file binds — resolution, ENOTDIR under a file, read-only
//! enforcement, readdir appearance, delete semantics, mount precedence,
//! deep virtual parents — is asserted at the VFS level.
//!
//! (Static virtual files are exactly this; dynamic content — synthesized or
//! filtered at read time — would need read/write interception and is a
//! deliberate non-goal of the path-virtualization architecture.)

use std::{
    fs::{self},
    io,
    path::{Path, PathBuf},
};

use tempfile::TempDir;

use super::super::*;

fn file_bind(mount_point: &str, host: &Path, mode: Option<AccessMode>) -> Mount {
    Mount::Bind {
        mount_point: PathBuf::from(mount_point),
        host: host.to_path_buf(),
        mode,
    }
}

/// A bind whose host target is a file resolves reads straight to that file.
#[test]
fn test_file_bind_read_resolves_to_host_file() -> io::Result<()> {
    let mut vfs = VFS::default();
    let tmp = TempDir::new()?;
    let backing = tmp.path().join("data.txt");
    fs::write(&backing, "hello")?;
    vfs.mount_stack
        .push_last(file_bind("/work/data.txt", &backing, None));

    let res = vfs.resolve(
        Path::new("/work/data.txt"),
        Intent::Read,
        Links::Stop,
        Path::new("/"),
    )?;
    assert_eq!(
        res.host_path().unwrap(),
        backing,
        "read must resolve to the bound file"
    );
    Ok(())
}

/// A path *under* a bound file is ENOTDIR (the resolver's file-as-directory
/// guard), not a silent fall-through or a bogus nested file.
#[test]
fn test_file_bind_subpath_is_entdir() -> io::Result<()> {
    let mut vfs = VFS::default();
    let tmp = TempDir::new()?;
    let backing = tmp.path().join("data.txt");
    fs::write(&backing, "hello")?;
    vfs.mount_stack
        .push_last(file_bind("/work/data.txt", &backing, None));

    for sub in ["/work/data.txt/child", "/work/data.txt/a/b"] {
        let err = vfs
            .resolve(Path::new(sub), Intent::Read, Links::Stop, Path::new("/"))
            .expect_err("a sub-path under a bound file must be ENOTDIR");
        assert_eq!(
            err.raw_os_error(),
            Some(libc::ENOTDIR),
            "sub-path {sub:?} must be ENOTDIR, got {err:?}"
        );
    }
    Ok(())
}

/// A file bound at a deep guest path makes its ancestors virtually visible,
/// and the file itself resolves even though the host ancestors don't exist.
#[test]
fn test_file_bind_deep_virtual_parents() -> io::Result<()> {
    let mut vfs = VFS::default();
    let tmp = TempDir::new()?;
    let backing = tmp.path().join("c.txt");
    fs::write(&backing, "deep")?;
    // /a/b/c.txt — /a and /a/b do not exist on the host.
    vfs.mount_stack
        .push_last(file_bind("/a/b/c.txt", &backing, None));

    // Each ancestor is a virtual dir (syscall suppressed).
    for anc in ["/a", "/a/b"] {
        let res = vfs.resolve(Path::new(anc), Intent::Read, Links::Stop, Path::new("/"))?;
        assert!(res.is_virtual(), "{anc} must be a virtual ancestor");
        assert!(res.suppress_syscall, "{anc} must suppress the syscall");
    }

    // The file resolves despite the missing host parents.
    let res = vfs.resolve(
        Path::new("/a/b/c.txt"),
        Intent::Read,
        Links::Stop,
        Path::new("/"),
    )?;
    assert_eq!(res.host_path().unwrap(), backing);
    Ok(())
}

/// A ReadOnly file bind rejects writes with EROFS at resolve — the mount
/// point of a file bind *is* the file, so the enforcement must fire there
/// (the host file is not read-only, so the kernel would accept it).
#[test]
fn test_file_bind_read_only_write_erofs() -> io::Result<()> {
    let mut vfs = VFS::default();
    let tmp = TempDir::new()?;
    let backing = tmp.path().join("ro.txt");
    fs::write(&backing, "immutable")?;
    vfs.mount_stack.push_last(file_bind(
        "/work/ro.txt",
        &backing,
        Some(AccessMode::ReadOnly),
    ));

    // Reads resolve; every write intent is EROFS at the mount point itself.
    let read = vfs.resolve(
        Path::new("/work/ro.txt"),
        Intent::Read,
        Links::Stop,
        Path::new("/"),
    )?;
    assert_eq!(read.host_path().unwrap(), backing);
    for intent in [
        Intent::Write,
        Intent::Create,
        Intent::CheckWrite,
        Intent::DeleteFile,
        Intent::DeleteDir,
    ] {
        let err = vfs
            .resolve(
                Path::new("/work/ro.txt"),
                intent,
                Links::Stop,
                Path::new("/"),
            )
            .expect_err("a ReadOnly file bind must reject writes");
        assert_eq!(
            err.kind(),
            io::ErrorKind::ReadOnlyFilesystem,
            "{intent:?} on a ReadOnly file bind must be read-only, got {err:?}"
        );
    }
    Ok(())
}

/// The default mode (None) is ReadWrite: writes resolve to the bound file.
#[test]
fn test_file_bind_default_rw_resolves() -> io::Result<()> {
    let mut vfs = VFS::default();
    let tmp = TempDir::new()?;
    let backing = tmp.path().join("rw.txt");
    fs::write(&backing, "x")?;
    vfs.mount_stack
        .push_last(file_bind("/work/rw.txt", &backing, None));

    let res = vfs.resolve(
        Path::new("/work/rw.txt"),
        Intent::Write,
        Links::Stop,
        Path::new("/"),
    )?;
    assert_eq!(res.host_path().unwrap(), backing);
    Ok(())
}

/// A file bind pushed after an overlay shadows the overlay's lower file.
#[test]
fn test_file_bind_shadows_lower_overlay_file() -> io::Result<()> {
    let mut vfs = VFS::default();
    let low = TempDir::new()?;
    let up = TempDir::new()?;
    fs::write(low.path().join("file.txt"), "lower")?;
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: low.path().to_path_buf(),
            },
            OverlayLayer::Upper {
                path: up.path().to_path_buf(),
                work: None,
            },
        ],
    });

    let tmp = TempDir::new()?;
    let backing = tmp.path().join("file.txt");
    fs::write(&backing, "bound")?;
    vfs.mount_stack
        .push_last(file_bind("/work/file.txt", &backing, None));

    let res = vfs.resolve(
        Path::new("/work/file.txt"),
        Intent::Read,
        Links::Stop,
        Path::new("/"),
    )?;
    assert_eq!(
        res.host_path().unwrap(),
        backing,
        "the file bind must shadow the overlay lower"
    );
    Ok(())
}

/// A bound file appears in the readdir listing of its (virtual) parent dir.
#[test]
fn test_file_bind_appears_in_parent_readdir() -> io::Result<()> {
    let mut vfs = VFS::default();
    let tmp = TempDir::new()?;
    let backing = tmp.path().join("data.txt");
    fs::write(&backing, "hello")?;
    vfs.mount_stack
        .push_last(file_bind("/work/data.txt", &backing, None));

    // /work is a virtual ancestor; its listing must include the bound file.
    let entries = vfs.readdir(Path::new("/work"), Path::new("/"))?;
    let names: std::collections::HashSet<_> = entries
        .into_iter()
        .map(|e| e.name.to_string_lossy().into_owned())
        .collect();
    assert!(
        names.contains("data.txt"),
        "bound file missing from parent readdir: {names:?}"
    );
    Ok(())
}

/// Deleting a bound file removes the host backing file (the VFS resolves the
/// delete to the bound file and the unlink hits the real file).
#[test]
fn test_file_bind_delete_removes_backing() -> io::Result<()> {
    let mut vfs = VFS::default();
    let tmp = TempDir::new()?;
    let backing = tmp.path().join("data.txt");
    fs::write(&backing, "hello")?;
    vfs.mount_stack
        .push_last(file_bind("/work/data.txt", &backing, None));

    // The delete resolves straight to the bound host file (the unlink syscall
    // is handler-side and removes it — asserted at e2e).
    let res = vfs.resolve(
        Path::new("/work/data.txt"),
        Intent::DeleteFile,
        Links::Stop,
        Path::new("/"),
    )?;
    assert_eq!(
        res.host_path().unwrap(),
        backing,
        "a delete must resolve to the bound file"
    );
    Ok(())
}
