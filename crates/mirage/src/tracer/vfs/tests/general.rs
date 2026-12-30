use super::super::*;

use std::{
    fs::{self},
    io,
    path::{Path, PathBuf},
};

use tempfile::TempDir;

#[test]
fn test_vfs_transparent_passthrough() -> io::Result<()> {
    let vfs = VFS::default();
    let temp_dir = TempDir::new()?;
    let file_path = temp_dir.path().join("test_file");
    fs::File::create(&file_path)?;

    // Canonicalize to resolve any symlinks in the temp path (common on
    // Android/macOS)
    let canonical_path = fs::canonicalize(&file_path)?;

    let res = vfs.resolve(&canonical_path, Intent::Read, Links::Stop, Path::new("/"))?;
    assert_eq!(res.host_path().unwrap(), canonical_path);
    Ok(())
}

#[test]
fn test_vfs_virtual_appearance() -> io::Result<()> {
    let mut vfs = VFS::default();
    let host_dir = TempDir::new()?;
    vfs.add_mount(
        PathBuf::from("/work/mount"),
        host_dir.path().to_path_buf(),
        AccessMode::ReadOnly,
    );

    // /work should virtually exist
    let res = vfs.resolve(
        Path::new("/work"),
        Intent::Read,
        Links::Stop,
        Path::new("/"),
    )?;
    assert!(res.is_virtual());

    // readdir on / should see work
    let entries = vfs.readdir(Path::new("/"), Path::new("/"))?;
    let names: std::collections::HashSet<_> = entries
        .into_iter()
        .map(|e| e.name.to_string_lossy().into_owned())
        .collect();
    assert!(names.contains("work"));

    // readdir on /work should see mount
    let entries2 = vfs.readdir(Path::new("/work"), Path::new("/"))?;
    let names2: std::collections::HashSet<_> = entries2
        .into_iter()
        .map(|e| e.name.to_string_lossy().into_owned())
        .collect();
    assert!(names2.contains("mount"));

    Ok(())
}

#[test]
fn test_vfs_nested_virtual_ancestor_resolution() -> io::Result<()> {
    let mut vfs = VFS::default();
    let host_dir = TempDir::new()?;

    // Mount at /work/a/b/c
    vfs.add_mount(
        PathBuf::from("/work/a/b/c"),
        host_dir.path().to_path_buf(),
        AccessMode::ReadOnly,
    );

    // /work/a should be a virtual ancestor (prefix resolution)
    let res_a = vfs.resolve(
        Path::new("/work/a"),
        Intent::Read,
        Links::Follow,
        Path::new("/"),
    )?;
    assert!(res_a.suppress_syscall);
    assert!(res_a.is_virtual());

    // /work/a/b is not covered by any mount point (mount is at /work/a/b/c),
    // so find_mount returns None and resolution falls through to
    // is_virtual_ancestor.
    let res_b = vfs.resolve(
        Path::new("/work/a/b"),
        Intent::Read,
        Links::Follow,
        Path::new("/"),
    )?;
    assert!(res_b.suppress_syscall);
    assert!(res_b.is_virtual());

    // Now test within a mount:
    // Mount root at host_root
    let host_root = TempDir::new()?;
    vfs.add_mount(
        PathBuf::from("/"),
        host_root.path().to_path_buf(),
        AccessMode::ReadWrite,
    );

    // Mount something else nested
    let host_nested = TempDir::new()?;
    vfs.add_mount(
        PathBuf::from("/mount/nested"),
        host_nested.path().to_path_buf(),
        AccessMode::ReadOnly,
    );

    // /mount should be a virtual ancestor even though it's within the "/" mount
    // stack (assuming /mount doesn't exist on host_root)
    // For reads, we suppress the syscall and let the hypervisor inject fake
    // stat/readdir
    let res_mount = vfs.resolve(
        Path::new("/mount"),
        Intent::Read,
        Links::Follow,
        Path::new("/"),
    )?;
    assert!(res_mount.suppress_syscall);
    assert!(res_mount.is_virtual());
    assert!(res_mount.host_path().is_none());

    Ok(())
}

#[test]
fn test_vfs_relative_mount_normalization() -> io::Result<()> {
    let mut vfs = VFS::default();
    let host = TempDir::new()?;
    // Simulation of main.rs logic
    let guest_rel = PathBuf::from("work/rel");
    let guest_abs = PathBuf::from("/home/user").join(guest_rel);

    vfs.add_mount(
        guest_abs.clone(),
        host.path().to_path_buf(),
        AccessMode::ReadOnly,
    );

    let res = vfs.resolve(
        Path::new("/home/user/work/rel/file.txt"),
        Intent::Read,
        Links::Stop,
        Path::new("/"),
    )?;
    assert_eq!(res.host_path().unwrap(), host.path().join("file.txt"));
    Ok(())
}

#[test]
fn test_vfs_scenario_mixed_hierarchy() -> io::Result<()> {
    let mut vfs = VFS::default();
    let host_root = TempDir::new()?;
    let host_etc = TempDir::new()?;

    fs::write(host_root.path().join("app.bin"), "bin")?;
    fs::write(host_etc.path().join("config"), "cfg")?;

    // -b host_root:/work:ro -b host_etc:/work/etc:rw
    vfs.add_mount(
        PathBuf::from("/work"),
        host_root.path().to_path_buf(),
        AccessMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/work/etc"),
        host_etc.path().to_path_buf(),
        AccessMode::ReadWrite,
    );

    // 1. App should be in /work (RO)
    let res1 = vfs.resolve(
        Path::new("/work/app.bin"),
        Intent::Read,
        Links::Stop,
        Path::new("/"),
    )?;
    assert_eq!(res1.host_path().unwrap(), host_root.path().join("app.bin"));

    // 2. Config should be in /work/etc (RW)
    let res2 = vfs.resolve(
        Path::new("/work/etc/config"),
        Intent::Read,
        Links::Stop,
        Path::new("/"),
    )?;
    assert_eq!(res2.host_path().unwrap(), host_etc.path().join("config"));

    // 3. Write to /work/etc works
    let res_w = vfs.resolve(
        Path::new("/work/etc/new.log"),
        Intent::Write,
        Links::Stop,
        Path::new("/"),
    )?;
    vfs.commit(&res_w.mutations)?;
    assert_eq!(res_w.host_path().unwrap(), host_etc.path().join("new.log"));

    // 4. Write to /work fails
    let res_fail = vfs.resolve(
        Path::new("/work/oops"),
        Intent::Write,
        Links::Stop,
        Path::new("/"),
    );
    assert!(res_fail.is_err());

    Ok(())
}

#[test]
fn test_vfs_transparent_relative_mount() -> io::Result<()> {
    let mut vfs = VFS::default();
    let host_src = TempDir::new()?;

    // Scenario: mirage -b src:./work:ro
    // Initial guest CWD: /home/user (inherited)
    let guest_initial_cwd = PathBuf::from("/home/user");
    let guest_target = guest_initial_cwd.join("work");

    vfs.add_mount(
        guest_target.clone(),
        host_src.path().to_path_buf(),
        AccessMode::ReadOnly,
    );

    // Guest is at /home/user, does 'ls work'
    // resolve("work") with cwd contextual CWD
    let _res = vfs.resolve(
        Path::new("work/file.txt"),
        Intent::Read,
        Links::Stop,
        Path::new("/"),
    )?; // Contextless default is /
    // Without cwd context, resolve defaults to / as base directory.
    // Let's simulate cwd context

    // We'll mock mask_host_path/get_virtual_cwd behavior in a real run,
    // but here we just check if the absolute resolution works.
    let res_abs = vfs.resolve(
        &guest_target.join("file.txt"),
        Intent::Read,
        Links::Stop,
        Path::new("/"),
    )?;
    assert_eq!(
        res_abs.host_path().unwrap(),
        host_src.path().join("file.txt")
    );

    Ok(())
}

#[test]
fn test_vfs_cli_precedence() -> io::Result<()> {
    let mut vfs = VFS::default();
    let low1 = TempDir::new()?;
    let low2 = TempDir::new()?;

    fs::write(low1.path().join("precedence.txt"), "first")?;
    fs::write(low2.path().join("precedence.txt"), "second")?;

    // mirage -b low1:/work:ro -b low2:/work:ro
    vfs.add_mount(
        PathBuf::from("/work"),
        low1.path().to_path_buf(),
        AccessMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/work"),
        low2.path().to_path_buf(),
        AccessMode::ReadOnly,
    );

    let res = vfs.resolve(
        Path::new("/work/precedence.txt"),
        Intent::Read,
        Links::Stop,
        Path::new("/"),
    )?;

    // "second" should win because it was specified last
    assert_eq!(res.host_path().unwrap(), low2.path().join("precedence.txt"));

    Ok(())
}

#[test]
fn test_vfs_relative_symlink_move() -> io::Result<()> {
    let mut vfs = VFS::default();
    let low = TempDir::new()?;
    let up = TempDir::new()?;

    let link_src = low.path().join("my_link");
    std::os::unix::fs::symlink("../outside_dir/target.txt", &link_src)?;

    vfs.add_mount(
        PathBuf::from("/work"),
        low.path().to_path_buf(),
        AccessMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/work"),
        up.path().to_path_buf(),
        AccessMode::ReadWrite,
    );

    // 1. Create target parent directory first
    let res_dir = vfs.resolve(
        Path::new("/work/new_dir"),
        Intent::Mkdir,
        Links::Stop,
        Path::new("/"),
    )?;
    vfs.commit(&res_dir.mutations)?;
    fs::create_dir_all(res_dir.host_path().unwrap())?;

    // 2. Move the link to a new virtual location
    vfs.rename(
        Path::new("/"),
        Path::new("/work/my_link"),
        Path::new("/work/new_dir/link_copy"),
    )?;

    // Verify that the link target is PRESERVED exactly (Standard Unix behavior)
    let final_path = up.path().join("new_dir/link_copy");
    assert!(final_path.is_symlink());
    let target = fs::read_link(final_path)?;
    assert_eq!(target, PathBuf::from("../outside_dir/target.txt"));

    Ok(())
}

#[test]
fn test_vfs_rename_cross_mount_same_device() -> io::Result<()> {
    let mut vfs = VFS::default();
    let h1 = TempDir::new()?;
    let h2 = TempDir::new()?;

    fs::write(h1.path().join("a.txt"), "A")?;

    vfs.add_mount(
        PathBuf::from("/a"),
        h1.path().to_path_buf(),
        AccessMode::ReadWrite,
    );
    vfs.add_mount(
        PathBuf::from("/b"),
        h2.path().to_path_buf(),
        AccessMode::ReadWrite,
    );

    // Linux enforces EXDEV across distinct mounts even when backed by the same host device.
    let err = vfs
        .rename(Path::new("/"), Path::new("/a/a.txt"), Path::new("/b/a.txt"))
        .expect_err("cross-mount rename must return EXDEV");
    assert_eq!(err.raw_os_error(), Some(libc::EXDEV));
    assert!(h1.path().join("a.txt").exists());
    assert!(!h2.path().join("a.txt").exists());

    Ok(())
}

#[test]
fn test_proc_self_resolution() -> io::Result<()> {
    let vfs = VFS::default();

    // Case 1: With Guest PID context (now uses cwd instead)
    let res = vfs.resolve(
        Path::new("/proc/self/status"),
        Intent::Read,
        Links::Follow,
        Path::new("/"),
    )?;
    // With cwd-based resolution, /proc/self resolves to host PID (tracer's PID)
    let host_pid = std::process::id();
    assert_eq!(
        res.host_path().unwrap(),
        PathBuf::from(format!("/proc/{}/status", host_pid))
    );

    // Case 2: Same result without any special context
    let res_no_pid = vfs.resolve(
        Path::new("/proc/self/status"),
        Intent::Read,
        Links::Follow,
        Path::new("/"),
    )?;
    let host_pid2 = std::process::id();
    assert_eq!(
        res_no_pid.host_path().unwrap(),
        PathBuf::from(format!("/proc/{}/status", host_pid2))
    );

    Ok(())
}

#[test]
fn test_vfs_nested_mount_missing_intermediate_dir() -> io::Result<()> {
    let mut vfs = VFS::default();
    let host_work = TempDir::new()?;
    let host_nested = TempDir::new()?;

    fs::write(host_nested.path().join("target.txt"), "nested")?;

    vfs.add_mount(
        PathBuf::from("/work"),
        host_work.path().to_path_buf(),
        AccessMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/work/xyz/hello-world"),
        host_nested.path().to_path_buf(),
        AccessMode::ReadOnly,
    );

    // /work/xyz does NOT exist physically, but VFS should logically traverse
    // down and correctly transition into the nested mount.
    let res = vfs.resolve(
        Path::new("/work/xyz/hello-world/target.txt"),
        Intent::Read,
        Links::Stop,
        Path::new("/"),
    )?;

    assert_eq!(
        res.host_path().unwrap(),
        host_nested.path().join("target.txt")
    );
    Ok(())
}

#[test]
fn test_host_backing_and_virtual_entry_api() -> io::Result<()> {
    use crate::tracer::vfs::{HostBacking, ResolutionResult, VirtualEntry, VirtualKind};
    use std::ffi::OsString;

    // Host backing accessors
    let host_res = ResolutionResult {
        guest_path: PathBuf::from("/mnt/a"),
        backing: HostBacking::Host(PathBuf::from("/host/a")),
        suppress_syscall: false,
        is_mount_transformed: true,
        file_type: None,
        mutations: Vec::new(),
        post_mutations: Vec::new(),
    };
    assert!(!host_res.is_virtual());
    assert!(host_res.virtual_entry().is_none());
    assert_eq!(host_res.host_path(), Some(Path::new("/host/a")));
    assert_eq!(host_res.try_host_path()?, Path::new("/host/a"));
    assert_eq!(
        host_res.try_host_path_or(libc::EBUSY)?,
        Path::new("/host/a")
    );
    assert_eq!(
        host_res.clone().into_host_path(),
        Some(PathBuf::from("/host/a"))
    );
    assert_eq!(
        host_res.clone().try_into_host_path()?,
        PathBuf::from("/host/a")
    );
    assert_eq!(
        host_res.try_into_host_path_or(libc::EROFS)?,
        PathBuf::from("/host/a")
    );

    // Virtual dir entry accessors (RO and RW)
    let ro_dir = VirtualEntry::dir(false);
    assert!(ro_dir.is_dir());
    assert!(!ro_dir.is_file());
    assert!(!ro_dir.is_symlink());
    assert_eq!(ro_dir.mode, 0o40555);
    assert!(!ro_dir.writable);

    let rw_dir = VirtualEntry::dir(true);
    assert_eq!(rw_dir.mode, 0o40777);
    assert!(rw_dir.writable);

    let virt_file = VirtualEntry {
        kind: VirtualKind::File,
        mode: 0o100444,
        writable: false,
        size: Some(42),
        ino: Some(7),
    };
    assert!(virt_file.is_file());
    assert!(!virt_file.is_dir());
    assert!(!virt_file.is_symlink());

    let virt_link = VirtualEntry {
        kind: VirtualKind::Symlink {
            target: OsString::from("/target"),
        },
        mode: 0o120777,
        writable: false,
        size: None,
        ino: None,
    };
    assert!(virt_link.is_symlink());
    assert!(!virt_link.is_dir());
    assert!(!virt_link.is_file());

    let virt_res = ResolutionResult {
        guest_path: PathBuf::from("/virt"),
        backing: HostBacking::Virtual(ro_dir.clone()),
        suppress_syscall: true,
        is_mount_transformed: true,
        file_type: None,
        mutations: Vec::new(),
        post_mutations: Vec::new(),
    };
    assert!(virt_res.is_virtual());
    assert_eq!(virt_res.virtual_entry(), Some(&ro_dir));
    assert!(virt_res.host_path().is_none());
    assert_eq!(
        virt_res.try_host_path().unwrap_err().raw_os_error(),
        Some(libc::EOPNOTSUPP)
    );
    assert_eq!(
        virt_res
            .try_host_path_or(libc::EBUSY)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EBUSY)
    );
    assert!(virt_res.clone().into_host_path().is_none());
    assert_eq!(
        virt_res
            .clone()
            .try_into_host_path()
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EOPNOTSUPP)
    );
    assert_eq!(
        virt_res
            .try_into_host_path_or(libc::EROFS)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EROFS)
    );

    // Chained `vfs.resolve(...)?.try_into_host_path()?` for both host and virtual ancestor.
    let tmp = TempDir::new()?;
    let host_child = tmp.path().join("child");
    fs::create_dir_all(&host_child)?;
    fs::write(host_child.join("f.txt"), b"ok")?;
    let mut vfs = VFS::default();
    vfs.add_mount(
        PathBuf::from("/v_anc/child"),
        host_child.clone(),
        AccessMode::ReadOnly,
    );
    let chained = vfs
        .resolve(
            Path::new("/v_anc/child/f.txt"),
            Intent::Read,
            Links::Stop,
            Path::new("/"),
        )?
        .try_into_host_path()?;
    assert_eq!(chained, host_child.join("f.txt"));
    let err = vfs
        .resolve(
            Path::new("/v_anc"),
            Intent::Read,
            Links::Stop,
            Path::new("/"),
        )?
        .try_into_host_path()
        .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::EOPNOTSUPP));
    Ok(())
}

#[test]
fn test_vfs_encapsulation_queries() -> io::Result<()> {
    let tmp = TempDir::new()?;
    let lower = tmp.path().join("lower");
    let upper = tmp.path().join("upper");
    let bind_dir = tmp.path().join("bind");
    let child_dir = tmp.path().join("child");
    let id_dir = tmp.path().join("id");
    fs::create_dir_all(lower.join("sub"))?;
    fs::create_dir_all(upper.join("opq_dir"))?;
    fs::create_dir_all(upper.join("plain_dir"))?;
    fs::write(upper.join("opq_dir/.wh..wh..opq"), b"")?;
    fs::create_dir_all(bind_dir.join("decoy_dir"))?;
    fs::write(bind_dir.join("decoy_dir/.wh..wh..opq"), b"")?;
    fs::create_dir_all(&child_dir)?;
    fs::create_dir_all(&id_dir)?;

    let mut vfs = VFS::default();
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/ovl"),
        layers: vec![
            OverlayLayer::Lower {
                path: lower.clone(),
            },
            OverlayLayer::Upper {
                path: upper.clone(),
                work: None,
            },
        ],
    });
    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: PathBuf::from("/ovl/child"),
        host: child_dir.clone(),
        mode: Some(AccessMode::ReadOnly),
    });
    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: PathBuf::from("/bnd"),
        host: bind_dir.clone(),
        mode: Some(AccessMode::ReadWrite),
    });
    vfs.mount_stack.push_last(Mount::Identity {
        mount_point: id_dir.clone(),
        host: id_dir.clone(),
        mode: Some(AccessMode::ReadOnly),
    });
    vfs.mount_stack.push_last(Mount::Empty {
        mount_point: PathBuf::from("/emp"),
    });

    // 1. VFS::same_mount
    assert!(vfs.same_mount(Path::new("/ovl/a"), Path::new("/ovl/b")));
    assert!(vfs.same_mount(Path::new("/outside/a"), Path::new("/outside/b")));
    assert!(!vfs.same_mount(Path::new("/ovl/a"), Path::new("/outside/a")));
    assert!(!vfs.same_mount(Path::new("/ovl/a"), Path::new("/ovl/child/a")));

    // 2. VFS::is_lower_overlay_backing
    assert!(vfs.is_lower_overlay_backing(Path::new("/ovl/sub"), &lower.join("sub")));
    assert!(!vfs.is_lower_overlay_backing(Path::new("/ovl/opq_dir"), &upper.join("opq_dir")));
    assert!(
        !vfs.is_lower_overlay_backing(Path::new("/bnd/decoy_dir"), &bind_dir.join("decoy_dir"))
    );
    assert!(!vfs.is_lower_overlay_backing(Path::new("/outside"), Path::new("/outside")));

    // 3. VFS::needs_virtual_rmdir
    let mk_res = |guest: &str, backing: HostBacking, transformed: bool| ResolutionResult {
        mutations: Vec::new(),
        post_mutations: Vec::new(),
        guest_path: PathBuf::from(guest),
        backing,
        suppress_syscall: false,
        is_mount_transformed: transformed,
        file_type: None,
    };
    assert!(vfs.needs_virtual_rmdir(&mk_res(
        "/bnd/decoy_dir",
        HostBacking::Host(bind_dir.join("decoy_dir")),
        true
    )));
    assert!(vfs.needs_virtual_rmdir(&mk_res(
        "/ovl/opq_dir",
        HostBacking::Host(upper.join("opq_dir")),
        false
    )));
    assert!(!vfs.needs_virtual_rmdir(&mk_res(
        "/ovl/plain_dir",
        HostBacking::Host(upper.join("plain_dir")),
        false
    )));
    assert!(!vfs.needs_virtual_rmdir(&mk_res(
        "/bnd/decoy_dir",
        HostBacking::Host(bind_dir.join("decoy_dir")),
        false
    )));
    assert!(!vfs.needs_virtual_rmdir(&mk_res(
        "/emp",
        HostBacking::Virtual(VirtualEntry::dir(false)),
        false
    )));

    // 4. Filesystem::has_merged_layers
    assert!(
        vfs.find_mount(Path::new("/ovl"))
            .unwrap()
            .has_merged_layers()
    );
    assert!(
        !vfs.find_mount(Path::new("/bnd"))
            .unwrap()
            .has_merged_layers()
    );
    assert!(!vfs.find_mount(&id_dir).unwrap().has_merged_layers());
    assert!(
        !vfs.find_mount(Path::new("/emp"))
            .unwrap()
            .has_merged_layers()
    );

    // Frozen overlay (no writable upper layer) must report false for lower backing.
    vfs.freeze_mount(Path::new("/ovl"))?;
    assert!(!vfs.is_lower_overlay_backing(Path::new("/ovl/sub"), &lower.join("sub")));
    Ok(())
}
