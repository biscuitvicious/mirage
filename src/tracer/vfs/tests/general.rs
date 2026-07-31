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

    let res = vfs.resolve(&canonical_path, Intent::Read, Links::Remain, Path::new("/"))?;
    assert_eq!(res.host_path, canonical_path);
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
        Links::Remain,
        Path::new("/"),
    )?;
    assert!(res.is_virtual);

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
    assert!(res_a.is_virtual);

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
    assert!(res_b.is_virtual);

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
    assert!(res_mount.is_virtual);
    assert_eq!(res_mount.host_path, host_root.path().join("mount"));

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
        Links::Remain,
        Path::new("/"),
    )?;
    assert_eq!(res.host_path, host.path().join("file.txt"));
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
        Links::Remain,
        Path::new("/"),
    )?;
    assert_eq!(res1.host_path, host_root.path().join("app.bin"));

    // 2. Config should be in /work/etc (RW)
    let res2 = vfs.resolve(
        Path::new("/work/etc/config"),
        Intent::Read,
        Links::Remain,
        Path::new("/"),
    )?;
    assert_eq!(res2.host_path, host_etc.path().join("config"));

    // 3. Write to /work/etc works
    let res_w = vfs.resolve(
        Path::new("/work/etc/new.log"),
        Intent::Write,
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res_w.mutations)?;
    assert_eq!(res_w.host_path, host_etc.path().join("new.log"));

    // 4. Write to /work fails
    let res_fail = vfs.resolve(
        Path::new("/work/oops"),
        Intent::Write,
        Links::Remain,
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
        Links::Remain,
        Path::new("/"),
    )?; // Contextless default is /
    // Without cwd context, resolve defaults to / as base directory.
    // Let's simulate cwd context

    // We'll mock mask_host_path/get_virtual_cwd behavior in a real run,
    // but here we just check if the absolute resolution works.
    let res_abs = vfs.resolve(
        &guest_target.join("file.txt"),
        Intent::Read,
        Links::Remain,
        Path::new("/"),
    )?;
    assert_eq!(res_abs.host_path, host_src.path().join("file.txt"));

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
        Links::Remain,
        Path::new("/"),
    )?;

    // "second" should win because it was specified last
    assert_eq!(res.host_path, low2.path().join("precedence.txt"));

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
        Links::Remain,
        Path::new("/"),
    )?;
    vfs.commit(&res_dir.mutations)?;
    fs::create_dir_all(res_dir.host_path)?;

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

    let res = vfs.rename(Path::new("/"), Path::new("/a/a.txt"), Path::new("/b/a.txt"));
    assert!(res.is_ok());
    assert!(h2.path().join("a.txt").exists());

    Ok(())
}

#[test]
fn test_mask_host_path_prefix_safety() {
    let mut vfs = VFS::default();
    vfs.add_mount(
        PathBuf::from("/work"),
        PathBuf::from("/host/work"),
        AccessMode::ReadOnly,
    );

    // Exact match
    assert_eq!(
        vfs.mask_host_path(Path::new("/host/work")),
        PathBuf::from("/work")
    );
    // Sub-path match
    assert_eq!(
        vfs.mask_host_path(Path::new("/host/work/file")),
        PathBuf::from("/work/file")
    );
    // Sibling path match (prefix but not component boundary) - SHOULD RETURN HOST
    // PATH
    assert_eq!(
        vfs.mask_host_path(Path::new("/host/workspace")),
        PathBuf::from("/host/workspace"),
        "Should not match partial component prefix '/host/work' to '/host/workspace'"
    );
}

#[test]
fn test_mask_host_path_best_match() {
    let mut vfs = VFS::default();
    vfs.add_mount(
        PathBuf::from("/"),
        PathBuf::from("/host"),
        AccessMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/sub"),
        PathBuf::from("/host/sub"),
        AccessMode::ReadOnly,
    );

    // Should pick /host/sub mapping over /host mapping
    assert_eq!(
        vfs.mask_host_path(Path::new("/host/sub/file")),
        PathBuf::from("/sub/file")
    );
}

#[test]
fn test_vfs_mask_host_path_overlapping() {
    let mut vfs = VFS::default();
    vfs.add_mount(
        PathBuf::from("/guest/a"),
        PathBuf::from("/host/a"),
        AccessMode::ReadOnly,
    );
    vfs.add_mount(
        PathBuf::from("/guest/a/b"),
        PathBuf::from("/host/a/b"),
        AccessMode::ReadOnly,
    );

    // Should pick the longest host prefix
    assert_eq!(
        vfs.mask_host_path(Path::new("/host/a/b/c")),
        PathBuf::from("/guest/a/b/c")
    );
    assert_eq!(
        vfs.mask_host_path(Path::new("/host/a/x")),
        PathBuf::from("/guest/a/x")
    );
}

#[test]
fn test_mask_host_path_newest_mount_wins() {
    let mut vfs = VFS::default();
    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: "/guest/a".into(),
        host: "/host/a".into(),
        mode: Some(AccessMode::ReadOnly),
    });
    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: "/guest/b".into(),
        host: "/host/a".into(),
        mode: Some(AccessMode::ReadWrite),
    });
    assert_eq!(
        vfs.mask_host_path(Path::new("/host/a/file")),
        PathBuf::from("/guest/b/file"),
    );
}

#[test]
fn test_mask_host_path_shallow_host_shadows_when_pushed_later() {
    let mut vfs = VFS::default();
    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: "/deep".into(),
        host: "/host/a/b".into(),
        mode: Some(AccessMode::ReadOnly),
    });
    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: "/root".into(),
        host: "/host".into(),
        mode: Some(AccessMode::ReadOnly),
    });
    assert_eq!(
        vfs.mask_host_path(Path::new("/host/a/b/file")),
        PathBuf::from("/root/a/b/file"),
    );
}

#[test]
fn test_mask_host_path_no_match_returns_original() {
    let vfs = VFS::default();
    assert_eq!(
        vfs.mask_host_path(Path::new("/some/random/path")),
        PathBuf::from("/some/random/path"),
    );
}

/// Regression test for a real bug in the double-resolve validation: it used
/// to check only that the forward-resolved host path unmaps through the
/// *same filesystem* (`try_unmap_host_path(..).is_some()`), not that it
/// round-trips back to the *same candidate*. That's insufficient when a
/// candidate is shadowed by a deeper-in-guest-space, newer mount whose host
/// backing happens to be a sub-path of the candidate's source mount's host
/// backing.
///
/// Mount table (push order, oldest → newest):
///   M2: /c      -> /base          (unrelated alternate route to /base)
///   M:  /a      -> /base
///   M': /a/sub  -> /base/other    (shadows the /a/sub subtree entirely)
///
/// `find_mount` is newest-wins with no depth preference (matches real mount
/// shadowing semantics), so guest path `/a/sub/*` is served exclusively by
/// M' once it's mounted — M's own `/a/sub/*` is unreachable.
///
/// Query host path `/base/sub/f`:
///   - M's candidate `/a/sub/f` forward-resolves through M' (which shadows
///     `/a/sub`) to `/base/other/f` — a DIFFERENT file. The old "same
///     filesystem" check accepted this anyway, because `/base/other` is a
///     sub-path of M's own host base `/base`. WRONG.
///   - The real, round-tripping name is `/c/sub/f`, reached via M2, which
///     shares M's host base but isn't shadowed by M'.
#[test]
fn test_mask_host_path_round_trip_closure_rejects_shadowed_false_positive() {
    let mut vfs = VFS::default();
    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: "/c".into(),
        host: "/base".into(),
        mode: Some(AccessMode::ReadOnly),
    });
    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: "/a".into(),
        host: "/base".into(),
        mode: Some(AccessMode::ReadOnly),
    });
    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: "/a/sub".into(),
        host: "/base/other".into(),
        mode: Some(AccessMode::ReadOnly),
    });

    assert_eq!(
        vfs.mask_host_path(Path::new("/base/sub/f")),
        PathBuf::from("/c/sub/f"),
        "Should find the real round-tripping name via M2, not the false \
         positive '/a/sub/f' (which actually names '/base/other/f' once \
         M' shadows '/a/sub')",
    );
}

/// A shadowed sub-path with a genuinely *disjoint* host backing has no
/// faithful guest name at all (the content is unreachable through any mount)
/// — `mask_host_path` must fall back to the raw, unvirtualized host path
/// rather than inventing a name.
///
/// Mount table (push order, oldest → newest):
///   A: /work       -> /work_host
///   B: /work/cache -> /cache_host   (disjoint host backing, shadows a
///                                     subtree of A)
#[test]
fn test_mask_host_path_unreachable_shadowed_subpath_falls_back_to_raw() {
    let mut vfs = VFS::default();
    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: "/work".into(),
        host: "/work_host".into(),
        mode: Some(AccessMode::ReadOnly),
    });
    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: "/work/cache".into(),
        host: "/cache_host".into(),
        mode: Some(AccessMode::ReadOnly),
    });

    // /work_host/cache/f lives inside A's backing, at the exact sub-path
    // that B shadows in guest space. No guest path reaches it.
    assert_eq!(
        vfs.mask_host_path(Path::new("/work_host/cache/f")),
        PathBuf::from("/work_host/cache/f"),
        "Unreachable content should fall back to the raw host path",
    );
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
        res.host_path,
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
        res_no_pid.host_path,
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
        Links::Remain,
        Path::new("/"),
    )?;

    assert_eq!(res.host_path, host_nested.path().join("target.txt"));
    Ok(())
}
