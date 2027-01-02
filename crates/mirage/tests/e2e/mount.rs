use std::{ffi::CString, io, os::unix::fs::PermissionsExt, path::Path};

use crate::{GAUNTLET_ENV, gauntlet_lib_test};
use gauntlet::{Result, *};
use nix::errno::Errno;
use rstest::rstest;
use rstest_reuse::apply;

fn raw_mount(
    source: Option<&str>,
    target: &str,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> std::result::Result<(), Errno> {
    let src_c = source.map(|s| CString::new(s).unwrap());
    let tgt_c = CString::new(target).unwrap();
    let fst_c = fstype.map(|s| CString::new(s).unwrap());
    let dat_c = data.map(|s| CString::new(s).unwrap());
    let rc = unsafe {
        libc::mount(
            src_c.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            tgt_c.as_ptr(),
            fst_c.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            flags,
            dat_c
                .as_ref()
                .map_or(std::ptr::null(), |s| s.as_ptr().cast()),
        )
    };
    if rc == 0 { Ok(()) } else { Err(Errno::last()) }
}

fn raw_umount2(target: &str, flags: libc::c_int) -> std::result::Result<(), Errno> {
    let tgt_c = CString::new(target).unwrap();
    let rc = unsafe { libc::umount2(tgt_c.as_ptr(), flags) };
    if rc == 0 { Ok(()) } else { Err(Errno::last()) }
}

/// Verifies `CAP_SYS_ADMIN` gating (`fs/namespace.c: may_mount()`) on
/// `mount(2)` and `umount2(2)`: succeeds under virtual root (`--uid 0`), fails
/// with `EPERM` after dropping `CAP_SYS_ADMIN` via `capset`.
#[apply(gauntlet_lib_test)]
fn test_mount_cap_sys_admin_and_capset_gating(#[case] gauntlet: Gauntlet) -> Result<()> {
    let base = gauntlet.tmp.create_dir("mnt_cap");
    let mnt = base.join("mnt");
    std::fs::create_dir_all(&mnt)?;
    let g = gauntlet
        .with_uid(0)
        .with_mount(MountSpec::bind("/test_mnt").host(&base))
        .with_env("TEST_MNT", "/test_mnt/mnt");

    gauntlet_probe!(&g, |p| {
        #[repr(C)]
        struct CapHeader {
            version: u32,
            pid: i32,
        }
        #[repr(C)]
        #[derive(Clone, Copy, Default)]
        struct CapData {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }
        const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
        const CAP_SYS_ADMIN_BIT: u32 = 21;

        let mnt = std::env::var("TEST_MNT").unwrap();

        // Virtual root (with CAP_SYS_ADMIN) can mount and unmount tmpfs.
        p.expect_eq(
            "mount tmpfs under uid 0",
            raw_mount(Some("tmpfs"), &mnt, Some("tmpfs"), 0, None),
            Ok(()),
        );
        p.expect_eq("umount2 under uid 0", raw_umount2(&mnt, 0), Ok(()));

        // Drop CAP_SYS_ADMIN from effective caps via capset.
        let mut hdr = CapHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data = [CapData::default(); 2];
        p.expect_sys_ok("capget", unsafe {
            sys::capget(&mut hdr as *mut CapHeader, data.as_mut_ptr())
        });
        data[0].effective &= !(1u32 << CAP_SYS_ADMIN_BIT);
        p.expect_sys_ok("capset drop CAP_SYS_ADMIN", unsafe {
            sys::capset(&mut hdr as *mut CapHeader, data.as_ptr())
        });

        p.expect_eq(
            "mount without CAP_SYS_ADMIN -> EPERM",
            raw_mount(Some("tmpfs"), &mnt, Some("tmpfs"), 0, None),
            Err(Errno::EPERM),
        );
        p.expect_eq(
            "umount2 without CAP_SYS_ADMIN -> EPERM",
            raw_umount2(&mnt, 0),
            Err(Errno::EPERM),
        );
    })?;

    Ok(())
}

/// Verifies `tmpfs`, `ramfs`, `MS_BIND` (dir + file + `MS_REC`), `MS_REMOUNT`,
/// `MS_MOVE`, propagation no-ops, `/proc/mounts` & `/proc/self/mountinfo`
/// updates, and kernel-shaped error paths (`ENOTDIR`, `EINVAL`, `ENOENT`,
/// `EFAULT`).
#[apply(gauntlet_lib_test)]
fn test_mount_tmpfs_ramfs_bind_remount_move_and_propagation(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    let base = gauntlet.tmp.create_dir("mnt_core");
    let src_dir = base.join("src");
    let src_file = base.join("src.txt");
    let dst_dir = base.join("dst");
    let dst_file = base.join("dst.txt");
    let moved_dir = base.join("moved");
    let rec_dir = base.join("rec");
    let ram_dir = base.join("ram");
    let ro_dir = base.join("ro");
    let plain_dir = base.join("plain_dir");
    for d in [
        &src_dir, &dst_dir, &moved_dir, &rec_dir, &ram_dir, &ro_dir, &plain_dir,
    ] {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(&src_file, "hello-file")?;
    std::fs::write(&dst_file, "old-dst")?;

    let g = gauntlet
        .with_uid(0)
        .with_mount(MountSpec::bind("/test_mnt").host(&base))
        .with_mount(MountSpec::proc("/proc"))
        .with_env("TEST_BASE", "/test_mnt");

    gauntlet_probe!(&g, |p| {
        let base = std::env::var("TEST_BASE").unwrap();
        let src_dir = format!("{base}/src");
        let src_file = format!("{base}/src.txt");
        let dst_dir = format!("{base}/dst");
        let dst_file = format!("{base}/dst.txt");
        let moved_dir = format!("{base}/moved");
        let rec_dir = format!("{base}/rec");
        let ram_dir = format!("{base}/ram");
        let ro_dir = format!("{base}/ro");

        // 1. tmpfs with mode=0755 and legacy MS_MGC_VAL prefix.
        const MS_MGC_VAL: libc::c_ulong = 0xc0ed_0000;
        p.expect_eq(
            "mount tmpfs with mode=0755",
            raw_mount(
                Some("tmpfs"),
                &src_dir,
                Some("tmpfs"),
                MS_MGC_VAL,
                Some("mode=0755"),
            ),
            Ok(()),
        );
        let mode = std::fs::metadata(&src_dir)
            .map(|m| m.permissions().mode() & 0o7777)
            .unwrap_or(0);
        p.expect_eq("tmpfs mode=0755", mode, 0o755);
        std::fs::write(format!("{src_dir}/a.txt"), "tmpfs-data").unwrap();
        let sub_dir = format!("{src_dir}/sub");
        std::fs::create_dir(&sub_dir).unwrap();
        p.expect_eq(
            "mount sub tmpfs",
            raw_mount(Some("tmpfs"), &sub_dir, Some("tmpfs"), 0, None),
            Ok(()),
        );
        std::fs::write(format!("{sub_dir}/b.txt"), "sub-data").unwrap();

        let mounts_txt = std::fs::read_to_string("/proc/mounts").unwrap();
        p.check(
            "/proc/mounts lists src tmpfs",
            mounts_txt.contains(&format!(" {src_dir} tmpfs ")),
            mounts_txt.clone(),
        );
        let mountinfo_txt = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        p.check(
            "/proc/self/mountinfo lists src tmpfs",
            mountinfo_txt.contains(&format!(" {src_dir} ")) && mountinfo_txt.contains(" - tmpfs "),
            mountinfo_txt,
        );

        // 2. ramfs appears with fstype ramfs in /proc/mounts.
        p.expect_eq(
            "mount ramfs",
            raw_mount(Some("ramfs"), &ram_dir, Some("ramfs"), 0, None),
            Ok(()),
        );
        let mounts_txt = std::fs::read_to_string("/proc/mounts").unwrap();
        p.check(
            "/proc/mounts lists ramfs",
            mounts_txt.contains(&format!(" {ram_dir} ramfs ")),
            mounts_txt,
        );

        // 3. MS_RDONLY tmpfs rejects writes with EROFS.
        p.expect_eq(
            "mount ro tmpfs",
            raw_mount(Some("tmpfs"), &ro_dir, Some("tmpfs"), libc::MS_RDONLY, None),
            Ok(()),
        );
        p.expect_eq(
            "write to ro tmpfs -> EROFS",
            std::fs::write(format!("{ro_dir}/nope"), "x")
                .map_err(|e| e.raw_os_error().unwrap_or(0)),
            Err(libc::EROFS),
        );

        // 4. MS_BIND directory & single-file bind + dir/file mismatch ENOTDIR.
        p.expect_eq(
            "MS_BIND dir -> file -> ENOTDIR",
            raw_mount(Some(&src_dir), &dst_file, None, libc::MS_BIND, None),
            Err(Errno::ENOTDIR),
        );
        p.expect_eq(
            "MS_BIND file -> dir -> ENOTDIR",
            raw_mount(Some(&src_file), &dst_dir, None, libc::MS_BIND, None),
            Err(Errno::ENOTDIR),
        );
        p.expect_eq(
            "MS_BIND file -> file",
            raw_mount(Some(&src_file), &dst_file, None, libc::MS_BIND, None),
            Ok(()),
        );
        p.expect_eq(
            "bound file content",
            std::fs::read_to_string(&dst_file).unwrap(),
            "hello-file".to_string(),
        );
        p.expect_eq(
            "MS_BIND dir -> dir (MS_RDONLY ignored on initial bind)",
            raw_mount(
                Some(&src_dir),
                &dst_dir,
                None,
                libc::MS_BIND | libc::MS_RDONLY,
                None,
            ),
            Ok(()),
        );
        p.expect_eq(
            "bound dir visible",
            std::fs::read_to_string(format!("{dst_dir}/a.txt")).unwrap(),
            "tmpfs-data".to_string(),
        );
        p.expect_eq(
            "bound dir still writable before remount",
            std::fs::write(format!("{dst_dir}/rw.txt"), "ok").map_err(|e| e.raw_os_error()),
            Ok(()),
        );

        // 5. MS_REMOUNT RO/RW and non-mount EINVAL.
        p.expect_eq(
            "MS_REMOUNT non-mount -> EINVAL",
            raw_mount(
                None,
                &format!("{base}/nonexistent_mount_not_real"),
                None,
                libc::MS_REMOUNT,
                None,
            ),
            Err(Errno::ENOENT),
        );
        p.expect_eq(
            "MS_REMOUNT plain dir -> EINVAL",
            raw_mount(
                None,
                &format!("{base}/plain_dir"),
                None,
                libc::MS_REMOUNT,
                None,
            ),
            Err(Errno::EINVAL),
        );
        p.expect_eq(
            "MS_REMOUNT|MS_BIND|MS_RDONLY",
            raw_mount(
                None,
                &dst_dir,
                None,
                libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY,
                None,
            ),
            Ok(()),
        );
        p.expect_eq(
            "write after RO remount -> EROFS",
            std::fs::write(format!("{dst_dir}/blocked"), "x")
                .map_err(|e| e.raw_os_error().unwrap_or(0)),
            Err(libc::EROFS),
        );
        p.expect_eq(
            "MS_REMOUNT|MS_BIND RW",
            raw_mount(None, &dst_dir, None, libc::MS_REMOUNT | libc::MS_BIND, None),
            Ok(()),
        );
        p.expect_eq(
            "write after RW remount",
            std::fs::write(format!("{dst_dir}/unblocked"), "ok").map_err(|e| e.raw_os_error()),
            Ok(()),
        );

        // 6. MS_BIND | MS_REC clones sub-mount.
        p.expect_eq(
            "MS_BIND | MS_REC",
            raw_mount(
                Some(&src_dir),
                &rec_dir,
                None,
                libc::MS_BIND | libc::MS_REC,
                None,
            ),
            Ok(()),
        );
        p.expect_eq(
            "recursive bind sees sub-mount file",
            std::fs::read_to_string(format!("{rec_dir}/sub/b.txt")).unwrap(),
            "sub-data".to_string(),
        );

        // 7. MS_MOVE relocates subtree; invalid moves return EINVAL.
        p.expect_eq(
            "MS_MOVE / -> EINVAL",
            raw_mount(Some("/"), &moved_dir, None, libc::MS_MOVE, None),
            Err(Errno::EINVAL),
        );
        p.expect_eq(
            "MS_MOVE into descendant -> EINVAL",
            raw_mount(
                Some(&rec_dir),
                &format!("{rec_dir}/sub"),
                None,
                libc::MS_MOVE,
                None,
            ),
            Err(Errno::EINVAL),
        );
        p.expect_eq(
            "MS_MOVE non-mount -> EINVAL",
            raw_mount(
                Some(&format!("{base}/plain_dir")),
                &moved_dir,
                None,
                libc::MS_MOVE,
                None,
            ),
            Err(Errno::EINVAL),
        );
        p.expect_eq(
            "MS_MOVE rec_dir -> moved_dir",
            raw_mount(Some(&rec_dir), &moved_dir, None, libc::MS_MOVE, None),
            Ok(()),
        );
        p.expect_eq(
            "moved mount keeps data",
            std::fs::read_to_string(format!("{moved_dir}/a.txt")).unwrap(),
            "tmpfs-data".to_string(),
        );
        p.expect_eq(
            "moved mount keeps sub-mount",
            std::fs::read_to_string(format!("{moved_dir}/sub/b.txt")).unwrap(),
            "sub-data".to_string(),
        );
        p.check(
            "old location no longer has moved data",
            !Path::new(&format!("{rec_dir}/a.txt")).exists(),
            "rec_dir/a.txt still existed after MS_MOVE".to_string(),
        );

        // 8. Propagation no-ops & invalid combos.
        for (name, flag) in [
            ("MS_PRIVATE", libc::MS_PRIVATE),
            ("MS_SHARED", libc::MS_SHARED),
            ("MS_SLAVE", libc::MS_SLAVE),
            ("MS_UNBINDABLE", libc::MS_UNBINDABLE),
            ("MS_PRIVATE|MS_REC", libc::MS_PRIVATE | libc::MS_REC),
        ] {
            p.expect_eq(name, raw_mount(None, &moved_dir, None, flag, None), Ok(()));
        }
        p.expect_eq(
            "MS_PRIVATE|MS_SHARED -> EINVAL",
            raw_mount(
                None,
                &moved_dir,
                None,
                libc::MS_PRIVATE | libc::MS_SHARED,
                None,
            ),
            Err(Errno::EINVAL),
        );
        p.expect_eq(
            "MS_PRIVATE|MS_BIND -> EINVAL",
            raw_mount(
                Some(&src_dir),
                &moved_dir,
                None,
                libc::MS_PRIVATE | libc::MS_BIND,
                None,
            ),
            Err(Errno::EINVAL),
        );

        // 9. EFAULT on NULL target and ENOENT on missing target.
        let rc = unsafe {
            libc::mount(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                std::ptr::null(),
            )
        };
        p.expect_eq(
            "NULL target -> EFAULT",
            if rc == 0 { Ok(()) } else { Err(Errno::last()) },
            Err(Errno::EFAULT),
        );
        p.expect_eq(
            "missing target -> ENOENT",
            raw_mount(
                Some("tmpfs"),
                &format!("{base}/does_not_exist"),
                Some("tmpfs"),
                0,
                None,
            ),
            Err(Errno::ENOENT),
        );

        // Clean up.
        p.expect_eq(
            "umount moved/sub",
            raw_umount2(&format!("{moved_dir}/sub"), 0),
            Ok(()),
        );
        p.expect_eq("umount moved", raw_umount2(&moved_dir, 0), Ok(()));
        p.expect_eq("umount dst", raw_umount2(&dst_dir, 0), Ok(()));
        p.expect_eq("umount dst_file", raw_umount2(&dst_file, 0), Ok(()));
        p.expect_eq("umount sub", raw_umount2(&sub_dir, 0), Ok(()));
        p.expect_eq("umount src", raw_umount2(&src_dir, 0), Ok(()));
        p.expect_eq("umount ram", raw_umount2(&ram_dir, 0), Ok(()));
        p.expect_eq("umount ro", raw_umount2(&ro_dir, 0), Ok(()));
    })?;

    Ok(())
}

/// Verifies dynamic `proc` (preserving `--init` `PidMap`), `sysfs`,
/// `devtmpfs`, and `overlay` (multi-`lowerdir` precedence, CoW upper/workdir,
/// whiteout, missing `workdir` `EINVAL`, and read-only overlay `EROFS`).
#[apply(gauntlet_lib_test)]
fn test_mount_proc_sysfs_devtmpfs_and_overlay(#[case] gauntlet: Gauntlet) -> Result<()> {
    let base = gauntlet.tmp.create_dir("mnt_fs");
    let altproc = base.join("altproc");
    let altsys = base.join("altsys");
    let altdev = base.join("altdev");
    let altpts = base.join("altpts");
    let lo_top = base.join("lo_top");
    let lo_bot = base.join("lo_bot");
    let up = base.join("up");
    let wk = base.join("wk");
    let ovl = base.join("ovl");
    let ovl_ro = base.join("ovl_ro");
    let ro_up = base.join("ro_up");
    for d in [
        &altproc, &altsys, &altdev, &altpts, &lo_top, &lo_bot, &up, &wk, &ovl, &ovl_ro, &ro_up,
    ] {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(lo_top.join("shared.txt"), "top")?;
    std::fs::write(lo_bot.join("shared.txt"), "bot")?;
    std::fs::write(lo_bot.join("only_bot.txt"), "from-bot")?;
    std::fs::write(lo_top.join("to_delete.txt"), "bye")?;

    let g = gauntlet
        .with_uid(0)
        .with_init(true)
        .with_mount(MountSpec::bind("/test_mnt").host(&base))
        .with_mount(MountSpec::bind("/test_ro_up").host(&ro_up).ro())
        .with_env("TEST_BASE", "/test_mnt");

    gauntlet_probe!(&g, |p| {
        let base = std::env::var("TEST_BASE").unwrap();
        let altproc = format!("{base}/altproc");
        let altsys = format!("{base}/altsys");
        let altdev = format!("{base}/altdev");
        let altpts = format!("{base}/altpts");
        let lo_top = format!("{base}/lo_top");
        let lo_bot = format!("{base}/lo_bot");
        let up = format!("{base}/up");
        let wk = format!("{base}/wk");
        let ovl = format!("{base}/ovl");
        let ovl_ro = format!("{base}/ovl_ro");

        // 1. Dynamic proc inherits --init PidMap.
        p.expect_eq(
            "mount proc at /altproc",
            raw_mount(Some("proc"), &altproc, Some("proc"), 0, None),
            Ok(()),
        );
        p.expect_eq(
            "altproc/self -> 1",
            std::fs::read_link(format!("{altproc}/self")).unwrap(),
            std::path::PathBuf::from("1"),
        );
        p.check(
            "altproc/1/comm readable",
            std::fs::read_to_string(format!("{altproc}/1/comm")).is_ok(),
            "failed reading altproc/1/comm".to_string(),
        );

        // 2. sysfs and devtmpfs at custom targets report accurate fstype.
        p.expect_eq(
            "mount sysfs",
            raw_mount(Some("sysfs"), &altsys, Some("sysfs"), 0, None),
            Ok(()),
        );
        p.expect_eq(
            "mount devtmpfs",
            raw_mount(Some("devtmpfs"), &altdev, Some("devtmpfs"), 0, None),
            Ok(()),
        );
        p.expect_eq(
            "mount devpts",
            raw_mount(Some("devpts"), &altpts, Some("devpts"), 0, None),
            Ok(()),
        );
        p.check(
            "altdev/null exists",
            Path::new(&format!("{altdev}/null")).exists(),
            "altdev/null missing".to_string(),
        );
        let mounts_txt = std::fs::read_to_string(format!("{altproc}/mounts")).unwrap();
        p.check(
            "altproc/mounts lists altproc, altsys, altdev, altpts",
            mounts_txt.contains(&format!(" {altproc} proc "))
                && mounts_txt.contains(&format!(" {altsys} sysfs "))
                && mounts_txt.contains(&format!(" {altdev} devtmpfs "))
                && mounts_txt.contains(&format!(" {altpts} devpts ")),
            mounts_txt,
        );

        // 3. overlay with upperdir but no workdir -> EINVAL; RO upperdir -> EROFS.
        p.expect_eq(
            "overlay upperdir without workdir -> EINVAL",
            raw_mount(
                Some("overlay"),
                &ovl,
                Some("overlay"),
                0,
                Some(&format!("lowerdir={lo_top}:{lo_bot},upperdir={up}")),
            ),
            Err(Errno::EINVAL),
        );
        p.expect_eq(
            "overlay with read-only upperdir -> EROFS",
            raw_mount(
                Some("overlay"),
                &ovl,
                Some("overlay"),
                0,
                Some(&format!(
                    "lowerdir={lo_top}:{lo_bot},upperdir=/test_ro_up,workdir={wk}"
                )),
            ),
            Err(Errno::EROFS),
        );

        // 4. Read-write overlay: Linux lowerdir precedence (leftmost wins),
        // CoW write lands in upper, whiteout hides lower file.
        p.expect_eq(
            "mount rw overlay",
            raw_mount(
                Some("overlay"),
                &ovl,
                Some("overlay"),
                0,
                Some(&format!(
                    "lowerdir={lo_top}:{lo_bot},upperdir={up},workdir={wk}"
                )),
            ),
            Ok(()),
        );
        p.expect_eq(
            "leftmost lowerdir wins",
            std::fs::read_to_string(format!("{ovl}/shared.txt")).unwrap(),
            "top".to_string(),
        );
        p.expect_eq(
            "second lowerdir visible",
            std::fs::read_to_string(format!("{ovl}/only_bot.txt")).unwrap(),
            "from-bot".to_string(),
        );
        std::fs::write(format!("{ovl}/shared.txt"), "upper").unwrap();
        p.expect_eq(
            "CoW write visible through overlay",
            std::fs::read_to_string(format!("{ovl}/shared.txt")).unwrap(),
            "upper".to_string(),
        );
        p.expect_eq(
            "lower layer untouched",
            std::fs::read_to_string(format!("{lo_top}/shared.txt")).unwrap(),
            "top".to_string(),
        );
        p.expect_eq(
            "CoW write landed in upper",
            std::fs::read_to_string(format!("{up}/shared.txt")).unwrap(),
            "upper".to_string(),
        );
        std::fs::remove_file(format!("{ovl}/to_delete.txt")).unwrap();
        p.check(
            "deleted lower file hidden",
            !Path::new(&format!("{ovl}/to_delete.txt")).exists(),
            "to_delete.txt still visible".to_string(),
        );
        p.check(
            "lower file still exists on disk",
            Path::new(&format!("{lo_top}/to_delete.txt")).exists(),
            "lo_top/to_delete.txt was mutated".to_string(),
        );

        // 5. Read-only multi-lower overlay (no upperdir) rejects writes.
        p.expect_eq(
            "mount ro overlay",
            raw_mount(
                Some("overlay"),
                &ovl_ro,
                Some("overlay"),
                0,
                Some(&format!("lowerdir={lo_top}:{lo_bot}")),
            ),
            Ok(()),
        );
        p.expect_eq(
            "write to ro overlay -> EROFS",
            std::fs::write(format!("{ovl_ro}/nope"), "x")
                .map_err(|e| e.raw_os_error().unwrap_or(0)),
            Err(libc::EROFS),
        );

        // 6. --init mode seals off host-kernel mount/umount passthrough.
        let plain = format!("{base}/plain");
        std::fs::create_dir(&plain).unwrap();
        p.expect_eq(
            "unsupported ext4 in --init mode -> ENODEV",
            raw_mount(Some("/dev/null"), &plain, Some("ext4"), 0, None),
            Err(Errno::ENODEV),
        );
        p.expect_eq(
            "non-virtual umount2 in --init mode -> EINVAL",
            raw_umount2(&plain, 0),
            Err(Errno::EINVAL),
        );
    })?;

    Ok(())
}

/// Verifies `umount2(2)` busy checks (sub-mount, caller cwd, open FD, and
/// forked child cwd), `MNT_DETACH` subtree detachment, `UMOUNT_NOFOLLOW`,
/// invalid flag rejection, and Phase 4 host passthrough for unsupported
/// filesystems / non-virtual unmounts.
#[apply(gauntlet_lib_test)]
fn test_umount2_busy_detach_nofollow_and_passthrough(#[case] gauntlet: Gauntlet) -> Result<()> {
    let base = gauntlet.tmp.create_dir("umount_test");
    let mnt = base.join("mnt");
    let link = base.join("mnt_link");
    let not_mnt = base.join("not_a_mount");
    for d in [&mnt, &not_mnt] {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(mnt.join("under.txt"), "underlying")?;
    std::os::unix::fs::symlink("/test_mnt/mnt", &link)?;

    let g = gauntlet
        .with_uid(0)
        .with_mount(MountSpec::bind("/test_mnt").host(&base))
        .with_mount(MountSpec::proc("/proc"))
        .with_env("TEST_BASE", "/test_mnt");

    gauntlet_probe!(&g, |p| {
        let base = std::env::var("TEST_BASE").unwrap();
        let mnt = format!("{base}/mnt");
        let link = format!("{base}/mnt_link");
        let not_mnt = format!("{base}/not_a_mount");
        let saved_cwd = std::env::current_dir().unwrap();

        // 1. Invalid flags.
        p.expect_eq(
            "unknown flag -> EINVAL",
            raw_umount2(&mnt, 0x100),
            Err(Errno::EINVAL),
        );
        p.expect_eq(
            "MNT_EXPIRE|MNT_DETACH -> EINVAL",
            raw_umount2(&mnt, libc::MNT_EXPIRE | libc::MNT_DETACH),
            Err(Errno::EINVAL),
        );
        p.expect_eq(
            "MNT_EXPIRE|MNT_FORCE -> EINVAL",
            raw_umount2(&mnt, libc::MNT_EXPIRE | libc::MNT_FORCE),
            Err(Errno::EINVAL),
        );

        // 2. Mount tmpfs, verify busy checks.
        p.expect_eq(
            "mount mnt",
            raw_mount(Some("tmpfs"), &mnt, Some("tmpfs"), 0, None),
            Ok(()),
        );
        p.check(
            "underlying file masked",
            !Path::new(&format!("{mnt}/under.txt")).exists(),
            "under.txt visible through tmpfs".to_string(),
        );
        let sub = format!("{mnt}/sub");
        std::fs::create_dir(&sub).unwrap();
        p.expect_eq(
            "mount sub",
            raw_mount(Some("tmpfs"), &sub, Some("tmpfs"), 0, None),
            Ok(()),
        );
        p.expect_eq(
            "busy due to submount",
            raw_umount2(&mnt, 0),
            Err(Errno::EBUSY),
        );
        p.expect_eq("umount sub", raw_umount2(&sub, 0), Ok(()));

        // Caller cwd inside mnt -> EBUSY.
        std::env::set_current_dir(&mnt).unwrap();
        p.expect_eq(
            "busy due to caller cwd",
            raw_umount2(&mnt, 0),
            Err(Errno::EBUSY),
        );
        std::env::set_current_dir(&saved_cwd).unwrap();

        // Open FD inside mnt -> EBUSY.
        let held_file = std::fs::File::create(format!("{mnt}/held")).unwrap();
        p.expect_eq(
            "busy due to open fd",
            raw_umount2(&mnt, 0),
            Err(Errno::EBUSY),
        );
        drop(held_file);

        // UMOUNT_NOFOLLOW on symlink -> EINVAL; without flag follows symlink.
        p.expect_eq(
            "UMOUNT_NOFOLLOW on symlink -> EINVAL",
            raw_umount2(&link, libc::UMOUNT_NOFOLLOW),
            Err(Errno::EINVAL),
        );
        p.expect_eq("umount via symlink", raw_umount2(&link, 0), Ok(()));
        p.expect_eq(
            "underlying file restored after umount",
            std::fs::read_to_string(format!("{mnt}/under.txt")).unwrap(),
            "underlying".to_string(),
        );

        // 3. Cross-process busy child cwd -> EBUSY, then MNT_DETACH succeeds.
        p.expect_eq(
            "remount mnt",
            raw_mount(Some("tmpfs"), &mnt, Some("tmpfs"), 0, None),
            Ok(()),
        );
        let mut ready = [0i32; 2];
        let mut go = [0i32; 2];
        unsafe {
            assert_eq!(libc::pipe(ready.as_mut_ptr()), 0);
            assert_eq!(libc::pipe(go.as_mut_ptr()), 0);
        }
        let mnt_c = CString::new(mnt.as_str()).unwrap();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe {
                libc::close(ready[0]);
                libc::close(go[1]);
                if libc::chdir(mnt_c.as_ptr()) != 0 {
                    libc::_exit(10);
                }
                let b = 1u8;
                libc::write(ready[1], (&b as *const u8).cast(), 1);
                let mut wait_b = 0u8;
                libc::read(go[0], (&mut wait_b as *mut u8).cast(), 1);
                libc::_exit(0);
            }
        }
        unsafe {
            libc::close(ready[1]);
            libc::close(go[0]);
            let mut b = 0u8;
            assert_eq!(libc::read(ready[0], (&mut b as *mut u8).cast(), 1), 1);
            libc::close(ready[0]);
        }
        p.expect_eq(
            "busy due to child cwd",
            raw_umount2(&mnt, 0),
            Err(Errno::EBUSY),
        );
        p.expect_eq(
            "MNT_DETACH succeeds despite busy child",
            raw_umount2(&mnt, libc::MNT_DETACH),
            Ok(()),
        );
        unsafe {
            let b = 1u8;
            libc::write(go[1], (&b as *const u8).cast(), 1);
            libc::close(go[1]);
            let mut st = 0i32;
            libc::waitpid(pid, &mut st, 0);
        }

        // 4. Phase 4 host passthrough for unsupported fstype & non-virtual umount2.
        let ext4_res = raw_mount(Some("/dev/null"), &not_mnt, Some("ext4"), 0, None);
        p.check(
            "unsupported ext4 mount passed through to host kernel",
            matches!(
                ext4_res,
                Err(Errno::EPERM | Errno::ENOTBLK | Errno::EINVAL | Errno::ENODEV | Errno::EACCES)
            ),
            format!("unexpected ext4 result: {ext4_res:?}"),
        );
        let um_res = raw_umount2(&not_mnt, 0);
        p.check(
            "non-virtual umount2 passed through to host kernel",
            matches!(um_res, Err(Errno::EPERM | Errno::EINVAL)),
            format!("unexpected non-virtual umount2 result: {um_res:?}"),
        );
        p.expect_eq(
            "pure virtual non-mount umount2 -> EINVAL",
            raw_umount2("/proc/mounts", 0),
            Err(Errno::EINVAL),
        );

        let _ = io::Result::Ok(());
    })?;

    Ok(())
}

/// Verifies guest `mount(8)` and `umount(8)` CLI binaries end-to-end:
/// BusyBox inside Alpine `--rootfs --uid 0` (both binary and library backends)
/// and host `util-linux` `mount(8)` (falling back from `fsopen`/`open_tree`
/// `ENOSYS` to `mount(2)`).
#[rstest]
#[case::binary(true)]
#[case::library(false)]
fn test_mount_cli_binaries_alpine_and_host(#[case] use_binary: bool) -> Result<()> {
    let base = Gauntlet::bare(&GAUNTLET_ENV);
    let base = if use_binary {
        base.via_binary()
    } else {
        base.via_library()
    };
    let alpine_parent = base.tmp.create_dir("alpine_parent");
    let alpine_tmp = gauntlet::alpine::AlpineTar::new(GAUNTLET_ENV.alpine.tar_path())
        .install_in_tmp_dir_in(&alpine_parent)?;
    let alpine_path = alpine_tmp.path().to_path_buf();

    base.with_rootfs(&alpine_path)
        .with_uid(0)
        .run_sh(
            "set -e
mkdir -p /mnt/t1 /mnt/t2
mount -t tmpfs tmpfs /mnt/t1
echo hello > /mnt/t1/f.txt
grep -q ' /mnt/t1 tmpfs ' /proc/mounts
mount -o bind /mnt/t1 /mnt/t2
test \"$(cat /mnt/t2/f.txt)\" = hello
mount -o remount,ro /mnt/t2
! touch /mnt/t2/nope 2>/dev/null
umount /mnt/t2
umount /mnt/t1
! grep -q ' /mnt/t1 tmpfs ' /proc/mounts
echo alpine_mount_ok",
        )
        .ok()
        .stdout(|o| o.has_line("alpine_mount_ok"));

    #[cfg(not(target_os = "android"))]
    {
        if std::process::Command::new("mount")
            .arg("--version")
            .output()
            .is_ok()
        {
            let mnt = base.tmp.create_dir("host_cli_mnt");
            let script = format!(
                "set -e
mount -t tmpfs tmpfs {m}
echo ok > {m}/f
test \"$(cat {m}/f)\" = ok
umount {m}
echo host_mount_ok",
                m = mnt.display()
            );
            base.with_uid(0)
                .with_mount(MountSpec::proc("/proc"))
                .run_sh(script)
                .ok()
                .stdout(|o| o.has_line("host_mount_ok"));
        }
    }

    Ok(())
}

/// Verifies `/proc/self/fd/<n>` magic-link expansion in `mount(2)`/`umount2(2)`,
/// `name_to_handle_at` returning `EOPNOTSUPP` on virtualized paths, and distinct
/// per-mount `st_dev` / `stx_mnt_id` values matching `/proc/self/mountinfo`.
#[apply(gauntlet_lib_test)]
fn test_mount_via_proc_self_fd_and_mount_point_identity(#[case] gauntlet: Gauntlet) -> Result<()> {
    let base = gauntlet.tmp.create_dir("mnt_proc_fd");
    let sub = base.join("sub");
    std::fs::create_dir_all(&sub)?;

    let g = gauntlet
        .with_uid(0)
        .with_mount(MountSpec::proc("/proc"))
        .with_mount(MountSpec::bind("/test_mnt").host(&base));

    gauntlet_probe!(&g, |p| {
        const STATX_MNT_ID: u32 = 0x0000_1000;
        const STATX_MNT_ID_UNIQUE: u32 = 0x0000_4000;
        const STATX_ATTR_MOUNT_ROOT: u64 = 0x0000_2000;
        const UMOUNT_NOFOLLOW: libc::c_int = 8;

        #[repr(C)]
        struct FileHandle {
            handle_bytes: u32,
            handle_type: i32,
            f_handle: [u8; 64],
        }

        fn parse_mountinfo_id_and_dev(target: &str) -> Option<(u64, u64)> {
            let content = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
            for line in content.lines() {
                let mut parts = line.split_whitespace();
                let id = parts.next()?.parse::<u64>().ok()?;
                let _parent = parts.next()?;
                let dev = parts.next()?;
                let _root = parts.next()?;
                let mp = parts.next()?;
                if mp == target {
                    let (maj_s, min_s) = dev.split_once(':')?;
                    let maj = maj_s.parse::<u32>().ok()?;
                    let min = min_s.parse::<u32>().ok()?;
                    let dev_num = libc::makedev(maj, min) as u64;
                    return Some((id, dev_num));
                }
            }
            None
        }

        fn call_statx(
            path: &str,
            req_mask: u32,
        ) -> std::result::Result<(u32, u64, u64, u64, u64), Errno> {
            let c_path = CString::new(path).unwrap();
            let mut stx: libc::statx = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::statx(
                    libc::AT_FDCWD,
                    c_path.as_ptr(),
                    0,
                    libc::STATX_BASIC_STATS | req_mask,
                    &mut stx,
                )
            };
            if rc != 0 {
                return Err(Errno::last());
            }
            let dev = libc::makedev(stx.stx_dev_major, stx.stx_dev_minor) as u64;
            Ok((
                stx.stx_mask,
                dev,
                stx.stx_mnt_id,
                stx.stx_attributes,
                stx.stx_attributes_mask,
            ))
        }

        fn call_name_to_handle_at(
            dirfd: libc::c_int,
            path: &str,
            flags: libc::c_int,
        ) -> std::result::Result<(), Errno> {
            let c_path = CString::new(path).unwrap();
            let mut handle = FileHandle {
                handle_bytes: 64,
                handle_type: 0,
                f_handle: [0u8; 64],
            };
            let mut mnt_id: libc::c_int = 0;
            let rc = unsafe {
                sys::name_to_handle_at(
                    dirfd,
                    c_path.as_ptr(),
                    (&mut handle as *mut FileHandle).cast::<libc::c_void>(),
                    &mut mnt_id,
                    flags,
                )
            };
            rc.map(|_| ())
        }

        // Open /test_mnt/sub with O_PATH | O_CLOEXEC and mount via /proc/self/fd/<fd>.
        let c_sub = CString::new("/test_mnt/sub").unwrap();
        let fd = unsafe { libc::open(c_sub.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        p.check(
            "open O_PATH /test_mnt/sub",
            fd >= 0,
            format!("fd={fd} errno={}", Errno::last()),
        );
        let fd_path = format!("/proc/self/fd/{fd}");

        p.expect_eq(
            "mount tmpfs via /proc/self/fd/<n>",
            raw_mount(Some("tmpfs"), &fd_path, Some("tmpfs"), 0, None),
            Ok(()),
        );

        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        p.check(
            "mountinfo records /test_mnt/sub (not /proc/self/fd/<n>)",
            mountinfo.lines().any(|l| {
                let mut it = l.split_whitespace();
                it.nth(4) == Some("/test_mnt/sub")
            }) && !mountinfo.contains("/proc/self/fd/"),
            format!("mountinfo:\n{mountinfo}"),
        );

        // name_to_handle_at on virtual /proc and AT_EMPTY_PATH on virtualized fd -> EOPNOTSUPP.
        p.expect_eq(
            "name_to_handle_at /proc -> EOPNOTSUPP",
            call_name_to_handle_at(libc::AT_FDCWD, "/proc", 0),
            Err(Errno::EOPNOTSUPP),
        );
        p.expect_eq(
            "name_to_handle_at AT_EMPTY_PATH /test_mnt/sub -> EOPNOTSUPP",
            call_name_to_handle_at(fd, "", libc::AT_EMPTY_PATH),
            Err(Errno::EOPNOTSUPP),
        );

        // stat & statx report distinct per-mount st_dev and stx_mnt_id matching mountinfo.
        let (proc_id, proc_dev) = parse_mountinfo_id_and_dev("/proc").unwrap();
        let (mnt_id, mnt_dev) = parse_mountinfo_id_and_dev("/test_mnt").unwrap();
        let (sub_id, sub_dev) = parse_mountinfo_id_and_dev("/test_mnt/sub").unwrap();
        p.check(
            "mount_ids are distinct",
            proc_id != mnt_id && mnt_id != sub_id && proc_id != sub_id,
            format!("ids: proc={proc_id} mnt={mnt_id} sub={sub_id}"),
        );

        for (path, want_id, want_dev) in [
            ("/proc", proc_id, proc_dev),
            ("/test_mnt", mnt_id, mnt_dev),
            ("/test_mnt/sub", sub_id, sub_dev),
        ] {
            let c_p = CString::new(path).unwrap();
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let st_rc = unsafe { libc::stat(c_p.as_ptr(), &mut st) };
            p.expect_eq(&format!("stat {path}"), st_rc, 0);
            p.expect_eq(
                &format!("stat({path}).st_dev matches mountinfo"),
                st.st_dev as u64,
                want_dev,
            );

            let (mask, dev, got_id, attrs, attrs_mask) = call_statx(path, STATX_MNT_ID).unwrap();
            p.check(
                &format!("statx({path}, STATX_MNT_ID) sets mask"),
                (mask & STATX_MNT_ID) != 0,
                format!("mask={mask:#x}"),
            );
            p.expect_eq(&format!("statx({path}).dev"), dev, want_dev);
            p.expect_eq(&format!("statx({path}).mnt_id"), got_id, want_id);
            p.check(
                &format!("statx({path}) reports STATX_ATTR_MOUNT_ROOT"),
                (attrs_mask & STATX_ATTR_MOUNT_ROOT) != 0 && (attrs & STATX_ATTR_MOUNT_ROOT) != 0,
                format!("attrs={attrs:#x} attrs_mask={attrs_mask:#x}"),
            );

            let (um_mask, _dev, um_id, _, _) = call_statx(path, STATX_MNT_ID_UNIQUE).unwrap();
            p.check(
                &format!("statx({path}, STATX_MNT_ID_UNIQUE) sets mask"),
                (um_mask & STATX_MNT_ID_UNIQUE) != 0,
                format!("mask={um_mask:#x}"),
            );
            p.expect_eq(&format!("statx({path}).mnt_id_unique"), um_id, want_id);
        }

        // Non-mount child directory reports STATX_ATTR_MOUNT_ROOT cleared.
        std::fs::create_dir("/test_mnt/sub/inner").expect("mkdir /test_mnt/sub/inner");
        let (_im, _idev, _iid, inner_attrs, inner_attrs_mask) =
            call_statx("/test_mnt/sub/inner", STATX_MNT_ID).unwrap();
        p.check(
            "statx(/test_mnt/sub/inner) clears STATX_ATTR_MOUNT_ROOT",
            (inner_attrs_mask & STATX_ATTR_MOUNT_ROOT) != 0
                && (inner_attrs & STATX_ATTR_MOUNT_ROOT) == 0,
            format!("attrs={inner_attrs:#x} attrs_mask={inner_attrs_mask:#x}"),
        );
        std::fs::remove_dir("/test_mnt/sub/inner").expect("rmdir /test_mnt/sub/inner");

        // umount2 with UMOUNT_NOFOLLOW rejects magic link with EINVAL; normal
        // umount2 while `fd` is still open fails with EBUSY; MNT_DETACH succeeds.
        p.expect_eq(
            "umount2(/proc/self/fd/<n>, UMOUNT_NOFOLLOW) -> EINVAL",
            raw_umount2(&fd_path, UMOUNT_NOFOLLOW),
            Err(Errno::EINVAL),
        );
        p.expect_eq(
            "umount2(/proc/self/fd/<n>, 0) while fd open -> EBUSY",
            raw_umount2(&fd_path, 0),
            Err(Errno::EBUSY),
        );
        p.expect_eq(
            "umount2(/proc/self/fd/<n>, MNT_DETACH) -> Ok",
            raw_umount2(&fd_path, libc::MNT_DETACH),
            Ok(()),
        );

        unsafe { libc::close(fd) };
    })?;

    Ok(())
}

/// Verifies pure virtual `cgroup2` mounting, `CGROUP2_SUPER_MAGIC`, control
/// file seeding on `mkdir`, process migration via `cgroup.procs` and
/// `/proc/self/cgroup`, `ENOTEMPTY` on non-empty `rmdir`, cleanup `rmdir`, and
/// `umount2`.
#[apply(gauntlet_lib_test)]
fn test_cgroup2_mount_hierarchy_and_proc_cgroup(#[case] gauntlet: Gauntlet) -> Result<()> {
    let base = gauntlet.tmp.create_dir("mnt_cgroup2");
    let cg_dir = base.join("cgroup");
    std::fs::create_dir_all(&cg_dir)?;

    let g = gauntlet
        .with_uid(0)
        .with_init(true)
        .with_mount(MountSpec::proc("/proc"))
        .with_mount(MountSpec::bind("/test_mnt").host(&base));

    gauntlet_probe!(&g, |p| {
        const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;
        let cg = "/test_mnt/cgroup";

        p.expect_eq(
            "mount cgroup2",
            raw_mount(Some("cgroup2"), cg, Some("cgroup2"), 0, None),
            Ok(()),
        );

        // Check statfs magic.
        let c_cg = CString::new(cg).unwrap();
        let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
        let sfs_rc = unsafe { libc::statfs(c_cg.as_ptr(), &mut sfs) };
        p.expect_eq("statfs cgroup2", sfs_rc, 0);
        p.expect_eq("cgroup2 f_type", sfs.f_type as i64, CGROUP2_SUPER_MAGIC);

        // Check /proc/mounts and /proc/self/mountinfo report cgroup2.
        let mounts = std::fs::read_to_string("/proc/mounts").unwrap();
        p.check(
            "/proc/mounts lists cgroup2",
            mounts
                .lines()
                .any(|l| l.contains(" /test_mnt/cgroup cgroup2 ")),
            format!("mounts:\n{mounts}"),
        );
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        p.check(
            "/proc/self/mountinfo lists cgroup2",
            mountinfo
                .lines()
                .any(|l| l.contains(" /test_mnt/cgroup ") && l.contains(" - cgroup2 ")),
            format!("mountinfo:\n{mountinfo}"),
        );

        // Core control files exist at root.
        for name in [
            "cgroup.controllers",
            "cgroup.subtree_control",
            "cgroup.procs",
            "cgroup.threads",
            "cgroup.events",
            "cgroup.type",
            "cgroup.stat",
        ] {
            let full = format!("{cg}/{name}");
            p.check(
                &format!("root control file {name} exists"),
                Path::new(&full).is_file(),
                format!("missing {full}"),
            );
        }

        // mkdir seeds control files.
        let scope = format!("{cg}/init.scope");
        std::fs::create_dir(&scope).expect("mkdir init.scope");
        for name in [
            "cgroup.controllers",
            "cgroup.subtree_control",
            "cgroup.procs",
            "cgroup.threads",
            "cgroup.events",
            "cgroup.type",
            "cgroup.stat",
        ] {
            let full = format!("{scope}/{name}");
            p.check(
                &format!("init.scope control file {name} exists"),
                Path::new(&full).is_file(),
                format!("missing {full}"),
            );
        }

        // Move self ("0\n") into init.scope.
        std::fs::write(format!("{scope}/cgroup.procs"), "0\n").expect("write cgroup.procs");
        let self_cg = std::fs::read_to_string("/proc/self/cgroup").unwrap();
        p.expect_eq(
            "/proc/self/cgroup after move",
            self_cg.as_str(),
            "0::/init.scope\n",
        );

        let my_pid = unsafe { libc::getpid() }.to_string();
        let procs = std::fs::read_to_string(format!("{scope}/cgroup.procs")).unwrap();
        p.check(
            "init.scope/cgroup.procs contains guest pid",
            procs.lines().any(|l| l.trim() == my_pid),
            format!("procs={procs:?}, my_pid={my_pid}"),
        );
        let events = std::fs::read_to_string(format!("{scope}/cgroup.events")).unwrap();
        p.check(
            "init.scope/cgroup.events populated 1",
            events.contains("populated 1"),
            format!("events={events:?}"),
        );

        // Child dir blocks rmdir with ENOTEMPTY.
        let child = format!("{scope}/child");
        std::fs::create_dir(&child).expect("mkdir child");
        let c_scope = CString::new(scope.as_str()).unwrap();
        let rmdir_nonempty = unsafe { libc::rmdir(c_scope.as_ptr()) };
        let err = if rmdir_nonempty == 0 {
            Ok(())
        } else {
            Err(Errno::last())
        };
        p.expect_eq(
            "rmdir non-empty cgroup -> ENOTEMPTY",
            err,
            Err(Errno::ENOTEMPTY),
        );

        std::fs::remove_dir(&child).expect("rmdir child");
        std::fs::write(format!("{cg}/cgroup.procs"), "0\n").expect("move self back to root");
        p.expect_eq(
            "/proc/self/cgroup back at root",
            std::fs::read_to_string("/proc/self/cgroup")
                .unwrap()
                .as_str(),
            "0::/\n",
        );

        std::fs::remove_dir(&scope).expect("rmdir empty init.scope with seeded files");

        // Inotify safety: reading cgroup.events must not trigger spurious IN_MODIFY,
        // while a child exiting from the cgroup transitions populated 1 -> 0 and
        // notifies watchers.
        let watch_scope = format!("{cg}/watch.scope");
        std::fs::create_dir(&watch_scope).expect("mkdir watch.scope");
        let events_file = format!("{watch_scope}/cgroup.events");
        let ino_fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        p.check("inotify_init1 ok", ino_fd >= 0, format!("ino_fd={ino_fd}"));
        let c_ev = CString::new(events_file.as_str()).unwrap();
        let wd = unsafe { libc::inotify_add_watch(ino_fd, c_ev.as_ptr(), libc::IN_MODIFY) };
        p.check("inotify_add_watch ok", wd >= 0, format!("wd={wd}"));

        let drain_ino = |fd: i32| -> usize {
            let mut total = 0usize;
            let mut buf = [0u8; 512];
            loop {
                let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                if n <= 0 {
                    break;
                }
                total += n as usize;
            }
            total
        };
        let _ = std::fs::read_to_string(&events_file).unwrap();
        let _ = std::fs::read_to_string(&events_file).unwrap();
        p.expect_eq(
            "reading cgroup.events fires zero IN_MODIFY",
            drain_ino(ino_fd),
            0,
        );

        let c_pid = unsafe { libc::fork() };
        if c_pid < 0 {
            return Err("fork failed".to_string());
        }
        if c_pid == 0 {
            let _ = std::fs::write(format!("{watch_scope}/cgroup.procs"), "0\n");
            unsafe { libc::_exit(0) };
        }
        let mut st = 0i32;
        unsafe { libc::waitpid(c_pid, &mut st, 0) };
        p.check(
            "child move+exit triggers IN_MODIFY on cgroup.events",
            drain_ino(ino_fd) > 0,
            "expected IN_MODIFY after child entered and exited watch.scope".to_string(),
        );
        let ev_after = std::fs::read_to_string(&events_file).unwrap();
        p.check(
            "watch.scope cgroup.events populated 0 after child exit",
            ev_after.contains("populated 0"),
            format!("events={ev_after:?}"),
        );
        unsafe { libc::close(ino_fd) };
        std::fs::remove_dir(&watch_scope).expect("rmdir watch.scope");

        p.expect_eq("umount2 cgroup2", raw_umount2(cg, 0), Ok(()));
    })?;

    Ok(())
}

/// Verifies virtual `CAP_DAC_OVERRIDE` lets guest `uid=0` open mode `0o000` and
/// `0o100` (e.g. Void `runit`'s `/run/runit/stopit`) files on writable mounts
/// while preserving the original file permissions on disk.
#[apply(gauntlet_lib_test)]
fn test_cap_dac_override_open_low_mode_file_preserves_mode(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    let base = gauntlet.tmp.create_dir("mnt_dac_override");
    let g = gauntlet
        .with_uid(0)
        .with_mount(MountSpec::bind("/test_dac").host(&base));

    gauntlet_probe!(&g, |p| {
        let f0 = "/test_dac/mode000";
        let c0 = CString::new(f0).unwrap();
        let fd = unsafe {
            libc::open(
                c0.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
                0o600,
            )
        };
        p.check(
            "create mode000 file",
            fd >= 0,
            format!("errno={}", Errno::last()),
        );
        unsafe { libc::close(fd) };
        p.expect_eq("chmod 0o000", unsafe { libc::chmod(c0.as_ptr(), 0o000) }, 0);

        let wfd = unsafe { libc::open(c0.as_ptr(), libc::O_WRONLY) };
        p.check(
            "open O_WRONLY on mode 0o000 under uid 0",
            wfd >= 0,
            format!("wfd={wfd} errno={}", Errno::last()),
        );
        if wfd >= 0 {
            let msg = b"hello";
            let nw = unsafe { libc::write(wfd, msg.as_ptr().cast(), msg.len()) };
            p.expect_eq("write mode000", nw, msg.len() as isize);
            unsafe { libc::close(wfd) };
        }

        let rfd = unsafe { libc::open(c0.as_ptr(), libc::O_RDONLY) };
        p.check(
            "open O_RDONLY on mode 0o000 under uid 0",
            rfd >= 0,
            format!("rfd={rfd} errno={}", Errno::last()),
        );
        if rfd >= 0 {
            let mut buf = [0u8; 16];
            let nr = unsafe { libc::read(rfd, buf.as_mut_ptr().cast(), buf.len()) };
            p.expect_eq("read mode000", nr, 5);
            p.expect_eq("read mode000 content", &buf[..5], b"hello");
            unsafe { libc::close(rfd) };
        }

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        p.expect_eq(
            "stat mode000",
            unsafe { libc::stat(c0.as_ptr(), &mut st) },
            0,
        );
        p.expect_eq(
            "mode000 permissions preserved",
            (st.st_mode & 0o7777) as u32,
            0o000,
        );

        // Repeat for mode 0o100 (matching Void `runit`'s `/run/runit/stopit`).
        let f1 = "/test_dac/stopit";
        let c1 = CString::new(f1).unwrap();
        let fd1 = unsafe {
            libc::open(
                c1.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
                0o600,
            )
        };
        p.check(
            "create stopit",
            fd1 >= 0,
            format!("errno={}", Errno::last()),
        );
        unsafe { libc::close(fd1) };
        p.expect_eq("chmod 0o100", unsafe { libc::chmod(c1.as_ptr(), 0o100) }, 0);

        let sfd = unsafe { libc::open(c1.as_ptr(), libc::O_WRONLY | libc::O_CREAT, 0o600) };
        p.check(
            "open O_WRONLY|O_CREAT on mode 0o100 under uid 0",
            sfd >= 0,
            format!("sfd={sfd} errno={}", Errno::last()),
        );
        if sfd >= 0 {
            unsafe { libc::close(sfd) };
        }
        let mut st1: libc::stat = unsafe { std::mem::zeroed() };
        p.expect_eq(
            "stat stopit",
            unsafe { libc::stat(c1.as_ptr(), &mut st1) },
            0,
        );
        p.expect_eq(
            "stopit mode 0o100 preserved",
            (st1.st_mode & 0o7777) as u32,
            0o100,
        );
    })?;

    Ok(())
}

/// Verifies `clone3(CLONE_INTO_CGROUP)` places the child into the virtual
/// `Cgroup2Filesystem` cgroup (instead of failing with `EBADF`), unreaped
/// zombies remain visible in `/proc/<pid>` until reaped, and
/// `/proc/self/oom_score_adj` is not rejected with `EROFS`.
#[apply(gauntlet_lib_test)]
fn test_clone3_into_cgroup_zombie_proc_and_oom_score_adj(#[case] gauntlet: Gauntlet) -> Result<()> {
    let base = gauntlet.tmp.create_dir("mnt_clone3_cg");
    let cg_dir = base.join("cgroup");
    std::fs::create_dir_all(&cg_dir)?;

    let g = gauntlet
        .with_uid(0)
        .with_init(true)
        .with_mount(MountSpec::proc("/proc"))
        .with_mount(MountSpec::bind("/test_mnt").host(&base));

    gauntlet_probe!(&g, |p| {
        const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

        #[repr(C)]
        #[derive(Default)]
        struct CloneArgs {
            flags: u64,
            pidfd: u64,
            child_tid: u64,
            parent_tid: u64,
            exit_signal: u64,
            stack: u64,
            stack_size: u64,
            tls: u64,
            set_tid: u64,
            set_tid_size: u64,
            cgroup: u64,
        }

        let cg = "/test_mnt/cgroup";
        let scope = format!("{cg}/svc.scope");
        p.expect_eq(
            "mount cgroup2",
            raw_mount(Some("cgroup2"), cg, Some("cgroup2"), 0, None),
            Ok(()),
        );
        std::fs::create_dir(&scope).expect("mkdir svc.scope");

        let c_scope = CString::new(scope.as_str()).unwrap();
        let cg_fd = unsafe {
            libc::open(
                c_scope.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        p.check(
            "open svc.scope dirfd",
            cg_fd >= 0,
            format!("errno={}", Errno::last()),
        );

        let mut pipe_fds = [0i32; 2];
        p.expect_eq("pipe", unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);

        let cl_args = CloneArgs {
            flags: CLONE_INTO_CGROUP,
            exit_signal: libc::SIGCHLD as u64,
            cgroup: cg_fd as u64,
            ..Default::default()
        };
        let child_res = unsafe {
            sys::clone3(
                (&cl_args as *const CloneArgs).cast::<libc::c_void>(),
                std::mem::size_of::<CloneArgs>(),
            )
        };
        match child_res {
            Ok(0) => {
                unsafe { libc::close(pipe_fds[0]) };
                let cg_data = std::fs::read("/proc/self/cgroup").unwrap_or_default();
                let _ = unsafe { libc::write(pipe_fds[1], cg_data.as_ptr().cast(), cg_data.len()) };
                unsafe { libc::close(pipe_fds[1]) };
                unsafe { libc::_exit(0) };
            }
            Ok(child_pid) => {
                unsafe { libc::close(pipe_fds[1]) };
                let mut buf = [0u8; 128];
                let n = unsafe { libc::read(pipe_fds[0], buf.as_mut_ptr().cast(), buf.len()) };
                unsafe { libc::close(pipe_fds[0]) };
                let got = if n > 0 {
                    String::from_utf8_lossy(&buf[..n as usize]).into_owned()
                } else {
                    String::new()
                };
                p.expect_eq("child /proc/self/cgroup", got.as_str(), "0::/svc.scope\n");

                // Wait without reaping so child remains a zombie.
                let mut si: libc::siginfo_t = unsafe { std::mem::zeroed() };
                let wid = unsafe {
                    libc::waitid(
                        libc::P_PID,
                        child_pid as libc::id_t,
                        &mut si,
                        libc::WEXITED | libc::WNOWAIT,
                    )
                };
                p.expect_eq("waitid WNOWAIT", wid, 0);

                // Unreaped zombie must remain visible in /proc/<pid>/{stat,status}.
                let z_stat = std::fs::read_to_string(format!("/proc/{child_pid}/stat"));
                p.check(
                    "zombie /proc/<pid>/stat readable",
                    z_stat.is_ok(),
                    format!("err={z_stat:?}"),
                );
                let z_status = std::fs::read_to_string(format!("/proc/{child_pid}/status"));
                p.check(
                    "zombie /proc/<pid>/status readable",
                    z_status.is_ok(),
                    format!("err={z_status:?}"),
                );

                // Reap zombie; /proc/<pid>/stat should now return ENOENT.
                let mut wstatus: libc::c_int = 0;
                let wpid = unsafe { libc::waitpid(child_pid as libc::pid_t, &mut wstatus, 0) };
                p.expect_eq("waitpid reap child", wpid, child_pid as libc::pid_t);
                let after = std::fs::read_to_string(format!("/proc/{child_pid}/stat"));
                p.check(
                    "reaped /proc/<pid>/stat ENOENT",
                    after
                        .as_ref()
                        .is_err_and(|e| e.raw_os_error() == Some(libc::ENOENT)),
                    format!("got={after:?}"),
                );
            }
            Err(e) => {
                unsafe {
                    libc::close(pipe_fds[0]);
                    libc::close(pipe_fds[1]);
                }
                p.check(
                    "clone3(CLONE_INTO_CGROUP)",
                    false,
                    format!("got Err({e:?})"),
                );
            }
        }

        // /proc/self/oom_score_adj must not return EROFS.
        let c_oom = CString::new("/proc/self/oom_score_adj").unwrap();
        let oom_fd = unsafe { libc::open(c_oom.as_ptr(), libc::O_WRONLY) };
        if oom_fd >= 0 {
            unsafe { libc::close(oom_fd) };
        } else {
            let err = Errno::last();
            p.check(
                "/proc/self/oom_score_adj not EROFS",
                err != Errno::EROFS,
                format!("got {err:?}"),
            );
        }

        unsafe { libc::close(cg_fd) };
        std::fs::remove_dir(&scope).expect("rmdir svc.scope");
        p.expect_eq("umount2 cgroup2", raw_umount2(cg, 0), Ok(()));
    })?;

    Ok(())
}

/// Verifies `fchmodat2(opath_fd, "", mode, AT_EMPTY_PATH)` works on `O_PATH`
/// FDs (matching Linux 6.6+, needed by `systemd-journald`), `fchmod(opath_fd)`
/// still returns `EBADF`, and `/proc/self/fdinfo/<pidfd>` translates `Pid:` /
/// `NSpid:` to virtual guest PIDs.
#[apply(gauntlet_lib_test)]
fn test_fchmodat2_opath_and_proc_fdinfo_pid_translation(#[case] gauntlet: Gauntlet) -> Result<()> {
    let base = gauntlet.tmp.create_dir("mnt_wave4");
    let target = base.join("opath_target");
    std::fs::write(&target, b"x")?;
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))?;

    let host_has_pid_ns = std::fs::read_to_string("/proc/self/status")
        .map(|s| s.lines().any(|l| l.starts_with("NSpid:")))
        .unwrap_or(false);

    let g = gauntlet
        .with_uid(0)
        .with_init(true)
        .with_mount(MountSpec::proc("/proc"))
        .with_mount(MountSpec::bind("/test_mnt").host(&base))
        .with_env("HOST_HAS_PID_NS", if host_has_pid_ns { "1" } else { "0" });

    gauntlet_probe!(&g, |p| {
        // Part A: fchmodat2(opath_fd, "", 0o644, AT_EMPTY_PATH) succeeds (or ENOSYS on < 6.6).
        let c_target = CString::new("/test_mnt/opath_target").unwrap();
        let opath_fd = unsafe { libc::open(c_target.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        p.check(
            "open O_PATH /test_mnt/opath_target",
            opath_fd >= 0,
            format!("errno={}", Errno::last()),
        );
        let rc = unsafe { sys::fchmodat2(opath_fd, "", 0o644, libc::AT_EMPTY_PATH) };
        match rc {
            Ok(0) => {
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                p.expect_eq(
                    "stat opath_target",
                    unsafe { libc::stat(c_target.as_ptr(), &mut st) },
                    0,
                );
                p.expect_eq(
                    "opath_target mode updated to 0o644",
                    (st.st_mode & 0o7777) as u32,
                    0o644,
                );
            }
            Err(Errno::ENOSYS) => {}
            other => p.check(
                "fchmodat2 on O_PATH fd succeeds",
                false,
                format!("got {other:?}"),
            ),
        }

        // Plain fchmod(2) syscall on O_PATH fd must still return EBADF (use raw
        // syscall wrapper because musl emulates libc::fchmod via /proc/self/fd).
        let fc_res = unsafe { sys::fchmod(opath_fd, 0o600u32) }.map(|_| ());
        p.expect_eq("fchmod on O_PATH fd -> EBADF", fc_res, Err(Errno::EBADF));
        unsafe { libc::close(opath_fd) };

        // Part B: /proc/self/fdinfo/<pidfd> translates Pid and NSpid.
        let mut pipe_fds = [0i32; 2];
        p.expect_eq("pipe", unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            unsafe { libc::close(pipe_fds[1]) };
            let mut b = [0u8; 1];
            let _ = unsafe { libc::read(pipe_fds[0], b.as_mut_ptr().cast(), 1) };
            unsafe { libc::close(pipe_fds[0]) };
            unsafe { libc::_exit(0) };
        }
        p.check("fork child", pid > 0, format!("pid={pid}"));
        unsafe { libc::close(pipe_fds[0]) };

        let pidfd = unsafe { sys::pidfd_open(pid, 0) };
        match pidfd {
            Ok(pfd) => {
                let fdinfo_path = format!("/proc/self/fdinfo/{pfd}");
                let fdinfo = std::fs::read_to_string(&fdinfo_path).unwrap_or_default();
                let want = pid.to_string();
                let got_pid = fdinfo
                    .lines()
                    .find_map(|l| l.strip_prefix("Pid:"))
                    .map(|v| v.trim().to_string());
                let got_nspid = fdinfo
                    .lines()
                    .find_map(|l| l.strip_prefix("NSpid:"))
                    .map(|v| v.split_whitespace().next().unwrap_or("").to_string());
                p.expect_eq(
                    "fdinfo Pid matches guest pid",
                    got_pid.as_deref(),
                    Some(want.as_str()),
                );
                let host_has_pid_ns = std::env::var("HOST_HAS_PID_NS").as_deref() == Ok("1");
                if host_has_pid_ns {
                    p.expect_eq(
                        "fdinfo NSpid matches guest pid",
                        got_nspid.as_deref(),
                        Some(want.as_str()),
                    );
                } else if let Some(nspid) = got_nspid.as_deref() {
                    // Android GKI kernels without CONFIG_PID_NS omit NSpid:
                    // from pidfd_show_fdinfo; verify it only when emitted.
                    p.expect_eq("fdinfo NSpid matches guest pid", nspid, want.as_str());
                }
                unsafe { libc::close(pfd as libc::c_int) };
            }
            Err(e) => p.check("pidfd_open", false, format!("got {e:?}")),
        }

        unsafe { libc::close(pipe_fds[1]) };
        let mut status: libc::c_int = 0;
        p.expect_eq(
            "waitpid child",
            unsafe { libc::waitpid(pid, &mut status, 0) },
            pid,
        );

        // Non-existent fdinfo returns ENOENT.
        let missing = std::fs::read_to_string("/proc/self/fdinfo/99999");
        p.check(
            "missing fdinfo returns ENOENT",
            missing
                .as_ref()
                .is_err_and(|e| e.raw_os_error() == Some(libc::ENOENT)),
            format!("got={missing:?}"),
        );
    })?;

    Ok(())
}

/// Verifies virtual `CLONE_NEWNS` & `CLONE_NEWUTS` namespaces across `unshare(2)`,
/// `clone(2)`/`clone3(2)`, `/proc/<pid>/ns/{mnt,uts}`, propagation metadata in
/// `/proc/*/mountinfo`, `CAP_SYS_ADMIN` gating, `EINVAL` combos, and atomic
/// `EPERM` rejection for blocked namespace flags.
#[apply(gauntlet_lib_test)]
fn test_virtual_mount_and_uts_namespaces_unshare_and_clone(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    let base = gauntlet.tmp.create_dir("ns_base");
    std::fs::create_dir_all(base.join("ns_dir"))?;

    // Non-root caller cannot unshare CLONE_NEWNS or CLONE_NEWUTS.
    let unpriv = gauntlet
        .with_uid(1000)
        .with_gid(1000)
        .with_init(true)
        .with_mount(MountSpec::proc("/proc"))
        .with_mount(MountSpec::bind("/test_mnt").host(&base));
    gauntlet_probe!(&unpriv, |p| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const CLONE_NEWUTS: u64 = 0x0400_0000;
        let do_unshare = |flags: u64| -> std::result::Result<(), Errno> {
            let rc = unsafe { libc::unshare(flags as libc::c_int) };
            if rc == 0 { Ok(()) } else { Err(Errno::last()) }
        };
        p.expect_eq(
            "unpriv unshare(CLONE_NEWNS) -> EPERM",
            do_unshare(CLONE_NEWNS),
            Err(Errno::EPERM),
        );
        p.expect_eq(
            "unpriv unshare(CLONE_NEWUTS) -> EPERM",
            do_unshare(CLONE_NEWUTS),
            Err(Errno::EPERM),
        );
    })?;

    // Privileged (--uid 0, --init) caller exercises virtual mount + UTS namespaces.
    let g = gauntlet
        .with_uid(0)
        .with_gid(0)
        .with_init(true)
        .with_hostname("parent-uts")
        .with_mount(MountSpec::proc("/proc"))
        .with_mount(MountSpec::bind("/test_mnt").host(&base));

    gauntlet_probe!(&g, |p| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const CLONE_NEWUTS: u64 = 0x0400_0000;
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        const CLONE_NEWIPC: u64 = 0x0800_0000;
        const CLONE_NEWPID: u64 = 0x2000_0000;
        const CLONE_NEWNET: u64 = 0x4000_0000;
        const CLONE_FS: u64 = 0x0000_0200;
        const CLONE_FILES: u64 = 0x0000_0400;
        const MS_REC: libc::c_ulong = 16384;
        const MS_PRIVATE: libc::c_ulong = 1 << 18;
        const MS_SLAVE: libc::c_ulong = 1 << 19;
        const MS_SHARED: libc::c_ulong = 1 << 20;

        let do_unshare = |flags: u64| -> std::result::Result<(), Errno> {
            let rc = unsafe { libc::unshare(flags as libc::c_int) };
            if rc == 0 { Ok(()) } else { Err(Errno::last()) }
        };

        let read_ns_link = |path: &str| -> String {
            std::fs::read_link(path)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|e| format!("ERR:{e}"))
        };
        let stat_ns_ino = |path: &str| -> Option<u64> {
            let c = CString::new(path).unwrap();
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            (unsafe { libc::stat(c.as_ptr(), &mut st) } == 0).then_some(st.st_ino)
        };
        let parse_ns_id = |link: &str, prefix: &str| -> Option<u64> {
            link.strip_prefix(&format!("{prefix}:["))?
                .strip_suffix(']')?
                .parse()
                .ok()
        };

        let parent_mnt_ns = read_ns_link("/proc/self/ns/mnt");
        let parent_uts_ns = read_ns_link("/proc/self/ns/uts");
        let parent_mnt_id = parse_ns_id(&parent_mnt_ns, "mnt");
        let parent_uts_id = parse_ns_id(&parent_uts_ns, "uts");
        p.check(
            "parent /proc/self/ns/mnt format",
            parent_mnt_id.is_some(),
            format!("got {parent_mnt_ns:?}"),
        );
        p.check(
            "parent /proc/self/ns/uts format",
            parent_uts_id.is_some(),
            format!("got {parent_uts_ns:?}"),
        );
        p.expect_eq(
            "parent /proc/self/ns/mnt stat inode matches link id",
            stat_ns_ino("/proc/self/ns/mnt"),
            parent_mnt_id,
        );
        p.expect_eq(
            "parent /proc/1/ns/mnt matches /proc/self/ns/mnt",
            read_ns_link("/proc/1/ns/mnt"),
            parent_mnt_ns.clone(),
        );

        // Blocked namespaces return EPERM and mixed CLONE_NEWNS | CLONE_NEWNET
        // fails atomically without changing the caller's mount namespace.
        for (label, flag) in [
            ("CLONE_NEWNET", CLONE_NEWNET),
            ("CLONE_NEWUSER", CLONE_NEWUSER),
            ("CLONE_NEWIPC", CLONE_NEWIPC),
            ("CLONE_NEWPID", CLONE_NEWPID),
            ("CLONE_NEWNS|CLONE_NEWNET", CLONE_NEWNS | CLONE_NEWNET),
        ] {
            p.expect_eq(
                &format!("unshare({label}) -> EPERM"),
                do_unshare(flag),
                Err(Errno::EPERM),
            );
        }
        p.expect_eq(
            "atomic EPERM preserved parent mnt ns",
            read_ns_link("/proc/self/ns/mnt"),
            parent_mnt_ns.clone(),
        );

        // clone3(CLONE_NEWNS | CLONE_FS) -> EINVAL.
        let mut cl_args = [0u8; 88];
        cl_args[0..8].copy_from_slice(&(CLONE_NEWNS | CLONE_FS).to_ne_bytes());
        let rc_einval = unsafe {
            libc::syscall(
                libc::SYS_clone3,
                cl_args.as_ptr(),
                cl_args.len() as libc::size_t,
            )
        };
        p.expect_eq(
            "clone3(CLONE_NEWNS|CLONE_FS) -> EINVAL",
            if rc_einval < 0 {
                Err(Errno::last())
            } else {
                Ok(rc_einval)
            },
            Err(Errno::EINVAL),
        );

        // Part A: fork child calling unshare(CLONE_NEWNS | CLONE_FILES) isolates
        // mounts and updates /proc/<pid>/mountinfo propagation tags.
        let mut ready_pipe = [0i32; 2];
        let mut done_pipe = [0i32; 2];
        p.expect_eq(
            "pipe ready",
            unsafe { libc::pipe(ready_pipe.as_mut_ptr()) },
            0,
        );
        p.expect_eq(
            "pipe done",
            unsafe { libc::pipe(done_pipe.as_mut_ptr()) },
            0,
        );

        let child = unsafe { libc::fork() };
        if child == 0 {
            unsafe {
                libc::close(ready_pipe[0]);
                libc::close(done_pipe[1]);
            }
            let ok = (|| -> bool {
                if do_unshare(CLONE_NEWNS | CLONE_FILES).is_err() {
                    return false;
                }
                let cmnt = read_ns_link("/proc/self/ns/mnt");
                if cmnt == parent_mnt_ns || parse_ns_id(&cmnt, "mnt").is_none() {
                    return false;
                }
                let src = CString::new("tmpfs").unwrap();
                let tgt = CString::new("/test_mnt/ns_dir").unwrap();
                let fst = CString::new("tmpfs").unwrap();
                if unsafe {
                    libc::mount(
                        src.as_ptr(),
                        tgt.as_ptr(),
                        fst.as_ptr(),
                        0,
                        std::ptr::null(),
                    )
                } != 0
                {
                    return false;
                }
                if std::fs::write("/test_mnt/ns_dir/child_only", b"iso").is_err() {
                    return false;
                }
                let mi = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
                if !mi.contains("/test_mnt/ns_dir") {
                    return false;
                }
                let root_c = CString::new("/").unwrap();
                if unsafe {
                    libc::mount(
                        std::ptr::null(),
                        root_c.as_ptr(),
                        std::ptr::null(),
                        MS_REC | MS_SLAVE,
                        std::ptr::null(),
                    )
                } != 0
                {
                    return false;
                }
                let mi_slave = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
                if !mi_slave.contains("master:1") {
                    return false;
                }
                if unsafe {
                    libc::mount(
                        std::ptr::null(),
                        root_c.as_ptr(),
                        std::ptr::null(),
                        MS_REC | MS_SHARED,
                        std::ptr::null(),
                    )
                } != 0
                {
                    return false;
                }
                let mi_shared = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
                if !mi_shared.contains("shared:1") {
                    return false;
                }
                if unsafe {
                    libc::mount(
                        std::ptr::null(),
                        root_c.as_ptr(),
                        std::ptr::null(),
                        MS_REC | MS_PRIVATE,
                        std::ptr::null(),
                    )
                } != 0
                {
                    return false;
                }
                let mi_priv = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
                !mi_priv.contains("shared:1") && !mi_priv.contains("master:1")
            })();
            let byte = [if ok { 1u8 } else { 0u8 }];
            unsafe {
                libc::write(ready_pipe[1], byte.as_ptr().cast(), 1);
                let mut wait_b = [0u8; 1];
                let _ = libc::read(done_pipe[0], wait_b.as_mut_ptr().cast(), 1);
                libc::close(ready_pipe[1]);
                libc::close(done_pipe[0]);
                libc::_exit(if ok { 0 } else { 1 });
            }
        }
        p.check("fork mnt ns child", child > 0, format!("pid={child}"));
        unsafe {
            libc::close(ready_pipe[1]);
            libc::close(done_pipe[0]);
        }
        let mut ok_b = [0u8; 1];
        p.expect_eq(
            "read mnt ns child ready",
            unsafe { libc::read(ready_pipe[0], ok_b.as_mut_ptr().cast(), 1) },
            1,
        );
        p.expect_eq("mnt ns child setup ok", ok_b[0], 1);
        p.check(
            "child /proc/<child>/ns/mnt differs from parent",
            read_ns_link(&format!("/proc/{child}/ns/mnt")) != parent_mnt_ns,
            format!("child={}", read_ns_link(&format!("/proc/{child}/ns/mnt"))),
        );
        p.check(
            "child tmpfs mount NOT visible in parent fs",
            !std::path::Path::new("/test_mnt/ns_dir/child_only").exists(),
            "parent saw /test_mnt/ns_dir/child_only".to_string(),
        );
        let parent_mi = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        p.check(
            "child tmpfs mount NOT visible in parent mountinfo",
            !parent_mi.contains("/test_mnt/ns_dir"),
            parent_mi,
        );
        unsafe {
            let b = [1u8; 1];
            libc::write(done_pipe[1], b.as_ptr().cast(), 1);
            libc::close(ready_pipe[0]);
            libc::close(done_pipe[1]);
            let mut st: libc::c_int = 0;
            p.expect_eq(
                "waitpid mnt ns child",
                libc::waitpid(child, &mut st, 0),
                child,
            );
        }

        // Part B: fork child calling unshare(CLONE_NEWUTS) isolates hostname.
        let child_uts = unsafe { libc::fork() };
        if child_uts == 0 {
            let ok = (|| -> bool {
                if do_unshare(CLONE_NEWUTS).is_err() {
                    return false;
                }
                if read_ns_link("/proc/self/ns/uts") == parent_uts_ns {
                    return false;
                }
                let name = b"child-uts";
                if unsafe { libc::sethostname(name.as_ptr().cast(), name.len()) } != 0 {
                    return false;
                }
                let hn = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
                hn.trim() == "child-uts"
            })();
            unsafe { libc::_exit(if ok { 0 } else { 1 }) };
        }
        p.check(
            "fork uts ns child",
            child_uts > 0,
            format!("pid={child_uts}"),
        );
        let mut st_uts: libc::c_int = 0;
        p.expect_eq(
            "waitpid uts ns child",
            unsafe { libc::waitpid(child_uts, &mut st_uts, 0) },
            child_uts,
        );
        p.expect_eq(
            "uts ns child exited 0",
            libc::WIFEXITED(st_uts) && libc::WEXITSTATUS(st_uts) == 0,
            true,
        );
        let parent_hn = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
        p.expect_eq(
            "parent hostname unchanged after child CLONE_NEWUTS",
            parent_hn.trim(),
            "parent-uts",
        );

        // Part C: clone3(CLONE_NEWNS | CLONE_NEWUTS) directly creates child in
        // both new namespaces.
        let mut c3_args = [0u8; 88];
        let c3_flags = CLONE_NEWNS | CLONE_NEWUTS;
        c3_args[0..8].copy_from_slice(&c3_flags.to_ne_bytes());
        c3_args[32..40].copy_from_slice(&(libc::SIGCHLD as u64).to_ne_bytes());
        let c3_pid = unsafe {
            libc::syscall(
                libc::SYS_clone3,
                c3_args.as_ptr(),
                c3_args.len() as libc::size_t,
            )
        };
        if c3_pid == 0 {
            let ok = read_ns_link("/proc/self/ns/mnt") != parent_mnt_ns
                && read_ns_link("/proc/self/ns/uts") != parent_uts_ns;
            unsafe { libc::_exit(if ok { 0 } else { 1 }) };
        }
        p.check(
            "clone3(NEWNS|NEWUTS) succeeded",
            c3_pid > 0,
            format!("rc={c3_pid}"),
        );
        if c3_pid > 0 {
            let mut st3: libc::c_int = 0;
            p.expect_eq(
                "waitpid clone3 child",
                unsafe { libc::waitpid(c3_pid as i32, &mut st3, 0) },
                c3_pid as i32,
            );
            p.expect_eq(
                "clone3 child saw distinct mnt & uts ns",
                libc::WIFEXITED(st3) && libc::WEXITSTATUS(st3) == 0,
                true,
            );
        }
    })?;

    Ok(())
}

/// Verifies the virtualized Linux fd-mount API (`fsopen`, `fsconfig`,
/// `fsmount`, `move_mount`, `mount_setattr`) required by Arch Linux
/// `systemd 263` (`step CREDENTIALS`): unprivileged `EPERM`, detached `tmpfs`
/// population & escape clamping, `mount_setattr` RO/propagation updates,
/// `move_mount` attach & move semantics, `ramfs` magic, `dup`/`fork`/`close`,
/// validation errors, and `open_tree` still returning `ENOSYS`.
#[apply(gauntlet_lib_test)]
fn test_fd_mount_api_fsopen_fsmount_move_mount_and_setattr(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    // 1. Unprivileged caller gets EPERM on all 5 fd-mount syscalls.
    let unpriv = gauntlet.with_uid(1000).with_gid(1000);
    gauntlet_probe!(&unpriv, |p| {
        const SYS_MOVE_MOUNT: libc::c_long = 429;
        const SYS_FSOPEN: libc::c_long = 430;
        const SYS_FSCONFIG: libc::c_long = 431;
        const SYS_FSMOUNT: libc::c_long = 432;
        const SYS_MOUNT_SETATTR: libc::c_long = 442;
        const FSCONFIG_CMD_CREATE: libc::c_long = 6;
        const AT_EMPTY_PATH: libc::c_long = 0x1000;
        const MOVE_MOUNT_F_EMPTY_PATH: libc::c_long = 0x04;
        let attr = [0u8; 32];

        let raw_err = |rc: libc::c_long| {
            if rc < 0 {
                Err(Errno::from_raw(
                    io::Error::last_os_error().raw_os_error().unwrap_or(0),
                ))
            } else {
                Ok(rc)
            }
        };

        p.expect_eq(
            "unpriv fsopen -> EPERM",
            raw_err(unsafe { libc::syscall(SYS_FSOPEN, c"tmpfs".as_ptr(), 1 as libc::c_long) }),
            Err(Errno::EPERM),
        );
        p.expect_eq(
            "unpriv fsconfig -> EPERM",
            raw_err(unsafe {
                libc::syscall(
                    SYS_FSCONFIG,
                    -1 as libc::c_long,
                    FSCONFIG_CMD_CREATE,
                    std::ptr::null::<libc::c_char>(),
                    std::ptr::null::<libc::c_void>(),
                    0 as libc::c_long,
                )
            }),
            Err(Errno::EPERM),
        );
        p.expect_eq(
            "unpriv fsmount -> EPERM",
            raw_err(unsafe {
                libc::syscall(
                    SYS_FSMOUNT,
                    -1 as libc::c_long,
                    1 as libc::c_long,
                    0 as libc::c_long,
                )
            }),
            Err(Errno::EPERM),
        );
        p.expect_eq(
            "unpriv move_mount -> EPERM",
            raw_err(unsafe {
                libc::syscall(
                    SYS_MOVE_MOUNT,
                    -1 as libc::c_long,
                    c"".as_ptr(),
                    libc::AT_FDCWD as libc::c_long,
                    c"/".as_ptr(),
                    MOVE_MOUNT_F_EMPTY_PATH,
                )
            }),
            Err(Errno::EPERM),
        );
        p.expect_eq(
            "unpriv mount_setattr -> EPERM",
            raw_err(unsafe {
                libc::syscall(
                    SYS_MOUNT_SETATTR,
                    -1 as libc::c_long,
                    c"".as_ptr(),
                    AT_EMPTY_PATH,
                    attr.as_ptr(),
                    attr.len() as libc::c_long,
                )
            }),
            Err(Errno::EPERM),
        );
    })?;

    // 2. Virtual root in --init mode exercises the full fd-mount lifecycle.
    let root_g = gauntlet
        .with_root(true)
        .with_init(true)
        .with_mount(mirage::Mount::Proc {
            mount_point: std::path::PathBuf::from("/proc"),
        })
        .with_tmp_bind_mount(
            "/mnt_fdm",
            mirage::tracer::vfs::AccessMode::ReadWrite,
            |bind| {
                std::fs::create_dir(bind.join("creds"))?;
                std::fs::create_dir(bind.join("moved"))?;
                std::fs::create_dir(bind.join("ram"))?;
                Ok(())
            },
        );

    gauntlet_probe!(&root_g, |p| {
        const SYS_OPEN_TREE: libc::c_long = 428;
        const SYS_MOVE_MOUNT: libc::c_long = 429;
        const SYS_FSOPEN: libc::c_long = 430;
        const SYS_FSCONFIG: libc::c_long = 431;
        const SYS_FSMOUNT: libc::c_long = 432;
        const SYS_MOUNT_SETATTR: libc::c_long = 442;

        const FSOPEN_CLOEXEC: libc::c_long = 1;
        const FSMOUNT_CLOEXEC: libc::c_long = 1;
        const FSCONFIG_SET_FLAG: libc::c_long = 0;
        const FSCONFIG_SET_STRING: libc::c_long = 1;
        const FSCONFIG_CMD_CREATE: libc::c_long = 6;
        const MOVE_MOUNT_F_EMPTY_PATH: libc::c_long = 0x04;
        const AT_EMPTY_PATH: libc::c_long = 0x1000;
        const AT_RECURSIVE: libc::c_long = 0x8000;

        const MOUNT_ATTR_RDONLY: u64 = 0x01;
        const MOUNT_ATTR_NOSUID: u64 = 0x02;
        const MOUNT_ATTR_NODEV: u64 = 0x04;
        const MOUNT_ATTR_NOEXEC: u64 = 0x08;
        const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;

        const MS_PRIVATE: u64 = 1 << 18;
        const MS_SLAVE: u64 = 1 << 19;
        const MS_SHARED: u64 = 1 << 20;

        const TMPFS_MAGIC: i64 = 0x0102_1994;
        const RAMFS_MAGIC: i64 = 0x8584_58f6;
        const ST_RDONLY: u64 = 1;

        #[repr(C)]
        #[derive(Default, Clone, Copy)]
        struct MountAttr {
            attr_set: u64,
            attr_clr: u64,
            propagation: u64,
            userns_fd: u64,
        }

        let res = |rc: libc::c_long| {
            if rc < 0 {
                Err(Errno::from_raw(
                    io::Error::last_os_error().raw_os_error().unwrap_or(0),
                ))
            } else {
                Ok(rc)
            }
        };

        // 2a. Full systemd 263 fsmount_credentials_fs sequence.
        let fs_fd =
            match res(unsafe { libc::syscall(SYS_FSOPEN, c"tmpfs".as_ptr(), FSOPEN_CLOEXEC) }) {
                Ok(fd) => fd as libc::c_int,
                Err(e) => {
                    p.fail(format!("fsopen(tmpfs) failed: {e}"));
                    return Ok(());
                }
            };

        // fsmount before CMD_CREATE -> EINVAL.
        p.expect_eq(
            "fsmount before CMD_CREATE -> EINVAL",
            res(unsafe {
                libc::syscall(
                    SYS_FSMOUNT,
                    fs_fd as libc::c_long,
                    FSMOUNT_CLOEXEC,
                    0 as libc::c_long,
                )
            }),
            Err(Errno::EINVAL),
        );

        p.expect_eq(
            "fsconfig mode=0700",
            res(unsafe {
                libc::syscall(
                    SYS_FSCONFIG,
                    fs_fd as libc::c_long,
                    FSCONFIG_SET_STRING,
                    c"mode".as_ptr(),
                    c"0700".as_ptr(),
                    0 as libc::c_long,
                )
            }),
            Ok(0),
        );
        p.expect_eq(
            "fsconfig size=1m",
            res(unsafe {
                libc::syscall(
                    SYS_FSCONFIG,
                    fs_fd as libc::c_long,
                    FSCONFIG_SET_STRING,
                    c"size".as_ptr(),
                    c"1m".as_ptr(),
                    0 as libc::c_long,
                )
            }),
            Ok(0),
        );
        p.expect_eq(
            "fsconfig noswap flag",
            res(unsafe {
                libc::syscall(
                    SYS_FSCONFIG,
                    fs_fd as libc::c_long,
                    FSCONFIG_SET_FLAG,
                    c"noswap".as_ptr(),
                    std::ptr::null::<libc::c_void>(),
                    0 as libc::c_long,
                )
            }),
            Ok(0),
        );
        p.expect_eq(
            "fsconfig CMD_CREATE",
            res(unsafe {
                libc::syscall(
                    SYS_FSCONFIG,
                    fs_fd as libc::c_long,
                    FSCONFIG_CMD_CREATE,
                    std::ptr::null::<libc::c_char>(),
                    std::ptr::null::<libc::c_void>(),
                    0 as libc::c_long,
                )
            }),
            Ok(0),
        );
        p.expect_eq(
            "double CMD_CREATE -> EBUSY",
            res(unsafe {
                libc::syscall(
                    SYS_FSCONFIG,
                    fs_fd as libc::c_long,
                    FSCONFIG_CMD_CREATE,
                    std::ptr::null::<libc::c_char>(),
                    std::ptr::null::<libc::c_void>(),
                    0 as libc::c_long,
                )
            }),
            Err(Errno::EBUSY),
        );

        let mnt_fd = match res(unsafe {
            libc::syscall(
                SYS_FSMOUNT,
                fs_fd as libc::c_long,
                FSMOUNT_CLOEXEC,
                (MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC | MOUNT_ATTR_NOSUID) as libc::c_long,
            )
        }) {
            Ok(fd) => fd as libc::c_int,
            Err(e) => {
                unsafe { libc::close(fs_fd) };
                p.fail(format!("fsmount failed: {e}"));
                return Ok(());
            }
        };
        // Second fsmount on same fs_fd -> EBUSY.
        p.expect_eq(
            "double fsmount -> EBUSY",
            res(unsafe {
                libc::syscall(
                    SYS_FSMOUNT,
                    fs_fd as libc::c_long,
                    FSMOUNT_CLOEXEC,
                    0 as libc::c_long,
                )
            }),
            Err(Errno::EBUSY),
        );
        // read(fs_fd) must return -1 (never 0 EOF), otherwise libmount's
        // drain_messages() loops forever on util-linux mount(8).
        let mut msg_buf = [0u8; 64];
        p.expect_eq(
            "read(fs_fd) returns -1",
            unsafe { libc::read(fs_fd, msg_buf.as_mut_ptr().cast(), msg_buf.len()) },
            -1,
        );
        unsafe { libc::close(fs_fd) };

        // Populate detached mnt_fd BEFORE move_mount.
        let sec_fd = unsafe {
            libc::openat(
                mnt_fd,
                c"secret".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_EXCL,
                0o400,
            )
        };
        p.check(
            "openat(mnt_fd, secret)",
            sec_fd >= 0,
            format!("rc={sec_fd}"),
        );
        if sec_fd >= 0 {
            let msg = b"top-secret";
            let w = unsafe { libc::write(sec_fd, msg.as_ptr().cast(), msg.len()) };
            p.expect_eq("write secret", w, msg.len() as isize);
            unsafe { libc::close(sec_fd) };
        }
        p.expect_eq(
            "mkdirat(mnt_fd, sub)",
            unsafe { libc::mkdirat(mnt_fd, c"sub".as_ptr(), 0o700) },
            0,
        );
        let sub_fd = unsafe {
            libc::openat(
                mnt_fd,
                c"sub".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        p.check("openat(mnt_fd, sub)", sub_fd >= 0, format!("rc={sub_fd}"));
        if sub_fd >= 0 {
            let nfd = unsafe {
                libc::openat(
                    sub_fd,
                    c"nested".as_ptr(),
                    libc::O_CREAT | libc::O_WRONLY,
                    0o600,
                )
            };
            p.check("openat(sub_fd, nested)", nfd >= 0, format!("rc={nfd}"));
            if nfd >= 0 {
                let inner = b"inner";
                let _ = unsafe { libc::write(nfd, inner.as_ptr().cast(), inner.len()) };
                unsafe { libc::close(nfd) };
            }
        }
        p.expect_eq(
            "fchmod(mnt_fd, 0500)",
            unsafe { libc::fchmod(mnt_fd, 0o500) },
            0,
        );

        let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
        let mut svfs: libc::statvfs = unsafe { std::mem::zeroed() };
        p.expect_eq(
            "fstatfs(mnt_fd) rw",
            unsafe { libc::fstatfs(mnt_fd, &mut sfs) },
            0,
        );
        p.expect_eq(
            "fstatvfs(mnt_fd) rw",
            unsafe { libc::fstatvfs(mnt_fd, &mut svfs) },
            0,
        );
        p.expect_eq(
            "fstatfs(mnt_fd) f_type == TMPFS_MAGIC",
            sfs.f_type as i64,
            TMPFS_MAGIC,
        );
        p.expect_eq(
            "fstatvfs(mnt_fd) not ST_RDONLY",
            (svfs.f_flag as u64) & ST_RDONLY,
            0,
        );

        // Escape guard on detached mnt_fd.
        p.expect_eq(
            "openat(mnt_fd, ../../etc/passwd) clamped -> ENOENT",
            res(unsafe {
                libc::openat(mnt_fd, c"../../etc/passwd".as_ptr(), libc::O_RDONLY) as libc::c_long
            }),
            Err(Errno::ENOENT),
        );

        // mount_setattr(mnt_fd, "", AT_EMPTY_PATH, RDONLY) on detached mount.
        let ro_attr = MountAttr {
            attr_set: MOUNT_ATTR_RDONLY,
            ..Default::default()
        };
        p.expect_eq(
            "mount_setattr(mnt_fd, RDONLY)",
            res(unsafe {
                libc::syscall(
                    SYS_MOUNT_SETATTR,
                    mnt_fd as libc::c_long,
                    c"".as_ptr(),
                    AT_EMPTY_PATH,
                    (&ro_attr as *const MountAttr).cast::<libc::c_void>(),
                    std::mem::size_of::<MountAttr>() as libc::c_long,
                )
            }),
            Ok(0),
        );
        p.expect_eq(
            "openat(mnt_fd, blocked, O_CREAT) after RDONLY -> EROFS",
            res(unsafe {
                libc::openat(
                    mnt_fd,
                    c"blocked".as_ptr(),
                    libc::O_CREAT | libc::O_WRONLY,
                    0o600,
                ) as libc::c_long
            }),
            Err(Errno::EROFS),
        );
        p.expect_eq(
            "fstatfs(mnt_fd) ro",
            unsafe { libc::fstatfs(mnt_fd, &mut sfs) },
            0,
        );
        p.expect_eq(
            "fstatvfs(mnt_fd) ro",
            unsafe { libc::fstatvfs(mnt_fd, &mut svfs) },
            0,
        );
        p.expect_eq(
            "fstatvfs(mnt_fd) ST_RDONLY set",
            (svfs.f_flag as u64) & ST_RDONLY,
            ST_RDONLY,
        );

        // dup/fork check on detached mnt_fd before attaching.
        let dup_mnt = unsafe { libc::dup(mnt_fd) };
        p.check("dup(mnt_fd)", dup_mnt >= 0, format!("rc={dup_mnt}"));
        let child = unsafe { libc::fork() };
        if child == 0 {
            let mut csfs: libc::statfs = unsafe { std::mem::zeroed() };
            let mut csvfs: libc::statvfs = unsafe { std::mem::zeroed() };
            let ok = unsafe { libc::fstatfs(dup_mnt, &mut csfs) } == 0
                && unsafe { libc::fstatvfs(dup_mnt, &mut csvfs) } == 0
                && csfs.f_type as i64 == TMPFS_MAGIC
                && ((csvfs.f_flag as u64) & ST_RDONLY) == ST_RDONLY;
            unsafe { libc::_exit(if ok { 0 } else { 1 }) };
        }
        let mut wst = 0;
        p.expect_eq(
            "waitpid fork child",
            unsafe { libc::waitpid(child, &mut wst, 0) },
            child,
        );
        p.expect_eq(
            "fork child saw detached mount fstatfs",
            libc::WIFEXITED(wst) && libc::WEXITSTATUS(wst) == 0,
            true,
        );
        if dup_mnt >= 0 {
            unsafe { libc::close(dup_mnt) };
        }

        // Attach via move_mount.
        p.expect_eq(
            "move_mount attach /mnt_fdm/creds",
            res(unsafe {
                libc::syscall(
                    SYS_MOVE_MOUNT,
                    mnt_fd as libc::c_long,
                    c"".as_ptr(),
                    libc::AT_FDCWD as libc::c_long,
                    c"/mnt_fdm/creds".as_ptr(),
                    MOVE_MOUNT_F_EMPTY_PATH,
                )
            }),
            Ok(0),
        );
        p.expect_eq(
            "second move_mount on attached fd -> EINVAL",
            res(unsafe {
                libc::syscall(
                    SYS_MOVE_MOUNT,
                    mnt_fd as libc::c_long,
                    c"".as_ptr(),
                    libc::AT_FDCWD as libc::c_long,
                    c"/mnt_fdm/moved".as_ptr(),
                    MOVE_MOUNT_F_EMPTY_PATH,
                )
            }),
            Err(Errno::EINVAL),
        );

        p.expect_eq(
            "read /mnt_fdm/creds/secret",
            std::fs::read_to_string("/mnt_fdm/creds/secret").ok(),
            Some("top-secret".to_string()),
        );
        p.expect_eq(
            "read /mnt_fdm/creds/sub/nested",
            std::fs::read_to_string("/mnt_fdm/creds/sub/nested").ok(),
            Some("inner".to_string()),
        );
        p.expect_eq(
            "create /mnt_fdm/creds/new -> EROFS",
            std::fs::write("/mnt_fdm/creds/new", b"x").map_err(|e| e.raw_os_error()),
            Err(Some(libc::EROFS)),
        );
        let mi = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        p.check(
            "mountinfo shows /mnt_fdm/creds ro tmpfs",
            mi.lines()
                .any(|l| l.contains(" /mnt_fdm/creds ro,") && l.contains(" - tmpfs ")),
            mi.clone(),
        );

        if sub_fd >= 0 {
            unsafe { libc::close(sub_fd) };
        }
        unsafe { libc::close(mnt_fd) };

        // 2b. mount_setattr on attached mount: toggle rw & propagation.
        let rw_shared = MountAttr {
            attr_clr: MOUNT_ATTR_RDONLY,
            propagation: MS_SHARED,
            ..Default::default()
        };
        p.expect_eq(
            "mount_setattr attached rw + MS_SHARED",
            res(unsafe {
                libc::syscall(
                    SYS_MOUNT_SETATTR,
                    libc::AT_FDCWD as libc::c_long,
                    c"/mnt_fdm/creds".as_ptr(),
                    AT_RECURSIVE,
                    (&rw_shared as *const MountAttr).cast::<libc::c_void>(),
                    std::mem::size_of::<MountAttr>() as libc::c_long,
                )
            }),
            Ok(0),
        );
        let mi2 = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        p.check(
            "mountinfo shows /mnt_fdm/creds rw shared",
            mi2.lines()
                .any(|l| l.contains(" /mnt_fdm/creds rw,") && l.contains("shared:")),
            mi2.clone(),
        );
        let slave_attr = MountAttr {
            propagation: MS_SLAVE,
            ..Default::default()
        };
        p.expect_eq(
            "mount_setattr attached MS_SLAVE",
            res(unsafe {
                libc::syscall(
                    SYS_MOUNT_SETATTR,
                    libc::AT_FDCWD as libc::c_long,
                    c"/mnt_fdm/creds".as_ptr(),
                    0 as libc::c_long,
                    (&slave_attr as *const MountAttr).cast::<libc::c_void>(),
                    std::mem::size_of::<MountAttr>() as libc::c_long,
                )
            }),
            Ok(0),
        );
        let mi3 = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        p.check(
            "mountinfo shows /mnt_fdm/creds master:",
            mi3.lines()
                .any(|l| l.contains(" /mnt_fdm/creds rw,") && l.contains("master:")),
            mi3,
        );
        let priv_attr = MountAttr {
            propagation: MS_PRIVATE,
            ..Default::default()
        };
        let _ = unsafe {
            libc::syscall(
                SYS_MOUNT_SETATTR,
                libc::AT_FDCWD as libc::c_long,
                c"/mnt_fdm/creds".as_ptr(),
                0 as libc::c_long,
                (&priv_attr as *const MountAttr).cast::<libc::c_void>(),
                std::mem::size_of::<MountAttr>() as libc::c_long,
            )
        };

        // 2c. move_mount moving an already-attached mount.
        p.expect_eq(
            "move_mount attached /mnt_fdm/creds -> /mnt_fdm/moved",
            res(unsafe {
                libc::syscall(
                    SYS_MOVE_MOUNT,
                    libc::AT_FDCWD as libc::c_long,
                    c"/mnt_fdm/creds".as_ptr(),
                    libc::AT_FDCWD as libc::c_long,
                    c"/mnt_fdm/moved".as_ptr(),
                    0 as libc::c_long,
                )
            }),
            Ok(0),
        );
        p.expect_eq(
            "read /mnt_fdm/moved/secret",
            std::fs::read_to_string("/mnt_fdm/moved/secret").ok(),
            Some("top-secret".to_string()),
        );
        p.expect_eq(
            "umount2 /mnt_fdm/moved",
            raw_umount2("/mnt_fdm/moved", 0),
            Ok(()),
        );

        // 2d. proc via fsopen/fsconfig/fsmount/mount_setattr (must NOT fail EROFS
        //     when MOUNT_ATTR_RDONLY is not touched).
        let pfs_fd =
            unsafe { libc::syscall(SYS_FSOPEN, c"proc".as_ptr(), FSOPEN_CLOEXEC) } as libc::c_int;
        p.check("fsopen(proc)", pfs_fd >= 0, format!("rc={pfs_fd}"));
        if pfs_fd >= 0 {
            let _ = unsafe {
                libc::syscall(
                    SYS_FSCONFIG,
                    pfs_fd as libc::c_long,
                    FSCONFIG_CMD_CREATE,
                    std::ptr::null::<libc::c_char>(),
                    std::ptr::null::<libc::c_void>(),
                    0 as libc::c_long,
                )
            };
            let pmnt_fd = unsafe {
                libc::syscall(
                    SYS_FSMOUNT,
                    pfs_fd as libc::c_long,
                    FSMOUNT_CLOEXEC,
                    MOUNT_ATTR_NODEV as libc::c_long,
                )
            } as libc::c_int;
            unsafe { libc::close(pfs_fd) };
            p.check("fsmount(proc)", pmnt_fd >= 0, format!("rc={pmnt_fd}"));
            if pmnt_fd >= 0 {
                let noexec_attr = MountAttr {
                    attr_set: MOUNT_ATTR_NOEXEC,
                    ..Default::default()
                };
                p.expect_eq(
                    "mount_setattr(proc, NOEXEC) succeeds (no EROFS)",
                    res(unsafe {
                        libc::syscall(
                            SYS_MOUNT_SETATTR,
                            pmnt_fd as libc::c_long,
                            c"".as_ptr(),
                            AT_EMPTY_PATH,
                            (&noexec_attr as *const MountAttr).cast::<libc::c_void>(),
                            std::mem::size_of::<MountAttr>() as libc::c_long,
                        )
                    }),
                    Ok(0),
                );
                unsafe { libc::close(pmnt_fd) };
            }
        }

        // 2e. ramfs via fsopen/fsconfig/fsmount/move_mount.
        let rfs_fd =
            unsafe { libc::syscall(SYS_FSOPEN, c"ramfs".as_ptr(), FSOPEN_CLOEXEC) } as libc::c_int;
        p.check("fsopen(ramfs)", rfs_fd >= 0, format!("rc={rfs_fd}"));
        if rfs_fd >= 0 {
            let _ = unsafe {
                libc::syscall(
                    SYS_FSCONFIG,
                    rfs_fd as libc::c_long,
                    FSCONFIG_CMD_CREATE,
                    std::ptr::null::<libc::c_char>(),
                    std::ptr::null::<libc::c_void>(),
                    0 as libc::c_long,
                )
            };
            let rmnt_fd = unsafe {
                libc::syscall(
                    SYS_FSMOUNT,
                    rfs_fd as libc::c_long,
                    FSMOUNT_CLOEXEC,
                    0 as libc::c_long,
                )
            } as libc::c_int;
            unsafe { libc::close(rfs_fd) };
            p.check("fsmount(ramfs)", rmnt_fd >= 0, format!("rc={rmnt_fd}"));
            if rmnt_fd >= 0 {
                let mut rsfs: libc::statfs = unsafe { std::mem::zeroed() };
                p.expect_eq(
                    "fstatfs(ramfs)",
                    unsafe { libc::fstatfs(rmnt_fd, &mut rsfs) },
                    0,
                );
                p.expect_eq(
                    "fstatfs(ramfs) f_type == RAMFS_MAGIC",
                    rsfs.f_type as i64,
                    RAMFS_MAGIC,
                );
                unsafe { libc::close(rmnt_fd) };
            }
        }

        // 2e. Validation edge cases + open_tree still ENOSYS.
        p.expect_eq(
            "fsopen unknown flag -> EINVAL",
            res(unsafe { libc::syscall(SYS_FSOPEN, c"tmpfs".as_ptr(), 0x80 as libc::c_long) }),
            Err(Errno::EINVAL),
        );
        p.expect_eq(
            "fsopen unsupported fstype in --init -> ENODEV",
            res(unsafe { libc::syscall(SYS_FSOPEN, c"mirage_bogus_fs".as_ptr(), FSOPEN_CLOEXEC) }),
            Err(Errno::ENODEV),
        );
        p.expect_eq(
            "fsconfig bad fd -> EBADF",
            res(unsafe {
                libc::syscall(
                    SYS_FSCONFIG,
                    9999 as libc::c_long,
                    FSCONFIG_CMD_CREATE,
                    std::ptr::null::<libc::c_char>(),
                    std::ptr::null::<libc::c_void>(),
                    0 as libc::c_long,
                )
            }),
            Err(Errno::EBADF),
        );
        p.expect_eq(
            "mount_setattr size < 32 -> EINVAL",
            res(unsafe {
                libc::syscall(
                    SYS_MOUNT_SETATTR,
                    libc::AT_FDCWD as libc::c_long,
                    c"/mnt_fdm".as_ptr(),
                    0 as libc::c_long,
                    (&rw_shared as *const MountAttr).cast::<libc::c_void>(),
                    16 as libc::c_long,
                )
            }),
            Err(Errno::EINVAL),
        );
        let idmap_attr = MountAttr {
            attr_set: MOUNT_ATTR_IDMAP,
            ..Default::default()
        };
        p.expect_eq(
            "mount_setattr MOUNT_ATTR_IDMAP -> EPERM",
            res(unsafe {
                libc::syscall(
                    SYS_MOUNT_SETATTR,
                    libc::AT_FDCWD as libc::c_long,
                    c"/mnt_fdm".as_ptr(),
                    0 as libc::c_long,
                    (&idmap_attr as *const MountAttr).cast::<libc::c_void>(),
                    std::mem::size_of::<MountAttr>() as libc::c_long,
                )
            }),
            Err(Errno::EPERM),
        );
        p.expect_eq(
            "open_tree still ENOSYS",
            res(unsafe {
                libc::syscall(
                    SYS_OPEN_TREE,
                    libc::AT_FDCWD as libc::c_long,
                    c"/mnt_fdm".as_ptr(),
                    0 as libc::c_long,
                )
            }),
            Err(Errno::ENOSYS),
        );
    })?;

    Ok(())
}

/// Verifies that:
/// 1. Rewinding an already-open `/proc/self/mountinfo` (or `/proc/mounts`) FD
///    with `lseek(fd, 0, SEEK_SET)` refreshes its contents so newly mounted
///    filesystems appear (required by systemd's `bind_remount_recursive`).
/// 2. `MS_BIND` + `MS_REMOUNT | MS_BIND | MS_RDONLY` of a virtual file
///    (`/proc/sys/kernel/domainname`, used by `ProtectHostname=yes`) succeeds,
///    preserves its virtual content, and enforces `EROFS` on write opens.
#[apply(gauntlet_lib_test)]
fn test_proc_mountinfo_rewind_and_virtual_file_bind_mount(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    let g = gauntlet
        .with_root(true)
        .with_init(true)
        .with_domainname("mirage.local")
        .with_mount(mirage::Mount::Proc {
            mount_point: std::path::PathBuf::from("/proc"),
        })
        .with_tmp_bind_mount(
            "/mnt_rw",
            mirage::tracer::vfs::AccessMode::ReadWrite,
            |bind| {
                std::fs::create_dir(bind.join("sub"))?;
                Ok(())
            },
        );

    gauntlet_probe!(&g, |p| {
        // 1. Open /proc/self/mountinfo once, mount tmpfs, rewind, verify live refresh.
        let mi_fd = unsafe { libc::open(c"/proc/self/mountinfo".as_ptr(), libc::O_RDONLY) };
        if mi_fd < 0 {
            p.fail(format!("open mountinfo failed: {}", p.last_errno()));
            return Ok(());
        }
        let read_all = |fd: libc::c_int| {
            let mut out = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n <= 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n as usize]);
            }
            String::from_utf8_lossy(&out).into_owned()
        };
        let before = read_all(mi_fd);
        p.check(
            "mountinfo before does not contain /mnt_rw/sub",
            !before.contains(" /mnt_rw/sub "),
            before,
        );
        p.expect_eq(
            "mount tmpfs /mnt_rw/sub",
            raw_mount(Some("tmpfs"), "/mnt_rw/sub", Some("tmpfs"), 0, None),
            Ok(()),
        );
        p.expect_eq(
            "lseek mountinfo back to 0",
            unsafe { libc::lseek(mi_fd, 0, libc::SEEK_SET) },
            0,
        );
        let after = read_all(mi_fd);
        p.check(
            "mountinfo after rewind contains /mnt_rw/sub",
            after.contains(" /mnt_rw/sub "),
            after,
        );
        unsafe { libc::close(mi_fd) };

        // 2. Bind-mount /proc/sys/kernel/domainname onto itself and remount RO.
        p.expect_eq(
            "MS_BIND /proc/sys/kernel/domainname",
            raw_mount(
                Some("/proc/sys/kernel/domainname"),
                "/proc/sys/kernel/domainname",
                None,
                libc::MS_BIND,
                None,
            ),
            Ok(()),
        );
        p.expect_eq(
            "MS_REMOUNT|MS_BIND|MS_RDONLY /proc/sys/kernel/domainname",
            raw_mount(
                None,
                "/proc/sys/kernel/domainname",
                None,
                libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY,
                None,
            ),
            Ok(()),
        );
        p.expect_eq(
            "read /proc/sys/kernel/domainname after RO bind",
            std::fs::read_to_string("/proc/sys/kernel/domainname").ok(),
            Some("mirage.local\n".to_string()),
        );
        p.expect_eq(
            "write open /proc/sys/kernel/domainname after RO bind -> EROFS",
            std::fs::OpenOptions::new()
                .write(true)
                .open("/proc/sys/kernel/domainname")
                .map(|_| ())
                .map_err(|e| e.raw_os_error()),
            Err(Some(libc::EROFS)),
        );
    })?;

    Ok(())
}

/// Verifies virtual `chroot(2)` isolation, `CAP_SYS_CHROOT` gating, error
/// precedence (`ENOENT`/`ENOTDIR`/`EFAULT`/`EPERM`), `getcwd` / `openat2` /
/// symlink clamping, `fork()` inheritance, and systemd's
/// `unshare(CLONE_NEWNS)` + `MS_BIND|MS_REC` + `chdir` + `MS_MOVE` +
/// `chroot(".")` + `chdir("/")` idiom.
#[apply(gauntlet_lib_test)]
fn test_virtual_chroot_isolation_and_systemd_ms_move(#[case] gauntlet: Gauntlet) -> Result<()> {
    let base = gauntlet.tmp.create_dir("chroot_base");
    let jail = base.join("jail");
    let sub = jail.join("sub");
    std::fs::create_dir_all(&sub)?;
    std::fs::write(base.join("outside.txt"), b"outside")?;
    std::fs::write(base.join("regular_file"), b"not-a-dir")?;
    std::fs::write(jail.join("hello.txt"), b"inside-jail")?;
    std::fs::write(sub.join("deep.txt"), b"inside-sub")?;
    std::os::unix::fs::symlink("/hello.txt", jail.join("abs_link"))?;

    let g_root = gauntlet
        .with_uid(0)
        .with_gid(0)
        .with_mount(MountSpec::proc("/proc"))
        .with_mount(MountSpec::bind("/test_chroot").host(&base));

    gauntlet_probe!(&g_root, |p| {
        let raw_chroot = |path: &str| -> std::result::Result<(), Errno> {
            let c = CString::new(path).unwrap();
            let rc = unsafe { libc::chroot(c.as_ptr()) };
            if rc == 0 { Ok(()) } else { Err(Errno::last()) }
        };
        let raw_getcwd = || -> std::result::Result<String, Errno> {
            let mut buf = [0u8; 4096];
            let res = unsafe { libc::getcwd(buf.as_mut_ptr().cast(), buf.len()) };
            if res.is_null() {
                Err(Errno::last())
            } else {
                let c = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr().cast()) };
                Ok(c.to_string_lossy().into_owned())
            }
        };

        // Error paths.
        p.expect_eq("chroot(\"\") -> ENOENT", raw_chroot(""), Err(Errno::ENOENT));
        p.expect_eq(
            "chroot(nonexistent) -> ENOENT",
            raw_chroot("/test_chroot/does_not_exist"),
            Err(Errno::ENOENT),
        );
        p.expect_eq(
            "chroot(regular_file) -> ENOTDIR",
            raw_chroot("/test_chroot/regular_file"),
            Err(Errno::ENOTDIR),
        );
        let null_rc = unsafe { libc::chroot(std::ptr::null()) };
        p.expect_eq(
            "chroot(NULL) -> EFAULT",
            if null_rc == 0 {
                Ok(())
            } else {
                Err(Errno::last())
            },
            Err(Errno::EFAULT),
        );

        // Chroot in a forked child so the parent probe keeps its root intact.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            let fail = |msg: &str| -> ! {
                let b = msg.as_bytes();
                unsafe { libc::write(2, b.as_ptr().cast(), b.len()) };
                unsafe { libc::_exit(1) };
            };
            let c_base = CString::new("/test_chroot").unwrap();
            if unsafe { libc::chdir(c_base.as_ptr()) } != 0 {
                fail("chdir /test_chroot failed\n");
            }
            if raw_chroot("/test_chroot/jail").is_err() {
                fail("chroot /test_chroot/jail failed\n");
            }
            // Before chdir("/"), cwd is outside new root -> getcwd() ENOENT,
            // while relative open from old cwd still succeeds (Linux semantics).
            if raw_getcwd() != Err(Errno::ENOENT) {
                fail("expected ENOENT from getcwd while outside new root\n");
            }
            if std::fs::read_to_string("outside.txt").ok().as_deref() != Some("outside") {
                fail("expected relative open of outside.txt to succeed before chdir\n");
            }
            // chdir("/") moves into new root.
            if unsafe { libc::chdir(c"/".as_ptr()) } != 0 {
                fail("chdir / failed\n");
            }
            if raw_getcwd().ok().as_deref() != Some("/") {
                fail("expected getcwd == /\n");
            }
            if std::fs::read_to_string("/hello.txt").ok().as_deref() != Some("inside-jail") {
                fail("expected /hello.txt == inside-jail\n");
            }
            if std::fs::read_to_string("/../hello.txt").ok().as_deref() != Some("inside-jail") {
                fail("expected /../hello.txt clamped to inside-jail\n");
            }
            if std::fs::read_to_string("/abs_link").ok().as_deref() != Some("inside-jail") {
                fail("expected /abs_link == inside-jail\n");
            }
            // openat2(AT_FDCWD, "/hello.txt", ...) resolves inside chroot.
            let how = mirage::registry::ffi::open_how {
                flags: libc::O_RDONLY as u64,
                mode: 0,
                resolve: 0,
            };
            match unsafe {
                sys::openat2(
                    libc::AT_FDCWD,
                    "/hello.txt",
                    &how,
                    std::mem::size_of::<mirage::registry::ffi::open_how>(),
                )
            } {
                Ok(fd) => {
                    let fd = fd as i32;
                    let mut buf = [0u8; 32];
                    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                    unsafe { libc::close(fd) };
                    if n < 0 || &buf[..n as usize] != b"inside-jail" {
                        fail("openat2 /hello.txt wrong content\n");
                    }
                }
                Err(Errno::ENOSYS) => {}
                Err(_) => fail("openat2 /hello.txt failed\n"),
            }
            if unsafe { libc::chdir(c"/sub".as_ptr()) } != 0 {
                fail("chdir /sub failed\n");
            }
            if raw_getcwd().ok().as_deref() != Some("/sub") {
                fail("expected getcwd == /sub\n");
            }
            if let Ok(cwd_link) = std::fs::read_link("/proc/self/cwd")
                && cwd_link != std::path::Path::new("/sub")
            {
                fail("expected /proc/self/cwd == /sub\n");
            }
            if let Ok(root_link) = std::fs::read_link("/proc/self/root")
                && root_link != std::path::Path::new("/")
            {
                fail("expected /proc/self/root == /\n");
            }
            // Nested chroot narrows further.
            if raw_chroot("/sub").is_err() {
                fail("nested chroot /sub failed\n");
            }
            if unsafe { libc::chdir(c"/".as_ptr()) } != 0 {
                fail("nested chdir / failed\n");
            }
            if raw_getcwd().ok().as_deref() != Some("/") {
                fail("nested getcwd != /\n");
            }
            if std::fs::read_to_string("/deep.txt").ok().as_deref() != Some("inside-sub") {
                fail("nested /deep.txt mismatch\n");
            }
            // Fork inherits chroot; grandchild chroot cannot affect child.
            let gpid = unsafe { libc::fork() };
            if gpid == 0 {
                if std::fs::read_to_string("/deep.txt").ok().as_deref() != Some("inside-sub") {
                    fail("grandchild did not inherit chroot\n");
                }
                unsafe { libc::_exit(0) };
            }
            let mut gst = 0;
            if unsafe { libc::waitpid(gpid, &mut gst, 0) } != gpid
                || !libc::WIFEXITED(gst)
                || libc::WEXITSTATUS(gst) != 0
            {
                fail("grandchild failed\n");
            }
            unsafe { libc::_exit(0) };
        }
        let mut st = 0;
        p.expect_eq(
            "waitpid chroot child",
            unsafe { libc::waitpid(pid, &mut st, 0) },
            pid,
        );
        p.check(
            "chroot child exited 0",
            libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
            format!("st={st}"),
        );
        // Parent root is untouched.
        p.expect_eq(
            "parent still reads /test_chroot/outside.txt",
            std::fs::read_to_string("/test_chroot/outside.txt").ok(),
            Some("outside".to_string()),
        );

        // Systemd mount-namespace pivot idiom:
        // unshare(CLONE_NEWNS) -> MS_BIND|MS_REC -> chdir(newroot) ->
        // mount(".", "/", MS_MOVE) -> chroot(".") -> chdir("/").
        let spid = unsafe { libc::fork() };
        if spid == 0 {
            let fail = |msg: &str| -> ! {
                let b = msg.as_bytes();
                unsafe { libc::write(2, b.as_ptr().cast(), b.len()) };
                unsafe { libc::_exit(1) };
            };
            if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
                fail("unshare(CLONE_NEWNS) failed\n");
            }
            if raw_mount(
                Some("/test_chroot/jail"),
                "/test_chroot/jail",
                None,
                libc::MS_BIND | libc::MS_REC,
                None,
            )
            .is_err()
            {
                fail("MS_BIND|MS_REC /test_chroot/jail failed\n");
            }
            let c_jail = CString::new("/test_chroot/jail").unwrap();
            if unsafe { libc::chdir(c_jail.as_ptr()) } != 0 {
                fail("chdir /test_chroot/jail failed\n");
            }
            if raw_mount(Some("."), "/", None, libc::MS_MOVE, None).is_err() {
                fail("mount(., /, MS_MOVE) failed\n");
            }
            if raw_chroot(".").is_err() {
                fail("chroot(.) failed\n");
            }
            if unsafe { libc::chdir(c"/".as_ptr()) } != 0 {
                fail("chdir / after chroot(.) failed\n");
            }
            if raw_getcwd().ok().as_deref() != Some("/") {
                fail("getcwd after MS_MOVE+chroot(.) != /\n");
            }
            if std::fs::read_to_string("/hello.txt").ok().as_deref() != Some("inside-jail") {
                fail("read /hello.txt after MS_MOVE+chroot(.) failed\n");
            }
            unsafe { libc::_exit(0) };
        }
        let mut sst = 0;
        p.expect_eq(
            "waitpid systemd ms_move child",
            unsafe { libc::waitpid(spid, &mut sst, 0) },
            spid,
        );
        p.check(
            "systemd ms_move child exited 0",
            libc::WIFEXITED(sst) && libc::WEXITSTATUS(sst) == 0,
            format!("sst={sst}"),
        );
        p.expect_eq(
            "parent still reads /test_chroot/outside.txt after child MS_MOVE",
            std::fs::read_to_string("/test_chroot/outside.txt").ok(),
            Some("outside".to_string()),
        );
    })?;

    // Unprivileged user (no CAP_SYS_CHROOT): ENOENT checked before EPERM.
    let g_unpriv = gauntlet
        .with_uid(1000)
        .with_gid(1000)
        .with_mount(MountSpec::bind("/test_chroot").host(&base));
    gauntlet_probe!(&g_unpriv, |p| {
        let raw_chroot = |path: &str| -> std::result::Result<(), Errno> {
            let c = CString::new(path).unwrap();
            let rc = unsafe { libc::chroot(c.as_ptr()) };
            if rc == 0 { Ok(()) } else { Err(Errno::last()) }
        };
        p.expect_eq(
            "unpriv chroot(nonexistent) -> ENOENT",
            raw_chroot("/test_chroot/nope"),
            Err(Errno::ENOENT),
        );
        p.expect_eq(
            "unpriv chroot(/) -> EPERM",
            raw_chroot("/"),
            Err(Errno::EPERM),
        );
    })?;

    Ok(())
}
