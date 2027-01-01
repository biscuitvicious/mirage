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
