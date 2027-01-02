use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use crate::GAUNTLET_ENV;
use gauntlet::{Result, *};
use mirage::{ConsolePty, Mirage, Mount, tracer::vfs::mount::OverlayLayer};
use rstest::rstest;

fn read_pty_until(pty: &ConsolePty, acc: &mut String, needle: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 4096];
    while Instant::now() < deadline {
        if acc.contains(needle) {
            return true;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        match pty.read_timeout(&mut buf, rem.min(Duration::from_millis(50))) {
            Ok(0) => continue,
            Ok(n) => acc.push_str(&String::from_utf8_lossy(&buf[..n])),
            Err(_) => break,
        }
    }
    acc.contains(needle)
}

/// Boots Alpine minirootfs as PID 1 (`/sbin/init` → `syslogd` + `getty 38400
/// tty1` → `login`), logs in as `root`, verifies `/dev/tty` job control,
/// daemons, `stat -f` magics, `Ctrl+C` targeting only foreground `sleep 30`
/// (not `/bin/login`, `-sh`, or `/sbin/init`), and clean `poweroff` (`rc=0`).
#[rstest]
#[case::seccomp_on(true)]
#[case::seccomp_off(false)]
fn test_alpine_busybox_init_getty_login_job_control_and_poweroff(
    #[case] seccomp: bool,
) -> Result<()> {
    let base = Gauntlet::bare(&GAUNTLET_ENV).via_library();
    let alpine_parent = base.tmp.create_dir("alpine_parent");
    let alpine_tmp = gauntlet::alpine::AlpineTar::new(GAUNTLET_ENV.alpine.tar_path())
        .install_in_tmp_dir_in(&alpine_parent)?;
    let alpine_path = alpine_tmp.path().to_path_buf();

    // Unlock empty root password and install minimal BusyBox inittab.
    let shadow_path = alpine_path.join("etc/shadow");
    let shadow = fs::read_to_string(&shadow_path)?;
    fs::write(&shadow_path, shadow.replacen("root:*:", "root::", 1))?;
    fs::write(
        alpine_path.join("etc/inittab"),
        "\
::sysinit:/bin/sh -c 'mkdir -p /run && /sbin/syslogd'
tty1::respawn:/sbin/getty 38400 tty1
::ctrlaltdel:/sbin/reboot
::shutdown:/bin/echo shutdown_hook_ran
",
    )?;

    let pty = ConsolePty::open()?;
    pty.set_winsize(30, 100)?;

    let child = Mirage::new()
        .rootfs(&alpine_path)
        .hostname("alpine-boot")
        .seccomp(seccomp)
        .console_pty(&pty)?
        .start("/sbin/init", [] as [&str; 0])?;

    let mut out = String::new();
    let got_login = read_pty_until(&pty, &mut out, "login:", Duration::from_secs(10));
    if !got_login {
        panic!("expected login: prompt (seccomp={seccomp}), got:\n{out}");
    }

    pty.write_all_input(b"root\n")?;
    assert!(
        read_pty_until(&pty, &mut out, "# ", Duration::from_secs(5)),
        "expected root shell prompt (seccomp={seccomp}), got:\n{out}"
    );
    assert!(
        !out.contains("can't access tty"),
        "expected full tty job control (seccomp={seccomp}), got:\n{out}"
    );
    assert!(
        !out.contains("TIOCSCTTY"),
        "unexpected TIOCSCTTY error (seccomp={seccomp}), got:\n{out}"
    );

    pty.write_all_input(
        b"test -r /dev/tty && test \"$(id -u)\" -eq 0 && test \"$(id -g)\" -eq 0 && test \"$(uname -n)\" = alpine-boot && echo id_\"\"ok\n",
    )?;
    assert!(
        read_pty_until(&pty, &mut out, "id_ok", Duration::from_secs(5)),
        "expected id_ok (seccomp={seccomp}), got:\n{out}"
    );

    pty.write_all_input(
        b"ps | grep -q '/sbin/init' && ps | grep -q 'syslogd' && echo daemons_\"\"ok\n",
    )?;
    assert!(
        read_pty_until(&pty, &mut out, "daemons_ok", Duration::from_secs(5)),
        "expected daemons_ok (seccomp={seccomp}), got:\n{out}"
    );

    pty.write_all_input(
        b"echo MAGICS_\"\"$(stat -f -c '%t' /proc /dev /dev/pts /dev/shm /tmp | tr '\\n' ' ')\n",
    )?;
    assert!(
        read_pty_until(
            &pty,
            &mut out,
            "MAGICS_9fa0 1021994 1cd1 1021994 1021994",
            Duration::from_secs(5),
        ),
        "expected Linux statfs magics (seccomp={seccomp}), got:\n{out}"
    );

    pty.write_all_input(b"sleep 30\n")?;
    std::thread::sleep(Duration::from_millis(200));
    pty.write_all_input(b"\x03")?;
    std::thread::sleep(Duration::from_millis(150));
    pty.write_all_input(b"echo ctrlc_\"\"ok\n")?;
    assert!(
        read_pty_until(&pty, &mut out, "ctrlc_ok", Duration::from_secs(5)),
        "expected Ctrl+C to interrupt only sleep 30 (seccomp={seccomp}), got:\n{out}"
    );

    let shutdown_start = Instant::now();
    pty.write_all_input(b"poweroff\n")?;
    let status = child.wait()?;
    let shutdown_elapsed = shutdown_start.elapsed();
    let _ = read_pty_until(&pty, &mut out, "shutdown_hook_ran", Duration::from_secs(2));
    // BusyBox init calls sync() + sleep(1) twice during shutdown, which can
    // exceed 5s under parallel CI I/O on ARM64 runners.
    assert!(
        shutdown_elapsed < Duration::from_secs(15),
        "poweroff took too long (seccomp={seccomp}): {shutdown_elapsed:?}\n{out}",
    );
    assert_eq!(
        status.code(),
        Some(0),
        "expected poweroff exit 0 (seccomp={seccomp}), got {status:?}\n{out}"
    );
    assert!(
        out.contains("shutdown_hook_ran"),
        "expected shutdown hook output (seccomp={seccomp}), got:\n{out}"
    );

    Ok(())
}

/// Boots real external Linux rootfs images (Ubuntu Noble, Fedora 43, Arch Linux,
/// Void Linux) as PID 1 via a disposable CoW overlay so the pre-extracted base
/// images under `$MIRAGE_ROOTFS_DIR` are never mutated.
#[rstest]
#[case::ubuntu_noble(
    "ubuntu-noble",
    &["--log-target=console", "systemd.unit=multi-user.target"],
    "systemd"
)]
#[case::fedora_43(
    "fedora-43",
    &["--log-target=console", "systemd.unit=multi-user.target"],
    "systemd"
)]
#[case::archlinux(
    "archlinux",
    &["--log-target=console", "systemd.unit=multi-user.target"],
    "systemd"
)]
#[case::voidlinux("voidlinux", &[], "runit")]
#[ignore = "requires MIRAGE_ROOTFS_DIR pointing to pre-extracted distro rootfs images (run with --ignored)"]
fn test_external_distro_rootfs_boot_login_and_poweroff(
    #[case] distro: &str,
    #[case] init_args: &[&str],
    #[case] expected_pid1_substr: &str,
) -> Result<()> {
    let rootfs_root = PathBuf::from(std::env::var_os("MIRAGE_ROOTFS_DIR").expect(
        "set MIRAGE_ROOTFS_DIR to a directory containing pre-extracted distro rootfs images",
    ));
    let rootfs_base = rootfs_root.join(distro);
    assert!(
        rootfs_base.is_dir(),
        "missing rootfs directory for {distro}: {}",
        rootfs_base.display()
    );

    let base = Gauntlet::bare(&GAUNTLET_ENV).via_library();
    let upper_dir = base.tmp.create_dir("upper");
    let root_overlay = Mount::Overlay {
        mount_point: PathBuf::from("/"),
        layers: vec![
            OverlayLayer::Lower { path: rootfs_base },
            OverlayLayer::Upper { path: upper_dir },
        ],
    };

    let hostname = format!("{distro}-boot");
    let pty = ConsolePty::open()?;
    pty.set_winsize(30, 100)?;

    let child = Mirage::new()
        .rootfs_mount(root_overlay)
        .hostname(&hostname)
        .env("container=lxc")
        .seccomp(true)
        .console_pty(&pty)?
        .start("/sbin/init", init_args)?;

    let mut out = String::new();
    assert!(
        read_pty_until(&pty, &mut out, "login:", Duration::from_secs(90)),
        "expected login: prompt for {distro}, got:\n{out}"
    );

    pty.write_all_input(b"root\n")?;
    assert!(
        read_pty_until(&pty, &mut out, "# ", Duration::from_secs(15)),
        "expected root shell prompt for {distro}, got:\n{out}"
    );

    // Stock Incus/LXC images call sethostname(2) from /etc/hostname during boot
    // (e.g. LXCNAME/LXC_NAME), so verify uid 0 and a non-empty virtual hostname.
    pty.write_all_input(
        b"test \"$(id -u)\" -eq 0 && test \"$(id -g)\" -eq 0 && test -n \"$(uname -n)\" && echo boot_id_\"\"ok\n",
    )?;
    assert!(
        read_pty_until(&pty, &mut out, "boot_id_ok", Duration::from_secs(10)),
        "expected boot_id_ok for {distro}, got:\n{out}"
    );

    pty.write_all_input(b"cat /proc/1/comm && echo pid1_\"\"ok\n")?;
    assert!(
        read_pty_until(&pty, &mut out, "pid1_ok", Duration::from_secs(10)),
        "expected pid1_ok for {distro}, got:\n{out}"
    );
    assert!(
        out.contains(expected_pid1_substr),
        "expected PID 1 comm containing {expected_pid1_substr:?} for {distro}, got:\n{out}"
    );

    pty.write_all_input(b"echo CGROUP_\"\"$(stat -f -c '%t' /sys/fs/cgroup)\n")?;
    assert!(
        read_pty_until(&pty, &mut out, "CGROUP_63677270", Duration::from_secs(10)),
        "expected CGROUP2_SUPER_MAGIC (63677270) on /sys/fs/cgroup for {distro}, got:\n{out}"
    );

    // Drain PTY output continuously while waiting for poweroff so shutdown logs
    // cannot fill the kernel PTY buffer and stall the guest.
    let stop_drain = Arc::new(AtomicBool::new(false));
    let status = std::thread::scope(|scope| {
        let stop = Arc::clone(&stop_drain);
        let pty_ref = &pty;
        let drain_handle = scope.spawn(move || {
            let mut drained = String::new();
            let mut buf = [0u8; 4096];
            while !stop.load(Ordering::Acquire) {
                match pty_ref.read_timeout(&mut buf, Duration::from_millis(50)) {
                    Ok(0) => continue,
                    Ok(n) => drained.push_str(&String::from_utf8_lossy(&buf[..n])),
                    Err(_) => break,
                }
            }
            drained
        });

        let send_res = pty.write_all_input(b"poweroff\n");
        let wait_res = child.wait();
        stop_drain.store(true, Ordering::Release);
        let shutdown_out = drain_handle.join().unwrap_or_default();
        out.push_str(&shutdown_out);
        send_res?;
        Ok::<_, TestError>(wait_res?)
    })?;

    assert_eq!(
        status.code(),
        Some(0),
        "expected poweroff exit 0 for {distro}, got {status:?}\n{out}"
    );

    Ok(())
}
