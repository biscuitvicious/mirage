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

fn read_pty_until_login(pty: &ConsolePty, acc: &mut String, timeout: Duration) -> Result<bool> {
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 4096];
    let mut firstboot_cursor = 0usize;
    let prompt_marker = "empty to skip):";

    while Instant::now() < deadline {
        if acc.contains("login:") {
            return Ok(true);
        }
        while let Some(rel) = acc[firstboot_cursor..].find(prompt_marker) {
            firstboot_cursor += rel + prompt_marker.len();
            // Answer each interactive systemd-firstboot prompt once with an empty line.
            pty.write_all_input(b"\n")?;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        match pty.read_timeout(&mut buf, rem.min(Duration::from_millis(50))) {
            Ok(0) => continue,
            Ok(n) => acc.push_str(&String::from_utf8_lossy(&buf[..n])),
            Err(_) => break,
        }
    }
    Ok(acc.contains("login:"))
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
        .boot()?;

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
        b"test -r /dev/tty && test \"$(id -u)\" -eq 0 && test \"$(id -g)\" -eq 0 && test \"$(uname -n)\" = alpine-boot && test \"$(cat /etc/hostname)\" = alpine-boot && tr '\\0' '\\n' < /proc/1/environ | grep -qx 'container=mirage' && echo id_\"\"ok\n",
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

/// Verifies the zero-boilerplate CLI `--boot` invocation with an ephemeral
/// `:scratch` overlay upper layer (no `-- /sbin/init`, `--console`, `--root`,
/// or `-e container=mirage` needed) over a PTY.
#[test]
fn test_alpine_cli_boot_with_scratch_overlay() -> Result<()> {
    use std::os::fd::AsRawFd;

    let base = Gauntlet::bare(&GAUNTLET_ENV).via_binary();
    let alpine_parent = base.tmp.create_dir("alpine_cli_boot");
    let alpine_tmp = gauntlet::alpine::AlpineTar::new(GAUNTLET_ENV.alpine.tar_path())
        .install_in_tmp_dir_in(&alpine_parent)?;
    let alpine_path = alpine_tmp.path().to_path_buf();
    let ephemeral_parent = base.tmp.create_dir("ephemeral_parent");

    let shadow_path = alpine_path.join("etc/shadow");
    let shadow = fs::read_to_string(&shadow_path)?;
    fs::write(&shadow_path, shadow.replacen("root:*:", "root::", 1))?;
    fs::write(
        alpine_path.join("etc/inittab"),
        "\
::sysinit:/bin/sh -c 'mkdir -p /run'
tty1::respawn:/sbin/getty 38400 tty1
::shutdown:/bin/echo cli_shutdown_ok
",
    )?;

    let pty = ConsolePty::open()?;
    pty.set_winsize(30, 100)?;
    let slave_in = pty.dup_slave_fd()?;
    let slave_out = pty.dup_slave_fd()?;
    let slave_err = pty.dup_slave_fd()?;
    // Clear FD_CLOEXEC so the spawned mirage CLI inherits the PTY slave.
    for fd in [&slave_in, &slave_out, &slave_err] {
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, 0) };
    }

    let rootfs_spec = format!("{}:lo,:scratch", alpine_path.display());
    let mut child = std::process::Command::new(&GAUNTLET_ENV.mirage_cmd_path)
        .env("TMPDIR", &ephemeral_parent)
        .args(["--rootfs", &rootfs_spec, "--boot"])
        .stdin(std::fs::File::from(slave_in))
        .stdout(std::fs::File::from(slave_out))
        .stderr(std::fs::File::from(slave_err))
        .spawn()?;

    let mut out = String::new();
    assert!(
        read_pty_until(&pty, &mut out, "login:", Duration::from_secs(10)),
        "expected login: prompt from CLI --boot, got:\n{out}"
    );
    pty.write_all_input(b"root\n")?;
    assert!(
        read_pty_until(&pty, &mut out, "# ", Duration::from_secs(5)),
        "expected root prompt from CLI --boot, got:\n{out}"
    );
    pty.write_all_input(
        b"test \"$(id -u):$(id -g)\" = 0:0 && h=\"$(uname -n)\" && test \"$h\" != localhost && echo \"$h\" | grep -Eq '^[a-z]+-[a-z]+$' && test \"$(cat /etc/hostname)\" = \"$h\" && tr '\\0' '\\n' < /proc/1/environ | grep -qx 'container=mirage' && echo cli_boot_\"\"ok\n",
    )?;
    assert!(
        read_pty_until(&pty, &mut out, "cli_boot_ok", Duration::from_secs(5)),
        "expected cli_boot_ok, got:\n{out}"
    );
    pty.write_all_input(b"poweroff\n")?;
    let status = child.wait()?;
    let _ = read_pty_until(&pty, &mut out, "cli_shutdown_ok", Duration::from_secs(2));
    assert_eq!(
        status.code(),
        Some(0),
        "unexpected status {status:?}\n{out}"
    );
    assert_no_temp_leaks(&ephemeral_parent, "mirage-scratch-");
    assert_no_temp_leaks(&ephemeral_parent, "mirage-vbind-");
    Ok(())
}

/// Verifies an explicit `-m <file>:/etc/hostname:ro` mount is preserved during
/// CLI `--boot` instead of being shadowed by Mirage's ephemeral `/etc/hostname`.
#[test]
fn test_alpine_cli_boot_preserves_explicit_etc_hostname_mount() -> Result<()> {
    use std::os::fd::AsRawFd;

    let base = Gauntlet::bare(&GAUNTLET_ENV).via_binary();
    let alpine_parent = base.tmp.create_dir("alpine_cli_boot_hostname");
    let alpine_tmp = gauntlet::alpine::AlpineTar::new(GAUNTLET_ENV.alpine.tar_path())
        .install_in_tmp_dir_in(&alpine_parent)?;
    let alpine_path = alpine_tmp.path().to_path_buf();
    let custom_hostname = alpine_parent.join("custom_hostname");
    fs::write(&custom_hostname, b"explicit-host\n")?;

    let shadow_path = alpine_path.join("etc/shadow");
    let shadow = fs::read_to_string(&shadow_path)?;
    fs::write(&shadow_path, shadow.replacen("root:*:", "root::", 1))?;
    fs::write(
        alpine_path.join("etc/inittab"),
        "\
::sysinit:/bin/sh -c 'mkdir -p /run'
tty1::respawn:/sbin/getty 38400 tty1
",
    )?;

    let pty = ConsolePty::open()?;
    pty.set_winsize(30, 100)?;
    let slave_in = pty.dup_slave_fd()?;
    let slave_out = pty.dup_slave_fd()?;
    let slave_err = pty.dup_slave_fd()?;
    for fd in [&slave_in, &slave_out, &slave_err] {
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, 0) };
    }

    let rootfs_spec = format!("{}:lo,:scratch", alpine_path.display());
    let mount_spec = format!("/etc/hostname:{}:ro", custom_hostname.display());
    let mut child = std::process::Command::new(&GAUNTLET_ENV.mirage_cmd_path)
        .args(["--rootfs", &rootfs_spec, "-m", &mount_spec, "--boot"])
        .stdin(std::fs::File::from(slave_in))
        .stdout(std::fs::File::from(slave_out))
        .stderr(std::fs::File::from(slave_err))
        .spawn()?;

    let mut out = String::new();
    assert!(
        read_pty_until(&pty, &mut out, "login:", Duration::from_secs(10)),
        "expected login: prompt, got:\n{out}"
    );
    pty.write_all_input(b"root\n")?;
    assert!(
        read_pty_until(&pty, &mut out, "# ", Duration::from_secs(5)),
        "expected root prompt, got:\n{out}"
    );
    pty.write_all_input(
        b"test \"$(cat /etc/hostname)\" = explicit-host && echo custom_host_\"\"ok\n",
    )?;
    assert!(
        read_pty_until(&pty, &mut out, "custom_host_ok", Duration::from_secs(5)),
        "expected explicit /etc/hostname mount to be preserved, got:\n{out}"
    );
    pty.write_all_input(b"poweroff\n")?;
    let status = child.wait()?;
    assert_eq!(
        status.code(),
        Some(0),
        "unexpected status {status:?}\n{out}"
    );
    Ok(())
}

/// Boots real external Linux rootfs images (Ubuntu Noble, Fedora 43, Arch Linux,
/// Void Linux) as PID 1 via `Mirage::boot()` and an ephemeral `:scratch` overlay
/// upper layer (zero extra systemd flags or explicit `container=` env) so the
/// pre-extracted base images under `$MIRAGE_ROOTFS_DIR` are never mutated.
/// Systemd distros are tested both stock and with `/etc/systemd/system-generators/lxc`
/// masked via `Mount::Absent` to simulate raw non-Incus rootfs images.
#[rstest]
#[case::ubuntu_noble("ubuntu-noble", "systemd", false)]
#[case::ubuntu_noble_masked_lxc("ubuntu-noble", "systemd", true)]
#[case::fedora_43("fedora-43", "systemd", false)]
#[case::fedora_43_masked_lxc("fedora-43", "systemd", true)]
#[case::archlinux("archlinux", "systemd", false)]
#[case::archlinux_masked_lxc("archlinux", "systemd", true)]
#[case::voidlinux("voidlinux", "runit", false)]
#[ignore = "downloads/caches distro rootfs images under assets/rootfs/ on first run (or reuses $MIRAGE_ROOTFS_DIR if set); run with --ignored"]
fn test_external_distro_rootfs_boot_login_and_poweroff(
    #[case] distro: &str,
    #[case] expected_pid1_substr: &str,
    #[case] mask_lxc_generator: bool,
) -> Result<()> {
    let rootfs_base = gauntlet::RootfsTar::for_distro(distro)?.ensure_extracted()?;
    assert!(
        rootfs_base.is_dir(),
        "missing rootfs directory for {distro}: {}",
        rootfs_base.display()
    );

    let root_overlay = Mount::Overlay {
        mount_point: PathBuf::from("/"),
        layers: vec![
            OverlayLayer::Lower {
                path: rootfs_base.clone(),
            },
            OverlayLayer::Scratch,
        ],
    };

    // Fresh upstream Incus images (e.g. Void Linux) may ship a locked/hashed
    // root password in /etc/shadow; layer an ephemeral unlocked copy so the
    // cached RO rootfs base is never mutated.
    let shadow_tmp = tempfile::tempdir()?;
    let shadow_override = shadow_tmp.path().join("shadow");
    let raw_shadow = fs::read_to_string(rootfs_base.join("etc/shadow"))?;
    let unlocked_shadow = raw_shadow
        .lines()
        .map(|line| {
            if let Some(rest) = line.strip_prefix("root:")
                && let Some((_pw, tail)) = rest.split_once(':')
            {
                format!("root::{tail}")
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(&shadow_override, unlocked_shadow)?;

    let hostname = format!("{distro}-boot");
    let pty = ConsolePty::open()?;
    pty.set_winsize(30, 100)?;

    let mut builder = Mirage::new()
        .rootfs_mount(root_overlay)
        .mount(Mount::Bind {
            mount_point: PathBuf::from("/etc/shadow"),
            host: shadow_override,
            mode: Some(mirage::tracer::vfs::AccessMode::ReadWrite),
        })
        .hostname(&hostname)
        .seccomp(true)
        .console_pty(&pty)?;
    if mask_lxc_generator {
        builder = builder.mount(Mount::Absent {
            mount_point: PathBuf::from("/etc/systemd/system-generators/lxc"),
        });
    }
    let child = builder.boot()?;

    let mut out = String::new();
    assert!(
        read_pty_until_login(&pty, &mut out, Duration::from_secs(90))?,
        "expected login: prompt for {distro} (mask_lxc_generator={mask_lxc_generator}), got:\n{out}"
    );

    pty.write_all_input(b"root\n")?;
    assert!(
        read_pty_until(&pty, &mut out, "# ", Duration::from_secs(15)),
        "expected root shell prompt for {distro} (mask_lxc_generator={mask_lxc_generator}), got:\n{out}"
    );

    // Ephemeral /etc/hostname overrides Incus's placeholder LXC_NAME during
    // boot so the configured hostname sticks across systemd and runit.
    let cmd = format!(
        "test \"$(id -u)\" -eq 0 && test \"$(id -g)\" -eq 0 && test \"$(uname -n)\" = {hostname} && test \"$(cat /etc/hostname)\" = {hostname} && tr '\\0' '\\n' < /proc/1/environ | grep -qx 'container=mirage' && echo boot_id_\"\"ok\n"
    );
    pty.write_all_input(cmd.as_bytes())?;
    assert!(
        read_pty_until(&pty, &mut out, "boot_id_ok", Duration::from_secs(10)),
        "expected boot_id_ok for {distro} (mask_lxc_generator={mask_lxc_generator}), got:\n{out}"
    );

    if mask_lxc_generator {
        pty.write_all_input(
            b"test ! -e /etc/systemd/system-generators/lxc && echo masked_lxc_\"\"ok\n",
        )?;
        assert!(
            read_pty_until(&pty, &mut out, "masked_lxc_ok", Duration::from_secs(10)),
            "expected masked_lxc_ok for {distro}, got:\n{out}"
        );
    }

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
