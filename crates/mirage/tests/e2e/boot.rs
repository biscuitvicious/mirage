use std::{
    fs,
    time::{Duration, Instant},
};

use crate::GAUNTLET_ENV;
use gauntlet::{Result, *};
use mirage::{ConsolePty, Mirage};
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
        .uid(0)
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
        b"test -r /dev/tty && test \"$(id -u)\" -eq 0 && test \"$(uname -n)\" = alpine-boot && echo id_\"\"ok\n",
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
    let _ = read_pty_until(&pty, &mut out, "shutdown_hook_ran", Duration::from_secs(2));
    assert!(
        shutdown_start.elapsed() < Duration::from_secs(5),
        "poweroff took too long (seccomp={seccomp}): {:?}\n{out}",
        shutdown_start.elapsed()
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
