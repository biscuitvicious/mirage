use std::{
    io::Write,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use crate::GAUNTLET_ENV;
use gauntlet::{Result, *};
use mirage::{ConsolePty, Mirage};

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

/// Verifies `ConsolePty` attached via `Mirage::console_pty`: interactive
/// Alpine shell sees TTY on stdin/stdout, `/dev/console` and `/dev/tty1` exist
/// as character devices, `stty size` tracks `set_winsize`, `setsid` controlling
/// TTY works on `/dev/console`, and `Ctrl+C` (`\x03`) interrupts foreground
/// commands without exiting the shell.
#[test]
fn test_console_pty_interactive_shell_winsize_and_ctrl_c() -> Result<()> {
    let base = Gauntlet::bare(&GAUNTLET_ENV).via_library();
    let alpine_parent = base.tmp.create_dir("alpine_parent");
    let alpine_tmp = gauntlet::alpine::AlpineTar::new(GAUNTLET_ENV.alpine.tar_path())
        .install_in_tmp_dir_in(&alpine_parent)?;
    let alpine_path = alpine_tmp.path().to_path_buf();

    let pty = ConsolePty::open()?;
    pty.set_winsize(30, 100)?;

    let child = Mirage::new()
        .rootfs(&alpine_path)
        .uid(0)
        .console_pty(&pty)?
        .start("/bin/sh", [] as [&str; 0])?;

    let mut out = String::new();
    pty.write_all_input(
        b"test -t 0 && test -t 1 && test -r /dev/tty && test -c /dev/console && test -c /dev/tty1 && echo tty_\"\"ok\n",
    )?;
    assert!(
        read_pty_until(&pty, &mut out, "tty_ok", Duration::from_secs(10)),
        "expected tty_ok, got:\n{out}"
    );

    pty.write_all_input(b"echo SIZE_\"\"$(stty size)\n")?;
    assert!(
        read_pty_until(&pty, &mut out, "SIZE_30 100", Duration::from_secs(5)),
        "expected SIZE_30 100, got:\n{out}"
    );

    pty.set_winsize(42, 120)?;
    pty.write_all_input(b"echo RESIZED_\"\"$(stty size)\n")?;
    assert!(
        read_pty_until(&pty, &mut out, "RESIZED_42 120", Duration::from_secs(5)),
        "expected RESIZED_42 120, got:\n{out}"
    );

    pty.write_all_input(
        b"setsid sh -c 'exec </dev/console >/dev/console 2>&1; test -t 0 && echo ctty_\"\"ok'\n",
    )?;
    assert!(
        read_pty_until(&pty, &mut out, "ctty_ok", Duration::from_secs(5)),
        "expected ctty_ok, got:\n{out}"
    );

    pty.write_all_input(b"sleep 30\n")?;
    std::thread::sleep(Duration::from_millis(150));
    pty.write_all_input(b"\x03")?;
    std::thread::sleep(Duration::from_millis(100));
    pty.write_all_input(b"echo after_sigint_\"\"ok\nexit 0\n")?;
    assert!(
        read_pty_until(&pty, &mut out, "after_sigint_ok", Duration::from_secs(5)),
        "expected after_sigint_ok, got:\n{out}"
    );

    let status = child.wait()?;
    assert!(status.success(), "expected exit 0, got {status:?}\n{out}");
    Ok(())
}

/// Verifies the CLI `--console` flag works cleanly even when host stdin/stdout
/// are pipes (non-TTY).
#[test]
fn test_console_cli_flag_with_piped_stdio() -> Result<()> {
    let base = Gauntlet::bare(&GAUNTLET_ENV).via_binary();
    let alpine_parent = base.tmp.create_dir("alpine_parent");
    let alpine_tmp = gauntlet::alpine::AlpineTar::new(GAUNTLET_ENV.alpine.tar_path())
        .install_in_tmp_dir_in(&alpine_parent)?;
    let alpine_path = alpine_tmp.path().to_path_buf();

    let mut proc = Command::new(&GAUNTLET_ENV.mirage_cmd_path)
        .arg("--rootfs")
        .arg(&alpine_path)
        .arg("--uid")
        .arg("0")
        .arg("--console")
        .arg("--")
        .arg("/bin/sh")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    proc.stdin
        .take()
        .unwrap()
        .write_all(b"test -t 0 && test -c /dev/console && echo console_cli_\"\"ok\nexit 0\n")?;

    let output = proc.wait_with_output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "mirage --console failed: {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    assert!(
        stdout.contains("console_cli_ok"),
        "expected console_cli_ok in stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    Ok(())
}
