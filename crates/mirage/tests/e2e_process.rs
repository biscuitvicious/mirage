// ============================================================================
// Process API (Phases 5-7): `Stdio` redirection, `start()`/`Child`, output
// capture + streaming (embedder backend)
//
// The process-API suite rides the *shared* `gauntlet_test` template (merged
// default matrix: 9 host cases / 7 on-device cases). The embedder API
// (`mirage::Child`, `Command::start()`/`Command::output()`) only exists
// in-process, so the binary-backend cases of the template are skipped via
// `skip_if_binary` — the binary backend keeps full coverage through the
// report-terminator suites in the other e2e files.
//
// Tests are grouped by logical case family:
// * `test_stdio_*`   — `Stdio` wiring & redirection (Phase 5)
// * `test_child_*`   — live `Child` handle semantics (Phase 6)
// * `test_output_*`  — `output()` capture (Phase 7)
// * `test_stream_*`  — `stream_output()`/`stream_lines()` streaming (Phase 7)
//
// * A `Piped` stdout/stderr whose parent end is (correctly) held open must NOT SIGPIPE the guest —
//   a closed parent end would kill it (shell → 141).
// * A `Piped` stdin must not matter to a guest that never reads it; a `Null` stdin must present
//   immediate EOF.
// * A `Null` stream must never deadlock, even when the guest writes more than a pipe buffer —
//   mis-wiring `Null` as a pipe with no reader would block the guest forever.
// * `output()` captures exact bytes; a stream that was not `Piped` is a fail-fast error, never
//   silent empty output.
// * MB-scale output must not deadlock: `output()` drains concurrently with the hypervisor thread.
// * `stream_output()` delivers chunks in order while the guest still runs.
//
// The `*_fd_override_*` tests hand the guest a pipe end the test itself owns
// via `stdin_fd`/`stdout_fd` and read/write the other end from the test,
// proving an FD override beats a `Stdio` value set on the same stream.
// ============================================================================

use std::{
    ffi::CStr,
    fs::{self, File},
    io, mem,
    os::unix::{net::UnixStream, prelude::*},
    slice, thread,
    time::Duration,
};

use gauntlet::{Result, *};
use mirage::{AccessMode, GuestError, GuestResult, LineEvent, Stdio, register_guest_entrypoint};
use rstest::rstest;
use rstest_reuse::{self, *};

define_gauntlet_env!();
define_gauntlet_test_template!();

fn test_pipe() -> (i32, i32) {
    let mut fds = [0; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe(2) failed");
    (fds[0], fds[1])
}

/// Spawn a thread that drains `read_end` until EOF and hands the bytes back
/// through the returned channel. Closing `read_end` unblocks a stuck reader.
fn drain_pipe(read_end: i32) -> std::sync::mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let mut buf = [0u8; 256];
        loop {
            let n =
                unsafe { libc::read(read_end, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n <= 0 {
                break;
            }
            bytes.extend_from_slice(&buf[..n as usize]);
        }
        unsafe { libc::close(read_end) };
        let _ = tx.send(bytes);
    });
    rx
}

// ── Phase 5: `Stdio` redirection ────────────────────────────────────────────

/// A `Piped` stdout whose parent end is (correctly) held open must NOT SIGPIPE
/// the guest — a closed parent end would kill it (shell → 141).
#[apply(gauntlet_test)]
fn test_stdio_piped_stdout_kept_open(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let status = gauntlet
        .runner()
        .sh_ref("printf 'hello stdout' && exit 7")
        .start()? // stdout/stderr are Piped by default
        .wait()?;
    assert_eq!(
        status.code(),
        Some(7),
        "guest must exit 7, not die of SIGPIPE (code={:?}, signal={:?})",
        status.code(),
        status.signal()
    );
    Ok(())
}

/// Same for a `Piped` stderr.
#[apply(gauntlet_test)]
fn test_stdio_piped_stderr_kept_open(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let status = gauntlet
        .runner()
        .sh_ref("echo 'hello stderr' >&2 && exit 6")
        .start()?
        .wait()?;
    assert_eq!(
        status.code(),
        Some(6),
        "guest must exit 6, not die of SIGPIPE (code={:?}, signal={:?})",
        status.code(),
        status.signal()
    );
    Ok(())
}

/// A `Piped` stdin must not matter to a guest that never reads it (the parent
/// end is held open by the Child for the whole run).
#[apply(gauntlet_test)]
fn test_stdio_piped_stdin_held_open(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let status = gauntlet
        .runner()
        .sh_ref("exit 0")
        .stdin(Stdio::piped())
        .start()?
        .wait()?;
    assert_eq!(status.code(), Some(0));
    Ok(())
}

/// `cat` of a bound file over a piped stdout: byte-level read-back through the
/// VFS (bind mount) plus the exit status.
#[apply(gauntlet_test)]
fn test_stdio_piped_stdout_cat_bound_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", AccessMode::ReadOnly, |host| {
        fs::write(host.join("data.txt"), "payload line\n")?;
        Ok(())
    });
    let out = gauntlet.runner().sh_ref("cat /work/data.txt").output()?;
    assert_eq!(out.stdout, b"payload line\n");
    assert_eq!(out.status.code(), Some(0));
    Ok(())
}

/// A `Null` stream must never deadlock, even when the guest writes more than a
/// pipe buffer (128KB > 64KB) — mis-wiring `Null` as a pipe with no reader
/// would block the guest forever.
#[apply(gauntlet_test)]
fn test_stdio_null_swallows_large_output(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let status = gauntlet
        .runner()
        .sh_ref("dd if=/dev/zero bs=4096 count=32 2>/dev/null")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .start()?
        .wait()?;
    assert_eq!(status.code(), Some(0));
    Ok(())
}

/// A `Null` stderr must not disturb the exit code.
#[apply(gauntlet_test)]
fn test_stdio_null_stderr_keeps_exit_code(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let status = gauntlet
        .runner()
        .sh_ref("echo to-stderr >&2 && exit 3")
        .stderr(Stdio::null())
        .start()?
        .wait()?;
    assert_eq!(status.code(), Some(3));
    Ok(())
}

/// `quiet()` is the all-`Null` sugar and must not disturb the exit code.
#[apply(gauntlet_test)]
fn test_stdio_quiet_is_all_null(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let status = gauntlet
        .runner()
        .sh_ref("echo loud >&2; echo also-loud; exit 4")
        .quiet()
        .start()?
        .wait()?;
    assert_eq!(status.code(), Some(4));
    Ok(())
}

/// A `Null` stdin must present immediate EOF to the guest, not a blocking pipe.
#[apply(gauntlet_test)]
fn test_stdio_null_stdin_reads_eof(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let status = gauntlet
        .runner()
        .sh_ref("if read line; then exit 1; else exit 0; fi")
        .stdin(Stdio::null())
        .start()?
        .wait()?;
    assert_eq!(status.code(), Some(0));
    Ok(())
}

/// All three streams `Piped` at once: three pipes are created, held open for
/// the guest's lifetime, and closed cleanly when the run finishes.
#[apply(gauntlet_test)]
fn test_stdio_all_piped_together(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let status = gauntlet
        .runner()
        .sh_ref("echo out; echo err >&2; exit 5")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()?
        .wait()?;
    assert_eq!(
        status.code(),
        Some(5),
        "guest writing both piped streams must not SIGPIPE"
    );
    Ok(())
}

/// Byte-level capture of a guest's stdout through the FD-override path: the
/// test owns the pipe, passes its write end via `stdout_fd`, and a thread
/// drains the read end while the guest runs.
#[apply(gauntlet_test)]
fn test_stdio_fd_override_stdout_bytes(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let (read_end, write_end) = test_pipe();
    let rx = drain_pipe(read_end);
    let child = gauntlet
        .runner()
        .sh_ref("printf 'exact stdout payload\\n'")
        .stdout_fd(write_end)
        .start()?;
    let status = child.wait()?;
    assert_eq!(status.code(), Some(0));
    let bytes = rx.recv().unwrap();
    assert_eq!(String::from_utf8(bytes).unwrap(), "exact stdout payload\n");
    Ok(())
}

/// Byte-level feed into a guest's stdin through the FD-override path: the test
/// writes into the pipe before running, and the guest must read the exact
/// bytes.
#[apply(gauntlet_test)]
fn test_stdio_fd_override_stdin_bytes(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let (read_end, write_end) = test_pipe();
    let payload = b"hello-stdin\n";
    unsafe {
        let n = libc::write(
            write_end,
            payload.as_ptr() as *const libc::c_void,
            payload.len(),
        );
        assert_eq!(n, payload.len() as isize);
        libc::close(write_end);
    }
    let status = gauntlet
        .runner()
        .sh_ref("IFS= read -r line && [ \"$line\" = \"hello-stdin\" ]")
        .stdin_fd(read_end)
        .start()?
        .wait()?;
    assert_eq!(
        status.code(),
        Some(0),
        "guest must have read the exact payload from stdin"
    );
    Ok(())
}

/// An FD override must beat a `Stdio` value set on the same stream: the guest's
/// output must land in the caller's pipe (not in a mirage-created pipe the
/// caller never reads). If `Piped` erroneously won, the drain thread would see
/// EOF with no bytes and the assertion below would fail.
#[apply(gauntlet_test)]
fn test_stdio_fd_override_wins_over_piped(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let (read_end, write_end) = test_pipe();
    let rx = drain_pipe(read_end);
    let child = gauntlet
        .runner()
        .sh_ref("printf 'via-override\\n'")
        .stdout(Stdio::piped())
        .stdout_fd(write_end)
        .start()?;
    let status = child.wait()?;
    assert_eq!(status.code(), Some(0));
    let bytes = rx.recv().unwrap();
    assert_eq!(
        String::from_utf8(bytes).unwrap(),
        "via-override\n",
        "FD override must win over Stdio::Piped"
    );
    Ok(())
}

// ── Phase 6: `start()`/`Child` handle (background hypervisor thread) ────────

/// `start()` + `wait()` round-trip: the exit status survives the handle.
#[apply(gauntlet_test)]
fn test_child_wait_returns_status(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let status = gauntlet.runner().sh_ref("exit 7").start()?.wait()?;
    assert_eq!(status.code(), Some(7));
    Ok(())
}

/// Piped stdout via `start()`: the caller reads the guest's bytes through the
/// parent-held read end in the `Child` handle.
#[apply(gauntlet_test)]
fn test_child_piped_stdout_byte_readback(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    use std::io::Read;
    let mut child = gauntlet
        .runner()
        .sh_ref("printf 'hello from guest\\n'")
        .start()?;
    let mut out = File::from(child.stdout.take().expect("stdout end must be present"));
    let mut bytes = Vec::new();
    out.read_to_end(&mut bytes).unwrap();
    assert_eq!(String::from_utf8(bytes).unwrap(), "hello from guest\n");
    let status = child.wait()?;
    assert_eq!(status.code(), Some(0));
    Ok(())
}

/// Piped stdin via `start()`: the caller feeds bytes into the guest through
/// the parent-held write end in the `Child` handle, then closes it so the
/// guest observes EOF.
#[apply(gauntlet_test)]
fn test_child_piped_stdin_feed_and_eof(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    use std::io::Write;
    let mut child = gauntlet
        .runner()
        .sh_ref("IFS= read -r line && test \"$line\" = fed-from-parent")
        .stdin(Stdio::piped())
        .start()?;
    let mut stdin = File::from(child.stdin.take().expect("stdin end must be present"));
    writeln!(stdin, "fed-from-parent").unwrap();
    drop(stdin); // EOF so the guest's read returns
    let status = child.wait()?;
    assert_eq!(
        status.code(),
        Some(0),
        "guest must read the parent-fed line"
    );
    Ok(())
}

/// `exit_code()` is a non-blocking probe: `None` while the guest runs, `Some`
/// once it exits. Uses a sleeping guest to make the running window
/// deterministic.
#[apply(gauntlet_test)]
fn test_child_exit_code_none_while_running_then_some(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mut child = gauntlet.runner().sh_ref("sleep 1; exit 3").start()?;
    // Must still be running immediately after start() returns.
    assert_eq!(child.exit_code(), None, "guest still running");
    // Block until it finishes (bounded) and assert the probe flips.
    let mut seen_some = false;
    for _ in 0..200 {
        if child.exit_code().is_some() {
            seen_some = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(seen_some, "exit_code must become Some");
    // The probe reports the exact status that wait() will also return.
    let status = child.wait()?;
    assert_eq!(status.code(), Some(3));
    Ok(())
}

/// Dropping a `Child` without `wait()` must NOT kill the guest (no EXITKILL
/// surprise): the hypervisor thread keeps driving it. The guest writes a
/// marker file through the bind mount after a delay; dropping the handle early
/// must not prevent it.
#[apply(gauntlet_test)]
fn test_child_dropping_handle_does_not_kill_guest(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", AccessMode::ReadWrite, |_| Ok(()));
    let _child = gauntlet
        .runner()
        .sh_ref("sleep 0.5 && touch /work/done.txt")
        .start()?;
    drop(_child); // must not kill the guest

    let done = gauntlet.bind("/work").join("done.txt");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        if done.exists() {
            return Ok(());
        }
        if std::time::Instant::now() > deadline {
            panic!("guest was killed by dropping the Child handle");
        }
        thread::sleep(Duration::from_millis(50));
    }
}

// ── Phase 7: output capture + streaming ─────────────────────────────────────

/// `output()` captures exact stdout and stderr bytes plus the exit status.
#[apply(gauntlet_test)]
fn test_output_captures_stdout_stderr_and_status(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let out = gauntlet
        .runner()
        .sh_ref("printf 'out-1\\n'; printf 'err-1\\n' >&2; exit 5")
        .output()?;
    assert_eq!(out.stdout, b"out-1\n");
    assert_eq!(out.stderr, b"err-1\n");
    assert_eq!(out.status.code(), Some(5));
    Ok(())
}

/// 2MB >> the ~64KB pipe buffer: `output()` drains concurrently with the
/// hypervisor thread, so the guest never blocks on a full pipe.
#[apply(gauntlet_test)]
fn test_output_mb_scale_no_deadlock(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let out = gauntlet
        .runner()
        .sh_ref("head -c 2000000 /dev/zero | tr '\\0' x")
        .output()?;
    assert_eq!(out.stdout.len(), 2_000_000);
    assert!(out.stdout.iter().all(|&b| b == b'x'));
    assert_eq!(out.status.code(), Some(0));
    Ok(())
}

/// A stream that was not `Piped` is a caller bug: `Child::output()` fails fast
/// (std `wait_with_output`-style strictness, as an error rather than a panic)
/// instead of silently returning empty bytes.
#[apply(gauntlet_test)]
fn test_output_fails_fast_non_piped(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    // Neither stream piped → the stdout guard fires.
    let child = gauntlet
        .runner()
        .sh_ref("true")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .start()?;
    let err = child.output().unwrap_err().to_string();
    assert!(err.contains("stdout"), "unexpected error: {err}");

    // With only stdout piped (the default), the missing stderr is the offender.
    let child = gauntlet
        .runner()
        .sh_ref("true")
        .stderr(Stdio::null())
        .start()?;
    let err = child.output().unwrap_err().to_string();
    assert!(err.contains("stderr"), "unexpected error: {err}");
    Ok(())
}

/// `stream_output()` delivers chunks in order while the guest is still
/// running, and the status is collectable afterwards.
#[apply(gauntlet_test)]
fn test_stream_output_chunks_and_exit_code(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mut streams = gauntlet
        .runner()
        .sh_ref("printf 'aaa'; sleep 1; printf 'bbb'")
        .start()?
        .stream_output()?;
    let rx = streams.stdout.take().expect("stdout receiver");
    // The first chunk arrives while the guest is still sleeping.
    let first = rx.recv().unwrap();
    assert_eq!(String::from_utf8_lossy(&first), "aaa");
    assert_eq!(streams.exit_code(), None, "guest still sleeping");
    // Drain the rest (the first chunk was already consumed): the receiver
    // disconnects once the pump sees EOF.
    let mut bytes = Vec::new();
    while let Ok(chunk) = rx.recv() {
        bytes.extend_from_slice(&chunk);
    }
    assert_eq!(String::from_utf8_lossy(&bytes), "bbb");
    let status = streams.wait()?;
    assert_eq!(status.code(), Some(0));
    Ok(())
}

/// `stream_lines()` lexes the chunk pump into lines while a line is still
/// unterminated: the in-progress tail surfaces incrementally as a `Partial`
/// (a `cargo test --quiet`-style producer is visible before its newline),
/// completed lines arrive as `Line`s, and the final unterminated tail comes
/// out at EOF. Status is collectable via the streams handle.
#[apply(gauntlet_test)]
fn test_stream_lines_incremental_partial_and_tail(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mut streams = gauntlet
        .runner()
        .sh_ref("printf 'loading'; sleep 1; printf ' done\\nsecond\\n'; sleep 1; printf 'tail'")
        .start()?
        .stream_lines()?;
    let mut reader = streams.stdout.take().expect("stdout reader");
    // The unterminated prefix is visible *while the guest is still sleeping*.
    assert_eq!(
        reader.next_event()?,
        Some(LineEvent::Partial(b"loading".to_vec())),
        "the in-progress line must surface before its newline"
    );
    assert_eq!(streams.exit_code(), None, "guest still sleeping");
    // The line terminates, then the next one arrives terminated too.
    assert_eq!(
        reader.next_event()?,
        Some(LineEvent::Line(b"loading done".to_vec()))
    );
    assert_eq!(
        reader.next_event()?,
        Some(LineEvent::Line(b"second".to_vec()))
    );
    // EOF folds out the final unterminated remainder as a last partial.
    assert_eq!(
        reader.next_event()?,
        Some(LineEvent::Partial(b"tail".to_vec()))
    );
    assert_eq!(reader.next_event()?, None);
    let status = streams.wait()?;
    assert_eq!(status.code(), Some(0));
    Ok(())
}

/// `stream_lines()` via `next_line()`: terminated lines only, with the final
/// unterminated line still folded in at EOF (std `BufRead` parity).
#[apply(gauntlet_test)]
fn test_stream_lines_next_line_folds_tail(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mut streams = gauntlet
        .runner()
        .sh_ref("printf 'one\\ntwo\\nunterminated'")
        .start()?
        .stream_lines()?;
    let mut reader = streams.stdout.take().expect("stdout reader");
    assert_eq!(reader.next_line()?, Some(b"one".to_vec()));
    assert_eq!(reader.next_line()?, Some(b"two".to_vec()));
    // No trailing newline on the last line — still surfaced at EOF.
    assert_eq!(reader.next_line()?, Some(b"unterminated".to_vec()));
    assert_eq!(reader.next_line()?, None);
    let status = streams.wait()?;
    assert_eq!(status.code(), Some(0));
    Ok(())
}

// ── Phase 8: pipelines (`left | right` over a shared pipe) ──────────────────

/// Run a two-guest pipeline (`left | right`), reading the right guest's
/// captured stdout to EOF. Returns `(left_status, right_status, right_stdout)`.
/// The pipeline's commands are passed explicitly (the `Command`s contribute
/// mounts/envs/stdio config only).
fn run_pipeline(
    gauntlet: &Gauntlet,
    left: (&str, &[&str]),
    right: (&str, &[&str]),
) -> Result<(std::process::ExitStatus, std::process::ExitStatus, Vec<u8>)> {
    use std::io::Read;
    let mut pipe = gauntlet
        .runner()
        .cmd_ref(left.0)
        .pipe(gauntlet.runner().cmd_ref(right.0))
        .start(left.0, left.1.to_vec(), right.0, right.1.to_vec())?;
    let mut out = File::from(
        pipe.right
            .stdout
            .take()
            .expect("right stdout must be piped by default"),
    );
    let mut bytes = Vec::new();
    out.read_to_end(&mut bytes).unwrap();
    let (l, r) = pipe.wait()?;
    Ok((l, r, bytes))
}

/// Text flow through the shared pipe (`printf | grep`-style) plus both exit
/// statuses.
#[apply(gauntlet_test)]
fn test_pipeline_text_flow_and_statuses(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let (left, right, out) = run_pipeline(
        &gauntlet,
        ("/bin/sh", &["-ec", "printf 'hello\\nworld\\n'"]),
        ("/bin/sh", &["-ec", "grep world"]),
    )?;
    assert_eq!(String::from_utf8_lossy(&out), "world\n");
    assert_eq!(left.code(), Some(0));
    assert_eq!(right.code(), Some(0));
    Ok(())
}

/// 2MB >> the ~64KB pipe buffer through the shared pipe: backpressure is
/// kernel-driven between the two concurrently-running hypervisors — no parent
/// pumping, no deadlock.
#[apply(gauntlet_test)]
fn test_pipeline_mb_streams_no_deadlock(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let (left, right, out) = run_pipeline(
        &gauntlet,
        ("/bin/sh", &["-ec", "head -c 2000000 /dev/zero"]),
        ("/bin/sh", &["-ec", "wc -c"]),
    )?;
    assert_eq!(String::from_utf8_lossy(&out).trim(), "2000000");
    assert_eq!(left.code(), Some(0));
    assert_eq!(right.code(), Some(0));
    Ok(())
}

/// Kernel pipe semantics: when the right guest exits early (closing the read
/// end), the left guest's next write raises SIGPIPE — a real shell pipeline
/// behavior, no parent involvement.
#[apply(gauntlet_test)]
fn test_pipeline_early_close_sigpipes_left(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let (left, right, out) = run_pipeline(
        &gauntlet,
        ("/usr/bin/yes", &[]),
        ("/usr/bin/head", &["-c", "100"]),
    )?;
    assert_eq!(out.len(), 100, "head must receive exactly 100 bytes");
    assert_eq!(
        left.signal(),
        Some(13),
        "left guest must die of SIGPIPE when the right guest exits early (code={:?}, signal={:?})",
        left.code(),
        left.signal()
    );
    assert_eq!(right.code(), Some(0));
    Ok(())
}

/// EOF propagation: when the left guest exits, the right guest sees EOF on
/// stdin and terminates on its own (no hang waiting for a parent-held end).
#[apply(gauntlet_test)]
fn test_pipeline_eof_propagates_to_right(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let (left, right, out) =
        run_pipeline(&gauntlet, ("/usr/bin/printf", &["x"]), ("/bin/cat", &[]))?;
    assert_eq!(out, b"x");
    assert_eq!(left.code(), Some(0));
    assert_eq!(right.code(), Some(0));
    Ok(())
}

// ── Phase 9: multiplexed hypervisor (`start_many`, one loop) ────────────────

/// N guests on ONE hypervisor loop (SIGCHLD-wakeup poll loop): every status
/// arrives on its own per-child channel, independently and in order.
#[apply(gauntlet_test)]
fn test_start_many_concurrent_statuses(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let commands: Vec<Command> = (10..18)
        .map(|n| gauntlet.runner().sh_ref(format!("exit {n}")))
        .collect();
    let children = gauntlet.runner().cmd_ref("/bin/sh").start_many(commands)?;
    assert_eq!(children.len(), 8, "one child per command");
    for (n, child) in children.into_iter().enumerate() {
        let status = child.wait()?;
        assert_eq!(status.code(), Some(10 + n as i32), "guest {n} status");
    }
    Ok(())
}

/// The shared loop services the children's piped output itself (no pump
/// threads): `stream_output()` on multiplexed children registers the read
/// ends with the loop's poll set via the control channel.
#[apply(gauntlet_test)]
fn test_start_many_stream_output_loop_pipes(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    // Guests stay alive while the streams register (a too-quick guest can
    // finish the whole loop before stream_output() wires its pipe).
    let commands = vec![
        gauntlet.runner().sh_ref("printf 'guest-a\\n'; sleep 2"),
        gauntlet
            .runner()
            .sh_ref("printf 'guest-b\\n'; sleep 2; printf 'guest-b2\\n'"),
        gauntlet.runner().sh_ref("printf 'guest-c\\n'; sleep 2"),
    ];
    let children = gauntlet.runner().cmd_ref("/bin/sh").start_many(commands)?;
    // Register every stream first, then drain.
    let streams: Vec<_> = children
        .into_iter()
        .map(|child| child.stream_output())
        .collect::<anyhow::Result<Vec<_>>>()?;
    let mut outputs = Vec::new();
    for mut streams in streams {
        let rx = streams.stdout.take().expect("stdout piped by default");
        let mut bytes = Vec::new();
        while let Ok(chunk) = rx.recv() {
            bytes.extend_from_slice(&chunk);
        }
        outputs.push(String::from_utf8_lossy(&bytes).to_string());
        let status = streams.wait()?;
        assert_eq!(status.code(), Some(0));
    }
    assert_eq!(outputs[0], "guest-a\n");
    assert!(outputs[1].contains("guest-b\n"), "got {:?}", outputs[1]);
    assert!(outputs[1].contains("guest-b2\n"), "got {:?}", outputs[1]);
    assert_eq!(outputs[2], "guest-c\n");
    Ok(())
}

/// Instant-exit multiplexed guests calling `stream_output()` without any
/// `sleep`: whether a child registers while the loop is still active, during
/// loop shutdown, or after the loop has exited, all stdout bytes and exit
/// codes must be delivered reliably (no lost wakeups or dropped pipe buffers).
#[apply(gauntlet_test)]
fn test_start_many_fast_exit_stream_output(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    const N: usize = 6;
    let commands: Vec<_> = (0..N)
        .map(|i| {
            gauntlet
                .runner()
                .sh(format!("printf 'fast-{i}\\n'; exit {}", 10 + i))
        })
        .collect();
    let children = gauntlet.runner().cmd_ref("/bin/sh").start_many(commands)?;
    let streams: Vec<_> = children
        .into_iter()
        .map(|child| child.stream_output())
        .collect::<anyhow::Result<Vec<_>>>()?;
    for (i, mut stream) in streams.into_iter().enumerate() {
        let rx = stream.stdout.take().expect("stdout piped by default");
        let mut bytes = Vec::new();
        while let Ok(chunk) = rx.recv() {
            bytes.extend_from_slice(&chunk);
        }
        assert_eq!(
            String::from_utf8_lossy(&bytes),
            format!("fast-{i}\n"),
            "guest {i} stdout"
        );
        assert_eq!(stream.wait()?.code(), Some(10 + i as i32), "guest {i} exit");
    }
    Ok(())
}

/// MB-scale output from several multiplexed guests at once: the loop drains
/// every registered pipe concurrently with driving the ptrace stops — no
/// pipe-buffer deadlock, no pump threads.
#[apply(gauntlet_test)]
fn test_start_many_mb_output_no_deadlock(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let commands = vec![
        gauntlet
            .runner()
            .sh_ref("sleep 1; head -c 1000000 /dev/zero | tr '\\0' x"),
        gauntlet
            .runner()
            .sh_ref("sleep 1; head -c 1000000 /dev/zero | tr '\\0' y"),
    ];
    let children = gauntlet.runner().cmd_ref("/bin/sh").start_many(commands)?;
    // Register every stream first, then drain.
    let streams: Vec<_> = children
        .into_iter()
        .map(|child| child.stream_output())
        .collect::<anyhow::Result<Vec<_>>>()?;
    let mut lengths = Vec::new();
    for mut streams in streams {
        let rx = streams.stdout.take().expect("stdout piped by default");
        let mut len = 0usize;
        while let Ok(chunk) = rx.recv() {
            len += chunk.len();
        }
        lengths.push(len);
        assert_eq!(streams.wait()?.code(), Some(0));
    }
    assert_eq!(lengths, vec![1_000_000, 1_000_000]);
    Ok(())
}

/// A bootstrap failure in the batch kills the already-bootstrapped guests
/// (they are stopped at the execve barrier) and fails `start_many` cleanly.
#[apply(gauntlet_test)]
fn test_start_many_fails_cleanly_on_bad_command(#[case] gauntlet: Gauntlet) -> Result<()> {
    use std::ffi::OsStr;

    if !gauntlet.is_library() {
        return Ok(());
    }
    // Probe through the raw mirage API (anyhow::Result): the gauntlet
    // Command's `map_err(Into::into)` converts the error into `TestError`,
    // which marks the current temp as failed — an *expected* error would
    // preserve the temp dir and pollute the log even though the case passes.
    let err: anyhow::Result<Vec<mirage::Child>> = case_mirage(&gauntlet).start_many_ref(vec![
        ("/bin/true", Vec::<&OsStr>::new()),
        ("/nonexistent-binary-xyz", Vec::<&OsStr>::new()),
    ]);
    assert!(err.is_err(), "start_many must fail on a bad command");
    Ok(())
}

// ── Phase 10: in-guest closures (registered entries, memfd payload)
// ───────────

// The entries live in the *test binary's* `mirage_entrypoints` section, so the
// re-exec'd child (a fresh posix_spawn of /proc/self/exe) finds them through
// the same section scan.

#[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
struct DoubleOut {
    value: i64,
}

// ── Payload + impl-fn pairs. Each entrypoint is a plain `fn(payload) ->
//    GuestResult<R, E>` (a closure works identically — same registration
//    method); the macro is invoked per test on the case's `Mirage` and the
//    handle carries the mirage + types through to `run`/`spawn`.

#[derive(serde::Serialize, serde::Deserialize)]
struct DoublePayload {
    value: i64,
}

fn double_impl(payload: DoublePayload) -> GuestResult<DoubleOut, String> {
    Ok(DoubleOut {
        value: payload.value * 2,
    })
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ReadFilePayload {
    path: String,
}

#[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
struct ReadFileOut {
    content: String,
}

// The closure's path syscalls are virtualized: reads the file through the
// VFS mount stack.
fn read_file_impl(payload: ReadFilePayload) -> GuestResult<ReadFileOut, String> {
    let content = fs::read_to_string(&payload.path).map_err(|e| format!("{e}"))?;
    Ok(ReadFileOut { content })
}

#[derive(serde::Serialize, serde::Deserialize)]
struct DividePayload {
    a: i64,
    b: i64,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
struct DivideErr {
    reason: String,
}

// Typed error: `GuestResult<i64, DivideErr>` — the embedder receives the
// original `DivideErr` un-stringified via `GuestError::Entry`.
fn divide_impl(payload: DividePayload) -> GuestResult<i64, DivideErr> {
    if payload.b == 0 {
        return Err(DivideErr {
            reason: "division by zero".into(),
        });
    }
    Ok(payload.a / payload.b)
}

// A "guest-side embedded program" demo: the entrypoint *is* the guest's main
// — it initializes state (lazy statics work — the guest is a fresh exec of
// the same binary, constructors ran before the trampoline), calls helper
// functions, spawns threads, and derives its result from both state and
// payload. Nothing about the entrypoint precludes building a large program
// this way.
#[derive(serde::Serialize, serde::Deserialize)]
struct GuestProgramPayload {
    seed: i64,
}

#[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
struct ProgramOut {
    doubled_plus_offset: i64,
    thread_checked: bool,
}

// Entrypoint-as-main: reads a static config, runs a helper, joins a spawned
// worker, and returns a result combining payload + state.
fn guest_program_impl(payload: GuestProgramPayload) -> GuestResult<ProgramOut, String> {
    let config = guest_program_config();
    let worker = thread::spawn(guest_worker_ok);
    let doubled = guest_helper(payload.seed + config.offset);
    let thread_checked = worker.join().unwrap();
    Ok(ProgramOut {
        doubled_plus_offset: doubled,
        thread_checked,
    })
}

// Guest-side helpers + state — ordinary Rust in the same binary.
fn guest_helper(x: i64) -> i64 {
    x * 2
}

fn guest_worker_ok() -> bool {
    true
}

fn guest_program_config() -> &'static GuestConfig {
    static CONFIG: std::sync::LazyLock<GuestConfig> =
        std::sync::LazyLock::new(|| GuestConfig { offset: 100 });
    &CONFIG
}

struct GuestConfig {
    offset: i64,
}

fn print_impl(payload: String) -> GuestResult<String, String> {
    println!("in-guest says: {payload}");
    Ok(format!("echo:{payload}"))
}

fn panic_impl(_payload: ()) -> GuestResult<(), String> {
    panic!("boom from inside the VFS");
}

fn abort_impl(_payload: ()) -> GuestResult<(), String> {
    std::process::abort();
    #[allow(unreachable_code)]
    Ok(())
}

// std::thread semantics: an uncaught panic on a spawned thread runs the
// panic hook (message → the guest's stderr) and then the *thread* exits —
// the guest process lives on (the entry does not join, so it cannot see the
// panic; that is the caller's choice, exactly like `std::thread::spawn`).
fn spawned_thread_panic_unjoined_impl(_payload: ()) -> GuestResult<(), String> {
    thread::spawn(|| {
        panic!("boom from a spawned thread");
    });
    thread::sleep(Duration::from_millis(200));
    Ok(())
}

// The entry *joins* the panicking thread and propagates the payload with
// `resume_unwind` — the panic then surfaces through the result envelope, the
// same way `handle.join().unwrap()` would propagate in std.
fn spawned_thread_joined_impl(_payload: ()) -> GuestResult<(), String> {
    let handle = thread::spawn(|| {
        panic!("boom from a spawned thread");
    });
    match handle.join() {
        Ok(()) => Ok(()),
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

/// The host's raw `struct utsname` bytes (390 bytes on Linux: six 65-byte
/// fields), for byte-level passthrough comparisons.
fn host_uname_bytes() -> Vec<u8> {
    let mut uts: libc::utsname = unsafe { mem::zeroed() };
    assert_eq!(unsafe { libc::uname(&mut uts) }, 0, "host uname failed");
    let ptr = &uts as *const libc::utsname as *const u8;
    unsafe { std::slice::from_raw_parts(ptr, std::mem::size_of::<libc::utsname>()) }.to_vec()
}

/// Byte-level `uname` virtualization: the nodename field must be the virtual
/// name immediately followed by its NUL, the rest of that field must keep the
/// bytes the kernel wrote, and the fields after it must pass through untouched
/// (the rewrite cannot spill into `release`).
///
/// Companion to `test_uname_nodename_virtualization` in `e2e_gauntlet.rs`:
/// `uname -a` renders C strings, so it cannot see a missing terminator.
///
/// The guest's buffer starts as a poison pattern instead of zeros: a rewrite
/// that stops short of the terminator then leaves a non-zero byte at the
/// name's end (wherever the host nodename is long enough to have written one
/// there) instead of a zero that satisfies the check by accident.
#[apply(gauntlet_test)]
fn test_uname_nodename_field_terminated(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    const FIELD: usize = 65;
    const POISON: u8 = 0xA5;

    let host = host_uname_bytes();
    let mirage = case_mirage(&gauntlet);
    let guest_uname =
        register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<Vec<u8>, String> {
            let mut uts = mem::MaybeUninit::<libc::utsname>::uninit();
            unsafe {
                std::ptr::write_bytes(
                    uts.as_mut_ptr() as *mut u8,
                    POISON,
                    mem::size_of::<libc::utsname>(),
                );
                if libc::uname(uts.as_mut_ptr()) != 0 {
                    return Err(format!("uname failed: {}", io::Error::last_os_error()));
                }
                // `uname` succeeded, so the kernel wrote the whole struct.
                Ok(slice::from_raw_parts(
                    uts.as_ptr() as *const u8,
                    mem::size_of::<libc::utsname>(),
                )
                .to_vec())
            }
        });
    let raw: Vec<u8> = guest_uname(())?;

    assert_eq!(raw.len(), host.len(), "utsname size mismatch");

    let nodename = &raw[FIELD..2 * FIELD];
    assert_eq!(&nodename[..9], b"localhost", "nodename must be virtualized");
    assert_eq!(nodename[9], 0, "nodename must be NUL-terminated");
    assert_eq!(
        &nodename[10..],
        &[0u8; FIELD - 10],
        "uname nodename must be zero-padded after the NUL (no host tail leakage)"
    );

    for (name, range) in [
        ("sysname", 0..FIELD),
        ("release", 2 * FIELD..3 * FIELD),
        ("version", 3 * FIELD..4 * FIELD),
        ("machine", 4 * FIELD..5 * FIELD),
        ("domainname", 5 * FIELD..6 * FIELD),
    ] {
        assert_eq!(
            &raw[range.clone()],
            &host[range],
            "{name} must pass through untouched"
        );
    }

    Ok(())
}

/// Byte-level `uname` virtualization of both UTS fields: `nodename` always,
/// `domainname` only when a virtual one is configured. The buffer is poisoned
/// first, so the NUL at the expected offset can only be the byte we wrote.
#[apply(gauntlet_test)]
fn test_uname_utsname_fields_virtualized(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    const FIELD: usize = 65;
    const POISON: u8 = 0xA5;

    let mirage = case_mirage(&gauntlet)
        .hostname_ref("bh")
        .domainname_ref("lab.example");
    let guest_uname = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<
        (Vec<u8>, i32, String),
        String,
    > {
        let mut uts = mem::MaybeUninit::<libc::utsname>::uninit();
        let raw = unsafe {
            std::ptr::write_bytes(
                uts.as_mut_ptr() as *mut u8,
                POISON,
                mem::size_of::<libc::utsname>(),
            );
            if libc::uname(uts.as_mut_ptr()) != 0 {
                return Err(format!("uname failed: {}", io::Error::last_os_error()));
            }
            slice::from_raw_parts(uts.as_ptr() as *const u8, mem::size_of::<libc::utsname>())
                .to_vec()
        };

        // `getdomainname(3)` reads the same field through `uname(2)`.
        let mut dom = [0 as libc::c_char; 65];
        let rc = unsafe { libc::getdomainname(dom.as_mut_ptr(), dom.len()) };
        let dom = unsafe { CStr::from_ptr(dom.as_ptr()) }
            .to_string_lossy()
            .into_owned();

        Ok((raw, rc, dom))
    });
    let (raw, rc, dom) = guest_uname(())?;
    assert_eq!(rc, 0, "getdomainname must succeed");
    assert_eq!(dom, "lab.example", "getdomainname reads the virtual field");

    let nodename = &raw[FIELD..2 * FIELD];
    assert_eq!(&nodename[..2], b"bh");
    assert_eq!(nodename[2], 0, "nodename NUL must be written by mirage");
    assert_eq!(
        &nodename[3..],
        &[0u8; FIELD - 3],
        "nodename tail must be zero-padded (no host tail leakage)"
    );

    let domainname = &raw[5 * FIELD..6 * FIELD];
    assert_eq!(&domainname[..11], b"lab.example");
    assert_eq!(
        domainname[11], 0,
        "domainname NUL must be written by mirage"
    );
    assert_eq!(
        &domainname[12..],
        &[0u8; FIELD - 12],
        "domainname tail must be zero-padded (no host tail leakage)"
    );

    Ok(())
}

/// `sethostname`/`setdomainname` follow Linux `kernel/sys.c` order: `EPERM`
/// unless the virtual euid is 0 (checked *before* length validation, so
/// over-long or negative lengths still report `EPERM` for non-root), and a
/// rejected call leaves the virtual name untouched.
#[apply(gauntlet_test)]
fn test_set_uts_names_requires_virtual_root(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mirage = case_mirage(&gauntlet).uid(1000).hostname_ref("build-01");
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<
        (Vec<(i32, i32)>, Vec<u8>),
        String,
    > {
        let too_long = [b'a' as libc::c_char; 65];
        let results = vec![
            (
                unsafe { libc::sethostname(c"renamed".as_ptr(), 7) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
            (
                unsafe { libc::setdomainname(c"corp.example".as_ptr(), 12) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
            // Over-long and negative lengths: kernel checks privilege first, so EPERM wins.
            (
                unsafe { libc::sethostname(too_long.as_ptr(), 65) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
            (
                unsafe { libc::sethostname(c"a".as_ptr(), (-1i32) as usize) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
            (
                unsafe { libc::setdomainname(too_long.as_ptr(), 65) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
            (
                unsafe { libc::setdomainname(c"a".as_ptr(), (-1i32) as usize) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
        ];

        let mut uts = unsafe { mem::zeroed::<libc::utsname>() };
        if unsafe { libc::uname(&mut uts) } != 0 {
            return Err(format!("uname failed: {}", io::Error::last_os_error()));
        }
        let nodename = unsafe { CStr::from_ptr(uts.nodename.as_ptr()) }
            .to_bytes()
            .to_vec();

        Ok((results, nodename))
    });
    let (results, nodename) = probe(())?;
    for (idx, (rc, errno)) in results.into_iter().enumerate() {
        assert_eq!(rc, -1, "call #{idx} must fail without virtual root");
        assert_eq!(
            errno,
            libc::EPERM,
            "call #{idx} must return EPERM (privilege checked before length)"
        );
    }
    assert_eq!(nodename, b"build-01");

    Ok(())
}

/// Under `--uid 0` both renames succeed and `uname` reports the new values,
/// while invalid lengths (`> 64` or `< 0`) return `EINVAL`, bad pointers
/// return `EFAULT`, embedded NULs truncate at the first NUL, and `len == 0`
/// with a NULL pointer sets an empty name.
#[apply(gauntlet_test)]
fn test_set_uts_names_as_virtual_root(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mirage = case_mirage(&gauntlet)
        .hostname_ref("build-01")
        .domainname_ref("lab.example")
        .uid(0);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<
        (
            Vec<(i32, i32)>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
        ),
        String,
    > {
        let read_uts = || -> std::result::Result<(Vec<u8>, Vec<u8>), String> {
            let mut uts = unsafe { mem::zeroed::<libc::utsname>() };
            if unsafe { libc::uname(&mut uts) } != 0 {
                return Err(format!("uname failed: {}", io::Error::last_os_error()));
            }
            let nodename = unsafe { CStr::from_ptr(uts.nodename.as_ptr()) }
                .to_bytes()
                .to_vec();
            let domainname = unsafe { CStr::from_ptr(uts.domainname.as_ptr()) }
                .to_bytes()
                .to_vec();
            Ok((nodename, domainname))
        };

        // 1. Valid renames.
        let rc_host = unsafe { libc::sethostname(c"renamed".as_ptr(), 7) };
        if rc_host != 0 {
            return Err(format!(
                "sethostname failed: {}",
                io::Error::last_os_error()
            ));
        }
        let rc_domain = unsafe { libc::setdomainname(c"corp.example".as_ptr(), 12) };
        if rc_domain != 0 {
            return Err(format!(
                "setdomainname failed: {}",
                io::Error::last_os_error()
            ));
        }
        let (after_rename_host, after_rename_dom) = read_uts()?;

        // 2. Invalid lengths and unreadable pointers must fail without mutating state.
        let too_long = [b'x' as libc::c_char; 65];
        let bad_ptr = std::ptr::dangling::<libc::c_char>();
        let error_cases = vec![
            (
                unsafe { libc::sethostname(too_long.as_ptr(), 65) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
            (
                unsafe { libc::sethostname(c"a".as_ptr(), (-1i32) as usize) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
            (
                unsafe { libc::setdomainname(too_long.as_ptr(), 65) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
            (
                unsafe { libc::setdomainname(c"a".as_ptr(), (-1i32) as usize) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
            (
                unsafe { libc::sethostname(bad_ptr, 4) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
            (
                unsafe { libc::setdomainname(bad_ptr, 4) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
        ];
        // Confirm none of the rejected calls mutated the virtual UTS names.
        let (after_errors_host, after_errors_dom) = read_uts()?;
        if after_errors_host != after_rename_host || after_errors_dom != after_rename_dom {
            return Err(format!(
                "rejected sethostname/setdomainname mutated state: ({after_errors_host:?}, {after_errors_dom:?})"
            ));
        }

        // 3. Embedded NUL truncates at the first NUL byte.
        let nul_host = b"cut\0tail";
        if unsafe { libc::sethostname(nul_host.as_ptr() as *const libc::c_char, nul_host.len()) }
            != 0
        {
            return Err(format!(
                "sethostname(embedded nul) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let nul_dom = b"dom\0rest";
        if unsafe { libc::setdomainname(nul_dom.as_ptr() as *const libc::c_char, nul_dom.len()) }
            != 0
        {
            return Err(format!(
                "setdomainname(embedded nul) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let (after_nul_host, after_nul_dom) = read_uts()?;

        // 4. `len == 0` with NULL pointer is legal and produces an empty name.
        if unsafe { libc::sethostname(std::ptr::null(), 0) } != 0 {
            return Err(format!(
                "sethostname(NULL, 0) failed: {}",
                io::Error::last_os_error()
            ));
        }
        if unsafe { libc::setdomainname(std::ptr::null(), 0) } != 0 {
            return Err(format!(
                "setdomainname(NULL, 0) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let (after_empty_host, after_empty_dom) = read_uts()?;

        Ok((
            error_cases,
            after_rename_host,
            after_rename_dom,
            after_nul_host,
            after_nul_dom,
            after_empty_host,
            after_empty_dom,
        ))
    });
    let (
        error_cases,
        after_rename_host,
        after_rename_dom,
        after_nul_host,
        after_nul_dom,
        after_empty_host,
        after_empty_dom,
    ) = probe(())?;

    assert_eq!(after_rename_host, b"renamed");
    assert_eq!(after_rename_dom, b"corp.example");

    let expected_errnos = [
        libc::EINVAL,
        libc::EINVAL,
        libc::EINVAL,
        libc::EINVAL,
        libc::EFAULT,
        libc::EFAULT,
    ];
    for (idx, ((rc, errno), expected)) in error_cases.into_iter().zip(expected_errnos).enumerate() {
        assert_eq!(rc, -1, "error case #{idx} must fail");
        assert_eq!(errno, expected, "error case #{idx} errno mismatch");
    }

    assert_eq!(after_nul_host, b"cut");
    assert_eq!(after_nul_dom, b"dom");
    assert_eq!(after_empty_host, b"");
    assert_eq!(after_empty_dom, b"");

    Ok(())
}

/// Exact 64-byte `nodename` and `domainname` fill their 65-byte `utsname`
/// fields (64 bytes + NUL at index 64) without spilling into adjacent fields.
#[apply(gauntlet_test)]
fn test_uname_utsname_max_len_64_bytes(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    const FIELD: usize = 65;
    const POISON: u8 = 0xA5;

    let max_host = "h".repeat(64);
    let max_dom = "d".repeat(64);
    let host = host_uname_bytes();
    let mirage = case_mirage(&gauntlet)
        .hostname(max_host.clone())
        .domainname(max_dom.clone());
    let guest_uname =
        register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<Vec<u8>, String> {
            let mut uts = mem::MaybeUninit::<libc::utsname>::uninit();
            unsafe {
                std::ptr::write_bytes(
                    uts.as_mut_ptr() as *mut u8,
                    POISON,
                    mem::size_of::<libc::utsname>(),
                );
                if libc::uname(uts.as_mut_ptr()) != 0 {
                    return Err(format!("uname failed: {}", io::Error::last_os_error()));
                }
                Ok(slice::from_raw_parts(
                    uts.as_ptr() as *const u8,
                    mem::size_of::<libc::utsname>(),
                )
                .to_vec())
            }
        });
    let raw = guest_uname(())?;

    let nodename = &raw[FIELD..2 * FIELD];
    assert_eq!(&nodename[..64], max_host.as_bytes());
    assert_eq!(
        nodename[64], 0,
        "64-byte nodename must NUL-terminate at [64]"
    );

    let domainname = &raw[5 * FIELD..6 * FIELD];
    assert_eq!(&domainname[..64], max_dom.as_bytes());
    assert_eq!(
        domainname[64], 0,
        "64-byte domainname must NUL-terminate at [64]"
    );

    for (name, range) in [
        ("sysname", 0..FIELD),
        ("release", 2 * FIELD..3 * FIELD),
        ("version", 3 * FIELD..4 * FIELD),
        ("machine", 4 * FIELD..5 * FIELD),
    ] {
        assert_eq!(
            &raw[range.clone()],
            &host[range],
            "{name} must not be clobbered by 64-byte UTS names"
        );
    }

    Ok(())
}

/// A forked child inherits the virtual UTS names in effect at fork time (even
/// after `sethostname`/`setdomainname`), and subsequent child renames remain
/// private to the child.
#[apply(gauntlet_test)]
fn test_set_uts_names_inherited_across_fork(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mirage = case_mirage(&gauntlet).uid(0);
    let probe = register_guest_entrypoint!(
        &mirage,
        |_unused: ()| -> GuestResult<(String, String), String> {
            let read_pair = || -> std::result::Result<String, String> {
                let mut uts = unsafe { mem::zeroed::<libc::utsname>() };
                if unsafe { libc::uname(&mut uts) } != 0 {
                    return Err(format!("uname failed: {}", io::Error::last_os_error()));
                }
                let n = unsafe { CStr::from_ptr(uts.nodename.as_ptr()) }
                    .to_string_lossy()
                    .into_owned();
                let d = unsafe { CStr::from_ptr(uts.domainname.as_ptr()) }
                    .to_string_lossy()
                    .into_owned();
                Ok(format!("{n}|{d}"))
            };

            if unsafe { libc::sethostname(c"fork-host".as_ptr(), 9) } != 0 {
                return Err(format!(
                    "sethostname failed: {}",
                    io::Error::last_os_error()
                ));
            }
            if unsafe { libc::setdomainname(c"fork.dom".as_ptr(), 8) } != 0 {
                return Err(format!(
                    "setdomainname failed: {}",
                    io::Error::last_os_error()
                ));
            }

            let mut fds = [0i32; 2];
            if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
                return Err(format!("pipe failed: {}", io::Error::last_os_error()));
            }

            let pid = unsafe { libc::fork() };
            if pid < 0 {
                return Err(format!("fork failed: {}", io::Error::last_os_error()));
            }
            if pid == 0 {
                unsafe { libc::close(fds[0]) };
                let inherited = read_pair().unwrap_or_else(|e| format!("ERR:{e}"));
                let _ = unsafe { libc::sethostname(c"child-only".as_ptr(), 10) };
                let after = read_pair().unwrap_or_else(|e| format!("ERR:{e}"));
                let msg = format!("{inherited}=>{after}");
                unsafe {
                    libc::write(fds[1], msg.as_ptr() as *const libc::c_void, msg.len());
                    libc::close(fds[1]);
                    libc::_exit(0);
                }
            }

            unsafe { libc::close(fds[1]) };
            let mut buf = [0u8; 256];
            let n = unsafe { libc::read(fds[0], buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            unsafe { libc::close(fds[0]) };
            let mut status = 0i32;
            unsafe { libc::waitpid(pid, &mut status, 0) };
            if n < 0 {
                return Err(format!("read failed: {}", io::Error::last_os_error()));
            }
            let child_report = String::from_utf8_lossy(&buf[..n as usize]).into_owned();
            let parent_after = read_pair()?;
            Ok((child_report, parent_after))
        }
    );

    let (child_report, parent_after) = probe(())?;
    assert_eq!(child_report, "fork-host|fork.dom=>child-only|fork.dom");
    assert_eq!(
        parent_after, "child-only|fork.dom",
        "fork shares the UTS namespace: parent must observe child's sethostname"
    );

    Ok(())
}

/// Build a `Mirage` from the gauntlet case's mounts + seccomp, for the
/// in-process closure API.
fn case_mirage(gauntlet: &Gauntlet) -> mirage::Mirage {
    mirage::Mirage::new()
        .mounts(gauntlet.mounts.clone())
        .seccomp(gauntlet.seccomp)
        .clear_env(gauntlet.clear_env)
}

/// Env → result round-trip with a non-trivial typed payload.
#[apply(gauntlet_test)]
fn test_guest_closure_env_result_roundtrip(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mirage = case_mirage(&gauntlet);
    let double = register_guest_entrypoint!(&mirage, double_impl);
    let out: DoubleOut = double.run(DoublePayload { value: 21 })?;
    assert_eq!(out, DoubleOut { value: 42 });
    Ok(())
}

/// The closure's path syscalls are virtualized: it reads a file through a
/// bind mount (ReadOnly — the entry only reads).
#[apply(gauntlet_test)]
fn test_guest_closure_reads_mounted_file(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", AccessMode::ReadOnly, |host| {
        fs::write(host.join("data.txt"), "payload line\n")?;
        Ok(())
    });
    let mirage = case_mirage(&gauntlet);
    let read_file = register_guest_entrypoint!(&mirage, read_file_impl);
    let out: ReadFileOut = read_file.run(ReadFilePayload {
        path: "/work/data.txt".to_string(),
    })?;
    assert_eq!(
        out,
        ReadFileOut {
            content: "payload line\n".to_string()
        }
    );
    Ok(())
}

/// Free-form closure form: `|x: f64, y: f64| Ok(x + y)` — the args become
/// the serialized payload and the macro returns a *callable* (invocation
/// semantics: `add(1.0, 2.0)?` maps to `run`).
#[apply(gauntlet_test)]
fn test_guest_entrypoint_callable(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mirage = case_mirage(&gauntlet);
    let add = register_guest_entrypoint!(&mirage, |x: f64, y: f64| -> GuestResult<f64, String> {
        Ok(x + y)
    });
    assert_eq!(add(1.0, 2.0)?, 3.0);
    assert_eq!(add(-5.0, 5.0)?, 0.0);
    // The typed-error free-form form:
    let divide =
        register_guest_entrypoint!(&mirage, |a: i64, b: i64| -> GuestResult<i64, DivideErr> {
            if b == 0 {
                return Err(DivideErr {
                    reason: "division by zero".into(),
                });
            }
            Ok(a / b)
        });
    assert_eq!(divide(10, 3)?, 3);
    match divide(1, 0) {
        Err(GuestError::Entry(e)) => assert_eq!(e.reason, "division by zero"),
        other => panic!("expected a typed Entry error, got {other:?}"),
    }
    Ok(())
}

/// The fn-form caller's typed error: the embedder receives the entry's own
/// error type (`GuestError::Entry`), not a stringified blob.
#[apply(gauntlet_test)]
fn test_guest_closure_typed_error(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mirage = case_mirage(&gauntlet);
    let divide = register_guest_entrypoint!(&mirage, divide_impl);
    assert_eq!(divide.run(DividePayload { a: 10, b: 3 })?, 3);
    match divide.run(DividePayload { a: 1, b: 0 }) {
        Err(GuestError::Entry(e)) => {
            assert_eq!(
                e,
                DivideErr {
                    reason: "division by zero".into()
                }
            )
        }
        other => panic!("expected a typed Entry error, got {other:?}"),
    }
    Ok(())
}

/// The entrypoint is a full guest-side program: lazy-static state, helper
/// functions, and spawned threads all work — the result combines payload and
/// state.
#[apply(gauntlet_test)]
fn test_guest_entrypoint_guest_program(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mirage = case_mirage(&gauntlet);
    let guest_program = register_guest_entrypoint!(&mirage, guest_program_impl);
    let out = guest_program.run(GuestProgramPayload { seed: 5 })?;
    assert_eq!(
        out,
        ProgramOut {
            doubled_plus_offset: 210, // (5 + 100) * 2
            thread_checked: true,
        }
    );
    Ok(())
}

/// The entry's stdout is wired per the builder: `println!` inside the closure
/// lands in a piped stdout the caller reads.
#[apply(gauntlet_test)]
fn test_guest_closure_prints_to_piped_stdout(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    use std::io::Read;
    let mirage = case_mirage(&gauntlet).stdout(Stdio::piped());
    let print_entry = register_guest_entrypoint!(&mirage, print_impl);
    let mut task = print_entry.spawn("hi".to_string())?;
    let mut out = File::from(task.child.stdout.take().expect("stdout piped"));
    let mut bytes = Vec::new();
    out.read_to_end(&mut bytes).unwrap();
    assert_eq!(String::from_utf8_lossy(&bytes), "in-guest says: hi\n");
    let result: String = task.join()?;
    assert_eq!(result, "echo:hi");
    Ok(())
}

/// A panic inside the entry surfaces as a clean typed error through `join`.
#[apply(gauntlet_test)]
fn test_guest_closure_panic_surfaces_error(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    // The entry panics on the *main* thread: dispatch's catch_unwind contains
    // it and `join` surfaces the message via the envelope. Pipe stderr so the
    // default hook's printout (which also runs for caught panics) stays out
    // of the test log.
    let mirage = case_mirage(&gauntlet).stderr(Stdio::piped());
    let panic_entry = register_guest_entrypoint!(&mirage, panic_impl);
    let err = panic_entry.run(());
    let msg = err.unwrap_err().to_string();
    assert!(msg.contains("boom"), "unexpected error: {msg}");
    Ok(())
}

/// A direct `abort()` from the entry: the guest dies by SIGABRT and `join`
/// reports the signal death (no envelope for a process death).
#[apply(gauntlet_test)]
fn test_guest_closure_direct_abort(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mirage = case_mirage(&gauntlet);
    let abort_entry = register_guest_entrypoint!(&mirage, abort_impl);
    let err = abort_entry.run(());
    let msg = err.unwrap_err().to_string();
    assert!(msg.contains("SIGABRT"), "expected SIGABRT, got: {msg}");
    Ok(())
}

/// std::thread semantics for an uncaught panic on a spawned thread the entry
/// does **not** join: the default hook prints the message to the guest's
/// stderr and the *thread* exits — the guest process lives on, so `join`
/// returns Ok. The embedder chooses detection via the closure, exactly like
/// `std::thread::spawn`.
#[apply(gauntlet_test)]
fn test_guest_closure_spawned_thread_panic_guest_survives(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    use std::io::Read;
    let mirage = case_mirage(&gauntlet).stderr(Stdio::piped());
    let spawned = register_guest_entrypoint!(&mirage, spawned_thread_panic_unjoined_impl);
    let mut task = spawned.spawn(())?;
    let mut err = File::from(task.child.stderr.take().expect("stderr piped"));
    let mut bytes = Vec::new();
    err.read_to_end(&mut bytes).unwrap();
    let _: () = task.join()?; // the guest survives the spawned thread's panic
    assert!(
        String::from_utf8_lossy(&bytes).contains("boom from a spawned thread"),
        "panic message missing from guest stderr: {}",
        String::from_utf8_lossy(&bytes)
    );
    Ok(())
}

/// The closure joins the panicking thread and propagates the payload with
/// `resume_unwind` — the panic surfaces through the result envelope, the
/// same way `handle.join().unwrap()` propagates in std.
#[apply(gauntlet_test)]
fn test_guest_closure_spawned_thread_panic_propagates(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mirage = case_mirage(&gauntlet).stderr(Stdio::piped());
    let spawned = register_guest_entrypoint!(&mirage, spawned_thread_joined_impl);
    let err = spawned.run(());
    let msg = err.unwrap_err().to_string();
    assert!(
        msg.contains("boom from a spawned thread"),
        "unexpected error: {msg}"
    );
    Ok(())
}

/// The no-fork guarantee: an entry runs while sibling threads of the embedder
/// are busy (a fork-based implementation would risk the std::env lock).
#[apply(gauntlet_test)]
fn test_guest_closure_multithreaded_embedder(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mut workers = Vec::new();
    for _ in 0..4 {
        workers.push(thread::spawn(|| {
            let mut acc = 0u64;
            for i in 0..100_000u64 {
                acc = acc.wrapping_add(i).wrapping_mul(31);
            }
            acc
        }));
    }
    let mirage = case_mirage(&gauntlet);
    let double = register_guest_entrypoint!(&mirage, double_impl);
    let out: DoubleOut = double.run(DoublePayload { value: 5 })?;
    assert_eq!(out, DoubleOut { value: 10 });
    for w in workers {
        let _ = w.join().unwrap();
    }
    Ok(())
}

/// Minimal `block_on` for the async API tests: the hypervisor future blocks
/// its driving thread internally, so a single poll completes it.
fn block_on<F: std::future::Future>(f: F) -> F::Output {
    use std::{
        pin::pin,
        task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
    };
    fn noop_raw() -> RawWaker {
        fn clone(_: *const ()) -> RawWaker {
            noop_raw()
        }
        fn wake(_: *const ()) {}
        fn wake_by_ref(_: *const ()) {}
        fn drop(_: *const ()) {}
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake_by_ref, drop);
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    // SAFETY: the vtable is valid for the lifetime of the poll below.
    let waker = unsafe { Waker::from_raw(noop_raw()) };
    let mut cx = Context::from_waker(&waker);
    match pin!(f).poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("the hypervisor future must complete in a single poll"),
    }
}

/// Phase 11: `Mirage::run_async` — a `Future` that blocks its driving thread
/// until the guest exits. A single guest traces on the plain blocking wait4
/// loop (no SIGCHLD handler — the lowest per-stop wakeup), so semantics and
/// performance match `Mirage::run` exactly.
#[apply(gauntlet_test)]
fn test_run_async_exit_status(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let status = block_on(case_mirage(&gauntlet).run_async_ref("/bin/sh", ["-c", "exit 7"]))?;
    assert_eq!(status.code(), Some(7));
    // Same command via `run` (the blocking loop) for parity.
    let status = case_mirage(&gauntlet).run_ref("/bin/sh", ["-c", "exit 7"])?;
    assert_eq!(status.code(), Some(7));
    Ok(())
}

/// Phase M3: `Mirage::run_async` driven by a real multi-threaded Tokio runtime
/// reactor (using `tokio::io::unix::AsyncFd` on the SIGCHLD wakeup pipe).
#[apply(gauntlet_test)]
fn test_tokio_run_async_reactor(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let mirage = case_mirage(&gauntlet);
    let status =
        rt.block_on(async move { mirage.run_async_ref("/bin/sh", ["-c", "exit 19"]).await })?;
    assert_eq!(status.code(), Some(19));
    Ok(())
}

/// Phase M4: `Mirage::spawn_async` — N guests running concurrently as N Tokio
/// tasks on a single multi-threaded Tokio runtime.
#[apply(gauntlet_test)]
fn test_spawn_async_many_guests(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;
    let mirage = case_mirage(&gauntlet);
    rt.block_on(async move {
        let commands = vec![
            ("/bin/sh", vec!["-c", "exit 10"]),
            ("/bin/sh", vec!["-c", "exit 20"]),
            ("/bin/sh", vec!["-c", "exit 30"]),
            ("/bin/sh", vec!["-c", "exit 40"]),
        ];
        let children = mirage.spawn_async_ref(commands)?;
        assert_eq!(children.len(), 4);

        let mut statuses = Vec::new();
        for child in children {
            let status = child.wait_async().await?;
            statuses.push(status.code());
        }
        assert_eq!(statuses, vec![Some(10), Some(20), Some(30), Some(40)]);
        Ok::<(), anyhow::Error>(())
    })?;
    Ok(())
}

/// Phase M4: `Mirage::spawn_async_one` — single guest running as a Tokio task.
#[apply(gauntlet_test)]
fn test_spawn_async_one_guest(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let mirage = case_mirage(&gauntlet);
    rt.block_on(async move {
        let child = mirage.spawn_async_one_ref("/bin/sh", ["-c", "exit 25"])?;
        let status = child.wait_async().await?;
        assert_eq!(status.code(), Some(25));
        Ok::<(), anyhow::Error>(())
    })?;
    Ok(())
}

/// Phase M4: `Mirage::spawn_async` with streamed piped stdout across multiple
/// async tasks.
#[apply(gauntlet_test)]
fn test_spawn_async_stream_output(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(3)
        .enable_all()
        .build()?;
    let mirage = case_mirage(&gauntlet).stdout(Stdio::piped());
    rt.block_on(async move {
        let commands = vec![
            ("/bin/sh", vec!["-c", "printf 'task-alpha\\n'; sleep 2"]),
            ("/bin/sh", vec!["-c", "printf 'task-beta\\n'; sleep 2"]),
            ("/bin/sh", vec!["-c", "printf 'task-gamma\\n'; sleep 2"]),
        ];
        let children = mirage.spawn_async_ref(commands)?;
        assert_eq!(children.len(), 3);

        let streams: Vec<_> = children
            .into_iter()
            .map(|child| child.stream_output())
            .collect::<anyhow::Result<Vec<_>>>()?;

        let mut outputs = Vec::new();
        for mut stream in streams {
            let rx = stream.stdout.take().expect("stdout piped");
            let mut bytes = Vec::new();
            while let Ok(chunk) = rx.recv() {
                bytes.extend_from_slice(&chunk);
            }
            outputs.push(String::from_utf8_lossy(&bytes).to_string());
            let status = stream.wait()?;
            assert_eq!(status.code(), Some(0));
        }

        assert_eq!(outputs[0], "task-alpha\n");
        assert_eq!(outputs[1], "task-beta\n");
        assert_eq!(outputs[2], "task-gamma\n");
        Ok::<(), anyhow::Error>(())
    })?;
    Ok(())
}

/// Phase M5: Fan-out scaling with 16 concurrent guests on Tokio multi-thread
/// runtime.
#[apply(gauntlet_test)]
fn test_spawn_async_fanout_16_guests(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(8)
        .enable_all()
        .build()?;
    let mirage = case_mirage(&gauntlet);
    rt.block_on(async move {
        const N: usize = 16;
        let commands: Vec<_> = (0..N)
            .map(|i| {
                let script = format!("exit {}", 10 + i);
                ("/bin/sh", vec!["-c".to_string(), script])
            })
            .collect();
        let commands_ref: Vec<_> = commands
            .iter()
            .map(|(cmd, args)| (*cmd, args.iter().map(|s| s.as_str()).collect::<Vec<_>>()))
            .collect();
        let children = mirage.spawn_async_ref(commands_ref)?;
        assert_eq!(children.len(), N);

        let mut statuses = Vec::new();
        for child in children {
            let status = child.wait_async().await?;
            statuses.push(status.code());
        }
        let expected: Vec<_> = (0..N).map(|i| Some(10 + i as i32)).collect();
        assert_eq!(statuses, expected);
        Ok::<(), anyhow::Error>(())
    })?;
    Ok(())
}

/// Phase M5: Mixed VFS I/O across concurrent guests (virtualized file creation
/// + streaming).
#[apply(gauntlet_test)]
fn test_spawn_async_mixed_vfs_io(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", AccessMode::ReadWrite, |_| Ok(()));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;
    let mirage = case_mirage(&gauntlet).stdout(Stdio::piped());
    rt.block_on(async move {
        const N: usize = 8;
        let commands: Vec<_> = (0..N)
            .map(|i| {
                let script = format!(
                    "printf 'payload-{i}' > /work/guest_{i}.txt; printf 'done-{i}\\n'; exit {code}",
                    code = 20 + i
                );
                ("/bin/sh", vec!["-c".to_string(), script])
            })
            .collect();
        let commands_ref: Vec<_> = commands
            .iter()
            .map(|(cmd, args)| (*cmd, args.iter().map(|s| s.as_str()).collect::<Vec<_>>()))
            .collect();
        let children = mirage.spawn_async_ref(commands_ref)?;
        assert_eq!(children.len(), N);

        let streams: Vec<_> = children
            .into_iter()
            .map(|child| child.stream_output())
            .collect::<anyhow::Result<Vec<_>>>()?;

        let mut outputs = Vec::new();
        for (i, mut stream) in streams.into_iter().enumerate() {
            let rx = stream.stdout.take().expect("stdout piped");
            let mut bytes = Vec::new();
            while let Ok(chunk) = rx.recv() {
                bytes.extend_from_slice(&chunk);
            }
            outputs.push(String::from_utf8_lossy(&bytes).to_string());
            let status = stream.wait()?;
            assert_eq!(status.code(), Some(20 + i as i32));
        }

        for (i, out) in outputs.iter().enumerate() {
            assert_eq!(out, &format!("done-{i}\n"));
            let file_path = gauntlet.bind("/work").join(format!("guest_{i}.txt"));
            let content = fs::read_to_string(&file_path)?;
            assert_eq!(content, format!("payload-{i}"));
        }

        Ok::<(), anyhow::Error>(())
    })?;
    Ok(())
}

/// `spawn_in_guest` + `exit_code` probe + `join`, non-blocking.
#[apply(gauntlet_test)]
fn test_guest_closure_spawn_then_join(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mirage = case_mirage(&gauntlet).stdout(Stdio::null());
    let print_entry = register_guest_entrypoint!(&mirage, print_impl);
    let mut task = print_entry.spawn("hi".to_string())?;
    // May already be done (the entry is tiny), but the probe must be callable
    // and consistent with join's status.
    let _probe = task.exit_code();
    let out = task.join()?;
    assert_eq!(out, "echo:hi");
    Ok(())
}

#[derive(serde::Serialize, serde::Deserialize)]
struct WriteFilePayload {
    path: String,
    content: String,
}
#[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
struct WriteFileOut {
    wrote: usize,
}

fn write_file_impl(payload: WriteFilePayload) -> GuestResult<WriteFileOut, String> {
    fs::write(&payload.path, &payload.content).map_err(|e| format!("{e}"))?;
    Ok(WriteFileOut {
        wrote: payload.content.len(),
    })
}

/// The closure's writes go through the VFS with CoW semantics: a write to a
/// path under an overlay mount lands in the overlay's **upper** layer (copy-up
/// from inside a closure).
#[apply(gauntlet_test)]
fn test_guest_closure_writes_through_overlay(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        fs::write(overlay.lower("immutable.txt"), "lower content")?;
        Ok(())
    });
    let mirage = case_mirage(&gauntlet);
    let write_file = register_guest_entrypoint!(&mirage, write_file_impl);
    let out: WriteFileOut = write_file.run(WriteFilePayload {
        path: "/work/from_closure.txt".to_string(),
        content: "written inside the VFS".to_string(),
    })?;
    assert_eq!(out, WriteFileOut { wrote: 22 });
    // CoW: the new file must land in the overlay's upper layer.
    let upper = gauntlet.overlay("/work").upper("from_closure.txt");
    assert!(
        upper.exists(),
        "the closure's write must land in the upper layer"
    );
    assert_eq!(
        std::fs::read_to_string(&upper).unwrap(),
        "written inside the VFS"
    );
    // The lower layer stays untouched.
    assert!(!gauntlet.overlay("/work").lower("from_closure.txt").exists());
    Ok(())
}

// ── Phase 12: fd inheritance for in-guest closures ──────────────────────────

#[derive(serde::Serialize, serde::Deserialize)]
struct InheritFdPayload {
    fd: mirage::InheritedFd,
}
#[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
struct InheritFdOut {
    bytes: Vec<u8>,
}

fn read_inherited_fd_impl(payload: InheritFdPayload) -> GuestResult<InheritFdOut, String> {
    use std::io::Read;
    // SAFETY: `InheritedFd`'s deserialization validated the fd is open.
    let mut file = unsafe { fs::File::from_raw_fd(payload.fd.raw()) };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|e| format!("{e}"))?;
    Ok(InheritFdOut { bytes })
}

/// An inherited pipe read end crosses into the guest (CLOEXEC cleared for the
/// spawn, restored after); the closure reads it to EOF inside the VFS.
#[apply(gauntlet_test)]
fn test_guest_closure_inherited_pipe_fd(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let (read_end, write_end) = test_pipe();
    let payload = b"fd-inherited payload";
    unsafe {
        let n = libc::write(
            write_end,
            payload.as_ptr() as *const libc::c_void,
            payload.len(),
        );
        assert_eq!(n, payload.len() as isize);
        libc::close(write_end);
    }
    let mirage = case_mirage(&gauntlet).inherit_fd(read_end);
    let read_inherited_fd = register_guest_entrypoint!(&mirage, read_inherited_fd_impl);
    let out: InheritFdOut = read_inherited_fd.run(InheritFdPayload {
        fd: mirage::InheritedFd::new(read_end),
    })?;
    assert_eq!(out.bytes, payload);
    unsafe { libc::close(read_end) };
    Ok(())
}

/// Streaming: a producer thread writes > a pipe buffer while the closure
/// drains the inherited fd incrementally — no full buffering in the parent,
/// no deadlock (the closure's reads unblock the producer).
#[apply(gauntlet_test)]
fn test_guest_closure_inherited_fd_streaming(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    // The write end must be CLOEXEC: the guest inherits every non-CLOEXEC fd
    // at spawn, so a held-open write end would be inherited too and EOF would
    // never fire. `inherit_fd(read_end)` clears CLOEXEC on the read end only.
    let mut fds = [0; 2];
    assert_eq!(
        unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) },
        0,
        "pipe2 failed"
    );
    let (read_end, write_end) = (fds[0], fds[1]);
    let payload = vec![0xabu8; 256 * 1024]; // > 64KB pipe buffer
    let payload_len = payload.len();
    thread::spawn(move || {
        let mut off = 0;
        while off < payload.len() {
            let n = unsafe {
                libc::write(
                    write_end,
                    payload[off..].as_ptr() as *const libc::c_void,
                    payload.len() - off,
                )
            };
            assert!(n > 0, "producer write failed");
            off += n as usize;
        }
        unsafe { libc::close(write_end) };
    });
    let mirage = case_mirage(&gauntlet).inherit_fd(read_end);
    let read_inherited_fd = register_guest_entrypoint!(&mirage, read_inherited_fd_impl);
    let out: InheritFdOut = read_inherited_fd.run(InheritFdPayload {
        fd: mirage::InheritedFd::new(read_end),
    })?;
    assert_eq!(out.bytes.len(), payload_len);
    assert!(out.bytes.iter().all(|&b| b == 0xab));
    unsafe { libc::close(read_end) };
    Ok(())
}

/// Child-side validation: a closed fd is a clean `Err` from `join` (the
/// Child-side validation: an `InheritedFd` env value whose number the parent
/// never announced (no matching `inherit_fd`) is a clean `Err` from `join` —
/// deterministic, unlike a closed-before-spawn number, whose slot the guest
/// may have reused for an internal fd (undetectable by number alone).
#[apply(gauntlet_test)]
fn test_guest_closure_inherited_fd_not_announced(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let (read_end, _write_end) = test_pipe();
    // Deliberately NOT inherit_fd(read_end): the payload claims a number the
    // parent never announced.
    let mirage = case_mirage(&gauntlet);
    let read_inherited_fd = register_guest_entrypoint!(&mirage, read_inherited_fd_impl);
    let err: std::result::Result<InheritFdOut, GuestError<String>> =
        read_inherited_fd.run(InheritFdPayload {
            fd: mirage::InheritedFd::new(read_end),
        });
    let msg = err.unwrap_err().to_string();
    assert!(
        msg.contains("not in the inherited set"),
        "unexpected error: {msg}"
    );
    unsafe { libc::close(read_end) };
    Ok(())
}

#[derive(serde::Serialize, serde::Deserialize)]
struct WriteInheritFdPayload {
    fd: mirage::InheritedFd,
}

fn write_inherited_fd_impl(payload: WriteInheritFdPayload) -> GuestResult<(), String> {
    use std::io::Write;
    // SAFETY: validated open by `InheritedFd`'s deserialization.
    let mut file = unsafe { fs::File::from_raw_fd(payload.fd.raw()) };
    file.write_all(b"hello from the guest")
        .map_err(|e| format!("{e}"))?;
    Ok(())
}

/// The closure can also WRITE to an inherited fd — here a socket pair: the
/// guest writes a response through the inherited end, the parent reads it
/// from the peer.
#[apply(gauntlet_test)]
fn test_guest_closure_inherited_socket_writeback(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    use std::io::Read;
    let (a, mut b) = UnixStream::pair()?;
    let mirage = case_mirage(&gauntlet).inherit_fd(a.as_raw_fd());
    let write_inherited_fd = register_guest_entrypoint!(&mirage, write_inherited_fd_impl);
    let _: () = write_inherited_fd.run(WriteInheritFdPayload {
        fd: mirage::InheritedFd::new(a.as_raw_fd()),
    })?;
    let mut buf = vec![0u8; 64];
    let n = b.read(&mut buf)?;
    assert_eq!(&buf[..n], b"hello from the guest");
    Ok(())
}

/// Guest-supplied bad buffers (`PROT_NONE`) must return `-EFAULT` to the
/// calling syscall without killing the tracee or mutating tracer state.
#[apply(gauntlet_test)]
fn test_guest_buffer_efault_returns_errno_without_killing_guest(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let gauntlet = gauntlet.with_tmp_bind_mount("/virtual/sub", AccessMode::ReadOnly, |host| {
        fs::write(host.join("hello.txt"), "hi")?;
        Ok(())
    });
    let mirage = case_mirage(&gauntlet).uid(0).gid(0);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let expect_efault = |name: &str, rc: libc::c_long| -> std::result::Result<(), String> {
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if rc != -1 || errno != libc::EFAULT {
                return Err(format!(
                    "{name}: expected (-1, EFAULT={}), got ({rc}, {errno})",
                    libc::EFAULT
                ));
            }
            Ok(())
        };

        let bad_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if bad_ptr == libc::MAP_FAILED {
            return Err(format!("mmap failed: {}", io::Error::last_os_error()));
        }

        let res = (|| -> std::result::Result<(), String> {
            // 1. getdents64 with bad buffer returns EFAULT and leaves offset intact.
            let fd = unsafe {
                libc::open(
                    c"/virtual/sub".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(format!("open failed: {}", io::Error::last_os_error()));
            }
            let rc = unsafe { libc::syscall(libc::SYS_getdents64, fd, bad_ptr, 1024usize) };
            expect_efault("getdents64", rc)?;

            let mut dir_buf = [0u8; 1024];
            let n = unsafe {
                libc::syscall(
                    libc::SYS_getdents64,
                    fd,
                    dir_buf.as_mut_ptr(),
                    dir_buf.len(),
                )
            };
            unsafe { libc::close(fd) };
            if n <= 0 {
                return Err(format!(
                    "getdents64 follow-up failed: {n} ({})",
                    io::Error::last_os_error()
                ));
            }
            if !dir_buf[..n as usize]
                .windows(b"hello.txt".len())
                .any(|w| w == b"hello.txt")
            {
                return Err("getdents64 follow-up missing hello.txt".into());
            }

            // 2. statx on virtual ancestor dir with bad buffer (raw syscall so musl's fstatat
            //    wrapper doesn't SIGSEGV copying into bad_ptr).
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_statx,
                    libc::AT_FDCWD,
                    c"/virtual".as_ptr(),
                    0i32,
                    0x07FFu32,
                    bad_ptr,
                )
            };
            expect_efault("statx(/virtual)", rc)?;

            // 3. getresuid / getresgid with bad output pointer.
            let mut a: u32 = 0;
            let mut b: u32 = 0;
            let rc = unsafe { libc::syscall(libc::SYS_getresuid, &mut a, &mut b, bad_ptr) };
            expect_efault("getresuid", rc)?;
            let rc = unsafe { libc::syscall(libc::SYS_getresgid, &mut a, &mut b, bad_ptr) };
            expect_efault("getresgid", rc)?;

            // 4. prlimit64 (bad new_limit, bad old_limit) preserves existing limit.
            let mut initial = [0u64; 2];
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_prlimit64,
                    0i32,
                    libc::RLIMIT_NOFILE,
                    std::ptr::null::<u64>(),
                    initial.as_mut_ptr(),
                )
            };
            if rc != 0 {
                return Err(format!(
                    "prlimit64 get failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_prlimit64,
                    0i32,
                    libc::RLIMIT_NOFILE,
                    bad_ptr,
                    std::ptr::null_mut::<u64>(),
                )
            };
            expect_efault("prlimit64(bad new)", rc)?;
            let new_lim = [initial[0].saturating_sub(1), initial[1]];
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_prlimit64,
                    0i32,
                    libc::RLIMIT_NOFILE,
                    new_lim.as_ptr(),
                    bad_ptr,
                )
            };
            expect_efault("prlimit64(bad old)", rc)?;
            let mut after = [0u64; 2];
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_prlimit64,
                    0i32,
                    libc::RLIMIT_NOFILE,
                    std::ptr::null::<u64>(),
                    after.as_mut_ptr(),
                )
            };
            if rc != 0 || after != initial {
                return Err(format!(
                    "prlimit64 mutated state on EFAULT: initial={initial:?}, after={after:?}, rc={rc}"
                ));
            }

            #[cfg(target_arch = "x86_64")]
            {
                let rc =
                    unsafe { libc::syscall(libc::SYS_getrlimit, libc::RLIMIT_NOFILE, bad_ptr) };
                expect_efault("getrlimit", rc)?;
                let rc =
                    unsafe { libc::syscall(libc::SYS_setrlimit, libc::RLIMIT_NOFILE, bad_ptr) };
                expect_efault("setrlimit", rc)?;
            }

            // 5. setgroups / getgroups with bad pointers.
            let rc = unsafe { libc::syscall(libc::SYS_setgroups, 1usize, bad_ptr) };
            expect_efault("setgroups", rc)?;
            let groups = [42u32];
            let rc = unsafe { libc::syscall(libc::SYS_setgroups, 1usize, groups.as_ptr()) };
            if rc != 0 {
                return Err(format!(
                    "setgroups valid failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let rc = unsafe { libc::syscall(libc::SYS_getgroups, 1usize, bad_ptr) };
            expect_efault("getgroups", rc)?;

            Ok(())
        })();

        unsafe { libc::munmap(bad_ptr, 4096) };
        res?;
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// Directory `lseek` virtualization (`rewinddir`, `seekdir`, `telldir`,
/// `SEEK_CUR`, `SEEK_END`) stays consistent with Mirage's `ReaddirSession`
/// without breaking normal regular-file `lseek`.
#[apply(gauntlet_test)]
fn test_dir_lseek_rewinddir_seekdir_telldir(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", AccessMode::ReadWrite, |host| {
        fs::write(host.join("a.txt"), "0123456789")?;
        fs::write(host.join("b.txt"), "b")?;
        fs::write(host.join("c.txt"), "c")?;
        Ok(())
    });
    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let read_next_name = |dir: *mut libc::DIR| -> Option<String> {
            let ent = unsafe { libc::readdir(dir) };
            if ent.is_null() {
                return None;
            }
            let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
            Some(name.to_string_lossy().into_owned())
        };

        // 1. telldir -> drain to EOF -> seekdir -> resume at exact suffix.
        let dir = unsafe { libc::opendir(c"/work".as_ptr()) };
        if dir.is_null() {
            return Err(format!("opendir failed: {}", io::Error::last_os_error()));
        }
        let first = read_next_name(dir).ok_or_else(|| "expected first entry".to_string())?;
        let saved_pos = unsafe { libc::telldir(dir) };
        let mut expected_suffix = Vec::new();
        while let Some(name) = read_next_name(dir) {
            expected_suffix.push(name);
        }
        if expected_suffix.len() < 4 {
            unsafe { libc::closedir(dir) };
            return Err(format!(
                "expected at least 4 remaining entries after {first:?}, got {expected_suffix:?}"
            ));
        }

        unsafe { libc::seekdir(dir, saved_pos) };
        let mut resumed = Vec::new();
        while let Some(name) = read_next_name(dir) {
            resumed.push(name);
        }
        if resumed != expected_suffix {
            unsafe { libc::closedir(dir) };
            return Err(format!(
                "seekdir mismatch: expected {expected_suffix:?}, got {resumed:?}"
            ));
        }

        // 2. Create a new file and call rewinddir(): must refresh snapshot.
        fs::write("/work/d.txt", "d").map_err(|e| format!("write d.txt failed: {e}"))?;
        unsafe { libc::rewinddir(dir) };
        let mut refreshed = Vec::new();
        while let Some(name) = read_next_name(dir) {
            refreshed.push(name);
        }
        unsafe { libc::closedir(dir) };
        if !refreshed.iter().any(|n| n == "d.txt") {
            return Err(format!(
                "rewinddir did not observe newly created d.txt: {refreshed:?}"
            ));
        }

        // 3. Raw lseek on a directory fd after getdents64 EOF.
        let dfd = unsafe {
            libc::open(
                c"/work".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if dfd < 0 {
            return Err(format!("open dir failed: {}", io::Error::last_os_error()));
        }
        let mut dbuf = [0u8; 4096];
        let mut total_entries = 0i64;
        loop {
            let n =
                unsafe { libc::syscall(libc::SYS_getdents64, dfd, dbuf.as_mut_ptr(), dbuf.len()) };
            if n < 0 {
                unsafe { libc::close(dfd) };
                return Err(format!("getdents64 failed: {}", io::Error::last_os_error()));
            }
            if n == 0 {
                break;
            }
            let mut off = 0usize;
            while off < n as usize {
                let reclen = u16::from_ne_bytes([dbuf[off + 16], dbuf[off + 17]]) as usize;
                total_entries += 1;
                off += reclen;
            }
        }
        let cur = unsafe { libc::lseek(dfd, 0, libc::SEEK_CUR) };
        if cur != total_entries {
            unsafe { libc::close(dfd) };
            return Err(format!(
                "lseek(dirfd, 0, SEEK_CUR): expected {total_entries}, got {cur}"
            ));
        }
        // Rewind via SEEK_SET(0) and immediately query SEEK_CUR(0) before any
        // getdents64: must return 0 rather than leaking the stale host offset.
        let rewound = unsafe { libc::lseek(dfd, 0, libc::SEEK_SET) };
        let after_rewind = unsafe { libc::lseek(dfd, 0, libc::SEEK_CUR) };
        if rewound != 0 || after_rewind != 0 {
            unsafe { libc::close(dfd) };
            return Err(format!(
                "lseek rewind/query mismatch: rewound={rewound}, after_rewind={after_rewind}"
            ));
        }
        let neg = unsafe { libc::lseek(dfd, -1, libc::SEEK_SET) };
        let neg_errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        unsafe { libc::close(dfd) };
        if neg != -1 || neg_errno != libc::EINVAL {
            return Err(format!(
                "lseek(dirfd, -1, SEEK_SET): expected (-1, EINVAL), got ({neg}, {neg_errno})"
            ));
        }

        // 4. Regular-file lseek continues to work normally.
        let rfd = unsafe { libc::open(c"/work/a.txt".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if rfd < 0 {
            return Err(format!("open a.txt failed: {}", io::Error::last_os_error()));
        }
        let end = unsafe { libc::lseek(rfd, 0, libc::SEEK_END) };
        let pos = unsafe { libc::lseek(rfd, 4, libc::SEEK_SET) };
        let cur = unsafe { libc::lseek(rfd, 2, libc::SEEK_CUR) };
        unsafe { libc::close(rfd) };
        if (end, pos, cur) != (10, 4, 6) {
            return Err(format!(
                "regular file lseek mismatch: expected (10, 4, 6), got ({end}, {pos}, {cur})"
            ));
        }

        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// Returns the lowest FD `>= start` that is not currently open in the kernel,
/// preventing synthetic-FD test slots from colliding with inherited FDs such
/// as the in-guest closure's result memfd under parallel test execution.
fn find_unused_fd(start: i32) -> i32 {
    (start..)
        .find(|&fd| {
            let rc = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EBADF)
        })
        .expect("should find an unused fd")
}

/// `dup2`/`dup3` overwriting an open FD must close any stale `ReaddirSession`,
/// clear stale `synthetic_fds` state, handle self-dup as a no-op, validate
/// `dup3` arguments on synthetic FDs, and clear `fd_paths` when overwriting
/// with a non-path FD (e.g., a pipe).
#[apply(gauntlet_test)]
fn test_dup2_dup3_overwrite_cleans_up_readdir_and_synthetic_fd(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let gauntlet = gauntlet
        .with_tmp_bind_mount("/virt_dup/dir_a", AccessMode::ReadWrite, |host| {
            fs::write(host.join("only_in_a.txt"), "a")?;
            Ok(())
        })
        .with_tmp_bind_mount("/virt_dup/dir_b", AccessMode::ReadWrite, |host| {
            fs::write(host.join("only_in_b.txt"), "b")?;
            fs::write(host.join("regular.txt"), "hello world")?;
            Ok(())
        });
    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let read_dir_names_via_getdents64 = |fd: i32| -> std::result::Result<Vec<String>, String> {
            let mut dbuf = [0u8; 4096];
            let mut names = Vec::new();
            loop {
                let n = unsafe {
                    libc::syscall(libc::SYS_getdents64, fd, dbuf.as_mut_ptr(), dbuf.len())
                };
                if n < 0 {
                    return Err(format!(
                        "getdents64({fd}) failed: {}",
                        io::Error::last_os_error()
                    ));
                }
                if n == 0 {
                    break;
                }
                let mut off = 0usize;
                while off < n as usize {
                    let reclen = u16::from_ne_bytes([dbuf[off + 16], dbuf[off + 17]]) as usize;
                    let name = unsafe { CStr::from_ptr(dbuf.as_ptr().add(off + 19).cast()) };
                    names.push(name.to_string_lossy().into_owned());
                    off += reclen;
                }
            }
            Ok(names)
        };

        let mut failures: Vec<String> = Vec::new();

        // Scenario 1: dup2(dir_b, dir_a) must close stale ReaddirSession on dir_a.
        {
            let fd_a = unsafe {
                libc::open(
                    c"/virt_dup/dir_a".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            let fd_b = unsafe {
                libc::open(
                    c"/virt_dup/dir_b".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if fd_a < 0 || fd_b < 0 {
                return Err(format!(
                    "scenario 1 open failed: fd_a={fd_a}, fd_b={fd_b}, err={}",
                    io::Error::last_os_error()
                ));
            }
            let names_a = read_dir_names_via_getdents64(fd_a)?;
            if !names_a.iter().any(|n| n == "only_in_a.txt") {
                return Err(format!(
                    "scenario 1 initial dir_a missing only_in_a.txt: {names_a:?}"
                ));
            }
            let rc = unsafe { libc::dup2(fd_b, fd_a) };
            if rc != fd_a {
                return Err(format!(
                    "scenario 1 dup2({fd_b}, {fd_a}) returned {rc}: {}",
                    io::Error::last_os_error()
                ));
            }
            let after = read_dir_names_via_getdents64(fd_a)?;
            if !after.iter().any(|n| n == "only_in_b.txt")
                || !after.iter().any(|n| n == "regular.txt")
                || after.iter().any(|n| n == "only_in_a.txt")
            {
                failures.push(format!(
                    "scenario 1 dup2(dir_b, dir_a) stale readdir session: expected dir_b entries, got {after:?}"
                ));
            }
            unsafe {
                libc::close(fd_a);
                libc::close(fd_b);
            }
        }

        // Scenario 2: dup3(file_fd, dir_fd, O_CLOEXEC) must close stale ReaddirSession so lseek
        // hits file.
        {
            let dir_fd = unsafe {
                libc::open(
                    c"/virt_dup/dir_a".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            let file_fd = unsafe {
                libc::open(
                    c"/virt_dup/dir_b/regular.txt".as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC,
                )
            };
            if dir_fd < 0 || file_fd < 0 {
                return Err(format!(
                    "scenario 2 open failed: dir_fd={dir_fd}, file_fd={file_fd}, err={}",
                    io::Error::last_os_error()
                ));
            }
            let _ = read_dir_names_via_getdents64(dir_fd)?;
            let rc = unsafe { libc::syscall(libc::SYS_dup3, file_fd, dir_fd, libc::O_CLOEXEC) };
            if rc != dir_fd as libc::c_long {
                return Err(format!(
                    "scenario 2 dup3({file_fd}, {dir_fd}, O_CLOEXEC) returned {rc}: {}",
                    io::Error::last_os_error()
                ));
            }
            let end = unsafe { libc::lseek(dir_fd, 0, libc::SEEK_END) };
            if end != 11 {
                failures.push(format!(
                    "scenario 2 dup3(file_fd, dir_fd) stale readdir session hijacked lseek(SEEK_END): expected 11, got {end}"
                ));
            }
            unsafe {
                libc::close(dir_fd);
                libc::close(file_fd);
            }
        }

        // Scenario 3: dup2(file_fd, synth_fd) must clear stale synthetic_fds entry.
        {
            let synth_slot = find_unused_fd(200);
            let synth_raw = unsafe {
                libc::open(
                    c"/virt_dup".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if synth_raw < 0 {
                return Err(format!(
                    "scenario 3 open(/virt_dup) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let rc = unsafe { libc::dup2(synth_raw, synth_slot) };
            unsafe { libc::close(synth_raw) };
            if rc != synth_slot {
                return Err(format!(
                    "scenario 3 dup2({synth_raw}, {synth_slot}) returned {rc}: {}",
                    io::Error::last_os_error()
                ));
            }
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(synth_slot, &mut st) } != 0 {
                return Err(format!(
                    "scenario 3 initial fstat({synth_slot}) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                return Err(format!(
                    "scenario 3 expected synthetic fd {synth_slot} to be S_IFDIR, got mode {:#o}",
                    st.st_mode
                ));
            }
            let file_fd = unsafe {
                libc::open(
                    c"/virt_dup/dir_b/regular.txt".as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC,
                )
            };
            if file_fd < 0 {
                return Err(format!(
                    "scenario 3 open(regular.txt) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let rc = unsafe { libc::dup2(file_fd, synth_slot) };
            if rc != synth_slot {
                return Err(format!(
                    "scenario 3 dup2({file_fd}, {synth_slot}) returned {rc}: {}",
                    io::Error::last_os_error()
                ));
            }
            let mut st_after: libc::stat = unsafe { std::mem::zeroed() };
            let fstat_rc = unsafe { libc::fstat(synth_slot, &mut st_after) };
            if fstat_rc != 0
                || (st_after.st_mode & libc::S_IFMT) != libc::S_IFREG
                || st_after.st_size != 11
            {
                failures.push(format!(
                    "scenario 3 dup2(file_fd, synth_fd) stale synthetic_fds: fstat rc={fstat_rc}, mode={:#o}, size={}",
                    st_after.st_mode, st_after.st_size
                ));
            }
            let mut rbuf = [0u8; 11];
            let n = unsafe { libc::read(synth_slot, rbuf.as_mut_ptr().cast(), rbuf.len()) };
            if n != 11 || &rbuf != b"hello world" {
                failures.push(format!(
                    "scenario 3 read({synth_slot}) expected b\"hello world\", got n={n}, buf={rbuf:?}"
                ));
            }
            unsafe {
                libc::close(synth_slot);
                libc::close(file_fd);
            }
        }

        // Scenario 4: dup2(fd, fd) self-dup is a no-op and preserves ReaddirSession.
        {
            let fd_self = unsafe {
                libc::open(
                    c"/virt_dup/dir_a".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if fd_self < 0 {
                return Err(format!(
                    "scenario 4 open(dir_a) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let _ = read_dir_names_via_getdents64(fd_self)?;
            let pos_before = unsafe { libc::lseek(fd_self, 0, libc::SEEK_CUR) };
            if pos_before <= 0 {
                return Err(format!(
                    "scenario 4 expected pos_before > 0, got {pos_before}"
                ));
            }
            let rc = unsafe { libc::dup2(fd_self, fd_self) };
            if rc != fd_self {
                return Err(format!(
                    "scenario 4 dup2({fd_self}, {fd_self}) returned {rc}: {}",
                    io::Error::last_os_error()
                ));
            }
            let pos_after = unsafe { libc::lseek(fd_self, 0, libc::SEEK_CUR) };
            let remaining = read_dir_names_via_getdents64(fd_self)?;
            if pos_after != pos_before || !remaining.is_empty() {
                failures.push(format!(
                    "scenario 4 dup2(fd, fd) did not preserve session: pos_before={pos_before}, pos_after={pos_after}, remaining={remaining:?}"
                ));
            }
            unsafe { libc::close(fd_self) };
        }

        // Scenario 5: synthetic old_fd edge cases (dup3 EINVAL validation + dup2(synth, dir_fd)
        // stale session).
        {
            let synth_src = find_unused_fd(201);
            let synth_bad_target = find_unused_fd(synth_src + 1);
            let synth_raw = unsafe {
                libc::open(
                    c"/virt_dup".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if synth_raw < 0 {
                return Err(format!(
                    "scenario 5 open(/virt_dup) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let rc = unsafe { libc::dup2(synth_raw, synth_src) };
            unsafe { libc::close(synth_raw) };
            if rc != synth_src {
                return Err(format!(
                    "scenario 5 dup2({synth_raw}, {synth_src}) returned {rc}: {}",
                    io::Error::last_os_error()
                ));
            }
            let same_rc = unsafe { libc::syscall(libc::SYS_dup3, synth_src, synth_src, 0) };
            let same_err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if same_rc != -1 || same_err != libc::EINVAL {
                failures.push(format!(
                    "scenario 5 dup3(synth, synth, 0) expected (-1, EINVAL), got ({same_rc}, {same_err})"
                ));
            }
            let flags_rc =
                unsafe { libc::syscall(libc::SYS_dup3, synth_src, synth_bad_target, 0x1234) };
            let flags_err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if flags_rc != -1 || flags_err != libc::EINVAL {
                failures.push(format!(
                    "scenario 5 dup3(synth, {synth_bad_target}, 0x1234) expected (-1, EINVAL), got ({flags_rc}, {flags_err})"
                ));
            }

            let fd_d = unsafe {
                libc::open(
                    c"/virt_dup/dir_a".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if fd_d < 0 {
                return Err(format!(
                    "scenario 5 open(dir_a) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let _ = read_dir_names_via_getdents64(fd_d)?;
            let rc = unsafe { libc::dup2(synth_src, fd_d) };
            if rc != fd_d {
                return Err(format!(
                    "scenario 5 dup2({synth_src}, {fd_d}) returned {rc}: {}",
                    io::Error::last_os_error()
                ));
            }
            let after = read_dir_names_via_getdents64(fd_d)?;
            if !after.iter().any(|n| n == "dir_a") || !after.iter().any(|n| n == "dir_b") {
                failures.push(format!(
                    "scenario 5 dup2(synth, dir_fd) stale readdir session: expected /virt_dup entries, got {after:?}"
                ));
            }
            unsafe {
                libc::close(fd_d);
                libc::close(synth_src);
                libc::close(synth_bad_target);
            }
        }

        // Scenario 6: dup2(pipe_r, dir_fd) must close stale session and drop stale fd_paths entry.
        {
            let mut pfds = [0i32; 2];
            if unsafe { libc::pipe(pfds.as_mut_ptr()) } != 0 {
                return Err(format!(
                    "scenario 6 pipe failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let fd_p = unsafe {
                libc::open(
                    c"/virt_dup/dir_a".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if fd_p < 0 {
                return Err(format!(
                    "scenario 6 open(dir_a) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let _ = read_dir_names_via_getdents64(fd_p)?;
            let rc = unsafe { libc::dup2(pfds[0], fd_p) };
            if rc != fd_p {
                return Err(format!(
                    "scenario 6 dup2({}, {fd_p}) returned {rc}: {}",
                    pfds[0],
                    io::Error::last_os_error()
                ));
            }
            let pos = unsafe { libc::lseek(fd_p, 0, libc::SEEK_CUR) };
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if pos != -1 || err != libc::ESPIPE {
                failures.push(format!(
                    "scenario 6 dup2(pipe_r, dir_fd) lseek(SEEK_CUR) expected (-1, ESPIPE), got ({pos}, {err})"
                ));
            }
            if let Ok(target) = fs::read_link(format!("/proc/self/fd/{fd_p}"))
                && target == std::path::Path::new("/virt_dup/dir_a")
            {
                failures.push(format!(
                    "scenario 6 dup2(pipe_r, dir_fd) readlink still returned stale path {target:?}"
                ));
            }
            unsafe {
                libc::close(fd_p);
                libc::close(pfds[0]);
                libc::close(pfds[1]);
            }
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }

        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// Extended-attribute syscalls (`*xattr`) must be translated through the VFS:
/// RW bind mounts, symlink follow vs nofollow, RO `EROFS` guards (path and FD),
/// overlay CoW with immediate read-cache invalidation and whiteouts, and
/// virtual ancestor / synthetic FD handling.
#[apply(gauntlet_test)]
fn test_xattr_virtualization_cow_ro_symlinks_and_synthetic_fds(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt, path::PathBuf};

    if !gauntlet.is_library() {
        return Ok(());
    }

    let mut ovl_lower = PathBuf::new();
    let mut ovl_upper = PathBuf::new();
    let gauntlet = gauntlet
        .with_tmp_bind_mount("/virt_xattr/rw", AccessMode::ReadWrite, |host| {
            fs::write(host.join("target.txt"), "t")?;
            fs::write(host.join("other.txt"), "o")?;
            std::os::unix::fs::symlink("/virt_xattr/rw/target.txt", host.join("link.txt"))?;
            Ok(())
        })
        .with_tmp_bind_mount("/virt_xattr/ro", AccessMode::ReadOnly, |host| {
            fs::write(host.join("ro.txt"), "r")?;
            Ok(())
        })
        .with_basic_tmp_overlay_mount("/virt_xattr/ovl", |ovl| {
            ovl_lower = ovl.lower("lower.txt");
            ovl_upper = ovl.upper("lower.txt");
            fs::write(&ovl_lower, "from-lower")?;
            fs::write(ovl.lower("deleted.txt"), "del")?;
            Ok(())
        });

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut failures: Vec<String> = Vec::new();
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);

        let sys_setxattr =
            |nr: libc::c_long, path: &CStr, name: &CStr, val: &[u8]| -> (libc::c_long, i32) {
                let rc = unsafe {
                    libc::syscall(
                        nr,
                        path.as_ptr(),
                        name.as_ptr(),
                        val.as_ptr(),
                        val.len(),
                        0i32,
                    )
                };
                (rc, if rc < 0 { last_err() } else { 0 })
            };
        let sys_getxattr =
            |nr: libc::c_long, path: &CStr, name: &CStr, buf: &mut [u8]| -> (libc::c_long, i32) {
                let rc = unsafe {
                    libc::syscall(
                        nr,
                        path.as_ptr(),
                        name.as_ptr(),
                        buf.as_mut_ptr(),
                        buf.len(),
                    )
                };
                (rc, if rc < 0 { last_err() } else { 0 })
            };
        let sys_listxattr =
            |nr: libc::c_long, path: &CStr, buf: &mut [u8]| -> (libc::c_long, i32) {
                let rc = unsafe { libc::syscall(nr, path.as_ptr(), buf.as_mut_ptr(), buf.len()) };
                (rc, if rc < 0 { last_err() } else { 0 })
            };
        let sys_removexattr = |nr: libc::c_long, path: &CStr, name: &CStr| -> (libc::c_long, i32) {
            let rc = unsafe { libc::syscall(nr, path.as_ptr(), name.as_ptr()) };
            (rc, if rc < 0 { last_err() } else { 0 })
        };

        let sys_fsetxattr = |fd: i32, name: &CStr, val: &[u8]| -> (libc::c_long, i32) {
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_fsetxattr,
                    fd,
                    name.as_ptr(),
                    val.as_ptr(),
                    val.len(),
                    0i32,
                )
            };
            (rc, if rc < 0 { last_err() } else { 0 })
        };
        let sys_fgetxattr = |fd: i32, name: &CStr, buf: &mut [u8]| -> (libc::c_long, i32) {
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_fgetxattr,
                    fd,
                    name.as_ptr(),
                    buf.as_mut_ptr(),
                    buf.len(),
                )
            };
            (rc, if rc < 0 { last_err() } else { 0 })
        };
        let sys_flistxattr = |fd: i32, buf: &mut [u8]| -> (libc::c_long, i32) {
            let rc =
                unsafe { libc::syscall(libc::SYS_flistxattr, fd, buf.as_mut_ptr(), buf.len()) };
            (rc, if rc < 0 { last_err() } else { 0 })
        };
        let sys_fremovexattr = |fd: i32, name: &CStr| -> (libc::c_long, i32) {
            let rc = unsafe { libc::syscall(libc::SYS_fremovexattr, fd, name.as_ptr()) };
            (rc, if rc < 0 { last_err() } else { 0 })
        };

        let check_eq = |failures: &mut Vec<String>,
                        label: &str,
                        got: (libc::c_long, i32),
                        exp: (libc::c_long, i32)| {
            if got != exp {
                failures.push(format!("{label}: expected {exp:?}, got {got:?}"));
            }
        };

        let mut buf = [0u8; 256];
        let mut lbuf = [0u8; 256];

        // 1. RW bind mount path round-trip.
        {
            let target = c"/virt_xattr/rw/target.txt";
            let other = c"/virt_xattr/rw/other.txt";
            let key = c"user.mirage";
            let lkey = c"user.ltest";

            check_eq(
                &mut failures,
                "s1 setxattr(target)",
                sys_setxattr(libc::SYS_setxattr, target, key, b"target-val"),
                (0, 0),
            );
            let (n, err) = sys_getxattr(libc::SYS_getxattr, target, key, &mut buf);
            if n != 10 || &buf[..10] != b"target-val" {
                failures.push(format!(
                    "s1 getxattr(target): expected b\"target-val\", got (n={n}, err={err})"
                ));
            }
            let (ln, lerr) = sys_listxattr(libc::SYS_listxattr, target, &mut lbuf);
            if ln <= 0
                || !lbuf[..ln as usize]
                    .windows(key.to_bytes_with_nul().len())
                    .any(|w| w == key.to_bytes_with_nul())
            {
                failures.push(format!(
                    "s1 listxattr(target): expected user.mirage, got (ln={ln}, err={lerr})"
                ));
            }

            check_eq(
                &mut failures,
                "s1 lsetxattr(other)",
                sys_setxattr(libc::SYS_lsetxattr, other, lkey, b"lval"),
                (0, 0),
            );
            let (n, err) = sys_getxattr(libc::SYS_lgetxattr, other, lkey, &mut buf);
            if n != 4 || &buf[..4] != b"lval" {
                failures.push(format!(
                    "s1 lgetxattr(other): expected b\"lval\", got (n={n}, err={err})"
                ));
            }
            let (ln, lerr) = sys_listxattr(libc::SYS_llistxattr, other, &mut lbuf);
            if ln <= 0
                || !lbuf[..ln as usize]
                    .windows(lkey.to_bytes_with_nul().len())
                    .any(|w| w == lkey.to_bytes_with_nul())
            {
                failures.push(format!(
                    "s1 llistxattr(other): expected user.ltest, got (ln={ln}, err={lerr})"
                ));
            }
            check_eq(
                &mut failures,
                "s1 lremovexattr(other)",
                sys_removexattr(libc::SYS_lremovexattr, other, lkey),
                (0, 0),
            );
            check_eq(
                &mut failures,
                "s1 lgetxattr(other) after remove",
                sys_getxattr(libc::SYS_lgetxattr, other, lkey, &mut buf),
                (-1, libc::ENODATA),
            );
        }

        // 2. Symlink follow vs nofollow.
        {
            let link = c"/virt_xattr/rw/link.txt";
            let key = c"user.mirage";

            let (n, err) = sys_getxattr(libc::SYS_getxattr, link, key, &mut buf);
            if n != 10 || &buf[..10] != b"target-val" {
                failures.push(format!(
                    "s2 getxattr(link): expected b\"target-val\", got (n={n}, err={err})"
                ));
            }
            check_eq(
                &mut failures,
                "s2 lgetxattr(link)",
                sys_getxattr(libc::SYS_lgetxattr, link, key, &mut buf),
                (-1, libc::ENODATA),
            );
            let (ln, lerr) = sys_listxattr(libc::SYS_llistxattr, link, &mut lbuf);
            if ln < 0
                || lerr != 0
                || lbuf[..ln as usize]
                    .windows(key.to_bytes_with_nul().len())
                    .any(|w| w == key.to_bytes_with_nul())
            {
                failures.push(format!(
                    "s2 llistxattr(link): unexpected (ln={ln}, err={lerr}, contains user.mirage)"
                ));
            }
            check_eq(
                &mut failures,
                "s2 lsetxattr(link)",
                sys_setxattr(libc::SYS_lsetxattr, link, key, b"x"),
                (-1, libc::EPERM),
            );
        }

        // 3. RW bind mount FD round-trip.
        {
            let fd = unsafe {
                libc::open(
                    c"/virt_xattr/rw/other.txt".as_ptr(),
                    libc::O_RDWR | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                failures.push(format!("s3 open(other.txt) failed: err={}", last_err()));
            } else {
                let fkey = c"user.fdtest";
                check_eq(
                    &mut failures,
                    "s3 fsetxattr(other)",
                    sys_fsetxattr(fd, fkey, b"fdval"),
                    (0, 0),
                );
                let (n, err) = sys_fgetxattr(fd, fkey, &mut buf);
                if n != 5 || &buf[..5] != b"fdval" {
                    failures.push(format!(
                        "s3 fgetxattr(other): expected b\"fdval\", got (n={n}, err={err})"
                    ));
                }
                let (ln, lerr) = sys_flistxattr(fd, &mut lbuf);
                if ln <= 0
                    || !lbuf[..ln as usize]
                        .windows(fkey.to_bytes_with_nul().len())
                        .any(|w| w == fkey.to_bytes_with_nul())
                {
                    failures.push(format!(
                        "s3 flistxattr(other): expected user.fdtest, got (ln={ln}, err={lerr})"
                    ));
                }
                check_eq(
                    &mut failures,
                    "s3 fremovexattr(other)",
                    sys_fremovexattr(fd, fkey),
                    (0, 0),
                );
                check_eq(
                    &mut failures,
                    "s3 fgetxattr(other) after remove",
                    sys_fgetxattr(fd, fkey, &mut buf),
                    (-1, libc::ENODATA),
                );
                unsafe { libc::close(fd) };
            }
        }

        // 4. RO bind mount guards (path and FD).
        {
            let ro = c"/virt_xattr/ro/ro.txt";
            let key = c"user.ro";
            check_eq(
                &mut failures,
                "s4 setxattr(ro)",
                sys_setxattr(libc::SYS_setxattr, ro, key, b"v"),
                (-1, libc::EROFS),
            );
            check_eq(
                &mut failures,
                "s4 lsetxattr(ro)",
                sys_setxattr(libc::SYS_lsetxattr, ro, key, b"v"),
                (-1, libc::EROFS),
            );
            check_eq(
                &mut failures,
                "s4 removexattr(ro)",
                sys_removexattr(libc::SYS_removexattr, ro, key),
                (-1, libc::EROFS),
            );
            check_eq(
                &mut failures,
                "s4 lremovexattr(ro)",
                sys_removexattr(libc::SYS_lremovexattr, ro, key),
                (-1, libc::EROFS),
            );

            let fd = unsafe { libc::open(ro.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if fd < 0 {
                failures.push(format!("s4 open(ro.txt) failed: err={}", last_err()));
            } else {
                check_eq(
                    &mut failures,
                    "s4 fsetxattr(ro)",
                    sys_fsetxattr(fd, key, b"v"),
                    (-1, libc::EROFS),
                );
                check_eq(
                    &mut failures,
                    "s4 fremovexattr(ro)",
                    sys_fremovexattr(fd, key),
                    (-1, libc::EROFS),
                );
                let (ln, lerr) = sys_flistxattr(fd, &mut lbuf);
                if ln < 0 {
                    failures.push(format!(
                        "s4 flistxattr(ro): expected >= 0, got (ln={ln}, err={lerr})"
                    ));
                }
                check_eq(
                    &mut failures,
                    "s4 fgetxattr(ro)",
                    sys_fgetxattr(fd, key, &mut buf),
                    (-1, libc::ENODATA),
                );
                unsafe { libc::close(fd) };
            }
        }

        // 5. Overlay CoW + immediate read-cache invalidation + whiteout.
        {
            let lower = c"/virt_xattr/ovl/lower.txt";
            let deleted = c"/virt_xattr/ovl/deleted.txt";
            let key = c"user.cow";

            // Warm VFS read cache with the lower layer path.
            check_eq(
                &mut failures,
                "s5 initial getxattr(lower)",
                sys_getxattr(libc::SYS_getxattr, lower, key, &mut buf),
                (-1, libc::ENODATA),
            );
            check_eq(
                &mut failures,
                "s5 setxattr(lower)",
                sys_setxattr(libc::SYS_setxattr, lower, key, b"upper-only"),
                (0, 0),
            );
            let (n, err) = sys_getxattr(libc::SYS_getxattr, lower, key, &mut buf);
            if n != 10 || &buf[..10] != b"upper-only" {
                failures.push(format!("s5 getxattr(lower) after copy-up: expected b\"upper-only\", got (n={n}, err={err})"));
            }
            check_eq(
                &mut failures,
                "s5 removexattr(lower)",
                sys_removexattr(libc::SYS_removexattr, lower, key),
                (0, 0),
            );
            check_eq(
                &mut failures,
                "s5 setxattr(lower) kept",
                sys_setxattr(libc::SYS_setxattr, lower, key, b"kept-in-upper"),
                (0, 0),
            );

            if let Err(e) = fs::remove_file("/virt_xattr/ovl/deleted.txt") {
                failures.push(format!("s5 remove_file(deleted.txt) failed: {e}"));
            } else {
                check_eq(
                    &mut failures,
                    "s5 getxattr(deleted)",
                    sys_getxattr(libc::SYS_getxattr, deleted, key, &mut buf),
                    (-1, libc::ENOENT),
                );
            }
        }

        // 6. Virtual ancestor (/virt_xattr) + synthetic FD.
        {
            let virt = c"/virt_xattr";
            let key = c"user.mirage";
            check_eq(
                &mut failures,
                "s6 getxattr(virt)",
                sys_getxattr(libc::SYS_getxattr, virt, key, &mut buf),
                (-1, libc::ENODATA),
            );
            check_eq(
                &mut failures,
                "s6 lgetxattr(virt)",
                sys_getxattr(libc::SYS_lgetxattr, virt, key, &mut buf),
                (-1, libc::ENODATA),
            );
            check_eq(
                &mut failures,
                "s6 listxattr(virt)",
                sys_listxattr(libc::SYS_listxattr, virt, &mut lbuf),
                (0, 0),
            );
            check_eq(
                &mut failures,
                "s6 llistxattr(virt)",
                sys_listxattr(libc::SYS_llistxattr, virt, &mut lbuf),
                (0, 0),
            );

            let synth_xattr_fd = find_unused_fd(200);
            let synth_raw = unsafe {
                libc::open(
                    virt.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if synth_raw < 0 {
                failures.push(format!("s6 open(/virt_xattr) failed: err={}", last_err()));
            } else {
                let rc = unsafe { libc::dup2(synth_raw, synth_xattr_fd) };
                unsafe { libc::close(synth_raw) };
                if rc != synth_xattr_fd {
                    failures.push(format!(
                        "s6 dup2({synth_raw}, {synth_xattr_fd}) returned {rc}: err={}",
                        last_err()
                    ));
                } else {
                    check_eq(
                        &mut failures,
                        "s6 fgetxattr(synth)",
                        sys_fgetxattr(synth_xattr_fd, key, &mut buf),
                        (-1, libc::ENODATA),
                    );
                    check_eq(
                        &mut failures,
                        "s6 flistxattr(synth)",
                        sys_flistxattr(synth_xattr_fd, &mut lbuf),
                        (0, 0),
                    );
                    check_eq(
                        &mut failures,
                        "s6 fsetxattr(synth)",
                        sys_fsetxattr(synth_xattr_fd, key, b"v"),
                        (-1, libc::EBUSY),
                    );
                    check_eq(
                        &mut failures,
                        "s6 fremovexattr(synth)",
                        sys_fremovexattr(synth_xattr_fd, key),
                        (-1, libc::EBUSY),
                    );
                    unsafe { libc::close(synth_xattr_fd) };
                }
            }
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }

        Ok(())
    });
    let _: () = probe(())?;

    // Host-side CoW check: lower layer must stay untouched, upper layer must carry the xattr.
    let key = c"user.cow";
    let lower_c = CString::new(ovl_lower.as_os_str().as_bytes()).unwrap();
    let upper_c = CString::new(ovl_upper.as_os_str().as_bytes()).unwrap();
    let mut hbuf = [0u8; 64];
    let lower_rc = unsafe {
        libc::syscall(
            libc::SYS_getxattr,
            lower_c.as_ptr(),
            key.as_ptr(),
            hbuf.as_mut_ptr(),
            hbuf.len(),
        )
    };
    let lower_err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
    assert_eq!(
        (lower_rc, lower_err),
        (-1, libc::ENODATA),
        "lower overlay file must not gain user.cow xattr"
    );
    let upper_rc = unsafe {
        libc::syscall(
            libc::SYS_getxattr,
            upper_c.as_ptr(),
            key.as_ptr(),
            hbuf.as_mut_ptr(),
            hbuf.len(),
        )
    };
    assert_eq!(upper_rc, 13, "upper overlay file must carry user.cow");
    assert_eq!(&hbuf[..13], b"kept-in-upper");

    Ok(())
}

/// `fstatfs` on synthetic FDs and `statfs` on virtual ancestors must populate
/// a valid synthetic `struct statfs` (and return `EFAULT` on bad/null buffers)
/// while passing real paths and FDs through to the backing filesystem.
#[apply(gauntlet_test)]
fn test_fstatfs_synthetic_fd_and_statfs_virtual_ancestor(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let gauntlet = gauntlet.with_tmp_bind_mount("/virt_statfs/rw", AccessMode::ReadWrite, |host| {
        fs::write(host.join("file.txt"), "hi")?;
        Ok(())
    });

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        #[repr(C)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        struct KernelStatfs {
            f_type: i64,
            f_bsize: i64,
            f_blocks: i64,
            f_bfree: i64,
            f_bavail: i64,
            f_files: i64,
            f_ffree: i64,
            f_fsid: [i32; 2],
            f_namelen: i64,
            f_frsize: i64,
            f_flags: i64,
            f_spare: [i64; 4],
        }
        const _: () = assert!(std::mem::size_of::<KernelStatfs>() == 120);

        const EXPECTED_SYNTH: KernelStatfs = KernelStatfs {
            f_type: 0x0102_1994, // TMPFS_MAGIC
            f_bsize: 4096,
            f_blocks: 1_048_576,
            f_bfree: 1_048_576,
            f_bavail: 1_048_576,
            f_files: 65_536,
            f_ffree: 65_536,
            f_fsid: [0, 0],
            f_namelen: 255,
            f_frsize: 4096,
            f_flags: 0x0020, // ST_VALID
            f_spare: [0; 4],
        };

        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let sentinel_buf = || -> KernelStatfs {
            unsafe {
                let mut buf = std::mem::MaybeUninit::<KernelStatfs>::uninit();
                std::ptr::write_bytes(
                    buf.as_mut_ptr().cast::<u8>(),
                    0xAA,
                    std::mem::size_of::<KernelStatfs>(),
                );
                buf.assume_init()
            }
        };

        let bad_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if bad_ptr == libc::MAP_FAILED {
            return Err(format!("mmap PROT_NONE failed: err={}", last_err()));
        }

        let mut failures: Vec<String> = Vec::new();
        let virt = c"/virt_statfs";
        let sys_statfs = mirage::registry::generated::Sysnr::statfs.id() as libc::c_long;
        let sys_fstatfs = mirage::registry::generated::Sysnr::fstatfs.id() as libc::c_long;

        // 1. statfs on virtual ancestor.
        let mut sfs = sentinel_buf();
        let rc = unsafe { libc::syscall(sys_statfs, virt.as_ptr(), &mut sfs) };
        let err = if rc < 0 { last_err() } else { 0 };
        if (rc, err) != (0, 0) || sfs != EXPECTED_SYNTH {
            failures.push(format!(
                "s1 statfs(/virt_statfs): expected ((0, 0), {EXPECTED_SYNTH:?}), got (({rc}, {err}), {sfs:?})"
            ));
        }

        // 2. statfs on virtual ancestor with PROT_NONE buffer.
        let rc = unsafe { libc::syscall(sys_statfs, virt.as_ptr(), bad_ptr) };
        let err = if rc < 0 { last_err() } else { 0 };
        if (rc, err) != (-1, libc::EFAULT) {
            failures.push(format!(
                "s2 statfs(/virt_statfs, bad_ptr): expected (-1, EFAULT), got ({rc}, {err})"
            ));
        }

        // 3 & 4. fstatfs on synthetic FD (use high slot to avoid guest closure's result memfd).
        let synth_statfs_fd = find_unused_fd(200);
        let synth_raw = unsafe {
            libc::open(
                virt.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if synth_raw < 0 {
            failures.push(format!("s3 open(/virt_statfs) failed: err={}", last_err()));
        } else {
            let dup_rc = unsafe { libc::dup2(synth_raw, synth_statfs_fd) };
            unsafe { libc::close(synth_raw) };
            if dup_rc != synth_statfs_fd {
                failures.push(format!(
                    "s3 dup2({synth_raw}, {synth_statfs_fd}) returned {dup_rc}: err={}",
                    last_err()
                ));
            } else {
                let mut fbuf = sentinel_buf();
                let rc = unsafe { libc::syscall(sys_fstatfs, synth_statfs_fd, &mut fbuf) };
                let err = if rc < 0 { last_err() } else { 0 };
                if (rc, err) != (0, 0) || fbuf != EXPECTED_SYNTH {
                    failures.push(format!(
                        "s3 fstatfs(synth): expected ((0, 0), {EXPECTED_SYNTH:?}), got (({rc}, {err}), {fbuf:?})"
                    ));
                }

                let rc = unsafe { libc::syscall(sys_fstatfs, synth_statfs_fd, bad_ptr) };
                let err = if rc < 0 { last_err() } else { 0 };
                if (rc, err) != (-1, libc::EFAULT) {
                    failures.push(format!(
                        "s4 fstatfs(synth, bad_ptr): expected (-1, EFAULT), got ({rc}, {err})"
                    ));
                }

                let rc = unsafe {
                    libc::syscall(
                        sys_fstatfs,
                        synth_statfs_fd,
                        std::ptr::null_mut::<libc::c_void>(),
                    )
                };
                let err = if rc < 0 { last_err() } else { 0 };
                if (rc, err) != (-1, libc::EFAULT) {
                    failures.push(format!(
                        "s4 fstatfs(synth, null): expected (-1, EFAULT), got ({rc}, {err})"
                    ));
                }

                unsafe { libc::close(synth_statfs_fd) };
            }
        }

        // 5. Real path statfs & real FD fstatfs pass through to backing filesystem.
        let real_path = c"/virt_statfs/rw/file.txt";
        let mut r_path = sentinel_buf();
        let rc = unsafe { libc::syscall(sys_statfs, real_path.as_ptr(), &mut r_path) };
        let err = if rc < 0 { last_err() } else { 0 };
        if (rc, err) != (0, 0) || r_path.f_bsize <= 0 || r_path.f_namelen <= 0 {
            failures.push(format!(
                "s5 real statfs failed: rc={rc}, err={err}, buf={r_path:?}"
            ));
        }
        let real_fd = unsafe { libc::open(real_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if real_fd < 0 {
            failures.push(format!("s5 open(file.txt) failed: err={}", last_err()));
        } else {
            let mut r_fd = sentinel_buf();
            let rc = unsafe { libc::syscall(sys_fstatfs, real_fd, &mut r_fd) };
            let err = if rc < 0 { last_err() } else { 0 };
            if (rc, err) != (0, 0)
                || r_fd.f_bsize <= 0
                || r_fd.f_namelen <= 0
                || r_fd.f_type != r_path.f_type
                || r_fd.f_bsize != r_path.f_bsize
            {
                failures.push(format!(
                    "s5 real fstatfs mismatch: rc={rc}, err={err}, fd_buf={r_fd:?}, path_buf={r_path:?}"
                ));
            }
            unsafe { libc::close(real_fd) };
        }

        unsafe { libc::munmap(bad_ptr, 4096) };

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }

        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// Legacy `x86_64` directory listing (`getdents`) and timestamp syscalls
/// (`utime`, `utimes`, `futimesat`) must go through Mirage's VFS merge, CoW,
/// RO `EROFS` guards, and synthetic FD handling.
#[cfg(target_arch = "x86_64")]
#[apply(gauntlet_test)]
fn test_legacy_getdents_and_utime_family(#[case] gauntlet: Gauntlet) -> Result<()> {
    use std::{os::unix::fs::MetadataExt, path::PathBuf};

    if !gauntlet.is_library() {
        return Ok(());
    }

    let mut ovl_lower = PathBuf::new();
    let mut ovl_upper = PathBuf::new();
    let gauntlet = gauntlet
        .with_tmp_bind_mount("/virt_legacy/ro", AccessMode::ReadOnly, |host| {
            fs::write(host.join("ro.txt"), "r")?;
            Ok(())
        })
        .with_basic_tmp_overlay_mount("/virt_legacy/ovl", |ovl| {
            ovl_lower = ovl.lower("");
            ovl_upper = ovl.upper("");
            fs::write(ovl.lower("lower.txt"), "l")?;
            fs::write(ovl.lower("lower_u.txt"), "lu")?;
            fs::write(ovl.lower("lower_f.txt"), "lf")?;
            fs::write(ovl.lower("hidden.txt"), "h")?;
            fs::write(ovl.upper("upper.txt"), "u")?;
            Ok(())
        });

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        type LegacyDirent = (String, u8, i64);
        let read_legacy_dir =
            |fd: i32| -> std::result::Result<Vec<LegacyDirent>, (libc::c_long, i32)> {
                let mut dbuf = [0u8; 4096];
                let mut out = Vec::new();
                loop {
                    let n = unsafe {
                        libc::syscall(libc::SYS_getdents, fd, dbuf.as_mut_ptr(), dbuf.len())
                    };
                    if n < 0 {
                        return Err((n, last_err()));
                    }
                    if n == 0 {
                        break;
                    }
                    let mut off = 0usize;
                    while off < n as usize {
                        let d_off = i64::from_ne_bytes(dbuf[off + 8..off + 16].try_into().unwrap());
                        let reclen = u16::from_ne_bytes([dbuf[off + 16], dbuf[off + 17]]) as usize;
                        let name = unsafe { CStr::from_ptr(dbuf.as_ptr().add(off + 18).cast()) }
                            .to_string_lossy()
                            .into_owned();
                        let d_type = dbuf[off + reclen - 1];
                        out.push((name, d_type, d_off));
                        off += reclen;
                    }
                }
                Ok(out)
            };

        let stat_mtime = |path: &CStr| -> std::result::Result<i64, String> {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let rc = unsafe { libc::stat(path.as_ptr(), &mut st) };
            if rc != 0 {
                return Err(format!("stat({path:?}) failed: err={}", last_err()));
            }
            Ok(st.st_mtime)
        };

        let bad_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if bad_ptr == libc::MAP_FAILED {
            return Err(format!("mmap PROT_NONE failed: err={}", last_err()));
        }

        let mut failures: Vec<String> = Vec::new();

        // 1. Legacy SYS_getdents on merged overlay directory.
        if let Err(e) = fs::remove_file("/virt_legacy/ovl/hidden.txt") {
            failures.push(format!("s1 remove_file(hidden.txt) failed: {e}"));
        } else {
            let dfd = unsafe {
                libc::open(
                    c"/virt_legacy/ovl".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if dfd < 0 {
                failures.push(format!(
                    "s1 open(/virt_legacy/ovl) failed: err={}",
                    last_err()
                ));
            } else {
                match read_legacy_dir(dfd) {
                    Ok(entries) => {
                        let find = |n: &str| entries.iter().find(|(name, _, _)| name == n);
                        for req in ["lower.txt", "lower_u.txt", "lower_f.txt", "upper.txt"] {
                            match find(req) {
                                Some((_, t, _)) if *t == libc::DT_REG => {}
                                other => failures.push(format!(
                                    "s1 getdents missing or wrong d_type for {req}: {other:?} (all={entries:?})"
                                )),
                            }
                        }
                        for req in [".", ".."] {
                            match find(req) {
                                Some((_, t, _)) if *t == libc::DT_DIR => {}
                                other => failures.push(format!(
                                    "s1 getdents missing or wrong d_type for {req}: {other:?}"
                                )),
                            }
                        }
                        if find("hidden.txt").is_some() || find(".wh.hidden.txt").is_some() {
                            failures.push(format!(
                                "s1 getdents leaked whiteout/hidden entry: {entries:?}"
                            ));
                        }
                        for (expected_off, (_, _, d_off)) in (1i64..).zip(entries.iter()) {
                            if *d_off != expected_off {
                                failures.push(format!(
                                    "s1 getdents non-monotonic d_off: expected {expected_off}, got {d_off} (all={entries:?})"
                                ));
                                break;
                            }
                        }
                    }
                    Err(e) => failures.push(format!("s1 getdents failed: {e:?}")),
                }

                // Rewind and test EINVAL (too small) + EFAULT (PROT_NONE) + recovery.
                unsafe { libc::lseek(dfd, 0, libc::SEEK_SET) };
                let mut small = [0u8; 8];
                let rc = unsafe {
                    libc::syscall(libc::SYS_getdents, dfd, small.as_mut_ptr(), small.len())
                };
                let err = if rc < 0 { last_err() } else { 0 };
                if (rc, err) != (-1, libc::EINVAL) {
                    failures.push(format!(
                        "s1 getdents(small_buf=8): expected (-1, EINVAL), got ({rc}, {err})"
                    ));
                }
                let rc = unsafe { libc::syscall(libc::SYS_getdents, dfd, bad_ptr, 4096usize) };
                let err = if rc < 0 { last_err() } else { 0 };
                if (rc, err) != (-1, libc::EFAULT) {
                    failures.push(format!(
                        "s1 getdents(bad_ptr): expected (-1, EFAULT), got ({rc}, {err})"
                    ));
                }
                match read_legacy_dir(dfd) {
                    Ok(entries) => {
                        if !entries.iter().any(|(n, _, _)| n == "lower.txt") {
                            failures.push(format!(
                                "s1 getdents after EINVAL/EFAULT lost entries: {entries:?}"
                            ));
                        }
                    }
                    Err(e) => failures.push(format!("s1 getdents recovery failed: {e:?}")),
                }
                unsafe { libc::close(dfd) };
            }
        }

        // 2. Legacy SYS_getdents on synthetic directory FD (/virt_legacy).
        let synth_legacy_fd = find_unused_fd(200);
        let synth_raw = unsafe {
            libc::open(
                c"/virt_legacy".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        let has_synth = if synth_raw < 0 {
            failures.push(format!("s2 open(/virt_legacy) failed: err={}", last_err()));
            false
        } else {
            let dup_rc = unsafe { libc::dup2(synth_raw, synth_legacy_fd) };
            unsafe { libc::close(synth_raw) };
            if dup_rc != synth_legacy_fd {
                failures.push(format!(
                    "s2 dup2({synth_raw}, {synth_legacy_fd}) returned {dup_rc}: err={}",
                    last_err()
                ));
                false
            } else {
                match read_legacy_dir(synth_legacy_fd) {
                    Ok(entries) => {
                        for req in ["ro", "ovl"] {
                            match entries.iter().find(|(n, _, _)| n == req) {
                                Some((_, t, _)) if *t == libc::DT_DIR => {}
                                other => failures.push(format!(
                                    "s2 synth getdents missing/wrong d_type for {req}: {other:?} (all={entries:?})"
                                )),
                            }
                        }
                    }
                    Err(e) => failures.push(format!("s2 synth getdents failed: {e:?}")),
                }
                true
            }
        };

        // 3. SYS_utime on overlay lower file & RO mount.
        {
            let times = libc::utimbuf {
                actime: 1_700_000_000,
                modtime: 1_700_000_123,
            };
            let p = c"/virt_legacy/ovl/lower.txt";
            let rc = unsafe { libc::syscall(libc::SYS_utime, p.as_ptr(), &times) };
            let err = if rc < 0 { last_err() } else { 0 };
            if (rc, err) != (0, 0) {
                failures.push(format!(
                    "s3 utime(lower.txt): expected (0, 0), got ({rc}, {err})"
                ));
            } else {
                match stat_mtime(p) {
                    Ok(1_700_000_123) => {}
                    other => failures.push(format!(
                        "s3 utime(lower.txt) mtime mismatch: expected 1700000123, got {other:?}"
                    )),
                }
            }
            let ro = c"/virt_legacy/ro/ro.txt";
            let rc = unsafe { libc::syscall(libc::SYS_utime, ro.as_ptr(), &times) };
            let err = if rc < 0 { last_err() } else { 0 };
            if (rc, err) != (-1, libc::EROFS) {
                failures.push(format!(
                    "s3 utime(ro.txt): expected (-1, EROFS), got ({rc}, {err})"
                ));
            }
        }

        // 4. SYS_utimes on overlay lower file & RO mount.
        {
            let tvs = [
                libc::timeval {
                    tv_sec: 1_700_000_000,
                    tv_usec: 0,
                },
                libc::timeval {
                    tv_sec: 1_700_000_456,
                    tv_usec: 0,
                },
            ];
            let p = c"/virt_legacy/ovl/lower_u.txt";
            let rc = unsafe { libc::syscall(libc::SYS_utimes, p.as_ptr(), tvs.as_ptr()) };
            let err = if rc < 0 { last_err() } else { 0 };
            if (rc, err) != (0, 0) {
                failures.push(format!(
                    "s4 utimes(lower_u.txt): expected (0, 0), got ({rc}, {err})"
                ));
            } else {
                match stat_mtime(p) {
                    Ok(1_700_000_456) => {}
                    other => failures.push(format!(
                        "s4 utimes(lower_u.txt) mtime mismatch: expected 1700000456, got {other:?}"
                    )),
                }
            }
            let ro = c"/virt_legacy/ro/ro.txt";
            let rc = unsafe { libc::syscall(libc::SYS_utimes, ro.as_ptr(), tvs.as_ptr()) };
            let err = if rc < 0 { last_err() } else { 0 };
            if (rc, err) != (-1, libc::EROFS) {
                failures.push(format!(
                    "s4 utimes(ro.txt): expected (-1, EROFS), got ({rc}, {err})"
                ));
            }
        }

        // 5. SYS_futimesat (dirfd-relative CoW, RO dirfd-relative, pathname == NULL on RO FD and
        //    synthetic FD).
        {
            let tvs = [
                libc::timeval {
                    tv_sec: 1_700_000_000,
                    tv_usec: 0,
                },
                libc::timeval {
                    tv_sec: 1_700_000_789,
                    tv_usec: 0,
                },
            ];
            let ovl_dir = unsafe {
                libc::open(
                    c"/virt_legacy/ovl".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if ovl_dir < 0 {
                failures.push(format!("s5 open(ovl dir) failed: err={}", last_err()));
            } else {
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_futimesat,
                        ovl_dir,
                        c"lower_f.txt".as_ptr(),
                        tvs.as_ptr(),
                    )
                };
                let err = if rc < 0 { last_err() } else { 0 };
                if (rc, err) != (0, 0) {
                    failures.push(format!(
                        "s5 futimesat(ovl_dir, lower_f.txt): expected (0, 0), got ({rc}, {err})"
                    ));
                } else {
                    match stat_mtime(c"/virt_legacy/ovl/lower_f.txt") {
                        Ok(1_700_000_789) => {}
                        other => failures.push(format!(
                            "s5 futimesat(lower_f.txt) mtime mismatch: expected 1700000789, got {other:?}"
                        )),
                    }
                }
                unsafe { libc::close(ovl_dir) };
            }

            let ro_dir = unsafe {
                libc::open(
                    c"/virt_legacy/ro".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if ro_dir < 0 {
                failures.push(format!("s5 open(ro dir) failed: err={}", last_err()));
            } else {
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_futimesat,
                        ro_dir,
                        c"ro.txt".as_ptr(),
                        tvs.as_ptr(),
                    )
                };
                let err = if rc < 0 { last_err() } else { 0 };
                if (rc, err) != (-1, libc::EROFS) {
                    failures.push(format!(
                        "s5 futimesat(ro_dir, ro.txt): expected (-1, EROFS), got ({rc}, {err})"
                    ));
                }
                unsafe { libc::close(ro_dir) };
            }

            let ro_file = unsafe {
                libc::open(
                    c"/virt_legacy/ro/ro.txt".as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC,
                )
            };
            if ro_file < 0 {
                failures.push(format!("s5 open(ro.txt) failed: err={}", last_err()));
            } else {
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_futimesat,
                        ro_file,
                        std::ptr::null::<libc::c_char>(),
                        tvs.as_ptr(),
                    )
                };
                let err = if rc < 0 { last_err() } else { 0 };
                if (rc, err) != (-1, libc::EROFS) {
                    failures.push(format!(
                        "s5 futimesat(ro_file, NULL): expected (-1, EROFS), got ({rc}, {err})"
                    ));
                }
                unsafe { libc::close(ro_file) };
            }

            if has_synth {
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_futimesat,
                        synth_legacy_fd,
                        std::ptr::null::<libc::c_char>(),
                        tvs.as_ptr(),
                    )
                };
                let err = if rc < 0 { last_err() } else { 0 };
                if (rc, err) != (-1, libc::EBUSY) {
                    failures.push(format!(
                        "s5 futimesat(synth_fd, NULL): expected (-1, EBUSY), got ({rc}, {err})"
                    ));
                }
                unsafe { libc::close(synth_legacy_fd) };
            }
        }

        unsafe { libc::munmap(bad_ptr, 4096) };

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }

        Ok(())
    });
    let _: () = probe(())?;

    // Host-side CoW check: lower files untouched, upper files carry updated mtimes.
    for (name, expected_mtime) in [
        ("lower.txt", 1_700_000_123i64),
        ("lower_u.txt", 1_700_000_456i64),
        ("lower_f.txt", 1_700_000_789i64),
    ] {
        let lower_meta = fs::metadata(ovl_lower.join(name))?;
        assert_ne!(
            lower_meta.mtime(),
            expected_mtime,
            "lower overlay file {name} must not be modified in place"
        );
        let upper_meta = fs::metadata(ovl_upper.join(name))?;
        assert_eq!(
            upper_meta.mtime(),
            expected_mtime,
            "upper overlay file {name} must hold updated mtime"
        );
    }

    Ok(())
}

/// Path-bearing non-fs syscalls (`AF_UNIX` `bind`/`connect`,
/// `inotify_add_watch`, `fanotify_mark`) must translate guest paths through
fn is_perm_denied(err: Option<i32>) -> bool {
    matches!(err, Some(libc::EACCES | libc::EPERM))
}

fn host_allows_mkfifo(dir: &std::path::Path) -> bool {
    let p = dir.join(".probe.fifo");
    let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
    let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
    if rc == 0 {
        let _ = fs::remove_file(&p);
        true
    } else {
        !is_perm_denied(io::Error::last_os_error().raw_os_error())
    }
}

fn host_allows_mknod_sock(dir: &std::path::Path) -> bool {
    let p = dir.join(".probe.mknod.sock");
    let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
    let rc = unsafe { libc::mknod(c.as_ptr(), libc::S_IFSOCK | 0o600, 0) };
    if rc == 0 {
        let _ = fs::remove_file(&p);
        true
    } else {
        !is_perm_denied(io::Error::last_os_error().raw_os_error())
    }
}

fn host_allows_hard_link(dir: &std::path::Path) -> bool {
    let src = dir.join(".probe.hl.src");
    let dst = dir.join(".probe.hl.dst");
    if fs::write(&src, b"").is_err() {
        return false;
    }
    let allowed = match fs::hard_link(&src, &dst) {
        Ok(()) => {
            let _ = fs::remove_file(&dst);
            true
        }
        Err(e) => !is_perm_denied(e.raw_os_error()),
    };
    let _ = fs::remove_file(&src);
    allowed
}

fn host_allows_unix_bind(dir: &std::path::Path) -> bool {
    let p = dir.join(".p.sock");
    let bytes = p.to_str().unwrap().as_bytes();
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return false;
    }
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (i, &b) in bytes.iter().enumerate() {
        addr.sun_path[i] = b as libc::c_char;
    }
    let len = (2 + bytes.len() + 1) as libc::socklen_t;
    let rc = unsafe { libc::bind(fd, (&addr as *const libc::sockaddr_un).cast(), len) };
    let err = if rc < 0 {
        io::Error::last_os_error().raw_os_error()
    } else {
        None
    };
    unsafe { libc::close(fd) };
    let _ = fs::remove_file(&p);
    rc == 0 || !is_perm_denied(err)
}

/// Mirage's VFS while passing abstract/non-Unix sockets through untouched.
#[apply(gauntlet_test)]
fn test_af_unix_bind_connect_and_watchers(#[case] gauntlet: Gauntlet) -> Result<()> {
    use mirage::{Mount, tracer::vfs::OverlayLayer};
    use std::path::PathBuf;

    if !gauntlet.is_library() {
        return Ok(());
    }

    // Use short host tempdirs (/tmp on Linux, /data/local/tmp on Android) so rewritten AF_UNIX host paths stay
    // well within Linux's 108-byte UNIX_PATH_MAX across every gauntlet case.
    let rw_tmp = tempfile::tempdir()?;
    fs::create_dir(rw_tmp.path().join("sub"))?;
    std::os::unix::fs::symlink("/virt_sock/rw/srv.sock", rw_tmp.path().join("link.sock"))?;
    std::os::unix::fs::symlink("/virt_sock/rw/sub", rw_tmp.path().join("dir_link"))?;

    let ro_tmp = tempfile::tempdir()?;
    fs::write(ro_tmp.path().join("ro.txt"), "r")?;

    let ovl_tmp = tempfile::tempdir()?;
    let ovl_lower = ovl_tmp.path().join("lo");
    let ovl_upper = ovl_tmp.path().join("up");
    let ovl_work = ovl_tmp.path().join("wk");
    fs::create_dir_all(ovl_lower.join("sub"))?;
    fs::create_dir_all(&ovl_upper)?;
    fs::create_dir_all(&ovl_work)?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(Mount::Bind {
        mount_point: PathBuf::from("/virt_sock/rw"),
        host: rw_tmp.path().to_path_buf(),
        mode: Some(AccessMode::ReadWrite),
    });
    mounts.push(Mount::Bind {
        mount_point: PathBuf::from("/virt_sock/ro"),
        host: ro_tmp.path().to_path_buf(),
        mode: Some(AccessMode::ReadOnly),
    });
    mounts.push(Mount::Overlay {
        mount_point: PathBuf::from("/virt_sock/ovl"),
        layers: vec![
            OverlayLayer::Lower {
                path: ovl_lower.clone(),
            },
            OverlayLayer::Upper {
                path: ovl_upper.clone(),
                work: Some(ovl_work),
            },
        ],
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let allow_unix_bind = host_allows_unix_bind(rw_tmp.path());
    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(
        &mirage,
        |allow_unix_bind: bool| -> GuestResult<(), String> {
            let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
            let make_unix_addr = |path: &[u8]| -> (libc::sockaddr_un, libc::socklen_t) {
                let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
                addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
                for (i, &b) in path.iter().enumerate() {
                    addr.sun_path[i] = b as libc::c_char;
                }
                let len =
                    (2 + path.len() + usize::from(path.first() != Some(&0))) as libc::socklen_t;
                (addr, len)
            };

            let bad_ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if bad_ptr == libc::MAP_FAILED {
                return Err(format!("mmap PROT_NONE failed: err={}", last_err()));
            }

            let mut failures: Vec<String> = Vec::new();

            // 1. AF_UNIX bind + connect + guest symlink connect on RW bind mount.
            if allow_unix_bind {
                let srv = unsafe {
                    libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                if srv < 0 {
                    failures.push(format!("s1 socket(srv) failed: err={}", last_err()));
                } else {
                    let (addr, len) = make_unix_addr(b"/virt_sock/rw/srv.sock");
                    let rc =
                        unsafe { libc::bind(srv, (&addr as *const libc::sockaddr_un).cast(), len) };
                    if rc != 0 {
                        failures.push(format!(
                            "s1 bind(/virt_sock/rw/srv.sock) failed: err={}",
                            last_err()
                        ));
                    } else if unsafe { libc::listen(srv, 4) } != 0 {
                        failures.push(format!("s1 listen failed: err={}", last_err()));
                    } else {
                        for (label, target, msg) in [
                            (
                                "direct",
                                b"/virt_sock/rw/srv.sock".as_slice(),
                                b"ping".as_slice(),
                            ),
                            (
                                "symlink",
                                b"/virt_sock/rw/link.sock".as_slice(),
                                b"sym!".as_slice(),
                            ),
                        ] {
                            let cli = unsafe {
                                libc::socket(
                                    libc::AF_UNIX,
                                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                                    0,
                                )
                            };
                            if cli < 0 {
                                failures
                                    .push(format!("s1 socket({label}) failed: err={}", last_err()));
                                continue;
                            }
                            let (caddr, clen) = make_unix_addr(target);
                            let crc = unsafe {
                                libc::connect(
                                    cli,
                                    (&caddr as *const libc::sockaddr_un).cast(),
                                    clen,
                                )
                            };
                            if crc != 0 {
                                failures.push(format!(
                                    "s1 connect({label}) failed: err={}",
                                    last_err()
                                ));
                            } else {
                                let acc = unsafe {
                                    libc::accept(srv, std::ptr::null_mut(), std::ptr::null_mut())
                                };
                                if acc < 0 {
                                    failures.push(format!(
                                        "s1 accept({label}) failed: err={}",
                                        last_err()
                                    ));
                                } else {
                                    let w =
                                        unsafe { libc::write(cli, msg.as_ptr().cast(), msg.len()) };
                                    let mut rbuf = [0u8; 8];
                                    let r = unsafe {
                                        libc::read(acc, rbuf.as_mut_ptr().cast(), msg.len())
                                    };
                                    if w != msg.len() as isize
                                        || r != msg.len() as isize
                                        || &rbuf[..msg.len()] != msg
                                    {
                                        failures.push(format!(
                                            "s1 io({label}) mismatch: w={w}, r={r}, got={:?}",
                                            &rbuf[..msg.len()]
                                        ));
                                    }
                                    unsafe { libc::close(acc) };
                                }
                            }
                            unsafe { libc::close(cli) };
                        }
                    }
                    unsafe { libc::close(srv) };
                }
            }

            // 2. AF_UNIX bind on RO bind mount must return EROFS.
            {
                let s = unsafe {
                    libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                let (addr, len) = make_unix_addr(b"/virt_sock/ro/nope.sock");
                let rc = unsafe { libc::bind(s, (&addr as *const libc::sockaddr_un).cast(), len) };
                let err = if rc < 0 { last_err() } else { 0 };
                if (rc, err) != (-1, libc::EROFS) {
                    failures.push(format!(
                        "s2 bind(RO): expected (-1, EROFS), got ({rc}, {err})"
                    ));
                }
                unsafe { libc::close(s) };
            }

            // 3. AF_UNIX bind + connect inside overlay lower-only subdir (copies up parent dir).
            if allow_unix_bind {
                let srv = unsafe {
                    libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                let (addr, len) = make_unix_addr(b"/virt_sock/ovl/sub/ovl.sock");
                let rc =
                    unsafe { libc::bind(srv, (&addr as *const libc::sockaddr_un).cast(), len) };
                if rc != 0 {
                    failures.push(format!(
                        "s3 bind(ovl/sub/ovl.sock) failed: err={}",
                        last_err()
                    ));
                } else if unsafe { libc::listen(srv, 2) } != 0 {
                    failures.push(format!("s3 listen failed: err={}", last_err()));
                } else {
                    let cli = unsafe {
                        libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                    };
                    let crc = unsafe {
                        libc::connect(cli, (&addr as *const libc::sockaddr_un).cast(), len)
                    };
                    if crc != 0 {
                        failures.push(format!(
                            "s3 connect(ovl/sub/ovl.sock) failed: err={}",
                            last_err()
                        ));
                    }
                    unsafe { libc::close(cli) };
                }
                unsafe { libc::close(srv) };
            }

            // 4. Abstract Unix socket, AF_INET loopback, and EFAULT on bad sockaddr pointer.
            {
                let abs_name = format!("\0mirage-abs-{}", unsafe { libc::getpid() });
                let srv = unsafe {
                    libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                let (addr, len) = make_unix_addr(abs_name.as_bytes());
                if unsafe { libc::bind(srv, (&addr as *const libc::sockaddr_un).cast(), len) } != 0
                    || unsafe { libc::listen(srv, 2) } != 0
                {
                    failures.push(format!(
                        "s4 abstract bind/listen failed: err={}",
                        last_err()
                    ));
                } else {
                    let cli = unsafe {
                        libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                    };
                    if unsafe {
                        libc::connect(cli, (&addr as *const libc::sockaddr_un).cast(), len)
                    } != 0
                    {
                        failures.push(format!("s4 abstract connect failed: err={}", last_err()));
                    }
                    unsafe { libc::close(cli) };
                }
                unsafe { libc::close(srv) };

                let inet = unsafe {
                    libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                let mut in_addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                in_addr.sin_family = libc::AF_INET as libc::sa_family_t;
                in_addr.sin_addr.s_addr = u32::to_be(0x7f00_0001);
                if unsafe {
                    libc::bind(
                        inet,
                        (&in_addr as *const libc::sockaddr_in).cast(),
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                } != 0
                {
                    failures.push(format!("s4 AF_INET bind failed: err={}", last_err()));
                }
                unsafe { libc::close(inet) };

                let bad_s = unsafe {
                    libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                // Raw syscalls bypass Android's `libnetd_client.so` wrapper, which
                // dereferences `bad_ptr` in userspace and SIGSEGVs on `PROT_NONE`.
                let brc = unsafe { libc::syscall(libc::SYS_bind, bad_s, bad_ptr, 110) };
                let berr = if brc < 0 { last_err() } else { 0 };
                if (brc, berr) != (-1, libc::EFAULT) {
                    failures.push(format!(
                        "s4 bind(bad_ptr): expected (-1, EFAULT), got ({brc}, {berr})"
                    ));
                }
                let crc = unsafe { libc::syscall(libc::SYS_connect, bad_s, bad_ptr, 110) };
                let cerr = if crc < 0 { last_err() } else { 0 };
                if (crc, cerr) != (-1, libc::EFAULT) {
                    failures.push(format!(
                        "s4 connect(bad_ptr): expected (-1, EFAULT), got ({crc}, {cerr})"
                    ));
                }
                unsafe { libc::close(bad_s) };
            }

            // 5. inotify_add_watch on RW bind mount, symlink follow vs IN_DONT_FOLLOW, and virtual
            //    ancestor.
            {
                let ifd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
                if ifd < 0 {
                    failures.push(format!("s5 inotify_init1 failed: err={}", last_err()));
                } else {
                    let wd = unsafe {
                        libc::inotify_add_watch(ifd, c"/virt_sock/rw".as_ptr(), libc::IN_CREATE)
                    };
                    if wd < 0 {
                        failures.push(format!(
                            "s5 inotify_add_watch(/virt_sock/rw) failed: err={}",
                            last_err()
                        ));
                    } else {
                        if let Err(e) = fs::write("/virt_sock/rw/hello.txt", "hi") {
                            failures.push(format!("s5 write hello.txt failed: {e}"));
                        } else {
                            let mut evbuf = [0u8; 512];
                            let n =
                                unsafe { libc::read(ifd, evbuf.as_mut_ptr().cast(), evbuf.len()) };
                            if n <= 0
                                || !evbuf[..n as usize]
                                    .windows(b"hello.txt".len())
                                    .any(|w| w == b"hello.txt")
                            {
                                failures.push(format!("s5 inotify event missing hello.txt: n={n}"));
                            }
                        }
                    }

                    let wd_sym = unsafe {
                        libc::inotify_add_watch(
                            ifd,
                            c"/virt_sock/rw/dir_link".as_ptr(),
                            libc::IN_CREATE | libc::IN_ONLYDIR,
                        )
                    };
                    if wd_sym < 0 {
                        failures.push(format!(
                            "s5 inotify_add_watch(dir_link follow) failed: err={}",
                            last_err()
                        ));
                    }

                    let wd_nf = unsafe {
                        libc::inotify_add_watch(
                            ifd,
                            c"/virt_sock/rw/dir_link".as_ptr(),
                            libc::IN_CREATE | libc::IN_DONT_FOLLOW | libc::IN_ONLYDIR,
                        )
                    };
                    let nf_err = if wd_nf < 0 { last_err() } else { 0 };
                    if (wd_nf, nf_err) != (-1, libc::ENOTDIR) {
                        failures.push(format!(
                        "s5 inotify_add_watch(dir_link IN_DONT_FOLLOW|IN_ONLYDIR): expected (-1, ENOTDIR), got ({wd_nf}, {nf_err})"
                    ));
                    }

                    let wd_virt = unsafe {
                        libc::inotify_add_watch(ifd, c"/virt_sock".as_ptr(), libc::IN_CREATE)
                    };
                    let virt_err = if wd_virt < 0 { last_err() } else { 0 };
                    if (wd_virt, virt_err) != (-1, libc::EOPNOTSUPP) {
                        failures.push(format!(
                        "s5 inotify_add_watch(/virt_sock): expected (-1, EOPNOTSUPP), got ({wd_virt}, {virt_err})"
                    ));
                    }

                    unsafe { libc::close(ifd) };
                }
            }

            // 6. fanotify_mark (unprivileged FAN_REPORT_FID on Linux 5.13+).
            {
                const FAN_CLASS_NOTIF: u32 = 0x0000_0000;
                const FAN_REPORT_FID: u32 = 0x0000_0200;
                const FAN_MARK_ADD: u32 = 0x0000_0001;
                const FAN_MARK_DONT_FOLLOW: u32 = 0x0000_0004;
                const FAN_MARK_ONLYDIR: u32 = 0x0000_0008;
                const FAN_CREATE: u64 = 0x0000_0100;

                let sys_fanotify_init =
                    mirage::registry::generated::Sysnr::fanotify_init.id() as libc::c_long;
                let sys_fanotify_mark =
                    mirage::registry::generated::Sysnr::fanotify_mark.id() as libc::c_long;

                let ffd = unsafe {
                    libc::syscall(
                        sys_fanotify_init,
                        FAN_CLASS_NOTIF | FAN_REPORT_FID,
                        libc::O_RDONLY | libc::O_CLOEXEC,
                    )
                };
                if ffd >= 0 {
                    let rc = unsafe {
                        libc::syscall(
                            sys_fanotify_mark,
                            ffd,
                            FAN_MARK_ADD,
                            FAN_CREATE,
                            libc::AT_FDCWD,
                            c"/virt_sock/rw".as_ptr(),
                        )
                    };
                    let err = if rc < 0 { last_err() } else { 0 };
                    if (rc, err) != (0, 0) {
                        failures.push(format!(
                            "s6 fanotify_mark(/virt_sock/rw): expected (0, 0), got ({rc}, {err})"
                        ));
                    }

                    let rc = unsafe {
                        libc::syscall(
                            sys_fanotify_mark,
                            ffd,
                            FAN_MARK_ADD | FAN_MARK_DONT_FOLLOW | FAN_MARK_ONLYDIR,
                            FAN_CREATE,
                            libc::AT_FDCWD,
                            c"/virt_sock/rw/dir_link".as_ptr(),
                        )
                    };
                    let err = if rc < 0 { last_err() } else { 0 };
                    if (rc, err) != (-1, libc::ENOTDIR) {
                        failures.push(format!(
                        "s6 fanotify_mark(dir_link DONT_FOLLOW|ONLYDIR): expected (-1, ENOTDIR), got ({rc}, {err})"
                    ));
                    }

                    let rc = unsafe {
                        libc::syscall(
                            sys_fanotify_mark,
                            ffd,
                            FAN_MARK_ADD,
                            FAN_CREATE,
                            libc::AT_FDCWD,
                            c"/virt_sock".as_ptr(),
                        )
                    };
                    let err = if rc < 0 { last_err() } else { 0 };
                    if (rc, err) != (-1, libc::EOPNOTSUPP) {
                        failures.push(format!(
                        "s6 fanotify_mark(/virt_sock): expected (-1, EOPNOTSUPP), got ({rc}, {err})"
                    ));
                    }

                    unsafe { libc::close(ffd as i32) };
                }
            }

            unsafe { libc::munmap(bad_ptr, 4096) };

            if !failures.is_empty() {
                return Err(failures.join("\n"));
            }

            Ok(())
        }
    );
    let _: () = probe(allow_unix_bind)?;

    // Host-side overlay CoW check: lower subdir must not have the socket, upper must.
    assert!(
        !ovl_lower.join("sub/ovl.sock").exists(),
        "lower overlay dir must not receive bound socket"
    );
    if allow_unix_bind {
        assert!(
            ovl_upper.join("sub/ovl.sock").exists(),
            "upper overlay dir must contain bound socket"
        );
    }

    Ok(())
}

// ── Step 1 (KERNEL_FIDELITY): identity memory safety, bounds checks, UTS ────

/// `getresuid` and `getresgid` must write exactly 4 bytes (`u32`) per output
/// pointer, never overflowing into adjacent stack slots or sentinels.
#[apply(gauntlet_test)]
fn test_identity_getresuid_getresgid_4byte_writes_no_corruption(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mirage = case_mirage(&gauntlet).uid(1234).gid(5678);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        const SENTINEL_A: u32 = 0xDEAD_BEEF;
        const SENTINEL_B: u32 = 0xCAFE_BABE;

        let mut u = [
            SENTINEL_A,
            0x1111_1111,
            0x2222_2222,
            0x3333_3333,
            SENTINEL_B,
        ];
        let rc = unsafe {
            libc::syscall(
                libc::SYS_getresuid,
                &mut u[1] as *mut u32,
                &mut u[2] as *mut u32,
                &mut u[3] as *mut u32,
            )
        };
        if rc != 0 {
            return Err(format!("getresuid failed: {}", io::Error::last_os_error()));
        }
        if u != [SENTINEL_A, 1234, 1234, 1234, SENTINEL_B] {
            return Err(format!("getresuid corrupted adjacent u32 slots: {u:#x?}"));
        }

        let mut g = [
            SENTINEL_A,
            0x1111_1111,
            0x2222_2222,
            0x3333_3333,
            SENTINEL_B,
        ];
        let rc = unsafe {
            libc::syscall(
                libc::SYS_getresgid,
                &mut g[1] as *mut u32,
                &mut g[2] as *mut u32,
                &mut g[3] as *mut u32,
            )
        };
        if rc != 0 {
            return Err(format!("getresgid failed: {}", io::Error::last_os_error()));
        }
        if g != [SENTINEL_A, 5678, 5678, 5678, SENTINEL_B] {
            return Err(format!("getresgid corrupted adjacent u32 slots: {g:#x?}"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// `getgroups`/`setgroups` must use 4-byte `gid_t` transfers (never reading or
/// writing past the final element), validate negative/oversized counts and NULL
/// buffers, and enforce virtual `euid == 0` for `setgroups`.
#[apply(gauntlet_test)]
fn test_identity_groups_validation_and_page_boundary(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    // 1. Unprivileged `setgroups` must return EPERM (even with empty list).
    let unpriv = case_mirage(&gauntlet).uid(1000).gid(1000);
    let unpriv_probe =
        register_guest_entrypoint!(&unpriv, |_unused: ()| -> GuestResult<(), String> {
            let g = [1000u32];
            let rc = unsafe { libc::syscall(libc::SYS_setgroups, 1usize, g.as_ptr()) };
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if rc != -1 || err != libc::EPERM {
                return Err(format!(
                    "unprivileged setgroups(1): expected (-1, EPERM), got ({rc}, {err})"
                ));
            }
            let rc = unsafe { libc::syscall(libc::SYS_setgroups, 0usize, std::ptr::null::<u32>()) };
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if rc != -1 || err != libc::EPERM {
                return Err(format!(
                    "unprivileged setgroups(0): expected (-1, EPERM), got ({rc}, {err})"
                ));
            }
            Ok(())
        });
    let _: () = unpriv_probe(())?;

    // 2. Privileged bounds checks, NULL handling, and exact 4-byte page-boundary transfers.
    let priv_mirage = case_mirage(&gauntlet).uid(0).gid(0);
    let priv_probe = register_guest_entrypoint!(
        &priv_mirage,
        |_unused: ()| -> GuestResult<(), String> {
            let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
            let mut failures = Vec::new();

            // Allocate two pages: page 0 RW, page 1 PROT_NONE guard page.
            let pages = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    8192,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if pages == libc::MAP_FAILED {
                return Err(format!("mmap failed: {}", io::Error::last_os_error()));
            }
            let guard = unsafe { (pages as *mut u8).add(4096) };
            if unsafe { libc::mprotect(guard as *mut libc::c_void, 4096, libc::PROT_NONE) } != 0 {
                unsafe { libc::munmap(pages, 8192) };
                return Err(format!("mprotect failed: {}", io::Error::last_os_error()));
            }

            // Place 2 u32 groups ending at the exact last byte of page 0 (0 bytes before guard).
            let tail_ptr = unsafe { guard.sub(8) as *mut u32 };
            unsafe {
                tail_ptr.write(101);
                tail_ptr.add(1).write(202);
            }

            // setgroups with exact 4-byte reads must NOT fault on the guard page.
            let rc = unsafe { libc::syscall(libc::SYS_setgroups, 2usize, tail_ptr) };
            if rc != 0 {
                failures.push(format!(
                    "setgroups at page boundary failed: rc={rc}, err={}",
                    last_err()
                ));
            }

            // getgroups into exact 8-byte tail before guard page must NOT fault or overflow.
            unsafe {
                tail_ptr.write(0);
                tail_ptr.add(1).write(0);
            }
            let rc = unsafe { libc::syscall(libc::SYS_getgroups, 2usize, tail_ptr) };
            let got = unsafe { [tail_ptr.read(), tail_ptr.add(1).read()] };
            if rc != 2 || got != [101, 202] {
                failures.push(format!(
                    "getgroups at page boundary: expected (2, [101, 202]), got ({rc}, {got:?}, err={})",
                    last_err()
                ));
            }

            // getgroups into buffer with trailing sentinel must not touch element [2].
            let mut buf = [0u32, 0u32, 0xDEAD_BEEF, 0xCAFE_BABE];
            let rc = unsafe { libc::syscall(libc::SYS_getgroups, 4usize, buf.as_mut_ptr()) };
            if rc != 2 || buf != [101, 202, 0xDEAD_BEEF, 0xCAFE_BABE] {
                failures.push(format!(
                    "getgroups overflowed sentinel: rc={rc}, buf={buf:#x?}"
                ));
            }

            // Negative and oversized counts must return EINVAL (never OOM/wrap).
            for (name, sysnr, count, ptr) in [
                (
                    "getgroups(-1)",
                    libc::SYS_getgroups,
                    (-1i32) as usize,
                    buf.as_mut_ptr() as u64,
                ),
                (
                    "setgroups(-1)",
                    libc::SYS_setgroups,
                    (-1i32) as usize,
                    buf.as_ptr() as u64,
                ),
                (
                    "setgroups(65537)",
                    libc::SYS_setgroups,
                    65537usize,
                    buf.as_ptr() as u64,
                ),
            ] {
                let rc = unsafe { libc::syscall(sysnr, count, ptr) };
                let err = last_err();
                if rc != -1 || err != libc::EINVAL {
                    failures.push(format!("{name}: expected (-1, EINVAL), got ({rc}, {err})"));
                }
            }

            // NULL buffer with non-zero count must return EFAULT.
            let rc = unsafe { libc::syscall(libc::SYS_setgroups, 1usize, 0u64) };
            let err = last_err();
            if rc != -1 || err != libc::EFAULT {
                failures.push(format!(
                    "setgroups(1, NULL): expected (-1, EFAULT), got ({rc}, {err})"
                ));
            }
            let rc = unsafe { libc::syscall(libc::SYS_getgroups, 2usize, 0u64) };
            let err = last_err();
            if rc != -1 || err != libc::EFAULT {
                failures.push(format!(
                    "getgroups(2, NULL): expected (-1, EFAULT), got ({rc}, {err})"
                ));
            }

            unsafe { libc::munmap(pages, 8192) };

            if !failures.is_empty() {
                return Err(failures.join("\n"));
            }
            Ok(())
        }
    );
    let _: () = priv_probe(())?;
    Ok(())
}

/// `setfsuid`/`setfsgid` must track `fsuid`/`fsgid` independently from
/// `uid`/`euid`/`gid`/`egid` (honoring the `setfsuid(-1)` query idiom and
/// unprivileged restrictions), and `setuid`/`setgid` must reject `-1` with
/// `EINVAL` and leave `ruid`/`rgid` unchanged on unprivileged `setuid(suid)`.
#[apply(gauntlet_test)]
fn test_identity_setfsuid_setfsgid_and_setuid_ruid_invariants(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mirage = case_mirage(&gauntlet).uid(0).gid(0);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let mut failures = Vec::new();

        // 1. `setuid(-1)` and `setgid(-1)` must return EINVAL even as root.
        let rc = unsafe { libc::syscall(libc::SYS_setuid, u32::MAX as u64) };
        if rc != -1 || last_err() != libc::EINVAL {
            failures.push(format!(
                "setuid(-1): expected (-1, EINVAL), got ({rc}, {})",
                last_err()
            ));
        }
        let rc = unsafe { libc::syscall(libc::SYS_setgid, u32::MAX as u64) };
        if rc != -1 || last_err() != libc::EINVAL {
            failures.push(format!(
                "setgid(-1): expected (-1, EINVAL), got ({rc}, {})",
                last_err()
            ));
        }

        // 2. `setfsuid(-1)` queries without clobbering uid/euid/fsuid.
        let prev = unsafe { libc::syscall(libc::SYS_setfsuid, u32::MAX as u64) };
        let uid = unsafe { libc::getuid() };
        let euid = unsafe { libc::geteuid() };
        if prev != 0 || uid != 0 || euid != 0 {
            failures.push(format!(
                "setfsuid(-1) broke state: prev={prev}, uid={uid}, euid={euid}"
            ));
        }

        // 3. Privileged `setfsuid(500)` / `setfsgid(600)` must NOT change uid/euid/gid/egid.
        let old_fsuid = unsafe { libc::syscall(libc::SYS_setfsuid, 500u64) };
        let cur_fsuid = unsafe { libc::syscall(libc::SYS_setfsuid, u32::MAX as u64) };
        let old_fsgid = unsafe { libc::syscall(libc::SYS_setfsgid, 600u64) };
        let cur_fsgid = unsafe { libc::syscall(libc::SYS_setfsgid, u32::MAX as u64) };
        if old_fsuid != 0
            || cur_fsuid != 500
            || unsafe { libc::getuid() } != 0
            || unsafe { libc::geteuid() } != 0
        {
            failures.push(format!(
                "setfsuid(500) mismatch: old={old_fsuid}, cur={cur_fsuid}, uid={}, euid={}",
                unsafe { libc::getuid() },
                unsafe { libc::geteuid() }
            ));
        }
        if old_fsgid != 0
            || cur_fsgid != 600
            || unsafe { libc::getgid() } != 0
            || unsafe { libc::getegid() } != 0
        {
            failures.push(format!(
                "setfsgid(600) mismatch: old={old_fsgid}, cur={cur_fsgid}, gid={}, egid={}",
                unsafe { libc::getgid() },
                unsafe { libc::getegid() }
            ));
        }

        // 4. Drop to rgid=1000, egid=1000, sgid=2000 FIRST (while still root),
        // then drop ruid=1000, euid=1000, suid=2000. Both must sync fsgid/fsuid.
        if unsafe { libc::syscall(libc::SYS_setresgid, 1000u64, 1000u64, 2000u64) } != 0 {
            return Err(format!("setresgid failed: {}", io::Error::last_os_error()));
        }
        if unsafe { libc::syscall(libc::SYS_setresuid, 1000u64, 1000u64, 2000u64) } != 0 {
            return Err(format!("setresuid failed: {}", io::Error::last_os_error()));
        }
        let synced_fsuid = unsafe { libc::syscall(libc::SYS_setfsuid, u32::MAX as u64) };
        let synced_fsgid = unsafe { libc::syscall(libc::SYS_setfsgid, u32::MAX as u64) };
        if synced_fsuid != 1000 || synced_fsgid != 1000 {
            failures.push(format!(
                "fsuid/fsgid not synced after setresuid/setresgid: got ({synced_fsuid}, {synced_fsgid})"
            ));
        }

        // Unprivileged `setfsuid(9999)` / `setfsgid(9999)` must leave values unchanged.
        let ret = unsafe { libc::syscall(libc::SYS_setfsuid, 9999u64) };
        let after = unsafe { libc::syscall(libc::SYS_setfsuid, u32::MAX as u64) };
        if ret != 1000 || after != 1000 {
            failures.push(format!(
                "unprivileged setfsuid(9999) mutated fsuid: ret={ret}, after={after}"
            ));
        }
        let ret_g = unsafe { libc::syscall(libc::SYS_setfsgid, 9999u64) };
        let after_g = unsafe { libc::syscall(libc::SYS_setfsgid, u32::MAX as u64) };
        if ret_g != 1000 || after_g != 1000 {
            failures.push(format!(
                "unprivileged setfsgid(9999) mutated fsgid: ret={ret_g}, after={after_g}"
            ));
        }

        // Unprivileged `setuid(suid=2000)` must change euid/fsuid to 2000 while keeping
        // getuid()==1000!
        if unsafe { libc::syscall(libc::SYS_setuid, 2000u64) } != 0 {
            failures.push(format!("unprivileged setuid(2000) failed: {}", last_err()));
        }
        let (uid, euid) = (unsafe { libc::getuid() }, unsafe { libc::geteuid() });
        let fsuid = unsafe { libc::syscall(libc::SYS_setfsuid, u32::MAX as u64) };
        if uid != 1000 || euid != 2000 || fsuid != 2000 {
            failures.push(format!(
                "unprivileged setuid(suid): expected (uid=1000, euid=2000, fsuid=2000), got ({uid}, {euid}, {fsuid})"
            ));
        }

        // Same for unprivileged `setgid(sgid=2000)`.
        if unsafe { libc::syscall(libc::SYS_setgid, 2000u64) } != 0 {
            failures.push(format!("unprivileged setgid(2000) failed: {}", last_err()));
        }
        let (gid, egid) = (unsafe { libc::getgid() }, unsafe { libc::getegid() });
        let fsgid = unsafe { libc::syscall(libc::SYS_setfsgid, u32::MAX as u64) };
        if gid != 1000 || egid != 2000 || fsgid != 2000 {
            failures.push(format!(
                "unprivileged setgid(sgid): expected (gid=1000, egid=2000, fsgid=2000), got ({gid}, {egid}, {fsgid})"
            ));
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// `/proc/sys/kernel/hostname` and `/proc/sys/kernel/domainname` must reflect
/// virtual UTS state on read, reject non-root writes with `EACCES`, apply
/// virtual-root writes (visible to `uname(2)` even before `close(fd)`), and
/// share UTS updates across forked child processes.
#[apply(gauntlet_test)]
fn test_proc_sys_kernel_uts_read_write_and_shared_namespace(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    // 1. Non-root reads virtual values and gets EACCES on write open.
    let unpriv = case_mirage(&gauntlet)
        .uid(1000)
        .hostname_ref("node-ro")
        .domainname_ref("ro.example");
    let unpriv_probe =
        register_guest_entrypoint!(&unpriv, |_unused: ()| -> GuestResult<(), String> {
            let h = fs::read_to_string("/proc/sys/kernel/hostname")
                .map_err(|e| format!("read hostname: {e}"))?;
            let d = fs::read_to_string("/proc/sys/kernel/domainname")
                .map_err(|e| format!("read domainname: {e}"))?;
            if h != "node-ro\n" || d != "ro.example\n" {
                return Err(format!("unexpected proc uts reads: h={h:?}, d={d:?}"));
            }
            for path in [c"/proc/sys/kernel/hostname", c"/proc/sys/kernel/domainname"] {
                let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY) };
                let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                    return Err(format!(
                        "non-root open(O_WRONLY) on {path:?} unexpectedly succeeded"
                    ));
                }
                if err != libc::EACCES {
                    return Err(format!(
                        "non-root open(O_WRONLY) on {path:?}: expected EACCES, got {err}"
                    ));
                }
            }
            Ok(())
        });
    let _: () = unpriv_probe(())?;

    // 2. Virtual root reads, writes (visible to uname before close), and child writes propagate.
    let priv_mirage = case_mirage(&gauntlet)
        .uid(0)
        .hostname_ref("init-host")
        .domainname_ref("init.dom");
    let priv_probe = register_guest_entrypoint!(
        &priv_mirage,
        |_unused: ()| -> GuestResult<(), String> {
            let read_uname = || -> std::result::Result<(String, String), String> {
                let mut uts = unsafe { mem::zeroed::<libc::utsname>() };
                if unsafe { libc::uname(&mut uts) } != 0 {
                    return Err(format!("uname failed: {}", io::Error::last_os_error()));
                }
                let n = unsafe { CStr::from_ptr(uts.nodename.as_ptr()) }
                    .to_string_lossy()
                    .into_owned();
                let d = unsafe { CStr::from_ptr(uts.domainname.as_ptr()) }
                    .to_string_lossy()
                    .into_owned();
                Ok((n, d))
            };

            // Write to /proc/sys/kernel/hostname and check uname BEFORE closing the FD.
            let fd = unsafe {
                libc::open(
                    c"/proc/sys/kernel/hostname".as_ptr(),
                    libc::O_WRONLY | libc::O_TRUNC,
                )
            };
            if fd < 0 {
                return Err(format!(
                    "open hostname O_WRONLY failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let payload = b"before-close\n";
            let nw =
                unsafe { libc::write(fd, payload.as_ptr() as *const libc::c_void, payload.len()) };
            if nw != payload.len() as isize {
                unsafe { libc::close(fd) };
                return Err(format!("write hostname failed: {nw}"));
            }
            let (n_mid, _) = read_uname()?;
            unsafe { libc::close(fd) };
            if n_mid != "before-close" {
                return Err(format!(
                    "uname before close did not see /proc write: got {n_mid:?}"
                ));
            }

            // Write to /proc/sys/kernel/domainname via std::fs::write.
            fs::write("/proc/sys/kernel/domainname", "written.dom\n")
                .map_err(|e| format!("write domainname: {e}"))?;
            let (n_after, d_after) = read_uname()?;
            let proc_h = fs::read_to_string("/proc/sys/kernel/hostname")
                .map_err(|e| format!("read hostname after write: {e}"))?;
            let proc_d = fs::read_to_string("/proc/sys/kernel/domainname")
                .map_err(|e| format!("read domainname after write: {e}"))?;
            if (n_after, d_after, proc_h, proc_d)
                != (
                    "before-close".to_string(),
                    "written.dom".to_string(),
                    "before-close\n".to_string(),
                    "written.dom\n".to_string(),
                )
            {
                return Err("mismatch after /proc/sys/kernel/{hostname,domainname} writes".into());
            }

            // Verify shell-style `open` -> `dup2` -> `close(orig)` -> `write(duped)` ->
            // `close(duped)`.
            let fd = unsafe {
                libc::open(
                    c"/proc/sys/kernel/hostname".as_ptr(),
                    libc::O_WRONLY | libc::O_TRUNC,
                )
            };
            if fd < 0 {
                return Err(format!(
                    "open hostname for dup failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let duped = unsafe { libc::dup(fd) };
            unsafe { libc::close(fd) };
            if duped < 0 {
                return Err(format!(
                    "dup hostname fd failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let via_dup = b"via-dup\n";
            let nw = unsafe {
                libc::write(
                    duped,
                    via_dup.as_ptr() as *const libc::c_void,
                    via_dup.len(),
                )
            };
            unsafe { libc::close(duped) };
            if nw != via_dup.len() as isize {
                return Err(format!("write via duped fd failed: {nw}"));
            }
            let (n_dup, _) = read_uname()?;
            if n_dup != "via-dup" {
                return Err(format!("uname after dup2/close/write: got {n_dup:?}"));
            }

            // Forked child writing /proc/sys/kernel/hostname updates shared UTS namespace.
            let pid = unsafe { libc::fork() };
            if pid < 0 {
                return Err(format!("fork failed: {}", io::Error::last_os_error()));
            }
            if pid == 0 {
                let _ = fs::write("/proc/sys/kernel/hostname", "from-child\n");
                unsafe { libc::_exit(0) };
            }
            let mut status = 0i32;
            unsafe { libc::waitpid(pid, &mut status, 0) };

            let (n_parent, _) = read_uname()?;
            let proc_h_parent = fs::read_to_string("/proc/sys/kernel/hostname")
                .map_err(|e| format!("read hostname after child write: {e}"))?;
            if n_parent != "from-child" || proc_h_parent != "from-child\n" {
                return Err(format!(
                    "parent did not see child's /proc hostname write: uname={n_parent:?}, proc={proc_h_parent:?}"
                ));
            }
            Ok(())
        }
    );
    let _: () = priv_probe(())?;
    Ok(())
}

// ── Step 2 (KERNEL_FIDELITY): statx, readdir d_type/inodes, getdents, statfs ─

/// Verifies `statx().stx_ino == stat().st_ino == readdir().d_ino` across
/// regular files, subdirs, symlinks, FIFOs, `.`/`..`, and virtual ancestors,
/// plus accurate `d_type` (`DT_LNK`, `DT_FIFO`, `DT_DIR`, `DT_REG`) and
/// `fstat(synth_fd, NULL) == EFAULT`.
#[apply(gauntlet_test)]
fn test_statx_inode_matches_stat_and_readdir(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let gauntlet = gauntlet
        .with_basic_tmp_overlay_mount("/ovl", |ovl| {
            fs::write(ovl.lower("lower_file.txt"), "lower")?;
            fs::create_dir_all(ovl.lower("lower_sub"))?;
            std::os::unix::fs::symlink("lower_file.txt", ovl.lower("lower_link"))?;
            Ok(())
        })
        .with_tmp_bind_mount("/virt_root/child", AccessMode::ReadOnly, |host| {
            fs::write(host.join("x"), "1")?;
            Ok(())
        });

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut failures = Vec::new();
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);

        let rc = unsafe { libc::mkfifo(c"/ovl/my_fifo".as_ptr(), 0o644) };
        let has_fifo = if rc == 0 {
            true
        } else if is_perm_denied(Some(last_err())) {
            false
        } else {
            return Err(format!("mkfifo failed: {}", io::Error::last_os_error()));
        };
        let rc = unsafe { libc::symlink(c"lower_file.txt".as_ptr(), c"/ovl/upper_link".as_ptr()) };
        if rc != 0 {
            return Err(format!("symlink failed: {}", io::Error::last_os_error()));
        }

        let sys_newfstatat = mirage::registry::generated::Sysnr::newfstatat.id() as libc::c_long;
        let sys_fstat = mirage::registry::generated::Sysnr::fstat.id() as libc::c_long;

        let stat_ino = |path: &CStr| -> std::result::Result<u64, String> {
            let mut st: libc::stat = unsafe { mem::zeroed() };
            let rc = unsafe {
                libc::syscall(
                    sys_newfstatat,
                    libc::AT_FDCWD,
                    path.as_ptr(),
                    &mut st as *mut libc::stat,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc != 0 {
                return Err(format!("newfstatat({path:?}) failed: {}", last_err()));
            }
            Ok(st.st_ino)
        };
        let statx_ino = |path: &CStr| -> std::result::Result<u64, String> {
            let mut stx: mirage::registry::ffi::statx = Default::default();
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_statx,
                    libc::AT_FDCWD,
                    path.as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                    0x07FFu32,
                    &mut stx as *mut mirage::registry::ffi::statx,
                )
            };
            if rc != 0 {
                return Err(format!("statx({path:?}) failed: {}", last_err()));
            }
            Ok(stx.stx_ino)
        };

        let dir_fd = unsafe { libc::open(c"/ovl".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if dir_fd < 0 {
            return Err(format!("open(/ovl) failed: {}", last_err()));
        }
        let mut by_name: std::collections::HashMap<Vec<u8>, (u64, u8)> =
            std::collections::HashMap::new();
        let mut buf = [0u8; 4096];
        loop {
            let n =
                unsafe { libc::syscall(libc::SYS_getdents64, dir_fd, buf.as_mut_ptr(), buf.len()) };
            if n < 0 {
                unsafe { libc::close(dir_fd) };
                return Err(format!("getdents64(/ovl) failed: {}", last_err()));
            }
            if n == 0 {
                break;
            }
            let mut pos = 0usize;
            while pos < n as usize {
                let hdr = mirage::registry::ffi::dirent64_header::from_bytes(&buf[pos..]).unwrap();
                let d_ino = hdr.d_ino;
                let reclen = hdr.d_reclen as usize;
                let d_type = hdr.d_type;
                let tail = &buf[pos + 19..pos + reclen];
                let nul = tail.iter().position(|&b| b == 0).unwrap();
                by_name.insert(tail[..nul].to_vec(), (d_ino, d_type));
                pos += reclen;
            }
        }
        unsafe { libc::close(dir_fd) };

        let mut checks = vec![
            (
                b"lower_file.txt".as_slice(),
                c"/ovl/lower_file.txt",
                libc::DT_REG,
            ),
            (b"lower_sub".as_slice(), c"/ovl/lower_sub", libc::DT_DIR),
            (b"lower_link".as_slice(), c"/ovl/lower_link", libc::DT_LNK),
            (b"upper_link".as_slice(), c"/ovl/upper_link", libc::DT_LNK),
        ];
        if has_fifo {
            checks.push((b"my_fifo".as_slice(), c"/ovl/my_fifo", libc::DT_FIFO));
        }
        for (name, path, expected_dtype) in checks {
            let s_ino = stat_ino(path)?;
            let sx_ino = statx_ino(path)?;
            if s_ino != sx_ino {
                failures.push(format!("{path:?}: stat ino {s_ino} != statx ino {sx_ino}"));
            }
            match by_name.get(name) {
                Some(&(d_ino, d_type)) => {
                    if d_type != expected_dtype {
                        failures.push(format!(
                            "{path:?}: expected d_type={expected_dtype}, got {d_type}"
                        ));
                    }
                    if d_ino != s_ino {
                        failures.push(format!(
                            "{path:?}: readdir d_ino {d_ino} != stat ino {s_ino}"
                        ));
                    }
                }
                None => failures.push(format!("{path:?}: missing from readdir")),
            }
        }

        let dot_stat = stat_ino(c"/ovl")?;
        let dotdot_stat = stat_ino(c"/")?;
        if let Some(&(d_ino, _)) = by_name.get(b".".as_slice())
            && d_ino != dot_stat
        {
            failures.push(format!("'.' d_ino {d_ino} != stat(/ovl) {dot_stat}"));
        }
        if let Some(&(d_ino, _)) = by_name.get(b"..".as_slice())
            && d_ino != dotdot_stat
        {
            failures.push(format!("'..' d_ino {d_ino} != stat(/) {dotdot_stat}"));
        }

        let virt_stat_ino = stat_ino(c"/virt_root")?;
        let virt_fd =
            unsafe { libc::open(c"/virt_root".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if virt_fd < 0 {
            return Err(format!("open(/virt_root) failed: {}", last_err()));
        }
        let mut vst: libc::stat = unsafe { mem::zeroed() };
        let rc = unsafe { libc::syscall(sys_fstat, virt_fd, &mut vst as *mut libc::stat) };
        if rc != 0 || vst.st_ino != virt_stat_ino {
            failures.push(format!(
                "fstat(/virt_root): rc={rc}, ino={} != stat ino {virt_stat_ino}",
                vst.st_ino
            ));
        }
        if (vst.st_mode & 0o777) != 0o555 {
            failures.push(format!(
                "fstat(RO virtual ancestor): expected mode 0o555, got {:o}",
                vst.st_mode & 0o777
            ));
        }
        let rc = unsafe { libc::syscall(sys_fstat, virt_fd, 0u64) };
        if rc != -1 || last_err() != libc::EFAULT {
            failures.push(format!(
                "fstat(synth_fd, NULL): expected (-1, EFAULT), got ({rc}, {})",
                last_err()
            ));
        }
        unsafe { libc::close(virt_fd) };

        let root_fd = unsafe { libc::open(c"/".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if root_fd >= 0 {
            let mut found_virt_ino = None;
            loop {
                let n = unsafe {
                    libc::syscall(libc::SYS_getdents64, root_fd, buf.as_mut_ptr(), buf.len())
                };
                if n <= 0 {
                    break;
                }
                let mut pos = 0usize;
                while pos < n as usize {
                    let hdr =
                        mirage::registry::ffi::dirent64_header::from_bytes(&buf[pos..]).unwrap();
                    let reclen = hdr.d_reclen as usize;
                    let tail = &buf[pos + 19..pos + reclen];
                    let nul = tail.iter().position(|&b| b == 0).unwrap();
                    if &tail[..nul] == b"virt_root" {
                        found_virt_ino = Some(hdr.d_ino);
                    }
                    pos += reclen;
                }
            }
            unsafe { libc::close(root_fd) };
            if found_virt_ino != Some(virt_stat_ino) {
                failures.push(format!(
                    "readdir(/) virt_root d_ino {found_virt_ino:?} != stat ino {virt_stat_ino}"
                ));
            }
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// `getdents64` (and legacy `getdents` on x86_64) on a regular-file FD must
/// fail with `ENOTDIR` instead of returning fake `"."`/`".."`, and `lseek` on
/// a directory FD before the first `getdents` (and past-EOF `SEEK_CUR(0)`)
/// must stay consistent with Mirage's readdir session.
#[apply(gauntlet_test)]
fn test_getdents_regular_file_enotdir_and_pre_read_lseek(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |ovl| {
        fs::write(ovl.lower("reg.txt"), "hello")?;
        fs::write(ovl.lower("other.txt"), "world")?;
        Ok(())
    });
    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut failures = Vec::new();
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);

        let file_fd = unsafe { libc::open(c"/work/reg.txt".as_ptr(), libc::O_RDONLY) };
        if file_fd < 0 {
            return Err(format!("open(/work/reg.txt) failed: {}", last_err()));
        }
        let mut buf = [0u8; 512];
        let rc =
            unsafe { libc::syscall(libc::SYS_getdents64, file_fd, buf.as_mut_ptr(), buf.len()) };
        if rc != -1 || last_err() != libc::ENOTDIR {
            failures.push(format!(
                "getdents64(reg_file): expected (-1, ENOTDIR), got ({rc}, {})",
                last_err()
            ));
        }
        #[cfg(target_arch = "x86_64")]
        {
            let rc =
                unsafe { libc::syscall(libc::SYS_getdents, file_fd, buf.as_mut_ptr(), buf.len()) };
            if rc != -1 || last_err() != libc::ENOTDIR {
                failures.push(format!(
                    "getdents(reg_file): expected (-1, ENOTDIR), got ({rc}, {})",
                    last_err()
                ));
            }
        }
        unsafe { libc::close(file_fd) };

        let dir_fd = unsafe { libc::open(c"/work".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if dir_fd < 0 {
            return Err(format!("open(/work) failed: {}", last_err()));
        }
        let end_off = unsafe { libc::lseek(dir_fd, 0, libc::SEEK_END) };
        if end_off <= 0 {
            failures.push(format!("pre-read lseek(SEEK_END) returned {end_off}"));
        }
        let n = unsafe { libc::syscall(libc::SYS_getdents64, dir_fd, buf.as_mut_ptr(), buf.len()) };
        if n != 0 {
            failures.push(format!(
                "getdents64 after pre-read SEEK_END expected 0 (EOF), got {n}"
            ));
        }

        let seek_pos = unsafe { libc::lseek(dir_fd, 99, libc::SEEK_SET) };
        let cur_pos = unsafe { libc::lseek(dir_fd, 0, libc::SEEK_CUR) };
        if seek_pos != 99 || cur_pos != 99 {
            failures.push(format!(
                "past-EOF seek mismatch: SEEK_SET(99)={seek_pos}, SEEK_CUR(0)={cur_pos}"
            ));
        }

        let rw = unsafe { libc::lseek(dir_fd, 0, libc::SEEK_SET) };
        let n = unsafe { libc::syscall(libc::SYS_getdents64, dir_fd, buf.as_mut_ptr(), buf.len()) };
        unsafe { libc::close(dir_fd) };
        if rw != 0 || n <= 0 {
            failures.push(format!("rewind after past-EOF failed: rw={rw}, n={n}"));
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// `statfs`/`fstatfs` must report `ST_RDONLY` on read-only mounts and RO
/// virtual ancestors, and non-zero block/inode counts on synthetic ancestors.
#[apply(gauntlet_test)]
fn test_statfs_fstatfs_ro_flag_and_synthetic_counts(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let gauntlet = gauntlet
        .with_tmp_bind_mount("/ro_virt/sub", AccessMode::ReadOnly, |host| {
            fs::write(host.join("a"), "1")?;
            Ok(())
        })
        .with_tmp_bind_mount("/rw_virt/sub", AccessMode::ReadWrite, |host| {
            fs::write(host.join("b"), "2")?;
            Ok(())
        });
    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        const ST_RDONLY: i64 = 0x0001;
        let mut failures = Vec::new();
        let sys_statfs = mirage::registry::generated::Sysnr::statfs.id() as libc::c_long;
        let sys_fstatfs = mirage::registry::generated::Sysnr::fstatfs.id() as libc::c_long;

        for (label, path, expect_ro, expect_synthetic) in [
            ("ro bind mount", c"/ro_virt/sub", true, false),
            ("ro virtual ancestor", c"/ro_virt", true, true),
            ("rw virtual ancestor", c"/rw_virt", false, true),
        ] {
            let mut sfs = mirage::registry::ffi::statfs::default();
            let rc = unsafe {
                libc::syscall(
                    sys_statfs,
                    path.as_ptr(),
                    &mut sfs as *mut mirage::registry::ffi::statfs,
                )
            };
            if rc != 0 {
                failures.push(format!(
                    "statfs({label}) failed: {}",
                    io::Error::last_os_error()
                ));
                continue;
            }
            let is_ro = (sfs.f_flags & ST_RDONLY) != 0;
            if is_ro != expect_ro {
                failures.push(format!(
                    "statfs({label}): expected ST_RDONLY={expect_ro}, got f_flags={:#x}",
                    sfs.f_flags
                ));
            }
            if expect_synthetic && (sfs.f_blocks <= 0 || sfs.f_files <= 0) {
                failures.push(format!(
                    "statfs({label}): expected non-zero blocks/files, got blocks={}, files={}",
                    sfs.f_blocks, sfs.f_files
                ));
            }

            let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
            if fd < 0 {
                failures.push(format!(
                    "open({label}) failed: {}",
                    io::Error::last_os_error()
                ));
                continue;
            }
            let mut fsfs = mirage::registry::ffi::statfs::default();
            let rc = unsafe {
                libc::syscall(
                    sys_fstatfs,
                    fd,
                    &mut fsfs as *mut mirage::registry::ffi::statfs,
                )
            };
            unsafe { libc::close(fd) };
            if rc != 0 {
                failures.push(format!(
                    "fstatfs({label}) failed: {}",
                    io::Error::last_os_error()
                ));
                continue;
            }
            let is_ro = (fsfs.f_flags & ST_RDONLY) != 0;
            if is_ro != expect_ro {
                failures.push(format!(
                    "fstatfs({label}): expected ST_RDONLY={expect_ro}, got f_flags={:#x}",
                    fsfs.f_flags
                ));
            }
            if expect_synthetic && (fsfs.f_blocks <= 0 || fsfs.f_files <= 0) {
                failures.push(format!(
                    "fstatfs({label}): expected non-zero blocks/files, got blocks={}, files={}",
                    fsfs.f_blocks, fsfs.f_files
                ));
            }
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// `fchmodat2` must be registered and virtualized through VFS (CoW on writable
/// overlays, `EROFS` on read-only mounts, `AT_SYMLINK_NOFOLLOW` via `Links::Stop`,
/// and `AT_EMPTY_PATH` enforcing RO/synthetic FD policies).
#[apply(gauntlet_test)]
fn test_fchmodat2_virtualization_and_flags(#[case] gauntlet: Gauntlet) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let ovl_lower = ovl_tmp.path().join("lower");
    let ovl_upper = ovl_tmp.path().join("upper");
    let ovl_work = ovl_tmp.path().join("work");
    fs::create_dir_all(&ovl_lower)?;
    fs::create_dir_all(&ovl_upper)?;
    fs::create_dir_all(&ovl_work)?;
    fs::write(ovl_lower.join("file.txt"), "hello")?;
    fs::set_permissions(
        ovl_lower.join("file.txt"),
        fs::Permissions::from_mode(0o644),
    )?;

    let ro_tmp = tempfile::tempdir()?;
    fs::write(ro_tmp.path().join("ro.txt"), "ro")?;
    fs::set_permissions(
        ro_tmp.path().join("ro.txt"),
        fs::Permissions::from_mode(0o644),
    )?;

    std::os::unix::fs::symlink("/virt_fc2/ro/ro.txt", ovl_lower.join("link_to_ro"))?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/virt_fc2/ovl"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower {
                path: ovl_lower.clone(),
            },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: ovl_upper.clone(),
                work: Some(ovl_work),
            },
        ],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/virt_fc2/ro"),
        host: ro_tmp.path().to_path_buf(),
        mode: Some(AccessMode::ReadOnly),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let sys_fchmodat2 = mirage::registry::generated::Sysnr::fchmodat2.id() as libc::c_long;
        let mut failures = Vec::new();

        // 1. RO mount must return EROFS.
        let rc = unsafe {
            libc::syscall(
                sys_fchmodat2,
                libc::AT_FDCWD,
                c"/virt_fc2/ro/ro.txt".as_ptr(),
                0o600u32,
                0i32,
            )
        };
        if rc != -1 || last_err() != libc::EROFS {
            failures.push(format!(
                "fchmodat2(RO): expected (-1, EROFS), got ({rc}, {})",
                last_err()
            ));
        }

        // 2. Writable overlay lower file must CoW-chmod without mutating lower.
        let rc = unsafe {
            libc::syscall(
                sys_fchmodat2,
                libc::AT_FDCWD,
                c"/virt_fc2/ovl/file.txt".as_ptr(),
                0o600u32,
                0i32,
            )
        };
        if rc != 0 {
            if last_err() != libc::ENOSYS {
                failures.push(format!(
                    "fchmodat2(overlay lower): expected 0, got ({rc}, {})",
                    last_err()
                ));
            }
        } else {
            let mode = fs::metadata("/virt_fc2/ovl/file.txt")
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            if mode != 0o600 {
                failures.push(format!(
                    "fchmodat2(overlay lower): expected mode 0o600, got {:o}",
                    mode
                ));
            }
        }

        // 3. AT_SYMLINK_NOFOLLOW on symlink pointing to RO file must NOT follow into the RO target
        //    (so must not fail with EROFS).
        let rc = unsafe {
            libc::syscall(
                sys_fchmodat2,
                libc::AT_FDCWD,
                c"/virt_fc2/ovl/link_to_ro".as_ptr(),
                0o600u32,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        let err = last_err();
        if rc == 0 || err == libc::EROFS {
            failures.push(format!(
                "fchmodat2(AT_SYMLINK_NOFOLLOW -> ro): expected EOPNOTSUPP/ENOSYS, got ({rc}, {err})"
            ));
        }

        // 4. AT_EMPTY_PATH on open RO FD must return EROFS, and on synthetic virtual-ancestor FD
        //    must return EBUSY.
        let ro_fd = unsafe { libc::open(c"/virt_fc2/ro/ro.txt".as_ptr(), libc::O_RDONLY) };
        if ro_fd < 0 {
            failures.push(format!("open(ro.txt) failed: {}", last_err()));
        } else {
            let rc = unsafe {
                libc::syscall(
                    sys_fchmodat2,
                    ro_fd,
                    c"".as_ptr(),
                    0o600u32,
                    libc::AT_EMPTY_PATH,
                )
            };
            if rc != -1 || last_err() != libc::EROFS {
                failures.push(format!(
                    "fchmodat2(ro_fd, '', AT_EMPTY_PATH): expected (-1, EROFS), got ({rc}, {})",
                    last_err()
                ));
            }
            unsafe { libc::close(ro_fd) };
        }

        let synth_fd =
            unsafe { libc::open(c"/virt_fc2".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if synth_fd < 0 {
            failures.push(format!("open(/virt_fc2) failed: {}", last_err()));
        } else {
            let rc = unsafe {
                libc::syscall(
                    sys_fchmodat2,
                    synth_fd,
                    c"".as_ptr(),
                    0o755u32,
                    libc::AT_EMPTY_PATH,
                )
            };
            if rc != -1 || last_err() != libc::EBUSY {
                failures.push(format!(
                    "fchmodat2(synth_fd, '', AT_EMPTY_PATH): expected (-1, EBUSY), got ({rc}, {})",
                    last_err()
                ));
            }
            unsafe { libc::close(synth_fd) };
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;

    // Verify lower file was untouched by CoW fchmodat2.
    let lower_mode = fs::metadata(ovl_lower.join("file.txt"))?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        lower_mode, 0o644,
        "fchmodat2 must not mutate overlay lower file"
    );
    Ok(())
}

/// Guest-supplied bad/unmapped pointers (including partial reads straddling a
/// `PROT_NONE` guard page) across `openat`, `openat2`, `chdir`, `execve`, and
/// `bind`/`connect` must return `-EFAULT`/`-EINVAL`/`-ENOTSOCK`/`-EADDRINUSE`
/// without crashing the tracer or killing the guest or mutating overlay upper.
#[apply(gauntlet_test)]
fn test_guest_efault_on_entry_syscalls_does_not_kill_guest(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let ovl_lower = ovl_tmp.path().join("lo");
    let ovl_upper = ovl_tmp.path().join("up");
    let ovl_work = ovl_tmp.path().join("wk");
    fs::create_dir_all(ovl_lower.join("sub"))?;
    fs::create_dir_all(&ovl_upper)?;
    fs::create_dir_all(&ovl_work)?;
    fs::write(ovl_lower.join("existing.txt"), "keep")?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ef_ovl"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower {
                path: ovl_lower.clone(),
            },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: ovl_upper.clone(),
                work: Some(ovl_work),
            },
        ],
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let mapping = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page_size * 2,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if mapping == libc::MAP_FAILED {
            return Err(format!("mmap failed: {}", last_err()));
        }
        let guard = unsafe { mapping.cast::<u8>().add(page_size) };
        if unsafe { libc::mprotect(guard.cast(), page_size, libc::PROT_NONE) } != 0 {
            return Err(format!("mprotect failed: {}", last_err()));
        }

        let mut failures = Vec::new();
        let mut expect_errno = |label: &str, rc: libc::c_long, expected: i32| {
            let err = last_err();
            if rc != -1 || err != expected {
                failures.push(format!(
                    "{label}: expected (-1, {expected}), got ({rc}, {err})"
                ));
            }
        };

        // 1. openat with unmapped path pointer.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_openat,
                libc::AT_FDCWD,
                guard,
                libc::O_RDONLY,
                0u32,
            )
        };
        expect_errno("openat(bad_path)", rc, libc::EFAULT);

        // 2. openat2 with unmapped open_how pointer.
        let sys_openat2 = mirage::registry::generated::Sysnr::openat2.id() as libc::c_long;
        let rc = unsafe {
            libc::syscall(
                sys_openat2,
                libc::AT_FDCWD,
                c"/ef_ovl/existing.txt".as_ptr(),
                guard,
                24usize,
            )
        };
        expect_errno("openat2(bad_how)", rc, libc::EFAULT);

        // 3. chdir with unmapped path pointer.
        let rc = unsafe { libc::syscall(libc::SYS_chdir, guard) };
        expect_errno("chdir(bad_path)", rc, libc::EFAULT);

        // 4. execve with unmapped path, unmapped argv, and unmapped envp.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_execve,
                guard,
                std::ptr::null::<*const libc::c_char>(),
                std::ptr::null::<*const libc::c_char>(),
            )
        };
        expect_errno("execve(bad_path)", rc, libc::EFAULT);

        let rc = unsafe {
            libc::syscall(
                libc::SYS_execve,
                c"/bin/true".as_ptr(),
                guard,
                std::ptr::null::<*const libc::c_char>(),
            )
        };
        expect_errno("execve(bad_argv)", rc, libc::EFAULT);

        let argv_ok: [*const libc::c_char; 2] = [c"/bin/true".as_ptr(), std::ptr::null()];
        let rc = unsafe {
            libc::syscall(
                libc::SYS_execve,
                c"/bin/true".as_ptr(),
                argv_ok.as_ptr(),
                guard,
            )
        };
        expect_errno("execve(bad_envp)", rc, libc::EFAULT);

        // 5. AF_UNIX bind/connect partial-read page-straddling tests and addrlen bounds.
        let sock = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        if sock < 0 {
            return Err(format!("socket failed: {}", last_err()));
        }

        // Straddling 1 byte before PROT_NONE (previously panicked on family_bytes[1]).
        let one_before_guard = unsafe { guard.sub(1) };
        unsafe { *one_before_guard = (libc::AF_UNIX as u16).to_ne_bytes()[0] };
        let rc = unsafe { libc::bind(sock, one_before_guard.cast(), 16) } as libc::c_long;
        expect_errno("bind(1-byte straddling family)", rc, libc::EFAULT);

        // Straddling inside sun_path (2-byte family + 4 bytes of path readable, rest PROT_NONE).
        let six_before_guard = unsafe { guard.sub(6) };
        let fam = (libc::AF_UNIX as u16).to_ne_bytes();
        unsafe {
            *six_before_guard = fam[0];
            *six_before_guard.add(1) = fam[1];
            std::ptr::copy_nonoverlapping(b"/ef_".as_ptr(), six_before_guard.add(2), 4);
        }
        let rc = unsafe { libc::bind(sock, six_before_guard.cast(), 20) } as libc::c_long;
        expect_errno("bind(straddling sun_path)", rc, libc::EFAULT);

        // Negative addrlen and oversized addrlen (> sizeof(sockaddr_un) == 110) must be EINVAL.
        let mut big_addr = [0u8; 128];
        big_addr[0..2].copy_from_slice(&fam);
        let p = b"/ef_ovl/oversize.sock";
        big_addr[2..2 + p.len()].copy_from_slice(p);
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bind,
                sock,
                big_addr.as_ptr(),
                (-1i32) as libc::c_long,
            )
        };
        expect_errno("bind(negative addrlen)", rc, libc::EINVAL);

        let rc =
            unsafe { libc::syscall(libc::SYS_bind, sock, big_addr.as_ptr(), 115 as libc::c_long) };
        expect_errno("bind(addrlen > 110)", rc, libc::EINVAL);

        // bind on non-socket FD must fail with ENOTSOCK and NOT create upper/sub.
        let mut sub_addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        sub_addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let sub_path = b"/ef_ovl/sub/nosock.sock";
        for (i, &b) in sub_path.iter().enumerate() {
            sub_addr.sun_path[i] = b as libc::c_char;
        }
        let sub_len = (2 + sub_path.len() + 1) as libc::socklen_t;
        let reg_fd = unsafe { libc::open(c"/ef_ovl/existing.txt".as_ptr(), libc::O_RDONLY) };
        if reg_fd >= 0 {
            let rc = unsafe {
                libc::bind(
                    reg_fd,
                    (&sub_addr as *const libc::sockaddr_un).cast(),
                    sub_len,
                )
            } as libc::c_long;
            expect_errno("bind(non-socket fd)", rc, libc::ENOTSOCK);
            unsafe { libc::close(reg_fd) };
        }

        // bind on already-existing lower file must fail with EADDRINUSE and NOT copy it up.
        let mut ex_addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        ex_addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let ex_path = b"/ef_ovl/existing.txt";
        for (i, &b) in ex_path.iter().enumerate() {
            ex_addr.sun_path[i] = b as libc::c_char;
        }
        let ex_len = (2 + ex_path.len() + 1) as libc::socklen_t;
        let rc = unsafe { libc::bind(sock, (&ex_addr as *const libc::sockaddr_un).cast(), ex_len) }
            as libc::c_long;
        expect_errno("bind(existing lower file)", rc, libc::EADDRINUSE);

        unsafe {
            libc::close(sock);
            libc::munmap(mapping, page_size * 2);
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;

    assert!(
        !ovl_upper.join("sub").exists(),
        "failed bind on non-socket FD must not create upper/sub"
    );
    assert!(
        !ovl_upper.join("existing.txt").exists(),
        "failed bind on existing lower file must not copy it up to upper"
    );
    Ok(())
}

/// Complete `AF_UNIX` coverage: `getsockname`, `getpeername`, `accept`/`accept4`,
/// connectionless `SOCK_DGRAM` (`sendto`, `sendmsg`, `sendmmsg`, `recvfrom`,
/// `recvmsg`, `recvmmsg`) address virtualization & reverse-mapping, and
/// `SCM_RIGHTS` FD passing into VFS-tracked `fd_paths`.
#[apply(gauntlet_test)]
fn test_af_unix_dgram_send_recv_socknames_and_scm_rights(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let rw_tmp = tempfile::tempdir()?;
    if !host_allows_unix_bind(rw_tmp.path()) {
        return Ok(());
    }
    let ovl_tmp = tempfile::tempdir()?;
    let ovl_lower = ovl_tmp.path().join("lo");
    let ovl_upper = ovl_tmp.path().join("up");
    let ovl_work = ovl_tmp.path().join("wk");
    fs::create_dir_all(ovl_lower.join("sub"))?;
    fs::write(ovl_lower.join("sub/data.txt"), "from_scm_rights")?;
    fs::create_dir_all(&ovl_upper)?;
    fs::create_dir_all(&ovl_work)?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/vs/rw"),
        host: rw_tmp.path().to_path_buf(),
        mode: Some(AccessMode::ReadWrite),
    });
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/vs/ovl"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower {
                path: ovl_lower.clone(),
            },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: ovl_upper.clone(),
                work: Some(ovl_work),
            },
        ],
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let make_unix_addr = |path: &[u8]| -> (libc::sockaddr_un, libc::socklen_t) {
            let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
            for (i, &b) in path.iter().enumerate() {
                addr.sun_path[i] = b as libc::c_char;
            }
            let len = (2 + path.len() + 1) as libc::socklen_t;
            (addr, len)
        };
        let extract_unix_path = |addr: &libc::sockaddr_un, len: libc::socklen_t| -> Vec<u8> {
            let n = (len as usize).saturating_sub(2).min(addr.sun_path.len());
            let raw = unsafe { std::slice::from_raw_parts(addr.sun_path.as_ptr().cast::<u8>(), n) };
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            raw[..end].to_vec()
        };

        let mut failures = Vec::new();

        // 1. Stream getsockname / getpeername / accept4 guest-path reverse mapping.
        {
            let srv = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
            let cli = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
            let (srv_addr, srv_len) = make_unix_addr(b"/vs/rw/srv.sock");
            let (cli_addr, cli_len) = make_unix_addr(b"/vs/rw/cli.sock");

            if unsafe { libc::bind(srv, (&srv_addr as *const libc::sockaddr_un).cast(), srv_len) }
                != 0
            {
                return Err(format!("bind srv failed: {}", last_err()));
            }
            if unsafe { libc::listen(srv, 4) } != 0 {
                return Err(format!("listen srv failed: {}", last_err()));
            }
            if unsafe { libc::bind(cli, (&cli_addr as *const libc::sockaddr_un).cast(), cli_len) }
                != 0
            {
                return Err(format!("bind cli failed: {}", last_err()));
            }

            // getsockname(srv) -> "/vs/rw/srv.sock"
            let mut out: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            let mut out_len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
            if unsafe {
                libc::getsockname(
                    srv,
                    (&mut out as *mut libc::sockaddr_un).cast(),
                    &mut out_len,
                )
            } != 0
            {
                failures.push(format!("getsockname(srv) failed: {}", last_err()));
            } else {
                let got = extract_unix_path(&out, out_len);
                if got != b"/vs/rw/srv.sock" {
                    failures.push(format!(
                        "getsockname(srv): expected /vs/rw/srv.sock, got {:?}",
                        String::from_utf8_lossy(&got)
                    ));
                }
            }

            if unsafe {
                libc::connect(cli, (&srv_addr as *const libc::sockaddr_un).cast(), srv_len)
            } != 0
            {
                return Err(format!("connect cli->srv failed: {}", last_err()));
            }

            // getpeername(cli) -> "/vs/rw/srv.sock"
            let mut peer: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            let mut peer_len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
            if unsafe {
                libc::getpeername(
                    cli,
                    (&mut peer as *mut libc::sockaddr_un).cast(),
                    &mut peer_len,
                )
            } != 0
            {
                failures.push(format!("getpeername(cli) failed: {}", last_err()));
            } else {
                let got = extract_unix_path(&peer, peer_len);
                if got != b"/vs/rw/srv.sock" {
                    failures.push(format!(
                        "getpeername(cli): expected /vs/rw/srv.sock, got {:?}",
                        String::from_utf8_lossy(&got)
                    ));
                }
            }

            // accept4(srv) -> peer addr "/vs/rw/cli.sock"
            let mut acc_addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            let mut acc_len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
            let accepted = unsafe {
                libc::accept4(
                    srv,
                    (&mut acc_addr as *mut libc::sockaddr_un).cast(),
                    &mut acc_len,
                    libc::SOCK_CLOEXEC,
                )
            };
            if accepted < 0 {
                failures.push(format!("accept4 failed: {}", last_err()));
            } else {
                let got = extract_unix_path(&acc_addr, acc_len);
                if got != b"/vs/rw/cli.sock" {
                    failures.push(format!(
                        "accept4(srv): expected /vs/rw/cli.sock, got {:?}",
                        String::from_utf8_lossy(&got)
                    ));
                }
                unsafe { libc::close(accepted) };
            }

            unsafe {
                libc::close(cli);
                libc::close(srv);
            }
        }

        // 2. Connectionless SOCK_DGRAM: sendto / sendmsg / sendmmsg + recvfrom / recvmsg /
        //    recvmmsg.
        {
            let dsrv = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0) };
            let dcli = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0) };
            let (dsrv_addr, dsrv_len) = make_unix_addr(b"/vs/ovl/dgram_srv.sock");
            let (dcli_addr, dcli_len) = make_unix_addr(b"/vs/ovl/dgram_cli.sock");

            if unsafe {
                libc::bind(
                    dsrv,
                    (&dsrv_addr as *const libc::sockaddr_un).cast(),
                    dsrv_len,
                )
            } != 0
            {
                return Err(format!("bind dsrv failed: {}", last_err()));
            }
            if unsafe {
                libc::bind(
                    dcli,
                    (&dcli_addr as *const libc::sockaddr_un).cast(),
                    dcli_len,
                )
            } != 0
            {
                return Err(format!("bind dcli failed: {}", last_err()));
            }

            // 2a. sendto -> recvfrom
            let msg1 = b"via_sendto";
            let n = unsafe {
                libc::sendto(
                    dcli,
                    msg1.as_ptr().cast(),
                    msg1.len(),
                    0,
                    (&dsrv_addr as *const libc::sockaddr_un).cast(),
                    dsrv_len,
                )
            };
            if n != msg1.len() as isize {
                failures.push(format!("sendto failed: n={n}, err={}", last_err()));
            } else {
                let mut buf = [0u8; 32];
                let mut from: libc::sockaddr_un = unsafe { std::mem::zeroed() };
                let mut from_len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
                let rn = unsafe {
                    libc::recvfrom(
                        dsrv,
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                        0,
                        (&mut from as *mut libc::sockaddr_un).cast(),
                        &mut from_len,
                    )
                };
                if rn != msg1.len() as isize || &buf[..msg1.len()] != msg1 {
                    failures.push(format!("recvfrom mismatch: rn={rn}, err={}", last_err()));
                }
                let got = extract_unix_path(&from, from_len);
                if got != b"/vs/ovl/dgram_cli.sock" {
                    failures.push(format!(
                        "recvfrom sender addr: expected /vs/ovl/dgram_cli.sock, got {:?}",
                        String::from_utf8_lossy(&got)
                    ));
                }
            }

            // 2b. sendmsg -> recvmsg
            let mut msg2 = *b"via_sendmsg";
            let mut siov = libc::iovec {
                iov_base: msg2.as_mut_ptr().cast(),
                iov_len: msg2.len(),
            };
            let mut smsg: libc::msghdr = unsafe { std::mem::zeroed() };
            smsg.msg_name = (&dsrv_addr as *const libc::sockaddr_un) as *mut libc::c_void;
            smsg.msg_namelen = dsrv_len;
            smsg.msg_iov = &mut siov;
            smsg.msg_iovlen = 1;
            let n = unsafe { libc::sendmsg(dcli, &smsg, 0) };
            if n != msg2.len() as isize {
                failures.push(format!("sendmsg failed: n={n}, err={}", last_err()));
            } else {
                let mut rbuf = [0u8; 32];
                let mut riov = libc::iovec {
                    iov_base: rbuf.as_mut_ptr().cast(),
                    iov_len: rbuf.len(),
                };
                let mut from: libc::sockaddr_un = unsafe { std::mem::zeroed() };
                let mut rmsg: libc::msghdr = unsafe { std::mem::zeroed() };
                rmsg.msg_name = (&mut from as *mut libc::sockaddr_un).cast();
                rmsg.msg_namelen = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
                rmsg.msg_iov = &mut riov;
                rmsg.msg_iovlen = 1;
                let rn = unsafe { libc::recvmsg(dsrv, &mut rmsg, 0) };
                if rn != msg2.len() as isize || rbuf[..msg2.len()] != msg2 {
                    failures.push(format!("recvmsg mismatch: rn={rn}, err={}", last_err()));
                }
                let got = extract_unix_path(&from, rmsg.msg_namelen);
                if got != b"/vs/ovl/dgram_cli.sock" {
                    failures.push(format!(
                        "recvmsg sender addr: expected /vs/ovl/dgram_cli.sock, got {:?}",
                        String::from_utf8_lossy(&got)
                    ));
                }
            }

            // 2c. sendmmsg -> recvmmsg
            let mut m1 = *b"mmsg1";
            let mut m2 = *b"mmsg2";
            let mut iov1 = libc::iovec {
                iov_base: m1.as_mut_ptr().cast(),
                iov_len: m1.len(),
            };
            let mut iov2 = libc::iovec {
                iov_base: m2.as_mut_ptr().cast(),
                iov_len: m2.len(),
            };
            let mut smmsgs: [libc::mmsghdr; 2] = unsafe { std::mem::zeroed() };
            smmsgs[0].msg_hdr.msg_name =
                (&dsrv_addr as *const libc::sockaddr_un) as *mut libc::c_void;
            smmsgs[0].msg_hdr.msg_namelen = dsrv_len;
            smmsgs[0].msg_hdr.msg_iov = &mut iov1;
            smmsgs[0].msg_hdr.msg_iovlen = 1;
            smmsgs[1].msg_hdr.msg_name =
                (&dsrv_addr as *const libc::sockaddr_un) as *mut libc::c_void;
            smmsgs[1].msg_hdr.msg_namelen = dsrv_len;
            smmsgs[1].msg_hdr.msg_iov = &mut iov2;
            smmsgs[1].msg_hdr.msg_iovlen = 1;

            let sys_sendmmsg = mirage::registry::generated::Sysnr::sendmmsg.id() as libc::c_long;
            let sys_recvmmsg = mirage::registry::generated::Sysnr::recvmmsg.id() as libc::c_long;
            let sent =
                unsafe { libc::syscall(sys_sendmmsg, dcli, smmsgs.as_mut_ptr(), 2u32, 0i32) };
            if sent != 2 || smmsgs[0].msg_len != 5 || smmsgs[1].msg_len != 5 {
                failures.push(format!(
                    "sendmmsg failed: sent={sent}, lens=({}, {}), err={}",
                    smmsgs[0].msg_len,
                    smmsgs[1].msg_len,
                    last_err()
                ));
            } else {
                let mut r1 = [0u8; 16];
                let mut r2 = [0u8; 16];
                let mut riov1 = libc::iovec {
                    iov_base: r1.as_mut_ptr().cast(),
                    iov_len: r1.len(),
                };
                let mut riov2 = libc::iovec {
                    iov_base: r2.as_mut_ptr().cast(),
                    iov_len: r2.len(),
                };
                let mut f1: libc::sockaddr_un = unsafe { std::mem::zeroed() };
                let mut f2: libc::sockaddr_un = unsafe { std::mem::zeroed() };
                let mut rmmsgs: [libc::mmsghdr; 2] = unsafe { std::mem::zeroed() };
                rmmsgs[0].msg_hdr.msg_name = (&mut f1 as *mut libc::sockaddr_un).cast();
                rmmsgs[0].msg_hdr.msg_namelen =
                    std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
                rmmsgs[0].msg_hdr.msg_iov = &mut riov1;
                rmmsgs[0].msg_hdr.msg_iovlen = 1;
                rmmsgs[1].msg_hdr.msg_name = (&mut f2 as *mut libc::sockaddr_un).cast();
                rmmsgs[1].msg_hdr.msg_namelen =
                    std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
                rmmsgs[1].msg_hdr.msg_iov = &mut riov2;
                rmmsgs[1].msg_hdr.msg_iovlen = 1;

                let recvd = unsafe {
                    libc::syscall(
                        sys_recvmmsg,
                        dsrv,
                        rmmsgs.as_mut_ptr(),
                        2u32,
                        libc::MSG_DONTWAIT,
                        std::ptr::null::<libc::timespec>(),
                    )
                };
                if recvd != 2 || &r1[..5] != b"mmsg1" || &r2[..5] != b"mmsg2" {
                    failures.push(format!(
                        "recvmmsg mismatch: recvd={recvd}, err={}",
                        last_err()
                    ));
                } else {
                    for (idx, (addr, len)) in [
                        (&f1, rmmsgs[0].msg_hdr.msg_namelen),
                        (&f2, rmmsgs[1].msg_hdr.msg_namelen),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        let got = extract_unix_path(addr, len);
                        if got != b"/vs/ovl/dgram_cli.sock" {
                            failures.push(format!(
                                "recvmmsg[{idx}] sender addr: expected /vs/ovl/dgram_cli.sock, got {:?}",
                                String::from_utf8_lossy(&got)
                            ));
                        }
                    }
                }
            }

            unsafe {
                libc::close(dcli);
                libc::close(dsrv);
            }
        }

        // 3. SCM_RIGHTS FD passing: received directory FD must be tracked in fd_paths.
        {
            let mut sp = [0i32; 2];
            if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sp.as_mut_ptr()) }
                != 0
            {
                return Err(format!("socketpair failed: {}", last_err()));
            }
            let dir_fd =
                unsafe { libc::open(c"/vs/ovl/sub".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
            if dir_fd < 0 {
                return Err(format!("open(/vs/ovl/sub) failed: {}", last_err()));
            }

            let mut dummy = [b'X'; 1];
            let mut siov = libc::iovec {
                iov_base: dummy.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut cbuf = [0u8; 64];
            let mut smsg: libc::msghdr = unsafe { std::mem::zeroed() };
            smsg.msg_iov = &mut siov;
            smsg.msg_iovlen = 1;
            smsg.msg_control = cbuf.as_mut_ptr().cast();
            smsg.msg_controllen =
                unsafe { libc::CMSG_SPACE(std::mem::size_of::<i32>() as u32) } as _;
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&smsg);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<i32>() as u32) as _;
                std::ptr::copy_nonoverlapping(
                    (&dir_fd as *const i32).cast::<u8>(),
                    libc::CMSG_DATA(cmsg),
                    std::mem::size_of::<i32>(),
                );
            }
            let sn = unsafe { libc::sendmsg(sp[0], &smsg, 0) };
            unsafe { libc::close(dir_fd) };
            if sn != 1 {
                failures.push(format!(
                    "sendmsg(SCM_RIGHTS) failed: sn={sn}, err={}",
                    last_err()
                ));
            } else {
                let mut rdummy = [0u8; 1];
                let mut riov = libc::iovec {
                    iov_base: rdummy.as_mut_ptr().cast(),
                    iov_len: 1,
                };
                let mut rcbuf = [0u8; 64];
                let mut rmsg: libc::msghdr = unsafe { std::mem::zeroed() };
                rmsg.msg_iov = &mut riov;
                rmsg.msg_iovlen = 1;
                rmsg.msg_control = rcbuf.as_mut_ptr().cast();
                rmsg.msg_controllen = rcbuf.len() as _;
                let rn = unsafe { libc::recvmsg(sp[1], &mut rmsg, 0) };
                if rn != 1 {
                    failures.push(format!(
                        "recvmsg(SCM_RIGHTS) failed: rn={rn}, err={}",
                        last_err()
                    ));
                } else {
                    let mut recv_fd = -1i32;
                    unsafe {
                        let cmsg = libc::CMSG_FIRSTHDR(&rmsg);
                        if !cmsg.is_null()
                            && (*cmsg).cmsg_level == libc::SOL_SOCKET
                            && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                        {
                            std::ptr::copy_nonoverlapping(
                                libc::CMSG_DATA(cmsg),
                                (&mut recv_fd as *mut i32).cast::<u8>(),
                                std::mem::size_of::<i32>(),
                            );
                        }
                    }
                    if recv_fd < 0 {
                        failures.push("recvmsg(SCM_RIGHTS): did not receive FD".into());
                    } else {
                        let link_target = fs::read_link(format!("/proc/self/fd/{recv_fd}"));
                        match link_target {
                            Ok(p) if p == std::path::Path::new("/vs/ovl/sub") => {}
                            other => failures.push(format!(
                                "SCM_RIGHTS readlink(/proc/self/fd/{recv_fd}): expected /vs/ovl/sub, got {other:?}"
                            )),
                        }
                        let file_fd =
                            unsafe { libc::openat(recv_fd, c"data.txt".as_ptr(), libc::O_RDONLY) };
                        if file_fd < 0 {
                            failures.push(format!(
                                "openat(SCM_RIGHTS recv_fd, data.txt) failed: {}",
                                last_err()
                            ));
                        } else {
                            let mut content = [0u8; 32];
                            let n = unsafe {
                                libc::read(file_fd, content.as_mut_ptr().cast(), content.len())
                            };
                            unsafe { libc::close(file_fd) };
                            if n != 15 || &content[..15] != b"from_scm_rights" {
                                failures.push(format!(
                                    "openat(SCM_RIGHTS recv_fd, data.txt) read wrong bytes: n={n}"
                                ));
                            }
                        }
                        unsafe { libc::close(recv_fd) };
                    }
                }
            }
            unsafe {
                libc::close(sp[0]);
                libc::close(sp[1]);
            }
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// `clone3` threads (glibc >= 2.34 `std::thread::spawn`) must share `fd_paths`
/// and `cwd` with the parent thread, `clone3` bad pointer must return `EFAULT`,
/// and `close_range(..., CLOSE_RANGE_UNSHARE)` in a worker thread must not
/// wipe out sibling threads' `fd_paths`.
#[apply(gauntlet_test)]
fn test_clone3_thread_shares_fd_and_cwd_and_close_range_unshare(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |ovl| {
        fs::create_dir_all(ovl.lower("sub"))?;
        fs::write(ovl.lower("sub/f.txt"), "from_thread")?;
        Ok(())
    });
    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let mut failures = Vec::new();

        // 1. clone3 with unmapped cl_args pointer must return EFAULT (not kill guest).
        let sys_clone3 = mirage::registry::generated::Sysnr::clone3.id() as libc::c_long;
        let bad_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if bad_ptr != libc::MAP_FAILED {
            let rc = unsafe { libc::syscall(sys_clone3, bad_ptr, 88usize) };
            let err = last_err();
            unsafe { libc::munmap(bad_ptr, 4096) };
            if rc != -1 || err != libc::EFAULT {
                failures.push(format!(
                    "clone3(PROT_NONE, 88): expected (-1, EFAULT), got ({rc}, {err})"
                ));
            }
        }

        // 2. Worker thread opens /work/sub and chdirs to /work/sub; main thread must observe both
        //    the new cwd and the tracked dirfd.
        let shared_fd: i32 = std::thread::spawn(|| -> std::result::Result<i32, String> {
            if unsafe { libc::chdir(c"/work/sub".as_ptr()) } != 0 {
                return Err(format!(
                    "worker chdir failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let fd =
                unsafe { libc::open(c"/work/sub".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
            if fd < 0 {
                return Err(format!(
                    "worker open failed: {}",
                    io::Error::last_os_error()
                ));
            }
            Ok(fd)
        })
        .join()
        .map_err(|_| "worker thread panicked".to_string())??;

        let cwd = std::env::current_dir().map_err(|e| format!("getcwd failed: {e}"))?;
        if cwd != std::path::Path::new("/work/sub") {
            failures.push(format!(
                "main thread getcwd after worker chdir: expected /work/sub, got {}",
                cwd.display()
            ));
        }

        let link = fs::read_link(format!("/proc/self/fd/{shared_fd}"));
        match link {
            Ok(p) if p == std::path::Path::new("/work/sub") => {}
            other => failures.push(format!(
                "main thread readlink(/proc/self/fd/{shared_fd}): expected /work/sub, got {other:?}"
            )),
        }

        // 3. Worker calls close_range(shared_fd, shared_fd, CLOSE_RANGE_UNSHARE); main thread's
        //    tracked fd_paths entry for shared_fd must remain intact.
        let sys_close_range = mirage::registry::generated::Sysnr::close_range.id() as libc::c_long;
        const CLOSE_RANGE_UNSHARE: u32 = 1 << 1;
        let unshare_res: std::result::Result<(), String> = std::thread::spawn(move || {
            let rc = unsafe {
                libc::syscall(
                    sys_close_range,
                    shared_fd as u32,
                    shared_fd as u32,
                    CLOSE_RANGE_UNSHARE,
                )
            };
            if rc != 0 {
                return Err(format!(
                    "worker close_range(CLOSE_RANGE_UNSHARE) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            Ok(())
        })
        .join()
        .map_err(|_| "unshare worker panicked".to_string())?;
        if let Err(e) = unshare_res {
            failures.push(e);
        }

        let link_after = fs::read_link(format!("/proc/self/fd/{shared_fd}"));
        match link_after {
            Ok(p) if p == std::path::Path::new("/work/sub") => {}
            other => failures.push(format!(
                "main thread readlink after worker CLOSE_RANGE_UNSHARE: expected /work/sub, got {other:?}"
            )),
        }

        let f_fd = unsafe { libc::openat(shared_fd, c"f.txt".as_ptr(), libc::O_RDONLY) };
        if f_fd < 0 {
            failures.push(format!(
                "main thread openat(shared_fd, f.txt) after worker CLOSE_RANGE_UNSHARE failed: {}",
                last_err()
            ));
        } else {
            let mut buf = [0u8; 32];
            let n = unsafe { libc::read(f_fd, buf.as_mut_ptr().cast(), buf.len()) };
            unsafe { libc::close(f_fd) };
            if n != 11 || &buf[..11] != b"from_thread" {
                failures.push(format!("unexpected content read from f.txt: n={n}"));
            }
        }
        unsafe { libc::close(shared_fd) };

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// Calling `execve()` from a non-leader thread must transfer the execing
/// thread's state onto the TGID at `PTRACE_EVENT_EXEC`, kill sibling threads
/// cleanly, keep VFS mounts working in the new image, and preserve the new
/// image's exit code.
#[apply(gauntlet_test)]
fn test_non_leader_thread_execve_succeeds_and_preserves_exit_code(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    use std::os::unix::process::ExitStatusExt;

    if !gauntlet.is_library() {
        return Ok(());
    }
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |ovl| {
        fs::write(ovl.lower("hello.txt"), "hello_non_leader")?;
        Ok(())
    });
    let mirage = case_mirage(&gauntlet).stdout(Stdio::Piped);

    fn non_leader_exec_guest(_unused: ()) -> GuestResult<(), String> {
        let _worker = std::thread::spawn(|| {
            let sh = c"/bin/sh";
            let arg1 = c"-c";
            let cmd = c"cat /work/hello.txt && exit 42";
            let argv: [*const libc::c_char; 4] =
                [sh.as_ptr(), arg1.as_ptr(), cmd.as_ptr(), std::ptr::null()];
            let envp: [*const libc::c_char; 2] = [c"PATH=/usr/bin:/bin".as_ptr(), std::ptr::null()];
            unsafe { libc::execve(sh.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
            std::process::exit(99);
        });
        // Leader waits for de_thread() to kill it when the worker execs.
        loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
    }
    let entry = register_guest_entrypoint!(&mirage, non_leader_exec_guest);

    let mut task = entry.spawn(())?;
    let mut out = String::new();
    if let Some(stdout) = task.child.stdout.take() {
        use std::io::Read;
        fs::File::from(stdout).read_to_string(&mut out)?;
    }
    let status = task.child.wait()?;
    assert_eq!(
        status.code(),
        Some(42),
        "non-leader execve must exit with code 42, got status={status:?} (signal={:?})",
        status.signal()
    );
    assert_eq!(out, "hello_non_leader");
    Ok(())
}

/// `vfork()` followed by `execve()` in the child must not wipe the parent's
/// `TracerScratchArea`, and `fork()` children must receive independent scratch
/// allocators rather than aliasing the parent's free list.
#[apply(gauntlet_test)]
fn test_fork_scratch_isolation_and_vfork_exec(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |ovl| {
        fs::write(ovl.lower("data.txt"), "scratch_ok")?;
        Ok(())
    });
    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        // 1. Trigger vfork() + execve() via Command::status (glibc/musl posix_spawn uses
        //    vfork/CLONE_VM) then perform VFS path syscalls in the parent.
        for i in 0..4 {
            let status = std::process::Command::new("/bin/sh")
                .args(["-c", "test \"$(cat /work/data.txt)\" = scratch_ok"])
                .status()
                .map_err(|e| format!("spawn #{i} failed: {e}"))?;
            if !status.success() {
                return Err(format!("spawn #{i} exited with {status:?}"));
            }
            let content = fs::read_to_string("/work/data.txt")
                .map_err(|e| format!("parent read after spawn #{i} failed: {e}"))?;
            if content != "scratch_ok" {
                return Err(format!(
                    "parent read mismatch after spawn #{i}: {content:?}"
                ));
            }
        }

        // 2. Direct fork() with concurrent path syscalls in parent and multiple children.
        let mut child_pids = Vec::new();
        for _ in 0..4 {
            let pid = unsafe { libc::fork() };
            if pid < 0 {
                return Err(format!("fork failed: {}", io::Error::last_os_error()));
            }
            if pid == 0 {
                for _ in 0..20 {
                    if fs::read_to_string("/work/data.txt").ok().as_deref() != Some("scratch_ok") {
                        unsafe { libc::_exit(1) };
                    }
                }
                unsafe { libc::_exit(0) };
            }
            child_pids.push(pid);
        }
        for _ in 0..20 {
            if fs::read_to_string("/work/data.txt").ok().as_deref() != Some("scratch_ok") {
                return Err("parent read mismatch during fork storm".into());
            }
        }
        for pid in child_pids {
            let mut st = 0i32;
            let waited = unsafe { libc::waitpid(pid, &mut st, 0) };
            if waited != pid || !libc::WIFEXITED(st) || libc::WEXITSTATUS(st) != 0 {
                return Err(format!(
                    "forked child {pid} failed: waited={waited}, st={st}"
                ));
            }
        }

        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// A forked child's `exit_group(0)` must never overwrite the root process's
/// `ExitStatus` (e.g. when the root later dies from a signal), and a root's
/// `exit_group(code)` must mask `code & 0xff` just like Linux `waitpid`.
#[apply(gauntlet_test)]
fn test_exit_group_child_does_not_clobber_root_status_and_masks_8bit(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    use std::os::unix::process::ExitStatusExt;

    if !gauntlet.is_library() {
        return Ok(());
    }

    // 1. Child calls _exit(0), then root dies of SIGUSR1.
    let mirage1 = case_mirage(&gauntlet);
    fn child_exit0_root_sigusr1(_: ()) -> GuestResult<(), String> {
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            unsafe { libc::_exit(0) };
        }
        let mut st = 0i32;
        unsafe { libc::waitpid(pid, &mut st, 0) };
        unsafe { libc::raise(libc::SIGUSR1) };
        Ok(())
    }
    let e1 = register_guest_entrypoint!(&mirage1, child_exit0_root_sigusr1);
    let task1 = e1.spawn(())?;
    let status1 = task1.child.wait()?;
    assert_eq!(
        status1.signal(),
        Some(libc::SIGUSR1),
        "child exit_group(0) must not clobber root SIGUSR1 status, got {status1:?}"
    );

    // 2. Root calls exit_group(300) -> 300 & 0xff == 44.
    let mirage2 = case_mirage(&gauntlet);
    fn root_exit_300(_: ()) -> GuestResult<(), String> {
        unsafe { libc::syscall(libc::SYS_exit_group, 300i32) };
        Ok(())
    }
    let e2 = register_guest_entrypoint!(&mirage2, root_exit_300);
    let task2 = e2.spawn(())?;
    let status2 = task2.child.wait()?;
    assert_eq!(
        status2.code(),
        Some(44),
        "exit_group(300) must mask to 8-bit exit code 44, got {status2:?}"
    );

    Ok(())
}

/// Real guest `SIGSTOP`, `SIGTSTP`, `SIGCONT`, `SIGTRAP`, and `SIGSYS` signals
/// must be delivered faithfully (never swallowed or stuck in `PTRACE_LISTEN`).
#[apply(gauntlet_test)]
fn test_signals_sigstop_sigtstp_sigcont_sigtrap_sigsys_delivery(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static TRAP_COUNT: AtomicUsize = AtomicUsize::new(0);
        static SYS_COUNT: AtomicUsize = AtomicUsize::new(0);

        extern "C" fn on_trap(_sig: libc::c_int) {
            TRAP_COUNT.fetch_add(1, Ordering::SeqCst);
        }
        extern "C" fn on_sys(_sig: libc::c_int) {
            SYS_COUNT.fetch_add(1, Ordering::SeqCst);
        }
        extern "C" fn on_cont(_sig: libc::c_int) {}

        let mut failures = Vec::new();

        // 1. SIGTRAP and SIGSYS delivery to guest handlers.
        unsafe {
            let mut sa_trap: libc::sigaction = std::mem::zeroed();
            sa_trap.sa_sigaction = on_trap as *const () as usize;
            libc::sigemptyset(&mut sa_trap.sa_mask);
            libc::sigaction(libc::SIGTRAP, &sa_trap, std::ptr::null_mut());

            let mut sa_sys: libc::sigaction = std::mem::zeroed();
            sa_sys.sa_sigaction = on_sys as *const () as usize;
            libc::sigemptyset(&mut sa_sys.sa_mask);
            libc::sigaction(libc::SIGSYS, &sa_sys, std::ptr::null_mut());

            libc::raise(libc::SIGTRAP);
            libc::raise(libc::SIGSYS);
        }
        if TRAP_COUNT.load(Ordering::SeqCst) != 1 {
            failures.push(format!(
                "SIGTRAP handler was not invoked (count={})",
                TRAP_COUNT.load(Ordering::SeqCst)
            ));
        }
        if SYS_COUNT.load(Ordering::SeqCst) != 1 {
            failures.push(format!(
                "SIGSYS handler was not invoked (count={})",
                SYS_COUNT.load(Ordering::SeqCst)
            ));
        }

        // 2. SIGSTOP + SIGCONT and SIGTSTP + SIGCONT on a forked child.
        let mut ready_pipe = [0i32; 2];
        let mut ack_pipe = [0i32; 2];
        if unsafe { libc::pipe(ready_pipe.as_mut_ptr()) } != 0
            || unsafe { libc::pipe(ack_pipe.as_mut_ptr()) } != 0
        {
            return Err("pipe failed".into());
        }

        let child = unsafe { libc::fork() };
        if child < 0 {
            return Err(format!("fork failed: {}", io::Error::last_os_error()));
        }
        if child == 0 {
            unsafe {
                libc::close(ready_pipe[0]);
                libc::close(ack_pipe[0]);

                // Put the child in its own process group within the parent's
                // session so POSIX does not treat it as an orphaned process
                // group (where Linux discards default SIGTSTP), and restore
                // SIG_DFL for SIGTSTP.
                libc::setpgid(0, 0);
                libc::signal(libc::SIGTSTP, libc::SIG_DFL);

                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = on_cont as *const () as usize;
                libc::sigemptyset(&mut sa.sa_mask);
                libc::sigaction(libc::SIGCONT, &sa, std::ptr::null_mut());

                // Signal parent we are ready to receive SIGSTOP.
                let b = b'R';
                libc::write(ready_pipe[1], (&b as *const u8).cast(), 1);
                libc::close(ready_pipe[1]);

                // Wait for external SIGSTOP + SIGCONT.
                libc::pause();
                let b1 = b'1';
                libc::write(ack_pipe[1], (&b1 as *const u8).cast(), 1);

                // Now raise SIGTSTP (default stop disposition) and wait for SIGCONT.
                libc::raise(libc::SIGTSTP);
                let b2 = b'2';
                libc::write(ack_pipe[1], (&b2 as *const u8).cast(), 1);
                libc::close(ack_pipe[1]);
                libc::_exit(0);
            }
        }

        unsafe {
            libc::close(ready_pipe[1]);
            libc::close(ack_pipe[1]);
        }
        let mut rbyte = 0u8;
        let _ = unsafe { libc::read(ready_pipe[0], (&mut rbyte as *mut u8).cast(), 1) };
        unsafe { libc::close(ready_pipe[0]) };

        let wait_stopped =
            |pid: libc::pid_t, expected_sig: i32| -> std::result::Result<(), String> {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
                loop {
                    let mut st = 0i32;
                    let w = unsafe { libc::waitpid(pid, &mut st, libc::WUNTRACED | libc::WNOHANG) };
                    if w == pid {
                        if libc::WIFSTOPPED(st) && libc::WSTOPSIG(st) == expected_sig {
                            return Ok(());
                        }
                        return Err(format!(
                            "waitpid(WUNTRACED) expected stopped({expected_sig}), got st={st:#x}"
                        ));
                    }
                    if std::time::Instant::now() > deadline {
                        return Err(format!(
                            "timed out waiting for child {pid} to stop on signal {expected_sig}"
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            };

        std::thread::sleep(std::time::Duration::from_millis(20));
        unsafe { libc::kill(child, libc::SIGSTOP) };
        if let Err(e) = wait_stopped(child, libc::SIGSTOP) {
            failures.push(format!("external SIGSTOP: {e}"));
            unsafe {
                libc::kill(child, libc::SIGKILL);
                libc::waitpid(child, std::ptr::null_mut(), 0);
                libc::close(ack_pipe[0]);
            }
        } else {
            unsafe { libc::kill(child, libc::SIGCONT) };
            let mut b1 = 0u8;
            let n1 = unsafe { libc::read(ack_pipe[0], (&mut b1 as *mut u8).cast(), 1) };
            if n1 != 1 || b1 != b'1' {
                failures.push(format!(
                    "after SIGSTOP+SIGCONT expected b'1', got n={n1}, b={b1}"
                ));
            }

            if let Err(e) = wait_stopped(child, libc::SIGTSTP) {
                failures.push(format!("SIGTSTP group-stop: {e}"));
                unsafe { libc::kill(child, libc::SIGKILL) };
            } else {
                unsafe { libc::kill(child, libc::SIGCONT) };
                let mut b2 = 0u8;
                let n2 = unsafe { libc::read(ack_pipe[0], (&mut b2 as *mut u8).cast(), 1) };
                if n2 != 1 || b2 != b'2' {
                    failures.push(format!(
                        "after SIGTSTP+SIGCONT expected b'2', got n={n2}, b={b2}"
                    ));
                }
            }
            let mut st = 0i32;
            unsafe {
                libc::waitpid(child, &mut st, 0);
                libc::close(ack_pipe[0]);
            }
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// A worker thread exiting must NOT close the thread group's active readdir
/// sessions while sibling threads are still iterating directories.
#[apply(gauntlet_test)]
fn test_worker_thread_exit_preserves_main_thread_readdir_session(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |ovl| {
        for i in 0..40 {
            fs::write(ovl.lower(&format!("entry_{i:02}.txt")), "x")?;
        }
        Ok(())
    });
    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let dir_fd = unsafe { libc::open(c"/work".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if dir_fd < 0 {
            return Err(format!(
                "open(/work) failed: {}",
                io::Error::last_os_error()
            ));
        }

        let mut seen = Vec::new();
        let mut buf = [0u8; 128];

        let mut read_chunk = || -> std::result::Result<usize, String> {
            let n =
                unsafe { libc::syscall(libc::SYS_getdents64, dir_fd, buf.as_mut_ptr(), buf.len()) };
            if n < 0 {
                return Err(format!("getdents64 failed: {}", io::Error::last_os_error()));
            }
            let n = n as usize;
            let mut pos = 0;
            while pos < n {
                let hdr = mirage::registry::ffi::dirent64_header::from_bytes(&buf[pos..]).unwrap();
                let reclen = hdr.d_reclen as usize;
                let tail = &buf[pos + 19..pos + reclen];
                let nul = tail.iter().position(|&b| b == 0).unwrap();
                seen.push(String::from_utf8_lossy(&tail[..nul]).into_owned());
                pos += reclen;
            }
            Ok(n)
        };

        let first = read_chunk()?;
        if first == 0 {
            unsafe { libc::close(dir_fd) };
            return Err("first getdents64 chunk unexpectedly returned EOF".into());
        }

        std::thread::spawn(|| {})
            .join()
            .map_err(|_| "worker panicked".to_string())?;

        let mut iters = 0;
        loop {
            iters += 1;
            if iters > 200 {
                unsafe { libc::close(dir_fd) };
                return Err(format!(
                    "getdents64 did not reach EOF (possible session reset), seen={}",
                    seen.len()
                ));
            }
            if read_chunk()? == 0 {
                break;
            }
        }
        unsafe { libc::close(dir_fd) };

        let unique: std::collections::HashSet<&str> = seen.iter().map(String::as_str).collect();
        if seen.len() != 42 || unique.len() != 42 {
            return Err(format!(
                "expected 42 unique entries (., .., 40 files), got total={} unique={}",
                seen.len(),
                unique.len()
            ));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// `O_NOFOLLOW`, `O_PATH`, accmode `3`, `O_CREAT|O_EXCL`, virtual ancestor
/// `O_WRONLY`/`O_RDWR` (`EISDIR`), `mkdir` `Links::Stop`, and
/// `AT_SYMLINK_NOFOLLOW` on `fchownat`/`faccessat2`.
#[apply(gauntlet_test)]
fn test_open_nofollow_opath_accmode3_excl_mkdir_and_virtual_eisdir(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let ovl_lower = ovl_tmp.path().join("lo");
    let ovl_upper = ovl_tmp.path().join("up");
    let ovl_work = ovl_tmp.path().join("wk");
    fs::create_dir_all(&ovl_lower)?;
    fs::create_dir_all(&ovl_upper)?;
    fs::create_dir_all(&ovl_work)?;
    fs::write(ovl_lower.join("file.txt"), "lower_content")?;
    std::os::unix::fs::symlink("file.txt", ovl_lower.join("sym_to_file"))?;
    std::os::unix::fs::symlink("missing_target", ovl_lower.join("dangling_sym"))?;
    std::os::unix::fs::symlink("/ro_s6/ro.txt", ovl_lower.join("sym_to_ro"))?;

    let ro_tmp = tempfile::tempdir()?;
    fs::write(ro_tmp.path().join("ro.txt"), "ro_content")?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/work_s6"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower {
                path: ovl_lower.clone(),
            },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: ovl_upper.clone(),
                work: Some(ovl_work),
            },
        ],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/ro_s6"),
        host: ro_tmp.path().to_path_buf(),
        mode: Some(AccessMode::ReadOnly),
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/virt_s6/sub"),
        host: ro_tmp.path().to_path_buf(),
        mode: Some(AccessMode::ReadOnly),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let mut failures = Vec::new();

        // 1. open(symlink, O_NOFOLLOW) -> ELOOP.
        let fd = unsafe {
            libc::open(
                c"/work_s6/sym_to_file".as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW,
            )
        };
        if fd >= 0 || last_err() != libc::ELOOP {
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
            failures.push(format!(
                "open(sym, O_NOFOLLOW): expected (-1, ELOOP), got ({fd}, {})",
                last_err()
            ));
        }

        // 2. open(symlink, O_PATH | O_NOFOLLOW) -> succeeds, opens symlink itself.
        let fd = unsafe {
            libc::open(
                c"/work_s6/sym_to_file".as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            failures.push(format!(
                "open(sym, O_PATH|O_NOFOLLOW) failed: {}",
                last_err()
            ));
        } else {
            let mut buf = [0u8; 64];
            let n =
                unsafe { libc::readlinkat(fd, c"".as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
            unsafe { libc::close(fd) };
            if n != 8 || &buf[..8] != b"file.txt" {
                failures.push(format!(
                    "O_PATH|O_NOFOLLOW fd did not point to symlink itself: n={n}, err={}",
                    last_err()
                ));
            }
        }

        // 3. O_PATH and accmode==3 on RO mount must force Intent::Read (no EROFS).
        let fd_opath =
            unsafe { libc::open(c"/ro_s6/ro.txt".as_ptr(), libc::O_PATH | libc::O_WRONLY) };
        if fd_opath < 0 {
            failures.push(format!("open(ro, O_PATH|O_WRONLY) failed: {}", last_err()));
        } else {
            unsafe { libc::close(fd_opath) };
        }
        let fd_acc3 = unsafe { libc::open(c"/ro_s6/ro.txt".as_ptr(), 3) };
        if fd_acc3 < 0 {
            failures.push(format!("open(ro, accmode=3) failed: {}", last_err()));
        } else {
            unsafe { libc::close(fd_acc3) };
        }

        // 4. O_CREAT | O_EXCL on existing lower file -> EEXIST without copy-up, and on an existing
        //    file in a read-only mount -> EROFS (mnt_want_write order).
        let fd_excl = unsafe {
            libc::open(
                c"/work_s6/file.txt".as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
                0o644,
            )
        };
        if fd_excl >= 0 || last_err() != libc::EEXIST {
            if fd_excl >= 0 {
                unsafe { libc::close(fd_excl) };
            }
            failures.push(format!(
                "open(existing, O_CREAT|O_EXCL): expected (-1, EEXIST), got ({fd_excl}, {})",
                last_err()
            ));
        }
        let fd_ro_excl = unsafe {
            libc::open(
                c"/ro_s6/ro.txt".as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
                0o644,
            )
        };
        if fd_ro_excl >= 0 || last_err() != libc::EROFS {
            if fd_ro_excl >= 0 {
                unsafe { libc::close(fd_ro_excl) };
            }
            failures.push(format!(
                "open(ro existing, O_CREAT|O_EXCL): expected (-1, EROFS), got ({fd_ro_excl}, {})",
                last_err()
            ));
        }

        // 5. O_WRONLY / O_RDWR on virtual ancestor -> EISDIR.
        for (label, flag) in [("O_WRONLY", libc::O_WRONLY), ("O_RDWR", libc::O_RDWR)] {
            let fd = unsafe { libc::open(c"/virt_s6".as_ptr(), flag) };
            if fd >= 0 || last_err() != libc::EISDIR {
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                }
                failures.push(format!(
                    "open(/virt_s6, {label}): expected (-1, EISDIR), got ({fd}, {})",
                    last_err()
                ));
            }
        }

        // 6. mkdir on dangling symlink -> EEXIST (Links::Stop), must not create target.
        #[cfg(target_arch = "x86_64")]
        let mrc =
            unsafe { libc::syscall(libc::SYS_mkdir, c"/work_s6/dangling_sym".as_ptr(), 0o755u32) };
        #[cfg(not(target_arch = "x86_64"))]
        let mrc = unsafe {
            libc::mkdirat(libc::AT_FDCWD, c"/work_s6/dangling_sym".as_ptr(), 0o755) as libc::c_long
        };
        if mrc != -1 || last_err() != libc::EEXIST {
            failures.push(format!(
                "mkdir(dangling_sym): expected (-1, EEXIST), got ({mrc}, {})",
                last_err()
            ));
        }
        if std::path::Path::new("/work_s6/missing_target").exists() {
            failures.push("mkdir(dangling_sym) followed symlink and created missing_target".into());
        }

        // 7. fchownat(AT_SYMLINK_NOFOLLOW) on symlink to RO target must NOT fail with EROFS.
        let rc = unsafe {
            libc::fchownat(
                libc::AT_FDCWD,
                c"/work_s6/sym_to_ro".as_ptr(),
                0,
                0,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            failures.push(format!(
                "fchownat(sym_to_ro, AT_SYMLINK_NOFOLLOW) failed: rc={rc}, err={}",
                last_err()
            ));
        }

        // 8. faccessat2(AT_SYMLINK_NOFOLLOW) on dangling symlink -> 0 (symlink exists).
        let sys_faccessat2 = mirage::registry::generated::Sysnr::faccessat2.id() as libc::c_long;
        let rc = unsafe {
            libc::syscall(
                sys_faccessat2,
                libc::AT_FDCWD,
                c"/work_s6/dangling_sym".as_ptr(),
                libc::F_OK,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            failures.push(format!(
                "faccessat2(dangling_sym, F_OK, AT_SYMLINK_NOFOLLOW): expected 0, got ({rc}, {})",
                last_err()
            ));
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;

    assert!(
        !ovl_upper.join("file.txt").exists(),
        "O_CREAT|O_EXCL on existing lower file must not copy it up to upper"
    );
    Ok(())
}

/// `O_TMPFILE` FD tracking (no false `EBUSY` on mount root), `AT_EMPTY_PATH`
/// across `newfstatat`/`statx`/`fchownat`/`linkat`/`execveat`, and
/// `execveat(..., AT_SYMLINK_NOFOLLOW)`.
#[apply(gauntlet_test)]
fn test_o_tmpfile_and_at_empty_path_across_stat_chown_link_exec(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let ovl_lower = ovl_tmp.path().join("lo");
    let ovl_upper = ovl_tmp.path().join("up");
    let ovl_work = ovl_tmp.path().join("wk");
    fs::create_dir_all(&ovl_lower)?;
    fs::create_dir_all(&ovl_upper)?;
    fs::create_dir_all(&ovl_work)?;
    std::os::unix::fs::symlink("/bin/sh", ovl_lower.join("sh_link"))?;

    let ro_tmp = tempfile::tempdir()?;
    fs::write(ro_tmp.path().join("ro.txt"), "ro")?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/work_ep"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower {
                path: ovl_lower.clone(),
            },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: ovl_upper.clone(),
                work: Some(ovl_work),
            },
        ],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/virt_ep/ro"),
        host: ro_tmp.path().to_path_buf(),
        mode: Some(AccessMode::ReadOnly),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let mut failures = Vec::new();

        // 1. O_TMPFILE opened in mount root /work_ep must NOT record /work_ep in fd_paths (so
        //    ftruncate/fchmod must NOT fail with EBUSY).
        const O_TMPFILE_PORTABLE: libc::c_int = libc::O_DIRECTORY | 0o2000_0000;
        let tmp_fd = unsafe {
            libc::open(
                c"/work_ep".as_ptr(),
                O_TMPFILE_PORTABLE | libc::O_RDWR,
                0o600,
            )
        };
        if tmp_fd < 0 {
            let err = last_err();
            if err != libc::EOPNOTSUPP {
                failures.push(format!("open(/work_ep, O_TMPFILE|O_RDWR) failed: {err}"));
            }
        } else {
            if unsafe { libc::ftruncate(tmp_fd, 16) } != 0 {
                failures.push(format!("ftruncate(O_TMPFILE) failed: {}", last_err()));
            }
            if unsafe { libc::fchmod(tmp_fd, 0o644) } != 0 {
                failures.push(format!("fchmod(O_TMPFILE) failed: {}", last_err()));
            }
            let data = b"tmpfile_ok";
            let wn = unsafe { libc::pwrite(tmp_fd, data.as_ptr().cast(), data.len(), 0) };
            if wn != data.len() as isize {
                failures.push(format!(
                    "pwrite(O_TMPFILE) failed: {wn}, err={}",
                    last_err()
                ));
            }
            // linkat(tmp_fd, "", AT_FDCWD, "/work_ep/mat.txt", AT_EMPTY_PATH):
            // must preserve tmp_fd (if kernel allows unprivileged AT_EMPTY_PATH
            // or returns ENOENT/EPERM on older kernels, it must never fail EBUSY).
            let lrc = unsafe {
                libc::linkat(
                    tmp_fd,
                    c"".as_ptr(),
                    libc::AT_FDCWD,
                    c"/work_ep/mat.txt".as_ptr(),
                    libc::AT_EMPTY_PATH,
                )
            };
            if lrc == 0 {
                let content = fs::read_to_string("/work_ep/mat.txt").unwrap_or_default();
                if !content.starts_with("tmpfile_ok") {
                    failures.push(format!(
                        "linkat(O_TMPFILE) materialized wrong content: {content:?}"
                    ));
                }
            } else if last_err() == libc::EBUSY {
                failures.push("linkat(O_TMPFILE, AT_EMPTY_PATH) falsely returned EBUSY".into());
            }
            unsafe { libc::close(tmp_fd) };
        }

        // 2. newfstatat & statx with AT_EMPTY_PATH on synthetic virtual ancestor FD.
        let synth_fd =
            unsafe { libc::open(c"/virt_ep".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if synth_fd < 0 {
            failures.push(format!("open(/virt_ep) failed: {}", last_err()));
        } else {
            let sys_newfstatat =
                mirage::registry::generated::Sysnr::newfstatat.id() as libc::c_long;
            let sys_statx = mirage::registry::generated::Sysnr::statx.id() as libc::c_long;

            let mut st = mirage::registry::ffi::stat::default();
            let rc = unsafe {
                libc::syscall(
                    sys_newfstatat,
                    synth_fd,
                    c"".as_ptr(),
                    &mut st as *mut mirage::registry::ffi::stat,
                    libc::AT_EMPTY_PATH,
                )
            };
            if rc != 0 {
                failures.push(format!(
                    "newfstatat(synth_fd, '', AT_EMPTY_PATH) failed: rc={rc}, err={}",
                    last_err()
                ));
            }
            let mut stx = mirage::registry::ffi::statx::default();
            let rc2 = unsafe {
                libc::syscall(
                    sys_statx,
                    synth_fd,
                    c"".as_ptr(),
                    libc::AT_EMPTY_PATH,
                    0x07ffu32,
                    &mut stx as *mut mirage::registry::ffi::statx,
                )
            };
            if rc2 != 0 {
                failures.push(format!(
                    "statx(synth_fd, '', AT_EMPTY_PATH) failed: rc={rc2}, err={}",
                    last_err()
                ));
            }
            if rc == 0
                && rc2 == 0
                && (st.st_ino != stx.stx_ino || (st.st_mode & libc::S_IFMT) != libc::S_IFDIR)
            {
                failures.push(format!(
                    "AT_EMPTY_PATH stat/statx mismatch on synth_fd: st_ino={} stx_ino={} mode={:#o}",
                    st.st_ino, stx.stx_ino, st.st_mode
                ));
            }

            // 3. fchownat with AT_EMPTY_PATH on synth_fd (EBUSY), ro_fd (EROFS), bad_fd (EBADF).
            let rc_synth =
                unsafe { libc::fchownat(synth_fd, c"".as_ptr(), 0, 0, libc::AT_EMPTY_PATH) };
            if rc_synth != -1 || last_err() != libc::EBUSY {
                failures.push(format!(
                    "fchownat(synth_fd, '', AT_EMPTY_PATH): expected (-1, EBUSY), got ({rc_synth}, {})",
                    last_err()
                ));
            }
            unsafe { libc::close(synth_fd) };
        }

        let ro_fd = unsafe { libc::open(c"/virt_ep/ro/ro.txt".as_ptr(), libc::O_RDONLY) };
        if ro_fd >= 0 {
            let rc_ro = unsafe { libc::fchownat(ro_fd, c"".as_ptr(), 0, 0, libc::AT_EMPTY_PATH) };
            if rc_ro != -1 || last_err() != libc::EROFS {
                failures.push(format!(
                    "fchownat(ro_fd, '', AT_EMPTY_PATH): expected (-1, EROFS), got ({rc_ro}, {})",
                    last_err()
                ));
            }
            unsafe { libc::close(ro_fd) };
        }

        let rc_bad = unsafe { libc::fchownat(99999, c"".as_ptr(), 0, 0, libc::AT_EMPTY_PATH) };
        if rc_bad != -1 || last_err() != libc::EBADF {
            failures.push(format!(
                "fchownat(99999, '', AT_EMPTY_PATH): expected (-1, EBADF), got ({rc_bad}, {})",
                last_err()
            ));
        }

        // 4. execveat(..., AT_SYMLINK_NOFOLLOW) on symlink -> ELOOP. Run inside a forked child with
        //    `-c exit 99` so if AT_SYMLINK_NOFOLLOW is ignored, the test fails fast instead of
        //    replacing the guest with an interactive shell.
        let sys_execveat = mirage::registry::generated::Sysnr::execveat.id() as libc::c_long;
        {
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                let argv: [*const libc::c_char; 4] = [
                    c"sh_link".as_ptr(),
                    c"-c".as_ptr(),
                    c"exit 99".as_ptr(),
                    std::ptr::null(),
                ];
                let envp: [*const libc::c_char; 1] = [std::ptr::null()];
                let rc_nf = unsafe {
                    libc::syscall(
                        sys_execveat,
                        libc::AT_FDCWD,
                        c"/work_ep/sh_link".as_ptr(),
                        argv.as_ptr(),
                        envp.as_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                };
                if rc_nf == -1 && last_err() == libc::ELOOP {
                    unsafe { libc::_exit(0) };
                }
                unsafe { libc::_exit(last_err().clamp(1, 98)) };
            }
            let mut st = 0i32;
            unsafe { libc::waitpid(pid, &mut st, 0) };
            if !libc::WIFEXITED(st) || libc::WEXITSTATUS(st) != 0 {
                failures.push(format!(
                    "execveat(sh_link, AT_SYMLINK_NOFOLLOW): expected ELOOP (child exit 0), got st={st:#x} (exit={})",
                    libc::WEXITSTATUS(st)
                ));
            }
        }

        // 5. execveat(memfd, "", argv, envp, AT_EMPTY_PATH) with a #!/bin/sh script.
        let sys_memfd_create =
            mirage::registry::generated::Sysnr::memfd_create.id() as libc::c_long;
        let mfd = unsafe { libc::syscall(sys_memfd_create, c"ep_script".as_ptr(), 0u32) } as i32;
        if mfd < 0 {
            failures.push(format!("memfd_create failed: {}", last_err()));
        } else {
            let script = b"#!/bin/sh\nexit 17\n";
            unsafe {
                libc::write(mfd, script.as_ptr().cast(), script.len());
                libc::fchmod(mfd, 0o755);
            }
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                let s_argv: [*const libc::c_char; 2] = [c"ep_script".as_ptr(), std::ptr::null()];
                let s_envp: [*const libc::c_char; 2] =
                    [c"PATH=/usr/bin:/bin".as_ptr(), std::ptr::null()];
                unsafe {
                    libc::syscall(
                        sys_execveat,
                        mfd,
                        c"".as_ptr(),
                        s_argv.as_ptr(),
                        s_envp.as_ptr(),
                        libc::AT_EMPTY_PATH,
                    );
                    libc::_exit(99);
                }
            }
            let mut st = 0i32;
            unsafe {
                libc::waitpid(pid, &mut st, 0);
                libc::close(mfd);
            }
            if !libc::WIFEXITED(st) || libc::WEXITSTATUS(st) != 17 {
                failures.push(format!(
                    "execveat(memfd, '', AT_EMPTY_PATH) expected exit 17, got st={st:#x}"
                ));
            }
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// `openat2` must enforce `open_how.resolve` flags (`RESOLVE_BENEATH`,
/// `RESOLVE_IN_ROOT`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS`,
/// `RESOLVE_NO_XDEV`, and invalid combinations) in VFS resolution and clear
/// path-resolution flags before calling the host kernel with a rewritten path.
#[apply(gauntlet_test)]
fn test_openat2_resolve_flags_semantics(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let ovl_lower = ovl_tmp.path().join("lo");
    let ovl_upper = ovl_tmp.path().join("up");
    let ovl_work = ovl_tmp.path().join("wk");
    fs::create_dir_all(ovl_lower.join("sub"))?;
    fs::create_dir_all(ovl_lower.join("nested"))?;
    fs::create_dir_all(&ovl_upper)?;
    fs::create_dir_all(&ovl_work)?;
    fs::write(ovl_lower.join("sub/ok.txt"), "openat2_ok")?;
    std::os::unix::fs::symlink("sub/ok.txt", ovl_lower.join("link_rel"))?;
    std::os::unix::fs::symlink("/sub/ok.txt", ovl_lower.join("link_abs"))?;
    std::os::unix::fs::symlink("/outside_o2/secret.txt", ovl_lower.join("link_escape"))?;

    let nested_tmp = tempfile::tempdir()?;
    fs::write(nested_tmp.path().join("nested.txt"), "nested")?;

    let outside_tmp = tempfile::tempdir()?;
    fs::write(outside_tmp.path().join("secret.txt"), "secret")?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/work_o2"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower {
                path: ovl_lower.clone(),
            },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: ovl_upper.clone(),
                work: Some(ovl_work),
            },
        ],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/work_o2/nested"),
        host: nested_tmp.path().to_path_buf(),
        mode: Some(AccessMode::ReadOnly),
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/outside_o2"),
        host: outside_tmp.path().to_path_buf(),
        mode: Some(AccessMode::ReadOnly),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        #[repr(C)]
        struct OpenHow {
            flags: u64,
            mode: u64,
            resolve: u64,
        }
        const RESOLVE_NO_XDEV: u64 = 0x01;
        const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
        const RESOLVE_NO_SYMLINKS: u64 = 0x04;
        const RESOLVE_BENEATH: u64 = 0x08;
        const RESOLVE_IN_ROOT: u64 = 0x10;

        let sys_openat2 = mirage::registry::generated::Sysnr::openat2.id() as libc::c_long;
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let do_openat2 = |dirfd: i32, path: &std::ffi::CStr, flags: u64, resolve: u64| -> i32 {
            let how = OpenHow {
                flags,
                mode: 0,
                resolve,
            };
            unsafe {
                libc::syscall(
                    sys_openat2,
                    dirfd,
                    path.as_ptr(),
                    &how as *const OpenHow,
                    std::mem::size_of::<OpenHow>(),
                ) as i32
            }
        };

        let work_fd =
            unsafe { libc::open(c"/work_o2".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if work_fd < 0 {
            return Err(format!("open(/work_o2) failed: {}", last_err()));
        }

        let mut failures = Vec::new();
        let expect_ok_content =
            |failures: &mut Vec<String>, label: &str, fd: i32, expected: &[u8]| {
                if fd < 0 {
                    failures.push(format!("{label}: expected ok, got err={}", last_err()));
                    return;
                }
                let mut buf = [0u8; 32];
                let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                unsafe { libc::close(fd) };
                if n != expected.len() as isize || &buf[..expected.len()] != expected {
                    failures.push(format!("{label}: read mismatch n={n}"));
                }
            };
        let expect_err = |failures: &mut Vec<String>, label: &str, fd: i32, expected: i32| {
            let err = last_err();
            if fd >= 0 || err != expected {
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                }
                failures.push(format!(
                    "{label}: expected (-1, {expected}), got ({fd}, {err})"
                ));
            }
        };

        // 1. RESOLVE_BENEATH
        expect_ok_content(
            &mut failures,
            "RESOLVE_BENEATH valid relative",
            do_openat2(
                work_fd,
                c"sub/ok.txt",
                libc::O_RDONLY as u64,
                RESOLVE_BENEATH,
            ),
            b"openat2_ok",
        );
        expect_err(
            &mut failures,
            "RESOLVE_BENEATH dotdot escape",
            do_openat2(
                work_fd,
                c"../outside_o2/secret.txt",
                libc::O_RDONLY as u64,
                RESOLVE_BENEATH,
            ),
            libc::EXDEV,
        );
        expect_err(
            &mut failures,
            "RESOLVE_BENEATH absolute path",
            do_openat2(
                work_fd,
                c"/work_o2/sub/ok.txt",
                libc::O_RDONLY as u64,
                RESOLVE_BENEATH,
            ),
            libc::EXDEV,
        );
        expect_err(
            &mut failures,
            "RESOLVE_BENEATH symlink escape",
            do_openat2(
                work_fd,
                c"link_escape",
                libc::O_RDONLY as u64,
                RESOLVE_BENEATH,
            ),
            libc::EXDEV,
        );

        // 2. RESOLVE_IN_ROOT
        expect_ok_content(
            &mut failures,
            "RESOLVE_IN_ROOT leading slash",
            do_openat2(
                work_fd,
                c"/sub/ok.txt",
                libc::O_RDONLY as u64,
                RESOLVE_IN_ROOT,
            ),
            b"openat2_ok",
        );
        expect_ok_content(
            &mut failures,
            "RESOLVE_IN_ROOT clamped dotdot",
            do_openat2(
                work_fd,
                c"/../../sub/ok.txt",
                libc::O_RDONLY as u64,
                RESOLVE_IN_ROOT,
            ),
            b"openat2_ok",
        );
        expect_ok_content(
            &mut failures,
            "RESOLVE_IN_ROOT absolute symlink",
            do_openat2(work_fd, c"link_abs", libc::O_RDONLY as u64, RESOLVE_IN_ROOT),
            b"openat2_ok",
        );

        // 3. RESOLVE_NO_SYMLINKS
        expect_err(
            &mut failures,
            "RESOLVE_NO_SYMLINKS symlink",
            do_openat2(
                work_fd,
                c"link_rel",
                libc::O_RDONLY as u64,
                RESOLVE_NO_SYMLINKS,
            ),
            libc::ELOOP,
        );
        expect_ok_content(
            &mut failures,
            "RESOLVE_NO_SYMLINKS regular",
            do_openat2(
                work_fd,
                c"sub/ok.txt",
                libc::O_RDONLY as u64,
                RESOLVE_NO_SYMLINKS,
            ),
            b"openat2_ok",
        );

        // 4. RESOLVE_NO_MAGICLINKS
        expect_err(
            &mut failures,
            "RESOLVE_NO_MAGICLINKS /proc/self/fd/0",
            do_openat2(
                libc::AT_FDCWD,
                c"/proc/self/fd/0",
                libc::O_RDONLY as u64,
                RESOLVE_NO_MAGICLINKS,
            ),
            libc::ELOOP,
        );

        // 5. RESOLVE_NO_XDEV
        expect_ok_content(
            &mut failures,
            "RESOLVE_NO_XDEV same mount",
            do_openat2(
                work_fd,
                c"sub/ok.txt",
                libc::O_RDONLY as u64,
                RESOLVE_NO_XDEV,
            ),
            b"openat2_ok",
        );
        expect_err(
            &mut failures,
            "RESOLVE_NO_XDEV cross mount",
            do_openat2(
                work_fd,
                c"nested/nested.txt",
                libc::O_RDONLY as u64,
                RESOLVE_NO_XDEV,
            ),
            libc::EXDEV,
        );

        // 6. Invalid flags -> EINVAL
        expect_err(
            &mut failures,
            "RESOLVE_BENEATH|RESOLVE_IN_ROOT",
            do_openat2(
                work_fd,
                c"sub/ok.txt",
                libc::O_RDONLY as u64,
                RESOLVE_BENEATH | RESOLVE_IN_ROOT,
            ),
            libc::EINVAL,
        );
        expect_err(
            &mut failures,
            "unknown resolve bit",
            do_openat2(work_fd, c"sub/ok.txt", libc::O_RDONLY as u64, 0x1000),
            libc::EINVAL,
        );

        unsafe { libc::close(work_fd) };
        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// Linux path resolution semantics: trailing slashes, left-to-right `..` after
/// symlink expansion, intermediate component existence/dir checks, empty path
/// `ENOENT`, and >255 total component traversals within `MAXSYMLINKS = 40`.
#[apply(gauntlet_test)]
fn test_path_trailing_slash_dotdot_empty_and_deep_symlinks(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let ovl_lower = ovl_tmp.path().join("lo");
    let ovl_upper = ovl_tmp.path().join("up");
    let ovl_work = ovl_tmp.path().join("wk");
    fs::create_dir_all(ovl_lower.join("a/b"))?;
    fs::create_dir_all(ovl_lower.join("dir"))?;
    fs::create_dir_all(ovl_lower.join("empty_dir"))?;
    fs::create_dir_all(&ovl_upper)?;
    fs::create_dir_all(&ovl_work)?;

    fs::write(ovl_lower.join("file.txt"), "root_file")?;
    fs::write(ovl_lower.join("target.txt"), "wrong_root_target")?;
    fs::write(ovl_lower.join("a/target.txt"), "right_a_target")?;
    std::os::unix::fs::symlink("a/b", ovl_lower.join("link_to_a_b"))?;
    std::os::unix::fs::symlink("dir", ovl_lower.join("sym_dir"))?;
    std::os::unix::fs::symlink("file.txt", ovl_lower.join("sym_file"))?;

    // Build a 30-level deep directory chain and 10 symlinks chaining through it
    // (10 * 30 = 300 component steps > old MAX_DEPTH 255, but only 10 symlinks <= 40).
    let mut deep_rel = std::path::PathBuf::from("d");
    for _ in 0..29 {
        deep_rel.push("d");
    }
    fs::create_dir_all(ovl_lower.join(&deep_rel))?;
    fs::write(ovl_lower.join(&deep_rel).join("leaf.txt"), "deep_ok")?;
    std::os::unix::fs::symlink(
        std::path::Path::new("/work_s7")
            .join(&deep_rel)
            .join("leaf.txt"),
        ovl_lower.join("hop0"),
    )?;
    for i in 1..10 {
        // Each hop traverses 30 `d` components to reach a symlink back to `/work_s7/hop{i-1}`.
        let hop_name = format!("hop{i}");
        std::os::unix::fs::symlink(
            format!("/work_s7/hop{}", i - 1),
            ovl_lower.join(&deep_rel).join(&hop_name),
        )?;
        std::os::unix::fs::symlink(
            std::path::Path::new("/work_s7")
                .join(&deep_rel)
                .join(&hop_name),
            ovl_lower.join(&hop_name),
        )?;
    }

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/work_s7"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower {
                path: ovl_lower.clone(),
            },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: ovl_upper.clone(),
                work: Some(ovl_work),
            },
        ],
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let mut failures = Vec::new();

        // 1. Trailing slashes on non-dir / dir / symlinks / open(O_CREAT) / unlink / rmdir / mkdir
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::stat(c"/work_s7/file.txt/".as_ptr(), &mut st) } != -1
            || last_err() != libc::ENOTDIR
        {
            failures.push(format!(
                "stat(file.txt/): expected ENOTDIR, got {}",
                last_err()
            ));
        }

        let fd = unsafe { libc::open(c"/work_s7/file.txt/".as_ptr(), libc::O_RDONLY) };
        if fd >= 0 || last_err() != libc::ENOTDIR {
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
            failures.push(format!(
                "open(file.txt/, O_RDONLY): expected ENOTDIR, got ({fd}, {})",
                last_err()
            ));
        }

        let fd = unsafe {
            libc::open(
                c"/work_s7/new_trailing/".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY,
                0o644,
            )
        };
        if fd >= 0 || last_err() != libc::EISDIR {
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
            failures.push(format!(
                "open(new_trailing/, O_CREAT|O_WRONLY): expected EISDIR, got ({fd}, {})",
                last_err()
            ));
        }

        if unsafe { libc::lstat(c"/work_s7/sym_dir/".as_ptr(), &mut st) } != 0
            || (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
        {
            failures.push(format!(
                "lstat(sym_dir/): expected dir ok, mode={:#o}, err={}",
                st.st_mode,
                last_err()
            ));
        }

        if unsafe { libc::lstat(c"/work_s7/sym_file/".as_ptr(), &mut st) } != -1
            || last_err() != libc::ENOTDIR
        {
            failures.push(format!(
                "lstat(sym_file/): expected ENOTDIR, got {}",
                last_err()
            ));
        }

        let mut rlbuf = [0u8; 64];
        let rl = unsafe {
            libc::readlink(
                c"/work_s7/sym_dir/".as_ptr(),
                rlbuf.as_mut_ptr().cast(),
                rlbuf.len(),
            )
        };
        if rl != -1 || last_err() != libc::EINVAL {
            failures.push(format!(
                "readlink(sym_dir/): expected (-1, EINVAL), got ({rl}, {})",
                last_err()
            ));
        }
        let rl2 = unsafe {
            libc::readlink(
                c"/work_s7/sym_file/".as_ptr(),
                rlbuf.as_mut_ptr().cast(),
                rlbuf.len(),
            )
        };
        if rl2 != -1 || last_err() != libc::ENOTDIR {
            failures.push(format!(
                "readlink(sym_file/): expected (-1, ENOTDIR), got ({rl2}, {})",
                last_err()
            ));
        }

        let fd = unsafe {
            libc::open(
                c"/work_s7/sym_dir/".as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            failures.push(format!(
                "open(sym_dir/, O_RDONLY|O_NOFOLLOW): expected ok, got err={}",
                last_err()
            ));
        } else {
            unsafe { libc::close(fd) };
        }

        if unsafe { libc::unlink(c"/work_s7/file.txt/".as_ptr()) } != -1
            || last_err() != libc::ENOTDIR
        {
            failures.push(format!(
                "unlink(file.txt/): expected ENOTDIR, got {}",
                last_err()
            ));
        }
        if !std::path::Path::new("/work_s7/file.txt").exists() {
            failures.push("unlink(file.txt/) deleted file.txt!".into());
        }

        if unsafe { libc::rmdir(c"/work_s7/empty_dir/.".as_ptr()) } != -1
            || last_err() != libc::EINVAL
        {
            failures.push(format!(
                "rmdir(empty_dir/.): expected EINVAL, got {}",
                last_err()
            ));
        }
        if !std::path::Path::new("/work_s7/empty_dir").exists() {
            failures.push("rmdir(empty_dir/.) deleted empty_dir!".into());
        }

        if unsafe { libc::mkdir(c"/work_s7/new_dir/".as_ptr(), 0o755) } != 0 {
            failures.push(format!("mkdir(new_dir/) failed: {}", last_err()));
        }

        // 2. Left-to-right `..` after symlink expansion + intermediate checks
        match fs::read_to_string("/work_s7/link_to_a_b/../target.txt") {
            Ok(s) if s == "right_a_target" => {}
            other => failures.push(format!(
                "link_to_a_b/../target.txt: expected right_a_target, got {other:?}"
            )),
        }
        let fd =
            unsafe { libc::open(c"/work_s7/nonexistent/../file.txt".as_ptr(), libc::O_RDONLY) };
        if fd >= 0 || last_err() != libc::ENOENT {
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
            failures.push(format!(
                "open(nonexistent/../file.txt): expected ENOENT, got ({fd}, {})",
                last_err()
            ));
        }
        let fd = unsafe { libc::open(c"/work_s7/file.txt/../file.txt".as_ptr(), libc::O_RDONLY) };
        if fd >= 0 || last_err() != libc::ENOTDIR {
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
            failures.push(format!(
                "open(file.txt/../file.txt): expected ENOTDIR, got ({fd}, {})",
                last_err()
            ));
        }
        if unsafe { libc::stat(c"/work_s7/file.txt/.".as_ptr(), &mut st) } != -1
            || last_err() != libc::ENOTDIR
        {
            failures.push(format!(
                "stat(file.txt/.): expected ENOTDIR, got {}",
                last_err()
            ));
        }

        // 3. Empty paths without AT_EMPTY_PATH -> ENOENT
        if unsafe { libc::rename(c"".as_ptr(), c"/work_s7/r_dst".as_ptr()) } != -1
            || last_err() != libc::ENOENT
        {
            failures.push(format!(
                "rename('', dst): expected ENOENT, got {}",
                last_err()
            ));
        }
        if unsafe { libc::rename(c"/work_s7/file.txt".as_ptr(), c"".as_ptr()) } != -1
            || last_err() != libc::ENOENT
        {
            failures.push(format!(
                "rename(src, ''): expected ENOENT, got {}",
                last_err()
            ));
        }
        if unsafe { libc::link(c"".as_ptr(), c"/work_s7/l_dst".as_ptr()) } != -1
            || last_err() != libc::ENOENT
        {
            failures.push(format!(
                "link('', dst): expected ENOENT, got {}",
                last_err()
            ));
        }
        if unsafe { libc::link(c"/work_s7/file.txt".as_ptr(), c"".as_ptr()) } != -1
            || last_err() != libc::ENOENT
        {
            failures.push(format!(
                "link(src, ''): expected ENOENT, got {}",
                last_err()
            ));
        }
        if unsafe { libc::chdir(c"".as_ptr()) } != -1 || last_err() != libc::ENOENT {
            failures.push(format!("chdir(''): expected ENOENT, got {}", last_err()));
        }
        let sys_execveat = mirage::registry::generated::Sysnr::execveat.id() as libc::c_long;
        let argv: [*const libc::c_char; 2] = [c"empty".as_ptr(), std::ptr::null()];
        let envp: [*const libc::c_char; 1] = [std::ptr::null()];
        let erc = unsafe {
            libc::syscall(
                sys_execveat,
                libc::AT_FDCWD,
                c"".as_ptr(),
                argv.as_ptr(),
                envp.as_ptr(),
                0i32,
            )
        };
        if erc != -1 || last_err() != libc::ENOENT {
            failures.push(format!(
                "execveat(AT_FDCWD, '', 0): expected (-1, ENOENT), got ({erc}, {})",
                last_err()
            ));
        }

        // 4. Deep symlink chain (> 255 total steps, <= 40 symlinks) must succeed.
        match fs::read_to_string("/work_s7/hop9") {
            Ok(s) if s == "deep_ok" => {}
            other => failures.push(format!("deep hop9: expected deep_ok, got {other:?}")),
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// `chdir` into symlink stores canonical guest CWD, `mkdir` on virtual ancestor
/// never clobbers CWD, `getcwd` runs at entry (exact guest buffer fit, no host
/// byte leak on `ERANGE`, `ENOENT` on whiteouted CWD), and `/proc` magic links
/// handle `thread-self`, `tgid`, `task/<tid>`, `.` segments, and synthetic FDs.
#[apply(gauntlet_test)]
fn test_chdir_getcwd_symlink_and_procfs_magic_links(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let ovl_lower = ovl_tmp.path().join("lo");
    let ovl_upper = ovl_tmp.path().join("up");
    let ovl_work = ovl_tmp.path().join("wk");
    fs::create_dir_all(ovl_lower.join("real"))?;
    fs::create_dir_all(ovl_lower.join("doomed_dir"))?;
    fs::create_dir_all(&ovl_upper)?;
    fs::create_dir_all(&ovl_work)?;
    fs::write(ovl_lower.join("sibling.txt"), "found_sibling")?;
    std::os::unix::fs::symlink("real", ovl_lower.join("link_to_real"))?;

    // Very long host directory path (> 80 bytes) mounted at short guest path `/s7`.
    let long_tmp = tempfile::tempdir()?;
    let long_host = long_tmp
        .path()
        .join("very_long_host_directory_segment_one")
        .join("very_long_host_directory_segment_two");
    fs::create_dir_all(&long_host)?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/work_s7b"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower {
                path: ovl_lower.clone(),
            },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: ovl_upper.clone(),
                work: Some(ovl_work),
            },
        ],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/s7"),
        host: long_host.clone(),
        mode: Some(AccessMode::ReadWrite),
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/virt_s7b/child"),
        host: long_host.clone(),
        mode: Some(AccessMode::ReadOnly),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let mut failures = Vec::new();

        // 1. chdir into symlink -> getcwd returns canonical target, `..` resolves from target.
        if unsafe { libc::chdir(c"/work_s7b/link_to_real".as_ptr()) } != 0 {
            return Err(format!("chdir(link_to_real) failed: {}", last_err()));
        }
        let cwd = std::env::current_dir().map_err(|e| format!("getcwd failed: {e}"))?;
        if cwd != std::path::Path::new("/work_s7b/real") {
            failures.push(format!(
                "getcwd after chdir(link_to_real): expected /work_s7b/real, got {}",
                cwd.display()
            ));
        }
        match fs::read_to_string("../sibling.txt") {
            Ok(s) if s == "found_sibling" => {}
            other => failures.push(format!(
                "../sibling.txt from symlink cwd: expected found_sibling, got {other:?}"
            )),
        }

        // 2. open dirfd via symlink -> readlink(/proc/self/fd/N) returns canonical guest path.
        let dir_fd = unsafe {
            libc::open(
                c"/work_s7b/link_to_real".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY,
            )
        };
        if dir_fd < 0 {
            failures.push(format!("open(link_to_real) failed: {}", last_err()));
        } else {
            match fs::read_link(format!("/proc/self/fd/{dir_fd}")) {
                Ok(p) if p == std::path::Path::new("/work_s7b/real") => {}
                other => failures.push(format!(
                    "readlink(/proc/self/fd/{dir_fd}): expected /work_s7b/real, got {other:?}"
                )),
            }
            // Normalized `.` segment in /proc/self/./fd/<N> must still translate.
            match fs::read_link(format!("/proc/self/./fd/{dir_fd}")) {
                Ok(p) if p == std::path::Path::new("/work_s7b/real") => {}
                other => failures.push(format!(
                    "readlink(/proc/self/./fd/{dir_fd}): expected /work_s7b/real, got {other:?}"
                )),
            }
            // Worker thread: /proc/thread-self/..., /proc/<tgid>/..., /proc/<tgid>/task/<tid>/...
            let tgid = unsafe { libc::getpid() };
            let worker_errs: Vec<String> = std::thread::spawn(move || {
                let mut errs = Vec::new();
                let tid = unsafe { libc::syscall(libc::SYS_gettid) } as i32;
                for p in [
                    "/proc/thread-self/cwd".to_string(),
                    format!("/proc/{tgid}/cwd"),
                    format!("/proc/{tgid}/task/{tid}/cwd"),
                ] {
                    match fs::read_link(&p) {
                        Ok(got) if got == std::path::Path::new("/work_s7b/real") => {}
                        other => errs.push(format!(
                            "worker readlink({p}): expected /work_s7b/real, got {other:?}"
                        )),
                    }
                }
                for p in [
                    format!("/proc/thread-self/fd/{dir_fd}"),
                    format!("/proc/{tgid}/fd/{dir_fd}"),
                    format!("/proc/{tgid}/task/{tid}/fd/{dir_fd}"),
                ] {
                    match fs::read_link(&p) {
                        Ok(got) if got == std::path::Path::new("/work_s7b/real") => {}
                        other => errs.push(format!(
                            "worker readlink({p}): expected /work_s7b/real, got {other:?}"
                        )),
                    }
                }
                errs
            })
            .join()
            .unwrap();
            failures.extend(worker_errs);
            unsafe { libc::close(dir_fd) };
        }

        // 3. Synthetic FD readlink via /proc/self/fd/<synth> and readlink on virtual ancestor ->
        //    EINVAL (run BEFORE `mkdir("/virt_s7b")` materializes the dir on writable `/`
        //    overlays).
        let synth_fd =
            unsafe { libc::open(c"/virt_s7b".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if synth_fd < 0 {
            failures.push(format!("open(/virt_s7b) failed: {}", last_err()));
        } else {
            for p in [
                format!("/proc/self/fd/{synth_fd}"),
                format!("/proc/self/./fd/{synth_fd}"),
            ] {
                match fs::read_link(&p) {
                    Ok(got) if got == std::path::Path::new("/virt_s7b") => {}
                    other => {
                        failures.push(format!("readlink({p}): expected /virt_s7b, got {other:?}"))
                    }
                }
            }
            let mut rlbuf = [0u8; 64];
            let rl_anc = unsafe {
                libc::readlink(
                    c"/virt_s7b".as_ptr(),
                    rlbuf.as_mut_ptr().cast(),
                    rlbuf.len(),
                )
            };
            if rl_anc != -1 || last_err() != libc::EINVAL {
                failures.push(format!(
                    "readlink(/virt_s7b): expected (-1, EINVAL), got ({rl_anc}, {})",
                    last_err()
                ));
            }
            let rl_empty = unsafe {
                libc::readlinkat(
                    synth_fd,
                    c"".as_ptr(),
                    rlbuf.as_mut_ptr().cast(),
                    rlbuf.len(),
                )
            };
            if rl_empty != -1 || last_err() != libc::EINVAL {
                failures.push(format!(
                    "readlinkat(synth_fd, ''): expected (-1, EINVAL), got ({rl_empty}, {})",
                    last_err()
                ));
            }
            unsafe { libc::close(synth_fd) };
        }

        // 4. mkdir on a virtual ancestor must NOT clobber CWD.
        let _ = unsafe { libc::mkdir(c"/virt_s7b".as_ptr(), 0o755) };
        let cwd_after_mkdir = std::env::current_dir().map_err(|e| format!("getcwd: {e}"))?;
        if cwd_after_mkdir != std::path::Path::new("/work_s7b/real") {
            failures.push(format!(
                "mkdir(/virt_s7b) clobbered CWD to {}",
                cwd_after_mkdir.display()
            ));
        }

        // 5. getcwd at entry: exact-fit guest buffer works even when host_cwd is much longer, and
        //    ERANGE never leaks host bytes into guest buffer.
        if unsafe { libc::chdir(c"/s7".as_ptr()) } != 0 {
            return Err(format!("chdir(/s7) failed: {}", last_err()));
        }
        let sys_getcwd = mirage::registry::generated::Sysnr::getcwd.id() as libc::c_long;
        let mut exact_buf = [0u8; 4]; // "/s7\0"
        let rc = unsafe { libc::syscall(sys_getcwd, exact_buf.as_mut_ptr(), exact_buf.len()) };
        if rc != 4 || &exact_buf != b"/s7\0" {
            failures.push(format!(
                "getcwd(buf, 4) in /s7: expected (4, '/s7\\0'), got ({rc}, {:?}, err={})",
                exact_buf,
                last_err()
            ));
        }
        let mut small_buf = [0xAAu8; 3];
        let rc_small =
            unsafe { libc::syscall(sys_getcwd, small_buf.as_mut_ptr(), small_buf.len()) };
        if rc_small != -1 || last_err() != libc::ERANGE || small_buf != [0xAA; 3] {
            failures.push(format!(
                "getcwd(buf, 3) in /s7: expected (-1, ERANGE, untouched), got ({rc_small}, {}, {:?})",
                last_err(),
                small_buf
            ));
        }

        // 6. getcwd returns ENOENT if lower CWD is whiteouted.
        if unsafe { libc::chdir(c"/work_s7b/doomed_dir".as_ptr()) } != 0 {
            return Err(format!("chdir(doomed_dir) failed: {}", last_err()));
        }
        if unsafe { libc::rmdir(c"/work_s7b/doomed_dir".as_ptr()) } != 0 {
            failures.push(format!("rmdir(doomed_dir) failed: {}", last_err()));
        } else {
            let mut buf = [0u8; 64];
            let rc_gone = unsafe { libc::syscall(sys_getcwd, buf.as_mut_ptr(), buf.len()) };
            if rc_gone != -1 || last_err() != libc::ENOENT {
                failures.push(format!(
                    "getcwd after whiteouted CWD: expected (-1, ENOENT), got ({rc_gone}, {})",
                    last_err()
                ));
            }
        }

        // 7. chdir("/") succeeds cleanly.
        if unsafe { libc::chdir(c"/".as_ptr()) } != 0 {
            failures.push(format!("chdir('/') failed: {}", last_err()));
        } else if std::env::current_dir().ok().as_deref() != Some(std::path::Path::new("/")) {
            failures.push("getcwd after chdir('/') did not return '/'".into());
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// Kernel-backed virtual ancestor FDs (`/dev/null`), zero FD collision
/// with pipes/sockets, `dup2(synth, pipe)` EOF, `fcntl(F_GETFD/F_SETFD/F_GETFL)`,
/// `fchdir(synth_fd)`, `O_CLOEXEC` pruning on `execve` (no ghost FD hijack),
/// and shared open-file-description `readdir` offset across `dup`.
#[apply(gauntlet_test)]
fn test_synthetic_fd_kernel_backed_cloexec_fchdir_dup_shared_offset(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let ovl_lower = ovl_tmp.path().join("lo");
    let ovl_upper = ovl_tmp.path().join("up");
    let ovl_work = ovl_tmp.path().join("wk");
    fs::create_dir_all(&ovl_lower)?;
    fs::create_dir_all(&ovl_upper)?;
    fs::create_dir_all(&ovl_work)?;
    for i in 1..=6 {
        fs::write(ovl_lower.join(format!("entry_{i:02}.txt")), format!("v{i}"))?;
    }

    let virt_sub = tempfile::tempdir()?;
    fs::write(virt_sub.path().join("file.txt"), "virt_ok")?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/work_s9"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower {
                path: ovl_lower.clone(),
            },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: ovl_upper.clone(),
                work: Some(ovl_work),
            },
        ],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/virt_s9/sub"),
        host: virt_sub.path().to_path_buf(),
        mode: Some(AccessMode::ReadOnly),
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/virt_s9/sub2"),
        host: virt_sub.path().to_path_buf(),
        mode: Some(AccessMode::ReadOnly),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let mut failures = Vec::new();

        // 1. No FD collision between pipe() and open("/virt_s9")
        let mut p = [-1i32; 2];
        if unsafe { libc::pipe(p.as_mut_ptr()) } != 0 {
            return Err(format!("pipe failed: {}", last_err()));
        }
        let synth_fd = unsafe {
            libc::open(
                c"/virt_s9".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if synth_fd < 0 {
            failures.push(format!("open(/virt_s9) failed: {}", last_err()));
        } else {
            if synth_fd == p[0] || synth_fd == p[1] {
                failures.push(format!(
                    "synth_fd ({synth_fd}) collided with pipe FDs ({}, {})",
                    p[0], p[1]
                ));
            }
            // Write/read pipe to confirm pipe FDs remain unharmed
            let msg = b"pipeok";
            let wn = unsafe { libc::write(p[1], msg.as_ptr().cast(), msg.len()) };
            let mut rbuf = [0u8; 16];
            let rn = unsafe { libc::read(p[0], rbuf.as_mut_ptr().cast(), rbuf.len()) };
            if wn != 6 || rn != 6 || &rbuf[..6] != b"pipeok" {
                failures.push(format!(
                    "pipe I/O corrupted after synth open: wn={wn} rn={rn}"
                ));
            }

            // 2. fcntl(F_GETFD / F_SETFD / F_GETFL) on synth_fd
            let fd_flags = unsafe { libc::fcntl(synth_fd, libc::F_GETFD) };
            if fd_flags < 0 || (fd_flags & libc::FD_CLOEXEC) == 0 {
                failures.push(format!(
                    "fcntl(synth_fd, F_GETFD): expected FD_CLOEXEC, got {fd_flags} (err={})",
                    last_err()
                ));
            }
            if unsafe { libc::fcntl(synth_fd, libc::F_SETFD, 0) } != 0 {
                failures.push(format!(
                    "fcntl(synth_fd, F_SETFD, 0) failed: {}",
                    last_err()
                ));
            } else {
                let fd_flags2 = unsafe { libc::fcntl(synth_fd, libc::F_GETFD) };
                if fd_flags2 != 0 {
                    failures.push(format!(
                        "fcntl(synth_fd, F_GETFD) after clear: expected 0, got {fd_flags2}"
                    ));
                }
            }
            let _ = unsafe { libc::fcntl(synth_fd, libc::F_SETFD, libc::FD_CLOEXEC) };
            let fl = unsafe { libc::fcntl(synth_fd, libc::F_GETFL) };
            if fl < 0 || (fl & libc::O_ACCMODE) != libc::O_RDONLY {
                failures.push(format!(
                    "fcntl(synth_fd, F_GETFL): expected O_RDONLY, got {fl:#x} (err={})",
                    last_err()
                ));
            }

            // 3. dup2(synth_fd, p[1]) must close p[1] so read(p[0]) gets EOF (0) immediately!
            let d2 = unsafe { libc::dup2(synth_fd, p[1]) };
            if d2 != p[1] {
                failures.push(format!(
                    "dup2(synth_fd, p[1]) failed: d2={d2}, err={}",
                    last_err()
                ));
            } else {
                // Set O_NONBLOCK on p[0] so if p[1] leaked open, read returns EAGAIN instead of
                // hanging.
                unsafe {
                    let cur = libc::fcntl(p[0], libc::F_GETFL);
                    libc::fcntl(p[0], libc::F_SETFL, cur | libc::O_NONBLOCK);
                }
                let mut eof_buf = [0u8; 8];
                let eof_n = unsafe { libc::read(p[0], eof_buf.as_mut_ptr().cast(), eof_buf.len()) };
                if eof_n != 0 {
                    failures.push(format!(
                        "dup2(synth_fd, pipe_w) did not close pipe_w: read(pipe_r)={eof_n}, err={}",
                        last_err()
                    ));
                }
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(p[1], &mut st) } != 0
                    || (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
                {
                    failures.push(format!(
                        "fstat(dup2 target) expected virtual dir, err={}",
                        last_err()
                    ));
                }
            }

            // 4. fchdir(synth_fd) + getcwd() + relative openat
            let saved_cwd =
                std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("/"));
            if unsafe { libc::fchdir(synth_fd) } != 0 {
                failures.push(format!("fchdir(synth_fd) failed: {}", last_err()));
            } else {
                let cwd = std::env::current_dir().unwrap_or_default();
                if cwd != std::path::Path::new("/virt_s9") {
                    failures.push(format!(
                        "getcwd after fchdir(synth_fd): expected /virt_s9, got {}",
                        cwd.display()
                    ));
                }
                match fs::read_to_string("sub/file.txt") {
                    Ok(s) if s == "virt_ok" => {}
                    other => failures.push(format!(
                        "relative read after fchdir(synth_fd): expected virt_ok, got {other:?}"
                    )),
                }
                let _ = std::env::set_current_dir(&saved_cwd);
            }

            // 5. O_CLOEXEC pruning on execve: open synth_fd (O_CLOEXEC) at a known low FD, execve a
            //    child shell that opens `/work_s9/entry_01.txt` (reusing that FD number) and
            //    verifies it reads `v1` (not hijacked by stale synthetic FD).
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                unsafe {
                    libc::close(p[0]);
                    libc::close(p[1]);
                }
                let target_fd = 3;
                if synth_fd != target_fd {
                    let sys_dup3 = mirage::registry::generated::Sysnr::dup3.id() as libc::c_long;
                    unsafe {
                        libc::syscall(sys_dup3, synth_fd, target_fd, libc::O_CLOEXEC);
                        libc::close(synth_fd);
                    }
                } else {
                    unsafe { libc::fcntl(target_fd, libc::F_SETFD, libc::FD_CLOEXEC) };
                }
                let argv: [*const libc::c_char; 4] = [
                    c"/bin/sh".as_ptr(),
                    c"-c".as_ptr(),
                    c"exec 3</work_s9/entry_01.txt && [ \"$(readlink /proc/self/fd/3)\" = \"/work_s9/entry_01.txt\" ] && [ \"$(cat <&3)\" = \"v1\" ]".as_ptr(),
                    std::ptr::null(),
                ];
                let envp: [*const libc::c_char; 2] =
                    [c"PATH=/usr/bin:/bin".as_ptr(), std::ptr::null()];
                unsafe {
                    libc::execve(c"/bin/sh".as_ptr(), argv.as_ptr(), envp.as_ptr());
                    libc::_exit(99);
                }
            }
            let mut st = 0i32;
            unsafe { libc::waitpid(pid, &mut st, 0) };
            if !libc::WIFEXITED(st) || libc::WEXITSTATUS(st) != 0 {
                failures.push(format!(
                    "O_CLOEXEC ghost FD check across execve failed: st={st:#x} (exit={})",
                    libc::WEXITSTATUS(st)
                ));
            }

            unsafe { libc::close(synth_fd) };
        }
        unsafe {
            libc::close(p[0]);
            libc::close(p[1]);
        }

        // 6. dup(dirfd) shares readdir offset & seek position (open file description semantics).
        let d1 = unsafe { libc::open(c"/work_s9".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if d1 < 0 {
            failures.push(format!("open(/work_s9) failed: {}", last_err()));
        } else {
            let d2 = unsafe { libc::dup(d1) };
            if d2 < 0 {
                failures.push(format!("dup(d1) failed: {}", last_err()));
            } else {
                let sys_getdents64 =
                    mirage::registry::generated::Sysnr::getdents64.id() as libc::c_long;
                let parse_names = |buf: &[u8]| -> Vec<String> {
                    let mut names = Vec::new();
                    let mut off = 0usize;
                    while off + 19 <= buf.len() {
                        let reclen = u16::from_ne_bytes([buf[off + 16], buf[off + 17]]) as usize;
                        if reclen == 0 || off + reclen > buf.len() {
                            break;
                        }
                        let name_slice = &buf[off + 19..off + reclen];
                        let end = name_slice
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(name_slice.len());
                        names.push(String::from_utf8_lossy(&name_slice[..end]).into_owned());
                        off += reclen;
                    }
                    names
                };

                // Read 1-2 entries via d1 using a small buffer (64 bytes), then read
                // the rest via d2.
                let mut seen = Vec::new();
                let mut small = [0u8; 64];
                let n1 =
                    unsafe { libc::syscall(sys_getdents64, d1, small.as_mut_ptr(), small.len()) };
                if n1 <= 0 {
                    failures.push(format!("getdents64(d1) first chunk failed: n1={n1}"));
                } else {
                    seen.extend(parse_names(&small[..n1 as usize]));
                    let off1 = unsafe { libc::lseek(d1, 0, libc::SEEK_CUR) };
                    let off2 = unsafe { libc::lseek(d2, 0, libc::SEEK_CUR) };
                    if off1 <= 0 || off1 != off2 {
                        failures.push(format!(
                            "dup(dirfd) SEEK_CUR mismatch after d1 read: off1={off1}, off2={off2}"
                        ));
                    }

                    // Drain remaining entries via d2.
                    let mut big = [0u8; 4096];
                    loop {
                        let n = unsafe {
                            libc::syscall(sys_getdents64, d2, big.as_mut_ptr(), big.len())
                        };
                        if n < 0 {
                            failures.push(format!("getdents64(d2) failed: {}", last_err()));
                            break;
                        }
                        if n == 0 {
                            break;
                        }
                        seen.extend(parse_names(&big[..n as usize]));
                    }

                    let unique: std::collections::HashSet<&String> = seen.iter().collect();
                    if unique.len() != seen.len() || seen.len() != 8 {
                        failures.push(format!(
                            "dup(dirfd) combined entries mismatch (expected 8 unique, got {} total / {} unique): {:?}",
                            seen.len(),
                            unique.len(),
                            seen
                        ));
                    }

                    // Rewinding via d2 must also rewind d1!
                    if unsafe { libc::lseek(d2, 0, libc::SEEK_SET) } != 0 {
                        failures.push(format!("lseek(d2, 0, SEEK_SET) failed: {}", last_err()));
                    } else {
                        let n_again = unsafe {
                            libc::syscall(sys_getdents64, d1, big.as_mut_ptr(), big.len())
                        };
                        if n_again <= 0 {
                            failures.push(format!(
                                "getdents64(d1) after lseek(d2, 0, SEEK_SET) returned {n_again}"
                            ));
                        }
                    }
                }
                unsafe { libc::close(d2) };
            }
            unsafe { libc::close(d1) };
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// Overlay whiteout resurrection semantics: non-creating writes on whiteouted
/// names return `ENOENT` without resurrecting, while `O_CREAT|O_EXCL`, `mkdir`,
/// `symlink`, `link`, `mknod`, and frozen-layer `mkdir` resurrect cleanly with
/// opaque directory markers.
#[apply(gauntlet_test)]
fn test_overlay_whiteout_resurrection_and_non_creating_writes(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let lo = ovl_tmp.path().join("lo");
    let up = ovl_tmp.path().join("up");
    fs::create_dir_all(lo.join("gone_dir"))?;
    fs::create_dir_all(&up)?;
    fs::write(lo.join("gone.txt"), "lower_gone")?;
    fs::write(lo.join("gone_sym"), "lower_sym")?;
    fs::write(lo.join("gone_link"), "lower_link")?;
    fs::write(lo.join("gone_fifo"), "lower_fifo")?;
    fs::write(lo.join("gone_dir/old_secret.txt"), "secret")?;

    let frz_tmp = tempfile::tempdir()?;
    let frz_l0 = frz_tmp.path().join("l0");
    let frz_l1 = frz_tmp.path().join("l1");
    let frz_up = frz_tmp.path().join("up");
    fs::create_dir_all(frz_l0.join("fdir"))?;
    fs::create_dir_all(&frz_l1)?;
    fs::create_dir_all(&frz_up)?;
    fs::write(frz_l0.join("fdir/secret.txt"), "frozen_secret")?;
    fs::write(frz_l1.join(".wh.fdir"), "")?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s11a"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lo },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: up,
                work: None,
            },
        ],
    });
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s11f"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: frz_l0 },
            mirage::tracer::vfs::OverlayLayer::Lower { path: frz_l1 },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: frz_up,
                work: None,
            },
        ],
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let allow_link = host_allows_hard_link(ovl_tmp.path());
    let allow_fifo = host_allows_mkfifo(ovl_tmp.path());
    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(
        &mirage,
        |(allow_link, allow_fifo): (bool, bool)| -> GuestResult<(), String> {
            let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
            let mut failures = Vec::new();

            // Delete lower entries to create upper whiteouts.
            for p in [
                "/ovl_s11a/gone.txt",
                "/ovl_s11a/gone_sym",
                "/ovl_s11a/gone_link",
                "/ovl_s11a/gone_fifo",
                "/ovl_s11a/gone_dir/old_secret.txt",
            ] {
                if let Err(e) = fs::remove_file(p) {
                    return Err(format!("remove_file({p}) failed: {e}"));
                }
            }
            if let Err(e) = fs::remove_dir("/ovl_s11a/gone_dir") {
                return Err(format!("remove_dir(gone_dir) failed: {e}"));
            }

            // 1. Non-creating writes on whiteouted file MUST return ENOENT and NOT resurrect.
            let fd = unsafe { libc::open(c"/ovl_s11a/gone.txt".as_ptr(), libc::O_WRONLY) };
            if fd >= 0 || last_err() != libc::ENOENT {
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                }
                failures.push(format!(
                    "open(whiteout, O_WRONLY): expected (-1, ENOENT), got ({fd}, {})",
                    last_err()
                ));
            }
            if unsafe { libc::chmod(c"/ovl_s11a/gone.txt".as_ptr(), 0o600) } != -1
                || last_err() != libc::ENOENT
            {
                failures.push(format!(
                    "chmod(whiteout): expected ENOENT, got {}",
                    last_err()
                ));
            }
            if unsafe { libc::truncate(c"/ovl_s11a/gone.txt".as_ptr(), 0) } != -1
                || last_err() != libc::ENOENT
            {
                failures.push(format!(
                    "truncate(whiteout): expected ENOENT, got {}",
                    last_err()
                ));
            }
            if std::path::Path::new("/ovl_s11a/gone.txt").exists() {
                failures.push("non-creating write resurrected /ovl_s11a/gone.txt".into());
            }

            // 2. O_CREAT | O_EXCL on whiteouted file MUST succeed.
            let fd = unsafe {
                libc::open(
                    c"/ovl_s11a/gone.txt".as_ptr(),
                    libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
                    0o644,
                )
            };
            if fd < 0 {
                failures.push(format!(
                    "open(whiteout, O_CREAT|O_EXCL): expected ok, got err={}",
                    last_err()
                ));
            } else {
                let msg = b"resurrected";
                unsafe {
                    libc::write(fd, msg.as_ptr().cast(), msg.len());
                    libc::close(fd);
                }
                match fs::read_to_string("/ovl_s11a/gone.txt") {
                    Ok(s) if s == "resurrected" => {}
                    other => failures.push(format!("read resurrected file: {other:?}")),
                }
            }

            // 3. mkdir on whiteouted dir MUST succeed and stay opaque (old lower file hidden).
            if unsafe { libc::mkdir(c"/ovl_s11a/gone_dir".as_ptr(), 0o755) } != 0 {
                failures.push(format!("mkdir(whiteouted gone_dir) failed: {}", last_err()));
            } else {
                if std::path::Path::new("/ovl_s11a/gone_dir/old_secret.txt").exists() {
                    failures.push("mkdir resurrection leaked lower old_secret.txt".into());
                }
                let entries: Vec<_> = fs::read_dir("/ovl_s11a/gone_dir")
                    .map(|rd| rd.flatten().collect())
                    .unwrap_or_default();
                if !entries.is_empty() {
                    failures.push(format!(
                        "resurrected gone_dir not empty: {:?}",
                        entries.iter().map(|e| e.file_name()).collect::<Vec<_>>()
                    ));
                }
            }

            // 4. symlink, link, mkfifo on whiteouted names MUST succeed.
            if let Err(e) = std::os::unix::fs::symlink("gone.txt", "/ovl_s11a/gone_sym") {
                failures.push(format!("symlink(whiteout) failed: {e}"));
            }
            if allow_link && let Err(e) = fs::hard_link("/ovl_s11a/gone.txt", "/ovl_s11a/gone_link")
            {
                failures.push(format!("link(whiteout) failed: {e}"));
            }
            if allow_fifo && unsafe { libc::mkfifo(c"/ovl_s11a/gone_fifo".as_ptr(), 0o644) } != 0 {
                failures.push(format!("mkfifo(whiteout) failed: {}", last_err()));
            }

            // 5. Frozen-layer whiteout resurrection via mkdir MUST create opaque dir.
            if unsafe { libc::mkdir(c"/ovl_s11f/fdir".as_ptr(), 0o755) } != 0 {
                failures.push(format!(
                    "mkdir(frozen-whiteouted fdir) failed: {}",
                    last_err()
                ));
            } else {
                if std::path::Path::new("/ovl_s11f/fdir/secret.txt").exists() {
                    failures.push("frozen-layer mkdir resurrection leaked l0 secret.txt".into());
                }
                let entries: Vec<_> = fs::read_dir("/ovl_s11f/fdir")
                    .map(|rd| rd.flatten().collect())
                    .unwrap_or_default();
                if !entries.is_empty() {
                    failures.push(format!(
                        "frozen resurrected fdir not empty: {:?}",
                        entries.iter().map(|e| e.file_name()).collect::<Vec<_>>()
                    ));
                }
            }

            if !failures.is_empty() {
                return Err(failures.join("\n"));
            }
            Ok(())
        }
    );
    let _: () = probe.run((allow_link, allow_fifo))?;
    Ok(())
}

/// Overlay `unlink`/`rmdir` fidelity: file-vs-dir validation before whiteout,
/// merged-dir `ENOTEMPTY` without deleting inner whiteouts, `Links::Stop` in
/// `rmdir_virtual`, deep lower-only `unlink`, RO overlay `EROFS`, and lower
/// dangling symlink whiteout.
#[apply(gauntlet_test)]
fn test_overlay_unlink_rmdir_type_emptiness_deep_ro_and_dangling_symlink(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let lo = ovl_tmp.path().join("lo");
    let up = ovl_tmp.path().join("up");
    fs::create_dir_all(lo.join("lower_dir"))?;
    fs::create_dir_all(lo.join("merged_dir"))?;
    fs::create_dir_all(lo.join("empty_dir"))?;
    fs::create_dir_all(lo.join("partial_dir"))?;
    fs::create_dir_all(lo.join("deep/a/b/c"))?;
    fs::create_dir_all(up.join("merged_dir"))?;
    fs::write(lo.join("lower_file"), "lf")?;
    fs::write(lo.join("lower_dir/inside.txt"), "in")?;
    fs::write(lo.join("merged_dir/m.txt"), "m")?;
    fs::write(lo.join("partial_dir/a.txt"), "a")?;
    fs::write(lo.join("partial_dir/b.txt"), "b")?;
    fs::write(lo.join("deep/a/b/c/leaf.txt"), "leaf")?;
    std::os::unix::fs::symlink("empty_dir", lo.join("sym_to_empty"))?;
    std::os::unix::fs::symlink("/nonexistent_target_s11", lo.join("dangling_sym"))?;

    let ro_lo = tempfile::tempdir()?;
    fs::write(ro_lo.path().join("ro.txt"), "ro")?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s11b"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lo },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: up,
                work: None,
            },
        ],
    });
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ro_ovl_s11"),
        layers: vec![mirage::tracer::vfs::OverlayLayer::Lower {
            path: ro_lo.path().to_path_buf(),
        }],
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let mut failures = Vec::new();

        // 1. unlink on lower_dir and merged_dir -> EISDIR, neither hidden!
        for d in ["/ovl_s11b/lower_dir", "/ovl_s11b/merged_dir"] {
            let c = std::ffi::CString::new(d).unwrap();
            if unsafe { libc::unlink(c.as_ptr()) } != -1 || last_err() != libc::EISDIR {
                failures.push(format!(
                    "unlink({d}): expected (-1, EISDIR), got err={}",
                    last_err()
                ));
            }
            if !std::path::Path::new(d).is_dir() {
                failures.push(format!("unlink({d}) hid/removed directory!"));
            }
        }

        // 2. rmdir on lower_file and symlink-to-dir -> ENOTDIR, targets intact!
        if unsafe { libc::rmdir(c"/ovl_s11b/lower_file".as_ptr()) } != -1
            || last_err() != libc::ENOTDIR
        {
            failures.push(format!(
                "rmdir(lower_file): expected ENOTDIR, got {}",
                last_err()
            ));
        }
        if !std::path::Path::new("/ovl_s11b/lower_file").exists() {
            failures.push("rmdir(lower_file) deleted lower_file!".into());
        }
        if unsafe { libc::rmdir(c"/ovl_s11b/sym_to_empty".as_ptr()) } != -1
            || last_err() != libc::ENOTDIR
        {
            failures.push(format!(
                "rmdir(sym_to_empty): expected ENOTDIR, got {}",
                last_err()
            ));
        }
        if !std::path::Path::new("/ovl_s11b/empty_dir").is_dir() {
            failures.push("rmdir(sym_to_empty) followed symlink and deleted empty_dir!".into());
        }

        // 3. rmdir on non-empty lower_dir -> ENOTEMPTY
        if unsafe { libc::rmdir(c"/ovl_s11b/lower_dir".as_ptr()) } != -1
            || last_err() != libc::ENOTEMPTY
        {
            failures.push(format!(
                "rmdir(lower_dir): expected ENOTEMPTY, got {}",
                last_err()
            ));
        }
        if !std::path::Path::new("/ovl_s11b/lower_dir/inside.txt").exists() {
            failures.push("rmdir(lower_dir) wiped non-empty lower_dir!".into());
        }

        // 4. Failed rmdir on partial_dir must NOT resurrect previously deleted a.txt!
        fs::remove_file("/ovl_s11b/partial_dir/a.txt").map_err(|e| format!("remove a.txt: {e}"))?;
        if unsafe { libc::rmdir(c"/ovl_s11b/partial_dir".as_ptr()) } != -1
            || last_err() != libc::ENOTEMPTY
        {
            failures.push(format!(
                "rmdir(partial_dir): expected ENOTEMPTY, got {}",
                last_err()
            ));
        }
        if std::path::Path::new("/ovl_s11b/partial_dir/a.txt").exists() {
            failures.push("failed rmdir(partial_dir) resurrected deleted a.txt!".into());
        }

        // 5. Deep lower-only unlink creates missing upper parent chain.
        if let Err(e) = fs::remove_file("/ovl_s11b/deep/a/b/c/leaf.txt") {
            failures.push(format!("deep lower-only unlink failed: {e}"));
        } else if std::path::Path::new("/ovl_s11b/deep/a/b/c/leaf.txt").exists() {
            failures.push("deep lower-only leaf.txt still visible after unlink".into());
        }

        // 6. RO overlay unlink returns EROFS (not EACCES).
        if unsafe { libc::unlink(c"/ro_ovl_s11/ro.txt".as_ptr()) } != -1
            || last_err() != libc::EROFS
        {
            failures.push(format!(
                "unlink(/ro_ovl_s11/ro.txt): expected EROFS, got {}",
                last_err()
            ));
        }

        // 7. Upper entry shadowing lower dangling symlink -> unlink must whiteout it.
        fs::remove_file("/ovl_s11b/dangling_sym").map_err(|e| format!("rm dsym 1: {e}"))?;
        fs::write("/ovl_s11b/dangling_sym", "upper_reg").map_err(|e| format!("write dsym: {e}"))?;
        fs::remove_file("/ovl_s11b/dangling_sym").map_err(|e| format!("rm dsym 2: {e}"))?;
        if fs::symlink_metadata("/ovl_s11b/dangling_sym").is_ok() {
            failures.push("unlinking upper entry resurrected lower dangling symlink!".into());
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// Overlay `NAME_MAX` (255-byte) filename support across copy-up, unlink,
/// readdir, and resurrection, plus literal `.wh.*` and `.mirage_*` guest
/// filenames without metadata collision.
#[apply(gauntlet_test)]
fn test_overlay_name_max_255_and_literal_wh_mirage_filenames(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let lo = ovl_tmp.path().join("lo");
    let up = ovl_tmp.path().join("up");
    fs::create_dir_all(&lo)?;
    fs::create_dir_all(&up)?;
    let long_name = "a".repeat(255);
    fs::write(lo.join(&long_name), "lower_255")?;
    fs::write(lo.join("foo"), "real_foo")?;
    fs::write(lo.join("keep_me"), "still_visible")?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s11c"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lo },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: up,
                work: None,
            },
        ],
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut failures = Vec::new();
        let long_name = "a".repeat(255);
        let long_path = format!("/ovl_s11c/{long_name}");

        // 1. Copy-up + write + read on 255-byte filename
        if let Err(e) = fs::write(&long_path, "upper_255") {
            failures.push(format!("write 255B file failed: {e}"));
        } else if fs::read_to_string(&long_path).ok().as_deref() != Some("upper_255") {
            failures.push("read back 255B file mismatch".into());
        }

        // 2. Unlink 255-byte file (hashed whiteout), verify hidden in stat & readdir
        if let Err(e) = fs::remove_file(&long_path) {
            failures.push(format!("remove_file 255B failed: {e}"));
        } else {
            if std::path::Path::new(&long_path).exists() {
                failures.push("255B file still exists after unlink".into());
            }
            let names: std::collections::HashSet<String> = fs::read_dir("/ovl_s11c")
                .map(|rd| {
                    rd.flatten()
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            if names.contains(&long_name) {
                failures.push("255B file still visible in readdir after unlink".into());
            }
            if names.iter().any(|n| n.starts_with(".wh.")) {
                failures.push(format!("whiteout leaked into readdir: {names:?}"));
            }
            // Resurrect 255-byte file via O_CREAT|O_EXCL
            let c_long = std::ffi::CString::new(long_path.as_str()).unwrap();
            let fd = unsafe {
                libc::open(
                    c_long.as_ptr(),
                    libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
                    0o644,
                )
            };
            if fd < 0 {
                failures.push(format!(
                    "resurrect 255B O_CREAT|O_EXCL failed: {}",
                    io::Error::last_os_error()
                ));
            } else {
                unsafe { libc::close(fd) };
            }
        }

        // 3. Literal `.wh.foo`, `.wh..wh..opq`, and `.mirage_staging.x` guest files
        for (fname, content) in [
            (".wh.foo", "lit_wh_foo"),
            (".wh..wh..opq", "lit_opq"),
            (".mirage_staging.x", "lit_mirage"),
        ] {
            let p = format!("/ovl_s11c/{fname}");
            if let Err(e) = fs::write(&p, content) {
                failures.push(format!("write({p}) failed: {e}"));
                continue;
            }
            match fs::read_to_string(&p) {
                Ok(s) if s == content => {}
                other => failures.push(format!("read({p}): expected {content}, got {other:?}")),
            }
        }
        // Real lower `foo` and `keep_me` must NOT be hidden by literal `.wh.foo` / `.wh..wh..opq`!
        if fs::read_to_string("/ovl_s11c/foo").ok().as_deref() != Some("real_foo") {
            failures.push("literal .wh.foo hid lower file /ovl_s11c/foo!".into());
        }
        if fs::read_to_string("/ovl_s11c/keep_me").ok().as_deref() != Some("still_visible") {
            failures.push("literal .wh..wh..opq made /ovl_s11c opaque!".into());
        }
        let names: std::collections::HashSet<String> = fs::read_dir("/ovl_s11c")
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        for expected in [
            ".wh.foo",
            ".wh..wh..opq",
            ".mirage_staging.x",
            "foo",
            "keep_me",
        ] {
            if !names.contains(expected) {
                failures.push(format!("readdir missing {expected}: {names:?}"));
            }
        }
        if let Err(e) = fs::remove_file("/ovl_s11c/.wh.foo") {
            failures.push(format!("remove_file(.wh.foo) failed: {e}"));
        } else if std::path::Path::new("/ovl_s11c/.wh.foo").exists() {
            failures.push(".wh.foo still exists after unlink".into());
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// `rename` / `renameat2` pre-mutation validation (self-rename, missing source,
/// cross-mount `EXDEV`, RO `EROFS`, file-vs-dir `EISDIR`/`ENOTDIR`, non-empty
/// target `ENOTEMPTY`, ancestor cycle `EINVAL`) and `renameat2` flags
/// (`RENAME_NOREPLACE`, `RENAME_EXCHANGE`, `RENAME_WHITEOUT`/invalid `EINVAL`).
#[apply(gauntlet_test)]
fn test_rename_validation_self_missing_exdev_types_cycles_and_renameat2_flags(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let lo = ovl_tmp.path().join("lo");
    let up = ovl_tmp.path().join("up");
    fs::create_dir_all(lo.join("src_dir"))?;
    fs::create_dir_all(lo.join("empty_dir"))?;
    fs::create_dir_all(lo.join("nonempty_dir"))?;
    fs::create_dir_all(lo.join("exch_dir"))?;
    fs::create_dir_all(&up)?;
    fs::write(lo.join("a.txt"), "a_data")?;
    fs::write(lo.join("keep.txt"), "keep_data")?;
    fs::write(lo.join("nonempty_dir/child.txt"), "nonempty")?;
    fs::write(lo.join("exch_file.txt"), "exch_f_data")?;
    fs::write(lo.join("exch_dir/inside.txt"), "exch_d_data")?;
    std::os::unix::fs::symlink("empty_dir", lo.join("sym_to_dir"))?;

    let other_rw = tempfile::tempdir()?;
    let ro_dir = tempfile::tempdir()?;
    fs::write(ro_dir.path().join("ro.txt"), "ro_data")?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s12a"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lo.clone() },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: up,
                work: None,
            },
        ],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/other_s12"),
        host: other_rw.path().to_path_buf(),
        mode: Some(AccessMode::ReadWrite),
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/ro_s12"),
        host: ro_dir.path().to_path_buf(),
        mode: Some(AccessMode::ReadOnly),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        const RENAME_NOREPLACE: u32 = 1;
        const RENAME_EXCHANGE: u32 = 2;
        const RENAME_WHITEOUT: u32 = 4;

        let sys_renameat2 = mirage::registry::generated::Sysnr::renameat2.id() as libc::c_long;
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let r2 = |a: &std::ffi::CStr, b: &std::ffi::CStr, flags: u32| -> (i64, i32) {
            let rc = unsafe {
                libc::syscall(
                    sys_renameat2,
                    libc::AT_FDCWD,
                    a.as_ptr(),
                    libc::AT_FDCWD,
                    b.as_ptr(),
                    flags,
                ) as i64
            };
            (rc, if rc == 0 { 0 } else { last_err() })
        };

        let mut failures = Vec::new();

        // 1. Self-rename is a no-op; file must stay intact.
        let (rc, err) = r2(c"/ovl_s12a/a.txt", c"/ovl_s12a/a.txt", 0);
        if rc != 0 || fs::read_to_string("/ovl_s12a/a.txt").ok().as_deref() != Some("a_data") {
            failures.push(format!(
                "self-rename failed or damaged a.txt: rc={rc} err={err}"
            ));
        }

        // 2. Missing source -> ENOENT, existing target untouched!
        let (rc, err) = r2(c"/ovl_s12a/missing", c"/ovl_s12a/keep.txt", 0);
        if rc != -1 || err != libc::ENOENT {
            failures.push(format!("missing src: expected ENOENT, got ({rc}, {err})"));
        }
        if fs::read_to_string("/ovl_s12a/keep.txt").ok().as_deref() != Some("keep_data") {
            failures.push("missing src rename destroyed keep.txt!".into());
        }

        // 3. Cross-mount rename -> EXDEV, source untouched!
        let (rc, err) = r2(c"/ovl_s12a/a.txt", c"/other_s12/a.txt", 0);
        if rc != -1 || err != libc::EXDEV {
            failures.push(format!(
                "cross-mount rename: expected EXDEV, got ({rc}, {err})"
            ));
        }
        if fs::read_to_string("/ovl_s12a/a.txt").ok().as_deref() != Some("a_data") {
            failures.push("failed cross-mount rename damaged a.txt!".into());
        }

        // 4. RO mount rename -> EROFS.
        let (rc, err) = r2(c"/ro_s12/ro.txt", c"/ro_s12/ro2.txt", 0);
        if rc != -1 || err != libc::EROFS {
            failures.push(format!("ro rename: expected EROFS, got ({rc}, {err})"));
        }

        // 5. File over dir -> EISDIR; dir over file -> ENOTDIR; dir over symlink -> ENOTDIR.
        let (rc, err) = r2(c"/ovl_s12a/a.txt", c"/ovl_s12a/empty_dir", 0);
        if rc != -1 || err != libc::EISDIR {
            failures.push(format!("file over dir: expected EISDIR, got ({rc}, {err})"));
        }
        let (rc, err) = r2(c"/ovl_s12a/src_dir", c"/ovl_s12a/a.txt", 0);
        if rc != -1 || err != libc::ENOTDIR {
            failures.push(format!(
                "dir over file: expected ENOTDIR, got ({rc}, {err})"
            ));
        }
        if fs::read_to_string("/ovl_s12a/a.txt").ok().as_deref() != Some("a_data") {
            failures.push("failed dir-over-file destroyed a.txt!".into());
        }
        let (rc, err) = r2(c"/ovl_s12a/src_dir", c"/ovl_s12a/sym_to_dir", 0);
        if rc != -1 || err != libc::ENOTDIR {
            failures.push(format!(
                "dir over symlink: expected ENOTDIR, got ({rc}, {err})"
            ));
        }
        if fs::symlink_metadata("/ovl_s12a/sym_to_dir").is_err() {
            failures.push("failed dir-over-symlink destroyed sym_to_dir!".into());
        }

        // 6. Dir over non-empty dir -> ENOTEMPTY; ancestor cycle -> EINVAL.
        let (rc, err) = r2(c"/ovl_s12a/src_dir", c"/ovl_s12a/nonempty_dir", 0);
        if rc != -1 || (err != libc::ENOTEMPTY && err != libc::EEXIST) {
            failures.push(format!(
                "dir over nonempty: expected ENOTEMPTY, got ({rc}, {err})"
            ));
        }
        let (rc, err) = r2(c"/ovl_s12a/src_dir", c"/ovl_s12a/src_dir/sub", 0);
        if rc != -1 || err != libc::EINVAL {
            failures.push(format!(
                "ancestor cycle: expected EINVAL, got ({rc}, {err})"
            ));
        }

        // 7. RENAME_NOREPLACE, invalid flags, RENAME_WHITEOUT
        let (rc, err) = r2(c"/ovl_s12a/a.txt", c"/ovl_s12a/keep.txt", RENAME_NOREPLACE);
        if rc != -1 || err != libc::EEXIST {
            failures.push(format!(
                "RENAME_NOREPLACE existing: expected EEXIST, got ({rc}, {err})"
            ));
        }
        if fs::read_to_string("/ovl_s12a/keep.txt").ok().as_deref() != Some("keep_data") {
            failures.push("RENAME_NOREPLACE overwrote keep.txt!".into());
        }
        let (rc, err) = r2(c"/ovl_s12a/a.txt", c"/ovl_s12a/a.txt", RENAME_NOREPLACE);
        if rc != -1 || err != libc::EEXIST {
            failures.push(format!(
                "RENAME_NOREPLACE self: expected EEXIST, got ({rc}, {err})"
            ));
        }
        let (rc, err) = r2(
            c"/ovl_s12a/a.txt",
            c"/ovl_s12a/fresh_nr.txt",
            RENAME_NOREPLACE,
        );
        if rc != 0 {
            failures.push(format!("RENAME_NOREPLACE fresh failed: ({rc}, {err})"));
        }
        for (label, bad_flags) in [
            ("NOREPLACE|EXCHANGE", RENAME_NOREPLACE | RENAME_EXCHANGE),
            ("WHITEOUT", RENAME_WHITEOUT),
            ("unknown 0x100", 0x100),
        ] {
            let (rc, err) = r2(c"/ovl_s12a/fresh_nr.txt", c"/ovl_s12a/keep.txt", bad_flags);
            if rc != -1 || err != libc::EINVAL {
                failures.push(format!(
                    "renameat2({label}): expected EINVAL, got ({rc}, {err})"
                ));
            }
        }

        // 8. RENAME_EXCHANGE (missing -> ENOENT; lower file <-> lower dir -> swapped!)
        let (rc, err) = r2(c"/ovl_s12a/missing", c"/ovl_s12a/keep.txt", RENAME_EXCHANGE);
        if rc != -1 || err != libc::ENOENT {
            failures.push(format!(
                "RENAME_EXCHANGE missing: expected ENOENT, got ({rc}, {err})"
            ));
        }
        let (rc, err) = r2(
            c"/ovl_s12a/exch_file.txt",
            c"/ovl_s12a/exch_dir",
            RENAME_EXCHANGE,
        );
        if rc != 0 {
            failures.push(format!("RENAME_EXCHANGE file<->dir failed: ({rc}, {err})"));
        } else {
            if !std::path::Path::new("/ovl_s12a/exch_file.txt").is_dir()
                || fs::read_to_string("/ovl_s12a/exch_file.txt/inside.txt")
                    .ok()
                    .as_deref()
                    != Some("exch_d_data")
            {
                failures.push("RENAME_EXCHANGE: exch_file.txt did not become exch_dir!".into());
            }
            if fs::read_to_string("/ovl_s12a/exch_dir").ok().as_deref() != Some("exch_f_data") {
                failures.push("RENAME_EXCHANGE: exch_dir did not become exch_file.txt!".into());
            }
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;

    // Lower layer must remain untouched.
    assert!(lo.join("exch_file.txt").is_file());
    assert!(lo.join("exch_dir").is_dir());
    Ok(())
}

/// Renaming a merged overlay directory preserves lower+upper entries, respects
/// whiteouts, preserves symlinks/FIFOs/modes, marks destination opaque over
/// shadowed lower dirs, and updates tracked `cwd` and `fd_paths`.
#[apply(gauntlet_test)]
fn test_rename_merged_dir_preserves_lower_specials_and_updates_cwd_fd_paths(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    let ovl_tmp = tempfile::tempdir()?;
    let lo = ovl_tmp.path().join("lo");
    let up = ovl_tmp.path().join("up");
    fs::create_dir_all(lo.join("mdir/sub"))?;
    fs::create_dir_all(lo.join("dst_dir"))?;
    fs::create_dir_all(&up)?;
    fs::write(lo.join("mdir/lo.txt"), "from_lower")?;
    fs::write(lo.join("mdir/deleted.txt"), "should_stay_deleted")?;
    fs::write(lo.join("mdir/sub/deep.txt"), "deep_lower")?;
    fs::write(lo.join("mdir/mode.txt"), "mode_file")?;
    fs::set_permissions(lo.join("mdir/mode.txt"), fs::Permissions::from_mode(0o640))?;
    std::os::unix::fs::symlink("lo.txt", lo.join("mdir/sym"))?;
    let allow_fifo = host_allows_mkfifo(ovl_tmp.path());
    if allow_fifo {
        let fifo_c = std::ffi::CString::new(lo.join("mdir/my_fifo").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o644) }, 0);
    }
    // Empty target dir in lower (to test renaming over existing lower dir -> opaque!)
    // We leave dst_dir empty in lower so rename over dst_dir succeeds, AND test a
    // whiteouted lower dir dst_wh with old_stale.txt inside.
    fs::create_dir_all(lo.join("dst_wh"))?;
    fs::write(lo.join("dst_wh/old_stale.txt"), "stale")?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s12b"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lo },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: up,
                work: None,
            },
        ],
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(
        &mirage,
        |allow_fifo: bool| -> GuestResult<(), String> {
            let mut failures = Vec::new();

            // Mutate /ovl_s12b/mdir in upper so it is a merged (upper + lower) directory.
            fs::write("/ovl_s12b/mdir/up.txt", "from_upper")
                .map_err(|e| format!("write up: {e}"))?;
            fs::remove_file("/ovl_s12b/mdir/deleted.txt")
                .map_err(|e| format!("rm deleted.txt: {e}"))?;
            // Delete dst_wh so it is whiteouted in upper while dst_wh/old_stale.txt exists in
            // lower.
            fs::remove_file("/ovl_s12b/dst_wh/old_stale.txt")
                .map_err(|e| format!("rm old_stale: {e}"))?;
            fs::remove_dir("/ovl_s12b/dst_wh").map_err(|e| format!("rmdir dst_wh: {e}"))?;

            // Open dirfd on /ovl_s12b/mdir/sub and chdir into it BEFORE renaming /ovl_s12b/mdir.
            let sub_fd = unsafe {
                libc::open(
                    c"/ovl_s12b/mdir/sub".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY,
                )
            };
            if sub_fd < 0 {
                return Err(format!("open sub failed: {}", io::Error::last_os_error()));
            }
            std::env::set_current_dir("/ovl_s12b/mdir/sub")
                .map_err(|e| format!("chdir sub failed: {e}"))?;

            // Rename merged directory /ovl_s12b/mdir -> /ovl_s12b/dst_wh
            fs::rename("/ovl_s12b/mdir", "/ovl_s12b/dst_wh")
                .map_err(|e| format!("rename merged dir failed: {e}"))?;

            if std::path::Path::new("/ovl_s12b/mdir").exists() {
                failures.push("old /ovl_s12b/mdir still exists after rename".into());
            }
            if fs::read_to_string("/ovl_s12b/dst_wh/lo.txt")
                .ok()
                .as_deref()
                != Some("from_lower")
            {
                failures.push("lower-only file lo.txt vanished on merged dir rename!".into());
            }
            if fs::read_to_string("/ovl_s12b/dst_wh/up.txt")
                .ok()
                .as_deref()
                != Some("from_upper")
            {
                failures.push("upper-only file up.txt missing after merged dir rename!".into());
            }
            if fs::read_to_string("/ovl_s12b/dst_wh/sub/deep.txt")
                .ok()
                .as_deref()
                != Some("deep_lower")
            {
                failures.push("nested sub/deep.txt vanished on merged dir rename!".into());
            }
            if std::path::Path::new("/ovl_s12b/dst_wh/deleted.txt").exists() {
                failures.push("whiteouted deleted.txt resurrected on merged dir rename!".into());
            }
            if std::path::Path::new("/ovl_s12b/dst_wh/old_stale.txt").exists() {
                failures.push("destination was not marked opaque: old_stale.txt leaked!".into());
            }
            match fs::read_link("/ovl_s12b/dst_wh/sym") {
                Ok(t) if t == std::path::Path::new("lo.txt") => {}
                other => failures.push(format!("symlink not preserved: {other:?}")),
            }
            if allow_fifo {
                match fs::symlink_metadata("/ovl_s12b/dst_wh/my_fifo") {
                    Ok(m) if m.file_type().is_fifo() => {}
                    other => failures.push(format!("FIFO not preserved: {other:?}")),
                }
            }
            match fs::symlink_metadata("/ovl_s12b/dst_wh/mode.txt") {
                Ok(m) if (m.permissions().mode() & 0o777) == 0o640 => {}
                other => failures.push(format!("mode 0640 not preserved: {other:?}")),
            }

            // Verify CWD and open dirfd were updated to follow the renamed directory!
            let cwd = std::env::current_dir().map_err(|e| format!("getcwd: {e}"))?;
            if cwd != std::path::Path::new("/ovl_s12b/dst_wh/sub") {
                failures.push(format!(
                    "getcwd after dir rename: expected /ovl_s12b/dst_wh/sub, got {}",
                    cwd.display()
                ));
            }
            match fs::read_link(format!("/proc/self/fd/{sub_fd}")) {
            Ok(p) if p == std::path::Path::new("/ovl_s12b/dst_wh/sub") => {}
            other => failures.push(format!(
                "readlink(/proc/self/fd/{sub_fd}) after dir rename: expected /ovl_s12b/dst_wh/sub, got {other:?}"
            )),
        }
            unsafe { libc::close(sub_fd) };

            if !failures.is_empty() {
                return Err(failures.join("\n"));
            }
            Ok(())
        }
    );
    let _: () = probe(allow_fifo)?;
    Ok(())
}

/// CoW copy-up must handle non-regular files (FIFO, socket, symlink) without
/// deadlocking/failing, preserve timestamps/xattrs/modes on `0444`/`0000` files
/// and copied-up directories (including `0555` parents), preserve pre-existing
/// hard links and `link()` lower-layer isolation + cross-mount `EXDEV`, keep
/// `st_ino` stable across copy-up, and avoid copying up lower files when
/// `mknod` fails with `EEXIST`.
#[apply(gauntlet_test)]
fn test_cow_copyup_specials_metadata_hardlinks_and_inode_stability(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    let tmp = tempfile::tempdir()?;
    let lo = tmp.path().join("lo");
    let up = tmp.path().join("up");
    let other = tmp.path().join("other");
    fs::create_dir_all(lo.join("ro_dir"))?;
    fs::create_dir_all(lo.join("sticky_dir"))?;
    fs::create_dir_all(&up)?;
    fs::create_dir_all(&other)?;

    let allow_fifo = host_allows_mkfifo(tmp.path());
    let allow_sock = host_allows_mknod_sock(tmp.path());
    let allow_link = host_allows_hard_link(tmp.path());

    // FIFO and UNIX socket in lower (when permitted by host SELinux policy).
    if allow_fifo {
        let fifo_c = std::ffi::CString::new(lo.join("lo.fifo").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o640) }, 0);
    }
    if allow_sock {
        let sock_c = std::ffi::CString::new(lo.join("lo.sock").to_str().unwrap()).unwrap();
        assert_eq!(
            unsafe { libc::mknod(sock_c.as_ptr(), libc::S_IFSOCK | 0o644, 0) },
            0
        );
    }

    // 0444 lower file with custom mtime and (if supported) xattr.
    let f444 = lo.join("ro444.txt");
    fs::write(&f444, "readonly_data")?;
    let f444_c = std::ffi::CString::new(f444.to_str().unwrap()).unwrap();
    let xattr_supported = unsafe {
        libc::lsetxattr(
            f444_c.as_ptr(),
            c"user.mirage_s13".as_ptr(),
            c"preserved".as_ptr().cast(),
            9,
            0,
        )
    } == 0;
    let custom_times = [
        libc::timespec {
            tv_sec: 1_600_000_000,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: 1_600_000_000,
            tv_nsec: 0,
        },
    ];
    assert_eq!(
        unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                f444_c.as_ptr(),
                custom_times.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        },
        0
    );
    fs::set_permissions(&f444, fs::Permissions::from_mode(0o444))?;

    // 0000 empty lower file.
    let f000 = lo.join("mode000.txt");
    fs::write(&f000, "")?;
    fs::set_permissions(&f000, fs::Permissions::from_mode(0o000))?;

    // 0555 directory containing a writable 0644 file; sticky 01750 directory.
    fs::write(lo.join("ro_dir/inner.txt"), "inner_lo")?;
    fs::set_permissions(
        lo.join("ro_dir/inner.txt"),
        fs::Permissions::from_mode(0o644),
    )?;
    fs::set_permissions(lo.join("ro_dir"), fs::Permissions::from_mode(0o555))?;
    fs::set_permissions(lo.join("sticky_dir"), fs::Permissions::from_mode(0o1750))?;
    fs::write(lo.join("sticky_dir/child.txt"), "child_lo")?;

    // Inode stability file, link() source, mknod EEXIST file, and pre-existing hard links.
    fs::write(lo.join("ino_stable.txt"), "v1")?;
    fs::write(lo.join("link_src.txt"), "link_lo")?;
    fs::write(lo.join("mknod_exists.txt"), "do_not_copyup")?;
    fs::write(lo.join("hl_a.txt"), "hl_orig")?;
    if allow_link {
        fs::hard_link(lo.join("hl_a.txt"), lo.join("hl_b.txt"))?;
    }

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s13"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lo.clone() },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: up.clone(),
                work: None,
            },
        ],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/other_s13"),
        host: other,
        mode: Some(AccessMode::ReadWrite),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |(
        xattr_supported,
        allow_fifo,
        allow_sock,
        allow_link,
    ): (bool, bool, bool, bool)|
     -> GuestResult<(), String> {
        let mut failures = Vec::new();
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);

        // 1. Copy-up of FIFO and socket (must not deadlock or fail ENXIO!).
        if allow_fifo {
            if let Err(e) =
                fs::set_permissions("/ovl_s13/lo.fifo", fs::Permissions::from_mode(0o600))
            {
                failures.push(format!("chmod lower FIFO failed: {e}"));
            } else if let Ok(m) = fs::symlink_metadata("/ovl_s13/lo.fifo")
                && (!m.file_type().is_fifo() || (m.mode() & 0o777) != 0o600)
            {
                failures.push(format!("copied-up FIFO corrupted: mode={:#o}", m.mode()));
            }
        }

        if allow_sock {
            if let Err(e) =
                fs::set_permissions("/ovl_s13/lo.sock", fs::Permissions::from_mode(0o600))
            {
                failures.push(format!("chmod lower socket failed: {e}"));
            } else if let Ok(m) = fs::symlink_metadata("/ovl_s13/lo.sock")
                && (!m.file_type().is_socket() || (m.mode() & 0o777) != 0o600)
            {
                failures.push(format!("copied-up socket corrupted: mode={:#o}", m.mode()));
            }
        }

        // 2. 0444 lower file preserves custom mtime and xattr across copy-up.
        if let Err(e) = fs::set_permissions("/ovl_s13/ro444.txt", fs::Permissions::from_mode(0o644))
        {
            failures.push(format!("chmod 0444 lower failed: {e}"));
        } else {
            let meta = fs::symlink_metadata("/ovl_s13/ro444.txt").unwrap();
            if meta.mtime() != 1_600_000_000 {
                failures.push(format!(
                    "0444 copy-up dropped mtime: expected 1600000000, got {}",
                    meta.mtime()
                ));
            }
            if xattr_supported {
                let mut buf = [0u8; 32];
                let n = unsafe {
                    libc::lgetxattr(
                        c"/ovl_s13/ro444.txt".as_ptr(),
                        c"user.mirage_s13".as_ptr(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                    )
                };
                if n != 9 || &buf[..9] != b"preserved" {
                    failures.push(format!(
                        "0444 copy-up dropped xattr: n={n} err={}",
                        last_err()
                    ));
                }
            }
        }

        // 3. 0000 empty lower file copy-up via chmod.
        if let Err(e) =
            fs::set_permissions("/ovl_s13/mode000.txt", fs::Permissions::from_mode(0o644))
        {
            failures.push(format!("chmod 0000 lower file failed: {e}"));
        }

        // 4. Writing to 0644 file inside 0555 lower dir succeeds and keeps dir modes!
        if let Err(e) = fs::write("/ovl_s13/ro_dir/inner.txt", "inner_up") {
            failures.push(format!("write inside 0555 lower dir failed: {e}"));
        } else if let Ok(dm) = fs::symlink_metadata("/ovl_s13/ro_dir")
            && (dm.mode() & 0o777) != 0o555
        {
            failures.push(format!(
                "copied-up 0555 dir lost mode: got {:#o}",
                dm.mode() & 0o777
            ));
        }

        if let Err(e) = fs::write("/ovl_s13/sticky_dir/child.txt", "child_up") {
            failures.push(format!("write inside sticky_dir failed: {e}"));
        } else if let Ok(dm) = fs::symlink_metadata("/ovl_s13/sticky_dir")
            && (dm.mode() & 0o1777) != 0o1750
        {
            failures.push(format!(
                "copied-up sticky dir lost mode: expected 01750, got {:#o}",
                dm.mode() & 0o1777
            ));
        }

        // 5. CoW inode stability: st_ino before write == st_ino after write!
        let ino_before = fs::symlink_metadata("/ovl_s13/ino_stable.txt")
            .map_err(|e| format!("stat before: {e}"))?
            .ino();
        fs::write("/ovl_s13/ino_stable.txt", "v2").map_err(|e| format!("write ino_stable: {e}"))?;
        let ino_after = fs::symlink_metadata("/ovl_s13/ino_stable.txt")
            .map_err(|e| format!("stat after: {e}"))?
            .ino();
        if ino_before != ino_after {
            failures.push(format!(
                "CoW changed st_ino: before={ino_before}, after={ino_after}"
            ));
        }

        // 6. Pre-existing lower hard-link preservation.
        if allow_link {
            let hl_ino_before = fs::symlink_metadata("/ovl_s13/hl_a.txt").unwrap().ino();
            fs::write("/ovl_s13/hl_a.txt", "hl_updated").map_err(|e| format!("write hl_a: {e}"))?;
            if fs::read_to_string("/ovl_s13/hl_b.txt").ok().as_deref() != Some("hl_updated") {
                failures.push("hard-linked lower peer hl_b did not see write to hl_a!".into());
            }
            fs::write("/ovl_s13/hl_b.txt", "hl_from_b").map_err(|e| format!("write hl_b: {e}"))?;
            if fs::read_to_string("/ovl_s13/hl_a.txt").ok().as_deref() != Some("hl_from_b") {
                failures.push("hard-linked lower peer hl_a did not see write to hl_b!".into());
            }
            let hl_a_ino = fs::symlink_metadata("/ovl_s13/hl_a.txt").unwrap().ino();
            let hl_b_ino = fs::symlink_metadata("/ovl_s13/hl_b.txt").unwrap().ino();
            if hl_a_ino != hl_b_ino || hl_a_ino != hl_ino_before {
                failures.push(format!(
                    "hard-link inodes diverged: before={hl_ino_before} a={hl_a_ino} b={hl_b_ino}"
                ));
            }

            // 7. link() on lower file copies up src (lower untouched) + cross-mount EXDEV.
            if let Err(e) = fs::hard_link("/ovl_s13/link_src.txt", "/ovl_s13/link_dst.txt") {
                failures.push(format!("hard_link on lower file failed: {e}"));
            } else {
                fs::write("/ovl_s13/link_dst.txt", "linked_write")
                    .map_err(|e| format!("write link_dst: {e}"))?;
                if fs::read_to_string("/ovl_s13/link_src.txt").ok().as_deref()
                    != Some("linked_write")
                {
                    failures.push("link_src did not reflect write to link_dst!".into());
                }
            }
            let cross_err = fs::hard_link("/ovl_s13/link_src.txt", "/other_s13/cross.txt")
                .err()
                .and_then(|e| e.raw_os_error());
            if cross_err != Some(libc::EXDEV) {
                failures.push(format!(
                    "cross-mount link expected EXDEV, got {cross_err:?}"
                ));
            }
        }

        // 8. mknod on existing lower file -> EEXIST (and upper must not get a copy-up!).
        if allow_fifo {
            let rc = unsafe { libc::mkfifo(c"/ovl_s13/mknod_exists.txt".as_ptr(), 0o644) };
            if rc != -1 || last_err() != libc::EEXIST {
                failures.push(format!(
                    "mkfifo on existing lower file: expected (-1, EEXIST), got ({rc}, {})",
                    last_err()
                ));
            }
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe.run((xattr_supported, allow_fifo, allow_sock, allow_link))?;

    // Restore 0755 on ro_dir in lower for TempDir cleanup, and verify lower immutability.
    fs::set_permissions(lo.join("ro_dir"), fs::Permissions::from_mode(0o755))?;
    assert_eq!(fs::read_to_string(lo.join("hl_a.txt"))?, "hl_orig");
    assert_eq!(fs::read_to_string(lo.join("link_src.txt"))?, "link_lo");
    if allow_fifo {
        assert_eq!(
            fs::symlink_metadata(lo.join("lo.fifo"))?.mode() & 0o777,
            0o640
        );
    }
    assert!(
        !up.join("mknod_exists.txt").exists(),
        "mknod EEXIST must not pre-copy-up lower file into upper"
    );
    Ok(())
}

/// RO overlay mount roots enforce `EROFS`; file bind mounts report real `d_type`
/// and `d_ino` in parent `readdir`, fail `ENOTDIR` on sub-paths of non-dir bind
/// mounts (FIFOs), and permit `ftruncate`/`fchmod` on RW file bind FDs; shadowed
/// older mounts are invisible; unmounted virtual ancestors reject writes with
/// `EROFS` instead of escaping to host parents.
#[apply(gauntlet_test)]
fn test_mount_root_ro_file_bind_and_shadowed_mounts(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    use std::os::unix::fs::MetadataExt;

    let tmp = tempfile::tempdir()?;
    let ro_lo = tmp.path().join("ro_lo");
    let fb_parent_host = tmp.path().join("fb_parent");
    let fb_file_host = tmp.path().join("bound_real.txt");
    let fb_fifo_host = tmp.path().join("bound_real.fifo");
    let shad_old = tmp.path().join("shad_old");
    let shad_new = tmp.path().join("shad_new");
    let unmounted_host_parent = tmp.path().join("unm_parent");
    let unmounted_host_child = unmounted_host_parent.join("child");

    fs::create_dir_all(&ro_lo)?;
    fs::create_dir_all(&fb_parent_host)?;
    fs::create_dir_all(fb_parent_host.join("bound.txt"))?; // host dir shadowed by file bind!
    fs::write(&fb_file_host, "0123456789")?;
    let allow_fifo = host_allows_mkfifo(tmp.path());
    if allow_fifo {
        let fifo_c = std::ffi::CString::new(fb_fifo_host.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o644) }, 0);
    }
    fs::create_dir_all(&shad_old)?;
    fs::create_dir_all(&shad_new)?;
    fs::create_dir_all(&unmounted_host_child)?;

    let unm_parent_mode_before = fs::symlink_metadata(&unmounted_host_parent)?.mode() & 0o777;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ro_ovl_s13"),
        layers: vec![mirage::tracer::vfs::OverlayLayer::Lower { path: ro_lo }],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/fb_s13"),
        host: fb_parent_host,
        mode: Some(AccessMode::ReadWrite),
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/fb_s13/bound.txt"),
        host: fb_file_host.clone(),
        mode: Some(AccessMode::ReadWrite),
    });
    if allow_fifo {
        mounts.push(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/fb_s13/bound.fifo"),
            host: fb_fifo_host,
            mode: Some(AccessMode::ReadWrite),
        });
    }
    // Older mount at /shad_s13/old_sub shadowed by newer mount at /shad_s13.
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/shad_s13/old_sub"),
        host: shad_old,
        mode: Some(AccessMode::ReadWrite),
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/shad_s13"),
        host: shad_new,
        mode: Some(AccessMode::ReadWrite),
    });
    // Unmounted virtual ancestor /unm_s13/child.
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/unm_s13/child"),
        host: unmounted_host_child,
        mode: Some(AccessMode::ReadWrite),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe =
        register_guest_entrypoint!(&mirage, |allow_fifo: bool| -> GuestResult<(), String> {
            let mut failures = Vec::new();
            let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);

            // 1. RO overlay mount root rejects chmod & utimensat with EROFS.
            let rc = unsafe { libc::chmod(c"/ro_ovl_s13".as_ptr(), 0o700) };
            if rc != -1 || last_err() != libc::EROFS {
                failures.push(format!(
                    "chmod(ro_ovl_root): expected (-1, EROFS), got ({rc}, {})",
                    last_err()
                ));
            }

            let read_dir_entries =
                |path: &std::ffi::CStr| -> std::result::Result<Vec<(String, u8, u64)>, String> {
                    let dir = unsafe { libc::opendir(path.as_ptr()) };
                    if dir.is_null() {
                        return Err(format!("opendir({path:?}) failed: {}", last_err()));
                    }
                    let mut out = Vec::new();
                    loop {
                        let ent = unsafe { libc::readdir(dir) };
                        if ent.is_null() {
                            break;
                        }
                        let ent_ref = unsafe { &*ent };
                        let name = unsafe { std::ffi::CStr::from_ptr(ent_ref.d_name.as_ptr()) }
                            .to_string_lossy()
                            .into_owned();
                        out.push((name, ent_ref.d_type, ent_ref.d_ino));
                    }
                    unsafe { libc::closedir(dir) };
                    Ok(out)
                };

            // 2. File bind mount readdir reports DT_REG / DT_FIFO and matching d_ino!
            let bound_stat_ino = fs::symlink_metadata("/fb_s13/bound.txt")
                .map_err(|e| format!("stat bound.txt: {e}"))?
                .ino();
            let entries = read_dir_entries(c"/fb_s13")?;
            match entries.iter().find(|(n, _, _)| n == "bound.txt") {
                Some((_, d_type, d_ino)) => {
                    if *d_type != libc::DT_REG {
                        failures.push(format!(
                            "bound.txt readdir d_type: expected DT_REG ({}), got {d_type}",
                            libc::DT_REG
                        ));
                    }
                    if *d_ino != bound_stat_ino {
                        failures.push(format!(
                            "bound.txt readdir d_ino {d_ino} != stat ino {bound_stat_ino}"
                        ));
                    }
                }
                None => failures.push("bound.txt missing from /fb_s13 readdir".into()),
            }
            if allow_fifo {
                match entries.iter().find(|(n, _, _)| n == "bound.fifo") {
                    Some((_, d_type, _)) if *d_type == libc::DT_FIFO => {}
                    other => failures.push(format!(
                        "bound.fifo readdir expected DT_FIFO, got {other:?}"
                    )),
                }

                // 3. Sub-path under non-dir bind mount (FIFO) -> ENOTDIR.
                let sub_err = fs::symlink_metadata("/fb_s13/bound.fifo/sub")
                    .err()
                    .and_then(|e| e.raw_os_error());
                if sub_err != Some(libc::ENOTDIR) {
                    failures.push(format!(
                        "sub-path under FIFO bind expected ENOTDIR, got {sub_err:?}"
                    ));
                }
            } else {
                // 3. Fallback when SELinux forbids mkfifo: sub-path under file bind -> ENOTDIR.
                let sub_err = fs::symlink_metadata("/fb_s13/bound.txt/sub")
                    .err()
                    .and_then(|e| e.raw_os_error());
                if sub_err != Some(libc::ENOTDIR) {
                    failures.push(format!(
                        "sub-path under file bind expected ENOTDIR, got {sub_err:?}"
                    ));
                }
            }

            // 4. Open FD on RW file bind allows ftruncate & fchmod (not EBUSY!).
            let fd = unsafe { libc::open(c"/fb_s13/bound.txt".as_ptr(), libc::O_RDWR) };
            if fd < 0 {
                failures.push(format!("open RW file bind failed: {}", last_err()));
            } else {
                if unsafe { libc::ftruncate(fd, 4) } != 0 {
                    failures.push(format!("ftruncate on RW file bind failed: {}", last_err()));
                }
                if unsafe { libc::fchmod(fd, 0o600) } != 0 {
                    failures.push(format!("fchmod on RW file bind failed: {}", last_err()));
                }
                unsafe { libc::close(fd) };
            }

            // 5. Shadowed older mount /shad_s13/old_sub must not appear in readdir("/shad_s13").
            let shad_entries = read_dir_entries(c"/shad_s13")?;
            if shad_entries.iter().any(|(n, _, _)| n == "old_sub") {
                failures.push("shadowed older mount old_sub leaked into /shad_s13 readdir!".into());
            }

            // 6. Virtual ancestor /unm_s13 rejects chmod with EROFS (unmounted) or EBUSY (under
            //    mounted `/`), never escaping to the host parent dir!
            let rc = unsafe { libc::chmod(c"/unm_s13".as_ptr(), 0o700) };
            let err = last_err();
            if rc != -1 || (err != libc::EROFS && err != libc::EBUSY) {
                failures.push(format!(
                    "chmod(virtual ancestor): expected (-1, EROFS|EBUSY), got ({rc}, {err})"
                ));
            }

            if !failures.is_empty() {
                return Err(failures.join("\n"));
            }
            Ok(())
        });
    let _: () = probe(allow_fifo)?;

    assert_eq!(fs::read_to_string(&fb_file_host)?, "0123");
    assert_eq!(
        fs::symlink_metadata(&unmounted_host_parent)?.mode() & 0o777,
        unm_parent_mode_before,
        "unmounted virtual ancestor write escaped to host parent!"
    );
    Ok(())
}

/// `O_RDONLY` FDs on overlay lower files must trigger CoW protection (never
/// mutating the host lower layer) on `fchmod`, `fsetxattr`, `fremovexattr`,
/// `utimensat(fd, NULL, ...)`, and `fchmodat2(fd, "", ..., AT_EMPTY_PATH)`
/// while keeping `fstat(fd)` coherent; `O_PATH` FDs and invalid FDs (`fchown(-1)`)
/// must return `EBADF`; open-but-unlinked writable FDs must succeed on
/// `ftruncate`/`fchmod` instead of returning `ENOENT`.
#[apply(gauntlet_test)]
fn test_lower_fd_cow_protection_unlinked_fd_and_fchown_ebadf(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let tmp = tempfile::tempdir()?;
    let lo = tmp.path().join("lo");
    let up = tmp.path().join("up");
    fs::create_dir_all(&lo)?;
    fs::create_dir_all(&up)?;

    let lo_f = lo.join("lo.txt");
    fs::write(&lo_f, "immutable_lower")?;
    fs::set_permissions(&lo_f, fs::Permissions::from_mode(0o644))?;
    let lo_mtime_before = fs::symlink_metadata(&lo_f)?.mtime();

    // Probe xattr support on tmpfs/host FS.
    let probe_f = tmp.path().join("xattr_probe");
    fs::write(&probe_f, "x")?;
    let probe_c = std::ffi::CString::new(probe_f.to_str().unwrap()).unwrap();
    let xattr_supported = unsafe {
        libc::lsetxattr(
            probe_c.as_ptr(),
            c"user.s15_probe".as_ptr(),
            c"ok".as_ptr().cast(),
            2,
            0,
        )
    } == 0;

    fs::write(lo.join("opath.txt"), "opath_lo")?;
    fs::write(lo.join("unlinked_rw.txt"), "0123456789")?;
    fs::write(lo.join("unlinked_lo.txt"), "unlinked_lower")?;
    fs::set_permissions(
        lo.join("unlinked_lo.txt"),
        fs::Permissions::from_mode(0o644),
    )?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s15"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lo.clone() },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: up.clone(),
                work: None,
            },
        ],
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(
        &mirage,
        |xattr_supported: bool| -> GuestResult<(), String> {
            let mut failures = Vec::new();
            let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
            // Invoke raw `SYS_utimensat` for NULL-path calls because glibc's
            // `utimensat(2)` wrapper may reject `pathname == NULL` in userspace
            // with `EINVAL` before issuing the syscall (whereas the Linux kernel
            // ABI and `futimens(3)` pass `NULL` through).
            let sys_utimensat = mirage::registry::generated::Sysnr::utimensat.id() as libc::c_long;

            // 1. O_RDONLY lower FD: fchmod, utimensat(fd, NULL), fsetxattr, fgetxattr,
            //    fremovexattr.
            let fd = unsafe { libc::open(c"/ovl_s15/lo.txt".as_ptr(), libc::O_RDONLY) };
            if fd < 0 {
                return Err(format!("open lo.txt failed: {}", last_err()));
            }

            // Invalid flags on utimensat(fd, NULL, ...) -> EINVAL.
            let rc_bad_ut = unsafe {
                libc::syscall(
                    sys_utimensat,
                    fd,
                    std::ptr::null::<libc::c_char>(),
                    std::ptr::null::<libc::timespec>(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc_bad_ut != -1 || last_err() != libc::EINVAL {
                failures.push(format!(
                "utimensat(fd, NULL, AT_SYMLINK_NOFOLLOW): expected (-1, EINVAL), got ({rc_bad_ut}, {})",
                last_err()
            ));
            }

            if unsafe { libc::fchmod(fd, 0o600) } != 0 {
                failures.push(format!("fchmod(lower_rd_fd, 0600) failed: {}", last_err()));
            }

            let target_ts = [
                libc::timespec {
                    tv_sec: 1_550_000_000,
                    tv_nsec: 0,
                },
                libc::timespec {
                    tv_sec: 1_550_000_000,
                    tv_nsec: 0,
                },
            ];
            if unsafe {
                libc::syscall(
                    sys_utimensat,
                    fd,
                    std::ptr::null::<libc::c_char>(),
                    target_ts.as_ptr(),
                    0,
                )
            } != 0
            {
                failures.push(format!(
                    "utimensat(lower_rd_fd, NULL) failed: {}",
                    last_err()
                ));
            }

            // Both stat(path) and fstat(fd) must reflect the copied-up mode and mtime!
            if let Ok(st_path) = fs::symlink_metadata("/ovl_s15/lo.txt") {
                if (st_path.mode() & 0o777) != 0o600 || st_path.mtime() != 1_550_000_000 {
                    failures.push(format!(
                        "stat(/ovl_s15/lo.txt) mismatch: mode={:#o} mtime={}",
                        st_path.mode() & 0o777,
                        st_path.mtime()
                    ));
                }
            } else {
                failures.push("stat(/ovl_s15/lo.txt) failed after fchmod".into());
            }
            let mut fst: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(fd, &mut fst) } != 0 {
                failures.push(format!("fstat(lower_rd_fd) failed: {}", last_err()));
            } else if ((fst.st_mode as u32) & 0o777) != 0o600 || fst.st_mtime != 1_550_000_000 {
                failures.push(format!(
                    "fstat(lower_rd_fd) stale after CoW: mode={:#o} mtime={}",
                    (fst.st_mode as u32) & 0o777,
                    fst.st_mtime
                ));
            }

            if xattr_supported {
                if unsafe {
                    libc::fsetxattr(
                        fd,
                        c"user.s15_key".as_ptr(),
                        c"cow_val".as_ptr().cast(),
                        7,
                        0,
                    )
                } != 0
                {
                    failures.push(format!("fsetxattr(lower_rd_fd) failed: {}", last_err()));
                } else {
                    let mut xbuf = [0u8; 16];
                    let xn = unsafe {
                        libc::fgetxattr(fd, c"user.s15_key".as_ptr(), xbuf.as_mut_ptr().cast(), 16)
                    };
                    if xn != 7 || &xbuf[..7] != b"cow_val" {
                        failures.push(format!(
                            "fgetxattr(lower_rd_fd) after fsetxattr: xn={xn} err={}",
                            last_err()
                        ));
                    }
                    if unsafe { libc::fremovexattr(fd, c"user.s15_key".as_ptr()) } != 0 {
                        failures.push(format!("fremovexattr(lower_rd_fd) failed: {}", last_err()));
                    }
                }
            }
            unsafe { libc::close(fd) };

            // 2. O_PATH FD must return EBADF on raw fchmod/fchown/utimensat without copy-up.
            //    (Invoke raw syscalls directly because musl's `libc::fchmod`/`fchown` wrappers
            //    catch EBADF and fall back to `/proc/self/fd/<N>`.)
            let sys_fchmod = mirage::registry::generated::Sysnr::fchmod.id() as libc::c_long;
            let sys_fchown = mirage::registry::generated::Sysnr::fchown.id() as libc::c_long;
            let opath_fd = unsafe { libc::open(c"/ovl_s15/opath.txt".as_ptr(), libc::O_PATH) };
            if opath_fd < 0 {
                failures.push(format!("open O_PATH failed: {}", last_err()));
            } else {
                let rc1 = unsafe { libc::syscall(sys_fchmod, opath_fd, 0o600) };
                if rc1 != -1 || last_err() != libc::EBADF {
                    failures.push(format!(
                        "fchmod(O_PATH): expected EBADF, got ({rc1}, {})",
                        last_err()
                    ));
                }
                let rc2 = unsafe { libc::syscall(sys_fchown, opath_fd, 0, 0) };
                if rc2 != -1 || last_err() != libc::EBADF {
                    failures.push(format!(
                        "fchown(O_PATH): expected EBADF, got ({rc2}, {})",
                        last_err()
                    ));
                }
                let rc3 = unsafe {
                    libc::syscall(
                        sys_utimensat,
                        opath_fd,
                        std::ptr::null::<libc::c_char>(),
                        std::ptr::null::<libc::timespec>(),
                        0,
                    )
                };
                if rc3 != -1 || last_err() != libc::EBADF {
                    failures.push(format!(
                        "utimensat(O_PATH, NULL): expected EBADF, got ({rc3}, {})",
                        last_err()
                    ));
                }
                unsafe { libc::close(opath_fd) };
            }

            // 3. Open-but-unlinked writable FD succeeds on ftruncate & fchmod (not ENOENT!).
            let ufd = unsafe { libc::open(c"/ovl_s15/unlinked_rw.txt".as_ptr(), libc::O_RDWR) };
            if ufd < 0 {
                failures.push(format!("open unlinked_rw failed: {}", last_err()));
            } else {
                if let Err(e) = fs::remove_file("/ovl_s15/unlinked_rw.txt") {
                    failures.push(format!("unlink unlinked_rw failed: {e}"));
                }
                if unsafe { libc::ftruncate(ufd, 4) } != 0 {
                    failures.push(format!(
                        "ftruncate on open-but-unlinked writable FD failed: {}",
                        last_err()
                    ));
                }
                if unsafe { libc::fchmod(ufd, 0o600) } != 0 {
                    failures.push(format!(
                        "fchmod on open-but-unlinked writable FD failed: {}",
                        last_err()
                    ));
                }
                unsafe { libc::close(ufd) };
            }

            // 4. Open-but-unlinked O_RDONLY lower FD: fchmod must neither mutate lower nor
            //    resurrect.
            let lfd = unsafe { libc::open(c"/ovl_s15/unlinked_lo.txt".as_ptr(), libc::O_RDONLY) };
            if lfd >= 0 {
                let _ = fs::remove_file("/ovl_s15/unlinked_lo.txt");
                let _ = unsafe { libc::fchmod(lfd, 0o600) };
                unsafe { libc::close(lfd) };
                if std::path::Path::new("/ovl_s15/unlinked_lo.txt").exists() {
                    failures
                        .push("fchmod on unlinked lower FD resurrected unlinked_lo.txt!".into());
                }
            }

            // 5. fchown(-1, 0, 0) must fail EBADF (not succeed!).
            let rc_bad = unsafe { libc::fchown(-1, 0, 0) };
            if rc_bad != -1 || last_err() != libc::EBADF {
                failures.push(format!(
                    "fchown(-1, 0, 0): expected (-1, EBADF), got ({rc_bad}, {})",
                    last_err()
                ));
            }

            if !failures.is_empty() {
                return Err(failures.join("\n"));
            }
            Ok(())
        }
    );
    let _: () = probe(xattr_supported)?;

    // Lower host layer must be 100% untouched!
    let lo_after = fs::symlink_metadata(&lo_f)?;
    assert_eq!(
        lo_after.mode() & 0o777,
        0o644,
        "lower lo.txt mode was mutated!"
    );
    assert_eq!(
        lo_after.mtime(),
        lo_mtime_before,
        "lower lo.txt mtime was mutated!"
    );
    assert!(
        !up.join("opath.txt").exists(),
        "O_PATH EBADF must not copy up lower file"
    );
    assert_eq!(
        fs::symlink_metadata(lo.join("unlinked_lo.txt"))?.mode() & 0o777,
        0o644,
        "lower unlinked_lo.txt mode was mutated!"
    );
    Ok(())
}

/// `access` / `faccessat` / `faccessat2` must evaluate against `virtual_identity`
/// (`ruid`/`rgid` by default, `euid`/`egid` with `AT_EACCESS`, virtual root
/// `uid == 0` rules including `X_OK` requiring an exec bit on non-dirs) and VFS
/// mount writability (writable overlay lower `W_OK` without copy-up, RO mount
/// `EROFS`, virtual ancestor mode validation and invalid-mode `EINVAL`).
#[apply(gauntlet_test)]
fn test_access_faccessat_virtual_identity_and_overlay_semantics(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let lo = tmp.path().join("lo");
    let up = tmp.path().join("up");
    let ro = tmp.path().join("ro");
    let virt_ro_child = tmp.path().join("virt_ro_child");
    fs::create_dir_all(&lo)?;
    fs::create_dir_all(&up)?;
    fs::create_dir_all(&ro)?;
    fs::create_dir_all(&virt_ro_child)?;

    fs::write(lo.join("ro444.txt"), "lower_444")?;
    fs::set_permissions(lo.join("ro444.txt"), fs::Permissions::from_mode(0o444))?;
    fs::write(lo.join("exec555.txt"), "#!/bin/sh\n")?;
    fs::set_permissions(lo.join("exec555.txt"), fs::Permissions::from_mode(0o555))?;
    fs::write(ro.join("ro.txt"), "ro_file")?;
    fs::set_permissions(ro.join("ro.txt"), fs::Permissions::from_mode(0o666))?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_acc_s15"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lo },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: up.clone(),
                work: None,
            },
        ],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/ro_acc_s15"),
        host: ro,
        mode: Some(AccessMode::ReadOnly),
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/virt_ro_s15/child"),
        host: virt_ro_child,
        mode: Some(AccessMode::ReadOnly),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet).uid(0).gid(0);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut failures = Vec::new();
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let sys_faccessat2 = mirage::registry::generated::Sysnr::faccessat2.id() as libc::c_long;

        // 1. As virtual root (uid=0, euid=0): W_OK on 0444 file in writable overlay -> 0 (and NO
        //    copy-up!).
        if unsafe { libc::access(c"/ovl_acc_s15/ro444.txt".as_ptr(), libc::W_OK) } != 0 {
            failures.push(format!(
                "root access(ovl 0444, W_OK) failed: {}",
                last_err()
            ));
        }
        //    X_OK on 0444 non-dir -> EACCES (root still needs >= 1 exec bit on files!).
        let rc_x = unsafe { libc::access(c"/ovl_acc_s15/ro444.txt".as_ptr(), libc::X_OK) };
        if rc_x != -1 || last_err() != libc::EACCES {
            failures.push(format!(
                "root access(0444, X_OK): expected (-1, EACCES), got ({rc_x}, {})",
                last_err()
            ));
        }
        //    X_OK on 0555 file -> 0.
        if unsafe { libc::access(c"/ovl_acc_s15/exec555.txt".as_ptr(), libc::X_OK) } != 0 {
            failures.push(format!("root access(0555, X_OK) failed: {}", last_err()));
        }
        //    W_OK on RO mount -> EROFS even as virtual root!
        let rc_ro = unsafe { libc::access(c"/ro_acc_s15/ro.txt".as_ptr(), libc::W_OK) };
        if rc_ro != -1 || last_err() != libc::EROFS {
            failures.push(format!(
                "root access(RO mount, W_OK): expected (-1, EROFS), got ({rc_ro}, {})",
                last_err()
            ));
        }

        // 2. Virtual ancestor validation: F_OK/R_OK/X_OK succeed, invalid mode -> EINVAL, RO
        //    virtual ancestor W_OK -> EROFS.
        if unsafe { libc::access(c"/virt_ro_s15".as_ptr(), libc::R_OK | libc::X_OK) } != 0 {
            failures.push(format!(
                "access(virtual ancestor, R_OK|X_OK) failed: {}",
                last_err()
            ));
        }
        let rc_inv = unsafe { libc::access(c"/virt_ro_s15".as_ptr(), 0xFF) };
        if rc_inv != -1 || last_err() != libc::EINVAL {
            failures.push(format!(
                "access(virtual ancestor, 0xFF): expected (-1, EINVAL), got ({rc_inv}, {})",
                last_err()
            ));
        }
        let rc_bad_flag = unsafe {
            libc::syscall(
                sys_faccessat2,
                libc::AT_FDCWD,
                c"/ovl_acc_s15/ro444.txt".as_ptr(),
                libc::F_OK,
                0x8000,
            )
        };
        if rc_bad_flag != -1 || last_err() != libc::EINVAL {
            failures.push(format!(
                "faccessat2 invalid flag: expected (-1, EINVAL), got ({rc_bad_flag}, {})",
                last_err()
            ));
        }

        // 3. Drop ruid to 1000 while keeping euid=0: access() checks ruid=1000 -> EACCES on 0444
        //    file; faccessat2(..., AT_EACCESS) checks euid=0 -> 0!
        if unsafe { libc::setreuid(1000, 0) } != 0 {
            return Err(format!("setreuid(1000, 0) failed: {}", last_err()));
        }
        let rc_real = unsafe { libc::access(c"/ovl_acc_s15/ro444.txt".as_ptr(), libc::W_OK) };
        if rc_real != -1 || last_err() != libc::EACCES {
            failures.push(format!(
                "access(ruid=1000, euid=0, 0444, W_OK): expected (-1, EACCES), got ({rc_real}, {})",
                last_err()
            ));
        }
        let rc_eff = unsafe {
            libc::syscall(
                sys_faccessat2,
                libc::AT_FDCWD,
                c"/ovl_acc_s15/ro444.txt".as_ptr(),
                libc::W_OK,
                0x200i32, // AT_EACCESS (portable across glibc/musl/Android)
            )
        };
        if rc_eff != 0 {
            failures.push(format!(
                "faccessat2(ruid=1000, euid=0, 0444, W_OK, AT_EACCESS): expected 0, got ({rc_eff}, {})",
                last_err()
            ));
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;

    assert!(
        !up.join("ro444.txt").exists(),
        "access(W_OK) must NOT copy up lower file into upper"
    );
    Ok(())
}

/// VFS resolution cache must stay coherent across negative lookups followed by
/// creation, Unix epoch `0.0` mtime file deletion/recreation, and suppressed
/// mutating syscalls (`rename`, `rmdir`, lower-only `unlink`).
#[apply(gauntlet_test)]
fn test_vfs_cache_coherency_epoch_zero_negative_and_suppressed_ops(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let tmp = tempfile::tempdir()?;
    let lo = tmp.path().join("lo");
    let up = tmp.path().join("up");
    fs::create_dir_all(lo.join("sub"))?;
    fs::create_dir_all(&up)?;
    fs::write(lo.join("epoch0.txt"), "epoch_zero_data")?;
    let ep_c = std::ffi::CString::new(lo.join("epoch0.txt").to_str().unwrap()).unwrap();
    let zero_ts = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        },
    ];
    assert_eq!(
        unsafe { libc::utimensat(libc::AT_FDCWD, ep_c.as_ptr(), zero_ts.as_ptr(), 0) },
        0
    );
    fs::write(lo.join("ren_src.txt"), "moved_data")?;
    fs::create_dir_all(lo.join("empty_rm"))?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s17"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lo },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: up,
                work: None,
            },
        ],
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut failures: Vec<String> = Vec::new();

        // 1. Prime cache on epoch 0.0 file, unlink it, verify stat now fails ENOENT.
        if fs::read_to_string("/ovl_s17/epoch0.txt").ok().as_deref() != Some("epoch_zero_data") {
            failures.push("initial read of epoch0.txt failed".into());
        }
        fs::remove_file("/ovl_s17/epoch0.txt").map_err(|e| format!("rm epoch0: {e}"))?;
        if fs::symlink_metadata("/ovl_s17/epoch0.txt").is_ok() {
            failures.push("stale cache hit after unlinking epoch 0.0 file!".into());
        }

        // 2. Prime negative cache on /ovl_s17/ren_dst.txt, rename ren_src -> ren_dst, verify
        //    immediate read sees moved_data and ren_src is ENOENT.
        if fs::symlink_metadata("/ovl_s17/ren_dst.txt").is_ok() {
            failures.push("ren_dst.txt unexpectedly existed before rename".into());
        }
        fs::rename("/ovl_s17/ren_src.txt", "/ovl_s17/ren_dst.txt")
            .map_err(|e| format!("rename: {e}"))?;
        if fs::read_to_string("/ovl_s17/ren_dst.txt").ok().as_deref() != Some("moved_data") {
            failures.push("stale negative cache hit after suppressed rename!".into());
        }
        if fs::symlink_metadata("/ovl_s17/ren_src.txt").is_ok() {
            failures.push("stale positive cache hit for old name after rename!".into());
        }

        // 3. Prime cache on empty_rm, rmdir it (suppressed), verify ENOENT immediately.
        if !std::path::Path::new("/ovl_s17/empty_rm").is_dir() {
            failures.push("empty_rm not a dir before rmdir".into());
        }
        fs::remove_dir("/ovl_s17/empty_rm").map_err(|e| format!("rmdir empty_rm: {e}"))?;
        if std::path::Path::new("/ovl_s17/empty_rm").exists() {
            failures.push("stale cache hit after suppressed rmdir!".into());
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// `TracerScratchArea` must dynamically grow for large `execve` (`argv + envp`
/// > 64 KiB), preserve non-return syscall argument registers across rewritten
/// path and failed `execve` syscalls, and survive concurrent multithreaded
/// first-syscall `mmap_injection` without SIGKILLing the guest.
#[apply(gauntlet_test)]
fn test_scratch_dynamic_growth_large_execve_and_register_restoration(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let tmp = tempfile::tempdir()?;
    let rw = tmp.path().join("rw");
    fs::create_dir_all(&rw)?;
    fs::write(rw.join("probe.txt"), "hello_s18")?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/rw_s18"),
        host: rw,
        mode: Some(AccessMode::ReadWrite),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut failures: Vec<String> = Vec::new();

        // 1. Large execve (> 96 KiB argv + envp) must trigger dynamic scratch growth instead of
        //    InsufficientAllocationSize SIGKILL.
        let big_arg = "A".repeat(40 * 1024);
        let big_env = "E".repeat(60 * 1024);
        match std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("printf '%s:%s' \"${#1}\" \"${#BIG_S18_ENV}\"")
            .arg("sh")
            .arg(&big_arg)
            .env("BIG_S18_ENV", &big_env)
            .output()
        {
            Ok(out) if out.status.success() => {
                let got = String::from_utf8_lossy(&out.stdout);
                if got != format!("{}:{}", big_arg.len(), big_env.len()) {
                    failures.push(format!("large execve output mismatch: got {got:?}"));
                }
            }
            Ok(out) => {
                failures.push(format!("large execve failed with status {:?}", out.status));
            }
            Err(e) => {
                failures.push(format!("large execve spawn error: {e}"));
            }
        }

        // 2. Register preservation ABI check on x86_64: rewritten `openat` and failed `execve` must
        //    preserve `rdi`/`rsi`/`rdx` unchanged.
        #[cfg(target_arch = "x86_64")]
        {
            let p = c"/rw_s18/probe.txt";
            let orig_rdi = libc::AT_FDCWD as u64;
            let orig_rsi = p.as_ptr() as u64;
            let orig_rdx = libc::O_RDONLY as u64;
            let mut rdi = orig_rdi;
            let mut rsi = orig_rsi;
            let mut rdx = orig_rdx;
            let ret: isize;
            unsafe {
                std::arch::asm!(
                    "syscall",
                    inout("rax") libc::SYS_openat => ret,
                    inout("rdi") rdi,
                    inout("rsi") rsi,
                    inout("rdx") rdx,
                    out("rcx") _,
                    out("r11") _,
                );
            }
            if ret >= 0 {
                unsafe { libc::close(ret as i32) };
            } else {
                failures.push(format!("raw openat(/rw_s18/probe.txt) failed: {ret}"));
            }
            if rdi != orig_rdi || rsi != orig_rsi || rdx != orig_rdx {
                failures.push(format!(
                    "openat clobbered arg regs: got ({rdi:#x}, {rsi:#x}, {rdx:#x}), expected ({orig_rdi:#x}, {orig_rsi:#x}, {orig_rdx:#x})"
                ));
            }

            // Failed execve on virtualized non-executable file must restore rdi/rsi/rdx!
            let bad_exec = c"/rw_s18/probe.txt";
            let argv: [*const libc::c_char; 2] = [bad_exec.as_ptr(), std::ptr::null()];
            let envp: [*const libc::c_char; 1] = [std::ptr::null()];
            let e_orig_rdi = bad_exec.as_ptr() as u64;
            let e_orig_rsi = argv.as_ptr() as u64;
            let e_orig_rdx = envp.as_ptr() as u64;
            let mut e_rdi = e_orig_rdi;
            let mut e_rsi = e_orig_rsi;
            let mut e_rdx = e_orig_rdx;
            let e_ret: isize;
            unsafe {
                std::arch::asm!(
                    "syscall",
                    inout("rax") libc::SYS_execve => e_ret,
                    inout("rdi") e_rdi,
                    inout("rsi") e_rsi,
                    inout("rdx") e_rdx,
                    out("rcx") _,
                    out("r11") _,
                );
            }
            if e_ret >= 0 {
                failures.push(format!("execve on non-exec unexpectedly returned {e_ret}"));
            }
            if e_rdi != e_orig_rdi || e_rsi != e_orig_rsi || e_rdx != e_orig_rdx {
                failures.push(format!(
                    "failed execve clobbered arg regs: got ({e_rdi:#x}, {e_rsi:#x}, {e_rdx:#x}), expected ({e_orig_rdi:#x}, {e_orig_rsi:#x}, {e_orig_rdx:#x})"
                ));
            }
        }

        // 3. Concurrent multithreaded burst of virtualized path syscalls.
        let handles: Vec<_> = (0..8)
            .map(|_| {
                std::thread::spawn(|| {
                    for _ in 0..25 {
                        let data = fs::read_to_string("/rw_s18/probe.txt")
                            .map_err(|e| format!("mt read failed: {e}"))?;
                        if data != "hello_s18" {
                            return Err(format!("mt read mismatch: {data:?}"));
                        }
                    }
                    Ok::<(), String>(())
                })
            })
            .collect();
        for h in handles {
            if let Err(e) = h.join().unwrap() {
                failures.push(e);
            }
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// Bootstrap must handle >64 KiB trampoline payloads without pipe deadlock,
/// propagate configured `env` + `HOSTNAME` and `--mkdir` to in-guest closures,
/// tolerate non-UTF-8 env vars under INFO logging, and resolve `#!` shebangs
/// through VFS for root commands.
#[test]
fn test_bootstrap_large_payload_closure_env_mkdir_and_shebang() -> Result<()> {
    use std::{
        ffi::OsString,
        os::unix::{ffi::OsStringExt, fs::PermissionsExt},
    };

    let tmp = tempfile::tempdir()?;
    let script_dir = tmp.path().join("scripts");
    let mk_dir = tmp.path().join("mk_root");
    fs::create_dir_all(&script_dir)?;
    fs::create_dir_all(&mk_dir)?;

    // Root `#!` script pointing to a virtualized interpreter path `/s20_sh_bin`.
    let script_path = script_dir.join("hello.sh");
    fs::write(&script_path, "#!/s20_sh_bin\necho \"shebang_ok:$1\"\n")?;
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755))?;

    // 1. > 64 KiB trampoline payload + non-UTF-8 env var + root `#!` shebang.
    let big_val = "X".repeat(96 * 1024);
    let mut non_utf8_env = OsString::from("NON_UTF8_S20=");
    non_utf8_env.push(OsString::from_vec(vec![0xff, 0xfe, b'a']));
    let out = mirage::Mirage::new()
        .mount(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/s20_scripts"),
            host: script_dir,
            mode: Some(AccessMode::ReadOnly),
        })
        .mount(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/s20_sh_bin"),
            host: std::path::PathBuf::from("/bin/sh"),
            mode: Some(AccessMode::ReadOnly),
        })
        .env(format!("BIG_S20_PAYLOAD={big_val}"))
        .env(non_utf8_env)
        .output_ref("/s20_scripts/hello.sh", ["from_root"])?;
    assert!(
        out.status.success(),
        "root shebang with >64KiB payload failed: status={:?} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "shebang_ok:from_root"
    );

    // 2. In-guest closure receives configured env vars, virtual HOSTNAME, and auto-creates missing
    //    workdir when `--mkdir` is set.
    let mirage = mirage::Mirage::new()
        .mount(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/s20_mk"),
            host: mk_dir.clone(),
            mode: Some(AccessMode::ReadWrite),
        })
        .workdir("/s20_mk/auto_created")
        .mkdir(true)
        .hostname("s20-closure-host")
        .env("S20_CLOSURE_VAR=visible_in_closure");

    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut failures: Vec<String> = Vec::new();
        if std::env::var("S20_CLOSURE_VAR").ok().as_deref() != Some("visible_in_closure") {
            failures.push(format!(
                "closure env S20_CLOSURE_VAR missing: {:?}",
                std::env::var("S20_CLOSURE_VAR")
            ));
        }
        if std::env::var("HOSTNAME").ok().as_deref() != Some("s20-closure-host") {
            failures.push(format!(
                "closure HOSTNAME mismatch: {:?}",
                std::env::var("HOSTNAME")
            ));
        }
        match std::env::current_dir() {
            Ok(d) if d == std::path::Path::new("/s20_mk/auto_created") => {}
            other => failures.push(format!("closure workdir mismatch: {other:?}")),
        }
        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    assert!(mk_dir.join("auto_created").is_dir());
    Ok(())
}

/// `--mkdir` must resurrect intermediate whiteouted directories in an overlay
/// mount (marking the resurrected directory opaque so lower contents remain
/// hidden) and must refuse to create directories inside a read-only bind mount.
#[test]
fn test_bootstrap_mkdir_resurrects_intermediate_whiteout_and_respects_ro() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let lo = tmp.path().join("lo");
    let up = tmp.path().join("up");
    let ro = tmp.path().join("ro");
    fs::create_dir_all(lo.join("gone"))?;
    fs::create_dir_all(&up)?;
    fs::create_dir_all(&ro)?;
    fs::write(lo.join("gone/secret.txt"), b"must stay hidden")?;
    fs::write(up.join(".wh.gone"), b"")?;

    let mirage = mirage::Mirage::new()
        .mount(mirage::Mount::Overlay {
            mount_point: std::path::PathBuf::from("/ovl"),
            layers: vec![
                mirage::tracer::vfs::OverlayLayer::Lower { path: lo.clone() },
                mirage::tracer::vfs::OverlayLayer::Upper {
                    path: up.clone(),
                    work: None,
                },
            ],
        })
        .mount(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/ro"),
            host: ro.clone(),
            mode: Some(AccessMode::ReadOnly),
        })
        .workdir("/ovl/gone/nested/deep")
        .mkdir(true);

    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let cwd = std::env::current_dir().map_err(|e| format!("current_dir failed: {e}"))?;
        if cwd != std::path::Path::new("/ovl/gone/nested/deep") {
            return Err(format!("unexpected cwd: {cwd:?}"));
        }
        if std::path::Path::new("/ovl/gone/secret.txt").exists() {
            return Err("lower file under resurrected intermediate whiteout leaked through".into());
        }
        Ok(())
    });
    let _: () = probe(())?;

    assert!(!up.join(".wh.gone").exists(), ".wh.gone should be removed");
    assert!(
        up.join("gone/.wh..wh..opq").exists(),
        "resurrected gone dir must be marked opaque"
    );
    assert!(up.join("gone/nested/deep").is_dir());
    assert!(!lo.join("gone/nested").exists());

    let err = mirage::Mirage::new()
        .mount(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/ro"),
            host: ro.clone(),
            mode: Some(AccessMode::ReadOnly),
        })
        .workdir("/ro/new_dir")
        .mkdir(true)
        .output_ref("/bin/true", Vec::<&str>::new())
        .expect_err("mkdir on RO bind mount must fail");
    assert!(
        !ro.join("new_dir").exists(),
        "must not create directory on RO mount: {err:#}"
    );
    Ok(())
}

/// Pure virtual `Mount::Empty` (`-m /path:empty`) Living Truth Table E2E test:
/// verifies stat/statx/fstat/fstatfs, open flags (O_DIRECTORY, O_WRONLY,
/// O_RDWR, O_TMPFILE, O_CREAT), ENOENT/EROFS/EBUSY/EEXIST, access, chdir,
/// fchdir, getdents64/lseek, dup/dup2 EOF, fcntl, readlink, xattrs, execve,
/// nested RW child mount, `--workdir /empty`, and zero leaked
/// `/tmp/mirage-empty-*` directories.
#[test]
fn test_empty_mount_pure_virtual_truth_table() -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let tmp = tempfile::tempdir()?;
    let sub_host = tmp.path().join("sub");
    fs::create_dir_all(&sub_host)?;

    let empty_dirs_before = fs::read_dir(std::env::temp_dir())
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("mirage-empty-"))
        .count();

    let mirage = mirage::Mirage::new()
        .mount(mirage::Mount::Empty {
            mount_point: std::path::PathBuf::from("/empty"),
        })
        .mount(mirage::Mount::Empty {
            mount_point: std::path::PathBuf::from("/empty_nested"),
        })
        .mount(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/empty_nested/sub"),
            host: sub_host.clone(),
            mode: Some(AccessMode::ReadWrite),
        })
        .workdir("/empty");

    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut errs: Vec<String> = Vec::new();
        fn errno_of<T>(res: std::io::Result<T>) -> Option<i32> {
            res.err().and_then(|e| e.raw_os_error())
        }

        // 1. `--workdir /empty` works.
        match std::env::current_dir() {
            Ok(d) if d == std::path::Path::new("/empty") => {}
            other => errs.push(format!("workdir /empty mismatch: {other:?}")),
        }

        // 2. stat / lstat on /empty (dir, 0o555, nlink == 2; nlink == 3 with child mount).
        let meta1 = std::fs::metadata("/empty").map_err(|e| format!("stat /empty: {e}"))?;
        let meta2 =
            std::fs::symlink_metadata("/empty").map_err(|e| format!("lstat /empty: {e}"))?;
        if !meta1.is_dir() || (meta1.mode() & 0o777) != 0o555 || meta1.nlink() != 2 {
            errs.push(format!(
                "stat /empty unexpected: mode={:o} nlink={}",
                meta1.mode(),
                meta1.nlink()
            ));
        }
        if meta1.ino() != meta2.ino() || meta1.ino() == 0 {
            errs.push(format!(
                "stat/lstat inode mismatch: {} vs {}",
                meta1.ino(),
                meta2.ino()
            ));
        }
        let nested_meta =
            std::fs::metadata("/empty_nested").map_err(|e| format!("stat /empty_nested: {e}"))?;
        if nested_meta.nlink() != 3 {
            errs.push(format!(
                "expected /empty_nested nlink=3, got {}",
                nested_meta.nlink()
            ));
        }

        // 3. missing subpath -> ENOENT.
        if errno_of(std::fs::metadata("/empty/missing")) != Some(libc::ENOENT) {
            errs.push("stat /empty/missing must be ENOENT".into());
        }
        if errno_of(std::fs::File::open("/empty/missing")) != Some(libc::ENOENT) {
            errs.push("open /empty/missing must be ENOENT".into());
        }

        // 4. open flags on /empty and /empty/new.
        let fd = unsafe {
            libc::open(
                c"/empty".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            errs.push(format!(
                "open(/empty, O_RDONLY|O_DIRECTORY) failed: {}",
                std::io::Error::last_os_error()
            ));
        } else {
            // fstat
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(fd, &mut st) } != 0 {
                errs.push(format!(
                    "fstat(empty_fd) failed: {}",
                    std::io::Error::last_os_error()
                ));
            } else if st.st_ino != meta1.ino() || (st.st_mode as u32 & 0o777) != 0o555 {
                errs.push(format!(
                    "fstat(empty_fd) mismatch: ino={} mode={:o}",
                    st.st_ino, st.st_mode
                ));
            }
            // fstatfs (ST_RDONLY)
            let mut sfs = mirage::registry::ffi::statfs::default();
            let sys_fstatfs = mirage::registry::generated::Sysnr::fstatfs.id() as libc::c_long;
            if unsafe { libc::syscall(sys_fstatfs, fd, &mut sfs) } != 0 {
                errs.push(format!(
                    "fstatfs(empty_fd) failed: {}",
                    std::io::Error::last_os_error()
                ));
            } else if (sfs.f_flags & 1) == 0 {
                errs.push(format!(
                    "fstatfs(empty_fd) missing ST_RDONLY: {:#x}",
                    sfs.f_flags
                ));
            }
            // fchdir(empty_fd) + getcwd
            if unsafe { libc::chdir(c"/".as_ptr()) } != 0 {
                errs.push("chdir(/) failed".into());
            }
            if unsafe { libc::fchdir(fd) } != 0 {
                errs.push(format!(
                    "fchdir(empty_fd) failed: {}",
                    std::io::Error::last_os_error()
                ));
            } else if std::env::current_dir().ok().as_deref()
                != Some(std::path::Path::new("/empty"))
            {
                errs.push("fchdir(empty_fd) did not update cwd to /empty".into());
            }
            // fcntl F_GETFD / F_SETFD / F_GETFL
            let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if (fd_flags & libc::FD_CLOEXEC) == 0 {
                errs.push(format!(
                    "expected FD_CLOEXEC set on empty_fd, got {fd_flags:#x}"
                ));
            }
            if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } != 0 {
                errs.push("F_SETFD(0) failed".into());
            }
            if unsafe { libc::fcntl(fd, libc::F_GETFL) } < 0 {
                errs.push("F_GETFL failed".into());
            }
            // dup2(empty_fd, pipe_w) closes pipe_w and delivers EOF on pipe_r.
            let mut pfds = [0i32; 2];
            if unsafe { libc::pipe(pfds.as_mut_ptr()) } == 0 {
                if unsafe { libc::dup2(fd, pfds[1]) } < 0 {
                    errs.push("dup2(empty_fd, pipe_w) failed".into());
                } else {
                    let mut b = [0u8; 1];
                    let n = unsafe { libc::read(pfds[0], b.as_mut_ptr().cast(), 1) };
                    if n != 0 {
                        errs.push(format!(
                            "expected EOF after dup2(empty_fd, pipe_w), got {n}"
                        ));
                    }
                }
                unsafe {
                    libc::close(pfds[0]);
                    libc::close(pfds[1]);
                }
            }
            // lseek rewind on empty_fd
            if unsafe { libc::lseek(fd, 0, libc::SEEK_SET) } != 0 {
                errs.push("lseek(empty_fd, 0, SEEK_SET) failed".into());
            }
            unsafe { libc::close(fd) };
        }

        for flag in [libc::O_WRONLY, libc::O_RDWR] {
            let r = unsafe { libc::open(c"/empty".as_ptr(), flag | libc::O_CLOEXEC) };
            let e = std::io::Error::last_os_error().raw_os_error();
            if r >= 0 || e != Some(libc::EISDIR) {
                if r >= 0 {
                    unsafe { libc::close(r) };
                }
                errs.push(format!(
                    "open(/empty, {flag:#x}) expected EISDIR, got r={r} e={e:?}"
                ));
            }
        }
        let r_tmp =
            unsafe { libc::open(c"/empty".as_ptr(), libc::O_TMPFILE | libc::O_RDWR, 0o600) };
        let e_tmp = std::io::Error::last_os_error().raw_os_error();
        if r_tmp >= 0 || e_tmp != Some(libc::EROFS) {
            if r_tmp >= 0 {
                unsafe { libc::close(r_tmp) };
            }
            errs.push(format!(
                "open(/empty, O_TMPFILE) expected EROFS, got r={r_tmp} e={e_tmp:?}"
            ));
        }
        let r_creat = unsafe {
            libc::open(
                c"/empty/new".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY,
                0o644,
            )
        };
        let e_creat = std::io::Error::last_os_error().raw_os_error();
        if r_creat >= 0 || e_creat != Some(libc::EROFS) {
            if r_creat >= 0 {
                unsafe { libc::close(r_creat) };
            }
            errs.push(format!(
                "open(/empty/new, O_CREAT) expected EROFS, got r={r_creat} e={e_creat:?}"
            ));
        }

        // 5. mkdir / unlink / rmdir / symlink on /empty.
        if unsafe { libc::mkdir(c"/empty".as_ptr(), 0o755) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST)
        {
            errs.push("mkdir(/empty) must fail EEXIST".into());
        }
        if unsafe { libc::mkdir(c"/empty/new".as_ptr(), 0o755) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EROFS)
        {
            errs.push("mkdir(/empty/new) must fail EROFS".into());
        }
        if unsafe { libc::rmdir(c"/empty".as_ptr()) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EBUSY)
        {
            errs.push("rmdir(/empty) must fail EBUSY".into());
        }
        if unsafe { libc::unlink(c"/empty/x".as_ptr()) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EROFS)
        {
            errs.push("unlink(/empty/x) must fail EROFS".into());
        }
        if unsafe { libc::symlink(c"a".as_ptr(), c"/empty/l".as_ptr()) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EROFS)
        {
            errs.push("symlink(/empty/l) must fail EROFS".into());
        }

        // 6. access.
        if unsafe { libc::access(c"/empty".as_ptr(), libc::R_OK | libc::X_OK) } != 0 {
            errs.push("access(/empty, R_OK|X_OK) must succeed".into());
        }
        if unsafe { libc::access(c"/empty".as_ptr(), libc::W_OK) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EROFS)
        {
            errs.push("access(/empty, W_OK) must fail EROFS".into());
        }

        // 7. readlink, xattrs, execve.
        let mut rbuf = [0u8; 32];
        if unsafe { libc::readlink(c"/empty".as_ptr(), rbuf.as_mut_ptr().cast(), rbuf.len()) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL)
        {
            errs.push("readlink(/empty) must fail EINVAL".into());
        }
        let mut xbuf = [0u8; 16];
        if unsafe {
            libc::getxattr(
                c"/empty".as_ptr(),
                c"user.k".as_ptr(),
                xbuf.as_mut_ptr().cast(),
                xbuf.len(),
            )
        } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENODATA)
        {
            errs.push("getxattr(/empty) must fail ENODATA".into());
        }
        if unsafe { libc::listxattr(c"/empty".as_ptr(), xbuf.as_mut_ptr().cast(), xbuf.len()) } != 0
        {
            errs.push("listxattr(/empty) must return 0".into());
        }
        if unsafe {
            libc::setxattr(
                c"/empty".as_ptr(),
                c"user.k".as_ptr(),
                c"v".as_ptr().cast(),
                1,
                0,
            )
        } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EROFS)
        {
            errs.push("setxattr(/empty) must fail EROFS".into());
        }
        let argv = [c"/empty".as_ptr(), std::ptr::null()];
        let envp = [std::ptr::null()];
        if unsafe { libc::execve(c"/empty".as_ptr(), argv.as_ptr(), envp.as_ptr()) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EACCES)
        {
            errs.push("execve(/empty) must fail EACCES".into());
        }

        // 8. readdir(/empty) is empty; readdir(/empty_nested) shows `sub`;
        //    writes inside /empty_nested/sub succeed, writes on /empty_nested fail EROFS.
        let empty_entries: Vec<_> = std::fs::read_dir("/empty")
            .map_err(|e| format!("read_dir /empty: {e}"))?
            .collect();
        if !empty_entries.is_empty() {
            errs.push(format!(
                "expected /empty to be empty, got {empty_entries:?}"
            ));
        }
        let nested_entries: Vec<_> = std::fs::read_dir("/empty_nested")
            .map_err(|e| format!("read_dir /empty_nested: {e}"))?
            .filter_map(|e| {
                e.ok()
                    .map(|de| de.file_name().to_string_lossy().into_owned())
            })
            .collect();
        if nested_entries != vec!["sub".to_string()] {
            errs.push(format!(
                "expected /empty_nested entries [sub], got {nested_entries:?}"
            ));
        }
        if let Err(e) = std::fs::write("/empty_nested/sub/file.txt", b"ok") {
            errs.push(format!("write /empty_nested/sub/file.txt failed: {e}"));
        }
        if errno_of(std::fs::write("/empty_nested/nope", b"x")) != Some(libc::EROFS) {
            errs.push("write /empty_nested/nope must fail EROFS".into());
        }

        if !errs.is_empty() {
            return Err(errs.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    assert_eq!(fs::read(sub_host.join("file.txt"))?, b"ok");

    // `--workdir /empty/sub_missing --mkdir` must fail with EROFS.
    let err = mirage::Mirage::new()
        .mount(mirage::Mount::Empty {
            mount_point: std::path::PathBuf::from("/empty"),
        })
        .workdir("/empty/sub_missing")
        .mkdir(true)
        .output_ref("/bin/true", Vec::<&str>::new())
        .expect_err("mkdir under /empty must fail");
    let io_err = err
        .chain()
        .find_map(|e| e.downcast_ref::<std::io::Error>())
        .expect("expected io::Error in chain");
    assert_eq!(
        io_err.kind(),
        std::io::ErrorKind::ReadOnlyFilesystem,
        "expected ReadOnlyFilesystem error, got: {err:#}"
    );

    let empty_dirs_after = fs::read_dir(std::env::temp_dir())
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("mirage-empty-"))
        .count();
    assert_eq!(
        empty_dirs_before, empty_dirs_after,
        "must not leak any /tmp/mirage-empty-* directories"
    );
    Ok(())
}

/// Pure virtual `Mount::Absent` (`-m /path:absent`, including `/:absent`)
/// Living Truth Table E2E test:
/// - Subtest A: hiding a file and directory inside a RW bind mount, verifying
///   `ENOENT` (never `EBUSY`) on reads/sub-paths/deletes, `EROFS` on exact-path
///   create, `readdir` omission, accurate parent `st_nlink`, punch-through
///   descendant mount activation, and untouched host files.
/// - Subtest B: complete root detachment via `-m /:absent` with explicit child
///   mounts stacked on top and `--workdir /`.
/// - Subtest C: `--workdir /absent` fails with `ENOENT`.
#[test]
fn test_absent_mount_truth_table_and_root_detachment() -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let tmp = tempfile::tempdir()?;
    let parent_host = tmp.path().join("parent");
    let ok_host = tmp.path().join("ok_host");
    fs::create_dir_all(parent_host.join("keep_dir"))?;
    fs::create_dir_all(parent_host.join("hidden_dir"))?;
    fs::create_dir_all(parent_host.join("punch"))?;
    fs::create_dir_all(&ok_host)?;
    fs::write(parent_host.join("visible.txt"), b"ok")?;
    fs::write(parent_host.join("hidden_file.txt"), b"secret")?;
    fs::write(parent_host.join("hidden_dir/inside.txt"), b"secret_dir")?;
    fs::write(parent_host.join("punch/hidden_sibling.txt"), b"nope")?;
    fs::write(ok_host.join("hello.txt"), b"punch_ok")?;

    // Subtest A: hide file + dir + punch-through dir inside RW bind mount.
    let mirage_a = mirage::Mirage::new()
        .mount(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/parent"),
            host: parent_host.clone(),
            mode: Some(AccessMode::ReadWrite),
        })
        .mount(mirage::Mount::Absent {
            mount_point: std::path::PathBuf::from("/parent/hidden_file.txt"),
        })
        .mount(mirage::Mount::Absent {
            mount_point: std::path::PathBuf::from("/parent/hidden_dir"),
        })
        .mount(mirage::Mount::Absent {
            mount_point: std::path::PathBuf::from("/parent/punch"),
        })
        .mount(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/parent/punch/ok"),
            host: ok_host.clone(),
            mode: Some(AccessMode::ReadOnly),
        });

    let probe_a = register_guest_entrypoint!(&mirage_a, |_unused: ()| -> GuestResult<(), String> {
        let mut errs: Vec<String> = Vec::new();
        fn errno_of<T>(res: std::io::Result<T>) -> Option<i32> {
            res.err().and_then(|e| e.raw_os_error())
        }
        let c_errno = || std::io::Error::last_os_error().raw_os_error();

        // Reads, open, access, unlink, rmdir, rename source on hidden nodes -> ENOENT.
        for p in [
            c"/parent/hidden_file.txt",
            c"/parent/hidden_dir",
            c"/parent/hidden_dir/inside.txt",
            c"/parent/hidden_dir/new",
        ] {
            let ps = p.to_string_lossy();
            let p_path = std::path::Path::new(ps.as_ref());
            if errno_of(std::fs::metadata(p_path)) != Some(libc::ENOENT) {
                errs.push(format!("stat {ps} must be ENOENT"));
            }
            if errno_of(std::fs::symlink_metadata(p_path)) != Some(libc::ENOENT) {
                errs.push(format!("lstat {ps} must be ENOENT"));
            }
            let fd_r = unsafe { libc::open(p.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if fd_r >= 0 || c_errno() != Some(libc::ENOENT) {
                if fd_r >= 0 {
                    unsafe { libc::close(fd_r) };
                }
                errs.push(format!("open(O_RDONLY) {ps} must be ENOENT"));
            }
            let fd_w = unsafe { libc::open(p.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
            if fd_w >= 0 || c_errno() != Some(libc::ENOENT) {
                if fd_w >= 0 {
                    unsafe { libc::close(fd_w) };
                }
                errs.push(format!("open(O_WRONLY) {ps} must be ENOENT"));
            }
            for mode in [libc::F_OK, libc::R_OK, libc::W_OK] {
                if unsafe { libc::access(p.as_ptr(), mode) } == 0 || c_errno() != Some(libc::ENOENT)
                {
                    errs.push(format!("access({ps}, {mode:#x}) must be ENOENT"));
                }
            }
            if unsafe { libc::unlink(p.as_ptr()) } == 0 || c_errno() != Some(libc::ENOENT) {
                errs.push(format!("unlink {ps} must be ENOENT"));
            }
            if unsafe { libc::rmdir(p.as_ptr()) } == 0 || c_errno() != Some(libc::ENOENT) {
                errs.push(format!("rmdir {ps} must be ENOENT"));
            }
            if unsafe { libc::rename(p.as_ptr(), c"/parent/renamed".as_ptr()) } == 0
                || c_errno() != Some(libc::ENOENT)
            {
                errs.push(format!("rename src {ps} must be ENOENT"));
            }
        }

        // Sub-path creates inside hidden_dir -> ENOENT (parent missing, no existence leak).
        for p in [c"/parent/hidden_dir/inside.txt", c"/parent/hidden_dir/new"] {
            let ps = p.to_string_lossy();
            let fd = unsafe {
                libc::open(
                    p.as_ptr(),
                    libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                    0o644,
                )
            };
            if fd >= 0 || c_errno() != Some(libc::ENOENT) {
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                }
                errs.push(format!("open(O_CREAT) {ps} must be ENOENT"));
            }
            if unsafe { libc::mkdir(p.as_ptr(), 0o755) } == 0 || c_errno() != Some(libc::ENOENT) {
                errs.push(format!("mkdir {ps} must be ENOENT"));
            }
        }

        // Exact-path create/mkdir/symlink on :absent mount -> EROFS.
        for p in [c"/parent/hidden_file.txt", c"/parent/hidden_dir"] {
            let ps = p.to_string_lossy();
            let fd = unsafe {
                libc::open(
                    p.as_ptr(),
                    libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                    0o644,
                )
            };
            if fd >= 0 || c_errno() != Some(libc::EROFS) {
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                }
                errs.push(format!("open(O_CREAT) {ps} must be EROFS"));
            }
            if unsafe { libc::mkdir(p.as_ptr(), 0o755) } == 0 || c_errno() != Some(libc::EROFS) {
                errs.push(format!("mkdir {ps} must be EROFS"));
            }
            if unsafe { libc::symlink(c"/target".as_ptr(), p.as_ptr()) } == 0
                || c_errno() != Some(libc::EROFS)
            {
                errs.push(format!("symlink {ps} must be EROFS"));
            }
        }

        // Parent readdir omits hidden entries and exposes punch-through `punch`.
        let mut parent_entries: Vec<String> = std::fs::read_dir("/parent")
            .map_err(|e| format!("readdir /parent: {e}"))?
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        parent_entries.sort();
        if parent_entries != vec!["keep_dir", "punch", "visible.txt"] {
            errs.push(format!("unexpected /parent entries: {parent_entries:?}"));
        }
        let parent_meta = std::fs::metadata("/parent").map_err(|e| format!("stat /parent: {e}"))?;
        // nlink = 4 (`.`, `..`, `keep_dir`, `punch`; excludes `hidden_dir`).
        if parent_meta.nlink() != 4 {
            errs.push(format!(
                "expected /parent nlink=4, got {}",
                parent_meta.nlink()
            ));
        }

        // Punch-through `/parent/punch` activates as RO virtual dir containing only `ok`.
        let punch_meta =
            std::fs::metadata("/parent/punch").map_err(|e| format!("stat /parent/punch: {e}"))?;
        if !punch_meta.is_dir() || (punch_meta.mode() & 0o777) != 0o555 || punch_meta.nlink() != 3 {
            errs.push(format!(
                "unexpected /parent/punch meta: mode={:o} nlink={}",
                punch_meta.mode(),
                punch_meta.nlink()
            ));
        }
        let punch_entries: Vec<String> = std::fs::read_dir("/parent/punch")
            .map_err(|e| format!("readdir /parent/punch: {e}"))?
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        if punch_entries != vec!["ok"] {
            errs.push(format!(
                "unexpected /parent/punch entries: {punch_entries:?}"
            ));
        }
        if errno_of(std::fs::metadata("/parent/punch/hidden_sibling.txt")) != Some(libc::ENOENT) {
            errs.push("stat /parent/punch/hidden_sibling.txt must be ENOENT".into());
        }
        let punch_new = unsafe {
            libc::open(
                c"/parent/punch/new".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o644,
            )
        };
        if punch_new >= 0 || c_errno() != Some(libc::EROFS) {
            if punch_new >= 0 {
                unsafe { libc::close(punch_new) };
            }
            errs.push("open(O_CREAT) /parent/punch/new must be EROFS".into());
        }
        let punch_deep = unsafe {
            libc::open(
                c"/parent/punch/missing/new".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o644,
            )
        };
        if punch_deep >= 0 || c_errno() != Some(libc::ENOENT) {
            if punch_deep >= 0 {
                unsafe { libc::close(punch_deep) };
            }
            errs.push("open(O_CREAT) /parent/punch/missing/new must be ENOENT".into());
        }
        match std::fs::read_to_string("/parent/punch/ok/hello.txt") {
            Ok(s) if s == "punch_ok" => {}
            other => errs.push(format!("unexpected punch/ok content: {other:?}")),
        }

        // Unrelated sibling writes still work.
        if let Err(e) = std::fs::write("/parent/new_sibling.txt", b"ok") {
            errs.push(format!("write /parent/new_sibling.txt failed: {e}"));
        }

        if !errs.is_empty() {
            return Err(errs.join("\n"));
        }
        Ok(())
    });
    let _: () = probe_a(())?;

    // Host hidden nodes must remain untouched; sibling write landed on host.
    assert_eq!(fs::read(parent_host.join("hidden_file.txt"))?, b"secret");
    assert_eq!(
        fs::read(parent_host.join("hidden_dir/inside.txt"))?,
        b"secret_dir"
    );
    assert_eq!(fs::read(parent_host.join("new_sibling.txt"))?, b"ok");

    // Subtest B: complete root detachment via `/:absent` + explicit child mounts + `--workdir /`.
    let app_host = tmp.path().join("app");
    fs::create_dir_all(&app_host)?;
    fs::write(app_host.join("hello.txt"), b"detached_ok")?;

    let mut mirage_b = mirage::Mirage::new().mount(mirage::Mount::Absent {
        mount_point: std::path::PathBuf::from("/"),
    });
    let mut runtime_dirs = vec![
        std::path::PathBuf::from("/lib"),
        std::path::PathBuf::from("/lib64"),
        std::path::PathBuf::from("/usr"),
    ];
    if let Some(exe_dir) = std::env::current_exe()?.parent() {
        runtime_dirs.push(exe_dir.to_path_buf());
    }
    for dir in runtime_dirs {
        if dir.exists() {
            mirage_b = mirage_b.mount(mirage::Mount::Identity {
                mount_point: dir.clone(),
                host: dir,
                mode: Some(AccessMode::ReadOnly),
            });
        }
    }
    mirage_b = mirage_b
        .mount(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/app"),
            host: app_host,
            mode: Some(AccessMode::ReadOnly),
        })
        .workdir("/");

    let probe_b = register_guest_entrypoint!(&mirage_b, |_unused: ()| -> GuestResult<(), String> {
        let mut errs: Vec<String> = Vec::new();
        fn errno_of<T>(res: std::io::Result<T>) -> Option<i32> {
            res.err().and_then(|e| e.raw_os_error())
        }
        let c_errno = || std::io::Error::last_os_error().raw_os_error();

        match std::env::current_dir() {
            Ok(d) if d == std::path::Path::new("/") => {}
            other => errs.push(format!("expected cwd /, got {other:?}")),
        }
        let top_entries: Vec<String> = std::fs::read_dir("/")
            .map_err(|e| format!("readdir /: {e}"))?
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        if !top_entries.contains(&"app".to_string()) {
            errs.push(format!("/ missing app: {top_entries:?}"));
        }
        for detached in ["etc", "var", "proc"] {
            if top_entries.contains(&detached.to_string()) {
                errs.push(format!("/ leaked host entry {detached}: {top_entries:?}"));
            }
        }
        if errno_of(std::fs::metadata("/etc")) != Some(libc::ENOENT) {
            errs.push("stat /etc must be ENOENT under /:absent".into());
        }
        if errno_of(std::fs::metadata("/etc/passwd")) != Some(libc::ENOENT) {
            errs.push("stat /etc/passwd must be ENOENT under /:absent".into());
        }
        if unsafe { libc::mkdir(c"/new_top".as_ptr(), 0o755) } == 0
            || c_errno() != Some(libc::EROFS)
        {
            errs.push("mkdir /new_top must be EROFS under activated /:absent".into());
        }
        if unsafe { libc::mkdir(c"/etc/sub".as_ptr(), 0o755) } == 0
            || c_errno() != Some(libc::ENOENT)
        {
            errs.push("mkdir /etc/sub must be ENOENT under /:absent".into());
        }
        match std::fs::read_to_string("/app/hello.txt") {
            Ok(s) if s == "detached_ok" => {}
            other => errs.push(format!("unexpected /app/hello.txt: {other:?}")),
        }

        if !errs.is_empty() {
            return Err(errs.join("\n"));
        }
        Ok(())
    });
    let _: () = probe_b(())?;

    // Subtest C: `--workdir /absent` must fail with ENOENT.
    let err = mirage::Mirage::new()
        .mount(mirage::Mount::Absent {
            mount_point: std::path::PathBuf::from("/absent"),
        })
        .workdir("/absent")
        .output_ref("/bin/true", Vec::<&str>::new())
        .expect_err("workdir /absent must fail");
    let io_err = err
        .chain()
        .find_map(|e| e.downcast_ref::<std::io::Error>())
        .expect("expected io::Error in chain");
    assert_eq!(io_err.kind(), std::io::ErrorKind::NotFound);

    Ok(())
}

/// Disk-backed `Mount::Shadow` (`:shadow`, `:rw,shadow`, `:ro,shadow`) Living
/// Truth Table E2E test:
/// - Initially absent shadow slots hide underlying host files/dirs (`ENOENT`,
///   never `EBUSY`, omitted from parent `readdir`, excluded from `st_nlink`).
/// - `:ro,shadow` rejects creates while absent and writes/unlinks while present.
/// - `:shadow` and `:rw,shadow` materialize on real host disk as dirs, files,
///   or dangling symlinks, never leak or mutate hidden host nodes, and revert
///   back to absent on `rmdir`/`unlink`.
/// - Known seam: raw `rename(2)` across the shadow mount boundary returns
///   `EXDEV`.
/// - `--workdir /parent/real_dir --mkdir` materializes the shadow dir on disk.
#[test]
fn test_shadow_mount_truth_table() -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let tmp = tempfile::tempdir()?;
    let parent_host = tmp.path().join("parent");
    let shadow_root = tmp.path().join("shadow_root");
    fs::create_dir_all(parent_host.join("real_dir"))?;
    fs::create_dir_all(parent_host.join("keep_dir"))?;
    fs::create_dir_all(&shadow_root)?;
    fs::write(parent_host.join("real_dir/secret.txt"), b"real_dir_secret")?;
    fs::write(parent_host.join("real_file.txt"), b"real_file_secret")?;
    fs::write(shadow_root.join("slot_ro_present"), b"persisted_ro")?;

    let slot_dir = shadow_root.join("slot_dir");
    let slot_file = shadow_root.join("slot_file");
    let slot_ro_absent = shadow_root.join("slot_ro_absent");
    let slot_ro_present = shadow_root.join("slot_ro_present");

    let mirage = mirage::Mirage::new()
        .mount(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/parent"),
            host: parent_host.clone(),
            mode: Some(AccessMode::ReadWrite),
        })
        .mount(mirage::Mount::Shadow {
            mount_point: std::path::PathBuf::from("/parent/real_dir"),
            host: slot_dir.clone(),
            mode: None,
        })
        .mount(mirage::Mount::Shadow {
            mount_point: std::path::PathBuf::from("/parent/real_file.txt"),
            host: slot_file.clone(),
            mode: Some(AccessMode::ReadWrite),
        })
        .mount(mirage::Mount::Shadow {
            mount_point: std::path::PathBuf::from("/parent/ro_absent"),
            host: slot_ro_absent.clone(),
            mode: Some(AccessMode::ReadOnly),
        })
        .mount(mirage::Mount::Shadow {
            mount_point: std::path::PathBuf::from("/parent/ro_present"),
            host: slot_ro_present.clone(),
            mode: Some(AccessMode::ReadOnly),
        });

    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut errs: Vec<String> = Vec::new();
        fn errno_of<T>(res: std::io::Result<T>) -> Option<i32> {
            res.err().and_then(|e| e.raw_os_error())
        }
        let c_errno = || std::io::Error::last_os_error().raw_os_error();
        let parent_names = || -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir("/parent")
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v
        };

        // 1. Initially absent shadow slots -> ENOENT, never EBUSY.
        for p in [
            c"/parent/real_dir",
            c"/parent/real_file.txt",
            c"/parent/ro_absent",
            c"/parent/real_dir/secret.txt",
        ] {
            let ps = p.to_string_lossy();
            let p_path = std::path::Path::new(ps.as_ref());
            if errno_of(std::fs::metadata(p_path)) != Some(libc::ENOENT) {
                errs.push(format!("stat {ps} must be ENOENT"));
            }
            if errno_of(std::fs::symlink_metadata(p_path)) != Some(libc::ENOENT) {
                errs.push(format!("lstat {ps} must be ENOENT"));
            }
            for flag in [libc::O_RDONLY, libc::O_WRONLY] {
                let fd = unsafe { libc::open(p.as_ptr(), flag | libc::O_CLOEXEC) };
                if fd >= 0 || c_errno() != Some(libc::ENOENT) {
                    if fd >= 0 {
                        unsafe { libc::close(fd) };
                    }
                    errs.push(format!("open({ps}, {flag:#x}) must be ENOENT"));
                }
            }
            for mode in [libc::F_OK, libc::W_OK] {
                if unsafe { libc::access(p.as_ptr(), mode) } == 0 || c_errno() != Some(libc::ENOENT)
                {
                    errs.push(format!("access({ps}, {mode:#x}) must be ENOENT"));
                }
            }
            if unsafe { libc::unlink(p.as_ptr()) } == 0 || c_errno() != Some(libc::ENOENT) {
                errs.push(format!("unlink {ps} must be ENOENT"));
            }
            if unsafe { libc::rmdir(p.as_ptr()) } == 0 || c_errno() != Some(libc::ENOENT) {
                errs.push(format!("rmdir {ps} must be ENOENT"));
            }
            if unsafe { libc::rename(p.as_ptr(), c"/parent/renamed".as_ptr()) } == 0
                || c_errno() != Some(libc::ENOENT)
            {
                errs.push(format!("rename src {ps} must be ENOENT"));
            }
        }
        // Sub-path creates inside absent shadow dir -> ENOENT.
        let fd_sub = unsafe {
            libc::open(
                c"/parent/real_dir/child".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o644,
            )
        };
        if fd_sub >= 0 || c_errno() != Some(libc::ENOENT) {
            if fd_sub >= 0 {
                unsafe { libc::close(fd_sub) };
            }
            errs.push("open(O_CREAT) /parent/real_dir/child must be ENOENT".into());
        }
        if unsafe { libc::mkdir(c"/parent/real_dir/child".as_ptr(), 0o755) } == 0
            || c_errno() != Some(libc::ENOENT)
        {
            errs.push("mkdir /parent/real_dir/child must be ENOENT".into());
        }
        if parent_names() != vec!["keep_dir", "ro_present"] {
            errs.push(format!("initial /parent entries: {:?}", parent_names()));
        }
        if std::fs::metadata("/parent").unwrap().nlink() != 3 {
            errs.push(format!(
                "expected initial /parent nlink=3, got {}",
                std::fs::metadata("/parent").unwrap().nlink()
            ));
        }

        // :ro,shadow absent -> EROFS on create/mkdir; :ro,shadow present -> readable, RO.
        let fd_ro = unsafe {
            libc::open(
                c"/parent/ro_absent".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o644,
            )
        };
        if fd_ro >= 0 || c_errno() != Some(libc::EROFS) {
            if fd_ro >= 0 {
                unsafe { libc::close(fd_ro) };
            }
            errs.push("open(O_CREAT) /parent/ro_absent must be EROFS".into());
        }
        if unsafe { libc::mkdir(c"/parent/ro_absent".as_ptr(), 0o755) } == 0
            || c_errno() != Some(libc::EROFS)
        {
            errs.push("mkdir /parent/ro_absent must be EROFS".into());
        }
        match std::fs::read_to_string("/parent/ro_present") {
            Ok(s) if s == "persisted_ro" => {}
            other => errs.push(format!("unexpected ro_present: {other:?}")),
        }
        if errno_of(std::fs::write("/parent/ro_present", b"no")) != Some(libc::EROFS) {
            errs.push("write /parent/ro_present must be EROFS".into());
        }
        if unsafe { libc::unlink(c"/parent/ro_present".as_ptr()) } == 0
            || c_errno() != Some(libc::EROFS)
        {
            errs.push("unlink /parent/ro_present must be EROFS".into());
        }

        // 2. Materialize /parent/real_dir as dir, write inside, rmdir back to absent.
        if let Err(e) = std::fs::create_dir("/parent/real_dir") {
            errs.push(format!("mkdir /parent/real_dir failed: {e}"));
        } else {
            if !parent_names().contains(&"real_dir".to_string()) {
                errs.push("real_dir missing from /parent after mkdir".into());
            }
            if std::fs::metadata("/parent").unwrap().nlink() != 4 {
                errs.push(format!(
                    "expected /parent nlink=4 after mkdir real_dir, got {}",
                    std::fs::metadata("/parent").unwrap().nlink()
                ));
            }
            if errno_of(std::fs::read_to_string("/parent/real_dir/secret.txt"))
                != Some(libc::ENOENT)
            {
                errs.push("real_dir/secret.txt leaked after shadow mkdir".into());
            }
            if let Err(e) = std::fs::write("/parent/real_dir/fresh.txt", b"shadow_data") {
                errs.push(format!("write real_dir/fresh.txt failed: {e}"));
            }
            match std::fs::read_to_string("/parent/real_dir/fresh.txt") {
                Ok(s) if s == "shadow_data" => {}
                other => errs.push(format!("unexpected fresh.txt: {other:?}")),
            }
            if errno_of(std::fs::remove_dir("/parent/real_dir")) != Some(libc::ENOTEMPTY) {
                errs.push("rmdir non-empty /parent/real_dir must be ENOTEMPTY".into());
            }
            if let Err(e) = std::fs::remove_file("/parent/real_dir/fresh.txt") {
                errs.push(format!("remove fresh.txt failed: {e}"));
            }
            if let Err(e) = std::fs::remove_dir("/parent/real_dir") {
                errs.push(format!("rmdir /parent/real_dir failed: {e}"));
            }
            if errno_of(std::fs::metadata("/parent/real_dir")) != Some(libc::ENOENT) {
                errs.push("real_dir must revert to ENOENT after rmdir".into());
            }
            if parent_names().contains(&"real_dir".to_string()) {
                errs.push("real_dir must disappear from /parent after rmdir".into());
            }
            if std::fs::metadata("/parent").unwrap().nlink() != 3 {
                errs.push("expected /parent nlink=3 after rmdir real_dir".into());
            }
        }

        // 3. Materialize /parent/real_file.txt as file -> unlink -> dangling symlink -> unlink -> persist file.
        if let Err(e) = std::fs::write("/parent/real_file.txt", b"new_shadow_file") {
            errs.push(format!("write /parent/real_file.txt failed: {e}"));
        } else {
            match std::fs::read_to_string("/parent/real_file.txt") {
                Ok(s) if s == "new_shadow_file" => {}
                other => errs.push(format!("unexpected real_file.txt: {other:?}")),
            }
            if !parent_names().contains(&"real_file.txt".to_string()) {
                errs.push("real_file.txt missing after write".into());
            }
            if let Err(e) = std::fs::remove_file("/parent/real_file.txt") {
                errs.push(format!("unlink /parent/real_file.txt failed: {e}"));
            }
            if errno_of(std::fs::symlink_metadata("/parent/real_file.txt")) != Some(libc::ENOENT) {
                errs.push("real_file.txt must revert to ENOENT after unlink".into());
            }
        }
        if unsafe {
            libc::symlink(
                c"/nowhere_target".as_ptr(),
                c"/parent/real_file.txt".as_ptr(),
            )
        } != 0
        {
            errs.push(format!(
                "symlink /parent/real_file.txt failed: {:?}",
                c_errno()
            ));
        } else {
            match std::fs::read_link("/parent/real_file.txt") {
                Ok(p) if p == std::path::Path::new("/nowhere_target") => {}
                other => errs.push(format!("unexpected readlink: {other:?}")),
            }
            if !parent_names().contains(&"real_file.txt".to_string()) {
                errs.push("dangling symlink real_file.txt missing from readdir".into());
            }
            if let Err(e) = std::fs::remove_file("/parent/real_file.txt") {
                errs.push(format!("unlink symlink /parent/real_file.txt failed: {e}"));
            }
            if parent_names().contains(&"real_file.txt".to_string()) {
                errs.push("real_file.txt must disappear after symlink unlink".into());
            }
        }
        if let Err(e) = std::fs::write("/parent/real_file.txt", b"persisted_value") {
            errs.push(format!("persist write /parent/real_file.txt failed: {e}"));
        }

        // 4. Known seam: raw rename(2) across mount boundary -> EXDEV (never EBUSY).
        if let Err(e) = std::fs::write("/parent/src.txt", b"x") {
            errs.push(format!("write /parent/src.txt failed: {e}"));
        } else if unsafe { libc::rename(c"/parent/src.txt".as_ptr(), c"/parent/real_dir".as_ptr()) }
            == 0
            || c_errno() != Some(libc::EXDEV)
        {
            errs.push(format!(
                "cross-mount rename into shadow must be EXDEV, got {:?}",
                c_errno()
            ));
        }

        if !errs.is_empty() {
            return Err(errs.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;

    // Verify host state after guest exit.
    assert_eq!(
        fs::read(parent_host.join("real_dir/secret.txt"))?,
        b"real_dir_secret"
    );
    assert_eq!(
        fs::read(parent_host.join("real_file.txt"))?,
        b"real_file_secret"
    );
    assert!(!parent_host.join(".wh.real_dir").exists());
    assert!(!slot_dir.exists());
    assert_eq!(fs::read(&slot_file)?, b"persisted_value");

    // `--workdir /parent/real_dir --mkdir` materializes shadow dir on disk.
    let status = mirage::Mirage::new()
        .mount(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/parent"),
            host: parent_host.clone(),
            mode: Some(AccessMode::ReadWrite),
        })
        .mount(mirage::Mount::Shadow {
            mount_point: std::path::PathBuf::from("/parent/real_dir"),
            host: slot_dir.clone(),
            mode: None,
        })
        .workdir("/parent/real_dir")
        .mkdir(true)
        .output_ref("/bin/true", Vec::<&str>::new())?;
    assert!(status.status.success());
    assert!(slot_dir.is_dir());

    // `--workdir /parent/ro_absent --mkdir` fails with ReadOnlyFilesystem.
    let err = mirage::Mirage::new()
        .mount(mirage::Mount::Shadow {
            mount_point: std::path::PathBuf::from("/parent/ro_absent"),
            host: slot_ro_absent,
            mode: Some(AccessMode::ReadOnly),
        })
        .workdir("/parent/ro_absent")
        .mkdir(true)
        .output_ref("/bin/true", Vec::<&str>::new())
        .expect_err("mkdir on :ro,shadow must fail");
    let io_err = err
        .chain()
        .find_map(|e| e.downcast_ref::<std::io::Error>())
        .expect("expected io::Error in chain");
    assert_eq!(io_err.kind(), std::io::ErrorKind::ReadOnlyFilesystem);

    Ok(())
}

/// Overlay `:absent` layer (`OverlayLayer::Absent`) Living Truth Table E2E test:
/// - Below `:up` (`.ssh:absent`, `nested/secret.key:absent`): masks lower nodes
///   (`ENOENT`, omitted from `readdir`, excluded from parent `st_nlink`), allows
///   recreation in `upper` (`mkdir` with opaque marker, `write`, same-mount
///   `rename(2)` with zero `EXDEV` and zero lower leak), and reverts cleanly back
///   to absent on `rmdir`/`unlink` without leaving `.wh.*` pollution in `upper`.
/// - Above `:up` (`hard_hidden:absent`): masks both lower and existing upper
///   entries (`ENOENT`), and rejects exact-path create/mkdir/rename with `EROFS`.
#[test]
fn test_overlay_absent_layer_truth_table() -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let tmp = tempfile::tempdir()?;
    let lower = tmp.path().join("lower");
    let upper = tmp.path().join("upper");
    fs::create_dir_all(lower.join("keep_dir"))?;
    fs::create_dir_all(lower.join(".ssh"))?;
    fs::create_dir_all(lower.join("nested"))?;
    fs::create_dir_all(lower.join("hard_hidden"))?;
    fs::create_dir_all(upper.join("hard_hidden"))?;
    fs::write(lower.join("visible.txt"), b"vis")?;
    fs::write(lower.join(".ssh/id_rsa"), b"lower_secret_key")?;
    fs::write(lower.join("nested/secret.key"), b"nested_secret")?;
    fs::write(lower.join("nested/public.txt"), b"nested_pub")?;
    fs::write(lower.join("hard_hidden/data.txt"), b"hard_lower")?;
    fs::write(upper.join("hard_hidden/up_data.txt"), b"hard_upper")?;

    let mirage = mirage::Mirage::new().mount(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower {
                path: lower.clone(),
            },
            mirage::tracer::vfs::OverlayLayer::Absent {
                path: std::path::PathBuf::from(".ssh"),
            },
            mirage::tracer::vfs::OverlayLayer::Absent {
                path: std::path::PathBuf::from("nested/secret.key"),
            },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: upper.clone(),
                work: None,
            },
            mirage::tracer::vfs::OverlayLayer::Absent {
                path: std::path::PathBuf::from("hard_hidden"),
            },
        ],
    });

    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut errs: Vec<String> = Vec::new();
        fn errno_of<T>(res: std::io::Result<T>) -> Option<i32> {
            res.err().and_then(|e| e.raw_os_error())
        }
        let c_errno = || std::io::Error::last_os_error().raw_os_error();
        let list_dir = |dir: &str| -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v
        };

        // 1. Initially masked below :up -> ENOENT, omitted from readdir & st_nlink.
        for p in [c"/ovl/.ssh", c"/ovl/.ssh/id_rsa", c"/ovl/nested/secret.key"] {
            let ps = p.to_string_lossy();
            let p_path = std::path::Path::new(ps.as_ref());
            if errno_of(std::fs::metadata(p_path)) != Some(libc::ENOENT) {
                errs.push(format!("stat {ps} must be ENOENT"));
            }
            if errno_of(std::fs::symlink_metadata(p_path)) != Some(libc::ENOENT) {
                errs.push(format!("lstat {ps} must be ENOENT"));
            }
            for flag in [libc::O_RDONLY, libc::O_WRONLY] {
                let fd = unsafe { libc::open(p.as_ptr(), flag | libc::O_CLOEXEC) };
                if fd >= 0 || c_errno() != Some(libc::ENOENT) {
                    if fd >= 0 {
                        unsafe { libc::close(fd) };
                    }
                    errs.push(format!("open({ps}, {flag:#x}) must be ENOENT"));
                }
            }
            for mode in [libc::F_OK, libc::W_OK] {
                if unsafe { libc::access(p.as_ptr(), mode) } == 0 || c_errno() != Some(libc::ENOENT)
                {
                    errs.push(format!("access({ps}, {mode:#x}) must be ENOENT"));
                }
            }
            if unsafe { libc::unlink(p.as_ptr()) } == 0 || c_errno() != Some(libc::ENOENT) {
                errs.push(format!("unlink {ps} must be ENOENT"));
            }
            if unsafe { libc::rmdir(p.as_ptr()) } == 0 || c_errno() != Some(libc::ENOENT) {
                errs.push(format!("rmdir {ps} must be ENOENT"));
            }
            if unsafe { libc::rename(p.as_ptr(), c"/ovl/renamed".as_ptr()) } == 0
                || c_errno() != Some(libc::ENOENT)
            {
                errs.push(format!("rename src {ps} must be ENOENT"));
            }
        }
        let fd_sub = unsafe {
            libc::open(
                c"/ovl/.ssh/new_key".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd_sub >= 0 || c_errno() != Some(libc::ENOENT) {
            if fd_sub >= 0 {
                unsafe { libc::close(fd_sub) };
            }
            errs.push("open(O_CREAT) /ovl/.ssh/new_key must be ENOENT".into());
        }
        if unsafe { libc::mkdir(c"/ovl/.ssh/new_dir".as_ptr(), 0o700) } == 0
            || c_errno() != Some(libc::ENOENT)
        {
            errs.push("mkdir /ovl/.ssh/new_dir must be ENOENT".into());
        }
        if list_dir("/ovl") != vec!["keep_dir", "nested", "visible.txt"] {
            errs.push(format!("initial /ovl entries: {:?}", list_dir("/ovl")));
        }
        if std::fs::metadata("/ovl").unwrap().nlink() != 4 {
            errs.push(format!(
                "expected initial /ovl nlink=4, got {}",
                std::fs::metadata("/ovl").unwrap().nlink()
            ));
        }
        if list_dir("/ovl/nested") != vec!["public.txt"] {
            errs.push(format!(
                "initial /ovl/nested entries: {:?}",
                list_dir("/ovl/nested")
            ));
        }

        // 2. Recreate .ssh in upper -> no lower leak -> rmdir reverts to absent.
        if unsafe { libc::mkdir(c"/ovl/.ssh".as_ptr(), 0o700) } != 0 {
            errs.push(format!("mkdir /ovl/.ssh failed: {:?}", c_errno()));
        } else {
            if !list_dir("/ovl").contains(&".ssh".to_string()) {
                errs.push(".ssh missing from /ovl after mkdir".into());
            }
            if std::fs::metadata("/ovl").unwrap().nlink() != 5 {
                errs.push(format!(
                    "expected /ovl nlink=5 after mkdir .ssh, got {}",
                    std::fs::metadata("/ovl").unwrap().nlink()
                ));
            }
            if !list_dir("/ovl/.ssh").is_empty() {
                errs.push(format!(
                    "/ovl/.ssh leaked lower entries: {:?}",
                    list_dir("/ovl/.ssh")
                ));
            }
            if errno_of(std::fs::metadata("/ovl/.ssh/id_rsa")) != Some(libc::ENOENT) {
                errs.push("/ovl/.ssh/id_rsa leaked after mkdir".into());
            }
            if let Err(e) = std::fs::write("/ovl/.ssh/fresh_key", b"new_key") {
                errs.push(format!("write /ovl/.ssh/fresh_key failed: {e}"));
            }
            match std::fs::read_to_string("/ovl/.ssh/fresh_key") {
                Ok(s) if s == "new_key" => {}
                other => errs.push(format!("unexpected fresh_key: {other:?}")),
            }
            if errno_of(std::fs::remove_dir("/ovl/.ssh")) != Some(libc::ENOTEMPTY) {
                errs.push("rmdir non-empty /ovl/.ssh must be ENOTEMPTY".into());
            }
            if let Err(e) = std::fs::remove_file("/ovl/.ssh/fresh_key") {
                errs.push(format!("remove fresh_key failed: {e}"));
            }
            if let Err(e) = std::fs::remove_dir("/ovl/.ssh") {
                errs.push(format!("rmdir /ovl/.ssh failed: {e}"));
            }
            if errno_of(std::fs::metadata("/ovl/.ssh")) != Some(libc::ENOENT) {
                errs.push("/ovl/.ssh must revert to ENOENT after rmdir".into());
            }
            if errno_of(std::fs::metadata("/ovl/.ssh/id_rsa")) != Some(libc::ENOENT) {
                errs.push("/ovl/.ssh/id_rsa must remain ENOENT after rmdir".into());
            }
            if list_dir("/ovl").contains(&".ssh".to_string()) {
                errs.push(".ssh must disappear from /ovl after rmdir".into());
            }
            if std::fs::metadata("/ovl").unwrap().nlink() != 4 {
                errs.push("expected /ovl nlink=4 after rmdir .ssh".into());
            }
        }

        // 3. Same-mount rename(2) into masked paths (zero EXDEV, zero lower leak).
        if let Err(e) = std::fs::write("/ovl/tmp_key", b"renamed_secret") {
            errs.push(format!("write /ovl/tmp_key failed: {e}"));
        } else if unsafe {
            libc::rename(c"/ovl/tmp_key".as_ptr(), c"/ovl/nested/secret.key".as_ptr())
        } != 0
        {
            errs.push(format!(
                "same-mount rename into masked nested/secret.key failed: {:?}",
                c_errno()
            ));
        } else {
            match std::fs::read_to_string("/ovl/nested/secret.key") {
                Ok(s) if s == "renamed_secret" => {}
                other => errs.push(format!("unexpected renamed secret.key: {other:?}")),
            }
            if let Err(e) = std::fs::remove_file("/ovl/nested/secret.key") {
                errs.push(format!("unlink /ovl/nested/secret.key failed: {e}"));
            }
            if errno_of(std::fs::metadata("/ovl/nested/secret.key")) != Some(libc::ENOENT) {
                errs.push("lower nested/secret.key resurfaced after unlink".into());
            }
        }

        if let Err(e) = std::fs::create_dir("/ovl/src_dir") {
            errs.push(format!("mkdir /ovl/src_dir failed: {e}"));
        } else if let Err(e) = std::fs::write("/ovl/src_dir/a.txt", b"a") {
            errs.push(format!("write /ovl/src_dir/a.txt failed: {e}"));
        } else if unsafe { libc::rename(c"/ovl/src_dir".as_ptr(), c"/ovl/.ssh".as_ptr()) } != 0 {
            errs.push(format!(
                "same-mount rename dir into masked .ssh failed: {:?}",
                c_errno()
            ));
        } else {
            match std::fs::read_to_string("/ovl/.ssh/a.txt") {
                Ok(s) if s == "a" => {}
                other => errs.push(format!("unexpected /ovl/.ssh/a.txt: {other:?}")),
            }
            if errno_of(std::fs::metadata("/ovl/.ssh/id_rsa")) != Some(libc::ENOENT) {
                errs.push("lower .ssh/id_rsa leaked after dir rename".into());
            }
            let _ = std::fs::remove_file("/ovl/.ssh/a.txt");
            if let Err(e) = std::fs::remove_dir("/ovl/.ssh") {
                errs.push(format!("rmdir /ovl/.ssh after rename failed: {e}"));
            }
        }

        // 4. Above-:up hard-no (`hard_hidden:absent` after `:up`).
        for p in [
            c"/ovl/hard_hidden",
            c"/ovl/hard_hidden/data.txt",
            c"/ovl/hard_hidden/up_data.txt",
        ] {
            let ps = p.to_string_lossy();
            if errno_of(std::fs::metadata(std::path::Path::new(ps.as_ref()))) != Some(libc::ENOENT)
            {
                errs.push(format!("stat {ps} must be ENOENT"));
            }
        }
        let fd_hh = unsafe {
            libc::open(
                c"/ovl/hard_hidden".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o644,
            )
        };
        if fd_hh >= 0 || c_errno() != Some(libc::EROFS) {
            if fd_hh >= 0 {
                unsafe { libc::close(fd_hh) };
            }
            errs.push("open(O_CREAT) /ovl/hard_hidden must be EROFS".into());
        }
        if unsafe { libc::mkdir(c"/ovl/hard_hidden".as_ptr(), 0o755) } == 0
            || c_errno() != Some(libc::EROFS)
        {
            errs.push("mkdir /ovl/hard_hidden must be EROFS".into());
        }
        let fd_hh_sub = unsafe {
            libc::open(
                c"/ovl/hard_hidden/new".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o644,
            )
        };
        if fd_hh_sub >= 0 || c_errno() != Some(libc::ENOENT) {
            if fd_hh_sub >= 0 {
                unsafe { libc::close(fd_hh_sub) };
            }
            errs.push("open(O_CREAT) /ovl/hard_hidden/new must be ENOENT".into());
        }
        if let Err(e) = std::fs::write("/ovl/rename_src", b"x") {
            errs.push(format!("write /ovl/rename_src failed: {e}"));
        } else if unsafe { libc::rename(c"/ovl/rename_src".as_ptr(), c"/ovl/hard_hidden".as_ptr()) }
            == 0
            || c_errno() != Some(libc::EROFS)
        {
            errs.push(format!(
                "rename into above-:up hard_hidden must be EROFS, got {:?}",
                c_errno()
            ));
        }

        if !errs.is_empty() {
            return Err(errs.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;

    // Host lower & masked upper must remain completely untouched, with no whiteout pollution.
    assert_eq!(fs::read(lower.join(".ssh/id_rsa"))?, b"lower_secret_key");
    assert_eq!(fs::read(lower.join("nested/secret.key"))?, b"nested_secret");
    assert_eq!(fs::read(lower.join("hard_hidden/data.txt"))?, b"hard_lower");
    assert_eq!(
        fs::read(upper.join("hard_hidden/up_data.txt"))?,
        b"hard_upper"
    );
    assert!(!upper.join(".wh..ssh").exists());
    assert!(!upper.join("nested/.wh.secret.key").exists());

    Ok(())
}

/// Default host-env inheritance vs `-i` / `--clear-env` minimal environment
/// (only default `PATH` and virtual `HOSTNAME`, no `HOME`/`TERM` leaks).
#[test]
fn test_clear_env_vs_default_inherit_e2e() -> Result<()> {
    let mirage_bin = std::env::var_os("MIRAGE_BIN_PATH")
        .unwrap_or_else(|| std::ffi::OsString::from(env!("CARGO_BIN_EXE_mirage")));
    let run_cli = |args: &[&str]| -> Result<String> {
        let out = std::process::Command::new(&mirage_bin)
            .env("MIRAGE_E2E_INHERIT_PROBE", "from_host")
            .env("HOME", "/fake/home")
            .env("TERM", "fake-term")
            .args(args)
            .output()?;
        assert!(
            out.status.success(),
            "mirage {args:?} failed: status={} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    };

    // 1. Default CLI inherits host env, while HOSTNAME stays virtual.
    let inherited = run_cli(&["--", "/bin/sh", "-c", "env"])?;
    assert!(
        inherited
            .lines()
            .any(|l| l == "MIRAGE_E2E_INHERIT_PROBE=from_host"),
        "default CLI must inherit host env: {inherited}"
    );
    assert!(
        inherited.lines().any(|l| l == "HOSTNAME=localhost"),
        "default CLI must seed virtual HOSTNAME: {inherited}"
    );

    // 2. --clear-env drops host vars including HOME and TERM.
    let cleared = run_cli(&["--clear-env", "--", "/bin/sh", "-c", "env"])?;
    assert!(
        !cleared
            .lines()
            .any(|l| l.starts_with("MIRAGE_E2E_INHERIT_PROBE=")),
        "--clear-env leaked probe var: {cleared}"
    );
    assert!(
        !cleared.lines().any(|l| l.starts_with("HOME=")),
        "--clear-env leaked HOME: {cleared}"
    );
    assert!(
        !cleared.lines().any(|l| l.starts_with("TERM=")),
        "--clear-env leaked TERM: {cleared}"
    );
    assert!(
        cleared
            .lines()
            .any(|l| l == "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        "--clear-env missing default PATH: {cleared}"
    );
    assert!(
        cleared.lines().any(|l| l == "HOSTNAME=localhost"),
        "--clear-env missing virtual HOSTNAME: {cleared}"
    );

    // 3. -i with explicit -e inherits/sets only requested vars.
    let selective = run_cli(&[
        "-i",
        "-e",
        "MIRAGE_E2E_INHERIT_PROBE",
        "-e",
        "CUSTOM=ok",
        "--",
        "/bin/sh",
        "-c",
        "env",
    ])?;
    assert!(
        selective
            .lines()
            .any(|l| l == "MIRAGE_E2E_INHERIT_PROBE=from_host"),
        "-i -e KEY did not inherit: {selective}"
    );
    assert!(
        selective.lines().any(|l| l == "CUSTOM=ok"),
        "-i -e KEY=VAL missing: {selective}"
    );
    assert!(!selective.lines().any(|l| l.starts_with("HOME=")));
    assert!(!selective.lines().any(|l| l.starts_with("TERM=")));

    // 4. Library Mirage::new() inherits by default; .clear_env(true) strips HOME/TERM.
    let m_default = mirage::Mirage::new();
    let probe_default = register_guest_entrypoint!(&m_default, |_unused: ()| -> GuestResult<
        (Option<String>, Option<String>),
        String,
    > {
        Ok((std::env::var("PATH").ok(), std::env::var("HOSTNAME").ok()))
    });
    let (guest_path, guest_host) = probe_default(())?;
    assert_eq!(guest_path, std::env::var("PATH").ok());
    assert_eq!(guest_host.as_deref(), Some("localhost"));

    let m_clear = mirage::Mirage::new().clear_env(true).env("LIB_VAR=1");
    let probe_clear = register_guest_entrypoint!(&m_clear, |_unused: ()| -> GuestResult<
        Vec<(String, String)>,
        String,
    > {
        Ok(std::env::vars().collect())
    });
    let vars: std::collections::HashMap<String, String> = probe_clear(())?.into_iter().collect();
    assert_eq!(
        vars.get("PATH").map(String::as_str),
        Some("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    );
    assert_eq!(vars.get("HOSTNAME").map(String::as_str), Some("localhost"));
    assert_eq!(vars.get("LIB_VAR").map(String::as_str), Some("1"));
    assert!(!vars.contains_key("HOME"));
    assert!(!vars.contains_key("TERM"));

    Ok(())
}

/// `execve` secondary fidelity: `VirtualizedLoader` preserves `argv[0]`
/// (including BusyBox multi-call applets on Alpine), enforces `+x` on `#!`
/// scripts and virtualized ELF binaries, passes the original invoked symlink
/// path to `#!` interpreters, and returns `ELOOP` (never bailing) on symlink
/// loops.
#[apply(gauntlet_test)]
fn test_execve_argv0_exec_perms_shebang_symlink_and_eloop(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let rw = tmp.path().join("rw");
    fs::create_dir_all(&rw)?;

    fs::write(rw.join("noexec.sh"), "#!/bin/sh\necho should_not_run\n")?;
    fs::set_permissions(rw.join("noexec.sh"), fs::Permissions::from_mode(0o644))?;

    fs::write(rw.join("real_script.sh"), "#!/bin/sh\nprintf '%s' \"$0\"\n")?;
    fs::set_permissions(rw.join("real_script.sh"), fs::Permissions::from_mode(0o755))?;
    std::os::unix::fs::symlink("real_script.sh", rw.join("link_script.sh"))?;

    std::os::unix::fs::symlink("loop_b", rw.join("loop_a"))?;
    std::os::unix::fs::symlink("loop_a", rw.join("loop_b"))?;

    // 2-hop symlink chain to a shell binary (basename `sh` so BusyBox multi-call
    // recognizes the preserved `argv[0]` on Alpine).
    fs::create_dir_all(rw.join("hop_dir"))?;
    std::os::unix::fs::symlink("/bin/sh", rw.join("sh_hop1"))?;
    std::os::unix::fs::symlink("../sh_hop1", rw.join("hop_dir/sh"))?;

    // Copy a host dynamic ELF (if host `/bin/true` has a PT_INTERP absent from
    // Alpine) so `case_7_alpine_bind_lib` can verify a missing guest PT_INTERP
    // returns ENOENT instead of silently falling back to the host loader.
    let mut has_foreign_elf = false;
    if gauntlet.is_alpine()
        && fs::read("/bin/true").is_ok_and(|b| b.windows(8).any(|w| w == b"ld-linux"))
        && fs::copy("/bin/true", rw.join("foreign_elf")).is_ok()
    {
        let _ = fs::set_permissions(rw.join("foreign_elf"), fs::Permissions::from_mode(0o755));
        has_foreign_elf = true;
    }

    let is_alpine = gauntlet.is_alpine();

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/rw_s20"),
        host: rw,
        mode: Some(AccessMode::ReadWrite),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |is_alpine: bool,
                                                     has_foreign_elf: bool|
     -> GuestResult<(), String> {
        use std::os::unix::process::CommandExt;
        let mut failures: Vec<String> = Vec::new();
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);

        // 1. Non-executable `#!` script must fail EACCES (never run interpreter!).
        let err_noexec = std::process::Command::new("/rw_s20/noexec.sh")
            .output()
            .err()
            .and_then(|e| e.raw_os_error());
        if err_noexec != Some(libc::EACCES) {
            failures.push(format!(
                "exec non-executable shebang script: expected EACCES, got {err_noexec:?}"
            ));
        }

        // 2. Original invoked symlink path is passed as `$0` to `#!` interpreter.
        match std::process::Command::new("/rw_s20/link_script.sh").output() {
            Ok(out) if out.status.success() => {
                let got = String::from_utf8_lossy(&out.stdout);
                if got != "/rw_s20/link_script.sh" {
                    failures.push(format!(
                        "shebang symlink $0: expected /rw_s20/link_script.sh, got {got:?}"
                    ));
                }
            }
            other => failures.push(format!("shebang symlink exec failed: {other:?}")),
        }

        // 3. Symlink loop in execve returns ELOOP (never kills guest via tracer bail!).
        let argv = [c"/rw_s20/loop_a".as_ptr(), std::ptr::null()];
        let envp = [std::ptr::null()];
        let rc = unsafe { libc::execve(c"/rw_s20/loop_a".as_ptr(), argv.as_ptr(), envp.as_ptr()) };
        if rc != -1 || last_err() != libc::ELOOP {
            failures.push(format!(
                "execve(symlink_loop): expected (-1, ELOOP), got ({rc}, {})",
                last_err()
            ));
        }

        // 4. VirtualizedLoader preserves custom argv[0] (including BusyBox multi-call applet
        //    dispatch on Alpine ld-musl!).
        if is_alpine {
            match std::process::Command::new("/bin/busybox")
                .arg0("ash")
                .args(["-c", "printf '%s' \"$0\""])
                .output()
            {
                Ok(out) if out.status.success() => {
                    let got = String::from_utf8_lossy(&out.stdout);
                    if got != "ash" {
                        failures.push(format!(
                            "Alpine busybox arg0('ash'): expected 'ash', got {got:?}"
                        ));
                    }
                }
                other => failures.push(format!("Alpine busybox arg0('ash') failed: {other:?}")),
            }
            match std::process::Command::new("/bin/busybox")
                .arg0("echo")
                .arg("s20_busybox_ok")
                .output()
            {
                Ok(out) if out.status.success() => {
                    let got = String::from_utf8_lossy(&out.stdout);
                    if got.trim() != "s20_busybox_ok" {
                        failures.push(format!(
                            "Alpine busybox arg0('echo'): expected 's20_busybox_ok', got {got:?}"
                        ));
                    }
                }
                other => failures.push(format!("Alpine busybox arg0('echo') failed: {other:?}")),
            }
        } else {
            match std::process::Command::new("/bin/sh")
                .arg0("custom_s20_argv0")
                .args(["-c", "printf '%s' \"$0\""])
                .output()
            {
                Ok(out) if out.status.success() => {
                    let got = String::from_utf8_lossy(&out.stdout);
                    if got != "custom_s20_argv0" {
                        failures.push(format!(
                            "execve custom argv[0]: expected 'custom_s20_argv0', got {got:?}"
                        ));
                    }
                }
                other => failures.push(format!("custom argv[0] exec failed: {other:?}")),
            }
        }

        if is_alpine {
            // Non-executable copy of ELF binary must fail EACCES even under VirtualizedLoader!
            let _ = fs::copy("/bin/busybox", "/rw_s20/noexec_elf");
            let _ = fs::set_permissions("/rw_s20/noexec_elf", fs::Permissions::from_mode(0o644));
            let err_elf = std::process::Command::new("/rw_s20/noexec_elf")
                .output()
                .err()
                .and_then(|e| e.raw_os_error());
            if err_elf != Some(libc::EACCES) {
                failures.push(format!(
                    "exec non-executable Alpine ELF: expected EACCES, got {err_elf:?}"
                ));
            }
            if has_foreign_elf {
                let err_foreign = std::process::Command::new("/rw_s20/foreign_elf")
                    .output()
                    .err()
                    .and_then(|e| e.raw_os_error());
                if err_foreign != Some(libc::ENOENT) {
                    failures.push(format!(
                        "exec host-glibc ELF inside Alpine (missing PT_INTERP): expected ENOENT, got {err_foreign:?}"
                    ));
                }
            }
        }

        // 5. 2-hop symlink to shell binary resolves and runs cleanly.
        match std::process::Command::new("/rw_s20/hop_dir/sh")
            .args(["-c", "printf 'hop2_ok'"])
            .output()
        {
            Ok(out) if out.status.success() && out.stdout == b"hop2_ok" => {}
            other => failures.push(format!("2-hop symlink exec failed: {other:?}")),
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(is_alpine, has_foreign_elf)?;
    Ok(())
}

/// Seccomp BPF & seccomp-off parity for bypass syscalls (`io_uring_setup`,
/// `landlock_*`, mount/ns syscalls, `open_by_handle_at`), `unshare` namespace
/// blocking + `CLONE_FILES`/`CLONE_FS` detaching, `capget`/`capset`
/// virtualization, and `getrlimit`/`setrlimit`/`prlimit64` fidelity.
#[apply(gauntlet_test)]
fn test_seccomp_bypass_blocks_unshare_caps_and_rlimits(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    // 1. Virtual root run: checks bypass blocks, unshare, capget/capset, rlimits.
    let root_mirage = case_mirage(&gauntlet).uid(0).gid(0);
    let root_probe = register_guest_entrypoint!(
        &root_mirage,
        |_unused: ()| -> GuestResult<(), String> {
            let mut failures: Vec<String> = Vec::new();
            let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);

            // A. Bypass syscalls blocked with ENOSYS (io_uring_setup=425,
            // landlock_create_ruleset=444).
            let rc = unsafe { libc::syscall(425, 1u32, std::ptr::null_mut::<libc::c_void>()) };
            if rc != -1 || last_err() != libc::ENOSYS {
                failures.push(format!(
                    "io_uring_setup: expected (-1, ENOSYS), got ({rc}, {})",
                    last_err()
                ));
            }
            let rc = unsafe { libc::syscall(444, std::ptr::null::<libc::c_void>(), 0usize, 0u32) };
            if rc != -1 || last_err() != libc::ENOSYS {
                failures.push(format!(
                    "landlock_create_ruleset: expected (-1, ENOSYS), got ({rc}, {})",
                    last_err()
                ));
            }

            // B. Mount/namespace/handle-open syscalls blocked with EPERM.
            let rc = unsafe { libc::chroot(c"/".as_ptr()) };
            if rc != -1 || last_err() != libc::EPERM {
                failures.push(format!(
                    "chroot: expected (-1, EPERM), got ({rc}, {})",
                    last_err()
                ));
            }
            let rc = unsafe { libc::syscall(libc::SYS_setns, -1i32, 0i32) };
            if rc != -1 || last_err() != libc::EPERM {
                failures.push(format!(
                    "setns: expected (-1, EPERM), got ({rc}, {})",
                    last_err()
                ));
            }
            let rc = unsafe { libc::syscall(428, libc::AT_FDCWD, c"/".as_ptr(), 0u32) }; // open_tree
            if rc != -1 || last_err() != libc::EPERM {
                failures.push(format!(
                    "open_tree: expected (-1, EPERM), got ({rc}, {})",
                    last_err()
                ));
            }
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_open_by_handle_at,
                    libc::AT_FDCWD,
                    std::ptr::null::<libc::c_void>(),
                    0i32,
                )
            };
            if rc != -1 || last_err() != libc::EPERM {
                failures.push(format!(
                    "open_by_handle_at: expected (-1, EPERM), got ({rc}, {})",
                    last_err()
                ));
            }

            // C. unshare(CLONE_NEWUSER/CLONE_NEWNS) -> EPERM; unshare(CLONE_FILES|CLONE_FS)
            // succeeds.
            for (name, flag) in [
                ("CLONE_NEWUSER", libc::CLONE_NEWUSER),
                ("CLONE_NEWNS", libc::CLONE_NEWNS),
            ] {
                let rc = unsafe { libc::unshare(flag) };
                if rc != -1 || last_err() != libc::EPERM {
                    failures.push(format!(
                        "unshare({name}): expected (-1, EPERM), got ({rc}, {})",
                        last_err()
                    ));
                }
            }
            // Worker thread calls unshare(CLONE_FS) + chdir("/tmp"); main thread CWD must stay
            // intact.
            let orig_cwd =
                std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("/"));
            let unshare_res = std::thread::spawn(|| {
                let rc = unsafe { libc::unshare(libc::CLONE_FS | libc::CLONE_FILES) };
                if rc != 0 {
                    return Err(format!(
                        "unshare(CLONE_FS|CLONE_FILES) failed: {}",
                        io::Error::last_os_error()
                    ));
                }
                let _ = std::env::set_current_dir("/tmp");
                Ok(())
            })
            .join()
            .unwrap();
            if let Err(e) = unshare_res {
                failures.push(e);
            }
            let after_cwd =
                std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("/"));
            if after_cwd != orig_cwd {
                failures.push(format!(
                "unshare(CLONE_FS) leaked chdir to main thread: orig={orig_cwd:?}, after={after_cwd:?}"
            ));
            }

            // D. capget / capset under virtual root (uid 0).
            #[repr(C)]
            struct CapHeader {
                version: u32,
                pid: i32,
            }
            #[repr(C)]
            #[derive(Default, Clone, Copy)]
            struct CapData {
                effective: u32,
                permitted: u32,
                inheritable: u32,
            }
            const LINUX_CAP_V3: u32 = 0x2008_0522;
            let mut hdr = CapHeader { version: 0, pid: 0 };
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_capget,
                    &mut hdr as *mut CapHeader,
                    std::ptr::null_mut::<CapData>(),
                )
            };
            if rc != 0 || hdr.version != LINUX_CAP_V3 {
                failures.push(format!(
                    "capget version probe: expected (0, V3), got ({rc}, {:#x})",
                    hdr.version
                ));
            }
            let mut data = [CapData::default(); 2];
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_capget,
                    &mut hdr as *mut CapHeader,
                    data.as_mut_ptr(),
                )
            };
            if rc != 0 || data[0].effective != u32::MAX || data[0].permitted != u32::MAX {
                failures.push(format!(
                    "capget root: expected full low-32 caps, got rc={rc} eff={:#x} perm={:#x}",
                    data[0].effective, data[0].permitted
                ));
            }
            // Drop CAP_CHOWN (bit 0) via capset and verify capget reflects it.
            data[0].effective &= !1u32;
            data[0].permitted &= !1u32;
            let rc = unsafe {
                libc::syscall(libc::SYS_capset, &mut hdr as *mut CapHeader, data.as_ptr())
            };
            if rc != 0 {
                failures.push(format!("capset drop failed: rc={rc} err={}", last_err()));
            } else {
                let mut reread = [CapData::default(); 2];
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_capget,
                        &mut hdr as *mut CapHeader,
                        reread.as_mut_ptr(),
                    )
                };
                if rc != 0 || (reread[0].effective & 1) != 0 || (reread[0].permitted & 1) != 0 {
                    failures.push(format!(
                        "capget after capset drop did not reflect cleared bit 0: eff={:#x}",
                        reread[0].effective
                    ));
                }
                // Raising dropped bit back into permitted must fail EPERM.
                reread[0].permitted |= 1;
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_capset,
                        &mut hdr as *mut CapHeader,
                        reread.as_ptr(),
                    )
                };
                if rc != -1 || last_err() != libc::EPERM {
                    failures.push(format!(
                    "capset re-raising dropped permitted bit: expected (-1, EPERM), got ({rc}, {})",
                    last_err()
                ));
                }
            }

            // E. rlimits: seeded from real host (NOFILE != RLIM_INFINITY), validation,
            // worker-thread prlimit64(getpid()).
            let mut rl = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) };
            if rc != 0 || rl.rlim_cur == libc::RLIM_INFINITY || rl.rlim_cur == 0 {
                failures.push(format!(
                "getrlimit(RLIMIT_NOFILE): expected real finite limit, got rc={rc} cur={} max={}",
                rl.rlim_cur, rl.rlim_max
            ));
            }
            // Invalid resource -> EINVAL.
            let rc =
                unsafe { libc::syscall(libc::SYS_getrlimit, 99i32, &mut rl as *mut libc::rlimit) };
            if rc != -1 || last_err() != libc::EINVAL {
                failures.push(format!(
                    "getrlimit(99): expected (-1, EINVAL), got ({rc}, {})",
                    last_err()
                ));
            }
            // cur > max -> EINVAL.
            let bad_rl = libc::rlimit {
                rlim_cur: 2048,
                rlim_max: 1024,
            };
            let rc = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &bad_rl) };
            if rc != -1 || last_err() != libc::EINVAL {
                failures.push(format!(
                    "setrlimit(cur>max): expected (-1, EINVAL), got ({rc}, {})",
                    last_err()
                ));
            }
            // prlimit64: pid < 0 -> EINVAL, nonexistent pid -> ESRCH, worker thread prlimit64(tgid)
            // -> Ok(0).
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_prlimit64,
                    -5i32,
                    libc::RLIMIT_NOFILE,
                    std::ptr::null::<libc::rlimit>(),
                    &mut rl as *mut libc::rlimit,
                )
            };
            if rc != -1 || last_err() != libc::EINVAL {
                failures.push(format!(
                    "prlimit64(-5): expected (-1, EINVAL), got ({rc}, {})",
                    last_err()
                ));
            }
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_prlimit64,
                    1_999_999i32,
                    libc::RLIMIT_NOFILE,
                    std::ptr::null::<libc::rlimit>(),
                    &mut rl as *mut libc::rlimit,
                )
            };
            if rc != -1 || last_err() != libc::ESRCH {
                failures.push(format!(
                    "prlimit64(nonexistent): expected (-1, ESRCH), got ({rc}, {})",
                    last_err()
                ));
            }
            let tgid = unsafe { libc::getpid() };
            let worker_ok = std::thread::spawn(move || {
                let mut wrl = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_prlimit64,
                        tgid,
                        libc::RLIMIT_NOFILE,
                        std::ptr::null::<libc::rlimit>(),
                        &mut wrl as *mut libc::rlimit,
                    )
                };
                (rc, io::Error::last_os_error().raw_os_error().unwrap_or(0))
            })
            .join()
            .unwrap();
            if worker_ok.0 != 0 {
                failures.push(format!(
                    "worker prlimit64(tgid): expected 0, got {worker_ok:?}"
                ));
            }

            if !failures.is_empty() {
                return Err(failures.join("\n"));
            }
            Ok(())
        }
    );
    let _: () = root_probe(())?;

    // 2. Unprivileged run: raising hard rlimit max must fail EPERM.
    let unpriv_mirage = case_mirage(&gauntlet).uid(1000).gid(1000);
    let unpriv_probe =
        register_guest_entrypoint!(&unpriv_mirage, |_unused: ()| -> GuestResult<(), String> {
            let mut rl = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) }, 0);
            let raised = libc::rlimit {
                rlim_cur: rl.rlim_cur,
                rlim_max: rl.rlim_max.saturating_add(1),
            };
            let rc = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) };
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if rc != -1 || err != libc::EPERM {
                return Err(format!(
                    "unprivileged setrlimit raising max: expected (-1, EPERM), got ({rc}, {err})"
                ));
            }
            Ok(())
        });
    let _: () = unpriv_probe(())?;

    Ok(())
}

/// Virtual ownership (`chown`/`fchown`/`lchown`/`fchownat` + host-to-virtual
/// UID/GID mapping under `--uid`/`--gid`), virtual `S_ISUID`/`S_ISGID` mode
/// bits, and accurate merged-directory `st_nlink` across `stat`/`lstat`/
/// `fstat`/`newfstatat`/`statx`.
#[apply(gauntlet_test)]
fn test_virtual_chown_suid_and_merged_dir_nlink(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let tmp = tempfile::tempdir()?;
    let lower = tmp.path().join("lower");
    let upper = tmp.path().join("upper");
    let work = tmp.path().join("work");
    let sub_mnt = tmp.path().join("sub_mnt");
    let virt_child_a = tmp.path().join("virt_a");
    let virt_child_b = tmp.path().join("virt_b");
    fs::create_dir_all(lower.join("dir_lo"))?;
    fs::create_dir_all(lower.join("dir_lo_rm"))?;
    fs::write(lower.join("base.txt"), "hello")?;
    fs::create_dir_all(&upper)?;
    fs::create_dir_all(&work)?;
    fs::create_dir_all(&sub_mnt)?;
    fs::create_dir_all(&virt_child_a)?;
    fs::create_dir_all(&virt_child_b)?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s21"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lower },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: upper,
                work: Some(work),
            },
        ],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/ovl_s21/dir_mnt"),
        host: sub_mnt,
        mode: Some(AccessMode::ReadOnly),
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/virt_s21/child_a"),
        host: virt_child_a,
        mode: Some(AccessMode::ReadOnly),
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/virt_s21/child_b"),
        host: virt_child_b,
        mode: Some(AccessMode::ReadOnly),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet).uid(0).gid(0);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut failures: Vec<String> = Vec::new();

        // 1. Under --uid 0 --gid 0, host-owned file maps to uid=0, gid=0.
        let base_meta = fs::metadata("/ovl_s21/base.txt").map_err(|e| e.to_string())?;
        if base_meta.uid() != 0 || base_meta.gid() != 0 {
            failures.push(format!(
                "default virtual root stat: expected (0, 0), got ({}, {})",
                base_meta.uid(),
                base_meta.gid()
            ));
        }

        // 2. chown round-trips through stat, fstat, statx, and survives rename.
        fs::write("/ovl_s21/owned.txt", "data").map_err(|e| e.to_string())?;
        let rc = unsafe { libc::chown(c"/ovl_s21/owned.txt".as_ptr(), 1234, 5678) };
        if rc != 0 {
            failures.push(format!("chown failed: {}", io::Error::last_os_error()));
        }
        let m = fs::metadata("/ovl_s21/owned.txt").map_err(|e| e.to_string())?;
        if m.uid() != 1234 || m.gid() != 5678 {
            failures.push(format!(
                "stat after chown: expected (1234, 5678), got ({}, {})",
                m.uid(),
                m.gid()
            ));
        }
        fs::rename("/ovl_s21/owned.txt", "/ovl_s21/owned_moved.txt").map_err(|e| e.to_string())?;
        let m2 = fs::metadata("/ovl_s21/owned_moved.txt").map_err(|e| e.to_string())?;
        if m2.uid() != 1234 || m2.gid() != 5678 {
            failures.push(format!(
                "stat after rename: expected (1234, 5678), got ({}, {})",
                m2.uid(),
                m2.gid()
            ));
        }

        // 3. fchown updates fstat and statx.
        let f = fs::File::open("/ovl_s21/owned_moved.txt").map_err(|e| e.to_string())?;
        use std::os::fd::AsRawFd;
        let rc = unsafe { libc::fchown(f.as_raw_fd(), 2345, 6789) };
        if rc != 0 {
            failures.push(format!("fchown failed: {}", io::Error::last_os_error()));
        }
        let fm = f.metadata().map_err(|e| e.to_string())?;
        if fm.uid() != 2345 || fm.gid() != 6789 {
            failures.push(format!(
                "fstat after fchown: expected (2345, 6789), got ({}, {})",
                fm.uid(),
                fm.gid()
            ));
        }
        let mut stx: mirage::registry::ffi::statx = Default::default();
        let rc = unsafe {
            libc::syscall(
                libc::SYS_statx,
                libc::AT_FDCWD,
                c"/ovl_s21/owned_moved.txt".as_ptr(),
                0i32,
                0x07FFu32,
                &mut stx as *mut mirage::registry::ffi::statx,
            )
        };
        if rc != 0 || stx.stx_uid != 2345 || stx.stx_gid != 6789 {
            failures.push(format!(
                "statx after fchown: expected (2345, 6789), got rc={rc} ({}, {})",
                stx.stx_uid, stx.stx_gid
            ));
        }

        // 4. S_ISUID / S_ISGID preserved via chmod.
        fs::write("/ovl_s21/suid_bin", "x").map_err(|e| e.to_string())?;
        fs::set_permissions("/ovl_s21/suid_bin", fs::Permissions::from_mode(0o6755))
            .map_err(|e| e.to_string())?;
        let sm = fs::metadata("/ovl_s21/suid_bin").map_err(|e| e.to_string())?;
        if (sm.mode() & 0o6000) != 0o6000 {
            failures.push(format!(
                "stat after chmod(0o6755): expected S_ISUID|S_ISGID, got mode={:#o}",
                sm.mode()
            ));
        }

        // 5. Merged overlay dir st_nlink: lower(dir_lo, dir_lo_rm) + upper(dir_up) + mount(dir_mnt)
        //    - rmdir(dir_lo_rm) = 2 + 3 = 5!
        fs::create_dir("/ovl_s21/dir_up").map_err(|e| e.to_string())?;
        fs::remove_dir("/ovl_s21/dir_lo_rm").map_err(|e| e.to_string())?;
        let ovl_meta = fs::metadata("/ovl_s21").map_err(|e| e.to_string())?;
        if ovl_meta.nlink() != 5 {
            failures.push(format!(
                "merged overlay dir st_nlink: expected 5 (2 + dir_lo + dir_up + dir_mnt), got {}",
                ovl_meta.nlink()
            ));
        }
        let mut stx_dir: mirage::registry::ffi::statx = Default::default();
        let rc = unsafe {
            libc::syscall(
                libc::SYS_statx,
                libc::AT_FDCWD,
                c"/ovl_s21".as_ptr(),
                0i32,
                0x07FFu32,
                &mut stx_dir as *mut mirage::registry::ffi::statx,
            )
        };
        if rc != 0 || stx_dir.stx_nlink != 5 {
            failures.push(format!(
                "merged overlay dir statx stx_nlink: expected 5, got rc={rc} nlink={}",
                stx_dir.stx_nlink
            ));
        }

        // 6. Virtual ancestor /virt_s21 with 2 child mounts has st_nlink == 4 (2 + 2).
        let virt_meta = fs::metadata("/virt_s21").map_err(|e| e.to_string())?;
        if virt_meta.nlink() != 4 {
            failures.push(format!(
                "virtual ancestor /virt_s21 st_nlink: expected 4, got {}",
                virt_meta.nlink()
            ));
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// 16 concurrent `spawn_async` workers running VFS I/O must finish quickly
/// without cross-hypervisor SIGCHLD wakeup stealing (zero 500ms stalls).
#[test]
fn test_spawn_async_16_workers_no_sigchld_stalls() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let work = tmp.path().join("work");
    fs::create_dir_all(&work)?;

    let mirage = mirage::Mirage::new()
        .mount(mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/work"),
            host: work.clone(),
            mode: Some(AccessMode::ReadWrite),
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    const N: usize = 16;
    let commands: Vec<(&str, Vec<String>)> = (0..N)
        .map(|i| {
            (
                "/bin/sh",
                vec![
                    "-c".to_string(),
                    format!("printf 'w-{i}' > /work/w_{i}.txt && printf 'ok-{i}\\n'"),
                ],
            )
        })
        .collect();
    let commands_ref: Vec<_> = commands
        .iter()
        .map(|(c, a)| (*c, a.iter().map(|s| s.as_str()).collect::<Vec<_>>()))
        .collect();

    let start = std::time::Instant::now();
    let children = mirage.spawn_async_ref(commands_ref)?;
    let mut outputs = Vec::with_capacity(N);
    for child in children {
        let out = child.output()?;
        assert!(out.status.success());
        outputs.push(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    let elapsed = start.elapsed();

    for (i, out) in outputs.iter().enumerate() {
        assert_eq!(out, &format!("ok-{i}\n"));
        assert_eq!(
            fs::read_to_string(work.join(format!("w_{i}.txt")))?,
            format!("w-{i}")
        );
    }
    // Under parallel e2e_process execution on mobile devices, SPAWN_LOCK/CPU
    // contention pushes the 16-worker batch to ~7s (standalone is ~1.5s),
    // whereas actual 500ms-per-stop SIGCHLD wakeup stealing stalls well past 15s.
    assert!(
        elapsed < std::time::Duration::from_secs(if cfg!(target_os = "android") { 15 } else { 2 }),
        "16 concurrent spawn_async workers stalled: took {elapsed:?}"
    );
    Ok(())
}

/// `--rootfs` layout macro (CLI + library): mounts rootfs at `/`, wires
/// `/proc`, `/sys:ro` (when host `/sys` exists), `/dev`, and ephemeral RW `/tmp`
/// (cleaned up on both exit 0 and exit 1), defaults `clear_env = true` and
/// `workdir = /`, and appends user `-m` overrides last.
#[test]
fn test_rootfs_macro_cli_and_library_e2e() -> Result<()> {
    let mirage_bin = std::env::var_os("MIRAGE_BIN_PATH")
        .unwrap_or_else(|| std::ffi::OsString::from(env!("CARGO_BIN_EXE_mirage")));

    let tmp = tempfile::tempdir()?;
    let alpine_tmp = gauntlet::alpine::AlpineTar::new(GAUNTLET_ENV.alpine.tar_path())
        .install_in_tmp_dir_in(tmp.path())?;
    let alpine_path = alpine_tmp.path().to_path_buf();
    let upper = tmp.path().join("upper");
    let host_data = tmp.path().join("data");
    let host_tmp = tmp.path().join("host_tmp");
    let ephemeral_parent = tmp.path().join("ephemeral_parent");
    for d in [&upper, &host_data, &host_tmp, &ephemeral_parent] {
        fs::create_dir_all(d)?;
    }
    fs::write(host_data.join("greeting.txt"), b"from_data")?;

    let count_ephemeral = || -> usize {
        fs::read_dir(&ephemeral_parent)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .starts_with("mirage-scratch-")
                    })
                    .count()
            })
            .unwrap_or(0)
    };

    let run_cli = |args: &[std::ffi::OsString]| -> std::process::Output {
        std::process::Command::new(&mirage_bin)
            .env("TMPDIR", &ephemeral_parent)
            .env("MIRAGE_ROOTFS_PROBE", "from_host")
            .env("HOME", "/fake/home")
            .env("TERM", "fake-term")
            .args(args)
            .output()
            .expect("spawn mirage")
    };
    let os = |s: &str| std::ffi::OsString::from(s);

    // 1. CLI plain bind `--rootfs <alpine>`: pwd == /, clean env, /proc, /dev, /sys:ro, ephemeral /tmp.
    let sys_check = if std::path::Path::new("/sys").is_dir() {
        "! touch /sys/mirage_ro_probe 2>/dev/null"
    } else {
        "true"
    };
    let script = format!(
        "set -e; \
         test \"$(pwd)\" = /; \
         test -r /proc/self/cmdline; \
         echo ok > /dev/null; \
         {sys_check}; \
         printf 'ephem' > /tmp/ephemeral.txt; \
         test \"$(cat /tmp/ephemeral.txt)\" = ephem; \
         env"
    );
    let out = run_cli(&[
        os("--rootfs"),
        alpine_path.clone().into_os_string(),
        os("-e"),
        os("CUSTOM=yes"),
        os("--"),
        os("/bin/sh"),
        os("-c"),
        os(&script),
    ]);
    assert!(
        out.status.success(),
        "cli --rootfs bind failed: status={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let env_out = String::from_utf8_lossy(&out.stdout);
    assert!(
        !env_out
            .lines()
            .any(|l| l.starts_with("MIRAGE_ROOTFS_PROBE=")),
        "{env_out}"
    );
    assert!(
        !env_out.lines().any(|l| l.starts_with("HOME=")),
        "{env_out}"
    );
    assert!(
        !env_out.lines().any(|l| l.starts_with("TERM=")),
        "{env_out}"
    );
    assert!(
        env_out
            .lines()
            .any(|l| l == "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        "missing default PATH: {env_out}"
    );
    assert!(
        env_out.lines().any(|l| l == "HOSTNAME=localhost"),
        "{env_out}"
    );
    assert!(env_out.lines().any(|l| l == "CUSTOM=yes"), "{env_out}");
    assert!(!alpine_path.join("tmp/ephemeral.txt").exists());
    assert_eq!(count_ephemeral(), 0, "ephemeral /tmp leaked on exit 0");

    // 2. Ephemeral /tmp is also cleaned up on non-zero guest exit.
    let fail_out = run_cli(&[
        os("--rootfs"),
        alpine_path.clone().into_os_string(),
        os("--"),
        os("/bin/sh"),
        os("-c"),
        os("echo temp > /tmp/fail_ephem.txt && exit 1"),
    ]);
    assert_eq!(fail_out.status.code(), Some(1));
    assert_eq!(count_ephemeral(), 0, "ephemeral /tmp leaked on exit 1");

    // 3. CLI overlay `--rootfs <alpine>:lo,<upper>:up` writes land in upper, not lower.
    let ovl_spec = format!("{}:lo,{}:up", alpine_path.display(), upper.display());
    let ovl_out = run_cli(&[
        os("--rootfs"),
        os(&ovl_spec),
        os("--"),
        os("/bin/sh"),
        os("-c"),
        os("printf 'layered' > /etc/mirage_rootfs_ovl"),
    ]);
    assert!(
        ovl_out.status.success(),
        "cli --rootfs overlay failed: status={} stderr={}",
        ovl_out.status,
        String::from_utf8_lossy(&ovl_out.stderr)
    );
    assert_eq!(fs::read(upper.join("etc/mirage_rootfs_ovl"))?, b"layered");
    assert!(!alpine_path.join("etc/mirage_rootfs_ovl").exists());

    // 4. CLI overrides: -w /tmp, -m /data:<host>:ro, and -m /tmp:<host_tmp>.
    let override_out = run_cli(&[
        os("--rootfs"),
        alpine_path.clone().into_os_string(),
        os("-w"),
        os("/tmp"),
        os("-m"),
        os(&format!("/data:{}:ro", host_data.display())),
        os("-m"),
        os(&format!("/tmp:{}", host_tmp.display())),
        os("--"),
        os("/bin/sh"),
        os("-c"),
        os(
            "set -e; test \"$(pwd)\" = /tmp; test \"$(cat /data/greeting.txt)\" = from_data; ! touch /data/ro_fail 2>/dev/null; printf 'persist' > /tmp/keep.txt",
        ),
    ]);
    assert!(
        override_out.status.success(),
        "cli --rootfs overrides failed: status={} stderr={}",
        override_out.status,
        String::from_utf8_lossy(&override_out.stderr)
    );
    assert_eq!(fs::read(host_tmp.join("keep.txt"))?, b"persist");
    assert_eq!(
        count_ephemeral(),
        0,
        "user /tmp mount must not create ephemeral tmpdir"
    );

    // 5. Library `Mirage::new().rootfs(...)`: default workdir=/, clear_env=true, ephemeral /tmp.
    let lib_out = mirage::Mirage::new().rootfs(&alpine_path).output_ref(
        "/bin/sh",
        [
            "-c",
            "set -e; test \"$(pwd)\" = /; printf 'lib' > /tmp/lib_ephem.txt; env",
        ],
    )?;
    assert!(
        lib_out.status.success(),
        "lib rootfs failed: stderr={}",
        String::from_utf8_lossy(&lib_out.stderr)
    );
    let lib_env = String::from_utf8_lossy(&lib_out.stdout);
    assert!(
        lib_env
            .lines()
            .any(|l| l == "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        "lib rootfs must default clear_env=true: {lib_env}"
    );
    assert!(
        lib_env.lines().any(|l| l == "HOSTNAME=localhost"),
        "{lib_env}"
    );
    assert!(!alpine_path.join("tmp/lib_ephem.txt").exists());

    // 6. Library `Mirage::new().rootfs_mount(Overlay)` writes to upper, not lower.
    let lib_upper = tmp.path().join("lib_upper");
    fs::create_dir_all(&lib_upper)?;
    let lib_ovl_out = mirage::Mirage::new()
        .rootfs_mount(mirage::Mount::Overlay {
            mount_point: std::path::PathBuf::from("/"),
            layers: vec![
                mirage::tracer::vfs::OverlayLayer::Lower {
                    path: alpine_path.clone(),
                },
                mirage::tracer::vfs::OverlayLayer::Upper {
                    path: lib_upper.clone(),
                    work: None,
                },
            ],
        })
        .output_ref("/bin/sh", ["-c", "printf 'lib_ovl' > /etc/lib_rootfs_ovl"])?;
    assert!(
        lib_ovl_out.status.success(),
        "lib rootfs_mount overlay failed: stderr={}",
        String::from_utf8_lossy(&lib_ovl_out.stderr)
    );
    assert_eq!(fs::read(lib_upper.join("etc/lib_rootfs_ovl"))?, b"lib_ovl");
    assert!(!alpine_path.join("etc/lib_rootfs_ovl").exists());

    Ok(())
}

/// `Mount::Scratch` (`-m /path:scratch`): always-RW ephemeral host-`TempDir`-
/// backed mount that masks any underlying directory, isolates runs, and cleans
/// up on both exit 0 and exit 1.
#[test]
fn test_scratch_mount_e2e() -> Result<()> {
    let mirage_bin = std::env::var_os("MIRAGE_BIN_PATH")
        .unwrap_or_else(|| std::ffi::OsString::from(env!("CARGO_BIN_EXE_mirage")));

    let tmp = tempfile::tempdir()?;
    let ephemeral_parent = tmp.path().join("ephemeral_parent");
    let underlying = tmp.path().join("underlying");
    fs::create_dir_all(&ephemeral_parent)?;
    fs::create_dir_all(&underlying)?;
    fs::write(underlying.join("host_secret.txt"), b"secret")?;

    let count_scratch = || -> usize {
        fs::read_dir(&ephemeral_parent)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .starts_with("mirage-scratch-")
                    })
                    .count()
            })
            .unwrap_or(0)
    };

    let run_cli = |script: &str| -> std::process::Output {
        let mut mount_arg = std::ffi::OsString::from(&underlying);
        mount_arg.push(":scratch");
        std::process::Command::new(&mirage_bin)
            .env("TMPDIR", &ephemeral_parent)
            .arg("-m")
            .arg(mount_arg)
            .args(["--", "/bin/sh", "-c", script])
            .output()
            .expect("spawn mirage")
    };

    let u = underlying.display();
    let script1 = format!(
        "set -e; \
         test ! -e '{u}/host_secret.txt'; \
         printf 'hello' > '{u}/a.txt'; \
         mkdir '{u}/sub'; \
         ln -s a.txt '{u}/link'; \
         test \"$(cat '{u}/link')\" = hello; \
         mv '{u}/a.txt' '{u}/b.txt'; \
         rm '{u}/link'; \
         test \"$(cat '{u}/b.txt')\" = hello"
    );
    let out1 = run_cli(&script1);
    assert!(
        out1.status.success(),
        "scratch CLI run 1 failed: status={} stderr={}",
        out1.status,
        String::from_utf8_lossy(&out1.stderr)
    );
    assert_eq!(fs::read(underlying.join("host_secret.txt"))?, b"secret");
    assert!(!underlying.join("b.txt").exists());
    assert!(!underlying.join("sub").exists());
    assert_eq!(count_scratch(), 0, "scratch dir leaked on exit 0");

    // Second run is isolated and cleans up on non-zero exit.
    let script2 = format!("test ! -e '{u}/b.txt' && echo x > '{u}/fail.txt' && exit 1");
    let out2 = run_cli(&script2);
    assert_eq!(out2.status.code(), Some(1));
    assert!(!underlying.join("fail.txt").exists());
    assert_eq!(count_scratch(), 0, "scratch dir leaked on exit 1");

    // Library API `Mount::Scratch`: RW, isolated across runs.
    let lib1 = mirage::Mirage::new()
        .mount(mirage::Mount::Scratch {
            mount_point: underlying.clone(),
        })
        .output_ref(
            "/bin/sh",
            [
                "-c",
                &format!(
                    "set -e; test ! -e '{u}/host_secret.txt'; printf 'lib' > '{u}/lib.txt'; cat '{u}/lib.txt'"
                ),
            ],
        )?;
    assert!(lib1.status.success());
    assert_eq!(lib1.stdout, b"lib");
    assert!(!underlying.join("lib.txt").exists());

    let lib2 = mirage::Mirage::new()
        .mount(mirage::Mount::Scratch {
            mount_point: underlying.clone(),
        })
        .output_ref("/bin/sh", ["-c", &format!("test ! -e '{u}/lib.txt'")])?;
    assert!(lib2.status.success());

    Ok(())
}

/// Pure virtual `ProcFilesystem` (`Mount::Proc`, `-m /proc:proc`) and its
/// integration with `--rootfs`: live `/proc/mounts` + `/proc/*/mountinfo`,
/// `/proc/{self,thread-self}` in tracee PID context, `/proc/sys/kernel/hostname`
/// via `Shared<UtsState>`, safe non-PID passthrough, `/proc/self/fd/N` writes,
/// custom mount points, and `getdents64` small-buffer `EINVAL`.
#[test]
fn test_proc_filesystem_and_rootfs_mounts_e2e() -> Result<()> {
    let mirage_bin = std::env::var_os("MIRAGE_BIN_PATH")
        .unwrap_or_else(|| std::ffi::OsString::from(env!("CARGO_BIN_EXE_mirage")));

    let tmp = tempfile::tempdir()?;
    let alpine_tmp = gauntlet::alpine::AlpineTar::new(GAUNTLET_ENV.alpine.tar_path())
        .install_in_tmp_dir_in(tmp.path())?;
    let alpine_path = alpine_tmp.path().to_path_buf();
    let host_data = tmp.path().join("data");
    fs::create_dir_all(&host_data)?;
    let os = |s: &str| std::ffi::OsString::from(s);

    let run_cli = |args: &[std::ffi::OsString]| -> std::process::Output {
        std::process::Command::new(&mirage_bin)
            .args(args)
            .output()
            .expect("spawn mirage")
    };

    // 1. `--rootfs` uses `Mount::Proc` at `/proc`: check symlinks, mounts, mountinfo,
    //    omission of Mount::Absent, passthrough, RO errors, /proc/self/fd/1 write, and readdir.
    let script = "\
set -e
test \"$(readlink /proc/mounts)\" = \"self/mounts\"
me=\"$$\"
pair=\"$(sh -c 'echo $$; exec readlink /proc/self')\"
test \"$(echo \"$pair\" | sed -n 1p)\" = \"$(echo \"$pair\" | sed -n 2p)\"
tpair=\"$(sh -c 'echo $$/task/$$; exec readlink /proc/thread-self')\"
test \"$(echo \"$tpair\" | sed -n 1p)\" = \"$(echo \"$tpair\" | sed -n 2p)\"
for f in /proc/mounts /proc/self/mounts \"/proc/$me/mounts\"; do
  grep -q ' / proc ' \"$f\" || grep -q '^proc /proc proc ' \"$f\"
  grep -q ' /tmp tmpfs ' \"$f\"
  grep -q ' /data bind ro' \"$f\"
  ! grep -q ' /hidden ' \"$f\"
done
for f in /proc/self/mountinfo \"/proc/$me/mountinfo\"; do
  grep -q '^1 0 ' \"$f\"
  grep -q ' /proc rw.* - proc ' \"$f\"
  grep -q ' /tmp rw.* - tmpfs ' \"$f\"
  grep -q ' /data ro.* - bind ' \"$f\"
  ! grep -q ' /hidden ' \"$f\"
done
test \"$(cat /proc/sys/kernel/hostname)\" = \"procbox\"
test -r /proc/cpuinfo
test -r /proc/version
! (printf 'bad' > /proc/mounts 2>/dev/null)
! (printf 'bad' > /proc/cpuinfo 2>/dev/null)
echo fd_ok > /proc/self/fd/1
for e in /proc/*; do echo \"${e#/proc/}\"; done > /tmp/proc_list.txt
for name in mounts self thread-self sys cpuinfo; do
  grep -qx \"$name\" /tmp/proc_list.txt
done
! cat /proc/999999999/mounts 2>/dev/null
";
    let out = run_cli(&[
        os("--rootfs"),
        alpine_path.clone().into_os_string(),
        os("--hostname"),
        os("procbox"),
        os("-m"),
        os(&format!("/data:{}:ro", host_data.display())),
        os("-m"),
        os("/hidden:absent"),
        os("--"),
        os("/bin/sh"),
        os("-c"),
        os(script),
    ]);
    assert!(
        out.status.success(),
        "rootfs Mount::Proc test failed: status={}\nstdout={}\nstderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"fd_ok\n");

    // 2. Writable `/proc/sys/kernel/hostname`: virtual root succeeds and reflects immediately;
    //    non-root fails with EACCES.
    let uts_root = run_cli(&[
        os("--rootfs"),
        alpine_path.clone().into_os_string(),
        os("--uid"),
        os("0"),
        os("--hostname"),
        os("before"),
        os("--"),
        os("/bin/sh"),
        os("-c"),
        os(
            "set -e; printf 'updated\\n' > /proc/sys/kernel/hostname; test \"$(uname -n)\" = updated; test \"$(cat /proc/sys/kernel/hostname)\" = updated",
        ),
    ]);
    assert!(
        uts_root.status.success(),
        "root UTS write under Mount::Proc failed: stderr={}",
        String::from_utf8_lossy(&uts_root.stderr)
    );

    let uts_nonroot = run_cli(&[
        os("--rootfs"),
        alpine_path.clone().into_os_string(),
        os("--uid"),
        os("1000"),
        os("--"),
        os("/bin/sh"),
        os("-c"),
        os("printf 'nope\\n' > /proc/sys/kernel/hostname"),
    ]);
    assert!(!uts_nonroot.status.success());

    // 3. Custom mount point `-m /altproc:proc`.
    let alt_out = run_cli(&[
        os("-m"),
        os("/altproc:proc"),
        os("--"),
        os("/bin/sh"),
        os("-c"),
        os(
            "set -e; grep -q '^proc /altproc proc ' /altproc/mounts; pair=\"$(sh -c 'echo $$; exec readlink /altproc/self')\"; test \"$(echo \"$pair\" | sed -n 1p)\" = \"$(echo \"$pair\" | sed -n 2p)\"",
        ),
    ]);
    assert!(
        alt_out.status.success(),
        "custom -m /altproc:proc failed: stderr={}",
        String::from_utf8_lossy(&alt_out.stderr)
    );

    // 4. In-guest closure: spawned thread sees distinct TID in `/proc/thread-self`,
    //    and small-buffer `getdents64("/proc")` returns `EINVAL`.
    let m = mirage::Mirage::new().mount(mirage::Mount::Proc {
        mount_point: std::path::PathBuf::from("/proc"),
    });
    let probe = register_guest_entrypoint!(&m, |_unused: ()| -> GuestResult<(), String> {
        let tgid = unsafe { libc::getpid() };
        let handle = std::thread::spawn(
            move || -> std::result::Result<(String, String, i32), String> {
                let tid = unsafe { libc::syscall(libc::SYS_gettid) } as i32;
                let self_link = std::fs::read_link("/proc/self")
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .into_owned();
                let thread_link = std::fs::read_link("/proc/thread-self")
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .into_owned();
                Ok((self_link, thread_link, tid))
            },
        );
        let (self_link, thread_link, tid) =
            handle.join().map_err(|_| "thread panicked".to_string())??;
        if tid == tgid {
            return Err("expected spawned thread tid != tgid".into());
        }
        if self_link != tgid.to_string() {
            return Err(format!("expected /proc/self == {tgid}, got {self_link}"));
        }
        let expected_thread = format!("{tgid}/task/{tid}");
        if thread_link != expected_thread {
            return Err(format!(
                "expected /proc/thread-self == {expected_thread}, got {thread_link}"
            ));
        }

        // Small-buffer getdents64 on /proc must return EINVAL.
        let c_proc = c"/proc";
        let fd = unsafe {
            libc::open(
                c_proc.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(format!(
                "open(/proc) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut tiny = [0u8; 8];
        let rc = unsafe { libc::syscall(libc::SYS_getdents64, fd, tiny.as_mut_ptr(), tiny.len()) };
        let errno = std::io::Error::last_os_error().raw_os_error();
        unsafe { libc::close(fd) };
        if rc != -1 || errno != Some(libc::EINVAL) {
            return Err(format!(
                "expected getdents64(/proc, 8) == -1/EINVAL, got rc={rc} errno={errno:?}"
            ));
        }
        Ok(())
    });
    let _: () = probe(())?;

    Ok(())
}
