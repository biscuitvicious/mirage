use super::*;
use nix::errno::Errno;
use std::os::fd::FromRawFd;

#[test]
fn test_stdio_constructors() {
    assert_eq!(Stdio::inherit(), Stdio::Inherit);
    assert_eq!(Stdio::null(), Stdio::Null);
    assert_eq!(Stdio::piped(), Stdio::Piped);
}

#[test]
fn test_stdio_is_piped() {
    assert!(!Stdio::Inherit.is_piped());
    assert!(!Stdio::Null.is_piped());
    assert!(Stdio::Piped.is_piped());
}

#[test]
fn test_stdio_action_inherit() {
    assert_eq!(
        Stdio::Inherit.action(None, libc::STDIN_FILENO, None),
        StdioAction::Inherit,
    );
    // An FD override must still win over Inherit.
    assert_eq!(
        Stdio::Inherit.action(Some(7), libc::STDIN_FILENO, None),
        StdioAction::Dup2 {
            fd: 7,
            target: libc::STDIN_FILENO,
        },
    );
}

#[test]
fn test_stdio_action_null_opens_dev_null() {
    assert_eq!(
        Stdio::Null.action(None, libc::STDIN_FILENO, None),
        StdioAction::OpenNull {
            target: libc::STDIN_FILENO,
            flags: libc::O_RDONLY,
        },
    );
    assert_eq!(
        Stdio::Null.action(None, libc::STDOUT_FILENO, None),
        StdioAction::OpenNull {
            target: libc::STDOUT_FILENO,
            flags: libc::O_WRONLY,
        },
    );
    assert_eq!(
        Stdio::Null.action(None, libc::STDERR_FILENO, None),
        StdioAction::OpenNull {
            target: libc::STDERR_FILENO,
            flags: libc::O_WRONLY,
        },
    );
    // FD override wins over Null.
    assert_eq!(
        Stdio::Null.action(Some(3), 1, None),
        StdioAction::Dup2 { fd: 3, target: 1 },
    );
}

#[test]
fn test_stdio_action_piped_dup2s_child_end() {
    assert_eq!(
        Stdio::Piped.action(None, libc::STDOUT_FILENO, Some(11)),
        StdioAction::Dup2 {
            fd: 11,
            target: libc::STDOUT_FILENO,
        },
    );
    // FD override wins over Piped (the pipe is never created in that case).
    assert_eq!(
        Stdio::Piped.action(Some(9), 0, Some(11)),
        StdioAction::Dup2 { fd: 9, target: 0 },
    );
}

#[test]
#[should_panic(expected = "requires a pipe child end")]
fn test_stdio_action_piped_missing_child_end_panics() {
    let _ = Stdio::Piped.action(None, 0, None);
}

fn make_owned_pipe() -> (OwnedFd, OwnedFd) {
    let mut fds = [0; 2];
    assert_eq!(
        unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) },
        0,
        "pipe2(2) failed"
    );
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

fn poll_revents(fd: &OwnedFd) -> i16 {
    use std::os::unix::io::AsRawFd;
    let mut pfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: 0,
        revents: 0,
    };
    assert!(
        unsafe { libc::poll(&mut pfd, 1, 0) } >= 0,
        "poll(2) failed: {}",
        Errno::last()
    );
    pfd.revents
}

/// Dropping `ParentPipes` must release every held end (no fd leak), and
/// `close_all` must leave the struct empty but still movable.
#[test]
fn test_parent_pipes_drop_closes_ends() {
    let (stdin_peer_r, stdin_w) = make_owned_pipe();
    let (stderr_r, stderr_peer_w) = make_owned_pipe();
    let pipes = ParentPipes {
        stdin: Some(stdin_w),
        stdout: None,
        stderr: Some(stderr_r),
    };
    assert!(pipes.stdin.is_some());
    assert!(pipes.stderr.is_some());
    assert_eq!(poll_revents(&stdin_peer_r) & libc::POLLHUP, 0);
    assert_eq!(poll_revents(&stderr_peer_w) & libc::POLLERR, 0);
    drop(pipes);
    assert_ne!(
        poll_revents(&stdin_peer_r) & libc::POLLHUP,
        0,
        "stdin write end leaked"
    );
    assert_ne!(
        poll_revents(&stderr_peer_w) & libc::POLLERR,
        0,
        "stderr read end leaked"
    );
}

/// `close_all` closes the ends immediately; the struct stays movable (used
/// by the fallback-to-inheritance path in `BootstrapInit::dispatch`).
#[test]
fn test_parent_pipes_close_all_keeps_struct_movable() {
    let (stdin_peer_r, stdin_w) = make_owned_pipe();
    let (stdout_r, stdout_peer_w) = make_owned_pipe();
    let mut pipes = ParentPipes {
        stdin: Some(stdin_w),
        stdout: Some(stdout_r),
        stderr: None,
    };
    assert_eq!(poll_revents(&stdin_peer_r) & libc::POLLHUP, 0);
    assert_eq!(poll_revents(&stdout_peer_w) & libc::POLLERR, 0);
    pipes.close_all();
    assert!(pipes.stdin.is_none() && pipes.stdout.is_none() && pipes.stderr.is_none());
    assert_ne!(
        poll_revents(&stdin_peer_r) & libc::POLLHUP,
        0,
        "stdin write end leaked"
    );
    assert_ne!(
        poll_revents(&stdout_peer_w) & libc::POLLERR,
        0,
        "stdout read end leaked"
    );
    // Still movable after close_all.
    let _ = pipes;
}

/// An exit status with the given code, via the unix raw encoding.
fn exit_status(code: i32) -> std::process::ExitStatus {
    <std::process::ExitStatus as std::os::unix::process::ExitStatusExt>::from_raw(code << 8)
}

/// A `Child` whose hypervisor thread is already gone (never spawned): the
/// channel plumbing is exercised directly.
fn channel_child() -> (Child, mpsc::Sender<Result<std::process::ExitStatus>>) {
    let (result_tx, result_rx) = mpsc::channel();
    let child = Child {
        thread: None,
        result_rx,
        cached_result: None,
        stdin: None,
        stdout: None,
        stderr: None,
        loop_tx: None,
    };
    (child, result_tx)
}

/// `exit_code()` probes without blocking: `None` while nothing is
/// delivered, `Some(status)` once the hypervisor thread reports.
#[test]
fn test_child_exit_code_probes_then_reports() {
    let (mut child, result_tx) = channel_child();
    assert_eq!(child.exit_code(), None, "nothing delivered yet");
    result_tx.send(Ok(exit_status(5))).unwrap();
    assert_eq!(
        child.exit_code(),
        Some(exit_status(5)),
        "probe must report the delivered status"
    );
}

/// A status first observed via `exit_code()` is cached, so a later `wait()`
/// agrees (never blocks on the already-drained channel).
#[test]
fn test_child_wait_uses_cached_exit_code_result() {
    let (mut child, result_tx) = channel_child();
    result_tx.send(Ok(exit_status(9))).unwrap();
    assert!(child.exit_code().is_some(), "probe must see the result");
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(9), "wait must agree with exit_code");
}

/// `wait()` directly collects a delivered status without probing first.
#[test]
fn test_child_wait_collects_delivered_status() {
    let (child, result_tx) = channel_child();
    result_tx.send(Ok(exit_status(4))).unwrap();
    drop(result_tx);
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(4));
}

/// A hypervisor thread that vanishes without reporting a status surfaces as
/// an error from `wait()`.
#[test]
fn test_child_wait_reports_missing_status() {
    let (child, result_tx) = channel_child();
    drop(result_tx);
    let err = child.wait().unwrap_err();
    assert!(
        err.to_string().contains("without reporting a status"),
        "unexpected error: {err}"
    );
}

/// `exit_code()` on a vanished hypervisor reports `None` (it cannot know a
/// status) but retains the error for `wait()` to surface.
#[test]
fn test_child_exit_code_disconnected_then_wait_errors() {
    let (mut child, result_tx) = channel_child();
    drop(result_tx);
    assert_eq!(child.exit_code(), None, "no status can be known");
    let err = child.wait().unwrap_err();
    assert!(
        err.to_string().contains("without reporting a status"),
        "unexpected error: {err}"
    );
}

/// `output()` fails fast when a stream was not `Piped`: stdout first, then
/// stderr — an honest error, not silent empty bytes.
#[test]
fn test_child_output_requires_piped() {
    let (child, _result_tx) = channel_child();
    let err = child.output().unwrap_err();
    assert!(
        err.to_string().contains("stdout"),
        "unexpected error: {err}"
    );

    // stdout piped, stderr absent → the stderr guard fires.
    let mut fds = [0; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe(2) failed");
    let mut child = channel_child().0;
    child.stdout = Some(unsafe { OwnedFd::from_raw_fd(fds[0]) });
    // Close the write end so the pipe does not leak.
    drop(unsafe { OwnedFd::from_raw_fd(fds[1]) });
    let err = child.output().unwrap_err();
    assert!(
        err.to_string().contains("stderr"),
        "unexpected error: {err}"
    );
}

/// `output()` drains both piped streams to EOF and combines them with the
/// guest's exit status. Fully in-process: the fds are pre-seeded pipes
/// whose write ends are already closed (EOF), and the status is delivered
/// through the result channel exactly as the hypervisor would.
#[test]
fn test_child_output_captures_piped_bytes_and_status() {
    use std::io::Write as _; // `Read` comes from the module scope via `super::*`

    // stdout pipe: pre-write a payload, then close the write end → EOF.
    let mut out_fds = [0; 2];
    assert_eq!(
        unsafe { libc::pipe(out_fds.as_mut_ptr()) },
        0,
        "pipe(2) failed"
    );
    let stdout_read = unsafe { OwnedFd::from_raw_fd(out_fds[0]) };
    let mut stdout_write = File::from(unsafe { OwnedFd::from_raw_fd(out_fds[1]) });
    stdout_write.write_all(b"hello out").unwrap();
    drop(stdout_write); // EOF for the drainer

    // stderr pipe: no payload, closed immediately → empty capture.
    let mut err_fds = [0; 2];
    assert_eq!(
        unsafe { libc::pipe(err_fds.as_mut_ptr()) },
        0,
        "pipe(2) failed"
    );
    let stderr_read = unsafe { OwnedFd::from_raw_fd(err_fds[0]) };
    drop(unsafe { OwnedFd::from_raw_fd(err_fds[1]) });

    let (mut child, result_tx) = channel_child();
    child.stdout = Some(stdout_read);
    child.stderr = Some(stderr_read);
    result_tx.send(Ok(exit_status(3))).unwrap();

    let out = child.output().unwrap();
    assert_eq!(out.stdout, b"hello out");
    assert!(out.stderr.is_empty(), "expected empty stderr");
    assert_eq!(out.status.code(), Some(3));
}

/// `stream_output()` fails fast when neither stream is piped.
#[test]
fn test_child_stream_output_requires_piped() {
    let (child, _result_tx) = channel_child();
    let err = child.stream_output().unwrap_err();
    assert!(err.to_string().contains("nothing to stream"), "{err}");
}

/// `stream_output()` pumps a piped stream into the receiver in order, and
/// the status is still collectable afterwards through the streams handle.
#[test]
fn test_child_stream_output_pumps_chunks() {
    use std::io::Write as _;

    let mut fds = [0; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe(2) failed");
    let stdout_read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let mut stdout_write = File::from(unsafe { OwnedFd::from_raw_fd(fds[1]) });
    stdout_write.write_all(b"AB").unwrap();
    drop(stdout_write); // EOF: the pump terminates after delivery

    let (mut child, result_tx) = channel_child();
    child.stdout = Some(stdout_read);
    // stderr stays None → its receiver is None.
    result_tx.send(Ok(exit_status(0))).unwrap();

    let mut streams = child.stream_output().unwrap();
    assert!(streams.stderr.is_none(), "stderr was not piped");
    let rx = streams.stdout.take().expect("stdout receiver");
    let mut bytes = Vec::new();
    while let Ok(chunk) = rx.recv() {
        bytes.extend_from_slice(&chunk);
    }
    assert_eq!(bytes, b"AB");
    assert_eq!(streams.wait().unwrap().code(), Some(0));
}

// ── Line lexer (LineReader / stream_lines) ────────────────────────────

/// Drive the lexer from a hand-made channel (no pump): one chunk with
/// several lines, an empty line, a fresh partial tail, then EOF.
#[test]
fn test_line_reader_lexes_multiple_lines_and_partial_tail() {
    let (tx, rx) = mpsc::channel();
    let mut reader = LineReader::new(rx);
    tx.send(b"a\nbb\n\nccc".to_vec()).unwrap();
    drop(tx);

    assert_eq!(
        reader.next_event().unwrap(),
        Some(LineEvent::Line(b"a".to_vec()))
    );
    assert_eq!(
        reader.next_event().unwrap(),
        Some(LineEvent::Line(b"bb".to_vec()))
    );
    assert_eq!(
        reader.next_event().unwrap(),
        Some(LineEvent::Line(Vec::new()))
    );
    assert_eq!(
        reader.next_event().unwrap(),
        Some(LineEvent::Partial(b"ccc".to_vec()))
    );
    assert_eq!(reader.next_event().unwrap(), None);
    assert_eq!(reader.next_event().unwrap(), None, "None is sticky");
}

/// A line split across chunks is withheld until its `\n` arrives; the
/// growth is visible incrementally as `Partial`s in between.
#[test]
fn test_line_reader_partial_growth_across_chunks() {
    let (tx, rx) = mpsc::channel();
    let mut reader = LineReader::new(rx);

    tx.send(b"abc".to_vec()).unwrap();
    assert_eq!(
        reader.next_event().unwrap(),
        Some(LineEvent::Partial(b"abc".to_vec()))
    );

    tx.send(b"def".to_vec()).unwrap();
    assert_eq!(
        reader.next_event().unwrap(),
        Some(LineEvent::Partial(b"abcdef".to_vec()))
    );

    tx.send(b"\n".to_vec()).unwrap();
    assert_eq!(
        reader.next_event().unwrap(),
        Some(LineEvent::Line(b"abcdef".to_vec()))
    );
    drop(tx);
    assert_eq!(reader.next_event().unwrap(), None);
}

/// `\r\n` terminators are stripped (also when split across chunks), and
/// an unterminated tail surfaces as the final `Partial` at EOF.
#[test]
fn test_line_reader_crlf_and_final_partial() {
    let (tx, rx) = mpsc::channel();
    let mut reader = LineReader::new(rx);

    tx.send(b"a\r\n".to_vec()).unwrap();
    tx.send(b"b\r".to_vec()).unwrap();
    assert_eq!(
        reader.next_event().unwrap(),
        Some(LineEvent::Line(b"a".to_vec()))
    );
    assert_eq!(
        reader.next_event().unwrap(),
        Some(LineEvent::Partial(b"b\r".to_vec()))
    );
    tx.send(b"\n".to_vec()).unwrap();
    assert_eq!(
        reader.next_event().unwrap(),
        Some(LineEvent::Line(b"b".to_vec()))
    );

    tx.send(b"tail".to_vec()).unwrap();
    drop(tx);
    assert_eq!(
        reader.next_event().unwrap(),
        Some(LineEvent::Partial(b"tail".to_vec()))
    );
    assert_eq!(reader.next_event().unwrap(), None);
}

/// `next_line()` skips partials, and at EOF the final unterminated tail
/// is folded into the result (std `BufRead` parity).
#[test]
fn test_line_reader_next_line_folds_unterminated_tail() {
    let (tx, rx) = mpsc::channel();
    let mut reader = LineReader::new(rx);

    tx.send(b"term\nboom".to_vec()).unwrap();
    assert_eq!(reader.next_line().unwrap(), Some(b"term".to_vec()));
    // "boom" has no newline yet — next_line() must block, not return it.
    tx.send(b"".to_vec()).unwrap(); // no-op chunk (pump never sends these)
    tx.send(b"\n".to_vec()).unwrap();
    assert_eq!(reader.next_line().unwrap(), Some(b"boom".to_vec()));

    tx.send(b"tail".to_vec()).unwrap();
    drop(tx);
    assert_eq!(reader.next_line().unwrap(), Some(b"tail".to_vec()));
    assert_eq!(reader.next_line().unwrap(), None);
    assert_eq!(reader.next_line().unwrap(), None, "None is sticky");
}

/// An empty stream yields no events at all.
#[test]
fn test_line_reader_empty_stream() {
    let (tx, rx) = mpsc::channel();
    let mut reader = LineReader::new(rx);
    drop(tx);
    assert_eq!(reader.next_event().unwrap(), None);
}

/// `stream_lines()` fails fast when neither stream is piped.
#[test]
fn test_child_stream_lines_requires_piped() {
    let (child, _result_tx) = channel_child();
    let err = child.stream_lines().unwrap_err();
    assert!(err.to_string().contains("nothing to stream"), "{err}");
}

/// `stream_lines()` wires a real pipe through the pump into the lexer:
/// terminated lines arrive as `Line`s, the unterminated remainder as a
/// final `Partial`, and the status is collectable via the streams handle.
#[test]
fn test_child_stream_lines_pumps_and_lexes() {
    use std::io::Write as _;

    let mut fds = [0; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe(2) failed");
    let stdout_read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let mut stdout_write = File::from(unsafe { OwnedFd::from_raw_fd(fds[1]) });
    stdout_write.write_all(b"l1\nl2").unwrap();
    drop(stdout_write); // EOF: the pump terminates after delivery

    let (mut child, result_tx) = channel_child();
    child.stdout = Some(stdout_read);
    result_tx.send(Ok(exit_status(0))).unwrap();

    let mut streams = child.stream_lines().unwrap();
    let mut reader = streams.stdout.take().expect("stdout reader");
    assert_eq!(reader.next_line().unwrap(), Some(b"l1".to_vec()));
    assert_eq!(reader.next_line().unwrap(), Some(b"l2".to_vec()));
    assert_eq!(reader.next_line().unwrap(), None);
    assert_eq!(streams.wait().unwrap().code(), Some(0));
}
