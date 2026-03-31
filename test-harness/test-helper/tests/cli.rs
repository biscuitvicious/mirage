use duct::cmd;

fn helper(args: &[&str]) -> duct::Expression {
    cmd(env!("CARGO_BIN_EXE_test-helper"), args)
}

fn run(args: &[&str]) -> (bool, String, String) {
    let out = helper(args)
        .stdout_capture()
        .stderr_capture()
        .unchecked()
        .run()
        .expect("failed to spawn test-helper");
    let ok = out.status.success();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();

    if !ok {
        println!("COMMAND FAILED. args: {:?}", args);
        println!("STDOUT:\n{}", stdout);
        println!("STDERR:\n{}", stderr);
    }

    (ok, stdout, stderr)
}

#[test]
fn test_no_args_shows_usage() {
    let (ok, stdout, stderr) = run(&[]);
    assert!(!ok);
    let all_out = format!("{}{}", stdout, stderr);
    assert!(all_out.contains("Usage: test-helper"));
}

#[test]
fn test_unknown_command_fails() {
    let (ok, _, stderr) = run(&["foobar"]);
    assert!(!ok);
    assert!(stderr.contains("unrecognized routine"));
}

#[test]
fn test_missing_required_args_fails() {
    let (ok, _, stderr) = run(&["openat2", "/tmp/test.txt"]);
    assert!(!ok);
    assert!(stderr.contains("requires 2 arguments"));
}

#[test]
fn test_help_shows_usage() {
    let (ok, stdout, _) = run(&["--help"]);
    assert!(ok);
    assert!(stdout.contains("Usage: test-helper"));
    assert!(stdout.contains("--routine"));
    assert!(stdout.contains("--script"));
}

// --- Trailing subcommand (no prefix) ---

#[test]
fn test_close_range_alias_accepted() {
    let (ok, _, _) = run(&["close_range", "1000", "1100", "0"]);
    assert!(ok, "close_range snake_case alias should work");
}

#[test]
fn test_close_range_underscore() {
    let (ok, stdout, _) = run(&["close_range", "1000", "1100", "0"]);
    assert!(ok, "close_range snake_case should work");
    assert!(stdout.contains("close_range(1000, 1100, 0)"));
}

#[test]
fn test_close_range_invalid_flags_fails() {
    let (ok, _, stderr) = run(&["close_range", "1000", "1100", "7"]);
    assert!(!ok);
    assert!(stderr.contains("Invalid close_range flags"));
}

#[test]
fn test_ebadf_openat() {
    let (ok, stdout, _) = run(&["ebadf", "openat"]);
    assert!(ok);
    assert!(stdout.contains("EBADF"));
}

#[test]
fn test_ebadf_unlinkat() {
    let (ok, stdout, _) = run(&["ebadf", "unlinkat"]);
    assert!(ok);
    assert!(stdout.contains("EBADF"));
}

#[test]
fn test_ebadf_unknown_syscall_fails() {
    let (ok, _, stderr) = run(&["ebadf", "nonexistent"]);
    assert!(!ok);
    assert!(stderr.contains("invalid value 'nonexistent'"));
}

#[test]
fn test_fstat_real_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.txt");
    std::fs::write(&file, "hello").unwrap();

    let (ok, stdout, _) = run(&["fstat", &file.to_string_lossy()]);
    assert!(ok, "fstat should succeed");
    assert!(stdout.contains("fstat("));
    assert!(stdout.contains("ino="));
}

#[test]
fn test_fstat_nonexistent_file_fails() {
    let (ok, _, stderr) = run(&["fstat", "/tmp/nonexistent_test_helper_xyz"]);
    assert!(!ok);
    assert!(stderr.contains("open"));
}

#[test]
fn test_access_real_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.txt");
    std::fs::write(&file, "hello").unwrap();

    let (ok, stdout, _) = run(&["access", &file.to_string_lossy(), "4"]);
    assert!(ok);
    assert!(stdout.contains("access("));
}

#[test]
fn test_access_nonexistent_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("nonexistent.txt");

    let (ok, stdout, _) = run(&["access", &file.to_string_lossy(), "4"]);
    assert!(ok);
    assert!(stdout.contains("ENOENT"));
}

#[test]
fn test_access_invalid_mode_fails() {
    let (ok, _, stderr) = run(&["access", "/tmp/test.txt", "8"]);
    assert!(!ok);
    assert!(stderr.contains("Failed to parse arguments for routine access"));
}

#[test]
fn test_rename_real_files() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src.txt");
    let dst = dir.path().join("dst.txt");
    std::fs::write(&src, "data").unwrap();

    let (ok, _, _) = run(&["rename", &src.to_string_lossy(), &dst.to_string_lossy()]);
    assert!(ok);
    assert!(!src.exists());
    assert!(dst.exists());
}

#[test]
fn test_rename_nonexistent_src_fails() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("noexist.txt");
    let dst = dir.path().join("dst.txt");

    let (ok, _, stderr) = run(&["rename", &src.to_string_lossy(), &dst.to_string_lossy()]);
    assert!(!ok);
    assert!(stderr.contains("rename failed"));
}

#[test]
fn test_utime_real_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.txt");
    std::fs::write(&file, "hello").unwrap();

    let (ok, _, _) = run(&["utime", &file.to_string_lossy(), "1234567890"]);
    assert!(ok);
}

#[test]
fn test_utime_nonexistent_file_fails() {
    let (ok, _, stderr) = run(&["utime", "/tmp/nonexistent_test_helper_xyz", "1234567890"]);
    assert!(!ok);
    assert!(stderr.contains("utimensat failed"));
}

#[test]
fn test_openat2_real_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.txt");
    std::fs::write(&file, "original").unwrap();

    let (ok, stdout, _) = run(&["openat2", &file.to_string_lossy(), "66"]);
    assert!(ok, "openat2 should succeed");
    assert!(stdout.contains("FD:"));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "modified");
}

#[test]
fn test_openat2_invalid_flags_fails() {
    let (ok, _, stderr) = run(&["openat2", "/tmp/test.txt", "abc"]);
    assert!(!ok);
    assert!(stderr.contains("Failed to parse arguments for routine openat2"));
}

#[test]
fn test_openat2_bad_flags_fails() {
    let (ok, _, stderr) = run(&["openat2", "/tmp/test.txt", "0"]);
    assert!(!ok);
    assert!(stderr.contains("openat2 requires O_RDWR or O_WRONLY with O_CREAT"));
}

#[test]
fn test_openat2_out_of_range_flags_fails() {
    let (ok, _, stderr) = run(&["openat2", "/tmp/test.txt", "5000000000"]); // > u32::MAX
    assert!(!ok);
    assert!(stderr.contains("Failed to parse arguments for routine openat2"));
}

// --- -r (syscall) ---

#[test]
fn test_c_syscall_ebadf() {
    let (ok, stdout, _) = run(&["-r", "ebadf openat"]);
    assert!(ok);
    assert!(stdout.contains("EBADF"));
}

#[test]
fn test_c_syscall_close_range() {
    let (ok, stdout, _) = run(&["-r", "close_range 1000 1100 0"]);
    assert!(ok);
    assert!(stdout.contains("close_range(1000, 1100, 0)"));
}

#[test]
fn test_c_syscall_long_form() {
    let (ok, stdout, _) = run(&["--routine", "close_range 1000 1100 0"]);
    assert!(ok);
    assert!(stdout.contains("close_range(1000, 1100, 0)"));
}

#[test]
fn test_c_syscall_bad_command_fails() {
    let (ok, _, stderr) = run(&["-r", "nonexistent_cmd"]);
    assert!(!ok);
    assert!(
        stderr.contains("error: unrecognized subcommand") || stderr.contains("nonexistent_cmd")
    );
}

#[test]
fn test_c_syscall_bad_args_fails() {
    let (ok, _, stderr) = run(&["-r", "openat2 /tmp/test.txt"]);
    assert!(!ok);
    assert!(stderr.contains("requires 2 arguments"));
}

// --- -s (shell) ---

#[test]
fn test_c_shell_simple() {
    let (ok, stdout, _) = run(&["-s", "echo hello world"]);
    assert!(ok);
    assert!(stdout.contains("hello world"));
}

#[test]
fn test_shell_exit_code_fails() {
    let (ok, _, stderr) = run(&["-s", "exit 42"]);
    assert!(!ok);
    assert!(stderr.contains("exited with code"));
}

#[test]
fn test_c_shell_empty_fails() {
    let (ok, _, stderr) = run(&["-s", "   "]);
    assert!(!ok);
    assert!(stderr.contains("Empty"));
}

// --- Interleaved syscalls and shell ---

#[test]
fn test_interleaved_syscall_shell_syscall() {
    let (ok, stdout, _) = run(&[
        "-r",
        "ebadf openat",
        "-s",
        "echo middle",
        "-r",
        "ebadf unlinkat",
    ]);
    assert!(ok);
    assert!(stdout.contains("EBADF"));
    assert!(stdout.contains("middle"));
    let ebadf1 = stdout.find("EBADF: success").unwrap();
    let middle = stdout.find("middle").unwrap();
    let ebadf2 = stdout.rfind("EBADF: success").unwrap();
    assert!(ebadf1 < middle);
    assert!(middle < ebadf2);
}

#[test]
fn test_interleaved_shell_routine_shell() {
    let (ok, stdout, _) = run(&["-s", "echo first", "-r", "ebadf openat", "-s", "echo last"]);
    assert!(ok);
    let first = stdout.find("first").unwrap();
    let ebadf = stdout.find("EBADF").unwrap();
    let last = stdout.find("last").unwrap();
    assert!(first < ebadf);
    assert!(ebadf < last);
}

#[test]
fn test_interleaved_execs_and_trailing_subcommand() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.txt");
    std::fs::write(&file, "hello").unwrap();

    let (ok, stdout, _) = run(&[
        "-s",
        "echo before",
        "-r",
        "ebadf openat",
        "fstat",
        &file.to_string_lossy(),
    ]);
    assert!(ok);
    assert!(stdout.contains("before"));
    assert!(stdout.contains("EBADF"));
    assert!(stdout.contains("fstat("));
    let before_pos = stdout.find("before").unwrap();
    let ebadf_pos = stdout.find("EBADF").unwrap();
    let fstat_pos = stdout.find("fstat(").unwrap();
    assert!(before_pos < ebadf_pos);
    assert!(ebadf_pos < fstat_pos);
}

#[test]
fn test_c_multiple_syscalls() {
    let (ok, stdout, _) = run(&["-r", "ebadf openat", "-r", "ebadf unlinkat"]);
    assert!(ok);
    assert!(stdout.contains("EBADF"));
}

#[test]
fn test_shell_failure_stops_sequence() {
    let (ok, _, stderr) = run(&["-s", "exit 1", "-r", "ebadf openat"]);
    assert!(!ok);
    assert!(stderr.contains("exited with code"));
}

// --- --group threading tests ---

#[test]
fn test_group_no_flags_backwards_compat() {
    let (ok, stdout, _) = run(&["-s", "echo a", "-s", "echo b"]);
    assert!(ok);
    assert!(stdout.contains("a"));
    assert!(stdout.contains("b"));
}

#[test]
fn test_group_two_groups_parallel() {
    let (ok, stdout, _) = run(&[
        "--group",
        "-s",
        "echo group0",
        "--group",
        "-s",
        "echo group1",
    ]);
    assert!(ok);
    assert!(stdout.contains("group0"));
    assert!(stdout.contains("group1"));
}

#[test]
fn test_group_implicit_plus_explicit() {
    let (ok, stdout, _) = run(&["-s", "echo implicit", "--group", "-s", "echo explicit"]);
    assert!(ok);
    assert!(stdout.contains("implicit"));
    assert!(stdout.contains("explicit"));
}

#[test]
fn test_group_three_groups() {
    let (ok, stdout, _) = run(&[
        "-s",
        "echo first",
        "--group",
        "-s",
        "echo second",
        "--group",
        "-s",
        "echo third",
    ]);
    assert!(ok);
    assert!(stdout.contains("first"));
    assert!(stdout.contains("second"));
    assert!(stdout.contains("third"));
}

#[test]
fn test_trailing_subcommand_implicit_group() {
    let (ok, stdout, _) = run(&[
        "--group",
        "-s",
        "echo parallel",
        "close_range",
        "1000",
        "1100",
        "0",
    ]);
    assert!(ok);
    assert!(stdout.contains("parallel"));
    assert!(stdout.contains("close_range(1000, 1100, 0)"));
}

#[test]
fn test_group_multiple_commands_per_group() {
    let (ok, stdout, _) = run(&[
        "--group", "-s", "echo a", "-s", "echo b", "--group", "-s", "echo c",
    ]);
    assert!(ok);
    assert!(stdout.contains("a"));
    assert!(stdout.contains("b"));
    assert!(stdout.contains("c"));
}

#[test]
fn test_group_fail_fast() {
    let (ok, _, stderr) = run(&[
        "--group",
        "-s",
        "exit 1",
        "--group",
        "-s",
        "echo should_not_run",
    ]);
    assert!(!ok);
    assert!(stderr.contains("exit") || stderr.contains("group"));
}

#[test]
fn test_trailing_subcommand_implicit_group_and_bare_script() {
    // bare -s creates implicit group, --group creates explicit, trailing subcommand creates implicit
    let (ok, stdout, _) = run(&[
        "-s",
        "echo bare",
        "--group",
        "-s",
        "echo grouped",
        "close_range",
        "1000",
        "1100",
        "0",
    ]);
    assert!(ok);
    assert!(stdout.contains("bare"));
    assert!(stdout.contains("grouped"));
    assert!(stdout.contains("close_range(1000, 1100, 0)"));
}

// --- Dry Run Tests (-n / --dry-run) ---

#[test]
fn test_dry_run_single_command() {
    let (ok, stdout, _) = run(&["-n", "-r", "ebadf openat"]);
    assert!(ok);
    assert!(stdout.contains("group-1|main: @ebadf openat"));
    assert!(!stdout.contains("EBADF")); // Shouldn't actually run
}

#[test]
fn test_dry_run_threaded() {
    let (ok, stdout, _) = run(&[
        "-n",
        "--group",
        "--threads",
        "2",
        "-r",
        "ebadf openat",
        "-s",
        "echo hello",
    ]);
    assert!(ok);
    assert!(stdout.contains("group-1|thread-1: @ebadf openat"));
    assert!(stdout.contains("group-1|thread-1: sh -c 'echo hello'"));
    assert!(stdout.contains("group-1|thread-2: @ebadf openat"));
    assert!(stdout.contains("group-1|thread-2: sh -c 'echo hello'"));
    assert!(!stdout.contains("EBADF"));
    assert!(!stdout.contains("hello\n"));
}

#[test]
fn test_multithreaded_shell_stress() {
    // Run 10 threads each doing an 'ls'
    let (ok, stdout, _) = run(&["-p", "-t", "10", "-s", "ls /"]);
    assert!(ok);

    // Verify we see output from all 10 threads
    for i in 1..=10 {
        assert!(
            stdout.contains(&format!("group-1|thread-{:02}:", i)),
            "Missing output from thread {}",
            i
        );
    }
}
#[test]
fn test_output_to_file() {
    let dir = tempfile::tempdir().unwrap();
    let out_file = dir.path().join("out.txt");

    let (ok, stdout, _) = run(&["-s", "echo hello world", "-o", out_file.to_str().unwrap()]);
    assert!(ok);
    assert!(!stdout.contains("hello world"));

    let content = std::fs::read_to_string(&out_file).unwrap();
    assert!(content.contains("hello world"));
}

#[test]
fn test_syscall_output_to_file() {
    let dir = tempfile::tempdir().unwrap();
    let out_file = dir.path().join("out.txt");

    let (ok, stdout, _) = run(&["-r", "ebadf openat", "-o", out_file.to_str().unwrap()]);
    assert!(ok);
    assert!(!stdout.contains("EBADF"));

    let content = std::fs::read_to_string(&out_file).unwrap();
    assert!(content.contains("EBADF"));
}

#[test]
fn test_syscall_error_to_stderr_not_file() {
    let dir = tempfile::tempdir().unwrap();
    let out_file = dir.path().join("out.txt");

    let (ok, _stdout, stderr) = run(&["-r", "ebadf nonexistent", "-o", out_file.to_str().unwrap()]);
    assert!(!ok);
    assert!(stderr.contains("invalid value 'nonexistent'"));

    let content = std::fs::read_to_string(&out_file).unwrap_or_default();
    assert!(!content.contains("invalid value 'nonexistent'"));
}
#[test]
fn test_output_to_fd() {
    // fd 1 is stdout
    let (ok, stdout, _) = run(&["-s", "echo hello fd", "-o", "1"]);
    assert!(ok);
    assert!(stdout.contains("hello fd"));

    // fd 2 is stderr
    let (ok, stdout, stderr) = run(&["-s", "echo hello fd 2", "-o", "2"]);
    assert!(ok);
    assert!(!stdout.contains("hello fd 2"));
    assert!(stderr.contains("hello fd 2"));
}
