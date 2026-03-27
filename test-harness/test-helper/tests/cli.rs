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
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn test_no_args_shows_usage() {
    let (ok, stdout, _) = run(&[]);
    assert!(!ok);
    assert!(stdout.contains("Usage:") || stdout.contains("test-helper"));
}

#[test]
fn test_unknown_command_fails() {
    let (ok, _, stderr) = run(&["foobar"]);
    assert!(!ok);
    assert!(stderr.contains("unrecognized subcommand"));
}

#[test]
fn test_missing_required_args_fails() {
    let (ok, _, stderr) = run(&["openat2", "/tmp/test.txt"]);
    assert!(!ok);
    assert!(stderr.contains("required"));
}

#[test]
fn test_help_shows_usage() {
    let (ok, stdout, _) = run(&["--help"]);
    assert!(ok);
    assert!(stdout.contains("test-helper"));
    assert!(stdout.contains("openat2"));
    assert!(stdout.contains("rename"));
    assert!(stdout.contains("access"));
    assert!(stdout.contains("utime"));
    assert!(stdout.contains("close-range"));
    assert!(stdout.contains("ebadf"));
    assert!(stdout.contains("fstat"));
    assert!(stdout.contains("@"));
}

// --- Trailing subcommand (no prefix) ---

#[test]
fn test_close_range_alias_accepted() {
    let (ok, _, _) = run(&["close_range", "1000", "1100", "0"]);
    assert!(ok, "close_range snake_case alias should work");
}

#[test]
fn test_close_range_kebab() {
    let (ok, stdout, _) = run(&["close-range", "1000", "1100", "0"]);
    assert!(ok, "close-range kebab-case should work");
    assert!(stdout.contains("close_range(1000, 1100, 0)"));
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
    assert!(stderr.contains("unknown syscall for ebadf test"));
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
    assert!(stderr.contains("Failed to parse 'flags' as u64"));
}

#[test]
fn test_openat2_bad_flags_fails() {
    let (ok, _, stderr) = run(&["openat2", "/tmp/test.txt", "0"]);
    assert!(!ok);
    assert!(stderr.contains("openat2 requires O_RDWR or O_WRONLY with O_CREAT"));
}

// --- -c with @ prefix (syscall) ---

#[test]
fn test_c_syscall_ebadf() {
    let (ok, stdout, _) = run(&["-c", "@ebadf openat"]);
    assert!(ok);
    assert!(stdout.contains("EBADF"));
}

#[test]
fn test_c_syscall_with_space() {
    let (ok, stdout, _) = run(&["-c", "@ ebadf openat"]);
    assert!(ok);
    assert!(stdout.contains("EBADF"));
}

#[test]
fn test_c_syscall_close_range() {
    let (ok, stdout, _) = run(&["-c", "@close_range 1000 1100 0"]);
    assert!(ok);
    assert!(stdout.contains("close_range(1000, 1100, 0)"));
}

#[test]
fn test_c_syscall_long_form() {
    let (ok, stdout, _) = run(&["--command", "@close_range 1000 1100 0"]);
    assert!(ok);
    assert!(stdout.contains("close_range(1000, 1100, 0)"));
}

#[test]
fn test_c_syscall_bad_command_fails() {
    let (ok, _, stderr) = run(&["-c", "@nonexistent_cmd"]);
    assert!(!ok);
    assert!(stderr.contains("unrecognized") || stderr.contains("nonexistent_cmd"));
}

#[test]
fn test_c_syscall_bad_args_fails() {
    let (ok, _, stderr) = run(&["-c", "@openat2 /tmp/test.txt"]);
    assert!(!ok);
    assert!(stderr.contains("required"));
}

#[test]
fn test_c_syscall_empty_after_at_fails() {
    let (ok, _, stderr) = run(&["-c", "@"]);
    assert!(!ok);
    assert!(stderr.contains("did not specify"));
}

#[test]
fn test_c_syscall_whitespace_after_at_fails() {
    let (ok, _, stderr) = run(&["-c", "@   "]);
    assert!(!ok);
    assert!(stderr.contains("did not specify"));
}

// --- -c with no prefix (shell) ---

#[test]
fn test_c_shell_simple() {
    let (ok, stdout, _) = run(&["-c", "echo hello world"]);
    assert!(ok);
    assert!(stdout.contains("hello world"));
}

#[test]
fn test_shell_exit_code_fails() {
    let (ok, _, stderr) = run(&["-c", "exit 42"]);
    assert!(!ok);
    assert!(stderr.contains("exited with code"));
}

#[test]
fn test_c_shell_empty_fails() {
    let (ok, _, stderr) = run(&["-c", "   "]);
    assert!(!ok);
    assert!(stderr.contains("empty"));
}

// --- Interleaved @syscalls and shell in -c ---

#[test]
fn test_interleaved_syscall_shell_syscall() {
    let (ok, stdout, _) = run(&[
        "-c",
        "@ebadf openat",
        "-c",
        "echo middle",
        "-c",
        "@ebadf unlinkat",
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
fn test_interleaved_shell_syscall_shell() {
    let (ok, stdout, _) = run(&["-c", "echo first", "-c", "@ebadf openat", "-c", "echo last"]);
    assert!(ok);
    let first = stdout.find("first").unwrap();
    let ebadf = stdout.find("EBADF").unwrap();
    let last = stdout.find("last").unwrap();
    assert!(first < ebadf);
    assert!(ebadf < last);
}

#[test]
fn test_interleaved_with_trailing_subcommand() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.txt");
    std::fs::write(&file, "hello").unwrap();

    let (ok, stdout, _) = run(&[
        "-c",
        "echo before",
        "-c",
        "@ebadf openat",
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
    let (ok, stdout, _) = run(&["-c", "@ebadf openat", "-c", "@ebadf unlinkat"]);
    assert!(ok);
    assert!(stdout.contains("EBADF"));
}

#[test]
fn test_shell_failure_stops_sequence() {
    let (ok, _, stderr) = run(&["-c", "exit 1", "-c", "@ebadf openat"]);
    assert!(!ok);
    assert!(stderr.contains("exited with code"));
}
