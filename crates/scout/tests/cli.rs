use std::{env, path::Path};

use duct::cmd;

fn scout(args: &[&str]) -> duct::Expression {
    let bin = env::var("SCOUT_BIN_PATH")
        .or_else(|_| env::var("MIRAGE_SCOUT_PATH"))
        .unwrap_or_else(|_| {
            if Path::new("./scout").exists() {
                "./scout".to_string()
            } else {
                env!("CARGO_BIN_EXE_scout").to_string()
            }
        });
    cmd(bin, args)
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = scout(args)
        .stdout_capture()
        .stderr_capture()
        .unchecked()
        .run()
        .expect("failed to spawn scout");

    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();

    println!("COMMAND. args: {:?}, exit: {}", args, code);
    print!("STDOUT:\n{}", stdout);
    print!("STDERR:\n{}", stderr);

    (code, stdout, stderr)
}

const INFRA: i32 = 125;

#[test]
fn test_no_args_returns_125() {
    let (code, _, stderr) = run(&[]);
    assert_eq!(code, INFRA);
    assert!(stderr.contains("nothing to run"));
    assert!(stderr.contains("--help"));
}

#[test]
fn test_unknown_command_returns_125() {
    let (code, _, stderr) = run(&["foobar"]);
    assert_eq!(code, INFRA);
    assert!(stderr.contains("unrecognized routine"));
}

#[test]
fn test_missing_required_args_returns_125() {
    let (code, _, stderr) = run(&["openat2", "/tmp/test.txt"]);
    assert_eq!(code, INFRA);
    assert!(stderr.contains("requires 2 arguments"));
}

#[test]
fn test_help_returns_0() {
    let (code, stdout, _) = run(&["--help"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("Usage: scout"));
    assert!(stdout.contains("--routine"));
    assert!(stdout.contains("--script"));
}

// --- Trailing subcommand (no prefix) ---

#[test]
fn test_close_range() {
    let (code, stdout, _) = run(&["close_range", "1000", "1100", "0"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("close_range(1000, 1100, 0)"));
}

#[test]
fn test_close_range_invalid_flags_returns_125() {
    let (code, _, stderr) = run(&["close_range", "1000", "1100", "7"]);
    assert_eq!(code, INFRA);
    assert!(stderr.contains("Invalid close_range flags"));
}

#[test]
fn test_invalid_dirfd() {
    let (code, stdout, _) = run(&["openat", "--dirfd", "1000000", "test.txt"]);
    assert_eq!(code, 9);
    assert!(stdout.contains("EBADF"));
}

#[test]
fn test_invalid_dirfd_unlinkat() {
    let (code, stdout, _) = run(&["unlinkat", "--dirfd", "1000000", "test.txt"]);
    assert_eq!(code, 9);
    assert!(stdout.contains("EBADF"));
}

#[test]
fn test_unknown_routine_returns_125() {
    let (code, _, stderr) = run(&["nonexistent_routine"]);
    assert_eq!(code, INFRA);
    assert!(stderr.contains("unrecognized subcommand") || stderr.contains("nonexistent"));
}

#[test]
fn test_fstat_real_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.txt");
    std::fs::write(&file, "hello").unwrap();

    let (code, stdout, _) = run(&["fstat", &file.to_string_lossy()]);
    assert_eq!(code, 0);
    assert!(stdout.contains("fstat("));
    assert!(stdout.contains("ino="));
}

#[test]
fn test_fstat_nonexistent_file_returns_125() {
    let (code, _, stderr) = run(&["fstat", "/tmp/nonexistent_scout_xyz"]);
    assert_eq!(code, INFRA);
    assert!(stderr.contains("open"));
}

#[test]
fn test_fchmod_real_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.txt");
    std::fs::write(&file, "hello").unwrap();

    let (code, stdout, _) = run(&["fchmod", "755", &file.to_string_lossy()]);
    assert_eq!(code, 0);
    assert!(stdout.contains("fchmod("));
    assert!(stdout.contains("ok"));
}

#[test]
fn test_fchmod_nonexistent_file() {
    let (code, stdout, _) = run(&["fchmod", "644", "/tmp/nonexistent_fchmod_test_xyz"]);
    assert_ne!(code, 0);
    assert!(stdout.contains("ENOENT"));
}

#[test]
fn test_fchmod_negative_mode_returns_125() {
    let (code, _, stderr) = run(&["fchmod", "-1", "/tmp/test.txt"]);
    assert_eq!(code, INFRA);
    assert!(stderr.contains("unrecognized routine") || stderr.contains("invalid"));
}

#[test]
fn test_fchmod_random_text_mode_returns_125() {
    let (code, _, stderr) = run(&["fchmod", "abc", "/tmp/test.txt"]);
    assert_eq!(code, INFRA);
    assert!(stderr.contains("invalid file mode"));
}

#[test]
fn test_fchown_real_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.txt");
    std::fs::write(&file, "hello").unwrap();

    let uid = nix::unistd::getuid().as_raw();
    let gid = nix::unistd::getgid().as_raw();

    let (code, stdout, _) = run(&[
        "fchown",
        &uid.to_string(),
        &gid.to_string(),
        &file.to_string_lossy(),
    ]);
    assert_eq!(code, 0);
    assert!(stdout.contains("fchown("));
    assert!(stdout.contains("ok"));
}

#[test]
fn test_fchown_nonexistent_file() {
    let (code, stdout, _) = run(&["fchown", "0", "0", "/tmp/nonexistent_fchown_test_xyz"]);
    assert_ne!(code, 0);
    assert!(stdout.contains("ENOENT"));
}

#[test]
fn test_lchown_real_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.txt");
    std::fs::write(&file, "hello").unwrap();

    let uid = nix::unistd::getuid().as_raw();
    let gid = nix::unistd::getgid().as_raw();

    let (code, stdout, _) = run(&[
        "lchown",
        &uid.to_string(),
        &gid.to_string(),
        &file.to_string_lossy(),
    ]);
    assert_eq!(code, 0);
    assert!(stdout.contains("lchown("));
    assert!(stdout.contains("ok"));
}

#[test]
fn test_lchown_nonexistent_file() {
    let (code, stdout, _) = run(&["lchown", "0", "0", "/tmp/nonexistent_lchown_test_xyz"]);
    assert_ne!(code, 0);
    assert!(stdout.contains("ENOENT"));
}

#[test]
fn test_ftruncate_real_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.txt");
    std::fs::write(&file, "hello world").unwrap();

    let (code, stdout, _) = run(&["ftruncate", "5", &file.to_string_lossy()]);
    assert_eq!(code, 0);
    assert!(stdout.contains("ftruncate("));
    assert!(stdout.contains("ok"));

    let metadata = std::fs::metadata(&file).unwrap();
    assert_eq!(metadata.len(), 5);
}

#[test]
fn test_ftruncate_nonexistent_file() {
    let (code, stdout, _) = run(&["ftruncate", "100", "/tmp/nonexistent_ftruncate_test_xyz"]);
    assert_ne!(code, 0);
    assert!(stdout.contains("ENOENT"));
}

#[test]
fn test_fallocate_real_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.txt");
    std::fs::write(&file, "hello").unwrap();

    let (code, stdout, _) = run(&["fallocate", "4096", &file.to_string_lossy()]);
    assert_eq!(code, 0);
    assert!(stdout.contains("fallocate("));
    assert!(stdout.contains("ok"));

    let metadata = std::fs::metadata(&file).unwrap();
    assert!(metadata.len() >= 4096);
}

#[test]
fn test_fallocate_nonexistent_file() {
    let (code, stdout, _) = run(&["fallocate", "4096", "/tmp/nonexistent_fallocate_test_xyz"]);
    assert_ne!(code, 0);
    assert!(stdout.contains("ENOENT"));
}

#[test]
fn test_access_real_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.txt");
    std::fs::write(&file, "hello").unwrap();

    let (code, stdout, _) = run(&["access", &file.to_string_lossy(), "4"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("access("));
}

#[test]
fn test_access_nonexistent_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("nonexistent.txt");

    let (code, stdout, _) = run(&["access", &file.to_string_lossy(), "4"]);
    assert_ne!(code, 0);
    assert!(stdout.contains("ENOENT"));
}

#[test]
fn test_access_invalid_mode_returns_125() {
    let (code, _, stderr) = run(&["access", "/tmp/test.txt", "8"]);
    assert_eq!(code, INFRA);
    assert!(stderr.contains("Failed to parse arguments for routine access"));
}

#[test]
fn test_rename_real_files() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src.txt");
    let dst = dir.path().join("dst.txt");
    std::fs::write(&src, "data").unwrap();

    let (code, _, _) = run(&["rename", &src.to_string_lossy(), &dst.to_string_lossy()]);
    assert_eq!(code, 0);
    assert!(!src.exists());
    assert!(dst.exists());
}

#[test]
fn test_rename_nonexistent_src_returns_125() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("noexist.txt");
    let dst = dir.path().join("dst.txt");

    let (code, _, stderr) = run(&["rename", &src.to_string_lossy(), &dst.to_string_lossy()]);
    assert_eq!(code, INFRA);
    assert!(stderr.contains("rename failed"));
}

#[test]
fn test_utime_real_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.txt");
    std::fs::write(&file, "hello").unwrap();

    let (code, _, _) = run(&["utime", &file.to_string_lossy(), "1234567890"]);
    assert_eq!(code, 0);
}

#[test]
fn test_utime_nonexistent_file_returns_125() {
    let (code, _, stderr) = run(&["utime", "/tmp/nonexistent_scout_xyz", "1234567890"]);
    assert_eq!(code, INFRA);
    assert!(stderr.contains("utimensat failed"));
}

#[test]
fn test_openat2_real_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.txt");
    std::fs::write(&file, "original").unwrap();

    let (code, stdout, _) = run(&["openat2", &file.to_string_lossy(), "66"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("FD:"));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "modified");
}

#[test]
fn test_openat2_invalid_flags_returns_125() {
    let (code, _, stderr) = run(&["openat2", "/tmp/test.txt", "abc"]);
    assert_eq!(code, INFRA);
    assert!(stderr.contains("Failed to parse arguments for routine openat2"));
}

#[test]
fn test_openat2_bad_flags_returns_125() {
    let (code, _, stderr) = run(&["openat2", "/tmp/test.txt", "0"]);
    assert_eq!(code, INFRA);
    assert!(stderr.contains("openat2 requires O_RDWR or O_WRONLY with O_CREAT"));
}

#[test]
fn test_openat2_out_of_range_flags_returns_125() {
    let (code, _, stderr) = run(&["openat2", "/tmp/test.txt", "5000000000"]);
    assert_eq!(code, INFRA);
    assert!(stderr.contains("Failed to parse arguments for routine openat2"));
}

// --- -r (syscall) ---

#[test]
fn test_c_multiple_syscalls() {
    let (code, stdout, _) = run(&["-r", "openat --dirfd 1000000 test.txt", "-s", "true"]);
    assert_eq!(code, 9);
    assert!(stdout.contains("EBADF"));
}

#[test]
fn test_shell_failure_stops_sequence() {
    let (code, _, _) = run(&["-s", "exit 1", "-r", "openat --dirfd 1000000 test.txt"]);
    assert_eq!(code, 1);
}

#[test]
fn test_c_syscall_close_range() {
    let (code, stdout, _) = run(&["-r", "close_range 1000 1100 0"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("close_range(1000, 1100, 0)"));
}

#[test]
fn test_c_syscall_long_form() {
    let (code, stdout, _) = run(&["--routine", "close_range 1000 1100 0"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("close_range(1000, 1100, 0)"));
}

#[test]
fn test_c_syscall_bad_command_returns_125() {
    let (code, _, stderr) = run(&["-r", "nonexistent_cmd"]);
    assert_eq!(code, INFRA);
    assert!(
        stderr.contains("error: unrecognized subcommand") || stderr.contains("nonexistent_cmd")
    );
}

#[test]
fn test_c_syscall_bad_args_returns_125() {
    let (code, _, stderr) = run(&["-r", "openat2 /tmp/test.txt"]);
    assert_eq!(code, INFRA);
    assert!(stderr.contains("requires 2 arguments"));
}

// --- -s (shell) ---

#[test]
fn test_c_shell_simple() {
    let (code, stdout, _) = run(&["-s", "echo hello world"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("hello world"));
}

#[test]
fn test_shell_exit_code_forwarded() {
    let (code, _, _) = run(&["-s", "exit 42"]);
    assert_eq!(code, 42);
}

#[test]
fn test_c_shell_empty_returns_125() {
    let (code, _, stderr) = run(&["-s", "   "]);
    assert_eq!(code, INFRA);
    assert!(stderr.contains("Empty"));
}

// --- Interleaved syscalls and shell ---

#[test]
fn test_interleaved_syscall_shell_syscall() {
    let (code, stdout, _) = run(&[
        "-r",
        "openat --dirfd 1000000 test.txt",
        "-s",
        "echo middle",
        "-s",
        "true",
    ]);
    assert_eq!(code, 9);
    assert!(stdout.contains("EBADF"));
}

#[test]
fn test_interleaved_shell_routine_shell() {
    let (code, stdout, _) = run(&[
        "-s",
        "echo first",
        "-r",
        "openat --dirfd 1000000 test.txt",
        "-s",
        "true",
    ]);
    assert_eq!(code, 9);
    assert!(stdout.contains("first"));
    assert!(stdout.contains("EBADF"));
}

#[test]
fn test_interleaved_execs_and_trailing_subcommand() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.txt");
    std::fs::write(&file, "hello").unwrap();

    let (code, stdout, _) = run(&[
        "-s",
        "echo before",
        "-r",
        "openat --dirfd 1000000 test.txt",
        "fstat",
        &file.to_string_lossy(),
    ]);
    assert_eq!(code, 9);
    assert!(stdout.contains("before"));
    assert!(stdout.contains("EBADF"));
}

// --- --group threading tests ---

#[test]
fn test_group_no_flags_backwards_compat() {
    let (code, stdout, _) = run(&["-s", "echo a", "-s", "echo b"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("a"));
    assert!(stdout.contains("b"));
}

#[test]
fn test_group_two_groups_parallel() {
    let (code, stdout, _) = run(&[
        "--group",
        "-s",
        "echo group0",
        "--group",
        "-s",
        "echo group1",
    ]);
    assert_eq!(code, 0);
    assert!(stdout.contains("group0"));
    assert!(stdout.contains("group1"));
}

#[test]
fn test_group_implicit_plus_explicit() {
    let (code, stdout, _) = run(&["-s", "echo implicit", "--group", "-s", "echo explicit"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("implicit"));
    assert!(stdout.contains("explicit"));
}

#[test]
fn test_group_three_groups() {
    let (code, stdout, _) = run(&[
        "-s",
        "echo first",
        "--group",
        "-s",
        "echo second",
        "--group",
        "-s",
        "echo third",
    ]);
    assert_eq!(code, 0);
    assert!(stdout.contains("first"));
    assert!(stdout.contains("second"));
    assert!(stdout.contains("third"));
}

#[test]
fn test_trailing_subcommand_implicit_group() {
    let (code, stdout, _) = run(&[
        "--group",
        "-s",
        "echo parallel",
        "close_range",
        "1000",
        "1100",
        "0",
    ]);
    assert_eq!(code, 0);
    assert!(stdout.contains("parallel"));
    assert!(stdout.contains("close_range(1000, 1100, 0)"));
}

#[test]
fn test_group_multiple_commands_per_group() {
    let (code, stdout, _) = run(&[
        "--group", "-s", "echo a", "-s", "echo b", "--group", "-s", "echo c",
    ]);
    assert_eq!(code, 0);
    assert!(stdout.contains("a"));
    assert!(stdout.contains("b"));
    assert!(stdout.contains("c"));
}

#[test]
fn test_group_fail_fast() {
    let (code, _, _) = run(&[
        "--group",
        "-s",
        "exit 1",
        "--group",
        "-s",
        "echo should_not_run",
    ]);
    assert_eq!(code, 1);
}

#[test]
fn test_trailing_subcommand_implicit_group_and_bare_script() {
    let (code, stdout, _) = run(&[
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
    assert_eq!(code, 0);
    assert!(stdout.contains("bare"));
    assert!(stdout.contains("grouped"));
    assert!(stdout.contains("close_range(1000, 1100, 0)"));
}

// --- Dry Run Tests (-n / --dry-run) ---

#[test]
fn test_dry_run_single_command() {
    let (code, stdout, _) = run(&["-n", "-p", "-r", "openat --dirfd 1000000 test.txt"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("group-1|main: @openat --dirfd 1000000 test.txt"));
    assert!(!stdout.contains("EBADF"));
}

#[test]
fn test_dry_run_threaded() {
    let (code, stdout, _) = run(&[
        "-n",
        "-p",
        "--group",
        "--threads",
        "2",
        "-r",
        "openat --dirfd 1000000 test.txt",
        "-s",
        "echo hello",
    ]);
    assert_eq!(code, 0);
    assert!(stdout.contains("group-1|thread-1: @openat --dirfd 1000000 test.txt"));
    assert!(stdout.contains("group-1|thread-1: sh -ec 'echo hello'"));
    assert!(stdout.contains("group-1|thread-2: @openat --dirfd 1000000 test.txt"));
    assert!(stdout.contains("group-1|thread-2: sh -ec 'echo hello'"));
    assert!(!stdout.contains("EBADF"));
    assert!(!stdout.contains("hello\n"));
}

#[test]
fn test_multithreaded_shell_stress() {
    let (code, stdout, _) = run(&["-p", "-t", "10", "-s", "ls /"]);
    assert_eq!(code, 0);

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

    let (code, stdout, _) = run(&["-s", "echo hello world", "-o", out_file.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(!stdout.contains("hello world"));

    let content = std::fs::read_to_string(&out_file).unwrap();
    assert!(content.contains("hello world"));
}

#[test]
fn test_syscall_output_to_file() {
    let dir = tempfile::tempdir().unwrap();
    let out_file = dir.path().join("out.txt");

    let (code, stdout, _) = run(&[
        "-r",
        "openat --dirfd 1000000 test.txt",
        "-o",
        out_file.to_str().unwrap(),
    ]);
    assert_eq!(code, 9);
    assert!(!stdout.contains("EBADF"));

    let content = std::fs::read_to_string(&out_file).unwrap();
    assert!(content.contains("EBADF"));
}

#[test]
fn test_syscall_error_to_stderr_not_file() {
    let dir = tempfile::tempdir().unwrap();
    let out_file = dir.path().join("out.txt");

    let (code, _stdout, stderr) = run(&[
        "-r",
        "nonexistent_routine",
        "-o",
        out_file.to_str().unwrap(),
    ]);
    assert_eq!(code, INFRA);
    assert!(stderr.contains("unrecognized subcommand") || stderr.contains("nonexistent"));

    let content = std::fs::read_to_string(&out_file).unwrap_or_default();
    assert!(!content.contains("unrecognized") && !content.contains("nonexistent"));
}
#[test]
fn test_output_to_fd() {
    let (code, stdout, _) = run(&["-s", "echo hello fd", "-o", "1"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("hello fd"));

    let (code, stdout, stderr) = run(&["-s", "echo hello fd 2", "-o", "2"]);
    assert_eq!(code, 0);
    assert!(!stdout.contains("hello fd 2"));
    assert!(stderr.contains("hello fd 2"));
}

// --- --timeout Tests ---

#[test]
fn test_timeout_default() {
    let (code, stdout, _) = run(&["--help"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("--timeout"));
    assert!(stdout.contains("-T"));
}

#[test]
fn test_timeout_expires_returns_125() {
    let (code, _, stderr) = run(&["-T", "1", "-s", "sleep 10"]);
    assert_eq!(code, INFRA);
    assert!(stderr.contains("timed out") || stderr.contains("TIMEOUT"));
}

#[test]
fn test_timeout_long_enough() {
    let (code, stdout, _) = run(&["-T", "10", "-s", "echo done"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("done"));
}

// --- Script preservation tests ---

#[test]
fn test_script_preserves_dollar_parens() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("next_id");
    let p = path.to_str().unwrap();
    let script = format!(r#"echo "ABC123" >"{p}" && ID=$(cat "{p}") && echo "got $ID""#);
    let (code, out, _) = run(&["-s", &script]);
    assert_eq!(code, 0);
    assert_eq!(out, "got ABC123\n");
}

#[test]
fn test_script_preserves_single_quotes() {
    let script = r#"echo "it's alive"; echo 'single $HOME'"#;
    let (code, _, _) = run(&["-s", script]);
    assert_eq!(code, 0);
}

#[test]
fn test_script_preserves_backticks() {
    let script = r#"RESULT=`echo hello`; echo "$RESULT""#;
    let (code, stdout, _) = run(&["-s", script]);
    assert_eq!(code, 0);
    assert!(stdout.contains("hello"));
}

#[test]
fn test_script_preserves_complex_shell() {
    let script = r#"
stress_worker() {
    ID=$1
    echo "worker $ID started"
    for i in 1 2 3; do
        echo "worker $ID: item $i"
    done
    echo "worker $ID done"
}
stress_worker 42
"#;
    let (code, stdout, _) = run(&["-s", script]);
    assert_eq!(code, 0);
    assert!(stdout.contains("worker 42 started"));
    assert!(stdout.contains("worker 42: item 1"));
    assert!(stdout.contains("worker 42: item 3"));
    assert!(stdout.contains("worker 42 done"));
}

#[test]
fn test_script_preserves_newlines_and_special_chars() {
    let script = "echo 'line1'\necho 'line2'\necho \"dollar: \\$HOME\"\n";
    let (code, stdout, _) = run(&["-s", script]);
    assert_eq!(code, 0);
    assert!(stdout.contains("line1"));
    assert!(stdout.contains("line2"));
}

#[test]
fn test_script_e2e_threading_stress_verbatim() {
    let script = r#"
stress_worker() {
    ID=$1
    BASE="/work/w_$ID"

    mkdir -p "$BASE/deep/a/b/c/d/e" 2>&1 || { echo "P1 mkdir fail"; exit 1; }

    echo "payload_${ID}_alpha" > "$BASE/deep/a/file_a.txt" 2>&1    || { echo "P2a write fail"; exit 1; }
    echo "payload_${ID}_beta"  > "$BASE/deep/a/b/file_b.txt" 2>&1  || { echo "P2b write fail"; exit 1; }
    echo "payload_${ID}_gamma" > "$BASE/deep/a/b/c/file_c.txt" 2>&1|| { echo "P2c write fail"; exit 1; }

    grep -q "payload_${ID}_alpha" "$BASE/deep/a/file_a.txt" 2>&1     || { echo "P2 verify-a fail"; exit 1; }
    grep -q "payload_${ID}_beta"  "$BASE/deep/a/b/file_b.txt" 2>&1   || { echo "P2 verify-b fail"; exit 1; }
    grep -q "payload_${ID}_gamma" "$BASE/deep/a/b/c/file_c.txt" 2>&1 || { echo "P2 verify-c fail"; exit 1; }

    ln -s "$BASE/deep/a/file_a.txt" "$BASE/link_to_a" 2>&1               || { echo "P3a symlink fail"; exit 1; }
    ln -s "$BASE/link_to_a"         "$BASE/link_chain_2" 2>&1             || { echo "P3b symlink fail"; exit 1; }
    ln -s "$BASE/link_chain_2"      "$BASE/link_chain_3" 2>&1             || { echo "P3c symlink fail"; exit 1; }
    ln -s "$BASE/deep/a/b/c"        "$BASE/dir_link" 2>&1                 || { echo "P3d symlink fail"; exit 1; }

    grep -q "payload_${ID}_alpha" "$BASE/link_chain_3" 2>&1                 || { echo "P3 verify-chain fail"; exit 1; }
    test -L "$BASE/dir_link" 2>&1                                           || { echo "P3 verify-dirlink fail"; exit 1; }
    LINK1=$(readlink "$BASE/link_to_a" 2>&1)    || { echo "P3 readlink1 fail"; exit 1; }
    LINK2=$(readlink "$BASE/link_chain_2" 2>&1) || { echo "P3 readlink2 fail"; exit 1; }
    LINK3=$(readlink "$BASE/link_chain_3" 2>&1) || { echo "P3 readlink3 fail"; exit 1; }

    test -f "$BASE/deep/a/file_a.txt" 2>&1   || { echo "P4 test-f fail"; exit 1; }
    test -d "$BASE/deep/a/b/c/d/e" 2>&1      || { echo "P4 test-d fail"; exit 1; }
    test -L "$BASE/link_to_a" 2>&1           || { echo "P4 test-L fail"; exit 1; }
    test -r "$BASE/deep/a/file_a.txt" 2>&1   || { echo "P4 test-r fail"; exit 1; }

    mv "$BASE/deep/a/file_a.txt" "$BASE/deep/a/file_a_moved.txt" 2>&1  || { echo "P5a rename fail"; exit 1; }
    mv "$BASE/deep/a/b/file_b.txt" "$BASE/deep/file_b_up.txt" 2>&1     || { echo "P5b rename fail"; exit 1; }
    test -f "$BASE/deep/a/file_a_moved.txt" 2>&1  || { echo "P5 verify-a fail"; exit 1; }
    test -f "$BASE/deep/file_b_up.txt" 2>&1       || { echo "P5 verify-b fail"; exit 1; }
    test ! -f "$BASE/deep/a/file_a.txt" 2>&1      || { echo "P5 old-a exists"; exit 1; }
    test ! -f "$BASE/deep/a/b/file_b.txt" 2>&1    || { echo "P5 old-b exists"; exit 1; }

    (
        cd "$BASE/deep/a/b/c" 2>&1; cd_rc=$?
        if [ $cd_rc -ne 0 ]; then echo "P6 chdir fail (exit=$cd_rc)"; exit 1; fi
        CWD=$(pwd)
        echo "$CWD" | grep -q "/work/w_${ID}/deep/a/b/c" 2>&1 || { echo "P6 getcwd fail: got $CWD"; exit 1; }
        echo "rel_data" > ./rel_file.txt 2>&1 || { echo "P6 rel-write fail"; exit 1; }
        ls ./rel_file.txt 2>&1; ls_rc=$?
        if [ $ls_rc -ne 0 ]; then echo "P6 ls-rel fail (exit=$ls_rc)"; exit 1; fi
        rm ./rel_file.txt 2>&1 || { echo "P6 rel-rm fail"; exit 1; }
    ) || exit 1

    COW_DIR="/work/cow_$ID"
    grep -q "original_$ID" "$COW_DIR/immutable.txt" 2>&1; grep_rc=$?
    if [ $grep_rc -ne 0 ]; then echo "P7 lower-read fail (exit=$grep_rc)"; exit 1; fi
    echo "mutated_$ID" > "$COW_DIR/immutable.txt" 2>&1   || { echo "P7 cow-write fail"; exit 1; }
    grep -q "mutated_$ID" "$COW_DIR/immutable.txt" 2>&1; grep2_rc=$?
    if [ $grep2_rc -ne 0 ]; then echo "P7 cow-verify fail (exit=$grep2_rc)"; exit 1; fi

    echo "I am modified $ID" > "/work/shared_arena/base_cow_$ID.txt" 2>&1 || { echo "P7b cow-write fail"; exit 1; }
    grep -q "I am modified $ID" "/work/shared_arena/base_cow_$ID.txt" 2>&1 || { echo "P7c cow-verify fail"; exit 1; }

    echo "worker_${ID}" > "/work/shared_arena/overlay_$ID.txt" 2>&1 || { echo "P8 shared-write fail"; exit 1; }
    LISTING=$(ls -a /work/shared_arena/); ls_rc=$?
    if [ $ls_rc -ne 0 ]; then
        echo "P8 ls fail (exit=$ls_rc)" >&2
        exit 1
    fi

    echo "$LISTING" | grep -q "^\.$" 2>&1 || { echo "P8 missing ."; exit 1; }
    echo "$LISTING" | grep -q "^\.\.$" 2>&1 || { echo "P8 missing .."; exit 1; }

    for i in $(seq 1 50); do
        echo "$LISTING" | grep -q "base_${i}.txt" || { echo "P8 lower-entry fail: base_${i}.txt missing"; exit 1; }
    done
    echo "$LISTING" | grep -q "overlay_${ID}.txt" || { echo "P8 upper-entry fail"; exit 1; }
    echo "$LISTING" | grep -q "base_cow_${ID}.txt" || { echo "P8 cow-entry fail: base_cow_${ID}.txt missing"; exit 1; }

    grep -q "base_data_1" /work/shared_arena/base_1.txt 2>&1 || { echo "P8 content fail: base_1.txt wrong"; exit 1; }
    grep -q "I am modified $ID" "/work/shared_arena/base_cow_$ID.txt" 2>&1 || { echo "P8 cow content fail"; exit 1; }

    rm "$BASE/link_to_a" "$BASE/link_chain_2" "$BASE/link_chain_3" "$BASE/dir_link" 2>/dev/null
    rm "$BASE/deep/a/file_a_moved.txt" 2>/dev/null
    rm "$BASE/deep/file_b_up.txt" 2>/dev/null
    rm "$BASE/deep/a/b/c/file_c.txt" 2>/dev/null
    rmdir "$BASE/deep/a/b/c/d/e" "$BASE/deep/a/b/c/d" "$BASE/deep/a/b/c" \
        "$BASE/deep/a/b" "$BASE/deep/a" "$BASE/deep" "$BASE" 2>/dev/null || true

    echo "chmod_test" > "/work/shared_arena/chmod_$ID.txt" 2>&1 || { echo "P10 write fail"; exit 1; }
    chmod 755 "/work/shared_arena/chmod_$ID.txt" 2>&1; chmod_rc=$?
    if [ $chmod_rc -ne 0 ]; then echo "P10 chmod fail (exit=$chmod_rc)"; exit 1; fi

    LOCK_DIR="/work/shared_arena/contention/lock"
    while true; do
        mkdir_exit=0
        mkdir "$LOCK_DIR" 2>/dev/null || mkdir_exit=$?
        if [ $mkdir_exit -eq 0 ]; then
            echo "$ID" > "$LOCK_DIR/owner" 2>/dev/null
            actual_owner=$(cat "$LOCK_DIR/owner" 2>/dev/null)
            if [ "$actual_owner" != "$ID" ]; then
                echo "P11 DOUBLE-ACQUIRE BUG: Worker $ID acquired lock but owner is $actual_owner!" >&2
                exit 1
            fi
            rm "$LOCK_DIR/owner" 2>/dev/null
            rmdir "$LOCK_DIR" 2>/dev/null
            break
        fi
    done

    ln -s "$BASE/loop2" "$BASE/loop1" 2>/dev/null
    ln -s "$BASE/loop1" "$BASE/loop2" 2>/dev/null
    if cat "$BASE/loop1" > /dev/null 2>&1; then
        echo "P12 loop fail (did not return error)"
        exit 1
    fi
}

while true; do
    mkdir /work/.id_lock 2>/dev/null || continue
    ID=$(cat /work/.next_id)
    ID=$((ID + 1))
    echo $ID > /work/.next_id
    rmdir /work/.id_lock
    break
done
stress_worker $ID
"#;

    let (code, stdout, stderr) = run(&["-n", "-s", script]);
    assert_eq!(
        code, 0,
        "e2e_threading stress script should parse correctly: {:?}",
        stderr
    );
    assert!(stdout.contains("stress_worker"));
}

// --- exec routine exit code propagation ---

#[test]
fn test_exec_execve_true() {
    let (code, stdout, _) = run(&["exec", "execve", "/bin/true"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("exit(0)"));
}

#[test]
fn test_exec_execve_false() {
    let (code, stdout, _) = run(&["exec", "execve", "/bin/false"]);
    assert_eq!(code, 1);
    assert!(stdout.contains("exit(1)"));
}

#[test]
fn test_exec_execveat_true() {
    let (code, stdout, _) = run(&["exec", "execveat", "/bin/true"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("exit(0)"));
}

#[test]
fn test_exec_execveat_false() {
    let (code, stdout, _) = run(&["exec", "execveat", "/bin/false"]);
    assert_eq!(code, 1);
    assert!(stdout.contains("exit(1)"));
}

#[test]
fn test_exec_execve_nonexistent_returns_127() {
    let (code, stdout, _) = run(&["exec", "execve", "/nonexistent_binary_xyz"]);
    assert_eq!(code, 127);
    assert!(stdout.contains("exit(127)"));
}

#[test]
fn test_exec_execveat_nonexistent_returns_127() {
    let (code, stdout, _) = run(&["exec", "execveat", "/nonexistent_binary_xyz"]);
    assert_eq!(code, 127);
    assert!(stdout.contains("exit(127)"));
}

#[test]
fn test_exec_execve_ls_output() {
    let (code, stdout, _) = run(&["exec", "execve", "/bin/ls", "-1", "/"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("bin"));
    assert!(stdout.contains("dev"));
}

// --- First-failure propagation and abort ---

#[test]
fn test_shell_abort_on_first_failure_propagates_exit_code() {
    let (code, stdout, _) = run(&["-s", "exit 42", "-s", "echo should_not_appear"]);
    assert_eq!(code, 42);
    assert!(!stdout.contains("should_not_appear"));
}

#[test]
fn test_shell_abort_after_routine_failure() {
    let (code, stdout, _) = run(&["-r", "exec execve /bin/false", "-s", "echo after_failure"]);
    assert_eq!(code, 1);
    assert!(!stdout.contains("after_failure"));
}

#[test]
fn test_routine_abort_after_shell_failure() {
    let (code, stdout, _) = run(&["-s", "exit 7", "-r", "getpid"]);
    assert_eq!(code, 7);
    assert!(!stdout.contains("getpid"));
}

#[test]
fn test_first_failure_in_interleaved_sequence() {
    let (code, stdout, _) = run(&[
        "-s",
        "echo first",
        "-s",
        "exit 3",
        "-s",
        "echo third",
        "-r",
        "getpid",
    ]);
    assert_eq!(code, 3);
    assert!(stdout.contains("first"));
    assert!(!stdout.contains("third"));
    assert!(!stdout.contains("getpid"));
}

#[test]
fn test_routine_failure_propagates_exit_127() {
    let (code, stdout, _) = run(&[
        "-r",
        "exec execve /nonexistent_binary_xyz",
        "-s",
        "echo should_not_appear",
    ]);
    assert_eq!(code, 127);
    assert!(!stdout.contains("should_not_appear"));
}

#[test]
fn test_shell_custom_exit_code_forwarded() {
    let (code, _, _) = run(&["-s", "exit 99"]);
    assert_eq!(code, 99);
}

#[test]
fn test_truncate_real_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.txt");
    std::fs::write(&file, "hello world").unwrap();

    let (code, stdout, _) = run(&["truncate", "5", &file.to_string_lossy()]);
    assert_eq!(code, 0);
    assert!(stdout.contains("truncate("));
    assert!(stdout.contains("ok"));

    let metadata = std::fs::metadata(&file).unwrap();
    assert_eq!(metadata.len(), 5);
}

#[test]
fn test_truncate_nonexistent_file() {
    let (code, stdout, _) = run(&["truncate", "100", "/tmp/nonexistent_truncate_test_xyz"]);
    assert_ne!(code, 0);
    assert!(stdout.contains("ENOENT"));
}
