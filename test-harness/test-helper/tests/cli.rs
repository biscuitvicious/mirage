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

    //    if !ok {
    println!("COMMAND FAILED. args: {:?}", args);
    print!("STDOUT:\n{}", stdout);
    print!("STDERR:\n{}", stderr);
    //    }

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
fn test_close_range() {
    let (ok, stdout, _) = run(&["close_range", "1000", "1100", "0"]);
    assert!(ok, "close_range should work");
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
    assert!(!ok); // Non-zero exit for ENOENT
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
    assert!(stderr.contains("exit code: 42"));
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
    assert!(stderr.contains("exit code: 1"));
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
    assert!(stderr.contains("exit code: 1"));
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
    let (ok, stdout, _) = run(&["-n", "-p", "-r", "ebadf openat"]);
    assert!(ok);
    assert!(stdout.contains("group-1|main: @ebadf openat"));
    assert!(!stdout.contains("EBADF")); // Shouldn't actually run
}

#[test]
fn test_dry_run_threaded() {
    let (ok, stdout, _) = run(&[
        "-n",
        "-p",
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

// --- --timeout Tests ---

#[test]
fn test_timeout_default() {
    let (ok, stdout, _) = run(&["--help"]);
    assert!(ok);
    assert!(stdout.contains("--timeout"));
    assert!(stdout.contains("-T"));
}

#[test]
fn test_timeout_expires_script() {
    let (ok, stdout, stderr) = run(&["-T", "1", "-s", "sleep 10"]);
    assert!(!ok);
    assert!(stderr.contains("timed out") || stderr.contains("TIMEOUT"));
}

#[test]
fn test_timeout_long_enough() {
    let (ok, stdout, _) = run(&["-T", "10", "-s", "echo done"]);
    assert!(ok);
    assert!(stdout.contains("done"));
}

// --- Script preservation tests ---

#[test]
fn test_script_preserves_dollar_parens() {
    let script = r#"ID=$(cat /tmp/next_id); echo "got $ID""#;
    let (ok, stdout, _) = run(&["-s", script]);
    assert!(ok, "script with $() should succeed");
}

#[test]
fn test_script_preserves_single_quotes() {
    let script = r#"echo "it's alive"; echo 'single $HOME'"#;
    let (ok, stdout, _) = run(&["-s", script]);
    assert!(ok, "script with mixed quotes should succeed");
}

#[test]
fn test_script_preserves_backticks() {
    let script = r#"RESULT=`echo hello`; echo "$RESULT""#;
    let (ok, stdout, _) = run(&["-s", script]);
    assert!(ok, "script with backticks should succeed");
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
    let (ok, stdout, _) = run(&["-s", script]);
    assert!(ok, "complex multi-line script should succeed");
    assert!(stdout.contains("worker 42 started"));
    assert!(stdout.contains("worker 42: item 1"));
    assert!(stdout.contains("worker 42: item 3"));
    assert!(stdout.contains("worker 42 done"));
}

#[test]
fn test_script_preserves_newlines_and_special_chars() {
    let script = "echo 'line1'\necho 'line2'\necho \"dollar: \\$HOME\"\n";
    let (ok, stdout, _) = run(&["-s", script]);
    assert!(ok, "script with embedded newlines should succeed");
    assert!(stdout.contains("line1"));
    assert!(stdout.contains("line2"));
}

#[test]
fn test_script_e2e_threading_stress_verbatim() {
    // This is the exact same script used by tests/e2e_threading.rs::test_threading_stress_heavy_filesystem.
    // It exercises $() command substitution, functions, loops, complex quoting, and special chars.
    // If this fails, the test-helper is mangling the script content during parsing.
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
            sleep 0.01
            actual_owner=$(cat "$LOCK_DIR/owner" 2>/dev/null)
            if [ "$actual_owner" != "$ID" ]; then
                echo "P11 DOUBLE-ACQUIRE BUG: Worker $ID acquired lock but owner is $actual_owner!" >&2
                exit 1
            fi
            rm "$LOCK_DIR/owner" 2>/dev/null
            rmdir "$LOCK_DIR" 2>/dev/null
            break
        fi
        sleep 0.01
    done

    ln -s "$BASE/loop2" "$BASE/loop1" 2>/dev/null
    ln -s "$BASE/loop1" "$BASE/loop2" 2>/dev/null
    if cat "$BASE/loop1" > /dev/null 2>&1; then
        echo "P12 loop fail (did not return error)"
        exit 1
    fi
}

while true; do
    mkdir /work/.id_lock 2>/dev/null || { sleep 0.001; continue; }
    ID=$(cat /work/.next_id)
    ID=$((ID + 1))
    echo $ID > /work/.next_id
    rmdir /work/.id_lock
    break
done
stress_worker $ID
"#;

    // Test that the script parses correctly (dry-run to avoid needing the actual filesystem)
    let (ok, stdout, stderr) = run(&["-n", "-s", script]);
    assert!(
        ok,
        "e2e_threading stress script should parse correctly: {:?}",
        stderr
    );
    // Verify the script content survived parsing intact by checking dry-run output
    assert!(
        stdout.contains("stress_worker"),
        "dry-run should contain script content"
    );
}

#[test]
fn test_script_preserved_in_plan_exactly() {
    let original = "ID=$(cat /tmp/file); echo \"hello $ID world\"; grep -q 'pattern' /dev/null";
    let args_str: Vec<String> = ["test-helper", "-s", original]
        .iter()
        .map(|s| s.to_string())
        .collect();

    let parsed = parse::parse_args(&args_str).unwrap();
    assert_eq!(parsed.plan.groups.len(), 1);
    assert_eq!(parsed.plan.groups[0].sequence.len(), 1);

    match &parsed.plan.groups[0].sequence[0] {
        Exec::Shell { script } => {
            assert_eq!(
                script, original,
                "script content was modified during parsing"
            );
        }
        other => panic!("expected Shell exec, got {:?}", other),
    }
}
