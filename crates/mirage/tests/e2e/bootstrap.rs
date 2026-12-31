use std::{
    fs::{self, create_dir, read_to_string, write},
    io,
    path::PathBuf,
};

use crate::{GAUNTLET_ENV, case_mirage, gauntlet_test};
use gauntlet::{Result, *};
use mirage::{AccessMode, GuestResult, register_guest_entrypoint};
use rstest::rstest;
use rstest_reuse::apply;

/// POSIX shell exit code for "Command found but not executable" (e.g., EACCES)
const EXIT_SHELL_NOT_EXECUTABLE: i32 = 126;

#[apply(gauntlet_test)]
fn test_complex_shell_piping(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));
    let runner = gauntlet.runner();

    // Challenge the tracer with a fork/pipe/exec chain
    runner
        .sh_ref("echo 'hello' | grep 'h' | cat > /work/out.txt")
        .ok();

    let content = read_to_string(runner.upper("/work", "out.txt"))?;
    assert_eq!(content.trim(), "hello");

    Ok(())
}

#[apply(gauntlet_test)]
fn test_inheritance_safety(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        create_dir(overlay.lower("existing_dir"))?;
        write(overlay.lower("inherited_fd.txt"), "parent data\n")?;

        Ok(())
    });
    let runner = gauntlet.runner();

    // 2. Complex script that forks, child changes CWD and closes parent FD
    let script = r#"
            exec 3< /work/inherited_fd.txt
            (
                cd /work/existing_dir
                read line <&3
                if [ "$line" = "parent data" ]; then
                    echo "child_read_ok" > /work/child_result.txt
                fi
                exec 3<&-
                cd /
            )
            wait
        "#;

    runner.sh_ref(script).ok();

    let work = runner.overlay("/work");
    assert_eq!(
        fs::read_to_string(work.upper("child_result.txt"))?,
        "child_read_ok\n"
    );

    Ok(())
}

/// FDs inherited from *before* mirage's bootstrap fork+exec (e.g. a shell
/// redirection like `mirage ... -- cmd < file`) must be virtualized the same
/// way as any FD opened during tracing: `readlink /proc/self/fd/N` should
/// show the guest path, not the host path.
///
/// This specifically covers fd 0/1/2 — `populate_initial_fds` used to skip
/// them unconditionally, leaking the host path for redirected stdio.
#[apply(gauntlet_test)]
fn test_bootstrap_inherited_stdin_fd_is_virtualized(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", AccessMode::ReadOnly, |host_path| {
        write(host_path.join("input.txt"), "hello")?;
        Ok(())
    });

    let host_input = gauntlet.mount("/work").host_path().join("input.txt");

    gauntlet
        .runner()
        .sh_ref("readlink /proc/self/fd/0")
        .stdin_path(host_input)
        .ok()
        .stdout(|c| c.line("/work/input.txt"));

    Ok(())
}

/// End-to-end coverage of the `try_mask_host_path` round-trip closure fix,
/// exercised through the real bootstrap path (`populate_initial_fds`) rather
/// than direct VFS unit tests.
///
/// Mount table (`-m` order, oldest → newest):
///   /c      -> base            (unrelated alternate route to `base`)
///   /a      -> base
///   /a/sub  -> base/other      (shadows the /a/sub subtree entirely)
///
/// The inherited stdin FD points at `base/sub/f` ("right"). Naively
/// unmapping it through the `/a` mount produces the candidate `/a/sub/f`,
/// but that guest path is actually served by `/a/sub` (shadowing) and
/// resolves to `base/other/f` ("wrong") — a different file. The real,
/// round-tripping name is `/c/sub/f`, reached via the `/c` mount which isn't
/// shadowed.
#[apply(gauntlet_test)]
fn test_bootstrap_inherited_fd_round_trip_closure(#[case] gauntlet: Gauntlet) -> Result<()> {
    let base = tempfile::tempdir()?;
    create_dir(base.path().join("other"))?;
    create_dir(base.path().join("sub"))?;
    write(base.path().join("other/f"), "wrong")?;
    write(base.path().join("sub/f"), "right")?;

    let gauntlet = gauntlet
        .with_bind_mount("/c", base.path(), AccessMode::ReadOnly)
        .with_bind_mount("/a", base.path(), AccessMode::ReadOnly)
        .with_bind_mount("/a/sub", base.path().join("other"), AccessMode::ReadOnly);

    gauntlet
        .runner()
        .sh_ref("readlink /proc/self/fd/0; cat $(readlink /proc/self/fd/0)")
        .stdin_path(base.path().join("sub/f"))
        .ok()
        .stdout(|c| c.contains("/c/sub/f").contains("right"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_exec_virtual_ancestor_forbidden(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Standard setup plus a nested mount to create a virtual ancestor /work/a
    // Verify that attempting to execute a virtual ancestor (e.g. virtually a
    // directory) fails with exit code 126 (POSIX shell exit code for "file
    // found but not executable")
    gauntlet
        .with_tmp_bind_mount("/work/a/b", None, |_| Ok(()))
        .runner()
        .sh_ref("/work/a")
        .exit(EXIT_SHELL_NOT_EXECUTABLE);

    Ok(())
}

#[apply(gauntlet_test)]
fn test_command_substitution(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));
    let runner = gauntlet.runner();

    runner
        .sh_ref("echo -n $(echo -n hello | tr a-z A-Z) > /work/caps.txt")
        .ok();

    let content = read_to_string(runner.upper("/work", "caps.txt"))?;
    assert_eq!(content, "HELLO");

    Ok(())
}

/// Verifies basic shell execution and file I/O inside the jail.
/// The inline `export` exercises the shell, not the gauntlet→tracee env
/// mechanism.
#[apply(gauntlet_test)]
fn test_shell_basic_execution(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |_| Ok(()));
    let runner = gauntlet.runner();

    runner
        .sh_ref("export TEST_VAR=mirage; echo $TEST_VAR > /work/env.txt")
        .ok();

    let content = read_to_string(runner.upper("/work", "env.txt"))?;
    assert_eq!(content.trim(), "mirage");

    Ok(())
}

#[apply(gauntlet_test)]
fn test_conditional_execution(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();
    runner.sh_ref("true && ! false").ok();

    runner.sh_ref("false").exit(1);

    Ok(())
}

#[apply(gauntlet_test)]
fn test_direct_command(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .runner()
        .cmd_ref("/bin/ls")
        .args(["-la", "/"])
        .ok()
        .stdout(|o| o.contains_all(&["bin", "etc"]));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_host_passthrough_workdir_resolution(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Under host_passthrough (no root mount), the VFS cannot resolve
    // the workdir /tmp/mirage-test because the /tmp bind mount target
    // doesn't contain the mirage-test subdirectory. Without the fallback
    // in bootstrap.rs, this causes "entity not found" and mirage exits
    // before running the guest command.
    //
    // This test verifies the bootstrap falls back to the raw host path
    // when VFS resolution fails, allowing mirage to start under any
    // mount configuration.
    let runner = gauntlet.runner();
    runner.sh_ref("true").ok();
    Ok(())
}

#[apply(gauntlet_test)]
fn test_non_utf8_exec_args_env(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();

    if runner.sh_ref("which python3").execute().status.code() != Some(0) {
        return Ok(());
    }

    let script = r#"
import os, sys
os.execve(
    sys.executable.encode(),
    [
        sys.executable.encode(),
        b'-c',
        b'''import sys, os; print('MATCH_ARG:' + sys.argv[1].encode('utf-8', 'surrogateescape').hex() + ' MATCH_ENV:' + os.environ.get('TEST_ENV', '').encode('utf-8', 'surrogateescape').hex())''',
        b'arg_\xff_value'
    ],
    {b'TEST_ENV': b'env_\xff_value'}
)
"#;

    runner
        .sh_ref(format!("python3 -c \"{}\"", script.replace('$', "\\$")))
        .ok()
        .stdout(|o| {
            o.contains("MATCH_ARG:6172675fff5f76616c7565")
                .contains("MATCH_ENV:656e765fff5f76616c7565")
        });

    Ok(())
}

#[apply(gauntlet_test)]
fn test_shebang_parsing_argument_splitting(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", None, |_| Ok(()));
    let runner = gauntlet.runner();
    let work = runner.bind("/work");

    // Write the interpreter script
    let interp_path = work.join("my_interp");
    let interp_content = r#"#!/bin/sh
echo "1: $1"
echo "2: $2"
"#;
    fs::write(&interp_path, interp_content)?;

    // Make interpreter executable
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(&interp_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&interp_path, perms)?;

    // Write the test script pointing to the interpreter
    let script_path = work.join("my_script");
    let script_content = "#!/work/my_interp arg1 arg2\nsome dummy content\n";
    fs::write(&script_path, script_content)?;

    let mut perms = fs::metadata(&script_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms)?;

    // Execute the test script under Mirage
    runner
        .sh_ref("/work/my_script")
        .ok()
        .stdout(|o| o.contains("1: arg1 arg2").contains("2: /work/my_script"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_shebang_parsing_whitespace(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", None, |_| Ok(()));
    let runner = gauntlet.runner();
    let work = runner.bind("/work");

    // Write the interpreter script
    let interp_path = work.join("my_interp");
    let interp_content = r#"#!/bin/sh
echo "argc: $#"
echo "1: $1"
echo "2: $2"
"#;
    fs::write(&interp_path, interp_content)?;

    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(&interp_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&interp_path, perms)?;

    // Case 1: Multiple spaces between interp and argument, and trailing spaces/tabs
    // Shebang: "#!/work/my_interp   arg_with_spaces_and_tabs \t  \n"
    let script_path = work.join("script_spaces");
    let script_content = "#!/work/my_interp   arg_with_spaces_and_tabs \t  \ndummy\n";
    fs::write(&script_path, script_content)?;
    let mut perms = fs::metadata(&script_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms)?;

    runner.sh_ref("/work/script_spaces").ok().stdout(|o| {
        o.contains("argc: 2")
            .contains("1: arg_with_spaces_and_tabs")
            .contains("2: /work/script_spaces")
    });

    // Case 2: Tab separator and trailing whitespace
    // Shebang: "#!/work/my_interp\tmy_arg\t\n"
    let script_path = work.join("script_tab");
    let script_content = "#!/work/my_interp\tmy_arg\t\ndummy\n";
    fs::write(&script_path, script_content)?;
    let mut perms = fs::metadata(&script_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms)?;

    runner.sh_ref("/work/script_tab").ok().stdout(|o| {
        o.contains("argc: 2")
            .contains("1: my_arg")
            .contains("2: /work/script_tab")
    });

    // Case 3: No argument but trailing whitespace
    // Shebang: "#!/work/my_interp \t  \n"
    let script_path = work.join("script_no_arg");
    let script_content = "#!/work/my_interp \t  \ndummy\n";
    fs::write(&script_path, script_content)?;
    let mut perms = fs::metadata(&script_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms)?;

    runner
        .sh_ref("/work/script_no_arg")
        .ok()
        .stdout(|o| o.contains("argc: 1").contains("1: /work/script_no_arg"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_shebang_parsing_non_utf8(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", None, |_| Ok(()));
    let runner = gauntlet.runner();
    let work = runner.bind("/work");

    if runner.sh_ref("which python3").execute().status.code() != Some(0) {
        return Ok(());
    }

    use std::os::unix::{ffi::OsStrExt, fs::PermissionsExt};

    // Define non-UTF-8 paths
    let interp_path_bytes = b"/work/my_interp_\xff";
    let interp_os_str = std::ffi::OsStr::from_bytes(interp_path_bytes);
    let _interp_path = PathBuf::from(interp_os_str);

    let _script_path_bytes = b"/work/my_script_\xff";

    // Host binding path for interpreter and script
    let host_interp_path = work.join(std::ffi::OsStr::from_bytes(b"my_interp_\xff"));
    let host_script_path = work.join(std::ffi::OsStr::from_bytes(b"my_script_\xff"));

    // Write interpreter content: Python script that checks its non-UTF-8 arguments
    let interp_content = r#"#!/usr/bin/env python3
import sys, os
arg1 = os.fsencode(sys.argv[1])
arg2 = os.fsencode(sys.argv[2])
if arg1 == b'arg_\xff_val' and arg2 == b'/work/my_script_\xff':
    print('MATCH_NON_UTF8')
    sys.exit(0)
else:
    print(f'MISMATCH: arg1={arg1!r} arg2={arg2!r}')
    sys.exit(1)
"#;
    fs::write(&host_interp_path, interp_content)?;

    let mut perms = fs::metadata(&host_interp_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&host_interp_path, perms)?;

    // Write script pointing to the non-UTF-8 interpreter path and non-UTF-8
    // argument
    let mut script_content = Vec::new();
    script_content.extend_from_slice(b"#!");
    script_content.extend_from_slice(interp_path_bytes);
    script_content.extend_from_slice(b" arg_\xff_val\ndummy code\n");
    fs::write(&host_script_path, script_content)?;

    let mut perms = fs::metadata(&host_script_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&host_script_path, perms)?;

    // Execute the non-UTF-8 script under Mirage using shell globbing
    runner
        .sh_ref("/work/my_script_*")
        .ok()
        .stdout(|o| o.contains("MATCH_NON_UTF8"));

    Ok(())
}

/// Builds a `/` bind root jail: an empty tmp dir bound at `/` (read/write) with
/// `/proc`, `/dev`, `/sys` passed through. scout is the only executable inside.
fn root_jail(env: &'static GauntletEnv) -> Gauntlet {
    Gauntlet::new(env)
        .with_tmp_bind_mount("/", None, |_| Ok(()))
        .with_identity_mount("/proc", None)
        .with_identity_mount("/dev", None)
        .with_identity_mount("/sys", None)
}

/// A `/` bind root jail must not corrupt the bootstrap exec (regression for the
/// host-path exec leak above). scout is the only guest binary (bind-mounted at
/// `/.mirage/bin/scout`); if the trampoline's host-path exec ever reaches the
/// hypervisor it is rewritten into the empty jail root → ENOENT and the command
/// fails with a non-zero exit instead of printing the PID.
#[rstest]
#[case::bin(root_jail(&GAUNTLET_ENV).via_binary())]
#[case::lib(root_jail(&GAUNTLET_ENV).via_library())]
fn test_bootstrap_root_jail_exec_does_not_leak(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .runner()
        .scout(["getpid"])
        .ok()
        .stdout(|o| o.contains("getpid ="));
    Ok(())
}

/// Mirror image of the leak regression: a guest command that names a HOST path
/// under a root jail must fail cleanly at startup with ENOENT (the same rewrite
/// a leaked bootstrap exec would have triggered). Also guards the startup
/// error-pipe protocol (`read_child_status_pipe` in src/tracer/bootstrap.rs):
/// the child reports `[Execve, ENOENT]` and the CLI exits 1 with a clear
/// message on stderr.
#[test]
fn test_bootstrap_root_jail_rejects_host_path_command() -> Result<()> {
    let runner = root_jail(&GAUNTLET_ENV).via_binary().runner();
    let host_scout = runner
        .env
        .scout
        .host_cmd_path
        .to_string_lossy()
        .into_owned();

    runner
        .cmd_ref(host_scout)
        .exit(1)
        .stderr(|e| e.contains("Startup failed at [Execve]"));

    Ok(())
}

/// Guest-initiated execve inside the jail: the execve handler must resolve the
/// bind-mounted guest path through the VFS and exec the host binary — the same
/// resolution machinery the leaked bootstrap exec wrongly entered. Companion to
/// `test_bootstrap_root_jail_exec_does_not_leak`.
#[rstest]
#[case::bin(root_jail(&GAUNTLET_ENV).via_binary())]
#[case::lib(root_jail(&GAUNTLET_ENV).via_library())]
fn test_bootstrap_guest_execve_under_root_jail(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .runner()
        .scout(["-r", "exec execve /.mirage/bin/scout getpid"])
        .ok()
        .stdout(|o| {
            o.contains("getpid =")
                .contains("execve(/.mirage/bin/scout) [args: [\"getpid\"]] = exit(0)")
        });
    Ok(())
}

/// Regression for the bootstrap fd leak: the guest's inherited fd table must be
/// identical across seccomp modes (and backends), and must match a bare
/// `/bin/sh` run through the same stdio plumbing.
///
/// Probe: `echo /proc/self/fd/*`. The shell glob-expands over its OWN fd table
/// (the glob keeps the directory fd open, which is why the count is one more
/// than {0,1,2}); no helper process is involved, so the output is exactly the
/// fds inherited at exec.
#[test]
fn test_bootstrap_no_inherited_pipe_fds() {
    let probe = "echo /proc/self/fd/*";

    let baseline = std::process::Command::new("/bin/sh")
        .args(["-ec", probe])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .output()
        .expect("direct /bin/sh baseline");
    assert!(baseline.status.success(), "baseline sh failed");
    let baseline = String::from_utf8(baseline.stdout)
        .expect("baseline sh stdout utf8")
        .trim()
        .to_string();
    assert!(!baseline.is_empty(), "baseline fd probe produced no output");

    for execution in [Execution::Binary, Execution::Library] {
        let gauntlet = Gauntlet::host_bind(&GAUNTLET_ENV);
        let gauntlet = match execution {
            Execution::Binary => gauntlet.via_binary(),
            Execution::Library => gauntlet.via_library(),
        };

        let on = probe_fd_table(gauntlet.runner());
        let off = probe_fd_table(gauntlet.bpf_off().runner());

        assert_eq!(
            on, off,
            "[{execution:?}] bpf-on and bpf-off guests must inherit identical fds \
             (a bootstrap pipe leaked into only one seccomp mode)"
        );
        assert_eq!(
            on, baseline,
            "[{execution:?}] guest fd table must match a bare /bin/sh \
             (a bootstrap fd leaked into every guest)"
        );
    }
}

fn probe_fd_table(runner: Runner) -> String {
    let mut lines: Vec<String> = runner
        .sh_ref("echo /proc/self/fd/*")
        .ok()
        .capture
        .stdout
        .read_lines_ok()
        .map(|c| c.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    lines.dedup();
    lines.join(" ")
}

// ════════════════════════════════════════════════════════════════════════════
// Bind-to-file ("virtual file") semantics — a `Mount::Bind` whose host target
// is a FILE. Static virtual files are exactly this; the guest sees a real
// file with the embedder-supplied content, RO/RW enforcement, ENOTDIR under
// it, deep virtual parents, readdir appearance, and unlink semantics.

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
                mirage::tracer::vfs::OverlayLayer::Upper { path: up.clone() },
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
