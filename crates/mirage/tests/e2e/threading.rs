use std::{fs, io};

use crate::{GAUNTLET_ENV, case_mirage, gauntlet_test};
use gauntlet::{Result, *};
use mirage::{GuestResult, Stdio, register_guest_entrypoint};
use rstest::rstest;
use rstest_reuse::apply;

#[apply(gauntlet_test)]
fn test_simple_single_threaded_with_prefix(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .runner()
        .scout([
            "--prefix-output",
            "--threads",
            "1",
            "--routine",
            "access / 0",
        ])
        .ok()
        .stdout(|o| o.contains("group-1|thread-1: access(/, 0) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_simple_no_prefix(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .runner()
        .scout(["--threads", "1", "--routine", "access / 0"])
        .ok()
        .stdout(|o| o.line("access(/, 0) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_ls_root(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .runner()
        .scout(["-p", "--threads", "1", "--script", "ls /"])
        .ok()
        .stdout(|o| o.contains("group-1|thread-1:"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_two_threads_parallel(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .runner()
        .scout(["-p", "--threads", "2", "--routine", "access / 0"])
        .ok()
        .stdout(|o| o.contains("group-1|thread-1: access(/, 0) = 0"))
        .stdout(|o| o.contains("group-1|thread-2: access(/, 0) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_shell_spawn_threaded(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .runner()
        .scout(["-p", "--threads", "2", "--script", "echo hello"])
        .ok()
        .stdout(|o| o.contains("group-1|thread-1: hello"))
        .stdout(|o| o.contains("group-1|thread-2: hello"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_threading_stress(#[case] gauntlet: Gauntlet) -> Result<()> {
    let n_threads = if cfg!(target_os = "android") {
        30_usize
    } else {
        50_usize
    };
    let n_width = n_threads.ilog10() as usize + 1;

    let result = gauntlet
        .with_basic_tmp_overlay_mount("/work", |o| {
            fs::write(o.lower("child_a"), "hello world")?;

            Ok(())
        })
        .runner()
        .scout([
            "-p",
            "-g",
            "-t",
            &n_threads.to_string(),
            "-s",
            "ls -a1d /.mirage /bin /etc /work",
            "-g",
            "-t",
            &n_threads.to_string(),
            "-s",
            "touch /work/child_a",
            "-r",
            "fstat /work/child_a",
            "-g",
            "-t",
            &n_threads.to_string(),
            "-s",
            "mkdir -p /work/dir1 /work/dir2",
            "-s",
            "touch /work/dir1/item",
        ])
        .ok();

    assert_eq!(result.capture.stderr.content(), OutputContent::Empty);

    let mut lines = result.capture.stdout.read_lines_ok().collect::<Vec<_>>();
    lines.sort();

    // Extract ino and mode from actual output (umask differs per platform)
    let last_line = lines.iter().next_back().unwrap();
    let parts: Vec<&str> = last_line.split(' ').collect();
    let ino = parts[3].split('=').nth(1).unwrap();
    let mode = parts[4].split('=').nth(1).unwrap();

    let mut expected_lines = Vec::new();
    for i in 1..=n_threads {
        expected_lines.push(format!("group-1|thread-{:0n_width$}: /.mirage", i));
        expected_lines.push(format!("group-1|thread-{:0n_width$}: /bin", i));
        expected_lines.push(format!("group-1|thread-{:0n_width$}: /etc", i));
        expected_lines.push(format!("group-1|thread-{:0n_width$}: /work", i));
    }

    for i in 1..=n_threads {
        expected_lines.push(format!(
            "group-2|thread-{:0n_width$}: fstat(/work/child_a) ok: ino={ino} mode={mode} size=11",
            i
        ));
    }

    assert_eq!(lines, expected_lines);

    Ok(())
}

#[apply(gauntlet_test)]
fn test_exec_concurrent_stress(
    #[case] gauntlet: Gauntlet,
    #[values("execve", "execveat")] variant: &str,
) -> Result<()> {
    let lines: Vec<String> = gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .runner()
        .scout([
            "-p",
            "-t",
            "10",
            "-r",
            &format!("exec {} /bin/ls -1 /", variant),
        ])
        .ok()
        .capture
        .stdout
        .read_lines_ok()
        .map(|c| c.into_owned())
        .collect();
    assert!(!lines.is_empty(), "Expected output from stress test");

    let mut sorted_lines = lines.clone();
    sorted_lines.sort_by(|a, b| {
        let prefix_a = a.split(':').next().unwrap_or("");
        let prefix_b = b.split(':').next().unwrap_or("");
        prefix_a.cmp(prefix_b)
    });

    let mut thread_groups: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    for line in &sorted_lines {
        let prefix = line.split(':').next().unwrap_or("").to_string();
        let content = line
            .split_once(": ")
            .map(|(_, c)| c.to_string())
            .unwrap_or_default();
        thread_groups.entry(prefix).or_default().push(content);
    }

    let thread_count = thread_groups.len();
    assert_eq!(
        thread_count, 10,
        "Expected 10 thread groups, got {}. Lines:\n{:?}",
        thread_count, sorted_lines
    );

    let reference_thread = thread_groups.keys().next().unwrap();
    let reference_ls_lines: Vec<String> = thread_groups[reference_thread]
        .iter()
        .filter(|l| !l.starts_with("exec"))
        .cloned()
        .collect();

    assert!(
        !reference_ls_lines.is_empty(),
        "Expected ls output lines in reference thread, got: {:?}",
        thread_groups[reference_thread]
    );

    for (prefix, lines) in &thread_groups {
        let ls_lines: Vec<String> = lines
            .iter()
            .filter(|l| !l.starts_with("exec"))
            .cloned()
            .collect();
        assert_eq!(
            ls_lines.len(),
            reference_ls_lines.len(),
            "Thread {} has {} ls lines, expected {} (same as reference)",
            prefix,
            ls_lines.len(),
            reference_ls_lines.len()
        );

        for (i, (got, expected)) in ls_lines.iter().zip(reference_ls_lines.iter()).enumerate() {
            assert_eq!(
                got, expected,
                "Thread {} ls line {} differs from reference",
                prefix, i
            );
        }

        let exit_line = lines.iter().find(|l| l.starts_with("exec"));
        assert!(
            exit_line.is_some(),
            "Thread {} missing exec exit line",
            prefix
        );
        assert!(
            exit_line.unwrap().contains("exit(0)"),
            "Thread {} exec did not exit 0: {}",
            prefix,
            exit_line.unwrap()
        );
    }

    Ok(())
}

#[apply(gauntlet_test)]
fn test_nested_fork_chain(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Nested shell with command substitution and pipes
    gauntlet
        .runner()
        .sh_ref(r#"sh -c "sh -c 'echo nested_fork | cat' | grep nested""#)
        .ok();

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
