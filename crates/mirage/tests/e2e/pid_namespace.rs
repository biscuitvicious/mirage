use std::{
    io::{self, BufRead, BufReader},
    sync::atomic::{AtomicI32, Ordering},
};

use crate::{GAUNTLET_ENV, gauntlet_lib_test, gauntlet_test};
use gauntlet::{Result, *};
use mirage::{GuestResult, Stdio, register_guest_entrypoint};
use nix::errno::Errno;
use rstest::rstest;
use rstest_reuse::apply;

/// `--init` mode presents the root guest process as PID 1 across both CLI and
/// Library backends (plus seccomp on/off and Alpine), while default VFS mode
/// keeps host PIDs untouched.
#[apply(gauntlet_test)]
fn test_init_mode_root_pid_cli_and_library(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_init(true)
        .run_sh("echo $$")
        .ok()
        .stdout(|o| o.line("1"));

    gauntlet
        .with_init(true)
        .run_scout(["getpid"])
        .ok()
        .stdout(|o| o.contains("= 1"));

    // Default VFS mode remains host-transparent (PID > 1).
    let out = gauntlet.run_sh("echo $$").ok();
    let vfs_pid: i32 = out
        .capture
        .stdout
        .line()
        .trim()
        .parse()
        .expect("numeric host PID");
    assert!(
        vfs_pid > 1,
        "default VFS mode must expose host PID (> 1), got {vfs_pid}"
    );

    Ok(())
}

/// Verifies `PidMap` monotonic allocation, `fork`/`CLONE_THREAD` relationships,
/// `execve` (leader and non-leader via `de_thread()`), and `prlimit64` PID
/// translation in `--init` mode.
#[apply(gauntlet_lib_test)]
fn test_init_mode_fork_thread_exec_and_prlimit64(#[case] gauntlet: Gauntlet) -> Result<()> {
    let host_tracer_pid = std::process::id();
    let g = gauntlet
        .with_init(true)
        .with_env("HOST_TRACER_PID", host_tracer_pid.to_string());

    gauntlet_probe!(&g, |p| {
        let host_tracer_pid: i32 = std::env::var("HOST_TRACER_PID")
            .expect("HOST_TRACER_PID env")
            .parse()
            .expect("valid host PID");

        // 1. Root process sees PID=1, PPID=0, TID=1.
        p.expect_eq("root sys::getpid", unsafe { sys::getpid() }, Ok(1));
        p.expect_eq("root libc::getppid", unsafe { libc::getppid() }, 0);
        p.expect_eq("root sys::gettid", unsafe { sys::gettid() }, Ok(1));
        p.expect_eq("root std::process::id", std::process::id(), 1);

        // 2. Worker threads share TGID=1, get monotonic non-reused TIDs >= 2.
        let (t1_pid, t1_ppid, t1_tid) =
            std::thread::spawn(|| unsafe { (sys::getpid(), libc::getppid(), sys::gettid()) })
                .join()
                .map_err(|_| "worker 1 panicked".to_string())?;
        p.expect_eq("worker 1 pid/ppid", (t1_pid, t1_ppid), (Ok(1), 0));
        let tid1 = t1_tid.map_err(|e| format!("worker 1 gettid failed: {e:?}"))?;
        p.check("worker 1 tid >= 2", tid1 >= 2, format!("got tid1={tid1}"));

        let (t2_pid, t2_ppid, t2_tid) =
            std::thread::spawn(|| unsafe { (sys::getpid(), libc::getppid(), sys::gettid()) })
                .join()
                .map_err(|_| "worker 2 panicked".to_string())?;
        p.expect_eq("worker 2 pid/ppid", (t2_pid, t2_ppid), (Ok(1), 0));
        let tid2 = t2_tid.map_err(|e| format!("worker 2 gettid failed: {e:?}"))?;
        p.check(
            "worker 2 tid monotonic > tid1",
            tid2 > tid1,
            format!("tid1={tid1}, tid2={tid2}"),
        );

        // 3. prlimit64 on self (0), root (1), worker TID, out-of-tree host PID, and -1.
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        p.expect_sys_ok("prlimit64(0)", unsafe {
            sys::prlimit64(0i32, libc::RLIMIT_NOFILE, sys::NULL, &mut rl)
        });
        p.expect_sys_ok("prlimit64(1)", unsafe {
            sys::prlimit64(1i32, libc::RLIMIT_NOFILE, sys::NULL, &mut rl)
        });
        p.expect_sys_err("prlimit64(host_tracer_pid)", Errno::ESRCH, unsafe {
            sys::prlimit64(host_tracer_pid, libc::RLIMIT_NOFILE, sys::NULL, &mut rl)
        });
        p.expect_sys_err("prlimit64(-1)", Errno::EINVAL, unsafe {
            sys::prlimit64(-1i32, libc::RLIMIT_NOFILE, sys::NULL, &mut rl)
        });
        let (w_rl_tgid, w_rl_tid) = std::thread::spawn(|| {
            let mut wrl = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            let my_tid = unsafe { sys::gettid() }.unwrap_or(-1) as i32;
            let r1 = unsafe { sys::prlimit64(1i32, libc::RLIMIT_NOFILE, sys::NULL, &mut wrl) };
            let r2 = unsafe { sys::prlimit64(my_tid, libc::RLIMIT_NOFILE, sys::NULL, &mut wrl) };
            (r1, r2)
        })
        .join()
        .map_err(|_| "prlimit64 worker panicked".to_string())?;
        p.expect_sys_ok("worker prlimit64(1)", w_rl_tgid);
        p.expect_sys_ok("worker prlimit64(my_tid)", w_rl_tid);

        // 4. Forked child + grandchild + child prlimit64(1) -> EPERM.
        let mut fds = [0i32; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(format!("pipe failed: {}", io::Error::last_os_error()));
        }
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            unsafe {
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
            return Err(format!("fork failed: {}", io::Error::last_os_error()));
        }
        if pid == 0 {
            unsafe { libc::close(fds[0]) };
            let child_pid = unsafe { sys::getpid() }.unwrap_or(-1) as i32;
            let child_tid = unsafe { sys::gettid() }.unwrap_or(-1) as i32;
            let child_ppid = unsafe { libc::getppid() };
            let mut crl = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            let pr_parent =
                unsafe { sys::prlimit64(1i32, libc::RLIMIT_NOFILE, sys::NULL, &mut crl) };
            let pr_parent_err = match pr_parent {
                Err(e) => e as i32,
                Ok(_) => 0,
            };

            let mut gfds = [0i32; 2];
            let _ = unsafe { libc::pipe(gfds.as_mut_ptr()) };
            let gpid = unsafe { libc::fork() };
            if gpid == 0 {
                unsafe {
                    libc::close(fds[1]);
                    libc::close(gfds[0]);
                }
                let gc_pid = unsafe { sys::getpid() }.unwrap_or(-1) as i32;
                let gc_ppid = unsafe { libc::getppid() };
                let msg = [gc_pid, gc_ppid];
                unsafe {
                    libc::write(gfds[1], msg.as_ptr().cast(), std::mem::size_of_val(&msg));
                    libc::close(gfds[1]);
                    libc::_exit(0);
                }
            }
            unsafe { libc::close(gfds[1]) };
            let mut gc = [0i32; 2];
            unsafe {
                libc::read(gfds[0], gc.as_mut_ptr().cast(), std::mem::size_of_val(&gc));
                libc::close(gfds[0]);
                libc::waitpid(gpid, std::ptr::null_mut(), 0);
            }
            let report = [
                child_pid,
                child_tid,
                child_ppid,
                pr_parent_err,
                gc[0],
                gc[1],
            ];
            unsafe {
                libc::write(
                    fds[1],
                    report.as_ptr().cast(),
                    std::mem::size_of_val(&report),
                );
                libc::close(fds[1]);
                libc::_exit(0);
            }
        }
        unsafe { libc::close(fds[1]) };
        let mut report = [0i32; 6];
        let mut got = 0usize;
        let total = std::mem::size_of_val(&report);
        while got < total {
            let n = unsafe {
                libc::read(
                    fds[0],
                    (report.as_mut_ptr() as *mut u8).add(got).cast(),
                    total - got,
                )
            };
            if n <= 0 {
                break;
            }
            got += n as usize;
        }
        unsafe {
            libc::close(fds[0]);
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        }
        let [
            child_pid,
            child_tid,
            child_ppid,
            pr_parent_err,
            gc_pid,
            gc_ppid,
        ] = report;
        p.check(
            "child_pid > tid2",
            child_pid > tid2 as i32,
            format!("child_pid={child_pid}, tid2={tid2}"),
        );
        p.expect_eq("child_tid == child_pid", child_tid, child_pid);
        p.expect_eq("child_ppid == 1", child_ppid, 1);
        p.expect_eq(
            "child prlimit64(1) == EPERM",
            pr_parent_err,
            Errno::EPERM as i32,
        );
        p.check(
            "grandchild_pid > child_pid",
            gc_pid > child_pid,
            format!("gc_pid={gc_pid}, child_pid={child_pid}"),
        );
        p.expect_eq("grandchild_ppid == child_pid", gc_ppid, child_pid);

        // 5. Forked child execve("/bin/sh", ["-c", "echo $$"]) preserves guest PID.
        let run_exec_case = |non_leader: bool| -> std::result::Result<(i32, i32), String> {
            let mut pfds = [0i32; 2];
            if unsafe { libc::pipe(pfds.as_mut_ptr()) } != 0 {
                return Err(format!("pipe failed: {}", io::Error::last_os_error()));
            }
            let cpid = unsafe { libc::fork() };
            if cpid < 0 {
                unsafe {
                    libc::close(pfds[0]);
                    libc::close(pfds[1]);
                }
                return Err(format!("fork failed: {}", io::Error::last_os_error()));
            }
            if cpid == 0 {
                let child_guest_pid = unsafe { sys::getpid() }.unwrap_or(-1) as i32;
                unsafe {
                    libc::close(pfds[0]);
                    libc::write(
                        pfds[1],
                        &child_guest_pid as *const i32 as *const libc::c_void,
                        std::mem::size_of::<i32>(),
                    );
                    libc::dup2(pfds[1], 1);
                    libc::close(pfds[1]);
                }
                let exec_sh = || -> ! {
                    let argv: [*const libc::c_char; 4] = [
                        c"/bin/sh".as_ptr(),
                        c"-c".as_ptr(),
                        c"echo $$".as_ptr(),
                        std::ptr::null(),
                    ];
                    let envp: [*const libc::c_char; 1] = [std::ptr::null()];
                    unsafe {
                        let _ = sys::execve(c"/bin/sh", argv.as_ptr(), envp.as_ptr());
                        libc::_exit(99);
                    }
                };
                if non_leader {
                    let _ = std::thread::spawn(exec_sh).join();
                    unsafe { libc::_exit(98) };
                } else {
                    exec_sh();
                }
            }
            unsafe { libc::close(pfds[1]) };
            let mut buf = Vec::new();
            let mut chunk = [0u8; 64];
            loop {
                let n = unsafe { libc::read(pfds[0], chunk.as_mut_ptr().cast(), chunk.len()) };
                if n <= 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n as usize]);
            }
            unsafe {
                libc::close(pfds[0]);
                libc::waitpid(cpid, std::ptr::null_mut(), 0);
            }
            if buf.len() < std::mem::size_of::<i32>() {
                return Err(format!("short read from exec case pipe: {buf:?}"));
            }
            let child_guest_pid = i32::from_ne_bytes(buf[..4].try_into().unwrap());
            let echoed: i32 = String::from_utf8_lossy(&buf[4..])
                .trim()
                .parse()
                .map_err(|e| format!("bad echo $$ output {:?}: {e}", &buf[4..]))?;
            Ok((child_guest_pid, echoed))
        };

        let (lead_pid, lead_echoed) = run_exec_case(false)?;
        p.check(
            "leader execve preserves guest PID",
            lead_pid > gc_pid && lead_echoed == lead_pid,
            format!("lead_pid={lead_pid}, echoed={lead_echoed}, gc_pid={gc_pid}"),
        );

        let (nonlead_pid, nonlead_echoed) = run_exec_case(true)?;
        p.check(
            "non-leader execve preserves guest TGID",
            nonlead_pid > lead_pid && nonlead_echoed == nonlead_pid,
            format!("nonlead_pid={nonlead_pid}, echoed={nonlead_echoed}, lead_pid={lead_pid}"),
        );
    })?;

    Ok(())
}

static SIG_USR1_COUNT: AtomicI32 = AtomicI32::new(0);
static SIG_USR1_PID: AtomicI32 = AtomicI32::new(-1);
static SIG_USR1_CODE: AtomicI32 = AtomicI32::new(-999);
static SIG_USR2_COUNT: AtomicI32 = AtomicI32::new(0);
static SIG_USR2_PID: AtomicI32 = AtomicI32::new(-1);
static SIG_CHLD_COUNT: AtomicI32 = AtomicI32::new(0);
static SIG_CHLD_PID: AtomicI32 = AtomicI32::new(-1);
static SIG_CHLD_CODE: AtomicI32 = AtomicI32::new(-999);
static SIG_CHLD_STATUS: AtomicI32 = AtomicI32::new(-999);

extern "C" fn sigusr1_handler(
    _sig: libc::c_int,
    info: *mut libc::siginfo_t,
    _ucontext: *mut libc::c_void,
) {
    if !info.is_null() {
        let info = unsafe { &*info };
        SIG_USR1_PID.store(unsafe { info.si_pid() }, Ordering::Release);
        SIG_USR1_CODE.store(info.si_code, Ordering::Release);
    }
    SIG_USR1_COUNT.fetch_add(1, Ordering::Release);
}

extern "C" fn sigusr2_handler(
    _sig: libc::c_int,
    info: *mut libc::siginfo_t,
    _ucontext: *mut libc::c_void,
) {
    if !info.is_null() {
        let info = unsafe { &*info };
        SIG_USR2_PID.store(unsafe { info.si_pid() }, Ordering::Release);
    }
    SIG_USR2_COUNT.fetch_add(1, Ordering::Release);
}

extern "C" fn sigchld_handler(
    _sig: libc::c_int,
    info: *mut libc::siginfo_t,
    _ucontext: *mut libc::c_void,
) {
    // Exercise an intervening seccomp-traced syscall inside an SA_RESTART
    // handler (guards against clobbering pending aarch64 orig_x0 restarts).
    let _ = unsafe { sys::getpid() };
    if !info.is_null() {
        let info = unsafe { &*info };
        SIG_CHLD_PID.store(unsafe { info.si_pid() }, Ordering::Release);
        SIG_CHLD_CODE.store(info.si_code, Ordering::Release);
        SIG_CHLD_STATUS.store(unsafe { info.si_status() }, Ordering::Release);
    }
    SIG_CHLD_COUNT.fetch_add(1, Ordering::Release);
}

unsafe fn install_siginfo_handler(
    sig: libc::c_int,
    handler: extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void),
) -> io::Result<()> {
    let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
    sa.sa_sigaction = handler as *const () as usize;
    sa.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
    unsafe { libc::sigemptyset(&mut sa.sa_mask) };
    if unsafe { libc::sigaction(sig, &sa, std::ptr::null_mut()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Verifies `kill`/`tkill`/`tgkill` PID translation, validation, broadcast
/// safety (`kill(-1, ...)` never hits PID 1 or host), and `siginfo_t.si_pid`
/// rewriting (`SI_USER`, `SI_TKILL`, `CLD_EXITED`) in `--init` mode.
#[apply(gauntlet_lib_test)]
fn test_init_mode_kill_tkill_tgkill_and_siginfo_si_pid(#[case] gauntlet: Gauntlet) -> Result<()> {
    const SI_USER: i32 = 0;
    const SI_TKILL: i32 = -6;
    const CLD_EXITED: i32 = 1;

    let host_tracer_pid = std::process::id();
    let g = gauntlet
        .with_init(true)
        .with_env("HOST_TRACER_PID", host_tracer_pid.to_string());

    gauntlet_probe!(&g, |p| {
        let host_tracer_pid: i32 = std::env::var("HOST_TRACER_PID")
            .expect("HOST_TRACER_PID env")
            .parse()
            .expect("valid host PID");

        let wait_count = |counter: &AtomicI32, target: i32| -> bool {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while counter.load(Ordering::Acquire) < target {
                if std::time::Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            true
        };

        // 1. Out-of-tree host PID returns ESRCH.
        p.expect_sys_err("kill(host_tracer_pid, 0)", Errno::ESRCH, unsafe {
            sys::kill(host_tracer_pid, 0)
        });
        p.expect_sys_err("tkill(host_tracer_pid, 0)", Errno::ESRCH, unsafe {
            sys::tkill(host_tracer_pid, 0)
        });
        p.expect_sys_err("tgkill(host, host, 0)", Errno::ESRCH, unsafe {
            sys::tgkill(host_tracer_pid, host_tracer_pid, 0)
        });

        // 2. Invalid signal / invalid ID validation.
        p.expect_sys_err("kill(1, -1)", Errno::EINVAL, unsafe { sys::kill(1, -1) });
        p.expect_sys_err("kill(1, 99)", Errno::EINVAL, unsafe { sys::kill(1, 99) });
        p.expect_sys_err("tkill(0, 0)", Errno::EINVAL, unsafe { sys::tkill(0, 0) });
        p.expect_sys_err("tgkill(0, 1, 0)", Errno::EINVAL, unsafe {
            sys::tgkill(0, 1, 0)
        });
        p.expect_sys_err("tgkill(1, 0, 0)", Errno::EINVAL, unsafe {
            sys::tgkill(1, 0, 0)
        });
        p.expect_sys_err("kill(-9999, 0)", Errno::ESRCH, unsafe {
            sys::kill(-9999, 0)
        });
        p.expect_sys_err("kill(i32::MIN, 0)", Errno::ESRCH, unsafe {
            sys::kill(i32::MIN, 0)
        });

        // 3. Self signals via kill / tkill / tgkill / kill(0) + empty kill(-1).
        unsafe { install_siginfo_handler(libc::SIGUSR1, sigusr1_handler) }
            .map_err(|e| format!("sigaction SIGUSR1 failed: {e}"))?;
        unsafe { install_siginfo_handler(libc::SIGCHLD, sigchld_handler) }
            .map_err(|e| format!("sigaction SIGCHLD failed: {e}"))?;

        let mut expected = 0;
        type SendCase = (&'static str, fn() -> sys::SysResult, i32);
        let cases: [SendCase; 4] = [
            (
                "kill(1, SIGUSR1)",
                || unsafe { sys::kill(1, libc::SIGUSR1) },
                SI_USER,
            ),
            (
                "tkill(1, SIGUSR1)",
                || unsafe { sys::tkill(1, libc::SIGUSR1) },
                SI_TKILL,
            ),
            (
                "tgkill(1, 1, SIGUSR1)",
                || unsafe { sys::tgkill(1, 1, libc::SIGUSR1) },
                SI_TKILL,
            ),
            (
                "kill(0, SIGUSR1)",
                || unsafe { sys::kill(0, libc::SIGUSR1) },
                SI_USER,
            ),
        ];
        for (label, send, exp_code) in cases {
            expected += 1;
            p.expect_sys_ok(label, send());
            p.check(
                &format!("{label} delivered"),
                wait_count(&SIG_USR1_COUNT, expected),
                "timed out waiting for SIGUSR1".to_string(),
            );
            p.expect_eq(
                &format!("{label} (si_pid, si_code)"),
                (
                    SIG_USR1_PID.load(Ordering::Acquire),
                    SIG_USR1_CODE.load(Ordering::Acquire),
                ),
                (1, exp_code),
            );
        }

        // Mismatched TGID returns ESRCH.
        p.expect_sys_err("tgkill(999, 1, 0)", Errno::ESRCH, unsafe {
            sys::tgkill(999, 1, 0)
        });

        // kill(-1, SIGUSR1) with no other live guest processes -> ESRCH.
        p.expect_sys_err("kill(-1, SIGUSR1) empty", Errno::ESRCH, unsafe {
            sys::kill(-1, libc::SIGUSR1)
        });

        // Worker thread tgkill targeting itself + mismatched TGID.
        let (wt_mismatch, wt_ok) = std::thread::spawn(|| {
            let my_tid = unsafe { sys::gettid() }.unwrap_or(-1) as i32;
            let r_bad = unsafe { sys::tgkill(2, my_tid, 0) };
            let r_ok = unsafe { sys::tgkill(1, my_tid, libc::SIGUSR1) };
            (r_bad, r_ok)
        })
        .join()
        .map_err(|_| "tgkill worker panicked".to_string())?;
        expected += 1;
        p.expect_sys_err("worker tgkill(2, my_tid, 0)", Errno::ESRCH, wt_mismatch);
        p.expect_sys_ok("worker tgkill(1, my_tid, SIGUSR1)", wt_ok);
        p.check(
            "worker tgkill delivered",
            wait_count(&SIG_USR1_COUNT, expected),
            "timed out waiting for worker SIGUSR1".to_string(),
        );
        p.expect_eq(
            "worker tgkill (si_pid, si_code)",
            (
                SIG_USR1_PID.load(Ordering::Acquire),
                SIG_USR1_CODE.load(Ordering::Acquire),
            ),
            (1, SI_TKILL),
        );

        // 4. Cross-process kill + SIGCHLD si_pid.
        let mut c2p = [0i32; 2];
        let mut p2c = [0i32; 2];
        if unsafe { libc::pipe(c2p.as_mut_ptr()) } != 0
            || unsafe { libc::pipe(p2c.as_mut_ptr()) } != 0
        {
            return Err(format!("pipe failed: {}", io::Error::last_os_error()));
        }
        let host_cpid = unsafe { libc::fork() };
        if host_cpid < 0 {
            return Err(format!("fork failed: {}", io::Error::last_os_error()));
        }
        if host_cpid == 0 {
            unsafe {
                libc::close(c2p[0]);
                libc::close(p2c[1]);
            }
            SIG_USR1_COUNT.store(0, Ordering::Release);
            SIG_USR1_PID.store(-1, Ordering::Release);
            let child_guest_pid = unsafe { sys::getpid() }.unwrap_or(-1) as i32;
            unsafe {
                libc::write(
                    c2p[1],
                    &child_guest_pid as *const i32 as *const libc::c_void,
                    4,
                );
                let _ = sys::kill(1, libc::SIGUSR1);
            }
            let mut go = 0u8;
            unsafe { libc::read(p2c[0], &mut go as *mut u8 as *mut libc::c_void, 1) };
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while SIG_USR1_COUNT.load(Ordering::Acquire) < 1 && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            let seen_pid = SIG_USR1_PID.load(Ordering::Acquire);
            unsafe {
                libc::write(c2p[1], &seen_pid as *const i32 as *const libc::c_void, 4);
                libc::close(c2p[1]);
                libc::close(p2c[0]);
                libc::_exit(7);
            }
        }
        unsafe {
            libc::close(c2p[1]);
            libc::close(p2c[0]);
        }
        let mut child_guest_pid = 0i32;
        unsafe {
            libc::read(
                c2p[0],
                &mut child_guest_pid as *mut i32 as *mut libc::c_void,
                4,
            );
        }
        expected += 1;
        p.check(
            "child -> root SIGUSR1 delivered",
            wait_count(&SIG_USR1_COUNT, expected),
            "timed out waiting for child SIGUSR1".to_string(),
        );
        p.expect_eq(
            "child -> root si_pid",
            SIG_USR1_PID.load(Ordering::Acquire),
            child_guest_pid,
        );

        let go = 1u8;
        unsafe { libc::write(p2c[1], &go as *const u8 as *const libc::c_void, 1) };
        p.expect_sys_ok("root -> child SIGUSR1", unsafe {
            sys::kill(child_guest_pid, libc::SIGUSR1)
        });
        let mut child_seen_pid = -1i32;
        unsafe {
            libc::read(
                c2p[0],
                &mut child_seen_pid as *mut i32 as *mut libc::c_void,
                4,
            );
            libc::close(c2p[0]);
            libc::close(p2c[1]);
            libc::waitpid(host_cpid, std::ptr::null_mut(), 0);
        }
        p.expect_eq("root -> child si_pid", child_seen_pid, 1);

        p.check(
            "SIGCHLD delivered",
            wait_count(&SIG_CHLD_COUNT, 1),
            "timed out waiting for SIGCHLD".to_string(),
        );
        p.expect_eq(
            "SIGCHLD (si_pid, si_code, si_status)",
            (
                SIG_CHLD_PID.load(Ordering::Acquire),
                SIG_CHLD_CODE.load(Ordering::Acquire),
                SIG_CHLD_STATUS.load(Ordering::Acquire),
            ),
            (child_guest_pid, CLD_EXITED, 7),
        );

        // 5. kill(-1, SIGTERM) broadcasts to all non-PID-1 guests without hitting root.
        let mut ready = [0i32; 2];
        if unsafe { libc::pipe(ready.as_mut_ptr()) } != 0 {
            return Err(format!("pipe failed: {}", io::Error::last_os_error()));
        }
        let mut kids = [0i32; 2];
        for slot in &mut kids {
            let k = unsafe { libc::fork() };
            if k < 0 {
                return Err(format!("fork failed: {}", io::Error::last_os_error()));
            }
            if k == 0 {
                let b = 1u8;
                unsafe {
                    libc::close(ready[0]);
                    libc::write(ready[1], &b as *const u8 as *const libc::c_void, 1);
                    libc::close(ready[1]);
                    libc::pause();
                    libc::_exit(99);
                }
            }
            *slot = k;
        }
        unsafe { libc::close(ready[1]) };
        let mut rbuf = [0u8; 2];
        let mut rgot = 0usize;
        while rgot < 2 {
            let n = unsafe { libc::read(ready[0], rbuf.as_mut_ptr().add(rgot).cast(), 2 - rgot) };
            if n <= 0 {
                break;
            }
            rgot += n as usize;
        }
        unsafe { libc::close(ready[0]) };

        p.expect_sys_ok("kill(-1, SIGTERM)", unsafe { sys::kill(-1, libc::SIGTERM) });
        for k in kids {
            let mut st = 0i32;
            let waited = unsafe { libc::waitpid(k, &mut st, 0) };
            let wait_err = io::Error::last_os_error();
            p.check(
                "broadcast child killed by SIGTERM",
                waited == k && libc::WIFSIGNALED(st) && libc::WTERMSIG(st) == libc::SIGTERM,
                format!("child guest_pid={k} waited={waited} errno={wait_err} raw_status={st:#x}"),
            );
        }
    })?;

    Ok(())
}

fn out_of_tree_signal_impl(_payload: ()) -> GuestResult<i32, String> {
    SIG_USR2_COUNT.store(0, Ordering::Release);
    SIG_USR2_PID.store(-1, Ordering::Release);
    unsafe { install_siginfo_handler(libc::SIGUSR2, sigusr2_handler) }
        .map_err(|e| format!("sigaction SIGUSR2 failed: {e}"))?;

    // Report real host PID via host `/proc/self` (still untranslated in Step 3).
    let host_pid = std::fs::read_link("/proc/self")
        .map_err(|e| format!("readlink /proc/self failed: {e}"))?
        .to_string_lossy()
        .into_owned();
    let line = format!("{host_pid}\n");
    unsafe {
        libc::write(1, line.as_ptr().cast(), line.len());
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while SIG_USR2_COUNT.load(Ordering::Acquire) < 1 {
        if std::time::Instant::now() >= deadline {
            return Err("timed out waiting for out-of-tree SIGUSR2".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    Ok(SIG_USR2_PID.load(Ordering::Acquire))
}

/// A signal sent from outside the `--init` guest tree must arrive with
/// `si_pid == 0` (mirroring Linux cross-namespace signal semantics).
#[apply(gauntlet_lib_test)]
fn test_init_mode_out_of_tree_signal_zeroes_si_pid(#[case] gauntlet: Gauntlet) -> Result<()> {
    let mirage = gauntlet.with_init(true).mirage().stdout(Stdio::piped());
    let entry = register_guest_entrypoint!(&mirage, out_of_tree_signal_impl);
    let mut task = entry.spawn(())?;

    let stdout_fd = task.child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(std::fs::File::from(stdout_fd));
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| anyhow::anyhow!("read guest host_pid failed: {e}"))?;
    let guest_host_pid: i32 = line
        .trim()
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid guest host_pid {line:?}: {e}"))?;

    let rc = unsafe { libc::kill(guest_host_pid, libc::SIGUSR2) };
    assert_eq!(
        rc,
        0,
        "host kill(SIGUSR2) failed: {}",
        io::Error::last_os_error()
    );

    let observed_si_pid: i32 = task.join()?;
    assert_eq!(
        observed_si_pid, 0,
        "out-of-tree signal must deliver si_pid == 0, got {observed_si_pid}"
    );
    Ok(())
}

/// Verifies `fork`/`clone`/`clone3` return-value translation,
/// `CLONE_PARENT_SETTID`/`CLONE_CHILD_SETTID` rewriting (`raise`, `pthread_kill`,
/// `pthread_join`), bidirectional `wait4`/`waitid` translation (including
/// `WNOHANG` and `siginfo_t.si_pid`), and `std::process::Command` coherence in
/// `--init` mode.
#[apply(gauntlet_lib_test)]
fn test_init_mode_fork_clone_return_values_and_wait4_waitid(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    const CLD_EXITED: i32 = 1;

    let host_tracer_pid = std::process::id();
    let g = gauntlet
        .with_init(true)
        .with_env("HOST_TRACER_PID", host_tracer_pid.to_string());

    gauntlet_probe!(&g, |p| {
        let host_tracer_pid: i32 = std::env::var("HOST_TRACER_PID")
            .expect("HOST_TRACER_PID env")
            .parse()
            .expect("valid host PID");

        let wait_count = |counter: &AtomicI32, target: i32| -> bool {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while counter.load(Ordering::Acquire) < target {
                if std::time::Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            true
        };

        let read_i32 = |fd: i32| -> i32 {
            let mut val = -1i32;
            let mut got = 0usize;
            while got < 4 {
                let n = unsafe {
                    libc::read(
                        fd,
                        (&mut val as *mut i32 as *mut u8).add(got).cast(),
                        4 - got,
                    )
                };
                if n <= 0 {
                    break;
                }
                got += n as usize;
            }
            val
        };

        unsafe { install_siginfo_handler(libc::SIGUSR1, sigusr1_handler) }
            .map_err(|e| format!("sigaction SIGUSR1 failed: {e}"))?;

        // 1. fork() returns guest PID, child raise() uses rewritten CLONE_CHILD_SETTID,
        //    and wait4() validates/translates bidirectionally.
        let mut c2p = [0i32; 2];
        let mut p2c = [0i32; 2];
        if unsafe { libc::pipe(c2p.as_mut_ptr()) } != 0
            || unsafe { libc::pipe(p2c.as_mut_ptr()) } != 0
        {
            return Err(format!("pipe failed: {}", io::Error::last_os_error()));
        }

        let fork_ret = unsafe { libc::fork() };
        if fork_ret < 0 {
            return Err(format!("fork failed: {}", io::Error::last_os_error()));
        }
        if fork_ret == 0 {
            unsafe {
                libc::close(c2p[0]);
                libc::close(p2c[1]);
            }
            SIG_USR1_COUNT.store(0, Ordering::Release);
            let mut tid_slot = 0i32;
            let set_tid_ret = unsafe { sys::set_tid_address(&mut tid_slot) };
            let raised = unsafe { libc::raise(libc::SIGUSR1) };
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while SIG_USR1_COUNT.load(Ordering::Acquire) < 1 && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            let my_guest_pid = unsafe { sys::getpid() }.unwrap_or(-1) as i32;
            let set_tid_ok = set_tid_ret.unwrap_or(-1) as i32;
            let report = [
                my_guest_pid,
                set_tid_ok,
                raised,
                SIG_USR1_COUNT.load(Ordering::Acquire),
            ];
            unsafe {
                libc::write(
                    c2p[1],
                    report.as_ptr().cast(),
                    std::mem::size_of_val(&report),
                );
                let mut go = 0u8;
                libc::read(p2c[0], &mut go as *mut u8 as *mut libc::c_void, 1);
                libc::close(c2p[1]);
                libc::close(p2c[0]);
                libc::_exit(19);
            }
        }
        unsafe {
            libc::close(c2p[1]);
            libc::close(p2c[0]);
        }
        let child_guest_pid = read_i32(c2p[0]);
        let child_set_tid_ret = read_i32(c2p[0]);
        let child_raised = read_i32(c2p[0]);
        let child_sig_count = read_i32(c2p[0]);
        unsafe { libc::close(c2p[0]) };

        p.check(
            "fork_ret >= 2",
            fork_ret >= 2,
            format!("got fork_ret={fork_ret}"),
        );
        p.expect_eq("fork_ret == child sys::getpid()", fork_ret, child_guest_pid);
        p.expect_eq(
            "child set_tid_address() == child_guest_pid",
            child_set_tid_ret,
            child_guest_pid,
        );
        p.expect_eq("child raise(SIGUSR1) == 0", child_raised, 0);
        p.check(
            "child raise(SIGUSR1) delivered",
            child_sig_count >= 1,
            format!("got count={child_sig_count}"),
        );

        let mut st = 0i32;
        p.expect_eq(
            "wait4(fork_ret, WNOHANG) while running",
            unsafe { sys::wait4(fork_ret, &mut st, libc::WNOHANG, sys::NULL) },
            Ok(0),
        );
        p.expect_sys_err("wait4(99999)", Errno::ECHILD, unsafe {
            sys::wait4(99999, &mut st, 0, sys::NULL)
        });
        p.expect_sys_err("wait4(host_tracer_pid)", Errno::ECHILD, unsafe {
            sys::wait4(host_tracer_pid, &mut st, 0, sys::NULL)
        });
        p.expect_sys_err("wait4(-9999)", Errno::ECHILD, unsafe {
            sys::wait4(-9999, &mut st, 0, sys::NULL)
        });
        p.expect_sys_err("wait4(i32::MIN)", Errno::ECHILD, unsafe {
            sys::wait4(i32::MIN, &mut st, 0, sys::NULL)
        });
        p.expect_sys_err("wait4 invalid options", Errno::EINVAL, unsafe {
            sys::wait4(fork_ret, &mut st, 0x1234_5678, sys::NULL)
        });

        let go = 1u8;
        unsafe {
            libc::write(p2c[1], &go as *const u8 as *const libc::c_void, 1);
            libc::close(p2c[1]);
        }
        p.expect_eq(
            "wait4(fork_ret)",
            unsafe { sys::wait4(fork_ret, &mut st, 0, sys::NULL) },
            Ok(fork_ret as i64),
        );
        p.check(
            "wait4(fork_ret) exit code 19",
            libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 19,
            format!("raw status={st:#x}"),
        );

        // 2. wait4(-1) and wait4(0) return guest PIDs.
        let child2 = unsafe { libc::fork() };
        if child2 < 0 {
            return Err(format!(
                "fork child2 failed: {}",
                io::Error::last_os_error()
            ));
        }
        if child2 == 0 {
            unsafe { libc::_exit(23) };
        }
        st = 0;
        p.expect_eq(
            "wait4(-1)",
            unsafe { sys::wait4(-1, &mut st, 0, sys::NULL) },
            Ok(child2 as i64),
        );
        p.check(
            "wait4(-1) exit code 23",
            libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 23,
            format!("raw status={st:#x}"),
        );

        let child3 = unsafe { libc::fork() };
        if child3 < 0 {
            return Err(format!(
                "fork child3 failed: {}",
                io::Error::last_os_error()
            ));
        }
        if child3 == 0 {
            unsafe { libc::_exit(29) };
        }
        st = 0;
        p.expect_eq(
            "wait4(0)",
            unsafe { sys::wait4(0, &mut st, 0, sys::NULL) },
            Ok(child3 as i64),
        );
        p.check(
            "wait4(0) exit code 29",
            libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 29,
            format!("raw status={st:#x}"),
        );

        // 3. waitid(P_PID / P_ALL / P_PGID) + WNOHANG + si_pid translation.
        let mut p2c4 = [0i32; 2];
        if unsafe { libc::pipe(p2c4.as_mut_ptr()) } != 0 {
            return Err(format!("pipe4 failed: {}", io::Error::last_os_error()));
        }
        let child4 = unsafe { libc::fork() };
        if child4 < 0 {
            return Err(format!(
                "fork child4 failed: {}",
                io::Error::last_os_error()
            ));
        }
        if child4 == 0 {
            unsafe {
                libc::close(p2c4[1]);
                let mut b = 0u8;
                libc::read(p2c4[0], &mut b as *mut u8 as *mut libc::c_void, 1);
                libc::close(p2c4[0]);
                libc::_exit(31);
            }
        }
        unsafe { libc::close(p2c4[0]) };

        let mut si: libc::siginfo_t = unsafe { std::mem::zeroed() };
        p.expect_sys_ok("waitid(P_PID, child4, WEXITED|WNOHANG)", unsafe {
            sys::waitid(
                libc::P_PID,
                child4 as u32,
                &mut si,
                libc::WEXITED | libc::WNOHANG,
                sys::NULL,
            )
        });
        p.expect_eq("waitid WNOHANG si_pid == 0", unsafe { si.si_pid() }, 0);
        p.expect_sys_err("waitid(P_PID, host_tracer_pid)", Errno::ECHILD, unsafe {
            sys::waitid(
                libc::P_PID,
                host_tracer_pid as u32,
                &mut si,
                libc::WEXITED,
                sys::NULL,
            )
        });
        p.expect_sys_err("waitid(P_PID, 0)", Errno::EINVAL, unsafe {
            sys::waitid(libc::P_PID, 0, &mut si, libc::WEXITED, sys::NULL)
        });
        p.expect_sys_err("waitid(P_PGID, 9999)", Errno::ECHILD, unsafe {
            sys::waitid(libc::P_PGID, 9999, &mut si, libc::WEXITED, sys::NULL)
        });
        p.expect_sys_err("waitid options == 0", Errno::EINVAL, unsafe {
            sys::waitid(libc::P_PID, 99999, &mut si, 0, sys::NULL)
        });

        unsafe {
            libc::write(p2c4[1], &go as *const u8 as *const libc::c_void, 1);
            libc::close(p2c4[1]);
        }
        si = unsafe { std::mem::zeroed() };
        p.expect_sys_ok("waitid(P_PID, child4, WEXITED)", unsafe {
            sys::waitid(
                libc::P_PID,
                child4 as u32,
                &mut si,
                libc::WEXITED,
                sys::NULL,
            )
        });
        p.expect_eq(
            "waitid(P_PID) (si_pid, si_code, si_status)",
            (unsafe { si.si_pid() }, si.si_code, unsafe {
                si.si_status()
            }),
            (child4, CLD_EXITED, 31),
        );

        let child5 = unsafe { libc::fork() };
        if child5 < 0 {
            return Err(format!(
                "fork child5 failed: {}",
                io::Error::last_os_error()
            ));
        }
        if child5 == 0 {
            unsafe { libc::_exit(37) };
        }
        si = unsafe { std::mem::zeroed() };
        p.expect_sys_ok("waitid(P_ALL, 0, WEXITED)", unsafe {
            sys::waitid(libc::P_ALL, 0, &mut si, libc::WEXITED, sys::NULL)
        });
        p.expect_eq(
            "waitid(P_ALL) (si_pid, si_status)",
            (unsafe { si.si_pid() }, unsafe { si.si_status() }),
            (child5, 37),
        );

        let child6 = unsafe { libc::fork() };
        if child6 < 0 {
            return Err(format!(
                "fork child6 failed: {}",
                io::Error::last_os_error()
            ));
        }
        if child6 == 0 {
            unsafe { libc::_exit(41) };
        }
        si = unsafe { std::mem::zeroed() };
        p.expect_sys_ok("waitid(P_PGID, 1, WEXITED)", unsafe {
            sys::waitid(libc::P_PGID, 1, &mut si, libc::WEXITED, sys::NULL)
        });
        p.expect_eq(
            "waitid(P_PGID, 1) (si_pid, si_status)",
            (unsafe { si.si_pid() }, unsafe { si.si_status() }),
            (child6, 41),
        );

        // 4. Thread CLONE_PARENT_SETTID / CLONE_CHILD_SETTID via pthread_kill + join.
        SIG_USR1_COUNT.store(0, Ordering::Release);
        let (tx, rx) = std::sync::mpsc::channel::<usize>();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let handle = std::thread::spawn(move || {
            let self_pt = unsafe { libc::pthread_self() } as usize;
            tx.send(self_pt).expect("send pthread_t");
            done_rx.recv().expect("recv done");
        });
        let worker_pt = rx.recv().map_err(|e| format!("recv pthread_t: {e}"))? as libc::pthread_t;
        let ptk_rc = unsafe { libc::pthread_kill(worker_pt, libc::SIGUSR1) };
        p.expect_eq("pthread_kill(worker, SIGUSR1) == 0", ptk_rc, 0);
        p.check(
            "pthread_kill SIGUSR1 delivered",
            wait_count(&SIG_USR1_COUNT, 1),
            "timed out waiting for pthread_kill SIGUSR1".to_string(),
        );
        let _ = done_tx.send(());
        handle
            .join()
            .map_err(|_| "pthread_kill worker panicked".to_string())?;

        // 5. std::process::Command spawn id matches printed $$.
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "echo $$"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("Command::spawn failed: {e}"))?;
        let spawned_id = child.id() as i32;
        let output = child
            .wait_with_output()
            .map_err(|e| format!("wait_with_output failed: {e}"))?;
        let printed_pid: i32 = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .map_err(|e| format!("bad $$ output {:?}: {e}", output.stdout))?;
        p.check(
            "Command::id() >= 2",
            spawned_id >= 2,
            format!("got spawned_id={spawned_id}"),
        );
        p.expect_eq("Command::id() == printed $$", spawned_id, printed_pid);
    })?;

    Ok(())
}

/// Verifies orphan reparenting to guest PID 1 (`PR_SET_CHILD_SUBREAPER` +
/// `PidMap::mark_exited`) for both live and already-exited zombie grandchildren.
#[apply(gauntlet_lib_test)]
fn test_init_mode_orphan_reparenting_to_pid1(#[case] gauntlet: Gauntlet) -> Result<()> {
    let g = gauntlet.with_init(true);

    gauntlet_probe!(&g, |p| {
        let read_i32 = |fd: i32| -> i32 {
            let mut val = -1i32;
            let mut got = 0usize;
            while got < 4 {
                let n = unsafe {
                    libc::read(
                        fd,
                        (&mut val as *mut i32 as *mut u8).add(got).cast(),
                        4 - got,
                    )
                };
                if n <= 0 {
                    break;
                }
                got += n as usize;
            }
            val
        };

        // 1. Live orphan case: child A forks grandchild B, child A exits immediately,
        //    grandchild B sees getppid() == 1, exits 42, and PID 1 reaps B via wait4(-1).
        let mut gc_pipe = [0i32; 2];
        if unsafe { libc::pipe(gc_pipe.as_mut_ptr()) } != 0 {
            return Err(format!("pipe failed: {}", io::Error::last_os_error()));
        }
        let child_a = unsafe { libc::fork() };
        if child_a < 0 {
            return Err(format!(
                "fork child_a failed: {}",
                io::Error::last_os_error()
            ));
        }
        if child_a == 0 {
            let gc_b = unsafe { libc::fork() };
            if gc_b == 0 {
                let gc_pid = unsafe { sys::getpid() }.unwrap_or(-1) as i32;
                unsafe {
                    libc::close(gc_pipe[0]);
                    libc::write(gc_pipe[1], &gc_pid as *const i32 as *const libc::c_void, 4);
                }
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
                let mut ppid = unsafe { libc::getppid() };
                while ppid != 1 && std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                    ppid = unsafe { libc::getppid() };
                }
                unsafe {
                    libc::write(gc_pipe[1], &ppid as *const i32 as *const libc::c_void, 4);
                    libc::close(gc_pipe[1]);
                    libc::_exit(42);
                }
            }
            unsafe {
                libc::close(gc_pipe[0]);
                libc::close(gc_pipe[1]);
                libc::_exit(0);
            }
        }
        unsafe { libc::close(gc_pipe[1]) };
        let mut st = 0i32;
        p.expect_eq(
            "reap child_a",
            unsafe { sys::wait4(child_a, &mut st, 0, sys::NULL) },
            Ok(child_a as i64),
        );
        let gc_b_pid = read_i32(gc_pipe[0]);
        let gc_b_ppid = read_i32(gc_pipe[0]);
        unsafe { libc::close(gc_pipe[0]) };

        p.check(
            "grandchild_b guest pid >= 2",
            gc_b_pid >= 2,
            format!("got gc_b_pid={gc_b_pid}"),
        );
        p.expect_eq("live orphan grandchild_b getppid() == 1", gc_b_ppid, 1);

        st = 0;
        p.expect_eq(
            "PID 1 reaps live orphan grandchild_b via wait4(-1)",
            unsafe { sys::wait4(-1, &mut st, 0, sys::NULL) },
            Ok(gc_b_pid as i64),
        );
        p.check(
            "live orphan grandchild_b exit code 42",
            libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 42,
            format!("raw status={st:#x}"),
        );

        // 2. Zombie orphan case: grandchild D exits 43 before child C exits (unreaped);
        //    PID 1 reaps child C, then reaps orphaned zombie grandchild D via waitid(P_ALL).
        let mut z_pipe = [0i32; 2];
        if unsafe { libc::pipe(z_pipe.as_mut_ptr()) } != 0 {
            return Err(format!("z_pipe failed: {}", io::Error::last_os_error()));
        }
        let child_c = unsafe { libc::fork() };
        if child_c < 0 {
            return Err(format!(
                "fork child_c failed: {}",
                io::Error::last_os_error()
            ));
        }
        if child_c == 0 {
            let mut sync = [0i32; 2];
            let _ = unsafe { libc::pipe(sync.as_mut_ptr()) };
            let gc_d = unsafe { libc::fork() };
            if gc_d == 0 {
                let gc_pid = unsafe { sys::getpid() }.unwrap_or(-1) as i32;
                unsafe {
                    libc::close(z_pipe[0]);
                    libc::close(sync[0]);
                    libc::write(z_pipe[1], &gc_pid as *const i32 as *const libc::c_void, 4);
                    libc::close(z_pipe[1]);
                    libc::close(sync[1]);
                    libc::_exit(43);
                }
            }
            unsafe {
                libc::close(z_pipe[0]);
                libc::close(z_pipe[1]);
                libc::close(sync[1]);
                // Wait for grandchild D to close sync[1] (exiting).
                let mut b = 0u8;
                libc::read(sync[0], &mut b as *mut u8 as *mut libc::c_void, 1);
                libc::close(sync[0]);
                std::thread::sleep(std::time::Duration::from_millis(20));
                libc::_exit(0);
            }
        }
        unsafe { libc::close(z_pipe[1]) };
        let gc_d_pid = read_i32(z_pipe[0]);
        unsafe { libc::close(z_pipe[0]) };

        st = 0;
        p.expect_eq(
            "reap child_c",
            unsafe { sys::wait4(child_c, &mut st, 0, sys::NULL) },
            Ok(child_c as i64),
        );
        let mut si: libc::siginfo_t = unsafe { std::mem::zeroed() };
        p.expect_sys_ok(
            "PID 1 reaps zombie orphan grandchild_d via waitid(P_ALL)",
            unsafe { sys::waitid(libc::P_ALL, 0, &mut si, libc::WEXITED, sys::NULL) },
        );
        p.expect_eq(
            "zombie orphan grandchild_d (si_pid, si_status)",
            (unsafe { si.si_pid() }, unsafe { si.si_status() }),
            (gc_d_pid, 43),
        );
    })?;

    Ok(())
}

/// Verifies `ProcFilesystem` (`Mount::Proc`) filtering and synthesis in
/// `--init` mode: `/proc/self` & `/proc/thread-self`, `/proc` & `/proc/1/task`
/// readdir filtering, `ENOENT` on unmapped host PIDs & leading zeros,
/// rewritten `status`/`stat`/`loadavg`, mapped passthrough & magic links, and
/// `EROFS` on writes.
#[apply(gauntlet_lib_test)]
fn test_init_mode_procfs_filtering_and_synthesis(#[case] gauntlet: Gauntlet) -> Result<()> {
    let host_tracer_pid = std::process::id();
    let g = gauntlet
        .with_init(true)
        .with_mount(MountSpec::proc("/proc"))
        .with_env("HOST_TRACER_PID", host_tracer_pid.to_string());

    gauntlet_probe!(&g, |p| {
        let host_tracer_pid: i32 = std::env::var("HOST_TRACER_PID")
            .expect("HOST_TRACER_PID env")
            .parse()
            .expect("valid host PID");

        let parse_status_field = |content: &str, key: &str| -> Option<String> {
            content
                .lines()
                .find_map(|line| line.strip_prefix(key).map(|rest| rest.trim().to_string()))
        };

        let parse_stat_ids = |content: &str| -> Option<(i32, i32, i32, i32)> {
            let rparen = content.rfind(')')?;
            let mut it = content[rparen + 1..].split_whitespace();
            let pid: i32 = content.split_whitespace().next()?.parse().ok()?;
            let _state = it.next()?;
            let ppid: i32 = it.next()?.parse().ok()?;
            let pgrp: i32 = it.next()?.parse().ok()?;
            let session: i32 = it.next()?.parse().ok()?;
            Some((pid, ppid, pgrp, session))
        };

        let read_errno =
            |path: &str| -> Option<i32> { std::fs::read_to_string(path).err()?.raw_os_error() };

        // 1. Root /proc/self and /proc/thread-self symlinks.
        p.expect_eq(
            "readlink /proc/self",
            std::fs::read_link("/proc/self")
                .map(|v| v.to_string_lossy().into_owned())
                .ok(),
            Some("1".to_string()),
        );
        p.expect_eq(
            "readlink /proc/thread-self",
            std::fs::read_link("/proc/thread-self")
                .map(|v| v.to_string_lossy().into_owned())
                .ok(),
            Some("1/task/1".to_string()),
        );

        // 2. Live worker thread kept alive while inspected.
        let (w_tx, w_rx) = std::sync::mpsc::channel::<(i32, String, String, String)>();
        let (w_done_tx, w_done_rx) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || {
            let tid = unsafe { sys::gettid() }.unwrap_or(-1) as i32;
            let s_link = std::fs::read_link("/proc/self")
                .map(|v| v.to_string_lossy().into_owned())
                .unwrap_or_default();
            let ts_link = std::fs::read_link("/proc/thread-self")
                .map(|v| v.to_string_lossy().into_owned())
                .unwrap_or_default();
            let ts_status = std::fs::read_to_string("/proc/thread-self/status").unwrap_or_default();
            w_tx.send((tid, s_link, ts_link, ts_status))
                .expect("send worker info");
            w_done_rx.recv().expect("recv worker done");
        });
        let (worker_tid, w_self, w_tself, w_ts_status) = w_rx
            .recv()
            .map_err(|e| format!("recv worker info failed: {e}"))?;
        p.expect_eq("worker readlink /proc/self", w_self, "1".to_string());
        p.expect_eq(
            "worker readlink /proc/thread-self",
            w_tself,
            format!("1/task/{worker_tid}"),
        );
        p.expect_eq(
            "worker /proc/thread-self/status Pid",
            parse_status_field(&w_ts_status, "Pid:"),
            Some(worker_tid.to_string()),
        );
        p.expect_eq(
            "worker /proc/thread-self/status Tgid",
            parse_status_field(&w_ts_status, "Tgid:"),
            Some("1".to_string()),
        );
        p.expect_eq(
            "worker /proc/thread-self/status PPid",
            parse_status_field(&w_ts_status, "PPid:"),
            Some("0".to_string()),
        );
        p.expect_eq(
            "worker /proc/thread-self/status TracerPid",
            parse_status_field(&w_ts_status, "TracerPid:"),
            Some("0".to_string()),
        );

        // 3. Fork a child held alive via pipe while root inspects /proc.
        let mut p2c = [0i32; 2];
        if unsafe { libc::pipe(p2c.as_mut_ptr()) } != 0 {
            return Err(format!("pipe failed: {}", io::Error::last_os_error()));
        }
        let child_pid = unsafe { libc::fork() };
        if child_pid < 0 {
            return Err(format!("fork failed: {}", io::Error::last_os_error()));
        }
        if child_pid == 0 {
            unsafe {
                libc::close(p2c[1]);
                let mut b = 0u8;
                libc::read(p2c[0], &mut b as *mut u8 as *mut libc::c_void, 1);
                libc::close(p2c[0]);
                libc::_exit(0);
            }
        }
        unsafe { libc::close(p2c[0]) };

        // 4. readdir("/proc") & readdir("/proc/1/task").
        let proc_entries: Vec<String> = std::fs::read_dir("/proc")
            .map_err(|e| format!("read_dir /proc failed: {e}"))?
            .filter_map(|e| {
                e.ok()
                    .map(|ent| ent.file_name().to_string_lossy().into_owned())
            })
            .collect();
        for required in [
            "1".to_string(),
            child_pid.to_string(),
            "self".to_string(),
            "thread-self".to_string(),
            "mounts".to_string(),
            "loadavg".to_string(),
            "sys".to_string(),
        ] {
            p.check(
                &format!("/proc contains {required}"),
                proc_entries.contains(&required),
                format!("missing {required} in /proc"),
            );
        }
        let unexpected_pids: Vec<String> = proc_entries
            .iter()
            .filter(|name| !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()))
            .filter(|name| **name != "1" && **name != child_pid.to_string())
            .cloned()
            .collect();
        p.expect_eq(
            "/proc numeric entries filtered to guest PIDs only",
            unexpected_pids,
            Vec::<String>::new(),
        );
        p.check(
            "host_tracer_pid absent from /proc",
            !proc_entries.contains(&host_tracer_pid.to_string()),
            format!("host_tracer_pid={host_tracer_pid} leaked in /proc"),
        );

        let task_entries: Vec<String> = std::fs::read_dir("/proc/1/task")
            .map_err(|e| format!("read_dir /proc/1/task failed: {e}"))?
            .filter_map(|e| {
                e.ok()
                    .map(|ent| ent.file_name().to_string_lossy().into_owned())
            })
            .collect();
        let mut numeric_tasks: Vec<i32> = task_entries
            .iter()
            .filter_map(|n| n.parse::<i32>().ok())
            .collect();
        numeric_tasks.sort_unstable();
        p.expect_eq(
            "/proc/1/task contains only guest TIDs",
            numeric_tasks,
            vec![1, worker_tid],
        );

        // 5. Unmapped host PID & leading-zero & invalid task rejection (ENOENT).
        p.expect_eq(
            "metadata /proc/<host_tracer_pid> == ENOENT",
            std::fs::metadata(format!("/proc/{host_tracer_pid}"))
                .err()
                .and_then(|e| e.raw_os_error()),
            Some(Errno::ENOENT as i32),
        );
        p.expect_eq(
            "read /proc/<host_tracer_pid>/status == ENOENT",
            read_errno(&format!("/proc/{host_tracer_pid}/status")),
            Some(Errno::ENOENT as i32),
        );
        p.expect_eq(
            "read /proc/<host_tracer_pid>/stat == ENOENT",
            read_errno(&format!("/proc/{host_tracer_pid}/stat")),
            Some(Errno::ENOENT as i32),
        );
        p.expect_eq(
            "read /proc/01/status == ENOENT",
            read_errno("/proc/01/status"),
            Some(Errno::ENOENT as i32),
        );
        p.expect_eq(
            "read /proc/1/task/999999/status == ENOENT",
            read_errno("/proc/1/task/999999/status"),
            Some(Errno::ENOENT as i32),
        );

        // 6. /proc/<guest_pid>/status & task status synthesis.
        for path in ["/proc/self/status", "/proc/1/status"] {
            let content =
                std::fs::read_to_string(path).map_err(|e| format!("read {path} failed: {e}"))?;
            p.expect_eq(
                &format!("{path} Pid"),
                parse_status_field(&content, "Pid:"),
                Some("1".to_string()),
            );
            p.expect_eq(
                &format!("{path} Tgid"),
                parse_status_field(&content, "Tgid:"),
                Some("1".to_string()),
            );
            p.expect_eq(
                &format!("{path} PPid"),
                parse_status_field(&content, "PPid:"),
                Some("0".to_string()),
            );
            p.expect_eq(
                &format!("{path} TracerPid"),
                parse_status_field(&content, "TracerPid:"),
                Some("0".to_string()),
            );
            for (k, exp) in [
                ("NStgid:", "1"),
                ("NSpid:", "1"),
                ("NSpgid:", "1"),
                ("NSsid:", "1"),
            ] {
                if let Some(val) = parse_status_field(&content, k) {
                    p.expect_eq(&format!("{path} {k}"), val, exp.to_string());
                }
            }
        }

        let child_status = std::fs::read_to_string(format!("/proc/{child_pid}/status"))
            .map_err(|e| format!("read /proc/{child_pid}/status failed: {e}"))?;
        p.expect_eq(
            "child status (Pid, Tgid, PPid, TracerPid)",
            (
                parse_status_field(&child_status, "Pid:"),
                parse_status_field(&child_status, "Tgid:"),
                parse_status_field(&child_status, "PPid:"),
                parse_status_field(&child_status, "TracerPid:"),
            ),
            (
                Some(child_pid.to_string()),
                Some(child_pid.to_string()),
                Some("1".to_string()),
                Some("0".to_string()),
            ),
        );

        let task_status = std::fs::read_to_string(format!("/proc/1/task/{worker_tid}/status"))
            .map_err(|e| format!("read /proc/1/task/{worker_tid}/status failed: {e}"))?;
        p.expect_eq(
            "task status (Pid, Tgid, PPid, TracerPid)",
            (
                parse_status_field(&task_status, "Pid:"),
                parse_status_field(&task_status, "Tgid:"),
                parse_status_field(&task_status, "PPid:"),
                parse_status_field(&task_status, "TracerPid:"),
            ),
            (
                Some(worker_tid.to_string()),
                Some("1".to_string()),
                Some("0".to_string()),
                Some("0".to_string()),
            ),
        );

        // 7. /proc/<guest_pid>/stat & task stat synthesis.
        let root_stat = std::fs::read_to_string("/proc/1/stat")
            .map_err(|e| format!("read /proc/1/stat failed: {e}"))?;
        p.expect_eq(
            "/proc/1/stat ids",
            parse_stat_ids(&root_stat),
            Some((1, 0, 1, 1)),
        );
        let child_stat = std::fs::read_to_string(format!("/proc/{child_pid}/stat"))
            .map_err(|e| format!("read /proc/{child_pid}/stat failed: {e}"))?;
        p.expect_eq(
            "/proc/<child>/stat ids",
            parse_stat_ids(&child_stat),
            Some((child_pid, 1, 1, 1)),
        );
        let task_stat = std::fs::read_to_string(format!("/proc/1/task/{worker_tid}/stat"))
            .map_err(|e| format!("read /proc/1/task/{worker_tid}/stat failed: {e}"))?;
        p.expect_eq(
            "/proc/1/task/<tid>/stat ids",
            parse_stat_ids(&task_stat),
            Some((worker_tid, 0, 1, 1)),
        );

        // 8. Mapped passthrough files, magic links, and read-only enforcement.
        for path in [
            "/proc/1/cmdline".to_string(),
            format!("/proc/{child_pid}/cmdline"),
            "/proc/1/statm".to_string(),
            "/proc/1/maps".to_string(),
        ] {
            let bytes = std::fs::read(&path).map_err(|e| format!("read {path} failed: {e}"))?;
            p.check(
                &format!("{path} readable and non-empty"),
                !bytes.is_empty(),
                format!("{path} was empty"),
            );
        }
        let cwd = std::env::current_dir()
            .map_err(|e| format!("current_dir failed: {e}"))?
            .to_string_lossy()
            .into_owned();
        p.expect_eq(
            "readlink /proc/1/root",
            std::fs::read_link("/proc/1/root")
                .map(|v| v.to_string_lossy().into_owned())
                .ok(),
            Some("/".to_string()),
        );
        p.expect_eq(
            "readlink /proc/1/cwd",
            std::fs::read_link("/proc/1/cwd")
                .map(|v| v.to_string_lossy().into_owned())
                .ok(),
            Some(cwd.clone()),
        );
        p.expect_eq(
            "readlink /proc/self/cwd",
            std::fs::read_link("/proc/self/cwd")
                .map(|v| v.to_string_lossy().into_owned())
                .ok(),
            Some(cwd),
        );

        let tmp_path = format!(
            "/tmp/proc_fd_link_check_{}.txt",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let tmp_file = std::fs::File::create(&tmp_path)
            .map_err(|e| format!("create {tmp_path} failed: {e}"))?;
        use std::os::fd::AsRawFd;
        let fd_link = std::fs::read_link(format!("/proc/1/fd/{}", tmp_file.as_raw_fd()))
            .map(|v| v.to_string_lossy().into_owned())
            .ok();
        drop(tmp_file);
        let _ = std::fs::remove_file(&tmp_path);
        p.expect_eq(
            "readlink /proc/1/fd/<fd> returns masked guest path",
            fd_link,
            Some(tmp_path),
        );

        for ro_path in ["/proc/1/status", "/proc/1/stat", "/proc/loadavg"] {
            let err = std::fs::OpenOptions::new()
                .write(true)
                .open(ro_path)
                .err()
                .and_then(|e| e.raw_os_error());
            p.expect_eq(
                &format!("write open {ro_path} == EROFS"),
                err,
                Some(Errno::EROFS as i32),
            );
        }

        // 9. /proc/loadavg field 5 reports virtual guest PID.
        let loadavg = std::fs::read_to_string("/proc/loadavg")
            .map_err(|e| format!("read /proc/loadavg failed: {e}"))?;
        let last_pid: i32 = loadavg
            .split_whitespace()
            .nth(4)
            .ok_or_else(|| format!("missing field 5 in /proc/loadavg: {loadavg:?}"))?
            .parse()
            .map_err(|e| format!("invalid field 5 in /proc/loadavg {loadavg:?}: {e}"))?;
        p.check(
            "/proc/loadavg last PID is virtual guest PID",
            last_pid >= child_pid && last_pid < 1000,
            format!("got last_pid={last_pid}, child_pid={child_pid}, loadavg={loadavg:?}"),
        );

        // Clean up child and worker.
        let go = 1u8;
        unsafe {
            libc::write(p2c[1], &go as *const u8 as *const libc::c_void, 1);
            libc::close(p2c[1]);
        }
        let mut st = 0i32;
        let _ = unsafe { sys::wait4(child_pid, &mut st, 0, sys::NULL) };
        let _ = w_done_tx.send(());
        worker
            .join()
            .map_err(|_| "procfs worker panicked".to_string())?;
    })?;

    Ok(())
}

/// Verifies `--rootfs` + `--init` `/proc` virtualization from a real Alpine
/// shell across both Binary and Library backends.
#[rstest]
#[case::binary(true)]
#[case::library(false)]
fn test_init_mode_rootfs_procfs_cli_and_library(#[case] use_binary: bool) -> Result<()> {
    let base = Gauntlet::bare(&GAUNTLET_ENV);
    let base = if use_binary {
        base.via_binary()
    } else {
        base.via_library()
    };
    let alpine_parent = base.tmp.create_dir("alpine_parent");
    let alpine_tmp = gauntlet::alpine::AlpineTar::new(GAUNTLET_ENV.alpine.tar_path())
        .install_in_tmp_dir_in(&alpine_parent)?;
    let alpine_path = alpine_tmp.path().to_path_buf();
    let host_tracer_pid = std::process::id();

    let rootfs = base.with_rootfs(&alpine_path).with_init(true);
    rootfs
        .run_sh("exec readlink /proc/self")
        .ok()
        .stdout(|o| o.line("1"));

    let script = format!(
        "\
set -e
test \"$$\" = \"1\"
self_pair=\"$(sh -c 'echo $$; exec readlink /proc/self')\"
sub_pid=\"$(echo \"$self_pair\" | sed -n 1p)\"
sub_self=\"$(echo \"$self_pair\" | sed -n 2p)\"
test \"$sub_pid\" -ge 2
test \"$sub_pid\" = \"$sub_self\"
grep -q '^Pid:[[:space:]]*1$' /proc/1/status
grep -q '^PPid:[[:space:]]*0$' /proc/1/status
grep -q '^TracerPid:[[:space:]]*0$' /proc/1/status
! ls /proc | grep -qx '{host_tracer_pid}'
last_pid=\"$(awk '{{print $5}}' /proc/loadavg)\"
test \"$last_pid\" -ge 1 -a \"$last_pid\" -lt 1000
echo proc_init_ok
"
    );

    rootfs
        .run_sh(script)
        .ok()
        .stdout(|o| o.has_line("proc_init_ok"));

    Ok(())
}

/// Verifies virtual PGID/SID management (`getpgrp`/`getpgid`/`getsid`/`setpgid`/
/// `setsid`), POSIX error rules (including post-`execve` `EACCES` and
/// cross-session `EPERM`), `kill(-pgid)`, multi-PGID `wait4(-pgid)`/`wait4(0)`/
/// `waitid(P_PGID)` (including blocking `HoldForPgidWait`), and
/// `ioctl(TIOCGPGRP/TIOCSPGRP)` in `--init` mode.
#[apply(gauntlet_lib_test)]
fn test_init_mode_pgid_sid_job_control_and_tty_pgrp(#[case] gauntlet: Gauntlet) -> Result<()> {
    const P_PGID: i32 = 2;
    const P_PID: i32 = 1;
    const CLD_KILLED: i32 = 2;

    let g = gauntlet
        .with_init(true)
        .with_mount(MountSpec::proc("/proc"));

    gauntlet_probe!(&g, |p| {
        let libc_res = |rc: i32| -> std::result::Result<i32, Errno> {
            if rc < 0 { Err(Errno::last()) } else { Ok(rc) }
        };

        let parse_stat_pgrp = |pid: i32| -> std::result::Result<i32, String> {
            let content = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .map_err(|e| format!("read /proc/{pid}/stat failed: {e}"))?;
            let after_comm = content
                .rfind(')')
                .ok_or_else(|| format!("malformed /proc/{pid}/stat: {content:?}"))?;
            let fields: Vec<&str> = content[after_comm + 1..].split_whitespace().collect();
            // After ')', index 0 is state (field 3), 1 is ppid (field 4), 2 is pgrp (field 5).
            let pgrp_str = fields
                .get(2)
                .ok_or_else(|| format!("missing pgrp in /proc/{pid}/stat: {content:?}"))?;
            pgrp_str
                .parse::<i32>()
                .map_err(|e| format!("invalid pgrp {pgrp_str:?}: {e}"))
        };

        let read_all_exact = |fd: i32, buf: &mut [u8]| {
            let mut got = 0usize;
            while got < buf.len() {
                let n =
                    unsafe { libc::read(fd, buf.as_mut_ptr().add(got).cast(), buf.len() - got) };
                if n <= 0 {
                    break;
                }
                got += n as usize;
            }
            got
        };

        // 1. Basic getters & root leader rules.
        p.expect_eq("root getpgrp()", unsafe { libc::getpgrp() }, 1);
        p.expect_eq("root getpgid(0)", unsafe { sys::getpgid(0i32) }, Ok(1));
        p.expect_eq("root getpgid(1)", unsafe { sys::getpgid(1i32) }, Ok(1));
        p.expect_eq(
            "root getsid(0)",
            libc_res(unsafe { libc::getsid(0) }),
            Ok(1),
        );
        p.expect_eq(
            "root getsid(1)",
            libc_res(unsafe { libc::getsid(1) }),
            Ok(1),
        );
        p.expect_sys_err("getpgid(-1)", Errno::ESRCH, unsafe { sys::getpgid(-1i32) });
        p.expect_sys_err("getpgid(99999)", Errno::ESRCH, unsafe {
            sys::getpgid(99999i32)
        });
        p.expect_eq(
            "getsid(-1) == ESRCH",
            libc_res(unsafe { libc::getsid(-1) }),
            Err(Errno::ESRCH),
        );
        p.expect_eq(
            "getsid(99999) == ESRCH",
            libc_res(unsafe { libc::getsid(99999) }),
            Err(Errno::ESRCH),
        );
        p.expect_eq(
            "root setsid() == EPERM",
            libc_res(unsafe { libc::setsid() }),
            Err(Errno::EPERM),
        );
        p.expect_sys_err("root setpgid(0, 0)", Errno::EPERM, unsafe {
            sys::setpgid(0i32, 0i32)
        });
        p.expect_sys_err("setpgid(-1, 0)", Errno::EINVAL, unsafe {
            sys::setpgid(-1i32, 0i32)
        });
        p.expect_sys_err("setpgid(0, -1)", Errno::EINVAL, unsafe {
            sys::setpgid(0i32, -1i32)
        });

        // 2. setpgid rules: new PGID, join existing PGID, invalid/unknown, post-execve EACCES.
        let a_pid = unsafe { libc::fork() };
        if a_pid < 0 {
            return Err(format!("fork a failed: {}", io::Error::last_os_error()));
        }
        if a_pid == 0 {
            unsafe {
                libc::pause();
                libc::_exit(0);
            }
        }
        let b_pid = unsafe { libc::fork() };
        if b_pid < 0 {
            return Err(format!("fork b failed: {}", io::Error::last_os_error()));
        }
        if b_pid == 0 {
            unsafe {
                libc::pause();
                libc::_exit(0);
            }
        }

        p.expect_sys_ok("setpgid(a, 0)", unsafe { sys::setpgid(a_pid, 0i32) });
        p.expect_eq(
            "getpgid(a) == a",
            unsafe { sys::getpgid(a_pid) },
            Ok(a_pid as i64),
        );
        p.expect_eq("/proc/<a>/stat pgrp == a", parse_stat_pgrp(a_pid)?, a_pid);
        p.expect_sys_ok("setpgid(b, a)", unsafe { sys::setpgid(b_pid, a_pid) });
        p.expect_eq(
            "getpgid(b) == a",
            unsafe { sys::getpgid(b_pid) },
            Ok(a_pid as i64),
        );
        p.expect_sys_err("setpgid(b, 99999)", Errno::EPERM, unsafe {
            sys::setpgid(b_pid, 99999i32)
        });
        p.expect_sys_err("setpgid(99999, 0)", Errno::ESRCH, unsafe {
            sys::setpgid(99999i32, 0i32)
        });

        let mut ep = [0i32; 2];
        if unsafe { libc::pipe(ep.as_mut_ptr()) } != 0 {
            return Err(format!("pipe ep failed: {}", io::Error::last_os_error()));
        }
        let e_pid = unsafe { libc::fork() };
        if e_pid < 0 {
            return Err(format!("fork e failed: {}", io::Error::last_os_error()));
        }
        if e_pid == 0 {
            unsafe {
                libc::close(ep[0]);
                libc::dup2(ep[1], 1);
                libc::close(ep[1]);
                let argv: [*const libc::c_char; 4] = [
                    c"/bin/sh".as_ptr(),
                    c"-c".as_ptr(),
                    c"echo ready; sleep 5".as_ptr(),
                    std::ptr::null(),
                ];
                let envp: [*const libc::c_char; 1] = [std::ptr::null()];
                let _ = sys::execve(c"/bin/sh", argv.as_ptr(), envp.as_ptr());
                libc::_exit(99);
            }
        }
        unsafe { libc::close(ep[1]) };
        let mut ready_buf = [0u8; 6];
        let _ = read_all_exact(ep[0], &mut ready_buf);
        unsafe { libc::close(ep[0]) };
        p.expect_eq(
            "exec child printed ready",
            std::str::from_utf8(&ready_buf).unwrap_or(""),
            "ready\n",
        );
        p.expect_sys_err("post-execve setpgid(e, 0)", Errno::EACCES, unsafe {
            sys::setpgid(e_pid, 0i32)
        });

        unsafe {
            let _ = sys::kill(e_pid, libc::SIGKILL);
            let _ = sys::kill(a_pid, libc::SIGKILL);
            let _ = sys::kill(b_pid, libc::SIGKILL);
            let mut st = 0i32;
            let _ = sys::wait4(e_pid, &mut st, 0, sys::NULL);
            let _ = sys::wait4(a_pid, &mut st, 0, sys::NULL);
            let _ = sys::wait4(b_pid, &mut st, 0, sys::NULL);
        }

        // 3. setsid rules & cross-session setpgid rejection.
        let mut sp = [0i32; 2];
        let mut s_go = [0i32; 2];
        if unsafe { libc::pipe(sp.as_mut_ptr()) } != 0
            || unsafe { libc::pipe(s_go.as_mut_ptr()) } != 0
        {
            return Err(format!(
                "pipe sp/s_go failed: {}",
                io::Error::last_os_error()
            ));
        }
        let s_pid = unsafe { libc::fork() };
        if s_pid < 0 {
            return Err(format!("fork s failed: {}", io::Error::last_os_error()));
        }
        if s_pid == 0 {
            unsafe {
                libc::close(sp[0]);
                libc::close(s_go[1]);
            }
            let me = unsafe { sys::getpid() }.unwrap_or(-1) as i32;
            let sid1 = libc_res(unsafe { libc::setsid() });
            let sid1_val = sid1.unwrap_or(-1);
            let sid1_err = sid1.err().map(|e| e as i32).unwrap_or(0);
            let getsid_val = libc_res(unsafe { libc::getsid(0) }).unwrap_or(-1);
            let getpgid_val = unsafe { sys::getpgid(0i32) }.unwrap_or(-1) as i32;
            let sid2_err = libc_res(unsafe { libc::setsid() })
                .err()
                .map(|e| e as i32)
                .unwrap_or(0);
            let cross_err = match unsafe { sys::setpgid(me, 1i32) } {
                Err(e) => e as i32,
                Ok(_) => 0,
            };
            let report = [
                me,
                sid1_val,
                sid1_err,
                getsid_val,
                getpgid_val,
                sid2_err,
                cross_err,
            ];
            unsafe {
                libc::write(
                    sp[1],
                    report.as_ptr().cast(),
                    std::mem::size_of_val(&report),
                );
                libc::close(sp[1]);
                let mut b = 0u8;
                let _ = libc::read(s_go[0], (&mut b as *mut u8).cast(), 1);
                libc::close(s_go[0]);
                libc::_exit(0);
            }
        }
        unsafe {
            libc::close(sp[1]);
            libc::close(s_go[0]);
        }
        let mut s_rep_bytes = [0u8; 7 * 4];
        let _ = read_all_exact(sp[0], &mut s_rep_bytes);
        unsafe { libc::close(sp[0]) };
        let s_rep: [i32; 7] = std::array::from_fn(|i| {
            i32::from_ne_bytes(s_rep_bytes[i * 4..(i + 1) * 4].try_into().unwrap())
        });
        let [
            s_me,
            sid1_val,
            sid1_err,
            getsid_val,
            getpgid_val,
            sid2_err,
            cross_err,
        ] = s_rep;
        p.expect_eq("setsid child pid", s_me, s_pid);
        p.expect_eq(
            "setsid() returns child pid",
            (sid1_val, sid1_err),
            (s_pid, 0),
        );
        p.expect_eq("setsid child getsid(0)", getsid_val, s_pid);
        p.expect_eq("setsid child getpgid(0)", getpgid_val, s_pid);
        p.expect_eq("second setsid() == EPERM", sid2_err, Errno::EPERM as i32);
        p.expect_eq(
            "child cross-session setpgid(s, 1) == EPERM",
            cross_err,
            Errno::EPERM as i32,
        );
        p.expect_sys_err("root cross-session setpgid(s, 1)", Errno::EPERM, unsafe {
            sys::setpgid(s_pid, 1i32)
        });
        unsafe {
            let b = 1u8;
            let _ = libc::write(s_go[1], (&b as *const u8).cast(), 1);
            libc::close(s_go[1]);
            let mut st = 0i32;
            let _ = sys::wait4(s_pid, &mut st, 0, sys::NULL);
        }

        // 4. kill(-pgid) & multi-PGID wait4(-pgid) / wait4(0) / waitid(P_PGID).
        let c_pg1 = unsafe { libc::fork() };
        if c_pg1 < 0 {
            return Err(format!("fork c_pg1 failed: {}", io::Error::last_os_error()));
        }
        if c_pg1 == 0 {
            unsafe { libc::_exit(11) };
        }
        // Wait with WNOWAIT until c_pg1 is a zombie in PGID 1.
        let mut zinfo: libc::siginfo_t = unsafe { std::mem::zeroed() };
        p.expect_sys_ok("waitid(P_PID, c_pg1, WEXITED|WNOWAIT)", unsafe {
            sys::waitid(
                P_PID,
                c_pg1,
                &mut zinfo,
                libc::WEXITED | libc::WNOWAIT,
                sys::NULL,
            )
        });
        p.expect_eq("c_pg1 zombie si_pid", unsafe { zinfo.si_pid() }, c_pg1);

        let mut pg2_ready = [0i32; 2];
        let mut pg2_b_go = [0i32; 2];
        if unsafe { libc::pipe(pg2_ready.as_mut_ptr()) } != 0
            || unsafe { libc::pipe(pg2_b_go.as_mut_ptr()) } != 0
        {
            return Err(format!("pipe pg2 failed: {}", io::Error::last_os_error()));
        }

        let c_pg2_a = unsafe { libc::fork() };
        if c_pg2_a < 0 {
            return Err(format!(
                "fork c_pg2_a failed: {}",
                io::Error::last_os_error()
            ));
        }
        if c_pg2_a == 0 {
            unsafe {
                libc::close(pg2_ready[0]);
                libc::close(pg2_b_go[0]);
                libc::close(pg2_b_go[1]);
                let _ = sys::setpgid(0i32, 0i32);
                let b = 1u8;
                let _ = libc::write(pg2_ready[1], (&b as *const u8).cast(), 1);
                libc::close(pg2_ready[1]);
                libc::pause();
                libc::_exit(99);
            }
        }
        let mut rb = [0u8; 1];
        let _ = read_all_exact(pg2_ready[0], &mut rb);
        unsafe { libc::close(pg2_ready[0]) };
        unsafe { libc::close(pg2_ready[1]) };

        let c_pg2_b = unsafe { libc::fork() };
        if c_pg2_b < 0 {
            return Err(format!(
                "fork c_pg2_b failed: {}",
                io::Error::last_os_error()
            ));
        }
        if c_pg2_b == 0 {
            unsafe {
                libc::close(pg2_b_go[1]);
                let mut b = 0u8;
                let _ = libc::read(pg2_b_go[0], (&mut b as *mut u8).cast(), 1);
                libc::close(pg2_b_go[0]);
                libc::_exit(22);
            }
        }
        unsafe { libc::close(pg2_b_go[0]) };
        p.expect_sys_ok("setpgid(c_pg2_b, c_pg2_a)", unsafe {
            sys::setpgid(c_pg2_b, c_pg2_a)
        });

        let mut st = 0i32;
        // WNOHANG wait4(-c_pg2_a) and waitid(P_PGID) must NOT reap c_pg1 zombie.
        p.expect_eq(
            "wait4(-c_pg2_a, WNOHANG) == 0",
            unsafe { sys::wait4(-c_pg2_a, &mut st, libc::WNOHANG, sys::NULL) },
            Ok(0),
        );
        let mut si: libc::siginfo_t = unsafe { std::mem::zeroed() };
        si.si_code = 77;
        p.expect_sys_ok("waitid(P_PGID, c_pg2_a, WNOHANG)", unsafe {
            sys::waitid(
                P_PGID,
                c_pg2_a,
                &mut si,
                libc::WEXITED | libc::WNOHANG,
                sys::NULL,
            )
        });
        p.expect_eq(
            "waitid(P_PGID, WNOHANG) si_pid == 0",
            unsafe { si.si_pid() },
            0,
        );

        // Blocking wait4(-c_pg2_a, 0) exercises HoldForPgidWait: c_pg1 is
        // already a zombie in PGID 1 and must NOT satisfy this wait; once
        // c_pg2_b exits on the pipe write, wait4(-c_pg2_a) reaps c_pg2_b.
        let write_fd = pg2_b_go[1];
        let waker = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            let b = 1u8;
            unsafe {
                let _ = libc::write(write_fd, (&b as *const u8).cast(), 1);
                libc::close(write_fd);
            }
        });
        let waited_b = unsafe { sys::wait4(-c_pg2_a, &mut st, 0, sys::NULL) };
        waker
            .join()
            .map_err(|_| "waker thread panicked".to_string())?;
        p.expect_eq(
            "blocking wait4(-c_pg2_a) reaps c_pg2_b",
            waited_b,
            Ok(c_pg2_b as i64),
        );
        p.check(
            "c_pg2_b exited with status 22",
            libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 22,
            format!("raw status={st:#x}"),
        );

        // kill(-c_pg2_a, SIGTERM) kills c_pg2_a only; reap via waitid(P_PGID).
        p.expect_sys_ok("kill(-c_pg2_a, SIGTERM)", unsafe {
            sys::kill(-c_pg2_a, libc::SIGTERM)
        });
        let mut si_kill: libc::siginfo_t = unsafe { std::mem::zeroed() };
        p.expect_sys_ok("waitid(P_PGID, c_pg2_a, WEXITED)", unsafe {
            sys::waitid(P_PGID, c_pg2_a, &mut si_kill, libc::WEXITED, sys::NULL)
        });
        p.expect_eq(
            "waitid(P_PGID) reaped c_pg2_a with SIGTERM",
            (unsafe { si_kill.si_pid() }, si_kill.si_code, unsafe {
                si_kill.si_status()
            }),
            (c_pg2_a, CLD_KILLED, libc::SIGTERM),
        );

        // No children left in PGID c_pg2_a -> ECHILD.
        p.expect_sys_err("wait4(-c_pg2_a) after reap", Errno::ECHILD, unsafe {
            sys::wait4(-c_pg2_a, &mut st, libc::WNOHANG, sys::NULL)
        });

        // wait4(0) reaps c_pg1 zombie from PGID 1.
        let waited_1 = unsafe { sys::wait4(0i32, &mut st, libc::WNOHANG, sys::NULL) };
        p.expect_eq("wait4(0) reaps c_pg1", waited_1, Ok(c_pg1 as i64));
        p.check(
            "c_pg1 exited with status 11",
            libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 11,
            format!("raw status={st:#x}"),
        );

        // 5. ioctl(TIOCGPGRP) / ioctl(TIOCSPGRP).
        let mut pfds = [0i32; 2];
        if unsafe { libc::pipe(pfds.as_mut_ptr()) } != 0 {
            return Err(format!("pipe pfds failed: {}", io::Error::last_os_error()));
        }
        let mut pgrp = 0i32;
        let gp_res = libc_res(unsafe { libc::ioctl(pfds[0], libc::TIOCGPGRP, &mut pgrp) });
        #[cfg(target_os = "android")]
        p.check(
            "ioctl(pipe, TIOCGPGRP) == ENOTTY or EACCES (Android SELinux)",
            matches!(gp_res, Err(Errno::ENOTTY | Errno::EACCES)),
            format!("got {gp_res:?}"),
        );
        #[cfg(not(target_os = "android"))]
        p.expect_eq(
            "ioctl(pipe, TIOCGPGRP) == ENOTTY",
            gp_res,
            Err(Errno::ENOTTY),
        );
        let one = 1i32;
        let sp_res = libc_res(unsafe { libc::ioctl(pfds[0], libc::TIOCSPGRP, &one) });
        #[cfg(target_os = "android")]
        p.check(
            "ioctl(pipe, TIOCSPGRP, 1) == ENOTTY or EACCES (Android SELinux)",
            matches!(sp_res, Err(Errno::ENOTTY | Errno::EACCES)),
            format!("got {sp_res:?}"),
        );
        #[cfg(not(target_os = "android"))]
        p.expect_eq(
            "ioctl(pipe, TIOCSPGRP, 1) == ENOTTY",
            sp_res,
            Err(Errno::ENOTTY),
        );
        p.expect_eq(
            "ioctl(999, TIOCGPGRP) == EBADF",
            libc_res(unsafe { libc::ioctl(999, libc::TIOCGPGRP, &mut pgrp) }),
            Err(Errno::EBADF),
        );
        p.expect_eq(
            "ioctl(999, TIOCSPGRP, 1) == EBADF",
            libc_res(unsafe { libc::ioctl(999, libc::TIOCSPGRP, &one) }),
            Err(Errno::EBADF),
        );
        let neg = -1i32;
        p.expect_eq(
            "ioctl(pipe, TIOCSPGRP, -1) == EINVAL",
            libc_res(unsafe { libc::ioctl(pfds[0], libc::TIOCSPGRP, &neg) }),
            Err(Errno::EINVAL),
        );
        unsafe {
            libc::close(pfds[0]);
            libc::close(pfds[1]);
        }

        // Controlling TTY foreground PGID test (skipped gracefully if openpty unavailable).
        let mut tp = [0i32; 2];
        if unsafe { libc::pipe(tp.as_mut_ptr()) } != 0 {
            return Err(format!("pipe tp failed: {}", io::Error::last_os_error()));
        }
        let t_pid = unsafe { libc::fork() };
        if t_pid < 0 {
            return Err(format!("fork t failed: {}", io::Error::last_os_error()));
        }
        if t_pid == 0 {
            unsafe { libc::close(tp[0]) };
            let send_report = |vals: &[i32; 7]| unsafe {
                libc::write(tp[1], vals.as_ptr().cast(), std::mem::size_of_val(vals));
                libc::close(tp[1]);
                libc::_exit(0);
            };
            let my_pid = unsafe { sys::getpid() }.unwrap_or(-1) as i32;
            let _ = unsafe { libc::setsid() };
            let master = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
            if master < 0 {
                // Report skipped (vals[0] = 0).
                send_report(&[0, 0, 0, 0, 0, 0, 0]);
            }
            if unsafe { libc::grantpt(master) } != 0 || unsafe { libc::unlockpt(master) } != 0 {
                unsafe { libc::close(master) };
                send_report(&[0, 0, 0, 0, 0, 0, 0]);
            }
            let name = unsafe { libc::ptsname(master) };
            if name.is_null() {
                unsafe { libc::close(master) };
                send_report(&[0, 0, 0, 0, 0, 0, 0]);
            }
            let slave = unsafe { libc::open(name, libc::O_RDWR) };
            if slave < 0 {
                unsafe { libc::close(master) };
                send_report(&[0, 0, 0, 0, 0, 0, 0]);
            }
            let _ = unsafe { libc::ioctl(slave, libc::TIOCSCTTY as _, 0) };
            let initial_fg = unsafe { libc::tcgetpgrp(slave) };

            let mut gp = [0i32; 2];
            let _ = unsafe { libc::pipe(gp.as_mut_ptr()) };
            let gc_pid = unsafe { libc::fork() };
            if gc_pid == 0 {
                unsafe {
                    libc::close(gp[0]);
                    libc::close(master);
                    libc::close(slave);
                    libc::close(tp[1]);
                    let _ = sys::setpgid(0i32, 0i32);
                    let b = 1u8;
                    let _ = libc::write(gp[1], (&b as *const u8).cast(), 1);
                    libc::close(gp[1]);
                    libc::pause();
                    libc::_exit(0);
                }
            }
            unsafe { libc::close(gp[1]) };
            let mut b = 0u8;
            let _ = unsafe { libc::read(gp[0], (&mut b as *mut u8).cast(), 1) };
            unsafe { libc::close(gp[0]) };

            let set_rc = unsafe { libc::tcsetpgrp(slave, gc_pid) };
            let after_fg = unsafe { libc::tcgetpgrp(slave) };
            let unknown_val = 99999i32;
            let unknown_err =
                libc_res(unsafe { libc::ioctl(slave, libc::TIOCSPGRP, &unknown_val) })
                    .err()
                    .map(|e| e as i32)
                    .unwrap_or(0);
            let root_pgid = 1i32;
            let cross_err = libc_res(unsafe { libc::ioctl(slave, libc::TIOCSPGRP, &root_pgid) })
                .err()
                .map(|e| e as i32)
                .unwrap_or(0);

            unsafe {
                let _ = sys::kill(gc_pid, libc::SIGKILL);
                let mut gst = 0i32;
                let _ = sys::wait4(gc_pid, &mut gst, 0, sys::NULL);
                libc::close(slave);
                libc::close(master);
            }
            send_report(&[
                1,
                my_pid,
                initial_fg,
                gc_pid,
                set_rc,
                after_fg,
                (unknown_err << 16) | cross_err,
            ]);
        }
        unsafe { libc::close(tp[1]) };
        let mut trep_bytes = [0u8; 7 * 4];
        let _ = read_all_exact(tp[0], &mut trep_bytes);
        unsafe {
            libc::close(tp[0]);
            let mut tst = 0i32;
            let _ = sys::wait4(t_pid, &mut tst, 0, sys::NULL);
        }
        let trep: [i32; 7] = std::array::from_fn(|i| {
            i32::from_ne_bytes(trep_bytes[i * 4..(i + 1) * 4].try_into().unwrap())
        });
        if trep[0] == 1 {
            let [_, t_me, initial_fg, gc_pid, set_rc, after_fg, packed_errs] = trep;
            let unknown_err = packed_errs >> 16;
            let cross_err = packed_errs & 0xffff;
            p.expect_eq("tty initial tcgetpgrp == session leader", initial_fg, t_me);
            p.expect_eq("tty tcsetpgrp(gc_pid) == 0", set_rc, 0);
            p.expect_eq("tty tcgetpgrp after set == gc_pid", after_fg, gc_pid);
            p.expect_eq(
                "tty TIOCSPGRP(99999) == ESRCH",
                unknown_err,
                Errno::ESRCH as i32,
            );
            p.expect_eq(
                "tty TIOCSPGRP(1) cross-session == EPERM",
                cross_err,
                Errno::EPERM as i32,
            );
        }
    })?;

    Ok(())
}

/// Verifies the Step 7-promoted PID consumers in `--init` mode:
/// `pidfd_open` (plus inherited correctness for `pidfd_send_signal`),
/// `getsockopt(SOL_SOCKET, SO_PEERCRED)` (PID and virtual UID/GID sync), and
/// `fcntl` (`F_GETLK`, `F_OFD_GETLK`, `F_SETOWN`, `F_GETOWN`, `F_SETOWN_EX`,
/// `F_GETOWN_EX`, including shared per-OFD PGID ownership across `dup`).
#[apply(gauntlet_lib_test)]
fn test_init_mode_pidfd_fcntl_and_so_peercred(#[case] gauntlet: Gauntlet) -> Result<()> {
    let host_tracer_pid = std::process::id();
    let g1 = gauntlet
        .with_init(true)
        .with_env("HOST_TRACER_PID", host_tracer_pid.to_string());

    gauntlet_probe!(&g1, |p| {
        const F_GETLK: i32 = 5;
        const F_SETLK: i32 = 6;
        const F_SETOWN: i32 = 8;
        const F_GETOWN: i32 = 9;
        const F_SETOWN_EX: i32 = 15;
        const F_GETOWN_EX: i32 = 16;
        const F_OFD_GETLK: i32 = 36;
        const F_OFD_SETLK: i32 = 37;
        const F_OWNER_TID: i32 = 0;
        const F_OWNER_PID: i32 = 1;
        const F_OWNER_PGRP: i32 = 2;
        const SO_PEERCRED: i32 = 17;

        #[repr(C)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        struct FOwnerEx {
            r#type: i32,
            pid: i32,
        }

        #[repr(C)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        struct UCred {
            pid: i32,
            uid: u32,
            gid: u32,
        }

        let libc_res = |rc: i32| -> std::result::Result<i32, Errno> {
            if rc < 0 { Err(Errno::last()) } else { Ok(rc) }
        };

        let host_tracer_pid: i32 = std::env::var("HOST_TRACER_PID")
            .expect("HOST_TRACER_PID env")
            .parse()
            .expect("valid host PID");

        // 1. pidfd_open validation + pidfd_send_signal on a real guest child.
        p.expect_sys_err("pidfd_open(0, 0)", Errno::EINVAL, unsafe {
            sys::pidfd_open(0i32, 0u32)
        });
        p.expect_sys_err("pidfd_open(-1, 0)", Errno::EINVAL, unsafe {
            sys::pidfd_open(-1i32, 0u32)
        });
        p.expect_sys_err("pidfd_open(host_tracer_pid, 0)", Errno::ESRCH, unsafe {
            sys::pidfd_open(host_tracer_pid, 0u32)
        });
        p.expect_sys_err("pidfd_open(1, 0x1234)", Errno::EINVAL, unsafe {
            sys::pidfd_open(1i32, 0x1234u32)
        });

        // Worker thread TID (non-leader) rejected without PIDFD_THREAD (O_EXCL).
        let (wt_tx, wt_rx) = std::sync::mpsc::channel();
        let (wd_tx, wd_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let tid = unsafe { sys::gettid() }.unwrap_or(-1) as i32;
            let _ = wt_tx.send(tid);
            let _ = wd_rx.recv();
        });
        let worker_tid = wt_rx.recv().map_err(|e| format!("worker recv: {e}"))?;
        p.expect_sys_err("pidfd_open(worker_tid, 0)", Errno::EINVAL, unsafe {
            sys::pidfd_open(worker_tid, 0u32)
        });

        let c_pid = unsafe { libc::fork() };
        if c_pid < 0 {
            return Err(format!("fork failed: {}", io::Error::last_os_error()));
        }
        if c_pid == 0 {
            unsafe {
                libc::pause();
                libc::_exit(0);
            }
        }
        let pfd_res = unsafe { sys::pidfd_open(c_pid, 0u32) };
        match pfd_res {
            Ok(pfd) => {
                p.expect_sys_ok("pidfd_send_signal(pfd, SIGTERM)", unsafe {
                    sys::pidfd_send_signal(pfd as i32, libc::SIGTERM, sys::NULL, 0u32)
                });
                unsafe { libc::close(pfd as i32) };
            }
            Err(e) => {
                p.check(
                    "pidfd_open(child_pid, 0) ok",
                    false,
                    format!("got Err({e:?})"),
                );
            }
        }
        // Ensure child always exits even if pidfd_send_signal failed pre-fix.
        let mut st = 0i32;
        let waited = unsafe { sys::wait4(c_pid, &mut st, libc::WNOHANG, sys::NULL) };
        if waited == Ok(0) {
            unsafe {
                let _ = sys::kill(c_pid, libc::SIGTERM);
                let _ = sys::wait4(c_pid, &mut st, 0, sys::NULL);
            }
        }
        p.check(
            "pidfd child killed by SIGTERM",
            libc::WIFSIGNALED(st) && libc::WTERMSIG(st) == libc::SIGTERM,
            format!("raw status={st:#x}"),
        );

        // 2. getsockopt(SOL_SOCKET, SO_PEERCRED) reports guest PID 1.
        let mut sv = [0i32; 2];
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) } != 0 {
            return Err(format!("socketpair failed: {}", io::Error::last_os_error()));
        }
        let mut cred = UCred {
            pid: -1,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let mut cred_len = std::mem::size_of::<UCred>() as libc::socklen_t;
        let grc = unsafe {
            libc::getsockopt(
                sv[0],
                libc::SOL_SOCKET,
                SO_PEERCRED,
                (&mut cred as *mut UCred).cast(),
                &mut cred_len,
            )
        };
        unsafe {
            libc::close(sv[0]);
            libc::close(sv[1]);
        }
        p.expect_eq("SO_PEERCRED rc == 0", grc, 0);
        p.expect_eq("SO_PEERCRED ucred.pid == 1", cred.pid, 1);

        // 3. fcntl F_GETLK (POSIX lock) and F_OFD_GETLK (OFD lock).
        let lock_path = format!(
            "/tmp/mirage_step8_lock_{}.tmp",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let lock_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&lock_path)
            .map_err(|e| format!("open lock file failed: {e}"))?;
        use std::os::unix::io::AsRawFd;
        let lock_fd = lock_file.as_raw_fd();
        let _ = std::fs::write(&lock_path, b"hello");

        let run_lock_check = |set_cmd: i32,
                              get_cmd: i32,
                              expect_l_pid: Option<i32>|
         -> std::result::Result<(i32, i16, i32), String> {
            let mut c2p = [0i32; 2];
            let mut p2c = [0i32; 2];
            if unsafe { libc::pipe(c2p.as_mut_ptr()) } != 0
                || unsafe { libc::pipe(p2c.as_mut_ptr()) } != 0
            {
                return Err(format!("pipe failed: {}", io::Error::last_os_error()));
            }
            let pid = unsafe { libc::fork() };
            if pid < 0 {
                return Err(format!("fork failed: {}", io::Error::last_os_error()));
            }
            if pid == 0 {
                unsafe {
                    libc::close(c2p[0]);
                    libc::close(p2c[1]);
                }
                let mut fl: libc::flock = unsafe { std::mem::zeroed() };
                fl.l_type = libc::F_WRLCK as i16;
                fl.l_whence = libc::SEEK_SET as i16;
                fl.l_start = 0;
                fl.l_len = 5;
                let cpath = std::ffi::CString::new(lock_path.as_str()).unwrap();
                let cfd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDWR) };
                if cfd >= 0 {
                    let _ = unsafe { libc::fcntl(cfd, set_cmd, &fl) };
                }
                let b = 1u8;
                unsafe {
                    let _ = libc::write(c2p[1], (&b as *const u8).cast(), 1);
                    let mut r = 0u8;
                    let _ = libc::read(p2c[0], (&mut r as *mut u8).cast(), 1);
                    if cfd >= 0 {
                        libc::close(cfd);
                    }
                    libc::close(c2p[1]);
                    libc::close(p2c[0]);
                    libc::_exit(0);
                }
            }
            unsafe {
                libc::close(c2p[1]);
                libc::close(p2c[0]);
            }
            let mut rb = 0u8;
            unsafe { libc::read(c2p[0], (&mut rb as *mut u8).cast(), 1) };
            let mut probe: libc::flock = unsafe { std::mem::zeroed() };
            probe.l_type = libc::F_WRLCK as i16;
            probe.l_whence = libc::SEEK_SET as i16;
            probe.l_start = 0;
            probe.l_len = 5;
            probe.l_pid = 0;
            let _ = unsafe { libc::fcntl(lock_fd, get_cmd, &mut probe) };
            let wb = 1u8;
            unsafe {
                let _ = libc::write(p2c[1], (&wb as *const u8).cast(), 1);
                libc::close(c2p[0]);
                libc::close(p2c[1]);
                let mut cst = 0i32;
                let _ = sys::wait4(pid, &mut cst, 0, sys::NULL);
            }
            let _ = expect_l_pid;
            Ok((pid, probe.l_type, probe.l_pid))
        };

        let (lk_child, lk_type, lk_pid) = run_lock_check(F_SETLK, F_GETLK, None)?;
        p.expect_eq(
            "F_GETLK (l_type, l_pid)",
            (lk_type, lk_pid),
            (libc::F_WRLCK as i16, lk_child),
        );

        let (_ofd_child, ofd_type, ofd_pid) = run_lock_check(F_OFD_SETLK, F_OFD_GETLK, Some(-1))?;
        p.expect_eq(
            "F_OFD_GETLK (l_type, l_pid)",
            (ofd_type, ofd_pid),
            (libc::F_WRLCK as i16, -1),
        );
        drop(lock_file);
        let _ = std::fs::remove_file(&lock_path);

        // 4. fcntl F_SETOWN / F_GETOWN / F_SETOWN_EX / F_GETOWN_EX + dup sharing.
        let mut pfds = [0i32; 2];
        if unsafe { libc::pipe(pfds.as_mut_ptr()) } != 0 {
            return Err(format!("pipe failed: {}", io::Error::last_os_error()));
        }
        let pr = pfds[0];
        p.expect_eq(
            "F_SETOWN(host_tracer_pid) == ESRCH",
            libc_res(unsafe { libc::fcntl(pr, F_SETOWN, host_tracer_pid) }),
            Err(Errno::ESRCH),
        );
        p.expect_eq(
            "F_SETOWN(-99999) == ESRCH",
            libc_res(unsafe { libc::fcntl(pr, F_SETOWN, -99999) }),
            Err(Errno::ESRCH),
        );
        p.expect_eq(
            "F_SETOWN(1) == Ok(0)",
            libc_res(unsafe { libc::fcntl(pr, F_SETOWN, 1) }),
            Ok(0),
        );
        p.expect_eq(
            "F_GETOWN == 1",
            libc_res(unsafe { libc::fcntl(pr, F_GETOWN) }),
            Ok(1),
        );
        let mut owner = FOwnerEx {
            r#type: -1,
            pid: -1,
        };
        p.expect_eq(
            "F_GETOWN_EX after F_SETOWN(1)",
            (
                libc_res(unsafe { libc::fcntl(pr, F_GETOWN_EX, &mut owner) }),
                owner,
            ),
            (
                Ok(0),
                FOwnerEx {
                    r#type: F_OWNER_PID,
                    pid: 1,
                },
            ),
        );

        let tid_owner = FOwnerEx {
            r#type: F_OWNER_TID,
            pid: worker_tid,
        };
        p.expect_eq(
            "F_SETOWN_EX(TID, worker_tid)",
            libc_res(unsafe { libc::fcntl(pr, F_SETOWN_EX, &tid_owner) }),
            Ok(0),
        );
        let mut got_tid = FOwnerEx {
            r#type: -1,
            pid: -1,
        };
        p.expect_eq(
            "F_GETOWN_EX(TID)",
            (
                libc_res(unsafe { libc::fcntl(pr, F_GETOWN_EX, &mut got_tid) }),
                got_tid,
            ),
            (
                Ok(0),
                FOwnerEx {
                    r#type: F_OWNER_TID,
                    pid: worker_tid,
                },
            ),
        );

        let bad_type = FOwnerEx { r#type: 99, pid: 1 };
        p.expect_eq(
            "F_SETOWN_EX(99, 1) == EINVAL",
            libc_res(unsafe { libc::fcntl(pr, F_SETOWN_EX, &bad_type) }),
            Err(Errno::EINVAL),
        );
        let host_owner = FOwnerEx {
            r#type: F_OWNER_PID,
            pid: host_tracer_pid,
        };
        p.expect_eq(
            "F_SETOWN_EX(PID, host_tracer_pid) == ESRCH",
            libc_res(unsafe { libc::fcntl(pr, F_SETOWN_EX, &host_owner) }),
            Err(Errno::ESRCH),
        );
        let neg_tid = FOwnerEx {
            r#type: F_OWNER_TID,
            pid: -1,
        };
        p.expect_eq(
            "F_SETOWN_EX(TID, -1) == ESRCH",
            libc_res(unsafe { libc::fcntl(pr, F_SETOWN_EX, &neg_tid) }),
            Err(Errno::ESRCH),
        );

        let mut pg_rdy = [0i32; 2];
        let _ = unsafe { libc::pipe(pg_rdy.as_mut_ptr()) };
        let pg_child = unsafe { libc::fork() };
        if pg_child == 0 {
            unsafe {
                libc::close(pg_rdy[0]);
                let _ = sys::setpgid(0i32, 0i32);
                let b = 1u8;
                let _ = libc::write(pg_rdy[1], (&b as *const u8).cast(), 1);
                libc::close(pg_rdy[1]);
                libc::pause();
                libc::_exit(0);
            }
        }
        unsafe { libc::close(pg_rdy[1]) };
        let mut rbyte = 0u8;
        unsafe { libc::read(pg_rdy[0], (&mut rbyte as *mut u8).cast(), 1) };
        unsafe { libc::close(pg_rdy[0]) };

        p.expect_eq(
            "F_SETOWN(-pg_child)",
            libc_res(unsafe { libc::fcntl(pr, F_SETOWN, -pg_child) }),
            Ok(0),
        );
        let mut pg_owner = FOwnerEx {
            r#type: -1,
            pid: -1,
        };
        p.expect_eq(
            "F_GETOWN_EX after F_SETOWN(-pg_child)",
            (
                libc_res(unsafe { libc::fcntl(pr, F_GETOWN_EX, &mut pg_owner) }),
                pg_owner,
            ),
            (
                Ok(0),
                FOwnerEx {
                    r#type: F_OWNER_PGRP,
                    pid: pg_child,
                },
            ),
        );
        let pr_dup = unsafe { libc::dup(pr) };
        let mut dup_owner = FOwnerEx {
            r#type: -1,
            pid: -1,
        };
        p.expect_eq(
            "dup fd shares F_GETOWN_EX PGRP",
            (
                libc_res(unsafe { libc::fcntl(pr_dup, F_GETOWN_EX, &mut dup_owner) }),
                dup_owner,
            ),
            (
                Ok(0),
                FOwnerEx {
                    r#type: F_OWNER_PGRP,
                    pid: pg_child,
                },
            ),
        );
        unsafe { libc::close(pr_dup) };

        p.expect_eq(
            "F_SETOWN(0) clears owner",
            libc_res(unsafe { libc::fcntl(pr, F_SETOWN, 0) }),
            Ok(0),
        );
        let mut cleared = FOwnerEx {
            r#type: -1,
            pid: -1,
        };
        let _ = unsafe { libc::fcntl(pr, F_GETOWN_EX, &mut cleared) };
        p.expect_eq("F_GETOWN_EX after clear has pid == 0", cleared.pid, 0);

        unsafe {
            let _ = sys::kill(pg_child, libc::SIGKILL);
            let mut pst = 0i32;
            let _ = sys::wait4(pg_child, &mut pst, 0, sys::NULL);
            libc::close(pfds[0]);
            libc::close(pfds[1]);
        }
        let _ = wd_tx.send(());
        worker
            .join()
            .map_err(|_| "worker thread panicked".to_string())?;
    })?;

    // Probe 2: SO_PEERCRED virtual UID/GID synchronization (initial --uid/--gid and setuid/setgid).
    let g2 = gauntlet.with_init(true).with_uid(0).with_gid(0);
    gauntlet_probe!(&g2, |p| {
        const SO_PEERCRED: i32 = 17;

        #[repr(C)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        struct UCred {
            pid: i32,
            uid: u32,
            gid: u32,
        }

        let mut sv = [0i32; 2];
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) } != 0 {
            return Err(format!("socketpair failed: {}", io::Error::last_os_error()));
        }
        let mut cred = UCred {
            pid: -1,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let mut len = std::mem::size_of::<UCred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                sv[0],
                libc::SOL_SOCKET,
                SO_PEERCRED,
                (&mut cred as *mut UCred).cast(),
                &mut len,
            )
        };
        unsafe {
            libc::close(sv[0]);
            libc::close(sv[1]);
        }
        p.expect_eq(
            "root SO_PEERCRED == (1, 0, 0)",
            (rc, cred),
            (
                0,
                UCred {
                    pid: 1,
                    uid: 0,
                    gid: 0,
                },
            ),
        );

        let mut rep = [0i32; 2];
        if unsafe { libc::pipe(rep.as_mut_ptr()) } != 0 {
            return Err(format!("pipe failed: {}", io::Error::last_os_error()));
        }
        let cpid = unsafe { libc::fork() };
        if cpid == 0 {
            unsafe { libc::close(rep[0]) };
            let me = unsafe { sys::getpid() }.unwrap_or(-1) as i32;
            let _ = unsafe { libc::setgid(5678) };
            let _ = unsafe { libc::setuid(1234) };
            let mut csv = [0i32; 2];
            let _ =
                unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, csv.as_mut_ptr()) };
            let mut ccred = UCred {
                pid: -1,
                uid: u32::MAX,
                gid: u32::MAX,
            };
            let mut clen = std::mem::size_of::<UCred>() as libc::socklen_t;
            let _ = unsafe {
                libc::getsockopt(
                    csv[0],
                    libc::SOL_SOCKET,
                    SO_PEERCRED,
                    (&mut ccred as *mut UCred).cast(),
                    &mut clen,
                )
            };
            let out = [me, ccred.pid, ccred.uid as i32, ccred.gid as i32];
            unsafe {
                libc::write(rep[1], out.as_ptr().cast(), std::mem::size_of_val(&out));
                libc::close(csv[0]);
                libc::close(csv[1]);
                libc::close(rep[1]);
                libc::_exit(0);
            }
        }
        unsafe { libc::close(rep[1]) };
        let mut out = [0i32; 4];
        let mut got = 0usize;
        let total = std::mem::size_of_val(&out);
        while got < total {
            let n = unsafe {
                libc::read(
                    rep[0],
                    (out.as_mut_ptr() as *mut u8).add(got).cast(),
                    total - got,
                )
            };
            if n <= 0 {
                break;
            }
            got += n as usize;
        }
        unsafe {
            libc::close(rep[0]);
            let mut cst = 0i32;
            let _ = sys::wait4(cpid, &mut cst, 0, sys::NULL);
        }
        p.expect_eq(
            "child SO_PEERCRED after setgid(5678)+setuid(1234)",
            (out[1], out[2], out[3]),
            (out[0], 1234, 5678),
        );
    })?;

    Ok(())
}

/// Verifies `--rootfs` defaults to `--init` mode (PID 1, `/proc` isolation,
/// `ps`, busybox `ash` job control, `setsid`, and orphan reparenting) across
/// both Binary and Library backends, and `--no-init` / `.init(false)` opts out
/// to host PIDs.
#[rstest]
#[case::binary(true)]
#[case::library(false)]
fn test_rootfs_defaults_to_init_mode_and_no_init_opt_out(#[case] use_binary: bool) -> Result<()> {
    let base = Gauntlet::bare(&GAUNTLET_ENV);
    let base = if use_binary {
        base.via_binary()
    } else {
        base.via_library()
    };
    let alpine_parent = base.tmp.create_dir("alpine_parent");
    let alpine_tmp = gauntlet::alpine::AlpineTar::new(GAUNTLET_ENV.alpine.tar_path())
        .install_in_tmp_dir_in(&alpine_parent)?;
    let alpine_path = alpine_tmp.path().to_path_buf();
    let host_tracer_pid = std::process::id();

    let rootfs = base.with_rootfs(&alpine_path);
    rootfs
        .run_sh("exec readlink /proc/self")
        .ok()
        .stdout(|o| o.line("1"));
    let script = format!(
        "\
set -e
test \"$$\" = \"1\"
grep -q '^Pid:[[:space:]]*1$' /proc/1/status
grep -q '^PPid:[[:space:]]*0$' /proc/1/status
grep -q '^TracerPid:[[:space:]]*0$' /proc/1/status
! ls /proc | grep -qx '{host_tracer_pid}'
ps -o pid,ppid,pgid,sid | grep -q '^[[:space:]]*1[[:space:]]*0[[:space:]]*1[[:space:]]*1'
sleep 5 &
job_pid=$!
kill -TERM \"$job_pid\"
wait \"$job_pid\" || true
setsid /bin/sh -c 'echo \"setsid_ok=$$:$PPID\"'
/bin/sh -c '(sleep 0.15; exec grep \"^PPid:\" /proc/self/status > /tmp/orphan_ppid.txt) & exit 0'
sleep 0.4
grep -q '^PPid:[[:space:]]*1$' /tmp/orphan_ppid.txt
echo rootfs_init_default_ok
"
    );
    rootfs
        .run_sh(script)
        .ok()
        .stdout(|o| o.has_line("rootfs_init_default_ok"));

    // Explicit opt-out: `--no-init` / `.init(false)` keeps host PIDs (> 1).
    let no_init_out = rootfs
        .with_init(false)
        .run_sh("echo $$; exec readlink /proc/self")
        .ok();
    let lines: Vec<String> = no_init_out
        .capture
        .stdout
        .read_lines_ok()
        .map(|l| l.into_owned())
        .collect();
    assert_eq!(lines.len(), 2, "expected 2 lines, got {lines:?}");
    let host_pid: i32 = lines[0].trim().parse().expect("numeric host PID");
    assert!(
        host_pid > 1,
        "--no-init must expose host PID (> 1), got {host_pid}"
    );
    assert_eq!(lines[1].trim(), lines[0].trim());

    Ok(())
}

/// Verifies `/proc/<pid>/{comm,status,stat,cmdline}`, `pidof`, and `ps` report
/// the real guest binary name and original argv (not `ld-musl-x86_64.` or the
/// `--argv0` trampoline prefix) across both Binary and Library backends on
/// Alpine `--rootfs` (including a `#!` script).
#[rstest]
#[case::binary(true)]
#[case::library(false)]
fn test_init_mode_alpine_comm_and_cmdline(#[case] use_binary: bool) -> Result<()> {
    let base = Gauntlet::bare(&GAUNTLET_ENV);
    let base = if use_binary {
        base.via_binary()
    } else {
        base.via_library()
    };
    let alpine_parent = base.tmp.create_dir("alpine_parent");
    let alpine_tmp = gauntlet::alpine::AlpineTar::new(GAUNTLET_ENV.alpine.tar_path())
        .install_in_tmp_dir_in(&alpine_parent)?;
    let alpine_path = alpine_tmp.path().to_path_buf();

    let rootfs = base.with_rootfs(&alpine_path);
    let script = "\
set -e
test \"$(cat /proc/1/comm)\" = \"sh\"
grep -q '^Name:[[:space:]]*sh$' /proc/1/status
grep -q '^1 (sh) ' /proc/1/stat
cmdline_head=\"$(tr '\\0' '\\n' < /proc/1/cmdline | sed -n '1,2p')\"
expected_head=\"/bin/sh
-ec\"
test \"$cmdline_head\" = \"$expected_head\"
pidof sh | grep -qw 1
ps -o pid,comm | grep -q '^[[:space:]]*1[[:space:]]*sh$'
! ps -o pid,comm | grep -q 'ld-musl'

# Forked child running sleep 5
sleep 5 &
sp=$!
sleep 0.1
test \"$(cat /proc/$sp/comm)\" = \"sleep\"
grep -q '^Name:[[:space:]]*sleep$' \"/proc/$sp/status\"
grep -q \"^$sp (sleep) \" \"/proc/$sp/stat\"
scmd=\"$(tr '\\0' ' ' < /proc/$sp/cmdline)\"
test \"$scmd\" = \"sleep 5 \"
kill -TERM \"$sp\"
wait \"$sp\" || true

# Shebang script preserves script basename as comm
cat <<'EOF' > /tmp/myscript.sh
#!/bin/sh
cat /proc/$$/comm
grep '^Name:' /proc/$$/status
EOF
chmod +x /tmp/myscript.sh
out=\"$(/tmp/myscript.sh)\"
test \"$(printf '%s\\n' \"$out\" | sed -n 1p)\" = \"myscript.sh\"
printf '%s\\n' \"$out\" | grep -q '^Name:[[:space:]]*myscript.sh$'

echo comm_cmdline_ok
";
    rootfs
        .run_sh(script)
        .ok()
        .stdout(|o| o.has_line("comm_cmdline_ok"));

    Ok(())
}

/// Verifies `prctl(PR_SET_NAME | PR_GET_NAME)`, 15-byte truncation, writable
/// `/proc/self/comm` & `/proc/thread-self/comm` (including per-thread isolation
/// and before/after `close`), and cross-process `/proc/<child>/comm` write
/// rejection with `EINVAL` in `--init` mode.
#[apply(gauntlet_lib_test)]
fn test_init_mode_prctl_and_proc_comm_updates(#[case] gauntlet: Gauntlet) -> Result<()> {
    let g = gauntlet
        .with_init(true)
        .with_mount(MountSpec::proc("/proc"));

    gauntlet_probe!(&g, |p| {
        let get_prctl_name = || -> std::result::Result<String, String> {
            let mut buf = [0u8; 16];
            let rc = unsafe { libc::prctl(libc::PR_GET_NAME, buf.as_mut_ptr(), 0, 0, 0) };
            if rc != 0 {
                return Err(format!(
                    "PR_GET_NAME failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            Ok(String::from_utf8_lossy(&buf[..len]).into_owned())
        };
        let set_prctl_name = |name: &std::ffi::CStr| -> std::result::Result<(), String> {
            let rc = unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr(), 0, 0, 0) };
            if rc != 0 {
                return Err(format!(
                    "PR_SET_NAME failed: {}",
                    io::Error::last_os_error()
                ));
            }
            Ok(())
        };
        let read_status_name = |path: &str| -> std::result::Result<String, String> {
            let raw =
                std::fs::read_to_string(path).map_err(|e| format!("read {path} failed: {e}"))?;
            raw.lines()
                .find_map(|l| l.strip_prefix("Name:\t"))
                .map(|s| s.to_string())
                .ok_or_else(|| format!("missing Name: in {path}: {raw:?}"))
        };
        let read_stat_comm = |path: &str| -> std::result::Result<String, String> {
            let raw =
                std::fs::read_to_string(path).map_err(|e| format!("read {path} failed: {e}"))?;
            let l = raw.find('(').ok_or_else(|| format!("no ( in {path}"))?;
            let r = raw.rfind(')').ok_or_else(|| format!("no ) in {path}"))?;
            Ok(raw[l + 1..r].to_string())
        };

        // 1. PR_SET_NAME / PR_GET_NAME reflected in /proc/{self/comm, 1/status, 1/stat}.
        set_prctl_name(c"custom_root")?;
        p.expect_eq(
            "PR_GET_NAME custom_root",
            get_prctl_name()?.as_str(),
            "custom_root",
        );
        p.expect_eq(
            "/proc/self/comm custom_root",
            std::fs::read_to_string("/proc/self/comm")
                .map_err(|e| format!("read /proc/self/comm: {e}"))?
                .as_str(),
            "custom_root\n",
        );
        p.expect_eq(
            "/proc/1/status Name custom_root",
            read_status_name("/proc/1/status")?.as_str(),
            "custom_root",
        );
        p.expect_eq(
            "/proc/1/stat comm custom_root",
            read_stat_comm("/proc/1/stat")?.as_str(),
            "custom_root",
        );

        // 2. Over-15-byte truncation.
        set_prctl_name(c"0123456789abcdef_extra")?;
        p.expect_eq(
            "PR_GET_NAME truncated to 15 bytes",
            get_prctl_name()?.as_str(),
            "0123456789abcde",
        );
        p.expect_eq(
            "/proc/self/comm truncated to 15 bytes",
            std::fs::read_to_string("/proc/self/comm")
                .map_err(|e| format!("read /proc/self/comm: {e}"))?
                .as_str(),
            "0123456789abcde\n",
        );

        // 3. Writable /proc/self/comm (both while fd is still open and after close).
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open("/proc/self/comm")
                .map_err(|e| format!("open /proc/self/comm write failed: {e}"))?;
            f.write_all(b"via_proc_comm\n")
                .map_err(|e| format!("write /proc/self/comm failed: {e}"))?;
            f.flush().map_err(|e| format!("flush failed: {e}"))?;
            p.expect_eq(
                "open-fd /proc/self/comm reflected immediately",
                std::fs::read_to_string("/proc/self/comm")
                    .map_err(|e| format!("read /proc/self/comm: {e}"))?
                    .as_str(),
                "via_proc_comm\n",
            );
        }
        p.expect_eq(
            "PR_GET_NAME after /proc/self/comm write",
            get_prctl_name()?.as_str(),
            "via_proc_comm",
        );
        p.expect_eq(
            "/proc/1/status Name after /proc/self/comm write",
            read_status_name("/proc/1/status")?.as_str(),
            "via_proc_comm",
        );
        p.expect_eq(
            "/proc/1/stat comm after /proc/self/comm write",
            read_stat_comm("/proc/1/stat")?.as_str(),
            "via_proc_comm",
        );

        // 4. Worker thread isolation via PR_SET_NAME and /proc/thread-self/comm.
        let (w_ready_tx, w_ready_rx) = std::sync::mpsc::channel();
        let (w_done_tx, w_done_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || -> std::result::Result<(i32, String), String> {
            let tid = unsafe { sys::gettid() }.unwrap_or(-1) as i32;
            let rc = unsafe { libc::prctl(libc::PR_SET_NAME, c"worker_thr".as_ptr(), 0, 0, 0) };
            if rc != 0 {
                return Err(format!(
                    "worker PR_SET_NAME failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let _ = w_ready_tx.send(tid);
            let _ = w_done_rx.recv();
            std::fs::write("/proc/thread-self/comm", b"worker_proc\n")
                .map_err(|e| format!("worker write /proc/thread-self/comm failed: {e}"))?;
            let mut buf = [0u8; 16];
            let grc = unsafe { libc::prctl(libc::PR_GET_NAME, buf.as_mut_ptr(), 0, 0, 0) };
            if grc != 0 {
                return Err(format!(
                    "worker PR_GET_NAME failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            Ok((tid, String::from_utf8_lossy(&buf[..len]).into_owned()))
        });
        let wtid = w_ready_rx
            .recv()
            .map_err(|e| format!("worker ready: {e}"))?;
        p.expect_eq(
            "worker /proc/1/task/<wtid>/comm",
            std::fs::read_to_string(format!("/proc/1/task/{wtid}/comm"))
                .map_err(|e| format!("read task comm: {e}"))?
                .as_str(),
            "worker_thr\n",
        );
        p.expect_eq(
            "worker /proc/1/task/<wtid>/status Name",
            read_status_name(&format!("/proc/1/task/{wtid}/status"))?.as_str(),
            "worker_thr",
        );
        p.expect_eq(
            "worker /proc/1/task/<wtid>/stat comm",
            read_stat_comm(&format!("/proc/1/task/{wtid}/stat"))?.as_str(),
            "worker_thr",
        );
        p.expect_eq(
            "root comm unaffected by worker",
            std::fs::read_to_string("/proc/self/comm")
                .map_err(|e| format!("read /proc/self/comm: {e}"))?
                .as_str(),
            "via_proc_comm\n",
        );
        let _ = w_done_tx.send(());
        let (_wtid2, wname_after) = worker.join().map_err(|_| "worker panicked".to_string())??;
        p.expect_eq(
            "worker PR_GET_NAME after /proc/thread-self/comm",
            wname_after.as_str(),
            "worker_proc",
        );
        p.expect_eq(
            "root comm still unaffected after worker write",
            get_prctl_name()?.as_str(),
            "via_proc_comm",
        );

        // 5. Cross-process write open on child's /proc/<child>/comm fails with EINVAL.
        let c_pid = unsafe { libc::fork() };
        if c_pid < 0 {
            return Err(format!("fork failed: {}", io::Error::last_os_error()));
        }
        if c_pid == 0 {
            unsafe {
                libc::pause();
                libc::_exit(0);
            }
        }
        let cross_err = std::fs::OpenOptions::new()
            .write(true)
            .open(format!("/proc/{c_pid}/comm"))
            .err()
            .and_then(|e| e.raw_os_error());
        p.expect_eq(
            "cross-process open /proc/<child>/comm write == EINVAL",
            cross_err,
            Some(Errno::EINVAL as i32),
        );
        unsafe {
            let _ = sys::kill(c_pid, libc::SIGKILL);
            let mut st = 0i32;
            let _ = sys::wait4(c_pid, &mut st, 0, sys::NULL);
        }
    })?;

    Ok(())
}

/// Verifies `ioctl(pidfd, PIDFD_GET_INFO, ...)` (both VER0 64-byte and
/// extended 88-byte request codes) and `/proc/<pid>/status` `Uid:`/`Gid:`/
/// `CapBnd:` translation in `--init` mode.
#[apply(gauntlet_lib_test)]
fn test_pidfd_get_info_and_proc_status_creds_in_init_mode(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    const PIDFD_GET_INFO_VER0: libc::c_ulong = 0xC040_FF0B;
    const PIDFD_GET_INFO_EXT: libc::c_ulong = 0xC058_FF0B;
    const PIDFD_INFO_PID: u64 = 1 << 0;
    const PIDFD_INFO_CREDS: u64 = 1 << 1;
    const PR_CAPBSET_DROP: i32 = 24;
    const CAP_SYS_ADMIN: usize = 21;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct PidfdInfo88 {
        mask: u64,
        cgroupid: u64,
        pid: u32,
        tgid: u32,
        ppid: u32,
        ruid: u32,
        rgid: u32,
        euid: u32,
        egid: u32,
        suid: u32,
        sgid: u32,
        fsuid: u32,
        fsgid: u32,
        exit_code: i32,
        extra: [u8; 24],
    }

    let g = gauntlet
        .with_init(true)
        .with_mount(MountSpec::proc("/proc"))
        .with_uid(0)
        .with_gid(0);
    gauntlet_probe!(&g, |p| {
        let mut ready_fds = [0i32; 2];
        let mut stage2_fds = [0i32; 2];
        let mut done_fds = [0i32; 2];
        if unsafe { libc::pipe(ready_fds.as_mut_ptr()) } != 0
            || unsafe { libc::pipe(stage2_fds.as_mut_ptr()) } != 0
            || unsafe { libc::pipe(done_fds.as_mut_ptr()) } != 0
        {
            return Err(format!("pipe failed: {}", io::Error::last_os_error()));
        }

        let parent_pid = unsafe { libc::getpid() };
        let child_pid = unsafe { libc::fork() };
        if child_pid < 0 {
            return Err(format!("fork failed: {}", io::Error::last_os_error()));
        }
        if child_pid == 0 {
            unsafe {
                libc::close(ready_fds[0]);
                libc::close(stage2_fds[1]);
                libc::close(done_fds[1]);
                let b = 1u8;
                libc::write(ready_fds[1], &b as *const u8 as *const libc::c_void, 1);

                let mut wait_b = 0u8;
                libc::read(
                    stage2_fds[0],
                    &mut wait_b as *mut u8 as *mut libc::c_void,
                    1,
                );
                libc::prctl(PR_CAPBSET_DROP, CAP_SYS_ADMIN, 0, 0, 0);
                libc::setresgid(5678, 5678, 5678);
                libc::setresuid(1234, 1234, 1234);
                libc::write(ready_fds[1], &b as *const u8 as *const libc::c_void, 1);

                libc::read(done_fds[0], &mut wait_b as *mut u8 as *mut libc::c_void, 1);
                libc::_exit(0);
            }
        }

        unsafe {
            libc::close(ready_fds[1]);
            libc::close(stage2_fds[0]);
            libc::close(done_fds[0]);
        }

        let mut b = 0u8;
        unsafe { libc::read(ready_fds[0], &mut b as *mut u8 as *mut libc::c_void, 1) };

        let pidfd = unsafe { sys::pidfd_open(child_pid, 0u32) };
        let pidfd = match pidfd {
            Ok(fd) => fd as i32,
            Err(e) => {
                return Err(format!("pidfd_open failed: {e}"));
            }
        };

        // Stage 1: virtual root child before credential change.
        let mut info = unsafe { std::mem::zeroed::<PidfdInfo88>() };
        info.mask = PIDFD_INFO_PID | PIDFD_INFO_CREDS;
        let rc = unsafe { libc::ioctl(pidfd, PIDFD_GET_INFO_VER0 as _, &mut info) };
        let host_supports_pidfd_info = if rc < 0 {
            let err = Errno::last();
            err != Errno::ENOTTY && err != Errno::EINVAL
        } else {
            true
        };
        if host_supports_pidfd_info {
            p.expect_eq("PIDFD_GET_INFO VER0 rc", rc, 0);
            p.expect_eq(
                "PIDFD_GET_INFO VER0 pid/tgid/ppid",
                (info.pid, info.tgid, info.ppid),
                (child_pid as u32, child_pid as u32, parent_pid as u32),
            );
            p.expect_eq(
                "PIDFD_GET_INFO VER0 uids/gids",
                (
                    info.ruid, info.euid, info.suid, info.fsuid, info.rgid, info.egid, info.sgid,
                    info.fsgid,
                ),
                (0, 0, 0, 0, 0, 0, 0, 0),
            );

            // Extended 88-byte struct size (Linux 6.16+ systemd 263 ABI).
            let mut info_ext = unsafe { std::mem::zeroed::<PidfdInfo88>() };
            info_ext.mask = PIDFD_INFO_PID | PIDFD_INFO_CREDS;
            let rc_ext = unsafe { libc::ioctl(pidfd, PIDFD_GET_INFO_EXT as _, &mut info_ext) };
            p.expect_eq("PIDFD_GET_INFO EXT rc", rc_ext, 0);
            p.expect_eq(
                "PIDFD_GET_INFO EXT pid/tgid/ppid",
                (info_ext.pid, info_ext.tgid, info_ext.ppid),
                (child_pid as u32, child_pid as u32, parent_pid as u32),
            );
        }

        // Stage 2: child drops CAP_SYS_ADMIN bounding bit and sets uid=1234, gid=5678.
        let go = 1u8;
        unsafe {
            libc::write(stage2_fds[1], &go as *const u8 as *const libc::c_void, 1);
            libc::read(ready_fds[0], &mut b as *mut u8 as *mut libc::c_void, 1);
        }

        let status = std::fs::read_to_string(format!("/proc/{child_pid}/status"))
            .map_err(|e| format!("read /proc/{child_pid}/status: {e}"))?;
        let line_of = |key: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(&format!("{key}:\t")))
                .unwrap_or("")
        };
        p.expect_eq(
            "child /proc status Uid",
            line_of("Uid"),
            "1234\t1234\t1234\t1234",
        );
        p.expect_eq(
            "child /proc status Gid",
            line_of("Gid"),
            "5678\t5678\t5678\t5678",
        );
        let expected_bnd = format!("{:016x}", ((1u64 << 41) - 1) & !(1u64 << CAP_SYS_ADMIN));
        p.expect_eq(
            "child /proc status CapBnd",
            line_of("CapBnd"),
            expected_bnd.as_str(),
        );

        if host_supports_pidfd_info {
            let mut info2 = unsafe { std::mem::zeroed::<PidfdInfo88>() };
            info2.mask = PIDFD_INFO_PID | PIDFD_INFO_CREDS;
            let rc2 = unsafe { libc::ioctl(pidfd, PIDFD_GET_INFO_VER0 as _, &mut info2) };
            p.expect_eq("PIDFD_GET_INFO stage2 rc", rc2, 0);
            p.expect_eq(
                "PIDFD_GET_INFO stage2 creds",
                (info2.ruid, info2.euid, info2.rgid, info2.egid),
                (1234, 1234, 5678, 5678),
            );
        }

        // Verify capget/capset accept virtual guest PIDs in --init mode.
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
        let mut self_hdr = CapHeader {
            version: LINUX_CAP_V3,
            pid: parent_pid,
        };
        let mut self_caps = [CapData::default(); 2];
        p.expect_sys_ok("capget(guest self pid)", unsafe {
            sys::capget(&mut self_hdr as *mut CapHeader, self_caps.as_mut_ptr())
        });
        p.expect_eq(
            "capget(guest self pid) root caps",
            self_caps[0].effective,
            u32::MAX,
        );
        p.expect_sys_ok("capset(guest self pid)", unsafe {
            sys::capset(&mut self_hdr as *mut CapHeader, self_caps.as_ptr())
        });
        let mut child_hdr = CapHeader {
            version: LINUX_CAP_V3,
            pid: child_pid,
        };
        let mut child_caps = [CapData::default(); 2];
        p.expect_sys_ok("capget(guest child pid)", unsafe {
            sys::capget(&mut child_hdr as *mut CapHeader, child_caps.as_mut_ptr())
        });
        p.expect_eq(
            "capget(guest child pid) after setresuid(1234)",
            (child_caps[0].effective, child_caps[0].permitted),
            (0, 0),
        );
        let mut missing_hdr = CapHeader {
            version: LINUX_CAP_V3,
            pid: 999_999,
        };
        p.expect_sys_err("capget(missing guest pid)", Errno::ESRCH, unsafe {
            sys::capget(&mut missing_hdr as *mut CapHeader, child_caps.as_mut_ptr())
        });

        unsafe {
            libc::write(done_fds[1], &go as *const u8 as *const libc::c_void, 1);
            libc::close(pidfd);
            libc::close(ready_fds[0]);
            libc::close(stage2_fds[1]);
            libc::close(done_fds[1]);
            let mut st = 0i32;
            let _ = sys::wait4(child_pid, &mut st, 0, sys::NULL);
        }
    })?;

    Ok(())
}

/// Verifies `SOL_SOCKET` / `SCM_CREDENTIALS` ancillary control message
/// translation on `recvmsg`, `recvmmsg`, and `sendmsg` in `--init` mode
/// (the mechanism `systemd` uses for `Type=notify` `sd_notify("READY=1")`).
#[apply(gauntlet_lib_test)]
fn test_init_mode_scm_credentials_recvmsg_and_sendmsg(#[case] gauntlet: Gauntlet) -> Result<()> {
    let g = gauntlet.with_init(true).with_uid(0).with_gid(0);
    gauntlet_probe!(&g, |p| {
        #[repr(C)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        struct Ucred {
            pid: i32,
            uid: u32,
            gid: u32,
        }

        let mut sv = [0i32; 2];
        if unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                0,
                sv.as_mut_ptr(),
            )
        } != 0
        {
            return Err(format!("socketpair: {}", io::Error::last_os_error()));
        }
        let passcred: libc::c_int = 1;
        if unsafe {
            libc::setsockopt(
                sv[0],
                libc::SOL_SOCKET,
                libc::SO_PASSCRED,
                &passcred as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        } != 0
        {
            return Err(format!(
                "setsockopt SO_PASSCRED: {}",
                io::Error::last_os_error()
            ));
        }

        let send_with_cred =
            |fd: i32, payload: &[u8], cred: Option<Ucred>| -> std::result::Result<isize, Errno> {
                let mut iov = libc::iovec {
                    iov_base: payload.as_ptr() as *mut libc::c_void,
                    iov_len: payload.len(),
                };
                let mut cmsg_buf = [0u8; 64];
                let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
                hdr.msg_iov = &mut iov;
                hdr.msg_iovlen = 1;
                if let Some(c) = cred {
                    let cmsg_space =
                        unsafe { libc::CMSG_SPACE(std::mem::size_of::<Ucred>() as u32) } as usize;
                    let cmsg_len =
                        unsafe { libc::CMSG_LEN(std::mem::size_of::<Ucred>() as u32) } as usize;
                    hdr.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
                    hdr.msg_controllen = cmsg_space as _;
                    unsafe {
                        let cmsg = libc::CMSG_FIRSTHDR(&hdr);
                        (*cmsg).cmsg_level = libc::SOL_SOCKET;
                        (*cmsg).cmsg_type = libc::SCM_CREDENTIALS;
                        (*cmsg).cmsg_len = cmsg_len as _;
                        std::ptr::copy_nonoverlapping(
                            &c as *const Ucred as *const u8,
                            libc::CMSG_DATA(cmsg),
                            std::mem::size_of::<Ucred>(),
                        );
                    }
                }
                let n = unsafe { libc::sendmsg(fd, &hdr, 0) };
                if n < 0 { Err(Errno::last()) } else { Ok(n) }
            };

        let recv_cred =
            |fd: i32, use_recvmmsg: bool| -> std::result::Result<(Vec<u8>, Option<Ucred>), Errno> {
                let mut data = [0u8; 64];
                let mut iov = libc::iovec {
                    iov_base: data.as_mut_ptr() as *mut libc::c_void,
                    iov_len: data.len(),
                };
                let mut cmsg_buf = [0u8; 128];
                let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
                hdr.msg_iov = &mut iov;
                hdr.msg_iovlen = 1;
                hdr.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
                hdr.msg_controllen = cmsg_buf.len() as _;

                let n = if use_recvmmsg {
                    #[repr(C)]
                    struct Mmsghdr {
                        msg_hdr: libc::msghdr,
                        msg_len: libc::c_uint,
                    }
                    let mut mmsg = Mmsghdr {
                        msg_hdr: hdr,
                        msg_len: 0,
                    };
                    let r = unsafe {
                        libc::syscall(
                            mirage::registry::generated::Sysnr::recvmmsg.id() as libc::c_long,
                            fd,
                            &mut mmsg as *mut Mmsghdr,
                            1u32,
                            0u32,
                            std::ptr::null::<libc::timespec>(),
                        )
                    };
                    if r < 0 {
                        return Err(Errno::last());
                    }
                    hdr = mmsg.msg_hdr;
                    mmsg.msg_len as isize
                } else {
                    let r = unsafe { libc::recvmsg(fd, &mut hdr, 0) };
                    if r < 0 {
                        return Err(Errno::last());
                    }
                    r
                };

                let mut got_cred = None;
                unsafe {
                    let mut cmsg = libc::CMSG_FIRSTHDR(&hdr);
                    while !cmsg.is_null() {
                        if (*cmsg).cmsg_level == libc::SOL_SOCKET
                            && (*cmsg).cmsg_type == libc::SCM_CREDENTIALS
                        {
                            let mut c = std::mem::zeroed::<Ucred>();
                            std::ptr::copy_nonoverlapping(
                                libc::CMSG_DATA(cmsg),
                                &mut c as *mut Ucred as *mut u8,
                                std::mem::size_of::<Ucred>(),
                            );
                            got_cred = Some(c);
                        }
                        cmsg = libc::CMSG_NXTHDR(&hdr, cmsg);
                    }
                }
                Ok((data[..n as usize].to_vec(), got_cred))
            };

        let mut res_pipe = [0i32; 2];
        let mut go_pipe = [0i32; 2];
        if unsafe { libc::pipe(res_pipe.as_mut_ptr()) } != 0
            || unsafe { libc::pipe(go_pipe.as_mut_ptr()) } != 0
        {
            return Err("pipe failed".to_string());
        }
        let child_pid = unsafe { libc::fork() };
        if child_pid < 0 {
            return Err("fork failed".to_string());
        }
        if child_pid == 0 {
            unsafe {
                libc::close(sv[0]);
                libc::close(res_pipe[0]);
                libc::close(go_pipe[1]);
            }
            let me = unsafe { libc::getpid() };
            // 1. Implicit kernel-attached credentials.
            let r1 = send_with_cred(sv[1], b"READY=1", None);
            // 2. Explicit virtual self credentials (for recvmmsg).
            let r2 = send_with_cred(
                sv[1],
                b"STATUS=ok",
                Some(Ucred {
                    pid: me,
                    uid: 0,
                    gid: 0,
                }),
            );
            // Wait for parent to receive msgs 1 & 2 before dropping credentials.
            let mut sync_b = 0u8;
            unsafe {
                libc::read(go_pipe[0], &mut sync_b as *mut u8 as *mut libc::c_void, 1);
            }
            // 3. Drop to uid=1234, gid=5678 and send implicit credentials.
            let r3 = unsafe {
                libc::setresgid(5678, 5678, 5678) == 0 && libc::setresuid(1234, 1234, 1234) == 0
            };
            let r4 = send_with_cred(sv[1], b"DROPPED", None);
            // 4. Spoofing uid=0 after dropping must fail EPERM.
            let r5 = send_with_cred(
                sv[1],
                b"SPOOF",
                Some(Ucred {
                    pid: me,
                    uid: 0,
                    gid: 5678,
                }),
            );
            let flags = [
                u8::from(r1.is_ok()),
                u8::from(r2.is_ok()),
                u8::from(r3),
                u8::from(r4.is_ok()),
                u8::from(r5 == Err(Errno::EPERM)),
            ];
            unsafe {
                libc::write(res_pipe[1], flags.as_ptr() as *const libc::c_void, 5);
                libc::_exit(0);
            }
        }
        unsafe {
            libc::close(sv[1]);
            libc::close(res_pipe[1]);
            libc::close(go_pipe[0]);
        }

        let (msg1, cred1) = recv_cred(sv[0], false).map_err(|e| format!("recv1: {e}"))?;
        let (msg2, cred2) = recv_cred(sv[0], true).map_err(|e| format!("recv2: {e}"))?;
        let go_b = 1u8;
        unsafe {
            libc::write(go_pipe[1], &go_b as *const u8 as *const libc::c_void, 1);
            libc::close(go_pipe[1]);
        }
        let (msg3, cred3) = recv_cred(sv[0], false).map_err(|e| format!("recv3: {e}"))?;
        let mut flags = [0u8; 5];
        unsafe {
            libc::read(res_pipe[0], flags.as_mut_ptr() as *mut libc::c_void, 5);
            libc::close(sv[0]);
            libc::close(res_pipe[0]);
            let mut st = 0i32;
            let _ = sys::wait4(child_pid, &mut st, 0, sys::NULL);
        }

        p.expect_eq("child send flags", flags, [1, 1, 1, 1, 1]);
        p.expect_eq("recvmsg payload 1", msg1.as_slice(), b"READY=1");
        p.expect_eq(
            "recvmsg SCM_CREDENTIALS implicit root",
            cred1,
            Some(Ucred {
                pid: child_pid,
                uid: 0,
                gid: 0,
            }),
        );
        p.expect_eq("recvmmsg payload 2", msg2.as_slice(), b"STATUS=ok");
        p.expect_eq(
            "recvmmsg SCM_CREDENTIALS explicit root",
            cred2,
            Some(Ucred {
                pid: child_pid,
                uid: 0,
                gid: 0,
            }),
        );
        p.expect_eq("recvmsg payload 3", msg3.as_slice(), b"DROPPED");
        p.expect_eq(
            "recvmsg SCM_CREDENTIALS after drop",
            cred3,
            Some(Ucred {
                pid: child_pid,
                uid: 1234,
                gid: 5678,
            }),
        );
    })?;

    Ok(())
}

/// Verifies virtual `/proc/*/loginuid` in `--init` mode (required by
/// `pam_loginuid.so` on Ubuntu Noble and Fedora 43 during `login: root`).
#[apply(gauntlet_lib_test)]
fn test_init_mode_proc_loginuid_virtualization(#[case] gauntlet: Gauntlet) -> Result<()> {
    let g = gauntlet
        .with_init(true)
        .with_mount(MountSpec::proc("/proc"))
        .with_uid(0)
        .with_gid(0);

    gauntlet_probe!(&g, |p| {
        let initial = std::fs::read_to_string("/proc/self/loginuid")
            .map_err(|e| format!("read initial loginuid: {e}"))?;
        p.expect_eq("initial loginuid unset", initial.as_str(), "4294967295");

        let fd = unsafe {
            libc::open(
                c"/proc/self/loginuid".as_ptr(),
                libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        p.check(
            "open /proc/self/loginuid O_WRONLY|O_NOFOLLOW",
            fd >= 0,
            format!("fd={fd}"),
        );
        if fd >= 0 {
            p.expect_eq(
                "ftruncate /proc/self/loginuid",
                unsafe { libc::ftruncate(fd, 0) },
                0,
            );
            let w = unsafe { libc::write(fd, b"0".as_ptr() as *const libc::c_void, 1) };
            p.expect_eq("write loginuid '0'", w, 1);
            unsafe { libc::close(fd) };
        }
        p.expect_eq(
            "/proc/self/loginuid after write",
            std::fs::read_to_string("/proc/self/loginuid")
                .map_err(|e| format!("read loginuid: {e}"))?
                .as_str(),
            "0",
        );
        p.expect_eq(
            "/proc/1/loginuid after write",
            std::fs::read_to_string("/proc/1/loginuid")
                .map_err(|e| format!("read /proc/1/loginuid: {e}"))?
                .as_str(),
            "0",
        );

        let mut res_pipe = [0i32; 2];
        if unsafe { libc::pipe(res_pipe.as_mut_ptr()) } != 0 {
            return Err("pipe failed".to_string());
        }
        let child_pid = unsafe { libc::fork() };
        if child_pid < 0 {
            return Err("fork failed".to_string());
        }
        if child_pid == 0 {
            unsafe { libc::close(res_pipe[0]) };
            let inherited = std::fs::read_to_string("/proc/self/loginuid")
                .map(|s| s == "0")
                .unwrap_or(false);
            let dropped = unsafe {
                libc::setresgid(1000, 1000, 1000) == 0 && libc::setresuid(1000, 1000, 1000) == 0
            };
            let self_err = {
                let r = unsafe {
                    libc::open(
                        c"/proc/self/loginuid".as_ptr(),
                        libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if r >= 0 {
                    unsafe { libc::close(r) };
                    0
                } else {
                    Errno::last() as i32
                }
            };
            let cross_err = {
                let r = unsafe {
                    libc::open(
                        c"/proc/1/loginuid".as_ptr(),
                        libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if r >= 0 {
                    unsafe { libc::close(r) };
                    0
                } else {
                    Errno::last() as i32
                }
            };
            let out = [
                u8::from(inherited),
                u8::from(dropped),
                self_err as u8,
                cross_err as u8,
            ];
            unsafe {
                libc::write(res_pipe[1], out.as_ptr() as *const libc::c_void, 4);
                libc::_exit(0);
            }
        }
        unsafe { libc::close(res_pipe[1]) };
        let mut out = [0u8; 4];
        unsafe {
            libc::read(res_pipe[0], out.as_mut_ptr() as *mut libc::c_void, 4);
            libc::close(res_pipe[0]);
            let mut st = 0i32;
            let _ = sys::wait4(child_pid, &mut st, 0, sys::NULL);
        }
        p.expect_eq(
            "child inherited loginuid, dropped, self & cross write EPERM",
            out,
            [1, 1, Errno::EPERM as u8, Errno::EPERM as u8],
        );
    })?;

    Ok(())
}
