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
            unsafe { libc::waitpid(k, &mut st, 0) };
            p.check(
                "broadcast child killed by SIGTERM",
                libc::WIFSIGNALED(st) && libc::WTERMSIG(st) == libc::SIGTERM,
                format!("child host_pid={k} raw_status={st:#x}"),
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
