use std::io;

use crate::{GAUNTLET_ENV, gauntlet_lib_test, gauntlet_test};
use gauntlet::{Result, *};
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
