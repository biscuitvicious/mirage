use std::{
    ffi::OsString,
    io,
    sync::atomic::{AtomicI32, Ordering},
    time::{Duration, Instant},
};

use crate::{GAUNTLET_ENV, gauntlet_lib_test};
use gauntlet::{Result, *};
use mirage::{Bootstrap, BootstrapOptions, Mirage, config::IdentityConfig};
use nix::errno::Errno;
use rstest::rstest;
use rstest_reuse::apply;

const LINUX_REBOOT_MAGIC1: u32 = 0xfee1_dead;
const LINUX_REBOOT_MAGIC2: u32 = 0x2812_1969;
const LINUX_REBOOT_MAGIC2A: u32 = 0x0512_1996;
const LINUX_REBOOT_MAGIC2B: u32 = 0x1604_1998;
const LINUX_REBOOT_MAGIC2C: u32 = 0x2011_2000;

const LINUX_REBOOT_CMD_RESTART: u32 = 0x0123_4567;
const LINUX_REBOOT_CMD_HALT: u32 = 0xcdef_0123;
const LINUX_REBOOT_CMD_CAD_ON: u32 = 0x89ab_cdef;
const LINUX_REBOOT_CMD_CAD_OFF: u32 = 0x0000_0000;
const LINUX_REBOOT_CMD_POWER_OFF: u32 = 0x4321_fedc;
const LINUX_REBOOT_CMD_RESTART2: u32 = 0xa1b2_c3d4;
const LINUX_REBOOT_CMD_SW_SUSPEND: u32 = 0xd000_fce2;
const LINUX_REBOOT_CMD_KEXEC: u32 = 0x4558_4543;

fn root_identity() -> IdentityConfig {
    let mut id = IdentityConfig::from_host();
    id.uid = 0;
    id.euid = 0;
    id.ruid = 0;
    id.suid = 0;
    id.gid = 0;
    id.egid = 0;
    id.rgid = 0;
    id.sgid = 0;
    id.groups = vec![0];
    id
}

/// Verifies `reboot(2)` permission gating (non-`--init` `EPERM`, unprivileged
/// `EPERM`, `CAP_SYS_BOOT` drop via `capset`), magic/command `EINVAL`
/// validation, and `CAD_ON`/`CAD_OFF` no-op `Ok(0)` across all four Linux
/// `magic2` values.
#[apply(gauntlet_lib_test)]
fn test_reboot_validation_and_cad(#[case] gauntlet: Gauntlet) -> Result<()> {
    // 1. Non-`--init` mode always rejects reboot(2) with EPERM, even as uid 0.
    let g_non_init = gauntlet.with_init(false).with_uid(0);
    gauntlet_probe!(&g_non_init, |p| {
        p.expect_sys_err("non-init CAD_OFF -> EPERM", Errno::EPERM, unsafe {
            sys::reboot(
                LINUX_REBOOT_MAGIC1,
                LINUX_REBOOT_MAGIC2,
                LINUX_REBOOT_CMD_CAD_OFF,
                0i32,
            )
        });
        p.expect_sys_err("non-init POWER_OFF -> EPERM", Errno::EPERM, unsafe {
            sys::reboot(
                LINUX_REBOOT_MAGIC1,
                LINUX_REBOOT_MAGIC2,
                LINUX_REBOOT_CMD_POWER_OFF,
                0i32,
            )
        });
    })?;

    // 2. `--init` mode with unprivileged uid 1000 rejects reboot(2) with EPERM.
    let g_unpriv = gauntlet.with_init(true).with_uid(1000);
    gauntlet_probe!(&g_unpriv, |p| {
        p.expect_sys_err("unpriv CAD_OFF -> EPERM", Errno::EPERM, unsafe {
            sys::reboot(
                LINUX_REBOOT_MAGIC1,
                LINUX_REBOOT_MAGIC2,
                LINUX_REBOOT_CMD_CAD_OFF,
                0i32,
            )
        });
    })?;

    // 3. `--init` mode with uid 0: magic/cmd validation, CAD no-ops, and
    //    CAP_SYS_BOOT gating (keeping CAP_SYS_ADMIN).
    let g_root = gauntlet.with_init(true).with_uid(0);
    gauntlet_probe!(&g_root, |p| {
        p.expect_sys_err("bad magic1 -> EINVAL", Errno::EINVAL, unsafe {
            sys::reboot(
                0xdead_beefu32,
                LINUX_REBOOT_MAGIC2,
                LINUX_REBOOT_CMD_CAD_OFF,
                0i32,
            )
        });
        p.expect_sys_err("bad magic2 -> EINVAL", Errno::EINVAL, unsafe {
            sys::reboot(
                LINUX_REBOOT_MAGIC1,
                0x1111_2222u32,
                LINUX_REBOOT_CMD_CAD_OFF,
                0i32,
            )
        });
        for (label, cmd) in [
            ("unknown cmd -> EINVAL", 0x1234_5678u32),
            ("SW_SUSPEND -> EINVAL", LINUX_REBOOT_CMD_SW_SUSPEND),
            ("KEXEC -> EINVAL", LINUX_REBOOT_CMD_KEXEC),
        ] {
            p.expect_sys_err(label, Errno::EINVAL, unsafe {
                sys::reboot(LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2, cmd, 0i32)
            });
        }

        for magic2 in [
            LINUX_REBOOT_MAGIC2,
            LINUX_REBOOT_MAGIC2A,
            LINUX_REBOOT_MAGIC2B,
            LINUX_REBOOT_MAGIC2C,
        ] {
            p.expect_sys_ok("CAD_ON -> Ok(0)", unsafe {
                sys::reboot(LINUX_REBOOT_MAGIC1, magic2, LINUX_REBOOT_CMD_CAD_ON, 0i32)
            });
            p.expect_sys_ok("CAD_OFF -> Ok(0)", unsafe {
                sys::reboot(LINUX_REBOOT_MAGIC1, magic2, LINUX_REBOOT_CMD_CAD_OFF, 0i32)
            });
        }

        // Drop CAP_SYS_BOOT (bit 22) while retaining CAP_SYS_ADMIN (bit 21).
        #[repr(C)]
        struct CapHeader {
            version: u32,
            pid: i32,
        }
        #[repr(C)]
        #[derive(Clone, Copy, Default)]
        struct CapData {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }
        const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
        const CAP_SYS_ADMIN_BIT: u32 = 21;
        const CAP_SYS_BOOT_BIT: u32 = 22;

        let mut hdr = CapHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data = [CapData::default(); 2];
        p.expect_sys_ok("capget", unsafe {
            sys::capget(&mut hdr as *mut CapHeader, data.as_mut_ptr())
        });
        data[0].effective &= !(1u32 << CAP_SYS_BOOT_BIT);
        p.check(
            "CAP_SYS_ADMIN still set",
            (data[0].effective & (1u32 << CAP_SYS_ADMIN_BIT)) != 0,
            format!("effective={:#x}", data[0].effective),
        );
        p.expect_sys_ok("capset drop CAP_SYS_BOOT", unsafe {
            sys::capset(&mut hdr as *mut CapHeader, data.as_ptr())
        });
        p.expect_sys_err(
            "CAD_OFF without CAP_SYS_BOOT -> EPERM",
            Errno::EPERM,
            unsafe {
                sys::reboot(
                    LINUX_REBOOT_MAGIC1,
                    LINUX_REBOOT_MAGIC2,
                    LINUX_REBOOT_CMD_CAD_OFF,
                    0i32,
                )
            },
        );
    })?;

    Ok(())
}

/// Helper entrypoint invoked as a traced guest by
/// `test_reboot_clean_shutdown_and_multiplex_isolation` when
/// `MIRAGE_REBOOT_HELPER` is set.
#[test]
fn reboot_helper_shutdown() {
    let Ok(mode) = std::env::var("MIRAGE_REBOOT_HELPER") else {
        return;
    };
    if mode == "sleep42" {
        std::thread::sleep(Duration::from_millis(200));
        std::process::exit(42);
    }

    // Fork a long-sleeping child so the test proves RebootGuest tears down
    // the entire guest process tree promptly instead of hanging on wait().
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork failed: {}", io::Error::last_os_error());
    if child == 0 {
        std::thread::sleep(Duration::from_secs(30));
        unsafe { libc::_exit(99) };
    }

    let (cmd, from_child) = match mode.as_str() {
        "poweroff" => (LINUX_REBOOT_CMD_POWER_OFF, false),
        "halt" => (LINUX_REBOOT_CMD_HALT, false),
        "restart" => (LINUX_REBOOT_CMD_RESTART, true),
        "restart2" => (LINUX_REBOOT_CMD_RESTART2, false),
        other => panic!("unexpected MIRAGE_REBOOT_HELPER={other}"),
    };

    if from_child {
        let caller = unsafe { libc::fork() };
        assert!(caller >= 0, "fork failed: {}", io::Error::last_os_error());
        if caller == 0 {
            let _ = unsafe { sys::reboot(LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2, cmd, 0i32) };
            unsafe { libc::_exit(77) };
        }
        std::thread::sleep(Duration::from_secs(30));
        unsafe { libc::_exit(88) };
    }

    let _ = unsafe { sys::reboot(LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2, cmd, 0i32) };
    std::process::exit(77);
}

/// Verifies `POWER_OFF`, `HALT`, `RESTART` (called from a child), and
/// `RESTART2` cleanly tear down the entire guest tree with exit code `0`, and
/// that `Bootstrap::start_many` isolates a rebooting guest from sibling roots.
#[rstest]
#[case::seccomp_on(true)]
#[case::seccomp_off(false)]
fn test_reboot_clean_shutdown_and_multiplex_isolation(#[case] seccomp: bool) -> Result<()> {
    let exe = std::env::current_exe()?;

    for mode in ["poweroff", "halt", "restart", "restart2"] {
        let started = Instant::now();
        let status = Mirage::new()
            .init(true)
            .uid(0)
            .seccomp(seccomp)
            .env(format!("MIRAGE_REBOOT_HELPER={mode}"))
            .start(
                &exe,
                ["--exact", "reboot::reboot_helper_shutdown", "--nocapture"],
            )?
            .wait()?;
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(5),
            "reboot({mode}, seccomp={seccomp}) took too long: {elapsed:?}"
        );
        assert_eq!(
            status.code(),
            Some(0),
            "reboot({mode}, seccomp={seccomp}) expected exit 0, got {status:?}"
        );
    }

    // Multiplex isolation: Guest A calls reboot(POWER_OFF) while Guest B runs
    // concurrently under the same hypervisor loop and exits 42.
    let make_opts = |mode: &str| BootstrapOptions {
        cmd: exe.clone().into_os_string(),
        args: vec![
            OsString::from("--exact"),
            OsString::from("reboot::reboot_helper_shutdown"),
            OsString::from("--nocapture"),
        ],
        env_vars: vec![OsString::from(format!("MIRAGE_REBOOT_HELPER={mode}"))],
        seccomp,
        init_mode: true,
        identity: root_identity(),
        ..BootstrapOptions::default()
    };

    let started = Instant::now();
    let mut children = Bootstrap::start_many(vec![make_opts("poweroff"), make_opts("sleep42")])?;
    let status_b = children.pop().unwrap().wait()?;
    let status_a = children.pop().unwrap().wait()?;
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "multiplex reboot(seccomp={seccomp}) took too long: {elapsed:?}"
    );
    assert_eq!(
        status_a.code(),
        Some(0),
        "rebooting guest A expected exit 0, got {status_a:?}"
    );
    assert_eq!(
        status_b.code(),
        Some(42),
        "sibling guest B must survive guest A reboot and exit 42, got {status_b:?}"
    );

    Ok(())
}

static PID1_SIGTERM_COUNT: AtomicI32 = AtomicI32::new(0);

extern "C" fn pid1_sigterm_handler(_sig: libc::c_int) {
    PID1_SIGTERM_COUNT.fetch_add(1, Ordering::Release);
}

/// Verifies Linux `SIGNAL_UNKILLABLE` semantics for guest PID 1 in `--init`
/// mode:
/// - Uncaught `SIGKILL`, `SIGSTOP`, `SIGTERM`, `SIGINT` via `kill`/`tkill`/`tgkill`
///   are silently ignored and return `0`.
/// - `kill(0, SIGTERM)` from a child in PGID 1 kills the child, not PID 1.
/// - `kill(-1, SIGKILL)` from a child kills sibling processes, not PID 1.
/// - Installing an explicit `SIGTERM` handler causes `kill(1, SIGTERM)` to run it.
/// - Blocked `SIG_DFL` `SIGUSR2` is receivable via `sigtimedwait`, and a second
///   blocked `SIGUSR2` unblocked while still `SIG_DFL` is dropped by the tracer.
/// - Regular children (PID != 1) with `SIG_DFL` still die normally.
#[apply(gauntlet_lib_test)]
fn test_pid1_signal_immunity_signal_unkillable(#[case] gauntlet: Gauntlet) -> Result<()> {
    let g = gauntlet.with_init(true).with_uid(0);

    gauntlet_probe!(&g, |p| {
        PID1_SIGTERM_COUNT.store(0, Ordering::Release);

        // Ensure default dispositions for SIGTERM/SIGINT/SIGUSR2.
        for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGUSR2] {
            let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
            sa.sa_sigaction = libc::SIG_DFL;
            unsafe { libc::sigemptyset(&mut sa.sa_mask) };
            p.check(
                "sigaction SIG_DFL",
                unsafe { libc::sigaction(sig, &sa, std::ptr::null_mut()) } == 0,
                format!("errno={}", io::Error::last_os_error()),
            );
        }

        // 1. Self kill/tkill/tgkill with uncaught fatal/stop signals -> Ok(0) and survive.
        p.expect_sys_ok("kill(1, 0)", unsafe { sys::kill(1, 0) });
        p.expect_sys_ok("self kill(1, SIGKILL)", unsafe {
            sys::kill(1, libc::SIGKILL)
        });
        p.expect_sys_ok("self kill(1, SIGSTOP)", unsafe {
            sys::kill(1, libc::SIGSTOP)
        });
        p.expect_sys_ok("self kill(1, SIGTERM)", unsafe {
            sys::kill(1, libc::SIGTERM)
        });
        p.expect_sys_ok("self kill(1, SIGINT)", unsafe {
            sys::kill(1, libc::SIGINT)
        });
        p.expect_sys_ok("self tkill(1, SIGKILL)", unsafe {
            sys::tkill(1, libc::SIGKILL)
        });
        p.expect_sys_ok("self tgkill(1, 1, SIGTERM)", unsafe {
            sys::tgkill(1, 1, libc::SIGTERM)
        });

        // 2. Child sending kill/tkill/tgkill to PID 1 -> Ok(0) and PID 1 survives.
        let child = unsafe { libc::fork() };
        p.check("fork sender child", child >= 0, "fork failed".to_string());
        if child == 0 {
            let ok = unsafe { sys::kill(1, libc::SIGKILL) }.is_ok()
                && unsafe { sys::kill(1, libc::SIGSTOP) }.is_ok()
                && unsafe { sys::kill(1, libc::SIGTERM) }.is_ok()
                && unsafe { sys::kill(1, libc::SIGINT) }.is_ok()
                && unsafe { sys::tkill(1, libc::SIGKILL) }.is_ok()
                && unsafe { sys::tgkill(1, 1, libc::SIGTERM) }.is_ok();
            unsafe { libc::_exit(if ok { 0 } else { 1 }) };
        }
        let mut status = 0i32;
        p.check(
            "wait sender child",
            unsafe { libc::waitpid(child, &mut status, 0) } == child
                && libc::WIFEXITED(status)
                && libc::WEXITSTATUS(status) == 0,
            format!("status={status:#x}"),
        );

        // 3. Child in PGID 1 calling kill(0, SIGTERM) dies while PID 1 survives.
        let pgrp_child = unsafe { libc::fork() };
        p.check(
            "fork pgrp child",
            pgrp_child >= 0,
            "fork failed".to_string(),
        );
        if pgrp_child == 0 {
            let _ = unsafe { sys::kill(0, libc::SIGTERM) };
            unsafe { libc::_exit(55) };
        }
        let mut status = 0i32;
        p.check(
            "pgrp child killed by SIGTERM",
            unsafe { libc::waitpid(pgrp_child, &mut status, 0) } == pgrp_child
                && libc::WIFSIGNALED(status)
                && libc::WTERMSIG(status) == libc::SIGTERM,
            format!("status={status:#x}"),
        );

        // 4. Child calling kill(-1, SIGKILL) kills sibling while PID 1 survives.
        let victim = unsafe { libc::fork() };
        p.check("fork victim child", victim >= 0, "fork failed".to_string());
        if victim == 0 {
            std::thread::sleep(Duration::from_secs(30));
            unsafe { libc::_exit(66) };
        }
        let bomber = unsafe { libc::fork() };
        p.check("fork bomber child", bomber >= 0, "fork failed".to_string());
        if bomber == 0 {
            let _ = unsafe { sys::kill(-1, libc::SIGKILL) };
            unsafe { libc::_exit(0) };
        }
        let mut victim_status = 0i32;
        let mut bomber_status = 0i32;
        p.check(
            "victim killed by SIGKILL",
            unsafe { libc::waitpid(victim, &mut victim_status, 0) } == victim
                && libc::WIFSIGNALED(victim_status)
                && libc::WTERMSIG(victim_status) == libc::SIGKILL,
            format!("victim_status={victim_status:#x}"),
        );
        p.check(
            "bomber exited 0",
            unsafe { libc::waitpid(bomber, &mut bomber_status, 0) } == bomber
                && libc::WIFEXITED(bomber_status)
                && libc::WEXITSTATUS(bomber_status) == 0,
            format!("bomber_status={bomber_status:#x}"),
        );

        // 5. Regular child (PID != 1) with SIG_DFL still dies normally on SIGTERM.
        let normal = unsafe { libc::fork() };
        p.check("fork normal child", normal >= 0, "fork failed".to_string());
        if normal == 0 {
            std::thread::sleep(Duration::from_secs(30));
            unsafe { libc::_exit(0) };
        }
        p.expect_sys_ok("kill(normal, SIGTERM)", unsafe {
            sys::kill(normal, libc::SIGTERM)
        });
        let mut normal_status = 0i32;
        p.check(
            "normal child killed by SIGTERM",
            unsafe { libc::waitpid(normal, &mut normal_status, 0) } == normal
                && libc::WIFSIGNALED(normal_status)
                && libc::WTERMSIG(normal_status) == libc::SIGTERM,
            format!("normal_status={normal_status:#x}"),
        );

        // 6. Installing an explicit SIGTERM handler allows kill(1, SIGTERM) delivery.
        let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
        sa.sa_sigaction = pid1_sigterm_handler as *const () as usize;
        sa.sa_flags = libc::SA_RESTART;
        unsafe { libc::sigemptyset(&mut sa.sa_mask) };
        p.check(
            "install SIGTERM handler",
            unsafe { libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut()) } == 0,
            format!("errno={}", io::Error::last_os_error()),
        );
        let hchild = unsafe { libc::fork() };
        p.check(
            "fork handler sender",
            hchild >= 0,
            "fork failed".to_string(),
        );
        if hchild == 0 {
            let _ = unsafe { sys::kill(1, libc::SIGTERM) };
            unsafe { libc::_exit(0) };
        }
        let mut hstatus = 0i32;
        let _ = unsafe { libc::waitpid(hchild, &mut hstatus, 0) };
        let deadline = Instant::now() + Duration::from_secs(2);
        while PID1_SIGTERM_COUNT.load(Ordering::Acquire) < 1 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        p.expect_eq(
            "PID 1 SIGTERM handler invoked",
            PID1_SIGTERM_COUNT.load(Ordering::Acquire),
            1,
        );

        // 7. Blocked SIG_DFL SIGUSR2: receivable via sigtimedwait, then a second
        //    blocked SIGUSR2 unblocked while still SIG_DFL is dropped cleanly.
        let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGUSR2);
            libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        }
        let u1 = unsafe { libc::fork() };
        if u1 == 0 {
            let _ = unsafe { sys::kill(1, libc::SIGUSR2) };
            unsafe { libc::_exit(0) };
        }
        let mut ustatus = 0i32;
        let _ = unsafe { libc::waitpid(u1, &mut ustatus, 0) };
        let ts = libc::timespec {
            tv_sec: 2,
            tv_nsec: 0,
        };
        let got_sig = unsafe { libc::sigtimedwait(&set, std::ptr::null_mut(), &ts) };
        p.expect_eq(
            "sigtimedwait received blocked SIGUSR2",
            got_sig,
            libc::SIGUSR2,
        );

        let u2 = unsafe { libc::fork() };
        if u2 == 0 {
            let _ = unsafe { sys::kill(1, libc::SIGUSR2) };
            unsafe { libc::_exit(0) };
        }
        let _ = unsafe { libc::waitpid(u2, &mut ustatus, 0) };
        unsafe {
            libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        }
        // Small yield to confirm PID 1 survives delivery/suppression of SIGUSR2.
        std::thread::sleep(Duration::from_millis(20));
        p.check(
            "PID 1 alive after unblocking SIG_DFL SIGUSR2",
            true,
            String::new(),
        );
    })?;

    Ok(())
}
