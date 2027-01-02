use std::{ffi::CStr, fs, io, mem};

use crate::{GAUNTLET_ENV, gauntlet_bin_test, gauntlet_lib_test, gauntlet_test};
use gauntlet::{Result, *};
use nix::errno::Errno;
use rstest::rstest;
use rstest_reuse::apply;

/// Regression test for seccomp BPF filter correctness.
///
/// `getpid` is NOT listed in the seccomp BPF filter (src/tracer/seccomp.rs).
/// `fstat` IS listed in the filter and should be traced.
///
/// With MIRAGE_SECCOMP=0 (filter disabled):
///   - Both syscalls arrive via PtraceSyscall → "Syscall entry triggered"
///   - No SECCOMP_EVENT stops
///
/// Without MIRAGE_SECCOMP (filter enabled by default):
///   - getpid returns SECCOMP_RET_ALLOW → no SECCOMP_EVENT (verified now)
///   - getpid should NOT trigger any ptrace stop
///   - fstat returns SECCOMP_RET_TRACE → arrives via SECCOMP_EVENT
///
/// Uses scout([...]) (not sh) to avoid shell startup noise that may
/// trigger unrelated syscalls. Runs with RUST_LOG=mirage=debug to capture
/// debug-level log lines from the hypervisor.
#[apply(gauntlet_bin_test)]
fn test_seccomp_bpf_filter(#[case] gauntlet: Gauntlet) -> Result<()> {
    let getpid = gauntlet
        .run_scout(["getpid"])
        .env("RUST_LOG", "mirage=debug");

    // Probe a syscall mirage's filter routes via SECCOMP_RET_TRACE. fstat is
    // universally available (unlike close_range, which needs kernel 5.9+).
    let fstat = gauntlet
        .run_scout(["fstat", "/dev/null"])
        .env("RUST_LOG", "mirage=debug");

    // --- MIRAGE_SECCOMP=0: filter disabled ---

    // getpid should be traced (Syscall entry triggered)
    getpid
        .clone()
        .bpf_off()
        .ok()
        .stdout(|o| o.contains("getpid ="))
        .log(|check| {
            check.contains("getpid").validate(
                "no SECCOMP_EVENT for getpid without filter",
                |line| {
                    // Check if the line indicates a seccomp event stop specifically,
                    // rather than just containing the word "seccomp" (which may be in paths)
                    !(line.contains("seccomp event") || line.contains("SeccompStop"))
                },
            )
        });

    // fstat should be traced (Syscall entry triggered)
    fstat
        .clone()
        .bpf_off()
        .ok()
        .stdout(|o| o.contains("fstat(/dev/null) ok:"))
        .log(|check| {
            check
                .contains("fstat")
                .validate("no SECCOMP_EVENT for fstat without filter", |line| {
                    !(line.contains("seccomp event") || line.contains("SeccompStop"))
                })
        });

    // --- MIRAGE_SECCOMP unset (default): filter enabled ---

    // BPF returns SECCOMP_RET_ALLOW for getpid → no SECCOMP_EVENT stop.
    // Note: the log file is shared with the bpf_off run above, so we only
    // assert that no *seccomp event* line mentions getpid.
    getpid.ok().stdout(|o| o.contains("getpid =")).log(|check| {
        check.validate(
            "getpid must not arrive via SECCOMP_EVENT (SECCOMP_RET_ALLOW)",
            |line| {
                let is_seccomp_event =
                    line.contains("seccomp event") || line.contains("SeccompStop");
                let has_getpid = line.contains("getpid");
                !(is_seccomp_event && has_getpid)
            },
        )
    });

    // fstat should arrive via SECCOMP_EVENT
    fstat
        .ok()
        .stdout(|o| o.contains("fstat(/dev/null) ok:"))
        .log(|check| {
            check
                .contains("fstat")
                .contains("seccomp")
                .validate(
                    "no BUG warning: entry handler must not run for traced syscall when seccomp is active",
                    |line| !line.contains("BUG: syscall entry handler called despite seccomp"),
                )
        });

    Ok(())
}

#[apply(gauntlet_test)]
fn test_uname_nodename_virtualization(#[case] gauntlet: Gauntlet) -> Result<()> {
    let host_parts = caps::host_uname();
    let output = gauntlet.run_sh("uname -a").ok().capture.stdout.line();
    assert!(
        output.starts_with("Linux localhost"),
        "nodename should be virtualized to localhost"
    );
    assert!(
        output.contains(&host_parts[2]),
        "release ({}) should be passthrough",
        host_parts[2]
    );
    assert!(
        output.contains(&host_parts[4]),
        "machine ({}) should be passthrough",
        host_parts[4]
    );
    assert!(
        output.contains("SMP") || output.contains("PREEMPT"),
        "version should contain kernel build info (date/time may vary), got: {output}"
    );

    Ok(())
}

/// `--hostname` drives every surface the guest can read the name from:
/// `uname -n`, `gethostname(3)` (via `hostname(1)`) and `$HOSTNAME`.
#[apply(gauntlet_test)]
fn test_hostname_flag_virtualizes_all_surfaces(#[case] gauntlet: Gauntlet) -> Result<()> {
    let output = gauntlet
        .run_sh("echo \"$(uname -n)|$(hostname)|$HOSTNAME\"")
        .hostname("build-01")
        .domainname("lab.example")
        .ok()
        .capture
        .stdout
        .line();
    assert_eq!(output, "build-01|build-01|build-01");

    Ok(())
}

/// Verifies that `getuid`/`getgid` return the host's real UID/GID by default
/// (transparent virtualization — no behavior change unless explicitly
/// configured).
#[apply(gauntlet_test)]
fn test_identity_default_transparent(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Query host UID/GID for comparison
    let host_uid = nix::unistd::getuid().as_raw().to_string();
    let host_gid = nix::unistd::getgid().as_raw().to_string();

    gauntlet
        .run_sh("id -u")
        .ok()
        .stdout(|o| o.contains(&host_uid));

    gauntlet
        .run_sh("id -g")
        .ok()
        .stdout(|o| o.contains(&host_gid));

    Ok(())
}

/// Verifies that `--uid 0 --gid 0` makes the tracee appear as root.
#[apply(gauntlet_test)]
fn test_identity_virtual_root(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .run_sh("id -u")
        .uid(0)
        .gid(0)
        .ok()
        .stdout(|o| o.contains("0"));

    gauntlet
        .run_sh("id -g")
        .uid(0)
        .gid(0)
        .ok()
        .stdout(|o| o.contains("0"));

    Ok(())
}

/// Verifies that arbitrary `--uid`/`--gid` values are reflected correctly.
#[apply(gauntlet_test)]
fn test_identity_virtual_arbitrary(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Android toybox id(1) resolves UIDs via passwd and fails for
    // synthetic identities — gate until we have a scout getuid routine.
    if cfg!(target_os = "android") {
        return Ok(());
    }

    gauntlet
        .run_sh("id -u")
        .uid(1234)
        .gid(5678)
        .ok()
        .stdout(|o| o.contains("1234"));

    gauntlet
        .run_sh("id -g")
        .uid(1234)
        .gid(5678)
        .ok()
        .stdout(|o| o.contains("5678"));

    Ok(())
}

/// Verifies that getresuid/getresgid return the configured virtual identity.
#[apply(gauntlet_test)]
fn test_identity_getresuid_getresgid(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Android toybox id(1) resolves UIDs via passwd and fails for
    // synthetic identities — gate until we have a scout getuid routine.
    if cfg!(target_os = "android") {
        return Ok(());
    }

    // With --uid 0 --gid 0, getresuid should return 0 0 0
    gauntlet
        .run_sh("id -ru")
        .uid(0)
        .gid(0)
        .ok()
        .stdout(|o| o.contains("0"));

    gauntlet
        .run_sh("id -rg")
        .uid(0)
        .gid(0)
        .ok()
        .stdout(|o| o.contains("0"));

    // With arbitrary UID/GID
    gauntlet
        .run_sh("id -ru")
        .uid(1234)
        .gid(5678)
        .ok()
        .stdout(|o| o.contains("1234"));

    Ok(())
}

/// Verifies that getgroups reflects the configured virtual groups.
#[apply(gauntlet_test)]
fn test_identity_getgroups(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Default groups for root should contain 0
    gauntlet
        .run_sh("id -G")
        .uid(0)
        .gid(0)
        .ok()
        .stdout(|o| o.contains("0"));

    Ok(())
}

/// Verifies that a virtual root process can drop privileges using setuid and
/// setgid, and future getuid/geteuid/getgid/getegid calls reflect the new
/// values.
#[apply(gauntlet_test)]
fn test_identity_setuid_setgid_privileged(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .run_scout("setuid".args())
        .uid(0)
        .gid(0)
        .ok()
        .stdout(|o| {
            o.contains("ok:")
                .contains("init_uid=0")
                .contains("init_gid=0")
                .contains("new_uid=9999")
                .contains("new_euid=9999")
                .contains("new_gid=8888")
                .contains("new_egid=8888")
        });

    Ok(())
}

/// Verifies that a virtual unprivileged process cannot set its UID to an
/// arbitrary value, returning EPERM.
#[apply(gauntlet_test)]
fn test_identity_setuid_setgid_unprivileged(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .run_scout("setuid".args())
        .uid(1000)
        .gid(1000)
        .errno(Errno::EPERM)
        .stdout(|o| o.contains("setuid(9999) failed"));

    Ok(())
}

/// Test that guest-initiated mount and umount2 syscalls are suppressed with
/// EPERM.
#[apply(gauntlet_test)]
fn test_mount_suppression(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Ensure we have a valid directory to attempt mounting on
    gauntlet.run_sh("mkdir -p /tmp/mnt_target").ok();

    // 1. Test mount suppression (raw syscall)
    // Using scout to invoke the raw syscall and check the exact errno.
    gauntlet
        .run_scout(["mount", "none", "/tmp/mnt_target", "tmpfs", "0", ""])
        .errno(Errno::EPERM);

    // 2. Test mount suppression (OS binary)
    // Most standard 'mount' binaries will fail when denied by seccomp.
    gauntlet.run_sh("mount -t tmpfs none /tmp/mnt_target").err();

    // 3. Test umount2 suppression (raw syscall)
    gauntlet
        .run_scout(["umount", "/tmp/mnt_target", "0"])
        .errno(Errno::EPERM);

    // 4. Test umount2 suppression (OS binary)
    gauntlet.run_sh("umount /tmp/mnt_target").err();

    Ok(())
}

/// Test that guest-initiated resource limit modifications are virtualized.
#[apply(gauntlet_test)]
fn test_rlimit_virtualization(#[case] gauntlet: Gauntlet) -> Result<()> {
    // 7 is RLIMIT_NOFILE on both x86_64 and aarch64
    let nofile_res = "7";
    let mut host_rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut host_rl) },
        0
    );
    let expected_initial = format!("rlimit: cur={}, max={}", host_rl.rlim_cur, host_rl.rlim_max);

    // 1. Initial read should match the real host RLIMIT_NOFILE (never fake RLIM_INFINITY).
    gauntlet
        .run_scout(["rlimit", nofile_res])
        .ok()
        .stdout(|o| o.contains(&expected_initial));

    // 2. Lower virtual limits within the host hard limit and read them back in a SINGLE scout
    //    invocation, verifying prlimit64 returns the *old* limit.
    let hard1 = 8192u64.min(host_rl.rlim_max);
    let soft1 = 4096u64.min(hard1);
    let hard2 = 2048u64.min(hard1);
    let soft2 = 1024u64.min(hard2);
    let expected_1 = format!("rlimit: cur={soft1}, max={hard1}");
    let expected_2 = format!("rlimit: cur={soft2}, max={hard2}");
    gauntlet
        .run_scout([
            "-r",
            &format!("rlimit {nofile_res} --new-soft {soft1} --new-hard {hard1}"),
            "-r",
            &format!("rlimit {nofile_res} --new-soft {soft2} --new-hard {hard2}"),
            "-r",
            &format!("rlimit {nofile_res}"),
        ])
        .ok()
        .stdout(|o| {
            o.contains(&expected_initial) // Old values from 1st call
                .contains(&expected_1) // Old values from 2nd call
                .contains(&expected_2) // Current values from 3rd call
        });

    Ok(())
}

/// Test that standard OS utilities (ulimit, prlimit) work correctly with
/// virtualized resource limits.
#[apply(gauntlet_test)]
fn test_rlimit_os_utilities(#[case] gauntlet: Gauntlet) -> Result<()> {
    let mut host_rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut host_rl) },
        0
    );
    let expected_initial = if host_rl.rlim_cur == libc::RLIM_INFINITY {
        "unlimited".to_string()
    } else {
        host_rl.rlim_cur.to_string()
    };

    // 1. Initial state check: Mirage seeds RLIMIT_NOFILE from the real host limit.
    gauntlet
        .run_sh("ulimit -n")
        .ok()
        .stdout(|o| o.contains(&expected_initial));

    // 2. Basic modification and persistence in subshells.
    // We set the soft limit and verify it survives an exec to a child shell.
    gauntlet
        .run_sh("ulimit -n 1234 && /bin/sh -c 'ulimit -n'")
        .ok()
        .stdout(|o| o.contains("1234"));

    // 3. Hard limit virtualization.
    // -H specifies the hard limit; lower soft limit first so cur <= max (Linux EINVAL rule).
    gauntlet
        .run_sh("ulimit -S -n 5000 && ulimit -H -n 5000 && ulimit -H -n")
        .ok()
        .stdout(|o| o.contains("5000"));

    // 4. Multiple resources check (e.g., stack size).
    // RLIMIT_STACK is usually resource 3.
    gauntlet
        .run_sh("ulimit -s 1024 && ulimit -s")
        .ok()
        .stdout(|o| o.contains("1024"));

    // 5. The 'prlimit' utility (external binary using prlimit64 syscall).
    // prlimit is not available on Alpine or Android — skip on those targets.
    if cfg!(not(target_os = "android")) && !gauntlet.is_alpine() {
        gauntlet
            .run_sh("ulimit -S -n 1024 && ulimit -H -n 2048 && prlimit --nofile --output SOFT,HARD --noheadings")
            .ok()
            .stdout(|o| o.contains("1024").contains("2048"));
    }

    // 6. Edge case: Extremely low limits.
    gauntlet
        .run_sh("ulimit -n 10 && ulimit -n")
        .ok()
        .stdout(|o| o.contains("10"));

    Ok(())
}

/// The host's raw `struct utsname` bytes (390 bytes on Linux: six 65-byte
/// fields), for byte-level passthrough comparisons.
fn host_uname_bytes() -> Vec<u8> {
    let mut uts: libc::utsname = unsafe { mem::zeroed() };
    assert_eq!(unsafe { libc::uname(&mut uts) }, 0, "host uname failed");
    let ptr = &uts as *const libc::utsname as *const u8;
    unsafe { std::slice::from_raw_parts(ptr, std::mem::size_of::<libc::utsname>()) }.to_vec()
}

/// Byte-level `uname` virtualization: the nodename field must be the virtual
/// name immediately followed by its NUL, the rest of that field must keep the
/// bytes the kernel wrote, and the fields after it must pass through untouched
/// (the rewrite cannot spill into `release`).
///
/// Companion to `test_uname_nodename_virtualization` above:
/// `uname -a` renders C strings, so it cannot see a missing terminator.
///
/// The guest's buffer starts as a poison pattern instead of zeros: a rewrite
/// that stops short of the terminator then leaves a non-zero byte at the
/// name's end (wherever the host nodename is long enough to have written one
/// there) instead of a zero that satisfies the check by accident.
#[apply(gauntlet_lib_test)]
fn test_uname_nodename_field_terminated(#[case] gauntlet: Gauntlet) -> Result<()> {
    const FIELD: usize = 65;

    let host = host_uname_bytes();
    let raw: Vec<u8> = gauntlet_probe!(&gauntlet, |p| -> Vec<u8> { p.read_utsname_raw() })?;

    assert_eq!(raw.len(), host.len(), "utsname size mismatch");

    let nodename = &raw[FIELD..2 * FIELD];
    assert_eq!(&nodename[..9], b"localhost", "nodename must be virtualized");
    assert_eq!(nodename[9], 0, "nodename must be NUL-terminated");
    assert_eq!(
        &nodename[10..],
        &[0u8; FIELD - 10],
        "uname nodename must be zero-padded after the NUL (no host tail leakage)"
    );

    for (name, range) in [
        ("sysname", 0..FIELD),
        ("release", 2 * FIELD..3 * FIELD),
        ("version", 3 * FIELD..4 * FIELD),
        ("machine", 4 * FIELD..5 * FIELD),
        ("domainname", 5 * FIELD..6 * FIELD),
    ] {
        assert_eq!(
            &raw[range.clone()],
            &host[range],
            "{name} must pass through untouched"
        );
    }

    Ok(())
}

/// Byte-level `uname` virtualization of both UTS fields: `nodename` always,
/// `domainname` only when a virtual one is configured. The buffer is poisoned
/// first, so the NUL at the expected offset can only be the byte we wrote.
#[apply(gauntlet_lib_test)]
fn test_uname_utsname_fields_virtualized(#[case] gauntlet: Gauntlet) -> Result<()> {
    const FIELD: usize = 65;

    let g = gauntlet.with_hostname("bh").with_domainname("lab.example");
    let (raw, rc, dom) = gauntlet_probe!(&g, |p| -> (Vec<u8>, i32, String) {
        let raw = p.read_utsname_raw()?;

        // `getdomainname(3)` reads the same field through `uname(2)`.
        let mut dom = [0 as libc::c_char; 65];
        let rc = unsafe { libc::getdomainname(dom.as_mut_ptr(), dom.len()) };
        let dom = unsafe { CStr::from_ptr(dom.as_ptr()) }
            .to_string_lossy()
            .into_owned();

        Ok((raw, rc, dom))
    })?;
    assert_eq!(rc, 0, "getdomainname must succeed");
    assert_eq!(dom, "lab.example", "getdomainname reads the virtual field");

    let nodename = &raw[FIELD..2 * FIELD];
    assert_eq!(&nodename[..2], b"bh");
    assert_eq!(nodename[2], 0, "nodename NUL must be written by mirage");
    assert_eq!(
        &nodename[3..],
        &[0u8; FIELD - 3],
        "nodename tail must be zero-padded (no host tail leakage)"
    );

    let domainname = &raw[5 * FIELD..6 * FIELD];
    assert_eq!(&domainname[..11], b"lab.example");
    assert_eq!(
        domainname[11], 0,
        "domainname NUL must be written by mirage"
    );
    assert_eq!(
        &domainname[12..],
        &[0u8; FIELD - 12],
        "domainname tail must be zero-padded (no host tail leakage)"
    );

    Ok(())
}

/// `sethostname`/`setdomainname` follow Linux `kernel/sys.c` order: `EPERM`
/// unless the virtual euid is 0 (checked *before* length validation, so
/// over-long or negative lengths still report `EPERM` for non-root), and a
/// rejected call leaves the virtual name untouched.
#[apply(gauntlet_lib_test)]
fn test_set_uts_names_requires_virtual_root(#[case] gauntlet: Gauntlet) -> Result<()> {
    let g = gauntlet.with_uid(1000).with_hostname("build-01");
    gauntlet_probe!(&g, |p| {
        let too_long = [b'a' as libc::c_char; 65];
        p.expect_errno("sethostname(renamed)", Errno::EPERM, || unsafe {
            libc::sethostname(c"renamed".as_ptr(), 7) as libc::c_long
        });
        p.expect_errno("setdomainname(corp.example)", Errno::EPERM, || unsafe {
            libc::setdomainname(c"corp.example".as_ptr(), 12) as libc::c_long
        });
        // Over-long and negative lengths: kernel checks privilege first, so EPERM wins.
        p.expect_errno("sethostname(65)", Errno::EPERM, || unsafe {
            libc::sethostname(too_long.as_ptr(), 65) as libc::c_long
        });
        p.expect_errno("sethostname(-1)", Errno::EPERM, || unsafe {
            libc::sethostname(c"a".as_ptr(), (-1i32) as usize) as libc::c_long
        });
        p.expect_errno("setdomainname(65)", Errno::EPERM, || unsafe {
            libc::setdomainname(too_long.as_ptr(), 65) as libc::c_long
        });
        p.expect_errno("setdomainname(-1)", Errno::EPERM, || unsafe {
            libc::setdomainname(c"a".as_ptr(), (-1i32) as usize) as libc::c_long
        });

        let mut uts = unsafe { mem::zeroed::<libc::utsname>() };
        if unsafe { libc::uname(&mut uts) } != 0 {
            return Err(format!("uname failed: {}", p.last_errno()));
        }
        let nodename = unsafe { CStr::from_ptr(uts.nodename.as_ptr()) }.to_bytes();
        p.expect_eq("nodename unchanged", nodename, b"build-01".as_slice());
    })?;

    Ok(())
}

/// Under `--uid 0` both renames succeed and `uname` reports the new values,
/// while invalid lengths (`> 64` or `< 0`) return `EINVAL`, bad pointers
/// return `EFAULT`, embedded NULs truncate at the first NUL, and `len == 0`
/// with a NULL pointer sets an empty name.
#[apply(gauntlet_lib_test)]
fn test_set_uts_names_as_virtual_root(#[case] gauntlet: Gauntlet) -> Result<()> {
    let g = gauntlet
        .with_hostname("build-01")
        .with_domainname("lab.example")
        .with_uid(0);
    gauntlet_probe!(&g, |p| {
        let read_uts = || -> std::result::Result<(Vec<u8>, Vec<u8>), String> {
            let mut uts = unsafe { mem::zeroed::<libc::utsname>() };
            if unsafe { libc::uname(&mut uts) } != 0 {
                return Err(format!("uname failed: {}", io::Error::last_os_error()));
            }
            let nodename = unsafe { CStr::from_ptr(uts.nodename.as_ptr()) }
                .to_bytes()
                .to_vec();
            let domainname = unsafe { CStr::from_ptr(uts.domainname.as_ptr()) }
                .to_bytes()
                .to_vec();
            Ok((nodename, domainname))
        };

        // 1. Valid renames.
        if unsafe { libc::sethostname(c"renamed".as_ptr(), 7) } != 0 {
            return Err(format!("sethostname failed: {}", p.last_errno()));
        }
        if unsafe { libc::setdomainname(c"corp.example".as_ptr(), 12) } != 0 {
            return Err(format!("setdomainname failed: {}", p.last_errno()));
        }
        let (after_rename_host, after_rename_dom) = read_uts()?;
        p.expect_eq(
            "after rename host",
            after_rename_host.as_slice(),
            b"renamed".as_slice(),
        );
        p.expect_eq(
            "after rename dom",
            after_rename_dom.as_slice(),
            b"corp.example".as_slice(),
        );

        // 2. Invalid lengths and unreadable pointers must fail without mutating state.
        let too_long = [b'x' as libc::c_char; 65];
        let bad_ptr = std::ptr::dangling::<libc::c_char>();
        p.expect_errno("sethostname(65)", Errno::EINVAL, || unsafe {
            libc::sethostname(too_long.as_ptr(), 65) as libc::c_long
        });
        p.expect_errno("sethostname(-1)", Errno::EINVAL, || unsafe {
            libc::sethostname(c"a".as_ptr(), (-1i32) as usize) as libc::c_long
        });
        p.expect_errno("setdomainname(65)", Errno::EINVAL, || unsafe {
            libc::setdomainname(too_long.as_ptr(), 65) as libc::c_long
        });
        p.expect_errno("setdomainname(-1)", Errno::EINVAL, || unsafe {
            libc::setdomainname(c"a".as_ptr(), (-1i32) as usize) as libc::c_long
        });
        p.expect_efault("sethostname(bad_ptr)", || unsafe {
            libc::sethostname(bad_ptr, 4) as libc::c_long
        });
        p.expect_efault("setdomainname(bad_ptr)", || unsafe {
            libc::setdomainname(bad_ptr, 4) as libc::c_long
        });
        // Confirm none of the rejected calls mutated the virtual UTS names.
        let (after_errors_host, after_errors_dom) = read_uts()?;
        p.expect_eq(
            "rejected calls leave UTS intact",
            (&after_errors_host, &after_errors_dom),
            (&after_rename_host, &after_rename_dom),
        );

        // 3. Embedded NUL truncates at the first NUL byte.
        let nul_host = b"cut\0tail";
        if unsafe { libc::sethostname(nul_host.as_ptr() as *const libc::c_char, nul_host.len()) }
            != 0
        {
            return Err(format!(
                "sethostname(embedded nul) failed: {}",
                p.last_errno()
            ));
        }
        let nul_dom = b"dom\0rest";
        if unsafe { libc::setdomainname(nul_dom.as_ptr() as *const libc::c_char, nul_dom.len()) }
            != 0
        {
            return Err(format!(
                "setdomainname(embedded nul) failed: {}",
                p.last_errno()
            ));
        }
        let (after_nul_host, after_nul_dom) = read_uts()?;
        p.expect_eq(
            "after nul host",
            after_nul_host.as_slice(),
            b"cut".as_slice(),
        );
        p.expect_eq("after nul dom", after_nul_dom.as_slice(), b"dom".as_slice());

        // 4. `len == 0` with NULL pointer is legal and produces an empty name.
        if unsafe { libc::sethostname(std::ptr::null(), 0) } != 0 {
            return Err(format!("sethostname(NULL, 0) failed: {}", p.last_errno()));
        }
        if unsafe { libc::setdomainname(std::ptr::null(), 0) } != 0 {
            return Err(format!("setdomainname(NULL, 0) failed: {}", p.last_errno()));
        }
        let (after_empty_host, after_empty_dom) = read_uts()?;
        p.expect_eq(
            "after empty host",
            after_empty_host.as_slice(),
            b"".as_slice(),
        );
        p.expect_eq(
            "after empty dom",
            after_empty_dom.as_slice(),
            b"".as_slice(),
        );
    })?;

    Ok(())
}

/// Exact 64-byte `nodename` and `domainname` fill their 65-byte `utsname`
/// fields (64 bytes + NUL at index 64) without spilling into adjacent fields.
#[apply(gauntlet_lib_test)]
fn test_uname_utsname_max_len_64_bytes(#[case] gauntlet: Gauntlet) -> Result<()> {
    const FIELD: usize = 65;

    let max_host = "h".repeat(64);
    let max_dom = "d".repeat(64);
    let host = host_uname_bytes();
    let g = gauntlet
        .with_hostname(max_host.clone())
        .with_domainname(max_dom.clone());
    let raw = gauntlet_probe!(&g, |p| -> Vec<u8> { p.read_utsname_raw() })?;

    let nodename = &raw[FIELD..2 * FIELD];
    assert_eq!(&nodename[..64], max_host.as_bytes());
    assert_eq!(
        nodename[64], 0,
        "64-byte nodename must NUL-terminate at [64]"
    );

    let domainname = &raw[5 * FIELD..6 * FIELD];
    assert_eq!(&domainname[..64], max_dom.as_bytes());
    assert_eq!(
        domainname[64], 0,
        "64-byte domainname must NUL-terminate at [64]"
    );

    for (name, range) in [
        ("sysname", 0..FIELD),
        ("release", 2 * FIELD..3 * FIELD),
        ("version", 3 * FIELD..4 * FIELD),
        ("machine", 4 * FIELD..5 * FIELD),
    ] {
        assert_eq!(
            &raw[range.clone()],
            &host[range],
            "{name} must not be clobbered by 64-byte UTS names"
        );
    }

    Ok(())
}

/// A forked child inherits the virtual UTS names in effect at fork time (even
/// after `sethostname`/`setdomainname`), and subsequent child renames remain
/// private to the child.
#[apply(gauntlet_lib_test)]
fn test_set_uts_names_inherited_across_fork(#[case] gauntlet: Gauntlet) -> Result<()> {
    let g = gauntlet.with_uid(0);
    let (child_report, parent_after) = gauntlet_probe!(&g, |_p| -> (String, String) {
        let read_pair = || -> std::result::Result<String, String> {
            let mut uts = unsafe { mem::zeroed::<libc::utsname>() };
            if unsafe { libc::uname(&mut uts) } != 0 {
                return Err(format!("uname failed: {}", io::Error::last_os_error()));
            }
            let n = unsafe { CStr::from_ptr(uts.nodename.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            let d = unsafe { CStr::from_ptr(uts.domainname.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            Ok(format!("{n}|{d}"))
        };

        if unsafe { libc::sethostname(c"fork-host".as_ptr(), 9) } != 0 {
            return Err(format!(
                "sethostname failed: {}",
                io::Error::last_os_error()
            ));
        }
        if unsafe { libc::setdomainname(c"fork.dom".as_ptr(), 8) } != 0 {
            return Err(format!(
                "setdomainname failed: {}",
                io::Error::last_os_error()
            ));
        }

        let mut fds = [0i32; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(format!("pipe failed: {}", io::Error::last_os_error()));
        }

        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(format!("fork failed: {}", io::Error::last_os_error()));
        }
        if pid == 0 {
            unsafe { libc::close(fds[0]) };
            let inherited = read_pair().unwrap_or_else(|e| format!("ERR:{e}"));
            let _ = unsafe { libc::sethostname(c"child-only".as_ptr(), 10) };
            let after = read_pair().unwrap_or_else(|e| format!("ERR:{e}"));
            let msg = format!("{inherited}=>{after}");
            unsafe {
                libc::write(fds[1], msg.as_ptr() as *const libc::c_void, msg.len());
                libc::close(fds[1]);
                libc::_exit(0);
            }
        }

        unsafe { libc::close(fds[1]) };
        let mut buf = [0u8; 256];
        let n = unsafe { libc::read(fds[0], buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        unsafe { libc::close(fds[0]) };
        let mut status = 0i32;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        if n < 0 {
            return Err(format!("read failed: {}", io::Error::last_os_error()));
        }
        let child_report = String::from_utf8_lossy(&buf[..n as usize]).into_owned();
        let parent_after = read_pair()?;
        Ok((child_report, parent_after))
    })?;
    assert_eq!(child_report, "fork-host|fork.dom=>child-only|fork.dom");
    assert_eq!(
        parent_after, "child-only|fork.dom",
        "fork shares the UTS namespace: parent must observe child's sethostname"
    );

    Ok(())
}

/// `getresuid` and `getresgid` must write exactly 4 bytes (`u32`) per output
/// pointer, never overflowing into adjacent stack slots or sentinels.
#[apply(gauntlet_lib_test)]
fn test_identity_getresuid_getresgid_4byte_writes_no_corruption(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    let g = gauntlet.with_uid(1234).with_gid(5678);
    gauntlet_probe!(&g, |p| {
        const SENTINEL_A: u32 = 0xDEAD_BEEF;
        const SENTINEL_B: u32 = 0xCAFE_BABE;

        let mut u = [
            SENTINEL_A,
            0x1111_1111,
            0x2222_2222,
            0x3333_3333,
            SENTINEL_B,
        ];
        {
            let [_, r, e, s, _] = &mut u;
            unsafe { sys::getresuid(r, e, s) }.map_err(|e| format!("getresuid failed: {e:?}"))?;
        }
        p.expect_eq(
            "getresuid 4-byte writes",
            u,
            [SENTINEL_A, 1234, 1234, 1234, SENTINEL_B],
        );

        let mut g = [
            SENTINEL_A,
            0x1111_1111,
            0x2222_2222,
            0x3333_3333,
            SENTINEL_B,
        ];
        {
            let [_, r, e, s, _] = &mut g;
            unsafe { sys::getresgid(r, e, s) }.map_err(|e| format!("getresgid failed: {e:?}"))?;
        }
        p.expect_eq(
            "getresgid 4-byte writes",
            g,
            [SENTINEL_A, 5678, 5678, 5678, SENTINEL_B],
        );
    })?;
    Ok(())
}

/// `getgroups`/`setgroups` must use 4-byte `gid_t` transfers (never reading or
/// writing past the final element), validate negative/oversized counts and NULL
/// buffers, and enforce virtual `euid == 0` for `setgroups`.
#[apply(gauntlet_lib_test)]
fn test_identity_groups_validation_and_page_boundary(#[case] gauntlet: Gauntlet) -> Result<()> {
    // 1. Unprivileged `setgroups` must return EPERM (even with empty list).
    let unpriv = gauntlet.with_uid(1000).with_gid(1000);
    gauntlet_probe!(&unpriv, |p| {
        let g = [1000u32];
        p.expect_sys_err("unprivileged setgroups(1)", Errno::EPERM, unsafe {
            sys::setgroups(1usize, g.as_ptr())
        });
        p.expect_sys_err("unprivileged setgroups(0)", Errno::EPERM, unsafe {
            sys::setgroups(0usize, sys::NULL)
        });
    })?;

    // 2. Privileged bounds checks, NULL handling, and exact 4-byte page-boundary transfers.
    let priv_g = gauntlet.with_uid(0).with_gid(0);
    gauntlet_probe!(&priv_g, |p| {
        let pages = p.rw_guard_pages();
        let guard = pages.guard_ptr().cast::<u8>();

        // Place 2 u32 groups ending at the exact last byte of page 0 (0 bytes before guard).
        let tail_ptr = unsafe { guard.sub(8) as *mut u32 };
        unsafe {
            tail_ptr.write(101);
            tail_ptr.add(1).write(202);
        }

        // setgroups with exact 4-byte reads must NOT fault on the guard page.
        p.expect_sys_ok("setgroups at page boundary", unsafe {
            sys::setgroups(2usize, tail_ptr)
        });

        // getgroups into exact 8-byte tail before guard page must NOT fault or overflow.
        unsafe {
            tail_ptr.write(0);
            tail_ptr.add(1).write(0);
        }
        let rc = unsafe { sys::getgroups(2usize, tail_ptr) };
        let got = unsafe { [tail_ptr.read(), tail_ptr.add(1).read()] };
        p.expect_eq("getgroups at page boundary", (rc, got), (Ok(2), [101, 202]));

        // getgroups into buffer with trailing sentinel must not touch element [2].
        let mut buf = [0u32, 0u32, 0xDEAD_BEEF, 0xCAFE_BABE];
        let rc = unsafe { sys::getgroups(4usize, buf.as_mut_ptr()) };
        p.expect_eq(
            "getgroups sentinel intact",
            (rc, buf),
            (Ok(2), [101, 202, 0xDEAD_BEEF, 0xCAFE_BABE]),
        );

        // Negative and oversized counts must return EINVAL (never OOM/wrap).
        for (name, res) in [
            ("getgroups(-1)", unsafe {
                sys::getgroups(-1i32, buf.as_mut_ptr())
            }),
            ("setgroups(-1)", unsafe {
                sys::setgroups(-1i32, buf.as_ptr())
            }),
            ("setgroups(65537)", unsafe {
                sys::setgroups(65537usize, buf.as_ptr())
            }),
        ] {
            p.expect_sys_err(name, Errno::EINVAL, res);
        }

        // NULL buffer with non-zero count must return EFAULT.
        p.expect_sys_efault("setgroups(1, NULL)", unsafe {
            sys::setgroups(1usize, sys::NULL)
        });
        p.expect_sys_efault("getgroups(2, NULL)", unsafe {
            sys::getgroups(2usize, sys::NULL)
        });
    })?;
    Ok(())
}

/// `setfsuid`/`setfsgid` must track `fsuid`/`fsgid` independently from
/// `uid`/`euid`/`gid`/`egid` (honoring the `setfsuid(-1)` query idiom and
/// unprivileged restrictions), and `setuid`/`setgid` must reject `-1` with
/// `EINVAL` and leave `ruid`/`rgid` unchanged on unprivileged `setuid(suid)`.
#[apply(gauntlet_lib_test)]
fn test_identity_setfsuid_setfsgid_and_setuid_ruid_invariants(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    let g = gauntlet.with_uid(0).with_gid(0);
    gauntlet_probe!(&g, |p| {
        // 1. `setuid(-1)` and `setgid(-1)` must return EINVAL even as root.
        p.expect_sys_err("setuid(-1)", Errno::EINVAL, unsafe {
            sys::setuid(u32::MAX as u64)
        });
        p.expect_sys_err("setgid(-1)", Errno::EINVAL, unsafe {
            sys::setgid(u32::MAX as u64)
        });

        // 2. `setfsuid(-1)` queries without clobbering uid/euid/fsuid.
        let prev = unsafe { sys::setfsuid(u32::MAX as u64) };
        let uid = unsafe { libc::getuid() };
        let euid = unsafe { libc::geteuid() };
        p.expect_eq("setfsuid(-1) state", (prev, uid, euid), (Ok(0), 0, 0));

        // 3. Privileged `setfsuid(500)` / `setfsgid(600)` must NOT change uid/euid/gid/egid.
        let old_fsuid = unsafe { sys::setfsuid(500u64) };
        let cur_fsuid = unsafe { sys::setfsuid(u32::MAX as u64) };
        let old_fsgid = unsafe { sys::setfsgid(600u64) };
        let cur_fsgid = unsafe { sys::setfsgid(u32::MAX as u64) };
        p.expect_eq(
            "setfsuid(500) mismatch",
            (old_fsuid, cur_fsuid, unsafe { libc::getuid() }, unsafe {
                libc::geteuid()
            }),
            (Ok(0), Ok(500), 0, 0),
        );
        p.expect_eq(
            "setfsgid(600) mismatch",
            (old_fsgid, cur_fsgid, unsafe { libc::getgid() }, unsafe {
                libc::getegid()
            }),
            (Ok(0), Ok(600), 0, 0),
        );

        // 4. Drop to rgid=1000, egid=1000, sgid=2000 FIRST (while still root),
        // then drop ruid=1000, euid=1000, suid=2000. Both must sync fsgid/fsuid.
        unsafe { sys::setresgid(1000u64, 1000u64, 2000u64) }
            .map_err(|e| format!("setresgid failed: {e:?}"))?;
        unsafe { sys::setresuid(1000u64, 1000u64, 2000u64) }
            .map_err(|e| format!("setresuid failed: {e:?}"))?;
        let synced_fsuid = unsafe { sys::setfsuid(u32::MAX as u64) };
        let synced_fsgid = unsafe { sys::setfsgid(u32::MAX as u64) };
        p.expect_eq(
            "fsuid/fsgid synced after setresuid/setresgid",
            (synced_fsuid, synced_fsgid),
            (Ok(1000), Ok(1000)),
        );

        // Unprivileged `setfsuid(9999)` / `setfsgid(9999)` must leave values unchanged.
        let ret = unsafe { sys::setfsuid(9999u64) };
        let after = unsafe { sys::setfsuid(u32::MAX as u64) };
        p.expect_eq(
            "unprivileged setfsuid(9999)",
            (ret, after),
            (Ok(1000), Ok(1000)),
        );
        let ret_g = unsafe { sys::setfsgid(9999u64) };
        let after_g = unsafe { sys::setfsgid(u32::MAX as u64) };
        p.expect_eq(
            "unprivileged setfsgid(9999)",
            (ret_g, after_g),
            (Ok(1000), Ok(1000)),
        );

        // Unprivileged `setuid(suid=2000)` must change euid/fsuid to 2000 while keeping
        // getuid()==1000!
        p.expect_sys_ok("unprivileged setuid(2000)", unsafe { sys::setuid(2000u64) });
        let (uid, euid) = (unsafe { libc::getuid() }, unsafe { libc::geteuid() });
        let fsuid = unsafe { sys::setfsuid(u32::MAX as u64) };
        p.expect_eq(
            "unprivileged setuid(suid)",
            (uid, euid, fsuid),
            (1000, 2000, Ok(2000)),
        );

        // Same for unprivileged `setgid(sgid=2000)`.
        p.expect_sys_ok("unprivileged setgid(2000)", unsafe { sys::setgid(2000u64) });
        let (gid, egid) = (unsafe { libc::getgid() }, unsafe { libc::getegid() });
        let fsgid = unsafe { sys::setfsgid(u32::MAX as u64) };
        p.expect_eq(
            "unprivileged setgid(sgid)",
            (gid, egid, fsgid),
            (1000, 2000, Ok(2000)),
        );
    })?;
    Ok(())
}

/// `/proc/sys/kernel/hostname` and `/proc/sys/kernel/domainname` must reflect
/// virtual UTS state on read, reject non-root writes with `EACCES`, apply
/// virtual-root writes (visible to `uname(2)` even before `close(fd)`), and
/// share UTS updates across forked child processes.
#[apply(gauntlet_lib_test)]
fn test_proc_sys_kernel_uts_read_write_and_shared_namespace(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    // 1. Non-root reads virtual values and gets EACCES on write open.
    let unpriv = gauntlet
        .with_uid(1000)
        .with_hostname("node-ro")
        .with_domainname("ro.example");
    gauntlet_probe!(&unpriv, |p| {
        let h = fs::read_to_string("/proc/sys/kernel/hostname")
            .map_err(|e| format!("read hostname: {e}"))?;
        let d = fs::read_to_string("/proc/sys/kernel/domainname")
            .map_err(|e| format!("read domainname: {e}"))?;
        p.expect_eq("proc hostname", h.as_str(), "node-ro\n");
        p.expect_eq("proc domainname", d.as_str(), "ro.example\n");
        for path in [c"/proc/sys/kernel/hostname", c"/proc/sys/kernel/domainname"] {
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY) };
            let err = p.last_errno();
            if fd >= 0 {
                unsafe { libc::close(fd) };
                p.fail(format!(
                    "non-root open(O_WRONLY) on {path:?} unexpectedly succeeded"
                ));
            } else {
                p.expect_eq(
                    &format!("non-root open(O_WRONLY) on {path:?}"),
                    err,
                    libc::EACCES,
                );
            }
        }
    })?;

    // 2. Virtual root reads, writes (visible to uname before close), and child writes propagate.
    let priv_g = gauntlet
        .with_uid(0)
        .with_hostname("init-host")
        .with_domainname("init.dom");
    gauntlet_probe!(&priv_g, |p| {
        let read_uname = || -> std::result::Result<(String, String), String> {
            let mut uts = unsafe { mem::zeroed::<libc::utsname>() };
            if unsafe { libc::uname(&mut uts) } != 0 {
                return Err(format!("uname failed: {}", io::Error::last_os_error()));
            }
            let n = unsafe { CStr::from_ptr(uts.nodename.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            let d = unsafe { CStr::from_ptr(uts.domainname.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            Ok((n, d))
        };

        // Write to /proc/sys/kernel/hostname and check uname BEFORE closing the FD.
        let fd = unsafe {
            libc::open(
                c"/proc/sys/kernel/hostname".as_ptr(),
                libc::O_WRONLY | libc::O_TRUNC,
            )
        };
        if fd < 0 {
            return Err(format!("open hostname O_WRONLY failed: {}", p.last_errno()));
        }
        let payload = b"before-close\n";
        let nw = unsafe { libc::write(fd, payload.as_ptr() as *const libc::c_void, payload.len()) };
        if nw != payload.len() as isize {
            unsafe { libc::close(fd) };
            return Err(format!("write hostname failed: {nw}"));
        }
        let (n_mid, _) = read_uname()?;
        unsafe { libc::close(fd) };
        p.expect_eq("uname before close", n_mid.as_str(), "before-close");

        // Write to /proc/sys/kernel/domainname via std::fs::write.
        fs::write("/proc/sys/kernel/domainname", "written.dom\n")
            .map_err(|e| format!("write domainname: {e}"))?;
        let (n_after, d_after) = read_uname()?;
        let proc_h = fs::read_to_string("/proc/sys/kernel/hostname")
            .map_err(|e| format!("read hostname after write: {e}"))?;
        let proc_d = fs::read_to_string("/proc/sys/kernel/domainname")
            .map_err(|e| format!("read domainname after write: {e}"))?;
        p.expect_eq(
            "after /proc writes",
            (
                n_after.as_str(),
                d_after.as_str(),
                proc_h.as_str(),
                proc_d.as_str(),
            ),
            (
                "before-close",
                "written.dom",
                "before-close\n",
                "written.dom\n",
            ),
        );

        // Verify shell-style `open` -> `dup2` -> `close(orig)` -> `write(duped)` ->
        // `close(duped)`.
        let fd = unsafe {
            libc::open(
                c"/proc/sys/kernel/hostname".as_ptr(),
                libc::O_WRONLY | libc::O_TRUNC,
            )
        };
        if fd < 0 {
            return Err(format!("open hostname for dup failed: {}", p.last_errno()));
        }
        let duped = unsafe { libc::dup(fd) };
        unsafe { libc::close(fd) };
        if duped < 0 {
            return Err(format!("dup hostname fd failed: {}", p.last_errno()));
        }
        let via_dup = b"via-dup\n";
        let nw = unsafe {
            libc::write(
                duped,
                via_dup.as_ptr() as *const libc::c_void,
                via_dup.len(),
            )
        };
        unsafe { libc::close(duped) };
        if nw != via_dup.len() as isize {
            return Err(format!("write via duped fd failed: {nw}"));
        }
        let (n_dup, _) = read_uname()?;
        p.expect_eq("uname after dup2/close/write", n_dup.as_str(), "via-dup");

        // Forked child writing /proc/sys/kernel/hostname updates shared UTS namespace.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(format!("fork failed: {}", p.last_errno()));
        }
        if pid == 0 {
            let _ = fs::write("/proc/sys/kernel/hostname", "from-child\n");
            unsafe { libc::_exit(0) };
        }
        let mut status = 0i32;
        unsafe { libc::waitpid(pid, &mut status, 0) };

        let (n_parent, _) = read_uname()?;
        let proc_h_parent = fs::read_to_string("/proc/sys/kernel/hostname")
            .map_err(|e| format!("read hostname after child write: {e}"))?;
        p.expect_eq(
            "parent sees child /proc hostname write",
            (n_parent.as_str(), proc_h_parent.as_str()),
            ("from-child", "from-child\n"),
        );
    })?;
    Ok(())
}

/// Seccomp BPF & seccomp-off parity for bypass syscalls (`io_uring_setup`,
/// `landlock_*`, mount/ns syscalls, `open_by_handle_at`), `unshare` namespace
/// blocking + `CLONE_FILES`/`CLONE_FS` detaching, `capget`/`capset`
/// virtualization, and `getrlimit`/`setrlimit`/`prlimit64` fidelity.
#[apply(gauntlet_lib_test)]
fn test_seccomp_bypass_blocks_unshare_caps_and_rlimits(#[case] gauntlet: Gauntlet) -> Result<()> {
    // 1. Virtual root run: checks bypass blocks, unshare, capget/capset, rlimits.
    let root_g = gauntlet.with_uid(0).with_gid(0);
    gauntlet_probe!(&root_g, |p| {
        // A. Bypass syscalls blocked with ENOSYS.
        p.expect_sys_err("io_uring_setup", Errno::ENOSYS, unsafe {
            sys::io_uring_setup(1u32, sys::NULL)
        });
        p.expect_sys_err("landlock_create_ruleset", Errno::ENOSYS, unsafe {
            sys::landlock_create_ruleset(sys::NULL, 0usize, 0u32)
        });

        // B. Mount/namespace/handle-open syscalls blocked with EPERM.
        p.expect_sys_err("pivot_root", Errno::EPERM, unsafe {
            sys::pivot_root(c"/", c"/")
        });
        p.expect_sys_err("setns", Errno::EPERM, unsafe { sys::setns(-1i32, 0i32) });
        p.expect_sys_err("open_tree", Errno::ENOSYS, unsafe {
            sys::open_tree(libc::AT_FDCWD, c"/", 0u32)
        });
        p.expect_sys_err("open_by_handle_at", Errno::EPERM, unsafe {
            sys::open_by_handle_at(libc::AT_FDCWD, sys::NULL, 0i32)
        });

        // C. Blocked namespaces (e.g. CLONE_NEWUSER/CLONE_NEWNET) -> EPERM;
        // virtual CLONE_NEWNS/CLONE_NEWUTS are covered in e2e/mount.rs;
        // unshare(CLONE_FILES|CLONE_FS) succeeds.
        for (name, flag) in [
            ("CLONE_NEWUSER", libc::CLONE_NEWUSER),
            ("CLONE_NEWNET", libc::CLONE_NEWNET),
        ] {
            p.expect_errno(&format!("unshare({name})"), Errno::EPERM, || unsafe {
                libc::unshare(flag) as libc::c_long
            });
        }
        // Worker thread calls unshare(CLONE_FS) + chdir("/tmp"); main thread CWD must stay
        // intact.
        let orig_cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("/"));
        let unshare_res = std::thread::spawn(|| {
            let rc = unsafe { libc::unshare(libc::CLONE_FS | libc::CLONE_FILES) };
            if rc != 0 {
                return Err(format!(
                    "unshare(CLONE_FS|CLONE_FILES) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let _ = std::env::set_current_dir("/tmp");
            Ok(())
        })
        .join()
        .unwrap();
        p.expect_ok("unshare(CLONE_FS|CLONE_FILES)", unshare_res);
        let after_cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("/"));
        p.expect_eq("unshare(CLONE_FS) cwd intact", after_cwd, orig_cwd);

        // D. capget / capset under virtual root (uid 0).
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
        let mut hdr = CapHeader { version: 0, pid: 0 };
        let rc = unsafe { sys::capget(&mut hdr as *mut CapHeader, sys::NULL) };
        p.expect_eq(
            "capget version probe",
            (rc, hdr.version),
            (Ok(0), LINUX_CAP_V3),
        );
        let mut data = [CapData::default(); 2];
        let rc = unsafe { sys::capget(&mut hdr as *mut CapHeader, data.as_mut_ptr()) };
        p.expect_eq(
            "capget root full low-32 caps",
            (rc, data[0].effective, data[0].permitted),
            (Ok(0), u32::MAX, u32::MAX),
        );
        // Drop CAP_CHOWN (bit 0) via capset and verify capget reflects it.
        data[0].effective &= !1u32;
        data[0].permitted &= !1u32;
        if p.expect_sys_ok("capset drop", unsafe {
            sys::capset(&mut hdr as *mut CapHeader, data.as_ptr())
        })
        .is_some()
        {
            let mut reread = [CapData::default(); 2];
            let rc = unsafe { sys::capget(&mut hdr as *mut CapHeader, reread.as_mut_ptr()) };
            p.expect_eq(
                "capget after capset drop",
                (rc, reread[0].effective & 1, reread[0].permitted & 1),
                (Ok(0), 0, 0),
            );
            // Raising dropped bit back into permitted must fail EPERM.
            reread[0].permitted |= 1;
            p.expect_sys_err("capset re-raise dropped bit", Errno::EPERM, unsafe {
                sys::capset(&mut hdr as *mut CapHeader, reread.as_ptr())
            });
        }

        // E. rlimits: seeded from real host (NOFILE != RLIM_INFINITY), validation,
        // worker-thread prlimit64(getpid()).
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) };
        p.check(
            "getrlimit(RLIMIT_NOFILE) real finite limit",
            rc == 0 && rl.rlim_cur != libc::RLIM_INFINITY && rl.rlim_cur != 0,
            format!("rc={rc} cur={} max={}", rl.rlim_cur, rl.rlim_max),
        );
        #[cfg(target_arch = "x86_64")]
        p.expect_sys_err("getrlimit(99)", Errno::EINVAL, unsafe {
            sys::getrlimit(99i32, &mut rl)
        });
        #[cfg(not(target_arch = "x86_64"))]
        p.expect_sys_err("prlimit64(99)", Errno::EINVAL, unsafe {
            sys::prlimit64(0i32, 99i32, sys::NULL, &mut rl)
        });
        let bad_rl = libc::rlimit {
            rlim_cur: 2048,
            rlim_max: 1024,
        };
        p.expect_errno("setrlimit(cur>max)", Errno::EINVAL, || unsafe {
            libc::setrlimit(libc::RLIMIT_NOFILE, &bad_rl) as libc::c_long
        });
        p.expect_sys_err("prlimit64(-5)", Errno::EINVAL, unsafe {
            sys::prlimit64(-5i32, libc::RLIMIT_NOFILE, sys::NULL, &mut rl)
        });
        p.expect_sys_err("prlimit64(nonexistent)", Errno::ESRCH, unsafe {
            sys::prlimit64(1_999_999i32, libc::RLIMIT_NOFILE, sys::NULL, &mut rl)
        });
        let tgid = unsafe { libc::getpid() };
        let worker_ok = std::thread::spawn(move || {
            let mut wrl = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            unsafe { sys::prlimit64(tgid, libc::RLIMIT_NOFILE, sys::NULL, &mut wrl) }
        })
        .join()
        .unwrap();
        p.expect_sys_ok("worker prlimit64(tgid)", worker_ok);
    })?;

    // 2. Unprivileged run: raising hard rlimit max must fail EPERM.
    let unpriv_g = gauntlet.with_uid(1000).with_gid(1000);
    gauntlet_probe!(&unpriv_g, |p| {
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) }, 0);
        let raised = libc::rlimit {
            rlim_cur: rl.rlim_cur,
            rlim_max: rl.rlim_max.saturating_add(1),
        };
        p.expect_errno(
            "unprivileged setrlimit raising max",
            Errno::EPERM,
            || unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) as libc::c_long },
        );
    })?;

    Ok(())
}

/// Virtual ownership (`chown`/`fchown`/`lchown`/`fchownat` + host-to-virtual
/// UID/GID mapping under `--uid`/`--gid`), virtual `S_ISUID`/`S_ISGID` mode
/// bits, and accurate merged-directory `st_nlink` across `stat`/`lstat`/
/// `fstat`/`newfstatat`/`statx`.
#[apply(gauntlet_lib_test)]
fn test_virtual_chown_suid_and_merged_dir_nlink(#[case] gauntlet: Gauntlet) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let gauntlet = gauntlet
        .with_mount(
            MountSpec::overlay("/ovl_s21")
                .lower(
                    FsTree::new()
                        .empty_dir("dir_lo")
                        .empty_dir("dir_lo_rm")
                        .file("base.txt", "hello"),
                )
                .upper_empty(),
        )
        .with_mount(MountSpec::bind("/ovl_s21/dir_mnt").ro())
        .with_mount(MountSpec::bind("/virt_s21/child_a").ro())
        .with_mount(MountSpec::bind("/virt_s21/child_b").ro())
        .with_uid(0)
        .with_gid(0);

    gauntlet_probe!(&gauntlet, |p| {
        // 1. Under --uid 0 --gid 0, host-owned file maps to uid=0, gid=0.
        let base_meta = fs::metadata("/ovl_s21/base.txt").map_err(|e| e.to_string())?;
        p.expect_eq(
            "default virtual root stat",
            (base_meta.uid(), base_meta.gid()),
            (0, 0),
        );

        // 2. chown round-trips through stat, fstat, statx, and survives rename.
        fs::write("/ovl_s21/owned.txt", "data").map_err(|e| e.to_string())?;
        p.expect_eq(
            "chown",
            unsafe { libc::chown(c"/ovl_s21/owned.txt".as_ptr(), 1234, 5678) },
            0,
        );
        let m = fs::metadata("/ovl_s21/owned.txt").map_err(|e| e.to_string())?;
        p.expect_eq("stat after chown", (m.uid(), m.gid()), (1234, 5678));
        fs::rename("/ovl_s21/owned.txt", "/ovl_s21/owned_moved.txt").map_err(|e| e.to_string())?;
        let m2 = fs::metadata("/ovl_s21/owned_moved.txt").map_err(|e| e.to_string())?;
        p.expect_eq("stat after rename", (m2.uid(), m2.gid()), (1234, 5678));

        // 3. fchown updates fstat and statx.
        let f = fs::File::open("/ovl_s21/owned_moved.txt").map_err(|e| e.to_string())?;
        use std::os::fd::AsRawFd;
        p.expect_eq(
            "fchown",
            unsafe { libc::fchown(f.as_raw_fd(), 2345, 6789) },
            0,
        );
        let fm = f.metadata().map_err(|e| e.to_string())?;
        p.expect_eq("fstat after fchown", (fm.uid(), fm.gid()), (2345, 6789));
        let mut stx: mirage::registry::ffi::statx = Default::default();
        let rc = unsafe {
            sys::statx(
                libc::AT_FDCWD,
                c"/ovl_s21/owned_moved.txt",
                0i32,
                0x07FFu32,
                &mut stx,
            )
        };
        p.expect_eq(
            "statx after fchown",
            (rc, stx.stx_uid, stx.stx_gid),
            (Ok(0), 2345, 6789),
        );

        // 4. S_ISUID / S_ISGID preserved via chmod.
        fs::write("/ovl_s21/suid_bin", "x").map_err(|e| e.to_string())?;
        fs::set_permissions("/ovl_s21/suid_bin", fs::Permissions::from_mode(0o6755))
            .map_err(|e| e.to_string())?;
        let sm = fs::metadata("/ovl_s21/suid_bin").map_err(|e| e.to_string())?;
        p.expect_eq("stat after chmod(0o6755)", sm.mode() & 0o6000, 0o6000);

        // 5. Merged overlay dir st_nlink: lower(dir_lo, dir_lo_rm) + upper(dir_up) + mount(dir_mnt)
        //    - rmdir(dir_lo_rm) = 2 + 3 = 5!
        fs::create_dir("/ovl_s21/dir_up").map_err(|e| e.to_string())?;
        fs::remove_dir("/ovl_s21/dir_lo_rm").map_err(|e| e.to_string())?;
        let ovl_meta = fs::metadata("/ovl_s21").map_err(|e| e.to_string())?;
        p.expect_eq("merged overlay dir st_nlink", ovl_meta.nlink(), 5);
        let mut stx_dir: mirage::registry::ffi::statx = Default::default();
        let rc = unsafe { sys::statx(libc::AT_FDCWD, c"/ovl_s21", 0i32, 0x07FFu32, &mut stx_dir) };
        p.expect_eq(
            "merged overlay dir statx stx_nlink",
            (rc, stx_dir.stx_nlink),
            (Ok(0), 5),
        );

        // 6. Virtual ancestor /virt_s21 with 2 child mounts has st_nlink == 4 (2 + 2).
        let virt_meta = fs::metadata("/virt_s21").map_err(|e| e.to_string())?;
        p.expect_eq("virtual ancestor /virt_s21 st_nlink", virt_meta.nlink(), 4);

        // 7. Single-layer lower-only dir reflects mkdir/rmdir immediately (fast-path).
        let lo_before = fs::metadata("/ovl_s21/dir_lo").map_err(|e| e.to_string())?;
        p.expect_eq("dir_lo initial st_nlink", lo_before.nlink(), 2);
        fs::create_dir("/ovl_s21/dir_lo/nested").map_err(|e| e.to_string())?;
        let lo_after_mk = fs::metadata("/ovl_s21/dir_lo").map_err(|e| e.to_string())?;
        p.expect_eq("dir_lo after mkdir st_nlink", lo_after_mk.nlink(), 3);
        fs::remove_dir("/ovl_s21/dir_lo/nested").map_err(|e| e.to_string())?;
        let lo_after_rm = fs::metadata("/ovl_s21/dir_lo").map_err(|e| e.to_string())?;
        p.expect_eq("dir_lo after rmdir st_nlink", lo_after_rm.nlink(), 2);
    })?;
    Ok(())
}

/// Verifies virtualized capability `prctl(2)` operations (`PR_CAPBSET_READ`,
/// `PR_CAPBSET_DROP`, `PR_GET_KEEPCAPS`, `PR_SET_KEEPCAPS`,
/// `PR_GET_SECUREBITS`, `PR_SET_SECUREBITS`, `PR_CAP_AMBIENT`), their
/// interaction with `capset`, `setresuid`, and `execve`.
#[apply(gauntlet_lib_test)]
fn test_prctl_capabilities_bounding_ambient_securebits_and_exec(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    const PR_GET_KEEPCAPS: i32 = 7;
    const PR_SET_KEEPCAPS: i32 = 8;
    const PR_CAPBSET_READ: i32 = 23;
    const PR_CAPBSET_DROP: i32 = 24;
    const PR_GET_SECUREBITS: i32 = 27;
    const PR_SET_SECUREBITS: i32 = 28;
    const PR_CAP_AMBIENT: i32 = 47;
    const PR_CAP_AMBIENT_IS_SET: usize = 1;
    const PR_CAP_AMBIENT_RAISE: usize = 2;
    const PR_CAP_AMBIENT_LOWER: usize = 3;
    const PR_CAP_AMBIENT_CLEAR_ALL: usize = 4;

    const SECBIT_KEEP_CAPS: u32 = 1 << 4;
    const SECBIT_KEEP_CAPS_LOCKED: u32 = 1 << 5;

    const CAP_CHOWN: usize = 0;
    const CAP_SETPCAP: usize = 8;
    const CAP_NET_BIND_SERVICE: usize = 10;
    const CAP_SYS_ADMIN: usize = 21;
    const LINUX_CAP_V3: u32 = 0x2008_0522;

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

    let root_vfs = gauntlet.with_uid(0).with_gid(0);
    gauntlet_probe!(&root_vfs, |p| {
        let prctl_res = |opt: i32, a2: usize, a3: usize, a4: usize, a5: usize| {
            let rc = unsafe { libc::prctl(opt, a2, a3, a4, a5) };
            if rc < 0 { Err(Errno::last()) } else { Ok(rc) }
        };

        // 1. PR_CAPBSET_READ / PR_CAPBSET_DROP.
        p.expect_eq(
            "PR_CAPBSET_READ(CAP_SYS_ADMIN) initially 1",
            prctl_res(PR_CAPBSET_READ, CAP_SYS_ADMIN, 0, 0, 0),
            Ok(1),
        );
        p.expect_eq(
            "PR_CAPBSET_READ(99) == EINVAL",
            prctl_res(PR_CAPBSET_READ, 99, 0, 0, 0),
            Err(Errno::EINVAL),
        );
        p.expect_eq(
            "PR_CAPBSET_DROP(CAP_SYS_ADMIN)",
            prctl_res(PR_CAPBSET_DROP, CAP_SYS_ADMIN, 0, 0, 0),
            Ok(0),
        );
        p.expect_eq(
            "PR_CAPBSET_READ(CAP_SYS_ADMIN) after drop",
            prctl_res(PR_CAPBSET_READ, CAP_SYS_ADMIN, 0, 0, 0),
            Ok(0),
        );
        p.expect_eq(
            "PR_CAPBSET_READ(CAP_CHOWN) still 1",
            prctl_res(PR_CAPBSET_READ, CAP_CHOWN, 0, 0, 0),
            Ok(1),
        );

        // 2. PR_GET_KEEPCAPS / PR_SET_KEEPCAPS / PR_GET_SECUREBITS / PR_SET_SECUREBITS.
        p.expect_eq(
            "PR_GET_KEEPCAPS initially 0",
            prctl_res(PR_GET_KEEPCAPS, 0, 0, 0, 0),
            Ok(0),
        );
        p.expect_eq(
            "PR_SET_KEEPCAPS(2) == EINVAL",
            prctl_res(PR_SET_KEEPCAPS, 2, 0, 0, 0),
            Err(Errno::EINVAL),
        );
        p.expect_eq(
            "PR_SET_KEEPCAPS(1)",
            prctl_res(PR_SET_KEEPCAPS, 1, 0, 0, 0),
            Ok(0),
        );
        p.expect_eq(
            "PR_GET_KEEPCAPS after set",
            prctl_res(PR_GET_KEEPCAPS, 0, 0, 0, 0),
            Ok(1),
        );
        p.expect_eq(
            "PR_GET_SECUREBITS includes SECBIT_KEEP_CAPS",
            prctl_res(PR_GET_SECUREBITS, 0, 0, 0, 0),
            Ok(SECBIT_KEEP_CAPS as i32),
        );
        p.expect_eq(
            "PR_SET_SECUREBITS unknown bit == EPERM",
            prctl_res(PR_SET_SECUREBITS, 0x100, 0, 0, 0),
            Err(Errno::EPERM),
        );

        // 3. PR_CAP_AMBIENT lifecycle + capset clearing inheritable.
        p.expect_eq(
            "PR_CAP_AMBIENT IS_SET initially 0",
            prctl_res(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_IS_SET,
                CAP_NET_BIND_SERVICE,
                0,
                0,
            ),
            Ok(0),
        );
        p.expect_eq(
            "PR_CAP_AMBIENT RAISE without inheritable == EPERM",
            prctl_res(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_RAISE,
                CAP_NET_BIND_SERVICE,
                0,
                0,
            ),
            Err(Errno::EPERM),
        );
        p.expect_eq(
            "PR_CAP_AMBIENT non-zero arg4 == EINVAL",
            prctl_res(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_IS_SET,
                CAP_NET_BIND_SERVICE,
                1,
                0,
            ),
            Err(Errno::EINVAL),
        );

        let mut hdr = CapHeader {
            version: LINUX_CAP_V3,
            pid: 0,
        };
        let mut data = [CapData::default(); 2];
        p.expect_sys_ok("capget before ambient", unsafe {
            sys::capget(&mut hdr as *mut CapHeader, data.as_mut_ptr())
        });
        data[0].inheritable |= 1u32 << CAP_NET_BIND_SERVICE;
        p.expect_sys_ok("capset set inheritable", unsafe {
            sys::capset(&mut hdr as *mut CapHeader, data.as_ptr())
        });
        p.expect_eq(
            "PR_CAP_AMBIENT RAISE with inheritable",
            prctl_res(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_RAISE,
                CAP_NET_BIND_SERVICE,
                0,
                0,
            ),
            Ok(0),
        );
        p.expect_eq(
            "PR_CAP_AMBIENT IS_SET after raise",
            prctl_res(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_IS_SET,
                CAP_NET_BIND_SERVICE,
                0,
                0,
            ),
            Ok(1),
        );

        // Clearing inheritable via capset must auto-clear ambient.
        data[0].inheritable &= !(1u32 << CAP_NET_BIND_SERVICE);
        p.expect_sys_ok("capset clear inheritable", unsafe {
            sys::capset(&mut hdr as *mut CapHeader, data.as_ptr())
        });
        p.expect_eq(
            "PR_CAP_AMBIENT IS_SET after clearing inheritable",
            prctl_res(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_IS_SET,
                CAP_NET_BIND_SERVICE,
                0,
                0,
            ),
            Ok(0),
        );

        // Re-raise, LOWER, re-raise, CLEAR_ALL.
        data[0].inheritable |= 1u32 << CAP_NET_BIND_SERVICE;
        p.expect_sys_ok("capset restore inheritable", unsafe {
            sys::capset(&mut hdr as *mut CapHeader, data.as_ptr())
        });
        p.expect_eq(
            "PR_CAP_AMBIENT RAISE again",
            prctl_res(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_RAISE,
                CAP_NET_BIND_SERVICE,
                0,
                0,
            ),
            Ok(0),
        );
        p.expect_eq(
            "PR_CAP_AMBIENT LOWER",
            prctl_res(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_LOWER,
                CAP_NET_BIND_SERVICE,
                0,
                0,
            ),
            Ok(0),
        );
        p.expect_eq(
            "PR_CAP_AMBIENT IS_SET after lower",
            prctl_res(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_IS_SET,
                CAP_NET_BIND_SERVICE,
                0,
                0,
            ),
            Ok(0),
        );
        p.expect_eq(
            "PR_CAP_AMBIENT RAISE for clear_all",
            prctl_res(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_RAISE,
                CAP_NET_BIND_SERVICE,
                0,
                0,
            ),
            Ok(0),
        );
        p.expect_eq(
            "PR_CAP_AMBIENT CLEAR_ALL",
            prctl_res(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0),
            Ok(0),
        );
        p.expect_eq(
            "PR_CAP_AMBIENT IS_SET after clear_all",
            prctl_res(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_IS_SET,
                CAP_NET_BIND_SERVICE,
                0,
                0,
            ),
            Ok(0),
        );

        // 4. Lock SECBIT_KEEP_CAPS and verify unlock/toggle fail with EPERM.
        let locked = (SECBIT_KEEP_CAPS | SECBIT_KEEP_CAPS_LOCKED) as usize;
        p.expect_eq(
            "PR_SET_SECUREBITS lock KEEP_CAPS",
            prctl_res(PR_SET_SECUREBITS, locked, 0, 0, 0),
            Ok(0),
        );
        p.expect_eq(
            "PR_SET_KEEPCAPS(0) while locked == EPERM",
            prctl_res(PR_SET_KEEPCAPS, 0, 0, 0, 0),
            Err(Errno::EPERM),
        );
        p.expect_eq(
            "PR_SET_SECUREBITS unlock == EPERM",
            prctl_res(PR_SET_SECUREBITS, SECBIT_KEEP_CAPS as usize, 0, 0, 0),
            Err(Errno::EPERM),
        );

        // 5. SECBIT_KEEP_CAPS preserves permitted across setresuid(1000,1000,1000)
        //    while clearing effective.
        p.expect_eq(
            "setresuid(1000,1000,1000) with KEEP_CAPS",
            unsafe { libc::setresuid(1000, 1000, 1000) },
            0,
        );
        let mut after_uid = [CapData::default(); 2];
        p.expect_sys_ok("capget after setresuid", unsafe {
            sys::capget(&mut hdr as *mut CapHeader, after_uid.as_mut_ptr())
        });
        p.expect_eq(
            "KEEP_CAPS preserves permitted and clears effective",
            (after_uid[0].effective, after_uid[0].permitted),
            (0, u32::MAX),
        );
    })?;

    // 6. Dropping CAP_SETPCAP blocks PR_CAPBSET_DROP; dropping bounding bit
    //    persists across execve (checked via /proc/self/status in --init mode).
    let root_init = gauntlet
        .with_init(true)
        .with_mount(MountSpec::proc("/proc"))
        .with_uid(0)
        .with_gid(0);
    gauntlet_probe!(&root_init, |p| {
        let prctl_res = |opt: i32, a2: usize, a3: usize, a4: usize, a5: usize| {
            let rc = unsafe { libc::prctl(opt, a2, a3, a4, a5) };
            if rc < 0 { Err(Errno::last()) } else { Ok(rc) }
        };
        p.expect_eq(
            "PR_CAPBSET_DROP(CAP_SYS_ADMIN) before exec",
            prctl_res(PR_CAPBSET_DROP, CAP_SYS_ADMIN, 0, 0, 0),
            Ok(0),
        );
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", "grep -E '^(CapEff|CapPrm|CapBnd):' /proc/self/status"])
            .output()
            .map_err(|e| format!("spawn sh: {e}"))?;
        let text = String::from_utf8_lossy(&out.stdout);
        let expected_low_cap = format!("{:016x}", ((1u64 << 41) - 1) & !(1u64 << CAP_SYS_ADMIN));
        for key in ["CapEff", "CapPrm", "CapBnd"] {
            let val = text
                .lines()
                .find_map(|l| l.strip_prefix(&format!("{key}:\t")))
                .unwrap_or("");
            p.expect_eq(
                &format!("after exec /proc/self/status {key}"),
                val,
                expected_low_cap.as_str(),
            );
        }

        // Dropping CAP_SETPCAP makes subsequent PR_CAPBSET_DROP return EPERM.
        let mut hdr = CapHeader {
            version: LINUX_CAP_V3,
            pid: 0,
        };
        let mut data = [CapData::default(); 2];
        p.expect_sys_ok("capget before dropping CAP_SETPCAP", unsafe {
            sys::capget(&mut hdr as *mut CapHeader, data.as_mut_ptr())
        });
        data[0].effective &= !(1u32 << CAP_SETPCAP);
        p.expect_sys_ok("capset drop CAP_SETPCAP from effective", unsafe {
            sys::capset(&mut hdr as *mut CapHeader, data.as_ptr())
        });
        p.expect_eq(
            "PR_CAPBSET_DROP without CAP_SETPCAP == EPERM",
            prctl_res(PR_CAPBSET_DROP, CAP_CHOWN, 0, 0, 0),
            Err(Errno::EPERM),
        );
    })?;

    Ok(())
}

/// Verifies `--root` / `--no-root` and that `--rootfs` defaults to virtual root
/// (`uid=0, gid=0, groups=0`) with `--no-root` and explicit `--uid`/`--gid`
/// overrides working identically in both CLI and library backends.
#[rstest]
#[case::binary(true)]
#[case::library(false)]
fn test_root_flag_and_rootfs_root_default_with_no_root_override(
    #[case] use_binary: bool,
) -> Result<()> {
    let base = if use_binary {
        Gauntlet::bare(&GAUNTLET_ENV).via_binary()
    } else {
        Gauntlet::bare(&GAUNTLET_ENV).via_library()
    };
    let host_uid = nix::unistd::getuid().as_raw();
    let host_gid = nix::unistd::getgid().as_raw();
    let expected_host = format!("{host_uid}:{host_gid}");

    let alpine_parent = base.tmp.create_dir("alpine_parent");
    let alpine_tmp = gauntlet::alpine::AlpineTar::new(GAUNTLET_ENV.alpine.tar_path())
        .install_in_tmp_dir_in(&alpine_parent)?;
    let alpine_path = alpine_tmp.path().to_path_buf();

    // Standalone bind mount (non---rootfs) keeps host identity by default,
    // and supports --root with single-field --uid/--gid overrides.
    let plain_alpine = base
        .with_mount(MountSpec::bind("/").host(&alpine_path))
        .with_workdir("/")
        .with_env("PATH", "/usr/bin:/bin");
    plain_alpine
        .run_sh("printf '%s:%s' \"$(id -u)\" \"$(id -g)\"")
        .ok()
        .stdout(|o| o.trim_eq(&expected_host));
    plain_alpine
        .with_root(true)
        .run_sh("printf '%s:%s:%s' \"$(id -u)\" \"$(id -g)\" \"$(id -G)\"")
        .ok()
        .stdout(|o| o.trim_eq("0:0:0"));
    plain_alpine
        .with_root(true)
        .with_gid(1234)
        .run_sh("printf '%s:%s:%s' \"$(id -u)\" \"$(id -g)\" \"$(id -G)\"")
        .ok()
        .stdout(|o| o.trim_eq("0:1234:1234"));
    plain_alpine
        .with_root(true)
        .with_uid(1234)
        .run_sh("printf '%s:%s:%s' \"$(id -u)\" \"$(id -g)\" \"$(id -G)\"")
        .ok()
        .stdout(|o| o.trim_eq("1234:0:0"));

    // --rootfs defaults to --root (0:0:0), overridable by --no-root or --uid/--gid.
    let rootfs = base.with_rootfs(&alpine_path);

    rootfs
        .run_sh("printf '%s:%s:%s' \"$(id -u)\" \"$(id -g)\" \"$(id -G)\"")
        .ok()
        .stdout(|o| o.trim_eq("0:0:0"));

    rootfs
        .with_root(false)
        .run_sh("printf '%s:%s' \"$(id -u)\" \"$(id -g)\"")
        .ok()
        .stdout(|o| o.trim_eq(&expected_host));

    rootfs
        .with_uid(2345)
        .run_sh("printf '%s:%s' \"$(id -u)\" \"$(id -g)\"")
        .ok()
        .stdout(|o| o.trim_eq("2345:0"));

    if use_binary {
        let out = std::process::Command::new(&GAUNTLET_ENV.mirage_cmd_path)
            .args(["--root", "--no-root", "--", "/bin/true"])
            .output()?;
        assert!(
            !out.status.success(),
            "expected --root --no-root conflict to fail"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--root") && stderr.contains("--no-root"),
            "expected conflict message mentioning --root and --no-root, got:\n{stderr}"
        );
    }

    Ok(())
}
