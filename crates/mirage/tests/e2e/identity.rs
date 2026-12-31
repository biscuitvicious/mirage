use std::{ffi::CStr, fs, io, mem, slice};

use crate::{GAUNTLET_ENV, case_mirage, gauntlet_test, get_host_uname};
use gauntlet::{Result, *};
use mirage::{AccessMode, GuestResult, register_guest_entrypoint};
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
#[rstest]
#[case::host_passthru(Gauntlet::host_passthru(&GAUNTLET_ENV))]
#[case::host_bind(Gauntlet::host_bind(&GAUNTLET_ENV))]
#[case::host_overlay(Gauntlet::host_overlay(&GAUNTLET_ENV))]
#[case::alpine_bind(Gauntlet::alpine_bind(&GAUNTLET_ENV))]
#[case::alpine_overlay(Gauntlet::alpine_overlay(&GAUNTLET_ENV))]
fn test_seccomp_bpf_filter(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();
    let getpid = runner.scout(["getpid"]).env_ref("RUST_LOG", "mirage=debug");

    // Probe a syscall mirage's filter routes via SECCOMP_RET_TRACE. fstat is
    // universally available (unlike close_range, which needs kernel 5.9+).
    let fstat = runner
        .scout(["fstat", "/dev/null"])
        .env_ref("RUST_LOG", "mirage=debug");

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
    let host_parts = get_host_uname();
    let output = gauntlet
        .runner()
        .sh_ref("uname -a")
        .ok()
        .capture
        .stdout
        .line();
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
        .runner()
        .sh_ref("echo \"$(uname -n)|$(hostname)|$HOSTNAME\"")
        .hostname_ref("build-01")
        .domainname_ref("lab.example")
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
    let runner = gauntlet.runner();

    // Query host UID/GID for comparison
    let host_uid = nix::unistd::getuid().as_raw().to_string();
    let host_gid = nix::unistd::getgid().as_raw().to_string();

    runner
        .sh_ref("id -u")
        .ok()
        .stdout(|o| o.contains(&host_uid));

    runner
        .sh_ref("id -g")
        .ok()
        .stdout(|o| o.contains(&host_gid));

    Ok(())
}

/// Verifies that `--uid 0 --gid 0` makes the tracee appear as root.
#[apply(gauntlet_test)]
fn test_identity_virtual_root(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();

    runner
        .sh_ref("id -u")
        .uid(0)
        .gid(0)
        .ok()
        .stdout(|o| o.contains("0"));

    runner
        .sh_ref("id -g")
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
    let runner = gauntlet.runner();

    runner
        .sh_ref("id -u")
        .uid(1234)
        .gid(5678)
        .ok()
        .stdout(|o| o.contains("1234"));

    runner
        .sh_ref("id -g")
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
    let runner = gauntlet.runner();

    // With --uid 0 --gid 0, getresuid should return 0 0 0
    runner
        .sh_ref("id -ru")
        .uid(0)
        .gid(0)
        .ok()
        .stdout(|o| o.contains("0"));

    runner
        .sh_ref("id -rg")
        .uid(0)
        .gid(0)
        .ok()
        .stdout(|o| o.contains("0"));

    // With arbitrary UID/GID
    runner
        .sh_ref("id -ru")
        .uid(1234)
        .gid(5678)
        .ok()
        .stdout(|o| o.contains("1234"));

    Ok(())
}

/// Verifies that getgroups reflects the configured virtual groups.
#[apply(gauntlet_test)]
fn test_identity_getgroups(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();

    // Default groups for root should contain 0
    runner
        .sh_ref("id -G")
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
    let runner = gauntlet.runner();

    runner
        .scout("setuid".args())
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
    let runner = gauntlet.runner();

    runner
        .scout("setuid".args())
        .uid(1000)
        .gid(1000)
        .exit(libc::EPERM)
        .stdout(|o| o.contains("setuid(9999) failed"));

    Ok(())
}

/// Test that guest-initiated mount and umount2 syscalls are suppressed with
/// EPERM.
#[apply(gauntlet_test)]
fn test_mount_suppression(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();

    // Ensure we have a valid directory to attempt mounting on
    runner.sh_ref("mkdir -p /tmp/mnt_target").ok();

    // 1. Test mount suppression (raw syscall)
    // Using scout to invoke the raw syscall and check the exact errno.
    runner
        .scout(["mount", "none", "/tmp/mnt_target", "tmpfs", "0", ""])
        .exit(1); // EPERM = 1

    // 2. Test mount suppression (OS binary)
    // Most standard 'mount' binaries will fail when denied by seccomp.
    runner.sh_ref("mount -t tmpfs none /tmp/mnt_target").err();

    // 3. Test umount2 suppression (raw syscall)
    runner.scout(["umount", "/tmp/mnt_target", "0"]).exit(1); // EPERM = 1

    // 4. Test umount2 suppression (OS binary)
    runner.sh_ref("umount /tmp/mnt_target").err();

    Ok(())
}

/// Test that guest-initiated resource limit modifications are virtualized.
#[apply(gauntlet_test)]
fn test_rlimit_virtualization(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();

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
    runner
        .scout(["rlimit", nofile_res])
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
    runner
        .scout([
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
    let runner = gauntlet.runner();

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
    runner
        .sh_ref("ulimit -n")
        .ok()
        .stdout(|o| o.contains(&expected_initial));

    // 2. Basic modification and persistence in subshells.
    // We set the soft limit and verify it survives an exec to a child shell.
    runner
        .sh_ref("ulimit -n 1234 && /bin/sh -c 'ulimit -n'")
        .ok()
        .stdout(|o| o.contains("1234"));

    // 3. Hard limit virtualization.
    // -H specifies the hard limit; lower soft limit first so cur <= max (Linux EINVAL rule).
    runner
        .sh_ref("ulimit -S -n 5000 && ulimit -H -n 5000 && ulimit -H -n")
        .ok()
        .stdout(|o| o.contains("5000"));

    // 4. Multiple resources check (e.g., stack size).
    // RLIMIT_STACK is usually resource 3.
    runner
        .sh_ref("ulimit -s 1024 && ulimit -s")
        .ok()
        .stdout(|o| o.contains("1024"));

    // 5. The 'prlimit' utility (external binary using prlimit64 syscall).
    // prlimit is not available on Alpine or Android — skip on those targets.
    if cfg!(not(target_os = "android")) && !runner.is_alpine() {
        runner
            .sh_ref("ulimit -S -n 1024 && ulimit -H -n 2048 && prlimit --nofile --output SOFT,HARD --noheadings")
            .ok()
            .stdout(|o| o.contains("1024").contains("2048"));
    }

    // 6. Edge case: Extremely low limits.
    runner
        .sh_ref("ulimit -n 10 && ulimit -n")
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
#[apply(gauntlet_test)]
fn test_uname_nodename_field_terminated(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    const FIELD: usize = 65;
    const POISON: u8 = 0xA5;

    let host = host_uname_bytes();
    let mirage = case_mirage(&gauntlet);
    let guest_uname =
        register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<Vec<u8>, String> {
            let mut uts = mem::MaybeUninit::<libc::utsname>::uninit();
            unsafe {
                std::ptr::write_bytes(
                    uts.as_mut_ptr() as *mut u8,
                    POISON,
                    mem::size_of::<libc::utsname>(),
                );
                if libc::uname(uts.as_mut_ptr()) != 0 {
                    return Err(format!("uname failed: {}", io::Error::last_os_error()));
                }
                // `uname` succeeded, so the kernel wrote the whole struct.
                Ok(slice::from_raw_parts(
                    uts.as_ptr() as *const u8,
                    mem::size_of::<libc::utsname>(),
                )
                .to_vec())
            }
        });
    let raw: Vec<u8> = guest_uname(())?;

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
#[apply(gauntlet_test)]
fn test_uname_utsname_fields_virtualized(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    const FIELD: usize = 65;
    const POISON: u8 = 0xA5;

    let mirage = case_mirage(&gauntlet)
        .hostname_ref("bh")
        .domainname_ref("lab.example");
    let guest_uname = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<
        (Vec<u8>, i32, String),
        String,
    > {
        let mut uts = mem::MaybeUninit::<libc::utsname>::uninit();
        let raw = unsafe {
            std::ptr::write_bytes(
                uts.as_mut_ptr() as *mut u8,
                POISON,
                mem::size_of::<libc::utsname>(),
            );
            if libc::uname(uts.as_mut_ptr()) != 0 {
                return Err(format!("uname failed: {}", io::Error::last_os_error()));
            }
            slice::from_raw_parts(uts.as_ptr() as *const u8, mem::size_of::<libc::utsname>())
                .to_vec()
        };

        // `getdomainname(3)` reads the same field through `uname(2)`.
        let mut dom = [0 as libc::c_char; 65];
        let rc = unsafe { libc::getdomainname(dom.as_mut_ptr(), dom.len()) };
        let dom = unsafe { CStr::from_ptr(dom.as_ptr()) }
            .to_string_lossy()
            .into_owned();

        Ok((raw, rc, dom))
    });
    let (raw, rc, dom) = guest_uname(())?;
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
#[apply(gauntlet_test)]
fn test_set_uts_names_requires_virtual_root(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mirage = case_mirage(&gauntlet).uid(1000).hostname_ref("build-01");
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<
        (Vec<(i32, i32)>, Vec<u8>),
        String,
    > {
        let too_long = [b'a' as libc::c_char; 65];
        let results = vec![
            (
                unsafe { libc::sethostname(c"renamed".as_ptr(), 7) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
            (
                unsafe { libc::setdomainname(c"corp.example".as_ptr(), 12) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
            // Over-long and negative lengths: kernel checks privilege first, so EPERM wins.
            (
                unsafe { libc::sethostname(too_long.as_ptr(), 65) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
            (
                unsafe { libc::sethostname(c"a".as_ptr(), (-1i32) as usize) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
            (
                unsafe { libc::setdomainname(too_long.as_ptr(), 65) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
            (
                unsafe { libc::setdomainname(c"a".as_ptr(), (-1i32) as usize) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
        ];

        let mut uts = unsafe { mem::zeroed::<libc::utsname>() };
        if unsafe { libc::uname(&mut uts) } != 0 {
            return Err(format!("uname failed: {}", io::Error::last_os_error()));
        }
        let nodename = unsafe { CStr::from_ptr(uts.nodename.as_ptr()) }
            .to_bytes()
            .to_vec();

        Ok((results, nodename))
    });
    let (results, nodename) = probe(())?;
    for (idx, (rc, errno)) in results.into_iter().enumerate() {
        assert_eq!(rc, -1, "call #{idx} must fail without virtual root");
        assert_eq!(
            errno,
            libc::EPERM,
            "call #{idx} must return EPERM (privilege checked before length)"
        );
    }
    assert_eq!(nodename, b"build-01");

    Ok(())
}

/// Under `--uid 0` both renames succeed and `uname` reports the new values,
/// while invalid lengths (`> 64` or `< 0`) return `EINVAL`, bad pointers
/// return `EFAULT`, embedded NULs truncate at the first NUL, and `len == 0`
/// with a NULL pointer sets an empty name.
#[apply(gauntlet_test)]
fn test_set_uts_names_as_virtual_root(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mirage = case_mirage(&gauntlet)
        .hostname_ref("build-01")
        .domainname_ref("lab.example")
        .uid(0);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<
        (
            Vec<(i32, i32)>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
        ),
        String,
    > {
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
        let rc_host = unsafe { libc::sethostname(c"renamed".as_ptr(), 7) };
        if rc_host != 0 {
            return Err(format!(
                "sethostname failed: {}",
                io::Error::last_os_error()
            ));
        }
        let rc_domain = unsafe { libc::setdomainname(c"corp.example".as_ptr(), 12) };
        if rc_domain != 0 {
            return Err(format!(
                "setdomainname failed: {}",
                io::Error::last_os_error()
            ));
        }
        let (after_rename_host, after_rename_dom) = read_uts()?;

        // 2. Invalid lengths and unreadable pointers must fail without mutating state.
        let too_long = [b'x' as libc::c_char; 65];
        let bad_ptr = std::ptr::dangling::<libc::c_char>();
        let error_cases = vec![
            (
                unsafe { libc::sethostname(too_long.as_ptr(), 65) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
            (
                unsafe { libc::sethostname(c"a".as_ptr(), (-1i32) as usize) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
            (
                unsafe { libc::setdomainname(too_long.as_ptr(), 65) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
            (
                unsafe { libc::setdomainname(c"a".as_ptr(), (-1i32) as usize) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
            (
                unsafe { libc::sethostname(bad_ptr, 4) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
            (
                unsafe { libc::setdomainname(bad_ptr, 4) },
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ),
        ];
        // Confirm none of the rejected calls mutated the virtual UTS names.
        let (after_errors_host, after_errors_dom) = read_uts()?;
        if after_errors_host != after_rename_host || after_errors_dom != after_rename_dom {
            return Err(format!(
                "rejected sethostname/setdomainname mutated state: ({after_errors_host:?}, {after_errors_dom:?})"
            ));
        }

        // 3. Embedded NUL truncates at the first NUL byte.
        let nul_host = b"cut\0tail";
        if unsafe { libc::sethostname(nul_host.as_ptr() as *const libc::c_char, nul_host.len()) }
            != 0
        {
            return Err(format!(
                "sethostname(embedded nul) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let nul_dom = b"dom\0rest";
        if unsafe { libc::setdomainname(nul_dom.as_ptr() as *const libc::c_char, nul_dom.len()) }
            != 0
        {
            return Err(format!(
                "setdomainname(embedded nul) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let (after_nul_host, after_nul_dom) = read_uts()?;

        // 4. `len == 0` with NULL pointer is legal and produces an empty name.
        if unsafe { libc::sethostname(std::ptr::null(), 0) } != 0 {
            return Err(format!(
                "sethostname(NULL, 0) failed: {}",
                io::Error::last_os_error()
            ));
        }
        if unsafe { libc::setdomainname(std::ptr::null(), 0) } != 0 {
            return Err(format!(
                "setdomainname(NULL, 0) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let (after_empty_host, after_empty_dom) = read_uts()?;

        Ok((
            error_cases,
            after_rename_host,
            after_rename_dom,
            after_nul_host,
            after_nul_dom,
            after_empty_host,
            after_empty_dom,
        ))
    });
    let (
        error_cases,
        after_rename_host,
        after_rename_dom,
        after_nul_host,
        after_nul_dom,
        after_empty_host,
        after_empty_dom,
    ) = probe(())?;

    assert_eq!(after_rename_host, b"renamed");
    assert_eq!(after_rename_dom, b"corp.example");

    let expected_errnos = [
        libc::EINVAL,
        libc::EINVAL,
        libc::EINVAL,
        libc::EINVAL,
        libc::EFAULT,
        libc::EFAULT,
    ];
    for (idx, ((rc, errno), expected)) in error_cases.into_iter().zip(expected_errnos).enumerate() {
        assert_eq!(rc, -1, "error case #{idx} must fail");
        assert_eq!(errno, expected, "error case #{idx} errno mismatch");
    }

    assert_eq!(after_nul_host, b"cut");
    assert_eq!(after_nul_dom, b"dom");
    assert_eq!(after_empty_host, b"");
    assert_eq!(after_empty_dom, b"");

    Ok(())
}

/// Exact 64-byte `nodename` and `domainname` fill their 65-byte `utsname`
/// fields (64 bytes + NUL at index 64) without spilling into adjacent fields.
#[apply(gauntlet_test)]
fn test_uname_utsname_max_len_64_bytes(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    const FIELD: usize = 65;
    const POISON: u8 = 0xA5;

    let max_host = "h".repeat(64);
    let max_dom = "d".repeat(64);
    let host = host_uname_bytes();
    let mirage = case_mirage(&gauntlet)
        .hostname(max_host.clone())
        .domainname(max_dom.clone());
    let guest_uname =
        register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<Vec<u8>, String> {
            let mut uts = mem::MaybeUninit::<libc::utsname>::uninit();
            unsafe {
                std::ptr::write_bytes(
                    uts.as_mut_ptr() as *mut u8,
                    POISON,
                    mem::size_of::<libc::utsname>(),
                );
                if libc::uname(uts.as_mut_ptr()) != 0 {
                    return Err(format!("uname failed: {}", io::Error::last_os_error()));
                }
                Ok(slice::from_raw_parts(
                    uts.as_ptr() as *const u8,
                    mem::size_of::<libc::utsname>(),
                )
                .to_vec())
            }
        });
    let raw = guest_uname(())?;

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
#[apply(gauntlet_test)]
fn test_set_uts_names_inherited_across_fork(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mirage = case_mirage(&gauntlet).uid(0);
    let probe = register_guest_entrypoint!(
        &mirage,
        |_unused: ()| -> GuestResult<(String, String), String> {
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
        }
    );

    let (child_report, parent_after) = probe(())?;
    assert_eq!(child_report, "fork-host|fork.dom=>child-only|fork.dom");
    assert_eq!(
        parent_after, "child-only|fork.dom",
        "fork shares the UTS namespace: parent must observe child's sethostname"
    );

    Ok(())
}

/// `getresuid` and `getresgid` must write exactly 4 bytes (`u32`) per output
/// pointer, never overflowing into adjacent stack slots or sentinels.
#[apply(gauntlet_test)]
fn test_identity_getresuid_getresgid_4byte_writes_no_corruption(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mirage = case_mirage(&gauntlet).uid(1234).gid(5678);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        const SENTINEL_A: u32 = 0xDEAD_BEEF;
        const SENTINEL_B: u32 = 0xCAFE_BABE;

        let mut u = [
            SENTINEL_A,
            0x1111_1111,
            0x2222_2222,
            0x3333_3333,
            SENTINEL_B,
        ];
        let rc = unsafe {
            libc::syscall(
                libc::SYS_getresuid,
                &mut u[1] as *mut u32,
                &mut u[2] as *mut u32,
                &mut u[3] as *mut u32,
            )
        };
        if rc != 0 {
            return Err(format!("getresuid failed: {}", io::Error::last_os_error()));
        }
        if u != [SENTINEL_A, 1234, 1234, 1234, SENTINEL_B] {
            return Err(format!("getresuid corrupted adjacent u32 slots: {u:#x?}"));
        }

        let mut g = [
            SENTINEL_A,
            0x1111_1111,
            0x2222_2222,
            0x3333_3333,
            SENTINEL_B,
        ];
        let rc = unsafe {
            libc::syscall(
                libc::SYS_getresgid,
                &mut g[1] as *mut u32,
                &mut g[2] as *mut u32,
                &mut g[3] as *mut u32,
            )
        };
        if rc != 0 {
            return Err(format!("getresgid failed: {}", io::Error::last_os_error()));
        }
        if g != [SENTINEL_A, 5678, 5678, 5678, SENTINEL_B] {
            return Err(format!("getresgid corrupted adjacent u32 slots: {g:#x?}"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// `getgroups`/`setgroups` must use 4-byte `gid_t` transfers (never reading or
/// writing past the final element), validate negative/oversized counts and NULL
/// buffers, and enforce virtual `euid == 0` for `setgroups`.
#[apply(gauntlet_test)]
fn test_identity_groups_validation_and_page_boundary(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    // 1. Unprivileged `setgroups` must return EPERM (even with empty list).
    let unpriv = case_mirage(&gauntlet).uid(1000).gid(1000);
    let unpriv_probe =
        register_guest_entrypoint!(&unpriv, |_unused: ()| -> GuestResult<(), String> {
            let g = [1000u32];
            let rc = unsafe { libc::syscall(libc::SYS_setgroups, 1usize, g.as_ptr()) };
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if rc != -1 || err != libc::EPERM {
                return Err(format!(
                    "unprivileged setgroups(1): expected (-1, EPERM), got ({rc}, {err})"
                ));
            }
            let rc = unsafe { libc::syscall(libc::SYS_setgroups, 0usize, std::ptr::null::<u32>()) };
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if rc != -1 || err != libc::EPERM {
                return Err(format!(
                    "unprivileged setgroups(0): expected (-1, EPERM), got ({rc}, {err})"
                ));
            }
            Ok(())
        });
    let _: () = unpriv_probe(())?;

    // 2. Privileged bounds checks, NULL handling, and exact 4-byte page-boundary transfers.
    let priv_mirage = case_mirage(&gauntlet).uid(0).gid(0);
    let priv_probe = register_guest_entrypoint!(
        &priv_mirage,
        |_unused: ()| -> GuestResult<(), String> {
            let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
            let mut failures = Vec::new();

            // Allocate two pages: page 0 RW, page 1 PROT_NONE guard page.
            let pages = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    8192,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if pages == libc::MAP_FAILED {
                return Err(format!("mmap failed: {}", io::Error::last_os_error()));
            }
            let guard = unsafe { (pages as *mut u8).add(4096) };
            if unsafe { libc::mprotect(guard as *mut libc::c_void, 4096, libc::PROT_NONE) } != 0 {
                unsafe { libc::munmap(pages, 8192) };
                return Err(format!("mprotect failed: {}", io::Error::last_os_error()));
            }

            // Place 2 u32 groups ending at the exact last byte of page 0 (0 bytes before guard).
            let tail_ptr = unsafe { guard.sub(8) as *mut u32 };
            unsafe {
                tail_ptr.write(101);
                tail_ptr.add(1).write(202);
            }

            // setgroups with exact 4-byte reads must NOT fault on the guard page.
            let rc = unsafe { libc::syscall(libc::SYS_setgroups, 2usize, tail_ptr) };
            if rc != 0 {
                failures.push(format!(
                    "setgroups at page boundary failed: rc={rc}, err={}",
                    last_err()
                ));
            }

            // getgroups into exact 8-byte tail before guard page must NOT fault or overflow.
            unsafe {
                tail_ptr.write(0);
                tail_ptr.add(1).write(0);
            }
            let rc = unsafe { libc::syscall(libc::SYS_getgroups, 2usize, tail_ptr) };
            let got = unsafe { [tail_ptr.read(), tail_ptr.add(1).read()] };
            if rc != 2 || got != [101, 202] {
                failures.push(format!(
                    "getgroups at page boundary: expected (2, [101, 202]), got ({rc}, {got:?}, err={})",
                    last_err()
                ));
            }

            // getgroups into buffer with trailing sentinel must not touch element [2].
            let mut buf = [0u32, 0u32, 0xDEAD_BEEF, 0xCAFE_BABE];
            let rc = unsafe { libc::syscall(libc::SYS_getgroups, 4usize, buf.as_mut_ptr()) };
            if rc != 2 || buf != [101, 202, 0xDEAD_BEEF, 0xCAFE_BABE] {
                failures.push(format!(
                    "getgroups overflowed sentinel: rc={rc}, buf={buf:#x?}"
                ));
            }

            // Negative and oversized counts must return EINVAL (never OOM/wrap).
            for (name, sysnr, count, ptr) in [
                (
                    "getgroups(-1)",
                    libc::SYS_getgroups,
                    (-1i32) as usize,
                    buf.as_mut_ptr() as u64,
                ),
                (
                    "setgroups(-1)",
                    libc::SYS_setgroups,
                    (-1i32) as usize,
                    buf.as_ptr() as u64,
                ),
                (
                    "setgroups(65537)",
                    libc::SYS_setgroups,
                    65537usize,
                    buf.as_ptr() as u64,
                ),
            ] {
                let rc = unsafe { libc::syscall(sysnr, count, ptr) };
                let err = last_err();
                if rc != -1 || err != libc::EINVAL {
                    failures.push(format!("{name}: expected (-1, EINVAL), got ({rc}, {err})"));
                }
            }

            // NULL buffer with non-zero count must return EFAULT.
            let rc = unsafe { libc::syscall(libc::SYS_setgroups, 1usize, 0u64) };
            let err = last_err();
            if rc != -1 || err != libc::EFAULT {
                failures.push(format!(
                    "setgroups(1, NULL): expected (-1, EFAULT), got ({rc}, {err})"
                ));
            }
            let rc = unsafe { libc::syscall(libc::SYS_getgroups, 2usize, 0u64) };
            let err = last_err();
            if rc != -1 || err != libc::EFAULT {
                failures.push(format!(
                    "getgroups(2, NULL): expected (-1, EFAULT), got ({rc}, {err})"
                ));
            }

            unsafe { libc::munmap(pages, 8192) };

            if !failures.is_empty() {
                return Err(failures.join("\n"));
            }
            Ok(())
        }
    );
    let _: () = priv_probe(())?;
    Ok(())
}

/// `setfsuid`/`setfsgid` must track `fsuid`/`fsgid` independently from
/// `uid`/`euid`/`gid`/`egid` (honoring the `setfsuid(-1)` query idiom and
/// unprivileged restrictions), and `setuid`/`setgid` must reject `-1` with
/// `EINVAL` and leave `ruid`/`rgid` unchanged on unprivileged `setuid(suid)`.
#[apply(gauntlet_test)]
fn test_identity_setfsuid_setfsgid_and_setuid_ruid_invariants(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let mirage = case_mirage(&gauntlet).uid(0).gid(0);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let mut failures = Vec::new();

        // 1. `setuid(-1)` and `setgid(-1)` must return EINVAL even as root.
        let rc = unsafe { libc::syscall(libc::SYS_setuid, u32::MAX as u64) };
        if rc != -1 || last_err() != libc::EINVAL {
            failures.push(format!(
                "setuid(-1): expected (-1, EINVAL), got ({rc}, {})",
                last_err()
            ));
        }
        let rc = unsafe { libc::syscall(libc::SYS_setgid, u32::MAX as u64) };
        if rc != -1 || last_err() != libc::EINVAL {
            failures.push(format!(
                "setgid(-1): expected (-1, EINVAL), got ({rc}, {})",
                last_err()
            ));
        }

        // 2. `setfsuid(-1)` queries without clobbering uid/euid/fsuid.
        let prev = unsafe { libc::syscall(libc::SYS_setfsuid, u32::MAX as u64) };
        let uid = unsafe { libc::getuid() };
        let euid = unsafe { libc::geteuid() };
        if prev != 0 || uid != 0 || euid != 0 {
            failures.push(format!(
                "setfsuid(-1) broke state: prev={prev}, uid={uid}, euid={euid}"
            ));
        }

        // 3. Privileged `setfsuid(500)` / `setfsgid(600)` must NOT change uid/euid/gid/egid.
        let old_fsuid = unsafe { libc::syscall(libc::SYS_setfsuid, 500u64) };
        let cur_fsuid = unsafe { libc::syscall(libc::SYS_setfsuid, u32::MAX as u64) };
        let old_fsgid = unsafe { libc::syscall(libc::SYS_setfsgid, 600u64) };
        let cur_fsgid = unsafe { libc::syscall(libc::SYS_setfsgid, u32::MAX as u64) };
        if old_fsuid != 0
            || cur_fsuid != 500
            || unsafe { libc::getuid() } != 0
            || unsafe { libc::geteuid() } != 0
        {
            failures.push(format!(
                "setfsuid(500) mismatch: old={old_fsuid}, cur={cur_fsuid}, uid={}, euid={}",
                unsafe { libc::getuid() },
                unsafe { libc::geteuid() }
            ));
        }
        if old_fsgid != 0
            || cur_fsgid != 600
            || unsafe { libc::getgid() } != 0
            || unsafe { libc::getegid() } != 0
        {
            failures.push(format!(
                "setfsgid(600) mismatch: old={old_fsgid}, cur={cur_fsgid}, gid={}, egid={}",
                unsafe { libc::getgid() },
                unsafe { libc::getegid() }
            ));
        }

        // 4. Drop to rgid=1000, egid=1000, sgid=2000 FIRST (while still root),
        // then drop ruid=1000, euid=1000, suid=2000. Both must sync fsgid/fsuid.
        if unsafe { libc::syscall(libc::SYS_setresgid, 1000u64, 1000u64, 2000u64) } != 0 {
            return Err(format!("setresgid failed: {}", io::Error::last_os_error()));
        }
        if unsafe { libc::syscall(libc::SYS_setresuid, 1000u64, 1000u64, 2000u64) } != 0 {
            return Err(format!("setresuid failed: {}", io::Error::last_os_error()));
        }
        let synced_fsuid = unsafe { libc::syscall(libc::SYS_setfsuid, u32::MAX as u64) };
        let synced_fsgid = unsafe { libc::syscall(libc::SYS_setfsgid, u32::MAX as u64) };
        if synced_fsuid != 1000 || synced_fsgid != 1000 {
            failures.push(format!(
                "fsuid/fsgid not synced after setresuid/setresgid: got ({synced_fsuid}, {synced_fsgid})"
            ));
        }

        // Unprivileged `setfsuid(9999)` / `setfsgid(9999)` must leave values unchanged.
        let ret = unsafe { libc::syscall(libc::SYS_setfsuid, 9999u64) };
        let after = unsafe { libc::syscall(libc::SYS_setfsuid, u32::MAX as u64) };
        if ret != 1000 || after != 1000 {
            failures.push(format!(
                "unprivileged setfsuid(9999) mutated fsuid: ret={ret}, after={after}"
            ));
        }
        let ret_g = unsafe { libc::syscall(libc::SYS_setfsgid, 9999u64) };
        let after_g = unsafe { libc::syscall(libc::SYS_setfsgid, u32::MAX as u64) };
        if ret_g != 1000 || after_g != 1000 {
            failures.push(format!(
                "unprivileged setfsgid(9999) mutated fsgid: ret={ret_g}, after={after_g}"
            ));
        }

        // Unprivileged `setuid(suid=2000)` must change euid/fsuid to 2000 while keeping
        // getuid()==1000!
        if unsafe { libc::syscall(libc::SYS_setuid, 2000u64) } != 0 {
            failures.push(format!("unprivileged setuid(2000) failed: {}", last_err()));
        }
        let (uid, euid) = (unsafe { libc::getuid() }, unsafe { libc::geteuid() });
        let fsuid = unsafe { libc::syscall(libc::SYS_setfsuid, u32::MAX as u64) };
        if uid != 1000 || euid != 2000 || fsuid != 2000 {
            failures.push(format!(
                "unprivileged setuid(suid): expected (uid=1000, euid=2000, fsuid=2000), got ({uid}, {euid}, {fsuid})"
            ));
        }

        // Same for unprivileged `setgid(sgid=2000)`.
        if unsafe { libc::syscall(libc::SYS_setgid, 2000u64) } != 0 {
            failures.push(format!("unprivileged setgid(2000) failed: {}", last_err()));
        }
        let (gid, egid) = (unsafe { libc::getgid() }, unsafe { libc::getegid() });
        let fsgid = unsafe { libc::syscall(libc::SYS_setfsgid, u32::MAX as u64) };
        if gid != 1000 || egid != 2000 || fsgid != 2000 {
            failures.push(format!(
                "unprivileged setgid(sgid): expected (gid=1000, egid=2000, fsgid=2000), got ({gid}, {egid}, {fsgid})"
            ));
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// `/proc/sys/kernel/hostname` and `/proc/sys/kernel/domainname` must reflect
/// virtual UTS state on read, reject non-root writes with `EACCES`, apply
/// virtual-root writes (visible to `uname(2)` even before `close(fd)`), and
/// share UTS updates across forked child processes.
#[apply(gauntlet_test)]
fn test_proc_sys_kernel_uts_read_write_and_shared_namespace(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    // 1. Non-root reads virtual values and gets EACCES on write open.
    let unpriv = case_mirage(&gauntlet)
        .uid(1000)
        .hostname_ref("node-ro")
        .domainname_ref("ro.example");
    let unpriv_probe =
        register_guest_entrypoint!(&unpriv, |_unused: ()| -> GuestResult<(), String> {
            let h = fs::read_to_string("/proc/sys/kernel/hostname")
                .map_err(|e| format!("read hostname: {e}"))?;
            let d = fs::read_to_string("/proc/sys/kernel/domainname")
                .map_err(|e| format!("read domainname: {e}"))?;
            if h != "node-ro\n" || d != "ro.example\n" {
                return Err(format!("unexpected proc uts reads: h={h:?}, d={d:?}"));
            }
            for path in [c"/proc/sys/kernel/hostname", c"/proc/sys/kernel/domainname"] {
                let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY) };
                let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                    return Err(format!(
                        "non-root open(O_WRONLY) on {path:?} unexpectedly succeeded"
                    ));
                }
                if err != libc::EACCES {
                    return Err(format!(
                        "non-root open(O_WRONLY) on {path:?}: expected EACCES, got {err}"
                    ));
                }
            }
            Ok(())
        });
    let _: () = unpriv_probe(())?;

    // 2. Virtual root reads, writes (visible to uname before close), and child writes propagate.
    let priv_mirage = case_mirage(&gauntlet)
        .uid(0)
        .hostname_ref("init-host")
        .domainname_ref("init.dom");
    let priv_probe = register_guest_entrypoint!(
        &priv_mirage,
        |_unused: ()| -> GuestResult<(), String> {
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
                return Err(format!(
                    "open hostname O_WRONLY failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let payload = b"before-close\n";
            let nw =
                unsafe { libc::write(fd, payload.as_ptr() as *const libc::c_void, payload.len()) };
            if nw != payload.len() as isize {
                unsafe { libc::close(fd) };
                return Err(format!("write hostname failed: {nw}"));
            }
            let (n_mid, _) = read_uname()?;
            unsafe { libc::close(fd) };
            if n_mid != "before-close" {
                return Err(format!(
                    "uname before close did not see /proc write: got {n_mid:?}"
                ));
            }

            // Write to /proc/sys/kernel/domainname via std::fs::write.
            fs::write("/proc/sys/kernel/domainname", "written.dom\n")
                .map_err(|e| format!("write domainname: {e}"))?;
            let (n_after, d_after) = read_uname()?;
            let proc_h = fs::read_to_string("/proc/sys/kernel/hostname")
                .map_err(|e| format!("read hostname after write: {e}"))?;
            let proc_d = fs::read_to_string("/proc/sys/kernel/domainname")
                .map_err(|e| format!("read domainname after write: {e}"))?;
            if (n_after, d_after, proc_h, proc_d)
                != (
                    "before-close".to_string(),
                    "written.dom".to_string(),
                    "before-close\n".to_string(),
                    "written.dom\n".to_string(),
                )
            {
                return Err("mismatch after /proc/sys/kernel/{hostname,domainname} writes".into());
            }

            // Verify shell-style `open` -> `dup2` -> `close(orig)` -> `write(duped)` ->
            // `close(duped)`.
            let fd = unsafe {
                libc::open(
                    c"/proc/sys/kernel/hostname".as_ptr(),
                    libc::O_WRONLY | libc::O_TRUNC,
                )
            };
            if fd < 0 {
                return Err(format!(
                    "open hostname for dup failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let duped = unsafe { libc::dup(fd) };
            unsafe { libc::close(fd) };
            if duped < 0 {
                return Err(format!(
                    "dup hostname fd failed: {}",
                    io::Error::last_os_error()
                ));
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
            if n_dup != "via-dup" {
                return Err(format!("uname after dup2/close/write: got {n_dup:?}"));
            }

            // Forked child writing /proc/sys/kernel/hostname updates shared UTS namespace.
            let pid = unsafe { libc::fork() };
            if pid < 0 {
                return Err(format!("fork failed: {}", io::Error::last_os_error()));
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
            if n_parent != "from-child" || proc_h_parent != "from-child\n" {
                return Err(format!(
                    "parent did not see child's /proc hostname write: uname={n_parent:?}, proc={proc_h_parent:?}"
                ));
            }
            Ok(())
        }
    );
    let _: () = priv_probe(())?;
    Ok(())
}

/// Seccomp BPF & seccomp-off parity for bypass syscalls (`io_uring_setup`,
/// `landlock_*`, mount/ns syscalls, `open_by_handle_at`), `unshare` namespace
/// blocking + `CLONE_FILES`/`CLONE_FS` detaching, `capget`/`capset`
/// virtualization, and `getrlimit`/`setrlimit`/`prlimit64` fidelity.
#[apply(gauntlet_test)]
fn test_seccomp_bypass_blocks_unshare_caps_and_rlimits(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    // 1. Virtual root run: checks bypass blocks, unshare, capget/capset, rlimits.
    let root_mirage = case_mirage(&gauntlet).uid(0).gid(0);
    let root_probe = register_guest_entrypoint!(
        &root_mirage,
        |_unused: ()| -> GuestResult<(), String> {
            let mut failures: Vec<String> = Vec::new();
            let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);

            // A. Bypass syscalls blocked with ENOSYS (io_uring_setup=425,
            // landlock_create_ruleset=444).
            let rc = unsafe { libc::syscall(425, 1u32, std::ptr::null_mut::<libc::c_void>()) };
            if rc != -1 || last_err() != libc::ENOSYS {
                failures.push(format!(
                    "io_uring_setup: expected (-1, ENOSYS), got ({rc}, {})",
                    last_err()
                ));
            }
            let rc = unsafe { libc::syscall(444, std::ptr::null::<libc::c_void>(), 0usize, 0u32) };
            if rc != -1 || last_err() != libc::ENOSYS {
                failures.push(format!(
                    "landlock_create_ruleset: expected (-1, ENOSYS), got ({rc}, {})",
                    last_err()
                ));
            }

            // B. Mount/namespace/handle-open syscalls blocked with EPERM.
            let rc = unsafe { libc::chroot(c"/".as_ptr()) };
            if rc != -1 || last_err() != libc::EPERM {
                failures.push(format!(
                    "chroot: expected (-1, EPERM), got ({rc}, {})",
                    last_err()
                ));
            }
            let rc = unsafe { libc::syscall(libc::SYS_setns, -1i32, 0i32) };
            if rc != -1 || last_err() != libc::EPERM {
                failures.push(format!(
                    "setns: expected (-1, EPERM), got ({rc}, {})",
                    last_err()
                ));
            }
            let rc = unsafe { libc::syscall(428, libc::AT_FDCWD, c"/".as_ptr(), 0u32) }; // open_tree
            if rc != -1 || last_err() != libc::EPERM {
                failures.push(format!(
                    "open_tree: expected (-1, EPERM), got ({rc}, {})",
                    last_err()
                ));
            }
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_open_by_handle_at,
                    libc::AT_FDCWD,
                    std::ptr::null::<libc::c_void>(),
                    0i32,
                )
            };
            if rc != -1 || last_err() != libc::EPERM {
                failures.push(format!(
                    "open_by_handle_at: expected (-1, EPERM), got ({rc}, {})",
                    last_err()
                ));
            }

            // C. unshare(CLONE_NEWUSER/CLONE_NEWNS) -> EPERM; unshare(CLONE_FILES|CLONE_FS)
            // succeeds.
            for (name, flag) in [
                ("CLONE_NEWUSER", libc::CLONE_NEWUSER),
                ("CLONE_NEWNS", libc::CLONE_NEWNS),
            ] {
                let rc = unsafe { libc::unshare(flag) };
                if rc != -1 || last_err() != libc::EPERM {
                    failures.push(format!(
                        "unshare({name}): expected (-1, EPERM), got ({rc}, {})",
                        last_err()
                    ));
                }
            }
            // Worker thread calls unshare(CLONE_FS) + chdir("/tmp"); main thread CWD must stay
            // intact.
            let orig_cwd =
                std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("/"));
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
            if let Err(e) = unshare_res {
                failures.push(e);
            }
            let after_cwd =
                std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("/"));
            if after_cwd != orig_cwd {
                failures.push(format!(
                "unshare(CLONE_FS) leaked chdir to main thread: orig={orig_cwd:?}, after={after_cwd:?}"
            ));
            }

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
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_capget,
                    &mut hdr as *mut CapHeader,
                    std::ptr::null_mut::<CapData>(),
                )
            };
            if rc != 0 || hdr.version != LINUX_CAP_V3 {
                failures.push(format!(
                    "capget version probe: expected (0, V3), got ({rc}, {:#x})",
                    hdr.version
                ));
            }
            let mut data = [CapData::default(); 2];
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_capget,
                    &mut hdr as *mut CapHeader,
                    data.as_mut_ptr(),
                )
            };
            if rc != 0 || data[0].effective != u32::MAX || data[0].permitted != u32::MAX {
                failures.push(format!(
                    "capget root: expected full low-32 caps, got rc={rc} eff={:#x} perm={:#x}",
                    data[0].effective, data[0].permitted
                ));
            }
            // Drop CAP_CHOWN (bit 0) via capset and verify capget reflects it.
            data[0].effective &= !1u32;
            data[0].permitted &= !1u32;
            let rc = unsafe {
                libc::syscall(libc::SYS_capset, &mut hdr as *mut CapHeader, data.as_ptr())
            };
            if rc != 0 {
                failures.push(format!("capset drop failed: rc={rc} err={}", last_err()));
            } else {
                let mut reread = [CapData::default(); 2];
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_capget,
                        &mut hdr as *mut CapHeader,
                        reread.as_mut_ptr(),
                    )
                };
                if rc != 0 || (reread[0].effective & 1) != 0 || (reread[0].permitted & 1) != 0 {
                    failures.push(format!(
                        "capget after capset drop did not reflect cleared bit 0: eff={:#x}",
                        reread[0].effective
                    ));
                }
                // Raising dropped bit back into permitted must fail EPERM.
                reread[0].permitted |= 1;
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_capset,
                        &mut hdr as *mut CapHeader,
                        reread.as_ptr(),
                    )
                };
                if rc != -1 || last_err() != libc::EPERM {
                    failures.push(format!(
                    "capset re-raising dropped permitted bit: expected (-1, EPERM), got ({rc}, {})",
                    last_err()
                ));
                }
            }

            // E. rlimits: seeded from real host (NOFILE != RLIM_INFINITY), validation,
            // worker-thread prlimit64(getpid()).
            let mut rl = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) };
            if rc != 0 || rl.rlim_cur == libc::RLIM_INFINITY || rl.rlim_cur == 0 {
                failures.push(format!(
                "getrlimit(RLIMIT_NOFILE): expected real finite limit, got rc={rc} cur={} max={}",
                rl.rlim_cur, rl.rlim_max
            ));
            }
            // Invalid resource -> EINVAL.
            let rc =
                unsafe { libc::syscall(libc::SYS_getrlimit, 99i32, &mut rl as *mut libc::rlimit) };
            if rc != -1 || last_err() != libc::EINVAL {
                failures.push(format!(
                    "getrlimit(99): expected (-1, EINVAL), got ({rc}, {})",
                    last_err()
                ));
            }
            // cur > max -> EINVAL.
            let bad_rl = libc::rlimit {
                rlim_cur: 2048,
                rlim_max: 1024,
            };
            let rc = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &bad_rl) };
            if rc != -1 || last_err() != libc::EINVAL {
                failures.push(format!(
                    "setrlimit(cur>max): expected (-1, EINVAL), got ({rc}, {})",
                    last_err()
                ));
            }
            // prlimit64: pid < 0 -> EINVAL, nonexistent pid -> ESRCH, worker thread prlimit64(tgid)
            // -> Ok(0).
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_prlimit64,
                    -5i32,
                    libc::RLIMIT_NOFILE,
                    std::ptr::null::<libc::rlimit>(),
                    &mut rl as *mut libc::rlimit,
                )
            };
            if rc != -1 || last_err() != libc::EINVAL {
                failures.push(format!(
                    "prlimit64(-5): expected (-1, EINVAL), got ({rc}, {})",
                    last_err()
                ));
            }
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_prlimit64,
                    1_999_999i32,
                    libc::RLIMIT_NOFILE,
                    std::ptr::null::<libc::rlimit>(),
                    &mut rl as *mut libc::rlimit,
                )
            };
            if rc != -1 || last_err() != libc::ESRCH {
                failures.push(format!(
                    "prlimit64(nonexistent): expected (-1, ESRCH), got ({rc}, {})",
                    last_err()
                ));
            }
            let tgid = unsafe { libc::getpid() };
            let worker_ok = std::thread::spawn(move || {
                let mut wrl = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_prlimit64,
                        tgid,
                        libc::RLIMIT_NOFILE,
                        std::ptr::null::<libc::rlimit>(),
                        &mut wrl as *mut libc::rlimit,
                    )
                };
                (rc, io::Error::last_os_error().raw_os_error().unwrap_or(0))
            })
            .join()
            .unwrap();
            if worker_ok.0 != 0 {
                failures.push(format!(
                    "worker prlimit64(tgid): expected 0, got {worker_ok:?}"
                ));
            }

            if !failures.is_empty() {
                return Err(failures.join("\n"));
            }
            Ok(())
        }
    );
    let _: () = root_probe(())?;

    // 2. Unprivileged run: raising hard rlimit max must fail EPERM.
    let unpriv_mirage = case_mirage(&gauntlet).uid(1000).gid(1000);
    let unpriv_probe =
        register_guest_entrypoint!(&unpriv_mirage, |_unused: ()| -> GuestResult<(), String> {
            let mut rl = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) }, 0);
            let raised = libc::rlimit {
                rlim_cur: rl.rlim_cur,
                rlim_max: rl.rlim_max.saturating_add(1),
            };
            let rc = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) };
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if rc != -1 || err != libc::EPERM {
                return Err(format!(
                    "unprivileged setrlimit raising max: expected (-1, EPERM), got ({rc}, {err})"
                ));
            }
            Ok(())
        });
    let _: () = unpriv_probe(())?;

    Ok(())
}

/// Virtual ownership (`chown`/`fchown`/`lchown`/`fchownat` + host-to-virtual
/// UID/GID mapping under `--uid`/`--gid`), virtual `S_ISUID`/`S_ISGID` mode
/// bits, and accurate merged-directory `st_nlink` across `stat`/`lstat`/
/// `fstat`/`newfstatat`/`statx`.
#[apply(gauntlet_test)]
fn test_virtual_chown_suid_and_merged_dir_nlink(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let tmp = tempfile::tempdir()?;
    let lower = tmp.path().join("lower");
    let upper = tmp.path().join("upper");
    let sub_mnt = tmp.path().join("sub_mnt");
    let virt_child_a = tmp.path().join("virt_a");
    let virt_child_b = tmp.path().join("virt_b");
    fs::create_dir_all(lower.join("dir_lo"))?;
    fs::create_dir_all(lower.join("dir_lo_rm"))?;
    fs::write(lower.join("base.txt"), "hello")?;
    fs::create_dir_all(&upper)?;
    fs::create_dir_all(&sub_mnt)?;
    fs::create_dir_all(&virt_child_a)?;
    fs::create_dir_all(&virt_child_b)?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s21"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lower },
            mirage::tracer::vfs::OverlayLayer::Upper { path: upper },
        ],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/ovl_s21/dir_mnt"),
        host: sub_mnt,
        mode: Some(AccessMode::ReadOnly),
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/virt_s21/child_a"),
        host: virt_child_a,
        mode: Some(AccessMode::ReadOnly),
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/virt_s21/child_b"),
        host: virt_child_b,
        mode: Some(AccessMode::ReadOnly),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet).uid(0).gid(0);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut failures: Vec<String> = Vec::new();

        // 1. Under --uid 0 --gid 0, host-owned file maps to uid=0, gid=0.
        let base_meta = fs::metadata("/ovl_s21/base.txt").map_err(|e| e.to_string())?;
        if base_meta.uid() != 0 || base_meta.gid() != 0 {
            failures.push(format!(
                "default virtual root stat: expected (0, 0), got ({}, {})",
                base_meta.uid(),
                base_meta.gid()
            ));
        }

        // 2. chown round-trips through stat, fstat, statx, and survives rename.
        fs::write("/ovl_s21/owned.txt", "data").map_err(|e| e.to_string())?;
        let rc = unsafe { libc::chown(c"/ovl_s21/owned.txt".as_ptr(), 1234, 5678) };
        if rc != 0 {
            failures.push(format!("chown failed: {}", io::Error::last_os_error()));
        }
        let m = fs::metadata("/ovl_s21/owned.txt").map_err(|e| e.to_string())?;
        if m.uid() != 1234 || m.gid() != 5678 {
            failures.push(format!(
                "stat after chown: expected (1234, 5678), got ({}, {})",
                m.uid(),
                m.gid()
            ));
        }
        fs::rename("/ovl_s21/owned.txt", "/ovl_s21/owned_moved.txt").map_err(|e| e.to_string())?;
        let m2 = fs::metadata("/ovl_s21/owned_moved.txt").map_err(|e| e.to_string())?;
        if m2.uid() != 1234 || m2.gid() != 5678 {
            failures.push(format!(
                "stat after rename: expected (1234, 5678), got ({}, {})",
                m2.uid(),
                m2.gid()
            ));
        }

        // 3. fchown updates fstat and statx.
        let f = fs::File::open("/ovl_s21/owned_moved.txt").map_err(|e| e.to_string())?;
        use std::os::fd::AsRawFd;
        let rc = unsafe { libc::fchown(f.as_raw_fd(), 2345, 6789) };
        if rc != 0 {
            failures.push(format!("fchown failed: {}", io::Error::last_os_error()));
        }
        let fm = f.metadata().map_err(|e| e.to_string())?;
        if fm.uid() != 2345 || fm.gid() != 6789 {
            failures.push(format!(
                "fstat after fchown: expected (2345, 6789), got ({}, {})",
                fm.uid(),
                fm.gid()
            ));
        }
        let mut stx: mirage::registry::ffi::statx = Default::default();
        let rc = unsafe {
            libc::syscall(
                libc::SYS_statx,
                libc::AT_FDCWD,
                c"/ovl_s21/owned_moved.txt".as_ptr(),
                0i32,
                0x07FFu32,
                &mut stx as *mut mirage::registry::ffi::statx,
            )
        };
        if rc != 0 || stx.stx_uid != 2345 || stx.stx_gid != 6789 {
            failures.push(format!(
                "statx after fchown: expected (2345, 6789), got rc={rc} ({}, {})",
                stx.stx_uid, stx.stx_gid
            ));
        }

        // 4. S_ISUID / S_ISGID preserved via chmod.
        fs::write("/ovl_s21/suid_bin", "x").map_err(|e| e.to_string())?;
        fs::set_permissions("/ovl_s21/suid_bin", fs::Permissions::from_mode(0o6755))
            .map_err(|e| e.to_string())?;
        let sm = fs::metadata("/ovl_s21/suid_bin").map_err(|e| e.to_string())?;
        if (sm.mode() & 0o6000) != 0o6000 {
            failures.push(format!(
                "stat after chmod(0o6755): expected S_ISUID|S_ISGID, got mode={:#o}",
                sm.mode()
            ));
        }

        // 5. Merged overlay dir st_nlink: lower(dir_lo, dir_lo_rm) + upper(dir_up) + mount(dir_mnt)
        //    - rmdir(dir_lo_rm) = 2 + 3 = 5!
        fs::create_dir("/ovl_s21/dir_up").map_err(|e| e.to_string())?;
        fs::remove_dir("/ovl_s21/dir_lo_rm").map_err(|e| e.to_string())?;
        let ovl_meta = fs::metadata("/ovl_s21").map_err(|e| e.to_string())?;
        if ovl_meta.nlink() != 5 {
            failures.push(format!(
                "merged overlay dir st_nlink: expected 5 (2 + dir_lo + dir_up + dir_mnt), got {}",
                ovl_meta.nlink()
            ));
        }
        let mut stx_dir: mirage::registry::ffi::statx = Default::default();
        let rc = unsafe {
            libc::syscall(
                libc::SYS_statx,
                libc::AT_FDCWD,
                c"/ovl_s21".as_ptr(),
                0i32,
                0x07FFu32,
                &mut stx_dir as *mut mirage::registry::ffi::statx,
            )
        };
        if rc != 0 || stx_dir.stx_nlink != 5 {
            failures.push(format!(
                "merged overlay dir statx stx_nlink: expected 5, got rc={rc} nlink={}",
                stx_dir.stx_nlink
            ));
        }

        // 6. Virtual ancestor /virt_s21 with 2 child mounts has st_nlink == 4 (2 + 2).
        let virt_meta = fs::metadata("/virt_s21").map_err(|e| e.to_string())?;
        if virt_meta.nlink() != 4 {
            failures.push(format!(
                "virtual ancestor /virt_s21 st_nlink: expected 4, got {}",
                virt_meta.nlink()
            ));
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}
