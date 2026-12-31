use std::{
    ffi::CStr,
    fs::{self, write},
    io,
};

use crate::{
    GAUNTLET_ENV, case_mirage, find_unused_fd, gauntlet_test, guest_supports_close_range,
    guest_supports_openat2, host_allows_unix_bind,
};
use gauntlet::{Result, *};
use mirage::{AccessMode, GuestResult, register_guest_entrypoint};
use rstest::rstest;
use rstest_reuse::apply;

/// close_range operates on file descriptors, not paths, so it passes through
/// to the host kernel. These tests verify that the syscall interception works
/// correctly and returns expected values.
#[apply(gauntlet_test)]
fn test_close_range_basic(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !guest_supports_close_range() {
        return Ok(()); // kernel < 5.9: close_range returns ENOSYS
    }
    gauntlet
        .runner()
        .scout("close_range 100 110 0".args())
        .ok()
        .stdout(|o| o.line("close_range(100, 110, 0) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_close_range_fd_tracking(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !guest_supports_close_range() || !guest_supports_openat2() {
        return Ok(()); // needs close_range (5.9+) and openat2 (5.6+)
    }
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", None, |_| Ok(()));
    let runner = gauntlet.runner();

    let work = runner.bind("/work");

    let test_file = work.join("close_range_test.txt");
    write(&test_file, "test content")?;

    let result = runner
        .scout("openat2 /work/close_range_test.txt 66".args())
        .ok();

    let fd = result
        .capture
        .stdout
        .single_match_single_capture(r"FD: (\d+)");

    runner.scout(["close_range", &fd, &fd, "0"]).ok();

    runner
        .scout("openat --dirfd 1000000 /nonexistent".args())
        .exit(9)
        .stdout(|o| o.contains("EBADF"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_close_range_cloexec_flag(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !guest_supports_close_range() {
        return Ok(()); // kernel < 5.9: close_range returns ENOSYS
    }
    gauntlet
        .runner()
        .scout("close_range 100 110 4".args())
        .ok()
        .stdout(|o| o.line("close_range(100, 110, 4) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_close_range_unshare_flag(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !guest_supports_close_range() {
        return Ok(()); // kernel < 5.9: close_range returns ENOSYS
    }
    gauntlet
        .runner()
        .scout("close_range 100 110 2".args())
        .ok()
        .stdout(|o| o.line("close_range(100, 110, 2) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_close_range_error_isolation(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !guest_supports_close_range() {
        return Ok(()); // kernel < 5.9: close_range returns ENOSYS
    }
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("keep_me.txt"), "data\n")?;
        Ok(())
    });

    // Bind mount scout into the jail
    let scout_host_path = gauntlet.env.scout.host_cmd_path.clone();
    let gauntlet =
        gauntlet.with_bind_mount("/.mirage/bin/scout", scout_host_path, AccessMode::ReadOnly);
    let runner = gauntlet.runner();

    // 1. Open a file and get its FD.
    // 2. Call close_range with invalid flags (0x80000000), which should return EINVAL.
    // 3. Verify that we can still read from the FD (metadata was not purged).

    let script = r#"
        # Open FD 3
        exec 3< /work/keep_me.txt

        # Call close_range with invalid flags (0x80000000) using scout
        # We use || true because scout will exit with 22 (EINVAL), which would trip set -e
        /.mirage/bin/scout close_range 3 3 2147483648 > /work/cr_result.txt 2>&1 || true

        # Verify cr_result.txt contains EINVAL (22)
        grep -q "errno 22" /work/cr_result.txt || {
            echo "FAIL: close_range did not return EINVAL"
            cat /work/cr_result.txt
            exit 1
        }

        # If the bug is present, Mirage will have purged metadata for FD 3.
        read line <&3
        if [ "$line" = "data" ]; then
            echo "metadata_preserved" > /work/final_result.txt
        else
            echo "data_mismatch: '$line'" > /work/final_result.txt
            exit 1
        fi
    "#;
    runner.sh_ref(script).ok();

    let work = runner.overlay("/work");
    assert_eq!(
        fs::read_to_string(work.upper("final_result.txt"))?,
        "metadata_preserved\n"
    );

    Ok(())
}

/// `dup2`/`dup3` overwriting an open FD must close any stale `ReaddirSession`,
/// clear stale `synthetic_fds` state, handle self-dup as a no-op, validate
/// `dup3` arguments on synthetic FDs, and clear `fd_paths` when overwriting
/// with a non-path FD (e.g., a pipe).
#[apply(gauntlet_test)]
fn test_dup2_dup3_overwrite_cleans_up_readdir_and_synthetic_fd(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let gauntlet = gauntlet
        .with_tmp_bind_mount("/virt_dup/dir_a", AccessMode::ReadWrite, |host| {
            fs::write(host.join("only_in_a.txt"), "a")?;
            Ok(())
        })
        .with_tmp_bind_mount("/virt_dup/dir_b", AccessMode::ReadWrite, |host| {
            fs::write(host.join("only_in_b.txt"), "b")?;
            fs::write(host.join("regular.txt"), "hello world")?;
            Ok(())
        });
    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let read_dir_names_via_getdents64 = |fd: i32| -> std::result::Result<Vec<String>, String> {
            let mut dbuf = [0u8; 4096];
            let mut names = Vec::new();
            loop {
                let n = unsafe {
                    libc::syscall(libc::SYS_getdents64, fd, dbuf.as_mut_ptr(), dbuf.len())
                };
                if n < 0 {
                    return Err(format!(
                        "getdents64({fd}) failed: {}",
                        io::Error::last_os_error()
                    ));
                }
                if n == 0 {
                    break;
                }
                let mut off = 0usize;
                while off < n as usize {
                    let reclen = u16::from_ne_bytes([dbuf[off + 16], dbuf[off + 17]]) as usize;
                    let name = unsafe { CStr::from_ptr(dbuf.as_ptr().add(off + 19).cast()) };
                    names.push(name.to_string_lossy().into_owned());
                    off += reclen;
                }
            }
            Ok(names)
        };

        let mut failures: Vec<String> = Vec::new();

        // Scenario 1: dup2(dir_b, dir_a) must close stale ReaddirSession on dir_a.
        {
            let fd_a = unsafe {
                libc::open(
                    c"/virt_dup/dir_a".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            let fd_b = unsafe {
                libc::open(
                    c"/virt_dup/dir_b".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if fd_a < 0 || fd_b < 0 {
                return Err(format!(
                    "scenario 1 open failed: fd_a={fd_a}, fd_b={fd_b}, err={}",
                    io::Error::last_os_error()
                ));
            }
            let names_a = read_dir_names_via_getdents64(fd_a)?;
            if !names_a.iter().any(|n| n == "only_in_a.txt") {
                return Err(format!(
                    "scenario 1 initial dir_a missing only_in_a.txt: {names_a:?}"
                ));
            }
            let rc = unsafe { libc::dup2(fd_b, fd_a) };
            if rc != fd_a {
                return Err(format!(
                    "scenario 1 dup2({fd_b}, {fd_a}) returned {rc}: {}",
                    io::Error::last_os_error()
                ));
            }
            let after = read_dir_names_via_getdents64(fd_a)?;
            if !after.iter().any(|n| n == "only_in_b.txt")
                || !after.iter().any(|n| n == "regular.txt")
                || after.iter().any(|n| n == "only_in_a.txt")
            {
                failures.push(format!(
                    "scenario 1 dup2(dir_b, dir_a) stale readdir session: expected dir_b entries, got {after:?}"
                ));
            }
            unsafe {
                libc::close(fd_a);
                libc::close(fd_b);
            }
        }

        // Scenario 2: dup3(file_fd, dir_fd, O_CLOEXEC) must close stale ReaddirSession so lseek
        // hits file.
        {
            let dir_fd = unsafe {
                libc::open(
                    c"/virt_dup/dir_a".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            let file_fd = unsafe {
                libc::open(
                    c"/virt_dup/dir_b/regular.txt".as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC,
                )
            };
            if dir_fd < 0 || file_fd < 0 {
                return Err(format!(
                    "scenario 2 open failed: dir_fd={dir_fd}, file_fd={file_fd}, err={}",
                    io::Error::last_os_error()
                ));
            }
            let _ = read_dir_names_via_getdents64(dir_fd)?;
            let rc = unsafe { libc::syscall(libc::SYS_dup3, file_fd, dir_fd, libc::O_CLOEXEC) };
            if rc != dir_fd as libc::c_long {
                return Err(format!(
                    "scenario 2 dup3({file_fd}, {dir_fd}, O_CLOEXEC) returned {rc}: {}",
                    io::Error::last_os_error()
                ));
            }
            let end = unsafe { libc::lseek(dir_fd, 0, libc::SEEK_END) };
            if end != 11 {
                failures.push(format!(
                    "scenario 2 dup3(file_fd, dir_fd) stale readdir session hijacked lseek(SEEK_END): expected 11, got {end}"
                ));
            }
            unsafe {
                libc::close(dir_fd);
                libc::close(file_fd);
            }
        }

        // Scenario 3: dup2(file_fd, synth_fd) must clear stale synthetic_fds entry.
        {
            let synth_slot = find_unused_fd(200);
            let synth_raw = unsafe {
                libc::open(
                    c"/virt_dup".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if synth_raw < 0 {
                return Err(format!(
                    "scenario 3 open(/virt_dup) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let rc = unsafe { libc::dup2(synth_raw, synth_slot) };
            unsafe { libc::close(synth_raw) };
            if rc != synth_slot {
                return Err(format!(
                    "scenario 3 dup2({synth_raw}, {synth_slot}) returned {rc}: {}",
                    io::Error::last_os_error()
                ));
            }
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(synth_slot, &mut st) } != 0 {
                return Err(format!(
                    "scenario 3 initial fstat({synth_slot}) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                return Err(format!(
                    "scenario 3 expected synthetic fd {synth_slot} to be S_IFDIR, got mode {:#o}",
                    st.st_mode
                ));
            }
            let file_fd = unsafe {
                libc::open(
                    c"/virt_dup/dir_b/regular.txt".as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC,
                )
            };
            if file_fd < 0 {
                return Err(format!(
                    "scenario 3 open(regular.txt) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let rc = unsafe { libc::dup2(file_fd, synth_slot) };
            if rc != synth_slot {
                return Err(format!(
                    "scenario 3 dup2({file_fd}, {synth_slot}) returned {rc}: {}",
                    io::Error::last_os_error()
                ));
            }
            let mut st_after: libc::stat = unsafe { std::mem::zeroed() };
            let fstat_rc = unsafe { libc::fstat(synth_slot, &mut st_after) };
            if fstat_rc != 0
                || (st_after.st_mode & libc::S_IFMT) != libc::S_IFREG
                || st_after.st_size != 11
            {
                failures.push(format!(
                    "scenario 3 dup2(file_fd, synth_fd) stale synthetic_fds: fstat rc={fstat_rc}, mode={:#o}, size={}",
                    st_after.st_mode, st_after.st_size
                ));
            }
            let mut rbuf = [0u8; 11];
            let n = unsafe { libc::read(synth_slot, rbuf.as_mut_ptr().cast(), rbuf.len()) };
            if n != 11 || &rbuf != b"hello world" {
                failures.push(format!(
                    "scenario 3 read({synth_slot}) expected b\"hello world\", got n={n}, buf={rbuf:?}"
                ));
            }
            unsafe {
                libc::close(synth_slot);
                libc::close(file_fd);
            }
        }

        // Scenario 4: dup2(fd, fd) self-dup is a no-op and preserves ReaddirSession.
        {
            let fd_self = unsafe {
                libc::open(
                    c"/virt_dup/dir_a".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if fd_self < 0 {
                return Err(format!(
                    "scenario 4 open(dir_a) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let _ = read_dir_names_via_getdents64(fd_self)?;
            let pos_before = unsafe { libc::lseek(fd_self, 0, libc::SEEK_CUR) };
            if pos_before <= 0 {
                return Err(format!(
                    "scenario 4 expected pos_before > 0, got {pos_before}"
                ));
            }
            let rc = unsafe { libc::dup2(fd_self, fd_self) };
            if rc != fd_self {
                return Err(format!(
                    "scenario 4 dup2({fd_self}, {fd_self}) returned {rc}: {}",
                    io::Error::last_os_error()
                ));
            }
            let pos_after = unsafe { libc::lseek(fd_self, 0, libc::SEEK_CUR) };
            let remaining = read_dir_names_via_getdents64(fd_self)?;
            if pos_after != pos_before || !remaining.is_empty() {
                failures.push(format!(
                    "scenario 4 dup2(fd, fd) did not preserve session: pos_before={pos_before}, pos_after={pos_after}, remaining={remaining:?}"
                ));
            }
            unsafe { libc::close(fd_self) };
        }

        // Scenario 5: synthetic old_fd edge cases (dup3 EINVAL validation + dup2(synth, dir_fd)
        // stale session).
        {
            let synth_src = find_unused_fd(201);
            let synth_bad_target = find_unused_fd(synth_src + 1);
            let synth_raw = unsafe {
                libc::open(
                    c"/virt_dup".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if synth_raw < 0 {
                return Err(format!(
                    "scenario 5 open(/virt_dup) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let rc = unsafe { libc::dup2(synth_raw, synth_src) };
            unsafe { libc::close(synth_raw) };
            if rc != synth_src {
                return Err(format!(
                    "scenario 5 dup2({synth_raw}, {synth_src}) returned {rc}: {}",
                    io::Error::last_os_error()
                ));
            }
            let same_rc = unsafe { libc::syscall(libc::SYS_dup3, synth_src, synth_src, 0) };
            let same_err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if same_rc != -1 || same_err != libc::EINVAL {
                failures.push(format!(
                    "scenario 5 dup3(synth, synth, 0) expected (-1, EINVAL), got ({same_rc}, {same_err})"
                ));
            }
            let flags_rc =
                unsafe { libc::syscall(libc::SYS_dup3, synth_src, synth_bad_target, 0x1234) };
            let flags_err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if flags_rc != -1 || flags_err != libc::EINVAL {
                failures.push(format!(
                    "scenario 5 dup3(synth, {synth_bad_target}, 0x1234) expected (-1, EINVAL), got ({flags_rc}, {flags_err})"
                ));
            }

            let fd_d = unsafe {
                libc::open(
                    c"/virt_dup/dir_a".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if fd_d < 0 {
                return Err(format!(
                    "scenario 5 open(dir_a) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let _ = read_dir_names_via_getdents64(fd_d)?;
            let rc = unsafe { libc::dup2(synth_src, fd_d) };
            if rc != fd_d {
                return Err(format!(
                    "scenario 5 dup2({synth_src}, {fd_d}) returned {rc}: {}",
                    io::Error::last_os_error()
                ));
            }
            let after = read_dir_names_via_getdents64(fd_d)?;
            if !after.iter().any(|n| n == "dir_a") || !after.iter().any(|n| n == "dir_b") {
                failures.push(format!(
                    "scenario 5 dup2(synth, dir_fd) stale readdir session: expected /virt_dup entries, got {after:?}"
                ));
            }
            unsafe {
                libc::close(fd_d);
                libc::close(synth_src);
                libc::close(synth_bad_target);
            }
        }

        // Scenario 6: dup2(pipe_r, dir_fd) must close stale session and drop stale fd_paths entry.
        {
            let mut pfds = [0i32; 2];
            if unsafe { libc::pipe(pfds.as_mut_ptr()) } != 0 {
                return Err(format!(
                    "scenario 6 pipe failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let fd_p = unsafe {
                libc::open(
                    c"/virt_dup/dir_a".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if fd_p < 0 {
                return Err(format!(
                    "scenario 6 open(dir_a) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let _ = read_dir_names_via_getdents64(fd_p)?;
            let rc = unsafe { libc::dup2(pfds[0], fd_p) };
            if rc != fd_p {
                return Err(format!(
                    "scenario 6 dup2({}, {fd_p}) returned {rc}: {}",
                    pfds[0],
                    io::Error::last_os_error()
                ));
            }
            let pos = unsafe { libc::lseek(fd_p, 0, libc::SEEK_CUR) };
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if pos != -1 || err != libc::ESPIPE {
                failures.push(format!(
                    "scenario 6 dup2(pipe_r, dir_fd) lseek(SEEK_CUR) expected (-1, ESPIPE), got ({pos}, {err})"
                ));
            }
            if let Ok(target) = fs::read_link(format!("/proc/self/fd/{fd_p}"))
                && target == std::path::Path::new("/virt_dup/dir_a")
            {
                failures.push(format!(
                    "scenario 6 dup2(pipe_r, dir_fd) readlink still returned stale path {target:?}"
                ));
            }
            unsafe {
                libc::close(fd_p);
                libc::close(pfds[0]);
                libc::close(pfds[1]);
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

/// Mirage's VFS while passing abstract/non-Unix sockets through untouched.
#[apply(gauntlet_test)]
fn test_af_unix_bind_connect_and_watchers(#[case] gauntlet: Gauntlet) -> Result<()> {
    use mirage::{Mount, tracer::vfs::OverlayLayer};
    use std::path::PathBuf;

    if !gauntlet.is_library() {
        return Ok(());
    }

    // Use short host tempdirs (/tmp on Linux, /data/local/tmp on Android) so rewritten AF_UNIX host paths stay
    // well within Linux's 108-byte UNIX_PATH_MAX across every gauntlet case.
    let rw_tmp = tempfile::tempdir()?;
    fs::create_dir(rw_tmp.path().join("sub"))?;
    std::os::unix::fs::symlink("/virt_sock/rw/srv.sock", rw_tmp.path().join("link.sock"))?;
    std::os::unix::fs::symlink("/virt_sock/rw/sub", rw_tmp.path().join("dir_link"))?;

    let ro_tmp = tempfile::tempdir()?;
    fs::write(ro_tmp.path().join("ro.txt"), "r")?;

    let ovl_tmp = tempfile::tempdir()?;
    let ovl_lower = ovl_tmp.path().join("lo");
    let ovl_upper = ovl_tmp.path().join("up");
    fs::create_dir_all(ovl_lower.join("sub"))?;
    fs::create_dir_all(&ovl_upper)?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(Mount::Bind {
        mount_point: PathBuf::from("/virt_sock/rw"),
        host: rw_tmp.path().to_path_buf(),
        mode: Some(AccessMode::ReadWrite),
    });
    mounts.push(Mount::Bind {
        mount_point: PathBuf::from("/virt_sock/ro"),
        host: ro_tmp.path().to_path_buf(),
        mode: Some(AccessMode::ReadOnly),
    });
    mounts.push(Mount::Overlay {
        mount_point: PathBuf::from("/virt_sock/ovl"),
        layers: vec![
            OverlayLayer::Lower {
                path: ovl_lower.clone(),
            },
            OverlayLayer::Upper {
                path: ovl_upper.clone(),
            },
        ],
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let allow_unix_bind = host_allows_unix_bind(rw_tmp.path());
    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(
        &mirage,
        |allow_unix_bind: bool| -> GuestResult<(), String> {
            let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
            let make_unix_addr = |path: &[u8]| -> (libc::sockaddr_un, libc::socklen_t) {
                let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
                addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
                for (i, &b) in path.iter().enumerate() {
                    addr.sun_path[i] = b as libc::c_char;
                }
                let len =
                    (2 + path.len() + usize::from(path.first() != Some(&0))) as libc::socklen_t;
                (addr, len)
            };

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
            if bad_ptr == libc::MAP_FAILED {
                return Err(format!("mmap PROT_NONE failed: err={}", last_err()));
            }

            let mut failures: Vec<String> = Vec::new();

            // 1. AF_UNIX bind + connect + guest symlink connect on RW bind mount.
            if allow_unix_bind {
                let srv = unsafe {
                    libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                if srv < 0 {
                    failures.push(format!("s1 socket(srv) failed: err={}", last_err()));
                } else {
                    let (addr, len) = make_unix_addr(b"/virt_sock/rw/srv.sock");
                    let rc =
                        unsafe { libc::bind(srv, (&addr as *const libc::sockaddr_un).cast(), len) };
                    if rc != 0 {
                        failures.push(format!(
                            "s1 bind(/virt_sock/rw/srv.sock) failed: err={}",
                            last_err()
                        ));
                    } else if unsafe { libc::listen(srv, 4) } != 0 {
                        failures.push(format!("s1 listen failed: err={}", last_err()));
                    } else {
                        for (label, target, msg) in [
                            (
                                "direct",
                                b"/virt_sock/rw/srv.sock".as_slice(),
                                b"ping".as_slice(),
                            ),
                            (
                                "symlink",
                                b"/virt_sock/rw/link.sock".as_slice(),
                                b"sym!".as_slice(),
                            ),
                        ] {
                            let cli = unsafe {
                                libc::socket(
                                    libc::AF_UNIX,
                                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                                    0,
                                )
                            };
                            if cli < 0 {
                                failures
                                    .push(format!("s1 socket({label}) failed: err={}", last_err()));
                                continue;
                            }
                            let (caddr, clen) = make_unix_addr(target);
                            let crc = unsafe {
                                libc::connect(
                                    cli,
                                    (&caddr as *const libc::sockaddr_un).cast(),
                                    clen,
                                )
                            };
                            if crc != 0 {
                                failures.push(format!(
                                    "s1 connect({label}) failed: err={}",
                                    last_err()
                                ));
                            } else {
                                let acc = unsafe {
                                    libc::accept(srv, std::ptr::null_mut(), std::ptr::null_mut())
                                };
                                if acc < 0 {
                                    failures.push(format!(
                                        "s1 accept({label}) failed: err={}",
                                        last_err()
                                    ));
                                } else {
                                    let w =
                                        unsafe { libc::write(cli, msg.as_ptr().cast(), msg.len()) };
                                    let mut rbuf = [0u8; 8];
                                    let r = unsafe {
                                        libc::read(acc, rbuf.as_mut_ptr().cast(), msg.len())
                                    };
                                    if w != msg.len() as isize
                                        || r != msg.len() as isize
                                        || &rbuf[..msg.len()] != msg
                                    {
                                        failures.push(format!(
                                            "s1 io({label}) mismatch: w={w}, r={r}, got={:?}",
                                            &rbuf[..msg.len()]
                                        ));
                                    }
                                    unsafe { libc::close(acc) };
                                }
                            }
                            unsafe { libc::close(cli) };
                        }
                    }
                    unsafe { libc::close(srv) };
                }
            }

            // 2. AF_UNIX bind on RO bind mount must return EROFS.
            {
                let s = unsafe {
                    libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                let (addr, len) = make_unix_addr(b"/virt_sock/ro/nope.sock");
                let rc = unsafe { libc::bind(s, (&addr as *const libc::sockaddr_un).cast(), len) };
                let err = if rc < 0 { last_err() } else { 0 };
                if (rc, err) != (-1, libc::EROFS) {
                    failures.push(format!(
                        "s2 bind(RO): expected (-1, EROFS), got ({rc}, {err})"
                    ));
                }
                unsafe { libc::close(s) };
            }

            // 3. AF_UNIX bind + connect inside overlay lower-only subdir (copies up parent dir).
            if allow_unix_bind {
                let srv = unsafe {
                    libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                let (addr, len) = make_unix_addr(b"/virt_sock/ovl/sub/ovl.sock");
                let rc =
                    unsafe { libc::bind(srv, (&addr as *const libc::sockaddr_un).cast(), len) };
                if rc != 0 {
                    failures.push(format!(
                        "s3 bind(ovl/sub/ovl.sock) failed: err={}",
                        last_err()
                    ));
                } else if unsafe { libc::listen(srv, 2) } != 0 {
                    failures.push(format!("s3 listen failed: err={}", last_err()));
                } else {
                    let cli = unsafe {
                        libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                    };
                    let crc = unsafe {
                        libc::connect(cli, (&addr as *const libc::sockaddr_un).cast(), len)
                    };
                    if crc != 0 {
                        failures.push(format!(
                            "s3 connect(ovl/sub/ovl.sock) failed: err={}",
                            last_err()
                        ));
                    }
                    unsafe { libc::close(cli) };
                }
                unsafe { libc::close(srv) };
            }

            // 4. Abstract Unix socket, AF_INET loopback, and EFAULT on bad sockaddr pointer.
            {
                let abs_name = format!("\0mirage-abs-{}", unsafe { libc::getpid() });
                let srv = unsafe {
                    libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                let (addr, len) = make_unix_addr(abs_name.as_bytes());
                if unsafe { libc::bind(srv, (&addr as *const libc::sockaddr_un).cast(), len) } != 0
                    || unsafe { libc::listen(srv, 2) } != 0
                {
                    failures.push(format!(
                        "s4 abstract bind/listen failed: err={}",
                        last_err()
                    ));
                } else {
                    let cli = unsafe {
                        libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                    };
                    if unsafe {
                        libc::connect(cli, (&addr as *const libc::sockaddr_un).cast(), len)
                    } != 0
                    {
                        failures.push(format!("s4 abstract connect failed: err={}", last_err()));
                    }
                    unsafe { libc::close(cli) };
                }
                unsafe { libc::close(srv) };

                let inet = unsafe {
                    libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                let mut in_addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                in_addr.sin_family = libc::AF_INET as libc::sa_family_t;
                in_addr.sin_addr.s_addr = u32::to_be(0x7f00_0001);
                if unsafe {
                    libc::bind(
                        inet,
                        (&in_addr as *const libc::sockaddr_in).cast(),
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                } != 0
                {
                    failures.push(format!("s4 AF_INET bind failed: err={}", last_err()));
                }
                unsafe { libc::close(inet) };

                let bad_s = unsafe {
                    libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                // Raw syscalls bypass Android's `libnetd_client.so` wrapper, which
                // dereferences `bad_ptr` in userspace and SIGSEGVs on `PROT_NONE`.
                let brc = unsafe { libc::syscall(libc::SYS_bind, bad_s, bad_ptr, 110) };
                let berr = if brc < 0 { last_err() } else { 0 };
                if (brc, berr) != (-1, libc::EFAULT) {
                    failures.push(format!(
                        "s4 bind(bad_ptr): expected (-1, EFAULT), got ({brc}, {berr})"
                    ));
                }
                let crc = unsafe { libc::syscall(libc::SYS_connect, bad_s, bad_ptr, 110) };
                let cerr = if crc < 0 { last_err() } else { 0 };
                if (crc, cerr) != (-1, libc::EFAULT) {
                    failures.push(format!(
                        "s4 connect(bad_ptr): expected (-1, EFAULT), got ({crc}, {cerr})"
                    ));
                }
                unsafe { libc::close(bad_s) };
            }

            // 5. inotify_add_watch on RW bind mount, symlink follow vs IN_DONT_FOLLOW, and virtual
            //    ancestor.
            {
                let ifd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
                if ifd < 0 {
                    failures.push(format!("s5 inotify_init1 failed: err={}", last_err()));
                } else {
                    let wd = unsafe {
                        libc::inotify_add_watch(ifd, c"/virt_sock/rw".as_ptr(), libc::IN_CREATE)
                    };
                    if wd < 0 {
                        failures.push(format!(
                            "s5 inotify_add_watch(/virt_sock/rw) failed: err={}",
                            last_err()
                        ));
                    } else {
                        if let Err(e) = fs::write("/virt_sock/rw/hello.txt", "hi") {
                            failures.push(format!("s5 write hello.txt failed: {e}"));
                        } else {
                            let mut evbuf = [0u8; 512];
                            let n =
                                unsafe { libc::read(ifd, evbuf.as_mut_ptr().cast(), evbuf.len()) };
                            if n <= 0
                                || !evbuf[..n as usize]
                                    .windows(b"hello.txt".len())
                                    .any(|w| w == b"hello.txt")
                            {
                                failures.push(format!("s5 inotify event missing hello.txt: n={n}"));
                            }
                        }
                    }

                    let wd_sym = unsafe {
                        libc::inotify_add_watch(
                            ifd,
                            c"/virt_sock/rw/dir_link".as_ptr(),
                            libc::IN_CREATE | libc::IN_ONLYDIR,
                        )
                    };
                    if wd_sym < 0 {
                        failures.push(format!(
                            "s5 inotify_add_watch(dir_link follow) failed: err={}",
                            last_err()
                        ));
                    }

                    let wd_nf = unsafe {
                        libc::inotify_add_watch(
                            ifd,
                            c"/virt_sock/rw/dir_link".as_ptr(),
                            libc::IN_CREATE | libc::IN_DONT_FOLLOW | libc::IN_ONLYDIR,
                        )
                    };
                    let nf_err = if wd_nf < 0 { last_err() } else { 0 };
                    if (wd_nf, nf_err) != (-1, libc::ENOTDIR) {
                        failures.push(format!(
                        "s5 inotify_add_watch(dir_link IN_DONT_FOLLOW|IN_ONLYDIR): expected (-1, ENOTDIR), got ({wd_nf}, {nf_err})"
                    ));
                    }

                    let wd_virt = unsafe {
                        libc::inotify_add_watch(ifd, c"/virt_sock".as_ptr(), libc::IN_CREATE)
                    };
                    let virt_err = if wd_virt < 0 { last_err() } else { 0 };
                    if (wd_virt, virt_err) != (-1, libc::EOPNOTSUPP) {
                        failures.push(format!(
                        "s5 inotify_add_watch(/virt_sock): expected (-1, EOPNOTSUPP), got ({wd_virt}, {virt_err})"
                    ));
                    }

                    unsafe { libc::close(ifd) };
                }
            }

            // 6. fanotify_mark (unprivileged FAN_REPORT_FID on Linux 5.13+).
            {
                const FAN_CLASS_NOTIF: u32 = 0x0000_0000;
                const FAN_REPORT_FID: u32 = 0x0000_0200;
                const FAN_MARK_ADD: u32 = 0x0000_0001;
                const FAN_MARK_DONT_FOLLOW: u32 = 0x0000_0004;
                const FAN_MARK_ONLYDIR: u32 = 0x0000_0008;
                const FAN_CREATE: u64 = 0x0000_0100;

                let sys_fanotify_init =
                    mirage::registry::generated::Sysnr::fanotify_init.id() as libc::c_long;
                let sys_fanotify_mark =
                    mirage::registry::generated::Sysnr::fanotify_mark.id() as libc::c_long;

                let ffd = unsafe {
                    libc::syscall(
                        sys_fanotify_init,
                        FAN_CLASS_NOTIF | FAN_REPORT_FID,
                        libc::O_RDONLY | libc::O_CLOEXEC,
                    )
                };
                if ffd >= 0 {
                    let rc = unsafe {
                        libc::syscall(
                            sys_fanotify_mark,
                            ffd,
                            FAN_MARK_ADD,
                            FAN_CREATE,
                            libc::AT_FDCWD,
                            c"/virt_sock/rw".as_ptr(),
                        )
                    };
                    let err = if rc < 0 { last_err() } else { 0 };
                    if (rc, err) != (0, 0) {
                        failures.push(format!(
                            "s6 fanotify_mark(/virt_sock/rw): expected (0, 0), got ({rc}, {err})"
                        ));
                    }

                    let rc = unsafe {
                        libc::syscall(
                            sys_fanotify_mark,
                            ffd,
                            FAN_MARK_ADD | FAN_MARK_DONT_FOLLOW | FAN_MARK_ONLYDIR,
                            FAN_CREATE,
                            libc::AT_FDCWD,
                            c"/virt_sock/rw/dir_link".as_ptr(),
                        )
                    };
                    let err = if rc < 0 { last_err() } else { 0 };
                    if (rc, err) != (-1, libc::ENOTDIR) {
                        failures.push(format!(
                        "s6 fanotify_mark(dir_link DONT_FOLLOW|ONLYDIR): expected (-1, ENOTDIR), got ({rc}, {err})"
                    ));
                    }

                    let rc = unsafe {
                        libc::syscall(
                            sys_fanotify_mark,
                            ffd,
                            FAN_MARK_ADD,
                            FAN_CREATE,
                            libc::AT_FDCWD,
                            c"/virt_sock".as_ptr(),
                        )
                    };
                    let err = if rc < 0 { last_err() } else { 0 };
                    if (rc, err) != (-1, libc::EOPNOTSUPP) {
                        failures.push(format!(
                        "s6 fanotify_mark(/virt_sock): expected (-1, EOPNOTSUPP), got ({rc}, {err})"
                    ));
                    }

                    unsafe { libc::close(ffd as i32) };
                }
            }

            unsafe { libc::munmap(bad_ptr, 4096) };

            if !failures.is_empty() {
                return Err(failures.join("\n"));
            }

            Ok(())
        }
    );
    let _: () = probe(allow_unix_bind)?;

    // Host-side overlay CoW check: lower subdir must not have the socket, upper must.
    assert!(
        !ovl_lower.join("sub/ovl.sock").exists(),
        "lower overlay dir must not receive bound socket"
    );
    if allow_unix_bind {
        assert!(
            ovl_upper.join("sub/ovl.sock").exists(),
            "upper overlay dir must contain bound socket"
        );
    }

    Ok(())
}

/// Complete `AF_UNIX` coverage: `getsockname`, `getpeername`, `accept`/`accept4`,
/// connectionless `SOCK_DGRAM` (`sendto`, `sendmsg`, `sendmmsg`, `recvfrom`,
/// `recvmsg`, `recvmmsg`) address virtualization & reverse-mapping, and
/// `SCM_RIGHTS` FD passing into VFS-tracked `fd_paths`.
#[apply(gauntlet_test)]
fn test_af_unix_dgram_send_recv_socknames_and_scm_rights(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let rw_tmp = tempfile::tempdir()?;
    if !host_allows_unix_bind(rw_tmp.path()) {
        return Ok(());
    }
    let ovl_tmp = tempfile::tempdir()?;
    let ovl_lower = ovl_tmp.path().join("lo");
    let ovl_upper = ovl_tmp.path().join("up");
    fs::create_dir_all(ovl_lower.join("sub"))?;
    fs::write(ovl_lower.join("sub/data.txt"), "from_scm_rights")?;
    fs::create_dir_all(&ovl_upper)?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/vs/rw"),
        host: rw_tmp.path().to_path_buf(),
        mode: Some(AccessMode::ReadWrite),
    });
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/vs/ovl"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower {
                path: ovl_lower.clone(),
            },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: ovl_upper.clone(),
            },
        ],
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let make_unix_addr = |path: &[u8]| -> (libc::sockaddr_un, libc::socklen_t) {
            let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
            for (i, &b) in path.iter().enumerate() {
                addr.sun_path[i] = b as libc::c_char;
            }
            let len = (2 + path.len() + 1) as libc::socklen_t;
            (addr, len)
        };
        let extract_unix_path = |addr: &libc::sockaddr_un, len: libc::socklen_t| -> Vec<u8> {
            let n = (len as usize).saturating_sub(2).min(addr.sun_path.len());
            let raw = unsafe { std::slice::from_raw_parts(addr.sun_path.as_ptr().cast::<u8>(), n) };
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            raw[..end].to_vec()
        };

        let mut failures = Vec::new();

        // 1. Stream getsockname / getpeername / accept4 guest-path reverse mapping.
        {
            let srv = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
            let cli = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
            let (srv_addr, srv_len) = make_unix_addr(b"/vs/rw/srv.sock");
            let (cli_addr, cli_len) = make_unix_addr(b"/vs/rw/cli.sock");

            if unsafe { libc::bind(srv, (&srv_addr as *const libc::sockaddr_un).cast(), srv_len) }
                != 0
            {
                return Err(format!("bind srv failed: {}", last_err()));
            }
            if unsafe { libc::listen(srv, 4) } != 0 {
                return Err(format!("listen srv failed: {}", last_err()));
            }
            if unsafe { libc::bind(cli, (&cli_addr as *const libc::sockaddr_un).cast(), cli_len) }
                != 0
            {
                return Err(format!("bind cli failed: {}", last_err()));
            }

            // getsockname(srv) -> "/vs/rw/srv.sock"
            let mut out: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            let mut out_len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
            if unsafe {
                libc::getsockname(
                    srv,
                    (&mut out as *mut libc::sockaddr_un).cast(),
                    &mut out_len,
                )
            } != 0
            {
                failures.push(format!("getsockname(srv) failed: {}", last_err()));
            } else {
                let got = extract_unix_path(&out, out_len);
                if got != b"/vs/rw/srv.sock" {
                    failures.push(format!(
                        "getsockname(srv): expected /vs/rw/srv.sock, got {:?}",
                        String::from_utf8_lossy(&got)
                    ));
                }
            }

            if unsafe {
                libc::connect(cli, (&srv_addr as *const libc::sockaddr_un).cast(), srv_len)
            } != 0
            {
                return Err(format!("connect cli->srv failed: {}", last_err()));
            }

            // getpeername(cli) -> "/vs/rw/srv.sock"
            let mut peer: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            let mut peer_len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
            if unsafe {
                libc::getpeername(
                    cli,
                    (&mut peer as *mut libc::sockaddr_un).cast(),
                    &mut peer_len,
                )
            } != 0
            {
                failures.push(format!("getpeername(cli) failed: {}", last_err()));
            } else {
                let got = extract_unix_path(&peer, peer_len);
                if got != b"/vs/rw/srv.sock" {
                    failures.push(format!(
                        "getpeername(cli): expected /vs/rw/srv.sock, got {:?}",
                        String::from_utf8_lossy(&got)
                    ));
                }
            }

            // accept4(srv) -> peer addr "/vs/rw/cli.sock"
            let mut acc_addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            let mut acc_len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
            let accepted = unsafe {
                libc::accept4(
                    srv,
                    (&mut acc_addr as *mut libc::sockaddr_un).cast(),
                    &mut acc_len,
                    libc::SOCK_CLOEXEC,
                )
            };
            if accepted < 0 {
                failures.push(format!("accept4 failed: {}", last_err()));
            } else {
                let got = extract_unix_path(&acc_addr, acc_len);
                if got != b"/vs/rw/cli.sock" {
                    failures.push(format!(
                        "accept4(srv): expected /vs/rw/cli.sock, got {:?}",
                        String::from_utf8_lossy(&got)
                    ));
                }
                unsafe { libc::close(accepted) };
            }

            unsafe {
                libc::close(cli);
                libc::close(srv);
            }
        }

        // 2. Connectionless SOCK_DGRAM: sendto / sendmsg / sendmmsg + recvfrom / recvmsg /
        //    recvmmsg.
        {
            let dsrv = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0) };
            let dcli = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0) };
            let (dsrv_addr, dsrv_len) = make_unix_addr(b"/vs/ovl/dgram_srv.sock");
            let (dcli_addr, dcli_len) = make_unix_addr(b"/vs/ovl/dgram_cli.sock");

            if unsafe {
                libc::bind(
                    dsrv,
                    (&dsrv_addr as *const libc::sockaddr_un).cast(),
                    dsrv_len,
                )
            } != 0
            {
                return Err(format!("bind dsrv failed: {}", last_err()));
            }
            if unsafe {
                libc::bind(
                    dcli,
                    (&dcli_addr as *const libc::sockaddr_un).cast(),
                    dcli_len,
                )
            } != 0
            {
                return Err(format!("bind dcli failed: {}", last_err()));
            }

            // 2a. sendto -> recvfrom
            let msg1 = b"via_sendto";
            let n = unsafe {
                libc::sendto(
                    dcli,
                    msg1.as_ptr().cast(),
                    msg1.len(),
                    0,
                    (&dsrv_addr as *const libc::sockaddr_un).cast(),
                    dsrv_len,
                )
            };
            if n != msg1.len() as isize {
                failures.push(format!("sendto failed: n={n}, err={}", last_err()));
            } else {
                let mut buf = [0u8; 32];
                let mut from: libc::sockaddr_un = unsafe { std::mem::zeroed() };
                let mut from_len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
                let rn = unsafe {
                    libc::recvfrom(
                        dsrv,
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                        0,
                        (&mut from as *mut libc::sockaddr_un).cast(),
                        &mut from_len,
                    )
                };
                if rn != msg1.len() as isize || &buf[..msg1.len()] != msg1 {
                    failures.push(format!("recvfrom mismatch: rn={rn}, err={}", last_err()));
                }
                let got = extract_unix_path(&from, from_len);
                if got != b"/vs/ovl/dgram_cli.sock" {
                    failures.push(format!(
                        "recvfrom sender addr: expected /vs/ovl/dgram_cli.sock, got {:?}",
                        String::from_utf8_lossy(&got)
                    ));
                }
            }

            // 2b. sendmsg -> recvmsg
            let mut msg2 = *b"via_sendmsg";
            let mut siov = libc::iovec {
                iov_base: msg2.as_mut_ptr().cast(),
                iov_len: msg2.len(),
            };
            let mut smsg: libc::msghdr = unsafe { std::mem::zeroed() };
            smsg.msg_name = (&dsrv_addr as *const libc::sockaddr_un) as *mut libc::c_void;
            smsg.msg_namelen = dsrv_len;
            smsg.msg_iov = &mut siov;
            smsg.msg_iovlen = 1;
            let n = unsafe { libc::sendmsg(dcli, &smsg, 0) };
            if n != msg2.len() as isize {
                failures.push(format!("sendmsg failed: n={n}, err={}", last_err()));
            } else {
                let mut rbuf = [0u8; 32];
                let mut riov = libc::iovec {
                    iov_base: rbuf.as_mut_ptr().cast(),
                    iov_len: rbuf.len(),
                };
                let mut from: libc::sockaddr_un = unsafe { std::mem::zeroed() };
                let mut rmsg: libc::msghdr = unsafe { std::mem::zeroed() };
                rmsg.msg_name = (&mut from as *mut libc::sockaddr_un).cast();
                rmsg.msg_namelen = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
                rmsg.msg_iov = &mut riov;
                rmsg.msg_iovlen = 1;
                let rn = unsafe { libc::recvmsg(dsrv, &mut rmsg, 0) };
                if rn != msg2.len() as isize || rbuf[..msg2.len()] != msg2 {
                    failures.push(format!("recvmsg mismatch: rn={rn}, err={}", last_err()));
                }
                let got = extract_unix_path(&from, rmsg.msg_namelen);
                if got != b"/vs/ovl/dgram_cli.sock" {
                    failures.push(format!(
                        "recvmsg sender addr: expected /vs/ovl/dgram_cli.sock, got {:?}",
                        String::from_utf8_lossy(&got)
                    ));
                }
            }

            // 2c. sendmmsg -> recvmmsg
            let mut m1 = *b"mmsg1";
            let mut m2 = *b"mmsg2";
            let mut iov1 = libc::iovec {
                iov_base: m1.as_mut_ptr().cast(),
                iov_len: m1.len(),
            };
            let mut iov2 = libc::iovec {
                iov_base: m2.as_mut_ptr().cast(),
                iov_len: m2.len(),
            };
            let mut smmsgs: [libc::mmsghdr; 2] = unsafe { std::mem::zeroed() };
            smmsgs[0].msg_hdr.msg_name =
                (&dsrv_addr as *const libc::sockaddr_un) as *mut libc::c_void;
            smmsgs[0].msg_hdr.msg_namelen = dsrv_len;
            smmsgs[0].msg_hdr.msg_iov = &mut iov1;
            smmsgs[0].msg_hdr.msg_iovlen = 1;
            smmsgs[1].msg_hdr.msg_name =
                (&dsrv_addr as *const libc::sockaddr_un) as *mut libc::c_void;
            smmsgs[1].msg_hdr.msg_namelen = dsrv_len;
            smmsgs[1].msg_hdr.msg_iov = &mut iov2;
            smmsgs[1].msg_hdr.msg_iovlen = 1;

            let sys_sendmmsg = mirage::registry::generated::Sysnr::sendmmsg.id() as libc::c_long;
            let sys_recvmmsg = mirage::registry::generated::Sysnr::recvmmsg.id() as libc::c_long;
            let sent =
                unsafe { libc::syscall(sys_sendmmsg, dcli, smmsgs.as_mut_ptr(), 2u32, 0i32) };
            if sent != 2 || smmsgs[0].msg_len != 5 || smmsgs[1].msg_len != 5 {
                failures.push(format!(
                    "sendmmsg failed: sent={sent}, lens=({}, {}), err={}",
                    smmsgs[0].msg_len,
                    smmsgs[1].msg_len,
                    last_err()
                ));
            } else {
                let mut r1 = [0u8; 16];
                let mut r2 = [0u8; 16];
                let mut riov1 = libc::iovec {
                    iov_base: r1.as_mut_ptr().cast(),
                    iov_len: r1.len(),
                };
                let mut riov2 = libc::iovec {
                    iov_base: r2.as_mut_ptr().cast(),
                    iov_len: r2.len(),
                };
                let mut f1: libc::sockaddr_un = unsafe { std::mem::zeroed() };
                let mut f2: libc::sockaddr_un = unsafe { std::mem::zeroed() };
                let mut rmmsgs: [libc::mmsghdr; 2] = unsafe { std::mem::zeroed() };
                rmmsgs[0].msg_hdr.msg_name = (&mut f1 as *mut libc::sockaddr_un).cast();
                rmmsgs[0].msg_hdr.msg_namelen =
                    std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
                rmmsgs[0].msg_hdr.msg_iov = &mut riov1;
                rmmsgs[0].msg_hdr.msg_iovlen = 1;
                rmmsgs[1].msg_hdr.msg_name = (&mut f2 as *mut libc::sockaddr_un).cast();
                rmmsgs[1].msg_hdr.msg_namelen =
                    std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
                rmmsgs[1].msg_hdr.msg_iov = &mut riov2;
                rmmsgs[1].msg_hdr.msg_iovlen = 1;

                let recvd = unsafe {
                    libc::syscall(
                        sys_recvmmsg,
                        dsrv,
                        rmmsgs.as_mut_ptr(),
                        2u32,
                        libc::MSG_DONTWAIT,
                        std::ptr::null::<libc::timespec>(),
                    )
                };
                if recvd != 2 || &r1[..5] != b"mmsg1" || &r2[..5] != b"mmsg2" {
                    failures.push(format!(
                        "recvmmsg mismatch: recvd={recvd}, err={}",
                        last_err()
                    ));
                } else {
                    for (idx, (addr, len)) in [
                        (&f1, rmmsgs[0].msg_hdr.msg_namelen),
                        (&f2, rmmsgs[1].msg_hdr.msg_namelen),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        let got = extract_unix_path(addr, len);
                        if got != b"/vs/ovl/dgram_cli.sock" {
                            failures.push(format!(
                                "recvmmsg[{idx}] sender addr: expected /vs/ovl/dgram_cli.sock, got {:?}",
                                String::from_utf8_lossy(&got)
                            ));
                        }
                    }
                }
            }

            unsafe {
                libc::close(dcli);
                libc::close(dsrv);
            }
        }

        // 3. SCM_RIGHTS FD passing: received directory FD must be tracked in fd_paths.
        {
            let mut sp = [0i32; 2];
            if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sp.as_mut_ptr()) }
                != 0
            {
                return Err(format!("socketpair failed: {}", last_err()));
            }
            let dir_fd =
                unsafe { libc::open(c"/vs/ovl/sub".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
            if dir_fd < 0 {
                return Err(format!("open(/vs/ovl/sub) failed: {}", last_err()));
            }

            let mut dummy = [b'X'; 1];
            let mut siov = libc::iovec {
                iov_base: dummy.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut cbuf = [0u8; 64];
            let mut smsg: libc::msghdr = unsafe { std::mem::zeroed() };
            smsg.msg_iov = &mut siov;
            smsg.msg_iovlen = 1;
            smsg.msg_control = cbuf.as_mut_ptr().cast();
            smsg.msg_controllen =
                unsafe { libc::CMSG_SPACE(std::mem::size_of::<i32>() as u32) } as _;
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&smsg);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<i32>() as u32) as _;
                std::ptr::copy_nonoverlapping(
                    (&dir_fd as *const i32).cast::<u8>(),
                    libc::CMSG_DATA(cmsg),
                    std::mem::size_of::<i32>(),
                );
            }
            let sn = unsafe { libc::sendmsg(sp[0], &smsg, 0) };
            unsafe { libc::close(dir_fd) };
            if sn != 1 {
                failures.push(format!(
                    "sendmsg(SCM_RIGHTS) failed: sn={sn}, err={}",
                    last_err()
                ));
            } else {
                let mut rdummy = [0u8; 1];
                let mut riov = libc::iovec {
                    iov_base: rdummy.as_mut_ptr().cast(),
                    iov_len: 1,
                };
                let mut rcbuf = [0u8; 64];
                let mut rmsg: libc::msghdr = unsafe { std::mem::zeroed() };
                rmsg.msg_iov = &mut riov;
                rmsg.msg_iovlen = 1;
                rmsg.msg_control = rcbuf.as_mut_ptr().cast();
                rmsg.msg_controllen = rcbuf.len() as _;
                let rn = unsafe { libc::recvmsg(sp[1], &mut rmsg, 0) };
                if rn != 1 {
                    failures.push(format!(
                        "recvmsg(SCM_RIGHTS) failed: rn={rn}, err={}",
                        last_err()
                    ));
                } else {
                    let mut recv_fd = -1i32;
                    unsafe {
                        let cmsg = libc::CMSG_FIRSTHDR(&rmsg);
                        if !cmsg.is_null()
                            && (*cmsg).cmsg_level == libc::SOL_SOCKET
                            && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                        {
                            std::ptr::copy_nonoverlapping(
                                libc::CMSG_DATA(cmsg),
                                (&mut recv_fd as *mut i32).cast::<u8>(),
                                std::mem::size_of::<i32>(),
                            );
                        }
                    }
                    if recv_fd < 0 {
                        failures.push("recvmsg(SCM_RIGHTS): did not receive FD".into());
                    } else {
                        let link_target = fs::read_link(format!("/proc/self/fd/{recv_fd}"));
                        match link_target {
                            Ok(p) if p == std::path::Path::new("/vs/ovl/sub") => {}
                            other => failures.push(format!(
                                "SCM_RIGHTS readlink(/proc/self/fd/{recv_fd}): expected /vs/ovl/sub, got {other:?}"
                            )),
                        }
                        let file_fd =
                            unsafe { libc::openat(recv_fd, c"data.txt".as_ptr(), libc::O_RDONLY) };
                        if file_fd < 0 {
                            failures.push(format!(
                                "openat(SCM_RIGHTS recv_fd, data.txt) failed: {}",
                                last_err()
                            ));
                        } else {
                            let mut content = [0u8; 32];
                            let n = unsafe {
                                libc::read(file_fd, content.as_mut_ptr().cast(), content.len())
                            };
                            unsafe { libc::close(file_fd) };
                            if n != 15 || &content[..15] != b"from_scm_rights" {
                                failures.push(format!(
                                    "openat(SCM_RIGHTS recv_fd, data.txt) read wrong bytes: n={n}"
                                ));
                            }
                        }
                        unsafe { libc::close(recv_fd) };
                    }
                }
            }
            unsafe {
                libc::close(sp[0]);
                libc::close(sp[1]);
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

/// Kernel-backed virtual ancestor FDs (`/dev/null`), zero FD collision
/// with pipes/sockets, `dup2(synth, pipe)` EOF, `fcntl(F_GETFD/F_SETFD/F_GETFL)`,
/// `fchdir(synth_fd)`, `O_CLOEXEC` pruning on `execve` (no ghost FD hijack),
/// and shared open-file-description `readdir` offset across `dup`.
#[apply(gauntlet_test)]
fn test_synthetic_fd_kernel_backed_cloexec_fchdir_dup_shared_offset(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let ovl_lower = ovl_tmp.path().join("lo");
    let ovl_upper = ovl_tmp.path().join("up");
    fs::create_dir_all(&ovl_lower)?;
    fs::create_dir_all(&ovl_upper)?;
    for i in 1..=6 {
        fs::write(ovl_lower.join(format!("entry_{i:02}.txt")), format!("v{i}"))?;
    }

    let virt_sub = tempfile::tempdir()?;
    fs::write(virt_sub.path().join("file.txt"), "virt_ok")?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/work_s9"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower {
                path: ovl_lower.clone(),
            },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: ovl_upper.clone(),
            },
        ],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/virt_s9/sub"),
        host: virt_sub.path().to_path_buf(),
        mode: Some(AccessMode::ReadOnly),
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/virt_s9/sub2"),
        host: virt_sub.path().to_path_buf(),
        mode: Some(AccessMode::ReadOnly),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let mut failures = Vec::new();

        // 1. No FD collision between pipe() and open("/virt_s9")
        let mut p = [-1i32; 2];
        if unsafe { libc::pipe(p.as_mut_ptr()) } != 0 {
            return Err(format!("pipe failed: {}", last_err()));
        }
        let synth_fd = unsafe {
            libc::open(
                c"/virt_s9".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if synth_fd < 0 {
            failures.push(format!("open(/virt_s9) failed: {}", last_err()));
        } else {
            if synth_fd == p[0] || synth_fd == p[1] {
                failures.push(format!(
                    "synth_fd ({synth_fd}) collided with pipe FDs ({}, {})",
                    p[0], p[1]
                ));
            }
            // Write/read pipe to confirm pipe FDs remain unharmed
            let msg = b"pipeok";
            let wn = unsafe { libc::write(p[1], msg.as_ptr().cast(), msg.len()) };
            let mut rbuf = [0u8; 16];
            let rn = unsafe { libc::read(p[0], rbuf.as_mut_ptr().cast(), rbuf.len()) };
            if wn != 6 || rn != 6 || &rbuf[..6] != b"pipeok" {
                failures.push(format!(
                    "pipe I/O corrupted after synth open: wn={wn} rn={rn}"
                ));
            }

            // 2. fcntl(F_GETFD / F_SETFD / F_GETFL) on synth_fd
            let fd_flags = unsafe { libc::fcntl(synth_fd, libc::F_GETFD) };
            if fd_flags < 0 || (fd_flags & libc::FD_CLOEXEC) == 0 {
                failures.push(format!(
                    "fcntl(synth_fd, F_GETFD): expected FD_CLOEXEC, got {fd_flags} (err={})",
                    last_err()
                ));
            }
            if unsafe { libc::fcntl(synth_fd, libc::F_SETFD, 0) } != 0 {
                failures.push(format!(
                    "fcntl(synth_fd, F_SETFD, 0) failed: {}",
                    last_err()
                ));
            } else {
                let fd_flags2 = unsafe { libc::fcntl(synth_fd, libc::F_GETFD) };
                if fd_flags2 != 0 {
                    failures.push(format!(
                        "fcntl(synth_fd, F_GETFD) after clear: expected 0, got {fd_flags2}"
                    ));
                }
            }
            let _ = unsafe { libc::fcntl(synth_fd, libc::F_SETFD, libc::FD_CLOEXEC) };
            let fl = unsafe { libc::fcntl(synth_fd, libc::F_GETFL) };
            if fl < 0 || (fl & libc::O_ACCMODE) != libc::O_RDONLY {
                failures.push(format!(
                    "fcntl(synth_fd, F_GETFL): expected O_RDONLY, got {fl:#x} (err={})",
                    last_err()
                ));
            }

            // 3. dup2(synth_fd, p[1]) must close p[1] so read(p[0]) gets EOF (0) immediately!
            let d2 = unsafe { libc::dup2(synth_fd, p[1]) };
            if d2 != p[1] {
                failures.push(format!(
                    "dup2(synth_fd, p[1]) failed: d2={d2}, err={}",
                    last_err()
                ));
            } else {
                // Set O_NONBLOCK on p[0] so if p[1] leaked open, read returns EAGAIN instead of
                // hanging.
                unsafe {
                    let cur = libc::fcntl(p[0], libc::F_GETFL);
                    libc::fcntl(p[0], libc::F_SETFL, cur | libc::O_NONBLOCK);
                }
                let mut eof_buf = [0u8; 8];
                let eof_n = unsafe { libc::read(p[0], eof_buf.as_mut_ptr().cast(), eof_buf.len()) };
                if eof_n != 0 {
                    failures.push(format!(
                        "dup2(synth_fd, pipe_w) did not close pipe_w: read(pipe_r)={eof_n}, err={}",
                        last_err()
                    ));
                }
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(p[1], &mut st) } != 0
                    || (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
                {
                    failures.push(format!(
                        "fstat(dup2 target) expected virtual dir, err={}",
                        last_err()
                    ));
                }
            }

            // 4. fchdir(synth_fd) + getcwd() + relative openat
            let saved_cwd =
                std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("/"));
            if unsafe { libc::fchdir(synth_fd) } != 0 {
                failures.push(format!("fchdir(synth_fd) failed: {}", last_err()));
            } else {
                let cwd = std::env::current_dir().unwrap_or_default();
                if cwd != std::path::Path::new("/virt_s9") {
                    failures.push(format!(
                        "getcwd after fchdir(synth_fd): expected /virt_s9, got {}",
                        cwd.display()
                    ));
                }
                match fs::read_to_string("sub/file.txt") {
                    Ok(s) if s == "virt_ok" => {}
                    other => failures.push(format!(
                        "relative read after fchdir(synth_fd): expected virt_ok, got {other:?}"
                    )),
                }
                let _ = std::env::set_current_dir(&saved_cwd);
            }

            // 5. O_CLOEXEC pruning on execve: open synth_fd (O_CLOEXEC) at a known low FD, execve a
            //    child shell that opens `/work_s9/entry_01.txt` (reusing that FD number) and
            //    verifies it reads `v1` (not hijacked by stale synthetic FD).
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                unsafe {
                    libc::close(p[0]);
                    libc::close(p[1]);
                }
                let target_fd = 3;
                if synth_fd != target_fd {
                    let sys_dup3 = mirage::registry::generated::Sysnr::dup3.id() as libc::c_long;
                    unsafe {
                        libc::syscall(sys_dup3, synth_fd, target_fd, libc::O_CLOEXEC);
                        libc::close(synth_fd);
                    }
                } else {
                    unsafe { libc::fcntl(target_fd, libc::F_SETFD, libc::FD_CLOEXEC) };
                }
                let argv: [*const libc::c_char; 4] = [
                    c"/bin/sh".as_ptr(),
                    c"-c".as_ptr(),
                    c"exec 3</work_s9/entry_01.txt && [ \"$(readlink /proc/self/fd/3)\" = \"/work_s9/entry_01.txt\" ] && [ \"$(cat <&3)\" = \"v1\" ]".as_ptr(),
                    std::ptr::null(),
                ];
                let envp: [*const libc::c_char; 2] =
                    [c"PATH=/usr/bin:/bin".as_ptr(), std::ptr::null()];
                unsafe {
                    libc::execve(c"/bin/sh".as_ptr(), argv.as_ptr(), envp.as_ptr());
                    libc::_exit(99);
                }
            }
            let mut st = 0i32;
            unsafe { libc::waitpid(pid, &mut st, 0) };
            if !libc::WIFEXITED(st) || libc::WEXITSTATUS(st) != 0 {
                failures.push(format!(
                    "O_CLOEXEC ghost FD check across execve failed: st={st:#x} (exit={})",
                    libc::WEXITSTATUS(st)
                ));
            }

            unsafe { libc::close(synth_fd) };
        }
        unsafe {
            libc::close(p[0]);
            libc::close(p[1]);
        }

        // 6. dup(dirfd) shares readdir offset & seek position (open file description semantics).
        let d1 = unsafe { libc::open(c"/work_s9".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if d1 < 0 {
            failures.push(format!("open(/work_s9) failed: {}", last_err()));
        } else {
            let d2 = unsafe { libc::dup(d1) };
            if d2 < 0 {
                failures.push(format!("dup(d1) failed: {}", last_err()));
            } else {
                let sys_getdents64 =
                    mirage::registry::generated::Sysnr::getdents64.id() as libc::c_long;
                let parse_names = |buf: &[u8]| -> Vec<String> {
                    let mut names = Vec::new();
                    let mut off = 0usize;
                    while off + 19 <= buf.len() {
                        let reclen = u16::from_ne_bytes([buf[off + 16], buf[off + 17]]) as usize;
                        if reclen == 0 || off + reclen > buf.len() {
                            break;
                        }
                        let name_slice = &buf[off + 19..off + reclen];
                        let end = name_slice
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(name_slice.len());
                        names.push(String::from_utf8_lossy(&name_slice[..end]).into_owned());
                        off += reclen;
                    }
                    names
                };

                // Read 1-2 entries via d1 using a small buffer (64 bytes), then read
                // the rest via d2.
                let mut seen = Vec::new();
                let mut small = [0u8; 64];
                let n1 =
                    unsafe { libc::syscall(sys_getdents64, d1, small.as_mut_ptr(), small.len()) };
                if n1 <= 0 {
                    failures.push(format!("getdents64(d1) first chunk failed: n1={n1}"));
                } else {
                    seen.extend(parse_names(&small[..n1 as usize]));
                    let off1 = unsafe { libc::lseek(d1, 0, libc::SEEK_CUR) };
                    let off2 = unsafe { libc::lseek(d2, 0, libc::SEEK_CUR) };
                    if off1 <= 0 || off1 != off2 {
                        failures.push(format!(
                            "dup(dirfd) SEEK_CUR mismatch after d1 read: off1={off1}, off2={off2}"
                        ));
                    }

                    // Drain remaining entries via d2.
                    let mut big = [0u8; 4096];
                    loop {
                        let n = unsafe {
                            libc::syscall(sys_getdents64, d2, big.as_mut_ptr(), big.len())
                        };
                        if n < 0 {
                            failures.push(format!("getdents64(d2) failed: {}", last_err()));
                            break;
                        }
                        if n == 0 {
                            break;
                        }
                        seen.extend(parse_names(&big[..n as usize]));
                    }

                    let unique: std::collections::HashSet<&String> = seen.iter().collect();
                    if unique.len() != seen.len() || seen.len() != 8 {
                        failures.push(format!(
                            "dup(dirfd) combined entries mismatch (expected 8 unique, got {} total / {} unique): {:?}",
                            seen.len(),
                            unique.len(),
                            seen
                        ));
                    }

                    // Rewinding via d2 must also rewind d1!
                    if unsafe { libc::lseek(d2, 0, libc::SEEK_SET) } != 0 {
                        failures.push(format!("lseek(d2, 0, SEEK_SET) failed: {}", last_err()));
                    } else {
                        let n_again = unsafe {
                            libc::syscall(sys_getdents64, d1, big.as_mut_ptr(), big.len())
                        };
                        if n_again <= 0 {
                            failures.push(format!(
                                "getdents64(d1) after lseek(d2, 0, SEEK_SET) returned {n_again}"
                            ));
                        }
                    }
                }
                unsafe { libc::close(d2) };
            }
            unsafe { libc::close(d1) };
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// `O_RDONLY` FDs on overlay lower files must trigger CoW protection (never
/// mutating the host lower layer) on `fchmod`, `fsetxattr`, `fremovexattr`,
/// `utimensat(fd, NULL, ...)`, and `fchmodat2(fd, "", ..., AT_EMPTY_PATH)`
/// while keeping `fstat(fd)` coherent; `O_PATH` FDs and invalid FDs (`fchown(-1)`)
/// must return `EBADF`; open-but-unlinked writable FDs must succeed on
/// `ftruncate`/`fchmod` instead of returning `ENOENT`.
#[apply(gauntlet_test)]
fn test_lower_fd_cow_protection_unlinked_fd_and_fchown_ebadf(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let tmp = tempfile::tempdir()?;
    let lo = tmp.path().join("lo");
    let up = tmp.path().join("up");
    fs::create_dir_all(&lo)?;
    fs::create_dir_all(&up)?;

    let lo_f = lo.join("lo.txt");
    fs::write(&lo_f, "immutable_lower")?;
    fs::set_permissions(&lo_f, fs::Permissions::from_mode(0o644))?;
    let lo_mtime_before = fs::symlink_metadata(&lo_f)?.mtime();

    // Probe xattr support on tmpfs/host FS.
    let probe_f = tmp.path().join("xattr_probe");
    fs::write(&probe_f, "x")?;
    let probe_c = std::ffi::CString::new(probe_f.to_str().unwrap()).unwrap();
    let xattr_supported = unsafe {
        libc::lsetxattr(
            probe_c.as_ptr(),
            c"user.s15_probe".as_ptr(),
            c"ok".as_ptr().cast(),
            2,
            0,
        )
    } == 0;

    fs::write(lo.join("opath.txt"), "opath_lo")?;
    fs::write(lo.join("unlinked_rw.txt"), "0123456789")?;
    fs::write(lo.join("unlinked_lo.txt"), "unlinked_lower")?;
    fs::set_permissions(
        lo.join("unlinked_lo.txt"),
        fs::Permissions::from_mode(0o644),
    )?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s15"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lo.clone() },
            mirage::tracer::vfs::OverlayLayer::Upper { path: up.clone() },
        ],
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(
        &mirage,
        |xattr_supported: bool| -> GuestResult<(), String> {
            let mut failures = Vec::new();
            let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
            // Invoke raw `SYS_utimensat` for NULL-path calls because glibc's
            // `utimensat(2)` wrapper may reject `pathname == NULL` in userspace
            // with `EINVAL` before issuing the syscall (whereas the Linux kernel
            // ABI and `futimens(3)` pass `NULL` through).
            let sys_utimensat = mirage::registry::generated::Sysnr::utimensat.id() as libc::c_long;

            // 1. O_RDONLY lower FD: fchmod, utimensat(fd, NULL), fsetxattr, fgetxattr,
            //    fremovexattr.
            let fd = unsafe { libc::open(c"/ovl_s15/lo.txt".as_ptr(), libc::O_RDONLY) };
            if fd < 0 {
                return Err(format!("open lo.txt failed: {}", last_err()));
            }

            // Invalid flags on utimensat(fd, NULL, ...) -> EINVAL.
            let rc_bad_ut = unsafe {
                libc::syscall(
                    sys_utimensat,
                    fd,
                    std::ptr::null::<libc::c_char>(),
                    std::ptr::null::<libc::timespec>(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc_bad_ut != -1 || last_err() != libc::EINVAL {
                failures.push(format!(
                "utimensat(fd, NULL, AT_SYMLINK_NOFOLLOW): expected (-1, EINVAL), got ({rc_bad_ut}, {})",
                last_err()
            ));
            }

            if unsafe { libc::fchmod(fd, 0o600) } != 0 {
                failures.push(format!("fchmod(lower_rd_fd, 0600) failed: {}", last_err()));
            }

            let target_ts = [
                libc::timespec {
                    tv_sec: 1_550_000_000,
                    tv_nsec: 0,
                },
                libc::timespec {
                    tv_sec: 1_550_000_000,
                    tv_nsec: 0,
                },
            ];
            if unsafe {
                libc::syscall(
                    sys_utimensat,
                    fd,
                    std::ptr::null::<libc::c_char>(),
                    target_ts.as_ptr(),
                    0,
                )
            } != 0
            {
                failures.push(format!(
                    "utimensat(lower_rd_fd, NULL) failed: {}",
                    last_err()
                ));
            }

            // Both stat(path) and fstat(fd) must reflect the copied-up mode and mtime!
            if let Ok(st_path) = fs::symlink_metadata("/ovl_s15/lo.txt") {
                if (st_path.mode() & 0o777) != 0o600 || st_path.mtime() != 1_550_000_000 {
                    failures.push(format!(
                        "stat(/ovl_s15/lo.txt) mismatch: mode={:#o} mtime={}",
                        st_path.mode() & 0o777,
                        st_path.mtime()
                    ));
                }
            } else {
                failures.push("stat(/ovl_s15/lo.txt) failed after fchmod".into());
            }
            let mut fst: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(fd, &mut fst) } != 0 {
                failures.push(format!("fstat(lower_rd_fd) failed: {}", last_err()));
            } else if ((fst.st_mode as u32) & 0o777) != 0o600 || fst.st_mtime != 1_550_000_000 {
                failures.push(format!(
                    "fstat(lower_rd_fd) stale after CoW: mode={:#o} mtime={}",
                    (fst.st_mode as u32) & 0o777,
                    fst.st_mtime
                ));
            }

            if xattr_supported {
                if unsafe {
                    libc::fsetxattr(
                        fd,
                        c"user.s15_key".as_ptr(),
                        c"cow_val".as_ptr().cast(),
                        7,
                        0,
                    )
                } != 0
                {
                    failures.push(format!("fsetxattr(lower_rd_fd) failed: {}", last_err()));
                } else {
                    let mut xbuf = [0u8; 16];
                    let xn = unsafe {
                        libc::fgetxattr(fd, c"user.s15_key".as_ptr(), xbuf.as_mut_ptr().cast(), 16)
                    };
                    if xn != 7 || &xbuf[..7] != b"cow_val" {
                        failures.push(format!(
                            "fgetxattr(lower_rd_fd) after fsetxattr: xn={xn} err={}",
                            last_err()
                        ));
                    }
                    if unsafe { libc::fremovexattr(fd, c"user.s15_key".as_ptr()) } != 0 {
                        failures.push(format!("fremovexattr(lower_rd_fd) failed: {}", last_err()));
                    }
                }
            }
            unsafe { libc::close(fd) };

            // 2. O_PATH FD must return EBADF on raw fchmod/fchown/utimensat without copy-up.
            //    (Invoke raw syscalls directly because musl's `libc::fchmod`/`fchown` wrappers
            //    catch EBADF and fall back to `/proc/self/fd/<N>`.)
            let sys_fchmod = mirage::registry::generated::Sysnr::fchmod.id() as libc::c_long;
            let sys_fchown = mirage::registry::generated::Sysnr::fchown.id() as libc::c_long;
            let opath_fd = unsafe { libc::open(c"/ovl_s15/opath.txt".as_ptr(), libc::O_PATH) };
            if opath_fd < 0 {
                failures.push(format!("open O_PATH failed: {}", last_err()));
            } else {
                let rc1 = unsafe { libc::syscall(sys_fchmod, opath_fd, 0o600) };
                if rc1 != -1 || last_err() != libc::EBADF {
                    failures.push(format!(
                        "fchmod(O_PATH): expected EBADF, got ({rc1}, {})",
                        last_err()
                    ));
                }
                let rc2 = unsafe { libc::syscall(sys_fchown, opath_fd, 0, 0) };
                if rc2 != -1 || last_err() != libc::EBADF {
                    failures.push(format!(
                        "fchown(O_PATH): expected EBADF, got ({rc2}, {})",
                        last_err()
                    ));
                }
                let rc3 = unsafe {
                    libc::syscall(
                        sys_utimensat,
                        opath_fd,
                        std::ptr::null::<libc::c_char>(),
                        std::ptr::null::<libc::timespec>(),
                        0,
                    )
                };
                if rc3 != -1 || last_err() != libc::EBADF {
                    failures.push(format!(
                        "utimensat(O_PATH, NULL): expected EBADF, got ({rc3}, {})",
                        last_err()
                    ));
                }
                unsafe { libc::close(opath_fd) };
            }

            // 3. Open-but-unlinked writable FD succeeds on ftruncate & fchmod (not ENOENT!).
            let ufd = unsafe { libc::open(c"/ovl_s15/unlinked_rw.txt".as_ptr(), libc::O_RDWR) };
            if ufd < 0 {
                failures.push(format!("open unlinked_rw failed: {}", last_err()));
            } else {
                if let Err(e) = fs::remove_file("/ovl_s15/unlinked_rw.txt") {
                    failures.push(format!("unlink unlinked_rw failed: {e}"));
                }
                if unsafe { libc::ftruncate(ufd, 4) } != 0 {
                    failures.push(format!(
                        "ftruncate on open-but-unlinked writable FD failed: {}",
                        last_err()
                    ));
                }
                if unsafe { libc::fchmod(ufd, 0o600) } != 0 {
                    failures.push(format!(
                        "fchmod on open-but-unlinked writable FD failed: {}",
                        last_err()
                    ));
                }
                unsafe { libc::close(ufd) };
            }

            // 4. Open-but-unlinked O_RDONLY lower FD: fchmod must neither mutate lower nor
            //    resurrect.
            let lfd = unsafe { libc::open(c"/ovl_s15/unlinked_lo.txt".as_ptr(), libc::O_RDONLY) };
            if lfd >= 0 {
                let _ = fs::remove_file("/ovl_s15/unlinked_lo.txt");
                let _ = unsafe { libc::fchmod(lfd, 0o600) };
                unsafe { libc::close(lfd) };
                if std::path::Path::new("/ovl_s15/unlinked_lo.txt").exists() {
                    failures
                        .push("fchmod on unlinked lower FD resurrected unlinked_lo.txt!".into());
                }
            }

            // 5. fchown(-1, 0, 0) must fail EBADF (not succeed!).
            let rc_bad = unsafe { libc::fchown(-1, 0, 0) };
            if rc_bad != -1 || last_err() != libc::EBADF {
                failures.push(format!(
                    "fchown(-1, 0, 0): expected (-1, EBADF), got ({rc_bad}, {})",
                    last_err()
                ));
            }

            if !failures.is_empty() {
                return Err(failures.join("\n"));
            }
            Ok(())
        }
    );
    let _: () = probe(xattr_supported)?;

    // Lower host layer must be 100% untouched!
    let lo_after = fs::symlink_metadata(&lo_f)?;
    assert_eq!(
        lo_after.mode() & 0o777,
        0o644,
        "lower lo.txt mode was mutated!"
    );
    assert_eq!(
        lo_after.mtime(),
        lo_mtime_before,
        "lower lo.txt mtime was mutated!"
    );
    assert!(
        !up.join("opath.txt").exists(),
        "O_PATH EBADF must not copy up lower file"
    );
    assert_eq!(
        fs::symlink_metadata(lo.join("unlinked_lo.txt"))?.mode() & 0o777,
        0o644,
        "lower unlinked_lo.txt mode was mutated!"
    );
    Ok(())
}
