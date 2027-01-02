use std::{
    fs::{self, write},
    io,
};

use crate::{GAUNTLET_ENV, gauntlet_lib_test, gauntlet_test};
use gauntlet::{Result, *};
use mirage::AccessMode;
use nix::errno::Errno;
use rstest::rstest;
use rstest_reuse::apply;

/// close_range operates on file descriptors, not paths, so it passes through
/// to the host kernel. These tests verify that the syscall interception works
/// correctly and returns expected values.
#[apply(gauntlet_test)]
fn test_close_range_basic(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !caps::supports_close_range() {
        return Ok(()); // kernel < 5.9: close_range returns ENOSYS
    }
    gauntlet
        .run_scout("close_range 100 110 0".args())
        .ok()
        .stdout(|o| o.line("close_range(100, 110, 0) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_close_range_fd_tracking(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !caps::supports_close_range() || !caps::supports_openat2() {
        return Ok(()); // needs close_range (5.9+) and openat2 (5.6+)
    }
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", None, |_| Ok(()));

    let work = gauntlet.bind("/work");

    let test_file = work.join("close_range_test.txt");
    write(&test_file, "test content")?;

    let result = gauntlet
        .run_scout("openat2 /work/close_range_test.txt 66".args())
        .ok();

    let fd = result
        .capture
        .stdout
        .single_match_single_capture(r"FD: (\d+)");

    gauntlet.run_scout(["close_range", &fd, &fd, "0"]).ok();

    gauntlet
        .run_scout("openat --dirfd 1000000 /nonexistent".args())
        .errno(Errno::EBADF)
        .stdout(|o| o.contains("EBADF"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_close_range_cloexec_flag(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !caps::supports_close_range() {
        return Ok(()); // kernel < 5.9: close_range returns ENOSYS
    }
    gauntlet
        .run_scout("close_range 100 110 4".args())
        .ok()
        .stdout(|o| o.line("close_range(100, 110, 4) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_close_range_unshare_flag(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !caps::supports_close_range() {
        return Ok(()); // kernel < 5.9: close_range returns ENOSYS
    }
    gauntlet
        .run_scout("close_range 100 110 2".args())
        .ok()
        .stdout(|o| o.line("close_range(100, 110, 2) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_close_range_error_isolation(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !caps::supports_close_range() {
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
    gauntlet.run_sh(script).ok();

    let work = gauntlet.overlay("/work");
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
#[apply(gauntlet_lib_test)]
fn test_dup2_dup3_overwrite_cleans_up_readdir_and_synthetic_fd(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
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
    gauntlet_probe!(&gauntlet, |p| {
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
            let names_a = p.read_dir_entries_fd(fd_a)?;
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
            let after = p.read_dir_entries_fd(fd_a)?;
            if !after.iter().any(|n| n == "only_in_b.txt")
                || !after.iter().any(|n| n == "regular.txt")
                || after.iter().any(|n| n == "only_in_a.txt")
            {
                p.fail(format!(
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
            let _ = p.read_dir_entries_fd(dir_fd)?;
            let res = unsafe { sys::dup3(file_fd, dir_fd, libc::O_CLOEXEC) };
            if res != Ok(dir_fd as i64) {
                return Err(format!(
                    "scenario 2 dup3({file_fd}, {dir_fd}, O_CLOEXEC) returned {res:?}"
                ));
            }
            let end = unsafe { libc::lseek(dir_fd, 0, libc::SEEK_END) };
            if end != 11 {
                p.fail(format!(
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
            let synth_slot = p.find_unused_fd(200);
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
                p.fail(format!(
                    "scenario 3 dup2(file_fd, synth_fd) stale synthetic_fds: fstat rc={fstat_rc}, mode={:#o}, size={}",
                    st_after.st_mode, st_after.st_size
                ));
            }
            let mut rbuf = [0u8; 11];
            let n = unsafe { libc::read(synth_slot, rbuf.as_mut_ptr().cast(), rbuf.len()) };
            if n != 11 || &rbuf != b"hello world" {
                p.fail(format!(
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
            let _ = p.read_dir_entries_fd(fd_self)?;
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
            let remaining = p.read_dir_entries_fd(fd_self)?;
            if pos_after != pos_before || !remaining.is_empty() {
                p.fail(format!(
                    "scenario 4 dup2(fd, fd) did not preserve session: pos_before={pos_before}, pos_after={pos_after}, remaining={remaining:?}"
                ));
            }
            unsafe { libc::close(fd_self) };
        }

        // Scenario 5: synthetic old_fd edge cases (dup3 EINVAL validation + dup2(synth, dir_fd)
        // stale session).
        {
            let synth_src = p.find_unused_fd(201);
            let synth_bad_target = p.find_unused_fd(synth_src + 1);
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
            p.expect_sys_err("scenario 5 dup3(synth, synth, 0)", Errno::EINVAL, unsafe {
                sys::dup3(synth_src, synth_src, 0)
            });
            p.expect_sys_err(
                &format!("scenario 5 dup3(synth, {synth_bad_target}, 0x1234)"),
                Errno::EINVAL,
                unsafe { sys::dup3(synth_src, synth_bad_target, 0x1234) },
            );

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
            let _ = p.read_dir_entries_fd(fd_d)?;
            let rc = unsafe { libc::dup2(synth_src, fd_d) };
            if rc != fd_d {
                return Err(format!(
                    "scenario 5 dup2({synth_src}, {fd_d}) returned {rc}: {}",
                    io::Error::last_os_error()
                ));
            }
            let after = p.read_dir_entries_fd(fd_d)?;
            if !after.iter().any(|n| n == "dir_a") || !after.iter().any(|n| n == "dir_b") {
                p.fail(format!(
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
            let _ = p.read_dir_entries_fd(fd_p)?;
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
                p.fail(format!(
                    "scenario 6 dup2(pipe_r, dir_fd) lseek(SEEK_CUR) expected (-1, ESPIPE), got ({pos}, {err})"
                ));
            }
            if let Ok(target) = fs::read_link(format!("/proc/self/fd/{fd_p}"))
                && target == std::path::Path::new("/virt_dup/dir_a")
            {
                p.fail(format!(
                    "scenario 6 dup2(pipe_r, dir_fd) readlink still returned stale path {target:?}"
                ));
            }
            unsafe {
                libc::close(fd_p);
                libc::close(pfds[0]);
                libc::close(pfds[1]);
            }
        }
    })?;
    Ok(())
}

/// Mirage's VFS while passing abstract/non-Unix sockets through untouched.
#[apply(gauntlet_lib_test)]
fn test_af_unix_bind_connect_and_watchers(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Use short host tempdirs (/tmp on Linux, /data/local/tmp on Android) so rewritten AF_UNIX host paths stay
    // well within Linux's 108-byte UNIX_PATH_MAX across every gauntlet case.
    let gauntlet = gauntlet
        .with_mount(
            MountSpec::bind("/virt_sock/rw").rw().short_path().tree(
                FsTree::new()
                    .empty_dir("sub")
                    .symlink("link.sock", "/virt_sock/rw/srv.sock")
                    .symlink("dir_link", "/virt_sock/rw/sub"),
            ),
        )
        .with_mount(
            MountSpec::bind("/virt_sock/ro")
                .ro()
                .short_path()
                .tree(FsTree::new().file("ro.txt", "r")),
        )
        .with_mount(
            MountSpec::overlay("/virt_sock/ovl")
                .short_path()
                .lower(FsTree::new().empty_dir("sub"))
                .upper_empty(),
        );
    let ovl_lower = gauntlet.overlay("/virt_sock/ovl").lower("");
    let ovl_upper = gauntlet.overlay("/virt_sock/ovl").upper("");
    let allow_unix_bind = caps::allows_unix_bind(gauntlet.bind("/virt_sock/rw"));
    gauntlet_probe!(&gauntlet, allow_unix_bind, |p, allow_unix_bind: bool| {
        let guard = p.guard_page();
        let bad_ptr = guard.ptr();

        // 1. AF_UNIX bind + connect + guest symlink connect on RW bind mount.
        if allow_unix_bind {
            let srv =
                unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            if srv < 0 {
                p.fail(format!("s1 socket(srv) failed: err={}", p.last_errno()));
            } else {
                let (addr, len) = p.make_unix_addr(b"/virt_sock/rw/srv.sock");
                let rc =
                    unsafe { libc::bind(srv, (&addr as *const libc::sockaddr_un).cast(), len) };
                if rc != 0 {
                    p.fail(format!(
                        "s1 bind(/virt_sock/rw/srv.sock) failed: err={}",
                        p.last_errno()
                    ));
                } else if unsafe { libc::listen(srv, 4) } != 0 {
                    p.fail(format!("s1 listen failed: err={}", p.last_errno()));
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
                            libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                        };
                        if cli < 0 {
                            p.fail(format!("s1 socket({label}) failed: err={}", p.last_errno()));
                            continue;
                        }
                        let (caddr, clen) = p.make_unix_addr(target);
                        let crc = unsafe {
                            libc::connect(cli, (&caddr as *const libc::sockaddr_un).cast(), clen)
                        };
                        if crc != 0 {
                            p.fail(format!(
                                "s1 connect({label}) failed: err={}",
                                p.last_errno()
                            ));
                        } else {
                            let acc = unsafe {
                                libc::accept(srv, std::ptr::null_mut(), std::ptr::null_mut())
                            };
                            if acc < 0 {
                                p.fail(format!(
                                    "s1 accept({label}) failed: err={}",
                                    p.last_errno()
                                ));
                            } else {
                                let w = unsafe { libc::write(cli, msg.as_ptr().cast(), msg.len()) };
                                let mut rbuf = [0u8; 8];
                                let r =
                                    unsafe { libc::read(acc, rbuf.as_mut_ptr().cast(), msg.len()) };
                                if w != msg.len() as isize
                                    || r != msg.len() as isize
                                    || &rbuf[..msg.len()] != msg
                                {
                                    p.fail(format!(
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
            let s =
                unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            let (addr, len) = p.make_unix_addr(b"/virt_sock/ro/nope.sock");
            let rc = unsafe { libc::bind(s, (&addr as *const libc::sockaddr_un).cast(), len) };
            let err = if rc < 0 { p.last_errno() } else { 0 };
            if (rc, err) != (-1, libc::EROFS) {
                p.fail(format!(
                    "s2 bind(RO): expected (-1, EROFS), got ({rc}, {err})"
                ));
            }
            unsafe { libc::close(s) };
        }

        // 3. AF_UNIX bind + connect inside overlay lower-only subdir (copies up parent dir).
        if allow_unix_bind {
            let srv =
                unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            let (addr, len) = p.make_unix_addr(b"/virt_sock/ovl/sub/ovl.sock");
            let rc = unsafe { libc::bind(srv, (&addr as *const libc::sockaddr_un).cast(), len) };
            if rc != 0 {
                p.fail(format!(
                    "s3 bind(ovl/sub/ovl.sock) failed: err={}",
                    p.last_errno()
                ));
            } else if unsafe { libc::listen(srv, 2) } != 0 {
                p.fail(format!("s3 listen failed: err={}", p.last_errno()));
            } else {
                let cli = unsafe {
                    libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                let crc =
                    unsafe { libc::connect(cli, (&addr as *const libc::sockaddr_un).cast(), len) };
                if crc != 0 {
                    p.fail(format!(
                        "s3 connect(ovl/sub/ovl.sock) failed: err={}",
                        p.last_errno()
                    ));
                }
                unsafe { libc::close(cli) };
            }
            unsafe { libc::close(srv) };
        }

        // 4. Abstract Unix socket, AF_INET loopback, and EFAULT on bad sockaddr pointer.
        {
            let abs_name = format!("\0mirage-abs-{}", unsafe { libc::getpid() });
            let srv =
                unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            let (addr, len) = p.make_unix_addr(abs_name.as_bytes());
            if unsafe { libc::bind(srv, (&addr as *const libc::sockaddr_un).cast(), len) } != 0
                || unsafe { libc::listen(srv, 2) } != 0
            {
                p.fail(format!(
                    "s4 abstract bind/listen failed: err={}",
                    p.last_errno()
                ));
            } else {
                let cli = unsafe {
                    libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                if unsafe { libc::connect(cli, (&addr as *const libc::sockaddr_un).cast(), len) }
                    != 0
                {
                    p.fail(format!(
                        "s4 abstract connect failed: err={}",
                        p.last_errno()
                    ));
                }
                unsafe { libc::close(cli) };
            }
            unsafe { libc::close(srv) };

            let inet =
                unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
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
                p.fail(format!("s4 AF_INET bind failed: err={}", p.last_errno()));
            }
            unsafe { libc::close(inet) };

            let bad_s =
                unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            // Raw syscalls bypass Android's `libnetd_client.so` wrapper, which
            // dereferences `bad_ptr` in userspace and SIGSEGVs on `PROT_NONE`.
            p.expect_sys_efault("s4 bind(bad_ptr)", unsafe {
                sys::bind(bad_s, bad_ptr, 110)
            });
            p.expect_sys_efault("s4 connect(bad_ptr)", unsafe {
                sys::connect(bad_s, bad_ptr, 110)
            });
            unsafe { libc::close(bad_s) };
        }

        // 5. inotify_add_watch on RW bind mount, symlink follow vs IN_DONT_FOLLOW, and virtual
        //    ancestor.
        {
            let ifd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
            if ifd < 0 {
                p.fail(format!("s5 inotify_init1 failed: err={}", p.last_errno()));
            } else {
                let wd = unsafe {
                    libc::inotify_add_watch(ifd, c"/virt_sock/rw".as_ptr(), libc::IN_CREATE)
                };
                if wd < 0 {
                    p.fail(format!(
                        "s5 inotify_add_watch(/virt_sock/rw) failed: err={}",
                        p.last_errno()
                    ));
                } else {
                    if let Err(e) = fs::write("/virt_sock/rw/hello.txt", "hi") {
                        p.fail(format!("s5 write hello.txt failed: {e}"));
                    } else {
                        let mut evbuf = [0u8; 512];
                        let n = unsafe { libc::read(ifd, evbuf.as_mut_ptr().cast(), evbuf.len()) };
                        if n <= 0
                            || !evbuf[..n as usize]
                                .windows(b"hello.txt".len())
                                .any(|w| w == b"hello.txt")
                        {
                            p.fail(format!("s5 inotify event missing hello.txt: n={n}"));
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
                    p.fail(format!(
                        "s5 inotify_add_watch(dir_link follow) failed: err={}",
                        p.last_errno()
                    ));
                }

                let wd_nf = unsafe {
                    libc::inotify_add_watch(
                        ifd,
                        c"/virt_sock/rw/dir_link".as_ptr(),
                        libc::IN_CREATE | libc::IN_DONT_FOLLOW | libc::IN_ONLYDIR,
                    )
                };
                let nf_err = if wd_nf < 0 { p.last_errno() } else { 0 };
                if (wd_nf, nf_err) != (-1, libc::ENOTDIR) {
                    p.fail(format!(
                        "s5 inotify_add_watch(dir_link IN_DONT_FOLLOW|IN_ONLYDIR): expected (-1, ENOTDIR), got ({wd_nf}, {nf_err})"
                    ));
                }

                let wd_virt = unsafe {
                    libc::inotify_add_watch(ifd, c"/virt_sock".as_ptr(), libc::IN_CREATE)
                };
                let virt_err = if wd_virt < 0 { p.last_errno() } else { 0 };
                if (wd_virt, virt_err) != (-1, libc::EOPNOTSUPP) {
                    p.fail(format!(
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

            if let Ok(ffd) = unsafe {
                sys::fanotify_init(
                    FAN_CLASS_NOTIF | FAN_REPORT_FID,
                    libc::O_RDONLY | libc::O_CLOEXEC,
                )
            } {
                let ffd = ffd as i32;
                p.expect_sys_ok("s6 fanotify_mark(/virt_sock/rw)", unsafe {
                    sys::fanotify_mark(
                        ffd,
                        FAN_MARK_ADD,
                        FAN_CREATE,
                        libc::AT_FDCWD,
                        c"/virt_sock/rw",
                    )
                });
                p.expect_sys_err(
                    "s6 fanotify_mark(dir_link DONT_FOLLOW|ONLYDIR)",
                    Errno::ENOTDIR,
                    unsafe {
                        sys::fanotify_mark(
                            ffd,
                            FAN_MARK_ADD | FAN_MARK_DONT_FOLLOW | FAN_MARK_ONLYDIR,
                            FAN_CREATE,
                            libc::AT_FDCWD,
                            c"/virt_sock/rw/dir_link",
                        )
                    },
                );
                p.expect_sys_err("s6 fanotify_mark(/virt_sock)", Errno::EOPNOTSUPP, unsafe {
                    sys::fanotify_mark(ffd, FAN_MARK_ADD, FAN_CREATE, libc::AT_FDCWD, c"/virt_sock")
                });

                unsafe { libc::close(ffd) };
            }
        }
    })?;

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

/// Abstract `AF_UNIX` socket virtualization fallback when the resolved host
/// path exceeds `UNIX_PATH_MAX` (`108` bytes) or the host filesystem denies
/// pathname `sock_file:create` (`EACCES`, e.g., unrooted Android SELinux).
#[apply(gauntlet_lib_test)]
fn test_af_unix_abstract_fallback_long_host_path_and_semantics(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    let long_rel = format!("{}/{}", "a".repeat(60), "b".repeat(60));
    let long_host_dir = gauntlet.tmp.create_dir(&long_rel);
    fs::write(long_host_dir.join("existing.txt"), b"keep-me")?;
    assert!(
        long_host_dir.as_os_str().len() > 115,
        "expected host dir > 115 bytes, got {}",
        long_host_dir.as_os_str().len()
    );

    let gauntlet = gauntlet.with_mount(MountSpec::bind("/s").rw().host(&long_host_dir));
    gauntlet_probe!(&gauntlet, |p| {
        let extract_path = |addr: &libc::sockaddr_un, len: libc::socklen_t| -> Vec<u8> {
            assert_eq!(addr.sun_family, libc::AF_UNIX as libc::sa_family_t);
            let avail = (len as usize).saturating_sub(2).min(addr.sun_path.len());
            #[allow(clippy::unnecessary_cast)]
            let raw: Vec<u8> = addr.sun_path[..avail].iter().map(|&c| c as u8).collect();
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            raw[..end].to_vec()
        };
        let read_d_types = |dir: &std::ffi::CStr| -> Vec<(String, u8)> {
            let mut out = Vec::new();
            let fd = unsafe {
                libc::open(
                    dir.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    0,
                )
            };
            if fd < 0 {
                return out;
            }
            let mut buf = [0u8; 4096];
            loop {
                let n =
                    unsafe { libc::syscall(libc::SYS_getdents64, fd, buf.as_mut_ptr(), buf.len()) };
                if n <= 0 {
                    break;
                }
                let mut off = 0usize;
                while off < n as usize {
                    let reclen = u16::from_ne_bytes([buf[off + 16], buf[off + 17]]) as usize;
                    let d_type = buf[off + 18];
                    let name_bytes = &buf[off + 19..off + reclen];
                    let nul = name_bytes
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(name_bytes.len());
                    out.push((
                        String::from_utf8_lossy(&name_bytes[..nul]).into_owned(),
                        d_type,
                    ));
                    off += reclen;
                }
            }
            unsafe { libc::close(fd) };
            out
        };
        let expect_rc0 = |p: &mut Probe, label: &str, rc: i32| {
            if rc != 0 {
                p.fail(format!(
                    "{label}: expected 0, got {rc} (err={})",
                    p.last_errno()
                ));
            }
        };

        // 1. SOCK_STREAM bind/listen/connect/send/recv + getsockname/getpeername.
        let srv = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if srv < 0 {
            p.fail(format!("1 socket(srv) failed: err={}", p.last_errno()));
        } else {
            let (stream_addr, stream_len) = p.make_unix_addr(b"/s/stream.sock");
            if unsafe {
                libc::bind(
                    srv,
                    (&stream_addr as *const libc::sockaddr_un).cast(),
                    stream_len,
                )
            } != 0
            {
                p.fail(format!(
                    "1 bind(/s/stream.sock) failed: err={}",
                    p.last_errno()
                ));
                unsafe { libc::close(srv) };
            } else {
                expect_rc0(&mut p, "1 listen(srv)", unsafe { libc::listen(srv, 4) });

                let mut gsn: libc::sockaddr_un = unsafe { std::mem::zeroed() };
                let mut gsn_len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
                if unsafe {
                    libc::getsockname(
                        srv,
                        (&mut gsn as *mut libc::sockaddr_un).cast(),
                        &mut gsn_len,
                    )
                } == 0
                {
                    p.expect_eq(
                        "1 getsockname",
                        extract_path(&gsn, gsn_len),
                        b"/s/stream.sock".to_vec(),
                    );
                } else {
                    p.fail(format!("1 getsockname failed: err={}", p.last_errno()));
                }

                let cli = unsafe {
                    libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                expect_rc0(&mut p, "1 connect(/s/stream.sock)", unsafe {
                    libc::connect(
                        cli,
                        (&stream_addr as *const libc::sockaddr_un).cast(),
                        stream_len,
                    )
                });
                let acc = unsafe {
                    libc::accept4(
                        srv,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        libc::SOCK_CLOEXEC,
                    )
                };
                if acc < 0 {
                    p.fail(format!("1 accept4 failed: err={}", p.last_errno()));
                } else {
                    let mut gpn: libc::sockaddr_un = unsafe { std::mem::zeroed() };
                    let mut gpn_len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
                    if unsafe {
                        libc::getpeername(
                            cli,
                            (&mut gpn as *mut libc::sockaddr_un).cast(),
                            &mut gpn_len,
                        )
                    } == 0
                    {
                        p.expect_eq(
                            "1 getpeername",
                            extract_path(&gpn, gpn_len),
                            b"/s/stream.sock".to_vec(),
                        );
                    } else {
                        p.fail(format!("1 getpeername failed: err={}", p.last_errno()));
                    }
                    let sent = unsafe { libc::send(cli, b"hello".as_ptr().cast(), 5, 0) };
                    p.expect_eq("1 send len", sent, 5);
                    let mut buf = [0u8; 16];
                    let recvd = unsafe { libc::recv(acc, buf.as_mut_ptr().cast(), buf.len(), 0) };
                    p.expect_eq("1 recv", &buf[..recvd.max(0) as usize], b"hello".as_slice());
                    unsafe { libc::close(acc) };
                }
                unsafe { libc::close(cli) };

                // 2. SOCK_DGRAM bind + sendto/recvfrom + sendmsg/recvmsg.
                let dsrv = unsafe {
                    libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0)
                };
                let dcli = unsafe {
                    libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0)
                };
                let (dsrv_addr, dsrv_len) = p.make_unix_addr(b"/s/dgram.sock");
                let (dcli_addr, dcli_len) = p.make_unix_addr(b"/s/client.sock");
                expect_rc0(&mut p, "2 bind(dgram.sock)", unsafe {
                    libc::bind(
                        dsrv,
                        (&dsrv_addr as *const libc::sockaddr_un).cast(),
                        dsrv_len,
                    )
                });
                expect_rc0(&mut p, "2 bind(client.sock)", unsafe {
                    libc::bind(
                        dcli,
                        (&dcli_addr as *const libc::sockaddr_un).cast(),
                        dcli_len,
                    )
                });
                let n = unsafe {
                    libc::sendto(
                        dcli,
                        b"dgram".as_ptr().cast(),
                        5,
                        0,
                        (&dsrv_addr as *const libc::sockaddr_un).cast(),
                        dsrv_len,
                    )
                };
                p.expect_eq("2 sendto len", n, 5);
                let mut dbuf = [0u8; 16];
                let mut from: libc::sockaddr_un = unsafe { std::mem::zeroed() };
                let mut from_len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
                let rn = unsafe {
                    libc::recvfrom(
                        dsrv,
                        dbuf.as_mut_ptr().cast(),
                        dbuf.len(),
                        0,
                        (&mut from as *mut libc::sockaddr_un).cast(),
                        &mut from_len,
                    )
                };
                p.expect_eq(
                    "2 recvfrom data",
                    &dbuf[..rn.max(0) as usize],
                    b"dgram".as_slice(),
                );
                p.expect_eq(
                    "2 recvfrom peer",
                    extract_path(&from, from_len),
                    b"/s/client.sock".to_vec(),
                );

                let mut siov = libc::iovec {
                    iov_base: b"mmsg".as_ptr() as *mut libc::c_void,
                    iov_len: 4,
                };
                let mut shdr: libc::msghdr = unsafe { std::mem::zeroed() };
                shdr.msg_name = (&dsrv_addr as *const libc::sockaddr_un) as *mut libc::c_void;
                shdr.msg_namelen = dsrv_len;
                shdr.msg_iov = &mut siov;
                shdr.msg_iovlen = 1;
                p.expect_eq("2 sendmsg len", unsafe { libc::sendmsg(dcli, &shdr, 0) }, 4);

                let mut mbuf = [0u8; 16];
                let mut riov = libc::iovec {
                    iov_base: mbuf.as_mut_ptr().cast(),
                    iov_len: mbuf.len(),
                };
                let mut rfrom: libc::sockaddr_un = unsafe { std::mem::zeroed() };
                let mut rhdr: libc::msghdr = unsafe { std::mem::zeroed() };
                rhdr.msg_name = (&mut rfrom as *mut libc::sockaddr_un).cast();
                rhdr.msg_namelen = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
                rhdr.msg_iov = &mut riov;
                rhdr.msg_iovlen = 1;
                let mrn = unsafe { libc::recvmsg(dsrv, &mut rhdr, 0) };
                p.expect_eq(
                    "2 recvmsg data",
                    &mbuf[..mrn.max(0) as usize],
                    b"mmsg".as_slice(),
                );
                p.expect_eq(
                    "2 recvmsg peer",
                    extract_path(&rfrom, rhdr.msg_namelen),
                    b"/s/client.sock".to_vec(),
                );
                unsafe {
                    libc::close(dsrv);
                    libc::close(dcli);
                }

                // 3. stat, lstat, statx, and O_PATH + fstat all report S_IFSOCK.
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                expect_rc0(&mut p, "3 stat", unsafe {
                    libc::stat(c"/s/stream.sock".as_ptr(), &mut st)
                });
                p.expect_eq(
                    "3 stat mode",
                    (st.st_mode as u32) & libc::S_IFMT,
                    libc::S_IFSOCK,
                );
                let mut lst: libc::stat = unsafe { std::mem::zeroed() };
                expect_rc0(&mut p, "3 lstat", unsafe {
                    libc::lstat(c"/s/stream.sock".as_ptr(), &mut lst)
                });
                p.expect_eq(
                    "3 lstat mode",
                    (lst.st_mode as u32) & libc::S_IFMT,
                    libc::S_IFSOCK,
                );
                let mut stx: libc::statx = unsafe { std::mem::zeroed() };
                expect_rc0(&mut p, "3 statx", unsafe {
                    libc::statx(
                        libc::AT_FDCWD,
                        c"/s/stream.sock".as_ptr(),
                        0,
                        libc::STATX_TYPE,
                        &mut stx,
                    )
                });
                p.expect_eq(
                    "3 statx mode",
                    (stx.stx_mode as u32) & libc::S_IFMT,
                    libc::S_IFSOCK,
                );
                let opath = unsafe {
                    libc::open(
                        c"/s/stream.sock".as_ptr(),
                        libc::O_PATH | libc::O_CLOEXEC,
                        0,
                    )
                };
                if opath < 0 {
                    p.fail(format!("3 open(O_PATH) failed: err={}", p.last_errno()));
                } else {
                    let mut fst: libc::stat = unsafe { std::mem::zeroed() };
                    expect_rc0(&mut p, "3 fstat(O_PATH)", unsafe {
                        libc::fstat(opath, &mut fst)
                    });
                    p.expect_eq(
                        "3 fstat(O_PATH) mode",
                        (fst.st_mode as u32) & libc::S_IFMT,
                        libc::S_IFSOCK,
                    );
                    unsafe { libc::close(opath) };
                }

                // 4. getdents64 reports DT_SOCK for stream.sock/dgram.sock and DT_REG for existing.txt.
                let dents = read_d_types(c"/s");
                let dtype_of = |name: &str| dents.iter().find(|e| e.0 == name).map(|e| e.1);
                p.expect_eq(
                    "4 DT_SOCK stream.sock",
                    dtype_of("stream.sock"),
                    Some(libc::DT_SOCK),
                );
                p.expect_eq(
                    "4 DT_SOCK dgram.sock",
                    dtype_of("dgram.sock"),
                    Some(libc::DT_SOCK),
                );
                p.expect_eq(
                    "4 DT_REG existing.txt",
                    dtype_of("existing.txt"),
                    Some(libc::DT_REG),
                );

                // 5. open(O_RDONLY) on virtual socket fails with ENXIO.
                p.expect_errno("5 open(O_RDONLY) ENXIO", Errno::ENXIO, || unsafe {
                    libc::open(
                        c"/s/stream.sock".as_ptr(),
                        libc::O_RDONLY | libc::O_CLOEXEC,
                        0,
                    ) as libc::c_long
                });

                // 6. Duplicate bind and bind over existing regular file fail with EADDRINUSE.
                let dup_s = unsafe {
                    libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                p.expect_errno(
                    "6 duplicate bind EADDRINUSE",
                    Errno::EADDRINUSE,
                    || unsafe {
                        libc::bind(
                            dup_s,
                            (&stream_addr as *const libc::sockaddr_un).cast(),
                            stream_len,
                        ) as libc::c_long
                    },
                );
                let (exist_addr, exist_len) = p.make_unix_addr(b"/s/existing.txt");
                p.expect_errno(
                    "6 bind existing.txt EADDRINUSE",
                    Errno::EADDRINUSE,
                    || unsafe {
                        libc::bind(
                            dup_s,
                            (&exist_addr as *const libc::sockaddr_un).cast(),
                            exist_len,
                        ) as libc::c_long
                    },
                );
                unsafe { libc::close(dup_s) };
                p.expect_eq(
                    "6 existing.txt intact",
                    fs::read_to_string("/s/existing.txt").ok(),
                    Some("keep-me".to_string()),
                );

                // 7. Re-bind on already-bound socket fails with EINVAL and leaves no placeholder.
                let (leak_addr, leak_len) = p.make_unix_addr(b"/s/leaked.sock");
                p.expect_errno("7 re-bind bound socket EINVAL", Errno::EINVAL, || unsafe {
                    libc::bind(
                        srv,
                        (&leak_addr as *const libc::sockaddr_un).cast(),
                        leak_len,
                    ) as libc::c_long
                });
                let mut leak_st: libc::stat = unsafe { std::mem::zeroed() };
                p.expect_errno("7 no leaked placeholder", Errno::ENOENT, || unsafe {
                    libc::lstat(c"/s/leaked.sock".as_ptr(), &mut leak_st) as libc::c_long
                });

                // 8. rename preserves S_IFSOCK, DT_SOCK, and live connect.
                expect_rc0(&mut p, "8 rename", unsafe {
                    libc::rename(c"/s/stream.sock".as_ptr(), c"/s/moved.sock".as_ptr())
                });
                let mut mv_st: libc::stat = unsafe { std::mem::zeroed() };
                expect_rc0(&mut p, "8 lstat moved.sock", unsafe {
                    libc::lstat(c"/s/moved.sock".as_ptr(), &mut mv_st)
                });
                p.expect_eq(
                    "8 moved.sock S_IFSOCK",
                    (mv_st.st_mode as u32) & libc::S_IFMT,
                    libc::S_IFSOCK,
                );
                let dents2 = read_d_types(c"/s");
                p.expect_eq(
                    "8 DT_SOCK moved.sock",
                    dents2.iter().find(|e| e.0 == "moved.sock").map(|e| e.1),
                    Some(libc::DT_SOCK),
                );
                let (moved_addr, moved_len) = p.make_unix_addr(b"/s/moved.sock");
                let mv_cli = unsafe {
                    libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                expect_rc0(&mut p, "8 connect moved.sock", unsafe {
                    libc::connect(
                        mv_cli,
                        (&moved_addr as *const libc::sockaddr_un).cast(),
                        moved_len,
                    )
                });
                unsafe { libc::close(mv_cli) };

                // 9. Closing server without unlink leaves stale placeholder (ECONNREFUSED / EADDRINUSE).
                unsafe { libc::close(srv) };
                let stale_cli = unsafe {
                    libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                p.expect_errno(
                    "9 connect stale ECONNREFUSED",
                    Errno::ECONNREFUSED,
                    || unsafe {
                        libc::connect(
                            stale_cli,
                            (&moved_addr as *const libc::sockaddr_un).cast(),
                            moved_len,
                        ) as libc::c_long
                    },
                );
                p.expect_errno("9 bind stale EADDRINUSE", Errno::EADDRINUSE, || unsafe {
                    libc::bind(
                        stale_cli,
                        (&moved_addr as *const libc::sockaddr_un).cast(),
                        moved_len,
                    ) as libc::c_long
                });
                unsafe { libc::close(stale_cli) };

                // 10. unlink removes placeholder, connect -> ENOENT, and re-bind succeeds.
                expect_rc0(&mut p, "10 unlink moved.sock", unsafe {
                    libc::unlink(c"/s/moved.sock".as_ptr())
                });
                let post_s = unsafe {
                    libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                p.expect_errno("10 connect unlinked ENOENT", Errno::ENOENT, || unsafe {
                    libc::connect(
                        post_s,
                        (&moved_addr as *const libc::sockaddr_un).cast(),
                        moved_len,
                    ) as libc::c_long
                });
                expect_rc0(&mut p, "10 re-bind moved.sock", unsafe {
                    libc::bind(
                        post_s,
                        (&moved_addr as *const libc::sockaddr_un).cast(),
                        moved_len,
                    )
                });
                unsafe { libc::close(post_s) };
            }
        }
    })?;

    Ok(())
}

/// Complete `AF_UNIX` coverage: `getsockname`, `getpeername`, `accept`/`accept4`,
/// connectionless `SOCK_DGRAM` (`sendto`, `sendmsg`, `sendmmsg`, `recvfrom`,
/// `recvmsg`, `recvmmsg`) address virtualization & reverse-mapping, and
/// `SCM_RIGHTS` FD passing into VFS-tracked `fd_paths`.
#[apply(gauntlet_lib_test)]
fn test_af_unix_dgram_send_recv_socknames_and_scm_rights(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet
        .with_mount(MountSpec::bind("/vs/rw").rw().short_path())
        .with_mount(
            MountSpec::overlay("/vs/ovl")
                .short_path()
                .lower(FsTree::new().file("sub/data.txt", "from_scm_rights"))
                .upper_empty(),
        );
    if !caps::allows_unix_bind(gauntlet.bind("/vs/rw")) {
        return Ok(());
    }

    gauntlet_probe!(&gauntlet, |p| {
        // 1. Stream getsockname / getpeername / accept4 guest-path reverse mapping.
        {
            let srv = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
            let cli = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
            let (srv_addr, srv_len) = p.make_unix_addr(b"/vs/rw/srv.sock");
            let (cli_addr, cli_len) = p.make_unix_addr(b"/vs/rw/cli.sock");

            if unsafe { libc::bind(srv, (&srv_addr as *const libc::sockaddr_un).cast(), srv_len) }
                != 0
            {
                return Err(format!("bind srv failed: {}", p.last_errno()));
            }
            if unsafe { libc::listen(srv, 4) } != 0 {
                return Err(format!("listen srv failed: {}", p.last_errno()));
            }
            if unsafe { libc::bind(cli, (&cli_addr as *const libc::sockaddr_un).cast(), cli_len) }
                != 0
            {
                return Err(format!("bind cli failed: {}", p.last_errno()));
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
                p.fail(format!("getsockname(srv) failed: {}", p.last_errno()));
            } else {
                let got = p.extract_unix_path(&out, out_len);
                if got != b"/vs/rw/srv.sock" {
                    p.fail(format!(
                        "getsockname(srv): expected /vs/rw/srv.sock, got {:?}",
                        String::from_utf8_lossy(&got)
                    ));
                }
            }

            if unsafe {
                libc::connect(cli, (&srv_addr as *const libc::sockaddr_un).cast(), srv_len)
            } != 0
            {
                return Err(format!("connect cli->srv failed: {}", p.last_errno()));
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
                p.fail(format!("getpeername(cli) failed: {}", p.last_errno()));
            } else {
                let got = p.extract_unix_path(&peer, peer_len);
                if got != b"/vs/rw/srv.sock" {
                    p.fail(format!(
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
                p.fail(format!("accept4 failed: {}", p.last_errno()));
            } else {
                let got = p.extract_unix_path(&acc_addr, acc_len);
                if got != b"/vs/rw/cli.sock" {
                    p.fail(format!(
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
            let (dsrv_addr, dsrv_len) = p.make_unix_addr(b"/vs/ovl/dgram_srv.sock");
            let (dcli_addr, dcli_len) = p.make_unix_addr(b"/vs/ovl/dgram_cli.sock");

            if unsafe {
                libc::bind(
                    dsrv,
                    (&dsrv_addr as *const libc::sockaddr_un).cast(),
                    dsrv_len,
                )
            } != 0
            {
                return Err(format!("bind dsrv failed: {}", p.last_errno()));
            }
            if unsafe {
                libc::bind(
                    dcli,
                    (&dcli_addr as *const libc::sockaddr_un).cast(),
                    dcli_len,
                )
            } != 0
            {
                return Err(format!("bind dcli failed: {}", p.last_errno()));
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
                p.fail(format!("sendto failed: n={n}, err={}", p.last_errno()));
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
                    p.fail(format!(
                        "recvfrom mismatch: rn={rn}, err={}",
                        p.last_errno()
                    ));
                }
                let got = p.extract_unix_path(&from, from_len);
                if got != b"/vs/ovl/dgram_cli.sock" {
                    p.fail(format!(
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
                p.fail(format!("sendmsg failed: n={n}, err={}", p.last_errno()));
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
                    p.fail(format!("recvmsg mismatch: rn={rn}, err={}", p.last_errno()));
                }
                let got = p.extract_unix_path(&from, rmsg.msg_namelen);
                if got != b"/vs/ovl/dgram_cli.sock" {
                    p.fail(format!(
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

            let sent = unsafe { sys::sendmmsg(dcli, smmsgs.as_mut_ptr(), 2u32, 0i32) };
            if sent != Ok(2) || smmsgs[0].msg_len != 5 || smmsgs[1].msg_len != 5 {
                p.fail(format!(
                    "sendmmsg failed: sent={sent:?}, lens=({}, {})",
                    smmsgs[0].msg_len, smmsgs[1].msg_len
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
                    sys::recvmmsg(
                        dsrv,
                        rmmsgs.as_mut_ptr(),
                        2u32,
                        libc::MSG_DONTWAIT,
                        sys::NULL,
                    )
                };
                if recvd != Ok(2) || &r1[..5] != b"mmsg1" || &r2[..5] != b"mmsg2" {
                    p.fail(format!("recvmmsg mismatch: recvd={recvd:?}"));
                } else {
                    for (idx, (addr, len)) in [
                        (&f1, rmmsgs[0].msg_hdr.msg_namelen),
                        (&f2, rmmsgs[1].msg_hdr.msg_namelen),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        let got = p.extract_unix_path(addr, len);
                        if got != b"/vs/ovl/dgram_cli.sock" {
                            p.fail(format!(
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
                return Err(format!("socketpair failed: {}", p.last_errno()));
            }
            let dir_fd =
                unsafe { libc::open(c"/vs/ovl/sub".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
            if dir_fd < 0 {
                return Err(format!("open(/vs/ovl/sub) failed: {}", p.last_errno()));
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
                p.fail(format!(
                    "sendmsg(SCM_RIGHTS) failed: sn={sn}, err={}",
                    p.last_errno()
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
                    p.fail(format!(
                        "recvmsg(SCM_RIGHTS) failed: rn={rn}, err={}",
                        p.last_errno()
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
                        p.fail("recvmsg(SCM_RIGHTS): did not receive FD");
                    } else {
                        let link_target = fs::read_link(format!("/proc/self/fd/{recv_fd}"));
                        match link_target {
                            Ok(p) if p == std::path::Path::new("/vs/ovl/sub") => {}
                            other => p.fail(format!(
                                "SCM_RIGHTS readlink(/proc/self/fd/{recv_fd}): expected /vs/ovl/sub, got {other:?}"
                            )),
                        }
                        let file_fd =
                            unsafe { libc::openat(recv_fd, c"data.txt".as_ptr(), libc::O_RDONLY) };
                        if file_fd < 0 {
                            p.fail(format!(
                                "openat(SCM_RIGHTS recv_fd, data.txt) failed: {}",
                                p.last_errno()
                            ));
                        } else {
                            let mut content = [0u8; 32];
                            let n = unsafe {
                                libc::read(file_fd, content.as_mut_ptr().cast(), content.len())
                            };
                            unsafe { libc::close(file_fd) };
                            if n != 15 || &content[..15] != b"from_scm_rights" {
                                p.fail(format!(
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
    })?;
    Ok(())
}

/// Kernel-backed virtual ancestor FDs (`/dev/null`), zero FD collision
/// with pipes/sockets, `dup2(synth, pipe)` EOF, `fcntl(F_GETFD/F_SETFD/F_GETFL)`,
/// `fchdir(synth_fd)`, `O_CLOEXEC` pruning on `execve` (no ghost FD hijack),
/// and shared open-file-description `readdir` offset across `dup`.
#[apply(gauntlet_lib_test)]
fn test_synthetic_fd_kernel_backed_cloexec_fchdir_dup_shared_offset(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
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

    let mounts = vec![
        mirage::Mount::Overlay {
            mount_point: std::path::PathBuf::from("/work_s9"),
            layers: vec![
                mirage::tracer::vfs::OverlayLayer::Lower {
                    path: ovl_lower.clone(),
                },
                mirage::tracer::vfs::OverlayLayer::Upper {
                    path: ovl_upper.clone(),
                },
            ],
        },
        mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/virt_s9/sub"),
            host: virt_sub.path().to_path_buf(),
            mode: Some(AccessMode::ReadOnly),
        },
        mirage::Mount::Bind {
            mount_point: std::path::PathBuf::from("/virt_s9/sub2"),
            host: virt_sub.path().to_path_buf(),
            mode: Some(AccessMode::ReadOnly),
        },
    ];
    let gauntlet = gauntlet.with_extra_mounts(mounts);

    gauntlet_probe!(&gauntlet, |p| {
        // 1. No FD collision between pipe() and open("/virt_s9")
        let mut pfds = [-1i32; 2];
        if unsafe { libc::pipe(pfds.as_mut_ptr()) } != 0 {
            return Err(format!("pipe failed: {}", p.last_errno()));
        }
        let synth_fd = unsafe {
            libc::open(
                c"/virt_s9".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if synth_fd < 0 {
            p.fail(format!("open(/virt_s9) failed: {}", p.last_errno()));
        } else {
            if synth_fd == pfds[0] || synth_fd == pfds[1] {
                p.fail(format!(
                    "synth_fd ({synth_fd}) collided with pipe FDs ({}, {})",
                    pfds[0], pfds[1]
                ));
            }
            // Write/read pipe to confirm pipe FDs remain unharmed
            let msg = b"pipeok";
            let wn = unsafe { libc::write(pfds[1], msg.as_ptr().cast(), msg.len()) };
            let mut rbuf = [0u8; 16];
            let rn = unsafe { libc::read(pfds[0], rbuf.as_mut_ptr().cast(), rbuf.len()) };
            if wn != 6 || rn != 6 || &rbuf[..6] != b"pipeok" {
                p.fail(format!(
                    "pipe I/O corrupted after synth open: wn={wn} rn={rn}"
                ));
            }

            // 2. fcntl(F_GETFD / F_SETFD / F_GETFL) on synth_fd
            let fd_flags = unsafe { libc::fcntl(synth_fd, libc::F_GETFD) };
            if fd_flags < 0 || (fd_flags & libc::FD_CLOEXEC) == 0 {
                p.fail(format!(
                    "fcntl(synth_fd, F_GETFD): expected FD_CLOEXEC, got {fd_flags} (err={})",
                    p.last_errno()
                ));
            }
            if unsafe { libc::fcntl(synth_fd, libc::F_SETFD, 0) } != 0 {
                p.fail(format!(
                    "fcntl(synth_fd, F_SETFD, 0) failed: {}",
                    p.last_errno()
                ));
            } else {
                let fd_flags2 = unsafe { libc::fcntl(synth_fd, libc::F_GETFD) };
                if fd_flags2 != 0 {
                    p.fail(format!(
                        "fcntl(synth_fd, F_GETFD) after clear: expected 0, got {fd_flags2}"
                    ));
                }
            }
            let _ = unsafe { libc::fcntl(synth_fd, libc::F_SETFD, libc::FD_CLOEXEC) };
            let fl = unsafe { libc::fcntl(synth_fd, libc::F_GETFL) };
            if fl < 0 || (fl & libc::O_ACCMODE) != libc::O_RDONLY {
                p.fail(format!(
                    "fcntl(synth_fd, F_GETFL): expected O_RDONLY, got {fl:#x} (err={})",
                    p.last_errno()
                ));
            }

            // 3. dup2(synth_fd, pfds[1]) must close pfds[1] so read(pfds[0]) gets EOF (0) immediately!
            let d2 = unsafe { libc::dup2(synth_fd, pfds[1]) };
            if d2 != pfds[1] {
                p.fail(format!(
                    "dup2(synth_fd, pfds[1]) failed: d2={d2}, err={}",
                    p.last_errno()
                ));
            } else {
                // Set O_NONBLOCK on pfds[0] so if pfds[1] leaked open, read returns EAGAIN instead of
                // hanging.
                unsafe {
                    let cur = libc::fcntl(pfds[0], libc::F_GETFL);
                    libc::fcntl(pfds[0], libc::F_SETFL, cur | libc::O_NONBLOCK);
                }
                let mut eof_buf = [0u8; 8];
                let eof_n =
                    unsafe { libc::read(pfds[0], eof_buf.as_mut_ptr().cast(), eof_buf.len()) };
                if eof_n != 0 {
                    p.fail(format!(
                        "dup2(synth_fd, pipe_w) did not close pipe_w: read(pipe_r)={eof_n}, err={}",
                        p.last_errno()
                    ));
                }
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(pfds[1], &mut st) } != 0
                    || (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
                {
                    p.fail(format!(
                        "fstat(dup2 target) expected virtual dir, err={}",
                        p.last_errno()
                    ));
                }
            }

            // 4. fchdir(synth_fd) + getcwd() + relative openat
            let saved_cwd =
                std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("/"));
            if unsafe { libc::fchdir(synth_fd) } != 0 {
                p.fail(format!("fchdir(synth_fd) failed: {}", p.last_errno()));
            } else {
                let cwd = std::env::current_dir().unwrap_or_default();
                if cwd != std::path::Path::new("/virt_s9") {
                    p.fail(format!(
                        "getcwd after fchdir(synth_fd): expected /virt_s9, got {}",
                        cwd.display()
                    ));
                }
                match fs::read_to_string("sub/file.txt") {
                    Ok(s) if s == "virt_ok" => {}
                    other => p.fail(format!(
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
                    libc::close(pfds[0]);
                    libc::close(pfds[1]);
                }
                let target_fd = 3;
                if synth_fd != target_fd {
                    unsafe {
                        let _ = sys::dup3(synth_fd, target_fd, libc::O_CLOEXEC);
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
                p.fail(format!(
                    "O_CLOEXEC ghost FD check across execve failed: st={st:#x} (exit={})",
                    libc::WEXITSTATUS(st)
                ));
            }

            unsafe { libc::close(synth_fd) };
        }
        unsafe {
            libc::close(pfds[0]);
            libc::close(pfds[1]);
        }

        // 6. dup(dirfd) shares readdir offset & seek position (open file description semantics).
        let d1 = unsafe { libc::open(c"/work_s9".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if d1 < 0 {
            p.fail(format!("open(/work_s9) failed: {}", p.last_errno()));
        } else {
            let d2 = unsafe { libc::dup(d1) };
            if d2 < 0 {
                p.fail(format!("dup(d1) failed: {}", p.last_errno()));
            } else {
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
                let n1 = unsafe { sys::getdents64(d1, &mut small, 64) };
                match n1 {
                    Ok(n1) if n1 > 0 => {
                        seen.extend(parse_names(&small[..n1 as usize]));
                        let off1 = unsafe { libc::lseek(d1, 0, libc::SEEK_CUR) };
                        let off2 = unsafe { libc::lseek(d2, 0, libc::SEEK_CUR) };
                        if off1 <= 0 || off1 != off2 {
                            p.fail(format!(
                                "dup(dirfd) SEEK_CUR mismatch after d1 read: off1={off1}, off2={off2}"
                            ));
                        }

                        // Drain remaining entries via d2.
                        let mut big = [0u8; 4096];
                        loop {
                            match unsafe { sys::getdents64(d2, &mut big, 4096) } {
                                Ok(0) => break,
                                Ok(n) => seen.extend(parse_names(&big[..n as usize])),
                                Err(e) => {
                                    p.fail(format!("getdents64(d2) failed: {e:?}"));
                                    break;
                                }
                            }
                        }

                        let unique: std::collections::HashSet<&String> = seen.iter().collect();
                        if unique.len() != seen.len() || seen.len() != 8 {
                            p.fail(format!(
                                "dup(dirfd) combined entries mismatch (expected 8 unique, got {} total / {} unique): {:?}",
                                seen.len(),
                                unique.len(),
                                seen
                            ));
                        }

                        // Rewinding via d2 must also rewind d1!
                        if unsafe { libc::lseek(d2, 0, libc::SEEK_SET) } != 0 {
                            p.fail(format!("lseek(d2, 0, SEEK_SET) failed: {}", p.last_errno()));
                        } else {
                            let n_again = unsafe { sys::getdents64(d1, &mut big, 4096) };
                            if !matches!(n_again, Ok(n) if n > 0) {
                                p.fail(format!(
                                    "getdents64(d1) after lseek(d2, 0, SEEK_SET) returned {n_again:?}"
                                ));
                            }
                        }
                    }
                    other => p.fail(format!("getdents64(d1) first chunk failed: {other:?}")),
                }
                unsafe { libc::close(d2) };
            }
            unsafe { libc::close(d1) };
        }
    })?;
    Ok(())
}

/// `O_RDONLY` FDs on overlay lower files must trigger CoW protection (never
/// mutating the host lower layer) on `fchmod`, `fsetxattr`, `fremovexattr`,
/// `utimensat(fd, NULL, ...)`, and `fchmodat2(fd, "", ..., AT_EMPTY_PATH)`
/// while keeping `fstat(fd)` coherent; `O_PATH` FDs and invalid FDs (`fchown(-1)`)
/// must return `EBADF`; open-but-unlinked writable FDs must succeed on
/// `ftruncate`/`fchmod` instead of returning `ENOENT`.
#[apply(gauntlet_lib_test)]
fn test_lower_fd_cow_protection_unlinked_fd_and_fchown_ebadf(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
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
    let xattr_supported = caps::allows_user_xattr(tmp.path());

    fs::write(lo.join("opath.txt"), "opath_lo")?;
    fs::write(lo.join("unlinked_rw.txt"), "0123456789")?;
    fs::write(lo.join("unlinked_lo.txt"), "unlinked_lower")?;
    fs::set_permissions(
        lo.join("unlinked_lo.txt"),
        fs::Permissions::from_mode(0o644),
    )?;

    let mounts = vec![mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/ovl_s15"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower { path: lo.clone() },
            mirage::tracer::vfs::OverlayLayer::Upper { path: up.clone() },
        ],
    }];
    let gauntlet = gauntlet.with_extra_mounts(mounts);

    gauntlet_probe!(&gauntlet, xattr_supported, |p, xattr_supported: bool| {
        // Invoke raw `SYS_utimensat` for NULL-path calls because glibc's
        // `utimensat(2)` wrapper may reject `pathname == NULL` in userspace
        // with `EINVAL` before issuing the syscall (whereas the Linux kernel
        // ABI and `futimens(3)` pass `NULL` through).
        // 1. O_RDONLY lower FD: fchmod, utimensat(fd, NULL), fsetxattr, fgetxattr,
        //    fremovexattr.
        let fd = unsafe { libc::open(c"/ovl_s15/lo.txt".as_ptr(), libc::O_RDONLY) };
        if fd < 0 {
            return Err(format!("open lo.txt failed: {}", p.last_errno()));
        }

        // Invalid flags on utimensat(fd, NULL, ...) -> EINVAL.
        p.expect_sys_err(
            "utimensat(fd, NULL, AT_SYMLINK_NOFOLLOW)",
            Errno::EINVAL,
            unsafe { sys::utimensat(fd, sys::NULL, sys::NULL, libc::AT_SYMLINK_NOFOLLOW) },
        );

        if unsafe { libc::fchmod(fd, 0o600) } != 0 {
            p.fail(format!(
                "fchmod(lower_rd_fd, 0600) failed: {}",
                p.last_errno()
            ));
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
        p.expect_sys_ok("utimensat(lower_rd_fd, NULL)", unsafe {
            sys::utimensat(fd, sys::NULL, &target_ts, 0)
        });

        // Both stat(path) and fstat(fd) must reflect the copied-up mode and mtime!
        if let Ok(st_path) = fs::symlink_metadata("/ovl_s15/lo.txt") {
            if (st_path.mode() & 0o777) != 0o600 || st_path.mtime() != 1_550_000_000 {
                p.fail(format!(
                    "stat(/ovl_s15/lo.txt) mismatch: mode={:#o} mtime={}",
                    st_path.mode() & 0o777,
                    st_path.mtime()
                ));
            }
        } else {
            p.fail("stat(/ovl_s15/lo.txt) failed after fchmod");
        }
        let mut fst: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut fst) } != 0 {
            p.fail(format!("fstat(lower_rd_fd) failed: {}", p.last_errno()));
        } else if ((fst.st_mode as u32) & 0o777) != 0o600 || fst.st_mtime != 1_550_000_000 {
            p.fail(format!(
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
                p.fail(format!("fsetxattr(lower_rd_fd) failed: {}", p.last_errno()));
            } else {
                let mut xbuf = [0u8; 16];
                let xn = unsafe {
                    libc::fgetxattr(fd, c"user.s15_key".as_ptr(), xbuf.as_mut_ptr().cast(), 16)
                };
                if xn != 7 || &xbuf[..7] != b"cow_val" {
                    p.fail(format!(
                        "fgetxattr(lower_rd_fd) after fsetxattr: xn={xn} err={}",
                        p.last_errno()
                    ));
                }
                if unsafe { libc::fremovexattr(fd, c"user.s15_key".as_ptr()) } != 0 {
                    p.fail(format!(
                        "fremovexattr(lower_rd_fd) failed: {}",
                        p.last_errno()
                    ));
                }
            }
        }
        unsafe { libc::close(fd) };

        // 2. O_PATH FD must return EBADF on raw fchmod/fchown/utimensat without copy-up.
        //    (Invoke raw syscalls directly because musl's `libc::fchmod`/`fchown` wrappers
        //    catch EBADF and fall back to `/proc/self/fd/<N>`.)
        let opath_fd = unsafe { libc::open(c"/ovl_s15/opath.txt".as_ptr(), libc::O_PATH) };
        if opath_fd < 0 {
            p.fail(format!("open O_PATH failed: {}", p.last_errno()));
        } else {
            p.expect_sys_err("fchmod(O_PATH)", Errno::EBADF, unsafe {
                sys::fchmod(opath_fd, 0o600)
            });
            p.expect_sys_err("fchown(O_PATH)", Errno::EBADF, unsafe {
                sys::fchown(opath_fd, 0, 0)
            });
            p.expect_sys_err("utimensat(O_PATH, NULL)", Errno::EBADF, unsafe {
                sys::utimensat(opath_fd, sys::NULL, sys::NULL, 0)
            });
            unsafe { libc::close(opath_fd) };
        }

        // 3. Open-but-unlinked writable FD succeeds on ftruncate & fchmod (not ENOENT!).
        let ufd = unsafe { libc::open(c"/ovl_s15/unlinked_rw.txt".as_ptr(), libc::O_RDWR) };
        if ufd < 0 {
            p.fail(format!("open unlinked_rw failed: {}", p.last_errno()));
        } else {
            if let Err(e) = fs::remove_file("/ovl_s15/unlinked_rw.txt") {
                p.fail(format!("unlink unlinked_rw failed: {e}"));
            }
            if unsafe { libc::ftruncate(ufd, 4) } != 0 {
                p.fail(format!(
                    "ftruncate on open-but-unlinked writable FD failed: {}",
                    p.last_errno()
                ));
            }
            if unsafe { libc::fchmod(ufd, 0o600) } != 0 {
                p.fail(format!(
                    "fchmod on open-but-unlinked writable FD failed: {}",
                    p.last_errno()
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
                p.fail("fchmod on unlinked lower FD resurrected unlinked_lo.txt!");
            }
        }

        // 5. fchown(-1, 0, 0) must fail EBADF (not succeed!).
        let rc_bad = unsafe { libc::fchown(-1, 0, 0) };
        if rc_bad != -1 || p.last_errno() != libc::EBADF {
            p.fail(format!(
                "fchown(-1, 0, 0): expected (-1, EBADF), got ({rc_bad}, {})",
                p.last_errno()
            ));
        }
    })?;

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

/// Virtualizes `epoll_ctl` on pollable virtual `/proc` FDs
/// (`/proc/sys/kernel/{hostname,domainname}`, `/proc/**/mounts`,
/// `/proc/**/mountinfo`) so daemons like Arch `systemd-journald` do not abort
/// with `EPERM` when registering their hostname watch fd with epoll, while
/// preserving `EPERM` for regular files and full epoll error semantics.
#[apply(gauntlet_lib_test)]
fn test_epoll_ctl_virtual_proc_fds(#[case] gauntlet: Gauntlet) -> Result<()> {
    let ep_dir = gauntlet.tmp.create_dir("ep_dir");
    fs::write(ep_dir.join("reg.txt"), b"regular")?;
    let gauntlet = gauntlet
        .with_init(true)
        .with_root(true)
        .with_mount(MountSpec::proc("/proc"))
        .with_mount(MountSpec::bind("/ep_dir").rw().host(&ep_dir));

    gauntlet_probe!(&gauntlet, |p| {
        let expect_rc0 = |p: &mut Probe, label: &str, rc: i32| {
            if rc != 0 {
                p.fail(format!(
                    "{label}: expected 0, got {rc} (err={})",
                    p.last_errno()
                ));
            }
        };
        let expect_errno = |p: &mut Probe, label: &str, rc: i32, expected: i32| {
            let err = p.last_errno();
            if rc != -1 || err != expected {
                p.fail(format!(
                    "{label}: expected (-1, {expected}), got ({rc}, {err})"
                ));
            }
        };

        let hfd = unsafe {
            libc::open(
                c"/proc/sys/kernel/hostname".as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        let hfd_rw = unsafe {
            libc::open(
                c"/proc/sys/kernel/hostname".as_ptr(),
                libc::O_RDWR | libc::O_CLOEXEC,
            )
        };
        let mfd = unsafe {
            libc::open(
                c"/proc/self/mountinfo".as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC,
            )
        };
        let regfd = unsafe {
            libc::open(
                c"/ep_dir/reg.txt".as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC,
            )
        };
        let epfd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        assert!(hfd >= 0 && hfd_rw >= 0 && mfd >= 0 && regfd >= 0 && epfd >= 0);

        let mut ev = libc::epoll_event {
            events: libc::EPOLLERR as u32,
            u64: 1,
        };

        // ADD succeeds for RO hostname, RW hostname, and mountinfo.
        expect_rc0(&mut p, "ADD hostname RO", unsafe {
            libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, hfd, &mut ev)
        });
        expect_errno(
            &mut p,
            "duplicate ADD hostname RO",
            unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, hfd, &mut ev) },
            libc::EEXIST,
        );
        expect_rc0(&mut p, "MOD hostname RO", unsafe {
            libc::epoll_ctl(epfd, libc::EPOLL_CTL_MOD, hfd, &mut ev)
        });
        expect_rc0(&mut p, "ADD hostname RW", unsafe {
            libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, hfd_rw, &mut ev)
        });
        expect_rc0(&mut p, "ADD mountinfo", unsafe {
            libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, mfd, &mut ev)
        });

        // dup(epfd) shares the virtual watch set.
        let epfd2 = unsafe { libc::dup(epfd) };
        assert!(epfd2 >= 0);
        expect_errno(
            &mut p,
            "ADD via dup(epfd) sees existing watch",
            unsafe { libc::epoll_ctl(epfd2, libc::EPOLL_CTL_ADD, hfd, &mut ev) },
            libc::EEXIST,
        );
        expect_rc0(&mut p, "DEL via dup(epfd)", unsafe {
            libc::epoll_ctl(epfd2, libc::EPOLL_CTL_DEL, hfd, std::ptr::null_mut())
        });
        expect_errno(
            &mut p,
            "DEL absent on original epfd",
            unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_DEL, hfd, std::ptr::null_mut()) },
            libc::ENOENT,
        );
        expect_errno(
            &mut p,
            "MOD absent on original epfd",
            unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_MOD, hfd, &mut ev) },
            libc::ENOENT,
        );
        unsafe { libc::close(epfd2) };

        // Non-epoll epfd and self-watch return EINVAL.
        expect_errno(
            &mut p,
            "regular fd as epfd",
            unsafe { libc::epoll_ctl(regfd, libc::EPOLL_CTL_ADD, hfd, &mut ev) },
            libc::EINVAL,
        );
        expect_errno(
            &mut p,
            "hostname fd as epfd",
            unsafe { libc::epoll_ctl(hfd, libc::EPOLL_CTL_ADD, hfd, &mut ev) },
            libc::EINVAL,
        );

        // Regular files must still fail EPERM; NULL event on ADD fails EFAULT; bad op fails EINVAL.
        expect_errno(
            &mut p,
            "regular file still EPERM",
            unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, regfd, &mut ev) },
            libc::EPERM,
        );
        expect_errno(
            &mut p,
            "NULL event on ADD",
            unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, mfd, std::ptr::null_mut()) },
            libc::EFAULT,
        );
        expect_errno(
            &mut p,
            "invalid op 99",
            unsafe { libc::epoll_ctl(epfd, 99, mfd, &mut ev) },
            libc::EINVAL,
        );

        // Closing a watched fd removes it so a reused fd number can be re-added.
        unsafe { libc::close(hfd_rw) };
        let hfd_reused = unsafe {
            libc::open(
                c"/proc/sys/kernel/hostname".as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        assert!(hfd_reused >= 0);
        p.expect_eq("reused fd number", hfd_reused, hfd_rw);
        expect_rc0(&mut p, "re-ADD reused hostname fd", unsafe {
            libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, hfd_reused, &mut ev)
        });

        unsafe {
            libc::close(hfd_reused);
            libc::close(hfd);
            libc::close(mfd);
            libc::close(regfd);
            libc::close(epfd);
        }
    })?;
    Ok(())
}
