use super::*;
use crate::tracer::vfs::Mount;

#[cfg(target_arch = "x86_64")]
use nix::sys::signal::{SIGKILL, kill};
#[cfg(target_arch = "x86_64")]
use nix::unistd::{ForkResult, fork};

#[cfg(target_arch = "x86_64")]
use std::{thread, time::Duration};

fn env_map(envp: &[EnvEntry]) -> HashMap<&str, &str> {
    envp.iter()
        .map(|(k, v)| (k.to_str().unwrap(), v.to_str().unwrap()))
        .collect()
}

/// The default virtual host name, as `build_execv_arguments` expects it.
fn default_hostname() -> &'static OsStr {
    OsStr::new(crate::config::DEFAULT_HOSTNAME)
}

#[test]
fn test_default_inherits_all_host_vars() {
    assert!(!BootstrapOptions::default().clear_env);
    assert!(
        !Mirage::new()
            .into_options(OsString::from("cmd"), Vec::new())
            .clear_env
    );

    let mut host_env = HashMap::new();
    host_env.insert(
        OsString::from("MIRAGE_TEST_INHERIT_1"),
        OsString::from("hello"),
    );
    host_env.insert(
        OsString::from("MIRAGE_TEST_INHERIT_2"),
        OsString::from("world"),
    );
    let (_, _, envp) = Bootstrap::build_execv_arguments(
        "cmd".into(),
        vec![],
        false,
        vec![],
        host_env,
        default_hostname(),
    )
    .unwrap();
    let map = env_map(&envp);
    assert_eq!(map.get("MIRAGE_TEST_INHERIT_1").copied(), Some("hello"));
    assert_eq!(map.get("MIRAGE_TEST_INHERIT_2").copied(), Some("world"));
}

#[test]
fn test_hostname_is_virtual_in_env() {
    let mut host_env = HashMap::new();
    host_env.insert(OsString::from("HOSTNAME"), OsString::from("host-name-leak"));
    for clear_env in [false, true] {
        let (_, _, envp) = Bootstrap::build_execv_arguments(
            "cmd".into(),
            vec![],
            clear_env,
            vec![],
            host_env.clone(),
            OsStr::new("build-01"),
        )
        .unwrap();
        let map = env_map(&envp);
        assert_eq!(
            map.get("HOSTNAME").copied(),
            Some("build-01"),
            "the host's HOSTNAME must not leak (clear_env={clear_env})"
        );
    }
}

#[test]
#[should_panic(expected = "interior NUL")]
fn test_mirage_hostname_panics_on_nul() {
    let _ = Mirage::new().hostname(OsString::from("bad\0host"));
}

#[test]
#[should_panic(expected = "interior NUL")]
fn test_mirage_hostname_str_panics_on_nul() {
    let _ = Mirage::new().hostname("bad\0host");
}

#[test]
#[should_panic(expected = "interior NUL")]
fn test_mirage_domainname_panics_on_nul() {
    let _ = Mirage::new().domainname(OsString::from("bad\0domain"));
}

#[test]
#[should_panic(expected = "interior NUL")]
fn test_mirage_domainname_str_panics_on_nul() {
    let _ = Mirage::new().domainname("bad\0domain");
}

#[test]
fn test_validate_identity_names_boundaries_and_nul() {
    let mut id = IdentityConfig::from_host();
    id.hostname = OsString::from("");
    id.domainname = Some(OsString::from(""));
    assert!(Bootstrap::validate_identity_names(&id).is_ok());

    id.hostname = OsString::from("a".repeat(crate::config::MAX_UTS_NAME_LEN));
    id.domainname = Some(OsString::from("b".repeat(crate::config::MAX_UTS_NAME_LEN)));
    assert!(Bootstrap::validate_identity_names(&id).is_ok());

    id.hostname = OsString::from("a".repeat(crate::config::MAX_UTS_NAME_LEN + 1));
    assert!(Bootstrap::validate_identity_names(&id).is_err());

    id.hostname = OsString::from("ok");
    id.domainname = Some(OsString::from(
        "b".repeat(crate::config::MAX_UTS_NAME_LEN + 1),
    ));
    assert!(Bootstrap::validate_identity_names(&id).is_err());

    id.hostname = OsString::from("bad\0host");
    id.domainname = None;
    assert!(Bootstrap::validate_identity_names(&id).is_err());

    id.hostname = OsString::from("ok");
    id.domainname = Some(OsString::from("bad\0domain"));
    assert!(Bootstrap::validate_identity_names(&id).is_err());
}

#[test]
fn test_bootstrap_new_rejects_overlong_uts_names() {
    let too_long = OsString::from("a".repeat(crate::config::MAX_UTS_NAME_LEN + 1));

    let mut bad_host = BootstrapOptions {
        cmd: OsString::from("/bin/true"),
        ..BootstrapOptions::default()
    };
    bad_host.identity.hostname = too_long.clone();
    let err = Bootstrap::new(bad_host).expect_err("overlong hostname must fail");
    assert!(
        err.to_string().contains("invalid virtual hostname"),
        "unexpected error: {err}"
    );

    let mut bad_domain = BootstrapOptions {
        cmd: OsString::from("/bin/true"),
        ..BootstrapOptions::default()
    };
    bad_domain.identity.domainname = Some(too_long);
    let err = Bootstrap::new(bad_domain).expect_err("overlong domainname must fail");
    assert!(
        err.to_string().contains("invalid virtual domainname"),
        "unexpected error: {err}"
    );
}

#[test]
fn test_explicit_env_hostname_wins() {
    for clear_env in [false, true] {
        let (_, _, envp) = Bootstrap::build_execv_arguments(
            "cmd".into(),
            vec![],
            clear_env,
            vec!["HOSTNAME=explicit".into()],
            HashMap::new(),
            OsStr::new("build-01"),
        )
        .unwrap();
        assert_eq!(
            env_map(&envp).get("HOSTNAME").copied(),
            Some("explicit"),
            "clear_env={clear_env}"
        );
    }
}

#[test]
fn test_clear_env_has_minimal_defaults() {
    let mut host_env = HashMap::new();
    host_env.insert(OsString::from("HOME"), OsString::from("/home/user"));
    host_env.insert(OsString::from("TERM"), OsString::from("xterm-256color"));
    host_env.insert(OsString::from("PATH"), OsString::from("/custom/host/bin"));
    host_env.insert(OsString::from("SECRET"), OsString::from("leak"));
    host_env.insert(OsString::from("HOSTNAME"), OsString::from("real-host"));
    let (_, _, envp) = Bootstrap::build_execv_arguments(
        "cmd".into(),
        vec![],
        true,
        vec![],
        host_env,
        default_hostname(),
    )
    .unwrap();
    let map = env_map(&envp);
    assert_eq!(map.len(), 2, "expected only PATH and HOSTNAME, got {map:?}");
    assert_eq!(
        map.get("PATH").copied(),
        Some("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    );
    assert_eq!(
        map.get("HOSTNAME").copied(),
        Some(crate::config::DEFAULT_HOSTNAME)
    );
    assert!(!map.contains_key("HOME"));
    assert!(!map.contains_key("TERM"));
    assert!(!map.contains_key("SECRET"));
}

#[test]
fn test_env_key_value_overrides_clear_env_and_default() {
    let (_, _, envp) = Bootstrap::build_execv_arguments(
        "cmd".into(),
        vec![],
        true,
        vec![
            "HOME=/jail".into(),
            "PATH=/custom/bin".into(),
            "CUSTOM_VAR=custom_value".into(),
        ],
        HashMap::new(),
        default_hostname(),
    )
    .unwrap();
    let map = env_map(&envp);
    assert_eq!(map.get("HOME").copied(), Some("/jail"));
    assert_eq!(map.get("PATH").copied(), Some("/custom/bin"));
    assert_eq!(map.get("CUSTOM_VAR").copied(), Some("custom_value"));
}

#[test]
fn test_env_key_only_inherits_from_host() {
    let mut host_env = HashMap::new();
    host_env.insert(OsString::from("TERM"), OsString::from("inherited_term"));
    let (_, _, envp) = Bootstrap::build_execv_arguments(
        "cmd".into(),
        vec![],
        true,
        vec!["TERM".into()],
        host_env,
        default_hostname(),
    )
    .unwrap();
    let map = env_map(&envp);
    assert_eq!(map.get("TERM").copied(), Some("inherited_term"));
}

#[test]
fn test_env_key_only_missing_from_host_is_skipped() {
    let (_, _, envp) = Bootstrap::build_execv_arguments(
        "cmd".into(),
        vec![],
        true,
        vec!["MIRAGE_TEST_NOEXIST_12345".into()],
        HashMap::new(),
        default_hostname(),
    )
    .unwrap();
    let map = env_map(&envp);
    assert!(
        !map.contains_key("MIRAGE_TEST_NOEXIST_12345"),
        "key should NOT be present when not on host and no =value given"
    );
}

#[test]
fn test_env_overrides_inherited_host_var() {
    let mut host_env = HashMap::new();
    host_env.insert(
        OsString::from("MIRAGE_TEST_OVERRIDE"),
        OsString::from("original"),
    );
    let (_, _, envp) = Bootstrap::build_execv_arguments(
        "cmd".into(),
        vec![],
        false,
        vec!["MIRAGE_TEST_OVERRIDE=replaced".into()],
        host_env,
        default_hostname(),
    )
    .unwrap();
    let map = env_map(&envp);
    assert_eq!(map.get("MIRAGE_TEST_OVERRIDE").copied(), Some("replaced"));
}

#[test]
fn test_multiple_env_vars() {
    let mut host_env = HashMap::new();
    host_env.insert(OsString::from("MIRAGE_TEST_A"), OsString::from("a_host"));
    let (_, _, envp) = Bootstrap::build_execv_arguments(
        "cmd".into(),
        vec![],
        true,
        vec![
            "MIRAGE_TEST_B=explicit".into(),
            "MIRAGE_TEST_A".into(),
            "MIRAGE_TEST_C=another".into(),
        ],
        host_env,
        default_hostname(),
    )
    .unwrap();
    let map = env_map(&envp);
    assert_eq!(
        map.get("MIRAGE_TEST_A").copied(),
        Some("a_host"),
        "inherit from host"
    );
    assert_eq!(
        map.get("MIRAGE_TEST_B").copied(),
        Some("explicit"),
        "explicit set"
    );
    assert_eq!(
        map.get("MIRAGE_TEST_C").copied(),
        Some("another"),
        "explicit set"
    );
}

#[test]
fn test_argv_preserved() {
    let host_env = std::env::vars_os().collect();
    let (cmd, argv, _) = Bootstrap::build_execv_arguments(
        "mycmd".into(),
        vec!["--flag".into(), "arg1".into()],
        false,
        vec![],
        host_env,
        default_hostname(),
    )
    .unwrap();
    assert_eq!(cmd, OsStr::new("mycmd"));
    let args: Vec<&str> = argv.iter().map(|s| s.to_str().unwrap()).collect();
    assert_eq!(args, vec!["mycmd", "--flag", "arg1"]);
}

// --- read_child_status_pipe ---
//
// These tests fork child processes and exercise pipe-based IPC. They are
// gated to x86_64 because QEMU user-mode emulation crashes when handling
// fork() + signal delivery on aarch64 (qemu-aarch64-static internal
// SIGSEGV at addr 0x20).

/// Helper: create a non-blocking pipe. Returns (read_fd, write_fd).
#[cfg(target_arch = "x86_64")]
fn create_test_pipe() -> (i32, i32) {
    use libc::O_NONBLOCK;
    let mut fds = [0; 2];
    Errno::result(unsafe { pipe2(fds.as_mut_ptr(), O_NONBLOCK) }).unwrap();
    let [read_fd, write_fd] = fds;
    (read_fd, write_fd)
}

#[test]
#[cfg(target_arch = "x86_64")]
fn test_read_child_status_pipe_execve_success() {
    let (read_fd, write_fd) = create_test_pipe();

    match unsafe { fork() }.unwrap() {
        ForkResult::Child => {
            unsafe { libc::close(read_fd) };
            // Simulate execve success: close write end (CLOEXEC would do
            // this), then stay alive until the parent signals us. In the
            // real bootstrap the child execve's and never exits with code
            // 0, so _exit(0) here would race the parent's read().
            unsafe { libc::close(write_fd) };
            unsafe { libc::pause() };
            unsafe { libc::_exit(0) };
        }
        ForkResult::Parent { child } => {
            unsafe { libc::close(write_fd) };
            let owned_read = unsafe { OwnedFd::from_raw_fd(read_fd) };
            let result = BootstrapForkParent::read_child_status_pipe(owned_read, child);
            assert!(result.is_ok(), "expected Ok, got {result:?}");
            assert_eq!(result.unwrap(), None);

            let _ = kill(child, SIGKILL);
            let _ = nix::sys::wait::waitpid(child, None);
        }
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn test_read_child_status_pipe_startup_error() {
    let (read_fd, write_fd) = create_test_pipe();

    match unsafe { fork() }.unwrap() {
        ForkResult::Child => {
            unsafe { libc::close(read_fd) };
            let err_data = [StartupStage::Seccomp as i32, Errno::EPERM as i32];
            unsafe {
                libc::write(write_fd, err_data.as_ptr() as *const _, 8);
                libc::close(write_fd);
                libc::_exit(1);
            }
        }
        ForkResult::Parent { child } => {
            unsafe { libc::close(write_fd) };
            let owned_read = unsafe { OwnedFd::from_raw_fd(read_fd) };
            let result = BootstrapForkParent::read_child_status_pipe(owned_read, child);
            assert!(result.is_ok(), "expected Ok, got {result:?}");
            let (stage, _errno): (StartupStage, Errno) =
                result.unwrap().expect("expected Some(error)");
            assert_eq!(stage, StartupStage::Seccomp);
            let _ = nix::sys::wait::waitpid(child, None);
        }
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn test_read_child_status_pipe_child_dies_without_writing() {
    let (read_fd, write_fd) = create_test_pipe();

    match unsafe { fork() }.unwrap() {
        ForkResult::Child => {
            unsafe { libc::close(read_fd) };
            // Exit immediately without touching the pipe.
            unsafe { libc::_exit(42) };
        }
        ForkResult::Parent { child } => {
            unsafe { libc::close(write_fd) };
            let owned_read = unsafe { OwnedFd::from_raw_fd(read_fd) };
            let result = BootstrapForkParent::read_child_status_pipe(owned_read, child);
            // The child may die before or after our first read, so we can
            // get either Ok(None) (EOF before we notice death) or
            // Err("Child died...") (EAGAIN then waitpid sees it). Either is
            // acceptable as long as we don't hang.
            match result {
                Ok(None) => {}
                Err(e) => {
                    let msg = e.to_string();
                    assert!(
                        msg.contains("Child died during startup")
                            || msg.contains("Unexpected return value")
                            || msg.contains("Partial read"),
                        "unexpected error: {msg}"
                    );
                }
                Ok(Some(_)) => panic!("unexpected success with error data"),
            }
            let _ = nix::sys::wait::waitpid(child, None);
        }
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn test_read_child_status_pipe_slow_child_succeeds() {
    // With poll(2) and a 5s timeout, a child that takes 500ms to close the
    // pipe (simulating a slow execve) must now succeed rather than timeout.
    // Previously with the 200ms spin-loop this would have timed out.
    let (read_fd, write_fd) = create_test_pipe();

    match unsafe { fork() }.unwrap() {
        ForkResult::Child => {
            unsafe { libc::close(read_fd) };
            // Simulate a slow-starting child: sleep 500ms then close write
            // end to signal execve success.
            thread::sleep(Duration::from_millis(500));
            unsafe { libc::close(write_fd) };
            unsafe { libc::_exit(0) };
        }
        ForkResult::Parent { child } => {
            unsafe { libc::close(write_fd) };
            let owned_read = unsafe { OwnedFd::from_raw_fd(read_fd) };
            let result = BootstrapForkParent::read_child_status_pipe(owned_read, child);
            assert!(result.is_ok(), "expected Ok for slow child, got {result:?}");
            assert_eq!(result.unwrap(), None);

            let _ = nix::sys::wait::waitpid(child, None);
        }
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn test_read_child_status_pipe_fd_always_closed() {
    // Verify the fd is closed even when the function returns an error.
    let (read_fd, write_fd) = create_test_pipe();
    let owned_write = unsafe { OwnedFd::from_raw_fd(write_fd) };

    // Use a bogus PID that doesn't exist. read() will return EAGAIN
    // (empty pipe), then waitpid on a non-child will fail with ECHILD,
    // causing an error return. The fd should still be closed.
    let bogus = Pid::from_raw(999999);
    let owned_read = unsafe { OwnedFd::from_raw_fd(read_fd) };
    let result = BootstrapForkParent::read_child_status_pipe(owned_read, bogus);
    assert!(result.is_err());

    // Probe the peer write end instead of fcntl(read_fd, F_GETFD) so
    // concurrent tests recycling the closed fd number cannot flake.
    let mut pfd = libc::pollfd {
        fd: owned_write.as_raw_fd(),
        events: 0,
        revents: 0,
    };
    assert!(unsafe { libc::poll(&mut pfd, 1, 0) } >= 0);
    assert_ne!(
        pfd.revents & libc::POLLERR,
        0,
        "status pipe read end leaked"
    );
}

#[test]
fn test_resolve_stdio_action_conflicts_rewrites_low_sources() {
    // 2-cycle swap (0 <- 1, 1 <- 0) plus OpenNull on 2: low sources != target
    // must be relocated to fresh CLOEXEC scratch FDs >= 3.
    let mut actions = [
        StdioAction::Dup2 { fd: 1, target: 0 },
        StdioAction::Dup2 { fd: 0, target: 1 },
        StdioAction::OpenNull {
            target: 2,
            flags: libc::O_WRONLY,
        },
    ];
    let scratch = resolve_stdio_action_conflicts(&mut actions).unwrap();
    assert_eq!(scratch.len(), 2);
    match actions[0] {
        StdioAction::Dup2 { fd, target: 0 } => {
            assert!(fd >= 3, "expected relocated fd >= 3, got {fd}");
            assert_ne!(
                unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
                0
            );
        }
        other => panic!("unexpected action[0]: {other:?}"),
    }
    match actions[1] {
        StdioAction::Dup2 { fd, target: 1 } => {
            assert!(fd >= 3, "expected relocated fd >= 3, got {fd}");
        }
        other => panic!("unexpected action[1]: {other:?}"),
    }
    // Self-dup (fd == target) and high FDs need no relocation.
    let mut no_conflict = [
        StdioAction::Dup2 { fd: 0, target: 0 },
        StdioAction::Dup2 { fd: 99, target: 1 },
        StdioAction::Inherit,
    ];
    let scratch2 = resolve_stdio_action_conflicts(&mut no_conflict).unwrap();
    assert!(scratch2.is_empty());
}

// --- resolve_guest_workdir ---

#[test]
fn test_workdir_snap_to_deepest_mount() {
    let tmp = tempfile::tempdir().unwrap();
    let host_a = tmp.path().join("a");
    let host_ab = host_a.join("b");
    let host_abc = host_ab.join("c");
    std::fs::create_dir_all(&host_abc).unwrap();

    let mut vfs = VFS::default();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/mnt1"),
            host: host_a.clone(),
            mode: Some(super::super::vfs::AccessMode::ReadOnly),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/mnt2"),
            host: host_ab.clone(),
            mode: Some(super::super::vfs::AccessMode::ReadOnly),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    let resolved = vfs::resolve_guest_workdir(&vfs, &host_abc, None);
    assert_eq!(
        resolved,
        PathBuf::from("/mnt2/c"),
        "Should snap to the deepest matching mount point and preserve subpath"
    );
}

#[test]
fn test_workdir_orphan_snaps_to_root() {
    let tmp = tempfile::tempdir().unwrap();
    let jail = tmp.path().join("jail");
    let other = tmp.path().join("other");
    std::fs::create_dir_all(&jail).unwrap();
    std::fs::create_dir_all(&other).unwrap();

    let mut vfs = VFS::default();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/"),
            host: jail.clone(),
            mode: Some(super::super::vfs::AccessMode::ReadOnly),
        },
        Path::new("/"),
        false,
    )
    .unwrap();

    let resolved = vfs::resolve_guest_workdir(&vfs, &other, None);
    assert_eq!(
        resolved,
        PathBuf::from("/"),
        "Orphaned host CWD should snap to guest root if it's overmounted"
    );
}

#[test]
fn test_workdir_reverse_mount_shadowing() {
    let tmp = tempfile::tempdir().unwrap();
    let host_dir = tmp.path().join("dir");
    std::fs::create_dir_all(&host_dir).unwrap();

    let mut vfs = VFS::default();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/mnt1"),
            host: host_dir.clone(),
            mode: Some(super::super::vfs::AccessMode::ReadOnly),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/mnt2"),
            host: host_dir.clone(),
            mode: Some(super::super::vfs::AccessMode::ReadOnly),
        },
        Path::new("/"),
        false,
    )
    .unwrap();

    let resolved = vfs::resolve_guest_workdir(&vfs, &host_dir, None);
    assert_eq!(
        resolved,
        PathBuf::from("/mnt2"),
        "Most recently pushed mount sharing the same host path should win"
    );
}

#[test]
fn test_workdir_with_offset_arg() {
    let tmp = tempfile::tempdir().unwrap();
    let host_dir = tmp.path().join("dir");
    std::fs::create_dir_all(&host_dir).unwrap();

    let mut vfs = VFS::default();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/app"),
            host: host_dir.clone(),
            mode: Some(super::super::vfs::AccessMode::ReadWrite),
        },
        Path::new("/"),
        false,
    )
    .unwrap();

    let resolved = vfs::resolve_guest_workdir(&vfs, &host_dir, Some(OsStr::new("src")));
    assert_eq!(
        resolved,
        PathBuf::from("/app/src"),
        "Workdir arg should join relative to snapped CWD"
    );
}

#[test]
fn test_bootstrap_options_env_free() {
    let opts = BootstrapOptions::default();
    assert!(opts.seccomp, "seccomp should default to true");
    assert!(
        !opts.host_cwd.as_os_str().is_empty(),
        "host_cwd should be snapshotted"
    );

    let handle = std::thread::spawn(move || {
        let _ = opts.host_env.len();
        let _ = opts.host_cwd.display();
    });
    handle.join().unwrap();
}

#[test]
fn test_mirage_seccomp_builder() {
    let mirage = Mirage::new().seccomp(false);
    assert!(
        !mirage.seccomp,
        "seccomp(false) should set seccomp to false"
    );
}

// --- Phase 5: Stdio builder wiring ---

#[test]
fn test_mirage_stdio_defaults_to_inherit() {
    let opts = Mirage::new().into_options(OsString::from("cmd"), Vec::new());
    assert_eq!(opts.stdin, Stdio::Inherit, "stdin defaults to Inherit");
    assert_eq!(opts.stdout, Stdio::Inherit, "stdout defaults to Inherit");
    assert_eq!(opts.stderr, Stdio::Inherit, "stderr defaults to Inherit");
}

#[test]
fn test_bootstrap_options_stdio_defaults_to_inherit() {
    let opts = BootstrapOptions::default();
    assert_eq!(opts.stdin, Stdio::Inherit);
    assert_eq!(opts.stdout, Stdio::Inherit);
    assert_eq!(opts.stderr, Stdio::Inherit);
}

#[test]
fn test_mirage_quiet_sets_all_null() {
    let opts = Mirage::new()
        .quiet()
        .into_options(OsString::from("cmd"), Vec::new());
    assert_eq!(opts.stdin, Stdio::Null);
    assert_eq!(opts.stdout, Stdio::Null);
    assert_eq!(opts.stderr, Stdio::Null);
}

#[test]
fn test_mirage_stdio_setters() {
    let opts = Mirage::new()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .into_options(OsString::from("cmd"), Vec::new());
    assert_eq!(opts.stdin, Stdio::Piped);
    assert_eq!(opts.stdout, Stdio::Null);
    assert_eq!(opts.stderr, Stdio::Piped);
}

#[test]
fn test_mirage_stdio_fd_overrides_recorded() {
    let opts = Mirage::new()
        .stdin(Stdio::piped())
        .stdin_fd(7)
        .stdout_fd(8)
        .stderr_fd(9)
        .into_options(OsString::from("cmd"), Vec::new());
    // The FD override is recorded even though a Stdio is also set; the
    // override wins at spawn time (see Stdio::action precedence tests).
    assert_eq!(opts.stdin_fd, Some(7));
    assert_eq!(opts.stdout_fd, Some(8));
    assert_eq!(opts.stderr_fd, Some(9));
    assert_eq!(opts.stdin, Stdio::Piped, "Stdio value itself is preserved");
}

#[test]
fn test_mirage_quiet_after_individual_setters_prevails() {
    let opts = Mirage::new()
        .stdout(Stdio::piped())
        .quiet()
        .into_options(OsString::from("cmd"), Vec::new());
    assert_eq!(opts.stdout, Stdio::Null, "quiet() applied last must win");
}

#[test]
fn test_mirage_individual_setter_after_quiet_prevails() {
    let opts = Mirage::new()
        .quiet()
        .stdout(Stdio::piped())
        .into_options(OsString::from("cmd"), Vec::new());
    assert_eq!(
        opts.stdout,
        Stdio::Piped,
        "later setter must win over quiet()"
    );
    assert_eq!(opts.stdin, Stdio::Null);
    assert_eq!(opts.stderr, Stdio::Null);
}

#[test]
fn test_bootstrap_mkdir_respects_ro_bind_mount() {
    let tmp = tempfile::tempdir().unwrap();
    let ro_host = tmp.path().join("ro");
    std::fs::create_dir_all(&ro_host).unwrap();

    let opts = BootstrapOptions {
        mounts: vec![Mount::Bind {
            mount_point: PathBuf::from("/ro"),
            host: ro_host.clone(),
            mode: Some(super::super::vfs::AccessMode::ReadOnly),
        }],
        work_dir: Some(OsString::from("/ro/new_dir")),
        mkdir: true,
        cmd: OsString::from("/bin/true"),
        ..BootstrapOptions::default()
    };

    let err = Bootstrap::new(opts).expect_err("mkdir on RO bind mount must fail");
    assert!(
        !ro_host.join("new_dir").exists(),
        "must not create directory on RO mount: {err:#}"
    );
}

#[test]
fn test_resolve_host_workdir_branches() {
    use super::super::vfs::{AccessMode, OverlayLayer};

    let tmp = tempfile::tempdir().unwrap();
    let rw_host = tmp.path().join("rw");
    let ro_host = tmp.path().join("ro");
    let lo_host = tmp.path().join("lo");
    let up_host = tmp.path().join("up");
    let ro_child = tmp.path().join("ro_child");
    let rw_child = tmp.path().join("rw_child");
    let unm_child = tmp.path().join("unm_child");
    for d in [
        &rw_host, &ro_host, &lo_host, &up_host, &ro_child, &rw_child, &unm_child,
    ] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::create_dir_all(ro_host.join("existing")).unwrap();
    std::fs::create_dir_all(lo_host.join("gone_dir")).unwrap();
    std::fs::write(up_host.join(".wh.gone_dir"), b"").unwrap();

    let mut vfs = VFS::default();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/rw"),
            host: rw_host.clone(),
            mode: Some(AccessMode::ReadWrite),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/ro"),
            host: ro_host.clone(),
            mode: Some(AccessMode::ReadOnly),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    vfs.push_mount(
        Mount::Overlay {
            mount_point: PathBuf::from("/ovl"),
            layers: vec![
                OverlayLayer::Lower {
                    path: lo_host.clone(),
                },
                OverlayLayer::Upper {
                    path: up_host.clone(),
                },
            ],
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/rw/anc/child"),
            host: ro_child,
            mode: Some(AccessMode::ReadOnly),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/ro/anc/child"),
            host: rw_child,
            mode: Some(AccessMode::ReadWrite),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/__mirage_unm_anc_test__/child"),
            host: unm_child,
            mode: Some(AccessMode::ReadWrite),
        },
        Path::new("/"),
        false,
    )
    .unwrap();

    // 1. Existing directory on RO mount succeeds for both mkdir=false and mkdir=true.
    assert_eq!(
        resolve_host_workdir(&vfs, Path::new("/ro/existing"), false).unwrap(),
        ro_host.join("existing")
    );
    assert_eq!(
        resolve_host_workdir(&vfs, Path::new("/ro/existing"), true).unwrap(),
        ro_host.join("existing")
    );

    // 2. Missing directory with mkdir=false fails with helpful message.
    let err = resolve_host_workdir(&vfs, Path::new("/rw/missing"), false).unwrap_err();
    assert!(
        err.to_string().contains("does not exist on disk"),
        "unexpected error: {err:#}"
    );
    assert!(!rw_host.join("missing").exists());

    // 3. Missing directory on RW bind mount with mkdir=true creates it.
    assert_eq!(
        resolve_host_workdir(&vfs, Path::new("/rw/created"), true).unwrap(),
        rw_host.join("created")
    );
    assert!(rw_host.join("created").is_dir());

    // 4. Missing directory on RW overlay creates it in upper, not lower.
    assert_eq!(
        resolve_host_workdir(&vfs, Path::new("/ovl/new_dir"), true).unwrap(),
        up_host.join("new_dir")
    );
    assert!(up_host.join("new_dir").is_dir());
    assert!(!lo_host.join("new_dir").exists());

    // 5. Whiteouted directory on overlay with mkdir=true resurrects it in upper
    //    and commits post_mutations (removes whiteout, creates .wh..wh..opq).
    assert_eq!(
        resolve_host_workdir(&vfs, Path::new("/ovl/gone_dir"), true).unwrap(),
        up_host.join("gone_dir")
    );
    assert!(up_host.join("gone_dir").is_dir());
    assert!(!up_host.join(".wh.gone_dir").exists());
    assert!(up_host.join("gone_dir/.wh..wh..opq").exists());

    // 6. Whiteouted directory on overlay with mkdir=false fails with NotFound.
    std::fs::write(up_host.join(".wh.still_gone"), b"").unwrap();
    vfs.clear_cache();
    let err = resolve_host_workdir(&vfs, Path::new("/ovl/still_gone"), false).unwrap_err();
    assert!(
        err.to_string()
            .contains("Failed to resolve working directory"),
        "unexpected error: {err:#}"
    );

    // 7. In-mount virtual ancestor: RW materializes, RO fails without creating.
    assert_eq!(
        resolve_host_workdir(&vfs, Path::new("/rw/anc"), true).unwrap(),
        rw_host.join("anc")
    );
    assert!(rw_host.join("anc").is_dir());
    assert!(resolve_host_workdir(&vfs, Path::new("/ro/anc"), true).is_err());
    assert!(!ro_host.join("anc").exists());

    // 8. Intermediate whiteouted directory with lower content: resurrecting
    //    `/ovl/gone_anc/nested/deep` removes `.wh.gone_anc`, marks `gone_anc`
    //    opaque so lower contents stay hidden, and creates `nested/deep` in upper.
    std::fs::create_dir_all(lo_host.join("gone_anc")).unwrap();
    std::fs::write(lo_host.join("gone_anc/lower_secret.txt"), b"hidden").unwrap();
    std::fs::write(up_host.join(".wh.gone_anc"), b"").unwrap();
    vfs.clear_cache();
    assert_eq!(
        resolve_host_workdir(&vfs, Path::new("/ovl/gone_anc/nested/deep"), true).unwrap(),
        up_host.join("gone_anc/nested/deep")
    );
    assert!(up_host.join("gone_anc/nested/deep").is_dir());
    assert!(!up_host.join(".wh.gone_anc").exists());
    assert!(up_host.join("gone_anc/.wh..wh..opq").exists());
    assert!(!lo_host.join("gone_anc/nested").exists());
    let secret_res = vfs.resolve(
        Path::new("/ovl/gone_anc/lower_secret.txt"),
        Intent::Read,
        Links::Stop,
        Path::new("/"),
    );
    assert!(
        secret_res.is_err()
            || secret_res
                .unwrap()
                .host_path()
                .is_none_or(|hp| !hp.exists()),
        "lower file under resurrected intermediate whiteout must stay hidden"
    );

    // 9. Intermediate in-mount virtual ancestors:
    //    - `/rw/anc2/sub` (nested RO child under `/rw/anc2/child`) materializes
    //      `anc2` in `rw_host` and creates `sub` inside it.
    //    - `/ro/anc/child/sub` (RW child under RO parent with virtual `/ro/anc`)
    //      creates `rw_child/sub` without touching `ro_host/anc`.
    //    - `/ro/anc/sub` fails without creating `ro_host/anc`.
    let ro_child2 = tmp.path().join("ro_child2");
    std::fs::create_dir_all(&ro_child2).unwrap();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/rw/anc2/child"),
            host: ro_child2,
            mode: Some(AccessMode::ReadOnly),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    assert_eq!(
        resolve_host_workdir(&vfs, Path::new("/rw/anc2/sub"), true).unwrap(),
        rw_host.join("anc2/sub")
    );
    assert!(rw_host.join("anc2/sub").is_dir());

    let rw_child_dir = tmp.path().join("rw_child");
    assert_eq!(
        resolve_host_workdir(&vfs, Path::new("/ro/anc/child/sub"), true).unwrap(),
        rw_child_dir.join("sub")
    );
    assert!(rw_child_dir.join("sub").is_dir());
    assert!(!ro_host.join("anc").exists());

    assert!(resolve_host_workdir(&vfs, Path::new("/ro/anc/sub"), true).is_err());
    assert!(!ro_host.join("anc").exists());

    // 10. Existing lower directory with new nested subdirs copies up the dir
    //     to upper and creates subdirs there without modifying lower.
    std::fs::create_dir_all(lo_host.join("lower_dir")).unwrap();
    vfs.clear_cache();
    assert_eq!(
        resolve_host_workdir(&vfs, Path::new("/ovl/lower_dir/new_sub/deep"), true).unwrap(),
        up_host.join("lower_dir/new_sub/deep")
    );
    assert!(up_host.join("lower_dir/new_sub/deep").is_dir());
    assert!(!lo_host.join("lower_dir/new_sub").exists());

    // 11. Existing regular file as workdir or as intermediate ancestor fails with ENOTDIR.
    std::fs::write(rw_host.join("a_file"), b"not a dir").unwrap();
    vfs.clear_cache();
    for bad in ["/rw/a_file", "/rw/a_file/sub"] {
        let err = resolve_host_workdir(&vfs, Path::new(bad), true).unwrap_err();
        let io_err = err
            .chain()
            .find_map(|e| e.downcast_ref::<std::io::Error>())
            .expect("expected io::Error in chain");
        assert_eq!(
            io_err.raw_os_error(),
            Some(libc::ENOTDIR),
            "expected ENOTDIR for {bad}, got: {err:#}"
        );
    }
    let err = resolve_host_workdir(&vfs, Path::new("/rw/a_file"), false).unwrap_err();
    let io_err = err
        .chain()
        .find_map(|e| e.downcast_ref::<std::io::Error>())
        .expect("expected io::Error in chain");
    assert_eq!(io_err.raw_os_error(), Some(libc::ENOTDIR));

    // 12. Guest symlink to an existing directory across mounts resolves via Links::Follow.
    std::os::unix::fs::symlink("/ro/existing", rw_host.join("link_to_ro")).unwrap();
    vfs.clear_cache();
    assert_eq!(
        resolve_host_workdir(&vfs, Path::new("/rw/link_to_ro"), false).unwrap(),
        ro_host.join("existing")
    );

    // 13. Unmounted virtual ancestor (outside all mounts) fails without touching host /.
    let err = resolve_host_workdir(&vfs, Path::new("/__mirage_unm_anc_test__"), true).unwrap_err();
    assert!(
        err.to_string()
            .contains("Failed to create working directory"),
        "unexpected error: {err:#}"
    );
    assert!(!Path::new("/__mirage_unm_anc_test__").exists());

    // 14. Pure virtual Empty mount: `--workdir /empty` succeeds with empty
    //     host_workdir (skipping host chdir), while `/empty/sub --mkdir` fails EROFS.
    vfs.push_mount(
        Mount::Empty {
            mount_point: PathBuf::from("/empty"),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    assert_eq!(
        resolve_host_workdir(&vfs, Path::new("/empty"), false).unwrap(),
        PathBuf::new()
    );
    assert_eq!(
        resolve_host_workdir(&vfs, Path::new("/empty"), true).unwrap(),
        PathBuf::new()
    );
    let err = resolve_host_workdir(&vfs, Path::new("/empty/sub"), true).unwrap_err();
    let io_err = err
        .chain()
        .find_map(|e| e.downcast_ref::<std::io::Error>())
        .expect("expected io::Error in chain");
    assert_eq!(io_err.kind(), std::io::ErrorKind::ReadOnlyFilesystem);

    // 15. Absent mount: `--workdir /absent` fails ENOENT, `--mkdir` fails EROFS.
    //     `/:absent` alone fails ENOENT for `/`, but stacking `/app` above it
    //     activates `/` as a valid virtual ancestor workdir.
    vfs.push_mount(
        Mount::Absent {
            mount_point: PathBuf::from("/absent"),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    let err = resolve_host_workdir(&vfs, Path::new("/absent"), false).unwrap_err();
    let io_err = err
        .chain()
        .find_map(|e| e.downcast_ref::<std::io::Error>())
        .expect("expected io::Error in chain");
    assert_eq!(io_err.kind(), std::io::ErrorKind::NotFound);
    let err = resolve_host_workdir(&vfs, Path::new("/absent"), true).unwrap_err();
    let io_err = err
        .chain()
        .find_map(|e| e.downcast_ref::<std::io::Error>())
        .expect("expected io::Error in chain");
    assert_eq!(io_err.kind(), std::io::ErrorKind::ReadOnlyFilesystem);

    let mut detached_vfs = VFS::default();
    detached_vfs
        .push_mount(
            Mount::Absent {
                mount_point: PathBuf::from("/"),
            },
            Path::new("/"),
            false,
        )
        .unwrap();
    let err = resolve_host_workdir(&detached_vfs, Path::new("/"), false).unwrap_err();
    let io_err = err
        .chain()
        .find_map(|e| e.downcast_ref::<std::io::Error>())
        .expect("expected io::Error in chain");
    assert_eq!(io_err.kind(), std::io::ErrorKind::NotFound);

    detached_vfs
        .push_mount(
            Mount::Bind {
                mount_point: PathBuf::from("/app"),
                host: ro_host.clone(),
                mode: Some(AccessMode::ReadOnly),
            },
            Path::new("/"),
            false,
        )
        .unwrap();
    assert_eq!(
        resolve_host_workdir(&detached_vfs, Path::new("/"), false).unwrap(),
        PathBuf::new()
    );
}

#[test]
fn test_expand_rootfs_mounts_and_temp_dir_lifecycle() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let root_dir = tmp.path().join("root");
    let fake_sys = tmp.path().join("sys");
    let fake_dev = tmp.path().join("dev");
    let user_data = tmp.path().join("data");
    let user_tmp = tmp.path().join("user_tmp");
    for d in [
        &root_dir,
        &fake_sys,
        &fake_dev,
        &fake_dev.join("pts"),
        &user_data,
        &user_tmp,
    ] {
        std::fs::create_dir_all(d).unwrap();
    }
    for f in ["null", "zero", "sda"] {
        std::fs::write(fake_dev.join(f), b"").unwrap();
    }

    // 1. With /sys present and no user /dev or /tmp override: root, /proc,
    //    /sys:ro, minimal /dev (excluding non-allowlisted `sda`), /dev/shm,
    //    Mount::Scratch at /tmp, then user mounts.
    let mounts = expand_rootfs_mounts(
        Mount::Bind {
            mount_point: PathBuf::from("/"),
            host: root_dir.clone(),
            mode: None,
        },
        vec![Mount::Bind {
            mount_point: PathBuf::from("/data"),
            host: user_data.clone(),
            mode: Some(super::super::vfs::AccessMode::ReadOnly),
        }],
        &fake_sys,
        &fake_dev,
    )
    .unwrap();
    let mount_points: Vec<&Path> = mounts.iter().map(|m| m.mount_point()).collect();
    assert_eq!(
        mount_points,
        vec![
            Path::new("/"),
            Path::new("/proc"),
            Path::new("/sys"),
            Path::new("/sys/fs/cgroup"),
            Path::new("/dev"),
            Path::new("/dev/null"),
            Path::new("/dev/zero"),
            Path::new("/dev/pts"),
            Path::new("/dev/shm"),
            Path::new("/tmp"),
            Path::new("/data"),
        ]
    );
    assert!(!mount_points.contains(&Path::new("/dev/sda")));
    assert_eq!(
        mounts[1],
        Mount::Proc {
            mount_point: PathBuf::from("/proc"),
        }
    );
    assert_eq!(
        mounts[2],
        Mount::Identity {
            mount_point: PathBuf::from("/sys"),
            host: fake_sys.clone(),
            mode: Some(super::super::vfs::AccessMode::ReadOnly),
        }
    );
    assert_eq!(
        mounts[3],
        Mount::Cgroup2 {
            mount_point: PathBuf::from("/sys/fs/cgroup"),
        }
    );
    assert_eq!(
        mounts[4],
        Mount::Scratch {
            mount_point: PathBuf::from("/dev"),
        }
    );
    assert_eq!(
        mounts[5],
        Mount::Bind {
            mount_point: PathBuf::from("/dev/null"),
            host: fake_dev.join("null"),
            mode: Some(super::super::vfs::AccessMode::ReadWrite),
        }
    );
    assert_eq!(
        mounts[8],
        Mount::Scratch {
            mount_point: PathBuf::from("/dev/shm"),
        }
    );
    assert_eq!(
        mounts[9],
        Mount::Scratch {
            mount_point: PathBuf::from("/tmp"),
        }
    );

    // Building VFS + seed_minimal_dev sets mode 0755 and creates standard symlinks;
    // dropping VFS deletes all scratch tempdirs.
    let vfs = VFS::from_mounts(
        mounts,
        Shared::new(ProgramStats::default()),
        Path::new("/"),
        false,
    )
    .unwrap();
    seed_minimal_dev(&vfs).unwrap();
    let dev_host = vfs
        .resolve(
            Path::new("/dev"),
            super::super::vfs::Intent::Read,
            super::super::vfs::Links::Stop,
            Path::new("/"),
        )
        .unwrap()
        .host_path()
        .unwrap()
        .to_path_buf();
    assert_eq!(
        std::fs::metadata(&dev_host).unwrap().permissions().mode() & 0o777,
        0o755
    );
    for (name, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        assert_eq!(
            std::fs::read_link(dev_host.join(name)).unwrap(),
            Path::new(target)
        );
    }

    let tmp_host = vfs
        .resolve(
            Path::new("/tmp"),
            super::super::vfs::Intent::Read,
            super::super::vfs::Links::Stop,
            Path::new("/"),
        )
        .unwrap()
        .host_path()
        .unwrap()
        .to_path_buf();
    assert!(tmp_host.is_dir());
    drop(vfs);
    assert!(!dev_host.exists());
    assert!(!tmp_host.exists());

    // 2. With /sys missing and user /dev + /tmp overrides: omits /sys, skips
    //    minimal /dev and Mount::Scratch at /tmp.
    let missing_sys = tmp.path().join("no_such_sys");
    let mounts = expand_rootfs_mounts(
        Mount::Bind {
            mount_point: PathBuf::from("/"),
            host: root_dir.clone(),
            mode: None,
        },
        vec![
            Mount::Identity {
                mount_point: PathBuf::from("/dev"),
                host: fake_dev.clone(),
                mode: None,
            },
            Mount::Bind {
                mount_point: PathBuf::from("/tmp"),
                host: user_tmp,
                mode: None,
            },
        ],
        &missing_sys,
        &fake_dev,
    )
    .unwrap();
    let mount_points: Vec<&Path> = mounts.iter().map(|m| m.mount_point()).collect();
    assert_eq!(
        mount_points,
        vec![
            Path::new("/"),
            Path::new("/proc"),
            Path::new("/dev"),
            Path::new("/tmp"),
        ]
    );
    assert!(!mounts.iter().any(|m| matches!(m, Mount::Scratch { .. })));

    // 3. Invalid rootfs variant and non-root mount point fail.
    assert!(
        expand_rootfs_mounts(
            Mount::Empty {
                mount_point: PathBuf::from("/"),
            },
            vec![],
            &missing_sys,
            &fake_dev,
        )
        .is_err()
    );
    assert!(
        expand_rootfs_mounts(
            Mount::Bind {
                mount_point: PathBuf::from("/not_root"),
                host: root_dir,
                mode: None,
            },
            vec![],
            &missing_sys,
            &fake_dev,
        )
        .is_err()
    );
}

#[test]
fn test_console_session_mode_and_is_init_command() {
    assert_eq!(ConsoleSessionMode::from_u8(0), ConsoleSessionMode::Inherit);
    assert_eq!(
        ConsoleSessionMode::from_u8(1),
        ConsoleSessionMode::DetachedSession
    );
    assert_eq!(
        ConsoleSessionMode::from_u8(2),
        ConsoleSessionMode::ControllingTty
    );
    assert_eq!(ConsoleSessionMode::from_u8(99), ConsoleSessionMode::Inherit);

    for name in [
        &b"init"[..],
        b"systemd",
        b"openrc-init",
        b"runit",
        b"runit-init",
        b"s6-svscan",
        b"sysvinit",
        b"tini",
        b"dumb-init",
    ] {
        assert!(is_init_command(Some(name)), "expected init: {name:?}");
    }
    assert!(!is_init_command(Some(b"sh")));
    assert!(!is_init_command(Some(b"bash")));
    assert!(!is_init_command(None));

    let opts = Mirage::new()
        .console_claim_ctty(false)
        .into_options("sh".into(), vec![]);
    assert_eq!(opts.console_claim_ctty, Some(false));
    let opts = Mirage::new()
        .console_claim_ctty(true)
        .into_options("init".into(), vec![]);
    assert_eq!(opts.console_claim_ctty, Some(true));
}

#[test]
fn test_mirage_rootfs_clear_env_matrix() {
    assert!(!Mirage::new().into_options("c".into(), vec![]).clear_env);
    assert!(
        Mirage::new()
            .rootfs("/alpine")
            .into_options("c".into(), vec![])
            .clear_env
    );
    assert!(
        !Mirage::new()
            .rootfs("/alpine")
            .clear_env(false)
            .into_options("c".into(), vec![])
            .clear_env
    );
    assert!(
        !Mirage::new()
            .clear_env(false)
            .rootfs("/alpine")
            .into_options("c".into(), vec![])
            .clear_env
    );
    assert!(
        Mirage::new()
            .clear_env(true)
            .into_options("c".into(), vec![])
            .clear_env
    );
    assert!(!Mirage::new().into_options("c".into(), vec![]).init_mode);
    assert!(
        Mirage::new()
            .rootfs("/alpine")
            .into_options("c".into(), vec![])
            .init_mode
    );
    assert!(
        !Mirage::new()
            .rootfs("/alpine")
            .init(false)
            .into_options("c".into(), vec![])
            .init_mode
    );
    assert!(
        !Mirage::new()
            .init(false)
            .rootfs("/alpine")
            .into_options("c".into(), vec![])
            .init_mode
    );
    assert!(
        Mirage::new()
            .init(true)
            .into_options("c".into(), vec![])
            .init_mode
    );
}

#[test]
fn test_mirage_root_identity_matrix() {
    let host = IdentityConfig::from_host();
    let root = IdentityConfig::root();

    assert_eq!(
        Mirage::new().into_options("c".into(), vec![]).identity,
        host
    );
    assert_eq!(
        Mirage::new()
            .root(true)
            .into_options("c".into(), vec![])
            .identity,
        root
    );
    assert_eq!(
        Mirage::new()
            .root(false)
            .into_options("c".into(), vec![])
            .identity,
        host
    );
    assert_eq!(
        Mirage::new()
            .rootfs("/alpine")
            .into_options("c".into(), vec![])
            .identity,
        root
    );
    assert_eq!(
        Mirage::new()
            .rootfs("/alpine")
            .root(false)
            .into_options("c".into(), vec![])
            .identity,
        host
    );
    assert_eq!(
        Mirage::new()
            .root(false)
            .rootfs("/alpine")
            .into_options("c".into(), vec![])
            .identity,
        host
    );

    for opts in [
        Mirage::new()
            .uid(123)
            .rootfs("/alpine")
            .into_options("c".into(), vec![]),
        Mirage::new()
            .rootfs("/alpine")
            .uid(123)
            .into_options("c".into(), vec![]),
    ] {
        let id = opts.identity;
        assert_eq!((id.uid, id.euid, id.ruid, id.suid), (123, 123, 123, 123));
        assert_eq!((id.gid, id.egid, id.rgid, id.sgid), (0, 0, 0, 0));
        assert_eq!(id.groups, vec![0]);
    }

    for opts in [
        Mirage::new()
            .gid(456)
            .rootfs("/alpine")
            .into_options("c".into(), vec![]),
        Mirage::new()
            .root(true)
            .gid(456)
            .into_options("c".into(), vec![]),
    ] {
        let id = opts.identity;
        assert_eq!((id.uid, id.euid, id.ruid, id.suid), (0, 0, 0, 0));
        assert_eq!((id.gid, id.egid, id.rgid, id.sgid), (456, 456, 456, 456));
        assert_eq!(id.groups, vec![456]);
    }
}

#[test]
fn test_boot_init_resolution_and_container_env_seeding() {
    let mut env = vec![OsString::from("FOO=bar")];
    seed_boot_container_env(&mut env);
    assert_eq!(
        env,
        vec![
            OsString::from("FOO=bar"),
            OsString::from("container=mirage")
        ]
    );

    let mut explicit = vec![OsString::from("container=lxc")];
    seed_boot_container_env(&mut explicit);
    assert_eq!(explicit, vec![OsString::from("container=lxc")]);

    let mut inherited = vec![OsString::from("container")];
    seed_boot_container_env(&mut inherited);
    assert_eq!(inherited, vec![OsString::from("container")]);

    // Init candidate resolution order: /sbin/init -> /usr/sbin/init ->
    // /lib/systemd/systemd -> /usr/lib/systemd/systemd -> fallback /sbin/init.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let make_vfs = || {
        VFS::from_mounts(
            vec![Mount::Bind {
                mount_point: PathBuf::from("/"),
                host: root.clone(),
                mode: Some(crate::tracer::vfs::AccessMode::ReadWrite),
            }],
            Shared::new(ProgramStats::default()),
            tmp.path(),
            false,
        )
        .unwrap()
    };

    assert_eq!(
        resolve_boot_init_cmd(&make_vfs()),
        OsString::from("/sbin/init")
    );

    for (rel, expected) in [
        ("usr/lib/systemd/systemd", "/usr/lib/systemd/systemd"),
        ("lib/systemd/systemd", "/lib/systemd/systemd"),
        ("usr/sbin/init", "/usr/sbin/init"),
        ("sbin/init", "/sbin/init"),
    ] {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"init").unwrap();
        assert_eq!(resolve_boot_init_cmd(&make_vfs()), OsString::from(expected));
    }
}

#[test]
fn test_mirage_boot_hostname_default_and_override() {
    let default_opts = Mirage::new().into_options("c".into(), vec![]);
    assert_eq!(default_opts.identity.hostname, OsString::from("localhost"));

    let mut booted = Mirage::new();
    booted.apply_boot_defaults();
    let boot_opts = booted.into_options("c".into(), vec![]);
    let generated = boot_opts.identity.hostname.to_str().unwrap();
    assert_ne!(generated, "localhost");
    assert_eq!(generated.split('-').count(), 2);

    let mut explicit = Mirage::new().hostname("localhost");
    explicit.apply_boot_defaults();
    let exp_opts = explicit.into_options("c".into(), vec![]);
    assert_eq!(exp_opts.identity.hostname, OsString::from("localhost"));
}

#[test]
fn test_resolve_default_resolv_conf_branches() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let etc = tmp.path().join("etc");
    let run = tmp.path().join("run");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::create_dir_all(&run).unwrap();

    // 1. Regular file -> HostFile(canonical).
    let regular = etc.join("resolv.regular");
    std::fs::write(&regular, b"nameserver 1.1.1.1\n").unwrap();
    assert_eq!(
        resolve_default_resolv_conf(&regular, &[]),
        Some(ResolvConfSource::HostFile(
            std::fs::canonicalize(&regular).unwrap()
        ))
    );

    // 2. Relative symlink -> HostFile(canonical target).
    let stub = run.join("stub.conf");
    std::fs::write(&stub, b"nameserver 127.0.0.53\n").unwrap();
    let link = etc.join("resolv.link");
    symlink("../run/stub.conf", &link).unwrap();
    assert_eq!(
        resolve_default_resolv_conf(&link, &[]),
        Some(ResolvConfSource::HostFile(
            std::fs::canonicalize(&stub).unwrap()
        ))
    );

    // 3. Missing path with fallback IPs -> Ephemeral.
    let missing = etc.join("missing.conf");
    let v4_a = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let v4_b = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    assert_eq!(
        resolve_default_resolv_conf(&missing, &[v4_a, v4_b]),
        Some(ResolvConfSource::Ephemeral(
            b"nameserver 8.8.8.8\nnameserver 1.1.1.1\n".to_vec()
        ))
    );

    // 4. Dangling symlink with IPv6 fallback -> Ephemeral.
    let dangling = etc.join("dangling.conf");
    symlink("../run/nonexistent.conf", &dangling).unwrap();
    let v6 = IpAddr::V6("2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap());
    assert_eq!(
        resolve_default_resolv_conf(&dangling, &[v6]),
        Some(ResolvConfSource::Ephemeral(
            b"nameserver 2001:4860:4860::8888\n".to_vec()
        ))
    );

    // 5. Directory (non-file) or missing path with empty fallback -> None.
    assert_eq!(resolve_default_resolv_conf(&etc, &[]), None);
    assert_eq!(resolve_default_resolv_conf(&missing, &[]), None);
}

#[test]
fn test_build_seeded_etc_hosts_branches() {
    // 1. Existing localhost + hostname == "localhost" -> None.
    assert_eq!(
        build_seeded_etc_hosts(Some("127.0.0.1 localhost\n"), "localhost"),
        None
    );

    // 2. Existing localhost + custom hostname -> appends 127.0.1.1 entry.
    assert_eq!(
        build_seeded_etc_hosts(Some("127.0.0.1 localhost\n"), "eager-turing"),
        Some(b"127.0.0.1 localhost\n127.0.1.1\teager-turing\n".to_vec())
    );

    // 3. Already contains custom hostname -> None.
    assert_eq!(
        build_seeded_etc_hosts(
            Some("127.0.0.1 localhost\n127.0.1.1 eager-turing\n"),
            "eager-turing"
        ),
        None
    );

    // 4. Comment mentioning hostname + no trailing newline -> adds newline and entry.
    assert_eq!(
        build_seeded_etc_hosts(Some("127.0.0.1 localhost # eager-turing"), "eager-turing"),
        Some(b"127.0.0.1 localhost # eager-turing\n127.0.1.1\teager-turing\n".to_vec())
    );

    // 5. Substring token does not satisfy exact hostname match.
    assert_eq!(
        build_seeded_etc_hosts(
            Some("127.0.0.1 localhost\n127.0.1.1 my-box-extra\n"),
            "my-box"
        ),
        Some(b"127.0.0.1 localhost\n127.0.1.1 my-box-extra\n127.0.1.1\tmy-box\n".to_vec())
    );

    // 6. Missing /etc/hosts with localhost.
    assert_eq!(
        build_seeded_etc_hosts(None, "localhost"),
        Some(b"127.0.0.1\tlocalhost\n::1\tlocalhost\n".to_vec())
    );

    // 7. Missing /etc/hosts with custom hostname.
    assert_eq!(
        build_seeded_etc_hosts(None, "my-box"),
        Some(b"127.0.0.1\tlocalhost\n::1\tlocalhost\n127.0.1.1\tmy-box\n".to_vec())
    );
}

#[test]
fn test_mask_unprivileged_systemd_network_units_branches() {
    let resolved_path = Path::new(AUTO_MASKED_SYSTEMD_NETWORK_UNITS[0]);
    let networkd_path = Path::new(AUTO_MASKED_SYSTEMD_NETWORK_UNITS[1]);

    let make_vfs = |root: &Path| {
        let stats = Shared::new(ProgramStats::default());
        VFS::from_mounts(
            vec![Mount::Bind {
                mount_point: PathBuf::from("/"),
                host: root.to_path_buf(),
                mode: None,
            }],
            stats,
            root,
            false,
        )
        .unwrap()
    };

    let tmp_systemd = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp_systemd.path().join("etc/systemd/system")).unwrap();
    let tmp_plain = tempfile::tempdir().unwrap();

    let exists = |vfs: &VFS, p: &Path| {
        vfs.resolve(p, Intent::Read, Links::Stop, Path::new("/"))
            .ok()
            .and_then(|r| r.try_into_host_path().ok())
            .is_some_and(|hp| hp.exists())
    };

    // 1. Privileged + seeded_resolv_conf=true -> neither masked.
    let mut vfs = make_vfs(tmp_systemd.path());
    mask_unprivileged_systemd_network_units(
        &mut vfs,
        &[false, false],
        false,
        true,
        tmp_systemd.path(),
    )
    .unwrap();
    assert!(!exists(&vfs, resolved_path));
    assert!(!exists(&vfs, networkd_path));

    // 2. Unprivileged + seeded_resolv_conf=false -> neither masked.
    let mut vfs = make_vfs(tmp_systemd.path());
    mask_unprivileged_systemd_network_units(
        &mut vfs,
        &[false, false],
        true,
        false,
        tmp_systemd.path(),
    )
    .unwrap();
    assert!(!exists(&vfs, resolved_path));
    assert!(!exists(&vfs, networkd_path));

    // 3. Unprivileged + seeded_resolv_conf=true, no /etc/systemd/system -> neither masked.
    let mut vfs = make_vfs(tmp_plain.path());
    mask_unprivileged_systemd_network_units(
        &mut vfs,
        &[false, false],
        true,
        true,
        tmp_plain.path(),
    )
    .unwrap();
    assert!(!exists(&vfs, resolved_path));
    assert!(!exists(&vfs, networkd_path));

    // 4. Unprivileged + seeded_resolv_conf=true, user_mounted=[true, false] -> only networkd masked.
    let mut vfs = make_vfs(tmp_systemd.path());
    mask_unprivileged_systemd_network_units(
        &mut vfs,
        &[true, false],
        true,
        true,
        tmp_systemd.path(),
    )
    .unwrap();
    assert!(!exists(&vfs, resolved_path));
    assert!(exists(&vfs, networkd_path));
    let net_host = vfs
        .resolve(networkd_path, Intent::Read, Links::Stop, Path::new("/"))
        .unwrap()
        .try_into_host_path()
        .unwrap();
    assert_eq!(fs::metadata(net_host).unwrap().len(), 0);
    assert!(vfs.is_read_only(networkd_path, Path::new("/")).unwrap());

    // 5. Unprivileged + seeded_resolv_conf=true, user_mounted=[false, false] -> both masked (0-byte RO).
    let mut vfs = make_vfs(tmp_systemd.path());
    mask_unprivileged_systemd_network_units(
        &mut vfs,
        &[false, false],
        true,
        true,
        tmp_systemd.path(),
    )
    .unwrap();
    for p in [resolved_path, networkd_path] {
        let hp = vfs
            .resolve(p, Intent::Read, Links::Stop, Path::new("/"))
            .unwrap()
            .try_into_host_path()
            .unwrap();
        assert_eq!(fs::metadata(hp).unwrap().len(), 0);
        assert!(vfs.is_read_only(p, Path::new("/")).unwrap());
    }
}
