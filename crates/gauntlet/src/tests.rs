use std::{
    cell::Cell,
    env,
    fs::write,
    io, mem,
    panic::{self, AssertUnwindSafe},
};

use super::{
    output::{Capture, CaptureData, CaptureState, CaptureStats, Invocation, OutputInspector},
    *,
};

/// A `Write + Send` that writes to a shared buffer, for capturing panic
/// output in tests.
#[derive(Clone)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

impl SharedBuffer {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Vec::new())))
    }

    fn take_output(&self) -> String {
        let data = mem::take(&mut *self.0.lock().unwrap());
        String::from_utf8_lossy(&data).into_owned()
    }
}

impl io::Write for SharedBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn test_alpine_tar_path() -> PathBuf {
    env::var("MIRAGE_ALPINE_TAR_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(alpine::ALPINE_TAR_PATH))
}

fn create_test_env() -> GauntletEnv {
    let tmp = env::temp_dir().join(format!("mirage-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    GauntletEnv {
        base_dir: BaseDir::new(&tmp),
        tmp_dir: tmp.clone(),
        mirage_cmd_path: "/usr/bin/echo".into(),
        scout: Scout::new("/tmp/scout"),
        alpine: Alpine::new(test_alpine_tar_path(), &tmp),
        source_filename: "test".to_string(),
        created_datetime: "test".to_string(),
        stats_registry: Arc::new(Mutex::new(Vec::new())),
    }
}

fn create_test_report(status: CommandStatus) -> Report {
    Report::new(
        vec![],
        HashMap::new(),
        Invocation {
            bin: "/usr/bin/mirage".into(),
            args: vec!["-b".into(), "/host:/guest".into()],
            backend: Execution::Binary,
        },
        OsStr::new("/bin/sh").to_os_string(),
        vec![
            OsStr::new("-ec").to_os_string(),
            OsStr::new("echo hello world").to_os_string(),
        ],
        status,
        Capture {
            stdout: OutputInspector::new("OUT", PathBuf::from("/tmp/test.stdout")),
            stderr: OutputInspector::new("ERR", PathBuf::from("/tmp/test.stderr")),
            log: OutputInspector::new("LOG", PathBuf::from("/tmp/test.log")),
        },
    )
}

/// Holds temp dir alive so the capture files remain readable.
struct TestFiles {
    _tmp_dir: tempfile::TempDir,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
    log_path: PathBuf,
}

fn create_test_files() -> TestFiles {
    let tmp_dir = tempfile::tempdir().unwrap();
    let stdout_path = tmp_dir.path().join("stdout");
    let stderr_path = tmp_dir.path().join("stderr");
    let log_path = tmp_dir.path().join("log");

    write(&stdout_path, "hello from stdout\n").unwrap();
    write(&stderr_path, "").unwrap();

    // 50 lines to trigger MultiPage truncation (PAGE_SIZE = 20 → 10 head + 10 tail)
    let log_content: String = (1..=50).map(|i| format!("log line {:03}\n", i)).collect();
    write(&log_path, log_content).unwrap();

    TestFiles {
        _tmp_dir: tmp_dir,
        stdout_path,
        stderr_path,
        log_path,
    }
}

fn create_test_report_with_files(status: CommandStatus, files: &TestFiles) -> Report {
    let base_dir = BaseDir::new(files.log_path.parent().unwrap());
    Report::new(
        vec![],
        HashMap::new(),
        Invocation {
            bin: "/usr/bin/mirage".into(),
            args: vec!["-b".into(), "/host:/guest".into()],
            backend: Execution::Binary,
        },
        OsStr::new("/bin/sh").to_os_string(),
        vec![
            OsStr::new("-ec").to_os_string(),
            OsStr::new("echo hello world").to_os_string(),
        ],
        status,
        Capture {
            stdout: OutputInspector::new("OUT", files.stdout_path.clone())
                .with_base_dir(base_dir.clone()),
            stderr: OutputInspector::new("ERR", files.stderr_path.clone())
                .with_base_dir(base_dir.clone()),
            log: OutputInspector::new("LOG", files.log_path.clone()).with_base_dir(base_dir),
        },
    )
}

// ── Panic with report → context is printed ──────────────────────────

#[test]
fn test_explicit_panic_prints_stored_report() {
    let buffer = SharedBuffer::new();
    let sink = buffer.clone();

    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        let tmp = GauntletTemp::new(&create_test_env()).unwrap();
        tmp.set_report_sink(Box::new(sink));
        tmp.store_last_report(create_test_report(CommandStatus::Exit(0)));
        panic!("explicit panic for testing");
    }));

    assert!(result.is_err());
    let output = buffer.take_output();
    assert!(output.contains("--- Last command output ---"));
    assert!(output.contains("SUB CMD:"));
    assert!(output.contains("CMD:"));
}

#[test]
fn test_err_return_coercion_preserves_context() {
    let buffer = SharedBuffer::new();
    let sink = buffer.clone();

    let test_fn = || -> Result<()> {
        let tmp = GauntletTemp::new(&create_test_env()).unwrap();
        tmp.set_report_sink(Box::new(sink));
        tmp.store_last_report(create_test_report(CommandStatus::Exit(0)));

        let err = anyhow::anyhow!("simulated error");
        Err(err)?;

        Ok(())
    };

    let res = test_fn();
    assert!(res.is_err());

    let output = buffer.take_output();
    assert!(
        output.contains("--- Last command output ---"),
        "Output was: {}",
        output
    );
    assert!(output.contains("SUB CMD:"));
    assert!(output.contains("CMD:"));
}

#[test]
#[allow(clippy::assertions_on_constants)]
fn test_assert_failure_prints_stored_report() {
    let buffer = SharedBuffer::new();
    let sink = buffer.clone();

    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        let tmp = GauntletTemp::new(&create_test_env()).unwrap();
        tmp.set_report_sink(Box::new(sink));
        tmp.store_last_report(create_test_report(CommandStatus::Exit(1)));
        assert!(false, "intentional assertion failure");
    }));

    assert!(result.is_err());
    let output = buffer.take_output();
    assert!(output.contains("--- Last command output ---"));
}

#[test]
#[allow(clippy::unnecessary_literal_unwrap)]
fn test_expect_failure_prints_stored_report() {
    let buffer = SharedBuffer::new();
    let sink = buffer.clone();

    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        let tmp = GauntletTemp::new(&create_test_env()).unwrap();
        tmp.set_report_sink(Box::new(sink));
        tmp.store_last_report(create_test_report(CommandStatus::Exit(1)));
        let _: &str = None.expect("intentional expect failure");
    }));

    assert!(result.is_err());
    let output = buffer.take_output();
    assert!(output.contains("--- Last command output ---"));
}

// ── No panic or no report → nothing extra printed ───────────────────

#[test]
fn test_panic_without_report_prints_nothing() {
    let buffer = SharedBuffer::new();
    let sink = buffer.clone();

    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        let tmp = GauntletTemp::new(&create_test_env()).unwrap();
        tmp.set_report_sink(Box::new(sink));
        // No report stored
        panic!("intentional panic");
    }));

    assert!(result.is_err());
    let output = buffer.take_output();
    assert!(!output.contains("--- Last command output"));
}

#[test]
fn test_normal_drop_does_not_print_report() {
    let buffer = SharedBuffer::new();
    let sink = buffer.clone();

    {
        let tmp = GauntletTemp::new(&create_test_env()).unwrap();
        tmp.set_report_sink(Box::new(sink));
        tmp.store_last_report(create_test_report(CommandStatus::Exit(0)));
        // Normal drop — no panic
    }

    let output = buffer.take_output();
    assert!(
        !output.contains("--- Last command output"),
        "Report should NOT be printed on normal drop"
    );
}

// ── Temp dir preservation on panic ──────────────────────────────────

#[test]
fn test_panic_preserves_temp_dir() {
    let buffer = SharedBuffer::new();
    let sink = buffer.clone();
    let preserved_path: Cell<Option<PathBuf>> = Cell::new(None);

    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        let tmp = GauntletTemp::new(&create_test_env()).unwrap();
        tmp.set_report_sink(Box::new(sink));
        tmp.store_last_report(create_test_report(CommandStatus::Exit(0)));
        preserved_path.set(Some(tmp.inner.tmp_dir.path().to_path_buf()));
        panic!("intentional panic");
    }));

    assert!(result.is_err());
    let path = preserved_path.take().unwrap();
    assert!(
        path.exists(),
        "Temp dir should be preserved on panic: {}",
        path.display()
    );
}

#[test]
fn test_panic_flushes_in_memory_output() {
    let env = create_test_env();
    let out_path = env.tmp_dir.join("test.stdout");
    let err_path = env.tmp_dir.join("test.stderr");
    let log_path = env.tmp_dir.join("test.log");

    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        let tmp = GauntletTemp::new(&env).unwrap();
        tmp.set_report_sink(Box::new(Vec::<u8>::new()));
        // Create a report with in-memory data
        let report = Report::new(
            vec![],
            HashMap::new(),
            Invocation {
                bin: "/bin/sh".into(),
                args: vec![],
                backend: Execution::Binary,
            },
            OsStr::new("sh").to_os_string(),
            Vec::<OsString>::new(),
            CommandStatus::Exit(0),
            Capture {
                stdout: OutputInspector::new(
                    "OUT",
                    CaptureData::Raw {
                        path: out_path.clone(),
                        data: b"hello stdout".to_vec(),
                        stats: CaptureStats {
                            total_uncompressed: 12,
                            total_compressed: None,
                            state: CaptureState::RawMemory,
                        },
                    },
                ),
                stderr: OutputInspector::new(
                    "ERR",
                    CaptureData::Raw {
                        path: err_path.clone(),
                        data: b"hello stderr".to_vec(),
                        stats: CaptureStats {
                            total_uncompressed: 12,
                            total_compressed: None,
                            state: CaptureState::RawMemory,
                        },
                    },
                ),
                log: OutputInspector::new(
                    "LOG",
                    CaptureData::Raw {
                        path: log_path.clone(),
                        data: b"hello log".to_vec(),
                        stats: CaptureStats {
                            total_uncompressed: 9,
                            total_compressed: None,
                            state: CaptureState::RawMemory,
                        },
                    },
                ),
            },
        );
        tmp.store_last_report(report);
        panic!("intentional panic");
    }));

    assert!(result.is_err());
    assert!(out_path.exists(), "stdout should be flushed to disk");
    assert!(err_path.exists(), "stderr should be flushed to disk");
    assert!(log_path.exists(), "log should be flushed to disk");
    assert_eq!(std::fs::read(out_path).unwrap(), b"hello stdout");
    assert_eq!(std::fs::read(err_path).unwrap(), b"hello stderr");
    assert_eq!(std::fs::read(log_path).unwrap(), b"hello log");
}

#[test]
fn test_normal_drop_cleans_up_temp_dir() {
    let preserved_path: Cell<Option<PathBuf>> = Cell::new(None);

    {
        let tmp = GauntletTemp::new(&create_test_env()).unwrap();
        preserved_path.set(Some(tmp.inner.tmp_dir.path().to_path_buf()));
        // Normal drop — no panic, no keep
    }

    let path = preserved_path.take().unwrap();
    assert!(
        !path.exists(),
        "Temp dir should be cleaned up on normal drop: {}",
        path.display()
    );
}

// ── Output format: exact full-output comparison ─────────────────────

/// Exact full-output comparison with exit code 0.
#[test]
fn test_panic_report_exact_output_exit_0() {
    let files = create_test_files();
    let buffer = SharedBuffer::new();
    let sink = buffer.clone();

    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        let tmp = GauntletTemp::new(&create_test_env()).unwrap();
        tmp.set_report_sink(Box::new(sink));
        tmp.store_last_report(create_test_report_with_files(
            CommandStatus::Exit(0),
            &files,
        ));
        panic!("intentional panic");
    }));

    assert!(result.is_err());
    let output = buffer.take_output();

    // Run with --nocapture to see actual output if this assertion fails
    let expected = r#"
--- Last command output ---
SUB CMD: /bin/sh -ec 'echo hello world' # -> exit: 0

FULL CMD:
  $  mirage -b /host:/guest

OUT: <1 line>: hello from stdout

ERR: <empty>

LOG: <20/50 lines shown> (see: log):
  > log line 001
  > log line 002
  > log line 003
  > log line 004
  > log line 005
  > log line 006
  > log line 007
  > log line 008
  > log line 009
  > log line 010
----------------------------------------8<----------------------------------------
... 30 lines omitted, see: log
----------------------------------------8<----------------------------------------
  > log line 041
  > log line 042
  > log line 043
  > log line 044
  > log line 045
  > log line 046
  > log line 047
  > log line 048
  > log line 049
  > log line 050


--- Gauntlet temp dir preserved at: 'test-test-tests-test_panic_report_exact_output_exit_0' ---
"#
    .to_string();
    assert_eq!(output, expected);
}

/// Exact full-output comparison with exit code 42.
#[test]
fn test_panic_report_exact_output_exit_42() {
    let files = create_test_files();
    let buffer = SharedBuffer::new();
    let sink = buffer.clone();

    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        let tmp = GauntletTemp::new(&create_test_env()).unwrap();
        tmp.set_report_sink(Box::new(sink));
        tmp.store_last_report(create_test_report_with_files(
            CommandStatus::Exit(42),
            &files,
        ));
        panic!("intentional panic");
    }));

    assert!(result.is_err());
    let output = buffer.take_output();

    // Run with --nocapture to see actual output if this assertion fails
    let expected = r#"
--- Last command output ---
SUB CMD: /bin/sh -ec 'echo hello world' # -> exit: 42

FULL CMD:
  $  mirage -b /host:/guest

OUT: <1 line>: hello from stdout

ERR: <empty>

LOG: <20/50 lines shown> (see: log):
  > log line 001
  > log line 002
  > log line 003
  > log line 004
  > log line 005
  > log line 006
  > log line 007
  > log line 008
  > log line 009
  > log line 010
----------------------------------------8<----------------------------------------
... 30 lines omitted, see: log
----------------------------------------8<----------------------------------------
  > log line 041
  > log line 042
  > log line 043
  > log line 044
  > log line 045
  > log line 046
  > log line 047
  > log line 048
  > log line 049
  > log line 050


--- Gauntlet temp dir preserved at: 'test-test-tests-test_panic_report_exact_output_exit_42' ---
"#
    .to_string();
    assert_eq!(output, expected);
}

#[test]
fn test_clean_old_temp_dirs_preserves_freshly_extracted_alpine_root() {
    let tmp = tempfile::tempdir().unwrap();
    let env = GauntletEnv {
        base_dir: BaseDir::new(tmp.path()),
        tmp_dir: tmp.path().to_path_buf(),
        mirage_cmd_path: "/usr/bin/echo".into(),
        scout: Scout::new("/tmp/scout"),
        alpine: Alpine::new(test_alpine_tar_path(), tmp.path()),
        source_filename: "test".to_string(),
        created_datetime: "test".to_string(),
        stats_registry: Arc::new(Mutex::new(Vec::new())),
    };

    let root = env.alpine.root_dir().unwrap();
    assert!(root.exists());

    env.clean_old_temp_dirs();
    assert!(
        root.exists(),
        "clean_old_temp_dirs deleted freshly extracted Alpine root {}",
        root.display()
    );
}

#[test]
fn test_clean_old_temp_dirs_respects_live_pid_and_reaps_stale_dirs() {
    use std::time::SystemTime;

    let tmp = tempfile::tempdir().unwrap();
    let env = GauntletEnv {
        base_dir: BaseDir::new(tmp.path()),
        tmp_dir: tmp.path().to_path_buf(),
        mirage_cmd_path: "/usr/bin/echo".into(),
        scout: Scout::new("/tmp/scout"),
        alpine: Alpine::new(test_alpine_tar_path(), tmp.path()),
        source_filename: "test".to_string(),
        created_datetime: "test".to_string(),
        stats_registry: Arc::new(Mutex::new(Vec::new())),
    };

    let old_time = SystemTime::now() - Duration::from_hours(24 * 10);
    let set_old = |path: &Path| {
        std::fs::File::open(path)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
    };

    let stale = tmp.path().join("stale-dir");
    let live_alpine = tmp
        .path()
        .join(format!("alpine-{}-live", std::process::id()));
    let dead_pid = (999_999..1_000_050)
        .find(|&pid| unsafe { libc::kill(pid, 0) } != 0)
        .expect("expected a nonexistent PID");
    let dead_alpine = tmp.path().join(format!("alpine-{dead_pid}-dead"));
    let fresh = tmp.path().join("fresh-dir");

    for dir in [&stale, &live_alpine, &dead_alpine, &fresh] {
        std::fs::create_dir(dir).unwrap();
    }
    set_old(&stale);
    set_old(&live_alpine);
    set_old(&dead_alpine);

    env.clean_old_temp_dirs();

    assert!(!stale.exists(), "stale non-alpine dir must be reaped");
    assert!(
        live_alpine.exists(),
        "live alpine dir matching current PID must be preserved"
    );
    assert!(
        !dead_alpine.exists(),
        "stale alpine dir with dead PID must be reaped"
    );
    assert!(fresh.exists(), "fresh dir must be preserved");
}

#[test]
fn test_guest_error_coercion_preserves_context() {
    let buffer = SharedBuffer::new();
    let sink = buffer.clone();
    let preserved_path: Cell<Option<PathBuf>> = Cell::new(None);

    let test_fn = || -> Result<()> {
        let tmp = GauntletTemp::new(&create_test_env()).unwrap();
        tmp.set_report_sink(Box::new(sink));
        tmp.store_last_report(create_test_report(CommandStatus::Exit(0)));
        preserved_path.set(Some(tmp.inner.tmp_dir.path().to_path_buf()));

        let err: mirage::GuestError<String> =
            mirage::GuestError::Message("simulated guest error".into());
        Err(err)?;

        Ok(())
    };

    let res = test_fn();
    assert!(res.is_err());

    let output = buffer.take_output();
    assert!(
        output.contains("--- Last command output ---"),
        "GuestError coercion must preserve report output, got: {output}"
    );
    let path = preserved_path.take().unwrap();
    assert!(
        path.exists(),
        "GuestError coercion must preserve temp dir: {}",
        path.display()
    );
}

#[test]
fn test_gauntlet_with_mount_appends_and_replace_mounts_replaces() {
    let env: &'static GauntletEnv = Box::leak(Box::new(create_test_env()));
    let g = Gauntlet::bare(env)
        .with_mount(Mount::Empty {
            mount_point: PathBuf::from("/a"),
        })
        .with_mount(Mount::Empty {
            mount_point: PathBuf::from("/b"),
        })
        .with_extra_mounts([Mount::Empty {
            mount_point: PathBuf::from("/c"),
        }]);
    let pts: Vec<_> = g
        .mounts
        .iter()
        .map(|m| m.mount_point().to_path_buf())
        .collect();
    assert_eq!(
        pts,
        vec![
            PathBuf::from("/a"),
            PathBuf::from("/b"),
            PathBuf::from("/c")
        ]
    );

    let replaced = g.replace_mounts(vec![Mount::Empty {
        mount_point: PathBuf::from("/only"),
    }]);
    assert_eq!(replaced.mounts.len(), 1);
    assert_eq!(replaced.mounts[0].mount_point(), Path::new("/only"));
}

#[test]
fn test_gauntlet_unified_knobs_propagate_to_command_and_mirage() {
    let env: &'static GauntletEnv = Box::leak(Box::new(create_test_env()));
    let root = env.tmp_dir.join("rootfs-unit");
    std::fs::create_dir_all(&root).unwrap();

    let g = Gauntlet::bare(env)
        .with_rootfs(&root)
        .with_mkdir(true)
        .with_uid(1000)
        .with_gid(2000)
        .with_hostname("vhost")
        .with_domainname(String::from("vdom"))
        .with_workdir("/work")
        .with_env("FOO", String::from("bar"))
        .with_inherit_fd(3)
        .with_timeout(42)
        .with_mount(Mount::Empty {
            mount_point: PathBuf::from("/e"),
        });

    let cmd = g.run_cmd("/bin/true");
    assert_eq!(cmd.resolve_timeout(), Duration::from_secs(42));
    let args: Vec<String> = cmd
        .build_args()
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(
        args.windows(2)
            .any(|w| w[0] == "--rootfs" && w[1] == root.to_string_lossy())
    );
    assert!(args.iter().any(|a| a == "--mkdir"));
    assert!(args.windows(2).any(|w| w == ["--uid", "1000"]));
    assert!(args.windows(2).any(|w| w == ["--gid", "2000"]));
    assert!(args.windows(2).any(|w| w == ["--hostname", "vhost"]));
    assert!(args.windows(2).any(|w| w == ["--domainname", "vdom"]));
    assert!(args.windows(2).any(|w| w == ["-w", "/work"]));

    // Also verify overlay rootfs arg formatting.
    let ovl_root = Mount::Overlay {
        mount_point: PathBuf::from("/"),
        layers: vec![OverlayLayer::Lower { path: root.clone() }],
    };
    let ovl_args: Vec<String> = g
        .with_rootfs_mount(ovl_root)
        .run_cmd("/bin/true")
        .build_args()
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let expected_ovl = format!("{}:lo", root.to_string_lossy());
    assert!(
        ovl_args
            .windows(2)
            .any(|w| w[0] == "--rootfs" && w[1] == expected_ovl),
        "unexpected args: {ovl_args:?}"
    );

    // Smoke-check mirage() compiles and consumes all unified knobs cleanly.
    let _m = g.mirage();
}

#[test]
#[should_panic(expected = "Command::pipe() requires the library backend")]
fn test_command_pipe_requires_library_backend() {
    let env: &'static GauntletEnv = Box::leak(Box::new(create_test_env()));
    let g = Gauntlet::bare(env).via_binary();
    let _ = g.run_cmd("/bin/true").pipe(g.run_cmd("/bin/true"));
}

#[test]
#[should_panic(expected = "Gauntlet::start_many() requires the library backend")]
fn test_command_start_many_requires_library_backend() {
    let env: &'static GauntletEnv = Box::leak(Box::new(create_test_env()));
    let g = Gauntlet::bare(env).via_binary();
    let _ = g.start_many(vec![g.run_cmd("/bin/true")]);
}

#[test]
fn test_command_guest_and_tracer_env_args() {
    let env: &'static GauntletEnv = Box::leak(Box::new(create_test_env()));
    let g = Gauntlet::bare(env).via_binary().clear_env(true);
    let cmd = g
        .run_cmd("/bin/env")
        .guest_inherit_env("INHERITED")
        .guest_env("CUSTOM", "ok")
        .tracer_env("TMPDIR", "/tmp/tracer_only");
    let args: Vec<String> = cmd
        .build_args()
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(args.contains(&"--clear-env".to_string()), "args={args:?}");
    let pairs: Vec<(&str, &str)> = args
        .windows(2)
        .filter(|w| w[0] == "-e")
        .map(|w| (w[0].as_str(), w[1].as_str()))
        .collect();
    assert_eq!(pairs, vec![("-e", "INHERITED"), ("-e", "CUSTOM=ok")]);
}

#[test]
fn test_with_rootfs_mount_accepts_mount_spec_and_temp_leak_helper() {
    let env: &'static GauntletEnv = Box::leak(Box::new(create_test_env()));
    let g = Gauntlet::bare(env).with_rootfs_mount(
        MountSpec::overlay("/")
            .lower(FsTree::new().file("hello.txt", "hi"))
            .upper_empty(),
    );
    assert!(matches!(g.rootfs, Some(Mount::Overlay { .. })));

    let dir = g.tmp.create_dir("leak_check");
    assert_eq!(count_temp_entries(&dir, "mirage-scratch-"), 0);
    assert_no_temp_leaks(&dir, "mirage-scratch-");
    fs::create_dir(dir.join("mirage-scratch-abc")).unwrap();
    assert_eq!(count_temp_entries(&dir, "mirage-scratch-"), 1);
}

#[test]
fn test_clear_env_option_preserves_rootfs_default() {
    let env: &'static GauntletEnv = Box::leak(Box::new(create_test_env()));
    let root = env.base_dir.path.clone();
    let g = Gauntlet::bare(env).via_binary().with_rootfs(&root);
    assert_eq!(g.clear_env, None);
    let args: Vec<String> = g
        .run_cmd("/bin/sh")
        .build_args()
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(
        !args.contains(&"--clear-env".to_string()),
        "with_rootfs must leave clear_env unset in CLI args: {args:?}"
    );
    assert_eq!(g.init_mode, None);
    assert!(
        !args.contains(&"--init".to_string()) && !args.contains(&"--no-init".to_string()),
        "with_rootfs must leave init_mode unset in CLI args: {args:?}"
    );
    let no_init_args: Vec<String> = g
        .with_init(false)
        .run_cmd("/bin/sh")
        .build_args()
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(no_init_args.contains(&"--no-init".to_string()));
    assert_eq!(g.clear_env(true).clear_env, Some(true));
    assert_eq!(g.clear_env(false).clear_env, Some(false));
    assert_eq!(g.with_init(true).init_mode, Some(true));
    assert_eq!(g.with_init(false).init_mode, Some(false));
    assert_eq!(g.root_identity, None);
    assert!(
        !args.contains(&"--root".to_string()) && !args.contains(&"--no-root".to_string()),
        "with_rootfs must leave root_identity unset in CLI args: {args:?}"
    );
    let root_args: Vec<String> = g
        .with_root(true)
        .run_cmd("/bin/sh")
        .build_args()
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(root_args.contains(&"--root".to_string()));
    let no_root_args: Vec<String> = g
        .with_root(false)
        .run_cmd("/bin/sh")
        .build_args()
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(no_root_args.contains(&"--no-root".to_string()));
    assert_eq!(g.with_root(true).root_identity, Some(true));
    assert_eq!(g.with_root(false).root_identity, Some(false));
}

#[test]
fn test_snapshot_overlay_preserves_siblings_and_root_jail() {
    let env: &'static GauntletEnv = Box::leak(Box::new(create_test_env()));
    let g1 = Gauntlet::bare(env)
        .with_mount(MountSpec::identity("/").ro())
        .with_mount(
            MountSpec::overlay("/work")
                .lower(FsTree::new().file("a", "1"))
                .upper_empty(),
        )
        .with_mount(MountSpec::empty("/sibling"));
    let orig_upper = g1.overlay("/work").upper("");

    let g2 = g1.snapshot_overlay("/work");
    assert_eq!(g2.mounts.len(), 3);
    assert_eq!(g2.mounts[0].mount_point(), Path::new("/"));
    assert_eq!(g2.mounts[2].mount_point(), Path::new("/sibling"));

    let ov2 = g2.overlay("/work");
    assert_eq!(ov2.lower_at(1, ""), orig_upper);
    assert_ne!(ov2.upper(""), orig_upper);
    assert!(ov2.upper("").is_dir());
}

#[test]
fn test_short_dir_cleanup_and_preservation() {
    let normal_path: PathBuf;
    {
        let tmp = GauntletTemp::new(&create_test_env()).unwrap();
        normal_path = tmp.create_short_dir();
        assert!(normal_path.is_dir());
    }
    assert!(
        !normal_path.exists(),
        "short dir should be cleaned up on normal drop"
    );

    let buffer = SharedBuffer::new();
    let sink = buffer.clone();
    let preserved_path: Cell<Option<PathBuf>> = Cell::new(None);
    let res = panic::catch_unwind(AssertUnwindSafe(|| {
        let tmp = GauntletTemp::new(&create_test_env()).unwrap();
        tmp.set_report_sink(Box::new(sink));
        preserved_path.set(Some(tmp.create_short_dir()));
        panic!("preserve short dir");
    }));
    assert!(res.is_err());
    let preserved = preserved_path.take().unwrap();
    assert!(
        preserved.is_dir(),
        "short dir should be preserved on panic: {}",
        preserved.display()
    );
    let _ = std::fs::remove_dir_all(preserved);
}

#[test]
fn test_create_short_dir_in_selection_and_fallback() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let short_sys = root.path().join("s");
    let long_sys = root.path().join("longer_sys_tmp");
    let missing_sys = root.path().join("m");
    let short_env = root.path().join("e");
    let long_env = root.path().join("longer_env_tmp");

    for dir in [&short_sys, &long_sys, &short_env, &long_env] {
        std::fs::create_dir(dir).unwrap();
    }

    // 1. Shorter writable sys_tmp is selected with "m-" prefix.
    let d1 = create_short_dir_in(&short_sys, &long_env).unwrap();
    assert!(d1.path().starts_with(&short_sys));
    assert!(
        d1.path()
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("m-"))
    );

    // 2. sys_tmp longer than env_tmp selects env_tmp.
    let d2 = create_short_dir_in(&long_sys, &short_env).unwrap();
    assert!(d2.path().starts_with(&short_env));

    // 3. Missing sys_tmp selects env_tmp.
    let d3 = create_short_dir_in(&missing_sys, &long_env).unwrap();
    assert!(d3.path().starts_with(&long_env));

    // 4. Shorter existing but unwritable sys_tmp falls back to env_tmp.
    if unsafe { libc::geteuid() != 0 } {
        std::fs::set_permissions(&short_sys, std::fs::Permissions::from_mode(0o555)).unwrap();
        let res = create_short_dir_in(&short_sys, &long_env);
        std::fs::set_permissions(&short_sys, std::fs::Permissions::from_mode(0o755)).unwrap();
        let d4 = res.unwrap();
        assert!(d4.path().starts_with(&long_env));
    }
}
