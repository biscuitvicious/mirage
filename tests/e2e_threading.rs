use anyhow::Result;
use rstest::rstest;
use rstest_reuse::{self, *};
use std::sync::LazyLock;

use gauntlet::*;

static GAUNTLET_ENV: LazyLock<GauntletEnv> = LazyLock::new(|| -> GauntletEnv {
    extern "C" fn cleanup_gauntlet() {
        GAUNTLET_ENV.cleanup();
    }

    unsafe {
        libc::atexit(cleanup_gauntlet);
    }

    const BASE_DIR: &str = env!("CARGO_WORKSPACE_DIR");
    const TMP_DIR: &str = env!("CARGO_TARGET_TMPDIR");
    const MIRAGE_CMD_PATH: &str = env!("CARGO_BIN_EXE_mirage");
    const TEST_HELPER_TMP_DIR: &str = "/dev/shm";
    const ALPINE_ROOTFS_TMP_DIR: &str = "/dev/shm";

    GauntletEnv {
        base_dir: BaseDir::new(BASE_DIR),
        tmp_dir: TMP_DIR.into(),
        mirage_cmd_path: MIRAGE_CMD_PATH.into(),
        test_helper: TestHelper::new(TEST_HELPER_TMP_DIR),
        alpine: Alpine::new(ALPINE_ROOTFS_TMP_DIR),
    }
});

#[template]
#[rstest]
#[case::host_passthru(Gauntlet::host_passthru(&GAUNTLET_ENV))]
#[case::host_bind(Gauntlet::host_bind(&GAUNTLET_ENV))]
#[case::host_overlay(Gauntlet::host_overlay(&GAUNTLET_ENV))]
#[case::alpine_bind(Gauntlet::alpine_bind(&GAUNTLET_ENV))]
#[case::alpine_overlay(Gauntlet::alpine_overlay(&GAUNTLET_ENV))]
fn gauntlet_test(#[case] gauntlet: Gauntlet) -> Result<()> {
    Ok(())
}

#[apply(gauntlet_test)]
fn test_simple_single_threaded_with_prefix(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Run test-helper with one thread executing `access / 0` and prefix enabled
    gauntlet
        .run_test_helper("--prefix-output --threads 1 --routine \"access / 0\"")
        .ok()
        .stdout(|o| o.contains("group-1|thread-1: access(/, 0) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_simple_no_prefix(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Run test-helper without --prefix-output
    gauntlet
        .run_test_helper("--threads 1 --routine \"access / 0\"")
        .ok()
        .stdout(|o| o.contains("access(/, 0) = 0"))
        .stdout(|o| {
            o.validate("Should not contain thread prefix", |t| {
                !t.contains("group-1|thread-1:")
            })
        });

    Ok(())
}

#[apply(gauntlet_test)]
fn test_ls_root(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Test if ls / works inside the jail
    gauntlet
        .run_test_helper("-p --threads 1 --script \"ls /\"")
        .ok()
        .stdout(|o| o.contains("group-1|thread-1:"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_two_threads_parallel(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Run test-helper with two threads in parallel
    gauntlet
        .run_test_helper("-p --threads 2 --routine \"access / 0\"")
        .ok()
        .stdout(|o| o.contains("group-1|thread-1: access(/, 0) = 0"))
        .stdout(|o| o.contains("group-1|thread-2: access(/, 0) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_shell_spawn_threaded(#[case] gauntlet: Gauntlet) -> Result<()> {
    // Test shell spawning (fork/exec) from multiple threads
    gauntlet
        .run_test_helper("-p --threads 2 --script \"echo hello\"")
        .ok()
        .stdout(|o| o.contains("group-1|thread-1: hello"))
        .stdout(|o| o.contains("group-1|thread-2: hello"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_threading_stress(#[case] gauntlet: Gauntlet) -> Result<()> {
    let n_threads = 10;

    // Run many threads doing 'ls' on the root directory
    let result = gauntlet
        .run_test_helper(format!(
            "-p --threads {n_threads} --script \"ls -a1d /.mirage /bin /etc\""
        ))
        .ok();

    assert_eq!(result.stderr.text, "");

    let mut lines = result.stdout.lines();
    lines.sort_by_key(|&l| l.splitn(2, ':').next().unwrap());

    let mut expected_lines = Vec::new();
    for i in 1..=n_threads {
        expected_lines.push(format!("group-1|thread-{:02}: /.mirage", i));
        expected_lines.push(format!("group-1|thread-{:02}: /bin", i));
        expected_lines.push(format!("group-1|thread-{:02}: /etc", i));
    }

    assert_eq!(lines, expected_lines);

    Ok(())
}
