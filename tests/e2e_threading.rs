use std::{
    fs::{self},
    sync::LazyLock,
};

use anyhow::Result;
use rstest::rstest;
use rstest_reuse::{self, *};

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
#[case::host_passthru_w_sc(Gauntlet::host_passthru(&GAUNTLET_ENV))]
#[case::host_bind_w_sc(Gauntlet::host_bind(&GAUNTLET_ENV))]
#[case::host_overlay_w_sc(Gauntlet::host_overlay(&GAUNTLET_ENV))]
#[case::alpine_bind_w_sc(Gauntlet::alpine_bind(&GAUNTLET_ENV))]
#[case::alpine_overlay_w_sc(Gauntlet::alpine_overlay(&GAUNTLET_ENV))]
#[case::host_passthru_wo_sc(Gauntlet::host_passthru(&GAUNTLET_ENV).without_seccomp())]
#[case::host_bind_wo_sc(Gauntlet::host_bind(&GAUNTLET_ENV).without_seccomp())]
#[case::host_overlay_wo_sc(Gauntlet::host_overlay(&GAUNTLET_ENV).without_seccomp())]
#[case::alpine_bind_wo_sc(Gauntlet::alpine_bind(&GAUNTLET_ENV).without_seccomp())]
#[case::alpine_overlay_wo_sc(Gauntlet::alpine_overlay(&GAUNTLET_ENV).without_seccomp())]
fn gauntlet_test(#[case] gauntlet: Gauntlet) -> Result<()> {
    Ok(())
}

#[apply(gauntlet_test)]
fn test_simple_single_threaded_with_prefix(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .helper_sh("--prefix-output --threads 1 --routine \"access / 0\"")
        .run()
        .ok()
        .stdout(|o| o.contains("group-1|thread-1: access(/, 0) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_simple_no_prefix(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .helper_sh("--threads 1 --routine \"access / 0\"")
        .run()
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
    gauntlet
        .helper_sh("-p --threads 1 --script \"ls /\"")
        .run()
        .ok()
        .stdout(|o| o.contains("group-1|thread-1:"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_two_threads_parallel(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .helper_sh("-p --threads 2 --routine \"access / 0\"")
        .run()
        .ok()
        .stdout(|o| o.contains("group-1|thread-1: access(/, 0) = 0"))
        .stdout(|o| o.contains("group-1|thread-2: access(/, 0) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_shell_spawn_threaded(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .helper_sh("-p --threads 2 --script \"echo hello\"")
        .run()
        .ok()
        .stdout(|o| o.contains("group-1|thread-1: hello"))
        .stdout(|o| o.contains("group-1|thread-2: hello"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_threading_stress(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |o| {
        fs::write(o.lower("child_a"), "hello world")?;

        Ok(())
    });

    let n_threads = 100_usize;
    let n_width = n_threads.ilog10() as usize + 1;

    let result = gauntlet
        .helper_sh(format!(
            r#"-p \
            -g -t {n_threads} -s 'ls -a1d /.mirage /bin /etc /work' \
            -g -t {n_threads} -s 'touch /work/child_a' -r 'fstat /work/child_a' \
            -g -t {n_threads} -s 'mkdir -p /work/dir1 /work/dir2' -s 'touch /work/dir1/item' \
            "#
        ))
        .run()
        .ok();

    assert!(matches!(result.stderr.content(), OutputContent::Empty));

    let mut lines = result.stdout.read_lines_ok().collect::<Vec<_>>();
    lines.sort_by_key(|l| l.split(':').next().unwrap().to_string());

    let ino = lines
        .iter()
        .next_back()
        .unwrap()
        .split(' ')
        .nth(3)
        .unwrap()
        .split('=')
        .nth(1)
        .unwrap();

    let mut expected_lines = Vec::new();
    for i in 1..=n_threads {
        expected_lines.push(format!("group-1|thread-{:0n_width$}: /.mirage", i));
        expected_lines.push(format!("group-1|thread-{:0n_width$}: /bin", i));
        expected_lines.push(format!("group-1|thread-{:0n_width$}: /etc", i));
        expected_lines.push(format!("group-1|thread-{:0n_width$}: /work", i));
    }

    for i in 1..=n_threads {
        expected_lines.push(format!(
            "group-2|thread-{:0n_width$}: fstat(/work/child_a) ok: ino={ino} mode=100644 size=11",
            i
        ));
    }

    assert_eq!(lines, expected_lines);

    Ok(())
}
