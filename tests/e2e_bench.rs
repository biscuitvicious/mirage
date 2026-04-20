use std::{fs::write, path::Path, sync::LazyLock};

use gauntlet::*;
use rstest::rstest;
use rstest_reuse::{self, *};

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
#[case::host_passthru_no_seccomp_w_sc(Gauntlet::host_passthru(&GAUNTLET_ENV).without_seccomp())]
#[case::host_bind_no_seccomp_w_sc(Gauntlet::host_bind(&GAUNTLET_ENV).without_seccomp())]
#[case::host_overlay_no_seccomp_wo_sc(Gauntlet::host_overlay(&GAUNTLET_ENV).without_seccomp())]
#[case::alpine_bind_wo_sc(Gauntlet::alpine_bind(&GAUNTLET_ENV))]
#[case::alpine_overlay_wo_sc(Gauntlet::alpine_overlay(&GAUNTLET_ENV))]
#[case::alpine_bind_no_seccomp_wo_sc(Gauntlet::alpine_bind(&GAUNTLET_ENV).without_seccomp())]
#[case::alpine_overlay_no_seccomp_wo_sc(Gauntlet::alpine_overlay(&GAUNTLET_ENV).without_seccomp())]
fn gauntlet_test(#[case] gauntlet: Gauntlet) -> Result<(), anyhow::Error> {
    Ok(())
}

#[apply(gauntlet_test)]
#[ignore = "benchmark"]
fn test_tar_stress(#[case] gauntlet: Gauntlet) -> anyhow::Result<()> {
    let alpine_tar = Path::new(gauntlet::alpine::ALPINE_TAR_PATH);
    assert!(alpine_tar.exists());

    const TAR_GUEST_PATH: &str = "/.mirage/alpine.tar.gz";

    let gauntlet = gauntlet
        .with_tmp_bind_mount("/work", MountMode::DefaultReadWrite, |_| Ok(()))
        .with_bind_mount(TAR_GUEST_PATH, alpine_tar, MountMode::ReadOnly);

    let script = r#"
N=2
T=$$
FILES_A=$(tar -tvzf TARBED | wc -l)

for i in $(seq 1 $N); do
    (
        mkdir -p /work/rt/$T/$i
        cd /work/rt/$T/$i
        tar -xvzf TARBED
        FILES_B=$(find . -type f | wc -l)
        rm -rf /work/rt/$T/$i
    ) &
done
wait
rm -rf /work/rt/$T
echo "tar_stress: $N parallel roundtrips OK ($FILES_A files each)"
"#
    .replace("TARBED", TAR_GUEST_PATH);

    gauntlet
        .helper_cmd()
        .args(&["-t", "2", "-s", &script])
        .run()
        .ok()
        .print_timings();

    Ok(())
}

#[apply(gauntlet_test)]
#[ignore = "benchmark"]
fn test_io_loop_read_close(#[case] gauntlet: Gauntlet) -> anyhow::Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", MountMode::DefaultReadWrite, |bind| {
        write(bind.join("payload.bin"), vec![0u8; 1024 * 1024])?;
        Ok(())
    });

    gauntlet
        .helper_cmd()
        .args(&["io_loop", "/work/payload.bin", "500", "4096"])
        .run()
        .ok()
        .print_timings();

    Ok(())
}

#[apply(gauntlet_test)]
#[ignore = "benchmark"]
fn test_mixed_io_and_nop(#[case] gauntlet: Gauntlet) -> anyhow::Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", MountMode::DefaultReadWrite, |bind| {
        write(bind.join("payload.bin"), vec![0u8; 512 * 1024])?;
        Ok(())
    });

    gauntlet
        .helper_cmd()
        .args(&[
            "-r",
            "nop_loop 20000",
            "-g",
            "-r",
            "io_loop /work/payload.bin 200 8192",
        ])
        .run()
        .ok()
        .print_timings();

    Ok(())
}
