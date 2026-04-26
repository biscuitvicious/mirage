use std::{fs::write, path::Path};

use gauntlet::*;
use rstest::rstest;
use rstest_reuse::{self, *};

define_gauntlet_env!();
define_gauntlet_test_template!();

#[apply(gauntlet_test)]
#[ignore = "benchmark"]
fn test_tar_stress(#[case] gauntlet: Gauntlet) -> anyhow::Result<()> {
    let alpine_tar = Path::new(gauntlet::alpine::ALPINE_TAR_PATH);
    assert!(alpine_tar.exists());

    const TAR_GUEST_PATH: &str = "/.mirage/alpine.tar.gz";

    let gauntlet = gauntlet
        .with_tmp_bind_mount("/work", MountMode::DefaultReadWrite, |_| Ok(()))
        .with_bind_mount(TAR_GUEST_PATH, alpine_tar, MountMode::ReadOnly)
        .freeze();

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
        .scout_cmd()
        .args(&["-t", "2", "-s", &script])
        .ok()
        .print_timings();

    Ok(())
}

#[apply(gauntlet_test)]
#[ignore = "benchmark"]
fn test_io_loop_read_close(#[case] gauntlet: Gauntlet) -> anyhow::Result<()> {
    let gauntlet = gauntlet
        .with_tmp_bind_mount("/work", MountMode::DefaultReadWrite, |bind| {
            write(bind.join("payload.bin"), vec![0u8; 1024 * 1024])?;
            Ok(())
        })
        .freeze();

    gauntlet
        .scout_cmd()
        .args(&["io_loop", "/work/payload.bin", "500", "4096"])
        .ok()
        .print_timings();

    Ok(())
}

#[apply(gauntlet_test)]
#[ignore = "benchmark"]
fn test_mixed_io_and_nop(#[case] gauntlet: Gauntlet) -> anyhow::Result<()> {
    let gauntlet = gauntlet
        .with_tmp_bind_mount("/work", MountMode::DefaultReadWrite, |bind| {
            write(bind.join("payload.bin"), vec![0u8; 512 * 1024])?;
            Ok(())
        })
        .freeze();

    gauntlet
        .scout_cmd()
        .args(&[
            "-r",
            "nop_loop 20000",
            "-g",
            "-r",
            "io_loop /work/payload.bin 200 8192",
        ])
        .ok()
        .print_timings();

    Ok(())
}
