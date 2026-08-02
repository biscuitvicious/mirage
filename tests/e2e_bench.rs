use std::fs::write;

use gauntlet::*;
use mirage::AccessMode;
use rstest::rstest;
use rstest_reuse::{self, *};

define_gauntlet_env!();
define_gauntlet_test_template!();

#[apply(gauntlet_test)]
#[ignore = "benchmark"]
fn test_tar_stress(#[case] gauntlet: Gauntlet) -> Result<()> {
    let alpine_tar = gauntlet.env.alpine.tar_path();

    assert!(alpine_tar.exists());

    const TAR_GUEST_PATH: &str = "/.mirage/alpine.tar.gz";

    let script = r#"
N=2
T=$$
FILES_A=$(tar -tvzf TARBED | wc -l)

for i in $(seq 1 $N); do
    (
        mkdir -p /work/rt/$T/$i
        cd /work/rt/$T/$i
        tar -xzf TARBED 2>/dev/null
        FILES_B=$(find . -type f | wc -l)
        rm -rf /work/rt/$T/$i
    ) &
done
wait
rm -rf /work/rt/$T
echo "tar_stress: $N parallel roundtrips OK ($FILES_A files each)" >&2
"#
    .replace("TARBED", TAR_GUEST_PATH);

    gauntlet
        .with_tmp_bind_mount("/work", None, |_| Ok(()))
        .with_bind_mount(TAR_GUEST_PATH, alpine_tar, AccessMode::ReadOnly)
        .runner()
        .scout(["-t", "2", "-s", &script])
        .bench_echo()
        .ok();

    Ok(())
}

#[apply(gauntlet_test)]
#[ignore = "benchmark"]
fn test_io_loop_read_close(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet
        .with_tmp_bind_mount("/work", None, |bind| {
            write(bind.join("payload.bin"), vec![0u8; 1024 * 1024])?;
            Ok(())
        })
        .runner();

    // With seccomp off every syscall is ptrace-intercepted, so the io_loop's
    // read/close pairs cost ~10x more tracer stops. Scale iterations down
    // 1/10 to keep the bpf_off variant from taking ~80s.
    let iterations = if runner.seccomp { 500 } else { 50 };

    runner
        .scout(format!("io_loop /work/payload.bin {iterations} 4096").args())
        .bench_echo()
        .ok();

    Ok(())
}

#[apply(gauntlet_test)]
#[ignore = "benchmark"]
fn test_mixed_io_and_nop(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_tmp_bind_mount("/work", None, |bind| {
            write(bind.join("payload.bin"), vec![0u8; 512 * 1024])?;
            Ok(())
        })
        .runner()
        .scout([
            "-r",
            "nop_loop 20000",
            "-g",
            "-r",
            "io_loop /work/payload.bin 200 8192",
        ])
        .bench_echo()
        .ok();

    Ok(())
}
