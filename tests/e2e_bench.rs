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

/// Minimal `block_on` for the async bench: the hypervisor future blocks its
/// driving thread internally (`pump(None)`), so a single poll completes it.
fn block_on<F: std::future::Future>(f: F) -> F::Output {
    use std::{
        pin::pin,
        task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
    };
    fn noop_raw() -> RawWaker {
        fn clone(_: *const ()) -> RawWaker {
            noop_raw()
        }
        fn wake(_: *const ()) {}
        fn wake_by_ref(_: *const ()) {}
        fn drop(_: *const ()) {}
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake_by_ref, drop);
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    // SAFETY: the vtable is valid for the lifetime of the poll below.
    let waker = unsafe { Waker::from_raw(noop_raw()) };
    let mut cx = Context::from_waker(&waker);
    match pin!(f).poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("the hypervisor future must complete in a single poll"),
    }
}

/// Phase 11: the same io_loop workload driven through the **async**
/// hypervisor loop (`Mirage::run_async`). The tracer stats should match the
/// blocking path — the loop mechanics differ, the ptrace stop cost does not.
#[apply(gauntlet_test)]
#[ignore = "benchmark"]
fn test_io_loop_read_close_async(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", None, |bind| {
        write(bind.join("payload.bin"), vec![0u8; 1024 * 1024])?;
        Ok(())
    });
    let scout = gauntlet.env.scout.clone();
    let mut mounts = gauntlet.mounts.clone();
    mounts.push(scout.mount());
    gauntlet::init_bench_tracing();
    let mirage = mirage::Mirage::new()
        .mounts(mounts)
        .seccomp(gauntlet.seccomp);
    let iterations = if gauntlet.seccomp { 500 } else { 50 };
    let status = block_on(mirage.clone().run_async(
        scout.guest_cmd.to_string_lossy().into_owned(),
        [
            "io_loop",
            "/work/payload.bin",
            &iterations.to_string(),
            "4096",
        ],
    ))?;
    assert_eq!(status.code(), Some(0));
    let status = mirage.run(
        scout.guest_cmd.to_string_lossy().into_owned(),
        [
            "io_loop",
            "/work/payload.bin",
            &iterations.to_string(),
            "4096",
        ],
    )?;
    assert_eq!(status.code(), Some(0));
    Ok(())
}

/// Phase 11: the mixed nop+io workload through the async pump loop.
#[apply(gauntlet_test)]
#[ignore = "benchmark"]
fn test_mixed_io_and_nop_async(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", None, |bind| {
        write(bind.join("payload.bin"), vec![0u8; 512 * 1024])?;
        Ok(())
    });
    let scout = gauntlet.env.scout.clone();
    let mut mounts = gauntlet.mounts.clone();
    mounts.push(scout.mount());
    gauntlet::init_bench_tracing();
    let mirage = mirage::Mirage::new()
        .mounts(mounts)
        .seccomp(gauntlet.seccomp);
    let status = block_on(mirage.run_async(
        scout.guest_cmd.to_string_lossy().into_owned(),
        [
            "-r",
            "nop_loop 20000",
            "-g",
            "-r",
            "io_loop /work/payload.bin 200 8192",
        ],
    ))?;
    assert_eq!(status.code(), Some(0));
    Ok(())
}

/// Phase 11: the tar-stress workload through the async pump loop.
#[apply(gauntlet_test)]
#[ignore = "benchmark"]
fn test_tar_stress_async(#[case] gauntlet: Gauntlet) -> Result<()> {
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

    let gauntlet = gauntlet
        .with_tmp_bind_mount("/work", None, |_| Ok(()))
        .with_bind_mount(TAR_GUEST_PATH, alpine_tar, AccessMode::ReadOnly);
    let scout = gauntlet.env.scout.clone();
    let mut mounts = gauntlet.mounts.clone();
    mounts.push(scout.mount());
    gauntlet::init_bench_tracing();
    let mirage = mirage::Mirage::new()
        .mounts(mounts)
        .seccomp(gauntlet.seccomp);
    let status = block_on(mirage.run_async(
        scout.guest_cmd.to_string_lossy().into_owned(),
        ["-t", "2", "-s", &script],
    ))?;
    assert_eq!(status.code(), Some(0));
    Ok(())
}
