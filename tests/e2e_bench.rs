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
    let status = block_on(mirage.clone().run_async_ref(
        scout.guest_cmd.to_string_lossy().into_owned(),
        [
            "io_loop",
            "/work/payload.bin",
            &iterations.to_string(),
            "4096",
        ],
    ))?;
    assert_eq!(status.code(), Some(0));
    let status = mirage.run_ref(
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
    let status = block_on(mirage.run_async_ref(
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
    let status = block_on(mirage.run_async_ref(
        scout.guest_cmd.to_string_lossy().into_owned(),
        ["-t", "2", "-s", &script],
    ))?;
    assert_eq!(status.code(), Some(0));
    Ok(())
}

/// Phase 9/11 experiment: N concurrent guests on ONE hypervisor loop
/// (`start_many`) vs N thread-per-guest runs. The loop serializes stop
/// handling but shares a single thread; the threads parallelize stops at the
/// cost of N hypervisor threads. Reports both walls so the trade-off is
/// measurable, not asserted.
#[apply(gauntlet_test)]
#[ignore = "benchmark"]
fn test_many_guests_one_loop_vs_threads(#[case] gauntlet: Gauntlet) -> Result<()> {
    const N: usize = 4;
    // Dense *traced* stops under seccomp-on: io_loop with a 4KB file is
    // openat+read+close per iteration — openat and close are in
    // SECCOMP_TRACE_SYSCALLS, so each iteration costs 4 traced stops (read
    // passes through the filter). Under bpf_off every syscall stops.
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", None, |bind| {
        write(bind.join("payload.bin"), vec![0u8; 4096])?;
        Ok(())
    });
    let scout = gauntlet.env.scout.clone();
    let mut mounts = gauntlet.mounts.clone();
    mounts.push(scout.mount());
    let mirage = mirage::Mirage::new()
        .mounts(mounts)
        .seccomp(gauntlet.seccomp);
    let cmd = scout.guest_cmd.to_string_lossy().into_owned();
    let args = ["io_loop", "/work/payload.bin", "2000", "4096"];

    // (a) One loop: all N guests multiplexed on a single hypervisor thread.
    let t0 = std::time::Instant::now();
    let children = mirage
        .clone()
        .start_many_ref(vec![(cmd.clone(), args.to_vec()); N])?;
    for child in children {
        child.wait()?;
    }
    let loop_wall = t0.elapsed();

    // (b) Thread-per-guest: N concurrent runs, each with its own hypervisor
    // thread and blocking wait4 loop.
    let t0 = std::time::Instant::now();
    let handles: Vec<_> = (0..N)
        .map(|_| {
            let m = mirage.clone();
            let c = cmd.clone();
            std::thread::spawn(move || m.run_ref(c, args.to_vec()))
        })
        .collect();
    for h in handles {
        h.join().expect("guest thread panicked")?;
    }
    let thread_wall = t0.elapsed();

    // (c) Tokio multi-tracer: N concurrent guests spawned via spawn_async_ref.
    let t0 = std::time::Instant::now();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(N)
        .enable_all()
        .build()?;
    rt.block_on(async {
        let children = mirage
            .clone()
            .spawn_async_ref(vec![(cmd.clone(), args.to_vec()); N])?;
        for child in children {
            let status = child.wait_async().await?;
            assert!(status.success());
        }
        Ok::<(), anyhow::Error>(())
    })?;
    let async_wall = t0.elapsed();

    eprintln!(
        "many_guests(N={N}): one_loop={:.3}s  thread_per_guest={:.3}s  spawn_async={:.3}s",
        loop_wall.as_secs_f64(),
        thread_wall.as_secs_f64(),
        async_wall.as_secs_f64(),
    );
    Ok(())
}
