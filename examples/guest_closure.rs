//! In-guest closure demo (Phase 10): run a registered Rust entry *inside* the
//! virtual filesystem with fork-like call/return semantics — without ever
//! calling `fork()`.
//!
//! Run with: `cargo run --example guest_closure`

use std::path::PathBuf;

use mirage::{AccessMode, Mirage, Mount};

/// The entry's environment: serialized into the guest, deserialized there.
#[derive(serde::Serialize, serde::Deserialize)]
struct SumEnv {
    values: Vec<i64>,
    out_path: String,
}

/// The entry's typed result: serialized back out of the guest.
#[derive(serde::Serialize, serde::Deserialize, Debug)]
struct SumOut {
    sum: i64,
}

// The entry is registered in this binary's `mirage_entrypoints` linker section, so
// the re-exec'd child (a fresh posix_spawn of /proc/self/exe) finds it through
// the same section scan. It runs as a traced guest: every path syscall it
// makes is virtualized by the hypervisor.
mirage::register_guest_entrypoint!("sum_and_write", |env: SumEnv| -> anyhow::Result<SumOut> {
    let sum = env.values.iter().sum();
    // Writes go through the VFS (the /work mount below).
    std::fs::write(&env.out_path, format!("{sum}\n"))?;
    Ok(SumOut { sum })
});

fn main() -> anyhow::Result<()> {
    let tmp = std::env::temp_dir().join(format!("mirage-vfs-demo-{}", std::process::id()));
    std::fs::create_dir_all(&tmp)?;

    // The closure sees /work mapped to `tmp` (read-write).
    let mirage = Mirage::new()
        .mounts(vec![Mount::Bind {
            mount_point: PathBuf::from("/work"),
            host: tmp.clone(),
            mode: Some(AccessMode::ReadWrite),
        }])
        .stdout(mirage::Stdio::inherit());

    // Blocking variant: env in, typed result out.
    let out: SumOut = mirage.clone().run_in_guest(
        "sum_and_write",
        SumEnv {
            values: vec![1, 2, 3, 4, 5],
            out_path: "/work/sum.txt".to_string(),
        },
    )?;
    println!("sum from inside the guest: {}", out.sum);
    println!(
        "file written through the VFS: {:?}",
        std::fs::read_to_string(tmp.join("sum.txt"))?
    );

    // Non-blocking variant.
    let task = mirage.spawn_in_guest::<_, _, String>(
        "sum_and_write",
        SumEnv {
            values: vec![10, 20],
            out_path: "/work/sum2.txt".to_string(),
        },
    )?;
    let out: SumOut = task.join()?;
    println!("non-blocking sum: {}", out.sum);

    Ok(())
}
