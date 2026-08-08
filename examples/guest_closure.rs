//! In-guest closure demo (Phase 10): run a registered Rust entry *inside* the
//! virtual filesystem with fork-like call/return semantics — without ever
//! calling `fork()`.
//!
//! Run with: `cargo run --example guest_closure`

use std::{env, fs, path::PathBuf};

use mirage::{AccessMode, GuestResult, Mirage, Mount, register_guest_entrypoint};

/// The entry's typed result: serialized back out of the guest.
#[derive(serde::Serialize, serde::Deserialize, Debug)]
struct SumOut {
    sum: i64,
}

// The entry runs inside a fresh exec of this binary (posix_spawn of
// /proc/self/exe, entered via the .init_array trampoline), as a traced guest:
// every path syscall it makes is virtualized by the hypervisor. The free-form
// closure form turns the args into the serialized payload and returns a
// *callable* carrying the mirage + types.
fn sum_and_write(values: Vec<i64>, out_path: String) -> GuestResult<SumOut, String> {
    let sum = values.iter().sum();
    // Writes go through the VFS (the /work mount below).
    fs::write(&out_path, format!("{sum}\n")).map_err(|e| format!("{e}"))?;
    Ok(SumOut { sum })
}

/// The same entry as a single-payload fn, for the handle form (`run`/`spawn`).
#[derive(serde::Serialize, serde::Deserialize)]
struct SumPayload {
    values: Vec<i64>,
    out_path: String,
}

fn sum_and_write_payload(payload: SumPayload) -> GuestResult<SumOut, String> {
    sum_and_write(payload.values, payload.out_path)
}

fn main() -> anyhow::Result<()> {
    let tmp = env::temp_dir().join(format!("mirage-vfs-demo-{}", std::process::id()));
    fs::create_dir_all(&tmp)?;

    // The closure sees /work mapped to `tmp` (read-write).
    let mirage = Mirage::new()
        .mounts(vec![Mount::Bind {
            mount_point: PathBuf::from("/work"),
            host: tmp.clone(),
            mode: Some(AccessMode::ReadWrite),
        }])
        .stdout(mirage::Stdio::inherit());

    // Register on the instance; the free-form closure form returns a
    // callable that carries the mirage + types: `sum_and_write(values, path)?`
    // maps to run().
    let sum_and_write = register_guest_entrypoint!(&mirage, |values: Vec<i64>,
                                                             out_path: String|
     -> GuestResult<SumOut, String> {
        sum_and_write(values, out_path)
    });

    // Blocking variant: args in, typed result out.
    let out: SumOut = sum_and_write(vec![1, 2, 3, 4, 5], "/work/sum.txt".to_string())?;
    println!("sum from inside the guest: {}", out.sum);
    println!(
        "file written through the VFS: {:?}",
        std::fs::read_to_string(tmp.join("sum.txt"))?
    );

    // Spawn + join (the fn-item / handle form — run/spawn on the handle).
    let sum_and_write_handle = register_guest_entrypoint!(&mirage, sum_and_write_payload);
    let task = sum_and_write_handle.spawn(SumPayload {
        values: vec![10, 20],
        out_path: "/work/sum2.txt".to_string(),
    })?;
    let out: SumOut = task.join()?;
    println!("non-blocking sum: {}", out.sum);

    Ok(())
}
