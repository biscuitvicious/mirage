//! Using Mirage as an embeddable library — a `std::process::Command`/`duct`
//! style process builder with virtual-filesystem powers.
//!
//! This example runs an arbitrary command inside a virtual filesystem, exactly
//! as the `mirage` binary does, but from a plain Rust application. The whole
//! library API is `Mirage::run`: describe mounts + command, get back an exit
//! code.
//!
//! Run with:
//!
//! ```sh
//! cargo run --example run_command -- /bin/ls -la /data
//! ```

use std::{ffi::OsString, os::unix::process::ExitStatusExt};

use mirage::{AccessMode, Mirage, Mount};

fn main() -> anyhow::Result<()> {
    let mut args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let cmd = args.first().cloned().unwrap_or_else(|| "/bin/echo".into());
    let args: Vec<OsString> = args.drain(..).skip(1).collect();

    let status = Mirage::new()
        // Read-only view of the whole host filesystem at the same paths.
        .mount(Mount::Identity {
            mount_point: "/".into(),
            host: "/".into(),
            mode: Some(AccessMode::ReadOnly),
        })
        // A writable sandbox: /data in the guest is /tmp/mirage-data on the
        // host (created on demand via mkdir).
        .mount(Mount::Bind {
            mount_point: "/data".into(),
            host: "/tmp/mirage-data".into(),
            mode: Some(AccessMode::ReadWrite),
        })
        .mkdir(true)
        .run(cmd, args)?;

    match status.code() {
        Some(code) => println!("exit code: {code}"),
        None => println!("killed by signal {}", status.signal().map_or(0, |s| s)),
    }
    Ok(())
}
