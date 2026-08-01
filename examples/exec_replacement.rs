//! Using Mirage as an embeddable library — a "replacement for exec" with VFS
//! powers.
//!
//! This example runs an arbitrary command inside a virtual filesystem, exactly
//! as the `mirage` binary does, but from a plain Rust application. The whole
//! library API is `Bootstrap::run(BootstrapOptions)`: describe mounts +
//! command, get back an exit code.
//!
//! Run with:
//!
//! ```sh
//! cargo run --example exec_replacement -- /bin/ls -la /data
//! ```

use std::ffi::OsString;

use mirage::{AccessMode, Bootstrap, BootstrapOptions, Mount};

fn main() -> anyhow::Result<()> {
    let mut args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let cmd = args.first().cloned().unwrap_or_else(|| "/bin/echo".into());
    let args = args.drain(..).skip(1).collect();

    let exit_code = Bootstrap::run(BootstrapOptions {
        mounts: vec![
            // Read-only view of the whole host filesystem at the same paths.
            Mount::Identity {
                mount_point: "/".into(),
                host: "/".into(),
                mode: Some(AccessMode::ReadOnly),
            },
            // A writable sandbox: /data in the guest is /tmp/mirage-data on
            // the host (created on demand via mkdir).
            Mount::Bind {
                mount_point: "/data".into(),
                host: "/tmp/mirage-data".into(),
                mode: Some(AccessMode::ReadWrite),
            },
        ],
        cmd,
        args,
        // Everything else (stats, host cwd, identity, env) falls back to
        // sensible defaults.
        ..BootstrapOptions::default()
    })?;

    println!("exit code: {exit_code}");
    Ok(())
}
