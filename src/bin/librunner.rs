//! Library-runner helper used by the gauntlet test harness.
//!
//! Exercises the embeddable library seam directly — `mirage::Mount::from_str`,
//! the `Mirage` builder, and `Mirage::run` — from a dedicated single-threaded
//! process, with no `app.rs` CLI parsing in between. The harness spawns this
//! binary for its `Execution::Library` backend instead of the `mirage` CLI.
//!
//! The CLI surface is deliberately the same as the mirage binary
//! (`-m`, `-w`, `--uid`, `--gid`, `--`), so the harness can reuse its arg
//! builder. The guest's raw wait status is written as a little-endian `u32` to
//! the file named by `$MIRAGE_STATUS_OUT` so the harness can distinguish
//! normal exit from signal termination; librunner itself exits using the same
//! convention as the CLI (the guest's exit code, or `128 + signal`).

use std::{env, os::unix::process::ExitStatusExt, process::ExitCode};

use anyhow::Context;

fn main() -> anyhow::Result<ExitCode> {
    mirage::logging::init_tracing_subscriber()?;

    let args: Vec<String> = env::args().skip(1).collect();

    let mut mounts = Vec::new();
    let mut workdir = None;
    let mut uid = None;
    let mut gid = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-m" | "--mount" => {
                let spec = args
                    .get(i + 1)
                    .with_context(|| format!("missing value for {}", args[i]))?;
                mounts.push(
                    spec.parse::<mirage::Mount>()
                        .with_context(|| format!("invalid mount spec: {spec:?}"))?,
                );
                i += 2;
            }
            "-w" | "--work-dir" => {
                workdir = Some(
                    args.get(i + 1)
                        .with_context(|| format!("missing value for {}", args[i]))?
                        .clone(),
                );
                i += 2;
            }
            "--uid" => {
                uid = Some(
                    args.get(i + 1)
                        .with_context(|| "missing value for --uid")?
                        .parse()
                        .context("invalid --uid")?,
                );
                i += 2;
            }
            "--gid" => {
                gid = Some(
                    args.get(i + 1)
                        .with_context(|| "missing value for --gid")?
                        .parse()
                        .context("invalid --gid")?,
                );
                i += 2;
            }
            "--" => {
                i += 1;
                break;
            }
            other => anyhow::bail!("unexpected argument: {other}"),
        }
    }

    let program = args.get(i).context("cmd is required")?;
    let cmd_args: Vec<String> = args[i + 1..].to_vec();

    let mut mirage = mirage::Mirage::new().mounts(mounts);
    if let Some(dir) = workdir {
        mirage = mirage.workdir(dir);
    }
    if let Some(uid) = uid {
        mirage = mirage.uid(uid);
    }
    if let Some(gid) = gid {
        mirage = mirage.gid(gid);
    }

    let status = mirage
        .run(program, cmd_args)
        .context("mirage library run failed")?;

    let exit_code = match status.code() {
        Some(0) => 0,
        Some(code) => {
            let truncated = (code & 0xff) as u8;
            if truncated == 0 { 1 } else { truncated }
        }
        None => 128 + (status.signal().unwrap_or(0) & 0x7f) as u8,
    };

    if let Ok(status_out) = env::var("MIRAGE_STATUS_OUT") {
        let raw = status.into_raw() as u32;
        std::fs::write(&status_out, raw.to_le_bytes())
            .with_context(|| format!("failed to write status file to {status_out}"))?;
    }

    Ok(ExitCode::from(exit_code))
}
