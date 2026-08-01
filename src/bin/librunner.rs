use std::{env, os::unix::process::ExitStatusExt};

use anyhow::{Context, Result};

fn main() -> Result<()> {
    mirage::logging::init_tracing_subscriber()?;

    let args: Vec<String> = env::args().skip(1).collect();

    let mut mounts = Vec::new();
    let mut workdir = None;
    let mut uid = None;
    let mut gid = None;
    let mut seccomp = true;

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
            "--no-seccomp" => {
                seccomp = false;
                i += 1;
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

    let mut mirage = mirage::Mirage::new().mounts(mounts).seccomp(seccomp);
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

    if let Ok(out_path) = env::var("MIRAGE_STATUS_OUT") {
        let raw_wait_status = status.into_raw() as u32;
        let _ = std::fs::write(&out_path, raw_wait_status.to_le_bytes())
            .with_context(|| format!("failed to write status to {out_path}"));
    }

    let exit_code = match status.code() {
        Some(code) => code as u8,
        None => (128 + status.signal().unwrap_or(0)) as u8,
    };

    std::process::exit(exit_code as i32);
}
