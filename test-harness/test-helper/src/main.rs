mod execute;
mod parse;
mod plan;
mod routines;

use std::{
    io::{self, Write},
    process::exit,
    sync::{Arc, Mutex},
};

use anyhow::Result;
use clap::CommandFactory;
use execute::{Executor, ThreadingDispatch};

#[cfg(all(not(target_os = "android"), target_arch = "x86_64"))]
use mimalloc::MiMalloc;

#[cfg(all(not(target_os = "android"), target_arch = "x86_64"))]
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let raw_args: Vec<String> = std::env::args().collect();

    // parse_args handles --help and missing args via Clap's arg_required_else_help
    let app_args = parse_args(&raw_args);
    if app_args.plan.groups.is_empty() {
        AppArgs::command().print_help()?;
        exit(1);
    }

    let dispatch = build_dispatch(&app_args);

    let out = build_out(&app_args)?;
    let out = Arc::new(Mutex::new(out));

    let err = Arc::new(Mutex::new(std::io::stderr()));

    use anyhow::Context;
    dispatch
        .run(&app_args.plan, out, err, app_args.prefix_output)
        .await
        .context("Plan execution failed")?;

    Ok(())
}

fn build_out(app_args: &AppArgs) -> Result<Box<dyn Write + Send + Sync + 'static>, anyhow::Error> {
    let out: Box<dyn std::io::Write + Send + Sync + 'static> = if let Some(ref o) = app_args.output
    {
        if let Ok(fd) = o.parse::<i32>() {
            use std::os::unix::io::FromRawFd;
            unsafe { Box::new(std::fs::File::from_raw_fd(fd)) }
        } else {
            Box::new(std::fs::File::create(o)?)
        }
    } else {
        Box::new(io::stdout())
    };

    Ok(out)
}

use std::time::Duration;

use crate::parse::{parse_args, AppArgs};

fn build_dispatch(app_args: &AppArgs) -> ThreadingDispatch {
    let executor = if app_args.dry_run {
        Executor::DryRun
    } else {
        Executor::Live {
            timeout: Duration::from_secs(app_args.timeout_secs),
            watchdog: true,
        }
    };

    ThreadingDispatch { executor }
}
