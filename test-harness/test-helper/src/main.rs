mod execute;
mod parse;
mod plan;
mod routines;

use anyhow::Result;
use execute::{Executor, ThreadingDispatch};
use std::io::{self, Write};
use std::sync::{Arc, Mutex};

#[cfg(all(not(target_os = "android"), target_arch = "x86_64"))]
use mimalloc::MiMalloc;

#[cfg(all(not(target_os = "android"), target_arch = "x86_64"))]
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[tokio::main]
async fn main() -> Result<()> {
    let raw_args: Vec<String> = std::env::args().collect();

    // parse_args handles --help and missing args via Clap's arg_required_else_help
    let app_args = parse::parse_args(&raw_args).unwrap_or_else(|e| parse_error(e));

    if app_args.plan.groups.is_empty() {
        use clap::CommandFactory;
        parse::AppArgs::command().print_help()?;
        std::process::exit(1);
    }

    let dispatch = build_dispatch(&app_args);

    let out = build_out(&app_args)?;
    let out = Arc::new(Mutex::new(out));

    let err = Arc::new(Mutex::new(std::io::stderr()));

    let exit_code = dispatch
        .run(&app_args.plan, out, err, app_args.prefix_output)
        .await?;

    if exit_code != 0 {
        eprintln!("Command failed with exit code: {}", exit_code);
    }

    std::process::exit(exit_code);
}

fn parse_error(e: anyhow::Error) -> ! {
    if let Some(clap_err) = e.downcast_ref::<clap::Error>() {
        clap_err.exit();
    }
    eprintln!("Error: {}", e);
    std::process::exit(1);
}

fn build_out(app_args: &parse::AppArgs) -> Result<Box<dyn Write + Send + 'static>, anyhow::Error> {
    let out: Box<dyn std::io::Write + Send + 'static> = if let Some(ref o) = app_args.output {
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

fn build_dispatch(app_args: &parse::AppArgs) -> ThreadingDispatch {
    let executor = if app_args.dry_run {
        Executor::DryRun
    } else {
        Executor::Live {
            timeout: Duration::from_secs(app_args.timeout_secs),
        }
    };

    ThreadingDispatch { executor }
}
