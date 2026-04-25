mod execute;
mod parse;
mod plan;
mod routines;

use std::{
    io::{self, Write},
    process::ExitCode,
    sync::{Arc, Mutex},
};

use anyhow::Result;
use execute::{Executor, ThreadingDispatch, INFRA_EXIT_CODE};
use parse::{try_parse_args, AppArgs};

#[cfg(all(not(target_os = "android"), target_arch = "x86_64"))]
use mimalloc::MiMalloc;

#[cfg(all(not(target_os = "android"), target_arch = "x86_64"))]
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().collect();

    let app_args = match try_parse_args(&raw_args) {
        Ok(args) => args,
        Err(e) => {
            if let Some(clap_err) = e.downcast_ref::<clap::Error>() {
                let _ = clap_err.print();
                if clap_err.exit_code() == 0 {
                    return ExitCode::SUCCESS;
                }
                return ExitCode::from(INFRA_EXIT_CODE);
            }
            eprintln!("Error: {e}");
            return ExitCode::from(INFRA_EXIT_CODE);
        }
    };

    if app_args.plan.groups.is_empty() {
        let usage = <AppArgs as clap::CommandFactory>::command().render_usage();
        eprintln!("Error: nothing to run\n{usage}\nUse --help for more information.");
        return ExitCode::from(INFRA_EXIT_CODE);
    }

    let dispatch = build_dispatch(&app_args);

    let out = match build_out(&app_args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::from(INFRA_EXIT_CODE);
        }
    };
    let out = Arc::new(Mutex::new(out));
    let err = Arc::new(Mutex::new(std::io::stderr()));

    match dispatch
        .run(&app_args.plan, out, err, app_args.prefix_output)
        .await
    {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            eprintln!("Error: {e:#}");
            ExitCode::from(INFRA_EXIT_CODE)
        }
    }
}

fn build_out(app_args: &parse::AppArgs) -> Result<Box<dyn Write + Send + Sync + 'static>> {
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

fn build_dispatch(app_args: &parse::AppArgs) -> ThreadingDispatch {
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
