use std::{env, fs::File, io::stderr, time::Instant};

use anyhow::Context;
use tracing::info;
use tracing_subscriber::{EnvFilter, filter::LevelFilter};

#[cfg(all(not(target_os = "android"), target_arch = "x86_64"))]
use mimalloc::MiMalloc;

#[cfg(all(not(target_os = "android"), target_arch = "x86_64"))]
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

fn main() -> anyhow::Result<()> {
    let total_start = Instant::now();

    init_tracing_subscriber()?;

    let result = mirage::app::run(env::args);

    let total_time = total_start.elapsed();
    if total_time.as_secs_f64() > 0.01 {
        info!(
            "Exiting app, total execution time: {:.2}s",
            total_time.as_secs_f64()
        );
    }

    result
}

// TODO: Configure tracing subscriber with Registry and Layers -- this is the idiomatic way as opposed to using legacy Subscriber
fn init_tracing_subscriber() -> anyhow::Result<()> {
    let env_filter = EnvFilter::builder()
        .with_default_directive(LevelFilter::OFF.into())
        .from_env_lossy();

    let fmt = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_file(true)
        .with_line_number(true)
        .with_target(false)
        .with_ansi(false)
        .without_time();

    if let Ok(log_path) = env::var("LOG_FILE") {
        let file = File::options()
            .create(true)
            .append(true)
            .open(&log_path)
            .with_context(|| {
                format!(
                    "Failed to open configured LOG_FILE for writing: '{}'",
                    log_path
                )
            })?;

        fmt.with_writer(file).init();
    } else {
        fmt.with_writer(stderr).init();
    }

    Ok(())
}
