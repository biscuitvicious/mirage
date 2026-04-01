use std::{fs::File, io::stderr, time::Instant};

#[cfg(not(target_os = "android"))]
use mimalloc::MiMalloc;
use tracing::info;
use tracing_subscriber::{filter::LevelFilter, EnvFilter};

#[cfg(not(target_os = "android"))]
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

fn main() -> anyhow::Result<()> {
    let total_start = Instant::now();
    init_tracing_subscriber();

    let result = mirage::app::run_iter(std::env::args());

    let total_time = total_start.elapsed();
    if total_time.as_secs_f64() > 0.01 {
        info!(
            "Main exiting, total execution: {:.2}s",
            total_time.as_secs_f64()
        );
    }

    result
}

// TODO: Configure tracing subscriber with Registry and Layers -- this is the idiomatic way as opposed to using legacy Subscriber
fn init_tracing_subscriber() {
    let env_filter = EnvFilter::builder()
        .with_default_directive(LevelFilter::OFF.into())
        .from_env_lossy();

    let fmt = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_file(true)
        .with_line_number(true)
        .with_target(false)
        .without_time();

    if let Ok(log_path) = std::env::var("LOG_FILE") {
        let file = File::options()
            .create(true)
            .append(true)
            .open(&log_path)
            .unwrap_or_else(|_| {
                panic!(
                    "Failed to open configured log file for writing: {}",
                    log_path
                )
            });

        fmt.with_writer(file).init();
    } else {
        fmt.with_writer(stderr).init();
    }
}
