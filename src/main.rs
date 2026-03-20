use std::{fs::File, io::stderr};

use tracing_subscriber::{EnvFilter, filter::LevelFilter};

fn main() -> anyhow::Result<()> {
    init_tracing_subscriber();

    mirage::app::run_iter(std::env::args())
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
        .with_level(false)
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
