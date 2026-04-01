use std::fs::File;

use tracing_subscriber::EnvFilter;

pub mod app;
pub mod config;
pub mod tracee;
pub mod tracer;

pub fn init_test_logging() {
    if let Ok(log_path) = std::env::var("LOG_FILE") {
        let file = File::options()
            .create(true)
            .append(true)
            .open(&log_path)
            .expect("Failed to open log file");
        let _ = tracing_subscriber::fmt()
            .with_env_filter(EnvFilter::from_default_env())
            .with_writer(file)
            .with_ansi(false)
            .with_file(true)
            .with_line_number(true)
            .with_target(false)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(EnvFilter::from_default_env())
            .with_test_writer()
            .without_time()
            .with_ansi(false)
            .with_file(true)
            .with_line_number(true)
            .with_target(false)
            .try_init();
    }
}
