use std::fs::File;

use tracing_subscriber::EnvFilter;

pub mod app;
pub mod config;
pub mod tracee;
pub mod tracer;
pub mod types;

#[macro_use]
extern crate macro_rules_attribute;

derive_alias! {
    #[derive(Service!)] = #[derive(
        Clone,
    )];

    #[derive(Data!)] = #[derive(
        Clone, Copy, PartialEq, Eq, Hash,
    )];

    #[derive(Order!)] = #[derive(
        Ord, PartialOrd,
    )];

    #[derive(Serde!)] = #[derive(
        ::serde::Serialize, ::serde::Deserialize,
    )];
}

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
