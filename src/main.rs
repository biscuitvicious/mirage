use std::fs::File;

use tracing_subscriber::{EnvFilter, filter::LevelFilter};

fn main() -> anyhow::Result<()> {
    let env_filter = EnvFilter::builder()
        .with_default_directive(LevelFilter::INFO.into())
        .from_env_lossy();

    let file = File::options()
        .append(true)
        .create(true)
        .open("mirage.log")?;

    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(file)
        .with_file(true)
        .with_line_number(true)
        .with_target(false)
        .with_ansi(true)
        .init();

    mirage::app::run_iter(std::env::args())
}
