use std::{env, process::ExitCode, time::Instant};

use tracing::info;

mod logging;

#[cfg(all(not(target_os = "android"), target_arch = "x86_64"))]
use mimalloc::MiMalloc;

#[cfg(all(not(target_os = "android"), target_arch = "x86_64"))]
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

fn main() -> anyhow::Result<ExitCode> {
    let total_start = Instant::now();

    logging::init_tracing_subscriber()?;

    let result = mirage::app::run(env::args_os);

    let total_time = total_start.elapsed();
    if total_time.as_secs_f64() > 0.01 {
        info!(
            "Exiting app, total execution time: {:.2}s",
            total_time.as_secs_f64()
        );
    }

    result
}
