fn main() -> anyhow::Result<()> {
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("mirage=info"));

    tracing_subscriber::fmt()
        .without_time()
        .with_env_filter(env_filter)
        .with_target(false)
        .init();
    mirage::app::run_iter(std::env::args())
}
