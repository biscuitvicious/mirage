fn main() -> anyhow::Result<()> {
    env_logger::init();
    mirage::app::run_iter(std::env::args())
}
