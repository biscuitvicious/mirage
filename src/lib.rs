pub mod app;
pub mod config;
pub mod tracee;
pub mod tracer;
pub mod types;

#[macro_use]
extern crate macro_rules_attribute;

derive_alias! {
    #[derive(_Basics!)] = #[derive(
        Debug, Clone, PartialEq, Hash
    )];

    #[derive(Data!)] = #[derive(
        Debug, Clone, Copy, PartialEq, Eq, Hash
    )];
}

pub fn init_test_logging() {
    let _ = tracing_subscriber::fmt()
        .without_time()
        .with_test_writer()
        .try_init();
}
