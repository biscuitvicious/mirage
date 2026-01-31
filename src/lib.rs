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
