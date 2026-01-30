pub mod app;
pub mod config;
pub mod machine;
pub mod runner;
pub mod scratch_area;
pub mod tracer;
pub mod types;
pub mod vfs;

#[macro_use]
extern crate macro_rules_attribute;

derive_alias! {
    #[derive(_Basics!)] = #[derive(
        Debug, Clone, PartialEq
    )];

    #[derive(Data!)] = #[derive(
        Debug, Clone, Copy, PartialEq, Eq
    )];
}
