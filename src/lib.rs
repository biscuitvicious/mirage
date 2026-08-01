pub mod app;
pub mod config;
pub mod registry;
pub mod tracee;
pub mod tracer;

// Convenience re-exports so embedders can use `mirage::{Bootstrap, Mount,
// ...}` instead of reaching into `mirage::tracer::*`. `Bootstrap::run` is the
// exec-replacement entry point; `Mount` describes the virtual filesystem.
pub use tracer::{
    bootstrap::{Bootstrap, BootstrapOptions},
    hypervisor::Hypervisor,
    vfs::{AccessMode, Mount, VFS},
};
