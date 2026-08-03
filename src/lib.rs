pub mod app;
pub mod config;
pub mod logging;
pub mod registry;
pub mod tracee;
pub mod tracer;

// Convenience re-exports so embedders can use `mirage::{Mirage, Mount, ...}`
// instead of reaching into `mirage::tracer::*`. `Mirage::run` is the
// process-builder entry point; `Mount` describes the virtual filesystem.
// `Mirage::start` returns a `Child` handle for non-blocking supervision.
pub use tracer::{
    bootstrap::{Bootstrap, BootstrapOptions, Mirage},
    hypervisor::Hypervisor,
    process::{Child, Stdio},
    vfs::{AccessMode, Mount, VFS},
};
