pub mod app;
pub mod config;
pub mod registry;
pub mod tracee;
pub mod tracer;

// Convenience re-exports so embedders can use `mirage::{Mirage, Mount, ...}`
// instead of reaching into `mirage::tracer::*`. `Mirage::exec` is the
// exec-replacement entry point; `Mount` describes the virtual filesystem.
pub use tracer::{
    bootstrap::{Bootstrap, BootstrapOptions, Mirage},
    hypervisor::Hypervisor,
    vfs::{AccessMode, Mount, VFS},
};
