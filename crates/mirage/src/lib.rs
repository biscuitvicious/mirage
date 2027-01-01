pub mod app;
pub mod config;
pub mod logging;
pub mod registry;
pub mod tracee;
pub mod tracer;

// Convenience re-exports so embedders can use `mirage::{Mirage, Mount, ...}`
// instead of reaching into `mirage::tracer::*`. `Mirage::run` is the
// process-builder entry point; `Mount` describes the virtual filesystem.
// `Mirage::start` returns a `Child` handle for non-blocking supervision, and
// `Mirage::output`/`Child::output` capture piped stdout/stderr (plus
// `Child::stream_output` for chunk streaming).
pub use tracer::{
    bootstrap::{Bootstrap, BootstrapOptions, Mirage},
    console::ConsolePty,
    guest::{GuestEntrypoint, GuestError, GuestResult, GuestSerialize, GuestTask, InheritedFd},
    hypervisor::Hypervisor,
    process::{
        Child, LineEvent, LineReader, LineStreams, Output, OutputStreams, Pipeline, PipelineChild,
        Stdio,
    },
    vfs::{AccessMode, Mount, VFS},
};
