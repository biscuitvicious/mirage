use nix::unistd::Pid;

pub mod buffer;
pub mod read;
pub mod uio;
pub mod write;
pub mod writer;

pub use buffer::RemoteBuffer;
pub use writer::TraceeMemoryWriter;

#[cfg(test)]
mod tests;

/// A high-level interface for inspecting and modifying the memory space of a
/// traced process (tracee).
///
/// This struct is a lightweight handle wrapping the tracee's Process ID
/// (`Pid`). It provides safe, convenient wrappers around the Linux
/// `process_vm_readv` and `process_vm_writev` syscalls. This allows the tracer
/// to efficiently read and write variables, strings, and byte arrays
/// directly in the tracee's address space without needing to inject code or
/// force the tracee to execute memory-related syscalls.
///
/// ### Architecture Notes
/// On targets like `aarch64`, memory addresses often incorporate features such
/// as Top Byte Ignore (TBI) where the upper bits are used for pointer tagging.
/// This interface automatically sanitizes these addresses by stripping tags
/// before performing read/write operations to prevent `EFAULT` errors.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct TraceeMemory {
    pub pid: Pid,
}

impl TraceeMemory {
    pub fn my() -> Self {
        Self::new(Pid::this())
    }

    pub fn new(pid: Pid) -> Self {
        TraceeMemory { pid }
    }
}
