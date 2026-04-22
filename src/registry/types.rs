use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    In,
    Out,
    InOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdKind {
    Generic,
    Directory,
    Socket,
    Pipe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgKind {
    /// A file descriptor.
    Fd { kind: FdKind, optional: bool },

    /// A pointer to a string (usually a path).
    PathPtr { direction: Direction },

    /// A pointer to a data buffer.
    Buffer {
        direction: Direction,
        /// Index of the argument that specifies the length of this buffer.
        len_arg_idx: Option<usize>,
    },

    /// A bitmask of flags.
    Flags { collection: &'static str },

    /// A pointer to a specific struct (e.g., struct statx).
    StructPtr {
        direction: Direction,
        struct_name: &'static str,
    },

    /// A raw integer (mode_t, uid_t, etc).
    Int,

    /// An address (for mmap, etc).
    Addr,
}

#[derive(Debug, Clone, Copy)]
pub struct ArgDef {
    pub name: &'static str,
    pub kind: ArgKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetType {
    Fd,
    Int,
    Void,
}

#[derive(Debug, Clone, Copy)]
pub struct SyscallDef {
    pub name: &'static str,
    pub args: &'static [ArgDef],
    pub ret: RetType,
}

#[derive(Debug, Clone)]
pub enum DecodedArg {
    Fd(i32),
    Path(PathBuf),
    Buffer {
        direction: Direction,
        data: Vec<u8>,
        address: u64,
    },
    Flags {
        value: u64,
        collection: &'static str,
    },
    Struct {
        name: &'static str,
        address: u64,
    },
    Int(u64),
    Addr(u64),
}
