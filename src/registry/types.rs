use std::mem;
use std::slice;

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
    PathPtr {
        direction: Direction,
        /// Index of the argument that specifies the directory FD for this path, if any.
        dirfd_arg_idx: Option<usize>,
    },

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyscallPathDef {
    pub path_idx: usize,
    pub dirfd_idx: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathRelation {
    None,
    Single(SyscallPathDef),
    SourceTarget {
        src: SyscallPathDef,
        dst: SyscallPathDef,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct SyscallDef {
    pub name: &'static str,
    pub args: &'static [ArgDef],
    pub ret: RetType,
    pub paths: PathRelation,
}

impl SyscallDef {
    /// Returns the index of the first argument that is a path pointer.
    pub fn path_arg_find(&self) -> Option<usize> {
        match self.paths {
            PathRelation::None => None,
            PathRelation::Single(p) => Some(p.path_idx),
            PathRelation::SourceTarget { src, .. } => Some(src.path_idx),
        }
    }

    /// Returns the index of the first argument that is a directory file descriptor.
    pub fn dirfd_arg_find(&self) -> Option<usize> {
        match self.paths {
            PathRelation::None => None,
            PathRelation::Single(p) => p.dirfd_idx,
            PathRelation::SourceTarget { src, .. } => src.dirfd_idx,
        }
    }

    /// Returns `(arg_idx, collection)` for the first Flags arg matching a collection name.
    pub fn flags_arg_find(&self, collection: &str) -> Option<(usize, &'static str)> {
        self.args
            .iter()
            .enumerate()
            .find(|(_, arg)| {
                if let ArgKind::Flags { collection: c, .. } = &arg.kind {
                    *c == collection
                } else {
                    false
                }
            })
            .map(|(i, arg)| {
                if let ArgKind::Flags { collection, .. } = arg.kind {
                    (i, collection)
                } else {
                    unreachable!()
                }
            })
    }

    /// Returns `(arg_idx, struct_name)` for the first StructPtr arg matching a struct name.
    pub fn struct_arg_find(&self, name: &str) -> Option<(usize, &'static str)> {
        self.args
            .iter()
            .enumerate()
            .find(|(_, arg)| {
                if let ArgKind::StructPtr { struct_name, .. } = &arg.kind {
                    *struct_name == name
                } else {
                    false
                }
            })
            .map(|(i, arg)| {
                if let ArgKind::StructPtr { struct_name, .. } = arg.kind {
                    (i, struct_name)
                } else {
                    unreachable!()
                }
            })
    }

    /// Returns true if any arg is an output StructPtr matching a stat-like struct name.
    pub fn has_stat_output(&self) -> bool {
        const STAT_STRUCTS: &[&str] = &["stat", "statx", "stat64"];
        self.args.iter().any(|arg| {
            if let ArgKind::StructPtr {
                direction: Direction::Out,
                struct_name,
            } = &arg.kind
            {
                STAT_STRUCTS.contains(struct_name)
            } else {
                false
            }
        })
    }

    /// Returns true if the syscall belongs to the 'stat' family.
    pub fn is_stat(&self) -> bool {
        self.has_stat_output()
    }

    /// Returns true if the syscall belongs to the 'open' family (open, openat, openat2, etc).
    pub fn is_open(&self) -> bool {
        self.flags_arg_find("open_flags").is_some() || self.struct_arg_find("open_how").is_some()
    }

    /// Returns true if the syscall belongs to the 'chown' family (chown, lchown, fchownat, etc).
    pub fn is_chown(&self) -> bool {
        self.args
            .iter()
            .any(|arg| arg.name == "uid" || arg.name == "gid")
    }

    /// Returns true if the syscall belongs to the 'access' family (access, faccessat, etc).
    pub fn is_access(&self) -> bool {
        // The access family uses 'open_mode' flags but is not an 'open' operation.
        self.flags_arg_find("open_mode").is_some() && !self.is_open()
    }
}

#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct statx_timestamp {
    pub tv_sec: i64,
    pub tv_nsec: u32,
    pub __reserved: i32,
}

#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct statx {
    pub stx_mask: u32,
    pub stx_blksize: u32,
    pub stx_attributes: u64,
    pub stx_nlink: u32,
    pub stx_uid: u32,
    pub stx_gid: u32,
    pub stx_mode: u16,
    pub __spare0: [u16; 1],
    pub stx_ino: u64,
    pub stx_size: u64,
    pub stx_blocks: u64,
    pub stx_attributes_mask: u64,
    pub stx_atime: statx_timestamp,
    pub stx_btime: statx_timestamp,
    pub stx_ctime: statx_timestamp,
    pub stx_mtime: statx_timestamp,
    pub stx_rdev_major: u32,
    pub stx_rdev_minor: u32,
    pub stx_dev_major: u32,
    pub stx_dev_minor: u32,
    pub stx_mnt_id: u64,
    pub stx_dio_mem_align: u32,
    pub stx_dio_offset_align: u32,
    pub __spare2: [u64; 12],
}

impl statx {
    pub fn as_bytes(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self as *const Self as *const u8, mem::size_of::<Self>()) }
    }
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct stat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_nlink: u64,
    pub st_mode: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub __pad0: u32,
    pub st_rdev: u64,
    pub st_size: i64,
    pub st_blksize: i64,
    pub st_blocks: i64,
    pub st_atime: u64,
    pub st_atime_nsec: u64,
    pub st_mtime: u64,
    pub st_mtime_nsec: u64,
    pub st_ctime: u64,
    pub st_ctime_nsec: u64,
    pub __unused: [i64; 3],
}

#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct stat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_mode: u32,
    pub st_nlink: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: u64,
    pub __pad1: u64,
    pub st_size: i64,
    pub st_blksize: i32,
    pub __pad2: i32,
    pub st_blocks: i64,
    pub st_atime: u64,
    pub st_atime_nsec: u64,
    pub st_mtime: u64,
    pub st_mtime_nsec: u64,
    pub st_ctime: u64,
    pub st_ctime_nsec: u64,
    pub __unused: [u32; 2],
}

impl stat {
    pub fn as_bytes(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self as *const Self as *const u8, mem::size_of::<Self>()) }
    }
}

/// A structured representation of a syscall path argument and its associated directory FD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyscallPath {
    pub path: Option<std::path::PathBuf>,
    pub dirfd: Option<i32>,
    pub arg_idx: usize,
}

impl AsRef<std::path::Path> for SyscallPath {
    fn as_ref(&self) -> &std::path::Path {
        self.path
            .as_deref()
            .expect("AsRef called on NULL SyscallPath")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyscallPaths {
    None,
    Single(SyscallPath),
    SourceTarget { src: SyscallPath, dst: SyscallPath },
}

#[derive(Debug, Clone)]
pub enum DecodedArg {
    Fd(i32),
    Path(SyscallPath),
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
