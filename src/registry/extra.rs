use super::{
    generated::Sysnr,
    types::{
        ArgDef, ArgKind, Direction, FdKind, PathRelation, RetType, SyscallDef, SyscallPathDef,
    },
};

const PATH_ARG: ArgDef = ArgDef {
    name: "path",
    kind: ArgKind::PathPtr {
        direction: Direction::In,
        dirfd_arg_idx: None,
    },
};

const FD_ARG: ArgDef = ArgDef {
    name: "fd",
    kind: ArgKind::Fd {
        kind: FdKind::Generic,
        optional: false,
    },
};

const NAME_ARG: ArgDef = ArgDef {
    name: "name",
    kind: ArgKind::Addr,
};

const VALUE_ARG: ArgDef = ArgDef {
    name: "value",
    kind: ArgKind::Addr,
};

const LIST_ARG: ArgDef = ArgDef {
    name: "list",
    kind: ArgKind::Addr,
};

const SIZE_ARG: ArgDef = ArgDef {
    name: "size",
    kind: ArgKind::Int,
};

const FLAGS_ARG: ArgDef = ArgDef {
    name: "flags",
    kind: ArgKind::Int,
};

const PATH0: PathRelation = PathRelation::Single(SyscallPathDef {
    path_idx: 0,
    dirfd_idx: None,
});

pub static GETXATTR: SyscallDef = SyscallDef {
    name: "getxattr",
    args: &[PATH_ARG, NAME_ARG, VALUE_ARG, SIZE_ARG],
    ret: RetType::Int,
    paths: PATH0,
};

pub static LGETXATTR: SyscallDef = SyscallDef {
    name: "lgetxattr",
    args: &[PATH_ARG, NAME_ARG, VALUE_ARG, SIZE_ARG],
    ret: RetType::Int,
    paths: PATH0,
};

pub static FGETXATTR: SyscallDef = SyscallDef {
    name: "fgetxattr",
    args: &[FD_ARG, NAME_ARG, VALUE_ARG, SIZE_ARG],
    ret: RetType::Int,
    paths: PathRelation::None,
};

pub static SETXATTR: SyscallDef = SyscallDef {
    name: "setxattr",
    args: &[PATH_ARG, NAME_ARG, VALUE_ARG, SIZE_ARG, FLAGS_ARG],
    ret: RetType::Int,
    paths: PATH0,
};

pub static LSETXATTR: SyscallDef = SyscallDef {
    name: "lsetxattr",
    args: &[PATH_ARG, NAME_ARG, VALUE_ARG, SIZE_ARG, FLAGS_ARG],
    ret: RetType::Int,
    paths: PATH0,
};

pub static FSETXATTR: SyscallDef = SyscallDef {
    name: "fsetxattr",
    args: &[FD_ARG, NAME_ARG, VALUE_ARG, SIZE_ARG, FLAGS_ARG],
    ret: RetType::Int,
    paths: PathRelation::None,
};

pub static LISTXATTR: SyscallDef = SyscallDef {
    name: "listxattr",
    args: &[PATH_ARG, LIST_ARG, SIZE_ARG],
    ret: RetType::Int,
    paths: PATH0,
};

pub static LLISTXATTR: SyscallDef = SyscallDef {
    name: "llistxattr",
    args: &[PATH_ARG, LIST_ARG, SIZE_ARG],
    ret: RetType::Int,
    paths: PATH0,
};

pub static FLISTXATTR: SyscallDef = SyscallDef {
    name: "flistxattr",
    args: &[FD_ARG, LIST_ARG, SIZE_ARG],
    ret: RetType::Int,
    paths: PathRelation::None,
};

pub static REMOVEXATTR: SyscallDef = SyscallDef {
    name: "removexattr",
    args: &[PATH_ARG, NAME_ARG],
    ret: RetType::Int,
    paths: PATH0,
};

pub static LREMOVEXATTR: SyscallDef = SyscallDef {
    name: "lremovexattr",
    args: &[PATH_ARG, NAME_ARG],
    ret: RetType::Int,
    paths: PATH0,
};

pub static FREMOVEXATTR: SyscallDef = SyscallDef {
    name: "fremovexattr",
    args: &[FD_ARG, NAME_ARG],
    ret: RetType::Int,
    paths: PathRelation::None,
};

/// Supplemental `SyscallDef` entries not yet emitted by `mirage-registry-gen`.
pub static EXTRA_REGISTRY: &[(Sysnr, &SyscallDef)] = &[
    (Sysnr::getxattr, &GETXATTR),
    (Sysnr::lgetxattr, &LGETXATTR),
    (Sysnr::fgetxattr, &FGETXATTR),
    (Sysnr::setxattr, &SETXATTR),
    (Sysnr::lsetxattr, &LSETXATTR),
    (Sysnr::fsetxattr, &FSETXATTR),
    (Sysnr::listxattr, &LISTXATTR),
    (Sysnr::llistxattr, &LLISTXATTR),
    (Sysnr::flistxattr, &FLISTXATTR),
    (Sysnr::removexattr, &REMOVEXATTR),
    (Sysnr::lremovexattr, &LREMOVEXATTR),
    (Sysnr::fremovexattr, &FREMOVEXATTR),
];
