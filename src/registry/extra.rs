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

pub static INOTIFY_ADD_WATCH: SyscallDef = SyscallDef {
    name: "inotify_add_watch",
    args: &[
        FD_ARG,
        ArgDef {
            name: "pathname",
            kind: ArgKind::PathPtr {
                direction: Direction::In,
                dirfd_arg_idx: None,
            },
        },
        ArgDef {
            name: "mask",
            kind: ArgKind::Int,
        },
    ],
    ret: RetType::Int,
    paths: PathRelation::Single(SyscallPathDef {
        path_idx: 1,
        dirfd_idx: None,
    }),
};

pub static FANOTIFY_MARK: SyscallDef = SyscallDef {
    name: "fanotify_mark",
    args: &[
        FD_ARG,
        FLAGS_ARG,
        ArgDef {
            name: "mask",
            kind: ArgKind::Int,
        },
        ArgDef {
            name: "dirfd",
            kind: ArgKind::Fd {
                kind: FdKind::Directory,
                optional: true,
            },
        },
        ArgDef {
            name: "pathname",
            kind: ArgKind::PathPtr {
                direction: Direction::In,
                dirfd_arg_idx: Some(3),
            },
        },
    ],
    ret: RetType::Int,
    paths: PathRelation::Single(SyscallPathDef {
        path_idx: 4,
        dirfd_idx: Some(3),
    }),
};

pub static FCHMODAT2: SyscallDef = SyscallDef {
    name: "fchmodat2",
    args: &[
        ArgDef {
            name: "dirfd",
            kind: ArgKind::Fd {
                kind: FdKind::Directory,
                optional: false,
            },
        },
        ArgDef {
            name: "pathname",
            kind: ArgKind::PathPtr {
                direction: Direction::In,
                dirfd_arg_idx: Some(0),
            },
        },
        ArgDef {
            name: "mode",
            kind: ArgKind::Int,
        },
        ArgDef {
            name: "flags",
            kind: ArgKind::Flags {
                collection: "fchmodat2_flags",
            },
        },
    ],
    ret: RetType::Int,
    paths: PathRelation::Single(SyscallPathDef {
        path_idx: 1,
        dirfd_idx: Some(0),
    }),
};

pub static BIND: SyscallDef = SyscallDef {
    name: "bind",
    args: &[
        ArgDef {
            name: "sockfd",
            kind: ArgKind::Fd {
                kind: FdKind::Socket,
                optional: false,
            },
        },
        ArgDef {
            name: "addr",
            kind: ArgKind::Addr,
        },
        ArgDef {
            name: "addrlen",
            kind: ArgKind::Int,
        },
    ],
    ret: RetType::Int,
    paths: PathRelation::None,
};

pub static CONNECT: SyscallDef = SyscallDef {
    name: "connect",
    args: &[
        ArgDef {
            name: "sockfd",
            kind: ArgKind::Fd {
                kind: FdKind::Socket,
                optional: false,
            },
        },
        ArgDef {
            name: "addr",
            kind: ArgKind::Addr,
        },
        ArgDef {
            name: "addrlen",
            kind: ArgKind::Int,
        },
    ],
    ret: RetType::Int,
    paths: PathRelation::None,
};

const DIRFD0_ARG: ArgDef = ArgDef {
    name: "dirfd",
    kind: ArgKind::Fd {
        kind: FdKind::Directory,
        optional: false,
    },
};

const AT_PATH1_ARG: ArgDef = ArgDef {
    name: "pathname",
    kind: ArgKind::PathPtr {
        direction: Direction::In,
        dirfd_arg_idx: Some(0),
    },
};

const AT_FLAGS_ARG: ArgDef = ArgDef {
    name: "at_flags",
    kind: ArgKind::Flags {
        collection: "at_flags",
    },
};

const DIRFD0_PATH1: PathRelation = PathRelation::Single(SyscallPathDef {
    path_idx: 1,
    dirfd_idx: Some(0),
});

pub static GETXATTRAT: SyscallDef = SyscallDef {
    name: "getxattrat",
    args: &[
        DIRFD0_ARG,
        AT_PATH1_ARG,
        AT_FLAGS_ARG,
        NAME_ARG,
        VALUE_ARG,
        SIZE_ARG,
    ],
    ret: RetType::Int,
    paths: DIRFD0_PATH1,
};

pub static SETXATTRAT: SyscallDef = SyscallDef {
    name: "setxattrat",
    args: &[
        DIRFD0_ARG,
        AT_PATH1_ARG,
        AT_FLAGS_ARG,
        NAME_ARG,
        VALUE_ARG,
        SIZE_ARG,
    ],
    ret: RetType::Int,
    paths: DIRFD0_PATH1,
};

pub static LISTXATTRAT: SyscallDef = SyscallDef {
    name: "listxattrat",
    args: &[DIRFD0_ARG, AT_PATH1_ARG, AT_FLAGS_ARG, LIST_ARG, SIZE_ARG],
    ret: RetType::Int,
    paths: DIRFD0_PATH1,
};

pub static REMOVEXATTRAT: SyscallDef = SyscallDef {
    name: "removexattrat",
    args: &[DIRFD0_ARG, AT_PATH1_ARG, AT_FLAGS_ARG, NAME_ARG],
    ret: RetType::Int,
    paths: DIRFD0_PATH1,
};

pub static FILE_GETATTR: SyscallDef = SyscallDef {
    name: "file_getattr",
    args: &[DIRFD0_ARG, AT_PATH1_ARG, VALUE_ARG, SIZE_ARG, AT_FLAGS_ARG],
    ret: RetType::Int,
    paths: DIRFD0_PATH1,
};

pub static FILE_SETATTR: SyscallDef = SyscallDef {
    name: "file_setattr",
    args: &[DIRFD0_ARG, AT_PATH1_ARG, VALUE_ARG, SIZE_ARG, AT_FLAGS_ARG],
    ret: RetType::Int,
    paths: DIRFD0_PATH1,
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
    (Sysnr::getxattrat, &GETXATTRAT),
    (Sysnr::setxattrat, &SETXATTRAT),
    (Sysnr::listxattrat, &LISTXATTRAT),
    (Sysnr::removexattrat, &REMOVEXATTRAT),
    (Sysnr::file_getattr, &FILE_GETATTR),
    (Sysnr::file_setattr, &FILE_SETATTR),
    (Sysnr::inotify_add_watch, &INOTIFY_ADD_WATCH),
    (Sysnr::fanotify_mark, &FANOTIFY_MARK),
    (Sysnr::fchmodat2, &FCHMODAT2),
    (Sysnr::bind, &BIND),
    (Sysnr::connect, &CONNECT),
];
