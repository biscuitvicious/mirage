use std::{
    collections::HashMap,
    ops::{Add, AddAssign, Mul},
    sync::LazyLock,
};

use crate::registry::generated::{Sysnr, Sysnr::*};

use crate::tracer::vfs::{
    Intent::{self, *},
    Links::{self, *},
};

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum PathArgPolicy {
    Resolve { intent: Intent, links: Links },
    Ignore,
}

impl PathArgPolicy {
    pub fn read() -> Self {
        Self::Resolve {
            intent: Read,
            links: Stop,
        }
    }

    pub fn write() -> Self {
        Self::Resolve {
            intent: Write,
            links: Stop,
        }
    }

    pub fn create() -> Self {
        Self::Resolve {
            intent: Create,
            links: Stop,
        }
    }

    pub fn mkdir() -> Self {
        Self::Resolve {
            intent: Mkdir,
            links: Stop,
        }
    }

    pub fn delete_file() -> Self {
        Self::Resolve {
            intent: DeleteFile,
            links: Stop,
        }
    }

    pub fn delete_dir() -> Self {
        Self::Resolve {
            intent: DeleteDir,
            links: Stop,
        }
    }

    pub fn follow(self) -> Self {
        self.with_links(Follow)
    }

    pub fn stop(self) -> Self {
        self.with_links(Stop)
    }

    pub fn with_intent(self, intent: Intent) -> Self {
        match self {
            Self::Resolve { links, .. } => Self::Resolve { intent, links },
            Self::Ignore => Self::Ignore,
        }
    }

    pub fn with_links(self, links: Links) -> Self {
        match self {
            Self::Resolve { intent, .. } => Self::Resolve { intent, links },
            Self::Ignore => Self::Ignore,
        }
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum AutoResolvePath {
    None,
    Single(PathArgPolicy),
}

impl AutoResolvePath {
    pub fn of(sysnr: Sysnr) -> Option<Self> {
        AUTO_RESOLVE_MAPPING.path_mapping.get(&sysnr).cloned()
    }

    /// Returns the primary intent.
    pub fn intent(&self) -> Option<Intent> {
        match self {
            Self::Single(PathArgPolicy::Resolve { intent, .. }) => Some(*intent),
            _ => None,
        }
    }

    pub fn with_intent(self, intent: Intent) -> Self {
        match self {
            Self::Single(p) => Self::Single(p.with_intent(intent)),
            other => other,
        }
    }

    pub fn with_links(self, links: Links) -> Self {
        match self {
            Self::Single(p) => Self::Single(p.with_links(links)),
            other => other,
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct AutoResolveMapping {
    pub path_mapping: HashMap<Sysnr, AutoResolvePath>,
}

impl Add for AutoResolveMapping {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        let mut config = self;
        config += rhs;
        config
    }
}

impl AddAssign for AutoResolveMapping {
    fn add_assign(&mut self, rhs: Self) {
        self.path_mapping.extend(rhs.path_mapping.clone());
    }
}

impl<const N: usize> Mul<PathArgPolicy> for [Sysnr; N] {
    type Output = AutoResolveMapping;

    fn mul(self, policy: PathArgPolicy) -> AutoResolveMapping {
        AutoResolveMapping {
            path_mapping: self
                .into_iter()
                .map(|sysnr| (sysnr, AutoResolvePath::Single(policy)))
                .collect(),
        }
    }
}

impl<const N: usize> Mul<AutoResolvePath> for [Sysnr; N] {
    type Output = AutoResolveMapping;

    fn mul(self, resolve_path: AutoResolvePath) -> AutoResolveMapping {
        AutoResolveMapping {
            path_mapping: self
                .into_iter()
                .map(|sysnr| (sysnr, resolve_path))
                .collect(),
        }
    }
}

static AUTO_RESOLVE_MAPPING: LazyLock<AutoResolveMapping> = LazyLock::new(|| {
    let mut mapping: AutoResolveMapping = AutoResolveMapping {
        path_mapping: HashMap::new(),
    };

    mapping = mapping
        + [
            fchmodat,
            fchmodat2,
            fchownat,
            futimesat,
            utime,
            utimes,
            utimensat,
            chmod,
            chown,
            truncate,
            setxattr,
            removexattr,
            setxattrat,
            removexattrat,
            file_setattr,
        ] * PathArgPolicy::write().follow()
        + [creat] * PathArgPolicy::create().follow()
        + [
            openat,
            openat2,
            faccessat,
            faccessat2,
            statx,
            open,
            stat,
            access,
            chdir,
            statfs,
            getxattr,
            listxattr,
            getxattrat,
            listxattrat,
            file_getattr,
            uselib,
            inotify_add_watch,
            fanotify_mark,
        ] * PathArgPolicy::read().follow()
        + [
            readlinkat,
            lstat,
            readlink,
            newfstatat,
            lgetxattr,
            llistxattr,
            name_to_handle_at,
        ] * PathArgPolicy::read()
        + [symlinkat, mknodat, mknod, symlink] * PathArgPolicy::create()
        + [lchown, lsetxattr, lremovexattr] * PathArgPolicy::write()
        + [unlinkat, unlink] * PathArgPolicy::delete_file()
        + [rmdir] * PathArgPolicy::delete_dir()
        + [mkdir, mkdirat] * PathArgPolicy::mkdir();

    mapping
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auto_resolve_returns_none_for_unhandled_syscalls() {
        assert!(AutoResolvePath::of(Sysnr::write).is_none());
        assert!(AutoResolvePath::of(Sysnr::read).is_none());
        assert!(AutoResolvePath::of(Sysnr::close).is_none());
        assert!(AutoResolvePath::of(Sysnr::mmap).is_none());
        assert!(AutoResolvePath::of(Sysnr::brk).is_none());
        assert!(AutoResolvePath::of(Sysnr::execve).is_none());
        assert!(AutoResolvePath::of(Sysnr::getpid).is_none());
        assert!(AutoResolvePath::of(Sysnr::ioctl).is_none());
    }

    #[test]
    fn test_openat_is_read_by_default() {
        let auto_resolve = AutoResolvePath::of(Sysnr::openat).expect("openat should be configured");
        if let AutoResolvePath::Single(PathArgPolicy::Resolve { intent, links }) = auto_resolve {
            assert_eq!(intent, Read);
            assert_eq!(links, Follow);
        } else {
            panic!("Expected Single Resolve policy, got {:?}", auto_resolve);
        }
    }

    #[test]
    fn test_symlinkat_is_create_stay() {
        let auto_resolve =
            AutoResolvePath::of(Sysnr::symlinkat).expect("symlinkat should be configured");
        if let AutoResolvePath::Single(PathArgPolicy::Resolve { intent, links }) = auto_resolve {
            assert_eq!(intent, Create);
            assert_eq!(links, Stop);
        } else {
            panic!("Expected Single Resolve policy");
        }
    }

    #[test]
    fn test_xattr_auto_resolve_and_registry() {
        use crate::registry::{ArgKind, FdKind, GLOBAL_REGISTRY, PathRelation, SyscallPathDef};

        let expected = [
            (getxattr, Read, Follow),
            (listxattr, Read, Follow),
            (lgetxattr, Read, Stop),
            (llistxattr, Read, Stop),
            (setxattr, Write, Follow),
            (removexattr, Write, Follow),
            (lsetxattr, Write, Stop),
            (lremovexattr, Write, Stop),
        ];

        for (nr, exp_intent, exp_links) in expected {
            let policy = AutoResolvePath::of(nr)
                .unwrap_or_else(|| panic!("{nr} should have an auto-resolve policy"));
            assert_eq!(
                policy,
                AutoResolvePath::Single(PathArgPolicy::Resolve {
                    intent: exp_intent,
                    links: exp_links,
                }),
                "unexpected policy for {nr}"
            );

            let def = GLOBAL_REGISTRY
                .lookup(nr)
                .unwrap_or_else(|| panic!("{nr} should be in GLOBAL_REGISTRY"));
            assert_eq!(
                def.paths,
                PathRelation::Single(SyscallPathDef {
                    path_idx: 0,
                    dirfd_idx: None,
                }),
                "unexpected path relation for {nr}"
            );
        }

        for nr in [fgetxattr, flistxattr, fsetxattr, fremovexattr] {
            let def = GLOBAL_REGISTRY
                .lookup(nr)
                .unwrap_or_else(|| panic!("{nr} should be in GLOBAL_REGISTRY"));
            assert!(
                matches!(
                    def.args[0].kind,
                    ArgKind::Fd {
                        kind: FdKind::Generic,
                        ..
                    }
                ),
                "expected generic fd at arg 0 for {nr}, got {:?}",
                def.args[0].kind
            );
        }
    }

    #[test]
    fn test_legacy_utime_auto_resolve_policies() {
        for nr in [utime, utimes, futimesat] {
            let policy = AutoResolvePath::of(nr)
                .unwrap_or_else(|| panic!("{nr} should have an auto-resolve policy"));
            assert_eq!(
                policy,
                AutoResolvePath::Single(PathArgPolicy::Resolve {
                    intent: Write,
                    links: Follow,
                }),
                "unexpected policy for {nr}"
            );
            #[cfg(target_arch = "x86_64")]
            assert!(
                crate::registry::GLOBAL_REGISTRY.lookup(nr).is_some(),
                "{nr} should be in GLOBAL_REGISTRY"
            );
        }
    }

    #[test]
    fn test_watcher_auto_resolve_and_registry() {
        use crate::registry::{GLOBAL_REGISTRY, PathRelation, SyscallPathDef};

        for (nr, expected_paths) in [
            (
                inotify_add_watch,
                PathRelation::Single(SyscallPathDef {
                    path_idx: 1,
                    dirfd_idx: None,
                }),
            ),
            (
                fanotify_mark,
                PathRelation::Single(SyscallPathDef {
                    path_idx: 4,
                    dirfd_idx: Some(3),
                }),
            ),
        ] {
            let policy = AutoResolvePath::of(nr)
                .unwrap_or_else(|| panic!("{nr} should have an auto-resolve policy"));
            assert_eq!(
                policy,
                AutoResolvePath::Single(PathArgPolicy::Resolve {
                    intent: Read,
                    links: Follow,
                }),
                "unexpected policy for {nr}"
            );
            let def = GLOBAL_REGISTRY
                .lookup(nr)
                .unwrap_or_else(|| panic!("{nr} should be in GLOBAL_REGISTRY"));
            assert_eq!(def.paths, expected_paths, "unexpected paths for {nr}");
        }
    }

    #[test]
    fn test_fchmodat2_auto_resolve_and_registry() {
        use crate::registry::{GLOBAL_REGISTRY, PathRelation, SyscallPathDef};

        let policy =
            AutoResolvePath::of(fchmodat2).expect("fchmodat2 should have an auto-resolve policy");
        assert_eq!(
            policy,
            AutoResolvePath::Single(PathArgPolicy::Resolve {
                intent: Write,
                links: Follow,
            })
        );
        let def = GLOBAL_REGISTRY
            .lookup(fchmodat2)
            .expect("fchmodat2 should be in GLOBAL_REGISTRY");
        assert_eq!(
            def.paths,
            PathRelation::Single(SyscallPathDef {
                path_idx: 1,
                dirfd_idx: Some(0),
            })
        );
        assert_eq!(
            def.flags_arg_find("fchmodat2_flags"),
            Some((3, "fchmodat2_flags"))
        );
        assert!(!def.is_access());
    }

    #[test]
    fn test_xattrat_file_attr_handle_and_uselib_registry() {
        use crate::registry::{GLOBAL_REGISTRY, PathRelation, SyscallPathDef};

        for (nr, exp_intent, exp_links, exp_dirfd, exp_path) in [
            (getxattrat, Read, Follow, Some(0), 1),
            (listxattrat, Read, Follow, Some(0), 1),
            (setxattrat, Write, Follow, Some(0), 1),
            (removexattrat, Write, Follow, Some(0), 1),
            (file_getattr, Read, Follow, Some(0), 1),
            (file_setattr, Write, Follow, Some(0), 1),
            (name_to_handle_at, Read, Stop, Some(0), 1),
        ] {
            let policy = AutoResolvePath::of(nr)
                .unwrap_or_else(|| panic!("{nr} should have an auto-resolve policy"));
            assert_eq!(
                policy,
                AutoResolvePath::Single(PathArgPolicy::Resolve {
                    intent: exp_intent,
                    links: exp_links,
                }),
                "unexpected policy for {nr}"
            );
            let def = GLOBAL_REGISTRY
                .lookup(nr)
                .unwrap_or_else(|| panic!("{nr} should be in GLOBAL_REGISTRY"));
            assert_eq!(
                def.paths,
                PathRelation::Single(SyscallPathDef {
                    path_idx: exp_path,
                    dirfd_idx: exp_dirfd,
                }),
                "unexpected path relation for {nr}"
            );
        }

        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(
                AutoResolvePath::of(uselib),
                Some(AutoResolvePath::Single(PathArgPolicy::Resolve {
                    intent: Read,
                    links: Follow,
                }))
            );
        }
    }
}
