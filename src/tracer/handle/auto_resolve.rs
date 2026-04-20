use std::{
    collections::HashMap,
    ops::{Add, AddAssign, Mul},
    sync::LazyLock,
};

use syscalls::Sysno::{self, *};

use crate::tracer::vfs::{FsOp, FsOp::*, Symlinks, Symlinks::*};

// allowing this clippy lint so we can maintain a homogenous indentation:
//
// mapping = mapping // <- yes, I know, but it keeps everything visually in line below
//   + [fchmodat] * AutoResolvePath
//   + [fchownat] * AutoResolvePath
//   + etc...
#[allow(clippy::assign_op_pattern)]
static AUTO_RESOLVE_MAPPING: LazyLock<AutoResolveMapping> = LazyLock::new(|| {
    let mut mapping: AutoResolveMapping = AutoResolveMapping {
        path_mapping: HashMap::new(),
        fd_mapping: HashMap::new(),
    };

    mapping = mapping
        + [fchmodat, fchownat, utimensat]
            * AutoResolvePath {
                path: 1,
                dirfd: Some(0),
                intent: Write,
                links: Follow,
            }
        + [openat, openat2, faccessat, faccessat2, statx]
            * AutoResolvePath {
                path: 1,
                dirfd: Some(0),
                intent: Read,
                links: Follow,
            }
        + [readlinkat]
            * AutoResolvePath {
                path: 1,
                dirfd: Some(0),
                intent: Read,
                links: Leave,
            }
        + [mkdirat]
            * AutoResolvePath {
                path: 1,
                dirfd: Some(0),
                intent: Mkdir,
                links: Leave,
            }
        + [linkat]
            * AutoResolvePath {
                path: 3,
                dirfd: Some(2),
                intent: Write,
                links: Leave,
            }
        + [unlinkat]
            * AutoResolvePath {
                path: 1,
                dirfd: Some(0),
                intent: Delete,
                links: Leave,
            }
        + [symlinkat]
            * AutoResolvePath {
                path: 2,
                dirfd: Some(1),
                intent: Write,
                links: Leave,
            }
        + [mknodat]
            * AutoResolvePath {
                path: 1,
                dirfd: Some(0),
                intent: Write,
                links: Leave,
            }
        + [chdir, statfs]
            * AutoResolvePath {
                path: 0,
                dirfd: None,
                intent: Read,
                links: Follow,
            }
        + [truncate]
            * AutoResolvePath {
                path: 0,
                dirfd: None,
                intent: Write,
                links: Follow,
            };

    #[cfg(target_arch = "x86_64")]
    {
        mapping = mapping
            + [open, stat, access]
                * AutoResolvePath {
                    path: 0,
                    dirfd: None,
                    intent: Read,
                    links: Follow,
                }
            + [chmod, chown, creat]
                * AutoResolvePath {
                    path: 0,
                    dirfd: None,
                    intent: Write,
                    links: Follow,
                }
            + [mknod, lchown]
                * AutoResolvePath {
                    path: 0,
                    dirfd: None,
                    intent: Write,
                    links: Leave,
                }
            + [lstat, readlink]
                * AutoResolvePath {
                    path: 0,
                    dirfd: None,
                    intent: Read,
                    links: Leave,
                }
            + [newfstatat]
                * AutoResolvePath {
                    path: 1,
                    dirfd: Some(0),
                    intent: Read,
                    links: Leave,
                }
            + [mkdir]
                * AutoResolvePath {
                    path: 0,
                    dirfd: None,
                    intent: Mkdir,
                    links: Follow,
                }
            + [rmdir, unlink]
                * AutoResolvePath {
                    path: 0,
                    dirfd: None,
                    intent: Delete,
                    links: Leave,
                }
            + [symlink, link]
                * AutoResolvePath {
                    path: 1,
                    dirfd: None,
                    intent: Write,
                    links: Leave,
                };
    }

    #[cfg(target_arch = "aarch64")]
    {
        mapping = mapping
            + [fstatat]
                * AutoResolvePath {
                    path: 1,
                    dirfd: Some(0),
                    intent: Read,
                    links: Leave,
                };
    }

    mapping = mapping
        + [fchmod, fchown, ftruncate, fallocate]
            * AutoResolveFd {
                fd: 0,
                intent: Write,
            };

    mapping
});

impl<const N: usize> Mul<AutoResolvePath> for [Sysno; N] {
    type Output = AutoResolveMapping;

    fn mul(self, resolve_path: AutoResolvePath) -> AutoResolveMapping {
        AutoResolveMapping {
            path_mapping: self
                .into_iter()
                .map(|sysno| (sysno, resolve_path))
                .collect(),
            fd_mapping: HashMap::new(),
        }
    }
}

impl<const N: usize> Mul<AutoResolveFd> for [Sysno; N] {
    type Output = AutoResolveMapping;

    fn mul(self, resolve_fd: AutoResolveFd) -> AutoResolveMapping {
        AutoResolveMapping {
            path_mapping: HashMap::new(),
            fd_mapping: self.into_iter().map(|sysno| (sysno, resolve_fd)).collect(),
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct AutoResolveMapping {
    path_mapping: HashMap<Sysno, AutoResolvePath>,
    fd_mapping: HashMap<Sysno, AutoResolveFd>,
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
        self.fd_mapping.extend(rhs.fd_mapping.clone());
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct AutoResolvePath {
    pub path: usize,
    pub dirfd: Option<usize>,
    pub intent: FsOp,
    pub links: Symlinks,
}

impl AutoResolvePath {
    pub fn of(sysno: Sysno) -> Option<Self> {
        AUTO_RESOLVE_MAPPING.path_mapping.get(&sysno).cloned()
    }

    pub fn path(&mut self, idx: usize) -> &mut Self {
        self.path = idx;
        self
    }

    pub fn dirfd(&mut self, idx: usize) -> &mut Self {
        self.dirfd = Some(idx);
        self
    }

    pub fn intent(&mut self, op: FsOp) -> &mut Self {
        self.intent = op;
        self
    }

    pub fn read_intent(&mut self) -> &mut Self {
        self.intent(Read)
    }

    pub fn write_intent(&mut self) -> &mut Self {
        self.intent(Write)
    }

    pub fn links(&mut self, links: Symlinks) -> &mut Self {
        self.links = links;
        self
    }

    pub fn follow_links(&mut self) -> &mut Self {
        self.links(Follow)
    }

    pub fn leave_links(&mut self) -> &mut Self {
        self.links(Leave)
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct AutoResolveFd {
    pub fd: usize,
    pub intent: FsOp,
}

impl AutoResolveFd {
    pub fn of(sysno: Sysno) -> Option<Self> {
        AUTO_RESOLVE_MAPPING.fd_mapping.get(&sysno).cloned()
    }

    pub fn fd(&mut self, fd: usize) -> &mut Self {
        self.fd = fd;
        self
    }

    pub fn intent(&mut self, op: FsOp) -> &mut Self {
        self.intent = op;
        self
    }

    pub fn read_intent(&mut self) -> &mut Self {
        self.intent(Read)
    }

    pub fn write_intent(&mut self) -> &mut Self {
        self.intent(Write)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auto_resolve_returns_none_for_unhandled_syscalls() {
        assert!(AutoResolvePath::of(Sysno::write).is_none());
        assert!(AutoResolvePath::of(Sysno::read).is_none());
        assert!(AutoResolvePath::of(Sysno::close).is_none());
        assert!(AutoResolvePath::of(Sysno::mmap).is_none());
        assert!(AutoResolvePath::of(Sysno::brk).is_none());
        assert!(AutoResolvePath::of(Sysno::execve).is_none());
        assert!(AutoResolvePath::of(Sysno::getpid).is_none());
        assert!(AutoResolvePath::of(Sysno::ioctl).is_none());
    }

    #[test]
    fn test_openat_is_read_by_default() {
        let auto_resolve = AutoResolvePath::of(Sysno::openat).expect("openat should be configured");
        assert_eq!(auto_resolve.path, 1);
        assert_eq!(auto_resolve.intent, Read);
        assert_eq!(auto_resolve.links, Follow);
    }

    #[test]
    fn test_openat2_is_read_by_default() {
        let auto_resolve =
            AutoResolvePath::of(Sysno::openat2).expect("openat2 should be configured");
        assert_eq!(auto_resolve.path, 1);
        assert_eq!(auto_resolve.intent, Read);
    }

    #[test]
    fn test_unlinkat_is_delete() {
        let auto_resolve =
            AutoResolvePath::of(Sysno::unlinkat).expect("unlinkat should be configured");
        assert_eq!(auto_resolve.path, 1);
        assert_eq!(auto_resolve.intent, Delete);
        assert_eq!(
            auto_resolve.links, Leave,
            "unlinkat should not follow symlinks"
        );
    }

    #[test]
    fn test_symlinkat_targets_arg_2_with_write() {
        let auto_resolve =
            AutoResolvePath::of(Sysno::symlinkat).expect("symlinkat should be configured");
        assert_eq!(auto_resolve.path, 2, "symlinkat link path is arg[2]");
        assert_eq!(auto_resolve.intent, Write);
        assert_eq!(
            auto_resolve.links, Leave,
            "symlinkat creates a link, don't follow"
        );
    }

    #[test]
    fn test_linkat_configuration() {
        let auto_resolve = AutoResolvePath::of(Sysno::linkat).expect("linkat should be configured");
        assert_eq!(auto_resolve.path, 3, "linkat newpath is arg[3]");
        assert_eq!(auto_resolve.dirfd, Some(2), "linkat newdirfd is arg[2]");
        assert_eq!(auto_resolve.intent, Write);
        assert_eq!(auto_resolve.links, Leave);
    }

    #[test]
    fn test_mkdirat_is_mkdir() {
        let auto_resolve =
            AutoResolvePath::of(Sysno::mkdirat).expect("mkdirat should be configured");
        assert_eq!(auto_resolve.path, 1);
        assert_eq!(auto_resolve.intent, Mkdir);
        assert_eq!(auto_resolve.links, Leave);
    }

    #[test]
    fn test_readlinkat_leaves_symlinks() {
        let auto_resolve =
            AutoResolvePath::of(Sysno::readlinkat).expect("readlinkat should be configured");
        assert_eq!(auto_resolve.path, 1);
        assert_eq!(auto_resolve.intent, Read);
        assert_eq!(
            auto_resolve.links, Leave,
            "readlinkat reads the link itself"
        );
    }

    #[test]
    fn test_chdir_follows_symlinks() {
        let auto_resolve = AutoResolvePath::of(Sysno::chdir).expect("chdir should be configured");
        assert_eq!(auto_resolve.path, 0);
        assert_eq!(auto_resolve.intent, Read);
        assert_eq!(auto_resolve.links, Follow);
    }

    #[test]
    fn test_statx_is_read() {
        let auto_resolve = AutoResolvePath::of(Sysno::statx).expect("statx should be configured");
        assert_eq!(auto_resolve.path, 1);
        assert_eq!(auto_resolve.intent, Read);
    }

    #[test]
    fn test_faccessat_variants() {
        for sysno in [Sysno::faccessat, Sysno::faccessat2] {
            let auto_resolve = AutoResolvePath::of(sysno)
                .unwrap_or_else(|| panic!("{:?} should be configured", sysno));
            assert_eq!(auto_resolve.path, 1);
            assert_eq!(auto_resolve.intent, Read);
            assert_eq!(auto_resolve.links, Follow);
        }
    }

    #[test]
    fn test_fchownat_is_write() {
        let auto_resolve =
            AutoResolvePath::of(Sysno::fchownat).expect("fchownat should be configured");
        assert_eq!(auto_resolve.path, 1);
        assert_eq!(auto_resolve.intent, Write);
    }

    #[test]
    fn test_fchmodat_is_write() {
        let auto_resolve =
            AutoResolvePath::of(Sysno::fchmodat).expect("fchmodat should be configured");
        assert_eq!(auto_resolve.path, 1);
        assert_eq!(auto_resolve.intent, Write);
    }

    #[test]
    fn test_truncate_is_write() {
        let auto_resolve =
            AutoResolvePath::of(Sysno::truncate).expect("truncate should be configured");
        assert_eq!(auto_resolve.path, 0);
        assert_eq!(auto_resolve.dirfd, None);
        assert_eq!(auto_resolve.intent, Write);
        assert_eq!(auto_resolve.links, Follow);
    }

    #[test]
    fn test_mknodat_is_write() {
        let auto_resolve =
            AutoResolvePath::of(Sysno::mknodat).expect("mknodat should be configured");
        assert_eq!(auto_resolve.path, 1);
        assert_eq!(auto_resolve.dirfd, Some(0));
        assert_eq!(auto_resolve.intent, Write);
        assert_eq!(auto_resolve.links, Leave);
    }

    // x86_64-specific legacy syscalls
    #[cfg(target_arch = "x86_64")]
    mod x86_64_tests {
        use super::*;

        #[test]
        fn test_legacy_open() {
            let auto_resolve = AutoResolvePath::of(Sysno::open).expect("open should be configured");
            assert_eq!(auto_resolve.path, 0);
            assert_eq!(auto_resolve.intent, Read);
        }

        #[test]
        fn test_legacy_stat() {
            let auto_resolve = AutoResolvePath::of(Sysno::stat).expect("stat should be configured");
            assert_eq!(auto_resolve.path, 0);
            assert_eq!(auto_resolve.intent, Read);
            assert_eq!(auto_resolve.links, Follow);
        }

        #[test]
        fn test_legacy_lstat_leaves_symlinks() {
            let auto_resolve =
                AutoResolvePath::of(Sysno::lstat).expect("lstat should be configured");
            assert_eq!(auto_resolve.path, 0);
            assert_eq!(auto_resolve.intent, Read);
            assert_eq!(auto_resolve.links, Leave);
        }

        #[test]
        fn test_legacy_access() {
            let auto_resolve =
                AutoResolvePath::of(Sysno::access).expect("access should be configured");
            assert_eq!(auto_resolve.path, 0);
            assert_eq!(auto_resolve.intent, Read);
        }

        #[test]
        fn test_legacy_readlink_leaves_symlinks() {
            let auto_resolve =
                AutoResolvePath::of(Sysno::readlink).expect("readlink should be configured");
            assert_eq!(auto_resolve.path, 0);
            assert_eq!(auto_resolve.links, Leave);
        }

        #[test]
        fn test_legacy_mkdir() {
            let auto_resolve =
                AutoResolvePath::of(Sysno::mkdir).expect("mkdir should be configured");
            assert_eq!(auto_resolve.path, 0);
            assert_eq!(auto_resolve.intent, Mkdir);
        }

        #[test]
        fn test_legacy_rmdir() {
            let auto_resolve =
                AutoResolvePath::of(Sysno::rmdir).expect("rmdir should be configured");
            assert_eq!(auto_resolve.path, 0);
            assert_eq!(auto_resolve.intent, Delete);
            assert_eq!(auto_resolve.links, Leave);
        }

        #[test]
        fn test_legacy_creat() {
            let auto_resolve =
                AutoResolvePath::of(Sysno::creat).expect("creat should be configured");
            assert_eq!(auto_resolve.path, 0);
            assert_eq!(auto_resolve.intent, Write);
            assert_eq!(auto_resolve.links, Follow);
        }

        #[test]
        fn test_newfstatat() {
            let auto_resolve =
                AutoResolvePath::of(Sysno::newfstatat).expect("newfstatat should be configured");
            assert_eq!(auto_resolve.path, 1);
            assert_eq!(auto_resolve.intent, Read);
            assert_eq!(auto_resolve.links, Leave);
        }

        #[test]
        fn test_legacy_lchown_leaves_symlinks() {
            let auto_resolve =
                AutoResolvePath::of(Sysno::lchown).expect("lchown should be configured");
            assert_eq!(auto_resolve.path, 0);
            assert_eq!(auto_resolve.intent, Write);
            assert_eq!(auto_resolve.links, Leave);
        }

        #[test]
        fn test_legacy_mknod() {
            let auto_resolve =
                AutoResolvePath::of(Sysno::mknod).expect("mknod should be configured");
            assert_eq!(auto_resolve.path, 0);
            assert_eq!(auto_resolve.dirfd, None);
            assert_eq!(auto_resolve.intent, Write);
            assert_eq!(auto_resolve.links, Leave);
        }
    }

    #[test]
    fn test_fd_auto_resolve_fchmod_configured() {
        let auto_resolve =
            AutoResolveFd::of(Sysno::fchmod).expect("fchmod should have an fd auto resolve");
        assert_eq!(auto_resolve.fd, 0);
        assert_eq!(auto_resolve.intent, Write);
    }

    #[test]
    fn test_fd_auto_resolve_fchown_configured() {
        let auto_resolve =
            AutoResolveFd::of(Sysno::fchown).expect("fchown should have an fd auto resolve");
        assert_eq!(auto_resolve.fd, 0);
        assert_eq!(auto_resolve.intent, Write);
    }

    #[test]
    fn test_fd_auto_resolve_ftruncate_configured() {
        let auto_resolve =
            AutoResolveFd::of(Sysno::ftruncate).expect("ftruncate should have an fd auto resolve");
        assert_eq!(auto_resolve.fd, 0);
        assert_eq!(auto_resolve.intent, Write);
    }

    #[test]
    fn test_fd_auto_resolve_fallocate_configured() {
        let auto_resolve =
            AutoResolveFd::of(Sysno::fallocate).expect("fallocate should have an fd auto resolve");
        assert_eq!(auto_resolve.fd, 0);
        assert_eq!(auto_resolve.intent, Write);
    }

    #[test]
    fn test_fd_auto_resolve_unhandled_syscalls_return_none() {
        assert!(AutoResolveFd::of(Sysno::fstat).is_none());
        assert!(AutoResolveFd::of(Sysno::write).is_none());
        assert!(AutoResolveFd::of(Sysno::read).is_none());
        assert!(AutoResolveFd::of(Sysno::close).is_none());
    }
}
