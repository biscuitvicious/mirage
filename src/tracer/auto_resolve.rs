use std::sync::OnceLock;
use std::{collections::HashMap, iter::repeat};

use syscalls::Sysno::{self, *};

use crate::tracer::vfs::FsOp;
use crate::tracer::vfs::Symlinks;

#[derive(Debug, Clone)]
pub struct AutoResolveConfig;

impl AutoResolveConfig {
    pub fn get_path_rule(syscall: Sysno) -> Option<AutoResolvePathRule> {
        static GLOBAL_PATH_RULE_CONFIG: OnceLock<HashMap<Sysno, AutoResolvePathRule>> =
            OnceLock::new();

        GLOBAL_PATH_RULE_CONFIG
            .get_or_init(|| {
                let mut rules: HashMap<Sysno, AutoResolvePathRule> = HashMap::new();

                rules.extend([fchmodat, fchownat, utimensat].into_iter().zip(repeat(
                    AutoResolvePathRule {
                        path: 1,
                        dirfd: Some(0),
                        intent: FsOp::Write,
                        links: Symlinks::Follow,
                    },
                )));
                rules.extend([mkdirat].into_iter().zip(repeat(AutoResolvePathRule {
                    path: 1,
                    dirfd: Some(0),
                    intent: FsOp::Mkdir,
                    links: Symlinks::Leave,
                })));
                rules.extend([unlinkat].into_iter().zip(repeat(AutoResolvePathRule {
                    path: 1,
                    dirfd: Some(0),
                    intent: FsOp::Delete,
                    links: Symlinks::Leave,
                })));
                rules.extend([symlinkat].into_iter().zip(repeat(AutoResolvePathRule {
                    path: 2,
                    dirfd: Some(1),
                    intent: FsOp::Write,
                    links: Symlinks::Leave,
                })));

                #[cfg(target_arch = "x86_64")]
                {
                    rules.extend([open, stat, chdir, access, statfs].into_iter().zip(repeat(
                        AutoResolvePathRule {
                            path: 0,
                            dirfd: None,
                            intent: FsOp::Read,
                            links: Symlinks::Follow,
                        },
                    )));
                    rules.extend([chmod, chown, creat].into_iter().zip(repeat(
                        AutoResolvePathRule {
                            path: 0,
                            dirfd: None,
                            intent: FsOp::Write,
                            links: Symlinks::Follow,
                        },
                    )));
                    rules.extend(
                        [lstat, readlink]
                            .into_iter()
                            .zip(repeat(AutoResolvePathRule {
                                path: 0,
                                dirfd: None,
                                intent: FsOp::Read,
                                links: Symlinks::Leave,
                            })),
                    );
                    rules.extend(
                        [openat, openat2, faccessat, faccessat2, statx]
                            .into_iter()
                            .zip(repeat(AutoResolvePathRule {
                                path: 1,
                                dirfd: Some(0),
                                intent: FsOp::Read,
                                links: Symlinks::Follow,
                            })),
                    );
                    rules.extend([newfstatat, readlinkat].into_iter().zip(repeat(
                        AutoResolvePathRule {
                            path: 1,
                            dirfd: Some(0),
                            intent: FsOp::Read,
                            links: Symlinks::Leave,
                        },
                    )));
                    rules.extend([mkdir].into_iter().zip(repeat(AutoResolvePathRule {
                        path: 0,
                        dirfd: None,
                        intent: FsOp::Mkdir,
                        links: Symlinks::Follow,
                    })));
                    rules.extend([rmdir].into_iter().zip(repeat(AutoResolvePathRule {
                        path: 0,
                        dirfd: None,
                        intent: FsOp::Delete,
                        links: Symlinks::Leave,
                    })));
                    rules.extend([unlink].into_iter().zip(repeat(AutoResolvePathRule {
                        path: 0,
                        dirfd: None,
                        intent: FsOp::Delete,
                        links: Symlinks::Leave,
                    })));
                    rules.extend([symlink].into_iter().zip(repeat(AutoResolvePathRule {
                        path: 1,
                        dirfd: None,
                        intent: FsOp::Write,
                        links: Symlinks::Leave,
                    })));
                }

                #[cfg(target_arch = "aarch64")]
                {
                    rules.extend([chdir, statfs].into_iter().zip(repeat(AutoResolvePathRule {
                        path: 0,
                        dirfd: None,
                        intent: FsOp::Read,
                        links: Symlinks::Follow,
                    })));
                    rules.extend(
                        [openat, openat2, faccessat, faccessat2]
                            .into_iter()
                            .zip(repeat(AutoResolvePathRule {
                                path: 1,
                                dirfd: Some(0),
                                intent: FsOp::Read,
                                links: Symlinks::Follow,
                            })),
                    );
                    rules.extend([readlinkat, fstatat, statx].into_iter().zip(repeat(
                        AutoResolvePathRule {
                            path: 1,
                            dirfd: Some(0),
                            intent: FsOp::Read,
                            links: Symlinks::Leave,
                        },
                    )));
                }

                rules
            })
            .get(&syscall)
            .cloned()
    }

    pub fn get_fd_rule(syscall: Sysno) -> Option<AutoResolveFdRule> {
        static GLOBAL_FD_RULE_CONFIG: OnceLock<HashMap<Sysno, AutoResolveFdRule>> = OnceLock::new();

        GLOBAL_FD_RULE_CONFIG
            .get_or_init(|| {
                let mut rules: HashMap<Sysno, AutoResolveFdRule> = HashMap::new();

                rules.extend([fchmod].into_iter().zip(repeat(AutoResolveFdRule {
                    fd: 0,
                    intent: FsOp::Write,
                })));

                rules
            })
            .get(&syscall)
            .cloned()
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct AutoResolvePathRule {
    pub path: usize,
    pub dirfd: Option<usize>,
    pub intent: FsOp,
    pub links: Symlinks,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct AutoResolveFdRule {
    pub fd: usize,
    pub intent: FsOp,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auto_resolve_returns_none_for_unhandled_syscalls() {
        assert!(AutoResolveConfig::get_path_rule(Sysno::write).is_none());
        assert!(AutoResolveConfig::get_path_rule(Sysno::read).is_none());
        assert!(AutoResolveConfig::get_path_rule(Sysno::close).is_none());
        assert!(AutoResolveConfig::get_path_rule(Sysno::mmap).is_none());
        assert!(AutoResolveConfig::get_path_rule(Sysno::brk).is_none());
        assert!(AutoResolveConfig::get_path_rule(Sysno::execve).is_none());
        assert!(AutoResolveConfig::get_path_rule(Sysno::getpid).is_none());
        assert!(AutoResolveConfig::get_path_rule(Sysno::ioctl).is_none());
    }

    #[test]
    fn test_openat_is_read_by_default() {
        let rule =
            AutoResolveConfig::get_path_rule(Sysno::openat).expect("openat should be configured");
        assert_eq!(rule.path, 1);
        assert_eq!(rule.intent, FsOp::Read);
        assert_eq!(rule.links, Symlinks::Follow);
    }

    #[test]
    fn test_openat2_is_read_by_default() {
        let rule =
            AutoResolveConfig::get_path_rule(Sysno::openat2).expect("openat2 should be configured");
        assert_eq!(rule.path, 1);
        assert_eq!(rule.intent, FsOp::Read);
    }

    #[test]
    fn test_unlinkat_is_delete() {
        let rule = AutoResolveConfig::get_path_rule(Sysno::unlinkat)
            .expect("unlinkat should be configured");
        assert_eq!(rule.path, 1);
        assert_eq!(rule.intent, FsOp::Delete);
        assert_eq!(
            rule.links,
            Symlinks::Leave,
            "unlinkat should not follow symlinks"
        );
    }

    #[test]
    fn test_symlinkat_targets_arg_2_with_write() {
        let rule = AutoResolveConfig::get_path_rule(Sysno::symlinkat)
            .expect("symlinkat should be configured");
        assert_eq!(rule.path, 2, "symlinkat link path is arg[2]");
        assert_eq!(rule.intent, FsOp::Write);
        assert_eq!(
            rule.links,
            Symlinks::Leave,
            "symlinkat creates a link, don't follow"
        );
    }

    #[test]
    fn test_mkdirat_is_mkdir() {
        let rule =
            AutoResolveConfig::get_path_rule(Sysno::mkdirat).expect("mkdirat should be configured");
        assert_eq!(rule.path, 1);
        assert_eq!(rule.intent, FsOp::Mkdir);
        assert_eq!(rule.links, Symlinks::Leave);
    }

    #[test]
    fn test_readlinkat_leaves_symlinks() {
        let rule = AutoResolveConfig::get_path_rule(Sysno::readlinkat)
            .expect("readlinkat should be configured");
        assert_eq!(rule.path, 1);
        assert_eq!(rule.intent, FsOp::Read);
        assert_eq!(
            rule.links,
            Symlinks::Leave,
            "readlinkat reads the link itself"
        );
    }

    #[test]
    fn test_chdir_follows_symlinks() {
        let rule =
            AutoResolveConfig::get_path_rule(Sysno::chdir).expect("chdir should be configured");
        assert_eq!(rule.path, 0);
        assert_eq!(rule.intent, FsOp::Read);
        assert_eq!(rule.links, Symlinks::Follow);
    }

    #[test]
    fn test_statx_is_read() {
        let rule =
            AutoResolveConfig::get_path_rule(Sysno::statx).expect("statx should be configured");
        assert_eq!(rule.path, 1);
        assert_eq!(rule.intent, FsOp::Read);
    }

    #[test]
    fn test_faccessat_variants() {
        for sysno in [Sysno::faccessat, Sysno::faccessat2] {
            let rule = AutoResolveConfig::get_path_rule(sysno)
                .unwrap_or_else(|| panic!("{:?} should be configured", sysno));
            assert_eq!(rule.path, 1);
            assert_eq!(rule.intent, FsOp::Read);
            assert_eq!(rule.links, Symlinks::Follow);
        }
    }

    #[test]
    fn test_fchmodat_is_write() {
        let rule = AutoResolveConfig::get_path_rule(Sysno::fchmodat)
            .expect("fchmodat should be configured");
        assert_eq!(rule.path, 1);
        assert_eq!(rule.intent, FsOp::Write);
    }

    // x86_64-specific legacy syscalls
    #[cfg(target_arch = "x86_64")]
    mod x86_64_tests {
        use super::*;

        #[test]
        fn test_legacy_open() {
            let rule =
                AutoResolveConfig::get_path_rule(Sysno::open).expect("open should be configured");
            assert_eq!(rule.path, 0);
            assert_eq!(rule.intent, FsOp::Read);
        }

        #[test]
        fn test_legacy_stat() {
            let rule =
                AutoResolveConfig::get_path_rule(Sysno::stat).expect("stat should be configured");
            assert_eq!(rule.path, 0);
            assert_eq!(rule.intent, FsOp::Read);
            assert_eq!(rule.links, Symlinks::Follow);
        }

        #[test]
        fn test_legacy_lstat_leaves_symlinks() {
            let rule =
                AutoResolveConfig::get_path_rule(Sysno::lstat).expect("lstat should be configured");
            assert_eq!(rule.path, 0);
            assert_eq!(rule.intent, FsOp::Read);
            assert_eq!(rule.links, Symlinks::Leave);
        }

        #[test]
        fn test_legacy_access() {
            let rule = AutoResolveConfig::get_path_rule(Sysno::access)
                .expect("access should be configured");
            assert_eq!(rule.path, 0);
            assert_eq!(rule.intent, FsOp::Read);
        }

        #[test]
        fn test_legacy_readlink_leaves_symlinks() {
            let rule = AutoResolveConfig::get_path_rule(Sysno::readlink)
                .expect("readlink should be configured");
            assert_eq!(rule.path, 0);
            assert_eq!(rule.links, Symlinks::Leave);
        }

        #[test]
        fn test_legacy_mkdir() {
            let rule =
                AutoResolveConfig::get_path_rule(Sysno::mkdir).expect("mkdir should be configured");
            assert_eq!(rule.path, 0);
            assert_eq!(rule.intent, FsOp::Mkdir);
        }

        #[test]
        fn test_legacy_rmdir() {
            let rule =
                AutoResolveConfig::get_path_rule(Sysno::rmdir).expect("rmdir should be configured");
            assert_eq!(rule.path, 0);
            assert_eq!(rule.intent, FsOp::Delete);
            assert_eq!(rule.links, Symlinks::Leave);
        }

        #[test]
        fn test_legacy_creat() {
            let rule =
                AutoResolveConfig::get_path_rule(Sysno::creat).expect("creat should be configured");
            assert_eq!(rule.path, 0);
            assert_eq!(rule.intent, FsOp::Write);
            assert_eq!(rule.links, Symlinks::Follow);
        }

        #[test]
        fn test_newfstatat() {
            let rule = AutoResolveConfig::get_path_rule(Sysno::newfstatat)
                .expect("newfstatat should be configured");
            assert_eq!(rule.path, 1);
            assert_eq!(rule.intent, FsOp::Read);
            assert_eq!(rule.links, Symlinks::Leave);
        }
    }

    #[test]
    fn test_fd_rule_fchmod_configured() {
        let rule =
            AutoResolveConfig::get_fd_rule(Sysno::fchmod).expect("fchmod should have an fd rule");
        assert_eq!(rule.fd, 0);
        assert_eq!(rule.intent, FsOp::Write);
    }

    #[test]
    fn test_fd_rule_unhandled_syscalls_return_none() {
        assert!(AutoResolveConfig::get_fd_rule(Sysno::fstat).is_none());
        assert!(AutoResolveConfig::get_fd_rule(Sysno::write).is_none());
        assert!(AutoResolveConfig::get_fd_rule(Sysno::read).is_none());
        assert!(AutoResolveConfig::get_fd_rule(Sysno::close).is_none());
    }
}
