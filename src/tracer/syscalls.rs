use std::sync::LazyLock;
use syscalls::Sysno::{self, *};

use crate::tracer::vfs::FsOp;
use crate::tracer::vfs::Symlinks;

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct AutoResolveRule {
    pub arg_idx: usize,
    pub dirfd_idx: Option<usize>,
    pub access: FsOp,
    pub symlinks: Symlinks,
}

impl AutoResolveRule {
    pub const fn assign_to(self, syscalls: Vec<Sysno>) -> AutoResolveAssignment {
        AutoResolveAssignment {
            rule: self,
            assignments: syscalls,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AutoResolveAssignment {
    pub rule: AutoResolveRule,
    pub assignments: Vec<Sysno>,
}

#[derive(Debug, Clone)]
pub struct AutoResolveConfig {
    assigned_rules: Vec<AutoResolveAssignment>,
}

impl AutoResolveConfig {
    pub fn get(syscall: Sysno) -> Option<AutoResolveRule> {
        AUTO_RESOLVE_RULES
            .assigned_rules
            .iter()
            .find(|a| a.assignments.contains(&syscall))
            .map(|a| a.rule)
    }
}

pub static AUTO_RESOLVE_RULES: LazyLock<AutoResolveConfig> = LazyLock::new(|| {
    let idx_0_read_only_follow_symlinks = AutoResolveRule {
        arg_idx: 0,
        dirfd_idx: None,
        access: FsOp::Read,
        symlinks: Symlinks::Follow,
    };

    #[allow(unused)]
    let idx_0_read_only_leave_symlinks = AutoResolveRule {
        arg_idx: 0,
        dirfd_idx: None,
        access: FsOp::Read,
        symlinks: Symlinks::Leave,
    };

    let idx_1_read_only_follow_symlinks = AutoResolveRule {
        arg_idx: 1,
        dirfd_idx: Some(0),
        access: FsOp::Read,
        symlinks: Symlinks::Follow,
    };

    let idx_1_read_only_leave_symlinks = AutoResolveRule {
        arg_idx: 1,
        dirfd_idx: Some(0),
        access: FsOp::Read,
        symlinks: Symlinks::Leave,
    };

    #[allow(unused)]
    let idx_0_delete_leave_symlinks = AutoResolveRule {
        arg_idx: 0,
        dirfd_idx: None,
        access: FsOp::Delete,
        symlinks: Symlinks::Leave,
    };

    let idx_1_delete_leave_symlinks = AutoResolveRule {
        arg_idx: 1,
        dirfd_idx: Some(0),
        access: FsOp::Delete,
        symlinks: Symlinks::Leave,
    };

    let idx_2_write_leave_symlinks = AutoResolveRule {
        arg_idx: 2,
        dirfd_idx: Some(1),
        access: FsOp::Write,
        symlinks: Symlinks::Leave,
    };

    #[allow(unused)]
    let idx_0_mkdir_follow_symlinks = AutoResolveRule {
        arg_idx: 0,
        dirfd_idx: None,
        access: FsOp::Mkdir,
        symlinks: Symlinks::Follow,
    };

    #[allow(unused)]
    let idx_0_write_follow_symlinks = AutoResolveRule {
        arg_idx: 0,
        dirfd_idx: None,
        access: FsOp::Write,
        symlinks: Symlinks::Follow,
    };

    let idx_1_mkdir_leave_symlinks = AutoResolveRule {
        arg_idx: 1,
        dirfd_idx: Some(0),
        access: FsOp::Mkdir,
        symlinks: Symlinks::Leave,
    };

    #[allow(unused)]
    let idx_1_write_leave_symlinks = AutoResolveRule {
        arg_idx: 1,
        dirfd_idx: None,
        access: FsOp::Write,
        symlinks: Symlinks::Leave,
    };

    let idx_1_write_follow_symlinks = AutoResolveRule {
        arg_idx: 1,
        dirfd_idx: Some(0),
        access: FsOp::Write,
        symlinks: Symlinks::Follow,
    };

    let mut rules = vec![
        idx_1_write_follow_symlinks.assign_to(vec![fchmodat, fchownat, utimensat]),
        idx_1_mkdir_leave_symlinks.assign_to(vec![mkdirat]),
        idx_1_delete_leave_symlinks.assign_to(vec![unlinkat]),
        idx_2_write_leave_symlinks.assign_to(vec![symlinkat]),
    ];

    #[cfg(target_arch = "x86_64")]
    {
        rules.push(
            idx_0_read_only_follow_symlinks.assign_to(vec![open, stat, chdir, access, statfs]),
        );
        rules.push(idx_0_write_follow_symlinks.assign_to(vec![chmod, chown, creat]));
        rules.push(idx_0_read_only_leave_symlinks.assign_to(vec![lstat, readlink]));
        rules.push(
            idx_1_read_only_follow_symlinks
                .assign_to(vec![openat, openat2, faccessat, faccessat2, statx]),
        );
        rules.push(idx_1_read_only_leave_symlinks.assign_to(vec![newfstatat, readlinkat]));
        rules.push(idx_0_mkdir_follow_symlinks.assign_to(vec![mkdir]));
        rules.push(idx_0_delete_leave_symlinks.assign_to(vec![rmdir]));
        rules.push(idx_0_delete_leave_symlinks.assign_to(vec![unlink]));
        rules.push(idx_1_write_leave_symlinks.assign_to(vec![symlink]));
    }

    #[cfg(target_arch = "aarch64")]
    {
        rules.push(idx_0_read_only_follow_symlinks.assign_to(vec![chdir, statfs]));
        rules.push(
            idx_1_read_only_follow_symlinks.assign_to(vec![openat, openat2, faccessat, faccessat2]),
        );
        rules.push(idx_1_read_only_leave_symlinks.assign_to(vec![readlinkat, fstatat, statx]));
    }

    AutoResolveConfig {
        assigned_rules: rules,
    }
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auto_resolve_returns_none_for_unhandled_syscalls() {
        assert!(AutoResolveConfig::get(Sysno::write).is_none());
        assert!(AutoResolveConfig::get(Sysno::read).is_none());
        assert!(AutoResolveConfig::get(Sysno::close).is_none());
        assert!(AutoResolveConfig::get(Sysno::mmap).is_none());
        assert!(AutoResolveConfig::get(Sysno::brk).is_none());
        assert!(AutoResolveConfig::get(Sysno::execve).is_none());
        assert!(AutoResolveConfig::get(Sysno::getpid).is_none());
        assert!(AutoResolveConfig::get(Sysno::ioctl).is_none());
    }

    #[test]
    fn test_openat_is_read_by_default() {
        let rule = AutoResolveConfig::get(Sysno::openat).expect("openat should be configured");
        assert_eq!(rule.arg_idx, 1);
        assert_eq!(rule.access, FsOp::Read);
        assert_eq!(rule.symlinks, Symlinks::Follow);
    }

    #[test]
    fn test_openat2_is_read_by_default() {
        let rule = AutoResolveConfig::get(Sysno::openat2).expect("openat2 should be configured");
        assert_eq!(rule.arg_idx, 1);
        assert_eq!(rule.access, FsOp::Read);
    }

    #[test]
    fn test_unlinkat_is_delete() {
        let rule = AutoResolveConfig::get(Sysno::unlinkat).expect("unlinkat should be configured");
        assert_eq!(rule.arg_idx, 1);
        assert_eq!(rule.access, FsOp::Delete);
        assert_eq!(
            rule.symlinks,
            Symlinks::Leave,
            "unlinkat should not follow symlinks"
        );
    }

    #[test]
    fn test_symlinkat_targets_arg_2_with_write() {
        let rule =
            AutoResolveConfig::get(Sysno::symlinkat).expect("symlinkat should be configured");
        assert_eq!(rule.arg_idx, 2, "symlinkat link path is arg[2]");
        assert_eq!(rule.access, FsOp::Write);
        assert_eq!(
            rule.symlinks,
            Symlinks::Leave,
            "symlinkat creates a link, don't follow"
        );
    }

    #[test]
    fn test_mkdirat_is_mkdir() {
        let rule = AutoResolveConfig::get(Sysno::mkdirat).expect("mkdirat should be configured");
        assert_eq!(rule.arg_idx, 1);
        assert_eq!(rule.access, FsOp::Mkdir);
        assert_eq!(rule.symlinks, Symlinks::Leave);
    }

    #[test]
    fn test_readlinkat_leaves_symlinks() {
        let rule =
            AutoResolveConfig::get(Sysno::readlinkat).expect("readlinkat should be configured");
        assert_eq!(rule.arg_idx, 1);
        assert_eq!(rule.access, FsOp::Read);
        assert_eq!(
            rule.symlinks,
            Symlinks::Leave,
            "readlinkat reads the link itself"
        );
    }

    #[test]
    fn test_chdir_follows_symlinks() {
        let rule = AutoResolveConfig::get(Sysno::chdir).expect("chdir should be configured");
        assert_eq!(rule.arg_idx, 0);
        assert_eq!(rule.access, FsOp::Read);
        assert_eq!(rule.symlinks, Symlinks::Follow);
    }

    #[test]
    fn test_statx_is_read() {
        let rule = AutoResolveConfig::get(Sysno::statx).expect("statx should be configured");
        assert_eq!(rule.arg_idx, 1);
        assert_eq!(rule.access, FsOp::Read);
    }

    #[test]
    fn test_faccessat_variants() {
        for sysno in [Sysno::faccessat, Sysno::faccessat2] {
            let rule = AutoResolveConfig::get(sysno)
                .unwrap_or_else(|| panic!("{:?} should be configured", sysno));
            assert_eq!(rule.arg_idx, 1);
            assert_eq!(rule.access, FsOp::Read);
            assert_eq!(rule.symlinks, Symlinks::Follow);
        }
    }

    #[test]
    fn test_fchmodat_is_write() {
        let rule = AutoResolveConfig::get(Sysno::fchmodat).expect("fchmodat should be configured");
        assert_eq!(rule.arg_idx, 1);
        assert_eq!(rule.access, FsOp::Write);
    }

    // x86_64-specific legacy syscalls
    #[cfg(target_arch = "x86_64")]
    mod x86_64_tests {
        use super::*;

        #[test]
        fn test_legacy_open() {
            let rule = AutoResolveConfig::get(Sysno::open).expect("open should be configured");
            assert_eq!(rule.arg_idx, 0);
            assert_eq!(rule.access, FsOp::Read);
        }

        #[test]
        fn test_legacy_stat() {
            let rule = AutoResolveConfig::get(Sysno::stat).expect("stat should be configured");
            assert_eq!(rule.arg_idx, 0);
            assert_eq!(rule.access, FsOp::Read);
            assert_eq!(rule.symlinks, Symlinks::Follow);
        }

        #[test]
        fn test_legacy_lstat_leaves_symlinks() {
            let rule = AutoResolveConfig::get(Sysno::lstat).expect("lstat should be configured");
            assert_eq!(rule.arg_idx, 0);
            assert_eq!(rule.access, FsOp::Read);
            assert_eq!(rule.symlinks, Symlinks::Leave);
        }

        #[test]
        fn test_legacy_access() {
            let rule = AutoResolveConfig::get(Sysno::access).expect("access should be configured");
            assert_eq!(rule.arg_idx, 0);
            assert_eq!(rule.access, FsOp::Read);
        }

        #[test]
        fn test_legacy_readlink_leaves_symlinks() {
            let rule =
                AutoResolveConfig::get(Sysno::readlink).expect("readlink should be configured");
            assert_eq!(rule.arg_idx, 0);
            assert_eq!(rule.symlinks, Symlinks::Leave);
        }

        #[test]
        fn test_legacy_mkdir() {
            let rule = AutoResolveConfig::get(Sysno::mkdir).expect("mkdir should be configured");
            assert_eq!(rule.arg_idx, 0);
            assert_eq!(rule.access, FsOp::Mkdir);
        }

        #[test]
        fn test_legacy_rmdir() {
            let rule = AutoResolveConfig::get(Sysno::rmdir).expect("rmdir should be configured");
            assert_eq!(rule.arg_idx, 0);
            assert_eq!(rule.access, FsOp::Delete);
            assert_eq!(rule.symlinks, Symlinks::Leave);
        }

        #[test]
        fn test_legacy_creat() {
            let rule = AutoResolveConfig::get(Sysno::creat).expect("creat should be configured");
            assert_eq!(rule.arg_idx, 0);
            assert_eq!(rule.access, FsOp::Write);
            assert_eq!(rule.symlinks, Symlinks::Follow);
        }

        #[test]
        fn test_newfstatat() {
            let rule =
                AutoResolveConfig::get(Sysno::newfstatat).expect("newfstatat should be configured");
            assert_eq!(rule.arg_idx, 1);
            assert_eq!(rule.access, FsOp::Read);
            assert_eq!(rule.symlinks, Symlinks::Leave);
        }
    }

    #[test]
    fn test_no_syscall_assigned_to_multiple_rules() {
        // Verify each syscall appears at most once across all rules
        let config = &*AUTO_RESOLVE_RULES;
        let mut seen = std::collections::HashSet::new();
        for assignment in &config.assigned_rules {
            for sysno in &assignment.assignments {
                assert!(
                    seen.insert(*sysno),
                    "Syscall {:?} is assigned to multiple rules!",
                    sysno
                );
            }
        }
    }
}
