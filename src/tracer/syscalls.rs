use std::sync::LazyLock;
use syscalls::Sysno::{self, *};

use crate::tracer::vfs::FsOp;
use crate::tracer::vfs::Symlinks;

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct AutoResolveRule {
    pub arg_idx: usize,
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
        (*AUTO_RESOLVE_RULES)
            .assigned_rules
            .iter()
            .find(|a| a.assignments.contains(&syscall))
            .map(|a| a.rule)
    }
}

pub const AUTO_RESOLVE_RULES: LazyLock<AutoResolveConfig> = LazyLock::new(|| {
    let idx_0_read_only_follow_symlinks = AutoResolveRule {
        arg_idx: 0,
        access: FsOp::Read,
        symlinks: Symlinks::Follow,
    };

    let idx_0_read_only_leave_symlinks = AutoResolveRule {
        arg_idx: 0,
        access: FsOp::Read,
        symlinks: Symlinks::Leave,
    };

    let idx_1_read_only_follow_symlinks = AutoResolveRule {
        arg_idx: 1,
        access: FsOp::Read,
        symlinks: Symlinks::Follow,
    };

    let idx_1_read_only_leave_symlinks = AutoResolveRule {
        arg_idx: 1,
        access: FsOp::Read,
        symlinks: Symlinks::Leave,
    };

    let idx_1_mkdir_follow_symlinks = AutoResolveRule {
        arg_idx: 1,
        access: FsOp::Mkdir,
        symlinks: Symlinks::Follow,
    };

    let idx_1_delete_leave_symlinks = AutoResolveRule {
        arg_idx: 1,
        access: FsOp::Delete,
        symlinks: Symlinks::Leave,
    };

    let idx_2_write_leave_symlinks = AutoResolveRule {
        arg_idx: 2,
        access: FsOp::Write,
        symlinks: Symlinks::Leave,
    };

    let idx_0_mkdir_follow_symlinks = AutoResolveRule {
        arg_idx: 0,
        access: FsOp::Mkdir,
        symlinks: Symlinks::Follow,
    };

    #[cfg(target_arch = "aarch64")]
    let config = AutoResolveConfig {
        assigned_rules: vec![
            idx_0_read_only_follow_symlinks.assign_to(vec![chdir]),
            idx_0_read_only_leave_symlinks.assign_to(vec![]),
            idx_1_read_only_follow_symlinks.assign_to(vec![
                openat, openat2, fchmodat, faccessat, faccessat2, statx,
            ]),
            idx_1_read_only_leave_symlinks.assign_to(vec![readlinkat]),
            idx_1_mkdir_follow_symlinks.assign_to(vec![mkdirat]),
            idx_1_delete_leave_symlinks.assign_to(vec![unlinkat]),
            idx_2_write_leave_symlinks.assign_to(vec![symlinkat]),
        ],
    };

    #[cfg(target_arch = "x86_64")]
    let config = AutoResolveConfig {
        assigned_rules: vec![
            idx_0_read_only_follow_symlinks.assign_to(vec![open, stat, chdir, access]),
            idx_0_read_only_leave_symlinks.assign_to(vec![lstat, readlink]),
            idx_1_read_only_follow_symlinks.assign_to(vec![
                openat, openat2, fchmodat, faccessat, faccessat2, statx,
            ]),
            idx_1_read_only_leave_symlinks.assign_to(vec![newfstatat, readlinkat]),
            idx_0_mkdir_follow_symlinks.assign_to(vec![mkdir]),
            idx_1_mkdir_follow_symlinks.assign_to(vec![mkdirat]),
            idx_1_delete_leave_symlinks.assign_to(vec![unlinkat]),
            idx_2_write_leave_symlinks.assign_to(vec![symlinkat]),
        ],
    };

    config
});
