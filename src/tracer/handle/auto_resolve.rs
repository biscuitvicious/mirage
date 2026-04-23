use std::{
    collections::HashMap,
    ops::{Add, AddAssign, Mul},
    sync::LazyLock,
};

use crate::registry::generated::Sysnr;
use crate::registry::generated::Sysnr::*;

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
            links: Remain,
        }
    }

    pub fn write() -> Self {
        Self::Resolve {
            intent: Write,
            links: Remain,
        }
    }

    pub fn mkdir() -> Self {
        Self::Resolve {
            intent: Mkdir,
            links: Remain,
        }
    }

    pub fn delete() -> Self {
        Self::Resolve {
            intent: Delete,
            links: Remain,
        }
    }

    pub fn follow(self) -> Self {
        self.with_links(Follow)
    }

    pub fn remain(self) -> Self {
        self.with_links(Remain)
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

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct AutoResolveFd {
    pub fd: usize,
    pub intent: Intent,
}

impl AutoResolveFd {
    pub fn of(sysnr: Sysnr) -> Option<Self> {
        AUTO_RESOLVE_MAPPING.fd_mapping.get(&sysnr).cloned()
    }

    pub fn fd(&mut self, fd: usize) -> &mut Self {
        self.fd = fd;
        self
    }

    pub fn intent(&mut self, op: Intent) -> &mut Self {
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

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct AutoResolveMapping {
    pub path_mapping: HashMap<Sysnr, AutoResolvePath>,
    pub fd_mapping: HashMap<Sysnr, AutoResolveFd>,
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

impl<const N: usize> Mul<PathArgPolicy> for [Sysnr; N] {
    type Output = AutoResolveMapping;

    fn mul(self, policy: PathArgPolicy) -> AutoResolveMapping {
        AutoResolveMapping {
            path_mapping: self
                .into_iter()
                .map(|sysnr| (sysnr, AutoResolvePath::Single(policy)))
                .collect(),
            fd_mapping: HashMap::new(),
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
            fd_mapping: HashMap::new(),
        }
    }
}

impl<const N: usize> Mul<AutoResolveFd> for [Sysnr; N] {
    type Output = AutoResolveMapping;

    fn mul(self, resolve_fd: AutoResolveFd) -> AutoResolveMapping {
        AutoResolveMapping {
            path_mapping: HashMap::new(),
            fd_mapping: self.into_iter().map(|sysnr| (sysnr, resolve_fd)).collect(),
        }
    }
}

// allowing this clippy lint so we can maintain a homogenous indentation:
#[allow(clippy::assign_op_pattern)]
static AUTO_RESOLVE_MAPPING: LazyLock<AutoResolveMapping> = LazyLock::new(|| {
    let mut mapping: AutoResolveMapping = AutoResolveMapping {
        path_mapping: HashMap::new(),
        fd_mapping: HashMap::new(),
    };

    mapping = mapping
        + [fchmodat, fchownat, utimensat, chmod, chown, creat, truncate]
            * PathArgPolicy::write().follow()
        + [
            openat, openat2, faccessat, faccessat2, statx, open, stat, access, chdir, statfs,
        ] * PathArgPolicy::read().follow()
        + [readlinkat, lstat, readlink, newfstatat] * PathArgPolicy::read()
        + [symlinkat, mknodat, mknod, lchown, symlink] * PathArgPolicy::write()
        + [unlinkat, rmdir, unlink] * PathArgPolicy::delete()
        + [mkdirat] * PathArgPolicy::mkdir()
        + [mkdir]
            * PathArgPolicy::Resolve {
                intent: Mkdir,
                links: Follow,
            };

    mapping = mapping
        + [fchmod, fchown, ftruncate, fallocate]
            * AutoResolveFd {
                fd: 0,
                intent: Write,
            };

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
    fn test_symlinkat_is_write_stay() {
        let auto_resolve =
            AutoResolvePath::of(Sysnr::symlinkat).expect("symlinkat should be configured");
        if let AutoResolvePath::Single(PathArgPolicy::Resolve { intent, links }) = auto_resolve {
            assert_eq!(intent, Write);
            assert_eq!(links, Remain);
        } else {
            panic!("Expected Single Resolve policy");
        }
    }

    #[test]
    fn test_fd_auto_resolve_fchmod_configured() {
        let auto_resolve =
            AutoResolveFd::of(Sysnr::fchmod).expect("fchmod should have an fd auto resolve");
        assert_eq!(auto_resolve.fd, 0);
        assert_eq!(auto_resolve.intent, Write);
    }
}
