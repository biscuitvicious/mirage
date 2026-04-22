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
    pub fn read_follow() -> Self {
        Self::Resolve {
            intent: Read,
            links: Follow,
        }
    }
    pub fn read_stay() -> Self {
        Self::Resolve {
            intent: Read,
            links: Stay,
        }
    }
    pub fn write_follow() -> Self {
        Self::Resolve {
            intent: Write,
            links: Follow,
        }
    }
    pub fn write_stay() -> Self {
        Self::Resolve {
            intent: Write,
            links: Stay,
        }
    }
    pub fn mkdir_stay() -> Self {
        Self::Resolve {
            intent: Mkdir,
            links: Stay,
        }
    }
    pub fn delete_stay() -> Self {
        Self::Resolve {
            intent: Delete,
            links: Stay,
        }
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
    SourceTarget {
        src: PathArgPolicy,
        dst: PathArgPolicy,
    },
}

impl AutoResolvePath {
    pub fn of(sysno: Sysnr) -> Option<Self> {
        AUTO_RESOLVE_MAPPING.path_mapping.get(&sysno).cloned()
    }

    /// Returns the primary intent (for Single) or the source intent (for SourceTarget).
    pub fn intent(&self) -> Option<Intent> {
        match self {
            Self::Single(PathArgPolicy::Resolve { intent, .. }) => Some(*intent),
            Self::SourceTarget {
                src: PathArgPolicy::Resolve { intent, .. },
                ..
            } => Some(*intent),
            _ => None,
        }
    }

    pub fn with_intent(self, intent: Intent) -> Self {
        match self {
            Self::Single(p) => Self::Single(p.with_intent(intent)),
            Self::SourceTarget { src, dst } => Self::SourceTarget {
                src: src.with_intent(intent),
                dst,
            },
            other => other,
        }
    }

    pub fn with_links(self, links: Links) -> Self {
        match self {
            Self::Single(p) => Self::Single(p.with_links(links)),
            Self::SourceTarget { src, dst } => Self::SourceTarget {
                src: src.with_links(links),
                dst,
            },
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
    pub fn of(sysno: Sysnr) -> Option<Self> {
        AUTO_RESOLVE_MAPPING.fd_mapping.get(&sysno).cloned()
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
                .map(|sysno| (sysno, AutoResolvePath::Single(policy)))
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
                .map(|sysno| (sysno, resolve_path))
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
            fd_mapping: self.into_iter().map(|sysno| (sysno, resolve_fd)).collect(),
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

    let rf = PathArgPolicy::read_follow();
    let rs = PathArgPolicy::read_stay();
    let wf = PathArgPolicy::write_follow();
    let ws = PathArgPolicy::write_stay();
    let ms = PathArgPolicy::mkdir_stay();
    let ds = PathArgPolicy::delete_stay();

    mapping = mapping
        + [fchmodat, fchownat, utimensat] * wf
        + [openat, openat2, faccessat, faccessat2, statx] * rf
        + [readlinkat] * rs
        + [mkdirat] * ms
        + [unlinkat] * ds
        + [chdir, statfs] * rf
        + [truncate] * wf;

    mapping = mapping
        + [symlinkat]
            * AutoResolvePath::SourceTarget {
                src: PathArgPolicy::Ignore,
                dst: ws,
            }
        + [mknodat] * ws;

    #[cfg(target_arch = "x86_64")]
    {
        mapping = mapping
            + [open, stat, access] * rf
            + [chmod, chown, creat] * wf
            + [mknod, lchown] * ws
            + [lstat, readlink] * rs
            + [newfstatat] * rs
            + [mkdir]
                * PathArgPolicy::Resolve {
                    intent: Mkdir,
                    links: Follow,
                }
            + [rmdir, unlink] * ds
            + [symlink]
                * AutoResolvePath::SourceTarget {
                    src: PathArgPolicy::Ignore,
                    dst: ws,
                };
    }

    #[cfg(target_arch = "aarch64")]
    {
        mapping = mapping + [newfstatat] * rs;
    }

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
    fn test_symlinkat_is_source_target_with_ignore() {
        let auto_resolve =
            AutoResolvePath::of(Sysnr::symlinkat).expect("symlinkat should be configured");
        if let AutoResolvePath::SourceTarget { src, dst } = auto_resolve {
            assert_eq!(src, PathArgPolicy::Ignore);
            if let PathArgPolicy::Resolve { intent, links } = dst {
                assert_eq!(intent, Write);
                assert_eq!(links, Stay);
            } else {
                panic!("Expected Resolve policy for dst");
            }
        } else {
            panic!("Expected SourceTarget policy");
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
