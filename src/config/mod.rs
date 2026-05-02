use crate::config::verbose::Verbose;

pub mod verbose;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Config {
    pub verbose: Verbose,
}

/// Virtual identity configuration for the tracee.
///
/// By default, the tracee sees the host's real UID/GID (transparent
/// virtualization). The operator can override this (e.g. `--uid 0 --gid 0`) to
/// simulate root for compatibility with tools that refuse to run unless
/// `getuid() == 0`.
///
/// This is a *virtualization convenience*, not a security boundary. The host
/// kernel still knows the real UID/GID of the tracee process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityConfig {
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub egid: u32,
    pub ruid: u32,
    pub rgid: u32,
    pub suid: u32,
    pub sgid: u32,
    pub groups: Vec<u32>,
}

impl IdentityConfig {
    /// Create a config from the host's current identity (default, transparent
    /// behavior).
    pub fn from_host() -> Self {
        let uid = nix::unistd::getuid().as_raw();
        let gid = nix::unistd::getgid().as_raw();
        Self {
            uid,
            gid,
            euid: uid,
            egid: gid,
            ruid: uid,
            rgid: gid,
            suid: uid,
            sgid: gid,
            groups: vec![gid],
        }
    }

    /// Create a config that simulates root (uid=0, gid=0).
    pub fn root() -> Self {
        Self {
            uid: 0,
            gid: 0,
            euid: 0,
            egid: 0,
            ruid: 0,
            rgid: 0,
            suid: 0,
            sgid: 0,
            groups: vec![0],
        }
    }
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self::from_host()
    }
}
