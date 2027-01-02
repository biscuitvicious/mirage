use std::{
    ffi::{OsStr, OsString},
    os::unix::ffi::OsStrExt,
};

use crate::config::verbose::Verbose;

pub mod verbose;

/// Default virtual host name, matching the pre-`--hostname` behaviour.
pub const DEFAULT_HOSTNAME: &str = "localhost";

/// Lowercase RFC-1123 adjectives used for Docker-style generated `--boot` hostnames.
const HOSTNAME_ADJECTIVES: &[&str] = &[
    "amber", "bold", "brave", "bright", "brisk", "calm", "clear", "clever", "cool", "crisp",
    "curious", "daring", "eager", "fair", "fast", "firm", "fleet", "frank", "fresh", "gentle",
    "glad", "grand", "happy", "hardy", "keen", "kind", "lively", "lucid", "merry", "mighty",
    "nimble", "noble", "patient", "plain", "proud", "quick", "quiet", "rapid", "ready", "robust",
    "sharp", "silver", "smart", "solid", "steady", "swift", "vivid", "warm",
];

/// Lowercase RFC-1123 nouns used for Docker-style generated `--boot` hostnames.
const HOSTNAME_NOUNS: &[&str] = &[
    "anchor", "badger", "beacon", "birch", "bison", "brook", "cedar", "comet", "condor", "coral",
    "crane", "creek", "drift", "eagle", "ember", "falcon", "fern", "fjord", "forge", "fox",
    "grove", "harbor", "hawk", "heron", "larch", "lynx", "maple", "marsh", "meadow", "otter",
    "owl", "peak", "pine", "plover", "quail", "raven", "ridge", "river", "robin", "sparrow",
    "spruce", "stag", "stone", "summit", "swift", "timber", "valley", "wren",
];

/// Generates a Docker-style lowercase `adjective-noun` hostname for `--boot`
/// when no explicit `--hostname` was supplied (e.g. `brisk-falcon`).
///
/// Uses stdlib `RandomState` (OS-entropy seeded) combined with PID, monotonic
/// timestamp, and an atomic counter so zero extra crates are needed and rapid
/// back-to-back calls produce distinct names.
pub fn generate_boot_hostname() -> String {
    use std::{
        collections::hash_map::RandomState,
        hash::BuildHasher,
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let hash = RandomState::new().hash_one((std::process::id(), nanos, seq));
    let adj = HOSTNAME_ADJECTIVES[(hash as usize) % HOSTNAME_ADJECTIVES.len()];
    let noun = HOSTNAME_NOUNS[((hash >> 32) as usize) % HOSTNAME_NOUNS.len()];
    format!("{adj}-{noun}")
}

/// `__NEW_UTS_LEN`: the maximum byte length of a `utsname` string field (the
/// 65-byte field minus its NUL terminator).
pub const MAX_UTS_NAME_LEN: usize = 64;

/// Validate a virtual UTS name (`hostname` or `domainname`).
///
/// Names are raw byte sequences, so any non-NUL byte is accepted up to the
/// kernel's 64-byte budget; empty is legal (`sethostname("", 0)` succeeds on
/// Linux). Interior NUL bytes are rejected because `uname(2)` stores C strings.
pub fn validate_uts_name(value: &OsStr) -> Result<(), String> {
    let bytes = value.as_bytes();
    if bytes.contains(&0) {
        return Err("name must not contain NUL bytes".to_string());
    }
    let len = bytes.len();
    if len > MAX_UTS_NAME_LEN {
        Err(format!(
            "name is {len} bytes, which exceeds the {MAX_UTS_NAME_LEN}-byte utsname field budget"
        ))
    } else {
        Ok(())
    }
}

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
    /// Virtual host name (`utsname.nodename`), reported by `uname`,
    /// `gethostname(3)` and seeded into the guest's `$HOSTNAME`.
    ///
    /// Carried as an `OsString` because host names are raw bytes, not UTF-8;
    /// the `CString` a syscall needs is built at the call site.
    pub hostname: OsString,
    /// Virtual NIS domain name (`utsname.domainname`), reported by `uname`
    /// and `getdomainname(3)`. `None` leaves the kernel's value untouched.
    pub domainname: Option<OsString>,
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
            hostname: OsString::from(DEFAULT_HOSTNAME),
            domainname: None,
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
            hostname: OsString::from(DEFAULT_HOSTNAME),
            domainname: None,
        }
    }
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self::from_host()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_uts_name_length_budget() {
        assert!(validate_uts_name(OsStr::new("")).is_ok());
        assert!(validate_uts_name(OsStr::new("localhost")).is_ok());
        assert!(validate_uts_name(OsStr::new(&"a".repeat(MAX_UTS_NAME_LEN))).is_ok());
        assert!(validate_uts_name(OsStr::new(&"a".repeat(MAX_UTS_NAME_LEN + 1))).is_err());
    }

    #[test]
    fn test_validate_uts_name_rejects_nul_bytes() {
        for bad in [
            OsStr::from_bytes(b"\0"),
            OsStr::from_bytes(b"foo\0bar"),
            OsStr::from_bytes(b"trailing\0"),
        ] {
            let err = validate_uts_name(bad).unwrap_err();
            assert!(
                err.contains("NUL"),
                "expected NUL error message, got: {err}"
            );
        }
    }

    #[test]
    fn test_identity_default_uts_names() {
        for identity in [IdentityConfig::from_host(), IdentityConfig::root()] {
            assert_eq!(identity.hostname, OsString::from(DEFAULT_HOSTNAME));
            assert_eq!(identity.domainname, None);
        }
    }

    #[test]
    fn test_generate_boot_hostname_format_and_variety() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..16 {
            let name = generate_boot_hostname();
            assert!(validate_uts_name(OsStr::new(&name)).is_ok());
            assert_ne!(name, DEFAULT_HOSTNAME);
            let parts: Vec<&str> = name.split('-').collect();
            assert_eq!(parts.len(), 2, "expected adjective-noun, got {name:?}");
            for part in parts {
                assert!(
                    !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase()),
                    "expected lowercase ASCII word in {name:?}"
                );
            }
            seen.insert(name);
        }
        assert!(
            seen.len() > 1,
            "expected varied generated hostnames, got {seen:?}"
        );
    }
}
