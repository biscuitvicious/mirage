use anyhow::{Result, bail, format_err};
use std::{
    path::{Path, PathBuf},
    sync::Mutex,
};
use tempfile::TempDir;

use crate::util::TarArchive;

pub const ALPINE_VERSION: &str = "3.23.4";
pub const ALPINE_BRANCH: &str = "v3.23";
pub const ALPINE_SHA256_X86_64: &str =
    "85498865362aa7ebececa0d725a2f2e4db7ac4e4b2850b8df21645afa0d03ee3";
pub const ALPINE_SHA256_AARCH64: &str =
    "9250667a8affac8f1e98086392f80f43f086626701e9bce33398eb9b6c0bd64c";

#[cfg(target_arch = "aarch64")]
pub const ALPINE_TAR_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/assets/alpine-minirootfs-3.23.4-aarch64.tar.gz"
);

#[cfg(target_arch = "x86_64")]
pub const ALPINE_TAR_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/assets/alpine-minirootfs-3.23.4-x86_64.tar.gz"
);

#[cfg(not(target_os = "android"))]
fn pinned_alpine_source(path: &Path) -> Option<(&'static str, &'static str)> {
    match path.file_name()?.to_str()? {
        "alpine-minirootfs-3.23.4-x86_64.tar.gz" => Some(("x86_64", ALPINE_SHA256_X86_64)),
        "alpine-minirootfs-3.23.4-aarch64.tar.gz" => Some(("aarch64", ALPINE_SHA256_AARCH64)),
        _ => None,
    }
}

#[cfg(any(not(target_os = "android"), test))]
fn verify_sha256(path: &Path, expected: &str) -> Result<bool> {
    let out = std::process::Command::new("sha256sum")
        .arg(path)
        .output()
        .map_err(|e| format_err!("failed to run sha256sum on {}: {e}", path.display()))?;
    if !out.status.success() {
        bail!(
            "sha256sum failed on {}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let actual = stdout.split_whitespace().next().unwrap_or("");
    Ok(actual == expected)
}

/// Ensures the Alpine minirootfs tarball exists locally.
///
/// If `path` already exists, returns immediately with no network access. On
/// non-Android hosts, pinned `3.23.4` tarballs are downloaded on demand to a
/// sibling temp file, verified against their pinned SHA-256 digest, and moved
/// atomically into place.
pub fn ensure_alpine_tar(path: &Path) -> Result<()> {
    if path.exists() {
        return Ok(());
    }

    #[cfg(target_os = "android")]
    {
        bail!(
            "Alpine tarball not found on device at {} (expected MIRAGE_ALPINE_TAR_PATH to be pre-pushed)",
            path.display()
        );
    }

    #[cfg(not(target_os = "android"))]
    {
        use std::{
            fs,
            process::Command,
            sync::atomic::{AtomicU64, Ordering},
        };

        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

        let Some((arch, expected_sha)) = pinned_alpine_source(path) else {
            bail!(
                "Alpine tarball not found at {} (and filename is not a pinned {ALPINE_VERSION} release)",
                path.display()
            );
        };

        let url = format!(
            "https://dl-cdn.alpinelinux.org/alpine/{ALPINE_BRANCH}/releases/{arch}/alpine-minirootfs-{ALPINE_VERSION}-{arch}.tar.gz"
        );
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            "{}.tmp.{}.{}",
            path.file_name().unwrap().to_string_lossy(),
            std::process::id(),
            seq
        );
        let tmp_path = path.with_file_name(tmp_name);

        let fetch_res = (|| -> Result<()> {
            let status = Command::new("curl")
                .args(["-fsSL", &url, "-o"])
                .arg(&tmp_path)
                .status();
            let ok = match status {
                Ok(s) if s.success() => true,
                _ => Command::new("wget")
                    .args(["-qO"])
                    .arg(&tmp_path)
                    .arg(&url)
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false),
            };
            if !ok {
                bail!("failed to download Alpine minirootfs from {url}");
            }
            if !verify_sha256(&tmp_path, expected_sha)? {
                bail!("SHA-256 mismatch for downloaded {url} (expected {expected_sha})");
            }
            fs::rename(&tmp_path, path)?;
            Ok(())
        })();

        if let Err(err) = fetch_res {
            let _ = fs::remove_file(&tmp_path);
            if path.exists() && verify_sha256(path, expected_sha).unwrap_or(false) {
                return Ok(());
            }
            return Err(err);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlpineTar {
    tar_archive: TarArchive,
}

impl AlpineTar {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            tar_archive: TarArchive::new(path),
        }
    }

    pub fn install_in_tmp_dir_in(&self, tmp_dir: impl AsRef<Path>) -> Result<TempDir> {
        let new_tmp_dir = tempfile::Builder::new()
            .prefix(&format!("alpine-{}-", std::process::id()))
            .tempdir_in(tmp_dir)?;

        self.install_in(new_tmp_dir.path())?;

        Ok(new_tmp_dir)
    }

    pub fn install_in(&self, dir: impl AsRef<Path>) -> Result<()> {
        ensure_alpine_tar(self.tar_archive.path())?;
        self.tar_archive.extract(dir)?;

        Ok(())
    }
}

#[derive(Debug)]
pub struct Alpine {
    tar_path: PathBuf,
    tmp_dir: PathBuf,
    root_dir_sync: Mutex<Option<TempDir>>,
}

impl Alpine {
    pub fn new(tar_path: impl AsRef<Path>, tmp_dir: impl AsRef<Path>) -> Self {
        Self {
            tar_path: tar_path.as_ref().to_path_buf(),
            tmp_dir: tmp_dir.as_ref().to_path_buf(),
            root_dir_sync: Mutex::new(None),
        }
    }

    pub fn tar_path(&self) -> &Path {
        &self.tar_path
    }

    pub fn root_dir(&self) -> Result<PathBuf> {
        let mut guard = self
            .root_dir_sync
            .lock()
            .map_err(|e| format_err!("Mutex poisoned: {}", e))?;

        if let Some(root_tmp_dir) = &*guard {
            return Ok(root_tmp_dir.path().to_path_buf());
        }

        let root_tmp_dir = self.init()?;

        let root_dir_path = root_tmp_dir.path().to_path_buf();
        *guard = Some(root_tmp_dir);
        Ok(root_dir_path)
    }

    pub fn release(&self) {
        if let Ok(mut guard) = self.root_dir_sync.lock() {
            guard.take();
        }
    }

    fn init(&self) -> Result<TempDir> {
        AlpineTar::new(&self.tar_path).install_in_tmp_dir_in(&self.tmp_dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ensure_alpine_tar_fast_path_existing_file() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("existing.tar.gz");
        std::fs::write(&file, b"cached").unwrap();
        ensure_alpine_tar(&file).unwrap();
    }

    #[test]
    fn test_ensure_alpine_tar_errors_on_unknown_missing_path() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("not-alpine.tar.gz");
        let err = ensure_alpine_tar(&missing).unwrap_err();
        assert!(err.to_string().contains("not found"), "unexpected: {err}");
    }

    #[test]
    fn test_verify_sha256_pass_and_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("sample.bin");
        std::fs::write(&file, b"mirage").unwrap();
        // sha256("mirage")
        let expected = "b20459ab886e03b9a00f952b4e2adc167f9af9b53b0909860e9c58c2f1cecd60";
        assert!(verify_sha256(&file, expected).unwrap());
        assert!(!verify_sha256(&file, "0000").unwrap());
    }
}
