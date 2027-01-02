//! Reusable rootfs archive downloader, verifier, and extraction cache.
//!
//! All default caches live under the workspace root `assets/rootfs/` directory
//! (gitignored except for `assets/README.md`) so running tests never clutters
//! `$HOME`. Override paths via `MIRAGE_ASSETS_DIR` or `MIRAGE_ROOTFS_DIR`.

use std::{
    fs::{self, File, OpenOptions},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::UNIX_EPOCH,
};

use anyhow::{Context, Result, bail, format_err};
use tempfile::TempDir;

use crate::{
    alpine::{ALPINE_BRANCH, ALPINE_SHA256_AARCH64, ALPINE_SHA256_X86_64, ALPINE_VERSION},
    util::TarArchive,
};

#[cfg(not(target_os = "android"))]
const INCUS_IMAGES_BASE: &str = "https://images.linuxcontainers.org";
#[cfg(not(target_os = "android"))]
const INCUS_INDEX_URL: &str = "https://images.linuxcontainers.org/meta/1.0/index-system";

/// Returns the root test assets directory (`$MIRAGE_ASSETS_DIR` or `<workspace>/assets`).
pub fn default_assets_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("MIRAGE_ASSETS_DIR") {
        return PathBuf::from(dir);
    }
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets"))
}

/// Returns the rootfs cache directory (`$MIRAGE_ROOTFS_DIR` or `<assets>/rootfs`).
pub fn default_rootfs_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("MIRAGE_ROOTFS_DIR") {
        return PathBuf::from(dir);
    }
    default_assets_dir().join("rootfs")
}

/// Where a [`RootfsSpec`] is fetched from when missing locally.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RootfsSource {
    /// Fixed release URL verified against a pinned SHA-256 hex digest.
    PinnedUrl { url: String, sha256: String },
    /// Rolling image on `images.linuxcontainers.org`, resolved via
    /// `meta/1.0/index-system` and verified against the build's `SHA256SUMS`.
    Incus {
        distro: String,
        release: String,
        variant: String,
    },
    /// Archive must already exist on disk (no remote download).
    LocalOnly,
}

/// Specification describing a downloadable or locally cached rootfs archive.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RootfsSpec {
    pub name: String,
    pub arch: String,
    pub extension: &'static str,
    pub source: RootfsSource,
}

impl RootfsSpec {
    pub fn alpine(arch: &str) -> Result<Self> {
        let (norm_arch, sha256) = match arch {
            "x86_64" => ("x86_64", ALPINE_SHA256_X86_64),
            "aarch64" | "arm64" => ("aarch64", ALPINE_SHA256_AARCH64),
            other => bail!("unsupported Alpine arch '{other}' (expected x86_64 or aarch64)"),
        };
        Ok(Self {
            name: format!("alpine-minirootfs-{ALPINE_VERSION}"),
            arch: norm_arch.to_string(),
            extension: "tar.gz",
            source: RootfsSource::PinnedUrl {
                url: format!(
                    "https://dl-cdn.alpinelinux.org/alpine/{ALPINE_BRANCH}/releases/{norm_arch}/alpine-minirootfs-{ALPINE_VERSION}-{norm_arch}.tar.gz"
                ),
                sha256: sha256.to_string(),
            },
        })
    }

    pub fn ubuntu_noble(arch: &str) -> Self {
        Self::incus("ubuntu-noble", "ubuntu", "noble", "default", arch)
    }

    pub fn fedora_43(arch: &str) -> Self {
        Self::incus("fedora-43", "fedora", "43", "default", arch)
    }

    pub fn archlinux(arch: &str) -> Self {
        Self::incus("archlinux", "archlinux", "current", "default", arch)
    }

    pub fn voidlinux(arch: &str) -> Self {
        Self::incus("voidlinux", "voidlinux", "current", "default", arch)
    }

    pub fn incus(
        name: impl Into<String>,
        distro: impl Into<String>,
        release: impl Into<String>,
        variant: impl Into<String>,
        arch: &str,
    ) -> Self {
        Self {
            name: name.into(),
            arch: arch.to_string(),
            extension: "tar.xz",
            source: RootfsSource::Incus {
                distro: distro.into(),
                release: release.into(),
                variant: variant.into(),
            },
        }
    }

    /// Resolves a preset name (`alpine`, `ubuntu-noble`, `fedora-43`,
    /// `archlinux`, `voidlinux`) or a generic `<distro>/<release>` Incus spec.
    pub fn from_name(name: &str, arch: &str) -> Result<Self> {
        match name {
            "alpine" => Self::alpine(arch),
            "ubuntu-noble" => Ok(Self::ubuntu_noble(arch)),
            "fedora-43" => Ok(Self::fedora_43(arch)),
            "archlinux" => Ok(Self::archlinux(arch)),
            "voidlinux" => Ok(Self::voidlinux(arch)),
            other => {
                let Some((distro, release)) = other.split_once('/') else {
                    bail!(
                        "unknown rootfs distro '{other}' (expected alpine, ubuntu-noble, fedora-43, archlinux, voidlinux, or <distro>/<release>)"
                    );
                };
                if distro.is_empty() || release.is_empty() || release.contains('/') {
                    bail!(
                        "invalid rootfs spec '{other}' (expected <distro>/<release> with non-empty components)"
                    );
                }
                let local_name = format!("{distro}-{release}");
                Ok(Self::incus(local_name, distro, release, "default", arch))
            }
        }
    }

    pub fn filename(&self) -> String {
        format!("{}-{}.{}", self.name, self.arch, self.extension)
    }
}

/// Maps a Rust/Linux arch name to the architecture label used by Incus images.
pub fn rust_arch_to_incus_arch(arch: &str) -> Result<&'static str> {
    match arch {
        "x86_64" | "amd64" => Ok("amd64"),
        "aarch64" | "arm64" => Ok("arm64"),
        other => bail!("unsupported Incus image arch '{other}' (expected x86_64 or aarch64)"),
    }
}

/// Parses `images.linuxcontainers.org/meta/1.0/index-system` and returns the
/// latest build path (e.g. `/images/voidlinux/current/amd64/default/20261231_17:10/`)
/// matching `(distro, release, incus_arch, variant)`.
pub fn parse_incus_index_path(
    index: &str,
    distro: &str,
    release: &str,
    incus_arch: &str,
    variant: &str,
) -> Option<String> {
    let mut best: Option<(&str, &str)> = None;
    for line in index.lines() {
        let mut cols = line.split(';');
        let (Some(d), Some(r), Some(a), Some(v), Some(build), Some(path)) = (
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
        ) else {
            continue;
        };
        if d == distro && r == release && a == incus_arch && v == variant {
            match best {
                Some((best_build, _)) if best_build >= build => {}
                _ => best = Some((build, path)),
            }
        }
    }
    best.map(|(_, path)| path.to_string())
}

/// Parses a `SHA256SUMS` file and returns the lowercase hex digest matching `filename`.
pub fn parse_sha256sums_entry(sums: &str, filename: &str) -> Option<String> {
    for line in sums.lines() {
        let line = line.trim();
        let Some((digest, rest)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let candidate = rest.trim().trim_start_matches('*').trim_start_matches("./");
        if candidate == filename
            && digest.len() == 64
            && digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(digest.to_ascii_lowercase());
        }
    }
    None
}

/// Verifies `path`'s SHA-256 checksum against `expected` (hex, case-insensitive).
pub fn verify_sha256(path: &Path, expected: &str) -> Result<bool> {
    let out = Command::new("sha256sum")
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
    Ok(actual.eq_ignore_ascii_case(expected))
}

fn archive_fingerprint(path: &Path) -> Result<String> {
    let meta = fs::metadata(path)
        .with_context(|| format!("failed to stat rootfs archive {}", path.display()))?;
    let mtime_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(format!("{name}:{}:{mtime_secs}", meta.len()))
}

struct FileLock {
    _file: File,
}

impl FileLock {
    fn acquire(lock_path: &Path) -> Result<Self> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock_path)
            .with_context(|| format!("failed to open lockfile {}", lock_path.display()))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed to flock {}", lock_path.display()));
        }
        Ok(Self { _file: file })
    }
}

#[cfg(not(target_os = "android"))]
fn fetch_text(url: &str) -> Result<String> {
    let curl = Command::new("curl").args(["-fsSL", url]).output();
    let out = match curl {
        Ok(o) if o.status.success() => o,
        _ => Command::new("wget")
            .args(["-qO-", url])
            .output()
            .with_context(|| format!("failed to fetch {url} with curl or wget"))?,
    };
    if !out.status.success() {
        bail!(
            "failed to fetch {url}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(not(target_os = "android"))]
fn download_to_file(url: &str, dest: &Path) -> Result<()> {
    let status = Command::new("curl")
        .args(["-fsSL", url, "-o"])
        .arg(dest)
        .status();
    let ok = match status {
        Ok(s) if s.success() => true,
        _ => Command::new("wget")
            .args(["-qO"])
            .arg(dest)
            .arg(url)
            .status()
            .map(|s| s.success())
            .unwrap_or(false),
    };
    if !ok {
        bail!("failed to download rootfs archive from {url}");
    }
    Ok(())
}

/// Manages a cached rootfs tarball and its optional unpacked read-only tree.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RootfsTar {
    tar_path: PathBuf,
    rootfs_dir: Option<PathBuf>,
    spec: Option<RootfsSpec>,
}

impl RootfsTar {
    /// Wraps an explicit local tarball path without remote download metadata.
    pub fn new(tar_path: impl AsRef<Path>) -> Self {
        Self {
            tar_path: tar_path.as_ref().to_path_buf(),
            rootfs_dir: None,
            spec: None,
        }
    }

    /// Resolves a [`RootfsSpec`] under `rootfs_dir`.
    ///
    /// If the canonical extension (e.g. `.tar.xz`) is absent but a `.tar.gz` or
    /// `.tar.xz` alternate exists locally (such as `.tar.gz` recompressed for
    /// Android toybox `tar`), prefers that existing file.
    pub fn for_spec(spec: RootfsSpec, rootfs_dir: impl AsRef<Path>) -> Self {
        let rootfs_dir = rootfs_dir.as_ref().to_path_buf();
        let primary = rootfs_dir.join(spec.filename());
        let tar_path = if primary.exists() {
            primary
        } else {
            let alt_ext = if spec.extension == "tar.xz" {
                "tar.gz"
            } else {
                "tar.xz"
            };
            let alt = rootfs_dir.join(format!("{}-{}.{alt_ext}", spec.name, spec.arch));
            if alt.exists() { alt } else { primary }
        };
        Self {
            tar_path,
            rootfs_dir: Some(rootfs_dir),
            spec: Some(spec),
        }
    }

    /// Resolves a named distro for the current target arch under [`default_rootfs_dir`].
    pub fn for_distro(name: &str) -> Result<Self> {
        let spec = RootfsSpec::from_name(name, std::env::consts::ARCH)?;
        Ok(Self::for_spec(spec, default_rootfs_dir()))
    }

    pub fn path(&self) -> &Path {
        &self.tar_path
    }

    /// Ensures the archive file exists locally, downloading and SHA-256
    /// verifying it on non-Android hosts if missing.
    pub fn ensure_downloaded(&self) -> Result<PathBuf> {
        if self.tar_path.exists() {
            return Ok(self.tar_path.clone());
        }

        #[cfg(target_os = "android")]
        {
            bail!(
                "rootfs tarball not found on device at {} (push it with scripts/android-test-runner.sh / MIRAGE_ANDROID_DISTROS)",
                self.tar_path.display()
            );
        }

        #[cfg(not(target_os = "android"))]
        {
            let Some(spec) = &self.spec else {
                bail!("rootfs tarball not found at {}", self.tar_path.display());
            };
            let (url, expected_sha) = match &spec.source {
                RootfsSource::PinnedUrl { url, sha256 } => (url.clone(), sha256.clone()),
                RootfsSource::Incus {
                    distro,
                    release,
                    variant,
                } => {
                    let incus_arch = rust_arch_to_incus_arch(&spec.arch)?;
                    let index = fetch_text(INCUS_INDEX_URL)?;
                    let rel_dir = parse_incus_index_path(
                        &index, distro, release, incus_arch, variant,
                    )
                    .ok_or_else(|| {
                        format_err!(
                            "no Incus image found for {distro}/{release}/{incus_arch}/{variant}"
                        )
                    })?;
                    let rel_dir = rel_dir.trim_end_matches('/');
                    let sums_url = format!("{INCUS_IMAGES_BASE}{rel_dir}/SHA256SUMS");
                    let sums = fetch_text(&sums_url)?;
                    let expected = parse_sha256sums_entry(&sums, "rootfs.tar.xz")
                        .ok_or_else(|| format_err!("rootfs.tar.xz not found in {sums_url}"))?;
                    let tar_url = format!("{INCUS_IMAGES_BASE}{rel_dir}/rootfs.tar.xz");
                    (tar_url, expected)
                }
                RootfsSource::LocalOnly => {
                    bail!("rootfs tarball not found at {}", self.tar_path.display());
                }
            };

            static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
            if let Some(parent) = self.tar_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let lock_path = self.tar_path.with_extension(format!(
                "{}.lock",
                self.tar_path
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("tar")
            ));
            let _lock = FileLock::acquire(&lock_path)?;
            if self.tar_path.exists() {
                return Ok(self.tar_path.clone());
            }

            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_name = format!(
                "{}.tmp.{}.{}",
                self.tar_path.file_name().unwrap().to_string_lossy(),
                std::process::id(),
                seq
            );
            let tmp_path = self.tar_path.with_file_name(tmp_name);

            let res = (|| -> Result<()> {
                download_to_file(&url, &tmp_path)?;
                if !verify_sha256(&tmp_path, &expected_sha)? {
                    bail!("SHA-256 mismatch for downloaded {url} (expected {expected_sha})");
                }
                fs::rename(&tmp_path, &self.tar_path)?;
                Ok(())
            })();

            if let Err(err) = res {
                let _ = fs::remove_file(&tmp_path);
                if self.tar_path.exists()
                    && verify_sha256(&self.tar_path, &expected_sha).unwrap_or(false)
                {
                    return Ok(self.tar_path.clone());
                }
                return Err(err);
            }
            Ok(self.tar_path.clone())
        }
    }

    /// Extracts this rootfs into `dir`, downloading it first if needed.
    pub fn install_in(&self, dir: impl AsRef<Path>) -> Result<()> {
        let path = self.ensure_downloaded()?;
        TarArchive::new(path).extract(dir)
    }

    /// Extracts this rootfs into a fresh temporary directory inside `tmp_dir`.
    pub fn install_in_tmp_dir_in(&self, tmp_dir: impl AsRef<Path>) -> Result<TempDir> {
        let prefix = self
            .spec
            .as_ref()
            .map(|s| format!("{}-{}-", s.name, std::process::id()))
            .unwrap_or_else(|| format!("rootfs-{}-", std::process::id()));
        let new_tmp_dir = tempfile::Builder::new()
            .prefix(&prefix)
            .tempdir_in(tmp_dir)?;
        self.install_in(new_tmp_dir.path())?;
        Ok(new_tmp_dir)
    }

    /// Returns a cached read-only extracted directory for this rootfs.
    ///
    /// Fast path: if `<rootfs_dir>/<spec.name>` already exists as a directory
    /// (e.g. a pre-extracted `$MIRAGE_ROOTFS_DIR/ubuntu-noble/`), returns it
    /// immediately without touching the network. Otherwise downloads the archive
    /// (if missing) and extracts it once under
    /// `<rootfs_dir>/extracted/<name>-<arch>/` guarded by a lockfile and a
    /// `.ready` fingerprint marker.
    pub fn ensure_extracted(&self) -> Result<PathBuf> {
        let rootfs_dir = self
            .rootfs_dir
            .clone()
            .or_else(|| self.tar_path.parent().map(Path::to_path_buf))
            .unwrap_or_else(default_rootfs_dir);

        if let Some(spec) = &self.spec {
            let pre_extracted = rootfs_dir.join(&spec.name);
            if pre_extracted.is_dir() {
                return Ok(pre_extracted);
            }
        }

        let archive_path = self.ensure_downloaded()?;
        let cache_key = self
            .spec
            .as_ref()
            .map(|s| format!("{}-{}", s.name, s.arch))
            .unwrap_or_else(|| {
                archive_path
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "rootfs".to_string())
            });

        let extracted_root = rootfs_dir.join("extracted");
        fs::create_dir_all(&extracted_root)?;
        let target_dir = extracted_root.join(&cache_key);
        let marker = target_dir.join(".ready");
        let lock_path = extracted_root.join(format!("{cache_key}.lock"));
        let _lock = FileLock::acquire(&lock_path)?;

        let fingerprint = archive_fingerprint(&archive_path)?;
        if marker.is_file()
            && fs::read_to_string(&marker)
                .map(|s| s.trim() == fingerprint)
                .unwrap_or(false)
        {
            return Ok(target_dir);
        }

        static EXT_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = EXT_SEQ.fetch_add(1, Ordering::Relaxed);
        let staging =
            extracted_root.join(format!("{cache_key}.staging.{}.{seq}", std::process::id()));
        if staging.exists() {
            let _ = fs::remove_dir_all(&staging);
        }
        fs::create_dir_all(&staging)?;

        let res = (|| -> Result<()> {
            TarArchive::new(&archive_path).extract(&staging)?;
            ensure_shadow_files_readable(&staging)?;
            fs::write(staging.join(".ready"), format!("{fingerprint}\n"))?;
            if target_dir.exists() {
                fs::remove_dir_all(&target_dir)?;
            }
            fs::rename(&staging, &target_dir)?;
            Ok(())
        })();

        if let Err(err) = res {
            let _ = fs::remove_dir_all(&staging);
            return Err(err);
        }
        Ok(target_dir)
    }
}

/// Ensures shadow database files extracted from upstream rootfs archives
/// (e.g., Fedora ships `0o000` `etc/shadow` and `etc/gshadow`) are
/// owner-readable so unprivileged test setup and virtual-root `login` can read
/// them without host `CAP_DAC_OVERRIDE`.
fn ensure_shadow_files_readable(root: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    for rel in ["etc/shadow", "etc/shadow-", "etc/gshadow", "etc/gshadow-"] {
        let path = root.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&path)
            && meta.is_file()
        {
            let mode = meta.permissions().mode();
            if mode & 0o400 == 0 {
                fs::set_permissions(&path, fs::Permissions::from_mode(mode | 0o400))
                    .with_context(|| format!("failed to make {} owner-readable", path.display()))?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rootfs_spec_from_name() {
        let alpine = RootfsSpec::from_name("alpine", "x86_64").unwrap();
        assert_eq!(alpine.extension, "tar.gz");
        assert!(matches!(alpine.source, RootfsSource::PinnedUrl { .. }));

        let ubuntu = RootfsSpec::from_name("ubuntu-noble", "x86_64").unwrap();
        assert_eq!(ubuntu.name, "ubuntu-noble");
        assert_eq!(ubuntu.extension, "tar.xz");
        assert!(matches!(ubuntu.source, RootfsSource::Incus { .. }));

        assert!(RootfsSpec::from_name("fedora-43", "aarch64").is_ok());
        assert!(RootfsSpec::from_name("archlinux", "x86_64").is_ok());
        assert!(RootfsSpec::from_name("voidlinux", "x86_64").is_ok());

        let custom = RootfsSpec::from_name("debian/bookworm", "x86_64").unwrap();
        assert_eq!(custom.name, "debian-bookworm");
        assert!(RootfsSpec::from_name("nope", "x86_64").is_err());
        assert!(RootfsSpec::from_name("debian/", "x86_64").is_err());
        assert!(RootfsSpec::from_name("a/b/c", "x86_64").is_err());
    }

    #[test]
    fn test_rust_arch_to_incus_arch() {
        assert_eq!(rust_arch_to_incus_arch("x86_64").unwrap(), "amd64");
        assert_eq!(rust_arch_to_incus_arch("aarch64").unwrap(), "arm64");
        assert!(rust_arch_to_incus_arch("riscv64").is_err());
    }

    #[test]
    fn test_parse_incus_index_path() {
        let index = "\
ubuntu;noble;amd64;default;20261201_07:42;/images/ubuntu/noble/amd64/default/20261201_07:42/
ubuntu;noble;amd64;default;20261215_07:42;/images/ubuntu/noble/amd64/default/20261215_07:42/
ubuntu;noble;amd64;cloud;20261220_07:42;/images/ubuntu/noble/amd64/cloud/20261220_07:42/
ubuntu;noble;arm64;default;20261222_07:42;/images/ubuntu/noble/arm64/default/20261222_07:42/
";
        assert_eq!(
            parse_incus_index_path(index, "ubuntu", "noble", "amd64", "default").as_deref(),
            Some("/images/ubuntu/noble/amd64/default/20261215_07:42/")
        );
        assert_eq!(
            parse_incus_index_path(index, "ubuntu", "noble", "arm64", "default").as_deref(),
            Some("/images/ubuntu/noble/arm64/default/20261222_07:42/")
        );
        assert!(parse_incus_index_path(index, "fedora", "43", "amd64", "default").is_none());
    }

    #[test]
    fn test_parse_sha256sums_entry() {
        let d = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sums = format!("{d}  ./rootfs.tar.xz\n{d} *meta.tar.xz\n");
        assert_eq!(
            parse_sha256sums_entry(&sums, "rootfs.tar.xz").as_deref(),
            Some(d)
        );
        assert_eq!(
            parse_sha256sums_entry(&sums, "meta.tar.xz").as_deref(),
            Some(d)
        );
        assert!(parse_sha256sums_entry(&sums, "missing.tar.xz").is_none());
    }

    #[test]
    fn test_verify_sha256_pass_and_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("sample.bin");
        fs::write(&file, b"mirage").unwrap();
        let expected = "b20459ab886e03b9a00f952b4e2adc167f9af9b53b0909860e9c58c2f1cecd60";
        assert!(verify_sha256(&file, expected).unwrap());
        assert!(!verify_sha256(&file, "0000").unwrap());
    }

    #[test]
    fn test_for_spec_prefers_existing_gz_alternate() {
        let tmp = tempfile::tempdir().unwrap();
        let gz = tmp.path().join("voidlinux-aarch64.tar.gz");
        fs::write(&gz, b"gz").unwrap();
        let tar = RootfsTar::for_spec(RootfsSpec::voidlinux("aarch64"), tmp.path());
        assert_eq!(tar.path(), gz);
    }

    #[test]
    fn test_ensure_extracted_pre_extracted_and_cache_lifecycle() {
        let tmp = tempfile::tempdir().unwrap();

        // Pre-extracted dir fast path (<rootfs_dir>/<spec.name>).
        let pre = tmp.path().join("voidlinux");
        fs::create_dir_all(&pre).unwrap();
        let tar_pre = RootfsTar::for_spec(RootfsSpec::voidlinux("x86_64"), tmp.path());
        assert_eq!(tar_pre.ensure_extracted().unwrap(), pre);

        // Fresh extraction + .ready hit + stale fingerprint re-extraction.
        let cache_dir = tmp.path().join("cache");
        let src_dir = tmp.path().join("src");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(src_dir.join("marker.txt"), b"v1").unwrap();

        let archive = cache_dir.join("custom-x86_64.tar.gz");
        let make_tar = |content: &[u8]| {
            fs::write(src_dir.join("marker.txt"), content).unwrap();
            let status = Command::new("tar")
                .args(["-czf"])
                .arg(&archive)
                .args(["-C"])
                .arg(&src_dir)
                .arg("marker.txt")
                .status()
                .unwrap();
            assert!(status.success());
        };
        make_tar(b"v1");

        let spec = RootfsSpec {
            name: "custom".to_string(),
            arch: "x86_64".to_string(),
            extension: "tar.gz",
            source: RootfsSource::LocalOnly,
        };
        let tar = RootfsTar::for_spec(spec, &cache_dir);
        let out1 = tar.ensure_extracted().unwrap();
        assert_eq!(fs::read_to_string(out1.join("marker.txt")).unwrap(), "v1");

        // Cache hit keeps existing extracted files untouched.
        fs::write(out1.join("extra"), b"keep").unwrap();
        assert_eq!(tar.ensure_extracted().unwrap(), out1);
        assert!(out1.join("extra").exists());

        // Changing archive size invalidates the fingerprint and re-extracts.
        make_tar(b"version-two");
        let out2 = tar.ensure_extracted().unwrap();
        assert_eq!(out2, out1);
        assert_eq!(
            fs::read_to_string(out2.join("marker.txt")).unwrap(),
            "version-two"
        );
        assert!(!out2.join("extra").exists());
    }

    /// Write a minimal POSIX ustar `.tar.gz` archive without spawning external tools,
    /// so tests can construct `0o000` entries even when unprivileged and without `python3`.
    fn write_ustar_tar_gz(dst: &Path, entries: &[(&str, u32, Option<&[u8]>)]) {
        use std::io::Write;

        use flate2::{Compression, write::GzEncoder};

        let file = File::create(dst).unwrap();
        let mut gz = GzEncoder::new(file, Compression::default());

        for &(name, mode, data) in entries {
            assert!(name.len() <= 100, "tar entry name too long: {name}");
            let mut header = [0u8; 512];
            header[..name.len()].copy_from_slice(name.as_bytes());
            header[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
            header[108..116].copy_from_slice(b"0000000\0");
            header[116..124].copy_from_slice(b"0000000\0");
            let size = data.map_or(0, <[u8]>::len);
            header[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
            header[136..148].copy_from_slice(b"00000000000\0");
            header[148..156].copy_from_slice(b"        ");
            header[156] = if data.is_none() { b'5' } else { b'0' };
            header[257..263].copy_from_slice(b"ustar\0");
            header[263..265].copy_from_slice(b"00");

            let cksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
            header[148..156].copy_from_slice(format!("{cksum:06o}\0 ").as_bytes());

            gz.write_all(&header).unwrap();
            if let Some(bytes) = data {
                gz.write_all(bytes).unwrap();
                let rem = bytes.len() % 512;
                if rem != 0 {
                    let pad = [0u8; 512];
                    gz.write_all(&pad[..512 - rem]).unwrap();
                }
            }
        }

        gz.write_all(&[0u8; 1024]).unwrap();
        gz.finish().unwrap();
    }

    #[test]
    fn test_ensure_extracted_makes_unreadable_shadow_files_readable() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("cache");
        fs::create_dir_all(&cache_dir).unwrap();

        let archive = cache_dir.join("shadow-x86_64.tar.gz");
        write_ustar_tar_gz(
            &archive,
            &[
                ("etc/", 0o755, None),
                ("etc/shadow", 0o000, Some(b"root:*:20000:0:99999:7:::\n")),
                ("etc/gshadow", 0o000, Some(b"root:*::\n")),
                ("etc/hosts", 0o644, Some(b"127.0.0.1 localhost\n")),
            ],
        );

        let spec = RootfsSpec {
            name: "shadow".to_string(),
            arch: "x86_64".to_string(),
            extension: "tar.gz",
            source: RootfsSource::LocalOnly,
        };
        let tar = RootfsTar::for_spec(spec, &cache_dir);
        let out = tar.ensure_extracted().unwrap();

        for rel in ["etc/shadow", "etc/gshadow"] {
            let path = out.join(rel);
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_ne!(
                mode & 0o400,
                0,
                "expected {rel} to be owner-readable, got mode {mode:#o}"
            );
            assert!(fs::read_to_string(&path).unwrap().starts_with("root:*:"));
        }
        assert_eq!(
            fs::metadata(out.join("etc/hosts"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
    }
}
