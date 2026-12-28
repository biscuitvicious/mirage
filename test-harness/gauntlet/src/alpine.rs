use anyhow::{Result, format_err};
use std::{
    path::{Path, PathBuf},
    sync::Mutex,
};
use tempfile::TempDir;

use crate::util::TarArchive;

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
