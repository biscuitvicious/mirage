use anyhow::{Context, Result, bail};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    process::Command,
    sync::{Mutex, OnceLock},
};
use tempfile::TempDir;

#[cfg(target_arch = "aarch64")]
pub const ALPINE_TAR_PATH: &'static str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/assets/readonly-alpine-minirootfs-3.23.2-aarch64.tar.gz"
);

#[cfg(target_arch = "x86_64")]
pub const ALPINE_TAR_PATH: &'static str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/assets/readonly-alpine-minirootfs-3.23.2-x86_64.tar.gz"
);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlpineTar {
    path: PathBuf,
}

impl AlpineTar {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_owned(),
        }
    }

    pub fn install_in_tmp_dir_of(&self, tmp_dir: impl AsRef<Path>) -> Result<Alpine> {
        let tmp_dir = tmp_dir.as_ref();

        let new_tmp_dir = tempfile::Builder::new()
            .prefix("alpine-")
            .tempdir_in(tmp_dir)
            .with_context(|| format!("Failed to create temp dir in '{}'", tmp_dir.display()))?;

        self.install_in(new_tmp_dir.path())?;

        Ok(Alpine::new(new_tmp_dir))
    }

    pub fn install_in(&self, target_dir: impl AsRef<Path>) -> Result<()> {
        let target_dir = target_dir.as_ref();

        let output = Command::new("tar")
            .arg("-xzf")
            .arg(&self.path)
            .arg("-C")
            .arg(target_dir)
            .output()
            .with_context(|| {
                format!(
                    "Failed to execute tar for: {} -> {}",
                    self.path.display(),
                    target_dir.display()
                )
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "Failed to execute tar for: {} -> {}:\n{}",
                self.path.display(),
                target_dir.display(),
                stderr
            );
        }

        Ok(())
    }
}

#[derive(Debug)]
pub struct AlpineCache {
    tmp_dir: String,
    // Box<OnceLock<Alpine>> ensures that Alpine stays at a stable memory address
    // even if the HashMap reallocates. This allows us to return long-lived references
    // without using Box::leak.
    index: Mutex<HashMap<AlpineTar, Box<OnceLock<Alpine>>>>,
}

impl AlpineCache {
    pub fn new(tmp_dir: impl Into<String>) -> Self {
        Self {
            tmp_dir: tmp_dir.into(),
            index: Mutex::new(HashMap::new()),
        }
    }

    pub fn get(&self, alpine_tar: &AlpineTar) -> &Alpine {
        let mut index = self
            .index
            .lock()
            .expect("Should always be able to acquire lock on index");

        let cell = index
            .entry(alpine_tar.clone())
            .or_insert_with(|| Box::new(OnceLock::new()));

        // We take a raw pointer to the OnceLock inside the Box.
        // Because it's boxed, its address is stable.
        let cell_ptr: *const OnceLock<Alpine> = &**cell;

        // We can drop the lock now! Other threads can access the map while we
        // potentially do the slow Alpine installation in the OnceLock below.
        drop(index);

        // Safety:
        // 1. Entries are never removed from the `index` HashMap.
        // 2. The `Box` ensures the `OnceLock` remains at a stable memory address.
        // 3. The reference is valid for the lifetime of the cache itself.
        let cell = unsafe { &*cell_ptr };

        cell.get_or_init(|| {
            alpine_tar
                .install_in_tmp_dir_of(&self.tmp_dir)
                .expect("Failed to initialize Alpine rootfs")
        })
    }

    /// Manually drops all cached Alpine environments, triggering disk cleanup.
    pub fn clear(&self) {
        let mut index = self.index.lock().expect("Lock poisoned");
        index.clear();
    }
}

#[derive(Debug)]
pub struct Alpine {
    tmp_dir: TempDir,
}

impl Alpine {
    pub fn new(tmp_dir: TempDir) -> Self {
        Self { tmp_dir }
    }

    pub fn path(&self) -> &Path {
        &self.tmp_dir.path()
    }
}
