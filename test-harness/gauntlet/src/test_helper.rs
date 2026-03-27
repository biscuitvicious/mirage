use anyhow::{Result, format_err};
use std::{
    env,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Mutex,
};
use tempfile::{NamedTempFile, TempPath};

use crate::{Mount, MountImplementation, MountMode};

#[cfg(target_arch = "aarch64")]
const TEST_HELPER_BYTES: &'static [u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../test-helper/target/aarch64-unknown-linux-musl/release/test-helper"
));

#[cfg(target_arch = "x86_64")]
const TEST_HELPER_BYTES: &'static [u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../test-helper/target/x86_64-unknown-linux-musl/release/test-helper"
));

// NOTE ON PATH SELECTION (ANDROID/TERMUX COMPATIBILITY):
// We MUST NOT use standard Linux paths like `/usr/bin/mirage`, `/bin/mirage`, `/etc`, etc.
// In Termux, the default shell (`sh` / `bash`) automatically intercepts these hardcoded
// standard paths and rewrites them to the Termux prefix (e.g. `/data/data/.../usr/bin/mirage`)
// *before* calling execve. Mirage intercepts this translated path, fails to find it in the
// VFS mounts, and passes it through to the host where it doesn't exist (ENOENT).
// By using a custom, non-standard root directory (`/.mirage/...`), we bypass Termux's
// translation hooks completely and keep our test tooling cleanly separated from the `/work` area.
const MOUNT_POINT: &str = "/.mirage/bin/test-helper";

#[derive(Debug)]
pub struct TestHelper {
    pub tmp_dir: PathBuf,
    pub cmd_path_sync: Mutex<Option<TempPath>>,
}

impl TestHelper {
    pub fn new(tmp_dir: impl AsRef<Path>) -> Self {
        Self {
            tmp_dir: tmp_dir.as_ref().to_path_buf(),
            cmd_path_sync: Mutex::new(None),
        }
    }

    pub fn mount(&self) -> Result<Mount> {
        Ok(Mount {
            mount_point: MOUNT_POINT.into(),
            implementation: MountImplementation::Bind {
                path: self.cmd_path()?,
                mode: MountMode::ReadOnly,
            },
        })
    }

    pub fn cmd_path(&self) -> Result<PathBuf> {
        let mut guard = self
            .cmd_path_sync
            .lock()
            .map_err(|e| format_err!("Mutex poisoned: {}", e))?;

        if let Some(cmd_path) = &*guard {
            return Ok(cmd_path.to_path_buf());
        }

        let cmd_temp_path = self.create()?;

        let path = cmd_temp_path.to_path_buf();
        *guard = Some(cmd_temp_path);
        Ok(path)
    }

    pub fn release(&self) {
        if let Ok(mut guard) = self.cmd_path_sync.lock() {
            guard.take();
        }
    }

    fn create(&self) -> Result<TempPath> {
        let mut named_temp_file = NamedTempFile::with_prefix_in("test-helper-", &self.tmp_dir)?;

        let file = named_temp_file.as_file_mut();

        file.write_all(TEST_HELPER_BYTES)?;

        let mut permissions = file.metadata()?.permissions();
        permissions.set_mode(0o755);
        file.set_permissions(permissions)?;

        file.sync_all()?;

        Ok(named_temp_file.into_temp_path())
    }
}
