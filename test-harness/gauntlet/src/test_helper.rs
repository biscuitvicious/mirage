use std::{
    env,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Mutex,
};

use anyhow::{Context, Result, format_err};
use tempfile::{NamedTempFile, TempPath};

use crate::{Exec, Gauntlet, Mount, MountImplementation, MountMode};

// Automatically embedded binary from the build script.
const TEST_HELPER_BYTES: &[u8] = include_bytes!(env!("TEST_HELPER_BIN_PATH"));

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
    pub host_cmd_sync: Mutex<Option<TempPath>>,
    pub guest_cmd: PathBuf,
}

impl TestHelper {
    pub fn new(tmp_dir: impl AsRef<Path>) -> Self {
        Self {
            tmp_dir: tmp_dir.as_ref().to_path_buf(),
            host_cmd_sync: Mutex::new(None),
            guest_cmd: PathBuf::from(MOUNT_POINT),
        }
    }

    pub fn sh<'a>(&'a self, runner: &'a Gauntlet, inline_helper_args: impl AsRef<str>) -> Exec<'a> {
        let script = format!(
            "{} {}",
            self.guest_cmd.to_string_lossy(),
            inline_helper_args.as_ref()
        );

        Exec::sh(runner, &script).mount(self.mount())
    }

    pub fn cmd<'a>(&'a self, runner: &'a Gauntlet) -> Exec<'a> {
        Exec::cmd(runner, self.guest_cmd.to_string_lossy()).mount(self.mount())
    }

    pub fn mount(&self) -> Mount {
        Mount {
            mount_point: self.guest_cmd.clone(),
            implementation: MountImplementation::Bind {
                path: self.host_cmd_path(),
                mode: MountMode::ReadOnly,
            },
        }
    }

    pub fn try_mount(&self) -> Mount {
        Mount {
            mount_point: self.guest_cmd.clone(),
            implementation: MountImplementation::Bind {
                path: self.host_cmd_path(),
                mode: MountMode::ReadOnly,
            },
        }
    }

    pub fn host_cmd_path(&self) -> PathBuf {
        self.try_host_cmd_path()
            .with_context(|| "Failed to get host cmd path")
            .unwrap()
    }

    pub fn try_host_cmd_path(&self) -> Result<PathBuf> {
        let mut guard = self
            .host_cmd_sync
            .lock()
            .map_err(|e| format_err!("Mutex poisoned: {}", e))?;

        if let Some(host_cmd_handle) = &*guard {
            return Ok(host_cmd_handle.to_path_buf());
        }

        let host_cmd_handle = self.create()?;

        let path = host_cmd_handle.to_path_buf();
        *guard = Some(host_cmd_handle);
        Ok(path)
    }

    pub fn release(&self) {
        if let Ok(mut guard) = self.host_cmd_sync.lock() {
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
