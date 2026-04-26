use std::{
    env,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Mutex,
};

use anyhow::{Context, Result, format_err};
use tempfile::{NamedTempFile, TempPath};

use crate::args::IntoArgs;
use crate::{Command, Frozen, Gauntlet, Mount, MountImplementation, MountMode};

// Automatically embedded binary from the build script.
const SCOUT_BYTES: &[u8] = include_bytes!(env!("SCOUT_BIN_PATH"));

// NOTE ON PATH SELECTION (ANDROID/TERMUX COMPATIBILITY):
// We MUST NOT use standard Linux paths like `/usr/bin/mirage`, `/bin/mirage`, `/etc`, etc.
// In Termux, the default shell (`sh` / `bash`) automatically intercepts these hardcoded
// standard paths and rewrites them to the Termux prefix (e.g. `/data/data/.../usr/bin/mirage`)
// *before* calling execve. Mirage intercepts this translated path, fails to find it in the
// VFS mounts, and passes it through to the host where it doesn't exist (ENOENT).
// By using a custom, non-standard root directory (`/.mirage/...`), we bypass Termux's
// translation hooks completely and keep our test tooling cleanly separated from the `/work` area.
const MOUNT_POINT: &str = "/.mirage/bin/scout";

#[derive(Debug)]
pub struct Scout {
    pub tmp_dir: PathBuf,
    pub host_cmd_sync: Mutex<Option<TempPath>>,
    pub guest_cmd: PathBuf,
}

impl Scout {
    pub fn new(tmp_dir: impl AsRef<Path>) -> Self {
        Self {
            tmp_dir: tmp_dir.as_ref().to_path_buf(),
            host_cmd_sync: Mutex::new(None),
            guest_cmd: PathBuf::from(MOUNT_POINT),
        }
    }

    pub fn scout(&self, gauntlet: &Gauntlet<'_, Frozen>, args: impl IntoArgs) -> Command {
        let mut cmd = Command::cmd_with_args(gauntlet, self.guest_cmd.to_string_lossy(), args);
        cmd = cmd.mount(self.mount());
        cmd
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
        let mut named_temp_file = NamedTempFile::with_prefix_in("scout-", &self.tmp_dir)?;

        let file = named_temp_file.as_file_mut();

        file.write_all(SCOUT_BYTES)?;

        let mut permissions = file.metadata()?.permissions();
        permissions.set_mode(0o755);
        file.set_permissions(permissions)?;

        file.sync_all()?;

        Ok(named_temp_file.into_temp_path())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scout_new() {
        let scout = Scout::new("/tmp");
        assert_eq!(scout.tmp_dir, PathBuf::from("/tmp"));
        assert_eq!(scout.guest_cmd, PathBuf::from(MOUNT_POINT));
    }

    #[test]
    fn scout_mount_guest_path() {
        let scout = Scout::new(std::env::temp_dir());
        let mount = scout.mount();
        assert_eq!(mount.mount_point, PathBuf::from("/.mirage/bin/scout"));
        match &mount.implementation {
            MountImplementation::Bind { mode, .. } => {
                assert_eq!(*mode, MountMode::ReadOnly);
            }
            _ => panic!("Expected Bind mount"),
        }
    }

    #[test]
    fn scout_host_cmd_path_creates_file() {
        let scout = Scout::new(std::env::temp_dir());
        let path = scout.host_cmd_path();
        assert!(path.exists());
        assert!(path.to_string_lossy().contains("scout-"));
    }

    #[test]
    fn scout_host_cmd_path_cached() {
        let scout = Scout::new(std::env::temp_dir());
        let path1 = scout.host_cmd_path();
        let path2 = scout.host_cmd_path();
        assert_eq!(path1, path2);
    }

    #[test]
    fn scout_release_clears_cache_and_recreates() {
        let scout = Scout::new(std::env::temp_dir());
        let path1 = scout.host_cmd_path();
        scout.release();
        let path2 = scout.host_cmd_path();
        assert_ne!(path1, path2);
        assert!(path2.exists());
    }
}
