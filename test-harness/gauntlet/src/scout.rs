use std::path::{Path, PathBuf};

use crate::{Command, Mount, MountImplementation, MountMode, Runner, args::IntoArgs};

// NOTE ON PATH SELECTION (ANDROID/TERMUX COMPATIBILITY):
// We MUST NOT use standard Linux paths like `/usr/bin/mirage`, `/bin/mirage`,
// `/etc`, etc. In Termux, the default shell (`sh` / `bash`) automatically
// intercepts these hardcoded standard paths and rewrites them to the Termux
// prefix (e.g. `/data/data/.../usr/bin/mirage`) *before* calling execve. Mirage
// intercepts this translated path, fails to find it in the VFS mounts, and
// passes it through to the host where it doesn't exist (ENOENT). By using a
// custom, non-standard root directory (`/.mirage/...`), we bypass Termux's
// translation hooks completely and keep our test tooling cleanly separated from
// the `/work` area.
const MOUNT_POINT: &str = "/.mirage/bin/scout";

#[derive(Debug, Clone)]
pub struct Scout {
    pub host_cmd_path: PathBuf,
    pub guest_cmd: PathBuf,
}

impl Scout {
    pub fn new(host_cmd_path: impl AsRef<Path>) -> Self {
        Self {
            host_cmd_path: host_cmd_path.as_ref().to_path_buf(),
            guest_cmd: PathBuf::from(MOUNT_POINT),
        }
    }

    pub fn scout(&self, gauntlet: &Runner, args: impl IntoArgs) -> Command {
        let mut cmd = Command::cmd_with_args(gauntlet, self.guest_cmd.to_string_lossy(), args);
        cmd = cmd.mount(self.mount());
        cmd
    }

    pub fn mount(&self) -> Mount {
        Mount {
            mount_point: self.guest_cmd.clone(),
            implementation: MountImplementation::Bind {
                path: self.host_cmd_path.clone(),
                mode: MountMode::ReadOnly,
            },
        }
    }

    pub fn try_mount(&self) -> Mount {
        self.mount()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scout_new() {
        let scout = Scout::new("/path/to/scout");
        assert_eq!(scout.host_cmd_path, PathBuf::from("/path/to/scout"));
        assert_eq!(scout.guest_cmd, PathBuf::from(MOUNT_POINT));
    }

    #[test]
    fn scout_mount_guest_path() {
        let scout = Scout::new("/path/to/scout");
        let mount = scout.mount();
        assert_eq!(mount.mount_point, PathBuf::from("/.mirage/bin/scout"));
        match &mount.implementation {
            MountImplementation::Bind { path, mode } => {
                assert_eq!(*path, PathBuf::from("/path/to/scout"));
                assert_eq!(*mode, MountMode::ReadOnly);
            }
            _ => panic!("Expected Bind mount"),
        }
    }
}
