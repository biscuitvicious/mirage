//! Virtualized `reboot(2)` handler.
//!
//! Safety invariant: `reboot(2)` must **never** reach the host kernel in any
//! mode (VFS or `--init`).

use std::fmt;

use anyhow::Result;
use nix::errno::Errno;
use tracing::info;

use crate::tracer::{thread::TracedThread, work_state::CurrentSyscall};

/// Linux `reboot(2)` magic values (Linux UAPI `include/uapi/linux/reboot.h`).
const LINUX_REBOOT_MAGIC1: u32 = 0xfee1_dead;
const LINUX_REBOOT_MAGIC2: u32 = 0x2812_1969;
const LINUX_REBOOT_MAGIC2A: u32 = 0x0512_1996;
const LINUX_REBOOT_MAGIC2B: u32 = 0x1604_1998;
const LINUX_REBOOT_MAGIC2C: u32 = 0x2011_2000;

/// Linux `reboot(2)` command codes.
const LINUX_REBOOT_CMD_RESTART: u32 = 0x0123_4567;
const LINUX_REBOOT_CMD_HALT: u32 = 0xcdef_0123;
const LINUX_REBOOT_CMD_CAD_ON: u32 = 0x89ab_cdef;
const LINUX_REBOOT_CMD_CAD_OFF: u32 = 0x0000_0000;
const LINUX_REBOOT_CMD_POWER_OFF: u32 = 0x4321_fedc;
const LINUX_REBOOT_CMD_RESTART2: u32 = 0xa1b2_c3d4;

/// Linux `CAP_SYS_BOOT` capability bit (22, checked by `kernel/reboot.c`).
const CAP_SYS_BOOT_BIT: u32 = 22;

/// Sentinel bubbled from [`reboot_entry`] to [`super::syscall_entry_stop`] so
/// the hypervisor tears down the calling guest's process tree cleanly.
#[derive(Debug)]
pub(super) struct RebootPending;

impl fmt::Display for RebootPending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("virtual reboot shutdown requested")
    }
}

impl std::error::Error for RebootPending {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RebootDecision {
    NoOpOk,
    Shutdown,
    Deny(Errno),
}

fn is_valid_magic2(magic2: u32) -> bool {
    matches!(
        magic2,
        LINUX_REBOOT_MAGIC2 | LINUX_REBOOT_MAGIC2A | LINUX_REBOOT_MAGIC2B | LINUX_REBOOT_MAGIC2C
    )
}

fn classify_reboot(
    init_mode: bool,
    has_cap_sys_boot: bool,
    magic1: u32,
    magic2: u32,
    cmd: u32,
) -> RebootDecision {
    if !init_mode || !has_cap_sys_boot {
        return RebootDecision::Deny(Errno::EPERM);
    }
    if magic1 != LINUX_REBOOT_MAGIC1 || !is_valid_magic2(magic2) {
        return RebootDecision::Deny(Errno::EINVAL);
    }
    match cmd {
        LINUX_REBOOT_CMD_CAD_ON | LINUX_REBOOT_CMD_CAD_OFF => RebootDecision::NoOpOk,
        LINUX_REBOOT_CMD_POWER_OFF
        | LINUX_REBOOT_CMD_HALT
        | LINUX_REBOOT_CMD_RESTART
        | LINUX_REBOOT_CMD_RESTART2 => RebootDecision::Shutdown,
        _ => RebootDecision::Deny(Errno::EINVAL),
    }
}

/// Entry handler for `reboot(magic1, magic2, cmd, arg)`.
pub fn reboot_entry(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let init_mode = thread.env.pid_map.is_some();
    let has_cap_sys_boot =
        (thread.env.identity.lock().caps.effective & (1u64 << CAP_SYS_BOOT_BIT)) != 0;
    let magic1 = syscall.args[0] as u32;
    let magic2 = syscall.args[1] as u32;
    let cmd = syscall.args[2] as u32;

    match classify_reboot(init_mode, has_cap_sys_boot, magic1, magic2, cmd) {
        RebootDecision::Deny(errno) => super::suppress(thread, syscall, Err(errno)),
        RebootDecision::NoOpOk => super::suppress(thread, syscall, Ok(0)),
        RebootDecision::Shutdown => {
            // Suppress FIRST so the host `reboot(2)` syscall number is
            // rewritten to `-1` and can never execute in the host kernel.
            super::suppress(thread, syscall, Ok(0))?;
            info!(pid = %thread.pid, cmd = format_args!("{cmd:#x}"), "Virtual reboot shutdown requested");
            Err(RebootPending.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_reboot_all_arms() {
        assert_eq!(
            classify_reboot(
                false,
                true,
                LINUX_REBOOT_MAGIC1,
                LINUX_REBOOT_MAGIC2,
                LINUX_REBOOT_CMD_POWER_OFF
            ),
            RebootDecision::Deny(Errno::EPERM)
        );
        assert_eq!(
            classify_reboot(
                true,
                false,
                LINUX_REBOOT_MAGIC1,
                LINUX_REBOOT_MAGIC2,
                LINUX_REBOOT_CMD_CAD_OFF
            ),
            RebootDecision::Deny(Errno::EPERM)
        );
        assert_eq!(
            classify_reboot(
                true,
                true,
                0xdead_beef,
                LINUX_REBOOT_MAGIC2,
                LINUX_REBOOT_CMD_CAD_OFF
            ),
            RebootDecision::Deny(Errno::EINVAL)
        );
        assert_eq!(
            classify_reboot(
                true,
                true,
                LINUX_REBOOT_MAGIC1,
                0x1111_2222,
                LINUX_REBOOT_CMD_CAD_OFF
            ),
            RebootDecision::Deny(Errno::EINVAL)
        );
        for magic2 in [
            LINUX_REBOOT_MAGIC2,
            LINUX_REBOOT_MAGIC2A,
            LINUX_REBOOT_MAGIC2B,
            LINUX_REBOOT_MAGIC2C,
        ] {
            assert_eq!(
                classify_reboot(
                    true,
                    true,
                    LINUX_REBOOT_MAGIC1,
                    magic2,
                    LINUX_REBOOT_CMD_CAD_ON
                ),
                RebootDecision::NoOpOk
            );
            assert_eq!(
                classify_reboot(
                    true,
                    true,
                    LINUX_REBOOT_MAGIC1,
                    magic2,
                    LINUX_REBOOT_CMD_CAD_OFF
                ),
                RebootDecision::NoOpOk
            );
        }
        for cmd in [
            LINUX_REBOOT_CMD_POWER_OFF,
            LINUX_REBOOT_CMD_HALT,
            LINUX_REBOOT_CMD_RESTART,
            LINUX_REBOOT_CMD_RESTART2,
        ] {
            assert_eq!(
                classify_reboot(true, true, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2, cmd),
                RebootDecision::Shutdown
            );
        }
        assert_eq!(
            classify_reboot(
                true,
                true,
                LINUX_REBOOT_MAGIC1,
                LINUX_REBOOT_MAGIC2,
                0x1234_5678
            ),
            RebootDecision::Deny(Errno::EINVAL)
        );
    }
}
