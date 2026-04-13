use crate::tracee::native::NativeRegistersBackup;

#[derive(Clone, Default, Debug)]
pub struct InjectMmap {
    pub status: InjectMmapStatus,
}

#[derive(Default, Clone, Debug)]
pub enum InjectMmapStatus {
    #[default]
    Idle,
    /// Signals that a scratch area is required and should be scheduled for injection
    /// at the next syscall entry stop.
    Require,
    WaitForExit {
        requested_size: usize,
        register_backup: NativeRegistersBackup,
    },
    WaitForResult {
        requested_size: usize,
        register_backup: NativeRegistersBackup,
    },
}
