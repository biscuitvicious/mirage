use nix::errno::Errno;

pub mod arch;
pub mod memory;
pub mod native;
pub mod registers;
pub mod syscall_info;
pub mod thread;

pub type SyscallResult = nix::Result<u64>;

fn into_syscall_result(val: u64) -> SyscallResult {
    match val as i64 {
        err @ -4095..=-1 => Err(Errno::from_raw(-err as i32)),
        res => Ok(res as u64),
    }
}

fn into_raw_native(result: SyscallResult) -> u64 {
    result.unwrap_or_else(|e| -(e as i32) as u64)
}
