#[cfg(not(test))]
pub use nix::sys::uio::{process_vm_readv, process_vm_writev};

#[cfg(test)]
use std::io::{IoSlice, IoSliceMut};

#[cfg(test)]
use nix::{sys::uio::RemoteIoVec, unistd::Pid};

#[cfg(test)]
pub fn process_vm_readv(
    pid: Pid,
    local_iov: &mut [IoSliceMut<'_>],
    remote_iov: &[RemoteIoVec],
) -> nix::Result<usize> {
    assert_eq!(
        pid,
        nix::unistd::getpid(),
        "Unit tests MUST only read from their own memory"
    );

    let mut total_read = 0;
    let mut remote_idx = 0;
    let mut remote_offset = 0;

    for local in local_iov {
        let mut local_offset = 0;
        while local_offset < local.len() && remote_idx < remote_iov.len() {
            let r_iov = &remote_iov[remote_idx];
            let r_remaining = r_iov.len - remote_offset;
            let l_remaining = local.len() - local_offset;

            let to_copy = std::cmp::min(l_remaining, r_remaining);

            let src_ptr = (r_iov.base + remote_offset) as *const u8;
            let dst_ptr = unsafe { local.as_mut_ptr().add(local_offset) };

            unsafe {
                std::ptr::copy(src_ptr, dst_ptr, to_copy);
            }

            local_offset += to_copy;
            remote_offset += to_copy;
            total_read += to_copy;

            if remote_offset == r_iov.len {
                remote_idx += 1;
                remote_offset = 0;
            }
        }
    }

    Ok(total_read)
}

#[cfg(test)]
pub fn process_vm_writev(
    pid: Pid,
    local_iov: &[IoSlice<'_>],
    remote_iov: &[RemoteIoVec],
) -> nix::Result<usize> {
    assert_eq!(
        pid,
        nix::unistd::getpid(),
        "Unit tests MUST only write to their own memory"
    );

    let mut total_written = 0;
    let mut remote_idx = 0;
    let mut remote_offset = 0;

    for local in local_iov {
        let mut local_offset = 0;
        while local_offset < local.len() && remote_idx < remote_iov.len() {
            let r_iov = &remote_iov[remote_idx];
            let r_remaining = r_iov.len - remote_offset;
            let l_remaining = local.len() - local_offset;

            let to_copy = std::cmp::min(l_remaining, r_remaining);

            unsafe {
                std::ptr::copy_nonoverlapping(
                    local.as_ptr().add(local_offset),
                    (r_iov.base + remote_offset) as *mut u8,
                    to_copy,
                );
            }

            local_offset += to_copy;
            remote_offset += to_copy;
            total_written += to_copy;

            if remote_offset == r_iov.len {
                remote_idx += 1;
                remote_offset = 0;
            }
        }
    }

    Ok(total_written)
}
