use anyhow::Result;
use nix::errno::Errno;
use syscalls::Sysno::*;
use tracing::{debug, info, warn};
use util::ffi::{CStringResultExt, TryToCString};
use util::mem::word_align;

use crate::tracee::registers::EntryStop;
use crate::tracer::{
    thread::TracedThread,
    vfs::{FsOp, Symlinks, map_to_nix_errno},
    work_state::LastEntryStop,
};

pub fn handle_link(thread: &mut TracedThread, syscall: &mut LastEntryStop) -> Result<()> {
    let regs = thread.tracee.registers.load::<EntryStop>()?;

    let is_at_variant = syscall.no == linkat;
    let src_idx = if is_at_variant { 1 } else { 0 };
    let link_idx = if is_at_variant { 3 } else { 1 };

    let src_ptr = regs.syscall.args[src_idx];
    let link_ptr = regs.syscall.args[link_idx];

    let (src_dirfd, link_dirfd, flags) = if is_at_variant {
        (
            Some(regs.syscall.args[0] as i32),
            Some(regs.syscall.args[2] as i32),
            regs.syscall.args[4] as u32,
        )
    } else {
        (None, None, 0)
    };

    if let (Ok(src_path), Ok(link_path)) = (
        thread.tracee.memory.read_string(src_ptr),
        thread.tracee.memory.read_string(link_ptr),
    ) {
        if is_at_variant && src_path.is_empty() && (flags & libc::AT_EMPTY_PATH as u32) != 0 {
            let src_fd = regs.syscall.args[0];
            let env = thread.env.borrow();
            if env.synthetic_fds.contains(&src_fd) {
                debug!(
                    src_fd,
                    "linkat AT_EMPTY_PATH on synthetic fd — suppressing with EBUSY"
                );
                drop(env);
                syscall.suppress(Err(Errno::EBUSY), &regs)?;
                return Ok(());
            }
            if let Some(path) = env.fd_paths.get(&src_fd)
                && thread.vfs.is_path_mount_point(path)
            {
                debug!(
                    src_fd,
                    ?path,
                    "linkat AT_EMPTY_PATH on mount point fd — suppressing with EBUSY"
                );
                drop(env);
                syscall.suppress(Err(Errno::EBUSY), &regs)?;
                return Ok(());
            }
            drop(env);

            let link_guest = match super::path::resolve_guest_path(thread, &link_path, link_dirfd) {
                Ok(p) => p,
                Err(e) => {
                    warn!(?link_path, ?link_dirfd, error = %e, "Failed to resolve link path for link (AT_EMPTY_PATH)");
                    syscall.suppress(Err(Errno::EBADF), &regs)?;
                    return Ok(());
                }
            };

            let cwd = thread.env.borrow().cwd.clone();
            let link_resolved =
                match thread
                    .vfs
                    .resolve(&link_guest, FsOp::Write, Symlinks::Leave, &cwd)
                {
                    Ok(r) => r,
                    Err(e) => {
                        syscall.suppress(Err(map_to_nix_errno(&e)), &regs)?;
                        return Ok(());
                    }
                };

            if thread.vfs.is_mount_stack_read_only(&link_guest) {
                debug!(?link_guest, "Link target on read-only mount (EROFS)");
                syscall.suppress(Err(Errno::EROFS), &regs)?;
                return Ok(());
            }

            let link_cstr = link_resolved.host_path.try_to_c_string().nix()?;
            let alloc = super::scratch::allocate_scratch_memory(
                thread,
                syscall,
                link_cstr.count_bytes() + 1,
            )?;
            thread.tracee.memory.write_cstring(&alloc, &link_cstr)?;
            regs.with(|r| r.syscall.args[link_idx] = *alloc)?;

            info!(link_guest = ?link_guest, link_host = ?link_resolved.host_path, "linkat AT_EMPTY_PATH — link path rewritten");
            return Ok(());
        }

        let src_guest = match super::path::resolve_guest_path(thread, &src_path, src_dirfd) {
            Ok(p) => p,
            Err(e) => {
                warn!(?src_path, ?src_dirfd, error = %e, "Failed to resolve source path for link");
                syscall.suppress(Err(Errno::EBADF), &regs)?;
                return Ok(());
            }
        };
        let link_guest = match super::path::resolve_guest_path(thread, &link_path, link_dirfd) {
            Ok(p) => p,
            Err(e) => {
                warn!(?link_path, ?link_dirfd, error = %e, "Failed to resolve link path for link");
                syscall.suppress(Err(Errno::EBADF), &regs)?;
                return Ok(());
            }
        };

        let cwd = thread.env.borrow().cwd.clone();

        let src_links = if (flags & libc::AT_SYMLINK_FOLLOW as u32) != 0 {
            Symlinks::Follow
        } else {
            Symlinks::Leave
        };

        let src_resolved = match thread.vfs.resolve(&src_guest, FsOp::Read, src_links, &cwd) {
            Ok(r) => r,
            Err(e) => {
                syscall.suppress(Err(map_to_nix_errno(&e)), &regs)?;
                return Ok(());
            }
        };
        let link_resolved =
            match thread
                .vfs
                .resolve(&link_guest, FsOp::Write, Symlinks::Leave, &cwd)
            {
                Ok(r) => r,
                Err(e) => {
                    syscall.suppress(Err(map_to_nix_errno(&e)), &regs)?;
                    return Ok(());
                }
            };

        if thread.vfs.is_mount_stack_read_only(&link_guest) {
            debug!(?link_guest, "Link target on read-only mount (EROFS)");
            syscall.suppress(Err(Errno::EROFS), &regs)?;
            return Ok(());
        }

        let src_cstr = src_resolved.host_path.try_to_c_string().nix()?;
        let link_cstr = link_resolved.host_path.try_to_c_string().nix()?;

        let src_aligned = word_align(src_cstr.count_bytes() + 1);
        let combined_size = src_aligned + word_align(link_cstr.count_bytes() + 1);
        let alloc = super::scratch::allocate_scratch_memory(thread, syscall, combined_size)?;

        thread.tracee.memory.write_cstring(&alloc, &src_cstr)?;
        let link_addr = *alloc + src_aligned as u64;
        thread.tracee.memory.write_cstring(link_addr, &link_cstr)?;

        regs.with(|r| {
            r.syscall.args[src_idx] = *alloc;
            r.syscall.args[link_idx] = link_addr;
        })?;

        info!(
            syscall = %syscall.no,
            src_guest = ?src_guest,
            link_guest = ?link_guest,
            src_host = ?src_resolved.host_path,
            link_host = ?link_resolved.host_path,
            "Link paths rewritten"
        );
    }
    Ok(())
}
