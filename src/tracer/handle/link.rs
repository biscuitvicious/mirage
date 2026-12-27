use std::{fs, os::unix::ffi::OsStrExt};

use anyhow::Result;
use nix::errno::Errno;
use tracing::{debug, info, warn};

use unicat::ffi::{CStringResultExt, TryToCRope};
use util::{
    err::{IntoNixErrno, IntoNixResult},
    mem::{c_word_padding, word_align},
};

use crate::registry::generated::Sysnr::*;

use crate::tracee::registers::EntryStop;

use crate::tracer::{
    thread::TracedThread,
    vfs::{Intent, Links},
    work_state::CurrentSyscall,
};

pub fn handle_link(thread: &mut TracedThread, syscall: &mut CurrentSyscall) -> Result<()> {
    let regs = thread.tracee.registers.load::<EntryStop>()?;

    let is_at_variant = syscall.nr == linkat;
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

    let Some(src_path) = super::try_guest_entry(thread, syscall, |mem| mem.read_path(src_ptr))?
    else {
        return Ok(());
    };
    let Some(link_path) = super::try_guest_entry(thread, syscall, |mem| mem.read_path(link_ptr))?
    else {
        return Ok(());
    };
    {
        let link_guest = match super::path::resolve_guest_path(thread, &link_path, link_dirfd) {
            Ok(p) => p,
            Err(errno) => {
                warn!(
                    ?link_path,
                    ?link_dirfd,
                    ?errno,
                    "Failed to resolve link path for link"
                );
                syscall.suppress(Err(errno), &regs)?;
                return Ok(());
            }
        };

        // `linkat(olddirfd, "", newdirfd, newpath, AT_EMPTY_PATH)`: preserve
        // `olddirfd`, `""`, and `AT_EMPTY_PATH` so `O_TMPFILE`, `memfd`, and
        // unlinked FDs work directly without rewriting `olddirfd` to `AT_FDCWD`.
        if is_at_variant
            && src_path.as_os_str().is_empty()
            && (flags & libc::AT_EMPTY_PATH as u32) != 0
        {
            let src_fd = regs.syscall.args[0];
            if thread.env.files.lock().synthetic_fds.contains(&src_fd) {
                debug!(
                    src_fd,
                    "linkat AT_EMPTY_PATH on synthetic fd — suppressing with EBUSY"
                );
                syscall.suppress(Err(Errno::EBUSY), &regs)?;
                return Ok(());
            }

            let cwd = thread.env.cwd();
            match thread.vfs.lock().is_read_only(&link_guest, &cwd) {
                Ok(true) => {
                    debug!(?link_guest, "Link target on read-only mount (EROFS)");
                    syscall.suppress(Err(Errno::EROFS), &regs)?;
                    return Ok(());
                }
                Err(e) => {
                    syscall.suppress(Err(e.into_nix()), &regs)?;
                    return Ok(());
                }
                Ok(false) => {}
            }

            let link_resolved =
                match thread
                    .vfs
                    .lock()
                    .resolve(&link_guest, Intent::Create, Links::Stop, &cwd)
                {
                    Ok(r) => r,
                    Err(e) => {
                        syscall.suppress(Err(e.into_nix()), &regs)?;
                        return Ok(());
                    }
                };
            if let Err(e) = thread.vfs.lock().commit(&link_resolved.mutations) {
                syscall.suppress(Err(e.into_nix()), &regs)?;
                return Ok(());
            }
            syscall.tracked.post_mutations = link_resolved.post_mutations.clone();

            let link_crope = link_resolved.host_path.try_to_crope().nix()?;
            let alloc = super::scratch::allocate_scratch_memory(thread, syscall, link_crope.len())?;
            thread.tracee.memory.write_rope(&alloc, link_crope)?;

            regs.with(|r| {
                r.syscall.args[2] = libc::AT_FDCWD as u64;
                r.syscall.args[3] = *alloc;
            })?;
            info!(
                src_fd,
                link_guest = ?link_guest,
                link_host = ?link_resolved.host_path,
                "linkat(AT_EMPTY_PATH): preserved olddirfd and rewrote target"
            );
            return Ok(());
        }

        let src_guest = match super::path::resolve_guest_path(thread, &src_path, src_dirfd) {
            Ok(p) => p,
            Err(errno) => {
                warn!(
                    ?src_path,
                    ?src_dirfd,
                    ?errno,
                    "Failed to resolve source path for link"
                );
                syscall.suppress(Err(errno), &regs)?;
                return Ok(());
            }
        };

        let cwd = thread.env.cwd();

        let mut src_links = if (flags & libc::AT_SYMLINK_FOLLOW as u32) != 0 {
            Links::Follow
        } else {
            Links::Stop
        };

        // Proc fd links (/proc/self/fd/N) must NOT be followed during resolution if we
        // want linkat to work across filesystem boundaries (e.g. O_TMPFILE
        // reification). The kernel will follow them for us when it receives the
        // host /proc path.
        if src_guest.starts_with("/proc/")
            && src_guest
                .as_os_str()
                .as_bytes()
                .windows(4)
                .any(|w| w == b"/fd/")
        {
            debug!(
                ?src_guest,
                "Source is a proc fd link, leaving symlink as-is for kernel magic"
            );
            src_links = Links::Stop;
        }

        let src_resolved =
            match thread
                .vfs
                .lock()
                .resolve(&src_guest, Intent::Read, src_links, &cwd)
            {
                Ok(r) => r,
                Err(e) => {
                    syscall.suppress(Err(e.into_nix()), &regs)?;
                    return Ok(());
                }
            };

        let link_resolved =
            match thread
                .vfs
                .lock()
                .resolve(&link_guest, Intent::Create, Links::Stop, &cwd)
            {
                Ok(r) => r,
                Err(e) => {
                    syscall.suppress(Err(e.into_nix()), &regs)?;
                    return Ok(());
                }
            };
        if let Err(e) = thread.vfs.lock().commit(&link_resolved.mutations) {
            syscall.suppress(Err(e.into_nix()), &regs)?;
            return Ok(());
        }
        syscall.tracked.post_mutations = link_resolved.post_mutations.clone();

        match thread.vfs.lock().is_read_only(&link_guest, &cwd) {
            Ok(true) => {
                debug!(?link_guest, "Link target on read-only mount (EROFS)");
                syscall.suppress(Err(Errno::EROFS), &regs)?;
                return Ok(());
            }
            Err(e) => {
                syscall.suppress(Err(e.into_nix()), &regs)?;
                return Ok(());
            }
            Ok(false) => {}
        }

        // On Android, SELinux blocks linkat(2). For proc fd /proc/self/fd/N
        // links we emulate by copying the fd contents to the target.
        // Match exactly /proc/<pid>/fd/<n>
        let is_proc_fd_src = {
            let bytes = src_guest.as_os_str().as_bytes();
            bytes.starts_with(b"/proc/")
                && bytes.windows(4).any(|w| w == b"/fd/")
                && bytes
                    .split(|&b| b == b'/')
                    .filter(|c| !c.is_empty())
                    .count()
                    == 4
        };
        if is_proc_fd_src && cfg!(target_os = "android") {
            debug!(
                ?src_guest, link_host = %link_resolved.host_path.display(),
                "Reifying proc fd link on Android via copy"
            );
            // Try direct copy first (works on Linux, may fail on Android with EACCES)
            let result = fs::copy(&src_resolved.host_path, &link_resolved.host_path);
            let result = match result {
                Ok(_) => Ok(0u64),
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    // Fallback: read the symlink target and copy from there
                    let real_src =
                        fs::read_link(&src_resolved.host_path).map_err(|_| Errno::EACCES)?;
                    fs::copy(&real_src, &link_resolved.host_path).map(|_| 0u64)
                }
                Err(e) => Err(e),
            }
            .into_nix();
            syscall.suppress(result, &regs)?;
            return Ok(());
        }

        let src_crope = src_resolved.host_path.try_to_crope().nix()?;
        let link_crope = link_resolved.host_path.try_to_crope().nix()?;

        let src_aligned = word_align(src_crope.len());
        let combined_size = src_aligned + word_align(link_crope.len());
        let alloc = super::scratch::allocate_scratch_memory(thread, syscall, combined_size)?;

        let src_body = src_crope
            .as_body()
            .as_slice()
            .expect("PathBuf CRope body is a single slice");
        let link_body = link_crope
            .as_body()
            .as_slice()
            .expect("PathBuf CRope body is a single slice");
        let src_pad = c_word_padding(src_body.len());
        let link_pad = c_word_padding(link_body.len());
        let parts: [&[u8]; 4] = [src_body, src_pad, link_body, link_pad];
        debug_assert_eq!(
            src_body.len() + src_pad.len() + link_body.len() + link_pad.len(),
            combined_size
        );
        thread.tracee.memory.write_rope(&alloc, &parts)?;
        let link_addr = *alloc + src_aligned as u64;

        regs.with(|r| {
            r.syscall.args[src_idx] = *alloc;
            r.syscall.args[link_idx] = link_addr;
            if is_at_variant {
                r.syscall.args[0] = libc::AT_FDCWD as u64; // olddirfd
                r.syscall.args[2] = libc::AT_FDCWD as u64; // newdirfd
            }
        })?;

        info!(
            syscall = %syscall.nr,
            src_guest = ?src_guest,
            link_guest = ?link_guest,
            src_host = ?src_resolved.host_path,
            link_host = ?link_resolved.host_path,
            "Link paths rewritten"
        );
    }

    Ok(())
}
