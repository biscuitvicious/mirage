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
            let (is_synth, src_fd_path) = {
                let files = thread.env.files.lock();
                (
                    files.synthetic_fds.contains(&src_fd),
                    files.fd_paths.get(&src_fd).cloned(),
                )
            };
            if is_synth {
                debug!(
                    src_fd,
                    "linkat AT_EMPTY_PATH on synthetic fd — suppressing with EBUSY"
                );
                syscall.suppress(Err(Errno::EBUSY), &regs)?;
                return Ok(());
            }

            let cwd = thread.env.cwd();
            if let Some(ref src_p) = src_fd_path {
                let link_norm = crate::tracer::vfs::normalize_path(cwd.join(&link_guest));
                let same_mount = {
                    let vfs = thread.vfs.lock();
                    match (vfs.find_mount(src_p), vfs.find_mount(&link_norm)) {
                        (Some(a), Some(b)) => std::ptr::eq(
                            a as *const dyn crate::tracer::vfs::Filesystem as *const (),
                            b as *const dyn crate::tracer::vfs::Filesystem as *const (),
                        ),
                        (None, None) => true,
                        _ => false,
                    }
                };
                if !same_mount {
                    syscall.suppress(Err(Errno::EXDEV), &regs)?;
                    return Ok(());
                }
            }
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

            let link_host = match link_resolved.try_host_path_or(libc::EROFS) {
                Ok(hp) => hp,
                Err(e) => {
                    syscall.suppress(Err(e.into_nix()), &regs)?;
                    return Ok(());
                }
            };
            let link_crope = link_host.try_to_crope().nix()?;
            let alloc = super::scratch::allocate_scratch_memory(thread, syscall, link_crope.len())?;
            thread.tracee.memory.write_rope(&alloc, link_crope)?;

            regs.with(|r| {
                r.syscall.args[2] = libc::AT_FDCWD as u64;
                r.syscall.args[3] = *alloc;
            })?;
            info!(
                src_fd,
                link_guest = ?link_guest,
                link_host = ?link_host,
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

        let mut src_resolved =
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

        // Check destination read-only status BEFORE any mutations.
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

        // Enforce cross-mount `EXDEV` for non-magic-link hard links.
        if !is_proc_fd_src {
            let same_mount = {
                let vfs = thread.vfs.lock();
                match (
                    vfs.find_mount(&src_resolved.guest_path),
                    vfs.find_mount(&link_resolved.guest_path),
                ) {
                    (Some(a), Some(b)) => std::ptr::eq(
                        a as *const dyn crate::tracer::vfs::Filesystem as *const (),
                        b as *const dyn crate::tracer::vfs::Filesystem as *const (),
                    ),
                    (None, None) => true,
                    _ => false,
                }
            };
            if !same_mount {
                debug!(
                    src = ?src_resolved.guest_path,
                    dst = ?link_resolved.guest_path,
                    "Cross-mount hard link rejected (EXDEV)"
                );
                syscall.suppress(Err(Errno::EXDEV), &regs)?;
                return Ok(());
            }
        }

        // If `src` is an overlay lower-layer file, copy it up into upper BEFORE
        // executing kernel `link`/`linkat` so the new hard link never shares a
        // lower-layer inode (preventing lower-layer corruption and spurious
        // cross-device `EXDEV`). Avoid copying up when `dst` already exists
        // (`EEXIST`) or `src` is a directory (`EPERM`).
        if !is_proc_fd_src {
            enum PreLinkCheck {
                Proceed,
                CopyUpSrc,
                Fail(Errno),
            }
            let pre = {
                let vfs = thread.vfs.lock();
                let target_exists = vfs
                    .resolve(&link_resolved.guest_path, Intent::Read, Links::Stop, &cwd)
                    .is_ok_and(|existing| {
                        existing.is_virtual()
                            || existing
                                .host_path()
                                .is_some_and(|hp| fs::symlink_metadata(hp).is_ok())
                    });
                if target_exists {
                    PreLinkCheck::Fail(Errno::EEXIST)
                } else if src_resolved
                    .host_path()
                    .is_none_or(|hp| fs::symlink_metadata(hp).is_ok_and(|m| m.is_dir()))
                {
                    PreLinkCheck::Fail(Errno::EPERM)
                } else {
                    let src_host = src_resolved.host_path().unwrap();
                    let needs_copyup = vfs.find_mount(&src_resolved.guest_path).is_some_and(|m| {
                        m.as_any().is::<crate::tracer::vfs::OverlayFilesystem>()
                            && m.writable_host_for(std::path::Path::new(""))
                                .is_some_and(|uh| !src_host.starts_with(&uh))
                    });
                    if needs_copyup {
                        PreLinkCheck::CopyUpSrc
                    } else {
                        PreLinkCheck::Proceed
                    }
                }
            };
            match pre {
                PreLinkCheck::Fail(errno) => {
                    syscall.suppress(Err(errno), &regs)?;
                    return Ok(());
                }
                PreLinkCheck::CopyUpSrc => {
                    let copyup_res = {
                        let vfs = thread.vfs.lock();
                        let res = vfs.resolve(
                            &src_resolved.guest_path,
                            Intent::CopyUp,
                            Links::Stop,
                            &cwd,
                        );
                        match res {
                            Ok(r) => match vfs.commit(&r.mutations) {
                                Ok(()) => Ok(r),
                                Err(e) => Err(e),
                            },
                            Err(e) => Err(e),
                        }
                    };
                    match copyup_res {
                        Ok(r) => src_resolved = r,
                        Err(e) => {
                            syscall.suppress(Err(e.into_nix()), &regs)?;
                            return Ok(());
                        }
                    }
                }
                PreLinkCheck::Proceed => {}
            }
        }

        if let Err(e) = thread.vfs.lock().commit(&link_resolved.mutations) {
            syscall.suppress(Err(e.into_nix()), &regs)?;
            return Ok(());
        }
        syscall.tracked.post_mutations = link_resolved.post_mutations.clone();

        let src_host = match src_resolved.try_host_path_or(libc::EPERM) {
            Ok(hp) => hp,
            Err(e) => {
                syscall.suppress(Err(e.into_nix()), &regs)?;
                return Ok(());
            }
        };
        let link_host = match link_resolved.try_host_path_or(libc::EROFS) {
            Ok(hp) => hp,
            Err(e) => {
                syscall.suppress(Err(e.into_nix()), &regs)?;
                return Ok(());
            }
        };

        // On Android, SELinux blocks linkat(2). For proc fd /proc/self/fd/N
        // links we emulate by copying the fd contents to the target.
        if is_proc_fd_src && cfg!(target_os = "android") {
            debug!(
                ?src_guest, link_host = %link_host.display(),
                "Reifying proc fd link on Android via copy"
            );
            // Try direct copy first (works on Linux, may fail on Android with EACCES)
            let result = fs::copy(src_host, link_host);
            let result = match result {
                Ok(_) => Ok(0u64),
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    // Fallback: read the symlink target and copy from there
                    let real_src = fs::read_link(src_host).map_err(|_| Errno::EACCES)?;
                    fs::copy(&real_src, link_host).map(|_| 0u64)
                }
                Err(e) => Err(e),
            }
            .into_nix();
            syscall.suppress(result, &regs)?;
            return Ok(());
        }

        let src_crope = src_host.try_to_crope().nix()?;
        let link_crope = link_host.try_to_crope().nix()?;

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
            src_host = ?src_host,
            link_host = ?link_host,
            "Link paths rewritten"
        );
    }

    Ok(())
}
