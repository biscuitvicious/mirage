use std::{
    ffi::{CString, OsStr},
    fs::{self, File, Permissions, create_dir, read_dir},
    io::{self, Write},
    os::{
        self,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
};

use tracing::debug;

use super::{
    Intent, Links, PostSyscallMutation, ResolutionResult, VFS, VfsMutation, WH_WH_OPQ,
    decode_overlay_name, encode_overlay_name, filesystem::Filesystem, read_whiteout_target,
    wh_name, wh_target_payload,
};

pub const RENAME_NOREPLACE: u32 = 1;
pub const RENAME_EXCHANGE: u32 = 2;
pub const RENAME_WHITEOUT: u32 = 4;

fn path_to_cstring(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

/// Copies extended attributes (`llistxattr` / `lgetxattr` / `lsetxattr`) from
/// `from` to `to`, ignoring `EOPNOTSUPP` / `ENODATA` / `EPERM` on filesystems
/// without xattr support.
pub(super) fn copy_xattrs(from: &Path, to: &Path) {
    let (Ok(from_c), Ok(to_c)) = (path_to_cstring(from), path_to_cstring(to)) else {
        return;
    };
    let list_len = unsafe { libc::llistxattr(from_c.as_ptr(), std::ptr::null_mut(), 0) };
    if list_len <= 0 {
        return;
    }
    let mut list_buf = vec![0u8; list_len as usize];
    let got = unsafe {
        libc::llistxattr(
            from_c.as_ptr(),
            list_buf.as_mut_ptr().cast(),
            list_buf.len(),
        )
    };
    if got <= 0 {
        return;
    }
    for name_bytes in list_buf[..got as usize]
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
    {
        let Ok(attr_c) = CString::new(name_bytes) else {
            continue;
        };
        let val_len =
            unsafe { libc::lgetxattr(from_c.as_ptr(), attr_c.as_ptr(), std::ptr::null_mut(), 0) };
        if val_len < 0 {
            continue;
        }
        let mut val_buf = vec![0u8; val_len as usize];
        let vgot = unsafe {
            libc::lgetxattr(
                from_c.as_ptr(),
                attr_c.as_ptr(),
                val_buf.as_mut_ptr().cast(),
                val_buf.len(),
            )
        };
        if vgot >= 0 {
            unsafe {
                libc::lsetxattr(
                    to_c.as_ptr(),
                    attr_c.as_ptr(),
                    val_buf.as_ptr().cast(),
                    vgot as usize,
                    0,
                );
            }
        }
    }
}

/// Sets `atime` and `mtime` on `target` (without following symlinks) to match
/// `meta`.
pub(super) fn copy_timestamps_nofollow(meta: &fs::Metadata, target: &Path) {
    let Ok(target_c) = path_to_cstring(target) else {
        return;
    };
    let times = [
        libc::timespec {
            tv_sec: meta.atime() as _,
            tv_nsec: meta.atime_nsec() as _,
        },
        libc::timespec {
            tv_sec: meta.mtime() as _,
            tv_nsec: meta.mtime_nsec() as _,
        },
    ];
    unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            target_c.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        );
    }
}

/// Copies a single non-directory entry (regular file, symlink, FIFO, socket,
/// or device node) from `from` to `to`, preserving mode, timestamps, and xattrs.
pub(super) fn copy_entry_preserving_metadata(from: &Path, to: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(from)?;
    let mode = meta.mode();
    let file_type_mode = mode & libc::S_IFMT;

    if file_type_mode == libc::S_IFLNK {
        let target = fs::read_link(from)?;
        os::unix::fs::symlink(target, to)?;
        copy_timestamps_nofollow(&meta, to);
        copy_xattrs(from, to);
        return Ok(());
    }

    if file_type_mode == libc::S_IFIFO {
        let to_c = path_to_cstring(to)?;
        if unsafe { libc::mkfifo(to_c.as_ptr(), ((mode & 0o7777) | 0o600) as libc::mode_t) } != 0 {
            return Err(io::Error::last_os_error());
        }
        copy_xattrs(from, to);
        copy_timestamps_nofollow(&meta, to);
        let _ = fs::set_permissions(to, Permissions::from_mode(mode & 0o7777));
        return Ok(());
    }

    if file_type_mode == libc::S_IFSOCK
        || file_type_mode == libc::S_IFCHR
        || file_type_mode == libc::S_IFBLK
    {
        let to_c = path_to_cstring(to)?;
        if unsafe {
            libc::mknod(
                to_c.as_ptr(),
                (file_type_mode | (mode & 0o7777) | 0o600) as libc::mode_t,
                meta.rdev() as libc::dev_t,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        copy_xattrs(from, to);
        copy_timestamps_nofollow(&meta, to);
        let _ = fs::set_permissions(to, Permissions::from_mode(mode & 0o7777));
        return Ok(());
    }

    // Regular file: create `to` writable (never copying restrictive `0444`
    // permissions via `fs::copy` before xattrs/timestamps are set!), stream
    // bytes (skipping open on 0-byte `0000` files), preserve xattrs &
    // timestamps, and tighten permissions last.
    if meta.len() == 0 && (mode & 0o444) == 0 {
        File::create(to)?;
    } else {
        let mut src = File::open(from)?;
        let mut dst = File::create(to)?;
        io::copy(&mut src, &mut dst)?;
    }
    copy_xattrs(from, to);
    copy_timestamps_nofollow(&meta, to);
    fs::set_permissions(to, Permissions::from_mode(mode & 0o7777))?;
    Ok(())
}

/// Temporarily adds owner `rwx` (`0o700`) to `dir` when a copied-up lower
/// directory has restrictive permissions (e.g. `0555`), executes `f`, and
/// restores the original mode so host-unprivileged copy-up of writable files
/// inside a `0555` directory succeeds without leaving the directory mode altered.
fn with_writable_dir<T>(dir: &Path, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let orig_mode = fs::symlink_metadata(dir).ok().map(|m| m.mode() & 0o7777);
    let need_relax = orig_mode.is_some_and(|m| (m & 0o700) != 0o700);
    if need_relax && let Some(m) = orig_mode {
        let _ = fs::set_permissions(dir, Permissions::from_mode(m | 0o700));
    }
    let res = f();
    if need_relax && let Some(m) = orig_mode {
        let _ = fs::set_permissions(dir, Permissions::from_mode(m));
    }
    res
}

fn strip_trailing_slashes(p: &Path) -> PathBuf {
    let bytes = p.as_os_str().as_bytes();
    if bytes.len() <= 1 || !bytes.ends_with(b"/") {
        return p.to_path_buf();
    }
    let trimmed = bytes
        .iter()
        .rposition(|&b| b != b'/')
        .map(|i| &bytes[..=i])
        .unwrap_or(b"/");
    PathBuf::from(OsStr::from_bytes(trimmed))
}

fn next_staging_path(parent: &Path) -> PathBuf {
    parent.join(format!(
        ".mirage_s.{:016x}",
        super::resolve::next_staging_id()
    ))
}

fn remove_existing_host_entry(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

impl VFS {
    /// Aliases `(upper_dev, upper_ino)` to the same guest inode number as
    /// `(lower_dev, lower_ino)` so a file's `st_ino` remains stable across
    /// CoW copy-up.
    pub(super) fn alias_copied_up_inode(
        &self,
        lower_dev: u64,
        lower_ino: u64,
        upper_dev: u64,
        upper_ino: u64,
    ) {
        let guest_ino = self.get_guest_inode(lower_dev, lower_ino);
        self.inode_map
            .borrow_mut()
            .put((upper_dev, upper_ino), guest_ino);
    }

    /// Commits a list of planned mutations to the host filesystem.
    /// Mutations are applied in order. Always invalidates the resolution cache
    /// whenever `mutations` is non-empty, even on partial failure after an
    /// earlier mutation modified host state.
    pub fn commit(&self, mutations: &[VfsMutation]) -> io::Result<()> {
        struct ClearGuard<'a>(&'a VFS, bool);
        impl Drop for ClearGuard<'_> {
            fn drop(&mut self) {
                if self.1 {
                    self.0.clear_cache();
                }
            }
        }
        let _guard = ClearGuard(self, !mutations.is_empty());

        for mutation in mutations {
            match mutation {
                VfsMutation::CreateDir {
                    path,
                    is_opaque,
                    source_dir,
                } => {
                    if path.exists() {
                        if *is_opaque && !path.join(super::WH_WH_OPQ).exists() {
                            with_writable_dir(path, || {
                                File::create(path.join(super::WH_WH_OPQ))?;
                                Ok(())
                            })?;
                        }
                        continue;
                    }

                    let parent = path.parent().unwrap();
                    let name = path.file_name().unwrap();
                    let src_meta = source_dir
                        .as_deref()
                        .and_then(|src| fs::symlink_metadata(src).ok());

                    with_writable_dir(parent, || {
                        Self::atomic_create_in_upper(parent, name, |staging_path| {
                            create_dir(staging_path)?;
                            if *is_opaque {
                                File::create(staging_path.join(super::WH_WH_OPQ))?;
                            }
                            if let (Some(src), Some(meta)) = (source_dir.as_deref(), &src_meta) {
                                copy_xattrs(src, staging_path);
                                copy_timestamps_nofollow(meta, staging_path);
                                let _ = fs::set_permissions(
                                    staging_path,
                                    Permissions::from_mode(meta.mode() & 0o7777),
                                );
                            }
                            Ok(())
                        })
                    })?;

                    if let (Some(meta), Ok(dst_meta)) = (&src_meta, fs::symlink_metadata(path)) {
                        self.alias_copied_up_inode(
                            meta.dev(),
                            meta.ino(),
                            dst_meta.dev(),
                            dst_meta.ino(),
                        );
                    }
                }
                VfsMutation::CopyUp {
                    from,
                    to,
                    upper_root,
                    ..
                } => {
                    if to.symlink_metadata().is_ok() {
                        continue;
                    }

                    let from_meta = fs::symlink_metadata(from)?;
                    let index_key = if from_meta.nlink() > 1 && !from_meta.is_dir() {
                        upper_root
                            .as_ref()
                            .map(|ur| (ur.clone(), from_meta.dev(), from_meta.ino()))
                    } else {
                        None
                    };
                    let existing_indexed = index_key.as_ref().and_then(|k| {
                        self.lower_copyup_index
                            .borrow()
                            .get(k)
                            .filter(|p| p.symlink_metadata().is_ok())
                            .cloned()
                    });

                    let parent = to.parent().unwrap();
                    let name = to.file_name().unwrap();
                    with_writable_dir(parent, || {
                        Self::atomic_create_in_upper(parent, name, |staging_path| {
                            if let Some(ref peer_upper) = existing_indexed
                                && fs::hard_link(peer_upper, staging_path).is_ok()
                            {
                                return Ok(());
                            }
                            copy_entry_preserving_metadata(from, staging_path)
                        })
                    })?;

                    if let Ok(to_meta) = fs::symlink_metadata(to) {
                        self.alias_copied_up_inode(
                            from_meta.dev(),
                            from_meta.ino(),
                            to_meta.dev(),
                            to_meta.ino(),
                        );
                    }
                    if let Some(key) = index_key {
                        self.lower_copyup_index
                            .borrow_mut()
                            .entry(key)
                            .or_insert_with(|| to.clone());
                    }
                }
                VfsMutation::CreateWhiteout { path, target_name } => {
                    if path.symlink_metadata().is_ok() {
                        continue;
                    }

                    let parent = path.parent().unwrap();
                    let name = path.file_name().unwrap();
                    with_writable_dir(parent, || {
                        Self::atomic_create_in_upper(parent, name, |staging_path| {
                            let mut f = File::create(staging_path)?;
                            if let Some(name) = target_name {
                                f.write_all(name.as_bytes())?;
                            }
                            Ok(())
                        })
                    })?;
                }
                VfsMutation::RemoveWhiteout { path } => {
                    if path.symlink_metadata().is_ok() {
                        let parent = path.parent().unwrap_or(path);
                        let _ = with_writable_dir(parent, || fs::remove_file(path));
                    }
                }
            }
        }
        Ok(())
    }

    /// Applies overlay metadata mutations after the host syscall succeeded.
    /// Always invalidates the resolution cache whenever `post_mutations` is
    /// non-empty, even on partial failure.
    pub fn commit_post(&self, post_mutations: &[PostSyscallMutation]) -> io::Result<()> {
        struct ClearGuard<'a>(&'a VFS, bool);
        impl Drop for ClearGuard<'_> {
            fn drop(&mut self) {
                if self.1 {
                    self.0.clear_cache();
                }
            }
        }
        let _guard = ClearGuard(self, !post_mutations.is_empty());

        for mutation in post_mutations {
            match mutation {
                PostSyscallMutation::MarkOpaque { dir } => {
                    if dir.is_dir() && !dir.join(super::WH_WH_OPQ).exists() {
                        with_writable_dir(dir, || {
                            Self::atomic_create_in_upper(
                                dir,
                                std::ffi::OsStr::new(super::WH_WH_OPQ),
                                |staging_path| {
                                    File::create(staging_path)?;
                                    Ok(())
                                },
                            )
                        })?;
                    }
                }
                PostSyscallMutation::RemoveWhiteout { path } => {
                    let parent = path.parent().unwrap_or(path);
                    match with_writable_dir(parent, || fs::remove_file(path)) {
                        Ok(()) => {}
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e),
                    }
                }
                PostSyscallMutation::CreateWhiteout { path, target_name } => {
                    if path.symlink_metadata().is_ok() {
                        continue;
                    }
                    let parent = path.parent().unwrap();
                    if !parent.exists() {
                        fs::create_dir_all(parent)?;
                    }
                    with_writable_dir(parent, || {
                        Self::atomic_create_in_upper(parent, path.file_name().unwrap(), |staging| {
                            let mut f = File::create(staging)?;
                            if let Some(name) = target_name {
                                f.write_all(name.as_bytes())?;
                            }
                            Ok(())
                        })
                    })?;
                }
            }
        }
        Ok(())
    }

    pub fn rename(&self, cwd: &Path, source_guest: &Path, target_guest: &Path) -> io::Result<()> {
        self.rename_with_flags(cwd, source_guest, target_guest, 0)
            .map(|_| ())
    }

    /// Performs a kernel-faithful `rename` / `renameat` / `renameat2` across
    /// the VFS mount stack, validating flags, source existence, self-rename,
    /// read-only status, mount boundaries (`EXDEV`), file-vs-dir compatibility,
    /// target directory emptiness (`ENOTEMPTY`), and ancestor cycles (`EINVAL`)
    /// strictly **before** mutating target or source.
    ///
    /// Returns `(canonical_source_guest, canonical_target_guest)` on success so
    /// callers can keep tracked `cwd` and `fd_paths` coherent.
    pub fn rename_with_flags(
        &self,
        cwd: &Path,
        source_guest: &Path,
        target_guest: &Path,
        flags: u32,
    ) -> io::Result<(PathBuf, PathBuf)> {
        self.view(super::VfsCaller::current()).rename_with_flags(
            cwd,
            source_guest,
            target_guest,
            flags,
        )
    }

    pub fn rmdir_virtual(&self, cwd: &Path, guest_path: &Path) -> io::Result<()> {
        self.view(super::VfsCaller::current())
            .rmdir_virtual(cwd, guest_path)
    }
}

impl super::VfsView<&VFS> {
    pub(super) fn rename_with_flags_inner(
        &self,
        cwd: &Path,
        source_guest: &Path,
        target_guest: &Path,
        flags: u32,
    ) -> io::Result<(PathBuf, PathBuf)> {
        let span = tracing::debug_span!(
            "rename",
            cwd = %cwd.display(),
            source = %source_guest.display(),
            target = %target_guest.display(),
            flags
        );
        let _enter = span.enter();

        // 1. Validate renameat2 flags.
        const KNOWN_FLAGS: u32 = RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT;
        if (flags & !KNOWN_FLAGS) != 0 {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let is_noreplace = (flags & RENAME_NOREPLACE) != 0;
        let is_exchange = (flags & RENAME_EXCHANGE) != 0;
        let is_whiteout = (flags & RENAME_WHITEOUT) != 0;
        if is_whiteout || (is_noreplace && is_exchange) {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }

        if source_guest.as_os_str().is_empty() || target_guest.as_os_str().is_empty() {
            return Err(io::Error::from_raw_os_error(libc::ENOENT));
        }

        let src_trailing = super::resolve::has_trailing_slash(source_guest);
        let dst_trailing = super::resolve::has_trailing_slash(target_guest);
        let src_lookup = strip_trailing_slashes(source_guest);
        let dst_lookup = strip_trailing_slashes(target_guest);

        // 2. Resolve source read-only (Links::Stop) and validate existence & type.
        let source_res = self.resolve(&src_lookup, Intent::Read, Links::Stop, cwd)?;
        let source_canonical = source_res.guest_path.clone();

        if source_res.is_virtual()
            || self.vfs.is_protected_mount_point(&source_canonical)
            || self.vfs.is_ancestor_of_mount(&source_canonical)
        {
            return Err(io::Error::from_raw_os_error(libc::EBUSY));
        }

        let source_host_read = source_res.try_host_path_or(libc::EBUSY)?;
        let source_meta = fs::symlink_metadata(source_host_read)?;
        if src_trailing && !source_meta.is_dir() {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        if dst_trailing && !is_exchange && !source_meta.is_dir() {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }

        // 3. Resolve target parent & canonical path without mutating disk.
        let target_canonical = self.resolve_canonical_parent_child(&dst_lookup, cwd)?;
        if self.vfs.is_protected_mount_point(&target_canonical)
            || self.vfs.is_ancestor_of_mount(&target_canonical)
        {
            return Err(io::Error::from_raw_os_error(libc::EBUSY));
        }

        // Check whether target logically exists right now (read-only).
        let target_existing: Option<(ResolutionResult, fs::Metadata)> =
            match self.resolve(&target_canonical, Intent::Read, Links::Stop, cwd) {
                Ok(r) => match r.host_path() {
                    Some(hp) => fs::symlink_metadata(hp).ok().map(|m| (r, m)),
                    None => return Err(io::Error::from_raw_os_error(libc::EBUSY)),
                },
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            };
        if dst_trailing
            && let Some((_, ref tmeta)) = target_existing
            && !tmeta.is_dir()
        {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }

        // 4. Enforce read-only mounts (`EROFS`) and mount boundaries (`EXDEV`) before performing
        //    any disk mutation.
        let source_entry = self.vfs.find_mount(&source_canonical);
        let target_entry = self.vfs.find_mount(&target_canonical);

        if source_entry.is_some_and(|m| !m.has_writable_layer())
            || target_entry.is_some_and(|m| !m.has_writable_layer())
            || self.is_read_only(&source_canonical, cwd)?
            || self.is_read_only(&target_canonical, cwd)?
        {
            return Err(io::Error::new(
                io::ErrorKind::ReadOnlyFilesystem,
                "Read-only filesystem",
            ));
        }

        let same_mount = match (source_entry, target_entry) {
            (Some(a), Some(b)) => std::ptr::eq(
                a as *const dyn Filesystem as *const (),
                b as *const dyn Filesystem as *const (),
            ),
            (None, None) => true,
            _ => false,
        };
        if !same_mount {
            return Err(io::Error::from_raw_os_error(libc::EXDEV));
        }

        // 5. Self-rename or hard links to the same inode (POSIX/Linux no-op).
        if source_canonical == target_canonical {
            if is_noreplace {
                return Err(io::Error::from_raw_os_error(libc::EEXIST));
            }
            return Ok((source_canonical, target_canonical));
        }
        if !is_noreplace
            && !is_exchange
            && let Some((_, ref target_meta)) = target_existing
            && !source_meta.is_dir()
            && source_meta.dev() == target_meta.dev()
            && source_meta.ino() == target_meta.ino()
        {
            return Ok((source_canonical.clone(), source_canonical));
        }

        // 6. Validate flag preconditions, ancestor cycles, type compatibility, and target directory
        //    emptiness BEFORE any disk mutation.
        if is_noreplace && target_existing.is_some() {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }

        if is_exchange {
            let Some((_, ref target_meta)) = target_existing else {
                return Err(io::Error::from_raw_os_error(libc::ENOENT));
            };
            if (source_meta.is_dir() && target_canonical.starts_with(&source_canonical))
                || (target_meta.is_dir() && source_canonical.starts_with(&target_canonical))
            {
                return Err(io::Error::from_raw_os_error(libc::EINVAL));
            }
        } else {
            if source_meta.is_dir() && target_canonical.starts_with(&source_canonical) {
                return Err(io::Error::from_raw_os_error(libc::EINVAL));
            }
            if let Some((_, ref target_meta)) = target_existing {
                if source_meta.is_dir() && !target_meta.is_dir() {
                    return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                }
                if !source_meta.is_dir() && target_meta.is_dir() {
                    return Err(io::Error::from_raw_os_error(libc::EISDIR));
                }
                if source_meta.is_dir() && target_meta.is_dir() {
                    let entries = self.readdir(&target_canonical, cwd)?;
                    if entries.len() > 2 {
                        return Err(io::Error::from_raw_os_error(libc::ENOTEMPTY));
                    }
                }
            }
        }

        let is_overlay = source_entry.is_some_and(|m| m.has_merged_layers());
        let upper_root = source_entry.and_then(|e| e.writable_host_for(Path::new("")));

        // 7. Execute exchange or standard rename.
        if is_exchange {
            let (target_read_res, target_meta) = target_existing.unwrap();
            self.execute_rename_exchange(
                cwd,
                &source_canonical,
                &source_res,
                &source_meta,
                &target_canonical,
                &target_read_res,
                &target_meta,
                is_overlay,
                upper_root.as_deref(),
            )?;
            self.clear_cache();
            return Ok((source_canonical, target_canonical));
        }

        // Standard rename (`flags == 0` or `RENAME_NOREPLACE`).
        let target_res = self.resolve(&target_canonical, Intent::Create, Links::Stop, cwd)?;
        self.vfs.commit(&target_res.mutations)?;

        let source_host = source_res.try_host_path_or(libc::EBUSY)?;
        let target_host = target_res.try_host_path_or(libc::EROFS)?;
        let target_parent = target_host.parent().unwrap_or(target_host);
        let target_parent_meta = fs::symlink_metadata(target_parent)?;
        let cross_device = source_meta.dev() != target_parent_meta.dev();

        let source_in_upper = upper_root
            .as_deref()
            .is_some_and(|uh| source_host.starts_with(uh));
        let needs_dir_materialize = source_meta.is_dir()
            && is_overlay
            && (!source_in_upper || !source_host.join(WH_WH_OPQ).exists());

        if needs_dir_materialize || cross_device || !source_in_upper {
            // Stage the full entry/merged directory into `target_parent` first
            // so a mid-copy failure never destroys `target_host`.
            let staging = next_staging_path(target_parent);
            let stage_res = if source_meta.is_dir() {
                self.materialize_merged_dir(&source_canonical, &staging, cwd, is_overlay)
            } else {
                copy_entry_preserving_metadata(source_host, &staging)
            };
            if let Err(e) = stage_res {
                let _ = remove_existing_host_entry(&staging);
                return Err(e);
            }

            if let Err(e) = remove_existing_host_entry(target_host) {
                let _ = remove_existing_host_entry(&staging);
                return Err(e);
            }
            if let Err(e) = fs::rename(&staging, target_host) {
                let _ = remove_existing_host_entry(&staging);
                return Err(e);
            }

            if source_in_upper {
                remove_existing_host_entry(source_host)?;
            }
        } else {
            // Same-device upper-only entry (or already-opaque upper directory).
            if source_meta.is_dir() {
                // If target had a whiteout-only upper dir, remove it so
                // `fs::rename` succeeds cleanly; also mark source opaque if
                // target shadows a lower directory so old lower files don't leak.
                if let Ok(tmeta) = fs::symlink_metadata(target_host)
                    && tmeta.is_dir()
                {
                    fs::remove_dir_all(target_host)?;
                }
                if is_overlay && !source_host.join(WH_WH_OPQ).exists() {
                    File::create(source_host.join(WH_WH_OPQ))?;
                }
            }
            fs::rename(source_host, target_host)?;
        }

        // Remove any upper whiteout at the destination now that rename succeeded.
        self.vfs.commit_post(&target_res.post_mutations)?;

        // Create a whiteout at the old name if it shadowed a lower layer.
        if let Some(entry) = source_entry {
            let prefix = entry.mount_point();
            if let Ok(source_suffix) = source_canonical.strip_prefix(prefix)
                && let Some(wh) = entry.whiteout_host_for_rename(source_suffix, source_host)
            {
                let parent = wh.parent().unwrap();
                if !parent.exists() {
                    fs::create_dir_all(parent)?;
                }
                let payload = source_canonical.file_name().and_then(wh_target_payload);
                VFS::atomic_create_in_upper(parent, wh.file_name().unwrap(), |staging| {
                    let mut f = File::create(staging)?;
                    if let Some(ref name) = payload {
                        f.write_all(name.as_bytes())?;
                    }
                    Ok(())
                })?;
            }
        }

        self.clear_cache();
        Ok((source_canonical, target_canonical))
    }

    /// Resolves the canonical guest path of `raw_target` by resolving its
    /// parent directory (following symlinks) and verifying the parent exists
    /// and is a directory, without creating or mutating anything.
    fn resolve_canonical_parent_child(&self, raw_target: &Path, cwd: &Path) -> io::Result<PathBuf> {
        let abs = if raw_target.is_absolute() {
            raw_target.to_path_buf()
        } else {
            super::normalize_path(cwd).join(raw_target)
        };
        let Some(leaf) = abs.file_name() else {
            return Ok(PathBuf::from("/"));
        };
        let parent = abs.parent().unwrap_or(Path::new("/"));
        let parent_res = self.resolve(parent, Intent::Read, Links::Follow, cwd)?;
        if let Some(hp) = parent_res.host_path() {
            let pmeta = fs::symlink_metadata(hp)?;
            if !pmeta.is_dir() {
                return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
            }
        }
        Ok(parent_res.guest_path.join(leaf))
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_rename_exchange(
        &self,
        cwd: &Path,
        src_canon: &Path,
        src_read: &ResolutionResult,
        src_meta: &fs::Metadata,
        dst_canon: &Path,
        dst_read: &ResolutionResult,
        dst_meta: &fs::Metadata,
        is_overlay: bool,
        upper_root: Option<&Path>,
    ) -> io::Result<()> {
        let src_read_host = src_read.try_host_path_or(libc::EBUSY)?;
        let dst_read_host = dst_read.try_host_path_or(libc::EBUSY)?;
        let src_in_upper = upper_root.is_some_and(|uh| src_read_host.starts_with(uh));
        let dst_in_upper = upper_root.is_some_and(|uh| dst_read_host.starts_with(uh));

        let src_needs_mat = is_overlay
            && (!src_in_upper || (src_meta.is_dir() && !src_read_host.join(WH_WH_OPQ).exists()));
        let dst_needs_mat = is_overlay
            && (!dst_in_upper || (dst_meta.is_dir() && !dst_read_host.join(WH_WH_OPQ).exists()));

        // Fast path: non-overlay (or both entries live directly in upper without
        // needing lower-dir merge) on same device -> native kernel RENAME_EXCHANGE.
        if !src_needs_mat && !dst_needs_mat && src_meta.dev() == dst_meta.dev() {
            let src_c = path_to_cstring(src_read_host)?;
            let dst_c = path_to_cstring(dst_read_host)?;
            let sys_renameat2 = crate::registry::generated::Sysnr::renameat2.id() as libc::c_long;
            let rc = unsafe {
                libc::syscall(
                    sys_renameat2,
                    libc::AT_FDCWD,
                    src_c.as_ptr(),
                    libc::AT_FDCWD,
                    dst_c.as_ptr(),
                    RENAME_EXCHANGE,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            return Ok(());
        }

        // Overlay path: prepare both destination upper parent dirs (without
        // materializing `src_upper` or `dst_upper` themselves, which would
        // shadow lower metadata before staging), stage both entries completely,
        // then swap them into upper.
        let src_upper_res = self.resolve(src_canon, Intent::Create, Links::Stop, cwd)?;
        let dst_upper_res = self.resolve(dst_canon, Intent::Create, Links::Stop, cwd)?;

        let src_upper = src_upper_res.try_host_path_or(libc::EROFS)?;
        let dst_upper = dst_upper_res.try_host_path_or(libc::EROFS)?;
        let filter_parent_only = |muts: &[VfsMutation]| -> Vec<VfsMutation> {
            muts.iter()
                .filter(|m| {
                    !matches!(
                        m,
                        VfsMutation::CreateDir { path, .. }
                            if path == src_upper || path == dst_upper
                    )
                })
                .cloned()
                .collect()
        };
        self.vfs
            .commit(&filter_parent_only(&src_upper_res.mutations))?;
        self.vfs
            .commit(&filter_parent_only(&dst_upper_res.mutations))?;

        let src_parent = src_upper.parent().unwrap_or(src_upper);
        let dst_parent = dst_upper.parent().unwrap_or(dst_upper);

        let stage_for_dst = next_staging_path(dst_parent);
        let stage_for_src = next_staging_path(src_parent);

        let stage_a = if src_meta.is_dir() {
            self.materialize_merged_dir(src_canon, &stage_for_dst, cwd, is_overlay)
        } else {
            copy_entry_preserving_metadata(src_read_host, &stage_for_dst)
        };
        if let Err(e) = stage_a {
            let _ = remove_existing_host_entry(&stage_for_dst);
            return Err(e);
        }

        let stage_b = if dst_meta.is_dir() {
            self.materialize_merged_dir(dst_canon, &stage_for_src, cwd, is_overlay)
        } else {
            copy_entry_preserving_metadata(dst_read_host, &stage_for_src)
        };
        if let Err(e) = stage_b {
            let _ = remove_existing_host_entry(&stage_for_dst);
            let _ = remove_existing_host_entry(&stage_for_src);
            return Err(e);
        }

        remove_existing_host_entry(src_upper)?;
        remove_existing_host_entry(dst_upper)?;

        fs::rename(&stage_for_dst, dst_upper)?;
        fs::rename(&stage_for_src, src_upper)?;
        self.vfs.commit_post(&src_upper_res.post_mutations)?;
        self.vfs.commit_post(&dst_upper_res.post_mutations)?;
        Ok(())
    }

    /// Recursively materializes the logical (merged lower + upper, respecting
    /// whiteouts and opaque dirs) contents of `guest_dir` into `dest_host`,
    /// preserving symlinks, FIFOs, sockets, modes, timestamps, and xattrs, and
    /// marking `dest_host` opaque (`.wh..wh..opq`) when `mark_opaque` is true.
    fn materialize_merged_dir(
        &self,
        guest_dir: &Path,
        dest_host: &Path,
        cwd: &Path,
        mark_opaque: bool,
    ) -> io::Result<()> {
        let dir_res = self.resolve(guest_dir, Intent::Read, Links::Stop, cwd)?;
        let dir_host = dir_res.try_host_path()?;
        let dir_meta = fs::symlink_metadata(dir_host)?;

        fs::create_dir(dest_host)?;
        if mark_opaque {
            File::create(dest_host.join(WH_WH_OPQ))?;
        }

        let entries = self.readdir(guest_dir, cwd)?;
        for entry in entries {
            let name_bytes = entry.name.as_bytes();
            if name_bytes == b"." || name_bytes == b".." {
                continue;
            }
            let child_guest = guest_dir.join(&entry.name);
            let child_dest = if mark_opaque {
                dest_host.join(&*encode_overlay_name(&entry.name))
            } else {
                dest_host.join(&entry.name)
            };
            let child_res = self.resolve(&child_guest, Intent::Read, Links::Stop, cwd)?;
            let child_host = child_res.try_host_path()?;
            let child_meta = fs::symlink_metadata(child_host)?;
            if child_meta.is_dir() {
                self.materialize_merged_dir(&child_guest, &child_dest, cwd, mark_opaque)?;
            } else {
                copy_entry_preserving_metadata(child_host, &child_dest)?;
            }
        }

        copy_xattrs(dir_host, dest_host);
        copy_timestamps_nofollow(&dir_meta, dest_host);
        let _ = fs::set_permissions(dest_host, Permissions::from_mode(dir_meta.mode() & 0o7777));
        Ok(())
    }

    /// Performs a virtual directory removal:
    /// 1. Validates type (`ENOTDIR` on symlink/non-dir) and logical emptiness across both upper and
    ///    lower layers (honoring frozen-layer whiteouts and opaque markers) **before** mutating or
    ///    deleting any whiteout.
    /// 2. Deletes inner whiteouts and removes the upper directory if present.
    /// 3. Commits upper parent dirs and atomically creates a whiteout for the removed directory if
    ///    it shadowed a lower layer or earlier mount.
    pub(super) fn rmdir_virtual_inner(&self, cwd: &Path, guest_path: &Path) -> io::Result<()> {
        let span = tracing::debug_span!("rmdir_virtual", path = %guest_path.display());
        let _enter = span.enter();

        // Resolve read-only with `Links::Stop` first so symlinks to directories
        // fail with `ENOTDIR` without mutating or copying up anything.
        let read_res = self.resolve(guest_path, Intent::Read, Links::Stop, cwd)?;
        let canonical_guest = read_res.guest_path.clone();

        if self.vfs.is_protected_mount_point(&canonical_guest)
            || self.vfs.is_ancestor_of_mount(&canonical_guest)
        {
            debug!(
                ?canonical_guest,
                "Cannot rmdir: path is a mount point or ancestor"
            );
            return Err(io::Error::from_raw_os_error(libc::EBUSY));
        }

        if !read_res.is_mount_transformed {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }

        match fs::symlink_metadata(read_res.try_host_path_or(libc::EBUSY)?) {
            Ok(meta) if !meta.is_dir() => {
                return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
            }
            Err(e) => return Err(e),
            Ok(_) => {}
        }

        // Verify the active mount capturing canonical_guest has a writable layer.
        let Some(mount_entry) = self.vfs.find_mount(&canonical_guest) else {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        };
        if !mount_entry.has_writable_layer() {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        }

        let mount_point = mount_entry.mount_point();
        let rel = canonical_guest
            .strip_prefix(mount_point)
            .unwrap_or(Path::new(""));
        let upper_path = mount_entry
            .writable_host_for(rel)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EROFS))?;

        let mut whiteout_names = std::collections::HashSet::new();
        let mut whiteouts_to_delete = Vec::new();
        let mut is_opaque = false;

        if let Ok(meta) = fs::symlink_metadata(&upper_path) {
            if !meta.is_dir() {
                debug!(?upper_path, "rmdir_virtual: upper path is not a directory");
                return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
            }

            // Scan upper directory: fail immediately if any real entry exists,
            // collecting whiteouts WITHOUT deleting them yet.
            for entry in read_dir(&upper_path)? {
                let entry = entry?;
                let name = entry.file_name();
                let name_bytes = name.as_bytes();

                if name_bytes == b"." || name_bytes == b".." {
                    continue;
                }

                if name_bytes == super::WH_WH_OPQ.as_bytes() {
                    is_opaque = true;
                    whiteouts_to_delete.push(entry.path());
                } else if let Some(target) = read_whiteout_target(&name, &entry.path()) {
                    whiteout_names.insert(target.as_bytes().to_vec());
                    whiteouts_to_delete.push(entry.path());
                } else if decode_overlay_name(&name).is_none() {
                    // Internal staging artifact (`.mirage_s.*`).
                    whiteouts_to_delete.push(entry.path());
                } else {
                    debug!(?name, path = ?upper_path, "rmdir_virtual: directory not empty (found real file in upper)");
                    return Err(io::Error::from_raw_os_error(libc::ENOTEMPTY));
                }
            }
        }

        // Check lower layers BEFORE deleting any inner whiteouts in upper!
        if !is_opaque && mount_entry.lower_has_unwhiteouted_entry(rel, &whiteout_names) {
            debug!(
                ?canonical_guest,
                "rmdir_virtual: lower layer has a non-whiteouted entry"
            );
            return Err(io::Error::from_raw_os_error(libc::ENOTEMPTY));
        }

        // Confirmed logically empty — now delete inner whiteouts and remove upper dir.
        for wh in whiteouts_to_delete {
            fs::remove_file(wh)?;
        }
        if upper_path.symlink_metadata().is_ok() {
            debug!(path = ?upper_path, "rmdir_virtual: removing upper directory");
            fs::remove_dir(&upper_path)?;
        }

        // Create whiteout for the directory itself in the parent if it shadows
        // a directory in a lower layer or earlier mount. Skip for mounts that
        // `allows_root_unlink()` (e.g. `:shadow` binds): removing the host
        // shadow directory already flips `is_present()` back to `false` without
        // polluting the parent mount with `.wh.*` markers.
        if !(rel.as_os_str().is_empty() && mount_entry.allows_root_unlink())
            && let Some(parent_guest) = canonical_guest.parent()
            && let Some(dirname) = canonical_guest.file_name()
        {
            let mut exists_in_lower = mount_entry.lower_dir_exists(rel);

            if !exists_in_lower {
                let best_pos = self.vfs.mount_stack.filesystems.iter().position(|m| {
                    let fs: &dyn Filesystem = m.as_ref();
                    std::ptr::eq(fs, mount_entry)
                });
                if let Some(pos) = best_pos {
                    for m in &self.vfs.mount_stack.filesystems[..pos] {
                        if let Ok(sub) = canonical_guest.strip_prefix(m.mount_point())
                            && m.dir_exists_at(sub)
                        {
                            exists_in_lower = true;
                            break;
                        }
                    }
                }
            }

            if exists_in_lower {
                let parent_res = self.resolve(parent_guest, Intent::Write, Links::Follow, cwd)?;
                self.vfs.commit(&parent_res.mutations)?;
                let parent_host = parent_res.try_host_path_or(libc::EROFS)?;
                if !parent_host.exists() {
                    fs::create_dir_all(parent_host)?;
                }
                let payload = wh_target_payload(dirname);
                VFS::atomic_create_in_upper(parent_host, &wh_name(dirname), |staging| {
                    let mut f = File::create(staging)?;
                    if let Some(ref name) = payload {
                        f.write_all(name.as_bytes())?;
                    }
                    Ok(())
                })?;
            }
        }

        self.clear_cache();
        Ok(())
    }
}
