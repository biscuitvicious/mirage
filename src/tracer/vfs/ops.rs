use std::{
    fs::{self, File, OpenOptions, Permissions, create_dir, read_dir},
    io::{self, Write},
    os::{
        self,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, PermissionsExt},
        },
    },
    path::Path,
};

use tracing::debug;

use super::{
    Intent, Links, PostSyscallMutation, VFS, VfsMutation, decode_overlay_name,
    filesystem::Filesystem, read_whiteout_target, wh_name, wh_path, wh_target_payload,
};

impl VFS {
    /// Commits a list of planned mutations to the host filesystem.
    /// Mutations are applied in order.
    pub fn commit(&self, mutations: &[VfsMutation]) -> io::Result<()> {
        for mutation in mutations {
            match mutation {
                VfsMutation::CreateDir { path, is_opaque } => {
                    if path.exists() {
                        if *is_opaque && !path.join(super::WH_WH_OPQ).exists() {
                            File::create(path.join(super::WH_WH_OPQ))?;
                        }
                        continue;
                    }

                    Self::atomic_create_in_upper(
                        path.parent().unwrap(),
                        path.file_name().unwrap(),
                        |staging_path| {
                            create_dir(staging_path)?;
                            if *is_opaque {
                                File::create(staging_path.join(super::WH_WH_OPQ))?;
                            }
                            Ok(())
                        },
                    )?;
                }
                VfsMutation::CopyUp {
                    from,
                    to,
                    metadata_mode,
                } => {
                    if to.symlink_metadata().is_ok() {
                        continue;
                    }

                    Self::atomic_create_in_upper(
                        to.parent().unwrap(),
                        to.file_name().unwrap(),
                        |staging_path| {
                            let file_type_mode = *metadata_mode & libc::S_IFMT;
                            if file_type_mode == libc::S_IFLNK {
                                let target = fs::read_link(from)?;
                                os::unix::fs::symlink(target, staging_path)?;
                            } else {
                                fs::copy(from, staging_path)?;

                                // Preserve file permissions from the source.
                                // fs::copy may not apply them correctly on
                                // all platforms (e.g. Android/bionic).
                                fs::set_permissions(
                                    staging_path,
                                    Permissions::from_mode(*metadata_mode & 0o7777),
                                )?;

                                // Preserve file timestamps from the source.
                                // fs::copy always sets current time.
                                if let Ok(source_meta) = fs::metadata(from) {
                                    let accessed = source_meta.accessed()?;
                                    let modified = source_meta.modified()?;
                                    let times = fs::FileTimes::new()
                                        .set_accessed(accessed)
                                        .set_modified(modified);
                                    if let Ok(f) = OpenOptions::new().write(true).open(staging_path)
                                    {
                                        let _ = f.set_times(times);
                                    }
                                }
                            }
                            Ok(())
                        },
                    )?;
                }
                VfsMutation::CreateWhiteout { path, target_name } => {
                    if path.symlink_metadata().is_ok() {
                        continue;
                    }

                    Self::atomic_create_in_upper(
                        path.parent().unwrap(),
                        path.file_name().unwrap(),
                        |staging_path| {
                            let mut f = File::create(staging_path)?;
                            if let Some(name) = target_name {
                                f.write_all(name.as_bytes())?;
                            }
                            Ok(())
                        },
                    )?;
                }
                VfsMutation::RemoveWhiteout { path } => {
                    if path.symlink_metadata().is_ok() {
                        let _ = fs::remove_file(path);
                    }
                }
            }
        }
        if !mutations.is_empty() {
            self.clear_cache();
        }
        Ok(())
    }

    /// Applies overlay metadata mutations after the host syscall succeeded.
    pub fn commit_post(&self, post_mutations: &[PostSyscallMutation]) -> io::Result<()> {
        for mutation in post_mutations {
            match mutation {
                PostSyscallMutation::MarkOpaque { dir } => {
                    if dir.is_dir() && !dir.join(super::WH_WH_OPQ).exists() {
                        Self::atomic_create_in_upper(
                            dir,
                            std::ffi::OsStr::new(super::WH_WH_OPQ),
                            |staging_path| {
                                File::create(staging_path)?;
                                Ok(())
                            },
                        )?;
                    }
                }
                PostSyscallMutation::RemoveWhiteout { path } => match fs::remove_file(path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                },
                PostSyscallMutation::CreateWhiteout { path, target_name } => {
                    if path.symlink_metadata().is_ok() {
                        continue;
                    }
                    let parent = path.parent().unwrap();
                    if !parent.exists() {
                        fs::create_dir_all(parent)?;
                    }
                    Self::atomic_create_in_upper(parent, path.file_name().unwrap(), |staging| {
                        let mut f = File::create(staging)?;
                        if let Some(name) = target_name {
                            f.write_all(name.as_bytes())?;
                        }
                        Ok(())
                    })?;
                }
            }
        }
        if !post_mutations.is_empty() {
            self.clear_cache();
        }
        Ok(())
    }

    pub fn rename(&self, cwd: &Path, source_guest: &Path, target_guest: &Path) -> io::Result<()> {
        let span = tracing::debug_span!("rename", cwd = %cwd.display(), source = %source_guest.display(), target = %target_guest.display());
        let _enter = span.enter();

        // 1. Check if either path is a mount point or ancestor of a mount.
        let source_is_mount =
            self.is_path_mount_point(source_guest) || self.is_ancestor_of_mount(source_guest);
        let target_is_mount =
            self.is_path_mount_point(target_guest) || self.is_ancestor_of_mount(target_guest);
        if source_is_mount || target_is_mount {
            return Err(io::Error::from_raw_os_error(libc::EBUSY));
        }

        // 2. Resolve both paths.
        // Resolve for source_guest with Read
        let source_res = self.resolve(source_guest, Intent::Read, Links::Stop, cwd)?;
        self.commit(&source_res.mutations)?;

        // Resolve for target_guest with Create (triggers copy-up of parent and
        // permits renaming over a whiteouted target).
        let target_res = self.resolve(target_guest, Intent::Create, Links::Stop, cwd)?;
        self.commit(&target_res.mutations)?;

        let source_host = &source_res.host_path;
        let target_host = &target_res.host_path;

        // 3. Prepare target: remove existing whiteout or file in upper if present
        if target_host != Path::new("") {
            if let (Some(parent), Some(fname)) = (target_host.parent(), target_host.file_name()) {
                let wh = wh_path(parent, fname);
                match fs::remove_file(&wh) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }

            // If it's a file/symlink (not a directory), remove it so rename works cleanly
            match fs::symlink_metadata(target_host) {
                Ok(meta) => {
                    if !meta.is_dir() {
                        fs::remove_file(target_host)?;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }

        // 4. Check for cross-device or lower-to-upper move
        let source_meta = fs::symlink_metadata(source_host)?;
        let target_parent = target_host.parent().unwrap_or(target_host);
        let target_parent_meta = fs::symlink_metadata(target_parent)?;
        let cross_device = source_meta.dev() != target_parent_meta.dev();

        // Check whether source exists in a writable layer
        let source_entry = self.find_mount(source_guest);
        let source_in_upper = source_entry
            .and_then(|e| e.writable_host_for(Path::new("")))
            .is_some_and(|uh| source_res.host_path.starts_with(&uh));

        if cross_device || !source_in_upper {
            if source_meta.is_dir() {
                self.copy_dir_recursive(source_host, target_host)?;
                if source_in_upper
                    && let Err(e) = fs::remove_dir_all(source_host)
                    && e.kind() != io::ErrorKind::NotFound
                {
                    return Err(e);
                }
            } else {
                if source_meta.file_type().is_symlink() {
                    let target = fs::read_link(source_host)?;
                    os::unix::fs::symlink(target, target_host)?;
                } else {
                    fs::copy(source_host, target_host)?;
                }

                if source_in_upper
                    && let Err(e) = fs::remove_file(source_host)
                    && e.kind() != io::ErrorKind::NotFound
                {
                    return Err(e);
                }
            }
        } else {
            fs::rename(source_host, target_host)?;
        }

        // 5. Create whiteout for the old name if it shadowed a lower layer
        if let Some(entry) = source_entry {
            let prefix = entry.mount_point();
            let source_suffix = source_guest.strip_prefix(prefix).unwrap();
            if let Some(wh_path) = entry.whiteout_host_for_rename(source_suffix, source_host) {
                let parent = wh_path.parent().unwrap();
                fs::create_dir_all(parent)?;
                File::create(&wh_path)?;
            }
        }

        Ok(())
    }

    fn copy_dir_recursive(&self, from: &Path, to: &Path) -> io::Result<()> {
        if !to.exists() {
            fs::create_dir_all(to)?;
        }

        for entry in read_dir(from)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            let dest_path = to.join(entry.file_name());

            if file_type.is_dir() {
                self.copy_dir_recursive(&entry.path(), &dest_path)?;
            } else {
                fs::copy(entry.path(), &dest_path)?;
            }
        }

        Ok(())
    }

    /// Performs a virtual directory removal:
    /// 1. Validates type (`ENOTDIR` on symlink/non-dir) and logical emptiness across both upper and
    ///    lower layers (honoring frozen-layer whiteouts and opaque markers) **before** mutating or
    ///    deleting any whiteout.
    /// 2. Deletes inner whiteouts and removes the upper directory if present.
    /// 3. Commits upper parent dirs and atomically creates a whiteout for the removed directory if
    ///    it shadowed a lower layer or earlier mount.
    pub fn rmdir_virtual(&self, cwd: &Path, guest_path: &Path) -> io::Result<()> {
        let span = tracing::debug_span!("rmdir_virtual", path = %guest_path.display());
        let _enter = span.enter();

        // Resolve read-only with `Links::Stop` first so symlinks to directories
        // fail with `ENOTDIR` without mutating or copying up anything.
        let read_res = self.resolve(guest_path, Intent::Read, Links::Stop, cwd)?;
        let canonical_guest = read_res.guest_path.clone();

        if self.is_path_mount_point(&canonical_guest) || self.is_ancestor_of_mount(&canonical_guest)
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

        match fs::symlink_metadata(&read_res.host_path) {
            Ok(meta) if !meta.is_dir() => {
                return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
            }
            Err(e) => return Err(e),
            Ok(_) => {}
        }

        // Verify the active mount capturing canonical_guest has a writable layer.
        let Some(mount_entry) = self.find_mount(&canonical_guest) else {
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
        // a directory in a lower layer or earlier mount.
        if let Some(parent_guest) = canonical_guest.parent()
            && let Some(dirname) = canonical_guest.file_name()
        {
            let mut exists_in_lower = mount_entry.lower_dir_exists(rel);

            if !exists_in_lower {
                let best_pos = self.mount_stack.filesystems.iter().position(|m| {
                    let fs: &dyn Filesystem = m.as_ref();
                    std::ptr::eq(fs, mount_entry)
                });
                if let Some(pos) = best_pos {
                    for m in &self.mount_stack.filesystems[..pos] {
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
                self.commit(&parent_res.mutations)?;
                if !parent_res.host_path.exists() {
                    fs::create_dir_all(&parent_res.host_path)?;
                }
                let payload = wh_target_payload(dirname);
                Self::atomic_create_in_upper(
                    &parent_res.host_path,
                    &wh_name(dirname),
                    |staging| {
                        let mut f = File::create(staging)?;
                        if let Some(ref name) = payload {
                            f.write_all(name.as_bytes())?;
                        }
                        Ok(())
                    },
                )?;
            }
        }

        self.clear_cache();
        Ok(())
    }
}
