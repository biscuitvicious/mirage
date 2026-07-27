use std::{
    fs::{self, File, OpenOptions, Permissions, create_dir, read_dir, remove_file},
    io,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt},
    },
    path::Path,
};

use tracing::debug;

use super::{Intent, Links, Mount, MountEntry, ResolvedLayer, VFS, VfsMutation, wh_name, wh_path};

impl VFS {
    /// Commits a list of planned mutations to the host filesystem.
    /// Mutations are applied in order.
    pub fn commit(&self, mutations: &[VfsMutation]) -> io::Result<()> {
        let pid_str = super::resolve::next_staging_id().to_string();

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
                        &pid_str,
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
                    if to.exists() {
                        continue;
                    }

                    Self::atomic_create_in_upper(
                        to.parent().unwrap(),
                        to.file_name().unwrap(),
                        &pid_str,
                        |staging_path| {
                            let file_type_mode = *metadata_mode & libc::S_IFMT;
                            if file_type_mode == libc::S_IFLNK {
                                let target = fs::read_link(from)?;
                                #[cfg(unix)]
                                std::os::unix::fs::symlink(target, staging_path)?;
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
                VfsMutation::CreateFile { path } => {
                    if path.exists() {
                        continue;
                    }

                    Self::atomic_create_in_upper(
                        path.parent().unwrap(),
                        path.file_name().unwrap(),
                        &pid_str,
                        |staging_path| {
                            OpenOptions::new()
                                .write(true)
                                .create_new(true)
                                .open(staging_path)?;
                            Ok(())
                        },
                    )?;
                }
                VfsMutation::CreateWhiteout { path } => {
                    if path.exists() {
                        continue;
                    }

                    Self::atomic_create_in_upper(
                        path.parent().unwrap(),
                        path.file_name().unwrap(),
                        &pid_str,
                        |staging_path| {
                            File::create(staging_path)?;
                            Ok(())
                        },
                    )?;
                }
                VfsMutation::RemoveWhiteout { path } => {
                    if path.exists() {
                        let _ = remove_file(path);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn rename(&self, cwd: &Path, old_guest: &Path, new_guest: &Path) -> io::Result<()> {
        // 1. Block rename on mount points or their ancestors FIRST.
        let old_is_mount =
            self.is_path_mount_point(old_guest) || self.is_ancestor_of_mount(old_guest);
        let new_is_mount =
            self.is_path_mount_point(new_guest) || self.is_ancestor_of_mount(new_guest);
        if old_is_mount || new_is_mount {
            return Err(io::Error::from_raw_os_error(libc::EBUSY));
        }

        // 2. Resolve both paths.
        // Resolve for old_guest with Read
        let old_res = self.resolve(old_guest, Intent::Read, Links::Remain, cwd)?;
        self.commit(&old_res.mutations)?;

        // Resolve for new_guest with Write (triggers copy-up of parent if needed)
        let new_res = self.resolve(new_guest, Intent::Write, Links::Remain, cwd)?;
        self.commit(&new_res.mutations)?;

        // 3. Prepare target: remove existing whiteout or file in upper if present
        if !new_res.host_path.as_os_str().is_empty() {
            if let (Some(parent), Some(fname)) =
                (new_res.host_path.parent(), new_res.host_path.file_name())
            {
                let wh = wh_path(parent, fname);
                if wh.exists() {
                    let _ = remove_file(&wh);
                }
            }
            // If it's a file/symlink (not a directory), remove it so rename works cleanly
            if new_res.host_path.exists() && !new_res.host_path.is_dir() {
                let _ = remove_file(&new_res.host_path);
            }
        }

        // 4. Check for cross-device or lower-to-upper move
        let cross_device = {
            let old_dev = fs::symlink_metadata(&old_res.host_path)
                .map(|m| m.dev())
                .unwrap_or(0);
            let new_parent = new_res.host_path.parent().unwrap_or(&new_res.host_path);
            let new_dev = fs::symlink_metadata(new_parent)
                .map(|m| m.dev())
                .unwrap_or(old_dev);
            old_dev != new_dev
        };

        // Cache mount stack (self.mounts does not change during rename)
        let cached_stack = self.find_mount_stack(old_guest).map(|(p, s)| {
            let layers: Vec<ResolvedLayer<'_>> =
                s.iter().flat_map(|m| m.resolve_layers()).collect();
            (p.to_path_buf(), layers)
        });

        let mut source_in_upper = false;
        if let Some((_, ref layers)) = cached_stack {
            for layer in layers {
                if layer.mode.is_writable() && old_res.host_path.starts_with(layer.host) {
                    source_in_upper = true;
                    break;
                }
            }
        }

        if cross_device || !source_in_upper {
            let meta = fs::symlink_metadata(&old_res.host_path)?;
            if meta.is_dir() {
                self.copy_dir_recursive(&old_res.host_path, &new_res.host_path)?;
                if source_in_upper {
                    let _ = fs::remove_dir_all(&old_res.host_path);
                }
            } else {
                if meta.file_type().is_symlink() {
                    let target = fs::read_link(&old_res.host_path)?;
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(target, &new_res.host_path)?;
                } else {
                    fs::copy(&old_res.host_path, &new_res.host_path)?;
                }
                if source_in_upper {
                    let _ = remove_file(&old_res.host_path);
                }
            }
        } else {
            fs::rename(&old_res.host_path, &new_res.host_path)?;
        }

        // 5. Create whiteout for the old name if it shadowed a lower layer
        if let Some((ref prefix, ref layers)) = cached_stack {
            let lowers: Vec<_> = layers.iter().filter(|l| l.mode.is_readonly()).collect();
            if !lowers.is_empty() {
                let mut found_in_lower = false;
                let mut target_low = None;
                let rel = old_guest.strip_prefix(prefix).unwrap();
                for low in lowers {
                    if low.host.join(rel).exists() {
                        found_in_lower = true;
                        target_low = Some(low);
                        break;
                    }
                }
                if found_in_lower
                    && let Some(low) = target_low
                    && let Some(start_idx) = layers.iter().position(|l| l.host == low.host)
                    && let Some(up) = layers[start_idx..].iter().find(|l| l.mode.is_writable())
                {
                    let rel = old_guest.strip_prefix(up.guest).unwrap();
                    let upper_path = up.host.join(rel);
                    let parent = upper_path.parent().unwrap();
                    let name = upper_path.file_name().unwrap();
                    let _ = fs::create_dir_all(parent);
                    let _ = File::create(wh_path(parent, name));
                }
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

    /// Performs a virtual directory removal. This involves:
    /// 1. Verifying the upper directory contains only whiteouts (is logically
    ///    empty).
    /// 2. Deleting those whiteouts.
    /// 3. Removing the upper directory.
    /// 4. Creating a whiteout in the parent to hide the directory from lower
    ///    layers. Returns Ok(()) if successful, or Err(ENOTEMPTY) if real files
    ///    exist.
    pub fn rmdir_virtual(&self, cwd: &Path, guest_path: &Path) -> io::Result<()> {
        let span = tracing::debug_span!("rmdir_virtual", path = %guest_path.display());
        let _enter = span.enter();

        #[allow(clippy::io_other_error)]
        let resolved = self
            .resolve(guest_path, Intent::Write, Links::Follow, cwd)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

        self.commit(&resolved.mutations)?;

        if !resolved.is_mount_transformed {
            // Not in VFS, let the kernel handle it
            #[allow(clippy::io_other_error)]
            return Err(io::Error::new(io::ErrorKind::Other, "pass through"));
        }

        if self.is_path_mount_point(guest_path) {
            debug!(?guest_path, "Cannot rmdir: path is a mount point");
            return Err(io::Error::from_raw_os_error(libc::EBUSY));
        }

        // 1. Find the upper layer path (deepest matching RW mount containing the path)
        let mut best_match: Option<(&MountEntry, ResolvedLayer<'_>)> = None;

        for m in &self.mount_stack.mounts {
            for layer in m.resolve_layers() {
                if layer.mode.is_writable() && resolved.host_path.starts_with(layer.host) {
                    match &best_match {
                        None => best_match = Some((m, layer)),
                        Some((best_m, _)) => {
                            if m.mount.mount_point().components().count()
                                > best_m.mount.mount_point().components().count()
                            {
                                best_match = Some((m, layer));
                            }
                        }
                    }
                }
            }
        }

        let (best_mount, best_layer, upper_path) = if let Some((m, l)) = best_match {
            (m, l, resolved.host_path.clone())
        } else {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        };

        if !upper_path.exists() {
            // If it doesn't exist in upper, we can just jump to whiteout creation
            debug!(
                ?upper_path,
                "rmdir_virtual: upper path doesn't exist, skipping scan"
            );
        } else if !upper_path.is_dir() {
            debug!(?upper_path, "rmdir_virtual: upper path is not a directory");
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        } else {
            // 2. Scan upper directory to fail if real files exist and collect whiteouts to
            //    delete.
            let mut whiteouts_to_delete = Vec::new();

            for entry in read_dir(&upper_path)? {
                let entry = entry?;
                let name = entry.file_name();
                let name_bytes = name.as_bytes();

                if name_bytes == b"." || name_bytes == b".." {
                    continue;
                }

                if name_bytes.starts_with(b".wh.") {
                    // This includes standard whiteouts and .wh..wh..opq
                    whiteouts_to_delete.push(entry.path());
                } else if name_bytes.starts_with(b".mirage_") {
                    // Internal transient files should also be cleaned up
                    whiteouts_to_delete.push(entry.path());
                } else {
                    // Start of non-whiteout file -> Directory not empty!
                    debug!(?name, path = ?upper_path, "rmdir_virtual: directory not empty (found real file)");
                    return Err(io::Error::from_raw_os_error(libc::ENOTEMPTY));
                }
            }

            // 3. Delete all whiteouts / internal files
            for wh in whiteouts_to_delete {
                debug!(?wh, "rmdir_virtual: cleaning up internal/whiteout file");
                remove_file(wh)?;
            }

            // 4. Remove the now-empty upper directory
            debug!(path = ?upper_path, "rmdir_virtual: removing upper directory");
            fs::remove_dir(&upper_path)?;
        }

        // 5. Create whiteout for the directory itself in the parent
        // Only create whiteout if the directory existed in the lower layer (i.e., it
        // was shadowing something). If the directory was created entirely in
        // upper (never existed in lower), no whiteout is needed.
        if let Some(parent_guest) = guest_path.parent() {
            // Resolve parent with Write intent to trigger copy-up if needed
            let parent_res = self.resolve(parent_guest, Intent::Write, Links::Follow, cwd)?;

            if let Some(dirname) = guest_path.file_name() {
                // Check if this directory existed in any lower layer (any mount that
                // appears before the best match in the stack). If it shadows something
                // in a lower layer, a whiteout must be created.
                let mut exists_in_lower = false;

                // 1. Check layers inside `best_mount` itself that are below the active upper
                //    layer
                if let Mount::Overlay { layers, .. } = &best_mount.mount
                    && let Some(pos) = layers.iter().position(|l| l.path() == best_layer.host)
                {
                    for layer in &layers[..pos] {
                        let rel = guest_path
                            .strip_prefix(best_mount.mount.mount_point())
                            .unwrap();
                        let lower_path = layer.path().join(rel);
                        if lower_path.is_dir() {
                            exists_in_lower = true;
                            debug!(
                                ?guest_path,
                                ?lower_path,
                                "rmdir_virtual: directory exists in overlay lower layer, will create whiteout"
                            );
                            break;
                        }
                    }
                }

                // 2. Check other mounts that are before `best_mount`
                if !exists_in_lower {
                    let best_pos = self
                        .mount_stack
                        .mounts
                        .iter()
                        .position(|m| std::ptr::eq(m, best_mount));
                    if let Some(pos) = best_pos {
                        for m in &self.mount_stack.mounts[..pos] {
                            if let Ok(sub) = guest_path.strip_prefix(m.mount.mount_point()) {
                                for layer in m.resolve_layers() {
                                    let lower_path = layer.host.join(sub);
                                    if lower_path.is_dir() {
                                        exists_in_lower = true;
                                        debug!(
                                            ?guest_path,
                                            ?lower_path,
                                            "rmdir_virtual: directory exists in lower mount, will create whiteout"
                                        );
                                        break;
                                    }
                                }
                                if exists_in_lower {
                                    break;
                                }
                            }
                        }
                    }
                }

                if exists_in_lower {
                    let _ = Self::atomic_create_in_upper(
                        &parent_res.host_path,
                        &wh_name(dirname),
                        &super::resolve::next_staging_id().to_string(),
                        |staging_path| {
                            File::create(staging_path)?;
                            Ok(())
                        },
                    )?;
                } else {
                    debug!(
                        ?guest_path,
                        "rmdir_virtual: directory never existed in lower, skipping whiteout"
                    );
                }
            }
        }

        Ok(())
    }
}
