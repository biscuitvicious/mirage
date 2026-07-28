use std::{
    fs::{self, File, OpenOptions, Permissions, create_dir, read_dir},
    io,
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

use super::{Intent, Links, VFS, VfsMutation, filesystem::Filesystem, wh_name, wh_path};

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
                        let _ = fs::remove_file(path);
                    }
                }
            }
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
        let source_res = self.resolve(source_guest, Intent::Read, Links::Remain, cwd)?;
        self.commit(&source_res.mutations)?;

        // Resolve for target_guest with Write (triggers copy-up of parent if needed)
        let target_res = self.resolve(target_guest, Intent::Write, Links::Remain, cwd)?;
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

        // Find active mount for source path (self.mounts does not change during rename)
        let source_entry = self.find_mount(source_guest);
        let source_mount_point = source_entry.map(|e| e.mount_point());
        let source_layers = source_entry.map(|e| e.resolve_layers());

        let source_in_upper = source_layers
            .as_ref()
            .and_then(|layers| {
                layers
                    .iter()
                    .rfind(|l| source_res.host_path.starts_with(l.host) && l.mode.is_writable())
            })
            .is_some();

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
        if let (Some(prefix), Some(ref layers)) = (source_mount_point, source_layers) {
            let source_suffix = source_guest.strip_prefix(prefix).unwrap();
            let source_shadowed_layer_idx = layers.iter().rposition(|l| {
                l.mode.is_readonly() && fs::symlink_metadata(l.host.join(source_suffix)).is_ok()
            });
            if let Some(start_idx) = source_shadowed_layer_idx
                && let Some(up) = layers[start_idx + 1..]
                    .iter()
                    .find(|l| l.mode.is_writable())
            {
                let upper_host = up.host.join(source_suffix);
                let parent = upper_host.parent().unwrap();
                let name = upper_host.file_name().unwrap();
                fs::create_dir_all(parent)?;
                File::create(wh_path(parent, name))?;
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

        // 1. Find the active mount capturing guest_path and its upper layer
        let Some(mount_entry) = self.find_mount(guest_path) else {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        };
        let layers = mount_entry.resolve_layers();
        let Some(best_layer) = layers.iter().find(|l| l.mode.is_writable()).cloned() else {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        };
        let upper_path = resolved.host_path.clone();

        let mut whiteout_names = std::collections::HashSet::new();
        let mut is_opaque = false;

        if upper_path.exists() {
            if !upper_path.is_dir() {
                debug!(?upper_path, "rmdir_virtual: upper path is not a directory");
                return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
            }

            // 2. Scan upper directory to fail if real files exist and collect whiteouts to
            //    delete
            let mut whiteouts_to_delete = Vec::new();

            for entry in read_dir(&upper_path)? {
                let entry = entry?;
                let name = entry.file_name();
                let name_bytes = name.as_bytes();

                if name_bytes == b"." || name_bytes == b".." {
                    continue;
                }

                if name_bytes == b".wh..wh..opq" {
                    is_opaque = true;
                    whiteouts_to_delete.push(entry.path());
                } else if name_bytes.starts_with(b".wh.") {
                    let real_name = name_bytes[4..].to_vec();
                    whiteout_names.insert(real_name);
                    whiteouts_to_delete.push(entry.path());
                } else if name_bytes.starts_with(b".mirage_") {
                    whiteouts_to_delete.push(entry.path());
                } else {
                    debug!(?name, path = ?upper_path, "rmdir_virtual: directory not empty (found real file in upper)");
                    return Err(io::Error::from_raw_os_error(libc::ENOTEMPTY));
                }
            }

            // Delete all whiteouts / internal files in upper
            for wh in whiteouts_to_delete {
                debug!(?wh, "rmdir_virtual: cleaning up internal/whiteout file");
                fs::remove_file(wh)?;
            }
        }

        // 3. If directory is not opaque, check lower layers for non-whiteout-ed files
        if !is_opaque {
            let rel = guest_path
                .strip_prefix(mount_entry.mount_point())
                .unwrap_or(Path::new(""));
            for layer in layers.iter().filter(|l| l.mode.is_readonly()) {
                let lower_dir = layer.host.join(rel);
                if lower_dir.is_dir() {
                    for entry in read_dir(&lower_dir)? {
                        let entry = entry?;
                        let name = entry.file_name();
                        let name_bytes = name.as_bytes();

                        if name_bytes == b"." || name_bytes == b".." {
                            continue;
                        }

                        if !whiteout_names.contains(name_bytes) {
                            debug!(?name, path = ?lower_dir, "rmdir_virtual: directory not empty (found file in lower layer)");
                            return Err(io::Error::from_raw_os_error(libc::ENOTEMPTY));
                        }
                    }
                }
            }
        }

        // 4. Remove the upper directory if it existed
        if upper_path.exists() {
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
                let resolved_layers = mount_entry.resolve_layers();
                let best_pos = resolved_layers
                    .iter()
                    .position(|l| l.host == best_layer.host);
                if let Some(pos) = best_pos {
                    for layer in &resolved_layers[..pos] {
                        let rel = guest_path.strip_prefix(mount_entry.mount_point()).unwrap();
                        let lower_path = layer.host.join(rel);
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
                    let best_pos = self.mount_stack.mounts.iter().position(|m| {
                        let fs: &dyn Filesystem = m.as_ref();
                        std::ptr::eq(fs, mount_entry)
                    });
                    if let Some(pos) = best_pos {
                        for m in &self.mount_stack.mounts[..pos] {
                            if let Ok(sub) = guest_path.strip_prefix(m.mount_point()) {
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
