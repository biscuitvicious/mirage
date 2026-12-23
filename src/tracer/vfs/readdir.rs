use std::{
    collections::{HashMap, hash_map::Entry},
    ffi::OsString,
    io, mem,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::Path,
};
use tracing::{debug, error};

use util::mem::c_word_align;

use crate::registry::ffi::dirent64_header;

use super::{DirEntry, Intent, Links, ReaddirSession, ReaddirSessionKey, VFS};

impl VFS {
    pub fn get_guest_inode(&self, host_dev: u64, host_ino: u64) -> u64 {
        let mut map = self.inode_map.borrow_mut();
        if let Some(&guest_ino) = map.get(&(host_dev, host_ino)) {
            guest_ino
        } else {
            let mut next = self.next_inode.borrow_mut();
            let guest_ino = *next;
            *next += 1;
            map.put((host_dev, host_ino), guest_ino);
            guest_ino
        }
    }

    pub fn readdir(&self, guest_path: &Path, cwd: &Path) -> io::Result<Vec<DirEntry>> {
        let start = std::time::Instant::now();
        let span = tracing::debug_span!("readdir", path = %guest_path.display());
        let _enter = span.enter();

        let guest_path = super::normalize_path(guest_path);
        let mut entries = HashMap::new();
        let mut whiteouts = std::collections::HashSet::new();

        // First resolve the guest_path to read its host directory entries.
        let dir_host_path = match self.resolve(&guest_path, Intent::Read, Links::Follow, cwd) {
            Ok(res) if !res.host_path.as_os_str().is_empty() => Some(res.host_path.clone()),
            _ => None,
        };

        // Use dummy dev/ino for . and ..
        let dot_ino = Self::fnv1a_hash(b".");

        entries.insert(
            OsString::from("."),
            DirEntry {
                name: OsString::from("."),
                d_type: 4,
                host_dev: 0,
                host_ino: 0,
                guest_ino: dot_ino,
            },
        );

        let dotdot_ino = Self::fnv1a_hash(b"..");

        entries.insert(
            OsString::from(".."),
            DirEntry {
                name: OsString::from(".."),
                d_type: 4,
                host_dev: 0,
                host_ino: 0,
                guest_ino: dotdot_ino,
            },
        );

        // 1. Standard readdir if exists on host
        // We must resolve the guest path to its host equivalent before reading.
        if let Some(dir_host_path) = &dir_host_path
            && let Ok(dir) = std::fs::read_dir(dir_host_path)
        {
            for entry in dir.flatten() {
                let name = entry.file_name();
                let name_bytes = name.as_bytes();

                // Filter out whiteout markers and internal files from host directory listing
                if name_bytes.starts_with(b".wh.") || name_bytes.starts_with(b".mirage_") {
                    continue;
                }

                // Get metadata - if this fails (e.g., file was removed between readdir and
                // stat), skip this entry
                let meta = match entry.metadata() {
                    Ok(meta) => meta,
                    Err(_) => continue, // Skip entries that disappeared
                };

                let d_type = match entry.file_type() {
                    Ok(filetype) if filetype.is_dir() => 4,
                    Err(_) => continue, // Skip entries we can't determine the type of
                    _ => 8,
                };

                let host_dev = meta.dev();
                let host_ino = meta.ino();
                let guest_ino = self.get_guest_inode(host_dev, host_ino);

                entries.insert(
                    name.clone(),
                    DirEntry {
                        name,
                        d_type,
                        host_dev,
                        host_ino,
                        guest_ino,
                    },
                );
            }
        }

        // 2. Overlay injection — delegate to the filesystem's own layer-walking logic
        if let Some(entry) = self.find_mount(&guest_path) {
            let prefix = entry.mount_point();
            let sub = guest_path.strip_prefix(prefix).unwrap();
            let get_inode = |dev: u64, ino: u64| self.get_guest_inode(dev, ino);
            entry.inject_readdir(sub, &mut entries, &mut whiteouts, &get_inode);
        }

        // Virtual mount point appearance
        for m in &self.mount_stack.filesystems {
            if let Ok(rel) = m.mount_point().strip_prefix(&guest_path) {
                // Ensure it's a child mount, not the directory itself
                if !rel.as_os_str().is_empty()
                    && let Some(comp) = rel.components().next()
                    && let std::path::Component::Normal(c) = comp
                {
                    let name = c.to_os_string();
                    // Virtual mount points take precedence over anything in the layers,
                    // including whiteouts. If it's a mount point, we want it to be visible.
                    if !entries.contains_key(&name) {
                        let guest_ino = Self::fnv1a_hash(name.as_bytes());

                        entries.insert(
                            name.clone(),
                            DirEntry {
                                name,
                                d_type: 4,
                                host_dev: 0,
                                host_ino: 0,
                                guest_ino,
                            },
                        );
                    }
                }
            }
        }

        let result = Ok(entries.into_values().collect());
        self.stats.lock().vfs.readdir.record(result, start)
    }

    pub fn fnv1a_hash(bytes: &[u8]) -> u64 {
        let mut hash: u64 = 0xcbf29ce484222325;
        for &b in bytes {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        hash
    }

    pub fn open_readdir_session(
        &self,
        key: ReaddirSessionKey,
        guest_path: &Path,
        cwd: &Path,
    ) -> io::Result<()> {
        debug!(
            tgid = key.tgid,
            fd = key.fd,
            path = %guest_path.display(),
            "Creating lazy readdir session (will populate on first read)"
        );
        self.readdir_sessions.borrow_mut().insert(
            key,
            ReaddirSession::Pending {
                guest_path: guest_path.to_path_buf(),
                cwd: cwd.to_path_buf(),
            },
        );
        Ok(())
    }

    pub fn ensure_readdir_session(
        &self,
        key: ReaddirSessionKey,
        guest_path: &Path,
        cwd: &Path,
    ) -> io::Result<()> {
        if !self.readdir_sessions.borrow().contains_key(&key) {
            self.open_readdir_session(key, guest_path, cwd)?;
        }
        Ok(())
    }

    pub fn read_readdir_session(
        &self,
        key: ReaddirSessionKey,
        max_bytes: u64,
    ) -> io::Result<(Vec<u8>, bool)> {
        self.ensure_session_populated(key)?;

        let Some((count, buf)) = self.fill_readdir_buffer(key, max_bytes) else {
            return Ok((Vec::new(), true));
        };

        let mut sessions = self.readdir_sessions.borrow_mut();
        let Some(session) = sessions.get_mut(&key) else {
            return Ok((Vec::new(), true));
        };

        let ReaddirSession::Populated { entries, cursor } = session else {
            return Ok((Vec::new(), true));
        };

        if count == 0 && *cursor < entries.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Buffer too small",
            ));
        }

        *cursor += count;
        let total_entries = entries.len();
        let new_cursor = *cursor;
        let is_exhausted = new_cursor >= total_entries;
        if is_exhausted {
            *session = ReaddirSession::Exhausted;
        }

        debug!(
            tgid = key.tgid,
            fd = key.fd,
            returned_entries = count,
            total_entries,
            cursor = new_cursor,
            buf_size = buf.len(),
            is_exhausted,
            "read_readdir_session result"
        );

        let is_empty = buf.is_empty();
        Ok((buf, is_empty && is_exhausted))
    }

    fn fill_readdir_buffer(
        &self,
        key: ReaddirSessionKey,
        max_bytes: u64,
    ) -> Option<(usize, Vec<u8>)> {
        let sessions = self.readdir_sessions.borrow();
        let ReaddirSession::Populated { entries, cursor } = sessions.get(&key)? else {
            return None;
        };

        // Directory entries are a snapshot at open time - we don't filter or
        // reconcile changes that happened after the directory was opened.
        // This matches the semantics of readdir on any filesystem.

        let fitting_entries = || {
            entries[*cursor..].iter().scan(0u64, |total, entry| {
                let size =
                    c_word_align(mem::size_of::<dirent64_header>() + entry.name.len()) as u64;

                if *total + size > max_bytes {
                    return None;
                }

                *total += size;

                Some((size, entry))
            })
        };

        let mut count = 0;
        let mut buf = Vec::with_capacity(fitting_entries().map(|(size, _)| size as usize).sum());
        for (size, entry) in fitting_entries() {
            let header = dirent64_header {
                d_ino: entry.guest_ino,
                d_off: (*cursor + count + 1) as i64,
                d_reclen: size as u16,
                d_type: entry.d_type,
            };

            buf.extend_from_slice(header.as_bytes());
            buf.extend_from_slice(entry.name.as_bytes());
            buf.resize(c_word_align(buf.len()), 0);

            count += 1;
        }

        Some((count, buf))
    }

    fn ensure_session_populated(&self, key: ReaddirSessionKey) -> io::Result<()> {
        let (guest_path, cwd) = {
            let mut sessions = self.readdir_sessions.borrow_mut();
            match sessions.entry(key) {
                Entry::Occupied(entry) if matches!(entry.get(), ReaddirSession::Pending { .. }) => {
                    match entry.remove() {
                        ReaddirSession::Pending { guest_path, cwd } => (guest_path, cwd),
                        _ => unreachable!(),
                    }
                }
                _ => return Ok(()),
            }
        };

        let entries = match self.readdir(&guest_path, &cwd) {
            Ok(entries) => entries,
            Err(e) => {
                error!(
                    tgid = key.tgid,
                    fd = key.fd,
                    path = %guest_path.display(),
                    %e,
                    "readdir failed during lazy population"
                );
                self.readdir_sessions
                    .borrow_mut()
                    .insert(key, ReaddirSession::Pending { guest_path, cwd });
                return Err(e);
            }
        };

        debug!(
            tgid = key.tgid,
            fd = key.fd,
            path = %guest_path.display(),
            entry_count = entries.len(),
            "Lazily populating readdir session (entries fresh at read time)"
        );

        let state = if entries.is_empty() {
            ReaddirSession::Exhausted
        } else {
            ReaddirSession::Populated { entries, cursor: 0 }
        };
        self.readdir_sessions.borrow_mut().insert(key, state);

        Ok(())
    }

    pub fn close_readdir_session(&self, key: ReaddirSessionKey) {
        self.readdir_sessions.borrow_mut().remove(&key);
    }

    pub fn close_readdir_sessions_for_tgid(&self, tgid: i32) {
        self.readdir_sessions
            .borrow_mut()
            .retain(|key, _| key.tgid != tgid);
    }
}
