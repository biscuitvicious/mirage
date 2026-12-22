use std::{
    collections::HashMap,
    ffi::OsString,
    io,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
};
use tracing::{debug, error};

use unicat::ffi::{CStringResultExt, TryToCRope};
use util::mem::word_align;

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

        // First resolve the guest_path to get host paths for . and ..
        let dir_host_path = match self.resolve(&guest_path, Intent::Read, Links::Follow, cwd) {
            Ok(res) if !res.host_path.as_os_str().is_empty() => Some(res.host_path.clone()),
            _ => None,
        };

        let dotdot_host_path =
            match self.resolve(&guest_path.join(".."), Intent::Read, Links::Follow, cwd) {
                Ok(res) if !res.host_path.as_os_str().is_empty() => res.host_path.clone(),
                _ => PathBuf::from("/"),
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
                host_path: dir_host_path.clone().unwrap_or_default(),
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
                host_path: dotdot_host_path,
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

                let host_path = dir_host_path.join(&name);

                entries.insert(
                    name.clone(),
                    DirEntry {
                        name,
                        d_type,
                        host_dev,
                        host_ino,
                        guest_ino,
                        host_path,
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
                                host_path: PathBuf::new(),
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
            ReaddirSession {
                entries: Vec::new(),
                cursor: 0,
                current_offset: 0,
                is_exhausted: false,
                is_populated: false,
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
        let needs_population;
        let guest_path;
        let session_cwd;
        {
            let mut sessions = self.readdir_sessions.borrow_mut();
            if let Some(session) = sessions.get_mut(&key) {
                if session.is_exhausted {
                    return Ok((Vec::new(), true));
                }
                needs_population = !session.is_populated;
                guest_path = if needs_population {
                    Some(session.guest_path.clone())
                } else {
                    None
                };
                session_cwd = session.cwd.clone();
            } else {
                return Ok((Vec::new(), true));
            }
        }

        if needs_population && let Some(path) = guest_path {
            let entries = self.readdir(&path, &session_cwd).map_err(|e| {
                error!(
                    tgid = key.tgid,
                    fd = key.fd,
                    path = %path.display(),
                    %e,
                    "readdir failed during lazy population"
                );
                e
            })?;
            debug!(
                tgid = key.tgid,
                fd = key.fd,
                path = %path.display(),
                entry_count = entries.len(),
                "Lazily populating readdir session (entries fresh at read time)"
            );
            let mut sessions = self.readdir_sessions.borrow_mut();
            if let Some(session) = sessions.get_mut(&key) {
                session.entries = entries;
                session.is_populated = true;
            }
        }

        let mut sessions = self.readdir_sessions.borrow_mut();
        if let Some(session) = sessions.get_mut(&key) {
            if session.is_exhausted {
                return Ok((Vec::new(), true));
            }
            let mut buf = Vec::new();
            let mut consumed = 0;

            for entry in session.entries.iter().skip(session.cursor) {
                // Directory entries are a snapshot at open time - we don't filter or
                // reconcile changes that happened after the directory was opened.
                // This matches the semantics of readdir on any filesystem.

                let name_crope = entry.name.try_to_crope().io()?;

                let raw_reclen = 8 + 8 + 2 + 1 + name_crope.len();
                let reclen = word_align(raw_reclen);

                if (buf.len() + reclen) as u64 <= max_bytes {
                    let guest_ino = entry.guest_ino;

                    // Linux dirent64 layout:
                    // u64 d_ino
                    // u64 d_off
                    // u16 d_reclen
                    // u8  d_type
                    // char d_name[]
                    buf.extend_from_slice(&guest_ino.to_ne_bytes()); // d_ino
                    buf.extend_from_slice(&session.current_offset.to_ne_bytes()); // d_off
                    buf.extend_from_slice(&(reclen as u16).to_ne_bytes()); // d_reclen
                    buf.push(entry.d_type); // d_type
                    for chunk in name_crope.chunks() {
                        buf.extend_from_slice(chunk); // d_name (includes trailing '\0')
                    }

                    let current_len = buf.len();
                    buf.resize(word_align(current_len), 0);

                    consumed += 1;
                } else {
                    if buf.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "Buffer too small",
                        ));
                    }
                    break;
                }
            }

            session.cursor += consumed;
            if session.cursor >= session.entries.len() {
                session.is_exhausted = true;
            }
            let is_empty = buf.is_empty();
            debug!(
                tgid = key.tgid,
                fd = key.fd,
                returned_entries = consumed,
                total_entries = session.entries.len(),
                cursor = session.cursor,
                buf_size = buf.len(),
                is_exhausted = session.is_exhausted,
                "read_readdir_session result"
            );
            Ok((buf, is_empty && session.is_exhausted))
        } else {
            Ok((Vec::new(), true))
        }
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
