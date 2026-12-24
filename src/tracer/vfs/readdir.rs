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

    #[cfg(test)]
    pub(super) fn read_readdir_session_vec(
        &self,
        key: ReaddirSessionKey,
        max_bytes: u64,
    ) -> io::Result<(Vec<u8>, bool)> {
        let mut out = Vec::new();
        let Ok((_, eof)) = self.read_readdir_session(
            key,
            max_bytes,
            |chunk| -> Result<(), std::convert::Infallible> {
                out = chunk.to_vec();
                Ok(())
            },
        )?;
        Ok((out, eof))
    }

    /// Streams the next chunk of pre-serialized `linux_dirent64` records
    /// directly from the session buffer into `write` without allocating or
    /// copying.
    ///
    /// Returns `Ok(Ok((written, eof)))` on success (`write` is not called when
    /// returning EOF with `written == 0`), `Ok(Err(e))` if `write` fails (in
    /// which case the session offset is left unchanged), or `Err(InvalidInput)`
    /// if `max_bytes` is smaller than the next record.
    pub fn read_readdir_session<E>(
        &self,
        key: ReaddirSessionKey,
        max_bytes: u64,
        write: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> io::Result<Result<(usize, bool), E>> {
        self.ensure_session_populated(key)?;

        let (written, new_offset) = {
            let sessions = self.readdir_sessions.borrow();
            let Some(ReaddirSession::Populated { buf, offset }) = sessions.get(&key) else {
                return Ok(Ok((0, true)));
            };

            if *offset >= buf.len() {
                drop(sessions);
                if let Some(session) = self.readdir_sessions.borrow_mut().get_mut(&key) {
                    *session = ReaddirSession::Exhausted;
                }
                return Ok(Ok((0, true)));
            }

            let end = next_chunk_end(buf, *offset, max_bytes);
            if end == *offset {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Buffer too small",
                ));
            }

            if let Err(e) = write(&buf[*offset..end]) {
                return Ok(Err(e));
            }

            (end - *offset, end)
        };

        let mut sessions = self.readdir_sessions.borrow_mut();
        if let Some(session) = sessions.get_mut(&key)
            && let ReaddirSession::Populated { buf, offset } = session
        {
            *offset = new_offset;
            let total_bytes = buf.len();
            let is_exhausted = new_offset >= total_bytes;
            if is_exhausted {
                *session = ReaddirSession::Exhausted;
            }

            debug!(
                tgid = key.tgid,
                fd = key.fd,
                buf_size = written,
                total_bytes,
                offset = new_offset,
                is_exhausted,
                "read_readdir_session result"
            );
        }

        Ok(Ok((written, false)))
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

        let buf = serialize_dirent64(&entries);
        let state = if buf.is_empty() {
            ReaddirSession::Exhausted
        } else {
            ReaddirSession::Populated { buf, offset: 0 }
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

/// Serializes directory entries into a contiguous `linux_dirent64` wire buffer
/// with 1-based monotonic `d_off` values and 8-byte aligned records.
pub(super) fn serialize_dirent64(entries: &[DirEntry]) -> Vec<u8> {
    // Directory entries are a snapshot at open time - we don't filter or
    // reconcile changes that happened after the directory was opened.
    // This matches the semantics of readdir on any filesystem.
    let header_size = mem::size_of::<dirent64_header>();
    let total_size: usize = entries
        .iter()
        .map(|entry| c_word_align(header_size + entry.name.len()))
        .sum();

    let mut buf = Vec::with_capacity(total_size);
    for (idx, entry) in entries.iter().enumerate() {
        let size = c_word_align(header_size + entry.name.len());
        let header = dirent64_header {
            d_ino: entry.guest_ino,
            d_off: (idx + 1) as i64,
            d_reclen: size as u16,
            d_type: entry.d_type,
        };

        buf.extend_from_slice(header.as_bytes());
        buf.extend_from_slice(entry.name.as_bytes());
        buf.resize(c_word_align(buf.len()), 0);
    }

    debug_assert_eq!(buf.len(), total_size);
    buf
}

fn next_chunk_end(buf: &[u8], offset: usize, max_bytes: u64) -> usize {
    if (buf.len() - offset) as u64 <= max_bytes {
        return buf.len();
    }

    let mut pos = offset;
    while pos < buf.len() {
        let header = dirent64_header::from_bytes(&buf[pos..]).expect("truncated dirent64 header");
        let reclen = header.d_reclen as usize;
        debug_assert!(
            reclen >= c_word_align(mem::size_of::<dirent64_header>()) && pos + reclen <= buf.len()
        );

        if (pos - offset) as u64 + reclen as u64 > max_bytes {
            break;
        }
        pos += reclen;
    }

    pos
}
