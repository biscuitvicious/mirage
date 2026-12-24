use nix::errno::Errno;
use std::{
    cell::RefMut,
    collections::HashMap,
    ffi::OsString,
    io, mem,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::Path,
};
use tracing::{debug, error};

use util::{err::IntoNixResult, mem::c_word_align};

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

    pub fn readdir(
        &self,
        guest_path: impl AsRef<Path>,
        cwd: impl AsRef<Path>,
    ) -> io::Result<Vec<DirEntry>> {
        let guest_path = guest_path.as_ref();
        let cwd = cwd.as_ref();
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

    #[cfg(test)]
    pub(super) fn read_readdir_session_vec(
        &self,
        key: ReaddirSessionKey,
        guest_path: impl AsRef<Path>,
        cwd: impl AsRef<Path>,
        max_bytes: u64,
    ) -> io::Result<Option<Vec<u8>>> {
        let mut out = None;
        let Ok(_) = self.read_readdir_session(
            key,
            guest_path,
            cwd,
            max_bytes,
            |chunk| -> Result<(), std::convert::Infallible> {
                out = Some(chunk.to_vec());
                Ok(())
            },
        )?;
        Ok(out)
    }

    /// Streams the next chunk of pre-serialized `linux_dirent64` records
    /// directly from the session buffer into `write` without allocating or
    /// copying, lazily populating the session from `(guest_path, cwd)` if it
    /// is missing or was rewound.
    ///
    /// Returns `Ok(Ok(Some(written)))` when a non-empty chunk was written,
    /// `Ok(Ok(None))` on EOF (without calling `write`), `Ok(Err(e))` if `write`
    /// fails (leaving the session offset unchanged), or `Err(InvalidInput)` if
    /// `max_bytes` is smaller than the next record.
    pub fn read_readdir_session<E>(
        &self,
        key: ReaddirSessionKey,
        guest_path: impl AsRef<Path>,
        cwd: impl AsRef<Path>,
        max_bytes: u64,
        write: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> io::Result<Result<Option<usize>, E>> {
        let mut session = self.ensure_session_populated(key, guest_path, cwd)?;
        let res = session.read_chunk(max_bytes, write)?;
        if let Ok(Some(written)) = res {
            debug!(
                tgid = key.tgid,
                fd = key.fd,
                buf_size = written,
                total_bytes = session.buf.len(),
                offset = session.offset,
                is_exhausted = session.is_exhausted(),
                "read_readdir_session result"
            );
        }
        Ok(res)
    }

    fn ensure_session_populated(
        &self,
        key: ReaddirSessionKey,
        guest_path: impl AsRef<Path>,
        cwd: impl AsRef<Path>,
    ) -> io::Result<RefMut<'_, ReaddirSession>> {
        if let Ok(session) = RefMut::filter_map(self.readdir_sessions.borrow_mut(), |sessions| {
            sessions.get_mut(&key).and_then(Option::as_mut)
        }) {
            return Ok(session);
        }

        let guest_path = guest_path.as_ref();
        let entries = self.readdir(guest_path, cwd).map_err(|e| {
            error!(
                tgid = key.tgid,
                fd = key.fd,
                path = %guest_path.display(),
                %e,
                "readdir failed during lazy population"
            );
            e
        })?;

        debug!(
            tgid = key.tgid,
            fd = key.fd,
            path = %guest_path.display(),
            entry_count = entries.len(),
            "Lazily populating readdir session (entries fresh at read time)"
        );

        let buf = DirentBuf::from_entries(&entries);
        Ok(RefMut::map(
            self.readdir_sessions.borrow_mut(),
            |sessions| {
                sessions
                    .entry(key)
                    .or_insert(None)
                    .insert(ReaddirSession { buf, offset: 0 })
            },
        ))
    }

    pub fn has_readdir_session(&self, key: ReaddirSessionKey) -> bool {
        let sessions = self.readdir_sessions.borrow();
        !sessions.is_empty() && sessions.contains_key(&key)
    }

    /// Seeks within a directory session using 1-based entry-index cookies
    /// matching the `d_off` values emitted by [`DirentBuf::from_entries`].
    pub fn seek_readdir_session(
        &self,
        key: ReaddirSessionKey,
        guest_path: impl AsRef<Path>,
        cwd: impl AsRef<Path>,
        offset: i64,
        whence: i32,
    ) -> Result<u64, Errno> {
        if !matches!(whence, libc::SEEK_SET | libc::SEEK_CUR | libc::SEEK_END) {
            return Err(Errno::EINVAL);
        }
        if whence == libc::SEEK_SET && offset < 0 {
            return Err(Errno::EINVAL);
        }

        // Fast paths that never populate or allocate.
        if whence == libc::SEEK_SET && offset == 0 {
            // POSIX rewinddir(): drop the buffered snapshot and store None so
            // the session stays tracked (subsequent SEEK_CUR(0) returns 0
            // instead of leaking the stale host FD offset) and the next read
            // refreshes the listing.
            self.readdir_sessions.borrow_mut().insert(key, None);
            return Ok(0);
        }
        if whence == libc::SEEK_CUR && offset == 0 {
            return Ok(self
                .readdir_sessions
                .borrow()
                .get(&key)
                .and_then(Option::as_ref)
                .map_or(0, |s| s.entry_index() as u64));
        }

        self.ensure_session_populated(key, guest_path, cwd)
            .into_nix()?
            .seek(offset, whence)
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

impl ReaddirSession {
    pub fn is_exhausted(&self) -> bool {
        self.offset >= self.buf.len()
    }

    pub fn entry_index(&self) -> usize {
        self.buf.entry_index_at(self.offset)
    }

    pub fn read_chunk<E>(
        &mut self,
        max_bytes: u64,
        write: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> io::Result<Result<Option<usize>, E>> {
        if self.is_exhausted() {
            return Ok(Ok(None));
        }

        let end = self.buf.next_chunk_end(self.offset, max_bytes);
        if end == self.offset {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Buffer too small",
            ));
        }

        if let Err(e) = write(&self.buf.as_bytes()[self.offset..end]) {
            return Ok(Err(e));
        }

        let written = end - self.offset;
        self.offset = end;
        Ok(Ok(Some(written)))
    }

    pub fn seek(&mut self, offset: i64, whence: i32) -> Result<u64, Errno> {
        let base = match whence {
            libc::SEEK_SET => 0,
            libc::SEEK_CUR => self.entry_index() as i64,
            libc::SEEK_END => self.buf.entry_index_at(self.buf.len()) as i64,
            _ => return Err(Errno::EINVAL),
        };
        let target = base
            .checked_add(offset)
            .filter(|&v| v >= 0)
            .ok_or(Errno::EINVAL)?;
        self.offset = self.buf.offset_at_entry(target as usize);
        Ok(target as u64)
    }
}

/// Contiguous, pre-serialized `linux_dirent64` wire buffer with 1-based
/// monotonic `d_off` values and 8-byte aligned records.
#[derive(Clone, Debug, Default)]
pub struct DirentBuf(Vec<u8>);

impl DirentBuf {
    pub fn from_entries(entries: &[DirEntry]) -> Self {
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
        Self(buf)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterates `(relative_start, reclen)` pairs for every record in `slice`.
    fn records_in(slice: &[u8]) -> impl Iterator<Item = (usize, usize)> + '_ {
        let mut pos = 0;
        std::iter::from_fn(move || {
            if pos >= slice.len() {
                return None;
            }
            let header =
                dirent64_header::from_bytes(&slice[pos..]).expect("truncated dirent64 header");
            let reclen = header.d_reclen as usize;
            debug_assert!(
                reclen >= c_word_align(mem::size_of::<dirent64_header>())
                    && pos + reclen <= slice.len()
            );
            let start = pos;
            pos += reclen;
            Some((start, reclen))
        })
    }

    pub fn entry_index_at(&self, limit: usize) -> usize {
        let limit = limit.min(self.0.len());
        Self::records_in(&self.0[..limit]).count()
    }

    pub fn offset_at_entry(&self, target_idx: usize) -> usize {
        Self::records_in(&self.0)
            .take(target_idx)
            .last()
            .map_or(0, |(start, reclen)| start + reclen)
    }

    pub fn next_chunk_end(&self, offset: usize, max_bytes: u64) -> usize {
        let tail = &self.0[offset..];
        if tail.len() as u64 <= max_bytes {
            return self.0.len();
        }
        let fit = Self::records_in(tail)
            .take_while(|&(start, reclen)| start as u64 + reclen as u64 <= max_bytes)
            .last()
            .map_or(0, |(start, reclen)| start + reclen);
        offset + fit
    }
}
