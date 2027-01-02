use nix::errno::Errno;
use std::{
    collections::HashMap,
    ffi::OsString,
    io, mem,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::Path,
};
use tracing::{debug, error};

use util::{err::IntoNixResult, mem::c_word_align};

use crate::{
    registry::ffi::{dirent_header, dirent64_header},
    tracer::vfs::DirentFormat::{Dirent, Dirent64},
};

use super::{DirEntry, Intent, Links, ReaddirSession, ReaddirSessionHandle, VFS};

/// Maps a Unix `FileType` to the Linux `d_type` constant (`DT_*`).
pub(super) fn file_type_to_d_type(ft: std::fs::FileType) -> u8 {
    use std::os::unix::fs::FileTypeExt;
    if ft.is_dir() {
        libc::DT_DIR
    } else if ft.is_file() {
        libc::DT_REG
    } else if ft.is_symlink() {
        libc::DT_LNK
    } else if ft.is_fifo() {
        libc::DT_FIFO
    } else if ft.is_socket() {
        libc::DT_SOCK
    } else if ft.is_char_device() {
        libc::DT_CHR
    } else if ft.is_block_device() {
        libc::DT_BLK
    } else {
        libc::DT_UNKNOWN
    }
}

impl VFS {
    /// Deterministic synthetic inode number for virtual ancestor directories
    /// (shared across `stat`, `fstat`, `statx`, and `readdir`).
    pub fn virtual_dir_inode(guest_path: &Path) -> u64 {
        let normalized = super::normalize_path(guest_path);
        (Self::fnv1a_hash(normalized.as_os_str().as_bytes()) % 0x000F_FFFF_FFFF_FFFF)
            | 0x0000_0800_0000_0000
    }

    /// Returns `true` if `guest_path` resolves to a directory (real or virtual
    /// ancestor) in the VFS.
    pub fn is_dir_path(&self, guest_path: impl AsRef<Path>, cwd: impl AsRef<Path>) -> bool {
        self.view(super::VfsCaller::current())
            .is_dir_path(guest_path, cwd)
    }

    pub fn readdir(
        &self,
        guest_path: impl AsRef<Path>,
        cwd: impl AsRef<Path>,
    ) -> io::Result<Vec<DirEntry>> {
        self.view(super::VfsCaller::current())
            .readdir(guest_path, cwd)
    }
}

impl super::VfsView<&VFS> {
    pub(super) fn is_dir_path_inner(
        &self,
        guest_path: impl AsRef<Path>,
        cwd: impl AsRef<Path>,
    ) -> bool {
        match self.resolve(
            guest_path.as_ref(),
            Intent::Read,
            Links::Follow,
            cwd.as_ref(),
        ) {
            Ok(res) => match res.backing {
                super::HostBacking::Virtual(v) => v.is_dir(),
                super::HostBacking::Host(hp) => std::fs::metadata(hp).is_ok_and(|m| m.is_dir()),
            },
            _ => false,
        }
    }

    fn dir_inode(&self, guest_path: &Path, cwd: &Path) -> u64 {
        if let Ok(res) = self.resolve(guest_path, Intent::Read, Links::Follow, cwd)
            && let Some(hp) = res.host_path()
            && let Ok(meta) = std::fs::metadata(hp)
        {
            return self.vfs.get_guest_inode(meta.dev(), meta.ino());
        }
        VFS::virtual_dir_inode(guest_path)
    }
}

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
}

impl super::VfsView<&VFS> {
    pub(super) fn readdir_inner(
        &self,
        guest_path: impl AsRef<Path>,
        cwd: impl AsRef<Path>,
    ) -> io::Result<Vec<DirEntry>> {
        let guest_path = guest_path.as_ref();
        let cwd = cwd.as_ref();
        let start = std::time::Instant::now();
        let span = tracing::debug_span!("readdir", path = %guest_path.display());
        let _enter = span.enter();

        let normalized_input = super::normalize_path(guest_path);

        // First resolve the guest_path: propagate ENOENT/ENOTDIR/EACCES
        // instead of silently returning fake `.`/`..` or leaking whiteouted
        // lower layers.
        let resolved = match self.resolve(&normalized_input, Intent::Read, Links::Follow, cwd) {
            Ok(res) => res,
            Err(e) => return self.vfs.stats.lock().vfs.readdir.record(Err(e), start),
        };

        let resolved_guest_path = super::normalize_path(&resolved.guest_path);
        let dir_host_path = if let Some(hp) = resolved.host_path() {
            match std::fs::metadata(hp) {
                Ok(meta) if !meta.is_dir() => {
                    return self
                        .vfs
                        .stats
                        .lock()
                        .vfs
                        .readdir
                        .record(Err(io::Error::from_raw_os_error(libc::ENOTDIR)), start);
                }
                Ok(_) => Some(hp.to_path_buf()),
                Err(e) => return self.vfs.stats.lock().vfs.readdir.record(Err(e), start),
            }
        } else if resolved.virtual_entry().is_some_and(|v| !v.is_dir()) {
            return self
                .vfs
                .stats
                .lock()
                .vfs
                .readdir
                .record(Err(io::Error::from_raw_os_error(libc::ENOTDIR)), start);
        } else {
            None
        };

        let mut entries = HashMap::new();
        let mut whiteouts = std::collections::HashSet::new();

        let dot_ino = self.dir_inode(&resolved_guest_path, cwd);
        entries.insert(
            OsString::from("."),
            DirEntry {
                name: OsString::from("."),
                d_type: libc::DT_DIR,
                host_dev: 0,
                host_ino: 0,
                guest_ino: dot_ino,
            },
        );

        let parent_guest = resolved_guest_path.parent().unwrap_or(Path::new("/"));
        let dotdot_ino = self.dir_inode(parent_guest, cwd);
        entries.insert(
            OsString::from(".."),
            DirEntry {
                name: OsString::from(".."),
                d_type: libc::DT_DIR,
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
                    Ok(filetype) => file_type_to_d_type(filetype),
                    Err(_) => continue, // Skip entries we can't determine the type of
                };

                let host_dev = meta.dev();
                let host_ino = meta.ino();
                let guest_ino = self.vfs.get_guest_inode(host_dev, host_ino);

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

        // 2. Overlay injection or virtual directory entries — delegate to the
        //    filesystem's own hooks.
        if let Some(entry) = self.vfs.find_mount(&resolved_guest_path) {
            let prefix = entry.mount_point();
            let sub = resolved_guest_path.strip_prefix(prefix).unwrap();
            if resolved.is_virtual()
                && let Some(ventries) = entry.virtual_readdir(sub)
            {
                for ve in ventries {
                    entries.insert(ve.name.clone(), ve);
                }
            } else {
                let get_inode = |dev: u64, ino: u64| self.vfs.get_guest_inode(dev, ino);
                entry.inject_readdir(sub, &mut entries, &mut whiteouts, &get_inode);
            }
        }

        // Active (unshadowed) child mount points and virtual ancestors.
        for m in self.vfs.mount_stack.active_filesystems() {
            if let Ok(rel) = m.mount_point().strip_prefix(&resolved_guest_path)
                && !rel.as_os_str().is_empty()
                && let Some(comp) = rel.components().next()
                && let std::path::Component::Normal(c) = comp
            {
                let name = c.to_os_string();
                let child_guest = resolved_guest_path.join(&name);
                let is_direct_mount = child_guest == m.mount_point();

                if is_direct_mount {
                    if !m.is_present() {
                        entries.remove(&name);
                        continue;
                    }
                    // Direct child mount (directory OR file/FIFO/socket bind):
                    // always override any shadowed host entry with the mount's
                    // real `d_type` and `d_ino`.
                    let (d_type, host_dev, host_ino, guest_ino) =
                        match self.resolve(&child_guest, Intent::Read, Links::Stop, cwd) {
                            Ok(res) => match &res.backing {
                                super::HostBacking::Host(hp) => {
                                    if let Ok(meta) = std::fs::symlink_metadata(hp) {
                                        let dev = meta.dev();
                                        let ino = meta.ino();
                                        (
                                            file_type_to_d_type(meta.file_type()),
                                            dev,
                                            ino,
                                            self.vfs.get_guest_inode(dev, ino),
                                        )
                                    } else {
                                        (libc::DT_DIR, 0, 0, VFS::virtual_dir_inode(&child_guest))
                                    }
                                }
                                super::HostBacking::Virtual(v) => (
                                    v.d_type(),
                                    0,
                                    0,
                                    v.ino
                                        .unwrap_or_else(|| VFS::virtual_dir_inode(&child_guest)),
                                ),
                            },
                            _ => (libc::DT_DIR, 0, 0, VFS::virtual_dir_inode(&child_guest)),
                        };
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
                } else if m.is_present() && !entries.contains_key(&name) {
                    let guest_ino = self.dir_inode(&child_guest, cwd);
                    entries.insert(
                        name.clone(),
                        DirEntry {
                            name,
                            d_type: libc::DT_DIR,
                            host_dev: 0,
                            host_ino: 0,
                            guest_ino,
                        },
                    );
                }
            }
        }

        if self.vfs.has_virtual_unix_sockets() {
            for entry in entries.values_mut() {
                if entry.d_type == libc::DT_REG
                    && self
                        .vfs
                        .is_virtual_unix_socket(entry.host_dev, entry.host_ino)
                {
                    entry.d_type = libc::DT_SOCK;
                }
            }
        }

        let mut list: Vec<DirEntry> = entries.into_values().collect();
        // Deterministic ordering: `.`, `..`, then lexicographical by raw bytes
        // so `rewinddir` + saved `telldir` cookies stay stable on unmodified dirs.
        list.sort_by(|a, b| {
            let rank = |n: &[u8]| match n {
                b"." => 0u8,
                b".." => 1u8,
                _ => 2u8,
            };
            let ab = a.name.as_bytes();
            let bb = b.name.as_bytes();
            rank(ab).cmp(&rank(bb)).then_with(|| ab.cmp(bb))
        });

        let result = Ok(list);
        self.vfs.stats.lock().vfs.readdir.record(result, start)
    }
}

impl VFS {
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
        handle: &ReaddirSessionHandle,
        guest_path: impl AsRef<Path>,
        cwd: impl AsRef<Path>,
        max_bytes: u64,
    ) -> nix::Result<Option<Vec<u8>>> {
        let mut out = None;
        self.read_readdir_session(
            handle,
            guest_path,
            cwd,
            max_bytes,
            DirentFormat::Dirent64,
            |chunk| {
                out = Some(chunk.to_vec());
                Ok(())
            },
        )?;
        Ok(out)
    }

    /// Streams the next chunk of pre-serialized directory records in `format`
    /// directly from the session buffer into `write` without allocating or
    /// copying, lazily populating the session from `(guest_path, cwd)` if it
    /// is missing or was rewound.
    ///
    /// Returns `Ok(Some(written))` when a non-empty chunk was written,
    /// `Ok(None)` on EOF (without calling `write`), `Err(Errno::EINVAL)` if
    /// `max_bytes` is smaller than the next record, or any `Errno` returned by
    /// `readdir` or `write` (leaving the session offset unchanged).
    pub fn read_readdir_session(
        &self,
        handle: &ReaddirSessionHandle,
        guest_path: impl AsRef<Path>,
        cwd: impl AsRef<Path>,
        max_bytes: u64,
        format: DirentFormat,
        write: impl FnOnce(&[u8]) -> nix::Result<()>,
    ) -> nix::Result<Option<usize>> {
        self.view(super::VfsCaller::current())
            .read_readdir_session(handle, guest_path, cwd, max_bytes, format, write)
    }

    pub fn seek_readdir_session(
        &self,
        handle: &ReaddirSessionHandle,
        guest_path: impl AsRef<Path>,
        cwd: impl AsRef<Path>,
        offset: i64,
        whence: i32,
    ) -> Result<u64, Errno> {
        self.view(super::VfsCaller::current())
            .seek_readdir_session(handle, guest_path, cwd, offset, whence)
    }
}

impl super::VfsView<&VFS> {
    pub(super) fn read_readdir_session_inner(
        &self,
        handle: &ReaddirSessionHandle,
        guest_path: impl AsRef<Path>,
        cwd: impl AsRef<Path>,
        max_bytes: u64,
        format: DirentFormat,
        write: impl FnOnce(&[u8]) -> nix::Result<()>,
    ) -> nix::Result<Option<usize>> {
        self.ensure_session_populated(handle, guest_path, cwd, format)?;
        let mut guard = handle.lock();
        let session = guard.as_mut().expect("ensure_session_populated set Some");
        session.buf.ensure_format(format);
        let written = session.write_max_chunk(max_bytes, write)?;
        if let Some(written) = written {
            debug!(
                ?format,
                buf_size = written,
                total_bytes = session.buf.len(),
                offset = session.offset,
                is_exhausted = session.is_exhausted(),
                "read_readdir_session result"
            );
        }
        Ok(written)
    }

    fn ensure_session_populated(
        &self,
        handle: &ReaddirSessionHandle,
        guest_path: impl AsRef<Path>,
        cwd: impl AsRef<Path>,
        format: DirentFormat,
    ) -> nix::Result<()> {
        if handle.lock().is_some() {
            return Ok(());
        }

        let guest_path = guest_path.as_ref();
        let entries = self
            .readdir(guest_path, cwd)
            .map_err(|e| {
                error!(
                    path = %guest_path.display(),
                    %e,
                    "readdir failed during lazy population"
                );
                e
            })
            .into_nix()?;

        debug!(
            path = %guest_path.display(),
            ?format,
            entry_count = entries.len(),
            "Lazily populating readdir session (entries fresh at read time)"
        );

        let buf = DirentBuf::from_entries(&entries, format);
        *handle.lock() = Some(ReaddirSession {
            buf,
            offset: 0,
            past_eof_pos: None,
        });
        Ok(())
    }

    /// Seeks within a directory session using 1-based entry-index cookies
    /// matching the `d_off` values emitted by [`DirentBuf::from_entries`].
    pub(super) fn seek_readdir_session_inner(
        &self,
        handle: &ReaddirSessionHandle,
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
            // POSIX rewinddir(): drop the buffered snapshot so subsequent
            // SEEK_CUR(0) returns 0 and the next read refreshes the listing.
            *handle.lock() = None;
            return Ok(0);
        }
        if whence == libc::SEEK_CUR && offset == 0 {
            return Ok(handle.lock().as_ref().map_or(0, |s| s.logical_pos()));
        }

        self.ensure_session_populated(handle, guest_path, cwd, DirentFormat::default())?;
        handle
            .lock()
            .as_mut()
            .expect("ensure_session_populated set Some")
            .seek(offset, whence)
    }
}

impl ReaddirSession {
    pub fn is_exhausted(&self) -> bool {
        self.offset >= self.buf.len()
    }

    pub fn entry_index(&self) -> usize {
        self.buf.entry_index_at(self.offset)
    }

    pub fn logical_pos(&self) -> u64 {
        self.past_eof_pos
            .unwrap_or_else(|| self.entry_index() as u64)
    }

    pub fn write_max_chunk(
        &mut self,
        max_bytes: u64,
        write: impl FnOnce(&[u8]) -> nix::Result<()>,
    ) -> nix::Result<Option<usize>> {
        if self.is_exhausted() {
            return Ok(None);
        }

        let end = self.buf.next_chunk_end(self.offset, max_bytes);
        if end == self.offset {
            return Err(Errno::EINVAL);
        }

        let chunk = &self.buf.as_bytes()[self.offset..end];
        write(chunk)?;

        self.offset = end;
        self.past_eof_pos = None;
        Ok(Some(chunk.len()))
    }

    pub fn seek(&mut self, offset: i64, whence: i32) -> Result<u64, Errno> {
        let total = self.buf.entry_index_at(self.buf.len()) as u64;
        let base = match whence {
            libc::SEEK_SET => 0i64,
            libc::SEEK_CUR => self.logical_pos() as i64,
            libc::SEEK_END => total as i64,
            _ => return Err(Errno::EINVAL),
        };
        let target = base
            .checked_add(offset)
            .filter(|&v| v >= 0)
            .ok_or(Errno::EINVAL)? as u64;
        self.offset = self.buf.offset_at_entry(target as usize);
        self.past_eof_pos = (target > total).then_some(target);
        Ok(target)
    }
}

/// Wire format stored inside a [`DirentBuf`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DirentFormat {
    /// `struct linux_dirent64` (`getdents64`).
    #[default]
    Dirent64,
    /// Legacy `struct linux_dirent` (`getdents` on `x86_64`).
    Dirent,
}

/// Contiguous, pre-serialized directory entry wire buffer with 1-based
/// monotonic `d_off` values and 8-byte aligned records.
#[derive(Clone, Debug, Default)]
pub struct DirentBuf {
    buf: Vec<u8>,
    format: DirentFormat,
}

impl DirentBuf {
    pub fn from_entries(entries: &[DirEntry], format: DirentFormat) -> Self {
        // Directory entries are a snapshot at open time - we don't filter or
        // reconcile changes that happened after the directory was opened.
        // This matches the semantics of readdir on any filesystem.
        //
        // Because `word_align(19 + namlen + 1) == word_align(18 + namlen + 2)`,
        // both `Dirent64` and `Dirent` produce identical record sizes and
        // `[0..18]` headers (`d_ino`, `d_off`, `d_reclen`).
        let header_size = match format {
            Dirent64 => mem::size_of::<dirent64_header>(),
            Dirent => mem::size_of::<dirent_header>(),
        };
        let trailing_size = match format {
            Dirent64 => 0,
            Dirent => 1,
        };
        let size = |entry: &DirEntry| c_word_align(header_size + entry.name.len() + trailing_size);
        let total_size: usize = entries.iter().map(&size).sum();

        let mut buf = Vec::with_capacity(total_size);
        for (idx, entry) in entries.iter().enumerate() {
            let record_start = buf.len();
            let c_size = size(entry);
            let d_ino = entry.guest_ino;
            let d_off = (idx + 1) as i64;
            let d_reclen = c_size as u16;

            match format {
                Dirent64 => {
                    let header = dirent64_header {
                        d_ino,
                        d_off,
                        d_reclen,
                        d_type: entry.d_type,
                    };

                    buf.extend_from_slice(header.as_bytes());
                    buf.extend_from_slice(entry.name.as_bytes());
                    buf.resize(record_start + c_size, 0);
                }
                Dirent => {
                    let header = dirent_header {
                        d_ino,
                        d_off,
                        d_reclen,
                    };

                    buf.extend_from_slice(header.as_bytes());
                    buf.extend_from_slice(entry.name.as_bytes());
                    buf.resize(record_start + c_size - 1, 0);
                    buf.push(entry.d_type);
                }
            }
        }

        debug_assert_eq!(buf.len(), total_size);
        Self { buf, format }
    }

    pub fn format(&self) -> DirentFormat {
        self.format
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Ensures the buffered records are encoded in `target`, rotating each
    /// record's tail in place (zero allocation) if the session was previously
    /// populated in the other format.
    pub fn ensure_format(&mut self, target: DirentFormat) {
        if self.format == target {
            return;
        }

        let mut pos = 0;
        while pos < self.buf.len() {
            let header =
                dirent_header::from_bytes(&self.buf[pos..]).expect("truncated dirent header");
            let reclen = header.d_reclen as usize;
            debug_assert!(
                reclen >= c_word_align(mem::size_of::<dirent64_header>())
                    && pos + reclen <= self.buf.len()
            );
            let tail = &mut self.buf[pos + 18..pos + reclen];
            match target {
                Dirent => tail.rotate_left(1),
                Dirent64 => tail.rotate_right(1),
            }
            pos += reclen;
        }
        self.format = target;
    }

    /// Iterates `(relative_start, reclen)` pairs for every record in `slice`.
    fn records_in(slice: &[u8]) -> impl Iterator<Item = (usize, usize)> + '_ {
        let mut pos = 0;
        std::iter::from_fn(move || {
            if pos >= slice.len() {
                return None;
            }
            let header = dirent_header::from_bytes(&slice[pos..]).expect("truncated dirent header");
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
        let limit = limit.min(self.buf.len());
        Self::records_in(&self.buf[..limit]).count()
    }

    pub fn offset_at_entry(&self, target_idx: usize) -> usize {
        Self::records_in(&self.buf)
            .take(target_idx)
            .last()
            .map_or(0, |(start, reclen)| start + reclen)
    }

    pub fn next_chunk_end(&self, offset: usize, max_bytes: u64) -> usize {
        let tail = &self.buf[offset..];
        if tail.len() as u64 <= max_bytes {
            return self.buf.len();
        }
        let fit = Self::records_in(tail)
            .take_while(|&(start, reclen)| start as u64 + reclen as u64 <= max_bytes)
            .last()
            .map_or(0, |(start, reclen)| start + reclen);
        offset + fit
    }
}
