use std::{
    collections::HashSet,
    ffi::OsString,
    fs, io, mem,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use tempfile::TempDir;

use util::mem::c_word_align;

use crate::registry::ffi::dirent64_header;

use super::super::*;

const HEADER_SIZE: usize = mem::size_of::<dirent64_header>();

type ParsedDirent = (u64, i64, u16, u8, Vec<u8>);

fn parse_dirent64_buf(buf: &[u8]) -> Vec<ParsedDirent> {
    let mut entries = Vec::new();
    let mut offset = 0;

    while offset < buf.len() {
        let header = dirent64_header::from_bytes(&buf[offset..]).unwrap_or_else(|| {
            panic!(
                "truncated dirent64 header at offset {offset} (buf len {})",
                buf.len()
            )
        });
        let d_ino = header.d_ino;
        let d_off = header.d_off;
        let d_reclen = header.d_reclen;
        let d_type = header.d_type;

        let reclen = d_reclen as usize;
        assert!(reclen >= 24, "d_reclen too small: {reclen}");
        assert_eq!(reclen % 8, 0, "d_reclen not 8-byte aligned: {reclen}");
        assert!(
            offset + reclen <= buf.len(),
            "dirent64 entry extends past buffer end: offset={offset}, reclen={reclen}, buf_len={}",
            buf.len()
        );

        let tail = &buf[offset + HEADER_SIZE..offset + reclen];
        let nul_pos = tail
            .iter()
            .position(|&b| b == 0)
            .expect("d_name missing NUL terminator");
        let name = tail[..nul_pos].to_vec();
        assert!(
            tail[nul_pos..].iter().all(|&b| b == 0),
            "non-zero padding byte after NUL terminator in entry {name:?}"
        );

        entries.push((d_ino, d_off, d_reclen, d_type, name));
        offset += reclen;
    }

    assert_eq!(offset, buf.len());
    entries
}

fn make_entry(name: &str, guest_ino: u64, d_type: u8) -> DirEntry {
    DirEntry {
        name: OsString::from(name),
        d_type,
        host_dev: 1,
        host_ino: guest_ino,
        guest_ino,
    }
}

fn insert_populated_session(vfs: &VFS, key: ReaddirSessionKey, entries: Vec<DirEntry>) {
    let buf = super::super::readdir::serialize_dirent64(&entries);
    vfs.readdir_sessions
        .borrow_mut()
        .insert(key, ReaddirSession::Populated { buf, offset: 0 });
}

#[test]
fn test_readdir_session_wire_format_and_alignment_boundaries() -> io::Result<()> {
    let vfs = VFS::default();
    let key = ReaddirSessionKey { tgid: 10, fd: 3 };

    let entries: Vec<DirEntry> = (1..=17)
        .map(|len| {
            let name = "a".repeat(len);
            let d_type = if len % 2 == 0 { 4 } else { 8 };
            make_entry(&name, 1000 + len as u64, d_type)
        })
        .collect();

    // Explicitly check the critical 19+4=23->24 vs 19+5=24->32 boundary.
    assert_eq!(c_word_align(HEADER_SIZE + 4), 24);
    assert_eq!(c_word_align(HEADER_SIZE + 5), 32);

    insert_populated_session(&vfs, key, entries.clone());

    let (buf, eof) = vfs.read_readdir_session_vec(key, 4096)?;
    assert!(!eof, "non-empty read must report eof == false");

    let expected_total: usize = entries
        .iter()
        .map(|e| c_word_align(HEADER_SIZE + e.name.len()))
        .sum();
    assert_eq!(buf.len(), expected_total);

    let parsed = parse_dirent64_buf(&buf);
    assert_eq!(parsed.len(), entries.len());

    for (idx, (actual, expected)) in parsed.iter().zip(entries.iter()).enumerate() {
        let expected_reclen = c_word_align(HEADER_SIZE + expected.name.len()) as u16;
        assert_eq!(actual.0, expected.guest_ino);
        assert_eq!(actual.1, (idx + 1) as i64);
        assert_eq!(actual.2, expected_reclen);
        assert_eq!(actual.3, expected.d_type);
        assert_eq!(actual.4.as_slice(), expected.name.as_bytes());
    }

    let (tail_buf, tail_eof) = vfs.read_readdir_session_vec(key, 4096)?;
    assert!(tail_buf.is_empty());
    assert!(tail_eof);

    Ok(())
}

#[test]
fn test_readdir_session_chunked_pagination_and_eof() -> io::Result<()> {
    let vfs = VFS::default();
    let key = ReaddirSessionKey { tgid: 11, fd: 4 };

    let entries = vec![
        make_entry(".", 1, 4),               // 24
        make_entry("..", 2, 4),              // 24
        make_entry("alpha", 3, 8),           // 32 (19 + 5 = 24 -> 32)
        make_entry("beta.txt", 4, 8),        // 32 (19 + 8 = 27 -> 32)
        make_entry("gamma_long_name", 5, 8), // 40 (19 + 15 = 34 -> 40)
    ];

    insert_populated_session(&vfs, key, entries.clone());

    // Fits entries 0+1 (48), then entry 2 alone (32), then entry 3 alone (32),
    // then entry 4 alone (40).
    let max_bytes = 56;
    let mut collected = Vec::new();
    let mut chunk_sizes = Vec::new();

    loop {
        let (buf, eof) = vfs.read_readdir_session_vec(key, max_bytes)?;
        if eof {
            assert!(buf.is_empty(), "eof must only accompany an empty buffer");
            break;
        }
        assert!(!buf.is_empty());
        let parsed = parse_dirent64_buf(&buf);
        chunk_sizes.push(parsed.len());
        collected.extend(parsed);
        if collected.len() < entries.len() {
            assert!(matches!(
                vfs.readdir_sessions.borrow().get(&key),
                Some(ReaddirSession::Populated { .. })
            ));
        }
    }

    assert!(matches!(
        vfs.readdir_sessions.borrow().get(&key),
        Some(ReaddirSession::Exhausted)
    ));

    assert_eq!(chunk_sizes, vec![2, 1, 1, 1]);
    assert_eq!(collected.len(), entries.len());

    for (idx, (actual, expected)) in collected.iter().zip(entries.iter()).enumerate() {
        assert_eq!(actual.0, expected.guest_ino);
        assert_eq!(actual.1, (idx + 1) as i64);
        assert_eq!(actual.4.as_slice(), expected.name.as_bytes());
    }

    // Subsequent read remains EOF.
    let (buf_again, eof_again) = vfs.read_readdir_session_vec(key, max_bytes)?;
    assert!(buf_again.is_empty());
    assert!(eof_again);

    Ok(())
}

#[test]
fn test_readdir_session_exact_fit_and_one_byte_short() -> io::Result<()> {
    let vfs = VFS::default();
    let key = ReaddirSessionKey { tgid: 12, fd: 5 };
    let entry = make_entry("exact", 42, 8);
    let exact_size = c_word_align(HEADER_SIZE + entry.name.len());

    insert_populated_session(&vfs, key, vec![entry.clone()]);

    let err = vfs
        .read_readdir_session_vec(key, (exact_size - 1) as u64)
        .expect_err("buffer one byte short must fail with InvalidInput");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    {
        let sessions = vfs.readdir_sessions.borrow();
        assert!(matches!(
            sessions.get(&key),
            Some(ReaddirSession::Populated { offset: 0, .. })
        ));
    }

    let (buf, eof) = vfs.read_readdir_session_vec(key, exact_size as u64)?;
    assert!(!eof);
    assert_eq!(buf.len(), exact_size);
    assert!(matches!(
        vfs.readdir_sessions.borrow().get(&key),
        Some(ReaddirSession::Exhausted)
    ));

    let parsed = parse_dirent64_buf(&buf);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].0, 42);
    assert_eq!(parsed[0].1, 1);
    assert_eq!(parsed[0].2, exact_size as u16);
    assert_eq!(parsed[0].3, 8);
    assert_eq!(parsed[0].4.as_slice(), b"exact");

    Ok(())
}

#[test]
fn test_readdir_session_empty_entries_returns_eof_not_einval() -> io::Result<()> {
    let vfs = VFS::default();
    let key = ReaddirSessionKey { tgid: 13, fd: 6 };

    insert_populated_session(&vfs, key, Vec::new());

    let (buf, eof) = vfs.read_readdir_session_vec(key, 1)?;
    assert!(buf.is_empty());
    assert!(eof);

    let sessions = vfs.readdir_sessions.borrow();
    assert!(matches!(
        sessions.get(&key),
        Some(ReaddirSession::Exhausted)
    ));

    Ok(())
}

#[test]
fn test_readdir_session_missing_key_returns_eof() -> io::Result<()> {
    let vfs = VFS::default();
    let key = ReaddirSessionKey { tgid: 99, fd: 99 };

    let (buf, eof) = vfs.read_readdir_session_vec(key, 1024)?;
    assert!(buf.is_empty());
    assert!(eof);

    Ok(())
}

#[test]
fn test_readdir_session_lazy_population_and_snapshot() -> io::Result<()> {
    let mut vfs = VFS::default();
    let tmp = TempDir::new()?;
    fs::write(tmp.path().join("before.txt"), "1")?;

    vfs.add_mount(
        PathBuf::from("/work"),
        tmp.path().to_path_buf(),
        AccessMode::ReadOnly,
    );

    let key = ReaddirSessionKey { tgid: 14, fd: 7 };
    vfs.open_readdir_session(key, Path::new("/work"), Path::new("/"))?;
    assert!(matches!(
        vfs.readdir_sessions.borrow().get(&key),
        Some(ReaddirSession::Pending { .. })
    ));

    // Created after open, before first read -> must appear in the lazy snapshot.
    fs::write(tmp.path().join("after_open.txt"), "2")?;

    // Max entry size is c_word_align(19 + 14) = 40; two shortest entries (., ..)
    // require 24 + 24 = 48 > 40, so each call returns exactly one entry.
    let max_bytes = c_word_align(HEADER_SIZE + "after_open.txt".len()) as u64;
    let (first_buf, first_eof) = vfs.read_readdir_session_vec(key, max_bytes)?;
    assert!(!first_eof);
    assert!(matches!(
        vfs.readdir_sessions.borrow().get(&key),
        Some(ReaddirSession::Populated { .. })
    ));

    // Created after first read -> must NOT appear in the existing snapshot.
    fs::write(tmp.path().join("after_first_read.txt"), "3")?;

    let mut names = HashSet::new();
    for entry in parse_dirent64_buf(&first_buf) {
        names.insert(String::from_utf8(entry.4).unwrap());
    }

    loop {
        let (buf, eof) = vfs.read_readdir_session_vec(key, max_bytes)?;
        if eof {
            assert!(buf.is_empty());
            break;
        }
        for entry in parse_dirent64_buf(&buf) {
            names.insert(String::from_utf8(entry.4).unwrap());
        }
    }

    assert!(matches!(
        vfs.readdir_sessions.borrow().get(&key),
        Some(ReaddirSession::Exhausted)
    ));

    assert!(names.contains("."));
    assert!(names.contains(".."));
    assert!(names.contains("before.txt"));
    assert!(names.contains("after_open.txt"));
    assert!(!names.contains("after_first_read.txt"));

    Ok(())
}

#[test]
fn test_readdir_session_with_zero_copy_and_no_callback_on_eof_or_einval() -> io::Result<()> {
    let vfs = VFS::default();
    let key = ReaddirSessionKey { tgid: 15, fd: 8 };
    let entries = vec![
        make_entry(".", 1, 4),    // 24
        make_entry("..", 2, 4),   // 24
        make_entry("file", 3, 8), // 24
    ];
    let expected_bytes = super::super::readdir::serialize_dirent64(&entries);
    insert_populated_session(&vfs, key, entries);

    // Too small -> Err(InvalidInput) and callback must NOT be invoked.
    let mut called = false;
    let err = vfs
        .read_readdir_session(key, 10, |_| -> Result<(), ()> {
            called = true;
            Ok(())
        })
        .expect_err("buffer smaller than first entry must return InvalidInput");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert!(!called);

    // Drain in two chunks (48 then 24 bytes).
    let mut received = Vec::new();
    let (w1, eof1) = vfs
        .read_readdir_session(key, 50, |chunk| -> Result<(), std::convert::Infallible> {
            received.extend_from_slice(chunk);
            Ok(())
        })?
        .unwrap();
    assert_eq!(w1, 48);
    assert!(!eof1);

    let (w2, eof2) = vfs
        .read_readdir_session(key, 50, |chunk| -> Result<(), std::convert::Infallible> {
            received.extend_from_slice(chunk);
            Ok(())
        })?
        .unwrap();
    assert_eq!(w2, 24);
    assert!(!eof2);
    assert_eq!(received, expected_bytes);
    assert!(matches!(
        vfs.readdir_sessions.borrow().get(&key),
        Some(ReaddirSession::Exhausted)
    ));

    // EOF -> callback must NOT be invoked.
    let mut called_eof = false;
    let (w3, eof3) = vfs
        .read_readdir_session(key, 50, |_| -> Result<(), ()> {
            called_eof = true;
            Ok(())
        })?
        .unwrap();
    assert_eq!(w3, 0);
    assert!(eof3);
    assert!(!called_eof);

    Ok(())
}

#[test]
fn test_readdir_session_with_writer_error_preserves_offset() -> io::Result<()> {
    let vfs = VFS::default();
    let key = ReaddirSessionKey { tgid: 16, fd: 9 };
    let entries = vec![make_entry("only", 7, 8)];
    let expected_bytes = super::super::readdir::serialize_dirent64(&entries);
    insert_populated_session(&vfs, key, entries);

    let res = vfs.read_readdir_session(key, 1024, |_| Err("fault"))?;
    assert_eq!(res, Err("fault"));

    assert!(matches!(
        vfs.readdir_sessions.borrow().get(&key),
        Some(ReaddirSession::Populated { offset: 0, .. })
    ));

    let mut received = Vec::new();
    let (written, eof) = vfs
        .read_readdir_session(key, 1024, |chunk| -> Result<(), std::convert::Infallible> {
            received.extend_from_slice(chunk);
            Ok(())
        })?
        .unwrap();
    assert_eq!(written, expected_bytes.len());
    assert!(!eof);
    assert_eq!(received, expected_bytes);
    assert!(matches!(
        vfs.readdir_sessions.borrow().get(&key),
        Some(ReaddirSession::Exhausted)
    ));

    Ok(())
}
