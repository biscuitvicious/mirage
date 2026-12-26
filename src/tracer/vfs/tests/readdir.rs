use std::{
    collections::HashSet, ffi::OsString, fs, io, mem, os::unix::ffi::OsStrExt, path::PathBuf,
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
    let buf = DirentBuf::from_entries(&entries, DirentFormat::Dirent64);
    vfs.readdir_sessions.borrow_mut().insert(
        key,
        Some(ReaddirSession {
            buf,
            offset: 0,
            past_eof_pos: None,
        }),
    );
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

    let buf = vfs
        .read_readdir_session_vec(key, "/work", "/", 4096)?
        .expect("non-empty read must return Some");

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

    assert!(
        vfs.read_readdir_session_vec(key, "/work", "/", 4096)?
            .is_none()
    );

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

    while let Some(buf) = vfs.read_readdir_session_vec(key, "/work", "/", max_bytes)? {
        assert!(!buf.is_empty());
        let parsed = parse_dirent64_buf(&buf);
        chunk_sizes.push(parsed.len());
        collected.extend(parsed);
        if collected.len() < entries.len() {
            assert!(matches!(
                vfs.readdir_sessions.borrow().get(&key),
                Some(Some(ReaddirSession { .. }))
            ));
        }
    }

    assert!(matches!(
        vfs.readdir_sessions.borrow().get(&key),
        Some(Some(ReaddirSession { buf, offset, .. })) if *offset == buf.len()
    ));

    assert_eq!(chunk_sizes, vec![2, 1, 1, 1]);
    assert_eq!(collected.len(), entries.len());

    for (idx, (actual, expected)) in collected.iter().zip(entries.iter()).enumerate() {
        assert_eq!(actual.0, expected.guest_ino);
        assert_eq!(actual.1, (idx + 1) as i64);
        assert_eq!(actual.4.as_slice(), expected.name.as_bytes());
    }

    // Subsequent read remains EOF.
    assert!(
        vfs.read_readdir_session_vec(key, "/work", "/", max_bytes)?
            .is_none()
    );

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
        .read_readdir_session_vec(key, "/work", "/", (exact_size - 1) as u64)
        .expect_err("buffer one byte short must fail with EINVAL");
    assert_eq!(err, nix::errno::Errno::EINVAL);

    {
        let sessions = vfs.readdir_sessions.borrow();
        assert!(matches!(
            sessions.get(&key),
            Some(Some(ReaddirSession { offset: 0, .. }))
        ));
    }

    let buf = vfs
        .read_readdir_session_vec(key, "/work", "/", exact_size as u64)?
        .expect("exact-fit read must return Some");
    assert_eq!(buf.len(), exact_size);
    assert!(matches!(
        vfs.readdir_sessions.borrow().get(&key),
        Some(Some(ReaddirSession { buf, offset, .. })) if *offset == buf.len()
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

    assert!(
        vfs.read_readdir_session_vec(key, "/work", "/", 1)?
            .is_none()
    );

    let sessions = vfs.readdir_sessions.borrow();
    assert!(matches!(
        sessions.get(&key),
        Some(Some(ReaddirSession { buf, offset, .. })) if *offset == buf.len()
    ));

    Ok(())
}

#[test]
fn test_readdir_session_fresh_key_populates_and_reaches_eof() -> io::Result<()> {
    let mut vfs = VFS::default();
    let tmp = TempDir::new()?;
    vfs.add_mount(
        PathBuf::from("/work"),
        tmp.path().to_path_buf(),
        AccessMode::ReadOnly,
    );

    let key = ReaddirSessionKey { tgid: 99, fd: 99 };
    assert!(!vfs.has_readdir_session(key));

    let buf = vfs
        .read_readdir_session_vec(key, "/work", "/", 1024)?
        .expect("fresh session must populate on first read");
    let parsed = parse_dirent64_buf(&buf);
    let names: HashSet<&[u8]> = parsed.iter().map(|e| e.4.as_slice()).collect();
    assert!(names.contains(b".".as_slice()));
    assert!(names.contains(b"..".as_slice()));
    assert!(
        vfs.read_readdir_session_vec(key, "/work", "/", 1024)?
            .is_none()
    );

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
    assert!(!vfs.has_readdir_session(key));

    // Created before first read -> must appear in the snapshot.
    fs::write(tmp.path().join("after_open.txt"), "2")?;

    // Max entry size is c_word_align(19 + 14) = 40; two shortest entries (., ..)
    // require 24 + 24 = 48 > 40, so each call returns exactly one entry.
    let max_bytes = c_word_align(HEADER_SIZE + "after_open.txt".len()) as u64;
    let first_buf = vfs
        .read_readdir_session_vec(key, "/work", "/", max_bytes)?
        .expect("first read must return Some");
    assert!(matches!(
        vfs.readdir_sessions.borrow().get(&key),
        Some(Some(ReaddirSession { .. }))
    ));

    // Created after first read -> must NOT appear in the existing snapshot.
    fs::write(tmp.path().join("after_first_read.txt"), "3")?;

    let mut names = HashSet::new();
    for entry in parse_dirent64_buf(&first_buf) {
        names.insert(String::from_utf8(entry.4).unwrap());
    }

    while let Some(buf) = vfs.read_readdir_session_vec(key, "/work", "/", max_bytes)? {
        for entry in parse_dirent64_buf(&buf) {
            names.insert(String::from_utf8(entry.4).unwrap());
        }
    }

    assert!(matches!(
        vfs.readdir_sessions.borrow().get(&key),
        Some(Some(ReaddirSession { buf, offset, .. })) if *offset == buf.len()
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
    let expected_bytes = DirentBuf::from_entries(&entries, DirentFormat::Dirent64);
    insert_populated_session(&vfs, key, entries);

    // Too small -> Err(EINVAL) and callback must NOT be invoked.
    let mut called = false;
    let err = vfs
        .read_readdir_session(key, "/work", "/", 10, DirentFormat::Dirent64, |_| {
            called = true;
            Ok(())
        })
        .expect_err("buffer smaller than first entry must return EINVAL");
    assert_eq!(err, nix::errno::Errno::EINVAL);
    assert!(!called);

    // Drain in two chunks (48 then 24 bytes).
    let mut received = Vec::new();
    let w1 = vfs.read_readdir_session(key, "/work", "/", 50, DirentFormat::Dirent64, |chunk| {
        received.extend_from_slice(chunk);
        Ok(())
    })?;
    assert_eq!(w1, Some(48));

    let w2 = vfs.read_readdir_session(key, "/work", "/", 50, DirentFormat::Dirent64, |chunk| {
        received.extend_from_slice(chunk);
        Ok(())
    })?;
    assert_eq!(w2, Some(24));
    assert_eq!(received, expected_bytes.as_bytes());
    assert!(matches!(
        vfs.readdir_sessions.borrow().get(&key),
        Some(Some(ReaddirSession { buf, offset, .. })) if *offset == buf.len()
    ));

    // EOF -> callback must NOT be invoked.
    let mut called_eof = false;
    let w3 = vfs.read_readdir_session(key, "/work", "/", 50, DirentFormat::Dirent64, |_| {
        called_eof = true;
        Ok(())
    })?;
    assert_eq!(w3, None);
    assert!(!called_eof);

    Ok(())
}

#[test]
fn test_readdir_session_with_writer_error_preserves_offset() -> io::Result<()> {
    let vfs = VFS::default();
    let key = ReaddirSessionKey { tgid: 16, fd: 9 };
    let entries = vec![make_entry("only", 7, 8)];
    let expected_bytes = DirentBuf::from_entries(&entries, DirentFormat::Dirent64);
    insert_populated_session(&vfs, key, entries);

    let res = vfs.read_readdir_session(key, "/work", "/", 1024, DirentFormat::Dirent64, |_| {
        Err(nix::errno::Errno::EFAULT)
    });
    assert_eq!(res, Err(nix::errno::Errno::EFAULT));

    assert!(matches!(
        vfs.readdir_sessions.borrow().get(&key),
        Some(Some(ReaddirSession { offset: 0, .. }))
    ));

    let mut received = Vec::new();
    let written =
        vfs.read_readdir_session(key, "/work", "/", 1024, DirentFormat::Dirent64, |chunk| {
            received.extend_from_slice(chunk);
            Ok(())
        })?;
    assert_eq!(written, Some(expected_bytes.len()));
    assert_eq!(received, expected_bytes.as_bytes());
    assert!(matches!(
        vfs.readdir_sessions.borrow().get(&key),
        Some(Some(ReaddirSession { buf, offset, .. })) if *offset == buf.len()
    ));

    Ok(())
}

#[test]
fn test_readdir_session_seek_rewind_refreshes_snapshot() -> io::Result<()> {
    let mut vfs = VFS::default();
    let tmp = TempDir::new()?;
    fs::write(tmp.path().join("first.txt"), "1")?;

    vfs.add_mount(
        PathBuf::from("/work"),
        tmp.path().to_path_buf(),
        AccessMode::ReadOnly,
    );

    let key = ReaddirSessionKey { tgid: 20, fd: 3 };

    // Drain initial snapshot.
    let mut before = HashSet::new();
    while let Some(buf) = vfs.read_readdir_session_vec(key, "/work", "/", 4096)? {
        for entry in parse_dirent64_buf(&buf) {
            before.insert(String::from_utf8(entry.4).unwrap());
        }
    }
    assert!(before.contains("first.txt"));

    // Create a new file and rewind via SEEK_SET(0): session must stay registered
    // in Rewound state so SEEK_CUR(0) returns 0 instead of passing through to a
    // stale host FD offset, and the next read refreshes the snapshot.
    fs::write(tmp.path().join("added.txt"), "2")?;
    assert_eq!(
        vfs.seek_readdir_session(key, "/work", "/", 0, libc::SEEK_SET),
        Ok(0)
    );
    assert!(vfs.has_readdir_session(key));
    assert!(matches!(
        vfs.readdir_sessions.borrow().get(&key),
        Some(None)
    ));
    assert_eq!(
        vfs.seek_readdir_session(key, "/work", "/", 0, libc::SEEK_CUR),
        Ok(0)
    );

    let mut after = HashSet::new();
    while let Some(buf) = vfs.read_readdir_session_vec(key, "/work", "/", 4096)? {
        for entry in parse_dirent64_buf(&buf) {
            after.insert(String::from_utf8(entry.4).unwrap());
        }
    }
    assert!(after.contains("first.txt"));
    assert!(after.contains("added.txt"));

    Ok(())
}

#[test]
fn test_readdir_session_seek_to_d_off_and_after_eof() -> io::Result<()> {
    let vfs = VFS::default();
    let key = ReaddirSessionKey { tgid: 21, fd: 4 };
    let entries = vec![
        make_entry(".", 1, 4),
        make_entry("..", 2, 4),
        make_entry("a", 3, 8),
        make_entry("b", 4, 8),
        make_entry("c", 5, 8),
    ];
    insert_populated_session(&vfs, key, entries.clone());

    // Read all entries to EOF and record d_off of entry index 1 ("..").
    let first = vfs
        .read_readdir_session_vec(key, "/work", "/", 4096)?
        .unwrap();
    let parsed_all = parse_dirent64_buf(&first);
    let cookie = parsed_all[1].1;
    assert_eq!(cookie, 2);
    assert!(
        vfs.read_readdir_session_vec(key, "/work", "/", 4096)?
            .is_none()
    );

    // Seek back to saved d_off even after reaching EOF.
    assert_eq!(
        vfs.seek_readdir_session(key, "/work", "/", cookie, libc::SEEK_SET),
        Ok(cookie as u64)
    );
    let resumed = vfs
        .read_readdir_session_vec(key, "/work", "/", 4096)?
        .unwrap();
    let parsed_resumed = parse_dirent64_buf(&resumed);
    let names: Vec<&[u8]> = parsed_resumed.iter().map(|e| e.4.as_slice()).collect();
    assert_eq!(names, vec![b"a".as_slice(), b"b", b"c"]);

    // Seeking past EOF yields EOF on next read without error, and SEEK_CUR(0)
    // agrees with the returned offset.
    assert_eq!(
        vfs.seek_readdir_session(key, "/work", "/", 99, libc::SEEK_SET),
        Ok(99)
    );
    assert_eq!(
        vfs.seek_readdir_session(key, "/work", "/", 0, libc::SEEK_CUR),
        Ok(99)
    );
    assert!(
        vfs.read_readdir_session_vec(key, "/work", "/", 4096)?
            .is_none()
    );
    // Relative SEEK_CUR(-97) from 99 lands back on index 2 ("a").
    assert_eq!(
        vfs.seek_readdir_session(key, "/work", "/", -97, libc::SEEK_CUR),
        Ok(2)
    );
    let back = vfs
        .read_readdir_session_vec(key, "/work", "/", 4096)?
        .unwrap();
    let parsed_back = parse_dirent64_buf(&back);
    let names: Vec<&[u8]> = parsed_back.iter().map(|e| e.4.as_slice()).collect();
    assert_eq!(names, vec![b"a".as_slice(), b"b", b"c"]);

    Ok(())
}

#[test]
fn test_readdir_session_seek_cur_end_and_invalid_args() -> io::Result<()> {
    let vfs = VFS::default();
    let key = ReaddirSessionKey { tgid: 22, fd: 5 };
    let entries = vec![
        make_entry(".", 1, 4),
        make_entry("..", 2, 4),
        make_entry("x", 3, 8),
        make_entry("y", 4, 8),
    ];
    insert_populated_session(&vfs, key, entries);

    // At start, SEEK_CUR(0) == 0.
    assert_eq!(
        vfs.seek_readdir_session(key, "/work", "/", 0, libc::SEEK_CUR),
        Ok(0)
    );
    // SEEK_CUR(+2) advances to index 2 ("x").
    assert_eq!(
        vfs.seek_readdir_session(key, "/work", "/", 2, libc::SEEK_CUR),
        Ok(2)
    );
    assert_eq!(
        vfs.seek_readdir_session(key, "/work", "/", 0, libc::SEEK_CUR),
        Ok(2)
    );

    let buf = vfs
        .read_readdir_session_vec(key, "/work", "/", 4096)?
        .unwrap();
    let parsed = parse_dirent64_buf(&buf);
    let names: Vec<&[u8]> = parsed.iter().map(|e| e.4.as_slice()).collect();
    assert_eq!(names, vec![b"x".as_slice(), b"y"]);

    // At EOF, SEEK_CUR(0) == total entries (4).
    assert_eq!(
        vfs.seek_readdir_session(key, "/work", "/", 0, libc::SEEK_CUR),
        Ok(4)
    );
    // SEEK_END(-1) jumps to the last entry ("y").
    assert_eq!(
        vfs.seek_readdir_session(key, "/work", "/", -1, libc::SEEK_END),
        Ok(3)
    );
    let tail = vfs
        .read_readdir_session_vec(key, "/work", "/", 4096)?
        .unwrap();
    let parsed_tail = parse_dirent64_buf(&tail);
    assert_eq!(parsed_tail.len(), 1);
    assert_eq!(parsed_tail[0].4.as_slice(), b"y");

    // Invalid seeks return EINVAL.
    assert_eq!(
        vfs.seek_readdir_session(key, "/work", "/", -1, libc::SEEK_SET),
        Err(nix::errno::Errno::EINVAL)
    );
    assert_eq!(
        vfs.seek_readdir_session(key, "/work", "/", -10, libc::SEEK_CUR),
        Err(nix::errno::Errno::EINVAL)
    );
    assert_eq!(
        vfs.seek_readdir_session(key, "/work", "/", -10, libc::SEEK_END),
        Err(nix::errno::Errno::EINVAL)
    );
    assert_eq!(
        vfs.seek_readdir_session(key, "/work", "/", 0, 999),
        Err(nix::errno::Errno::EINVAL)
    );

    Ok(())
}

#[test]
fn test_dirent_buf_legacy_wire_format_and_in_place_conversion() -> io::Result<()> {
    // Boundary filename lengths around 8-byte alignment for both dirent64
    // (19 + len + 1) and legacy linux_dirent (18 + len + 2).
    let entries = vec![
        make_entry("a", 101, 8),             // len 1 -> reclen 24
        make_entry("abcd", 102, 4),          // len 4 -> reclen 24
        make_entry("abcde", 103, 8),         // len 5 -> reclen 32
        make_entry("abcdefghijkl", 104, 10), // len 12 -> reclen 32
        make_entry("abcdefghijklm", 105, 8), // len 13 -> reclen 40
    ];
    let dirent64 = DirentBuf::from_entries(&entries, DirentFormat::Dirent64);
    let legacy = DirentBuf::from_entries(&entries, DirentFormat::Dirent);
    assert_eq!(legacy.format(), DirentFormat::Dirent);
    assert_eq!(legacy.len(), dirent64.len());

    let mut pos = 0usize;
    for (idx, entry) in entries.iter().enumerate() {
        let bytes = legacy.as_bytes();
        let d_ino = u64::from_ne_bytes(bytes[pos..pos + 8].try_into().unwrap());
        let d_off = i64::from_ne_bytes(bytes[pos + 8..pos + 16].try_into().unwrap());
        let d_reclen = u16::from_ne_bytes(bytes[pos + 16..pos + 18].try_into().unwrap()) as usize;
        assert_eq!(d_ino, entry.guest_ino);
        assert_eq!(d_off, (idx + 1) as i64);
        assert_eq!(d_reclen % 8, 0);

        let name_end = pos + 18 + entry.name.len();
        assert_eq!(&bytes[pos + 18..name_end], entry.name.as_bytes());
        assert_eq!(bytes[name_end], 0, "d_name must be NUL-terminated");
        assert!(
            bytes[name_end + 1..pos + d_reclen - 1]
                .iter()
                .all(|&b| b == 0),
            "padding before d_type must be zeroed"
        );
        assert_eq!(bytes[pos + d_reclen - 1], entry.d_type);

        pos += d_reclen;
    }
    assert_eq!(pos, legacy.len());

    // In-place format conversion round-trips byte-for-byte with direct encoding.
    let mut converted = dirent64.clone();
    converted.ensure_format(DirentFormat::Dirent);
    assert_eq!(converted.format(), DirentFormat::Dirent);
    assert_eq!(converted.as_bytes(), legacy.as_bytes());

    converted.ensure_format(DirentFormat::Dirent64);
    assert_eq!(converted.format(), DirentFormat::Dirent64);
    assert_eq!(converted.as_bytes(), dirent64.as_bytes());

    // Session populated in default format (e.g. via seek) seamlessly converts on legacy read.
    let vfs = VFS::default();
    let key = ReaddirSessionKey { tgid: 30, fd: 7 };
    insert_populated_session(&vfs, key, entries.clone());
    assert_eq!(
        vfs.seek_readdir_session(key, "/work", "/", 1, libc::SEEK_SET),
        Ok(1)
    );
    let mut received = Vec::new();
    let written =
        vfs.read_readdir_session(key, "/work", "/", 4096, DirentFormat::Dirent, |chunk| {
            received.extend_from_slice(chunk);
            Ok(())
        })?;
    assert_eq!(written, Some(legacy.len() - 24));
    assert_eq!(received, &legacy.as_bytes()[24..]);
    Ok(())
}

#[test]
fn test_readdir_rejects_whiteouted_dir_and_regular_file_and_sorts_deterministically()
-> io::Result<()> {
    let tmp = TempDir::new()?;
    let lower = tmp.path().join("lower");
    let upper = tmp.path().join("upper");
    fs::create_dir_all(lower.join("gone_dir"))?;
    fs::write(lower.join("gone_dir/secret.txt"), "lower")?;
    fs::create_dir_all(lower.join("opq_parent/sub"))?;
    fs::write(lower.join("opq_parent/sub/old.txt"), "lower")?;
    fs::write(lower.join("z_file"), "z")?;
    fs::write(lower.join("a_file"), "a")?;
    fs::write(lower.join("m_file"), "m")?;

    fs::create_dir_all(&upper)?;
    fs::write(upper.join(".wh.gone_dir"), "")?;
    fs::create_dir_all(upper.join("opq_parent/sub"))?;
    fs::write(upper.join("opq_parent/.wh..wh..opq"), "")?;
    fs::write(upper.join("opq_parent/sub/new.txt"), "upper")?;

    let mut vfs = VFS::default();
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/ovl"),
        layers: vec![
            OverlayLayer::Lower { path: lower },
            OverlayLayer::Upper {
                path: upper,
                work: None,
            },
        ],
    });

    // Whiteouted directory returns ENOENT instead of leaking lower entries.
    let err = vfs
        .readdir("/ovl/gone_dir", "/")
        .expect_err("whiteouted dir must fail");
    assert_eq!(err.kind(), io::ErrorKind::NotFound);

    // Regular file returns ENOTDIR instead of fake `.`/`..`.
    let err = vfs
        .readdir("/ovl/a_file", "/")
        .expect_err("regular file must fail");
    assert_eq!(err.raw_os_error(), Some(libc::ENOTDIR));

    // Subdirectory inside an opaque parent must NOT leak lower entries.
    let sub_entries = vfs.readdir("/ovl/opq_parent/sub", "/")?;
    let sub_names: Vec<&[u8]> = sub_entries.iter().map(|e| e.name.as_bytes()).collect();
    assert_eq!(sub_names, vec![b".".as_slice(), b"..", b"new.txt"]);

    // Deterministic ordering: `.`, `..`, then lexicographical.
    let root_entries = vfs.readdir("/ovl", "/")?;
    let root_names: Vec<&[u8]> = root_entries.iter().map(|e| e.name.as_bytes()).collect();
    assert_eq!(
        root_names,
        vec![
            b".".as_slice(),
            b"..",
            b"a_file",
            b"m_file",
            b"opq_parent",
            b"z_file"
        ]
    );

    Ok(())
}
