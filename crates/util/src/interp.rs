use std::{
    collections::HashMap,
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::MetadataExt,
    },
    path::Path,
    sync::{Mutex, OnceLock},
};

use anyhow::Result;

/// Split a parsed `#!` interpreter line (already trimmed of leading/trailing
/// spaces/tabs) into `(interpreter_path, optional_single_arg)`, matching Linux
/// `fs/binfmt_script.c`.
pub fn parse_shebang_line(shebang: &OsStr) -> Option<(OsString, Option<OsString>)> {
    let bytes = shebang.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut parts = bytes.splitn(2, |&b| b == b' ' || b == b'\t');
    let interp_bytes = parts.next().filter(|b| !b.is_empty())?;
    let interp = OsStr::from_bytes(interp_bytes).to_os_string();
    let arg = parts.next().and_then(|rest| {
        rest.iter()
            .position(|&b| b != b' ' && b != b'\t')
            .map(|pos| &rest[pos..])
            .filter(|trimmed| !trimmed.is_empty())
            .map(|trimmed| OsStr::from_bytes(trimmed).to_os_string())
    });
    Some((interp, arg))
}

/// Read shebang interpreter from a reader in chunks, up to libc::PATH_MAX limit
pub fn read_script_interpreter<R: Read>(mut reader: R) -> Result<Option<OsString>> {
    let mut prefix = [0u8; 2];
    if reader.read_exact(&mut prefix).is_err() || prefix != *b"#!" {
        return Ok(None);
    }

    let mut output_bytes = Vec::new();
    let mut buffer = [0u8; 512];
    let mut whitespace_skipped = false;
    let limit = libc::PATH_MAX as usize;

    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }

        let mut chunk = &buffer[..n];

        if !whitespace_skipped {
            let Some(first_non_ws_pos) = chunk.iter().position(|b| !b" \t".contains(b)) else {
                continue;
            };

            whitespace_skipped = true;
            chunk = &chunk[first_non_ws_pos..];
        }

        if let Some(newline_pos) = chunk.iter().position(|b| b"\n\r".contains(b)) {
            output_bytes.extend_from_slice(&chunk[..newline_pos]);
            break;
        }

        if output_bytes.len() + chunk.len() > limit {
            return Ok(None);
        }
        output_bytes.extend_from_slice(chunk);
    }

    let Some(last_non_ws_pos) = output_bytes.iter().rposition(|b| !b" \t".contains(b)) else {
        return Ok(None);
    };
    let trimmed_bytes = &output_bytes[..=last_non_ws_pos];

    if trimmed_bytes.len() > limit {
        return Ok(None);
    }

    Ok(Some(OsString::from_vec(trimmed_bytes.to_vec())))
}

/// Read PT_INTERP from an ELF binary
pub fn read_elf_interp(binary_path: &Path) -> Result<Option<OsString>> {
    let mut file = match File::open(binary_path) {
        Ok(f) => f,
        Err(_) => return Ok(None),
    };

    // Read ELF header (64-bit)
    let mut header = [0u8; 64];
    if file.read_exact(&mut header).is_err() {
        return Ok(None);
    }

    // Check ELF magic
    if header[0..4] != [0x7f, b'E', b'L', b'F'] {
        return Ok(None); // Not an ELF file
    }

    // Check if 64-bit
    let is_64bit = header[4] == 2;
    if !is_64bit {
        return Ok(None); // 32-bit not supported for now
    }

    const ELFDATA2LSB: u8 = 1;
    const ELFDATA2MSB: u8 = 2;

    // Check endianness (EI_DATA)
    let is_le = match header[5] {
        ELFDATA2LSB => true,
        ELFDATA2MSB => false,
        _ => return Ok(None),
    };

    let u16_from = |b: [u8; 2]| {
        if is_le {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        }
    };
    let u32_from = |b: [u8; 4]| {
        if is_le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    let u64_from = |b: [u8; 8]| {
        if is_le {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        }
    };

    // Get program header info
    let phdr_offset = u64_from(header[32..40].try_into().unwrap());

    let phdr_entry_size = u16_from(header[54..56].try_into().unwrap()) as usize;
    let phdr_count = u16_from(header[56..58].try_into().unwrap()) as usize;

    // Validate ELF64 program header dimensions defensively: Elf64_Phdr is 56
    // bytes, and malformed/corrupt binaries must return Ok(None) so the kernel
    // can fail execve with ENOEXEC rather than panicking or OOMing the tracer.
    const MIN_ELF64_PHDR_SIZE: usize = 56;
    const MAX_PHDR_ENTRY_SIZE: usize = 4096;
    const MAX_PHDR_COUNT: usize = 4096;
    if phdr_count == 0
        || phdr_count > MAX_PHDR_COUNT
        || !(MIN_ELF64_PHDR_SIZE..=MAX_PHDR_ENTRY_SIZE).contains(&phdr_entry_size)
    {
        return Ok(None);
    }

    // Read program headers
    if file.seek(SeekFrom::Start(phdr_offset)).is_err() {
        return Ok(None);
    }

    let mut phdr = vec![0u8; phdr_entry_size];
    for _ in 0..phdr_count {
        if file.read_exact(&mut phdr).is_err() {
            return Ok(None);
        }

        // PT_INTERP = 3
        let p_type = u32_from(phdr[0..4].try_into().unwrap());

        if p_type == 3 {
            // Found PT_INTERP
            let offset = u64_from(phdr[8..16].try_into().unwrap());
            let filesz = u64_from(phdr[32..40].try_into().unwrap());
            if filesz == 0 || filesz > libc::PATH_MAX as u64 {
                return Ok(None);
            }

            // Read interpreter path
            if file.seek(SeekFrom::Start(offset)).is_err() {
                return Ok(None);
            }
            let mut interp_buf = vec![0u8; filesz as usize];
            if file.read_exact(&mut interp_buf).is_err() {
                return Ok(None);
            }

            // Find null terminator
            let len = interp_buf
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(interp_buf.len());
            if len == 0 {
                return Ok(None);
            }
            let interp_path = OsString::from_vec(interp_buf[..len].to_vec());

            return Ok(Some(interp_path));
        }
    }

    // No PT_INTERP found (static binary)
    Ok(None)
}

fn elf_bytes_support_argv0(bytes: &[u8]) -> bool {
    bytes.windows(9).any(|w| w == b"\0--argv0\0")
        || (bytes.windows(4).any(|w| w == b"musl") && bytes.windows(7).any(|w| w == b"\0argv0\0"))
}

/// Detect whether the dynamic linker at `loader_host_path` accepts
/// `--argv0 <name>` before the target binary path (glibc >= 2.33, musl >= 1.2.3).
///
/// Results are cached per `(st_dev, st_ino)` for the lifetime of the process.
/// Android Bionic `linker64` carries neither marker and safely returns `false`.
pub fn loader_supports_argv0(loader_host_path: &Path) -> bool {
    static CACHE: OnceLock<Mutex<HashMap<(u64, u64), bool>>> = OnceLock::new();
    const MAX_LOADER_SCAN_BYTES: u64 = 32 * 1024 * 1024;

    let Ok(meta) = fs::metadata(loader_host_path) else {
        return false;
    };
    if !meta.is_file() || meta.len() > MAX_LOADER_SCAN_BYTES {
        return false;
    }
    let key = (meta.dev(), meta.ino());
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(&cached) = cache.lock().unwrap().get(&key) {
        return cached;
    }

    let supports = fs::read(loader_host_path)
        .map(|bytes| elf_bytes_support_argv0(&bytes))
        .unwrap_or(false);
    cache.lock().unwrap().insert(key, supports);
    supports
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_read_elf_interp_big_endian() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        let mut elf_data = vec![0u8; 64];

        // ELF Magic
        elf_data[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        elf_data[4] = 2; // 64-bit
        elf_data[5] = 2; // ELFDATA2MSB (Big Endian)

        // Program header offset = 64
        elf_data[32..40].copy_from_slice(&64u64.to_be_bytes());
        // e_phentsize = 56
        elf_data[54..56].copy_from_slice(&56u16.to_be_bytes());
        // e_phnum = 1
        elf_data[56..58].copy_from_slice(&1u16.to_be_bytes());

        // Write ELF header
        temp_file.write_all(&elf_data)?;

        // Write PT_INTERP Program Header
        let mut phdr = vec![0u8; 56];
        // p_type = 3 (PT_INTERP)
        phdr[0..4].copy_from_slice(&3u32.to_be_bytes());
        // p_offset = 64 + 56 = 120
        phdr[8..16].copy_from_slice(&120u64.to_be_bytes());
        // p_filesz = 14 ("/lib/ld64.so.1" + null)
        let interp_str = "/lib/ld64.so.1\0";
        phdr[32..40].copy_from_slice(&(interp_str.len() as u64).to_be_bytes());

        temp_file.write_all(&phdr)?;

        // Write interpreter string
        temp_file.write_all(interp_str.as_bytes())?;

        let interp = read_elf_interp(temp_file.path())?;
        assert_eq!(interp, Some(OsString::from("/lib/ld64.so.1")));

        Ok(())
    }

    #[test]
    fn test_read_shebang_long_path() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        let mut long_interp = "/some/very/long/nested/path/to/an/interpreter/that/is/significantly/longer/than/two/hundred/and/fifty/six/bytes/to/ensure/it/does/not/get/truncated/during/parsing/or/reading/from/the/file/system/which/previously/would/fail/due/to/a/small/buffer/size/limit".to_string();
        for _ in 0..5 {
            long_interp
                .push_str("/extra/nesting/level/to/make/it/even/longer/and/prove/robustness");
        }

        let content = format!("#!{}\n", long_interp);
        temp_file.write_all(content.as_bytes())?;

        let parsed = read_script_interpreter(File::open(temp_file.path())?)?;
        assert_eq!(
            parsed.map(|o| o.to_string_lossy().into_owned()),
            Some(long_interp)
        );

        Ok(())
    }

    #[test]
    fn test_read_shebang_too_long_path() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        let limit = libc::PATH_MAX as usize;
        let mut too_long_interp = "/path".to_string();
        while too_long_interp.len() <= limit {
            too_long_interp.push_str("/extra/path/segment");
        }

        let content = format!("#!{}\n", too_long_interp);
        temp_file.write_all(content.as_bytes())?;

        let parsed = read_script_interpreter(File::open(temp_file.path())?)?;
        assert_eq!(parsed, None);

        Ok(())
    }

    #[test]
    fn test_read_shebang_leading_whitespace() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        let content = "#!  \t  /bin/sh -x  \n";
        temp_file.write_all(content.as_bytes())?;

        let parsed = read_script_interpreter(File::open(temp_file.path())?)?;
        assert_eq!(
            parsed.map(|o| o.to_string_lossy().into_owned()),
            Some("/bin/sh -x".to_string())
        );

        Ok(())
    }

    #[test]
    fn test_read_shebang_empty_whitespace() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        let content = "#!     \t     \n";
        temp_file.write_all(content.as_bytes())?;

        let parsed = read_script_interpreter(File::open(temp_file.path())?)?;
        assert_eq!(parsed, None);

        Ok(())
    }

    #[test]
    fn test_read_shebang_excessive_whitespace() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        // Write 10,000 spaces of leading whitespace, which is larger than
        // libc::PATH_MAX. The actual interpreter is "/bin/sh".
        let mut content = "#!".to_string();
        for _ in 0..10000 {
            content.push(' ');
        }
        content.push_str("/bin/sh\n");
        temp_file.write_all(content.as_bytes())?;

        let parsed = read_script_interpreter(File::open(temp_file.path())?)?;
        // The path should be parsed correctly, because skipped leading whitespace does
        // not count against the libc::PATH_MAX buffer limit!
        assert_eq!(
            parsed.map(|o| o.to_string_lossy().into_owned()),
            Some("/bin/sh".to_string())
        );

        Ok(())
    }

    #[test]
    fn test_read_elf_interp_malformed_returns_ok_none() -> Result<()> {
        // 1. Truncated program header table
        let mut f1 = NamedTempFile::new()?;
        let mut hdr = [0u8; 64];
        hdr[0..4].copy_from_slice(b"\x7fELF");
        hdr[4] = 2; // 64-bit
        hdr[5] = 1; // little-endian
        hdr[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
        hdr[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize = 56
        hdr[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum = 2 (missing!)
        f1.write_all(&hdr)?;
        assert_eq!(read_elf_interp(f1.path())?, None);

        // 2. Undersized e_phentsize (< 56) must not panic on slice indexing!
        let mut f2 = NamedTempFile::new()?;
        hdr[54..56].copy_from_slice(&8u16.to_le_bytes());
        hdr[56..58].copy_from_slice(&1u16.to_le_bytes());
        f2.write_all(&hdr)?;
        f2.write_all(&[0u8; 64])?;
        assert_eq!(read_elf_interp(f2.path())?, None);

        // 3. Absurd PT_INTERP p_filesz (e.g. 1 GiB) must return Ok(None) without OOM!
        let mut f3 = NamedTempFile::new()?;
        hdr[54..56].copy_from_slice(&56u16.to_le_bytes());
        hdr[56..58].copy_from_slice(&1u16.to_le_bytes());
        let mut phdr = [0u8; 56];
        phdr[0..4].copy_from_slice(&3u32.to_le_bytes()); // PT_INTERP
        phdr[8..16].copy_from_slice(&120u64.to_le_bytes()); // p_offset
        phdr[32..40].copy_from_slice(&(1u64 << 30).to_le_bytes()); // p_filesz = 1 GiB!
        f3.write_all(&hdr)?;
        f3.write_all(&phdr)?;
        assert_eq!(read_elf_interp(f3.path())?, None);

        Ok(())
    }

    #[test]
    fn test_loader_supports_argv0_markers() -> Result<()> {
        let mut glibc_like = NamedTempFile::new()?;
        glibc_like.write_all(b"\x7fELF...padding\0--argv0\0rest")?;
        assert!(loader_supports_argv0(glibc_like.path()));

        let mut musl_like = NamedTempFile::new()?;
        musl_like.write_all(b"\x7fELF...musl libc\0argv0\0rest")?;
        assert!(loader_supports_argv0(musl_like.path()));

        let mut bionic_like = NamedTempFile::new()?;
        bionic_like.write_all(b"\x7fELF...linker64\0--other\0")?;
        assert!(!loader_supports_argv0(bionic_like.path()));

        // Non-musl binary with bare "\0argv0\0" must not false-positive.
        let mut bare_argv0 = NamedTempFile::new()?;
        bare_argv0.write_all(b"\x7fELF...other\0argv0\0")?;
        assert!(!loader_supports_argv0(bare_argv0.path()));

        Ok(())
    }
}
