use anyhow::Result;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Read shebang interpreter from a script
pub fn read_shebang(binary_path: &Path) -> Result<Option<String>> {
    let mut file = match File::open(binary_path) {
        Ok(f) => f,
        Err(_) => return Ok(None),
    };

    let mut buf = [0u8; 256];
    let n = file.read(&mut buf)?;
    if n < 3 || buf[0] != b'#' || buf[1] != b'!' {
        return Ok(None);
    }

    let line = String::from_utf8_lossy(&buf[2..n]);
    let first_line = line.lines().next().unwrap_or("");
    let interp = first_line.trim();
    if interp.is_empty() {
        return Ok(None);
    }

    Ok(Some(interp.to_string()))
}

/// Read PT_INTERP from an ELF binary
pub fn read_elf_interp(binary_path: &Path) -> Result<Option<String>> {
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

    // Read program headers
    file.seek(SeekFrom::Start(phdr_offset))?;

    for _ in 0..phdr_count {
        let mut phdr = vec![0u8; phdr_entry_size];
        file.read_exact(&mut phdr)?;

        // PT_INTERP = 3
        let p_type = u32_from(phdr[0..4].try_into().unwrap());

        if p_type == 3 {
            // Found PT_INTERP
            let offset = u64_from(phdr[8..16].try_into().unwrap());
            let filesz = u64_from(phdr[32..40].try_into().unwrap());

            // Read interpreter path
            file.seek(SeekFrom::Start(offset))?;
            let mut interp_buf = vec![0u8; filesz as usize];
            file.read_exact(&mut interp_buf)?;

            // Find null terminator
            let len = interp_buf
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(interp_buf.len());
            let interp_path = String::from_utf8_lossy(&interp_buf[..len]).to_string();

            return Ok(Some(interp_path));
        }
    }

    // No PT_INTERP found (static binary)
    Ok(None)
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
        assert_eq!(interp, Some("/lib/ld64.so.1".to_string()));

        Ok(())
    }
}
