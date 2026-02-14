use anyhow::Result;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Read PT_INTERP from an ELF binary
pub fn read_elf_interp(binary_path: &Path) -> Result<Option<String>> {
    let mut file = File::open(binary_path)?;

    // Read ELF header (64-bit)
    let mut header = [0u8; 64];
    file.read_exact(&mut header)?;

    // Check ELF magic
    if header[0..4] != [0x7f, b'E', b'L', b'F'] {
        return Ok(None); // Not an ELF file
    }

    // Check if 64-bit
    let is_64bit = header[4] == 2;
    if !is_64bit {
        return Ok(None); // 32-bit not supported for now
    }

    // Get program header info
    let phdr_offset = u64::from_le_bytes([
        header[32], header[33], header[34], header[35], header[36], header[37], header[38],
        header[39],
    ]);

    let phdr_entry_size = u16::from_le_bytes([header[54], header[55]]) as usize;
    let phdr_count = u16::from_le_bytes([header[56], header[57]]) as usize;

    // Read program headers
    file.seek(SeekFrom::Start(phdr_offset))?;

    for _ in 0..phdr_count {
        let mut phdr = vec![0u8; phdr_entry_size];
        file.read_exact(&mut phdr)?;

        // PT_INTERP = 3
        let p_type = u32::from_le_bytes([phdr[0], phdr[1], phdr[2], phdr[3]]);

        if p_type == 3 {
            // Found PT_INTERP
            let offset = u64::from_le_bytes([
                phdr[8], phdr[9], phdr[10], phdr[11], phdr[12], phdr[13], phdr[14], phdr[15],
            ]);
            let filesz = u64::from_le_bytes([
                phdr[32], phdr[33], phdr[34], phdr[35], phdr[36], phdr[37], phdr[38], phdr[39],
            ]);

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
