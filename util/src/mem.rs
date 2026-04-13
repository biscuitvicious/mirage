pub const KB: usize = 1024;
pub const MB: usize = 1024 * KB;
pub const GB: usize = 1024 * MB;
pub const TB: usize = 1024 * GB;

/// The size of a native pointer/word (8 bytes on 64-bit systems).
pub const WORD_SIZE: usize = 8;

/// The required alignment for the Stack Pointer (SP).
/// aarch64 requires 16-byte alignment for SP.
#[cfg(target_arch = "aarch64")]
pub const STACK_ALIGNMENT: usize = 16;
#[cfg(not(target_arch = "aarch64"))]
pub const STACK_ALIGNMENT: usize = 8;

/// Align a size to 8-byte boundaries.
pub fn single_word_align(size: usize) -> usize {
    (size + 7) & !7
}

/// Align a size to 16-byte boundaries (required for aarch64 stack).
pub fn double_word_align(size: usize) -> usize {
    (size + 15) & !15
}

/// Native pointer alignment (always 8 on 64-bit).
pub fn word_align(size: usize) -> usize {
    let alignment = WORD_SIZE;
    (size + (alignment - 1)) & !(alignment - 1)
}

/// Architecture-specific stack alignment.
pub fn stack_align(size: usize) -> usize {
    let alignment = STACK_ALIGNMENT;
    (size + (alignment - 1)) & !(alignment - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- single_word_align ---

    #[test]
    fn test_single_word_align_already_aligned() {
        assert_eq!(single_word_align(0), 0);
        assert_eq!(single_word_align(8), 8);
        assert_eq!(single_word_align(16), 16);
        assert_eq!(single_word_align(4096), 4096);
    }

    #[test]
    fn test_single_word_align_unaligned() {
        assert_eq!(single_word_align(1), 8);
        assert_eq!(single_word_align(2), 8);
        assert_eq!(single_word_align(7), 8);
        assert_eq!(single_word_align(9), 16);
        assert_eq!(single_word_align(13), 16);
        assert_eq!(single_word_align(15), 16);
    }

    #[test]
    fn test_single_word_align_powers_of_two() {
        assert_eq!(single_word_align(1), 8);
        assert_eq!(single_word_align(2), 8);
        assert_eq!(single_word_align(4), 8);
        assert_eq!(single_word_align(8), 8);
        assert_eq!(single_word_align(16), 16);
        assert_eq!(single_word_align(32), 32);
    }

    // --- KB / MB constants ---

    #[test]
    fn test_size_constants() {
        assert_eq!(KB, 1024);
        assert_eq!(MB, 1024 * 1024);
        assert_eq!(4 * KB, 4096);
        assert_eq!(128 * KB, 131072);
    }
}
