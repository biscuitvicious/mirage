pub const KB: usize = 1024;
pub const MB: usize = 1024 * KB;
pub const GB: usize = 1024 * MB;
pub const TB: usize = 1024 * GB;

/// The size of a native pointer/word (8 bytes on 64-bit systems).
pub const WORD_SIZE: usize = 8;

const ZERO_WORD: [u8; WORD_SIZE] = [0; WORD_SIZE];

/// Zero bytes needed to pad `len` up to the next `WORD_SIZE` boundary (`0..WORD_SIZE`).
pub fn word_padding(len: usize) -> &'static [u8] {
    let rem = len & (WORD_SIZE - 1);
    let pad = if rem == 0 { 0 } else { WORD_SIZE - rem };
    &ZERO_WORD[..pad]
}

/// Trailing `\0` plus zero padding to reach the next `WORD_SIZE` boundary (`1..=WORD_SIZE`).
pub fn c_word_padding(body_len: usize) -> &'static [u8] {
    let rem = (body_len + 1) & (WORD_SIZE - 1);
    let pad = if rem == 0 { 0 } else { WORD_SIZE - rem };
    &ZERO_WORD[..1 + pad]
}

/// The required alignment for the Stack Pointer (SP).
/// aarch64 requires 16-byte alignment for SP.
#[cfg(target_arch = "aarch64")]
pub const STACK_ALIGNMENT: usize = 16;
#[cfg(not(target_arch = "aarch64"))]
pub const STACK_ALIGNMENT: usize = 8;

/// Align a size to 8-byte boundaries.
#[inline(always)]
pub fn single_word_align(size: usize) -> usize {
    (size + 7) & !7
}

/// Align a size to 16-byte boundaries (required for aarch64 stack).
#[inline(always)]
pub fn double_word_align(size: usize) -> usize {
    (size + 15) & !15
}

/// Native pointer alignment (always 8 on 64-bit).
#[inline(always)]
pub fn word_align(size: usize) -> usize {
    align(size, WORD_SIZE)
}

/// Like [`word_align`] but with space for an extra nul terminator byte on top of the provided
/// `size`.
#[inline(always)]
pub fn c_word_align(size: usize) -> usize {
    word_align(size + 1)
}

/// Architecture-specific stack alignment.
#[inline(always)]
pub fn stack_align(size: usize) -> usize {
    align(size, STACK_ALIGNMENT)
}

/// Like [`stack_align`] but with space for an extra nul terminator byte on top of the provided
/// `size`.
#[inline(always)]
pub fn c_stack_align(size: usize) -> usize {
    stack_align(size + 1)
}

#[inline(always)]
fn align(size: usize, alignment: usize) -> usize {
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

    // --- word_padding / c_word_padding ---

    #[test]
    fn test_word_padding() {
        for len in 0..=24 {
            let pad = word_padding(len);
            assert!(pad.iter().all(|&b| b == 0));
            assert!(pad.len() < WORD_SIZE);
            assert_eq!(len + pad.len(), word_align(len));
        }
    }

    #[test]
    fn test_c_word_padding() {
        for body_len in 0..=24 {
            let pad = c_word_padding(body_len);
            assert!(pad.iter().all(|&b| b == 0));
            assert!((1..=WORD_SIZE).contains(&pad.len()));
            assert_eq!(body_len + pad.len(), word_align(body_len + 1));
        }
    }

    // --- word_align / c_word_align ---

    #[test]
    fn test_word_align_and_c_word_align() {
        assert_eq!(word_align(0), 0);
        assert_eq!(word_align(1), 8);
        assert_eq!(word_align(7), 8);
        assert_eq!(word_align(8), 8);
        assert_eq!(word_align(9), 16);
        assert_eq!(word_align(15), 16);
        assert_eq!(word_align(16), 16);

        for size in 0..=32 {
            let aligned = c_word_align(size);
            assert_eq!(aligned, word_align(size + 1));
            assert!(aligned > size);
            assert_eq!(aligned % WORD_SIZE, 0);
            assert_eq!(size + c_word_padding(size).len(), aligned);
        }

        assert_eq!(c_word_align(0), 8);
        assert_eq!(c_word_align(7), 8);
        assert_eq!(c_word_align(8), 16);
        assert_eq!(c_word_align(15), 16);
        assert_eq!(c_word_align(16), 24);
        assert_eq!(c_word_align(23), 24);
        assert_eq!(c_word_align(24), 32);
    }

    // --- stack_align / c_stack_align ---

    #[test]
    fn test_stack_align_and_c_stack_align() {
        assert_eq!(stack_align(0), 0);
        assert_eq!(stack_align(1), STACK_ALIGNMENT);
        assert_eq!(stack_align(STACK_ALIGNMENT), STACK_ALIGNMENT);
        assert_eq!(stack_align(STACK_ALIGNMENT + 1), 2 * STACK_ALIGNMENT);

        for size in 0..=32 {
            let aligned = c_stack_align(size);
            assert_eq!(aligned, stack_align(size + 1));
            assert!(aligned > size);
            assert_eq!(aligned % STACK_ALIGNMENT, 0);
        }

        assert_eq!(c_stack_align(STACK_ALIGNMENT - 1), STACK_ALIGNMENT);
        assert_eq!(c_stack_align(STACK_ALIGNMENT), 2 * STACK_ALIGNMENT);
    }
}
