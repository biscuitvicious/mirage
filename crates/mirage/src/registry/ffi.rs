use std::{mem, slice};

#[repr(C)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct statx_timestamp {
    pub tv_sec: i64,
    pub tv_nsec: u32,
    pub __reserved: i32,
}

#[repr(C)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct statx {
    pub stx_mask: u32,
    pub stx_blksize: u32,
    pub stx_attributes: u64,
    pub stx_nlink: u32,
    pub stx_uid: u32,
    pub stx_gid: u32,
    pub stx_mode: u16,
    pub __spare0: [u16; 1],
    pub stx_ino: u64,
    pub stx_size: u64,
    pub stx_blocks: u64,
    pub stx_attributes_mask: u64,
    pub stx_atime: statx_timestamp,
    pub stx_btime: statx_timestamp,
    pub stx_ctime: statx_timestamp,
    pub stx_mtime: statx_timestamp,
    pub stx_rdev_major: u32,
    pub stx_rdev_minor: u32,
    pub stx_dev_major: u32,
    pub stx_dev_minor: u32,
    pub stx_mnt_id: u64,
    pub stx_dio_mem_align: u32,
    pub stx_dio_offset_align: u32,
    pub __spare2: [u64; 12],
}

impl statx {
    pub fn as_bytes(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self as *const Self as *const u8, mem::size_of::<Self>()) }
    }
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct stat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_nlink: u64,
    pub st_mode: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub __pad0: u32,
    pub st_rdev: u64,
    pub st_size: i64,
    pub st_blksize: i64,
    pub st_blocks: i64,
    pub st_atime: u64,
    pub st_atime_nsec: u64,
    pub st_mtime: u64,
    pub st_mtime_nsec: u64,
    pub st_ctime: u64,
    pub st_ctime_nsec: u64,
    pub __unused: [i64; 3],
}

#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct stat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_mode: u32,
    pub st_nlink: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: u64,
    pub __pad1: u64,
    pub st_size: i64,
    pub st_blksize: i32,
    pub __pad2: i32,
    pub st_blocks: i64,
    pub st_atime: u64,
    pub st_atime_nsec: u64,
    pub st_mtime: u64,
    pub st_mtime_nsec: u64,
    pub st_ctime: u64,
    pub st_ctime_nsec: u64,
    pub __unused: [u32; 2],
}

impl stat {
    pub fn as_bytes(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self as *const Self as *const u8, mem::size_of::<Self>()) }
    }
}

/// 64-bit Linux kernel `struct statfs` ABI (identical layout on `x86_64` and
/// `aarch64`, 120 bytes).
#[repr(C)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct statfs {
    pub f_type: i64,
    pub f_bsize: i64,
    pub f_blocks: i64,
    pub f_bfree: i64,
    pub f_bavail: i64,
    pub f_files: i64,
    pub f_ffree: i64,
    pub f_fsid: [i32; 2],
    pub f_namelen: i64,
    pub f_frsize: i64,
    pub f_flags: i64,
    pub f_spare: [i64; 4],
}

const _: () = assert!(mem::size_of::<statfs>() == 120);

impl statfs {
    pub fn as_bytes(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self as *const Self as *const u8, mem::size_of::<Self>()) }
    }
}

/// Linux `struct open_how` ABI for `openat2(2)` (24 bytes on all 64-bit targets).
#[repr(C)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct open_how {
    pub flags: u64,
    pub mode: u64,
    pub resolve: u64,
}

const _: () = assert!(mem::size_of::<open_how>() == 24);

/// Fixed 19-byte header of Linux's variable-length `struct linux_dirent64`
/// (followed immediately by the NUL-terminated `d_name` bytes and padding to
/// an 8-byte boundary).
#[repr(C, packed)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct dirent64_header {
    pub d_ino: u64,
    pub d_off: i64,
    pub d_reclen: u16,
    pub d_type: u8,
}

const _: () = assert!(mem::size_of::<dirent64_header>() == 19);

impl dirent64_header {
    pub fn as_bytes(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self as *const Self as *const u8, mem::size_of::<Self>()) }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<&Self> {
        if bytes.len() < mem::size_of::<Self>() {
            return None;
        }
        // SAFETY: `dirent64_header` is `#[repr(C, packed)]` (align = 1), has no
        // padding bytes, and every bit pattern is valid for all fields.
        Some(unsafe { &*(bytes.as_ptr() as *const Self) })
    }
}

/// Fixed 18-byte header of Linux's legacy `struct linux_dirent`
/// (followed by the NUL-terminated `d_name`, zero padding, and `d_type` in
/// the final byte of the 8-byte aligned record).
#[repr(C, packed)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct dirent_header {
    pub d_ino: u64,
    pub d_off: i64,
    pub d_reclen: u16,
}

const _: () = assert!(mem::size_of::<dirent_header>() == 18);

impl dirent_header {
    pub fn as_bytes(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self as *const Self as *const u8, mem::size_of::<Self>()) }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<&Self> {
        if bytes.len() < mem::size_of::<Self>() {
            return None;
        }
        // SAFETY: `dirent_header` is `#[repr(C, packed)]` (align = 1), has no
        // padding bytes, and every bit pattern is valid for all fields.
        Some(unsafe { &*(bytes.as_ptr() as *const Self) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dirent64_header_layout_and_bytes() {
        assert_eq!(mem::size_of::<dirent64_header>(), 19);
        assert_eq!(mem::offset_of!(dirent64_header, d_ino), 0);
        assert_eq!(mem::offset_of!(dirent64_header, d_off), 8);
        assert_eq!(mem::offset_of!(dirent64_header, d_reclen), 16);
        assert_eq!(mem::offset_of!(dirent64_header, d_type), 18);

        let d_ino: u64 = 0x0102_0304_0506_0708;
        let d_off: i64 = 0x1112_1314_1516_1718;
        let d_reclen: u16 = 0x2122;
        let d_type: u8 = 0x31;

        let header = dirent64_header {
            d_ino,
            d_off,
            d_reclen,
            d_type,
        };

        let bytes = header.as_bytes();
        assert_eq!(bytes.len(), 19);
        assert_eq!(&bytes[0..8], &d_ino.to_ne_bytes());
        assert_eq!(&bytes[8..16], &d_off.to_ne_bytes());
        assert_eq!(&bytes[16..18], &d_reclen.to_ne_bytes());
        assert_eq!(bytes[18], d_type);

        assert!(dirent64_header::from_bytes(&bytes[..18]).is_none());
        assert_eq!(dirent64_header::from_bytes(bytes), Some(&header));

        let mut padded = [0xAAu8; 24];
        padded[1..20].copy_from_slice(bytes);
        let unaligned = dirent64_header::from_bytes(&padded[1..]).unwrap();
        assert_eq!(*unaligned, header);
    }

    #[test]
    fn test_dirent_header_layout_and_bytes() {
        assert_eq!(mem::size_of::<dirent_header>(), 18);
        assert_eq!(mem::offset_of!(dirent_header, d_ino), 0);
        assert_eq!(mem::offset_of!(dirent_header, d_off), 8);
        assert_eq!(mem::offset_of!(dirent_header, d_reclen), 16);

        let d_ino: u64 = 0x0102_0304_0506_0708;
        let d_off: i64 = 0x1112_1314_1516_1718;
        let d_reclen: u16 = 0x2122;

        let header = dirent_header {
            d_ino,
            d_off,
            d_reclen,
        };

        let bytes = header.as_bytes();
        assert_eq!(bytes.len(), 18);
        assert_eq!(&bytes[0..8], &d_ino.to_ne_bytes());
        assert_eq!(&bytes[8..16], &d_off.to_ne_bytes());
        assert_eq!(&bytes[16..18], &d_reclen.to_ne_bytes());

        assert!(dirent_header::from_bytes(&bytes[..17]).is_none());
        assert_eq!(dirent_header::from_bytes(bytes), Some(&header));

        let mut padded = [0xAAu8; 24];
        padded[1..19].copy_from_slice(bytes);
        let unaligned = dirent_header::from_bytes(&padded[1..]).unwrap();
        assert_eq!(*unaligned, header);
    }

    #[test]
    fn test_statfs_layout_matches_libc() {
        assert_eq!(mem::size_of::<statfs>(), mem::size_of::<libc::statfs>());
        assert_eq!(
            mem::offset_of!(statfs, f_type),
            mem::offset_of!(libc::statfs, f_type)
        );
        assert_eq!(
            mem::offset_of!(statfs, f_bsize),
            mem::offset_of!(libc::statfs, f_bsize)
        );
        assert_eq!(
            mem::offset_of!(statfs, f_blocks),
            mem::offset_of!(libc::statfs, f_blocks)
        );
        assert_eq!(
            mem::offset_of!(statfs, f_bfree),
            mem::offset_of!(libc::statfs, f_bfree)
        );
        assert_eq!(
            mem::offset_of!(statfs, f_bavail),
            mem::offset_of!(libc::statfs, f_bavail)
        );
        assert_eq!(
            mem::offset_of!(statfs, f_files),
            mem::offset_of!(libc::statfs, f_files)
        );
        assert_eq!(
            mem::offset_of!(statfs, f_ffree),
            mem::offset_of!(libc::statfs, f_ffree)
        );
        assert_eq!(
            mem::offset_of!(statfs, f_fsid),
            mem::offset_of!(libc::statfs, f_fsid)
        );
        assert_eq!(
            mem::offset_of!(statfs, f_namelen),
            mem::offset_of!(libc::statfs, f_namelen)
        );
        assert_eq!(
            mem::offset_of!(statfs, f_frsize),
            mem::offset_of!(libc::statfs, f_frsize)
        );
        // glibc folds `f_flags` into `f_spare: [__fsword_t; 5]`, so assert the
        // fixed kernel ABI offset directly here.
        assert_eq!(mem::offset_of!(statfs, f_flags), 80);
    }
}
