use std::io;

use nix::errno::Errno;

/// Trait for converting `std::io::Result<T>` into `nix::Result<T>`.
///
/// This trait provides a convenient way to convert standard I/O results into
/// Nix results by mapping I/O errors to their corresponding errno values.
///
/// # Example
///
/// ```ignore
/// use std::fs::File;
/// use mirage::util::err::IntoNixResult;
///
/// let result: std::io::Result<File> = File::open("nonexistent.txt");
/// let nix_result = result.into_nix();
/// assert_eq!(nix_result.err(), Some(nix::errno::Errno::ENOENT));
/// ```
pub trait IntoNixResult<T> {
    fn into_nix(self) -> nix::Result<T>;
}

/// Trait for converting `std::io::Error` into `nix::errno::Errno`.
///
/// This trait maps I/O error kinds to their corresponding errno values.
/// When an OS-specific error is available (via `raw_os_error()`), it is used
/// directly. Otherwise, the error kind is mapped using predefined conversions.
///
/// Unstable I/O error kinds (like `FilesystemLoop` and `InProgress`) are mapped
/// to `EIO` to avoid unstable feature dependencies.
impl<T> IntoNixResult<T> for io::Result<T> {
    fn into_nix(self) -> nix::Result<T> {
        self.map_err(|e| e.into_nix())
    }
}

pub trait IntoNixErrno {
    fn into_nix(self) -> Errno;
}

impl IntoNixErrno for io::Error {
    fn into_nix(self) -> Errno {
        if let Some(raw) = self.raw_os_error() {
            return Errno::from_raw(raw);
        }

        match self.kind() {
            io::ErrorKind::NotFound => Errno::ENOENT,
            io::ErrorKind::PermissionDenied => Errno::EACCES,
            io::ErrorKind::AlreadyExists => Errno::EEXIST,
            io::ErrorKind::InvalidInput => Errno::EINVAL,
            io::ErrorKind::TimedOut => Errno::ETIMEDOUT,
            io::ErrorKind::ReadOnlyFilesystem => Errno::EROFS,
            io::ErrorKind::DirectoryNotEmpty => Errno::ENOTEMPTY,
            io::ErrorKind::IsADirectory => Errno::EISDIR,
            io::ErrorKind::NotADirectory => Errno::ENOTDIR,
            io::ErrorKind::WouldBlock => Errno::EWOULDBLOCK,
            io::ErrorKind::InvalidData => Errno::EINVAL,
            io::ErrorKind::WriteZero => Errno::EIO,
            io::ErrorKind::Interrupted => Errno::EINTR,
            io::ErrorKind::Other => Errno::EIO,
            io::ErrorKind::UnexpectedEof => Errno::EIO,
            io::ErrorKind::Unsupported => Errno::ENOSYS,
            io::ErrorKind::OutOfMemory => Errno::ENOMEM,
            io::ErrorKind::BrokenPipe => Errno::EPIPE,
            io::ErrorKind::ConnectionRefused => Errno::ECONNREFUSED,
            io::ErrorKind::ConnectionReset => Errno::ECONNRESET,
            io::ErrorKind::ConnectionAborted => Errno::ECONNABORTED,
            io::ErrorKind::NotConnected => Errno::ENOTCONN,
            io::ErrorKind::AddrInUse => Errno::EADDRINUSE,
            io::ErrorKind::AddrNotAvailable => Errno::EADDRNOTAVAIL,
            io::ErrorKind::NetworkUnreachable => Errno::ENETUNREACH,
            io::ErrorKind::HostUnreachable => Errno::EHOSTUNREACH,
            io::ErrorKind::NetworkDown => Errno::ENETDOWN,
            io::ErrorKind::StaleNetworkFileHandle => Errno::ESTALE,
            io::ErrorKind::StorageFull => Errno::ENOSPC,
            io::ErrorKind::NotSeekable => Errno::ESPIPE,
            io::ErrorKind::QuotaExceeded => Errno::EDQUOT,
            io::ErrorKind::FileTooLarge => Errno::EFBIG,
            io::ErrorKind::ResourceBusy => Errno::EBUSY,
            io::ErrorKind::ExecutableFileBusy => Errno::ETXTBSY,
            io::ErrorKind::Deadlock => Errno::EDEADLK,
            io::ErrorKind::CrossesDevices => Errno::EXDEV,
            io::ErrorKind::TooManyLinks => Errno::EMLINK,
            io::ErrorKind::InvalidFilename => Errno::ENOENT,
            io::ErrorKind::ArgumentListTooLong => Errno::E2BIG,
            _ => Errno::EIO,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn test_into_nix_result() {
        // Test that IntoNixResult properly converts io::Result to nix::Result
        let ok_result: std::io::Result<i32> = Ok(42);
        assert_eq!(ok_result.into_nix(), Ok(42));

        let err_result: std::io::Result<i32> = Err(Error::from(ErrorKind::NotFound));
        assert_eq!(err_result.into_nix(), Err(nix::errno::Errno::ENOENT));
    }

    #[test]
    fn test_into_nix_errno_basic_mappings() {
        // Test basic error kind mappings
        assert_eq!(
            Error::from(ErrorKind::NotFound).into_nix(),
            nix::errno::Errno::ENOENT
        );
        assert_eq!(
            Error::from(ErrorKind::PermissionDenied).into_nix(),
            nix::errno::Errno::EACCES
        );
        assert_eq!(
            Error::from(ErrorKind::AlreadyExists).into_nix(),
            nix::errno::Errno::EEXIST
        );
        assert_eq!(
            Error::from(ErrorKind::InvalidInput).into_nix(),
            nix::errno::Errno::EINVAL
        );
        assert_eq!(
            Error::from(ErrorKind::TimedOut).into_nix(),
            nix::errno::Errno::ETIMEDOUT
        );
        assert_eq!(
            Error::from(ErrorKind::ReadOnlyFilesystem).into_nix(),
            nix::errno::Errno::EROFS
        );
        assert_eq!(
            Error::from(ErrorKind::DirectoryNotEmpty).into_nix(),
            nix::errno::Errno::ENOTEMPTY
        );
        assert_eq!(
            Error::from(ErrorKind::IsADirectory).into_nix(),
            nix::errno::Errno::EISDIR
        );
        assert_eq!(
            Error::from(ErrorKind::NotADirectory).into_nix(),
            nix::errno::Errno::ENOTDIR
        );
    }

    #[test]
    fn test_into_nix_errno_network_mappings() {
        // Test network-related error mappings
        assert_eq!(
            Error::from(ErrorKind::ConnectionRefused).into_nix(),
            nix::errno::Errno::ECONNREFUSED
        );
        assert_eq!(
            Error::from(ErrorKind::ConnectionReset).into_nix(),
            nix::errno::Errno::ECONNRESET
        );
        assert_eq!(
            Error::from(ErrorKind::ConnectionAborted).into_nix(),
            nix::errno::Errno::ECONNABORTED
        );
        assert_eq!(
            Error::from(ErrorKind::NotConnected).into_nix(),
            nix::errno::Errno::ENOTCONN
        );
        assert_eq!(
            Error::from(ErrorKind::AddrInUse).into_nix(),
            nix::errno::Errno::EADDRINUSE
        );
        assert_eq!(
            Error::from(ErrorKind::AddrNotAvailable).into_nix(),
            nix::errno::Errno::EADDRNOTAVAIL
        );
        assert_eq!(
            Error::from(ErrorKind::NetworkUnreachable).into_nix(),
            nix::errno::Errno::ENETUNREACH
        );
        assert_eq!(
            Error::from(ErrorKind::HostUnreachable).into_nix(),
            nix::errno::Errno::EHOSTUNREACH
        );
        assert_eq!(
            Error::from(ErrorKind::NetworkDown).into_nix(),
            nix::errno::Errno::ENETDOWN
        );
    }

    #[test]
    fn test_into_nix_errno_unstable_kinds() {
        // Test that unstable error kinds map to EIO (safe fallback)
        // Note: We can't directly test unstable kinds, but we can verify the catch-all
        // works by creating a custom error with a kind that would match the
        // catch-all
        let custom_err = Error::other("test");
        assert_eq!(custom_err.into_nix(), nix::errno::Errno::EIO);
    }

    #[test]
    fn test_into_nix_errno_with_raw_os_error() {
        // Test that raw OS errors are preserved when available
        let err_with_raw = Error::from_raw_os_error(22); // EINVAL
        assert_eq!(err_with_raw.into_nix(), nix::errno::Errno::EINVAL);

        let err_with_raw2 = Error::from_raw_os_error(2); // ENOENT
        assert_eq!(err_with_raw2.into_nix(), nix::errno::Errno::ENOENT);
    }
}
