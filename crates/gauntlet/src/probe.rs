//! First-class in-guest syscall probe toolkit (`Probe`, `GuardPage`,
//! `RwGuardPages`, shared low-level guest helpers, and `gauntlet_probe!` /
//! `gauntlet_spawn_probe!`).

use std::{
    ffi::{CStr, CString},
    fmt, io, mem, ptr,
};

use mirage::{GuestResult, registry::ffi::dirent64_header, registry::sys};
use nix::errno::Errno;

/// RAII single unmapped (`PROT_NONE`) guard page for testing `EFAULT` handling.
pub struct GuardPage {
    ptr: *mut libc::c_void,
    len: usize,
}

impl GuardPage {
    pub fn new() -> io::Result<Self> {
        let len = page_size();
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { ptr, len })
    }

    pub fn ptr(&self) -> *mut libc::c_void {
        self.ptr
    }

    pub fn c_ptr(&self) -> *const libc::c_char {
        self.ptr.cast()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Typed unmapped pointer wrapper accepted by every `mirage::registry::sys`
    /// pointer/buffer/path trait (including `InPtrArg<T>` and `InRawPtr`).
    pub fn arg(&self) -> GuardPtr {
        GuardPtr(self.ptr)
    }
}

/// Copy wrapper around a [`GuardPage`]'s `PROT_NONE` address implementing all
/// `mirage::registry::sys` pointer traits without coherence conflicts with `&T`.
#[derive(Debug, Clone, Copy)]
pub struct GuardPtr(*mut libc::c_void);

impl sys::PathArg for GuardPtr {
    fn to_cstr_arg(self) -> sys::CStrArg<'static> {
        sys::CStrArg::Borrowed(self.0.cast(), std::marker::PhantomData)
    }
}

impl sys::AddrArg for GuardPtr {
    fn into_addr(self) -> *mut libc::c_void {
        self.0
    }
}

impl sys::InBufArg for GuardPtr {
    fn into_in_buf(self) -> *const libc::c_void {
        self.0
    }
}

impl sys::OutBufArg for GuardPtr {
    fn into_out_buf(self) -> *mut libc::c_void {
        self.0
    }
}

impl<T> sys::InPtrArg<T> for GuardPtr {
    fn into_in_ptr(self) -> *const T {
        self.0.cast()
    }
}

impl<T> sys::OutPtrArg<T> for GuardPtr {
    fn into_out_ptr(self) -> *mut T {
        self.0.cast()
    }
}

impl sys::InRawPtr for GuardPtr {
    fn into_in_raw_ptr(self) -> *const libc::c_void {
        self.0
    }
}

impl sys::OutRawPtr for GuardPtr {
    fn into_out_raw_ptr(self) -> *mut libc::c_void {
        self.0
    }
}

impl Drop for GuardPage {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ptr, self.len);
        }
    }
}

impl sys::PathArg for &GuardPage {
    fn to_cstr_arg(self) -> sys::CStrArg<'static> {
        sys::CStrArg::Borrowed(self.c_ptr(), std::marker::PhantomData)
    }
}

impl sys::AddrArg for &GuardPage {
    fn into_addr(self) -> *mut libc::c_void {
        self.ptr
    }
}

impl sys::InBufArg for &GuardPage {
    fn into_in_buf(self) -> *const libc::c_void {
        self.ptr
    }
}

impl sys::OutBufArg for &GuardPage {
    fn into_out_buf(self) -> *mut libc::c_void {
        self.ptr
    }
}

impl<T> sys::OutPtrArg<T> for &GuardPage {
    fn into_out_ptr(self) -> *mut T {
        self.ptr.cast()
    }
}

impl sys::OutRawPtr for &GuardPage {
    fn into_out_raw_ptr(self) -> *mut libc::c_void {
        self.ptr
    }
}

/// RAII two-page mapping: page 0 is `PROT_READ | PROT_WRITE`, page 1 is a
/// `PROT_NONE` guard page (for testing strings/structs straddling a page fault).
pub struct RwGuardPages {
    base: *mut libc::c_void,
    page_size: usize,
}

impl RwGuardPages {
    pub fn new() -> io::Result<Self> {
        let page_size = page_size();
        let base = unsafe {
            libc::mmap(
                ptr::null_mut(),
                page_size * 2,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let guard = unsafe { base.cast::<u8>().add(page_size).cast::<libc::c_void>() };
        if unsafe { libc::mprotect(guard, page_size, libc::PROT_NONE) } != 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::munmap(base, page_size * 2);
            }
            return Err(err);
        }
        Ok(Self { base, page_size })
    }

    pub fn rw_ptr(&self) -> *mut u8 {
        self.base.cast()
    }

    pub fn guard_ptr(&self) -> *mut libc::c_void {
        unsafe { self.base.cast::<u8>().add(self.page_size).cast() }
    }

    pub fn page_size(&self) -> usize {
        self.page_size
    }
}

impl Drop for RwGuardPages {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.base, self.page_size * 2);
        }
    }
}

fn page_size() -> usize {
    let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if sz > 0 { sz as usize } else { 4096 }
}

/// Returns the lowest FD `>= start` that is not currently open in the kernel,
/// preventing synthetic-FD test slots from colliding with inherited FDs such
/// as the in-guest closure's result memfd under parallel test execution.
pub fn find_unused_fd(start: i32) -> i32 {
    (start..)
        .find(|&fd| {
            let rc = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EBADF)
        })
        .expect("should find an unused fd")
}

/// Build a `sockaddr_un` and exact `socklen_t` for either a filesystem socket
/// path (NUL-terminated) or an abstract socket (leading `0u8`, no trailing NUL).
pub fn make_unix_addr(path: &[u8]) -> (libc::sockaddr_un, libc::socklen_t) {
    let mut addr: libc::sockaddr_un = unsafe { mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    assert!(
        path.len() <= addr.sun_path.len(),
        "AF_UNIX path too long ({} > {})",
        path.len(),
        addr.sun_path.len()
    );
    for (i, &b) in path.iter().enumerate() {
        addr.sun_path[i] = b as libc::c_char;
    }
    let nul = usize::from(path.first() != Some(&0) && path.len() < addr.sun_path.len());
    let len = (mem::size_of::<libc::sa_family_t>() + path.len() + nul) as libc::socklen_t;
    (addr, len)
}

/// Extract raw socket path bytes from a `sockaddr_un` returned by
/// `getsockname`/`getpeername`/`accept`/`recvfrom`.
pub fn extract_unix_path(addr: &libc::sockaddr_un, len: libc::socklen_t) -> Vec<u8> {
    let hdr = mem::size_of::<libc::sa_family_t>();
    let n = (len as usize).saturating_sub(hdr).min(addr.sun_path.len());
    let raw = unsafe { std::slice::from_raw_parts(addr.sun_path.as_ptr().cast::<u8>(), n) };
    if raw.first() == Some(&0) {
        return raw.to_vec();
    }
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    raw[..end].to_vec()
}

/// Read all directory entry names from an open directory FD using raw
/// `SYS_getdents64` and Mirage's packed [`dirent64_header`] parser.
pub fn read_dir_entries_fd(fd: i32) -> std::result::Result<Vec<String>, String> {
    let mut buf = [0u8; 4096];
    let mut names = Vec::new();
    let hdr_size = mem::size_of::<dirent64_header>();

    loop {
        let n = unsafe { libc::syscall(libc::SYS_getdents64, fd, buf.as_mut_ptr(), buf.len()) };
        if n < 0 {
            return Err(format!(
                "getdents64({fd}) failed: {}",
                io::Error::last_os_error()
            ));
        }
        if n == 0 {
            break;
        }
        let n = n as usize;
        let mut off = 0usize;
        while off < n {
            let hdr = dirent64_header::from_bytes(&buf[off..n])
                .ok_or_else(|| format!("truncated dirent64 header at offset {off}"))?;
            let reclen = hdr.d_reclen as usize;
            if reclen < hdr_size || off + reclen > n {
                return Err(format!(
                    "invalid dirent64 d_reclen={reclen} at offset {off}"
                ));
            }
            let name_bytes = &buf[off + hdr_size..off + reclen];
            let name_c = CStr::from_bytes_until_nul(name_bytes)
                .map_err(|_| format!("unterminated d_name at offset {off}"))?;
            names.push(name_c.to_string_lossy().into_owned());
            off += reclen;
        }
    }

    Ok(names)
}

/// Open `path` as a directory and read all entry names via `SYS_getdents64`.
pub fn read_dir_entries(path: &str) -> std::result::Result<Vec<String>, String> {
    let path_c = CString::new(path).map_err(|_| format!("path contains NUL: {path:?}"))?;
    let fd = unsafe {
        libc::open(
            path_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "open({path:?}, O_DIRECTORY) failed: {}",
            io::Error::last_os_error()
        ));
    }
    let res = read_dir_entries_fd(fd);
    unsafe {
        libc::close(fd);
    }
    res
}

/// Call `uname(2)` into a poison-filled (`0xAA`) `MaybeUninit<libc::utsname>`
/// buffer and return the raw struct bytes so tests can verify no uninitialized
/// tail bytes leak.
pub fn read_utsname_raw() -> std::result::Result<Vec<u8>, String> {
    let mut uts = mem::MaybeUninit::<libc::utsname>::uninit();
    unsafe {
        ptr::write_bytes(
            uts.as_mut_ptr().cast::<u8>(),
            0xAA,
            mem::size_of::<libc::utsname>(),
        );
        if libc::uname(uts.as_mut_ptr()) != 0 {
            return Err(format!("uname failed: {}", io::Error::last_os_error()));
        }
        Ok(
            std::slice::from_raw_parts(uts.as_ptr().cast::<u8>(), mem::size_of::<libc::utsname>())
                .to_vec(),
        )
    }
}

/// In-guest probe helper that aggregates assertion failures and provides
/// shared low-level syscall testing primitives.
#[derive(Default)]
pub struct Probe {
    failures: Vec<String>,
}

impl Probe {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn fail(&mut self, msg: impl Into<String>) {
        self.failures.push(msg.into());
    }

    pub fn check(&mut self, label: &str, cond: bool, detail: impl fmt::Display) {
        if !cond {
            self.failures.push(format!("{label}: {detail}"));
        }
    }

    pub fn expect_eq<T: PartialEq + fmt::Debug>(&mut self, label: &str, actual: T, expected: T) {
        if actual != expected {
            self.failures
                .push(format!("{label}: expected {expected:?}, got {actual:?}"));
        }
    }

    pub fn expect_ne<T: PartialEq + fmt::Debug>(&mut self, label: &str, actual: T, unexpected: T) {
        if actual == unexpected {
            self.failures.push(format!(
                "{label}: expected value != {unexpected:?}, got {actual:?}"
            ));
        }
    }

    pub fn expect_ok<T, E: fmt::Display>(
        &mut self,
        label: &str,
        res: std::result::Result<T, E>,
    ) -> Option<T> {
        match res {
            Ok(v) => Some(v),
            Err(e) => {
                self.failures
                    .push(format!("{label}: unexpected error: {e}"));
                None
            }
        }
    }

    pub fn expect_io_errno<T>(&mut self, label: &str, expected: Errno, res: io::Result<T>) {
        match res {
            Ok(_) => self.failures.push(format!(
                "{label}: expected errno {expected:?} ({}), got Ok",
                expected as i32
            )),
            Err(e) => {
                let got = e.raw_os_error();
                if got != Some(expected as i32) {
                    self.failures.push(format!(
                        "{label}: expected errno {expected:?} ({}), got {got:?} ({e})",
                        expected as i32
                    ));
                }
            }
        }
    }

    pub fn expect_errno(&mut self, label: &str, expected: Errno, f: impl FnOnce() -> libc::c_long) {
        let rc = f();
        let err = self.last_errno();
        if rc != -1 || err != expected as i32 {
            self.failures.push(format!(
                "{label}: expected (-1, {expected:?} [{}]), got ({rc}, {err})",
                expected as i32
            ));
        }
    }

    pub fn expect_efault(&mut self, label: &str, f: impl FnOnce() -> libc::c_long) {
        self.expect_errno(label, Errno::EFAULT, f);
    }

    pub fn expect_errno_in(
        &mut self,
        label: &str,
        expected: &[Errno],
        f: impl FnOnce() -> libc::c_long,
    ) {
        let rc = f();
        let err = self.last_errno();
        if rc != -1 || !expected.iter().any(|&e| e as i32 == err) {
            self.failures.push(format!(
                "{label}: expected (-1, one of {expected:?}), got ({rc}, {err})"
            ));
        }
    }

    pub fn expect_sys_ok(&mut self, label: &str, res: sys::SysResult) -> Option<i64> {
        match res {
            Ok(v) => Some(v),
            Err(e) => {
                self.failures
                    .push(format!("{label}: expected Ok, got {e:?} ({})", e as i32));
                None
            }
        }
    }

    pub fn expect_sys_err(&mut self, label: &str, expected: Errno, res: sys::SysResult) {
        match res {
            Ok(v) => self.failures.push(format!(
                "{label}: expected {expected:?} ({}), got Ok({v})",
                expected as i32
            )),
            Err(got) if got != expected => self.failures.push(format!(
                "{label}: expected {expected:?} ({}), got {got:?} ({})",
                expected as i32, got as i32
            )),
            Err(_) => {}
        }
    }

    pub fn expect_sys_err_in(&mut self, label: &str, expected: &[Errno], res: sys::SysResult) {
        match res {
            Ok(v) => self.failures.push(format!(
                "{label}: expected one of {expected:?}, got Ok({v})"
            )),
            Err(got) if !expected.contains(&got) => self.failures.push(format!(
                "{label}: expected one of {expected:?}, got {got:?} ({})",
                got as i32
            )),
            Err(_) => {}
        }
    }

    pub fn expect_sys_efault(&mut self, label: &str, res: sys::SysResult) {
        self.expect_sys_err(label, Errno::EFAULT, res);
    }

    pub fn last_errno(&self) -> i32 {
        io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    pub fn guard_page(&self) -> GuardPage {
        GuardPage::new().expect("mmap PROT_NONE guard page")
    }

    pub fn rw_guard_pages(&self) -> RwGuardPages {
        RwGuardPages::new().expect("mmap RW + PROT_NONE guard pages")
    }

    pub fn find_unused_fd(&self, start: i32) -> i32 {
        find_unused_fd(start)
    }

    /// Open `path` as a directory (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`) and
    /// relocate it to an unused FD slot `>= min_fd`.
    pub fn open_synthetic_fd(&self, path: &CStr, min_fd: i32) -> std::result::Result<i32, String> {
        let raw_fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            return Err(format!(
                "open({path:?}, O_DIRECTORY) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let slot = self.find_unused_fd(min_fd);
        if raw_fd != slot {
            let d = unsafe { libc::dup2(raw_fd, slot) };
            unsafe { libc::close(raw_fd) };
            if d != slot {
                return Err(format!(
                    "dup2({raw_fd}, {slot}) failed: {}",
                    io::Error::last_os_error()
                ));
            }
        }
        Ok(slot)
    }

    pub fn read_dir_entries_fd(&self, fd: i32) -> std::result::Result<Vec<String>, String> {
        read_dir_entries_fd(fd)
    }

    pub fn read_dir_entries(&self, path: &str) -> std::result::Result<Vec<String>, String> {
        read_dir_entries(path)
    }

    /// Asserts that directory entries (excluding `"."` and `".."`, sorted) match `expected`.
    pub fn expect_dir_entries(&mut self, label: &str, path: &str, expected: &[&str]) {
        match read_dir_entries(path) {
            Ok(mut entries) => {
                entries.retain(|n| n != "." && n != "..");
                entries.sort();
                let mut exp: Vec<String> = expected.iter().map(|s| (*s).to_string()).collect();
                exp.sort();
                if entries != exp {
                    self.failures.push(format!(
                        "{label}: expected dir {path:?} entries {exp:?}, got {entries:?}"
                    ));
                }
            }
            Err(e) => self.failures.push(format!("{label}: {e}")),
        }
    }

    pub fn make_unix_addr(&self, path: &[u8]) -> (libc::sockaddr_un, libc::socklen_t) {
        make_unix_addr(path)
    }

    pub fn extract_unix_path(&self, addr: &libc::sockaddr_un, len: libc::socklen_t) -> Vec<u8> {
        extract_unix_path(addr, len)
    }

    pub fn read_utsname_raw(&self) -> std::result::Result<Vec<u8>, String> {
        read_utsname_raw()
    }

    pub fn finish(self) -> GuestResult<(), String> {
        if self.failures.is_empty() {
            Ok(())
        } else {
            Err(self.failures.join("\n"))
        }
    }

    pub fn finish_with<T>(self, val: T) -> GuestResult<T, String> {
        if self.failures.is_empty() {
            Ok(val)
        } else {
            Err(self.failures.join("\n"))
        }
    }
}

/// Run an in-guest syscall probe using `gauntlet.mirage()`.
///
/// Wraps `mirage::register_guest_entrypoint!` directly at the caller's source
/// location so each invocation gets a unique `mirage_entrypoints` linker key.
#[macro_export]
macro_rules! gauntlet_probe {
    ($gauntlet:expr, |$p:ident| -> $ret:ty $body:block) => {{
        let __mirage = ($gauntlet).mirage();
        let __entry = $crate::__mirage::register_guest_entrypoint!(
            &__mirage,
            |_unused: ()| -> $crate::__mirage::GuestResult<$ret, String> {
                let mut $p = $crate::probe::Probe::new();
                let __res: ::std::result::Result<$ret, String> = (|| $body)();
                match __res {
                    Ok(__val) => $p.finish_with(__val),
                    Err(__e) => {
                        $p.fail(__e);
                        Err($p.finish().unwrap_err())
                    }
                }
            }
        );
        __entry.run(()).map_err($crate::TestError::from)
    }};
    ($gauntlet:expr, |$p:ident| $body:block) => {{
        let __mirage = ($gauntlet).mirage();
        let __entry = $crate::__mirage::register_guest_entrypoint!(
            &__mirage,
            |_unused: ()| -> $crate::__mirage::GuestResult<(), String> {
                let mut $p = $crate::probe::Probe::new();
                let __res: ::std::result::Result<(), String> = (|| {
                    $body
                    #[allow(unreachable_code)]
                    Ok(())
                })();
                if let Err(__e) = __res {
                    $p.fail(__e);
                }
                $p.finish()
            }
        );
        __entry.run(()).map_err($crate::TestError::from)
    }};
    ($gauntlet:expr, $payload:expr, |$p:ident, $arg:ident : $arg_ty:ty| -> $ret:ty $body:block) => {{
        let __mirage = ($gauntlet).mirage();
        let __entry = $crate::__mirage::register_guest_entrypoint!(
            &__mirage,
            |$arg: $arg_ty| -> $crate::__mirage::GuestResult<$ret, String> {
                let mut $p = $crate::probe::Probe::new();
                let __res: ::std::result::Result<$ret, String> = (|| $body)();
                match __res {
                    Ok(__val) => $p.finish_with(__val),
                    Err(__e) => {
                        $p.fail(__e);
                        Err($p.finish().unwrap_err())
                    }
                }
            }
        );
        __entry.run($payload).map_err($crate::TestError::from)
    }};
    ($gauntlet:expr, $payload:expr, |$p:ident, $arg:ident : $arg_ty:ty| $body:block) => {{
        let __mirage = ($gauntlet).mirage();
        let __entry = $crate::__mirage::register_guest_entrypoint!(
            &__mirage,
            |$arg: $arg_ty| -> $crate::__mirage::GuestResult<(), String> {
                let mut $p = $crate::probe::Probe::new();
                let __res: ::std::result::Result<(), String> = (|| {
                    $body
                    #[allow(unreachable_code)]
                    Ok(())
                })();
                if let Err(__e) = __res {
                    $p.fail(__e);
                }
                $p.finish()
            }
        );
        __entry.run($payload).map_err($crate::TestError::from)
    }};
}

/// Spawn an in-guest probe on an explicit `mirage::Mirage` builder, returning
/// the live task handle so tests can inspect raw `ExitStatus` / piped stdout.
#[macro_export]
macro_rules! gauntlet_spawn_probe {
    ($mirage:expr, |$p:ident| $body:block) => {{
        let __entry = $crate::__mirage::register_guest_entrypoint!(
            &$mirage,
            |_unused: ()| -> $crate::__mirage::GuestResult<(), String> {
                let mut $p = $crate::probe::Probe::new();
                let __res: ::std::result::Result<(), String> = (|| {
                    $body
                    #[allow(unreachable_code)]
                    Ok(())
                })();
                if let Err(__e) = __res {
                    $p.fail(__e);
                }
                $p.finish()
            }
        );
        __entry.spawn(()).map_err($crate::TestError::from)
    }};
    ($mirage:expr, $payload:expr, |$p:ident, $arg:ident : $arg_ty:ty| $body:block) => {{
        let __entry = $crate::__mirage::register_guest_entrypoint!(
            &$mirage,
            |$arg: $arg_ty| -> $crate::__mirage::GuestResult<(), String> {
                let mut $p = $crate::probe::Probe::new();
                let __res: ::std::result::Result<(), String> = (|| {
                    $body
                    #[allow(unreachable_code)]
                    Ok(())
                })();
                if let Err(__e) = __res {
                    $p.fail(__e);
                }
                $p.finish()
            }
        );
        __entry.spawn($payload).map_err($crate::TestError::from)
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_failure_aggregation_and_finish() {
        let mut p = Probe::new();
        p.check("ok_check", true, "fine");
        p.expect_eq("eq_ok", 42, 42);
        p.expect_ne("ne_ok", 1, 2);
        assert_eq!(p.expect_ok("ok_res", Ok::<i32, &str>(7)), Some(7));
        p.expect_io_errno(
            "io_enoent",
            Errno::ENOENT,
            Err::<(), _>(io::Error::from_raw_os_error(libc::ENOENT)),
        );
        assert!(p.finish().is_ok());

        let mut bad = Probe::new();
        bad.check("bad_check", false, "nope");
        bad.expect_eq("bad_eq", 1, 2);
        bad.expect_ne("bad_ne", 3, 3);
        assert_eq!(bad.expect_ok("bad_res", Err::<i32, &str>("boom")), None);
        bad.expect_io_errno("io_ok", Errno::ENOENT, Ok(()));
        bad.expect_io_errno(
            "io_wrong",
            Errno::ENOENT,
            Err::<(), _>(io::Error::from_raw_os_error(libc::EPERM)),
        );
        bad.expect_errno("errno_pass", Errno::EBADF, || unsafe {
            libc::fcntl(-1, libc::F_GETFD) as libc::c_long
        });
        bad.expect_efault("efault_fail", || 0);
        bad.expect_errno_in("errno_in_pass", &[Errno::EBADF, Errno::EINVAL], || unsafe {
            libc::fcntl(-1, libc::F_GETFD) as libc::c_long
        });
        bad.expect_errno_in("errno_in_fail", &[Errno::ENOENT], || 0);

        let err = bad.finish_with(123).unwrap_err();
        for needle in [
            "bad_check",
            "bad_eq",
            "bad_ne",
            "bad_res",
            "io_ok",
            "io_wrong",
            "efault_fail",
            "errno_in_fail",
        ] {
            assert!(err.contains(needle), "missing {needle} in:\n{err}");
        }
        assert!(!err.contains("errno_pass"));
        assert!(!err.contains("errno_in_pass"));
    }

    #[test]
    fn guard_page_and_rw_guard_pages_lifecycle() {
        let gp = GuardPage::new().unwrap();
        assert!(!gp.ptr().is_null());
        assert!(!gp.c_ptr().is_null());
        assert!(gp.len() >= 4096);
        assert!(!gp.is_empty());

        let rwg = RwGuardPages::new().unwrap();
        assert!(rwg.page_size() >= 4096);
        unsafe {
            ptr::write(rwg.rw_ptr(), 0x5A);
            assert_eq!(ptr::read(rwg.rw_ptr()), 0x5A);
        }
        assert!(!rwg.guard_ptr().is_null());
    }

    #[test]
    fn find_unused_fd_and_unix_addr_roundtrip() {
        let fd = find_unused_fd(200);
        assert!(fd >= 200);

        let (fs_addr, fs_len) = make_unix_addr(b"/tmp/test.sock");
        assert_eq!(extract_unix_path(&fs_addr, fs_len), b"/tmp/test.sock");

        let (abs_addr, abs_len) = make_unix_addr(b"\0abstract_sock");
        assert_eq!(extract_unix_path(&abs_addr, abs_len), b"\0abstract_sock");
    }

    #[test]
    fn read_dir_entries_and_utsname_raw() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("alpha.txt"), "a").unwrap();
        std::fs::write(tmp.path().join("beta.txt"), "b").unwrap();

        let mut p = Probe::new();
        p.expect_dir_entries(
            "tmp_dir",
            tmp.path().to_str().unwrap(),
            &["alpha.txt", "beta.txt"],
        );
        assert!(p.finish().is_ok());

        let mut bad = Probe::new();
        bad.expect_dir_entries("wrong", tmp.path().to_str().unwrap(), &["gamma.txt"]);
        assert!(bad.finish().is_err());

        let raw = read_utsname_raw().unwrap();
        assert_eq!(raw.len(), mem::size_of::<libc::utsname>());
        // Ensure uname actually wrote over the poison bytes at offset 0.
        assert_ne!(raw[0], 0xAA);

        let dir_c = CString::new(tmp.path().to_str().unwrap()).unwrap();
        let fd = Probe::new().open_synthetic_fd(&dir_c, 200).unwrap();
        assert!(fd >= 200);
        unsafe { libc::close(fd) };
    }

    #[test]
    fn expect_sys_helpers_and_guard_page_trait_impls() {
        let gp = GuardPage::new().unwrap();
        let mut sfs = mirage::registry::ffi::statfs::default();

        let mut ok = Probe::new();
        assert_eq!(
            ok.expect_sys_ok("statfs_root", unsafe { sys::statfs(c"/", &mut sfs) }),
            Some(0)
        );
        ok.expect_sys_efault("statfs_guard", unsafe { sys::statfs(c"/", &gp) });
        ok.expect_sys_err("close_bad", Errno::EBADF, unsafe { sys::close(-1) });
        ok.expect_sys_err_in("close_bad_in", &[Errno::EBADF, Errno::EINVAL], unsafe {
            sys::close(-1)
        });
        assert!(ok.finish().is_ok());

        let mut bad = Probe::new();
        assert_eq!(bad.expect_sys_ok("bad_ok", Err(Errno::ENOENT)), None);
        bad.expect_sys_err("bad_err_ok", Errno::EPERM, Ok(7));
        bad.expect_sys_err("bad_err_wrong", Errno::EPERM, Err(Errno::ENOENT));
        bad.expect_sys_err_in("bad_in_ok", &[Errno::EINVAL], Ok(0));
        bad.expect_sys_err_in("bad_in_wrong", &[Errno::EINVAL], Err(Errno::EACCES));
        bad.expect_sys_efault("bad_efault", Ok(0));
        let err = bad.finish().unwrap_err();
        for needle in [
            "bad_ok",
            "bad_err_ok",
            "bad_err_wrong",
            "bad_in_ok",
            "bad_in_wrong",
            "bad_efault",
        ] {
            assert!(err.contains(needle), "missing {needle} in:\n{err}");
        }
    }
}
