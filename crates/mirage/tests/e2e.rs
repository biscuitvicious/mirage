use std::{ffi::CStr, fs, io, path::Path, sync::OnceLock};

use gauntlet::*;
use libc::utsname;
use rstest_reuse::template;

define_gauntlet_env!();
define_gauntlet_test_template!();
define_alpine_test_template!();

/// Build a `Mirage` from the gauntlet case's mounts + seccomp, for the
/// in-process closure API.
pub(crate) fn case_mirage(gauntlet: &Gauntlet) -> mirage::Mirage {
    mirage::Mirage::new()
        .mounts(gauntlet.mounts.clone())
        .seccomp(gauntlet.seccomp)
        .clear_env(gauntlet.clear_env)
}

/// Minimal `block_on` for the async API tests: the hypervisor future blocks
/// its driving thread internally, so a single poll completes it.
pub(crate) fn block_on<F: std::future::Future>(f: F) -> F::Output {
    use std::{
        pin::pin,
        task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
    };
    fn noop_raw() -> RawWaker {
        fn clone(_: *const ()) -> RawWaker {
            noop_raw()
        }
        fn wake(_: *const ()) {}
        fn wake_by_ref(_: *const ()) {}
        fn drop(_: *const ()) {}
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake_by_ref, drop);
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    // SAFETY: the vtable is valid for the lifetime of the poll below.
    let waker = unsafe { Waker::from_raw(noop_raw()) };
    let mut cx = Context::from_waker(&waker);
    match pin!(f).poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("the hypervisor future must complete in a single poll"),
    }
}

pub(crate) fn get_host_uname() -> Vec<String> {
    let mut uts: utsname = unsafe { std::mem::zeroed() };
    unsafe { libc::uname(&mut uts) };

    let mut parts: Vec<String> = [
        uts.sysname,
        uts.release,
        uts.version,
        uts.machine,
        uts.domainname,
    ]
    .into_iter()
    .map(|data| {
        unsafe { CStr::from_ptr(data.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    })
    .collect();

    parts.insert(1, "localhost".into());

    parts
}

/// Guest kernel release as a comparable `[major, minor, patch]` (zero-padded).
/// The test process runs on the guest kernel (the device, for Android runs).
pub(crate) fn guest_kernel_release() -> [u32; 3] {
    static RELEASE: OnceLock<[u32; 3]> = OnceLock::new();
    *RELEASE.get_or_init(|| {
        let host = get_host_uname();
        let mut parts = host[2].split('.').filter_map(|p| p.parse::<u32>().ok());
        [
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
        ]
    })
}

/// True if the guest kernel implements `close_range` (Linux >= 5.9). Older
/// kernels (e.g. Android 11's 5.4) return ENOSYS, so the close_range tests
/// are skipped there rather than asserting kernel capability through mirage.
pub(crate) fn guest_supports_close_range() -> bool {
    guest_kernel_release() >= [5, 9, 0]
}

/// True if the guest kernel implements `openat2` (Linux >= 5.6).
pub(crate) fn guest_supports_openat2() -> bool {
    guest_kernel_release() >= [5, 6, 0]
}

/// Returns the lowest FD `>= start` that is not currently open in the kernel,
/// preventing synthetic-FD test slots from colliding with inherited FDs such
/// as the in-guest closure's result memfd under parallel test execution.
pub(crate) fn find_unused_fd(start: i32) -> i32 {
    (start..)
        .find(|&fd| {
            let rc = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EBADF)
        })
        .expect("should find an unused fd")
}

pub(crate) fn is_perm_denied(err: Option<i32>) -> bool {
    matches!(err, Some(libc::EACCES | libc::EPERM))
}

pub(crate) fn host_allows_mkfifo(dir: &Path) -> bool {
    let p = dir.join(".probe.fifo");
    let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
    let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
    if rc == 0 {
        let _ = fs::remove_file(&p);
        true
    } else {
        !is_perm_denied(io::Error::last_os_error().raw_os_error())
    }
}

pub(crate) fn host_allows_mknod_sock(dir: &Path) -> bool {
    let p = dir.join(".probe.mknod.sock");
    let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
    let rc = unsafe { libc::mknod(c.as_ptr(), libc::S_IFSOCK | 0o600, 0) };
    if rc == 0 {
        let _ = fs::remove_file(&p);
        true
    } else {
        !is_perm_denied(io::Error::last_os_error().raw_os_error())
    }
}

pub(crate) fn host_allows_hard_link(dir: &Path) -> bool {
    let src = dir.join(".probe.hl.src");
    let dst = dir.join(".probe.hl.dst");
    if fs::write(&src, b"").is_err() {
        return false;
    }
    let allowed = match fs::hard_link(&src, &dst) {
        Ok(()) => {
            let _ = fs::remove_file(&dst);
            true
        }
        Err(e) => !is_perm_denied(e.raw_os_error()),
    };
    let _ = fs::remove_file(&src);
    allowed
}

pub(crate) fn host_allows_unix_bind(dir: &Path) -> bool {
    let p = dir.join(".p.sock");
    let bytes = p.to_str().unwrap().as_bytes();
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return false;
    }
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (i, &b) in bytes.iter().enumerate() {
        addr.sun_path[i] = b as libc::c_char;
    }
    let len = (2 + bytes.len() + 1) as libc::socklen_t;
    let rc = unsafe { libc::bind(fd, (&addr as *const libc::sockaddr_un).cast(), len) };
    let err = if rc < 0 {
        io::Error::last_os_error().raw_os_error()
    } else {
        None
    };
    unsafe { libc::close(fd) };
    let _ = fs::remove_file(&p);
    rc == 0 || !is_perm_denied(err)
}

#[path = "e2e/bench.rs"]
mod bench;
#[path = "e2e/bootstrap.rs"]
mod bootstrap;
#[path = "e2e/fds_and_ipc.rs"]
mod fds_and_ipc;
#[path = "e2e/fs_metadata.rs"]
mod fs_metadata;
#[path = "e2e/fs_paths.rs"]
mod fs_paths;
#[path = "e2e/identity.rs"]
mod identity;
#[path = "e2e/mounts.rs"]
mod mounts;
#[path = "e2e/overlay.rs"]
mod overlay;
#[path = "e2e/process.rs"]
mod process;
#[path = "e2e/real_world.rs"]
mod real_world;
#[path = "e2e/stress.rs"]
mod stress;
#[path = "e2e/threading.rs"]
mod threading;
