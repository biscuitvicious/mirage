use std::io;

use gauntlet::*;
use rstest_reuse::template;

define_gauntlet_env!();
define_gauntlet_test_template!();
define_gauntlet_lib_test_template!();
define_gauntlet_bin_test_template!();
define_alpine_test_template!();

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
