//! Shared async, pipe, and `mirage::Child` stream-draining helpers for E2E tests.

use std::{
    fs::File,
    future::Future,
    io::{self, Read},
    os::unix::io::RawFd,
    pin::pin,
    process::ExitStatus,
    task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
};

use mirage::Child;

/// Drive a hypervisor future that blocks its calling thread internally and
/// therefore must resolve in a single `poll`.
pub fn block_on_single_poll<F: Future>(f: F) -> F::Output {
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

/// Run an async closure on a multi-threaded Tokio runtime with `workers` worker
/// threads and all drivers enabled.
pub fn with_tokio_rt<F, Fut, T>(workers: usize, f: F) -> crate::Result<T>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = crate::Result<T>>,
{
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .map_err(anyhow::Error::from)?;
    rt.block_on(f())
}

/// Create an anonymous pipe with `O_CLOEXEC` set on both ends so sibling
/// spawns never inherit unused pipe ends.
pub fn cloexec_pipe() -> io::Result<(RawFd, RawFd)> {
    let mut fds = [0; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((fds[0], fds[1]))
}

/// Convenience read-to-EOF helpers for [`mirage::Child`] piped stdio handles.
pub trait ChildExt {
    fn read_stdout_to_end(&mut self) -> Vec<u8>;
    fn read_stderr_to_end(&mut self) -> Vec<u8>;
}

impl ChildExt for Child {
    #[track_caller]
    fn read_stdout_to_end(&mut self) -> Vec<u8> {
        let mut out = File::from(self.stdout.take().expect("stdout end must be present"));
        let mut bytes = Vec::new();
        out.read_to_end(&mut bytes)
            .expect("failed reading child stdout to EOF");
        bytes
    }

    #[track_caller]
    fn read_stderr_to_end(&mut self) -> Vec<u8> {
        let mut err = File::from(self.stderr.take().expect("stderr end must be present"));
        let mut bytes = Vec::new();
        err.read_to_end(&mut bytes)
            .expect("failed reading child stderr to EOF");
        bytes
    }
}

/// Register `stream_output()` on every child first (so all loop-multiplexed
/// pipes enter the poll set together), then drain each child's stdout to EOF
/// and wait for its exit status.
pub fn drain_stream_outputs(children: Vec<Child>) -> anyhow::Result<Vec<(Vec<u8>, ExitStatus)>> {
    let streams: Vec<_> = children
        .into_iter()
        .map(|child| child.stream_output())
        .collect::<anyhow::Result<Vec<_>>>()?;
    let mut results = Vec::with_capacity(streams.len());
    for mut stream in streams {
        let rx = stream.stdout.take().expect("stdout piped by default");
        let mut bytes = Vec::new();
        while let Ok(chunk) = rx.recv() {
            bytes.extend_from_slice(&chunk);
        }
        let status = stream.wait()?;
        results.push((bytes, status));
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_on_single_poll_returns_ready_value() {
        let val = block_on_single_poll(async { 42 });
        assert_eq!(val, 42);
    }

    #[test]
    #[should_panic(expected = "must complete in a single poll")]
    fn block_on_single_poll_panics_on_pending() {
        block_on_single_poll(std::future::pending::<()>());
    }

    #[test]
    fn with_tokio_rt_runs_future() {
        let out = with_tokio_rt(2, || async { Ok("ok".to_string()) }).unwrap();
        assert_eq!(out, "ok");
    }

    #[test]
    fn cloexec_pipe_sets_cloexec_and_roundtrips() {
        let (r, w) = cloexec_pipe().unwrap();
        for fd in [r, w] {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert_ne!(flags, -1);
            assert_ne!(flags & libc::FD_CLOEXEC, 0, "fd {fd} must have FD_CLOEXEC");
        }
        let msg = b"pipe-ok";
        let wrote = unsafe { libc::write(w, msg.as_ptr().cast(), msg.len()) };
        assert_eq!(wrote, msg.len() as isize);
        unsafe { libc::close(w) };

        let mut buf = [0u8; 16];
        let read = unsafe { libc::read(r, buf.as_mut_ptr().cast(), buf.len()) };
        unsafe { libc::close(r) };
        assert_eq!(read, msg.len() as isize);
        assert_eq!(&buf[..msg.len()], msg);
    }
}
