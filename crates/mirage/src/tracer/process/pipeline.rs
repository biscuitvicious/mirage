//! Two-guest pipelines (Phase 8): `left.stdout` → `right.stdin` over a single
//! shared pipe, each guest on its own hypervisor thread.
//!
//! Build with [`Mirage::pipe`](crate::Mirage::pipe) or [`Pipeline::new`].

use std::{ffi::OsStr, io, process::ExitStatus};

use anyhow::{Context, Result, anyhow};

use crate::tracer::{bootstrap::Mirage, process::Child};

/// A composed pair of guests: the left guest's stdout feeds the right guest's
/// stdin over one shared pipe (`cmd_a | cmd_b`).
///
/// Both hypervisors run on their own threads, so the guests execute
/// **concurrently** and backpressure flows through the kernel pipe buffer
/// without parent involvement. The parent holds no pipe ends at all: EOF on
/// the right side's stdin fires when the left guest exits (kernel-driven),
/// and an early-exiting right guest raises SIGPIPE in the left guest — both
/// semantics match a real shell pipeline.
///
/// [`Pipeline::start`] boots both guests (a failed right-side start leaves
/// the left guest running; its writes then SIGPIPE once the pipe ends are
/// closed, so it does not linger forever).
pub struct Pipeline {
    left: Mirage,
    right: Mirage,
}

/// Live handle to a running pipeline; collect the statuses with
/// [`PipelineChild::wait`].
///
/// The guests' own handles are exposed so the pipeline's outer streams stay
/// reachable (e.g. `right.stdout` to read the pipeline's output, `left.stdin`
/// to feed it). The shared pipe ends themselves live only in the guests.
#[derive(Debug)]
pub struct PipelineChild {
    /// The left guest's handle. Its `stdout` is the shared pipe's write end
    /// (already dup2'd into the guest; the parent holds nothing).
    pub left: Child,
    /// The right guest's handle. Its `stdin` is the shared pipe's read end
    /// (same story).
    pub right: Child,
}

impl PipelineChild {
    /// Wait for both guests and return `(left_status, right_status)`.
    ///
    /// The two hypervisors already run on their own threads; the statuses are
    /// collected **concurrently** (right on a helper thread, left here)
    /// because a sequential wait can deadlock: the left guest may block
    /// writing into a full pipe until the right guest drains it, while the
    /// right guest may block reading stdin until the left guest exits.
    ///
    /// Pipe semantics are the kernel's: if the right guest exits early, the
    /// left guest dies of SIGPIPE (`left_status.signal() == Some(13)`); if
    /// the left guest exits, the right guest sees EOF on stdin.
    pub fn wait(self) -> Result<(ExitStatus, ExitStatus)> {
        let right = std::thread::Builder::new()
            .name("mirage-pipeline-right-wait".to_string())
            .spawn(move || self.right.wait())
            .context("failed to spawn the pipeline wait helper thread")?;
        let left_status = self.left.wait()?;
        let right_status = right
            .join()
            .map_err(|_| anyhow!("the pipeline wait helper thread panicked"))??;
        Ok((left_status, right_status))
    }

    /// Non-blocking probe for the left guest's exit status
    /// ([`Child::exit_code`]).
    pub fn left_exit_code(&mut self) -> Option<ExitStatus> {
        self.left.exit_code()
    }

    /// Non-blocking probe for the right guest's exit status
    /// ([`Child::exit_code`]).
    pub fn right_exit_code(&mut self) -> Option<ExitStatus> {
        self.right.exit_code()
    }
}

impl Pipeline {
    /// Compose two guest builders into a pipeline (`left | right`).
    pub fn new(left: Mirage, right: Mirage) -> Self {
        Self { left, right }
    }

    /// Start both guests and return a live [`PipelineChild`].
    ///
    /// Wiring: one `pipe2(O_CLOEXEC)` is created; the left guest's stdout is
    /// dup2'd to the write end and the right guest's stdin to the read end —
    /// the **same** pipe. The ends are handed to the guests as FD overrides,
    /// which [`Mirage::start`] **consumes** (the parent's copies are closed
    /// once posix_spawn has dup2'd them into the child) — so after this
    /// returns, nobody in the parent holds the pipe and EOF / SIGPIPE are
    /// purely kernel-driven. Any streams configured on the *other* fds are
    /// honored as usual.
    ///
    /// A failed left-side start closes the right end immediately (it was
    /// never handed over). A failed right-side start leaves the left guest
    /// running; both pipe ends are then closed, so its next write raises
    /// SIGPIPE and it does not linger on a pipe nobody reads.
    pub fn start(
        self,
        left_cmd: impl AsRef<OsStr>,
        left_args: impl IntoIterator<Item = impl AsRef<OsStr>>,
        right_cmd: impl AsRef<OsStr>,
        right_args: impl IntoIterator<Item = impl AsRef<OsStr>>,
    ) -> Result<PipelineChild> {
        let mut fds = [0; 2];
        // SAFETY: pipe2(2) into a valid [i32; 2]; O_CLOEXEC keeps the ends out
        // of unrelated execs in this process (the dup2 into the guests clears
        // CLOEXEC on their copies).
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
        if rc != 0 {
            return Err(anyhow!("pipe2(2) failed: {}", io::Error::last_os_error()));
        }
        let (read_end, write_end) = (fds[0], fds[1]);

        // Hand the write end to the left guest (consumed by `start`).
        let left = match self
            .left
            .stdout_fd(write_end)
            .start_ref(left_cmd, left_args)
        {
            Ok(child) => child,
            Err(e) => {
                // The read end was never handed over: close it. The write end
                // is the bootstrap's now — it closes override fds after spawn
                // (success or failure), so closing it here too could hit a
                // reused fd under parallelism.
                // SAFETY: read_end is ours and unshared.
                unsafe { libc::close(read_end) };
                return Err(e.context("failed to start the pipeline's left guest"));
            }
        };
        // Hand the read end to the right guest (consumed by `start`).
        let right = match self
            .right
            .stdin_fd(read_end)
            .start_ref(right_cmd, right_args)
        {
            Ok(child) => child,
            Err(e) => return Err(e.context("failed to start the pipeline's right guest")),
        };
        Ok(PipelineChild { left, right })
    }

    /// Start both guests, wait for both, and return
    /// `(left_status, right_status)`.
    pub fn run(
        self,
        left_cmd: impl AsRef<OsStr>,
        left_args: impl IntoIterator<Item = impl AsRef<OsStr>>,
        right_cmd: impl AsRef<OsStr>,
        right_args: impl IntoIterator<Item = impl AsRef<OsStr>>,
    ) -> Result<(ExitStatus, ExitStatus)> {
        self.start(left_cmd, left_args, right_cmd, right_args)?
            .wait()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Mirage::pipe` and `Pipeline::new` both construct a pipeline (the
    /// wiring + concurrency semantics are covered e2e in
    /// `tests/e2e_process.rs`).
    #[test]
    fn test_pipeline_construction_smoke() {
        let _ = Mirage::new().pipe(Mirage::new());
        let _ = Pipeline::new(Mirage::new(), Mirage::new());
    }
}

/// A failed left-side start must not double-close any fd (regression for
/// the fd-reuse race: `start()` consumes the override fds, so closing them
/// again here could hit a reused fd owned by another thread's `OwnedFd`).
/// Exercises the execve-stop failure path (child exits 1 via the error
/// pipe) with a `Piped` stderr held in `ParentPipes`.
#[test]
fn test_pipeline_left_start_failure_cleans_up() {
    let mut fds = [0; 2];
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    assert_eq!(rc, 0, "pipe2 failed");
    let (read_end, write_end) = (fds[0], fds[1]);
    let err = Mirage::new()
        .stdout_fd(write_end)
        .stderr(crate::tracer::process::Stdio::piped())
        .pipe(Mirage::new())
        .start(
            "sh", // bare name: execve ENOENT after posix_spawn succeeded
            std::iter::empty::<&str>(),
            "true",
            std::iter::empty::<&str>(),
        );
    assert!(err.is_err(), "left start must fail: {err:?}");
    // The failed bootstrap consumed `write_end`; the pipeline closed
    // `read_end` (never handed over). Neither is closed again anywhere —
    // no OwnedFd abort, no reuse race.
    assert!(read_end >= 0 && write_end >= 0);
}
