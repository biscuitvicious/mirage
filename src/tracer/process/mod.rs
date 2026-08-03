use std::{os::fd::OwnedFd, sync::mpsc, thread::JoinHandle};

use anyhow::{Context, Result, anyhow};

use crate::tracer::{
    bootstrap::{Bootstrap, BootstrapHandover, BootstrapInit},
    hypervisor::Hypervisor,
};

/// Describes how a guest's standard stream (stdin/stdout/stderr) is connected.
///
/// Mirrors [`std::process::Stdio`] (Phase 5 of the process API plan):
///
/// * [`Stdio::Inherit`] — keep whatever fd is already open in the child
///   (including a shell redirection like `mirage ... -- cmd < file`).
/// * [`Stdio::Null`] — redirect to `/dev/null` (sugar: `Mirage::quiet()` sets
///   all three streams to this).
/// * [`Stdio::Piped`] — the parent creates a pipe and dup2s the child end onto
///   the stream in the child. The parent end is held open by the tracer for the
///   guest's lifetime (so a guest writing more than a pipe buffer's worth does
///   not get SIGPIPE); `start()`/`Child` (Phase 6) will hand it to the caller.
///
/// All wiring happens in the parent via `posix_spawn_file_actions` before the
/// guest executes — the child never opens or dup2s anything itself.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Stdio {
    /// Keep the fd inherited at spawn.
    Inherit,
    /// dup2 `/dev/null` onto the stream.
    Null,
    /// Connect the stream to a parent-created pipe.
    Piped,
}

/// The resolved spawn-time action for one standard stream, after honoring any
/// FD override (see [`Stdio::action`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StdioAction {
    /// Leave the fd exactly as inherited (no file action).
    Inherit,
    /// `open("/dev/null")` onto `target` with `flags` (`O_RDONLY` for stdin,
    /// `O_WRONLY` for stdout/stderr).
    OpenNull { target: i32, flags: i32 },
    /// `dup2(fd, target)` — `fd` is either a caller-supplied override or a
    /// pipe child-end for a `Piped` stream.
    Dup2 { fd: i32, target: i32 },
}

impl Stdio {
    /// Keep whatever fd is currently open.
    pub fn inherit() -> Self {
        Stdio::Inherit
    }

    /// Redirect to `/dev/null`.
    pub fn null() -> Self {
        Stdio::Null
    }

    /// Connect to a parent-created pipe (child end dup2'd onto the stream).
    pub fn piped() -> Self {
        Stdio::Piped
    }

    pub(crate) fn is_piped(self) -> bool {
        matches!(self, Stdio::Piped)
    }

    /// Resolve this stream into a spawn-time file action.
    ///
    /// Precedence: an explicit FD override always wins over `self`. Otherwise
    /// `Inherit` leaves the fd alone, `Null` opens `/dev/null` onto `target`
    /// (`O_RDONLY` for stdin, `O_WRONLY` otherwise), and `Piped` dup2s the pipe
    /// `child_end` onto `target`.
    pub(crate) fn action(
        self,
        override_fd: Option<std::os::unix::io::RawFd>,
        target: i32,
        child_end: Option<std::os::unix::io::RawFd>,
    ) -> StdioAction {
        if let Some(fd) = override_fd {
            return StdioAction::Dup2 { fd, target };
        }
        match self {
            Stdio::Inherit => StdioAction::Inherit,
            Stdio::Null => StdioAction::OpenNull {
                target,
                flags: if target == libc::STDIN_FILENO {
                    libc::O_RDONLY
                } else {
                    libc::O_WRONLY
                },
            },
            Stdio::Piped => StdioAction::Dup2 {
                fd: child_end.expect("Piped stdio requires a pipe child end"),
                target,
            },
        }
    }
}

/// Parent-held ends of any `Stdio::Piped` streams, one per standard stream.
///
/// These keep the guest's piped streams alive for its whole lifetime: a guest
/// writing to a piped stdout whose parent end was closed would die of SIGPIPE,
/// and a guest reading from a piped stdin whose parent end was closed would see
/// premature EOF. Owned by the [`Child`] handle (returned by `Mirage::start`)
/// and closed when the handle drops.
#[derive(Debug)]
pub struct ParentPipes {
    /// Write end of the guest's stdin pipe (parent feeds guest input here).
    pub stdin: Option<OwnedFd>,
    /// Read end of the guest's stdout pipe (parent reads guest output here).
    pub stdout: Option<OwnedFd>,
    /// Read end of the guest's stderr pipe.
    pub stderr: Option<OwnedFd>,
}

impl ParentPipes {
    /// Close every held end, leaving the struct empty but still movable (used
    /// when a `posix_spawn` file-actions init fails and the wiring falls back
    /// to plain inheritance).
    pub(crate) fn close_all(&mut self) {
        self.stdin.take();
        self.stdout.take();
        self.stderr.take();
    }
}

/// A handle to a traced guest running on a background hypervisor thread,
/// returned by [`Mirage::start`](crate::Mirage::start).
///
/// The guest keeps running independently of this handle: dropping it does
/// **not** kill the guest. It only releases the parent-held pipe ends (a guest
/// reading piped stdin then sees EOF; a guest writing to a piped stdout with no
/// reader would eventually SIGPIPE). Use [`Child::wait`] to block until exit.
///
/// The `stdin`/`stdout`/`stderr` fields are present only for streams configured
/// [`Stdio::Piped`]: `stdin` is the **write** end (write guest input into it),
/// `stdout`/`stderr` are **read** ends (read guest output from them). The ends
/// stay open for the guest's whole lifetime, so a guest that produces more than
/// a pipe buffer (~64KB) requires draining concurrently (e.g. from a reader
/// thread) to make progress.
#[derive(Debug)]
pub struct Child {
    /// Hypervisor thread. `None` once joined by `wait`.
    thread: Option<JoinHandle<()>>,
    /// The hypervisor's result, delivered after the guest exits.
    result_rx: mpsc::Receiver<Result<std::process::ExitStatus>>,
    /// First polled result, cached so `exit_code()`/`wait()` agree.
    cached_result: Option<Result<std::process::ExitStatus>>,
    /// Write end of the guest's stdin pipe, if configured `Stdio::Piped`.
    pub stdin: Option<OwnedFd>,
    /// Read end of the guest's stdout pipe, if configured `Stdio::Piped`.
    pub stdout: Option<OwnedFd>,
    /// Read end of the guest's stderr pipe, if configured `Stdio::Piped`.
    pub stderr: Option<OwnedFd>,
}

impl Child {
    /// Bootstrap the guest and run its hypervisor on a background thread.
    ///
    /// The ptrace relationship is bound to the thread that seizes the child:
    /// only that thread may issue further ptrace requests and `waitpid` it
    /// (any other thread gets `ESRCH`). The **entire** bootstrap —
    /// `posix_spawn` → seize → execve-stop wait → handover — therefore runs
    /// on this spawned thread, so it is the tracer from the very first
    /// `PTRACE_SEIZE`. The child is held stopped on the sync-pipe barrier
    /// until the seizing thread releases it, so there is no race across the
    /// handoff.
    ///
    /// The parent-held ends of any `Stdio::Piped` streams are delivered back
    /// to the caller once the guest is bootstrapped (before it starts running),
    /// via the `pipes_rx` channel; the guest's exit status arrives on
    /// `result_rx` once the hypervisor thread finishes.
    pub(crate) fn spawn(init: BootstrapInit) -> Result<Child> {
        let (pipes_tx, pipes_rx) = mpsc::channel();
        let (result_tx, result_rx) = mpsc::channel();

        let thread = std::thread::Builder::new()
            .name("mirage-hypervisor".to_string())
            .spawn(move || {
                let handover = match Bootstrap::Init(init).dispatch() {
                    Ok(Bootstrap::Handover(handover)) => *handover,
                    Ok(_) => unreachable!("Bootstrap::dispatch must produce Handover"),
                    Err(e) => {
                        let _ = pipes_tx.send(Err(e));
                        return;
                    }
                };
                let BootstrapHandover {
                    vfs,
                    stats,
                    root_thread,
                    seccomp,
                    identity,
                    parent_pipes,
                } = handover;
                let _ = pipes_tx.send(Ok(parent_pipes));
                let mut hypervisor = Hypervisor::new(vfs, stats, root_thread, seccomp, identity);
                let result = hypervisor.run();
                let _ = result_tx.send(result);
            })
            .with_context(|| "failed to spawn the hypervisor thread")?;

        // Block until the guest is bootstrapped and the parent pipe ends are
        // ready; surface bootstrap failures (e.g. execve-stop errors) here.
        let parent_pipes = match pipes_rx.recv() {
            Ok(Ok(pipes)) => pipes,
            Ok(Err(e)) => {
                let _ = thread.join();
                return Err(e);
            }
            Err(_) => {
                let _ = thread.join();
                return Err(anyhow!("hypervisor thread terminated during bootstrap"));
            }
        };
        let ParentPipes {
            stdin,
            stdout,
            stderr,
        } = parent_pipes;
        Ok(Child {
            thread: Some(thread),
            result_rx,
            cached_result: None,
            stdin,
            stdout,
            stderr,
        })
    }

    /// Block until the guest exits and return its exit status.
    ///
    /// Consumes the handle. The parent-held pipe ends stay open for the whole
    /// wait (a guest writing to piped stdout never SIGPIPEs mid-run) and are
    /// closed when the handle drops on return. A panic (or premature exit) of
    /// the hypervisor thread is surfaced as an error.
    pub fn wait(mut self) -> Result<std::process::ExitStatus> {
        let result = match self.cached_result.take() {
            Some(result) => result,
            None => match self.result_rx.recv() {
                Ok(result) => result,
                Err(_) => Err(anyhow!(
                    "hypervisor thread terminated without reporting a status"
                )),
            },
        };
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        result
    }

    /// Non-blocking probe for the guest's exit status.
    ///
    /// Returns `Some(status)` once the hypervisor thread has finished (the
    /// guest has exited) and `None` while it is still running. If the
    /// hypervisor failed, the error is retained and surfaced by
    /// [`Child::wait`].
    pub fn exit_code(&mut self) -> Option<std::process::ExitStatus> {
        if self.cached_result.is_none() {
            self.cached_result = match self.result_rx.try_recv() {
                Ok(result) => Some(result),
                Err(mpsc::TryRecvError::Empty) => None,
                Err(mpsc::TryRecvError::Disconnected) => Some(Err(anyhow!(
                    "hypervisor thread terminated without reporting a status"
                ))),
            };
        }
        match &self.cached_result {
            Some(Ok(status)) => Some(*status),
            Some(Err(_)) | None => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::errno::Errno;
    use std::os::fd::FromRawFd;

    #[test]
    fn test_stdio_constructors() {
        assert_eq!(Stdio::inherit(), Stdio::Inherit);
        assert_eq!(Stdio::null(), Stdio::Null);
        assert_eq!(Stdio::piped(), Stdio::Piped);
    }

    #[test]
    fn test_stdio_is_piped() {
        assert!(!Stdio::Inherit.is_piped());
        assert!(!Stdio::Null.is_piped());
        assert!(Stdio::Piped.is_piped());
    }

    #[test]
    fn test_stdio_action_inherit() {
        assert_eq!(
            Stdio::Inherit.action(None, libc::STDIN_FILENO, None),
            StdioAction::Inherit,
        );
        // An FD override must still win over Inherit.
        assert_eq!(
            Stdio::Inherit.action(Some(7), libc::STDIN_FILENO, None),
            StdioAction::Dup2 {
                fd: 7,
                target: libc::STDIN_FILENO,
            },
        );
    }

    #[test]
    fn test_stdio_action_null_opens_dev_null() {
        assert_eq!(
            Stdio::Null.action(None, libc::STDIN_FILENO, None),
            StdioAction::OpenNull {
                target: libc::STDIN_FILENO,
                flags: libc::O_RDONLY,
            },
        );
        assert_eq!(
            Stdio::Null.action(None, libc::STDOUT_FILENO, None),
            StdioAction::OpenNull {
                target: libc::STDOUT_FILENO,
                flags: libc::O_WRONLY,
            },
        );
        assert_eq!(
            Stdio::Null.action(None, libc::STDERR_FILENO, None),
            StdioAction::OpenNull {
                target: libc::STDERR_FILENO,
                flags: libc::O_WRONLY,
            },
        );
        // FD override wins over Null.
        assert_eq!(
            Stdio::Null.action(Some(3), 1, None),
            StdioAction::Dup2 { fd: 3, target: 1 },
        );
    }

    #[test]
    fn test_stdio_action_piped_dup2s_child_end() {
        assert_eq!(
            Stdio::Piped.action(None, libc::STDOUT_FILENO, Some(11)),
            StdioAction::Dup2 {
                fd: 11,
                target: libc::STDOUT_FILENO,
            },
        );
        // FD override wins over Piped (the pipe is never created in that case).
        assert_eq!(
            Stdio::Piped.action(Some(9), 0, Some(11)),
            StdioAction::Dup2 { fd: 9, target: 0 },
        );
    }

    #[test]
    #[should_panic(expected = "requires a pipe child end")]
    fn test_stdio_action_piped_missing_child_end_panics() {
        let _ = Stdio::Piped.action(None, 0, None);
    }

    /// Dropping `ParentPipes` must release every held end (no fd leak), and
    /// `close_all` must leave the struct empty but still movable.
    #[test]
    fn test_parent_pipes_drop_closes_ends() {
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe(2) failed");
        let pipes = ParentPipes {
            stdin: Some(unsafe { OwnedFd::from_raw_fd(fds[0]) }),
            stdout: None,
            stderr: Some(unsafe { OwnedFd::from_raw_fd(fds[1]) }),
        };
        assert!(pipes.stdin.is_some());
        assert!(pipes.stderr.is_some());
        drop(pipes);
        for fd in fds {
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_GETFD) },
                -1,
                "fd {fd} leaked"
            );
            assert_eq!(Errno::last(), Errno::EBADF);
        }
    }

    /// `close_all` closes the ends immediately; the struct stays movable (used
    /// by the fallback-to-inheritance path in `BootstrapInit::dispatch`).
    #[test]
    fn test_parent_pipes_close_all_keeps_struct_movable() {
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe(2) failed");
        let mut pipes = ParentPipes {
            stdin: Some(unsafe { OwnedFd::from_raw_fd(fds[0]) }),
            stdout: Some(unsafe { OwnedFd::from_raw_fd(fds[1]) }),
            stderr: None,
        };
        pipes.close_all();
        assert!(pipes.stdin.is_none() && pipes.stdout.is_none() && pipes.stderr.is_none());
        for fd in fds {
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_GETFD) },
                -1,
                "fd {fd} leaked"
            );
            assert_eq!(Errno::last(), Errno::EBADF);
        }
        // Still movable after close_all.
        let _ = pipes;
    }

    /// An exit status with the given code, via the unix raw encoding.
    fn exit_status(code: i32) -> std::process::ExitStatus {
        <std::process::ExitStatus as std::os::unix::process::ExitStatusExt>::from_raw(code << 8)
    }

    /// A `Child` whose hypervisor thread is already gone (never spawned): the
    /// channel plumbing is exercised directly.
    fn channel_child() -> (Child, mpsc::Sender<Result<std::process::ExitStatus>>) {
        let (result_tx, result_rx) = mpsc::channel();
        let child = Child {
            thread: None,
            result_rx,
            cached_result: None,
            stdin: None,
            stdout: None,
            stderr: None,
        };
        (child, result_tx)
    }

    /// `exit_code()` probes without blocking: `None` while nothing is
    /// delivered, `Some(status)` once the hypervisor thread reports.
    #[test]
    fn test_child_exit_code_probes_then_reports() {
        let (mut child, result_tx) = channel_child();
        assert_eq!(child.exit_code(), None, "nothing delivered yet");
        result_tx.send(Ok(exit_status(5))).unwrap();
        assert_eq!(
            child.exit_code(),
            Some(exit_status(5)),
            "probe must report the delivered status"
        );
    }

    /// A status first observed via `exit_code()` is cached, so a later `wait()`
    /// agrees (never blocks on the already-drained channel).
    #[test]
    fn test_child_wait_uses_cached_exit_code_result() {
        let (mut child, result_tx) = channel_child();
        result_tx.send(Ok(exit_status(9))).unwrap();
        assert!(child.exit_code().is_some(), "probe must see the result");
        let status = child.wait().unwrap();
        assert_eq!(status.code(), Some(9), "wait must agree with exit_code");
    }

    /// `wait()` directly collects a delivered status without probing first.
    #[test]
    fn test_child_wait_collects_delivered_status() {
        let (child, result_tx) = channel_child();
        result_tx.send(Ok(exit_status(4))).unwrap();
        drop(result_tx);
        let status = child.wait().unwrap();
        assert_eq!(status.code(), Some(4));
    }

    /// A hypervisor thread that vanishes without reporting a status surfaces as
    /// an error from `wait()`.
    #[test]
    fn test_child_wait_reports_missing_status() {
        let (child, result_tx) = channel_child();
        drop(result_tx);
        let err = child.wait().unwrap_err();
        assert!(
            err.to_string().contains("without reporting a status"),
            "unexpected error: {err}"
        );
    }

    /// `exit_code()` on a vanished hypervisor reports `None` (it cannot know a
    /// status) but retains the error for `wait()` to surface.
    #[test]
    fn test_child_exit_code_disconnected_then_wait_errors() {
        let (mut child, result_tx) = channel_child();
        drop(result_tx);
        assert_eq!(child.exit_code(), None, "no status can be known");
        let err = child.wait().unwrap_err();
        assert!(
            err.to_string().contains("without reporting a status"),
            "unexpected error: {err}"
        );
    }
}
