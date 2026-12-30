use std::{
    fs::File,
    io::{self, Read},
    os::{fd::OwnedFd, unix::io::RawFd},
    sync::mpsc,
    thread::JoinHandle,
};

use anyhow::{Context, Result, anyhow};

use crate::tracer::{
    bootstrap::{Bootstrap, BootstrapHandover, BootstrapInit},
    hypervisor::Hypervisor,
};

mod pipeline;
pub use pipeline::{Pipeline, PipelineChild};

/// Describes how a guest's standard stream (stdin/stdout/stderr) is connected.
///
/// Mirrors [`std::process::Stdio`] (Phase 5 of the process API plan):
///
/// * [`Stdio::Inherit`] — keep whatever fd is already open in the child (including a shell
///   redirection like `mirage ... -- cmd < file`).
/// * [`Stdio::Null`] — redirect to `/dev/null` (sugar: `Mirage::quiet()` sets all three streams to
///   this).
/// * [`Stdio::Piped`] — the parent creates a pipe and dup2s the child end onto the stream in the
///   child. The parent end is held open by the tracer for the guest's lifetime (so a guest writing
///   more than a pipe buffer's worth does not get SIGPIPE); `start()`/`Child` (Phase 6) will hand
///   it to the caller.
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
        override_fd: Option<RawFd>,
        target: i32,
        child_end: Option<RawFd>,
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

/// Captured stdout/stderr of a guest plus its exit status, from
/// [`Child::output`] or [`crate::Mirage::output`].
///
/// Mirrors [`std::process::Output`]: `stdout`/`stderr` hold the exact bytes
/// the guest wrote to its piped streams, `status` the exit status
/// (`.code()`/`.signal()`/`.success()`).
#[derive(Debug)]
pub struct Output {
    /// The guest's exit status (exit code vs signal preserved).
    pub status: std::process::ExitStatus,
    /// Exact bytes the guest wrote to stdout.
    pub stdout: Vec<u8>,
    /// Exact bytes the guest wrote to stderr.
    pub stderr: Vec<u8>,
}

/// Streaming outputs of a guest, from [`Child::stream_output`].
///
/// Each piped stream is pumped by a background thread into an `mpsc` channel
/// of ≤8KiB chunks, delivered in order (chunk boundaries are **not**
/// line-aligned — accumulate and split on `\n` for lines). A stream ends at
/// EOF (the guest exits and closes its write end) or early, if its receiver is
/// dropped (the pump thread exits and closes its read end). Dropping this
/// handle does **not** kill the guest.
#[derive(Debug)]
pub struct OutputStreams {
    /// Received stdout chunks, in order; `None` if stdout was not
    /// [`Stdio::Piped`].
    pub stdout: Option<mpsc::Receiver<Vec<u8>>>,
    /// Received stderr chunks, in order; `None` if stderr was not
    /// [`Stdio::Piped`].
    pub stderr: Option<mpsc::Receiver<Vec<u8>>>,
    /// The child remainder (hypervisor thread, result channel, stdin end).
    child: Child,
}

impl OutputStreams {
    /// Block until the guest exits and return its exit status.
    ///
    /// The pump threads finish on their own at EOF (guest exit); every chunk
    /// has been delivered by the time this returns. A child whose consumers
    /// (receivers / line readers) were all dropped is simply reaped (its pump
    /// threads already exited).
    pub fn wait(self) -> Result<std::process::ExitStatus> {
        self.child.wait()
    }

    /// Non-blocking probe for the guest's exit status ([`Child::exit_code`]).
    pub fn exit_code(&mut self) -> Option<std::process::ExitStatus> {
        self.child.exit_code()
    }
}

/// A piece of a guest's piped output, as lexed by [`LineReader`].
///
/// The pump threads still deliver raw **chunks**; the lexer splits them at
/// newlines in the consumer layer, so line semantics come without giving up
/// bulk reads. A line that has not reached its terminating `\n` yet — a
/// progress bar, a `cargo test --quiet`-style interleaved runner, a final
/// unterminated tail — is surfaced incrementally as [`LineEvent::Partial`]
/// rather than withheld until the newline arrives: `Partial` carries the
/// full current tail of the line in progress and is emitted at most once per
/// received chunk (when the tail changes) plus once more at EOF if a tail
/// remains. Consumers that only want terminated lines skip `Partial` — see
/// [`LineReader::next_line`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineEvent {
    /// A complete line: the bytes up to and including its terminating `\n`,
    /// newline stripped (a trailing `\r` of `\r\n` too). An empty line is
    /// `Line(b"")`.
    Line(Vec<u8>),
    /// The current, still-`\n`-less tail of the line in progress. Each
    /// emitted `Partial` supersedes the previous one; the final `Partial` of
    /// the stream (at EOF) is the unterminated remainder of the guest's
    /// output.
    Partial(Vec<u8>),
}

/// Line-oriented reader over one of a guest's piped streams, from
/// [`Child::stream_lines`].
///
/// Backed by the same chunk pump as [`Child::stream_output`]; this wrapper
/// lexes the raw `≤8KiB` chunks into [`LineEvent`]s. Two consumption modes:
///
/// - [`LineReader::next_event`] — the full event stream: terminated [`LineEvent::Line`] events in
///   order, plus incremental [`LineEvent::Partial`] updates while a line is still unterminated.
/// - [`LineReader::next_line`] — terminated lines only (partials are skipped), and at EOF the final
///   unterminated tail is still returned, std `BufRead` parity: a guest that never
///   newline-terminates its last line does not lose it.
///
/// The lexer buffers only the current line (memory bounded by line length),
/// and reads block only when no event can be produced, so it is safe to use
/// directly against a running child.
#[derive(Debug)]
pub struct LineReader {
    rx: mpsc::Receiver<Vec<u8>>,
    /// Bytes received so far without a terminating `\n` (the line in
    /// progress).
    pending: Vec<u8>,
    /// The `pending` as last surfaced by a [`LineEvent::Partial`], so a
    /// partial is re-emitted only when the tail actually changed.
    shown_partial: Option<Vec<u8>>,
    /// The receiver has hit EOF; `pending` has been drained into events.
    eof: bool,
}

impl LineReader {
    fn new(rx: mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            rx,
            pending: Vec::new(),
            shown_partial: None,
            eof: false,
        }
    }

    /// Block until the next line event; `Ok(None)` once the stream is
    /// exhausted (the guest exited and closed its write end, the pump
    /// stopped, or the channel closed). See [`LineEvent`] for the two event
    /// kinds. (Named `next_event` — not `next` — so it can never be confused
    /// with the `Iterator` protocol.)
    pub fn next_event(&mut self) -> io::Result<Option<LineEvent>> {
        loop {
            // 1. A complete line in the buffer? Emit it before anything else (a single chunk can
            //    carry several, plus a fresh partial tail).
            if let Some(nl) = self.pending.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = self.pending.drain(..=nl).collect();
                line.pop(); // strip `\n`
                if line.last() == Some(&b'\r') {
                    line.pop(); // strip `\r` of a `\r\n` terminator
                }
                self.shown_partial = None; // the tail moved on with the line
                return Ok(Some(LineEvent::Line(line)));
            }
            // 2. A changed unterminated tail → incremental partial.
            if !self.pending.is_empty()
                && self.shown_partial.as_deref() != Some(self.pending.as_slice())
            {
                self.shown_partial = Some(self.pending.clone());
                return Ok(Some(LineEvent::Partial(self.pending.clone())));
            }
            // 3. EOF with the tail already surfaced → exhausted.
            if self.eof {
                return Ok(None);
            }
            // 4. Need more data: block on the pump channel. A disconnect is EOF — the pump exits
            //    (stream end) or its receiver was dropped.
            match self.rx.recv() {
                Ok(chunk) => self.pending.extend_from_slice(&chunk),
                Err(_) => self.eof = true,
            }
        }
    }

    /// Block until the next newline-terminated line, skipping incremental
    /// [`LineEvent::Partial`] updates.
    ///
    /// At EOF the final **unterminated** tail is still returned (instead of
    /// `None`), so an application that writes its last line without a trailing
    /// newline (or a runner such as `cargo test --quiet` that interleaves even
    /// when its final line is newline-terminated) never loses it. Returns
    /// `Ok(None)` once even the tail is gone.
    pub fn next_line(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut tail: Option<Vec<u8>> = None;
        loop {
            match self.next_event()? {
                Some(LineEvent::Line(line)) => return Ok(Some(line)),
                Some(LineEvent::Partial(partial)) => tail = Some(partial),
                None => return Ok(tail), // EOF: fold the unterminated tail
            }
        }
    }
}

/// Line-oriented streaming outputs, mirroring [`OutputStreams`] but lexed
/// into [`LineEvent`]s; from [`Child::stream_lines`].
#[derive(Debug)]
pub struct LineStreams {
    /// Line reader over the guest's stdout; `None` if stdout was not
    /// [`Stdio::Piped`].
    pub stdout: Option<LineReader>,
    /// Line reader over the guest's stderr; `None` if stderr was not
    /// [`Stdio::Piped`].
    pub stderr: Option<LineReader>,
    /// The child remainder (hypervisor thread, result channel, stdin end).
    child: Child,
}

impl LineStreams {
    /// Block until the guest exits and return its exit status. By then every
    /// line event (and the final unterminated tail) has been delivered.
    pub fn wait(self) -> Result<std::process::ExitStatus> {
        self.child.wait()
    }

    /// Non-blocking probe for the guest's exit status ([`Child::exit_code`]).
    pub fn exit_code(&mut self) -> Option<std::process::ExitStatus> {
        self.child.exit_code()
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
    /// Hypervisor thread. `None` once joined by `wait` (and always `None` for
    /// multiplexed children, whose shared loop thread is detached).
    pub(crate) thread: Option<JoinHandle<()>>,
    /// The hypervisor's result, delivered after the guest exits.
    pub(crate) result_rx: mpsc::Receiver<Result<std::process::ExitStatus>>,
    /// First polled result, cached so `exit_code()`/`wait()` agree.
    pub(crate) cached_result: Option<Result<std::process::ExitStatus>>,
    /// Write end of the guest's stdin pipe, if configured `Stdio::Piped`.
    pub stdin: Option<OwnedFd>,
    /// Read end of the guest's stdout pipe, if configured `Stdio::Piped`.
    pub stdout: Option<OwnedFd>,
    /// Read end of the guest's stderr pipe, if configured `Stdio::Piped`.
    pub stderr: Option<OwnedFd>,
    /// Loop control for a multiplexed child (`Bootstrap::start_many`):
    /// `stream_output()`/`stream_lines()` register their pipe read ends with
    /// the shared hypervisor loop instead of spawning pump threads. `None`
    /// for thread-per-guest children.
    pub(crate) loop_tx: Option<crate::tracer::hypervisor::LoopControl>,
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
            loop_tx: None,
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
    pub fn wait(self) -> Result<std::process::ExitStatus> {
        self.finish()
    }

    /// Asynchronously wait until the guest exits and return its exit status
    /// without blocking the driving Tokio runtime thread (Phase M4).
    pub async fn wait_async(mut self) -> Result<std::process::ExitStatus> {
        let result = match self.cached_result.take() {
            Some(result) => result,
            None => {
                if let Ok(res) = self.result_rx.try_recv() {
                    res
                } else {
                    let rx = std::mem::replace(&mut self.result_rx, mpsc::channel().1);
                    tokio::task::spawn_blocking(move || rx.recv().map_err(|e| anyhow!(e)))
                        .await
                        .map_err(|e| anyhow!(e))??
                }
            }
        };
        if let Some(thread) = self.thread.take() {
            let _ = tokio::task::spawn_blocking(move || thread.join()).await;
        }
        result
    }

    /// Run the guest to completion, capturing its piped stdout/stderr and exit
    /// status ([`std::process::Command::output`] parity for a live [`Child`]).
    ///
    /// Consumes the handle. Fails fast when stdout or stderr was **not**
    /// configured [`Stdio::Piped`] at `start()` time — capture is only
    /// possible for piped streams, so a non-piped one is a caller bug, not
    /// something to paper over with empty bytes. ([`crate::Mirage::output`] is
    /// the convenience form that pipes both streams automatically.)
    ///
    /// The piped streams are drained **concurrently** with the hypervisor
    /// thread by dedicated reader threads, so a guest writing far more than a
    /// pipe buffer (~64KiB) never deadlocks on a full pipe: the readers only
    /// finish at EOF, which fires once the guest exits and closes its write
    /// ends. A `Piped` stdin (if any) is closed with the handle, so the guest
    /// observes EOF on stdin.
    pub fn output(mut self) -> Result<Output> {
        let stdout_fd = self.stdout.take().ok_or_else(|| {
            anyhow!(
                "Child::output() requires stdout to be Stdio::Piped — the guest's stdout was not \
                 redirected to a pipe; use Mirage::output() to capture automatically"
            )
        })?;
        let stderr_fd = self.stderr.take().ok_or_else(|| {
            anyhow!(
                "Child::output() requires stderr to be Stdio::Piped — the guest's stderr was not \
                 redirected to a pipe; use Mirage::output() to capture automatically"
            )
        })?;
        let stdout_handle = drain(stdout_fd, "stdout")?;
        let stderr_handle = drain(stderr_fd, "stderr")?;
        // Drainers only finish at EOF (guest exit), so joining them before
        // collecting the status cannot deadlock, and the status is guaranteed
        // to be delivered (or in flight) by then.
        let stdout = join_drain(stdout_handle, "stdout")?;
        let stderr = join_drain(stderr_handle, "stderr")?;
        let status = self.finish()?;
        Ok(Output {
            status,
            stdout,
            stderr,
        })
    }

    /// Stream a guest's piped stdout/stderr in chunks while it runs.
    ///
    /// Consumes the handle. Requires at least one of stdout/stderr to be
    /// [`Stdio::Piped`]; a non-piped stream's receiver is `None`. Each piped
    /// stream is read by a background pump thread into an `mpsc` channel of
    /// ≤8KiB chunks, delivered **in order**, until EOF (guest exit) or the
    /// receiver is dropped. This is the streaming/logging hook behind
    /// [`Child::output`]: forward chunks to a logger, split on `\n` for
    /// lines, feed another consumer. Collect the status with
    /// [`OutputStreams::wait`] / [`OutputStreams::exit_code`].
    pub fn stream_output(mut self) -> Result<OutputStreams> {
        if self.stdout.is_none() && self.stderr.is_none() {
            return Err(anyhow!(
                "Child::stream_output() requires at least one of stdout/stderr to be \
                 Stdio::Piped — nothing to stream"
            ));
        }
        let stdout = self
            .stdout
            .take()
            .map(|fd| self.pump_or_register(fd, "stdout"))
            .transpose()?;
        let stderr = self
            .stderr
            .take()
            .map(|fd| self.pump_or_register(fd, "stderr"))
            .transpose()?;
        // No more pipes can be registered on this handle; drop the control
        // handle early so `ctrl_wake` observes EOF once every child has wired
        // its streams.
        self.loop_tx = None;
        Ok(OutputStreams {
            stdout,
            stderr,
            child: self,
        })
    }

    /// Pump a parent-held pipe read end into a chunk channel: on a dedicated
    /// pump thread (thread-per-guest children) or, on a multiplexed child
    /// ([`Bootstrap::start_many`](crate::Bootstrap::start_many)), by
    /// registering the fd with the shared hypervisor loop — no extra thread;
    /// the loop services it from its poll set.
    fn pump_or_register(
        &mut self,
        fd: OwnedFd,
        stream: &'static str,
    ) -> Result<mpsc::Receiver<Vec<u8>>> {
        if let Some(control) = &self.loop_tx {
            let (tx, rx) = mpsc::channel();
            match control.send(crate::tracer::hypervisor::LoopMsg::WatchPipe { fd, tx }) {
                Ok(()) => Ok(rx),
                Err(crate::tracer::hypervisor::LoopMsg::WatchPipe { fd, tx: _ }) => {
                    // The hypervisor loop has already finished (e.g. fast-running guest
                    // completed before stream_output was called) or fell back to the
                    // legacy waitpid loop. Pump whatever unconsumed data remains in the
                    // pipe directly.
                    pump(fd, stream)
                }
            }
        } else {
            pump(fd, stream)
        }
    }

    /// Stream a guest's piped stdout/stderr as lexed [`LineEvent`]s — line
    /// semantics on top of the chunk pump (see [`LineStreams`]).
    ///
    /// Like [`Child::stream_output`], but each piped stream is wrapped in a
    /// [`LineReader`] that splits the raw chunks at newlines: terminated lines
    /// arrive as [`LineEvent::Line`], while a line that has not reached its
    /// `\n` yet (progress output, `cargo test --quiet`-style runners, a final
    /// unterminated tail) is surfaced incrementally as [`LineEvent::Partial`]
    /// — consume with [`LineReader::next_event`] (partials visible) or
    /// [`LineReader::next_line`] (terminated lines only; the tail still folds
    /// out at EOF). Requires at least one of stdout/stderr to be
    /// [`Stdio::Piped`]; a non-piped stream's reader is `None`. Collect the
    /// status with [`LineStreams::wait`] / [`LineStreams::exit_code`].
    pub fn stream_lines(mut self) -> Result<LineStreams> {
        if self.stdout.is_none() && self.stderr.is_none() {
            return Err(anyhow!(
                "Child::stream_lines() requires at least one of stdout/stderr to be \
                 Stdio::Piped — nothing to stream"
            ));
        }
        let stdout = self
            .stdout
            .take()
            .map(|fd| self.pump_or_register(fd, "stdout").map(LineReader::new))
            .transpose()?;
        let stderr = self
            .stderr
            .take()
            .map(|fd| self.pump_or_register(fd, "stderr").map(LineReader::new))
            .transpose()?;
        self.loop_tx = None;
        Ok(LineStreams {
            stdout,
            stderr,
            child: self,
        })
    }

    /// Collect the guest's exit status (cached by [`Child::exit_code`] or from
    /// the result channel) and join the hypervisor thread.
    fn finish(mut self) -> Result<std::process::ExitStatus> {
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

/// Spawn a reader thread that drains `fd` to EOF into a `Vec<u8>`.
///
/// EOF fires when the guest exits and closes its write end; the reader runs
/// concurrently with the hypervisor thread, so a guest writing more than a
/// pipe buffer never deadlocks on a full pipe.
fn drain(fd: OwnedFd, stream: &'static str) -> Result<JoinHandle<io::Result<Vec<u8>>>> {
    std::thread::Builder::new()
        .name(format!("mirage-{stream}-drainer"))
        .spawn(move || -> io::Result<Vec<u8>> {
            let mut file = File::from(fd);
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)?;
            Ok(buf)
        })
        .with_context(|| format!("failed to spawn the {stream} drainer thread"))
}

/// Collect a drainer thread's result, surfacing panics and read errors.
fn join_drain(handle: JoinHandle<io::Result<Vec<u8>>>, stream: &'static str) -> Result<Vec<u8>> {
    handle
        .join()
        .map_err(|_| anyhow!("the {stream} drainer thread panicked"))?
        .with_context(|| format!("failed to read piped {stream} to EOF"))
}

/// Spawn a pump thread forwarding `fd` to a channel in ≤8KiB chunks until EOF
/// (the guest closed its write end) or the receiver is dropped (the pump exits
/// and closes its read end).
fn pump(fd: OwnedFd, stream: &'static str) -> Result<mpsc::Receiver<Vec<u8>>> {
    let (tx, rx) = mpsc::channel();
    pump_into(fd, tx, stream)?;
    Ok(rx)
}

/// Spawn a pump thread forwarding `fd` into an existing chunk sender until EOF
/// or receiver drop.
pub(crate) fn pump_into(
    fd: OwnedFd,
    tx: mpsc::Sender<Vec<u8>>,
    stream: &'static str,
) -> Result<()> {
    std::thread::Builder::new()
        .name(format!("mirage-{stream}-pump"))
        .spawn(move || {
            let mut file = File::from(fd);
            let mut buf = [0u8; 8192];
            loop {
                match file.read(&mut buf) {
                    Ok(0) => break, // EOF: the guest closed its write end
                    Ok(n) => {
                        if tx.send(buf[..n].to_vec()).is_err() {
                            break; // receiver dropped: stop pumping
                        }
                    }
                    Err(e) => {
                        tracing::warn!("piping guest {stream} failed: {e}");
                        break;
                    }
                }
            }
        })
        .with_context(|| format!("failed to spawn the {stream} pump thread"))?;
    Ok(())
}

#[cfg(test)]
mod tests;
