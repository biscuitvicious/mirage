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

    fn make_owned_pipe() -> (OwnedFd, OwnedFd) {
        let mut fds = [0; 2];
        assert_eq!(
            unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) },
            0,
            "pipe2(2) failed"
        );
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    fn poll_revents(fd: &OwnedFd) -> i16 {
        use std::os::unix::io::AsRawFd;
        let mut pfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: 0,
            revents: 0,
        };
        assert!(
            unsafe { libc::poll(&mut pfd, 1, 0) } >= 0,
            "poll(2) failed: {}",
            Errno::last()
        );
        pfd.revents
    }

    /// Dropping `ParentPipes` must release every held end (no fd leak), and
    /// `close_all` must leave the struct empty but still movable.
    #[test]
    fn test_parent_pipes_drop_closes_ends() {
        let (stdin_peer_r, stdin_w) = make_owned_pipe();
        let (stderr_r, stderr_peer_w) = make_owned_pipe();
        let pipes = ParentPipes {
            stdin: Some(stdin_w),
            stdout: None,
            stderr: Some(stderr_r),
        };
        assert!(pipes.stdin.is_some());
        assert!(pipes.stderr.is_some());
        assert_eq!(poll_revents(&stdin_peer_r) & libc::POLLHUP, 0);
        assert_eq!(poll_revents(&stderr_peer_w) & libc::POLLERR, 0);
        drop(pipes);
        assert_ne!(
            poll_revents(&stdin_peer_r) & libc::POLLHUP,
            0,
            "stdin write end leaked"
        );
        assert_ne!(
            poll_revents(&stderr_peer_w) & libc::POLLERR,
            0,
            "stderr read end leaked"
        );
    }

    /// `close_all` closes the ends immediately; the struct stays movable (used
    /// by the fallback-to-inheritance path in `BootstrapInit::dispatch`).
    #[test]
    fn test_parent_pipes_close_all_keeps_struct_movable() {
        let (stdin_peer_r, stdin_w) = make_owned_pipe();
        let (stdout_r, stdout_peer_w) = make_owned_pipe();
        let mut pipes = ParentPipes {
            stdin: Some(stdin_w),
            stdout: Some(stdout_r),
            stderr: None,
        };
        assert_eq!(poll_revents(&stdin_peer_r) & libc::POLLHUP, 0);
        assert_eq!(poll_revents(&stdout_peer_w) & libc::POLLERR, 0);
        pipes.close_all();
        assert!(pipes.stdin.is_none() && pipes.stdout.is_none() && pipes.stderr.is_none());
        assert_ne!(
            poll_revents(&stdin_peer_r) & libc::POLLHUP,
            0,
            "stdin write end leaked"
        );
        assert_ne!(
            poll_revents(&stdout_peer_w) & libc::POLLERR,
            0,
            "stdout read end leaked"
        );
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
            loop_tx: None,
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

    /// `output()` fails fast when a stream was not `Piped`: stdout first, then
    /// stderr — an honest error, not silent empty bytes.
    #[test]
    fn test_child_output_requires_piped() {
        let (child, _result_tx) = channel_child();
        let err = child.output().unwrap_err();
        assert!(
            err.to_string().contains("stdout"),
            "unexpected error: {err}"
        );

        // stdout piped, stderr absent → the stderr guard fires.
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe(2) failed");
        let mut child = channel_child().0;
        child.stdout = Some(unsafe { OwnedFd::from_raw_fd(fds[0]) });
        // Close the write end so the pipe does not leak.
        drop(unsafe { OwnedFd::from_raw_fd(fds[1]) });
        let err = child.output().unwrap_err();
        assert!(
            err.to_string().contains("stderr"),
            "unexpected error: {err}"
        );
    }

    /// `output()` drains both piped streams to EOF and combines them with the
    /// guest's exit status. Fully in-process: the fds are pre-seeded pipes
    /// whose write ends are already closed (EOF), and the status is delivered
    /// through the result channel exactly as the hypervisor would.
    #[test]
    fn test_child_output_captures_piped_bytes_and_status() {
        use std::io::Write as _; // `Read` comes from the module scope via `super::*`

        // stdout pipe: pre-write a payload, then close the write end → EOF.
        let mut out_fds = [0; 2];
        assert_eq!(
            unsafe { libc::pipe(out_fds.as_mut_ptr()) },
            0,
            "pipe(2) failed"
        );
        let stdout_read = unsafe { OwnedFd::from_raw_fd(out_fds[0]) };
        let mut stdout_write = File::from(unsafe { OwnedFd::from_raw_fd(out_fds[1]) });
        stdout_write.write_all(b"hello out").unwrap();
        drop(stdout_write); // EOF for the drainer

        // stderr pipe: no payload, closed immediately → empty capture.
        let mut err_fds = [0; 2];
        assert_eq!(
            unsafe { libc::pipe(err_fds.as_mut_ptr()) },
            0,
            "pipe(2) failed"
        );
        let stderr_read = unsafe { OwnedFd::from_raw_fd(err_fds[0]) };
        drop(unsafe { OwnedFd::from_raw_fd(err_fds[1]) });

        let (mut child, result_tx) = channel_child();
        child.stdout = Some(stdout_read);
        child.stderr = Some(stderr_read);
        result_tx.send(Ok(exit_status(3))).unwrap();

        let out = child.output().unwrap();
        assert_eq!(out.stdout, b"hello out");
        assert!(out.stderr.is_empty(), "expected empty stderr");
        assert_eq!(out.status.code(), Some(3));
    }

    /// `stream_output()` fails fast when neither stream is piped.
    #[test]
    fn test_child_stream_output_requires_piped() {
        let (child, _result_tx) = channel_child();
        let err = child.stream_output().unwrap_err();
        assert!(err.to_string().contains("nothing to stream"), "{err}");
    }

    /// `stream_output()` pumps a piped stream into the receiver in order, and
    /// the status is still collectable afterwards through the streams handle.
    #[test]
    fn test_child_stream_output_pumps_chunks() {
        use std::io::Write as _;

        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe(2) failed");
        let stdout_read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let mut stdout_write = File::from(unsafe { OwnedFd::from_raw_fd(fds[1]) });
        stdout_write.write_all(b"AB").unwrap();
        drop(stdout_write); // EOF: the pump terminates after delivery

        let (mut child, result_tx) = channel_child();
        child.stdout = Some(stdout_read);
        // stderr stays None → its receiver is None.
        result_tx.send(Ok(exit_status(0))).unwrap();

        let mut streams = child.stream_output().unwrap();
        assert!(streams.stderr.is_none(), "stderr was not piped");
        let rx = streams.stdout.take().expect("stdout receiver");
        let mut bytes = Vec::new();
        while let Ok(chunk) = rx.recv() {
            bytes.extend_from_slice(&chunk);
        }
        assert_eq!(bytes, b"AB");
        assert_eq!(streams.wait().unwrap().code(), Some(0));
    }

    // ── Line lexer (LineReader / stream_lines) ────────────────────────────

    /// Drive the lexer from a hand-made channel (no pump): one chunk with
    /// several lines, an empty line, a fresh partial tail, then EOF.
    #[test]
    fn test_line_reader_lexes_multiple_lines_and_partial_tail() {
        let (tx, rx) = mpsc::channel();
        let mut reader = LineReader::new(rx);
        tx.send(b"a\nbb\n\nccc".to_vec()).unwrap();
        drop(tx);

        assert_eq!(
            reader.next_event().unwrap(),
            Some(LineEvent::Line(b"a".to_vec()))
        );
        assert_eq!(
            reader.next_event().unwrap(),
            Some(LineEvent::Line(b"bb".to_vec()))
        );
        assert_eq!(
            reader.next_event().unwrap(),
            Some(LineEvent::Line(Vec::new()))
        );
        assert_eq!(
            reader.next_event().unwrap(),
            Some(LineEvent::Partial(b"ccc".to_vec()))
        );
        assert_eq!(reader.next_event().unwrap(), None);
        assert_eq!(reader.next_event().unwrap(), None, "None is sticky");
    }

    /// A line split across chunks is withheld until its `\n` arrives; the
    /// growth is visible incrementally as `Partial`s in between.
    #[test]
    fn test_line_reader_partial_growth_across_chunks() {
        let (tx, rx) = mpsc::channel();
        let mut reader = LineReader::new(rx);

        tx.send(b"abc".to_vec()).unwrap();
        assert_eq!(
            reader.next_event().unwrap(),
            Some(LineEvent::Partial(b"abc".to_vec()))
        );

        tx.send(b"def".to_vec()).unwrap();
        assert_eq!(
            reader.next_event().unwrap(),
            Some(LineEvent::Partial(b"abcdef".to_vec()))
        );

        tx.send(b"\n".to_vec()).unwrap();
        assert_eq!(
            reader.next_event().unwrap(),
            Some(LineEvent::Line(b"abcdef".to_vec()))
        );
        drop(tx);
        assert_eq!(reader.next_event().unwrap(), None);
    }

    /// `\r\n` terminators are stripped (also when split across chunks), and
    /// an unterminated tail surfaces as the final `Partial` at EOF.
    #[test]
    fn test_line_reader_crlf_and_final_partial() {
        let (tx, rx) = mpsc::channel();
        let mut reader = LineReader::new(rx);

        tx.send(b"a\r\n".to_vec()).unwrap();
        tx.send(b"b\r".to_vec()).unwrap();
        assert_eq!(
            reader.next_event().unwrap(),
            Some(LineEvent::Line(b"a".to_vec()))
        );
        assert_eq!(
            reader.next_event().unwrap(),
            Some(LineEvent::Partial(b"b\r".to_vec()))
        );
        tx.send(b"\n".to_vec()).unwrap();
        assert_eq!(
            reader.next_event().unwrap(),
            Some(LineEvent::Line(b"b".to_vec()))
        );

        tx.send(b"tail".to_vec()).unwrap();
        drop(tx);
        assert_eq!(
            reader.next_event().unwrap(),
            Some(LineEvent::Partial(b"tail".to_vec()))
        );
        assert_eq!(reader.next_event().unwrap(), None);
    }

    /// `next_line()` skips partials, and at EOF the final unterminated tail
    /// is folded into the result (std `BufRead` parity).
    #[test]
    fn test_line_reader_next_line_folds_unterminated_tail() {
        let (tx, rx) = mpsc::channel();
        let mut reader = LineReader::new(rx);

        tx.send(b"term\nboom".to_vec()).unwrap();
        assert_eq!(reader.next_line().unwrap(), Some(b"term".to_vec()));
        // "boom" has no newline yet — next_line() must block, not return it.
        tx.send(b"".to_vec()).unwrap(); // no-op chunk (pump never sends these)
        tx.send(b"\n".to_vec()).unwrap();
        assert_eq!(reader.next_line().unwrap(), Some(b"boom".to_vec()));

        tx.send(b"tail".to_vec()).unwrap();
        drop(tx);
        assert_eq!(reader.next_line().unwrap(), Some(b"tail".to_vec()));
        assert_eq!(reader.next_line().unwrap(), None);
        assert_eq!(reader.next_line().unwrap(), None, "None is sticky");
    }

    /// An empty stream yields no events at all.
    #[test]
    fn test_line_reader_empty_stream() {
        let (tx, rx) = mpsc::channel();
        let mut reader = LineReader::new(rx);
        drop(tx);
        assert_eq!(reader.next_event().unwrap(), None);
    }

    /// `stream_lines()` fails fast when neither stream is piped.
    #[test]
    fn test_child_stream_lines_requires_piped() {
        let (child, _result_tx) = channel_child();
        let err = child.stream_lines().unwrap_err();
        assert!(err.to_string().contains("nothing to stream"), "{err}");
    }

    /// `stream_lines()` wires a real pipe through the pump into the lexer:
    /// terminated lines arrive as `Line`s, the unterminated remainder as a
    /// final `Partial`, and the status is collectable via the streams handle.
    #[test]
    fn test_child_stream_lines_pumps_and_lexes() {
        use std::io::Write as _;

        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe(2) failed");
        let stdout_read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let mut stdout_write = File::from(unsafe { OwnedFd::from_raw_fd(fds[1]) });
        stdout_write.write_all(b"l1\nl2").unwrap();
        drop(stdout_write); // EOF: the pump terminates after delivery

        let (mut child, result_tx) = channel_child();
        child.stdout = Some(stdout_read);
        result_tx.send(Ok(exit_status(0))).unwrap();

        let mut streams = child.stream_lines().unwrap();
        let mut reader = streams.stdout.take().expect("stdout reader");
        assert_eq!(reader.next_line().unwrap(), Some(b"l1".to_vec()));
        assert_eq!(reader.next_line().unwrap(), Some(b"l2".to_vec()));
        assert_eq!(reader.next_line().unwrap(), None);
        assert_eq!(streams.wait().unwrap().code(), Some(0));
    }
}
