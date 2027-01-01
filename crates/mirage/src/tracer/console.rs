//! Virtual console PTY bridge (`--console` / [`Mirage::console_pty`](crate::Mirage::console_pty)).
//!
//! Allocates a host PTY pair, exposes the slave as `/dev/console` and
//! `/dev/tty1` inside the guest mount stack, and optionally relays host
//! `stdin`/`stdout`/`SIGWINCH` in raw terminal mode with RAII restoration of
//! host termios and signal handlers.

use std::{
    ffi::CString,
    fs::File,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use super::vfs::{AccessMode, Mount};

// Linux UAPI ioctl constants (identical on x86_64/aarch64 across glibc/musl/Android).
const TIOCGPTN_U32: u32 = 0x8004_5430;

static WINCH_PIPE_WR: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

extern "C" fn handle_sigwinch(_sig: libc::c_int) {
    let fd = WINCH_PIPE_WR.load(Ordering::Relaxed);
    if fd >= 0 {
        let b = 1u8;
        unsafe {
            let _ = libc::write(fd, (&b as *const u8).cast(), 1);
        }
    }
}

fn dup_cloexec(fd: RawFd) -> io::Result<OwnedFd> {
    let new_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if new_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(new_fd) })
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn make_pipe_cloexec_nonblock() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn get_fd_winsize(fd: RawFd) -> io::Result<libc::winsize> {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ as _, &mut ws) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ws)
}

fn set_fd_winsize(fd: RawFd, rows: u16, cols: u16) -> io::Result<()> {
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    if unsafe { libc::ioctl(fd, libc::TIOCSWINSZ as _, &ws) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn write_all_fd(fd: RawFd, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        data = &data[n as usize..];
    }
    Ok(())
}

/// A host-allocated PTY pair acting as a guest's virtual `/dev/console` and
/// `/dev/tty1`.
#[derive(Debug)]
pub struct ConsolePty {
    master: OwnedFd,
    slave: OwnedFd,
    slave_path: PathBuf,
}

impl ConsolePty {
    /// Opens a fresh PTY master/slave pair (`O_RDWR | O_NOCTTY | O_CLOEXEC`).
    pub fn open() -> io::Result<Self> {
        let master_raw =
            unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
        if master_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let master = unsafe { OwnedFd::from_raw_fd(master_raw) };

        if unsafe { libc::grantpt(master.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::unlockpt(master.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let mut ptn: libc::c_uint = 0;
        if unsafe { libc::ioctl(master.as_raw_fd(), TIOCGPTN_U32 as _, &mut ptn) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let slave_path = PathBuf::from(format!("/dev/pts/{ptn}"));
        let c_path = CString::new(slave_path.to_string_lossy().as_bytes())
            .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let slave_raw = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
            )
        };
        if slave_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };

        Ok(Self {
            master,
            slave,
            slave_path,
        })
    }

    /// Host path to the PTY slave device (e.g. `/dev/pts/4`).
    pub fn slave_path(&self) -> &Path {
        &self.slave_path
    }

    /// Raw file descriptor of the PTY master end.
    pub fn master_fd(&self) -> RawFd {
        self.master.as_raw_fd()
    }

    /// Raw file descriptor of the PTY slave end.
    pub fn slave_fd(&self) -> RawFd {
        self.slave.as_raw_fd()
    }

    /// Duplicates the PTY slave FD with `FD_CLOEXEC`.
    pub fn dup_slave_fd(&self) -> io::Result<OwnedFd> {
        dup_cloexec(self.slave.as_raw_fd())
    }

    /// Duplicates the PTY master FD as a [`File`] with `FD_CLOEXEC`.
    pub fn try_clone_master(&self) -> io::Result<File> {
        let fd = dup_cloexec(self.master.as_raw_fd())?;
        Ok(File::from(fd))
    }

    /// Sets the terminal window size (`rows`, `cols`) via `TIOCSWINSZ`.
    pub fn set_winsize(&self, rows: u16, cols: u16) -> io::Result<()> {
        set_fd_winsize(self.master.as_raw_fd(), rows, cols)
    }

    /// Reads the current terminal window size `(rows, cols)` via `TIOCGWINSZ`.
    pub fn winsize(&self) -> io::Result<(u16, u16)> {
        let ws = get_fd_winsize(self.master.as_raw_fd())?;
        Ok((ws.ws_row, ws.ws_col))
    }

    /// Returns single-file read-write bind mounts wiring `/dev/console` and
    /// `/dev/tty1` to this PTY slave.
    pub fn mounts(&self) -> Vec<Mount> {
        vec![
            Mount::Bind {
                mount_point: PathBuf::from("/dev/console"),
                host: self.slave_path.clone(),
                mode: Some(AccessMode::ReadWrite),
            },
            Mount::Bind {
                mount_point: PathBuf::from("/dev/tty1"),
                host: self.slave_path.clone(),
                mode: Some(AccessMode::ReadWrite),
            },
        ]
    }

    /// Reads from the PTY master, waiting up to `timeout`. Returns `Ok(0)` on
    /// timeout or slave hangup (`EIO` / `POLLHUP` without pending `POLLIN`).
    pub fn read_timeout(&self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        let deadline = Instant::now() + timeout;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Ok(0);
            }
            let wait_ms = deadline
                .duration_since(now)
                .as_millis()
                .min(i32::MAX as u128) as i32;
            let mut pfd = libc::pollfd {
                fd: self.master.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                return Ok(0);
            }
            if (pfd.revents & libc::POLLIN) != 0 {
                let n = unsafe {
                    libc::read(self.master.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len())
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if err.raw_os_error() == Some(libc::EIO) {
                        return Ok(0);
                    }
                    return Err(err);
                }
                return Ok(n as usize);
            }
            if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                return Ok(0);
            }
        }
    }

    /// Writes all bytes in `data` to the PTY master, retrying on `EINTR`.
    pub fn write_all_input(&self, data: &[u8]) -> io::Result<()> {
        write_all_fd(self.master.as_raw_fd(), data)
    }
}

impl io::Read for &ConsolePty {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let n =
                unsafe { libc::read(self.master.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.raw_os_error() == Some(libc::EIO) {
                    return Ok(0);
                }
                return Err(err);
            }
            return Ok(n as usize);
        }
    }
}

impl io::Write for &ConsolePty {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            let n = unsafe { libc::write(self.master.as_raw_fd(), buf.as_ptr().cast(), buf.len()) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return Ok(n as usize);
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// RAII guard switching a TTY file descriptor into raw mode and restoring the
/// original `termios` on drop.
struct RawTermiosGuard {
    fd: RawFd,
    orig: libc::termios,
}

impl RawTermiosGuard {
    fn enable(fd: RawFd) -> io::Result<Option<Self>> {
        if unsafe { libc::isatty(fd) } != 1 {
            return Ok(None);
        }
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut raw = orig;
        // Standard POSIX raw-mode bitmasks (portable across glibc, musl, Android).
        raw.c_iflag &= !(libc::IGNBRK
            | libc::BRKINT
            | libc::PARMRK
            | libc::ISTRIP
            | libc::INLCR
            | libc::IGNCR
            | libc::ICRNL
            | libc::IXON);
        raw.c_oflag &= !libc::OPOST;
        raw.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON | libc::ISIG | libc::IEXTEN);
        raw.c_cflag &= !(libc::CSIZE | libc::PARENB);
        raw.c_cflag |= libc::CS8;
        raw.c_cc[libc::VMIN] = 1;
        raw.c_cc[libc::VTIME] = 0;

        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Some(Self { fd, orig }))
    }
}

impl Drop for RawTermiosGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
        }
    }
}

struct SigwinchGuard {
    old_action: libc::sigaction,
    _write_fd: OwnedFd,
}

impl SigwinchGuard {
    fn install(write_fd: OwnedFd) -> io::Result<Self> {
        WINCH_PIPE_WR.store(write_fd.as_raw_fd(), Ordering::Release);
        let mut new_action: libc::sigaction = unsafe { std::mem::zeroed() };
        new_action.sa_sigaction = handle_sigwinch as *const () as usize;
        new_action.sa_flags = libc::SA_RESTART;
        unsafe { libc::sigemptyset(&mut new_action.sa_mask) };
        let mut old_action: libc::sigaction = unsafe { std::mem::zeroed() };
        if unsafe { libc::sigaction(libc::SIGWINCH, &new_action, &mut old_action) } != 0 {
            WINCH_PIPE_WR.store(-1, Ordering::Release);
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            old_action,
            _write_fd: write_fd,
        })
    }
}

impl Drop for SigwinchGuard {
    fn drop(&mut self) {
        WINCH_PIPE_WR.store(-1, Ordering::Release);
        unsafe {
            let _ = libc::sigaction(libc::SIGWINCH, &self.old_action, std::ptr::null_mut());
        }
    }
}

/// Bridges a [`ConsolePty`] master to host `stdin`/`stdout` (and `SIGWINCH`
/// window-size updates) on a background `poll(2)` thread.
///
/// Restores host `termios` and `SIGWINCH` automatically on [`stop`](Self::stop)
/// or [`Drop`].
pub(crate) struct ConsoleRelay {
    stop_wr: OwnedFd,
    stopped: AtomicBool,
    thread: Option<JoinHandle<()>>,
    _raw_guard: Option<RawTermiosGuard>,
    _winch_guard: Option<SigwinchGuard>,
}

impl ConsoleRelay {
    /// Starts relaying between `pty` and the process's `STDIN_FILENO`/`STDOUT_FILENO`.
    pub(crate) fn start(pty: &ConsolePty) -> io::Result<Self> {
        Self::start_with_fds(pty, libc::STDIN_FILENO, libc::STDOUT_FILENO, true)
    }

    /// Starts relaying between `pty` and explicit `in_fd`/`out_fd` descriptors.
    /// When `install_tty_hooks` is `true` and `in_fd` is a TTY, enters raw mode
    /// and forwards `SIGWINCH` window-size updates.
    pub(crate) fn start_with_fds(
        pty: &ConsolePty,
        in_fd: RawFd,
        out_fd: RawFd,
        install_tty_hooks: bool,
    ) -> io::Result<Self> {
        let master = dup_cloexec(pty.master_fd())?;
        set_nonblocking(master.as_raw_fd())?;
        let in_dup = dup_cloexec(in_fd)?;
        let out_dup = dup_cloexec(out_fd)?;

        let raw_guard = if install_tty_hooks {
            RawTermiosGuard::enable(in_fd)?
        } else {
            None
        };

        let (stop_rd, stop_wr) = make_pipe_cloexec_nonblock()?;
        let (winch_rd, winch_guard) = if install_tty_hooks && raw_guard.is_some() {
            if let Ok(ws) = get_fd_winsize(in_fd).or_else(|_| get_fd_winsize(out_fd)) {
                let _ = pty.set_winsize(ws.ws_row, ws.ws_col);
            }
            let (rd, wr) = make_pipe_cloexec_nonblock()?;
            (Some(rd), Some(SigwinchGuard::install(wr)?))
        } else {
            (None, None)
        };

        let winch_src_fd = if raw_guard.is_some() { in_fd } else { -1 };
        let thread = thread::Builder::new()
            .name("mirage-console".into())
            .spawn(move || {
                relay_loop(
                    master.as_raw_fd(),
                    in_dup.as_raw_fd(),
                    out_dup.as_raw_fd(),
                    stop_rd.as_raw_fd(),
                    winch_rd.as_ref().map(|f| f.as_raw_fd()),
                    winch_src_fd,
                );
            })?;

        Ok(Self {
            stop_wr,
            stopped: AtomicBool::new(false),
            thread: Some(thread),
            _raw_guard: raw_guard,
            _winch_guard: winch_guard,
        })
    }

    /// Signals the relay thread to drain remaining output and exit, joining it
    /// and restoring host terminal state.
    pub(crate) fn stop(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        let b = 1u8;
        unsafe {
            let _ = libc::write(self.stop_wr.as_raw_fd(), (&b as *const u8).cast(), 1);
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ConsoleRelay {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn drain_pty_master(master_fd: RawFd, out_fd: RawFd, buf: &mut [u8]) -> bool {
    loop {
        let n = unsafe { libc::read(master_fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            if write_all_fd(out_fd, &buf[..n as usize]).is_err() {
                return false;
            }
            continue;
        }
        if n == 0 {
            return false;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == io::ErrorKind::WouldBlock {
            return true;
        }
        return false;
    }
}

fn relay_loop(
    master_fd: RawFd,
    in_fd: RawFd,
    out_fd: RawFd,
    stop_fd: RawFd,
    winch_fd: Option<RawFd>,
    winch_src_fd: RawFd,
) {
    let mut buf = [0u8; 4096];
    let mut stdin_open = true;

    loop {
        let mut pfds = [
            libc::pollfd {
                fd: master_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if stdin_open { in_fd } else { -1 },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: stop_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: winch_fd.unwrap_or(-1),
                events: libc::POLLIN,
                revents: 0,
            },
        ];

        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as _, -1) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }

        if (pfds[3].revents & libc::POLLIN) != 0
            && let Some(wfd) = winch_fd
        {
            let mut drain = [0u8; 32];
            while unsafe { libc::read(wfd, drain.as_mut_ptr().cast(), drain.len()) } > 0 {}
            if winch_src_fd >= 0
                && let Ok(ws) = get_fd_winsize(winch_src_fd)
            {
                let _ = set_fd_winsize(master_fd, ws.ws_row, ws.ws_col);
            }
        }

        if (pfds[0].revents & libc::POLLIN) != 0 && !drain_pty_master(master_fd, out_fd, &mut buf) {
            break;
        }
        if (pfds[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
            && (pfds[0].revents & libc::POLLIN) == 0
        {
            break;
        }

        if stdin_open && (pfds[1].revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
            let n = unsafe { libc::read(in_fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                if write_all_fd(master_fd, &buf[..n as usize]).is_err() {
                    break;
                }
            } else if n == 0 {
                stdin_open = false;
            } else {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted
                    && err.kind() != io::ErrorKind::WouldBlock
                {
                    stdin_open = false;
                }
            }
        }

        if (pfds[2].revents & libc::POLLIN) != 0 {
            let _ = drain_pty_master(master_fd, out_fd, &mut buf);
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn test_console_pty_lifecycle_winsize_and_mounts() {
        let pty = ConsolePty::open().unwrap();
        assert!(pty.slave_path().starts_with(Path::new("/dev/pts/")));
        assert!(pty.master_fd() >= 0);
        assert!(pty.slave_fd() >= 0);

        pty.set_winsize(33, 111).unwrap();
        assert_eq!(pty.winsize().unwrap(), (33, 111));

        let mounts = pty.mounts();
        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0].mount_point(), Path::new("/dev/console"));
        assert_eq!(mounts[1].mount_point(), Path::new("/dev/tty1"));

        let dup_slave = pty.dup_slave_fd().unwrap();
        let mut slave_file = File::from(dup_slave);
        let mut master_ref = &pty;
        let _ = pty.try_clone_master().unwrap();

        // Timeout when nothing is written.
        let mut buf = [0u8; 64];
        assert_eq!(
            pty.read_timeout(&mut buf, Duration::from_millis(20))
                .unwrap(),
            0
        );

        // Slave -> master via read_timeout.
        slave_file.write_all(b"hi-pty").unwrap();
        let n = pty.read_timeout(&mut buf, Duration::from_secs(1)).unwrap();
        assert!(n > 0);
        assert!(String::from_utf8_lossy(&buf[..n]).contains("hi-pty"));

        // Master -> slave via write_all_input and Read/Write trait impls.
        // PTY slave defaults to canonical (line-buffered) mode, so terminate
        // lines with `\n`.
        pty.write_all_input(b"x\n").unwrap();
        let mut sbuf = [0u8; 16];
        let sn = slave_file.read(&mut sbuf).unwrap();
        assert_eq!(&sbuf[..sn], b"x\n");

        master_ref.write_all(b"y\n").unwrap();
        master_ref.flush().unwrap();
        let sn = slave_file.read(&mut sbuf).unwrap();
        assert_eq!(&sbuf[..sn], b"y\n");

        // Slave -> master via io::Read for &ConsolePty (drain any preceding echo).
        slave_file.write_all(b"z").unwrap();
        let mut seen = Vec::new();
        while !seen.contains(&b'z') {
            let mn = master_ref.read(&mut buf).unwrap();
            assert!(mn > 0);
            seen.extend_from_slice(&buf[..mn]);
        }
    }

    #[test]
    fn test_console_relay_with_pipes_roundtrip_and_drain() {
        let pty = ConsolePty::open().unwrap();
        let (in_rd, in_wr) = make_pipe_cloexec_nonblock().unwrap();
        let (out_rd, out_wr) = make_pipe_cloexec_nonblock().unwrap();

        let relay =
            ConsoleRelay::start_with_fds(&pty, in_rd.as_raw_fd(), out_wr.as_raw_fd(), false)
                .unwrap();
        let mut slave = File::from(pty.dup_slave_fd().unwrap());

        // Output written on slave appears on out_rd.
        slave.write_all(b"boot-banner\n").unwrap();
        drop(slave);

        let mut got = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut buf = [0u8; 128];
        while Instant::now() < deadline {
            let n = unsafe { libc::read(out_rd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                got.extend_from_slice(&buf[..n as usize]);
                if String::from_utf8_lossy(&got).contains("boot-banner") {
                    break;
                }
            } else {
                thread::sleep(Duration::from_millis(5));
            }
        }
        drop(in_wr);
        relay.stop();
        assert!(
            String::from_utf8_lossy(&got).contains("boot-banner"),
            "got: {:?}",
            String::from_utf8_lossy(&got)
        );
    }
}
