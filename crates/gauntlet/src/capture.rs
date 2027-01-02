use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::io::AsRawFd,
    sync::mpsc,
    thread,
};

use anyhow::Context;
use os_pipe::PipeReader;

#[derive(Clone, Copy, Debug)]
pub enum StreamType {
    Stdout,
    Stderr,
    Log,
}

pub fn tee<W: Write + Send + 'static>(
    src: impl Read + Send + 'static,
    dst: W,
    tx: &mpsc::Sender<(StreamType, Vec<u8>)>,
    stream_type: StreamType,
) -> thread::JoinHandle<anyhow::Result<W>> {
    let tx = tx.clone();
    thread::spawn(move || tee_worker(src, dst, &tx, stream_type))
}

fn tee_worker<W: Write>(
    mut src: impl Read,
    mut dst: W,
    tx: &mpsc::Sender<(StreamType, Vec<u8>)>,
    stream_type: StreamType,
) -> anyhow::Result<W> {
    let mut buf = [0u8; 8192];
    loop {
        match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let chunk = &buf[..n];
                dst.write_all(chunk)
                    .with_context(|| format!("Failed to write to {:?} capture", stream_type))?;
                if tx.send((stream_type, chunk.to_vec())).is_err() {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("Failed to read from {:?}", stream_type));
            }
        }
    }
    Ok(dst)
}

/// Drains two pipe readers into separate writers on a single thread using
/// `poll(2)`, avoiding per-chunk `mpsc` cloning and a second drain thread.
pub fn drain_pair<W1: Write + Send + 'static, W2: Write + Send + 'static>(
    src1: PipeReader,
    dst1: W1,
    src2: PipeReader,
    dst2: W2,
) -> thread::JoinHandle<anyhow::Result<(W1, W2)>> {
    thread::spawn(move || drain_pair_worker(src1, dst1, src2, dst2))
}

fn drain_pair_worker<W1: Write, W2: Write>(
    src1: PipeReader,
    mut dst1: W1,
    src2: PipeReader,
    mut dst2: W2,
) -> anyhow::Result<(W1, W2)> {
    let mut s1 = Some(src1);
    let mut s2 = Some(src2);
    let mut buf = [0u8; 8192];

    while s1.is_some() || s2.is_some() {
        let mut pfds = [
            libc::pollfd {
                fd: s1.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: s2.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                events: libc::POLLIN,
                revents: 0,
            },
        ];

        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("Failed to poll capture pipes");
        }

        if pfds[0].revents != 0
            && let Some(src) = s1.as_mut()
            && drain_one_read(src, &mut dst1, &mut buf, StreamType::Stdout)?
        {
            s1 = None;
        }
        if pfds[1].revents != 0
            && let Some(src) = s2.as_mut()
            && drain_one_read(src, &mut dst2, &mut buf, StreamType::Stderr)?
        {
            s2 = None;
        }
    }

    Ok((dst1, dst2))
}

/// Reads once from `src` (retrying `EINTR`) into `dst`. Returns `Ok(true)` on
/// EOF (`Ok(0)`), never trusting `POLLHUP` alone so buffered bytes are kept.
fn drain_one_read<W: Write>(
    src: &mut PipeReader,
    dst: &mut W,
    buf: &mut [u8],
    stream_type: StreamType,
) -> anyhow::Result<bool> {
    loop {
        match src.read(buf) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                dst.write_all(&buf[..n])
                    .with_context(|| format!("Failed to write to {:?} capture", stream_type))?;
                return Ok(false);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("Failed to read from {:?}", stream_type));
            }
        }
    }
}

/// Accepts one TCP connection on `listener` or returns `Ok(None)` as soon as
/// `shutdown_rx` becomes readable/hung-up, with zero polling sleep.
///
/// Checks `listener` before `shutdown_rx` so a fast-exiting child that
/// connected, wrote logs, and exited before `accept()` ran still has its
/// queued connection drained.
fn accept_or_shutdown(
    listener: &TcpListener,
    shutdown_rx: &PipeReader,
) -> anyhow::Result<Option<TcpStream>> {
    accept_or_shutdown_with(listener, shutdown_rx, |pfds, timeout| {
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc)
        }
    })
}

fn accept_or_shutdown_with(
    listener: &TcpListener,
    shutdown_rx: &PipeReader,
    mut poll_fn: impl FnMut(&mut [libc::pollfd], libc::c_int) -> io::Result<libc::c_int>,
) -> anyhow::Result<Option<TcpStream>> {
    let mut pfds = [
        libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: shutdown_rx.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    loop {
        match poll_fn(&mut pfds, -1) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err).context("Failed to poll TCP log listener"),
        }
        if pfds[0].revents != 0 {
            let (stream, _) = listener
                .accept()
                .context("Failed to accept TCP connection")?;
            return Ok(Some(stream));
        }
        if pfds[1].revents != 0 {
            return Ok(None);
        }
    }
}

/// Accepts a single TCP log connection (or exits immediately when
/// `shutdown_rx` closes), writes all received bytes to `dst`, and forwards
/// chunks through `tx` for real-time `[bench]` display.
pub fn forward_socket_with_tee<W: Write + Send + 'static>(
    listener: TcpListener,
    dst: W,
    tx: mpsc::Sender<(StreamType, Vec<u8>)>,
    shutdown_rx: PipeReader,
) -> thread::JoinHandle<anyhow::Result<W>> {
    thread::spawn(move || {
        let Some(mut stream) = accept_or_shutdown(&listener, &shutdown_rx)? else {
            return Ok(dst);
        };

        let mut dst = dst;
        let mut buf = [0u8; 8192];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let chunk = &buf[..n];
                    dst.write_all(chunk)
                        .context("Failed to write to log capture")?;
                    if tx.send((StreamType::Log, chunk.to_vec())).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e).context("Failed to read from log stream"),
            }
        }

        Ok(dst)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use os_pipe::pipe;
    use std::time::Duration;

    #[test]
    fn test_accept_or_shutdown_blocks_retries_eintr_and_shuts_down() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (shutdown_rx, _shutdown_tx) = pipe().unwrap();
        let expected_fds = [listener.as_raw_fd(), shutdown_rx.as_raw_fd()];

        let mut calls = 0;
        let result = accept_or_shutdown_with(&listener, &shutdown_rx, |pfds, timeout| {
            calls += 1;
            assert_eq!(timeout, -1, "poll must block indefinitely without sleeping");
            assert_eq!(pfds.len(), 2);
            assert_eq!([pfds[0].fd, pfds[1].fd], expected_fds);
            assert_eq!(pfds[0].events, libc::POLLIN);
            assert_eq!(pfds[1].events, libc::POLLIN);

            match calls {
                1 => Err(io::Error::from(io::ErrorKind::Interrupted)),
                2 => Ok(0),
                3 => {
                    pfds[1].revents = libc::POLLHUP;
                    Ok(1)
                }
                _ => panic!("unexpected extra poll call {calls}"),
            }
        })
        .unwrap();

        assert!(result.is_none());
        assert_eq!(calls, 3);
    }

    #[test]
    fn test_accept_or_shutdown_prefers_listener_over_simultaneous_shutdown() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_rx, _shutdown_tx) = pipe().unwrap();
        let _client = TcpStream::connect(addr).unwrap();

        let result = accept_or_shutdown_with(&listener, &shutdown_rx, |pfds, timeout| {
            assert_eq!(timeout, -1);
            pfds[0].revents = libc::POLLIN;
            pfds[1].revents = libc::POLLHUP;
            Ok(2)
        })
        .unwrap();

        assert!(result.is_some());
    }

    #[test]
    fn test_accept_or_shutdown_propagates_poll_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (shutdown_rx, _shutdown_tx) = pipe().unwrap();

        let err = accept_or_shutdown_with(&listener, &shutdown_rx, |_pfds, _timeout| {
            Err(io::Error::from_raw_os_error(libc::EINVAL))
        })
        .unwrap_err();

        assert!(
            err.to_string().contains("Failed to poll TCP log listener"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn test_forward_socket_with_tee_receives_data() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_rx, _shutdown_tx) = pipe().unwrap();
        let (tx, rx) = mpsc::channel();

        let handle = forward_socket_with_tee(listener, Vec::new(), tx, shutdown_rx);
        {
            let mut client = TcpStream::connect(addr).unwrap();
            client.write_all(b"hello log\n").unwrap();
        }
        let captured = handle.join().unwrap().unwrap();

        assert_eq!(captured, b"hello log\n");
        let forwarded: Vec<u8> = rx.try_iter().flat_map(|(_, bytes)| bytes).collect();
        assert_eq!(forwarded, b"hello log\n");
    }

    #[test]
    fn test_forward_socket_with_tee_shutdown_without_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (shutdown_rx, shutdown_tx) = pipe().unwrap();
        let (tx, rx) = mpsc::channel();

        let handle = forward_socket_with_tee(listener, Vec::new(), tx, shutdown_rx);
        drop(shutdown_tx);
        let captured = handle.join().unwrap().unwrap();

        assert!(captured.is_empty());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn test_forward_socket_with_tee_hang_guard() {
        let (done_tx, done_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            // (a) Real connect + write + capture/forward.
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let (shutdown_rx, _shutdown_tx) = pipe().unwrap();
            let (tx, rx) = mpsc::channel();

            let handle = forward_socket_with_tee(listener, Vec::new(), tx, shutdown_rx);
            {
                let mut client = TcpStream::connect(addr).unwrap();
                client.write_all(b"hello log\n").unwrap();
            }
            let captured = handle.join().unwrap().unwrap();
            assert_eq!(captured, b"hello log\n");
            let forwarded: Vec<u8> = rx.try_iter().flat_map(|(_, bytes)| bytes).collect();
            assert_eq!(forwarded, b"hello log\n");

            // (b) Shutdown wakeup without any connection.
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let (shutdown_rx, shutdown_tx) = pipe().unwrap();
            let (tx, rx) = mpsc::channel();

            let handle = forward_socket_with_tee(listener, Vec::new(), tx, shutdown_rx);
            drop(shutdown_tx);
            let captured = handle.join().unwrap().unwrap();
            assert!(captured.is_empty());
            assert!(rx.try_recv().is_err());

            let _ = done_tx.send(());
        });

        assert!(
            done_rx.recv_timeout(Duration::from_secs(2)).is_ok(),
            "forward_socket_with_tee chain hung past 2s"
        );
        worker.join().unwrap();
    }

    #[test]
    fn test_forward_socket_with_tee_drains_queued_connection_on_simultaneous_shutdown() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_rx, shutdown_tx) = pipe().unwrap();
        let (tx, rx) = mpsc::channel();

        {
            let mut client = TcpStream::connect(addr).unwrap();
            client.write_all(b"fast exit log\n").unwrap();
        }
        drop(shutdown_tx);

        let handle = forward_socket_with_tee(listener, Vec::new(), tx, shutdown_rx);
        let captured = handle.join().unwrap().unwrap();

        assert_eq!(captured, b"fast exit log\n");
        let forwarded: Vec<u8> = rx.try_iter().flat_map(|(_, bytes)| bytes).collect();
        assert_eq!(forwarded, b"fast exit log\n");
    }

    #[test]
    fn test_drain_pair_captures_both_streams_including_large_writes() {
        let (r1, mut w1) = pipe().unwrap();
        let (r2, mut w2) = pipe().unwrap();

        let handle = drain_pair(r1, Vec::new(), r2, Vec::new());

        let expected1: Vec<u8> = (0..40_000).map(|i| (i % 251) as u8).collect();
        let expected2: Vec<u8> = (0..40_000).map(|i| ((i * 7 + 3) % 251) as u8).collect();

        // Interleave writes across both pipes (> 8 KiB buffer).
        for chunk in 0..4 {
            let start = chunk * 10_000;
            let end = start + 10_000;
            w1.write_all(&expected1[start..end]).unwrap();
            w2.write_all(&expected2[start..end]).unwrap();
        }
        drop(w1);
        drop(w2);

        let (out1, out2) = handle.join().unwrap().unwrap();
        assert_eq!(out1, expected1);
        assert_eq!(out2, expected2);
    }

    #[test]
    fn test_drain_pair_asymmetric_close() {
        let (r1, w1) = pipe().unwrap();
        let (r2, mut w2) = pipe().unwrap();

        let handle = drain_pair(r1, Vec::new(), r2, Vec::new());
        drop(w1);
        w2.write_all(b"from pipe 2\n").unwrap();
        drop(w2);

        let (out1, out2) = handle.join().unwrap().unwrap();
        assert!(out1.is_empty());
        assert_eq!(out2, b"from pipe 2\n");
    }
}
