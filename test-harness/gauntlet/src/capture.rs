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
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("Failed to poll TCP log listener");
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
    use std::time::{Duration, Instant};

    #[test]
    fn test_forward_socket_with_tee_receives_data_without_sleep() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_rx, _shutdown_tx) = pipe().unwrap();
        let (tx, rx) = mpsc::channel();

        let start = Instant::now();
        let handle = forward_socket_with_tee(listener, Vec::new(), tx, shutdown_rx);
        {
            let mut client = TcpStream::connect(addr).unwrap();
            client.write_all(b"hello log\n").unwrap();
        }
        let captured = handle.join().unwrap().unwrap();
        let elapsed = start.elapsed();

        assert_eq!(captured, b"hello log\n");
        let forwarded: Vec<u8> = rx.try_iter().flat_map(|(_, bytes)| bytes).collect();
        assert_eq!(forwarded, b"hello log\n");
        assert!(
            elapsed < Duration::from_millis(25),
            "expected zero-sleep accept, took {elapsed:?}"
        );
    }

    #[test]
    fn test_forward_socket_with_tee_shutdown_without_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (shutdown_rx, shutdown_tx) = pipe().unwrap();
        let (tx, rx) = mpsc::channel();

        let start = Instant::now();
        let handle = forward_socket_with_tee(listener, Vec::new(), tx, shutdown_rx);
        drop(shutdown_tx);
        let captured = handle.join().unwrap().unwrap();
        let elapsed = start.elapsed();

        assert!(captured.is_empty());
        assert!(rx.try_recv().is_err());
        assert!(
            elapsed < Duration::from_millis(25),
            "expected immediate shutdown wake, took {elapsed:?}"
        );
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
}
