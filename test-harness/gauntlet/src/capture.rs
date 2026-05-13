use std::{
    io::{self, Read, Write},
    net::TcpListener,
    sync::mpsc,
    thread,
    time::Duration,
};

use anyhow::Context;

#[derive(Clone, Copy, Debug)]
pub enum StreamType {
    Stdout,
    Stderr,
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

pub fn forward_socket<W: Write + Send + 'static>(
    listener: TcpListener,
    mut dst: W,
    shutdown_rx: mpsc::Receiver<()>,
) -> thread::JoinHandle<anyhow::Result<W>> {
    thread::spawn(move || {
        listener
            .set_nonblocking(true)
            .context("Failed to set listener to non-blocking")?;

        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    match shutdown_rx.try_recv() {
                        Ok(()) | Err(mpsc::TryRecvError::Disconnected) => return Ok(dst),
                        Err(mpsc::TryRecvError::Empty) => {
                            thread::sleep(Duration::from_millis(50));
                            continue;
                        }
                    }
                }
                Err(e) => return Err(e).context("Failed to accept TCP connection"),
            }
        };

        stream
            .set_nonblocking(false)
            .context("Failed to set stream back to blocking")?;

        io::copy(&mut stream, &mut dst)
            .context("Failed to forward TCP stream to destination")?;

        Ok(dst)
    })
}
