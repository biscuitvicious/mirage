use std::{
    fmt::{self},
    fs::{File, OpenOptions},
    io::{self, BufWriter, Cursor, Read, Write},
    mem,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use flate2::{Compression, read::GzDecoder, write::GzEncoder};

/// A three-tier capture buffer that delays disk I/O until necessary.
///
/// 1. **Raw memory** — writes accumulate in an uncompressed `Vec<u8>`.
/// 2. **Compressed memory** — once `raw_threshold` is exceeded, all existing
///    data is gzip-compressed into a new in-memory buffer and subsequent writes
///    go through the encoder.
/// 3. **Compressed file** — once the compressed buffer exceeds
///    `compressed_threshold`, it is flushed to `{path}.gz` on disk and all
///    subsequent writes go directly to the file encoder.
///
/// On success (no panic), the in-memory data can be discarded without
/// ever touching the disk. On failure, call
/// [`flush_to_disk`](Self::flush_to_disk) to materialize the capture before
/// inspection.
///
/// The final output is always a valid gzip file (or raw bytes if the
/// threshold was never hit).  Multi-member gzip is used when spilling
/// from memory to file, which `GzDecoder` reads transparently.
pub struct TieredCapture {
    path: PathBuf,
    raw_threshold: usize,
    compressed_threshold: usize,
    state: State,
    total_uncompressed: usize,
}

impl fmt::Debug for TieredCapture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TieredCapture")
            .field("path", &self.path)
            .field("len", &self.total_uncompressed)
            .field("is_spilled", &self.is_spilled())
            .finish()
    }
}

enum State {
    Raw(Vec<u8>),
    Compressing(GzEncoder<Vec<u8>>),
    /// Uncompressed data spilled to disk.
    RawFile(BufWriter<File>),
    /// Compressed data spilled to disk.
    File(GzEncoder<BufWriter<File>>),
    // Transitional — never visible outside the struct.
    Spilling,
    /// The capture has been consumed or closed. Further writes/flushes are
    /// discarded.
    Closed {
        state: CaptureState,
        total_compressed: Option<usize>,
    },
}

/// Statistics about a finished capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureStats {
    /// Total uncompressed bytes written.
    pub total_uncompressed: usize,
    /// Total compressed bytes (if compressed in memory or on disk).
    pub total_compressed: Option<usize>,
    /// The final storage state.
    pub state: CaptureState,
}

/// The final storage state of a capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaptureState {
    /// Data stayed in uncompressed memory.
    RawMemory,
    /// Data was compressed in memory.
    CompressedMemory,
    /// Data was spilled to disk as uncompressed.
    SpilledRaw,
    /// Data was spilled to disk as compressed.
    SpilledCompressed,
}

impl fmt::Display for CaptureState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            CaptureState::RawMemory => "raw-mem",
            CaptureState::CompressedMemory => "gz-mem",
            CaptureState::SpilledRaw => "raw-disk",
            CaptureState::SpilledCompressed => "gz-disk",
        };
        write!(f, "{}", s)
    }
}

/// Result of [`TieredCapture::into_data`], describing where the data
/// currently lives.
#[derive(Debug)]
pub enum CaptureData {
    /// Uncompressed bytes that never exceeded the raw threshold.
    Raw {
        /// Base path (intended for uncompressed file).
        path: PathBuf,
        data: Vec<u8>,
        stats: CaptureStats,
    },
    /// Gzip-compressed bytes still in memory.
    Compressed {
        /// Path with `.gz` extension.
        path: PathBuf,
        data: Vec<u8>,
        stats: CaptureStats,
    },
    /// Data has already been spilled to disk as uncompressed.
    SpilledRaw {
        /// Base path.
        path: PathBuf,
        stats: CaptureStats,
    },
    /// Data has already been spilled to disk as gzip.
    SpilledToFile {
        /// Path with `.gz` extension.
        path: PathBuf,
        stats: CaptureStats,
    },
}

impl TieredCapture {
    /// Create a new capture.
    ///
    /// * `path` — the desired final path **without** `.gz`.  The file extension
    ///   is added automatically when spilling compressed data.
    /// * `raw_threshold` — uncompressed bytes before switching to in-memory
    ///   compression.
    /// * `compressed_threshold` — compressed bytes before spilling to the file.
    pub fn new(
        path: impl Into<PathBuf>,
        raw_threshold: usize,
        compressed_threshold: usize,
    ) -> Self {
        Self {
            path: path.into(),
            raw_threshold,
            compressed_threshold,
            state: State::Raw(Vec::new()),
            total_uncompressed: 0,
        }
    }

    /// Total uncompressed bytes written so far.
    pub fn len(&self) -> usize {
        self.total_uncompressed
    }

    /// Returns statistics about the capture.
    pub fn stats(&self) -> CaptureStats {
        let mut total_compressed = None;
        let state = match &self.state {
            State::Raw(_) => CaptureState::RawMemory,
            State::Compressing(enc) => {
                total_compressed = Some(enc.get_ref().len());
                CaptureState::CompressedMemory
            }
            State::RawFile(_) => CaptureState::SpilledRaw,
            State::File(enc) => {
                total_compressed = enc
                    .get_ref()
                    .get_ref()
                    .metadata()
                    .map(|m| m.len() as usize)
                    .ok();
                CaptureState::SpilledCompressed
            }
            State::Closed {
                state,
                total_compressed: tc,
            } => {
                total_compressed = *tc;
                *state
            }
            State::Spilling => unreachable!(),
        };

        CaptureStats {
            total_uncompressed: self.total_uncompressed,
            total_compressed,
            state,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.total_uncompressed == 0
    }

    /// Whether the data has already been spilled to disk.
    pub fn is_spilled(&self) -> bool {
        matches!(
            self.state,
            State::RawFile(_)
                | State::File(_)
                | State::Closed {
                    state: CaptureState::SpilledRaw | CaptureState::SpilledCompressed,
                    ..
                }
        )
    }

    /// The base path (without `.gz`).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The path that will be used if/when the data is spilled to disk.
    pub fn gz_path(&self) -> PathBuf {
        let mut p = self.path.clone().into_os_string();
        p.push(".gz");
        PathBuf::from(p)
    }

    /// Force any in-memory data to disk **now**.
    ///
    /// After this call the capture is guaranteed to be on disk and
    /// [`is_spilled`](Self::is_spilled) returns `true`.
    ///
    /// This is a no-op if the data is already on disk.
    pub fn flush_to_disk(&mut self) -> io::Result<()> {
        let old = mem::replace(&mut self.state, State::Spilling);
        match old {
            State::RawFile(w) => {
                self.state = State::RawFile(w);
                Ok(())
            }
            State::File(enc) => {
                self.state = State::File(enc);
                Ok(())
            }
            State::Raw(data) => {
                let mut file = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open(&self.path)?;
                file.write_all(&data)?;
                file.sync_all()?;
                self.state = State::RawFile(BufWriter::new(file));
                Ok(())
            }
            State::Compressing(enc) => {
                let data = enc.finish()?;
                let gz_path = self.gz_path();
                let mut file = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open(&gz_path)?;
                file.write_all(&data)?;
                file.sync_all()?;
                self.state =
                    State::File(GzEncoder::new(BufWriter::new(file), Compression::default()));
                Ok(())
            }
            State::Closed {
                state,
                total_compressed,
            } => {
                self.state = State::Closed {
                    state,
                    total_compressed,
                };
                Ok(())
            }
            State::Spilling => unreachable!(),
        }
    }

    /// Write any in-memory data to disk, finish the gzip stream, and
    /// return the path.
    ///
    /// After this call the capture is fully materialised on disk and
    /// can no longer be written to.
    pub fn spill_to_disk(mut self) -> io::Result<PathBuf> {
        self.flush_to_disk()?;
        match mem::replace(&mut self.state, State::Spilling) {
            State::RawFile(mut w) => {
                w.flush()?;
                w.into_inner()?.sync_all()?;
                Ok(self.path)
            }
            State::File(enc) => {
                let mut w = enc.finish()?;
                w.flush()?;
                w.into_inner()?.sync_all()?;
                Ok(self.gz_path())
            }
            _ => unreachable!(),
        }
    }

    /// Consume the capture and return the data in its current storage form.
    ///
    /// **Does not write to disk.**  Call [`flush_to_disk`](Self::flush_to_disk)
    /// first if you need the data persisted.
    pub fn into_data(&mut self) -> io::Result<CaptureData> {
        let stats = self.stats();
        let old = mem::replace(
            &mut self.state,
            State::Closed {
                state: stats.state,
                total_compressed: stats.total_compressed,
            },
        );
        match old {
            State::RawFile(mut w) => {
                w.flush()?;
                w.into_inner()?.sync_all()?;
                Ok(CaptureData::SpilledRaw {
                    path: self.path.clone(),
                    stats,
                })
            }
            State::File(enc) => {
                // Ensure the gzip footer is written.
                let mut w = enc.finish()?;
                w.flush()?;
                w.into_inner()?.sync_all()?;
                Ok(CaptureData::SpilledToFile {
                    path: self.gz_path(),
                    stats,
                })
            }
            State::Raw(data) => Ok(CaptureData::Raw {
                path: self.path.clone(),
                data,
                stats,
            }),
            State::Compressing(enc) => Ok(CaptureData::Compressed {
                path: self.gz_path(),
                data: enc.finish()?,
                stats,
            }),
            State::Closed { .. } => Err(io::Error::other("Already closed")),
            State::Spilling => unreachable!(),
        }
    }

    // ------------------------------------------------------------------
    // Internal helpers
    // ------------------------------------------------------------------

    fn maybe_compress(&mut self) -> io::Result<()> {
        if let State::Raw(vec) = &mut self.state
            && vec.len() > self.raw_threshold
        {
            let raw = mem::take(vec);
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&raw)?;
            self.state = State::Compressing(enc);
        }
        Ok(())
    }

    fn maybe_spill(&mut self) -> io::Result<()> {
        if let State::Compressing(enc) = &mut self.state {
            // Flush internal buffers so get_ref() reflects the true
            // compressed size written so far.
            enc.flush()?;
            if enc.get_ref().len() > self.compressed_threshold {
                let old = mem::replace(&mut self.state, State::Spilling);
                if let State::Compressing(enc) = old {
                    let compressed = enc.finish()?;
                    let gz_path = self.gz_path();
                    let file = OpenOptions::new()
                        .create(true)
                        .truncate(true)
                        .write(true)
                        .open(&gz_path)?;
                    let mut writer = BufWriter::new(file);
                    writer.write_all(&compressed)?;
                    self.state = State::File(GzEncoder::new(writer, Compression::default()));
                }
            }
        }
        Ok(())
    }
}

impl Write for TieredCapture {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.total_uncompressed += buf.len();

        match &mut self.state {
            State::Raw(vec) => {
                vec.extend_from_slice(buf);
                self.maybe_compress()?;
                // If we just transitioned to Compressing, check whether we
                // should spill immediately.
                self.maybe_spill()?;
            }
            State::Compressing(enc) => {
                enc.write_all(buf)?;
                self.maybe_spill()?;
            }
            State::RawFile(w) => {
                w.write_all(buf)?;
            }
            State::File(enc) => {
                enc.write_all(buf)?;
            }
            State::Closed { .. } => {}
            State::Spilling => unreachable!(),
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.state {
            State::Raw(_) => Ok(()),
            State::Compressing(enc) => enc.flush(),
            State::RawFile(w) => w.flush(),
            State::File(enc) => enc.flush(),
            State::Closed { .. } => Ok(()),
            State::Spilling => unreachable!(),
        }
    }
}

/// Read a capture back, transparently handling raw, compressed, or
/// file-backed data.
pub struct CaptureReader {
    inner: Box<dyn Read>,
}

impl CaptureReader {
    pub fn from_data(data: &CaptureData) -> io::Result<Self> {
        match data {
            CaptureData::Raw { data, .. } => Ok(Self {
                inner: Box::new(Cursor::new(data.clone())),
            }),
            CaptureData::Compressed { data, .. } => Ok(Self {
                inner: Box::new(GzDecoder::new(Cursor::new(data.clone()))),
            }),
            CaptureData::SpilledRaw { path, .. } => Ok(Self {
                inner: Box::new(File::open(path)?),
            }),
            CaptureData::SpilledToFile { path, .. } => Ok(Self {
                inner: Box::new(GzDecoder::new(File::open(path)?)),
            }),
        }
    }
}

impl Read for CaptureReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

/// A thread-safe, cloneable wrapper around `TieredCapture` for multi-threaded
/// recording and out-of-band data extraction.
#[derive(Clone, Debug)]
pub struct SharedCapture {
    inner: Arc<Mutex<TieredCapture>>,
}

impl SharedCapture {
    /// Wrap a `TieredCapture` into a `SharedCapture`.
    pub fn new(capture: TieredCapture) -> Self {
        Self {
            inner: Arc::new(Mutex::new(capture)),
        }
    }

    /// Extract the captured data in its current storage form.
    pub fn into_data(&self) -> io::Result<CaptureData> {
        self.inner.lock().unwrap().into_data()
    }

    /// Returns statistics about the capture.
    pub fn stats(&self) -> CaptureStats {
        self.inner.lock().unwrap().stats()
    }

    /// Whether the capture is empty.
    pub fn is_empty(&self) -> bool {
        self.inner.lock().unwrap().is_empty()
    }

    /// Total uncompressed bytes written so far.
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }

    /// Force any in-memory data to disk now.
    pub fn flush_to_disk(&self) -> io::Result<()> {
        self.inner.lock().unwrap().flush_to_disk()
    }
}

impl Write for SharedCapture {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.lock().unwrap().write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.lock().unwrap().flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn test_tiered_capture_raw_only() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("out");
        let mut cap = TieredCapture::new(&path, 1024, 1024);
        cap.write_all(b"hello").unwrap();
        assert!(!cap.is_spilled());

        let data = cap.into_data().unwrap();
        match data {
            CaptureData::Raw { data, .. } => assert_eq!(data, b"hello"),
            other => panic!("Expected Raw, got {:?}", other),
        }
    }

    #[test]
    fn test_tiered_capture_compresses_in_memory() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("out");
        let mut cap = TieredCapture::new(&path, 10, 1024 * 1024);
        cap.write_all(b"hello world this is a test string").unwrap();
        assert!(!cap.is_spilled());

        let data = cap.into_data().unwrap();
        match data {
            CaptureData::Compressed { data, .. } => {
                let mut dec = GzDecoder::new(Cursor::new(&data));
                let mut buf = Vec::new();
                dec.read_to_end(&mut buf).unwrap();
                assert_eq!(buf, b"hello world this is a test string");
            }
            other => panic!("Expected Compressed, got {:?}", other),
        }
    }

    #[test]
    fn test_tiered_capture_spills_to_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("out");
        let mut cap = TieredCapture::new(&path, 10, 64);
        // Write enough to trigger compression (10 bytes raw), then enough
        // that the compressed buffer grows past the 64-byte threshold.
        // Even highly compressible data will produce >64 bytes once the
        // block is large enough because the gzip header + huffman tables
        // plus the block overhead add up.
        // Write enough data that the compressed size definitely exceeds
        // the 64-byte threshold.  1 MB of mixed data is more than enough
        // even with excellent compression ratios.
        let data: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
        cap.write_all(&data).unwrap();
        assert!(cap.is_spilled());

        let gz = path.with_extension("gz");
        assert!(gz.exists());

        let cap_data = cap.into_data().unwrap();
        match cap_data {
            CaptureData::SpilledToFile { path, .. } => {
                let mut dec = GzDecoder::new(File::open(&path).unwrap());
                let mut buf = Vec::new();
                dec.read_to_end(&mut buf).unwrap();
                assert_eq!(buf, data);
            }
            other => panic!("Expected SpilledToFile, got {:?}", other),
        }
    }

    #[test]
    fn test_capture_reader_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("out");
        let mut cap = TieredCapture::new(&path, 1024, 1024);
        let original = "The quick brown fox jumps over the lazy dog.\n";
        cap.write_all(original.as_bytes()).unwrap();

        let data = cap.into_data().unwrap();
        let mut reader = CaptureReader::from_data(&data).unwrap();
        let mut buf = String::new();
        reader.read_to_string(&mut buf).unwrap();
        assert_eq!(buf, original);
    }

    #[test]
    fn test_capture_reader_after_spill() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("out");
        let mut cap = TieredCapture::new(&path, 10, 64);
        // Write enough data that the compressed size exceeds the threshold.
        let original: String = (0..1024 * 1024).map(|i| (i % 251) as u8 as char).collect();
        cap.write_all(original.as_bytes()).unwrap();
        assert!(cap.is_spilled());

        let data = cap.into_data().unwrap();
        let mut reader = CaptureReader::from_data(&data).unwrap();
        let mut buf = String::new();
        reader.read_to_string(&mut buf).unwrap();
        assert_eq!(buf, original);
    }

    #[test]
    fn test_flush_to_disk_from_raw() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("out");
        let mut cap = TieredCapture::new(&path, 1024, 1024);
        cap.write_all(b"hello").unwrap();
        assert!(!cap.is_spilled());

        cap.flush_to_disk().unwrap();
        assert!(cap.is_spilled());
        assert!(path.exists());
    }

    #[test]
    fn test_flush_to_disk_from_compressed() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("out");
        let mut cap = TieredCapture::new(&path, 10, 1024 * 1024);
        cap.write_all(b"hello world this is a test").unwrap();
        assert!(!cap.is_spilled());

        cap.flush_to_disk().unwrap();
        assert!(cap.is_spilled());
        assert!(path.with_extension("gz").exists());
    }

    #[test]
    fn test_tiered_capture_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("out");
        let mut cap = TieredCapture::new(&path, 1024, 1024);
        assert!(cap.is_empty());
        assert!(!cap.is_spilled());

        let data = cap.into_data().unwrap();
        match data {
            CaptureData::Raw { data, .. } => assert!(data.is_empty()),
            other => panic!("Expected Raw, got {:?}", other),
        }
    }

    #[test]
    fn test_tiered_capture_exact_raw_threshold() {
        // Condition is `vec.len() > raw_threshold`, so writing exactly
        // the threshold bytes should keep it Raw.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("out");
        let mut cap = TieredCapture::new(&path, 10, 1024);
        cap.write_all(b"0123456789").unwrap(); // exactly 10 bytes
        assert!(!cap.is_spilled());

        let data = cap.into_data().unwrap();
        match data {
            CaptureData::Raw { data, .. } => assert_eq!(data, b"0123456789"),
            other => panic!("Expected Raw, got {:?}", other),
        }
    }

    #[test]
    fn test_tiered_capture_zero_raw_threshold() {
        // raw_threshold = 0 means every non-empty write triggers compression
        // immediately, but compressed_threshold is large so it stays in memory.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("out");
        let mut cap = TieredCapture::new(&path, 0, 1024 * 1024);
        cap.write_all(b"x").unwrap();
        assert!(!cap.is_spilled());

        let data = cap.into_data().unwrap();
        match data {
            CaptureData::Compressed { data, .. } => {
                let mut dec = GzDecoder::new(Cursor::new(&data));
                let mut buf = Vec::new();
                dec.read_to_end(&mut buf).unwrap();
                assert_eq!(buf, b"x");
            }
            other => panic!("Expected Compressed, got {:?}", other),
        }
    }

    #[test]
    fn test_tiered_capture_zero_compressed_threshold() {
        // compressed_threshold = 0 means spill immediately after compression.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("out");
        let mut cap = TieredCapture::new(&path, 10, 0);
        // Must exceed the raw threshold (condition is `>` not `>=`).
        cap.write_all(b"0123456789!").unwrap(); // 11 bytes
        assert!(cap.is_spilled());

        let data = cap.into_data().unwrap();
        match data {
            CaptureData::SpilledToFile { path, .. } => {
                let mut dec = GzDecoder::new(File::open(&path).unwrap());
                let mut buf = Vec::new();
                dec.read_to_end(&mut buf).unwrap();
                assert_eq!(buf, b"0123456789!");
            }
            other => panic!("Expected SpilledToFile, got {:?}", other),
        }
    }

    #[test]
    fn test_tiered_capture_both_zero() {
        // Both thresholds at zero: even a single byte goes straight to file.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("out");
        let mut cap = TieredCapture::new(&path, 0, 0);
        cap.write_all(b"x").unwrap();
        assert!(cap.is_spilled());

        let data = cap.into_data().unwrap();
        match data {
            CaptureData::SpilledToFile { path, .. } => {
                let mut dec = GzDecoder::new(File::open(&path).unwrap());
                let mut buf = Vec::new();
                dec.read_to_end(&mut buf).unwrap();
                assert_eq!(buf, b"x");
            }
            other => panic!("Expected SpilledToFile, got {:?}", other),
        }
    }

    #[test]
    fn test_write_after_flush_raw() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("out");
        let mut cap = TieredCapture::new(&path, 1024, 1024);
        cap.write_all(b"hello ").unwrap();
        cap.flush_to_disk().unwrap();
        cap.write_all(b"world").unwrap();

        let data = cap.into_data().unwrap();
        match data {
            CaptureData::SpilledRaw { path: ref p, .. } => {
                assert_eq!(p, &path);
                assert_eq!(std::fs::read(p).unwrap(), b"hello world");
            }
            other => panic!("Expected SpilledRaw, got {:?}", other),
        }
    }

    #[test]
    fn test_tiered_capture_multiple_small_writes_to_spill() {
        // Small writes that accumulate past the raw threshold, then spill
        // immediately because compressed_threshold is zero.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("out");
        let mut cap = TieredCapture::new(&path, 5, 0);
        cap.write_all(b"hello").unwrap(); // 5 bytes: stays Raw (not > 5)
        assert!(!cap.is_spilled());
        cap.write_all(b"world").unwrap(); // 10 bytes: compresses, then spills
        assert!(cap.is_spilled());

        let data = cap.into_data().unwrap();
        match data {
            CaptureData::SpilledToFile { path, .. } => {
                let mut dec = GzDecoder::new(File::open(&path).unwrap());
                let mut buf = Vec::new();
                dec.read_to_end(&mut buf).unwrap();
                assert_eq!(buf, b"helloworld");
            }
            other => panic!("Expected SpilledToFile, got {:?}", other),
        }
    }
}
