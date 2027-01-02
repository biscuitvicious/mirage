use std::{
    collections::HashSet,
    ffi::{OsStr, OsString},
    fmt, fs,
    hash::{Hash, Hasher},
    io,
    ops::Deref,
    os::unix::{ffi::OsStrExt, fs::MetadataExt, io::FromRawFd},
    path::{Path, PathBuf},
    str::FromStr,
    sync::Arc,
};

use tracing::debug;

use super::{VFS, filesystem::Filesystem};

/// Specifies explicit access permissions for a VFS mount or overlay layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AccessMode {
    /// Read-only access; mutations will fail with EROFS or trigger copy-up if
    /// stacked.
    ReadOnly,
    /// Read-write access; mutations are permitted and applied directly to the
    /// layer.
    ReadWrite,
}

impl AccessMode {
    /// Returns true if this mode permits file writes/mutations.
    pub fn is_writable(&self) -> bool {
        matches!(self, Self::ReadWrite)
    }

    /// Returns true if this mode is read-only.
    pub fn is_readonly(&self) -> bool {
        matches!(self, Self::ReadOnly)
    }
}

// An overlay layer's kind *is* its access mode: `Lower` is frozen
// (read-only), `Upper` is live (read-write). `freeze()`/`thaw()` on a layer
// reclassify its kind — no other state changes, so the kind-driven resolve
// (segment rule: each upper captures the contiguous run of lowers beneath it
// until the next upper, 0+) composes with any layer combination.
impl From<AccessMode> for OverlayLayerKind {
    fn from(mode: AccessMode) -> Self {
        match mode {
            AccessMode::ReadOnly => OverlayLayerKind::Lower,
            AccessMode::ReadWrite => OverlayLayerKind::Upper,
        }
    }
}

impl From<OverlayLayerKind> for AccessMode {
    fn from(kind: OverlayLayerKind) -> Self {
        match kind {
            OverlayLayerKind::Lower | OverlayLayerKind::Absent => AccessMode::ReadOnly,
            OverlayLayerKind::Upper => AccessMode::ReadWrite,
        }
    }
}

/// Specifies the operational type of an overlay layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OverlayLayerKind {
    /// Read-only base layer that cannot receive mutations.
    Lower,
    /// Read-write layer that captures all mutations and copy-ups.
    Upper,
    /// Virtual whiteout barrier masking a relative sub-path in all layers
    /// below it (recreatable if an `Upper` sits above, hard-no if not).
    Absent,
}

impl fmt::Display for OverlayLayerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lower => write!(f, "lower"),
            Self::Upper => write!(f, "upper"),
            Self::Absent => write!(f, "absent"),
        }
    }
}

/// A host filesystem path paired with an optional anchor file descriptor
/// handle. The anchor handle (`O_PATH` or `O_RDONLY | O_DIRECTORY`) prevents
/// TOCTOU attacks where the host directory moves or is swapped between
/// resolution and access.
#[derive(Clone, Debug)]
pub struct AnchoredPath {
    /// Host filesystem path.
    pub path: PathBuf,
    /// Open file handle pointing to `path`.
    pub anchor: Option<Arc<fs::File>>,
}

impl AnchoredPath {
    /// Takes a host path via `Into<PathBuf>` (`PathBuf`/`String` move in;
    /// `&str`/`&Path` are copied).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            anchor: None,
        }
    }

    /// Main contract: takes a host path by value (see [`Self::new`]).
    pub fn with_anchor(path: impl Into<PathBuf>, anchor: Arc<fs::File>) -> Self {
        Self {
            path: path.into(),
            anchor: Some(anchor),
        }
    }

    pub fn open_anchor(&mut self, host_cwd: &Path) -> io::Result<()> {
        if self.anchor.is_some() {
            return Ok(());
        }
        let target = if self.path.is_relative() {
            host_cwd.join(&self.path)
        } else {
            self.path.clone()
        };
        // Call `libc::open` directly instead of `OpenOptions::custom_flags`:
        // on musl `O_ACCMODE` includes `O_PATH` (`O_SEARCH`), so Rust std's
        // `custom_flags & !O_ACCMODE` silently strips `O_PATH` and blocks
        // forever when anchoring a FIFO bind mount.
        let c_target = std::ffi::CString::new(target.as_os_str().as_bytes())
            .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let fd = unsafe { libc::open(c_target.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            let e = io::Error::last_os_error();
            debug!(path = ?target, error = %e, "Failed to open anchor file descriptor");
            return Err(e);
        }
        let file = unsafe { fs::File::from_raw_fd(fd) };
        self.anchor = Some(Arc::new(file));
        Ok(())
    }

    pub fn anchor(&self) -> Option<&Arc<fs::File>> {
        self.anchor.as_ref()
    }

    /// Validates that `self.path` still refers to the same host inode/device
    /// pinned in `self.anchor`. Returns `Ok(())` if no anchor is set or if
    /// the current metadata matches `anchor`. Returns an `io::Error`
    /// (`PermissionDenied`) if the host path has been swapped or moved (TOCTOU
    /// violation).
    pub fn validate_anchor(&self) -> io::Result<()> {
        let Some(anchor) = self.anchor.as_ref() else {
            return Ok(());
        };
        let anchor_meta = anchor.metadata()?;
        let current_meta = fs::symlink_metadata(&self.path)?;
        if anchor_meta.dev() == current_meta.dev() && anchor_meta.ino() == current_meta.ino() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "TOCTOU violation: host path {:?} inode changed (expected dev={}, ino={}, got dev={}, ino={})",
                    self.path,
                    anchor_meta.dev(),
                    anchor_meta.ino(),
                    current_meta.dev(),
                    current_meta.ino(),
                ),
            ))
        }
    }
}

impl Deref for AnchoredPath {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.path
    }
}

impl AsRef<Path> for AnchoredPath {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl From<PathBuf> for AnchoredPath {
    fn from(path: PathBuf) -> Self {
        Self::new(path)
    }
}

impl From<&Path> for AnchoredPath {
    fn from(path: &Path) -> Self {
        Self::new(path)
    }
}

impl From<&str> for AnchoredPath {
    fn from(path: &str) -> Self {
        Self::new(PathBuf::from(path))
    }
}

impl PartialEq for AnchoredPath {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
    }
}

impl Eq for AnchoredPath {}

impl Hash for AnchoredPath {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.path.hash(state);
    }
}

/// An individual layer configuration inside an Overlay mount spec.
///
/// Stores unresolved host paths as parsed from the CLI. Runtime resolution
/// (canonicalization, anchor opening) happens in `OverlayFilesystem`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum OverlayLayer {
    /// A read-only base layer.
    Lower {
        /// Host path where this base layer's files reside.
        path: PathBuf,
    },
    /// A read-write layer capturing mutations.
    Upper {
        /// Host path where mutations and copy-ups are written.
        path: PathBuf,
    },
    /// A virtual whiteout barrier masking a relative sub-path inside the
    /// overlay mount in all layers below it. Below an `Upper`, creates/renames
    /// recreate the node in `Upper` and deletes revert to absent; above all
    /// `Upper` layers, exact-path creates fail with `EROFS`.
    Absent {
        /// Relative guest sub-path inside the overlay mount (must be non-empty,
        /// relative, and free of `..`).
        path: PathBuf,
    },
    /// An ephemeral read-write upper layer backed by a temporary directory
    /// (`mirage-scratch-*` in `$TMPDIR`) created on mount prepare and deleted
    /// when the last `VFS` clone drops.
    Scratch,
}

impl OverlayLayer {
    pub fn path(&self) -> &Path {
        match self {
            OverlayLayer::Lower { path }
            | OverlayLayer::Upper { path, .. }
            | OverlayLayer::Absent { path } => path.as_path(),
            OverlayLayer::Scratch => Path::new(""),
        }
    }

    pub fn kind(&self) -> OverlayLayerKind {
        match self {
            OverlayLayer::Lower { .. } => OverlayLayerKind::Lower,
            OverlayLayer::Upper { .. } | OverlayLayer::Scratch => OverlayLayerKind::Upper,
            OverlayLayer::Absent { .. } => OverlayLayerKind::Absent,
        }
    }
}

/// A filesystem mount spec parsed from the CLI.
///
/// `Mount` is an immutable record of the original mount specification — it
/// stores unresolved (possibly relative) host paths and the unresolved
/// `Option<AccessMode>`. Runtime resolution (canonicalization, anchor opening)
/// is handled by the `Filesystem` implementations in `filesystem.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Mount {
    /// Transparently exposes a host directory at the identical guest path.
    Identity {
        /// Guest mount point.
        mount_point: PathBuf,
        /// Optional access permissions for this identity mount (`None` =
        /// default `ReadWrite`).
        mode: Option<AccessMode>,
        /// Unresolved host path (may be relative).
        host: PathBuf,
    },
    /// Maps a guest path to a different directory or file on the host.
    Bind {
        /// Guest mount point.
        mount_point: PathBuf,
        /// Unresolved host target path (may be relative).
        host: PathBuf,
        /// Optional access permissions for this bind mount (`None` = default
        /// `ReadWrite`).
        mode: Option<AccessMode>,
    },
    /// Disk-backed bind mount whose host target may start absent and can be
    /// created/deleted back to absent without removing the mount (`:shadow`,
    /// `:rw,shadow`, `:ro,shadow`). While the host target is absent, the mount
    /// behaves as non-existent (`ENOENT`, omitted from parent `readdir`).
    Shadow {
        /// Guest mount point (cannot be `/`).
        mount_point: PathBuf,
        /// Unresolved host target path (parent directory must exist or be
        /// creatable with `--mkdir`; the target itself may be absent).
        host: PathBuf,
        /// Optional access permissions (`None` = default `ReadWrite`).
        mode: Option<AccessMode>,
    },
    /// Stacks multiple read-only base layers and read-write mutation layers at
    /// a single guest path.
    Overlay {
        /// Guest mount point.
        mount_point: PathBuf,
        /// The stack of overlay layers, ordered from bottom/oldest to
        /// top/newest. Each layer's path is unresolved.
        layers: Vec<OverlayLayer>,
    },
    /// Purely virtual, read-only empty directory with no host backing.
    Empty {
        /// Guest mount point.
        mount_point: PathBuf,
    },
    /// Purely virtual, read-only non-existence mask with no host backing.
    /// Hides whatever sits beneath `mount_point` (`ENOENT` on reads/sub-paths/
    /// deletes, omitted from parent `readdir`, `EROFS` on exact-root create).
    /// Mounting `/:absent` detaches host `/` completely until present mounts
    /// are stacked on top.
    Absent {
        /// Guest mount point.
        mount_point: PathBuf,
    },
    /// Always-RW ephemeral mount backed by a fresh host temporary directory
    /// (`$TMPDIR`, prefix `mirage-scratch-`) deleted automatically when the
    /// last handle owning the VFS drops (CLI syntax: `/path:scratch`).
    Scratch {
        /// Guest mount point.
        mount_point: PathBuf,
    },
    /// Purely virtual read-only `/proc` filesystem synthesizing `/proc/mounts`,
    /// `/proc/*/mountinfo`, `/proc/sys/kernel/{hostname,domainname}`, and
    /// `/proc/{self,thread-self}` via `memfd` at `open` time (CLI syntax:
    /// `/proc:proc`).
    Proc {
        /// Guest mount point.
        mount_point: PathBuf,
    },
    /// Purely virtual unified `cgroup2` hierarchy backed by an ephemeral host
    /// directory seeded with `cgroup.*` control files (CLI syntax:
    /// `/sys/fs/cgroup:cgroup2`).
    Cgroup2 {
        /// Guest mount point.
        mount_point: PathBuf,
    },
}

impl Mount {
    /// Returns the guest mount point path for this mount configuration.
    pub fn mount_point(&self) -> &Path {
        match self {
            Self::Identity { mount_point, .. }
            | Self::Bind { mount_point, .. }
            | Self::Shadow { mount_point, .. }
            | Self::Overlay { mount_point, .. }
            | Self::Empty { mount_point }
            | Self::Absent { mount_point }
            | Self::Scratch { mount_point }
            | Self::Proc { mount_point }
            | Self::Cgroup2 { mount_point } => mount_point,
        }
    }

    /// Parses a `--rootfs` specification (plain host directory, `dir:ro`/`dir:rw`,
    /// or overlay layer spec such as `/lo:lo,/up:up`) anchored at `/`.
    ///
    /// Accepts only [`Mount::Bind`] and [`Mount::Overlay`]; rejects `ro`, `rw`,
    /// `empty`, `absent`, shadow specs, and empty inputs.
    pub fn parse_rootfs(spec: &OsStr) -> Result<Self, ParseMountError> {
        if spec.is_empty() {
            return Err(ParseMountError("empty rootfs spec".into()));
        }
        let mut full = Vec::with_capacity(2 + spec.as_bytes().len());
        full.extend_from_slice(b"/:");
        full.extend_from_slice(spec.as_bytes());
        let mount = classify_and_parse_os(OsStr::from_bytes(&full))?;
        match mount {
            Self::Bind { .. } | Self::Overlay { .. } => Ok(mount),
            other => Err(ParseMountError(
                format!(
                    "rootfs spec must be a directory bind or overlay spec, got '{other}': {}",
                    spec.to_string_lossy()
                )
                .into(),
            )),
        }
    }

    /// Constructs a new `Mount` identical to `self` but with the guest mount
    /// point replaced by `new`.
    ///
    /// For `Identity` mounts, `host.path` is updated in tandem because the
    /// host path and mount point are always the same value.
    ///
    /// Used exclusively by [`VFS::resolve_mount_to_absolute`] during
    /// configuration-time relative mount-point resolution.
    fn with_mount_point(self, new: PathBuf) -> Self {
        match self {
            Mount::Identity { mode, .. } => Mount::Identity {
                mount_point: new.clone(),
                mode,
                host: new,
            },
            Mount::Bind { host, mode, .. } => Mount::Bind {
                mount_point: new,
                host,
                mode,
            },
            Mount::Shadow { host, mode, .. } => Mount::Shadow {
                mount_point: new,
                host,
                mode,
            },
            Mount::Overlay { layers, .. } => Mount::Overlay {
                mount_point: new,
                layers,
            },
            Mount::Empty { .. } => Mount::Empty { mount_point: new },
            Mount::Absent { .. } => Mount::Absent { mount_point: new },
            Mount::Scratch { .. } => Mount::Scratch { mount_point: new },
            Mount::Proc { .. } => Mount::Proc { mount_point: new },
            Mount::Cgroup2 { .. } => Mount::Cgroup2 { mount_point: new },
        }
    }
}

// ── Percent-encoding helpers (byte-level) ──────────────────────

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_bytes(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%'
            && i + 2 < input.len()
            && let (Some(hi), Some(lo)) = (hex_val(input[i + 1]), hex_val(input[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

fn percent_encode_os(input: &OsStr) -> OsString {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'%' => out.extend_from_slice(b"%25"),
            b':' => out.extend_from_slice(b"%3A"),
            _ => out.push(b),
        }
    }
    OsStr::from_bytes(&out).to_os_string()
}

fn decoded_path(bytes: &[u8]) -> PathBuf {
    PathBuf::from(OsStr::from_bytes(&percent_decode_bytes(bytes)))
}

// ── Parse error ─────────────────────────────────────────────────

/// Error returned when parsing a `Mount` from a string fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseMountError(pub OsString);

impl fmt::Display for ParseMountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid mount spec: {}", self.0.to_string_lossy())
    }
}

impl std::error::Error for ParseMountError {}

// ── Overlay parsing helpers ─────────────────────────────────────

fn join_bytes(slices: &[&[u8]], sep: u8) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, s) in slices.iter().enumerate() {
        if i > 0 {
            out.push(sep);
        }
        out.extend_from_slice(s);
    }
    out
}

fn has_overlay_tokens(input: &[u8]) -> bool {
    input.windows(3).any(|w| w == b":lo" || w == b":up")
}

fn parse_overlay_bytes(input: &[u8], mount_point: PathBuf) -> Result<Mount, ParseMountError> {
    let pieces: Vec<&[u8]> = input.split(|&b| b == b',').collect();
    let mut layers: Vec<OverlayLayer> = Vec::new();
    let mut accum: Vec<&[u8]> = Vec::new();

    for piece in &pieces {
        if piece.ends_with(b":lo") {
            accum.push(piece);
            let full = join_bytes(&accum, b',');
            let path = &full[..full.len() - 3];
            layers.push(OverlayLayer::Lower {
                path: PathBuf::from(OsStr::from_bytes(&percent_decode_bytes(path))),
            });
            accum.clear();
        } else if piece.ends_with(b":up") {
            accum.push(piece);
            let full = join_bytes(&accum, b',');
            let rest = &full[..full.len() - 3];
            layers.push(OverlayLayer::Upper {
                path: PathBuf::from(OsStr::from_bytes(&percent_decode_bytes(rest))),
            });
            accum.clear();
        } else if piece.ends_with(b":absent") {
            accum.push(piece);
            let full = join_bytes(&accum, b',');
            let rest = &full[..full.len() - 7];
            layers.push(OverlayLayer::Absent {
                path: PathBuf::from(OsStr::from_bytes(&percent_decode_bytes(rest))),
            });
            accum.clear();
        } else if piece.ends_with(b":scratch") {
            accum.push(piece);
            let full = join_bytes(&accum, b',');
            let rest = &full[..full.len() - 8];
            if !rest.is_empty() {
                return Err(ParseMountError(
                    format!(
                        "overlay :scratch layer does not take a path (got '{}')",
                        String::from_utf8_lossy(rest)
                    )
                    .into(),
                ));
            }
            layers.push(OverlayLayer::Scratch);
            accum.clear();
        } else {
            accum.push(piece);
        }
    }

    if !accum.is_empty() {
        let tail = join_bytes(&accum, b',');
        let tail_str = String::from_utf8_lossy(&tail);
        return Err(ParseMountError(
            format!(
                "incomplete overlay layer (missing :lo, :up, :absent, or :scratch terminal): {}",
                tail_str
            )
            .into(),
        ));
    }

    Ok(Mount::Overlay {
        mount_point,
        layers,
    })
}

fn classify_and_parse_os(input: &OsStr) -> Result<Mount, ParseMountError> {
    let bytes = input.as_bytes();

    // Check for overlay terminal tokens
    if has_overlay_tokens(bytes) {
        let colon = bytes
            .iter()
            .position(|&b| b == b':')
            .ok_or_else(|| ParseMountError("overlay spec missing mount point".into()))?;
        let mount_point = decoded_path(&bytes[..colon]);
        let rest = &bytes[colon + 1..];
        return parse_overlay_bytes(rest, mount_point);
    }

    // Not an overlay — split on `:` and dispatch
    let parts: Vec<&[u8]> = bytes.split(|&b| b == b':').collect();
    match parts.len() {
        1 => {
            // Identity, default mode (None)
            let path = decoded_path(parts[0]);
            Ok(Mount::Identity {
                mount_point: path.clone(),
                mode: None,
                host: path,
            })
        }
        2 => {
            let first = decoded_path(parts[0]);
            match parts[1] {
                b"ro" => Ok(Mount::Identity {
                    mount_point: first.clone(),
                    mode: Some(AccessMode::ReadOnly),
                    host: first,
                }),
                b"rw" => Ok(Mount::Identity {
                    mount_point: first.clone(),
                    mode: Some(AccessMode::ReadWrite),
                    host: first,
                }),
                b"empty" => Ok(Mount::Empty { mount_point: first }),
                b"absent" => Ok(Mount::Absent { mount_point: first }),
                b"scratch" => Ok(Mount::Scratch { mount_point: first }),
                b"proc" => Ok(Mount::Proc { mount_point: first }),
                b"cgroup2" => Ok(Mount::Cgroup2 { mount_point: first }),
                other => {
                    // Bind without explicit mode (None)
                    Ok(Mount::Bind {
                        mount_point: first,
                        host: decoded_path(other),
                        mode: None,
                    })
                }
            }
        }
        3 => {
            let first = decoded_path(parts[0]);
            if parts[1] == b"scratch" {
                return Err(ParseMountError(
                    "scratch mounts are always read-write and do not accept a mode suffix (use './scratch' to bind a relative directory named 'scratch')".into(),
                ));
            }
            if parts[1] == b"proc" {
                return Err(ParseMountError(
                    "proc mounts are virtual and do not accept a mode suffix (use './proc' to bind a relative directory named 'proc')".into(),
                ));
            }
            if parts[1] == b"cgroup2" {
                return Err(ParseMountError(
                    "cgroup2 mounts do not accept a mode suffix (use './cgroup2' to bind a relative directory named 'cgroup2')".into(),
                ));
            }
            let second = decoded_path(parts[1]);
            match parts[2] {
                b"ro" => Ok(Mount::Bind {
                    mount_point: first,
                    host: second,
                    mode: Some(AccessMode::ReadOnly),
                }),
                b"rw" => Ok(Mount::Bind {
                    mount_point: first,
                    host: second,
                    mode: Some(AccessMode::ReadWrite),
                }),
                b"shadow" => Ok(Mount::Shadow {
                    mount_point: first,
                    host: second,
                    mode: None,
                }),
                b"rw,shadow" => Ok(Mount::Shadow {
                    mount_point: first,
                    host: second,
                    mode: Some(AccessMode::ReadWrite),
                }),
                b"ro,shadow" => Ok(Mount::Shadow {
                    mount_point: first,
                    host: second,
                    mode: Some(AccessMode::ReadOnly),
                }),
                other => {
                    let other_str = String::from_utf8_lossy(other);
                    Err(ParseMountError(
                        format!(
                            "invalid mode token '{other_str}' — expected 'ro', 'rw', 'shadow', 'rw,shadow', or 'ro,shadow'"
                        )
                        .into(),
                    ))
                }
            }
        }
        n => {
            let input_str = String::from_utf8_lossy(bytes);
            Err(ParseMountError(
                format!(
                    "too many colon-separated parts ({n}) in mount spec. \
                 If your path contains a literal colon, encode it as %3A. \
                 Input: {input_str}"
                )
                .into(),
            ))
        }
    }
}

impl FromStr for Mount {
    type Err = ParseMountError;

    /// Parses a mount specification string into a `Mount`.
    ///
    /// This implementation guarantees that for all valid inputs,
    /// `s.parse::<Mount>().unwrap().to_string() == s` (round-trip invariant).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err(ParseMountError("empty mount spec".into()));
        }
        classify_and_parse_os(OsStr::new(s))
    }
}

impl TryFrom<&OsStr> for Mount {
    type Error = ParseMountError;

    fn try_from(value: &OsStr) -> Result<Self, Self::Error> {
        if value.as_bytes().is_empty() {
            return Err(ParseMountError("empty mount spec".into()));
        }
        classify_and_parse_os(value)
    }
}

impl Mount {
    /// Format this mount spec as an `OsString`.
    pub fn to_os_string(&self) -> OsString {
        match self {
            Mount::Identity {
                mount_point, mode, ..
            } => {
                let mp = percent_encode_os(mount_point.as_os_str());
                match mode {
                    None => mp,
                    Some(AccessMode::ReadOnly) => {
                        let mut s = mp;
                        s.push(":ro");
                        s
                    }
                    Some(AccessMode::ReadWrite) => {
                        let mut s = mp;
                        s.push(":rw");
                        s
                    }
                }
            }
            Mount::Bind {
                mount_point,
                host,
                mode,
            } => {
                let mut s = percent_encode_os(mount_point.as_os_str());
                s.push(":");
                s.push(percent_encode_os(host.as_os_str()));
                match mode {
                    None => s,
                    Some(AccessMode::ReadOnly) => {
                        s.push(":ro");
                        s
                    }
                    Some(AccessMode::ReadWrite) => {
                        s.push(":rw");
                        s
                    }
                }
            }
            Mount::Shadow {
                mount_point,
                host,
                mode,
            } => {
                let mut s = percent_encode_os(mount_point.as_os_str());
                s.push(":");
                s.push(percent_encode_os(host.as_os_str()));
                match mode {
                    None => {
                        s.push(":shadow");
                        s
                    }
                    Some(AccessMode::ReadOnly) => {
                        s.push(":ro,shadow");
                        s
                    }
                    Some(AccessMode::ReadWrite) => {
                        s.push(":rw,shadow");
                        s
                    }
                }
            }
            Mount::Overlay {
                mount_point,
                layers,
            } => {
                let mut s = percent_encode_os(mount_point.as_os_str());
                s.push(":");
                for (i, layer) in layers.iter().enumerate() {
                    if i > 0 {
                        s.push(",");
                    }
                    match layer {
                        OverlayLayer::Lower { path } => {
                            s.push(percent_encode_os(path.as_os_str()));
                            s.push(":lo");
                        }
                        OverlayLayer::Upper { path } => {
                            s.push(percent_encode_os(path.as_os_str()));
                            s.push(":up");
                        }
                        OverlayLayer::Absent { path } => {
                            s.push(percent_encode_os(path.as_os_str()));
                            s.push(":absent");
                        }
                        OverlayLayer::Scratch => {
                            s.push(":scratch");
                        }
                    }
                }
                s
            }
            Mount::Empty { mount_point } => {
                let mut s = percent_encode_os(mount_point.as_os_str());
                s.push(":empty");
                s
            }
            Mount::Absent { mount_point } => {
                let mut s = percent_encode_os(mount_point.as_os_str());
                s.push(":absent");
                s
            }
            Mount::Scratch { mount_point } => {
                let mut s = percent_encode_os(mount_point.as_os_str());
                s.push(":scratch");
                s
            }
            Mount::Proc { mount_point } => {
                let mut s = percent_encode_os(mount_point.as_os_str());
                s.push(":proc");
                s
            }
            Mount::Cgroup2 { mount_point } => {
                let mut s = percent_encode_os(mount_point.as_os_str());
                s.push(":cgroup2");
                s
            }
        }
    }
}

impl fmt::Display for Mount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let os = self.to_os_string();
        write!(f, "{}", os.to_string_lossy())
    }
}

/// Per-mount propagation metadata exposed in `/proc/<pid>/mountinfo`.
///
/// Mirrors Linux `MS_PRIVATE` / `MS_SHARED` / `MS_SLAVE` / `MS_UNBINDABLE`
/// without cross-namespace peer-group propagation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Hash)]
pub enum MountPropagation {
    #[default]
    Private,
    Shared,
    Slave,
    Unbindable,
}

/// Encapsulates the ordered mount stack and ancestor cache.
///
/// Mounts are stored in insertion order (oldest first). The most recently
/// pushed mount shadows earlier ones at the same guest path — this is the
/// invariant that powers reverse-first-match lookups (Phase 4).
#[derive(Clone, Debug)]
pub struct MountStack {
    pub(crate) filesystems: Vec<Box<dyn Filesystem>>,
    pub(crate) ancestors: HashSet<PathBuf>,
    pub(crate) propagations: std::collections::HashMap<PathBuf, MountPropagation>,
}

impl MountStack {
    pub fn new() -> Self {
        Self {
            filesystems: Vec::new(),
            ancestors: HashSet::new(),
            propagations: std::collections::HashMap::new(),
        }
    }

    /// Append a `Filesystem` to the end of the stack and update the ancestor
    /// cache.
    ///
    /// Accepts anything that can be converted into a `Box<dyn Filesystem>`,
    /// including `Mount` (via `Into`) and pre-constructed `Box<dyn Filesystem>`
    /// values.
    ///
    /// The caller is responsible for clearing any external resolution caches
    /// (e.g. `VFS::resolution_cache`) after calling this.
    pub fn push_last(&mut self, fs: impl Into<Box<dyn Filesystem>>) {
        let fs = fs.into();
        let mount_point = fs.mount_point().to_path_buf();
        debug!(?mount_point, "MountStack::push_last");
        self.filesystems.push(fs);
        self.rebuild_ancestors();
    }

    /// Remove the most recently pushed filesystem at `guest_mount_point`.
    ///
    /// Returns the removed `Box<dyn Filesystem>`, or `None` if no mount at
    /// that path exists. Rebuilds the ancestor cache from scratch after
    /// removal.
    ///
    /// The caller is responsible for clearing any external resolution caches.
    pub fn remove_last(&mut self, guest_mount_point: &Path) -> Option<Box<dyn Filesystem>> {
        let pos = self
            .filesystems
            .iter()
            .rposition(|fs| fs.mount_point() == guest_mount_point)?;
        let removed = self.filesystems.remove(pos);
        if !self
            .filesystems
            .iter()
            .any(|fs| fs.mount_point() == guest_mount_point)
        {
            self.propagations.remove(guest_mount_point);
        }
        self.rebuild_ancestors();
        Some(removed)
    }

    /// Returns the recorded propagation mode for `mount_point`.
    pub fn propagation_for(&self, mount_point: &Path) -> MountPropagation {
        self.propagations
            .get(mount_point)
            .copied()
            .unwrap_or(MountPropagation::Private)
    }

    /// Updates propagation metadata for `target` (and all active submounts
    /// when `recursive` is `true`).
    pub fn set_propagation(&mut self, target: &Path, prop: MountPropagation, recursive: bool) {
        let mut to_update = vec![target.to_path_buf()];
        if recursive {
            for fs in self.active_filesystems() {
                let mp = fs.mount_point();
                if mp != target && mp.starts_with(target) {
                    to_update.push(mp.to_path_buf());
                }
            }
        }
        for mp in to_update {
            if prop == MountPropagation::Private {
                self.propagations.remove(&mp);
            } else {
                self.propagations.insert(mp, prop);
            }
        }
    }

    /// Returns `true` if any active (unshadowed, present) mount sits strictly
    /// beneath `guest_mount_point`.
    pub fn has_submounts(&self, guest_mount_point: &Path) -> bool {
        self.active_filesystems().any(|fs| {
            fs.is_present()
                && fs.mount_point() != guest_mount_point
                && fs.mount_point().starts_with(guest_mount_point)
        })
    }

    /// Returns `(relative_suffix, cloned_fs)` in stack order for every active,
    /// present mount strictly beneath `prefix`.
    pub fn active_submounts(&self, prefix: &Path) -> Vec<(PathBuf, Box<dyn Filesystem>)> {
        self.active_filesystems()
            .filter(|fs| fs.is_present() && fs.mount_point() != prefix)
            .filter_map(|fs| {
                let rel = fs.mount_point().strip_prefix(prefix).ok()?;
                Some((rel.to_path_buf(), fs.clone_box()))
            })
            .collect()
    }

    /// Removes the topmost active mount at `guest_mount_point` along with any
    /// active mounts strictly beneath it (preserving stack order in the
    /// returned `Vec`). Rebuilds the ancestor cache.
    pub fn remove_subtree(&mut self, guest_mount_point: &Path) -> Option<Vec<Box<dyn Filesystem>>> {
        let root_pos = self
            .filesystems
            .iter()
            .rposition(|fs| fs.mount_point() == guest_mount_point)?;
        if self.is_mount_shadowed(root_pos) {
            return None;
        }
        let mut to_remove: Vec<usize> = self
            .filesystems
            .iter()
            .enumerate()
            .filter(|(idx, fs)| {
                !self.is_mount_shadowed(*idx)
                    && fs.mount_point().starts_with(guest_mount_point)
                    && (*idx == root_pos || fs.mount_point() != guest_mount_point)
            })
            .map(|(idx, _)| idx)
            .collect();
        to_remove.sort_unstable();
        let remove_set: HashSet<usize> = to_remove.iter().copied().collect();
        let mut kept = Vec::with_capacity(self.filesystems.len() - remove_set.len());
        let mut removed = Vec::with_capacity(remove_set.len());
        for (idx, fs) in self.filesystems.drain(..).enumerate() {
            if remove_set.contains(&idx) {
                removed.push(fs);
            } else {
                kept.push(fs);
            }
        }
        self.filesystems = kept;
        self.propagations.retain(|mp, _| {
            self.filesystems
                .iter()
                .any(|fs| fs.mount_point() == mp.as_path())
        });
        self.rebuild_ancestors();
        Some(removed)
    }

    /// Returns `true` when `guest_mount_point` is `/` and there is at most one
    /// mount anchored at `/` (unmounting an overmount on `/` is allowed, while
    /// unmounting the sole `/` fails with `EBUSY`).
    pub fn is_sole_root_mount(&self, guest_mount_point: &Path) -> bool {
        if guest_mount_point != Path::new("/") {
            return false;
        }
        self.filesystems
            .iter()
            .filter(|fs| fs.mount_point() == Path::new("/"))
            .count()
            <= 1
    }

    /// Returns `true` if the mount at `idx` is completely shadowed by a newer
    /// mount (`j > idx`) mounted at the same path or an ancestor prefix.
    pub fn is_mount_shadowed(&self, idx: usize) -> bool {
        let mp = self.filesystems[idx].mount_point();
        self.filesystems[idx + 1..]
            .iter()
            .any(|newer| mp.starts_with(newer.mount_point()))
    }

    /// Iterates only active (unshadowed) filesystems in stack order.
    pub fn active_filesystems(&self) -> impl Iterator<Item = &Box<dyn Filesystem>> {
        self.filesystems
            .iter()
            .enumerate()
            .filter(|(idx, _)| !self.is_mount_shadowed(*idx))
            .map(|(_, fs)| fs)
    }

    /// Rebuild the ancestor cache from all active (unshadowed), statically
    /// present mount points. Dynamic-presence mounts are checked live in
    /// `VFS::is_ancestor_of_mount` so `ancestors` never goes stale.
    fn rebuild_ancestors(&mut self) {
        let mut ancestors = HashSet::new();
        for (idx, fs) in self.filesystems.iter().enumerate() {
            if !self.is_mount_shadowed(idx) && !fs.has_dynamic_presence() && fs.is_present() {
                insert_ancestors(&mut ancestors, fs.mount_point());
            }
        }
        self.ancestors = ancestors;
    }

    pub fn iter(&self) -> impl Iterator<Item = &Box<dyn Filesystem>> {
        self.filesystems.iter()
    }

    pub fn filesystems_mut(&mut self) -> impl Iterator<Item = &mut Box<dyn Filesystem>> {
        self.filesystems.iter_mut()
    }

    /// Returns the filesystem whose mount point captures `guest_path`
    /// (most recently pushed wins — reverse-lookup priority).
    pub fn get(&self, guest_path: &Path) -> Option<&dyn Filesystem> {
        self.filesystems
            .iter()
            .rfind(|fs| guest_path.starts_with(fs.mount_point()))
            .map(|fs| fs.as_ref() as &dyn Filesystem)
    }

    /// Mutable variant of [`Self::get`] — for live mode changes
    /// (`freeze`/`thaw`/`mode`).
    pub fn get_mut(&mut self, guest_path: &Path) -> Option<&mut dyn Filesystem> {
        self.filesystems
            .iter_mut()
            .rfind(|fs| guest_path.starts_with(fs.mount_point()))
            .map(|fs| fs.as_mut() as &mut dyn Filesystem)
    }

    pub fn len(&self) -> usize {
        self.filesystems.len()
    }

    pub fn is_empty(&self) -> bool {
        self.filesystems.is_empty()
    }
}

impl Default for MountStack {
    fn default() -> Self {
        Self::new()
    }
}

/// Insert all parent directories of `mount_point` into `ancestors`.
fn insert_ancestors(ancestors: &mut HashSet<PathBuf>, mount_point: &Path) {
    let mut ancestor = mount_point.to_path_buf();
    while ancestor.pop() && ancestor != Path::new("/") && !ancestor.as_os_str().is_empty() {
        ancestors.insert(ancestor.clone());
    }
}

impl Mount {
    /// Returns true if any layer in this mount is writable.
    pub fn has_writable_layer(&self) -> bool {
        match self {
            Mount::Identity { mode, .. }
            | Mount::Bind { mode, .. }
            | Mount::Shadow { mode, .. } => mode.unwrap_or(AccessMode::ReadWrite).is_writable(),
            Mount::Overlay { layers, .. } => layers
                .iter()
                .any(|l| matches!(l, OverlayLayer::Upper { .. } | OverlayLayer::Scratch)),
            Mount::Empty { .. } | Mount::Absent { .. } | Mount::Proc { .. } => false,
            Mount::Scratch { .. } | Mount::Cgroup2 { .. } => true,
        }
    }

    /// Try to map a host path back to a guest path through this mount's layers.
    pub fn try_unmap_host_path(&self, host_path: &Path) -> Option<PathBuf> {
        match self {
            Mount::Identity { mount_point, .. } => {
                // Identity: guest == host
                host_path
                    .strip_prefix(mount_point)
                    .ok()
                    .map(|_| host_path.to_path_buf())
            }
            Mount::Bind {
                mount_point, host, ..
            }
            | Mount::Shadow {
                mount_point, host, ..
            } => host_path
                .strip_prefix(host.as_path())
                .ok()
                .map(|suffix| super::normalize_path(mount_point.join(suffix))),
            Mount::Overlay {
                mount_point,
                layers,
            } => {
                for layer in layers.iter().rev() {
                    if matches!(layer, OverlayLayer::Absent { .. } | OverlayLayer::Scratch) {
                        continue;
                    }
                    if let Ok(suffix) = host_path.strip_prefix(layer.path()) {
                        return Some(super::normalize_path(mount_point.join(suffix)));
                    }
                }
                None
            }
            Mount::Empty { .. }
            | Mount::Absent { .. }
            | Mount::Scratch { .. }
            | Mount::Proc { .. }
            | Mount::Cgroup2 { .. } => None,
        }
    }
}

impl VFS {
    #[cfg(test)]
    pub fn add_mount(
        &mut self,
        guest_mount_point_path: PathBuf,
        host_mount_target_path: PathBuf,
        mode: AccessMode,
    ) {
        let normalized_guest = super::normalize_path(&guest_mount_point_path);
        let normalized_host = super::normalize_path(&host_mount_target_path);

        // Check for existing mount at this guest path.
        if let Some(pos) = self
            .mount_stack
            .filesystems
            .iter()
            .position(|fs| fs.mount_point() == normalized_guest)
        {
            // Remove the existing filesystem and extract its layers.
            let existing = self.mount_stack.filesystems.remove(pos);
            let mut layers: Vec<OverlayLayer> = match existing.origin() {
                Some(Mount::Identity { host, mode, .. }) => {
                    let ro = mode.unwrap_or(AccessMode::ReadWrite).is_readonly();
                    vec![if ro {
                        OverlayLayer::Lower { path: host.clone() }
                    } else {
                        OverlayLayer::Upper { path: host.clone() }
                    }]
                }
                Some(Mount::Bind { host, mode, .. } | Mount::Shadow { host, mode, .. }) => {
                    let ro = mode.unwrap_or(AccessMode::ReadWrite).is_readonly();
                    vec![if ro {
                        OverlayLayer::Lower { path: host.clone() }
                    } else {
                        OverlayLayer::Upper { path: host.clone() }
                    }]
                }
                Some(Mount::Overlay { layers, .. }) => layers.clone(),
                Some(
                    Mount::Empty { .. }
                    | Mount::Absent { .. }
                    | Mount::Scratch { .. }
                    | Mount::Proc { .. }
                    | Mount::Cgroup2 { .. },
                )
                | None => Vec::new(),
            };

            // Add the new layer.
            layers.push(match mode {
                AccessMode::ReadOnly => OverlayLayer::Lower {
                    path: normalized_host.clone(),
                },
                AccessMode::ReadWrite => OverlayLayer::Upper {
                    path: normalized_host,
                },
            });

            // Build a new overlay mount and push it as a Filesystem.
            let mount = Mount::Overlay {
                mount_point: normalized_guest,
                layers,
            };
            self.mount_stack.push_last(mount);
        } else {
            // No existing mount — create a fresh one.
            let mount = if normalized_guest == normalized_host {
                Mount::Identity {
                    mount_point: normalized_guest,
                    mode: Some(mode),
                    host: normalized_host,
                }
            } else {
                Mount::Bind {
                    mount_point: normalized_guest,
                    host: normalized_host,
                    mode: Some(mode),
                }
            };
            self.mount_stack.push_last(mount);
        }
    }
    /// Push a `Mount` onto the mount stack.
    ///
    /// Performs host-side setup before adding the mount:
    /// 1. Resolves a relative guest mount point to absolute (if needed).
    /// 2. Converts the `Mount` into a `Box<dyn Filesystem>`.
    /// 3. Prepares the filesystem (resolves relative host paths, creates directories,
    ///    canonicalizes, opens TOCTOU anchors).
    /// 4. Pushes onto the mount stack and updates the ancestor cache.
    ///
    /// Takes ownership of `mount`.
    pub fn push_mount(&mut self, mount: Mount, host_cwd: &Path, mkdir: bool) -> io::Result<()> {
        // 1. Resolve a relative guest mount point to an absolute guest path.
        let mount = self.resolve_mount_to_absolute(mount, host_cwd)?;

        // 2. Convert Mount → Filesystem.
        let mut fs: Box<dyn Filesystem> = mount.into();

        // 3. Prepare (resolve host paths, create dirs, canonicalize, open anchors).
        fs.prepare(host_cwd, mkdir)?;

        // 4. Push, update ancestor cache, and invalidate any stale cached resolutions now shadowed
        //    by the newly mounted filesystem.
        let mount_point = fs.mount_point().to_path_buf();
        debug!(?mount_point, "Pushing mount");
        self.mount_stack.push_last(fs);
        self.clear_cache();

        Ok(())
    }

    /// If `mount`'s guest mount point is relative, resolve it to an absolute
    /// guest path using the current VFS state and `host_cwd`, then return a
    /// new `Mount` with the absolute mount point.
    ///
    /// If the mount point is already absolute, returns `mount` unchanged.
    fn resolve_mount_to_absolute(&self, mount: Mount, host_cwd: &Path) -> io::Result<Mount> {
        if mount.mount_point().is_absolute() {
            return Ok(mount);
        }
        let raw_mp = mount.mount_point().to_path_buf();
        let abs_mp = self.resolve_relative_mount_point(&raw_mp, host_cwd)?;
        Ok(mount.with_mount_point(abs_mp))
    }

    /// Resolve a relative mount point against the guest CWD derived from
    /// `host_cwd` through the existing VFS.
    fn resolve_relative_mount_point(&self, raw: &Path, host_cwd: &Path) -> io::Result<PathBuf> {
        if let Some(guest_cwd) = super::masking::try_mask_host_path(self, host_cwd) {
            Ok(super::normalize_path(guest_cwd.join(raw)))
        } else {
            Ok(super::normalize_path(host_cwd.join(raw)))
        }
    }

    /// Check if a guest path is captured by any mount (i.e. it's a virtualized
    /// path).
    pub fn is_virtualized(&self, guest_path: &Path) -> bool {
        self.find_mount(guest_path).is_some()
    }

    /// Check if a guest path is on a read-only mount or layer (cannot be
    /// written to).
    pub fn is_read_only(&self, guest_path: &Path, cwd: &Path) -> io::Result<bool> {
        self.view(super::VfsCaller::current())
            .is_read_only(guest_path, cwd)
    }

    /// Returns the synthesized Linux `statfs.f_type` magic value for the active
    /// mount covering `guest_path` (resolved relative to `cwd`), or `None` to
    /// preserve the host filesystem's `f_type`.
    pub fn statfs_f_type(
        &self,
        guest_path: impl AsRef<Path>,
        cwd: impl AsRef<Path>,
    ) -> Option<i64> {
        let p = guest_path.as_ref();
        let abs = if p.is_absolute() {
            super::normalize_path(p)
        } else {
            super::normalize_path(cwd.as_ref().join(p))
        };
        self.find_mount(&abs).and_then(|fs| fs.statfs_f_type())
    }

    /// Returns the synthesized Linux `statfs.f_type` magic value for a
    /// host-less virtual entry or virtual ancestor directory at `guest_path`.
    /// Virtual ancestors default to `TMPFS_MAGIC` so an `Overlay` root never
    /// mislabels synthesized ancestors as `OVERLAYFS_SUPER_MAGIC`.
    pub fn synthetic_statfs_f_type(
        &self,
        guest_path: impl AsRef<Path>,
        cwd: impl AsRef<Path>,
    ) -> i64 {
        let p = guest_path.as_ref();
        let abs = if p.is_absolute() {
            super::normalize_path(p)
        } else {
            super::normalize_path(cwd.as_ref().join(p))
        };
        if let Some(fs) = self.find_mount(&abs) {
            if matches!(fs.origin(), Some(Mount::Proc { .. }))
                || fs.fstype_override() == Some("proc")
            {
                return super::PROC_SUPER_MAGIC;
            }
            if matches!(fs.origin(), Some(Mount::Cgroup2 { .. }))
                || fs.fstype_override() == Some("cgroup2")
            {
                return super::CGROUP2_SUPER_MAGIC;
            }
        }
        super::TMPFS_MAGIC
    }

    /// Check if a guest path IS an active, currently present mount point
    /// (exact match). Non-present mounts (e.g. `:absent` or an unmaterialized
    /// `:shadow` bind) return `false`.
    pub fn is_path_mount_point(&self, guest_path: &Path) -> bool {
        self.find_mount(guest_path)
            .is_some_and(|m| m.mount_point() == guest_path && m.is_present())
    }

    /// Returns `true` if `guest_path` is an active, present mount point that
    /// rejects structural deletion/rename with `EBUSY`.
    pub fn is_protected_mount_point(&self, guest_path: &Path) -> bool {
        self.find_mount(guest_path).is_some_and(|m| {
            m.mount_point() == guest_path && m.is_present() && !m.allows_root_unlink()
        })
    }

    /// Checks if a path is an ancestor of any present mount point (regardless
    /// of whether the path exists). This is used to block operations like
    /// rmdir/rename on mount ancestors, matching Linux EBUSY semantics.
    ///
    /// Note: Root ("/") is handled specially - it returns true explicitly
    /// rather than being stored in the mount_ancestors set, since we don't
    /// add root to avoid polluting the cache.
    pub fn is_ancestor_of_mount(&self, guest_path: &Path) -> bool {
        // Root "/" is only a virtual ancestor if there is at least one active,
        // present mount strictly below "/". A non-present mount at "/" alone
        // (e.g. `/:absent`) must not treat "/" as an ancestor of itself.
        if guest_path == Path::new("/") {
            return self
                .mount_stack
                .active_filesystems()
                .any(|fs| fs.is_present() && fs.mount_point() != Path::new("/"));
        }

        // A path is only a proper ancestor of a mount if it's strictly shorter
        // than an active (unshadowed), present mount point.
        if self.mount_stack.ancestors.contains(guest_path) {
            return true;
        }

        for fs in self.mount_stack.active_filesystems() {
            if !fs.is_present() {
                continue;
            }
            let mp = fs.mount_point();
            if mp.starts_with(guest_path)
                && mp.components().count() > guest_path.components().count()
            {
                return true;
            }
        }
        false
    }

    #[tracing::instrument(level = tracing::Level::TRACE, skip(self))]
    pub fn find_mount(&self, guest_path: &Path) -> Option<&dyn Filesystem> {
        self.mount_stack.get(guest_path)
    }

    /// Mutable variant of [`Self::find_mount`] — for live mode changes
    /// (`freeze`/`thaw`/`mode`).
    pub fn find_mount_mut(&mut self, guest_path: &Path) -> Option<&mut dyn Filesystem> {
        self.mount_stack.get_mut(guest_path)
    }

    /// Set the access mode of the mount capturing `guest_path` — and only
    /// that. Invalidates the resolution cache: a mode flip changes no host
    /// mtimes, so cached resolutions (including copy-up plans) would stay
    /// valid by fingerprint but stale in semantics — a stale copy-up could
    /// commit *into a frozen layer*. The invalidation is epoch-based
    /// (`ResolutionCache::clear` bumps an atomic epoch), so it is race-free
    /// even against an in-flight resolution: its insert carries the
    /// pre-bump epoch and is dropped or never served. When the VFS becomes
    /// shared, the flip + epoch bump must sit in one critical section (the
    /// per-guest `Mutex`, phase M2 of
    /// plan/done/TOKIO_MULTITHREADED_HYPERVISOR.md).
    pub fn set_mount_mode(&mut self, guest_path: &Path, mode: AccessMode) -> io::Result<()> {
        let Some(fs) = self.find_mount_mut(guest_path) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no mount captures {}", guest_path.display()),
            ));
        };
        // Setting the same mode is a no-op — in particular it must NOT
        // invalidate the resolution cache (nothing changed).
        if fs.mode() == mode {
            return Ok(());
        }
        fs.set_mode(mode)?;
        self.clear_cache();
        Ok(())
    }

    /// Freeze the mount capturing `guest_path`: seal it against mutations
    /// (ReadOnly). Cache-safe wrapper over `Filesystem::freeze`.
    pub fn freeze_mount(&mut self, guest_path: &Path) -> io::Result<()> {
        self.set_mount_mode(guest_path, AccessMode::ReadOnly)
    }

    /// Thaw the mount capturing `guest_path`: re-open it for mutations
    /// (ReadWrite). Cache-safe wrapper over `Filesystem::thaw`.
    pub fn thaw_mount(&mut self, guest_path: &Path) -> io::Result<()> {
        self.set_mount_mode(guest_path, AccessMode::ReadWrite)
    }

    /// Checks if there's an active (unshadowed) writable mount point at or
    /// below the given guest path.
    pub fn has_writable_mount_below(&self, guest_path: &Path) -> bool {
        for fs in self.mount_stack.active_filesystems() {
            if fs.has_writable_layer() {
                let mp = fs.mount_point();
                if mp.starts_with(guest_path) || guest_path == Path::new("/") {
                    return true;
                }
            }
        }
        false
    }

    /// Returns the recorded propagation mode for `mount_point`.
    pub fn mount_propagation(&self, mount_point: &Path) -> MountPropagation {
        self.mount_stack.propagation_for(mount_point)
    }

    /// Updates propagation metadata for `target` (and all active submounts
    /// when `recursive` is `true`).
    pub fn set_mount_propagation(
        &mut self,
        target: &Path,
        prop: MountPropagation,
        recursive: bool,
    ) {
        self.mount_stack.set_propagation(target, prop, recursive);
    }

    /// Pushes an already-prepared `Box<dyn Filesystem>` onto the mount stack
    /// and clears the resolution cache.
    pub fn push_prepared_mount(&mut self, fs: Box<dyn Filesystem>) {
        self.mount_stack.push_last(fs);
        self.clear_cache();
    }

    /// Returns the topmost active, present filesystem iff its mount point
    /// equals `guest_path` exactly.
    pub fn exact_mount(&self, guest_path: &Path) -> Option<&dyn Filesystem> {
        self.find_mount(guest_path)
            .filter(|m| m.mount_point() == guest_path && m.is_present())
    }

    /// Constructs and prepares a dynamic `tmpfs` or `ramfs` mount backed by a
    /// fresh ephemeral directory.
    pub(in crate::tracer) fn make_tmpfs_mount(
        mount_point: PathBuf,
        fstype_override: Option<&'static str>,
        mode_bits: Option<u32>,
        read_only: bool,
        host_cwd: &Path,
    ) -> io::Result<Box<dyn Filesystem>> {
        let mut fs = super::filesystem::ScratchFilesystem::new(mount_point);
        if let Some(ft) = fstype_override {
            fs = fs.with_fstype_override(ft);
        }
        fs.prepare(host_cwd, false)?;
        if let Some(bits) = mode_bits {
            fs.set_root_mode(bits)?;
        }
        if read_only {
            fs.set_mode(AccessMode::ReadOnly)?;
        }
        Ok(Box::new(fs))
    }

    /// Constructs a dynamic `ProcFilesystem`, attaching `pid_map` in `--init`
    /// mode.
    pub(in crate::tracer) fn make_proc_mount(
        mount_point: PathBuf,
        pid_map: Option<crate::tracer::shared::Shared<crate::tracer::pid_map::PidMap>>,
    ) -> Box<dyn Filesystem> {
        let mut fs = super::filesystem::ProcFilesystem::new(mount_point);
        if let Some(pm) = pid_map {
            fs.set_pid_map(pm);
        }
        Box::new(fs)
    }

    /// Constructs and prepares a dynamic pure virtual `Cgroup2Filesystem`.
    pub(in crate::tracer) fn make_cgroup2_mount(
        mount_point: PathBuf,
        read_only: bool,
        host_cwd: &Path,
    ) -> io::Result<Box<dyn Filesystem>> {
        let mut fs = super::filesystem::Cgroup2Filesystem::new(mount_point);
        fs.prepare(host_cwd, false)?;
        if read_only {
            fs.set_mode(AccessMode::ReadOnly)?;
        }
        Ok(Box::new(fs))
    }

    /// Constructs and prepares an ephemeral single-file `BindFilesystem` backed
    /// by a temporary file containing `content` (used when `MS_BIND` targets a
    /// purely virtual file such as `/proc/sys/kernel/{hostname,domainname}`).
    pub(in crate::tracer) fn make_ephemeral_file_bind_mount(
        mount_point: PathBuf,
        content: &[u8],
        mode: AccessMode,
        host_cwd: &Path,
    ) -> io::Result<Box<dyn Filesystem>> {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = tempfile::Builder::new().prefix("mirage-vbind-").tempdir()?;
        let file_path = temp_dir.path().join("file");
        std::fs::write(&file_path, content)?;
        std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o644))?;
        let mut fs = super::filesystem::BindFilesystem::new(mount_point, file_path, Some(mode))
            .with_owned_temp_dir(std::sync::Arc::new(temp_dir));
        fs.prepare(host_cwd, false)?;
        Ok(Box::new(fs))
    }

    /// Constructs and prepares a single-file `BindFilesystem` pointing at an
    /// existing host file (e.g. canonicalized host `/etc/resolv.conf`).
    pub(in crate::tracer) fn make_file_bind_mount(
        mount_point: PathBuf,
        host_path: PathBuf,
        mode: AccessMode,
        host_cwd: &Path,
    ) -> io::Result<Box<dyn Filesystem>> {
        let mut fs = super::filesystem::BindFilesystem::new(mount_point, host_path, Some(mode));
        fs.prepare(host_cwd, false)?;
        Ok(Box::new(fs))
    }

    /// Returns the host root directory backing a prepared `Filesystem` (when
    /// host-backed), without exposing concrete backend types outside `vfs/`.
    pub(in crate::tracer) fn fs_root_host_path(&self, fs: &dyn Filesystem) -> Option<PathBuf> {
        let mut ctx = super::resolve::ResolveContext::default();
        fs.resolve(
            self,
            Path::new("/"),
            Path::new(""),
            super::Intent::Read,
            &mut ctx,
        )
        .ok()
        .and_then(|r| r.host_path().map(Path::to_path_buf))
    }

    /// Returns the canonical 1-based `mount_id` assigned to `guest_path`'s
    /// active covering mount, matching `/proc/self/mountinfo` (`mount_id` and
    /// `0:{mount_id}`). Returns `None` when `guest_path` is not covered by any
    /// active visible mount (leaving host `st_dev` / `stx_mnt_id` untouched).
    pub fn mount_id_for(&self, guest_path: &Path, cwd: &Path) -> Option<u32> {
        let abs = if guest_path.is_absolute() {
            super::normalize_path(guest_path)
        } else {
            super::normalize_path(cwd.join(guest_path))
        };
        let covering = self.find_mount(&abs)?;
        if !covering.is_present() {
            return None;
        }
        let target_ptr = covering as *const dyn Filesystem as *const ();
        let visible: Vec<&dyn Filesystem> = self
            .mount_stack
            .active_filesystems()
            .filter(|fs| {
                fs.is_present()
                    && fs.origin().is_some()
                    && !matches!(fs.origin(), Some(Mount::Absent { .. }))
            })
            .map(|fs| fs.as_ref())
            .collect();
        let has_root = visible.iter().any(|fs| fs.mount_point() == Path::new("/"));
        let offset: u32 = if has_root { 1 } else { 2 };
        visible.iter().enumerate().find_map(|(idx, fs)| {
            let ptr = *fs as *const dyn Filesystem as *const ();
            (ptr == target_ptr).then_some(idx as u32 + offset)
        })
    }

    /// Returns `true` if any active present `Mount::Cgroup2` mount exists.
    pub fn has_cgroup2_mount(&self) -> bool {
        self.mount_stack
            .active_filesystems()
            .any(|fs| fs.is_present() && matches!(fs.origin(), Some(Mount::Cgroup2 { .. })))
    }

    /// If `guest_path` lies inside an active `Cgroup2Filesystem`, returns
    /// `(mount_point, host_root, relative_subpath)`.
    pub fn cgroup2_info_for(&self, guest_path: &Path) -> Option<(PathBuf, PathBuf, PathBuf)> {
        let fs = self.find_mount(guest_path)?;
        let cg = fs
            .as_any()
            .downcast_ref::<super::filesystem::Cgroup2Filesystem>()?;
        let rel = guest_path.strip_prefix(cg.mount_point()).ok()?;
        Some((
            cg.mount_point().to_path_buf(),
            cg.host_target().to_path_buf(),
            rel.to_path_buf(),
        ))
    }

    /// Constructs and prepares a dynamic `sysfs` or `devtmpfs` mount backed by
    /// host `/sys` or `/dev`.
    pub(in crate::tracer) fn make_special_host_mount(
        mount_point: PathBuf,
        canonical_target: &'static str,
        fstype: &'static str,
        mode: AccessMode,
        host_cwd: &Path,
    ) -> io::Result<Box<dyn Filesystem>> {
        let mut fs: Box<dyn Filesystem> = if mount_point == Path::new(canonical_target) {
            Box::new(super::filesystem::IdentityFilesystem::new(
                PathBuf::from(canonical_target),
                Some(mode),
            ))
        } else {
            Box::new(
                super::filesystem::BindFilesystem::new(
                    mount_point,
                    PathBuf::from(canonical_target),
                    Some(mode),
                )
                .with_fstype_override(fstype),
            )
        };
        fs.prepare(host_cwd, false)?;
        Ok(fs)
    }

    /// Constructs and prepares a dynamic bind mount targeting an existing host
    /// path (file or directory) with the given `AccessMode`.
    pub(in crate::tracer) fn make_host_bind_mount(
        mount_point: PathBuf,
        host_path: PathBuf,
        mode: AccessMode,
        host_cwd: &Path,
    ) -> io::Result<Box<dyn Filesystem>> {
        let mut fs = super::filesystem::BindFilesystem::new(mount_point, host_path, Some(mode));
        fs.prepare(host_cwd, false)?;
        Ok(Box::new(fs))
    }

    /// Attempts to bind-mount a directory sub-path inside an active
    /// `OverlayFilesystem` capturing `source_guest`, returning `Ok(None)` if
    /// `source_guest` is not inside an overlay or is not a directory.
    pub(in crate::tracer) fn make_overlay_bind_subpath(
        &self,
        source_guest: &Path,
        target_guest: PathBuf,
        host_cwd: &Path,
    ) -> io::Result<Option<Box<dyn Filesystem>>> {
        let Some(fs) = self.find_mount(source_guest) else {
            return Ok(None);
        };
        let Some(overlay) = fs
            .as_any()
            .downcast_ref::<super::filesystem::OverlayFilesystem>()
        else {
            return Ok(None);
        };
        let Ok(sub_path) = source_guest.strip_prefix(fs.mount_point()) else {
            return Ok(None);
        };
        overlay.bind_subpath(sub_path, target_guest, host_cwd)
    }

    /// Constructs and prepares a dynamic `OverlayFilesystem`.
    pub(in crate::tracer) fn make_overlay_mount(
        mount_point: PathBuf,
        layers: Vec<OverlayLayer>,
        read_only: bool,
        host_cwd: &Path,
    ) -> io::Result<Box<dyn Filesystem>> {
        let mut fs = super::filesystem::OverlayFilesystem::new(mount_point, layers);
        fs.prepare(host_cwd, false)?;
        if read_only {
            fs.set_mode(AccessMode::ReadOnly)?;
        }
        Ok(Box::new(fs))
    }
}
