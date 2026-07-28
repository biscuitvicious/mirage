use std::{
    collections::HashSet,
    ffi::{OsStr, OsString},
    fmt, fs, io,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    str::FromStr,
};

use tracing::debug;

use super::{MountMode, VFS};

/// Specifies the access permissions for a VFS mount or overlay layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AccessMode {
    /// Read-only access; mutations will fail with EROFS or trigger copy-up if
    /// stacked.
    ReadOnly,
    /// Read-write access; mutations are permitted and applied directly to the
    /// layer.
    ReadWrite,
    /// Read-write access representing the default configuration. Used for
    /// round-trip serialization: mounts created without an explicit mode
    /// suffix (e.g. `/dev` in displays as `/dev` out, not `/dev:rw`).
    DefaultReadWrite,
}

impl AccessMode {
    /// Returns true if this mode permits file writes/mutations.
    pub fn is_writable(&self) -> bool {
        matches!(self, Self::ReadWrite | Self::DefaultReadWrite)
    }

    /// Returns true if this mode is read-only.
    pub fn is_readonly(&self) -> bool {
        matches!(self, Self::ReadOnly)
    }
}

/// Specifies the operational type of an overlay layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OverlayLayerKind {
    /// Read-only base layer that cannot receive mutations.
    Lower,
    /// Read-write layer that captures all mutations and copy-ups.
    Upper,
}

/// An individual layer configuration inside an Overlay mount.
///
/// Both `path` and `work` specify host-space paths.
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
        /// Host path of the overlay work directory (metadata staging area).
        work: Option<PathBuf>,
    },
}

impl OverlayLayer {
    pub fn path(&self) -> &Path {
        match self {
            OverlayLayer::Lower { path } | OverlayLayer::Upper { path, .. } => path,
        }
    }

    pub fn path_mut(&mut self) -> &mut PathBuf {
        match self {
            OverlayLayer::Lower { path } | OverlayLayer::Upper { path, .. } => path,
        }
    }

    pub fn kind(&self) -> OverlayLayerKind {
        match self {
            OverlayLayer::Lower { .. } => OverlayLayerKind::Lower,
            OverlayLayer::Upper { .. } => OverlayLayerKind::Upper,
        }
    }

    pub fn work(&self) -> Option<&Path> {
        match self {
            OverlayLayer::Lower { .. } => None,
            OverlayLayer::Upper { work, .. } => work.as_deref(),
        }
    }
}

/// A filesystem mount defined in the guest workspace.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Mount {
    /// Transparently exposes a host directory at the identical guest path.
    Identity {
        /// Guest and host path.
        mount_point: PathBuf,
        /// Access permissions for this identity mount.
        mode: AccessMode,
    },
    /// Maps a guest path to a different directory or file on the host.
    Bind {
        /// Guest mount point.
        mount_point: PathBuf,
        /// Host target path to bind.
        path: PathBuf,
        /// Access permissions for this bind mount.
        mode: AccessMode,
    },
    /// Stacks multiple read-only base layers and read-write mutation layers at
    /// a single guest path.
    Overlay {
        /// Guest mount point.
        mount_point: PathBuf,
        /// The stack of overlay layers, ordered from bottom/oldest to
        /// top/newest.
        layers: Vec<OverlayLayer>,
    },
}

impl Mount {
    /// Returns the guest mount point path for this mount configuration.
    pub fn mount_point(&self) -> &Path {
        match self {
            Self::Identity { mount_point, .. }
            | Self::Bind { mount_point, .. }
            | Self::Overlay { mount_point, .. } => mount_point,
        }
    }

    /// Replace the mount point. Panics if called on an `Overlay` with empty
    /// layers (no `mount_point` field).
    pub fn set_mount_point(&mut self, new: PathBuf) {
        match self {
            Self::Identity { mount_point, .. }
            | Self::Bind { mount_point, .. }
            | Self::Overlay { mount_point, .. } => *mount_point = new,
        }
    }

    /// Resolve all relative host-side paths against `host_cwd`.
    /// Identity: resolves `mount_point` (which is both guest and host).
    /// Bind: resolves `path`.
    /// Overlay: resolves every layer's `path` and each Upper's `work`.
    pub fn resolve_host_paths(&mut self, host_cwd: &Path) {
        fn abs(path: &mut PathBuf, cwd: &Path) {
            if !path.is_absolute() {
                *path = cwd.join(&path);
            }
        }
        match self {
            Mount::Identity { mount_point, .. } => abs(mount_point, host_cwd),
            Mount::Bind { path, .. } => abs(path, host_cwd),
            Mount::Overlay { layers, .. } => {
                for layer in layers {
                    abs(layer.path_mut(), host_cwd);
                    if let OverlayLayer::Upper {
                        work: Some(work), ..
                    } = layer
                    {
                        abs(work, host_cwd);
                    }
                }
            }
        }
    }

    /// Canonicalize all host-side paths, returning an error if any do not
    /// exist. Does not create directories — call `ensure_host_dirs` first if
    /// needed.
    pub fn canonicalize_host(&mut self) -> io::Result<()> {
        fn canonicalize_one(path: &mut PathBuf) -> io::Result<()> {
            let canonical = fs::canonicalize(&*path)?;
            *path = canonical;
            Ok(())
        }
        match self {
            Mount::Identity { mount_point, .. } => canonicalize_one(mount_point)?,
            Mount::Bind { path, .. } => canonicalize_one(path)?,
            Mount::Overlay { layers, .. } => {
                for layer in layers {
                    canonicalize_one(layer.path_mut())?;
                    if let OverlayLayer::Upper {
                        work: Some(work), ..
                    } = layer
                    {
                        canonicalize_one(work)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Create all host-side directories (parent + leaf) for every path in this
    /// mount. Useful with the `-p`/`--mkdir` CLI flag.
    pub fn ensure_host_dirs(&self) -> io::Result<()> {
        fn mkdir(path: &Path) -> io::Result<()> {
            if !path.exists() {
                fs::create_dir_all(path)?;
            }
            Ok(())
        }
        match self {
            Mount::Identity { mount_point, .. } => mkdir(mount_point)?,
            Mount::Bind { path, .. } => mkdir(path)?,
            Mount::Overlay { layers, .. } => {
                for layer in layers {
                    mkdir(layer.path())?;
                    if let OverlayLayer::Upper {
                        work: Some(work), ..
                    } = layer
                    {
                        mkdir(work)?;
                    }
                }
            }
        }
        Ok(())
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

/// Represents one reassembled layer segment during overlay parsing.
struct OverlaySegment {
    path: OsString,
    kind: OverlayLayerKind,
    work: Option<OsString>,
}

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

fn rfind_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let end = haystack.len() - needle.len();
    for i in (0..=end).rev() {
        if haystack[i..i + needle.len()] == *needle {
            return Some(i);
        }
    }
    None
}

fn has_overlay_tokens(input: &[u8]) -> bool {
    input
        .windows(3)
        .any(|w| w == b":lo" || w == b":up" || w == b":wk")
}

fn parse_overlay_bytes(input: &[u8], mount_point: PathBuf) -> Result<Mount, ParseMountError> {
    let pieces: Vec<&[u8]> = input.split(|&b| b == b',').collect();
    let mut segments: Vec<OverlaySegment> = Vec::new();
    let mut accum: Vec<&[u8]> = Vec::new();

    for piece in &pieces {
        if piece.ends_with(b":lo") {
            accum.push(piece);
            let full = join_bytes(&accum, b',');
            let path = &full[..full.len() - 3];
            segments.push(OverlaySegment {
                path: OsStr::from_bytes(&percent_decode_bytes(path)).to_os_string(),
                kind: OverlayLayerKind::Lower,
                work: None,
            });
            accum.clear();
        } else if piece.ends_with(b":wk") {
            accum.push(piece);
            let full = join_bytes(&accum, b',');
            let before_wk = &full[..full.len() - 3];
            if let Some(up_pos) = rfind_subsequence(before_wk, b":up:") {
                let path_part = &before_wk[..up_pos];
                let work_part = &before_wk[up_pos + 4..];
                segments.push(OverlaySegment {
                    path: OsStr::from_bytes(&percent_decode_bytes(path_part)).to_os_string(),
                    kind: OverlayLayerKind::Upper,
                    work: Some(OsStr::from_bytes(&percent_decode_bytes(work_part)).to_os_string()),
                });
            } else {
                let full_str = String::from_utf8_lossy(&full);
                return Err(ParseMountError(
                    format!(":wk without preceding :up in overlay segment: {}", full_str).into(),
                ));
            }
            accum.clear();
        } else if piece.ends_with(b":up") {
            accum.push(piece);
            let full = join_bytes(&accum, b',');
            let rest = &full[..full.len() - 3];
            segments.push(OverlaySegment {
                path: OsStr::from_bytes(&percent_decode_bytes(rest)).to_os_string(),
                kind: OverlayLayerKind::Upper,
                work: None,
            });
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
                "incomplete overlay layer (missing :lo, :up, or :wk terminal): {}",
                tail_str
            )
            .into(),
        ));
    }

    let layers: Vec<OverlayLayer> = segments
        .into_iter()
        .map(|seg| match seg.kind {
            OverlayLayerKind::Lower => OverlayLayer::Lower {
                path: seg.path.into(),
            },
            OverlayLayerKind::Upper => OverlayLayer::Upper {
                path: seg.path.into(),
                work: seg.work.map(PathBuf::from),
            },
        })
        .collect();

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
            // Identity, DefaultReadWrite
            let path = decoded_path(parts[0]);
            Ok(Mount::Identity {
                mount_point: path.clone(),
                mode: AccessMode::DefaultReadWrite,
            })
        }
        2 => {
            let first = decoded_path(parts[0]);
            match parts[1] {
                b"ro" => Ok(Mount::Identity {
                    mount_point: first,
                    mode: AccessMode::ReadOnly,
                }),
                b"rw" => Ok(Mount::Identity {
                    mount_point: first,
                    mode: AccessMode::ReadWrite,
                }),
                other => {
                    // Bind without explicit mode (DefaultReadWrite)
                    Ok(Mount::Bind {
                        mount_point: first,
                        path: decoded_path(other),
                        mode: AccessMode::DefaultReadWrite,
                    })
                }
            }
        }
        3 => {
            let first = decoded_path(parts[0]);
            let second = decoded_path(parts[1]);
            match parts[2] {
                b"ro" => Ok(Mount::Bind {
                    mount_point: first,
                    path: second,
                    mode: AccessMode::ReadOnly,
                }),
                b"rw" => Ok(Mount::Bind {
                    mount_point: first,
                    path: second,
                    mode: AccessMode::ReadWrite,
                }),
                other => {
                    let other_str = String::from_utf8_lossy(other);
                    Err(ParseMountError(
                        format!("invalid mode token '{other_str}' — expected 'ro' or 'rw'").into(),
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
            Mount::Identity { mount_point, mode } => {
                let mp = percent_encode_os(mount_point.as_os_str());
                match mode {
                    AccessMode::DefaultReadWrite => mp,
                    AccessMode::ReadOnly => {
                        let mut s = mp;
                        s.push(":ro");
                        s
                    }
                    AccessMode::ReadWrite => {
                        let mut s = mp;
                        s.push(":rw");
                        s
                    }
                }
            }
            Mount::Bind {
                mount_point,
                path,
                mode,
            } => {
                let mut s = percent_encode_os(mount_point.as_os_str());
                s.push(":");
                s.push(percent_encode_os(path.as_os_str()));
                match mode {
                    AccessMode::DefaultReadWrite => s,
                    AccessMode::ReadOnly => {
                        s.push(":ro");
                        s
                    }
                    AccessMode::ReadWrite => {
                        s.push(":rw");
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
                        OverlayLayer::Upper { path, work } => {
                            s.push(percent_encode_os(path.as_os_str()));
                            s.push(":up");
                            if let Some(wk) = work {
                                s.push(":");
                                s.push(percent_encode_os(wk.as_os_str()));
                                s.push(":wk");
                            }
                        }
                    }
                }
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

/// An internal wrapper for a guest mount.
#[derive(Clone, Debug)]
pub struct MountEntry {
    /// The guest mount configuration.
    pub mount: Mount,
}

/// A zero-copy resolved view of a single filesystem layer, borrowing path
/// references for high-performance lookup and translation operations.
#[derive(Clone, Debug)]
pub struct ResolvedLayer<'a> {
    /// Guest mount point path prefix.
    pub guest: &'a Path,
    /// Host target path prefix where the physical files are located.
    pub host: &'a Path,
    /// Access permissions of this resolved layer.
    pub mode: AccessMode,
    /// Host work directory path, if this is a writable upper layer of an
    /// overlay.
    pub work: Option<&'a Path>,
}

/// Encapsulates the ordered mount stack and ancestor cache.
///
/// Mounts are stored in insertion order (oldest first). The most recently
/// pushed mount shadows earlier ones at the same guest path — this is the
/// invariant that powers reverse-first-match lookups (Phase 4).
#[derive(Clone, Debug)]
pub struct MountStack {
    pub(crate) mounts: Vec<MountEntry>,
    pub(crate) ancestors: HashSet<PathBuf>,
}

impl MountStack {
    pub fn new() -> Self {
        Self {
            mounts: Vec::new(),
            ancestors: HashSet::new(),
        }
    }

    /// Append a `Mount` to the end of the stack and update the ancestor cache.
    ///
    /// The caller is responsible for clearing any external resolution caches
    /// (e.g. `VFS::resolution_cache`) after calling this.
    pub fn push_last(&mut self, mount: Mount) {
        let mount_point = mount.mount_point().to_path_buf();
        debug!(?mount_point, ?mount, "MountStack::push_last");
        self.mounts.push(MountEntry { mount });
        insert_ancestors(&mut self.ancestors, &mount_point);
    }

    /// Remove the most recently pushed mount at `guest_mount_point`.
    ///
    /// Returns the removed `Mount`, or `None` if no mount at that path exists.
    /// Rebuilds the ancestor cache from scratch after removal.
    ///
    /// The caller is responsible for clearing any external resolution caches.
    pub fn remove_last(&mut self, guest_mount_point: &Path) -> Option<Mount> {
        let pos = self
            .mounts
            .iter()
            .rposition(|m| m.mount.mount_point() == guest_mount_point)?;
        let entry = self.mounts.remove(pos);
        self.rebuild_ancestors();
        Some(entry.mount)
    }

    /// Rebuild the ancestor cache from all current mount points.
    fn rebuild_ancestors(&mut self) {
        self.ancestors.clear();
        for entry in &self.mounts {
            insert_ancestors(&mut self.ancestors, entry.mount.mount_point());
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &MountEntry> {
        self.mounts.iter()
    }

    pub fn len(&self) -> usize {
        self.mounts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.mounts.is_empty()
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

impl MountEntry {
    /// Returns true if any layer in this mount is writable.
    /// Avoids allocating a `Vec` — use this in hot paths instead of
    /// `resolve_layers().iter().any(...)`.
    pub fn has_writable_layer(&self) -> bool {
        match &self.mount {
            Mount::Identity { mode, .. } | Mount::Bind { mode, .. } => mode.is_writable(),
            Mount::Overlay { layers, .. } => layers
                .iter()
                .any(|l| matches!(l, OverlayLayer::Upper { .. })),
        }
    }

    pub fn resolve_layers(&self) -> Vec<ResolvedLayer<'_>> {
        match &self.mount {
            Mount::Identity { mount_point, mode } => vec![ResolvedLayer {
                guest: mount_point.as_path(),
                host: mount_point.as_path(),
                mode: *mode,
                work: None,
            }],
            Mount::Bind {
                mount_point,
                path,
                mode,
            } => vec![ResolvedLayer {
                guest: mount_point.as_path(),
                host: path.as_path(),
                mode: *mode,
                work: None,
            }],
            Mount::Overlay {
                mount_point,
                layers,
            } => layers
                .iter()
                .map(|layer| ResolvedLayer {
                    guest: mount_point.as_path(),
                    host: layer.path(),
                    mode: match layer.kind() {
                        OverlayLayerKind::Upper => AccessMode::ReadWrite,
                        OverlayLayerKind::Lower => AccessMode::ReadOnly,
                    },
                    work: layer.work(),
                })
                .collect(),
        }
    }
}

impl VFS {
    pub fn add_mount(
        &mut self,
        guest_mount_point_path: PathBuf,
        host_mount_target_path: PathBuf,
        mode: MountMode,
    ) {
        let normalized_guest = super::normalize_path(&guest_mount_point_path);
        let normalized_host = super::normalize_path(&host_mount_target_path);
        debug!(
            ?guest_mount_point_path,
            ?normalized_guest,
            ?host_mount_target_path,
            ?normalized_host,
            mode = ?mode,
            "Adding mount"
        );

        if let Some(pos) = self
            .mount_stack
            .mounts
            .iter()
            .position(|m| m.mount.mount_point() == normalized_guest)
        {
            let existing = &mut self.mount_stack.mounts[pos];
            match (&mut existing.mount, mode) {
                (Mount::Overlay { layers, .. }, MountMode::ReadOnly) => {
                    layers.push(OverlayLayer::Lower {
                        path: normalized_host,
                    });
                }
                (Mount::Overlay { layers, .. }, MountMode::ReadWrite) => {
                    layers.push(OverlayLayer::Upper {
                        path: normalized_host,
                        work: None,
                    });
                }
                (Mount::Overlay { layers, .. }, MountMode::WorkDir) => {
                    if let Some(OverlayLayer::Upper { work, .. }) = layers
                        .iter_mut()
                        .rfind(|l| matches!(l, OverlayLayer::Upper { .. }))
                    {
                        *work = Some(normalized_host);
                    } else {
                        panic!(
                            "internal invariant violated: WorkDir mount ({:?} -> {:?}) has no \
                             preceding upper layer. This should have been caught by CLI \
                             validation in build_vfs_and_workdir.",
                            normalized_guest, normalized_host,
                        );
                    }
                }
                (other, legacy_mode) => {
                    let mut layers = match other {
                        Mount::Identity { mount_point, mode } => vec![match mode {
                            AccessMode::ReadOnly => OverlayLayer::Lower {
                                path: mount_point.clone(),
                            },
                            _ => OverlayLayer::Upper {
                                path: mount_point.clone(),
                                work: None,
                            },
                        }],
                        Mount::Bind {
                            mount_point: _,
                            path,
                            mode,
                        } => vec![match mode {
                            AccessMode::ReadOnly => OverlayLayer::Lower { path: path.clone() },
                            _ => OverlayLayer::Upper {
                                path: path.clone(),
                                work: None,
                            },
                        }],
                        Mount::Overlay { .. } => unreachable!(),
                    };
                    match legacy_mode {
                        MountMode::ReadOnly => {
                            layers.push(OverlayLayer::Lower {
                                path: normalized_host,
                            });
                        }
                        MountMode::ReadWrite => {
                            layers.push(OverlayLayer::Upper {
                                path: normalized_host,
                                work: None,
                            });
                        }
                        MountMode::WorkDir => {
                            if let Some(OverlayLayer::Upper { work, .. }) = layers
                                .iter_mut()
                                .rfind(|l| matches!(l, OverlayLayer::Upper { .. }))
                            {
                                *work = Some(normalized_host);
                            } else {
                                panic!(
                                    "internal invariant violated: WorkDir mount ({:?} -> {:?}) \
                                     has no preceding upper layer. This should have been caught \
                                     by CLI validation in build_vfs_and_workdir.",
                                    normalized_guest, normalized_host,
                                );
                            }
                        }
                    }
                    existing.mount = Mount::Overlay {
                        mount_point: normalized_guest.clone(),
                        layers,
                    };
                }
            }
        } else {
            let mount = match mode {
                MountMode::ReadOnly => {
                    if normalized_guest == normalized_host {
                        Mount::Identity {
                            mount_point: normalized_guest.clone(),
                            mode: AccessMode::ReadOnly,
                        }
                    } else {
                        Mount::Bind {
                            mount_point: normalized_guest.clone(),
                            path: normalized_host,
                            mode: AccessMode::ReadOnly,
                        }
                    }
                }
                MountMode::ReadWrite | MountMode::WorkDir => {
                    if normalized_guest == normalized_host {
                        Mount::Identity {
                            mount_point: normalized_guest.clone(),
                            mode: AccessMode::ReadWrite,
                        }
                    } else {
                        Mount::Bind {
                            mount_point: normalized_guest.clone(),
                            path: normalized_host,
                            mode: AccessMode::ReadWrite,
                        }
                    }
                }
            };
            self.mount_stack.push_last(mount);
        }

        // Add all ancestors of the guest path to the ancestor cache
        let mut ancestor = normalized_guest;
        while ancestor.pop() {
            if ancestor == Path::new("/") || ancestor.as_os_str().is_empty() {
                break;
            }

            self.mount_stack.ancestors.insert(ancestor.clone());
        }
    }

    /// Push a `Mount` onto the mount stack.
    ///
    /// Performs all host-side setup before adding the mount:
    /// 1. Resolves relative host paths against `host_cwd`.
    /// 2. Creates host directories if `mkdir` is set.
    /// 3. Canonicalizes host paths (errors if they don't exist).
    /// 4. Resolves relative mount point against current VFS state.
    /// 5. Pushes and updates the ancestor cache.
    ///
    /// Takes ownership of `mount` — the caller should not retain a reference
    /// after calling this.
    pub fn push_mount(&mut self, mut mount: Mount, host_cwd: &Path, mkdir: bool) -> io::Result<()> {
        // 1. Make relative host paths absolute.
        mount.resolve_host_paths(host_cwd);

        // 2. Create host directories if requested.
        if mkdir {
            mount.ensure_host_dirs()?;
        }

        // 3. Canonicalize host paths (fails if non-existent and not created).
        mount.canonicalize_host()?;

        // 4. Resolve relative mount point against current VFS state.
        if !mount.mount_point().is_absolute() {
            let raw_mp = mount.mount_point().to_path_buf();
            let abs_mp = self.resolve_relative_mount_point(&raw_mp, host_cwd)?;
            mount.set_mount_point(abs_mp);
        }

        // 5. Push and update ancestor cache.
        let mount_point = mount.mount_point().to_path_buf();
        debug!(?mount_point, ?mount, "Pushing mount");
        self.mount_stack.push_last(mount);

        let mut ancestor = mount_point;
        let ancestors: Vec<_> = std::iter::from_fn(|| {
            if ancestor.pop() && ancestor != Path::new("/") && !ancestor.as_os_str().is_empty() {
                Some(ancestor.clone())
            } else {
                None
            }
        })
        .collect();
        self.mount_stack.ancestors.extend(ancestors);

        Ok(())
    }

    /// Resolve a relative mount point against the guest CWD derived from
    /// `host_cwd` through the existing VFS.
    ///
    /// Algorithm:
    /// 1. Walk existing mounts in reverse (most recent first) looking for one
    ///    whose host path is a prefix of `host_cwd`.
    /// 2. Compute guest CWD = mount.guest + suffix.
    /// 3. Verify by resolving the computed guest CWD through VFS — it must
    ///    resolve back to the same mount. If it resolves to a different mount,
    ///    the path is shadowed and unreachable.
    /// 4. Return guest CWD + raw mount point.
    fn resolve_relative_mount_point(&self, raw: &Path, host_cwd: &Path) -> io::Result<PathBuf> {
        for mount_entry in self.mount_stack.mounts.iter().rev() {
            for layer in mount_entry.resolve_layers() {
                if host_cwd.starts_with(layer.host) {
                    let suffix = host_cwd.strip_prefix(layer.host).unwrap();
                    let guest_cwd = super::normalize_path(layer.guest.join(suffix));
                    // Verify: guest_cwd must resolve through VFS to this mount.
                    if let Ok(r) = self.resolve(
                        &guest_cwd,
                        super::Intent::Read,
                        super::Links::Remain,
                        &guest_cwd,
                    ) && r.host_path.starts_with(layer.host)
                    {
                        return Ok(super::normalize_path(guest_cwd.join(raw)));
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "Cannot resolve relative mount point '{}': path under host '{}' \
                             is unreachable from the current mount stack. \
                             Use an absolute mount point to disambiguate.",
                            raw.display(),
                            layer.host.display(),
                        ),
                    ));
                }
            }
        }
        // No existing mount covers host_cwd — passthrough: guest = host.
        Ok(super::normalize_path(host_cwd.join(raw)))
    }

    /// Check if a guest path is captured by any mount (i.e. it's a virtualized
    /// path).
    pub fn is_virtualized(&self, guest_path: &Path) -> bool {
        self.find_mount(guest_path).is_some()
    }

    /// Check if a guest path is on a read-only mount or layer (cannot be
    /// written to).
    pub fn is_read_only(&self, guest_path: &Path, cwd: &Path) -> io::Result<bool> {
        let abs_path = super::normalize_path(cwd.join(guest_path));
        let Some(entry) = self.find_mount(&abs_path) else {
            return Ok(false);
        };
        match &entry.mount {
            Mount::Identity { mode, .. } | Mount::Bind { mode, .. } => Ok(mode.is_readonly()),
            Mount::Overlay { .. } => {
                // For overlays, check if this specific guest path has a capturing upper layer.
                match self.resolve(
                    &abs_path,
                    super::Intent::CheckWrite,
                    super::Links::Remain,
                    cwd,
                ) {
                    Ok(_) => Ok(false),
                    Err(e) if e.kind() == io::ErrorKind::ReadOnlyFilesystem => Ok(true),
                    Err(e) => Err(e),
                }
            }
        }
    }

    /// Check if a guest path IS an active mount point (exact match).
    pub fn is_path_mount_point(&self, guest_path: &Path) -> bool {
        self.find_mount(guest_path)
            .map(|m| m.mount.mount_point() == guest_path)
            .unwrap_or(false)
    }

    /// Checks if a path is an ancestor of any mount point (regardless of
    /// whether the path exists). This is used to block operations like
    /// rmdir/rename on mount ancestors, matching Linux EBUSY semantics.
    ///
    /// Note: Root ("/") is handled specially - it returns true explicitly
    /// rather than being stored in the mount_ancestors set, since we don't
    /// add root to avoid polluting the cache.
    pub fn is_ancestor_of_mount(&self, guest_path: &Path) -> bool {
        // Root "/" is only a virtual ancestor if there are actual mounts defined.
        // For transparent passthrough (no mounts), "/" should pass through to host.
        if guest_path == Path::new("/") {
            return !self.mount_stack.mounts.is_empty();
        }

        // A path is only a proper ancestor of a mount if it's strictly shorter
        // than the mount point. For example, /home is an ancestor of /home/user,
        // but /home/user is NOT an ancestor of /home/user (it's the mount point
        // itself).
        if self.mount_stack.ancestors.contains(guest_path) {
            return true;
        }

        for m in &self.mount_stack.mounts {
            let mp = m.mount.mount_point();
            if mp.starts_with(guest_path)
                && mp.components().count() > guest_path.components().count()
            {
                return true;
            }
        }
        false
    }

    #[tracing::instrument(level = tracing::Level::TRACE, skip(self))]
    pub fn find_mount(&self, guest_path: &Path) -> Option<&MountEntry> {
        self.mount_stack
            .mounts
            .iter()
            .rev()
            .find(|m| guest_path.starts_with(m.mount.mount_point()))
    }

    /// Finds the nearest `ReadWrite` upper layer positioned at or above a given
    /// lower layer target path (`start_host`), scanning forwards (upwards)
    /// in the mount stack.
    ///
    /// This is used to route copy-ups and create whiteouts in the correct
    /// capturing layer in multi-overlay layer setups.
    /// Checks if a path is a "virtual ancestor" of any mount point.
    pub fn is_virtual_ancestor(&self, guest_path: &Path) -> bool {
        self.is_ancestor_of_mount(guest_path)
    }

    /// Checks if there's a writable mount point at or below the given guest
    /// path. This is used to determine if writes to virtual ancestors
    /// should be allowed.
    pub fn has_writable_mount_below(&self, guest_path: &Path) -> bool {
        for m in &self.mount_stack.mounts {
            if m.has_writable_layer() {
                let mp = m.mount.mount_point();
                if mp.starts_with(guest_path) || guest_path == Path::new("/") {
                    return true;
                }
            }
        }
        false
    }

    /// Strips a suffix path from a host path by removing the same number of
    /// Normal components from the end. Counts only Normal components (not
    /// RootDir), so both absolute and relative suffixes work correctly.
    /// Example: strip_suffix_path("/host/upper/b", "b") = "/host/upper"
    pub(crate) fn strip_suffix_path(host_path: &Path, suffix: &Path) -> PathBuf {
        use std::path::Component;
        let suffix_components = suffix
            .components()
            .filter(|c| matches!(c, Component::Normal(_)))
            .count();
        let mut result = host_path.to_path_buf();
        for _ in 0..suffix_components {
            result = result.parent().unwrap_or(&result).to_path_buf();
        }
        result
    }
}
