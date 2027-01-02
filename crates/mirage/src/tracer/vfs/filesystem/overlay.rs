use std::{
    any::Any,
    collections::{HashMap, HashSet},
    ffi::OsString,
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use tracing::{debug, trace};

use super::super::{
    AccessMode, DirEntry, HostBacking, Intent, PostSyscallMutation, ResolutionResult, VFS,
    VfsMutation, VirtualEntry, WH_WH_OPQ, decode_overlay_name, encode_overlay_name,
    is_whiteout_present, join_overlay_encoded,
    mount::{AnchoredPath, Mount, OverlayLayer, OverlayLayerKind},
    read_whiteout_target,
    resolve::{ResolveContext, is_in_upper, is_opaque_in_upper},
    wh_path, wh_target_payload,
};
use super::{Filesystem, handle_virtual_ancestor};

// ── ResolvedOverlayLayer ───────────────────────────────────────────────────

/// A single overlay layer with resolved (canonicalized, anchored) host paths.
///
/// The layer's `kind` *is* its access mode: `Lower` is frozen (read-only),
/// `Upper` is live (read-write). `freeze()`/`thaw()`/`mode()` reclassify the
/// kind — no other state changes. The **segment rule** determines all
/// precedence: each upper is the CoW (copy-up) target for the contiguous run
/// of lowers directly beneath it until the next upper (0+ lowers). Freezing
/// an upper absorbs its segment into the segment of the next upper above (or
/// leaves it uncaptured → writes EROFS).
#[derive(Clone, Debug)]
pub struct ResolvedOverlayLayer {
    pub(super) path: AnchoredPath,
    pub(super) kind: OverlayLayerKind,
    /// Ephemeral backing directory for `OverlayLayer::Scratch`; removed when
    /// the last `VFS` clone drops.
    pub(super) _scratch_dir: Option<std::sync::Arc<tempfile::TempDir>>,
}

impl ResolvedOverlayLayer {
    /// Host path of this layer (canonicalized, TOCTOU-anchored).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Structural kind of this layer — also its access mode
    /// (`Lower` = frozen / read-only, `Upper` = live / read-write).
    #[cfg(test)]
    pub(in crate::tracer::vfs) fn kind(&self) -> OverlayLayerKind {
        self.kind
    }

    /// Sets this layer's access mode: `ReadOnly` reclassifies to `Lower`
    /// (frozen), `ReadWrite` to `Upper` (live). Setting the mode it already
    /// has is a no-op, and `Absent` layers are immutable.
    pub fn set_mode(&mut self, mode: AccessMode) {
        if self.is_absent() || self.mode() == mode {
            return;
        }
        self.kind = mode.into();
    }

    /// Freeze this layer: reclassify to `Lower` (read-only) — it stops
    /// capturing writes; its segment joins the next upper above it.
    #[cfg(test)]
    pub(in crate::tracer::vfs) fn freeze(&mut self) {
        self.set_mode(AccessMode::ReadOnly);
    }

    /// Thaw this layer: reclassify to `Upper` (read-write) — it starts a new
    /// segment capturing the lowers directly beneath it.
    #[cfg(test)]
    pub(in crate::tracer::vfs) fn thaw(&mut self) {
        self.set_mode(AccessMode::ReadWrite);
    }

    /// Current access mode of this layer (`kind` as `AccessMode`).
    pub fn mode(&self) -> AccessMode {
        self.kind.into()
    }

    pub(super) fn is_upper(&self) -> bool {
        matches!(self.kind, OverlayLayerKind::Upper)
    }

    pub(super) fn is_lower(&self) -> bool {
        matches!(self.kind, OverlayLayerKind::Lower)
    }

    pub(super) fn is_absent(&self) -> bool {
        matches!(self.kind, OverlayLayerKind::Absent)
    }

    /// Prepare a resolved layer from a spec `OverlayLayer`: resolve relative
    /// paths, create dirs if requested, canonicalize, open anchors.
    fn prepare_from(spec: &OverlayLayer, host_cwd: &Path, mkdir: bool) -> io::Result<Self> {
        let mut _scratch_dir = None;
        let (path, kind) = match spec {
            OverlayLayer::Lower { path } => {
                let ap = resolve_anchored(path, host_cwd, mkdir)?;
                (ap, OverlayLayerKind::Lower)
            }
            OverlayLayer::Upper { path } => {
                let ap = resolve_anchored(path, host_cwd, mkdir)?;
                (ap, OverlayLayerKind::Upper)
            }
            OverlayLayer::Scratch => {
                let tmp = tempfile::Builder::new()
                    .prefix("mirage-scratch-")
                    .tempdir()?;
                let ap = resolve_anchored(tmp.path(), host_cwd, false)?;
                _scratch_dir = Some(std::sync::Arc::new(tmp));
                (ap, OverlayLayerKind::Upper)
            }
            OverlayLayer::Absent { path } => {
                use std::path::Component;
                if path.is_absolute() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "overlay :absent path must be relative",
                    ));
                }
                let mut norm = PathBuf::new();
                for comp in path.components() {
                    match comp {
                        Component::Normal(c) => norm.push(c),
                        Component::CurDir => {}
                        Component::RootDir | Component::Prefix(_) | Component::ParentDir => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "overlay :absent path must be a non-empty relative path without '..'",
                            ));
                        }
                    }
                }
                if norm.as_os_str().is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "overlay :absent path must be a non-empty relative path without '..'",
                    ));
                }
                (AnchoredPath::new(norm), OverlayLayerKind::Absent)
            }
        };
        Ok(Self {
            path,
            kind,
            _scratch_dir,
        })
    }
}

fn resolve_anchored(raw: &Path, host_cwd: &Path, mkdir: bool) -> io::Result<AnchoredPath> {
    let mut ap = if raw.is_relative() {
        AnchoredPath::new(host_cwd.join(raw))
    } else {
        AnchoredPath::new(raw)
    };
    if mkdir && !ap.path.exists() {
        fs::create_dir_all(&ap.path)?;
    }
    ap.path = fs::canonicalize(&ap.path)?;
    let _ = ap.open_anchor(host_cwd);
    Ok(ap)
}

// ── OverlayFilesystem ──────────────────────────────────────────────────────

/// A filesystem that stacks multiple lower (read-only) and upper (read-write)
/// layers at a single guest path.
///
/// `origin` is the immutable pre-resolve `Mount::Overlay` spec.
/// `layers` is populated during [`prepare`](Filesystem::prepare).
///
/// **Segment rule** (all precedence): each upper captures the contiguous run
/// of lowers directly beneath it until the next upper (0+ lowers) — the CoW
/// (copy-up) target for that segment. `freeze()`/`thaw()`/`mode()` on the
/// filesystem apply to every layer; drill into `layers` for per-layer
/// control.
#[derive(Clone, Debug)]
pub(in crate::tracer::vfs) struct OverlayFilesystem {
    /// The immutable `Mount::Overlay` that produced this filesystem
    /// (pre-resolve).
    pub origin: Mount,
    /// Resolved overlay layers (canonicalized, with TOCTOU anchors),
    /// topmost last. Each layer's `kind` doubles as its access mode
    /// (`Lower` = frozen, `Upper` = live).
    pub layers: Vec<ResolvedOverlayLayer>,
}

impl OverlayFilesystem {
    pub(in crate::tracer::vfs) fn new(mount_point: PathBuf, layers: Vec<OverlayLayer>) -> Self {
        let unresolved: Vec<ResolvedOverlayLayer> = layers
            .iter()
            .map(|spec| {
                let (path, kind) = match spec {
                    OverlayLayer::Lower { path } => {
                        (AnchoredPath::new(path.clone()), OverlayLayerKind::Lower)
                    }
                    OverlayLayer::Upper { path } => {
                        (AnchoredPath::new(path.clone()), OverlayLayerKind::Upper)
                    }
                    OverlayLayer::Absent { path } => {
                        (AnchoredPath::new(path.clone()), OverlayLayerKind::Absent)
                    }
                    OverlayLayer::Scratch => {
                        (AnchoredPath::new(PathBuf::new()), OverlayLayerKind::Upper)
                    }
                };
                ResolvedOverlayLayer {
                    path,
                    kind,
                    _scratch_dir: None,
                }
            })
            .collect();
        Self {
            origin: Mount::Overlay {
                mount_point,
                layers,
            },
            layers: unresolved,
        }
    }
    /// Build a dynamic bind mount for a directory sub-path inside this overlay,
    /// keeping the layer stack intact above any opaque upper directory. Returns
    /// `Ok(None)` if `sub_path` is not a directory (caller falls back to a host
    /// file bind mount).
    pub(in crate::tracer::vfs) fn bind_subpath(
        &self,
        sub_path: &Path,
        new_mount_point: PathBuf,
        host_cwd: &Path,
    ) -> io::Result<Option<Box<dyn Filesystem>>> {
        let mut is_dir = false;
        let mut top_opaque_idx: Option<usize> = None;
        for (i, layer) in self.layers.iter().enumerate().rev() {
            if layer.is_absent() {
                continue;
            }
            let encoded = join_overlay_encoded(layer.path(), sub_path);
            match encoded.symlink_metadata() {
                Ok(meta) => {
                    if i == self.layers.len() - 1 || !is_dir {
                        if !meta.file_type().is_dir() {
                            return Ok(None);
                        }
                        is_dir = true;
                    }
                    if encoded.join(WH_WH_OPQ).symlink_metadata().is_ok() {
                        top_opaque_idx = Some(i);
                        break;
                    }
                }
                Err(_) => {
                    if let (Some(parent), Some(name)) = (encoded.parent(), encoded.file_name())
                        && is_whiteout_present(parent, name)
                    {
                        top_opaque_idx = Some(i);
                        break;
                    }
                }
            }
        }
        if !is_dir {
            return Ok(None);
        }
        let start = top_opaque_idx.unwrap_or(0);
        let mut sub_layers = Vec::new();
        let mut sub_specs = Vec::new();
        for layer in &self.layers[start..] {
            if layer.is_absent() {
                continue;
            }
            let p = join_overlay_encoded(layer.path(), sub_path);
            if !p.is_dir() {
                continue;
            }
            let mut ap = AnchoredPath::new(p.clone());
            let _ = ap.open_anchor(host_cwd);
            sub_layers.push(ResolvedOverlayLayer {
                path: ap,
                kind: layer.kind,
                _scratch_dir: layer._scratch_dir.clone(),
            });
            sub_specs.push(if layer.is_upper() {
                OverlayLayer::Upper { path: p }
            } else {
                OverlayLayer::Lower { path: p }
            });
        }
        if sub_layers.is_empty() {
            return Ok(None);
        }
        Ok(Some(Box::new(Self {
            origin: Mount::Overlay {
                mount_point: new_mount_point,
                layers: sub_specs,
            },
            layers: sub_layers,
        })))
    }
}

impl Filesystem for OverlayFilesystem {
    fn clone_box(&self) -> Box<dyn Filesystem> {
        Box::new(self.clone())
    }

    fn clone_at(&self, new_mount_point: PathBuf) -> Box<dyn Filesystem> {
        let origin = match &self.origin {
            Mount::Overlay { layers, .. } => Mount::Overlay {
                mount_point: new_mount_point,
                layers: layers.clone(),
            },
            _ => unreachable!(),
        };
        Box::new(Self {
            origin,
            layers: self.layers.clone(),
        })
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn origin(&self) -> Option<&Mount> {
        Some(&self.origin)
    }

    fn try_unmap_host_path(&self, host_path: &Path) -> Option<PathBuf> {
        let mount_point = self.origin.mount_point();
        for layer in self.layers.iter().rev() {
            if layer.is_absent() {
                continue;
            }
            if let Ok(suffix) = host_path.strip_prefix(layer.path()) {
                return Some(super::super::normalize_path(mount_point.join(suffix)));
            }
        }
        None
    }

    fn mount_point(&self) -> &Path {
        self.origin.mount_point()
    }

    fn has_writable_layer(&self) -> bool {
        self.layers.iter().any(|l| l.is_upper())
    }

    fn set_mode(&mut self, mode: AccessMode) -> io::Result<()> {
        // No-op when every non-absent layer already has this mode (e.g.
        // freezing an already-frozen mount) — per-layer, not aggregate: on a
        // mixed stack `set_mode(ReadWrite)` must still flip the frozen layers.
        if self
            .layers
            .iter()
            .filter(|l| !l.is_absent())
            .all(|l| l.mode() == mode)
        {
            return Ok(());
        }
        for layer in &mut self.layers {
            if !layer.is_absent() {
                layer.set_mode(mode);
            }
        }
        Ok(())
    }

    fn mode(&self) -> AccessMode {
        if self.layers.iter().any(|l| l.is_upper()) {
            AccessMode::ReadWrite
        } else {
            AccessMode::ReadOnly
        }
    }

    fn to_os_string(&self) -> OsString {
        self.origin.to_os_string()
    }

    fn prepare(&mut self, host_cwd: &Path, mkdir: bool) -> io::Result<()> {
        let layers = match &self.origin {
            Mount::Overlay { layers, .. } => layers,
            _ => unreachable!(),
        };
        let resolved: Vec<ResolvedOverlayLayer> = layers
            .iter()
            .map(|spec| ResolvedOverlayLayer::prepare_from(spec, host_cwd, mkdir))
            .collect::<io::Result<_>>()?;
        self.layers = resolved;
        Ok(())
    }

    fn resolve(
        &self,
        vfs: &VFS,
        guest_path: &Path,
        _sub_path: &Path,
        op: Intent,
        ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        resolve_layer_stack(vfs, &self.layers, self.mount_point(), guest_path, op, ctx)
    }

    fn writable_host_for(&self, sub_path: &Path) -> Option<PathBuf> {
        let upper = self.layers.iter().rfind(|l| l.is_upper())?;
        Some(join_overlay_encoded(upper.path(), sub_path))
    }

    fn inject_readdir(
        &self,
        sub_path: &Path,
        entries: &mut HashMap<OsString, DirEntry>,
        whiteouts: &mut HashSet<OsString>,
        get_inode: &dyn Fn(u64, u64) -> u64,
    ) {
        use std::os::unix::ffi::OsStrExt;
        for layer in &self.layers {
            if layer.is_absent() {
                if sub_path.starts_with(layer.path()) {
                    entries.retain(|name, _| name == "." || name == "..");
                    whiteouts.clear();
                } else if layer.path().parent() == Some(sub_path)
                    && let Some(target) = layer.path().file_name()
                {
                    let t = target.to_os_string();
                    entries.remove(&t);
                    whiteouts.insert(t);
                }
                continue;
            }
            // Check whether any ancestor component (or `sub_path` itself) is
            // whiteouted or made opaque in this layer; if so, entries from
            // lower layers below `layer` are masked out.
            let mut cur = layer.path().to_path_buf();
            let mut blocks_lower = false;
            for comp in sub_path.components() {
                if let std::path::Component::Normal(name) = comp {
                    if cur.join(WH_WH_OPQ).exists() || is_whiteout_present(&cur, name) {
                        blocks_lower = true;
                        break;
                    }
                    cur.push(&*encode_overlay_name(name));
                }
            }
            if blocks_lower {
                entries.retain(|name, _| name == "." || name == "..");
                whiteouts.clear();
            }

            let layer_path = join_overlay_encoded(layer.path(), sub_path);
            if let Ok(dir) = std::fs::read_dir(&layer_path) {
                if layer_path.join(WH_WH_OPQ).exists() {
                    entries.retain(|name, _| name == "." || name == "..");
                    whiteouts.clear();
                }

                for entry in dir.flatten() {
                    let name = entry.file_name();
                    let name_bytes = name.as_bytes();
                    if name_bytes == WH_WH_OPQ.as_bytes() {
                        continue;
                    }

                    if let Some(target) = read_whiteout_target(&name, &entry.path()) {
                        entries.remove(&target);
                        whiteouts.insert(target);
                        continue;
                    }

                    let Some(guest_name) = decode_overlay_name(&name) else {
                        // Internal staging artifact (`.mirage_s.*`).
                        continue;
                    };
                    let target = guest_name.to_os_string();
                    whiteouts.remove(&target);

                    let d_type = entry
                        .file_type()
                        .map(super::super::readdir::file_type_to_d_type)
                        .unwrap_or(libc::DT_UNKNOWN);
                    let meta = entry.metadata().ok();
                    let host_dev = meta.as_ref().map(|m| m.dev()).unwrap_or(0);
                    let host_ino = meta.as_ref().map(|m| m.ino()).unwrap_or(0);
                    let guest_ino = if host_dev == 0 && host_ino == 0 {
                        super::VFS::fnv1a_hash(target.as_bytes())
                    } else {
                        get_inode(host_dev, host_ino)
                    };

                    entries.insert(
                        target.clone(),
                        DirEntry {
                            name: target,
                            d_type,
                            host_dev,
                            host_ino,
                            guest_ino,
                        },
                    );
                }
            }
        }
    }

    fn lower_dir_exists(&self, sub_path: &Path) -> bool {
        for l in self.layers.iter().rev().filter(|l| !l.is_upper()) {
            if l.is_absent() && sub_path.starts_with(l.path()) {
                return false;
            }
            if l.is_lower() && join_overlay_encoded(l.path(), sub_path).is_dir() {
                return true;
            }
        }
        false
    }

    fn lower_has_unwhiteouted_entry(
        &self,
        sub_path: &Path,
        upper_whiteouts: &HashSet<Vec<u8>>,
    ) -> bool {
        use std::os::unix::ffi::OsStrExt;
        // Walk lower/absent layers top → bottom so frozen-layer whiteouts,
        // opaque markers, and `:absent` layers accurately mask deeper entries.
        let mut hidden: HashSet<Vec<u8>> = upper_whiteouts.clone();
        for layer in self.layers.iter().rev().filter(|l| !l.is_upper()) {
            if layer.is_absent() {
                if sub_path.starts_with(layer.path()) {
                    break;
                }
                if layer.path().parent() == Some(sub_path)
                    && let Some(name) = layer.path().file_name()
                {
                    hidden.insert(name.as_bytes().to_vec());
                }
                continue;
            }
            let mut cur = layer.path().to_path_buf();
            let mut ancestor_blocks = false;
            for comp in sub_path.components() {
                if let std::path::Component::Normal(name) = comp {
                    if cur.join(WH_WH_OPQ).exists() || is_whiteout_present(&cur, name) {
                        ancestor_blocks = true;
                        break;
                    }
                    cur.push(&*encode_overlay_name(name));
                }
            }
            if ancestor_blocks {
                break;
            }

            let lower_dir = join_overlay_encoded(layer.path(), sub_path);
            if lower_dir.is_dir()
                && let Ok(dir) = std::fs::read_dir(&lower_dir)
            {
                let mut layer_whiteouts = Vec::new();
                let mut layer_entries = Vec::new();
                let mut layer_opaque = false;

                for entry in dir.flatten() {
                    let name = entry.file_name();
                    let name_bytes = name.as_bytes();
                    if name_bytes == b"." || name_bytes == b".." {
                        continue;
                    }
                    if name_bytes == WH_WH_OPQ.as_bytes() {
                        layer_opaque = true;
                    } else if let Some(target) = read_whiteout_target(&name, &entry.path()) {
                        layer_whiteouts.push(target.as_bytes().to_vec());
                    } else if let Some(guest_name) = decode_overlay_name(&name) {
                        layer_entries.push(guest_name.as_bytes().to_vec());
                    }
                }

                for entry_bytes in layer_entries {
                    if !hidden.contains(&entry_bytes) {
                        return true;
                    }
                }
                hidden.extend(layer_whiteouts);
                if layer_opaque {
                    break;
                }
            }
        }
        false
    }

    fn whiteout_host_for_rename(&self, sub_path: &Path, _source_host: &Path) -> Option<PathBuf> {
        let ro_match = self.layers.iter().rposition(|l| {
            l.is_lower()
                && join_overlay_encoded(l.path(), sub_path)
                    .symlink_metadata()
                    .is_ok()
        })?;

        if self.layers[ro_match + 1..]
            .iter()
            .any(|l| l.is_absent() && sub_path.starts_with(l.path()))
        {
            return None;
        }

        let up = self.layers[ro_match + 1..].iter().find(|l| l.is_upper())?;

        let upper_host = join_overlay_encoded(up.path(), sub_path);
        let parent = upper_host.parent()?;
        let guest_name = sub_path.file_name()?;
        Some(wh_path(parent, guest_name))
    }

    fn dir_exists_at(&self, sub_path: &Path) -> bool {
        for l in self.layers.iter().rev() {
            if l.is_absent() && sub_path.starts_with(l.path()) {
                return false;
            }
            if !l.is_absent() && join_overlay_encoded(l.path(), sub_path).is_dir() {
                return true;
            }
        }
        false
    }

    fn has_merged_layers(&self) -> bool {
        true
    }

    fn merged_dir_nlink_sources(&self, sub_path: &Path) -> Option<Vec<PathBuf>> {
        let has_absent_mask = self.layers.iter().any(|l| {
            l.is_absent() && (sub_path.starts_with(l.path()) || l.path().parent() == Some(sub_path))
        });
        let layer_paths: Vec<PathBuf> = self
            .layers
            .iter()
            .filter(|l| !l.is_absent())
            .map(|l| join_overlay_encoded(l.path(), sub_path))
            .collect();
        let existing_count = layer_paths
            .iter()
            .filter(|p| fs::symlink_metadata(p).is_ok())
            .count();
        if !has_absent_mask && existing_count <= 1 {
            return None;
        }
        Some(layer_paths)
    }

    fn is_lower_layer_host(&self, host_path: &Path) -> bool {
        self.writable_host_for(Path::new(""))
            .is_some_and(|uh| !host_path.starts_with(&uh))
    }

    fn needs_virtual_rmdir(&self, host_path: &Path) -> bool {
        host_path.is_dir() && host_path.join(WH_WH_OPQ).exists()
    }
}

/// Plans `VfsMutation::CreateDir` for every missing ancestor directory between
/// `upper_root` (exclusive) and `target_parent` (inclusive) in top-down order,
/// preserving lower directory metadata whenever a matching directory exists in
/// `below`.
fn plan_missing_upper_parents(
    upper_root: &Path,
    target_parent: &Path,
    below: &[&ResolvedOverlayLayer],
    ctx: &mut ResolveContext,
) {
    let Ok(rel) = target_parent.strip_prefix(upper_root) else {
        return;
    };
    let mut cur = upper_root.to_path_buf();
    let mut rel_so_far = PathBuf::new();
    for comp in rel.components() {
        if let std::path::Component::Normal(c) = comp {
            cur.push(c);
            rel_so_far.push(c);
            if !is_in_upper(&cur, ctx) {
                let source_dir = below.iter().find_map(|low| {
                    if low.is_absent() {
                        return None;
                    }
                    let cand = low.path().join(&rel_so_far);
                    cand.is_dir().then_some(cand)
                });
                ctx.mutations.push(VfsMutation::CreateDir {
                    path: cur.clone(),
                    is_opaque: false,
                    source_dir,
                });
                ctx.virtual_upper.insert(cur.clone(), false);
            }
        }
    }
}

/// Implements the core OverlayFS behavior: searching from top (RW) to
/// bottom (RO) layers, respecting whiteouts (`.wh.prefix`), and handling
/// Copy-On-Write (CoW) for modifications.
///
/// Operates on the resolved overlay layers from `OverlayFilesystem`.
pub(super) fn resolve_layer_stack(
    vfs: &VFS,
    layers: &[ResolvedOverlayLayer],
    mount_point: &Path,
    guest_path: &Path,
    op: Intent,
    ctx: &mut ResolveContext,
) -> io::Result<ResolutionResult> {
    let sub_path = guest_path
        .strip_prefix(mount_point)
        .unwrap_or(Path::new(""));
    // Check the topmost layer where the mount point path exists. If it's not a
    // directory (file, FIFO, socket, device), sub-paths fail with ENOTDIR.
    // Lower-layer non-dirs that have been whiteouted and replaced by a
    // directory in the upper layer are fine.
    if !sub_path.as_os_str().is_empty()
        && let Some(top) = layers
            .iter()
            .rfind(|l| !l.is_absent() && l.path().symlink_metadata().is_ok())
        && fs::metadata(top.path()).is_ok_and(|m| !m.is_dir())
    {
        return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
    }

    let sub_components: Vec<_> = sub_path.components().map(|c| c.as_os_str()).collect();
    if sub_components.is_empty() {
        let writable = layers.iter().any(|l| l.is_upper());
        if op.is_write() && !writable && op != Intent::Mkdir {
            return Err(io::Error::new(
                io::ErrorKind::ReadOnlyFilesystem,
                "Read-only mount",
            ));
        }
        let path = if let Some(up) = layers.iter().rfind(|l| l.is_upper()) {
            up.path().to_path_buf()
        } else if let Some(low) = layers.iter().rfind(|l| l.is_lower()) {
            low.path().to_path_buf()
        } else {
            if op == Intent::Mkdir {
                return Err(io::Error::from_raw_os_error(libc::EEXIST));
            }
            if op.is_delete() {
                return Err(io::Error::from_raw_os_error(libc::EBUSY));
            }
            return Ok(ResolutionResult {
                mutations: Vec::new(),
                post_mutations: Vec::new(),
                guest_path: guest_path.to_path_buf(),
                backing: HostBacking::Virtual(VirtualEntry::dir(false)),
                suppress_syscall: true,
                is_mount_transformed: true,
                file_type: None,
            });
        };
        ctx.fingerprint.record(&path);
        return Ok(ResolutionResult {
            mutations: Vec::new(),
            post_mutations: Vec::new(),
            guest_path: guest_path.to_path_buf(),
            backing: HostBacking::Host(path),
            suppress_syscall: false,
            is_mount_transformed: true,
            file_type: None,
        });
    }

    if layers.is_empty() {
        return Err(if op != Intent::Read && op.is_write() {
            io::Error::new(io::ErrorKind::ReadOnlyFilesystem, "No writable layer")
        } else {
            io::Error::new(io::ErrorKind::NotFound, "path not found in empty mount")
        });
    }

    let uppers: Vec<&ResolvedOverlayLayer> = layers.iter().filter(|l| l.is_upper()).collect();
    let lowers: Vec<&ResolvedOverlayLayer> = layers.iter().filter(|l| l.is_lower()).collect();

    debug!(
        "Mount stack for resolution: {} uppers, {} lowers",
        uppers.len(),
        lowers.len()
    );

    let upper = uppers.last().copied();

    if upper.is_none() && lowers.is_empty() {
        return Err(if op != Intent::Read && op.is_write() {
            io::Error::from_raw_os_error(libc::EROFS)
        } else {
            io::Error::from_raw_os_error(libc::ENOENT)
        });
    }

    // Above-`:up` `:absent` layer barrier: any `:absent` layer positioned above
    // the topmost `:up` acts as a hard-no mask over both lower and upper layers.
    if let Some(top_upper_idx) = layers.iter().rposition(|l| l.is_upper()) {
        for l in layers[top_upper_idx + 1..].iter().rev() {
            if !l.is_absent() {
                if join_overlay_encoded(l.path(), sub_path)
                    .symlink_metadata()
                    .is_ok()
                {
                    break;
                }
                continue;
            }
            if sub_path.starts_with(l.path()) {
                if vfs.is_ancestor_of_mount(guest_path) {
                    return match op {
                        Intent::Read => Ok(ResolutionResult {
                            mutations: Vec::new(),
                            post_mutations: Vec::new(),
                            guest_path: guest_path.to_path_buf(),
                            backing: HostBacking::Virtual(VirtualEntry::dir(false)),
                            suppress_syscall: true,
                            is_mount_transformed: true,
                            file_type: None,
                        }),
                        Intent::Mkdir => Err(io::Error::from_raw_os_error(libc::EEXIST)),
                        op if op.is_delete() => Err(io::Error::from_raw_os_error(libc::EBUSY)),
                        _ => Err(io::Error::from_raw_os_error(libc::EROFS)),
                    };
                }
                if sub_path == l.path() {
                    return Err(io::Error::from_raw_os_error(
                        if matches!(op, Intent::Create | Intent::Mkdir) {
                            libc::EROFS
                        } else {
                            libc::ENOENT
                        },
                    ));
                }
                return Err(io::Error::from_raw_os_error(
                    if matches!(op, Intent::Create | Intent::Mkdir)
                        && guest_path
                            .parent()
                            .is_some_and(|p| vfs.is_ancestor_of_mount(p))
                    {
                        libc::EROFS
                    } else {
                        libc::ENOENT
                    },
                ));
            }
        }
    }

    // All layers *except the top upper*, top → bottom. The top upper's
    // subtree is walked with priority (`current_upper_dir`); everything else
    // — lowers, frozen (snapshotted) layers, and **non-top uppers** — is
    // walked here. A file found in a live non-top upper is writable in place;
    // a file found in a read-only layer copies up to the first upper
    // at-or-above it (the segment rule: each upper captures the contiguous
    // run of read-only layers directly beneath it until the next upper).
    let below: Vec<&ResolvedOverlayLayer> = match upper {
        Some(up) => layers
            .iter()
            .filter(|l| !std::ptr::eq(*l, up))
            .rev()
            .collect(),
        None => layers.iter().rev().collect(),
    };

    let mut current_upper_dir = if let Some(up) = upper {
        up.path().to_path_buf()
    } else {
        PathBuf::new()
    };

    let mut current_top = if let Some(up) = upper {
        up.path().to_path_buf()
    } else {
        lowers
            .last()
            .expect("Mount stack must have at least one layer")
            .path()
            .to_path_buf()
    };
    let mut is_in_lower = false;
    // True when the below-walk found the candidate in a live (non-top) upper:
    // the file is writable in place — no copy-up, no EROFS.
    let mut found_below_upper = false;
    let mut found_lower_path = PathBuf::new();
    let mut lower_blocked = false;
    // The deepest layer the below-walk may descend to: a directory found with
    // an opaque marker in a *frozen* (recycled) layer blocks everything below
    // it — the walk may check that layer and above, not below. Index into the
    // top→bottom `below` list (the opaque layer itself is allowed; deeper
    // layers — higher indices — are not).
    let mut floor: Option<usize> = None;
    let mut final_file_type: Option<fs::FileType> = None;

    let mut current_guest_path = mount_point.to_path_buf();
    let mut found_lower_path_meta: Option<fs::Metadata> = None;

    let mut encoded_prefix = PathBuf::new();
    let mut guest_prefix = PathBuf::new();

    for (i, &comp) in sub_components.iter().enumerate() {
        let is_last = i == sub_components.len() - 1;
        let host_comp = encode_overlay_name(comp);
        current_guest_path.push(comp);
        guest_prefix.push(comp);
        let mut is_resurrection = false;
        found_lower_path_meta = None;

        // Directory-level fingerprint on the upper layer directory (or its
        // nearest existing ancestor): catches external upper file, `.wh.*`
        // whiteout, and `.wh..wh..opq` opaque marker creation in O(1) stats.
        if !current_upper_dir.as_os_str().is_empty() {
            ctx.fingerprint.record_dir_chain(&current_upper_dir);
        }

        if !current_upper_dir.as_os_str().is_empty() && is_in_upper(&current_upper_dir, ctx) {
            if is_whiteout_present(&current_upper_dir, comp) {
                let wh = wh_path(&current_upper_dir, comp);
                debug!(wh_path = %wh.display(), "Found whiteout");

                if is_last && op == Intent::Mkdir {
                    let target_path = current_upper_dir.join(&*host_comp);
                    // Do NOT pre-create the directory before the kernel `mkdir`
                    // syscall (which would fail EEXIST). Instead mark opaque and
                    // remove the whiteout ONLY after kernel `mkdir` succeeds.
                    ctx.post_mutations.push(PostSyscallMutation::MarkOpaque {
                        dir: target_path.clone(),
                    });
                    ctx.post_mutations
                        .push(PostSyscallMutation::RemoveWhiteout { path: wh });
                    is_resurrection = true;
                } else if is_last && op == Intent::Create {
                    // Do NOT pre-create a 0-byte file before the kernel syscall
                    // (so `O_CREAT|O_EXCL`, `symlink`, `link`, `mknod`, `bind`
                    // succeed natively and preserve umask/mode). Remove whiteout
                    // ONLY after the creating syscall succeeds.
                    ctx.post_mutations
                        .push(PostSyscallMutation::RemoveWhiteout { path: wh });
                    is_resurrection = true;
                } else {
                    debug!(
                        wh_path = %wh.display(),
                        "Lower layer blocked by whiteout"
                    );

                    return Err(io::Error::from(io::ErrorKind::NotFound));
                }
            } else {
                // Record negative stamps for the absent whiteout and opaque
                // marker so creation inside the same coarse FS timestamp tick
                // still invalidates the cached resolution.
                ctx.fingerprint
                    .record_absent(&wh_path(&current_upper_dir, comp));
                ctx.fingerprint
                    .record_absent(&current_upper_dir.join(WH_WH_OPQ));
            }
        }

        let next_upper = if current_upper_dir.as_os_str().is_empty() {
            PathBuf::new()
        } else {
            current_upper_dir.join(&*host_comp)
        };

        let mut next_lower = PathBuf::new();
        let mut next_lower_meta: Option<fs::Metadata> = None;
        if !is_resurrection && !lower_blocked {
            // Walk the non-top-upper layers top → bottom, honoring each
            // layer's markers — a frozen (snapshotted) layer carries
            // whiteouts and opaque dirs that must mask everything below it.
            for (k, low) in below.iter().enumerate() {
                if let Some(floor) = floor
                    && k > floor
                {
                    // A higher layer's opaque directory blocks the layers
                    // below it (frozen-upper snapshot semantics).
                    break;
                }
                if low.is_absent() {
                    if low.path() == guest_prefix {
                        if is_last && op == Intent::Mkdir {
                            if upper.is_none() {
                                return Err(io::Error::from_raw_os_error(libc::EROFS));
                            }
                            if next_upper.symlink_metadata().is_err() {
                                ctx.post_mutations.push(PostSyscallMutation::MarkOpaque {
                                    dir: next_upper.clone(),
                                });
                            }
                            break;
                        }
                        if is_last && op == Intent::Create {
                            if upper.is_none() {
                                return Err(io::Error::from_raw_os_error(libc::EROFS));
                            }
                            break;
                        }
                        if next_upper.as_os_str().is_empty() || !is_in_upper(&next_upper, ctx) {
                            if vfs.is_ancestor_of_mount(&current_guest_path) {
                                if is_last {
                                    return handle_virtual_ancestor(
                                        vfs,
                                        &current_guest_path,
                                        &next_upper,
                                        op,
                                        upper.is_some(),
                                        ctx,
                                    );
                                }
                                lower_blocked = true;
                                break;
                            }
                            return Err(io::Error::from_raw_os_error(libc::ENOENT));
                        }
                        lower_blocked = true;
                        break;
                    }
                    continue;
                }
                // A whiteout marker at this layer deletes the name here.
                // Reads, traversals, and non-creating writes (`Intent::Write`)
                // are NotFound unless the upper itself shadows the marker with
                // a real entry; creating syscalls (`Create` / `Mkdir`)
                // resurrect it in upper (with `MarkOpaque` for `Mkdir`).
                let parent_dir = low.path().join(&encoded_prefix);
                ctx.fingerprint.record_dir_chain(&parent_dir);
                if is_whiteout_present(&parent_dir, comp) {
                    if is_last && op == Intent::Mkdir {
                        if upper.is_none() {
                            return Err(io::Error::new(
                                io::ErrorKind::ReadOnlyFilesystem,
                                "No writable layer",
                            ));
                        }
                        if next_upper.symlink_metadata().is_err() {
                            ctx.post_mutations.push(PostSyscallMutation::MarkOpaque {
                                dir: next_upper.clone(),
                            });
                        }
                        break;
                    }
                    if is_last && op == Intent::Create {
                        break;
                    }
                    if next_upper.as_os_str().is_empty() || next_upper.symlink_metadata().is_err() {
                        return Err(io::Error::from(io::ErrorKind::NotFound));
                    }
                    // Upper has a real entry masking the frozen whiteout:
                    // nothing at or below this frozen layer may leak through
                    // on deeper component traversal.
                    lower_blocked = true;
                    break;
                }
                let candidate = parent_dir.join(&*host_comp);
                trace!(?candidate, "Checking lower layer");
                if let Ok(meta) = candidate.symlink_metadata() {
                    next_lower = candidate.clone();
                    next_lower_meta = Some(meta.clone());
                    found_lower_path_meta = Some(meta.clone());
                    found_below_upper = low.is_upper();
                    ctx.fingerprint.record_with_meta(&candidate, &meta);
                    trace!(host_path = ?next_lower, "Found in layer below the top upper");
                    if meta.is_dir() && candidate.join(WH_WH_OPQ).exists() {
                        // The found dir is a frozen upper's opaque dir: deeper
                        // resolution must not descend below this layer.
                        floor = Some(k);
                    }
                    break;
                }
            }
        }
        encoded_prefix.push(&*host_comp);

        if is_in_upper(&next_upper, ctx) {
            if let Ok(meta) = next_upper.symlink_metadata() {
                ctx.fingerprint.record_with_meta(&next_upper, &meta);
                if is_last {
                    final_file_type = Some(meta.file_type());
                } else if !meta.is_dir() && !meta.file_type().is_symlink() {
                    return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                }
            }

            debug!(?next_upper, "Found in upper");
            current_top = next_upper.clone();
            current_upper_dir = next_upper;
            is_in_lower = false;
            found_lower_path = next_lower.clone();
            found_lower_path_meta = next_lower_meta.clone();

            // Opaque Directory Check
            if is_opaque_in_upper(&current_top, ctx) {
                debug!("Directory is opaque");
                found_lower_path = PathBuf::new();
                found_lower_path_meta = None;
                lower_blocked = true;
            } else if !next_lower.as_os_str().is_empty() {
                found_lower_path = next_lower;
                found_lower_path_meta = next_lower_meta;
            }
        } else if !next_lower.as_os_str().is_empty() {
            if !next_upper.as_os_str().is_empty() {
                // Negative stamp catches external upper creation within the
                // same coarse FS timestamp tick.
                ctx.fingerprint.record_absent(&next_upper);
            }
            debug!(?next_lower, "Not in upper, using lower");
            if !is_last
                && !next_lower_meta.as_ref().unwrap().is_dir()
                && !next_lower_meta.as_ref().unwrap().file_type().is_symlink()
            {
                return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
            }

            if upper.is_some() {
                current_top = next_upper.clone();
            } else {
                current_top = next_lower.clone();
            }
            current_upper_dir = next_upper;
            found_lower_path = next_lower;
            found_lower_path_meta = next_lower_meta.clone();
            is_in_lower = true;
            if is_last {
                final_file_type = next_lower_meta.as_ref().map(|m| m.file_type());
            }
        } else {
            if !next_upper.as_os_str().is_empty() {
                ctx.fingerprint.record_absent(&next_upper);
            }
            // Not found in any physical layer.
            current_top = current_top.join(&*host_comp);

            // If this path component is a virtual ancestor of another mount point,
            // it logically exists as a virtual directory.
            if vfs.is_ancestor_of_mount(&current_guest_path) {
                if is_last {
                    return handle_virtual_ancestor(
                        vfs,
                        &current_guest_path,
                        &current_top,
                        op,
                        upper.is_some(),
                        ctx,
                    );
                }
                // Not last component: continue traversal through virtual directory.
                current_upper_dir = PathBuf::new();
                is_in_lower = false;
                continue;
            }

            // Path does not exist physically or virtually.
            // We allow resolving it logically for all intents, returning file_type: None.
            if is_last {
                // Check writability for mutating intents.
                if op != Intent::Read && op.is_write() && upper.is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::ReadOnlyFilesystem,
                        "No writable layer",
                    ));
                }
            }

            current_upper_dir = PathBuf::new();
            is_in_lower = false;
            found_lower_path = PathBuf::new();
            found_lower_path_meta = None;
            final_file_type = None;
            continue;
        }

        if !is_last
            && matches!(op, Intent::Write | Intent::Create | Intent::Mkdir)
            && is_in_lower
            && let Some(meta) = &found_lower_path_meta
            && meta.is_dir()
            && upper.is_some()
            && !is_in_upper(&current_top, ctx)
        {
            // Plan atomic directory creation preserving lower dir metadata.
            ctx.mutations.push(VfsMutation::CreateDir {
                path: current_top.clone(),
                is_opaque: false,
                source_dir: Some(found_lower_path.clone()),
            });
            ctx.virtual_upper.insert(current_top.clone(), false);
        }
    }

    if is_in_lower {
        if found_below_upper {
            // The file lives in a live (non-top) upper: every intent resolves
            // in place — the layer is already writable, so no copy-up is
            // planned and nothing is read-only.
            if op.is_delete()
                && let Some(meta) = &found_lower_path_meta
            {
                if op == Intent::DeleteFile && meta.is_dir() {
                    return Err(io::Error::from_raw_os_error(libc::EISDIR));
                }
                if op == Intent::DeleteDir && !meta.is_dir() {
                    return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                }
            }
            return Ok(ResolutionResult {
                mutations: Vec::new(),
                post_mutations: Vec::new(),
                guest_path: guest_path.to_path_buf(),
                backing: HostBacking::Host(found_lower_path),
                suppress_syscall: false,
                is_mount_transformed: true,
                file_type: final_file_type,
            });
        }

        let target_low = layers
            .iter()
            .filter(|l| l.is_lower())
            .rfind(|l| found_lower_path.starts_with(l.path()));
        let active_upper = target_low.and_then(|low| {
            let start_idx = layers.iter().position(|l| l.path() == low.path())?;
            layers[start_idx..].iter().find(|l| l.is_upper())
        });

        if matches!(
            op,
            Intent::Write | Intent::Create | Intent::Mkdir | Intent::CopyUp | Intent::CheckWrite
        ) {
            if active_upper.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::ReadOnlyFilesystem,
                    "No writable layer capturing this lower layer",
                ));
            }

            let up = active_upper.unwrap();
            let rel = guest_path.strip_prefix(mount_point).unwrap();
            let target_upper_path = join_overlay_encoded(up.path(), rel);

            if op == Intent::CheckWrite {
                let path = if !found_lower_path.as_os_str().is_empty() {
                    found_lower_path
                } else {
                    target_upper_path
                };
                return Ok(ResolutionResult {
                    mutations: Vec::new(),
                    post_mutations: Vec::new(),
                    guest_path: guest_path.to_path_buf(),
                    backing: HostBacking::Host(path),
                    suppress_syscall: false,
                    is_mount_transformed: true,
                    file_type: final_file_type,
                });
            }

            if let Some(upper_parent) = target_upper_path.parent() {
                plan_missing_upper_parents(up.path(), upper_parent, &below, ctx);
            }

            if let Some(meta) = &found_lower_path_meta {
                if meta.is_dir() {
                    if !is_in_upper(&target_upper_path, ctx) {
                        ctx.mutations.push(VfsMutation::CreateDir {
                            path: target_upper_path.clone(),
                            is_opaque: false,
                            source_dir: Some(found_lower_path.clone()),
                        });
                        ctx.virtual_upper.insert(target_upper_path.clone(), false);
                    }
                } else {
                    ctx.mutations.push(VfsMutation::CopyUp {
                        from: found_lower_path,
                        to: target_upper_path.clone(),
                        metadata_mode: meta.mode(),
                        upper_root: Some(up.path().to_path_buf()),
                    });
                    ctx.virtual_upper.insert(target_upper_path.clone(), false);
                }
            }

            Ok(ResolutionResult {
                mutations: Vec::new(),
                post_mutations: Vec::new(),
                guest_path: guest_path.to_path_buf(),
                backing: HostBacking::Host(target_upper_path),
                suppress_syscall: op == Intent::CopyUp,
                is_mount_transformed: true,
                file_type: final_file_type
                    .or_else(|| found_lower_path_meta.as_ref().map(|m| m.file_type())),
            })
        } else if op.is_delete() {
            if active_upper.is_none() {
                return Err(io::Error::from_raw_os_error(libc::EROFS));
            }

            if let Some(meta) = &found_lower_path_meta {
                if op == Intent::DeleteFile && meta.is_dir() {
                    return Err(io::Error::from_raw_os_error(libc::EISDIR));
                }
                if op == Intent::DeleteDir && !meta.is_dir() {
                    return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                }
            }

            let up = active_upper.unwrap();
            let rel = guest_path.strip_prefix(mount_point).unwrap();
            let target_upper_path = join_overlay_encoded(up.path(), rel);
            let filename = current_guest_path.file_name().unwrap();
            let upper_parent = target_upper_path
                .parent()
                .expect("Upper target must have parent");

            plan_missing_upper_parents(up.path(), upper_parent, &below, ctx);

            ctx.mutations.push(VfsMutation::CreateWhiteout {
                path: wh_path(upper_parent, filename),
                target_name: wh_target_payload(filename),
            });

            Ok(ResolutionResult {
                mutations: Vec::new(),
                post_mutations: Vec::new(),
                guest_path: guest_path.to_path_buf(),
                backing: HostBacking::Host(target_upper_path),
                suppress_syscall: true,
                is_mount_transformed: true,
                file_type: final_file_type,
            })
        } else {
            // If this multi-link lower inode was already copied up via a hard
            // link peer, serve the copied-up upper inode on read so hard links
            // share modifications and `st_ino` coherently (`index=on` parity).
            let host_path = if let Some(up) = active_upper
                && let Some(meta) = &found_lower_path_meta
                && meta.nlink() > 1
                && !meta.is_dir()
                && let Some(indexed) = vfs
                    .lower_copyup_index
                    .borrow()
                    .get(&(up.path().to_path_buf(), meta.dev(), meta.ino()))
                    .filter(|p| p.symlink_metadata().is_ok())
                    .cloned()
            {
                indexed
            } else {
                found_lower_path
            };
            Ok(ResolutionResult {
                mutations: Vec::new(),
                post_mutations: Vec::new(),
                guest_path: guest_path.to_path_buf(),
                backing: HostBacking::Host(host_path),
                suppress_syscall: false,
                is_mount_transformed: true,
                file_type: final_file_type,
            })
        }
    } else {
        if op == Intent::Read && !current_top.exists() && vfs.is_ancestor_of_mount(guest_path) {
            return Ok(ResolutionResult {
                mutations: Vec::new(),
                post_mutations: Vec::new(),
                guest_path: guest_path.to_path_buf(),
                backing: HostBacking::Virtual(VirtualEntry::dir(
                    upper.is_some() && vfs.has_writable_mount_below(guest_path),
                )),
                suppress_syscall: true,
                is_mount_transformed: true,
                file_type: final_file_type,
            });
        }

        if op.is_write() && upper.is_none() {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        }

        if op.is_delete() {
            if let Ok(meta) = current_top.symlink_metadata() {
                if op == Intent::DeleteFile && meta.is_dir() {
                    return Err(io::Error::from_raw_os_error(libc::EISDIR));
                }
                if op == Intent::DeleteDir && !meta.is_dir() {
                    return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                }
            }

            // Check if this upper entry shadows ANY lower layer (using
            // `symlink_metadata` so lower dangling symlinks are also caught!).
            // Commit the whiteout in `post_mutations` ONLY AFTER the host
            // `unlink`/`rmdir` succeeds so failed deletes never leave an
            // orphaned whiteout hiding the lower entry.
            if !found_lower_path.as_os_str().is_empty()
                && let Some(upper_prefix) = upper
                && let Ok(stripped) = current_top.strip_prefix(upper_prefix.path())
                && lowers
                    .iter()
                    .rev()
                    .any(|lower_mount| lower_mount.path().join(stripped).symlink_metadata().is_ok())
                && let Some(parent) = current_top.parent()
                && let Some(guest_filename) = current_guest_path.file_name()
            {
                ctx.post_mutations
                    .push(PostSyscallMutation::CreateWhiteout {
                        path: wh_path(parent, guest_filename),
                        target_name: wh_target_payload(guest_filename),
                    });
            }
        }

        Ok(ResolutionResult {
            mutations: Vec::new(),
            post_mutations: Vec::new(),
            guest_path: guest_path.to_path_buf(),
            backing: HostBacking::Host(current_top),
            suppress_syscall: false,
            is_mount_transformed: true, // Mount transformation
            file_type: final_file_type,
        })
    }
}
