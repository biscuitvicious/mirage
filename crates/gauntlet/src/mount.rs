use std::{
    fs,
    path::{Path, PathBuf},
};

use mirage::{
    AccessMode, Mount,
    tracer::vfs::{OverlayLayer, OverlayLayerKind},
};

use crate::{
    GauntletTemp,
    tree::{EntryMeta, FsTree, whiteout_sub_path},
};

#[derive(Clone, Debug)]
pub enum AutoTmpOverlayLayerSpec {
    Lower,
    Upper,
}

#[derive(Clone, Debug)]
pub struct OverlayInspector {
    pub layers: Vec<OverlayLayer>,
}

impl OverlayInspector {
    pub fn new(layers: Vec<OverlayLayer>) -> Self {
        assert_ne!(0, layers.len(), "No overlay layers provided");

        Self { layers }
    }

    pub fn lower(&self, sub_path: &str) -> PathBuf {
        self.layer(OverlayLayerKind::Lower, 0).join(sub_path)
    }

    pub fn lower_at(&self, idx: usize, sub_path: &str) -> PathBuf {
        self.layer(OverlayLayerKind::Lower, idx).join(sub_path)
    }

    pub fn upper(&self, sub_path: &str) -> PathBuf {
        self.layer(OverlayLayerKind::Upper, 0).join(sub_path)
    }

    pub fn whiteout_path(&self, sub_path: &str) -> PathBuf {
        let wh = whiteout_sub_path(Path::new(sub_path))
            .unwrap_or_else(|e| panic!("Invalid whiteout path '{sub_path}': {e}"));
        self.layer(OverlayLayerKind::Upper, 0).join(wh)
    }

    pub fn opaque_path(&self, sub_path: &str) -> PathBuf {
        self.upper(sub_path).join(".wh..wh..opq")
    }

    pub fn has_whiteout(&self, sub_path: &str) -> bool {
        self.whiteout_path(sub_path).is_file()
    }

    pub fn is_opaque(&self, sub_path: &str) -> bool {
        self.opaque_path(sub_path).is_file()
    }

    pub fn layer(&self, kind: OverlayLayerKind, idx: usize) -> PathBuf {
        let matches = self
            .layers
            .iter()
            .filter(|l| l.kind() == kind)
            .collect::<Vec<_>>();

        match matches.get(idx) {
            Some(layer) => layer.path().to_owned(),
            None => panic!(
                "Expected {} layer #{}, but found only {} matches",
                kind,
                idx + 1,
                matches.len()
            ),
        }
    }
}

/// Declarative, stackable specification covering all Mirage [`Mount`] variants.
#[derive(Clone, Debug)]
pub enum MountSpec {
    Raw(Mount),
    Overlay(OverlaySpec),
    Bind(BindSpec),
    FileBind(FileBindSpec),
    Identity(IdentitySpec),
    Empty(PathBuf),
    Absent(PathBuf),
    Shadow(ShadowSpec),
    Scratch(PathBuf),
    Proc(PathBuf),
}

impl From<Mount> for MountSpec {
    fn from(mount: Mount) -> Self {
        Self::Raw(mount)
    }
}

impl MountSpec {
    pub fn overlay(guest: impl Into<PathBuf>) -> OverlaySpec {
        OverlaySpec {
            mount_point: guest.into(),
            layers: Vec::new(),
            short_path: false,
        }
    }

    /// Empty two-layer (`lower` + `upper`) overlay ready for guest writes and
    /// `Gauntlet::snapshot_overlay`.
    pub fn basic_overlay(guest: impl Into<PathBuf>) -> OverlaySpec {
        Self::overlay(guest).lower(FsTree::new()).upper_empty()
    }

    pub fn bind(guest: impl Into<PathBuf>) -> BindSpec {
        BindSpec {
            mount_point: guest.into(),
            source: BindSource::Tree(FsTree::new()),
            mode: None,
            short_path: false,
        }
    }

    pub fn file(guest: impl Into<PathBuf>, content: impl Into<Vec<u8>>) -> FileBindSpec {
        FileBindSpec {
            mount_point: guest.into(),
            kind: FileBindKind::Regular(content.into()),
            mode: None,
            meta: EntryMeta::default(),
        }
    }

    pub fn fifo(guest: impl Into<PathBuf>) -> FileBindSpec {
        FileBindSpec {
            mount_point: guest.into(),
            kind: FileBindKind::Fifo(0o644),
            mode: None,
            meta: EntryMeta::default(),
        }
    }

    pub fn identity(guest: impl Into<PathBuf>) -> IdentitySpec {
        IdentitySpec {
            mount_point: guest.into(),
            mode: None,
        }
    }

    pub fn empty(guest: impl Into<PathBuf>) -> Self {
        Self::Empty(guest.into())
    }

    pub fn absent(guest: impl Into<PathBuf>) -> Self {
        Self::Absent(guest.into())
    }

    pub fn shadow(guest: impl Into<PathBuf>) -> ShadowSpec {
        ShadowSpec {
            mount_point: guest.into(),
            source: ShadowSource::Absent,
            mode: None,
        }
    }

    pub fn scratch(guest: impl Into<PathBuf>) -> Self {
        Self::Scratch(guest.into())
    }

    pub fn proc(guest: impl Into<PathBuf>) -> Self {
        Self::Proc(guest.into())
    }

    pub fn materialize(self, tmp: &GauntletTemp) -> Mount {
        match self {
            Self::Raw(mount) => mount,
            Self::Overlay(spec) => spec.materialize(tmp),
            Self::Bind(spec) => spec.materialize(tmp),
            Self::FileBind(spec) => spec.materialize(tmp),
            Self::Identity(spec) => Mount::Identity {
                host: spec.mount_point.clone(),
                mount_point: spec.mount_point,
                mode: spec.mode,
            },
            Self::Empty(mount_point) => Mount::Empty { mount_point },
            Self::Absent(mount_point) => Mount::Absent { mount_point },
            Self::Shadow(spec) => spec.materialize(tmp),
            Self::Scratch(mount_point) => Mount::Scratch { mount_point },
            Self::Proc(mount_point) => Mount::Proc { mount_point },
        }
    }
}

#[derive(Clone, Debug)]
enum OverlayLayerSpec {
    LowerTree(FsTree),
    LowerDir(PathBuf),
    UpperTree(FsTree),
    UpperDir(PathBuf),
    UpperScratch,
    Absent(PathBuf),
}

#[derive(Clone, Debug)]
pub struct OverlaySpec {
    mount_point: PathBuf,
    layers: Vec<OverlayLayerSpec>,
    short_path: bool,
}

impl From<OverlaySpec> for MountSpec {
    fn from(spec: OverlaySpec) -> Self {
        Self::Overlay(spec)
    }
}

impl OverlaySpec {
    pub fn lower(mut self, tree: FsTree) -> Self {
        self.layers.push(OverlayLayerSpec::LowerTree(tree));
        self
    }

    pub fn lower_empty(self) -> Self {
        self.lower(FsTree::new())
    }

    pub fn lower_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.layers.push(OverlayLayerSpec::LowerDir(path.into()));
        self
    }

    pub fn upper(mut self, tree: FsTree) -> Self {
        self.layers.push(OverlayLayerSpec::UpperTree(tree));
        self
    }

    pub fn upper_empty(self) -> Self {
        self.upper(FsTree::new())
    }

    pub fn upper_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.layers.push(OverlayLayerSpec::UpperDir(path.into()));
        self
    }

    /// Append an ephemeral read-write `:scratch` upper layer deleted on exit.
    pub fn upper_scratch(mut self) -> Self {
        self.layers.push(OverlayLayerSpec::UpperScratch);
        self
    }

    pub fn absent(mut self, rel_path: impl Into<PathBuf>) -> Self {
        self.layers.push(OverlayLayerSpec::Absent(rel_path.into()));
        self
    }

    /// Allocate backing dirs under a short `/tmp` directory (tracked by
    /// `GauntletTemp`) to stay within Linux's 108-byte `UNIX_PATH_MAX`.
    pub fn short_path(mut self) -> Self {
        self.short_path = true;
        self
    }

    fn materialize(self, tmp: &GauntletTemp) -> Mount {
        assert!(
            !self.layers.is_empty(),
            "OverlaySpec for '{}' has no layers",
            self.mount_point.display()
        );
        let parent = if self.short_path {
            tmp.create_short_dir()
        } else {
            tmp.next_mnt_dir(&self.mount_point.to_string_lossy(), "overlay")
        };

        let width = self.layers.len().ilog10() as usize + 1;
        let layers = self
            .layers
            .into_iter()
            .enumerate()
            .map(|(idx, layer)| {
                let n = idx + 1;
                match layer {
                    OverlayLayerSpec::LowerTree(tree) => {
                        let path = parent.join(format!("l{n:0width$}-lo"));
                        tree.materialize(&path, Some(tmp)).unwrap_or_else(|e| {
                            panic!(
                                "Failed to materialize lower layer '{}' for '{}': {e:#}",
                                path.display(),
                                self.mount_point.display()
                            )
                        });
                        OverlayLayer::Lower { path }
                    }
                    OverlayLayerSpec::LowerDir(path) => OverlayLayer::Lower { path },
                    OverlayLayerSpec::UpperTree(tree) => {
                        let path = parent.join(format!("l{n:0width$}-up"));
                        tree.materialize(&path, Some(tmp)).unwrap_or_else(|e| {
                            panic!(
                                "Failed to materialize upper layer '{}' for '{}': {e:#}",
                                path.display(),
                                self.mount_point.display()
                            )
                        });
                        OverlayLayer::Upper { path }
                    }
                    OverlayLayerSpec::UpperDir(path) => OverlayLayer::Upper { path },
                    OverlayLayerSpec::UpperScratch => OverlayLayer::Scratch,
                    OverlayLayerSpec::Absent(path) => OverlayLayer::Absent { path },
                }
            })
            .collect();

        Mount::Overlay {
            mount_point: self.mount_point,
            layers,
        }
    }
}

#[derive(Clone, Debug)]
enum BindSource {
    Tree(FsTree),
    Host(PathBuf),
}

#[derive(Clone, Debug)]
pub struct BindSpec {
    mount_point: PathBuf,
    source: BindSource,
    mode: Option<AccessMode>,
    short_path: bool,
}

impl From<BindSpec> for MountSpec {
    fn from(spec: BindSpec) -> Self {
        Self::Bind(spec)
    }
}

impl BindSpec {
    pub fn tree(mut self, tree: FsTree) -> Self {
        self.source = BindSource::Tree(tree);
        self
    }

    pub fn host(mut self, path: impl Into<PathBuf>) -> Self {
        self.source = BindSource::Host(path.into());
        self
    }

    pub fn ro(mut self) -> Self {
        self.mode = Some(AccessMode::ReadOnly);
        self
    }

    pub fn rw(mut self) -> Self {
        self.mode = Some(AccessMode::ReadWrite);
        self
    }

    pub fn mode(mut self, mode: impl Into<Option<AccessMode>>) -> Self {
        self.mode = mode.into();
        self
    }

    /// Allocate the backing dir under a short `/tmp` directory (tracked by
    /// `GauntletTemp`) to stay within Linux's 108-byte `UNIX_PATH_MAX`.
    pub fn short_path(mut self) -> Self {
        self.short_path = true;
        self
    }

    fn materialize(self, tmp: &GauntletTemp) -> Mount {
        let host = match self.source {
            BindSource::Host(path) => path,
            BindSource::Tree(tree) => {
                let dir = if self.short_path {
                    tmp.create_short_dir()
                } else {
                    tmp.next_mnt_dir(&self.mount_point.to_string_lossy(), "bind")
                };
                tree.materialize(&dir, Some(tmp)).unwrap_or_else(|e| {
                    panic!(
                        "Failed to materialize bind tree for '{}': {e:#}",
                        self.mount_point.display()
                    )
                });
                dir
            }
        };

        Mount::Bind {
            mount_point: self.mount_point,
            host,
            mode: self.mode,
        }
    }
}

#[derive(Clone, Debug)]
enum FileBindKind {
    Regular(Vec<u8>),
    Fifo(u32),
}

#[derive(Clone, Debug)]
pub struct FileBindSpec {
    mount_point: PathBuf,
    kind: FileBindKind,
    mode: Option<AccessMode>,
    meta: EntryMeta,
}

impl From<FileBindSpec> for MountSpec {
    fn from(spec: FileBindSpec) -> Self {
        Self::FileBind(spec)
    }
}

impl FileBindSpec {
    pub fn ro(mut self) -> Self {
        self.mode = Some(AccessMode::ReadOnly);
        self
    }

    pub fn rw(mut self) -> Self {
        self.mode = Some(AccessMode::ReadWrite);
        self
    }

    pub fn mode(mut self, mode: impl Into<Option<AccessMode>>) -> Self {
        self.mode = mode.into();
        self
    }

    pub fn perm(mut self, mode: u32) -> Self {
        match &mut self.kind {
            FileBindKind::Regular(_) => self.meta = self.meta.mode(mode),
            FileBindKind::Fifo(m) => *m = mode,
        }
        self
    }

    pub fn meta(mut self, meta: EntryMeta) -> Self {
        self.meta = meta;
        self
    }

    fn materialize(self, tmp: &GauntletTemp) -> Mount {
        let dir = tmp.next_mnt_dir(&self.mount_point.to_string_lossy(), "vfile");
        let name = self
            .mount_point
            .file_name()
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| std::ffi::OsStr::new("file"));
        let host = dir.join(name);

        match self.kind {
            FileBindKind::Regular(bytes) => {
                fs::write(&host, bytes).unwrap_or_else(|e| {
                    panic!("Failed to write file bind '{}': {e}", host.display())
                });
                self.meta
                    .apply(&host, false, Some(tmp))
                    .unwrap_or_else(|e| {
                        panic!(
                            "Failed to apply metadata to file bind '{}': {e:#}",
                            host.display()
                        )
                    });
            }
            FileBindKind::Fifo(perm) => {
                FsTree::new()
                    .fifo(name, perm)
                    .materialize(&dir, Some(tmp))
                    .unwrap_or_else(|e| {
                        panic!("Failed to create FIFO bind '{}': {e:#}", host.display())
                    });
                self.meta
                    .apply(&host, false, Some(tmp))
                    .unwrap_or_else(|e| {
                        panic!(
                            "Failed to apply metadata to FIFO bind '{}': {e:#}",
                            host.display()
                        )
                    });
            }
        }

        Mount::Bind {
            mount_point: self.mount_point,
            host,
            mode: self.mode,
        }
    }
}

#[derive(Clone, Debug)]
pub struct IdentitySpec {
    mount_point: PathBuf,
    mode: Option<AccessMode>,
}

impl From<IdentitySpec> for MountSpec {
    fn from(spec: IdentitySpec) -> Self {
        Self::Identity(spec)
    }
}

impl IdentitySpec {
    pub fn ro(mut self) -> Self {
        self.mode = Some(AccessMode::ReadOnly);
        self
    }

    pub fn rw(mut self) -> Self {
        self.mode = Some(AccessMode::ReadWrite);
        self
    }

    pub fn mode(mut self, mode: impl Into<Option<AccessMode>>) -> Self {
        self.mode = mode.into();
        self
    }
}

#[derive(Clone, Debug)]
enum ShadowSource {
    /// Allocate a fresh non-existent path inside `GauntletTemp`.
    Absent,
    /// Use an explicit host path (may or may not exist).
    Host(PathBuf),
    /// Materialize a directory tree into the shadow slot.
    Tree(FsTree),
    /// Materialize a regular file into the shadow slot.
    File(Vec<u8>),
}

#[derive(Clone, Debug)]
pub struct ShadowSpec {
    mount_point: PathBuf,
    source: ShadowSource,
    mode: Option<AccessMode>,
}

impl From<ShadowSpec> for MountSpec {
    fn from(spec: ShadowSpec) -> Self {
        Self::Shadow(spec)
    }
}

impl ShadowSpec {
    pub fn host(mut self, path: impl Into<PathBuf>) -> Self {
        self.source = ShadowSource::Host(path.into());
        self
    }

    pub fn tree(mut self, tree: FsTree) -> Self {
        self.source = ShadowSource::Tree(tree);
        self
    }

    pub fn file(mut self, content: impl Into<Vec<u8>>) -> Self {
        self.source = ShadowSource::File(content.into());
        self
    }

    pub fn ro(mut self) -> Self {
        self.mode = Some(AccessMode::ReadOnly);
        self
    }

    pub fn rw(mut self) -> Self {
        self.mode = Some(AccessMode::ReadWrite);
        self
    }

    pub fn mode(mut self, mode: impl Into<Option<AccessMode>>) -> Self {
        self.mode = mode.into();
        self
    }

    fn materialize(self, tmp: &GauntletTemp) -> Mount {
        let host = match self.source {
            ShadowSource::Absent => {
                let parent = tmp.next_mnt_dir(&self.mount_point.to_string_lossy(), "shadow");
                parent.join("slot")
            }
            ShadowSource::Host(path) => path,
            ShadowSource::Tree(tree) => {
                let parent = tmp.next_mnt_dir(&self.mount_point.to_string_lossy(), "shadow");
                let slot = parent.join("slot");
                tree.materialize(&slot, Some(tmp)).unwrap_or_else(|e| {
                    panic!(
                        "Failed to materialize shadow tree for '{}': {e:#}",
                        self.mount_point.display()
                    )
                });
                slot
            }
            ShadowSource::File(bytes) => {
                let parent = tmp.next_mnt_dir(&self.mount_point.to_string_lossy(), "shadow");
                let slot = parent.join("slot");
                fs::write(&slot, bytes).unwrap_or_else(|e| {
                    panic!("Failed to write shadow file '{}': {e}", slot.display())
                });
                slot
            }
        };

        Mount::Shadow {
            mount_point: self.mount_point,
            host,
            mode: self.mode,
        }
    }
}

/// Test harness extension trait providing helper methods on tracer `Mount`.
pub trait MountExt {
    fn host_path(&self) -> PathBuf;
    fn cmd_mnt_arg_specs(&self) -> Vec<String>;
}

impl MountExt for Mount {
    fn host_path(&self) -> PathBuf {
        match self {
            Mount::Identity { host, .. } => host.clone(),
            Mount::Bind { host, .. } | Mount::Shadow { host, .. } => host.clone(),
            Mount::Overlay { layers, .. } => layers
                .iter()
                .find(|l| !matches!(l, OverlayLayer::Absent { .. } | OverlayLayer::Scratch))
                .map(|l| l.path().to_owned())
                .unwrap_or_default(),
            Mount::Empty { .. }
            | Mount::Absent { .. }
            | Mount::Scratch { .. }
            | Mount::Proc { .. }
            | Mount::Cgroup2 { .. } => PathBuf::new(),
        }
    }

    fn cmd_mnt_arg_specs(&self) -> Vec<String> {
        vec![self.to_string()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Alpine, BaseDir, GauntletEnv, Scout};
    use std::sync::{Arc, Mutex};

    fn test_env(tmp_dir: &Path) -> GauntletEnv {
        let tar = std::env::var("MIRAGE_ALPINE_TAR_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(crate::ALPINE_TAR_PATH));
        GauntletEnv {
            base_dir: BaseDir::new(tmp_dir),
            tmp_dir: tmp_dir.to_path_buf(),
            mirage_cmd_path: "/usr/bin/true".into(),
            scout: Scout::new("/tmp/scout"),
            alpine: Alpine::new(tar, tmp_dir),
            source_filename: "mount_test".into(),
            created_datetime: "0".into(),
            stats_registry: Arc::new(Mutex::new(Vec::new())),
        }
    }

    #[test]
    fn overlay_layer_kind_display() {
        assert_eq!(OverlayLayerKind::Lower.to_string(), "lower");
        assert_eq!(OverlayLayerKind::Upper.to_string(), "upper");
    }

    #[test]
    fn overlay_layer_kind_from_tracer_layer() {
        let lower = OverlayLayer::Lower {
            path: PathBuf::from("/l"),
        };
        assert_eq!(lower.kind(), OverlayLayerKind::Lower);

        let upper = OverlayLayer::Upper {
            path: PathBuf::from("/u"),
        };
        assert_eq!(upper.kind(), OverlayLayerKind::Upper);
    }

    #[test]
    fn overlay_inspector_lower_upper_and_markers() {
        let tmp = tempfile::tempdir().unwrap();
        let lo = tmp.path().join("lo");
        let l1 = tmp.path().join("l1");
        let up = tmp.path().join("up");
        fs::create_dir_all(up.join("opq")).unwrap();
        fs::write(up.join(".wh.gone.txt"), "").unwrap();
        fs::write(up.join("opq/.wh..wh..opq"), "").unwrap();

        let inspector = OverlayInspector::new(vec![
            OverlayLayer::Lower { path: lo.clone() },
            OverlayLayer::Lower { path: l1.clone() },
            OverlayLayer::Upper { path: up.clone() },
        ]);
        assert_eq!(inspector.lower("foo.txt"), lo.join("foo.txt"));
        assert_eq!(inspector.lower_at(1, "bar.txt"), l1.join("bar.txt"));
        assert_eq!(inspector.upper("bar.txt"), up.join("bar.txt"));
        assert!(inspector.has_whiteout("gone.txt"));
        assert!(!inspector.has_whiteout("foo.txt"));
        assert!(inspector.is_opaque("opq"));
        assert!(!inspector.is_opaque("other"));
    }

    #[test]
    #[should_panic(expected = "No overlay layers provided")]
    fn overlay_inspector_empty_layers_panics() {
        OverlayInspector::new(vec![]);
    }

    #[test]
    #[should_panic(expected = "Expected upper layer #1")]
    fn overlay_inspector_missing_upper_panics() {
        let layers = vec![OverlayLayer::Lower {
            path: PathBuf::from("/lower"),
        }];
        let inspector = OverlayInspector::new(layers);
        inspector.layer(OverlayLayerKind::Upper, 0);
    }

    #[test]
    fn mount_spec_overlay_multi_lower_absent_and_ro() {
        let host_tmp = tempfile::tempdir().unwrap();
        let env = test_env(host_tmp.path());
        let g_tmp = GauntletTemp::new(&env).unwrap();

        let ro = MountSpec::overlay("/ro")
            .lower(FsTree::new().file("a.txt", "1"))
            .lower(FsTree::new().file("b.txt", "2"))
            .absent("secret");
        let mount = MountSpec::from(ro).materialize(&g_tmp);
        let Mount::Overlay {
            mount_point,
            layers,
        } = mount
        else {
            panic!("expected overlay mount");
        };
        assert_eq!(mount_point, PathBuf::from("/ro"));
        assert_eq!(layers.len(), 3);
        assert!(matches!(layers[0], OverlayLayer::Lower { .. }));
        assert!(matches!(layers[1], OverlayLayer::Lower { .. }));
        assert!(matches!(&layers[2], OverlayLayer::Absent { path } if path == Path::new("secret")));
        assert_eq!(
            fs::read_to_string(layers[0].path().join("a.txt")).unwrap(),
            "1"
        );
    }

    #[test]
    fn mount_spec_file_shadow_and_virtual_variants() {
        let host_tmp = tempfile::tempdir().unwrap();
        let env = test_env(host_tmp.path());
        let g_tmp = GauntletTemp::new(&env).unwrap();

        let file_m = MountSpec::from(MountSpec::file("/etc/cfg", "k=v").ro()).materialize(&g_tmp);
        assert!(matches!(
            &file_m,
            Mount::Bind {
                mount_point,
                mode: Some(AccessMode::ReadOnly),
                host,
            } if mount_point == Path::new("/etc/cfg")
                && fs::read_to_string(host).unwrap() == "k=v"
        ));

        let shadow_absent = MountSpec::from(MountSpec::shadow("/s/absent")).materialize(&g_tmp);
        assert!(matches!(
            &shadow_absent,
            Mount::Shadow { host, mode: None, .. } if !host.exists()
        ));

        let shadow_file = MountSpec::from(MountSpec::shadow("/s/file").ro().file("persisted"))
            .materialize(&g_tmp);
        assert!(matches!(
            &shadow_file,
            Mount::Shadow {
                host,
                mode: Some(AccessMode::ReadOnly),
                ..
            } if fs::read_to_string(host).unwrap() == "persisted"
        ));

        assert!(matches!(
            MountSpec::empty("/e").materialize(&g_tmp),
            Mount::Empty { mount_point } if mount_point == Path::new("/e")
        ));
        assert!(matches!(
            MountSpec::absent("/a").materialize(&g_tmp),
            Mount::Absent { mount_point } if mount_point == Path::new("/a")
        ));
        assert!(matches!(
            MountSpec::scratch("/sc").materialize(&g_tmp),
            Mount::Scratch { mount_point } if mount_point == Path::new("/sc")
        ));
        assert!(matches!(
            MountSpec::proc("/p").materialize(&g_tmp),
            Mount::Proc { mount_point } if mount_point == Path::new("/p")
        ));
    }

    #[test]
    fn mount_spec_short_path_bind_and_overlay() {
        let host_tmp = tempfile::tempdir().unwrap();
        let env = test_env(host_tmp.path());
        let g_tmp = GauntletTemp::new(&env).unwrap();

        let bind_m =
            MountSpec::from(MountSpec::bind("/sock").short_path().rw()).materialize(&g_tmp);
        let Mount::Bind { host, .. } = bind_m else {
            panic!("expected bind");
        };
        assert!(
            host.to_string_lossy().len() < 40,
            "expected short path: {}",
            host.display()
        );
        assert!(
            !host.starts_with(g_tmp.dir()),
            "expected short path outside main temp dir ({}): {}",
            g_tmp.dir().display(),
            host.display()
        );
        assert!(
            host.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("m-")),
            "expected m- prefix: {}",
            host.display()
        );

        let ovl_m =
            MountSpec::from(MountSpec::basic_overlay("/ovl").short_path()).materialize(&g_tmp);
        let Mount::Overlay { layers, .. } = ovl_m else {
            panic!("expected overlay");
        };
        assert!(layers[0].path().to_string_lossy().len() < 50);
    }

    #[test]
    fn mount_host_path_bind() {
        let mount = Mount::Bind {
            mount_point: PathBuf::from("/mnt"),
            host: PathBuf::from("/host/path"),
            mode: Some(AccessMode::ReadOnly),
        };
        assert_eq!(mount.host_path(), PathBuf::from("/host/path"));
    }

    #[test]
    fn mount_host_path_overlay() {
        let mount = Mount::Overlay {
            mount_point: PathBuf::from("/mnt"),
            layers: vec![OverlayLayer::Lower {
                path: PathBuf::from("/lower"),
            }],
        };
        assert_eq!(mount.host_path(), PathBuf::from("/lower"));
    }

    #[test]
    fn mount_host_path_identity() {
        let mount = Mount::Identity {
            mount_point: PathBuf::from("/proc"),
            host: PathBuf::from("/proc"),
            mode: Some(AccessMode::ReadOnly),
        };
        assert_eq!(mount.host_path(), PathBuf::from("/proc"));
    }

    #[test]
    fn cmd_mnt_arg_specs_bind() {
        let mount = Mount::Bind {
            mount_point: PathBuf::from("/mnt"),
            host: PathBuf::from("/host/path"),
            mode: Some(AccessMode::ReadOnly),
        };
        assert_eq!(mount.cmd_mnt_arg_specs(), vec!["/mnt:/host/path:ro"]);
    }

    #[test]
    fn cmd_mnt_arg_specs_bind_default_rw() {
        let mount = Mount::Bind {
            mount_point: PathBuf::from("/mnt"),
            host: PathBuf::from("/host/path"),
            mode: None,
        };
        assert_eq!(mount.cmd_mnt_arg_specs(), vec!["/mnt:/host/path"]);
    }

    #[test]
    fn cmd_mnt_arg_specs_overlay() {
        let mount = Mount::Overlay {
            mount_point: PathBuf::from("/work"),
            layers: vec![
                OverlayLayer::Lower {
                    path: PathBuf::from("/lower"),
                },
                OverlayLayer::Upper {
                    path: PathBuf::from("/upper"),
                },
            ],
        };
        let specs = mount.cmd_mnt_arg_specs();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0], "/work:/lower:lo,/upper:up");
    }

    #[test]
    fn mount_spec_overlay_upper_scratch_and_host_path() {
        let host_tmp = tempfile::tempdir().unwrap();
        let env = test_env(host_tmp.path());
        let g_tmp = GauntletTemp::new(&env).unwrap();
        let mount = MountSpec::from(
            MountSpec::overlay("/work")
                .lower_dir("/lower")
                .upper_scratch(),
        )
        .materialize(&g_tmp);
        assert_eq!(
            mount,
            Mount::Overlay {
                mount_point: PathBuf::from("/work"),
                layers: vec![
                    OverlayLayer::Lower {
                        path: PathBuf::from("/lower"),
                    },
                    OverlayLayer::Scratch,
                ],
            }
        );
        assert_eq!(mount.cmd_mnt_arg_specs(), vec!["/work:/lower:lo,:scratch"]);
        assert_eq!(mount.host_path(), PathBuf::from("/lower"));

        let scratch_only = Mount::Overlay {
            mount_point: PathBuf::from("/work"),
            layers: vec![OverlayLayer::Scratch],
        };
        assert_eq!(scratch_only.host_path(), PathBuf::new());
    }

    #[test]
    fn cmd_mnt_arg_specs_identity_readonly() {
        let mount = Mount::Identity {
            mount_point: PathBuf::from("/proc"),
            host: PathBuf::from("/proc"),
            mode: Some(AccessMode::ReadOnly),
        };
        assert_eq!(mount.cmd_mnt_arg_specs(), vec!["/proc:ro"]);
    }

    #[test]
    fn cmd_mnt_arg_specs_identity_default_rw() {
        let mount = Mount::Identity {
            mount_point: PathBuf::from("/dev"),
            host: PathBuf::from("/dev"),
            mode: None,
        };
        assert_eq!(mount.cmd_mnt_arg_specs(), vec!["/dev"]);
    }
}
