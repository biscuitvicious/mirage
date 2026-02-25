#![allow(dead_code)]

use std::{
    fmt::{self, Display, Formatter},
    path::PathBuf,
};

#[derive(Clone, Debug)]
pub enum AutoTmpOverlayLayerSpec {
    Lower,
    Upper { work_dir: bool },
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

    pub fn upper(&self, sub_path: &str) -> PathBuf {
        self.layer(OverlayLayerKind::Upper, 0).join(sub_path)
    }

    pub(crate) fn layer(&self, kind: OverlayLayerKind, idx: usize) -> PathBuf {
        let matches = self
            .layers
            .iter()
            .filter(|l| l.kind() == kind)
            .collect::<Vec<_>>();

        match matches.get(idx) {
            Some(OverlayLayer { path, .. }) => path.to_owned(),
            None => panic!(
                "Expected {} layer #{}, but found only {} matches",
                kind,
                idx + 1,
                matches.len()
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum MountMode {
    ReadOnly,
    ReadWrite,
    /**
    Prompts mount mode to be omitted in mount argument for brevity,
    which will default the mount mode to ReadWrite,
    e.g.: `-b /host/path:/mnt` === `-b /host/path:/mnt:rw`, etc
    */
    DefaultReadWrite,
}

impl MountMode {
    pub(crate) fn spec(self) -> Option<&'static str> {
        use MountMode::*;

        match self {
            ReadOnly => Some("ro"),
            ReadWrite => Some("rw"),
            DefaultReadWrite => None,
        }
    }
}

impl Display for MountMode {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.spec().unwrap_or_default())
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord, Hash)]
pub enum OverlayLayerKind {
    Lower,
    Upper,
}

impl Display for OverlayLayerKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lower => write!(f, "lower"),
            Self::Upper => write!(f, "upper"),
        }
    }
}

#[derive(Clone, Debug)]
pub enum OverlayLayerImplementation {
    Lower,
    Upper { work: Option<PathBuf> },
}

#[derive(Clone, Debug)]
pub struct OverlayLayer {
    pub path: PathBuf,
    pub implementation: OverlayLayerImplementation,
}

impl OverlayLayer {
    pub(crate) fn kind(&self) -> OverlayLayerKind {
        match self.implementation {
            OverlayLayerImplementation::Lower => OverlayLayerKind::Lower,
            OverlayLayerImplementation::Upper { .. } => OverlayLayerKind::Upper,
        }
    }
}

#[derive(Clone, Debug)]
pub enum MountImplementation {
    Bind { path: PathBuf, mode: MountMode },
    Overlay { layers: Vec<OverlayLayer> },
    Identity { mode: MountMode },
}

#[derive(Clone, Debug)]
pub struct Mount {
    pub mount_point: PathBuf,
    pub implementation: MountImplementation,
}

impl Mount {
    pub fn host_path(&self) -> PathBuf {
        match &self.implementation {
            MountImplementation::Bind { path, .. } => path.to_owned(),
            MountImplementation::Overlay { layers } => layers[0].path.to_owned(),
            MountImplementation::Identity { .. } => self.mount_point.to_owned(),
        }
    }

    pub fn cmd_mnt_arg_specs(&self) -> Vec<String> {
        let mount_point = self.mount_point.to_string_lossy().to_string();

        match &self.implementation {
            MountImplementation::Bind { path, mode } => vec![format!(
                "{}:{}{}",
                path.display(),
                mount_point,
                mode.spec().map_or("".into(), |s| format!(":{}", s))
            )],
            MountImplementation::Overlay { layers } => layers
                .iter()
                .map(|layer| match &layer.implementation {
                    OverlayLayerImplementation::Lower => {
                        format!("{}:{}:ro", layer.path.display(), mount_point)
                    }
                    OverlayLayerImplementation::Upper { work } => {
                        format!(
                            "{}:{}:rw{}",
                            layer.path.display(),
                            mount_point,
                            work.clone()
                                .map_or("".into(), |wk| format!(":{}", wk.display())),
                        )
                    }
                })
                .collect(),
            MountImplementation::Identity { mode } => vec![format!(
                "{}{}",
                mount_point,
                mode.spec().map_or("".into(), |s| format!("::{}", s))
            )],
        }
    }
}
