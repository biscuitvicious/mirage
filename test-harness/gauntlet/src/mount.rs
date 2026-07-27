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

    pub fn layer(&self, kind: OverlayLayerKind, idx: usize) -> PathBuf {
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
    e.g.: `-m /host/path:/mnt` === `-m /host/path:/mnt:rw`, etc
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
                mount_point,
                path.display(),
                mode.spec().map_or("".into(), |s| format!(":{}", s))
            )],
            MountImplementation::Overlay { layers } => {
                let layer_specs: Vec<String> = layers
                    .iter()
                    .map(|layer| match &layer.implementation {
                        OverlayLayerImplementation::Lower => {
                            format!("{}:lo", layer.path.display())
                        }
                        OverlayLayerImplementation::Upper { work } => {
                            let mut spec = format!("{}:up", layer.path.display());
                            if let Some(wk) = work {
                                spec.push_str(&format!(":{}:wk", wk.display()));
                            }
                            spec
                        }
                    })
                    .collect();
                vec![format!("{}:{}", mount_point, layer_specs.join(","))]
            }
            MountImplementation::Identity { mode } => vec![format!(
                "{}{}",
                mount_point,
                mode.spec().map_or("".into(), |s| format!(":{}", s))
            )],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_mode_spec() {
        assert_eq!(MountMode::ReadOnly.spec(), Some("ro"));
        assert_eq!(MountMode::ReadWrite.spec(), Some("rw"));
        assert_eq!(MountMode::DefaultReadWrite.spec(), None);
    }

    #[test]
    fn mount_mode_display() {
        assert_eq!(MountMode::ReadOnly.to_string(), "ro");
        assert_eq!(MountMode::ReadWrite.to_string(), "rw");
        assert_eq!(MountMode::DefaultReadWrite.to_string(), "");
    }

    #[test]
    fn overlay_layer_kind_display() {
        assert_eq!(OverlayLayerKind::Lower.to_string(), "lower");
        assert_eq!(OverlayLayerKind::Upper.to_string(), "upper");
    }

    #[test]
    fn overlay_layer_kind_from_implementation() {
        let lower = OverlayLayer {
            path: PathBuf::from("/l"),
            implementation: OverlayLayerImplementation::Lower,
        };
        assert_eq!(lower.kind(), OverlayLayerKind::Lower);

        let upper = OverlayLayer {
            path: PathBuf::from("/u"),
            implementation: OverlayLayerImplementation::Upper { work: None },
        };
        assert_eq!(upper.kind(), OverlayLayerKind::Upper);

        let upper_with_work = OverlayLayer {
            path: PathBuf::from("/u"),
            implementation: OverlayLayerImplementation::Upper {
                work: Some(PathBuf::from("/w")),
            },
        };
        assert_eq!(upper_with_work.kind(), OverlayLayerKind::Upper);
    }

    #[test]
    fn overlay_inspector_lower_upper() {
        let layers = vec![
            OverlayLayer {
                path: PathBuf::from("/lower"),
                implementation: OverlayLayerImplementation::Lower,
            },
            OverlayLayer {
                path: PathBuf::from("/upper"),
                implementation: OverlayLayerImplementation::Upper { work: None },
            },
        ];
        let inspector = OverlayInspector::new(layers);
        assert_eq!(inspector.lower("foo.txt"), PathBuf::from("/lower/foo.txt"));
        assert_eq!(inspector.upper("bar.txt"), PathBuf::from("/upper/bar.txt"));
    }

    #[test]
    #[should_panic(expected = "No overlay layers provided")]
    fn overlay_inspector_empty_layers_panics() {
        OverlayInspector::new(vec![]);
    }

    #[test]
    #[should_panic(expected = "Expected upper layer #1")]
    fn overlay_inspector_missing_upper_panics() {
        let layers = vec![OverlayLayer {
            path: PathBuf::from("/lower"),
            implementation: OverlayLayerImplementation::Lower,
        }];
        let inspector = OverlayInspector::new(layers);
        inspector.layer(OverlayLayerKind::Upper, 0);
    }

    #[test]
    fn mount_host_path_bind() {
        let mount = Mount {
            mount_point: PathBuf::from("/mnt"),
            implementation: MountImplementation::Bind {
                path: PathBuf::from("/host/path"),
                mode: MountMode::ReadOnly,
            },
        };
        assert_eq!(mount.host_path(), PathBuf::from("/host/path"));
    }

    #[test]
    fn mount_host_path_overlay() {
        let mount = Mount {
            mount_point: PathBuf::from("/mnt"),
            implementation: MountImplementation::Overlay {
                layers: vec![OverlayLayer {
                    path: PathBuf::from("/lower"),
                    implementation: OverlayLayerImplementation::Lower,
                }],
            },
        };
        assert_eq!(mount.host_path(), PathBuf::from("/lower"));
    }

    #[test]
    fn mount_host_path_identity() {
        let mount = Mount {
            mount_point: PathBuf::from("/proc"),
            implementation: MountImplementation::Identity {
                mode: MountMode::ReadOnly,
            },
        };
        assert_eq!(mount.host_path(), PathBuf::from("/proc"));
    }

    #[test]
    fn cmd_mnt_arg_specs_bind() {
        let mount = Mount {
            mount_point: PathBuf::from("/mnt"),
            implementation: MountImplementation::Bind {
                path: PathBuf::from("/host/path"),
                mode: MountMode::ReadOnly,
            },
        };
        assert_eq!(mount.cmd_mnt_arg_specs(), vec!["/mnt:/host/path:ro"]);
    }

    #[test]
    fn cmd_mnt_arg_specs_bind_default_rw() {
        let mount = Mount {
            mount_point: PathBuf::from("/mnt"),
            implementation: MountImplementation::Bind {
                path: PathBuf::from("/host/path"),
                mode: MountMode::DefaultReadWrite,
            },
        };
        assert_eq!(mount.cmd_mnt_arg_specs(), vec!["/mnt:/host/path"]);
    }

    #[test]
    fn cmd_mnt_arg_specs_overlay() {
        let mount = Mount {
            mount_point: PathBuf::from("/work"),
            implementation: MountImplementation::Overlay {
                layers: vec![
                    OverlayLayer {
                        path: PathBuf::from("/lower"),
                        implementation: OverlayLayerImplementation::Lower,
                    },
                    OverlayLayer {
                        path: PathBuf::from("/upper"),
                        implementation: OverlayLayerImplementation::Upper {
                            work: Some(PathBuf::from("/workdir")),
                        },
                    },
                ],
            },
        };
        let specs = mount.cmd_mnt_arg_specs();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0], "/work:/lower:lo,/upper:up:/workdir:wk");
    }

    #[test]
    fn cmd_mnt_arg_specs_identity_readonly() {
        let mount = Mount {
            mount_point: PathBuf::from("/proc"),
            implementation: MountImplementation::Identity {
                mode: MountMode::ReadOnly,
            },
        };
        assert_eq!(mount.cmd_mnt_arg_specs(), vec!["/proc:ro"]);
    }

    #[test]
    fn cmd_mnt_arg_specs_identity_default_rw() {
        let mount = Mount {
            mount_point: PathBuf::from("/dev"),
            implementation: MountImplementation::Identity {
                mode: MountMode::DefaultReadWrite,
            },
        };
        assert_eq!(mount.cmd_mnt_arg_specs(), vec!["/dev"]);
    }
}
