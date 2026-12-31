use std::path::PathBuf;

use mirage::{
    Mount,
    tracer::vfs::{OverlayLayer, OverlayLayerKind},
};

#[cfg(test)]
use mirage::AccessMode;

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
                .find(|l| !matches!(l, OverlayLayer::Absent { .. }))
                .map(|l| l.path().to_owned())
                .unwrap_or_default(),
            Mount::Empty { .. }
            | Mount::Absent { .. }
            | Mount::Scratch { .. }
            | Mount::Proc { .. } => PathBuf::new(),
        }
    }

    fn cmd_mnt_arg_specs(&self) -> Vec<String> {
        vec![self.to_string()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            work: None,
        };
        assert_eq!(upper.kind(), OverlayLayerKind::Upper);

        let upper_with_work = OverlayLayer::Upper {
            path: PathBuf::from("/u"),
            work: Some(PathBuf::from("/w")),
        };
        assert_eq!(upper_with_work.kind(), OverlayLayerKind::Upper);
    }

    #[test]
    fn overlay_inspector_lower_upper() {
        let layers = vec![
            OverlayLayer::Lower {
                path: PathBuf::from("/lower"),
            },
            OverlayLayer::Upper {
                path: PathBuf::from("/upper"),
                work: None,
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
        let layers = vec![OverlayLayer::Lower {
            path: PathBuf::from("/lower"),
        }];
        let inspector = OverlayInspector::new(layers);
        inspector.layer(OverlayLayerKind::Upper, 0);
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
                    work: Some(PathBuf::from("/workdir")),
                },
            ],
        };
        let specs = mount.cmd_mnt_arg_specs();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0], "/work:/lower:lo,/upper:up:/workdir:wk");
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
