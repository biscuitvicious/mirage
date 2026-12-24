mod extra;
pub mod ffi;
pub mod types;

pub use types::*;

#[allow(dead_code, unused_imports, non_upper_case_globals, non_snake_case)]
pub mod generated;

use generated::Sysnr;
use once_cell::sync::Lazy;
use std::collections::HashMap;

pub static GLOBAL_REGISTRY: Lazy<Registry> = Lazy::new(Registry::default);

pub struct Registry {
    defs: HashMap<Sysnr, &'static SyscallDef>,
}

impl Default for Registry {
    fn default() -> Self {
        let mut defs = HashMap::new();
        for sysnr in generated::SYSNR_MAP.values() {
            if let Some(def) = generated::REGISTRY.get(sysnr) {
                defs.insert(*sysnr, *def);
            }
        }
        for &(sysnr, def) in extra::EXTRA_REGISTRY {
            if generated::SYSNR_MAP.values().any(|&s| s == sysnr) {
                defs.entry(sysnr).or_insert(def);
            }
        }
        Self { defs }
    }
}

impl Registry {
    pub fn lookup(&self, no: Sysnr) -> Option<&'static SyscallDef> {
        self.defs.get(&no).copied()
    }

    pub fn paths(
        &self,
        no: Sysnr,
        args: &[u64; 6],
        tracee: &crate::tracee::thread::TraceeThread,
    ) -> anyhow::Result<SyscallPaths> {
        let def = self
            .lookup(no)
            .ok_or_else(|| anyhow::anyhow!("Syscall not in registry: {}", no))?;

        let decode_path = |p: &SyscallPathDef| -> anyhow::Result<SyscallPath> {
            let ptr = args[p.path_idx];
            let path = if ptr != 0 {
                Some(tracee.memory.read_path(ptr)?)
            } else {
                None
            };
            let dirfd = p.dirfd_idx.map(|idx| args[idx] as i32);
            Ok(SyscallPath {
                path,
                dirfd,
                arg_idx: p.path_idx,
            })
        };

        match def.paths {
            PathRelation::None => Ok(SyscallPaths::None),
            PathRelation::Single(p) => Ok(SyscallPaths::Single(decode_path(&p)?)),
            PathRelation::SourceTarget { src, dst } => Ok(SyscallPaths::SourceTarget {
                src: decode_path(&src)?,
                dst: decode_path(&dst)?,
            }),
        }
    }

    pub fn decode(
        &self,
        no: Sysnr,
        args: &[u64; 6],
        tracee: &crate::tracee::thread::TraceeThread,
    ) -> anyhow::Result<Vec<DecodedArg>> {
        let def = self
            .lookup(no)
            .ok_or_else(|| anyhow::anyhow!("Syscall not in registry: {}", no))?;
        let mut decoded = Vec::new();

        for (i, arg_def) in def.args.iter().enumerate() {
            let val = args[i];
            let arg = match &arg_def.kind {
                ArgKind::Fd { .. } => DecodedArg::Fd(val as i32),
                ArgKind::PathPtr {
                    direction,
                    dirfd_arg_idx,
                } => {
                    if *direction == Direction::In {
                        let path = if val != 0 {
                            Some(tracee.memory.read_path(val)?)
                        } else {
                            None
                        };
                        let dirfd = dirfd_arg_idx.map(|idx| args[idx] as i32);
                        DecodedArg::Path(SyscallPath {
                            path,
                            dirfd,
                            arg_idx: i,
                        })
                    } else {
                        DecodedArg::Addr(val)
                    }
                }
                ArgKind::Buffer {
                    direction,
                    len_arg_idx,
                } => {
                    if *direction == Direction::In && val != 0 {
                        let len = if let Some(idx) = len_arg_idx {
                            args[*idx] as usize
                        } else {
                            0
                        };
                        let data = tracee.memory.read_bytes(val, len)?;
                        DecodedArg::Buffer {
                            direction: *direction,
                            data,
                            address: val,
                        }
                    } else {
                        DecodedArg::Addr(val)
                    }
                }
                ArgKind::Flags { collection } => DecodedArg::Flags {
                    value: val,
                    collection,
                },
                ArgKind::StructPtr { .. } => DecodedArg::Struct {
                    name: arg_def.name,
                    address: val,
                },
                ArgKind::Int => DecodedArg::Int(val),
                ArgKind::Addr => DecodedArg::Addr(val),
            };
            decoded.push(arg);
        }

        Ok(decoded)
    }
}
