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
        for (_, sysnr) in generated::SYSNR_MAP.iter() {
            if let Some(def) = generated::REGISTRY.get(sysnr) {
                defs.insert(*sysnr, *def);
            }
        }
        Self { defs }
    }
}

impl Registry {
    pub fn lookup(&self, no: Sysnr) -> Option<&'static SyscallDef> {
        self.defs.get(&no).copied()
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
                ArgKind::PathPtr { direction } => {
                    if *direction == Direction::In && val != 0 {
                        DecodedArg::Path(tracee.memory.read_string(val)?.into())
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
