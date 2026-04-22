pub mod types;

pub use types::*;

// This will be populated by the generator
pub mod generated;

use once_cell::sync::Lazy;
use std::collections::HashMap;
use syscalls::Sysno;

pub static GLOBAL_REGISTRY: Lazy<Registry> = Lazy::new(Registry::default);

/// The central point of truth for looking up syscall semantics.
pub struct Registry {
    defs: HashMap<Sysno, &'static SyscallDef>,
}

impl Default for Registry {
    fn default() -> Self {
        let mut defs = HashMap::new();
        for (mirage_no, def) in generated::REGISTRY.iter() {
            let metadata = mirage_no.metadata();
            let raw_no = {
                #[cfg(target_arch = "x86_64")]
                {
                    metadata.x86_64
                }
                #[cfg(target_arch = "aarch64")]
                {
                    metadata.aarch64
                }
                #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
                {
                    None
                }
            };

            if let Some(no) = raw_no
                && let Some(sysno) = Sysno::new(no as usize)
            {
                defs.insert(sysno, *def);
            }
        }
        Self { defs }
    }
}

impl Registry {
    pub fn lookup(&self, no: Sysno) -> Option<&'static SyscallDef> {
        self.defs.get(&no).copied()
    }

    pub fn decode(
        &self,
        no: Sysno,
        args: &[u64; 6],
        tracee: &crate::tracee::thread::TraceeThread,
    ) -> anyhow::Result<Vec<DecodedArg>> {
        let def = self
            .lookup(no)
            .ok_or_else(|| anyhow::anyhow!("Syscall not in registry: {:?}", no))?;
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
