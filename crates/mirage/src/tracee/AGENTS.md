# Tracee

> Low-level ptrace interface: register manipulation, memory I/O, and architecture abstraction for x86_64 and aarch64.

## Structure

```
tracee/
├── arch/           # Architecture-specific register layouts (x86_64, aarch64)
├── memory/         # process_vm_readv/writev, buffer management
│   └── uio/        # Safe wrappers for libc::iovec
├── native.rs       # Architecture dispatch: NativeRegs, NativeSyscallArg
├── registers.rs    # Register read/write abstraction
├── syscall_info.rs # Syscall number/argument extraction
└── thread.rs       # TraceeThread: pid, registers, memory, syscall info
```

## Key Types

| Type | File | Role |
|------|------|------|
| `TraceeThread` | `thread.rs` | Low-level: pid, registers, memory, syscall info. |
| `NativeRegs` | `native.rs` | Architecture dispatch trait. |
| `Registers` | `registers.rs` | High-level register read/write. |
| `SyscallInfo` | `syscall_info.rs` | Syscall number and argument extraction. |

## Where to Look

| Task | Location | Notes |
|------|----------|-------|
| Fix register read/write | `registers.rs`, `arch/` | Architecture-specific layouts in `arch/`. |
| Fix memory injection | `memory/`, `thread.rs` | `process_vm_readv/writev` wrappers. |
| Write multi-chunk bytes | `memory/write.rs`, `memory/writer.rs` | `write_rope` gathers any `impl Into<unicat::ByteRope<'_>>` (`ByteRope`, `CRope`, `&ByteRopeVec`, `&[&[u8]]`, etc.) into `IoSlice`s (one `process_vm_writev`), no `CString` round-trip. `TraceeMemoryWriter::write_rope` streams chunks into the buffered writer. |
| Add architecture support | `arch/`, `native.rs` | Implement `NativeRegs` for new arch. |
| Fix syscall arg extraction | `syscall_info.rs` | Check `NativeSyscallArg` implementation. |

## Conventions

- `SyscallResult = nix::Result<u64>` — use `nix` errors, not `anyhow`.
- `into_syscall_result()` converts raw `u64` to `Result` (negative = errno).
- Never inject data onto the tracee's stack (`sp - 1024`); remote data injection uses `tracer`'s `mmap`-backed `TracerScratchArea`.
- Architecture-specific code isolated in `arch/` modules.

## Critical Invariants

1. `process_vm_readv/writev` can fail with `EAGAIN` — handle retries.
2. Register state is cached — flush after ptrace `setregs`.
3. Syscall argument indices are architecture-dependent (x86_64: rdi/rsi/rdx/...; aarch64: x0/x1/x2/...).
